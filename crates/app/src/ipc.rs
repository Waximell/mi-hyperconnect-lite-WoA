//! Authenticated local loopback IPC between the lightweight `--daemon` host
//! (tray + Tokio core + native popups) and the on-demand `--settings` GUI process.
use crate::daemon::{DaemonCommand, DaemonEvent, DaemonHandle};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader},
    net::TcpListener,
    sync::{broadcast, mpsc as tmpsc, watch},
};

const MAX_IPC_LINE_BYTES: usize = 512 * 1024;
const MAX_IPC_CONNECTIONS: usize = 16;
const IPC_AUTH_TIMEOUT: Duration = Duration::from_secs(3);
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

fn is_valid_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

fn compute_server_proof(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("srv:{client_nonce}:{server_nonce}");
    mi_core::common::hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

fn compute_client_proof(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("cli:{client_nonce}:{server_nonce}");
    mi_core::common::hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

async fn write_line_timeout(writer: &mut tokio::net::tcp::OwnedWriteHalf, bytes: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(IPC_WRITE_TIMEOUT, async {
            writer.write_all(bytes).await?;
            writer.write_all(b"\n").await
        })
        .await,
        Ok(Ok(()))
    )
}

fn read_line_sync_limited<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let max_read = (limit as u64).saturating_add(1);
    let n = std::io::Read::take(reader, max_read).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit || (buf.len() == limit && !buf.ends_with(b"\n")) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC line exceeds maximum allowed length",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

async fn read_line_limited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let max_read = (limit as u64).saturating_add(1);
    let n = reader.take(max_read).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit || (buf.len() == limit && !buf.ends_with(b"\n")) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC line exceeds maximum allowed length",
        ));
    }
    let line = String::from_utf8(buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(line))
}

fn handle_open_send_request(
    append_files: &[PathBuf],
    send_clients: &AtomicUsize,
    snapshot: &Mutex<DaemonSnapshot>,
    bcast_tx: &broadcast::Sender<DaemonEvent>,
    on_send: &(dyn Fn(&[PathBuf]) + Send + Sync),
) {
    let already_open = send_clients.load(Ordering::Acquire) > 0;
    if !append_files.is_empty() {
        if !already_open {
            let mut g = snapshot.lock().unwrap_or_else(|e| e.into_inner());
            for p in append_files {
                if !g.pending_send_files.contains(p) {
                    g.pending_send_files.push(p.clone());
                }
            }
        } else {
            let _ = bcast_tx.send(DaemonEvent::AppendSendFiles(append_files.to_vec()));
        }
    }
    if !already_open {
        on_send(append_files);
    } else {
        let _ = crate::win32_window::focus_existing_window_by_title("发送文件 · 小米互联轻量版");
    }
}

/// Remove only the paths that were already confirmed written to the send
/// window, preserving any files appended to `pending` while init events were
/// in flight.
fn remove_sent_pending_files(pending: &mut Vec<PathBuf>, sent: &[PathBuf]) {
    for delivered in sent {
        if let Some(pos) = pending.iter().position(|p| p == delivered) {
            pending.remove(pos);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcEndpoint {
    pub port: u16,
    pub token: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub exe_path: Option<PathBuf>,
    #[serde(default)]
    pub pid: Option<u32>,
}

#[derive(Serialize, Deserialize)]
struct HelloInit {
    op: String,
    client_nonce: String,
}

#[derive(Serialize, Deserialize)]
struct HelloChallenge {
    server_nonce: String,
    server_proof: String,
}

#[derive(Serialize, Deserialize)]
struct HelloAuth {
    op: String,
    client_proof: String,
    #[serde(default)]
    show_only: bool,
    #[serde(default)]
    open_send: bool,
    #[serde(default)]
    is_send_client: bool,
    #[serde(default)]
    append_files: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct AuthAck {
    ok: bool,
}

fn tokens_equal(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1
}

pub fn ipc_file() -> PathBuf {
    mi_core::paths::data_dir().join("daemon.ipc")
}

pub fn load_endpoint() -> Option<IpcEndpoint> {
    let bytes = std::fs::read(ipc_file()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn save_endpoint(ep: &IpcEndpoint) -> Result<()> {
    let json = serde_json::to_vec(ep)?;
    mi_core::common::write_private_file_sync(&ipc_file(), &json)
}

pub fn remove_endpoint() {
    let _ = std::fs::remove_file(ipc_file());
}

/// Shared state kept by the daemon so newly opened `--settings` windows receive
/// immediate account/devices/log context without waiting for the next event.
#[derive(Default)]
pub struct DaemonSnapshot {
    pub account: Option<mi_core::AccountRecord>,
    pub devices: Vec<mi_core::discovery::DeviceEndpoint>,
    pub connected_peers: Vec<(Ipv4Addr, u16)>,
    pub pending_send_files: Vec<PathBuf>,
    pub session_state: String,
    pub lan_pc_listening_port: Option<u16>,
    pub lan_pc_advertising: bool,
    pub mirror_active: bool,
    pub mirror_device_name: Option<String>,
    pub logs: std::collections::VecDeque<String>,
}

impl DaemonSnapshot {
    pub fn apply(&mut self, ev: &DaemonEvent) {
        match ev {
            DaemonEvent::AccountUpdated(a) => self.account = a.clone(),
            DaemonEvent::DevicesUpdated(d) => self.devices = d.clone(),
            DaemonEvent::ConnectedPeersUpdated(c) => self.connected_peers = c.clone(),
            DaemonEvent::SessionState(s) => self.session_state = s.clone(),
            DaemonEvent::LanPcStatus {
                listening_port,
                advertising,
            } => {
                self.lan_pc_listening_port = *listening_port;
                self.lan_pc_advertising = *advertising;
            }
            DaemonEvent::MirrorStateChanged {
                active,
                device_name,
            } => {
                self.mirror_active = *active;
                self.mirror_device_name = device_name.clone();
            }
            DaemonEvent::Log(l) => {
                self.logs.push_back(l.clone());
                while self.logs.len() > 120 {
                    self.logs.pop_front();
                }
            }
            _ => {}
        }
    }

    fn events(&self) -> Vec<DaemonEvent> {
        let mut out = vec![
            DaemonEvent::AccountUpdated(self.account.clone()),
            DaemonEvent::DevicesUpdated(self.devices.clone()),
            DaemonEvent::ConnectedPeersUpdated(self.connected_peers.clone()),
            DaemonEvent::LanPcStatus {
                listening_port: self.lan_pc_listening_port,
                advertising: self.lan_pc_advertising,
            },
            DaemonEvent::MirrorStateChanged {
                active: self.mirror_active,
                device_name: self.mirror_device_name.clone(),
            },
        ];
        if !self.session_state.is_empty() {
            out.push(DaemonEvent::SessionState(self.session_state.clone()));
        }
        for l in &self.logs {
            out.push(DaemonEvent::Log(l.clone()));
        }
        out
    }
}

pub async fn run_server(
    cmd_tx: tmpsc::Sender<DaemonCommand>,
    bcast_tx: broadcast::Sender<DaemonEvent>,
    snapshot: Arc<Mutex<DaemonSnapshot>>,
    shutdown_rx: watch::Receiver<bool>,
    on_show_settings: impl Fn() + Send + Sync + 'static,
    on_show_send: impl Fn(&[PathBuf]) + Send + Sync + 'static,
) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let token = uuid::Uuid::new_v4().simple().to_string();
    save_endpoint(&IpcEndpoint {
        port,
        token: token.clone(),
        version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        exe_path: std::env::current_exe().ok(),
        pid: Some(std::process::id()),
    })?;
    tracing::info!("daemon IPC listening on 127.0.0.1:{port}");
    run_server_on_listener(
        listener,
        token,
        cmd_tx,
        bcast_tx,
        snapshot,
        shutdown_rx,
        on_show_settings,
        on_show_send,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_server_on_listener(
    listener: TcpListener,
    token: String,
    cmd_tx: tmpsc::Sender<DaemonCommand>,
    bcast_tx: broadcast::Sender<DaemonEvent>,
    snapshot: Arc<Mutex<DaemonSnapshot>>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_show_settings: impl Fn() + Send + Sync + 'static,
    on_show_send: impl Fn(&[PathBuf]) + Send + Sync + 'static,
) -> Result<()> {
    let on_show = Arc::new(on_show_settings);
    let on_send = Arc::new(on_show_send);
    let send_clients = Arc::new(AtomicUsize::new(0));
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_IPC_CONNECTIONS));

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("daemon IPC server shutting down");
                    break;
                }
                continue;
            }
        };
        let (stream, _) = match accepted {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("IPC accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            tracing::warn!(
                "IPC connection limit reached ({MAX_IPC_CONNECTIONS}); rejecting client"
            );
            drop(stream);
            continue;
        };
        let token = token.clone();
        let cmd_tx = cmd_tx.clone();
        let bcast_sub = bcast_tx.clone();
        let bcast_fwd = bcast_tx.clone();
        let snapshot = snapshot.clone();
        let on_show = on_show.clone();
        let on_send = on_send.clone();
        let send_clients = send_clients.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = TokioBufReader::new(read_half);
            let init = match tokio::time::timeout(
                IPC_AUTH_TIMEOUT,
                read_line_limited(&mut reader, MAX_IPC_LINE_BYTES),
            )
            .await
            {
                Ok(Ok(Some(line))) => match serde_json::from_str::<HelloInit>(line.trim()) {
                    Ok(h) if h.op == "hello_init" && is_valid_nonce(&h.client_nonce) => h,
                    _ => {
                        tracing::warn!("IPC rejected invalid hello_init frame");
                        return;
                    }
                },
                Ok(Err(err)) => {
                    tracing::warn!("IPC rejected invalid hello_init frame: {err}");
                    return;
                }
                _ => return,
            };
            let server_nonce = uuid::Uuid::new_v4().simple().to_string();
            let challenge = HelloChallenge {
                server_proof: compute_server_proof(&token, &init.client_nonce, &server_nonce),
                server_nonce: server_nonce.clone(),
            };
            let Ok(challenge_json) = serde_json::to_vec(&challenge) else {
                return;
            };
            if !write_line_timeout(&mut write_half, &challenge_json).await {
                return;
            }
            let hello = match tokio::time::timeout(
                IPC_AUTH_TIMEOUT,
                read_line_limited(&mut reader, MAX_IPC_LINE_BYTES),
            )
            .await
            {
                Ok(Ok(Some(line))) => match serde_json::from_str::<HelloAuth>(line.trim()) {
                    Ok(h) if h.op == "hello_auth" => h,
                    _ => {
                        tracing::warn!("IPC rejected invalid hello_auth frame");
                        return;
                    }
                },
                Ok(Err(err)) => {
                    tracing::warn!("IPC rejected invalid hello_auth frame: {err}");
                    return;
                }
                _ => return,
            };
            let expected_client_proof =
                compute_client_proof(&token, &init.client_nonce, &server_nonce);
            if !tokens_equal(&hello.client_proof, &expected_client_proof) {
                tracing::warn!("IPC rejected unauthorized client");
                return;
            }
            let ack_json = br#"{"ok":true}"#;
            if hello.show_only {
                on_show();
                let _ = write_line_timeout(&mut write_half, ack_json).await;
                return;
            }
            if hello.open_send {
                handle_open_send_request(
                    &hello.append_files,
                    &send_clients,
                    &snapshot,
                    &bcast_fwd,
                    on_send.as_ref(),
                );
                let _ = write_line_timeout(&mut write_half, ack_json).await;
                return;
            }
            // Subscribe to event broadcasts only after mutual challenge-response succeeds.
            let mut rx = bcast_sub.subscribe();
            if !write_line_timeout(&mut write_half, ack_json).await {
                return;
            }
            let _send_client_guard = if hello.is_send_client {
                send_clients.fetch_add(1, Ordering::AcqRel);
                Some(SendClientGuard(send_clients.clone()))
            } else {
                None
            };
            let (init_events, sent_pending_files) = {
                let g = snapshot.lock().unwrap_or_else(|e| e.into_inner());
                let mut evs = g.events();
                let pending = if hello.is_send_client && !g.pending_send_files.is_empty() {
                    let cloned = g.pending_send_files.clone();
                    evs.push(DaemonEvent::AppendSendFiles(cloned.clone()));
                    cloned
                } else {
                    Vec::new()
                };
                (evs, pending)
            };
            for ev in init_events {
                if let Ok(json) = serde_json::to_vec(&ev)
                    && !write_line_timeout(&mut write_half, &json).await
                {
                    return;
                }
            }
            if !sent_pending_files.is_empty() {
                let mut g = snapshot.lock().unwrap_or_else(|e| e.into_inner());
                remove_sent_pending_files(&mut g.pending_send_files, &sent_pending_files);
            }
            let snapshot_lag = snapshot.clone();
            let mut writer_task = tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            if let Ok(json) = serde_json::to_vec(&ev)
                                && !write_line_timeout(&mut write_half, &json).await
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                "IPC client lagged behind daemon broadcast by {skipped} event(s); resending snapshot"
                            );
                            let resync = {
                                let g = snapshot_lag.lock().unwrap_or_else(|e| e.into_inner());
                                g.events()
                            };
                            let mut failed = false;
                            for ev in resync {
                                if let Ok(json) = serde_json::to_vec(&ev)
                                    && !write_line_timeout(&mut write_half, &json).await
                                {
                                    failed = true;
                                    break;
                                }
                            }
                            if failed {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            // Race the writer against the next command line: if the writer ends
            // first (write timeout on a slow client, or the broadcast channel
            // closed), this connection is half-dead, so stop reading at once and
            // release the connection permit instead of blocking forever in
            // `read_line_limited` while holding one of the MAX_IPC_CONNECTIONS
            // slots. Polling `&mut writer_task` (rather than moving the handle
            // into the `select!`) means losing the race neither aborts nor
            // detaches the writer; the handle stays owned here for the
            // abort/join below.
            let mut writer_finished = false;
            loop {
                tokio::select! {
                    writer_result = &mut writer_task => {
                        writer_finished = true;
                        match writer_result {
                            Ok(()) => tracing::info!(
                                "IPC writer task ended; closing connection and releasing its slot"
                            ),
                            Err(err) => tracing::warn!(
                                "IPC writer task failed: {err}; closing connection and releasing its slot"
                            ),
                        }
                        break;
                    }
                    read_result = read_line_limited(&mut reader, MAX_IPC_LINE_BYTES) => {
                        match read_result {
                            Ok(Some(cmd_line)) => {
                                if let Ok(cmd) =
                                    serde_json::from_str::<DaemonCommand>(cmd_line.trim())
                                {
                                    let is_shutdown = matches!(cmd, DaemonCommand::Shutdown);
                                    let _ = cmd_tx.send(cmd).await;
                                    if is_shutdown {
                                        break;
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(err) => {
                                tracing::warn!("IPC command read error: {err}");
                                break;
                            }
                        }
                    }
                }
            }
            if !writer_finished {
                writer_task.abort();
                // Join so the write half is dropped (socket fully closed) before
                // `_permit` is released on return; aborting is prompt because the
                // writer only ever awaits `rx.recv()` or a timed socket write.
                let _ = writer_task.await;
            }
        });
    }
    Ok(())
}

fn perform_client_handshake(
    stream: &mut TcpStream,
    token: &str,
    show_only: bool,
    open_send: bool,
    is_send_client: bool,
    append_files: &[PathBuf],
) -> Result<BufReader<TcpStream>> {
    let client_nonce = uuid::Uuid::new_v4().simple().to_string();
    let init = HelloInit {
        op: "hello_init".into(),
        client_nonce: client_nonce.clone(),
    };
    writeln!(stream, "{}", serde_json::to_string(&init)?)?;
    stream.flush()?;

    let read_stream = stream.try_clone()?;
    let mut reader = BufReader::new(read_stream);
    let challenge_line = read_line_sync_limited(&mut reader, MAX_IPC_LINE_BYTES)?
        .context("daemon IPC closed before server challenge")?;
    let challenge: HelloChallenge =
        serde_json::from_str(challenge_line.trim()).context("invalid daemon IPC challenge")?;
    anyhow::ensure!(
        is_valid_nonce(&challenge.server_nonce),
        "daemon IPC returned invalid server nonce"
    );
    let expected_server_proof = compute_server_proof(token, &client_nonce, &challenge.server_nonce);
    // Reject fake/stale servers BEFORE computing or sending client_proof.
    anyhow::ensure!(
        tokens_equal(&challenge.server_proof, &expected_server_proof),
        "daemon IPC server authentication proof mismatch (possible stale endpoint)"
    );
    let auth = HelloAuth {
        op: "hello_auth".into(),
        client_proof: compute_client_proof(token, &client_nonce, &challenge.server_nonce),
        show_only,
        open_send,
        is_send_client,
        append_files: append_files.to_vec(),
    };
    writeln!(stream, "{}", serde_json::to_string(&auth)?)?;
    stream.flush()?;

    let ack_line = read_line_sync_limited(&mut reader, MAX_IPC_LINE_BYTES)?
        .context("daemon IPC closed before server acknowledgement")?;
    let ack: AuthAck =
        serde_json::from_str(ack_line.trim()).context("invalid daemon IPC acknowledgement")?;
    anyhow::ensure!(ack.ok, "daemon IPC rejected mutual authentication");
    Ok(reader)
}

/// Ask an already-running daemon to open/focus the settings window.
pub fn ping_existing_show() -> bool {
    let Some(ep) = load_endpoint() else {
        return false;
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(350)) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    perform_client_handshake(&mut stream, &ep.token, true, false, false, &[]).is_ok()
}

/// Forward selected files to an already-open Send Window (coalescing Explorer multi-select).
pub fn ping_existing_send(files: &[PathBuf]) -> bool {
    let Some(ep) = load_endpoint() else {
        return false;
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    perform_client_handshake(&mut stream, &ep.token, false, true, false, files).is_ok()
}

/// Connect the GUI client to a running daemon, returning a drop-in `DaemonHandle`.
pub fn connect_client(repaint: egui::Context, is_send_client: bool) -> Result<DaemonHandle> {
    let ep = load_endpoint().context("missing daemon.ipc endpoint")?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    connect_client_at(addr, &ep.token, repaint, is_send_client)
}

fn connect_client_at(
    addr: SocketAddr,
    token: &str,
    repaint: egui::Context,
    is_send_client: bool,
) -> Result<DaemonHandle> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600))
        .context("failed to connect to daemon IPC")?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(IPC_WRITE_TIMEOUT));
    let _ = stream.set_read_timeout(Some(IPC_AUTH_TIMEOUT));
    let mut reader =
        perform_client_handshake(&mut stream, token, false, false, is_send_client, &[])?;
    let _ = reader.get_ref().set_read_timeout(None);
    let (cmd_tx, mut cmd_rx) = tmpsc::channel::<DaemonCommand>(64);
    let (evt_tx, evt_rx) = mpsc::channel::<DaemonEvent>();
    let (out_tx, mut out_rx) = tmpsc::channel::<crate::daemon::IpcOutMsg>(64);

    let writer_flushed = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let writer_flushed_bg = writer_flushed.clone();
    std::thread::Builder::new()
        .name("ipc-writer".into())
        .spawn(move || {
            let mut s = stream;
            let write_cmd = |s: &mut TcpStream, cmd: &DaemonCommand| -> bool {
                let is_shutdown = matches!(cmd, DaemonCommand::Shutdown);
                let write_err = serde_json::to_string(cmd)
                    .ok()
                    .is_some_and(|json| writeln!(s, "{json}").is_err() || s.flush().is_err());
                if write_err {
                    return false;
                }
                if is_shutdown {
                    let (lock, cvar) = &*writer_flushed_bg;
                    *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
                    cvar.notify_all();
                    return false;
                }
                true
            };
            // Event-driven blocking writer loop (0 Hz idle wakeups, V250-L01):
            // serves both `out_rx` (FIFO reliable commands + flush barriers, H-05)
            // and `cmd_rx` without polling.
            let mut out_open = true;
            let mut cmd_open = true;
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread().build() {
                rt.block_on(async {
                    while out_open || cmd_open {
                        tokio::select! {
                            biased;
                            msg = out_rx.recv(), if out_open => match msg {
                                Some(crate::daemon::IpcOutMsg::Cmd(cmd)) => {
                                    if !write_cmd(&mut s, &cmd) {
                                        return;
                                    }
                                }
                                Some(crate::daemon::IpcOutMsg::Flush(ack)) => {
                                    let _ = s.flush();
                                    let _ = ack.send(());
                                }
                                None => {
                                    out_open = false;
                                }
                            },
                            cmd = cmd_rx.recv(), if cmd_open => match cmd {
                                Some(cmd) => {
                                    if !write_cmd(&mut s, &cmd) {
                                        return;
                                    }
                                }
                                None => {
                                    cmd_open = false;
                                }
                            },
                        }
                    }
                });
            } else {
                while let Some(msg) = out_rx.blocking_recv() {
                    match msg {
                        crate::daemon::IpcOutMsg::Cmd(cmd) => {
                            if !write_cmd(&mut s, &cmd) {
                                break;
                            }
                        }
                        crate::daemon::IpcOutMsg::Flush(ack) => {
                            let _ = s.flush();
                            let _ = ack.send(());
                        }
                    }
                }
            }
            let (lock, cvar) = &*writer_flushed_bg;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cvar.notify_all();
        })?;

    std::thread::Builder::new()
        .name("ipc-reader".into())
        .spawn(move || {
            while let Ok(Some(line)) = read_line_sync_limited(&mut reader, MAX_IPC_LINE_BYTES) {
                if let Ok(ev) = serde_json::from_str::<DaemonEvent>(&line) {
                    if evt_tx.send(ev).is_err() {
                        break;
                    }
                    repaint.request_repaint();
                }
            }
            // Explicitly drop sender and wake egui immediately so an idle remote
            // window closes promptly when the daemon exits.
            drop(evt_tx);
            repaint.request_repaint();
        })?;

    Ok(DaemonHandle {
        tx: cmd_tx,
        rx: evt_rx,
        is_remote_ipc: true,
        shutdown_flushed: Some(writer_flushed),
        ipc_out_tx: Some(out_tx),
    })
}

pub fn spawn_daemon_detached() -> Result<()> {
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--daemon");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP (do not combine with mutually exclusive DETACHED_PROCESS)
        cmd.creation_flags(0x0800_0000 | 0x0000_0200);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn().context("spawn background daemon")?;
    Ok(())
}

fn spawn_reaped(mut cmd: std::process::Command, label: &str) {
    match cmd.spawn() {
        Ok(mut child) => {
            #[cfg(not(target_os = "windows"))]
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            #[cfg(target_os = "windows")]
            let _ = &mut child;
        }
        Err(err) => tracing::warn!("{label}: {err:#}"),
    }
}

fn spawn_window_cooldown_ok(slot: &std::sync::Mutex<Option<std::time::Instant>>) -> bool {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if let Some(prev) = *guard
        && now.duration_since(prev) < Duration::from_millis(1500)
    {
        return false;
    }
    *guard = Some(now);
    true
}

static LAST_SETTINGS_SPAWN: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);
static LAST_SEND_SPAWN: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

pub fn spawn_settings_window() {
    if crate::win32_window::focus_existing_window_by_title("小米互联轻量版") {
        return;
    }
    // Prevent non-Windows spawn loops when a settings window already holds the single-instance lock.
    let Some(probe) = crate::single_instance::acquire_settings() else {
        return;
    };
    drop(probe);
    if !spawn_window_cooldown_ok(&LAST_SETTINGS_SPAWN) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--settings");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0200);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    spawn_reaped(cmd, "failed to launch settings window");
}

/// Focus an existing Send Window or spawn a new `--send-ui` process.
/// Never calls back into `ping_existing_send` so IPC `open_send` cannot recurse.
pub fn focus_or_spawn_send_window(files: &[PathBuf]) {
    if crate::win32_window::focus_existing_window_by_title("发送文件 · 小米互联轻量版")
    {
        return;
    }
    // Prevent non-Windows spawn loops when a send window already holds the single-instance lock.
    let Some(probe) = crate::single_instance::acquire_send() else {
        return;
    };
    drop(probe);
    if !spawn_window_cooldown_ok(&LAST_SEND_SPAWN) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--send-ui");
    for f in files {
        cmd.arg(f);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0200);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    spawn_reaped(cmd, "failed to launch send window");
}

pub fn spawn_send_window(files: &[PathBuf]) {
    focus_or_spawn_send_window(files);
}

struct SendClientGuard(Arc<AtomicUsize>);
impl Drop for SendClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn paths_refer_to_same_exe(a: &Path, b: &Path) -> bool {
    let norm_a = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let norm_b = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    if cfg!(windows) {
        norm_a
            .to_string_lossy()
            .eq_ignore_ascii_case(&norm_b.to_string_lossy())
    } else {
        norm_a == norm_b
    }
}

fn should_takeover_running_daemon(
    running: &IpcEndpoint,
    current_version: &str,
    current_exe: Option<&Path>,
) -> bool {
    let same_exe = match (running.exe_path.as_deref(), current_exe) {
        (Some(running_exe), Some(cur_exe)) => paths_refer_to_same_exe(running_exe, cur_exe),
        _ => false,
    };
    match running.version.as_deref() {
        // Legacy daemons (<= v2.4.1) did not record `version` in `daemon.ipc`.
        // Refuse to self-terminate if the endpoint points at this exact binary.
        None => !same_exe,
        Some(running_ver) => {
            // Even if the executable path matches (e.g. replaced in-place or via symlink),
            // a strictly newer binary should take over the older running daemon.
            mi_core::updater::is_newer_version(current_version, running_ver)
        }
    }
}

fn is_dev_build_path(path: &Path) -> bool {
    let mut saw_target = false;
    for ancestor in path.ancestors().skip(1) {
        if ancestor
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("target"))
        {
            saw_target = true;
            continue;
        }
        if saw_target && ancestor.join("Cargo.toml").is_file() {
            return true;
        }
    }
    false
}

fn is_safe_old_exe_to_delete(old_exe: &Path, current_exe: &Path) -> bool {
    if paths_refer_to_same_exe(old_exe, current_exe) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(old_exe) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Some(name) = old_exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let expected_name = if cfg!(windows) {
        "mi-hyperconnect.exe"
    } else {
        "mi-hyperconnect"
    };
    if !name.eq_ignore_ascii_case(expected_name) {
        return false;
    }
    !is_dev_build_path(old_exe)
}

fn remove_old_exe_with_retry(old_exe: &Path, current_exe: &Path) -> bool {
    if !is_safe_old_exe_to_delete(old_exe, current_exe) {
        return false;
    }
    for _ in 0..20 {
        match std::fs::remove_file(old_exe) {
            Ok(()) => {
                tracing::info!("removed superseded old executable: {}", old_exe.display());
                return true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => std::thread::sleep(Duration::from_millis(150)),
        }
    }
    tracing::warn!(
        "could not remove superseded old executable (still locked or read-only): {}",
        old_exe.display()
    );
    false
}

fn send_shutdown_to_endpoint(ep: &IpcEndpoint) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, ep.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    if perform_client_handshake(&mut stream, &ep.token, false, false, false, &[]).is_err() {
        return false;
    }
    let Ok(json) = serde_json::to_string(&DaemonCommand::Shutdown) else {
        return false;
    };
    writeln!(stream, "{json}").is_ok() && stream.flush().is_ok()
}

#[cfg(target_os = "windows")]
fn list_other_running_exe_paths(current_exe: &Path) -> Vec<(u32, PathBuf)> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let current_pid = std::process::id();
    let script = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); Get-Process -Name 'mi-hyperconnect' -ErrorAction SilentlyContinue | ForEach-Object { try { if ($_.Path) { Write-Output ($_.Id.ToString() + '|' + $_.Path) } } catch {} }";
    let Ok(out) = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut found = Vec::new();
    for line in stdout.lines() {
        if let Some((pid, path)) = parse_process_list_line(line, current_pid, current_exe) {
            found.push((pid, path));
        }
    }
    found
}

#[cfg(any(target_os = "windows", test))]
fn strip_leading_bom(line: &str) -> &str {
    line.trim().trim_start_matches('\u{FEFF}').trim()
}

#[cfg(any(target_os = "windows", test))]
fn parse_process_list_line(
    line: &str,
    current_pid: u32,
    current_exe: &Path,
) -> Option<(u32, PathBuf)> {
    let cleaned = strip_leading_bom(line);
    let (pid_s, path_s) = cleaned.split_once('|')?;
    let pid = pid_s.trim().parse::<u32>().ok()?;
    if pid == current_pid {
        return None;
    }
    let path = PathBuf::from(path_s.trim());
    if paths_refer_to_same_exe(&path, current_exe) {
        return None;
    }
    Some((pid, path))
}

#[cfg(any(target_os = "windows", test))]
fn parse_force_stop_line(line: &str) -> Option<(&str, &str)> {
    let cleaned = strip_leading_bom(line);
    for prefix in ["STOPPED|", "MISMATCH|", "NOPATH|", "ERR|"] {
        if let Some(rest) = cleaned.strip_prefix(prefix) {
            return Some((prefix, rest));
        }
    }
    None
}

#[cfg(any(target_os = "windows", test))]
fn encode_utf8_base64_for_ps(s: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod force_stop_tests {
    use super::*;

    #[test]
    fn build_force_stop_script_handles_single_target_and_special_quotes() {
        let path = PathBuf::from(r"C:\Users\O'Brien\’小米\mi-hyperconnect.exe");
        let script = build_force_stop_script(&[(1234, path.clone()), (9999, path.clone())], 9999)
            .expect("script");
        assert!(!script.contains("@(@("));
        assert!(script.contains("FromBase64String('"));
        assert!(script.contains("Get-Process -Id 1234"));
        assert!(!script.contains("Get-Process -Id 9999"));
        assert!(script.contains("Stop-Process -Id 1234 -Force -ErrorAction Stop"));
        assert_eq!(encode_utf8_base64_for_ps("abc"), "YWJj");
        assert_eq!(encode_utf8_base64_for_ps("ab"), "YWI=");
        assert_eq!(encode_utf8_base64_for_ps("a"), "YQ==");
        assert!(script.contains("New-Object System.Text.UTF8Encoding($false)"));
        assert!(!script.contains("[System.Text.Encoding]::UTF8;"));
        assert!(build_force_stop_script(&[(9999, path)], 9999).is_none());
    }

    #[test]
    fn powershell_output_parsers_strip_leading_utf8_bom() {
        let cur = Path::new(r"C:\app\mi-hyperconnect.exe");
        let line = "\u{FEFF}4321|C:\\old\\小米\\mi-hyperconnect.exe";
        assert_eq!(
            parse_process_list_line(line, 9999, cur),
            Some((4321, PathBuf::from(r"C:\old\小米\mi-hyperconnect.exe")))
        );
        assert_eq!(
            parse_force_stop_line("\u{FEFF}STOPPED|4321|C:\\old\\mi-hyperconnect.exe"),
            Some(("STOPPED|", r"4321|C:\old\mi-hyperconnect.exe"))
        );
        assert_eq!(
            parse_force_stop_line("\u{FEFF}MISMATCH|4321|C:\\other.exe"),
            Some(("MISMATCH|", r"4321|C:\other.exe"))
        );
    }
}

/// Build a PowerShell script that re-verifies each target PID's executable path
/// right before stopping it. Emits one standalone statement per target (never
/// nested `@(@(...))` arrays, which PowerShell flattens when `targets.len() == 1`,
/// I3-1) and passes paths as UTF-8 Base64 so quotes/Unicode cannot break parsing (I3-2).
#[cfg(any(target_os = "windows", test))]
fn build_force_stop_script(targets: &[(u32, PathBuf)], current_pid: u32) -> Option<String> {
    let stmts: Vec<String> = targets
        .iter()
        .filter(|(pid, _)| *pid != current_pid)
        .map(|(pid, path)| {
            let b64 = encode_utf8_base64_for_ps(&path.to_string_lossy());
            format!(
                "try {{ \
                   $exp = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}')); \
                   $p = Get-Process -Id {pid} -ErrorAction Stop; \
                   if (-not $p.Path) {{ Write-Output ('NOPATH|{pid}') }} \
                   elseif ([string]::Equals($p.Path, $exp, [System.StringComparison]::OrdinalIgnoreCase)) {{ \
                     Stop-Process -Id {pid} -Force -ErrorAction Stop; \
                     Write-Output ('STOPPED|{pid}|' + $p.Path) \
                   }} else {{ \
                     Write-Output ('MISMATCH|{pid}|' + $p.Path + '|expected=' + $exp) \
                   }} \
                 }} catch {{ Write-Output ('ERR|{pid}|' + $_.Exception.Message) }}"
            )
        })
        .collect();
    if stmts.is_empty() {
        return None;
    }
    Some(format!(
        "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); $ErrorActionPreference='Stop'; {}",
        stmts.join("; ")
    ))
}

#[cfg(target_os = "windows")]
fn force_stop_windows_pids(targets: &[(u32, PathBuf)]) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(script) = build_force_stop_script(targets, std::process::id()) else {
        return;
    };
    tracing::info!(
        count = targets.len(),
        targets = ?targets,
        "verifying identity before stopping older mi-hyperconnect processes"
    );
    match std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            if !out.status.success() {
                tracing::warn!(
                    status = ?out.status.code(),
                    stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                    "force_stop_windows_pids powershell exited non-zero"
                );
            }
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                match parse_force_stop_line(line) {
                    Some(("STOPPED|", rest)) => {
                        tracing::info!("stopped superseded process: {rest}");
                    }
                    Some(("MISMATCH|", rest)) => {
                        tracing::warn!("skipped stopping PID due to exe path mismatch: {rest}");
                    }
                    Some(("NOPATH|", rest)) => {
                        tracing::warn!("skipped stopping PID with unreadable exe path: {rest}");
                    }
                    Some(("ERR|", rest)) => {
                        tracing::warn!("failed inspecting/stopping PID: {rest}");
                    }
                    _ => {}
                }
            }
        }
        Err(err) => {
            tracing::warn!("failed to spawn powershell for force_stop_windows_pids: {err}");
        }
    }
}

/// If an older version of Mi HyperConnect Lite is currently running as the
/// background daemon, gracefully shut it down over IPC (falling back to
/// stopping its exact process on Windows), wait for the daemon mutex to
/// release, and delete the superseded old executable so the new version
/// fully takes over the tray icon and background service.
pub fn takeover_older_daemon_if_needed() -> bool {
    let Ok(current_exe) = std::env::current_exe() else {
        return false;
    };
    let Some(ep) = load_endpoint() else {
        // Without a verified `daemon.ipc` endpoint (version/PID/exe), never
        // broadly kill or delete other-path `mi-hyperconnect.exe` processes
        // (H-01): another copy may be newer or an unrelated user window.
        return false;
    };
    if !should_takeover_running_daemon(&ep, env!("CARGO_PKG_VERSION"), Some(&current_exe)) {
        return false;
    }
    tracing::info!(
        running_version = ?ep.version,
        running_exe = ?ep.exe_path,
        current_version = env!("CARGO_PKG_VERSION"),
        "detected older running daemon; initiating automatic takeover"
    );

    // Only track the verified endpoint's own executable — never sweep
    // unrelated same-named binaries in other directories (H-01).
    let verified_old_exe: Option<PathBuf> = ep
        .exe_path
        .clone()
        .filter(|p| !paths_refer_to_same_exe(p, &current_exe));

    let _ = send_shutdown_to_endpoint(&ep);
    let mut released = false;
    for _ in 0..35 {
        if let Some(probe) = crate::single_instance::acquire_daemon() {
            drop(probe);
            released = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    #[cfg(target_os = "windows")]
    if !released
        && let Some(pid) = ep.pid
        && pid != std::process::id()
        && let Some(ref exe_path) = verified_old_exe
    {
        force_stop_windows_pids(&[(pid, exe_path.clone())]);
        for _ in 0..20 {
            if let Some(probe) = crate::single_instance::acquire_daemon() {
                drop(probe);
                released = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    if released {
        if let Some(latest) = load_endpoint()
            && latest.port == ep.port
            && tokens_equal(&latest.token, &ep.token)
        {
            remove_endpoint();
        }
        if let Some(ref old_exe) = verified_old_exe {
            #[cfg(target_os = "windows")]
            {
                let remaining_targets: Vec<(u32, PathBuf)> =
                    list_other_running_exe_paths(&current_exe)
                        .into_iter()
                        .filter(|(_, p)| paths_refer_to_same_exe(old_exe, p))
                        .collect();
                if !remaining_targets.is_empty() {
                    force_stop_windows_pids(&remaining_targets);
                    for _ in 0..15 {
                        let still_running = list_other_running_exe_paths(&current_exe)
                            .into_iter()
                            .any(|(_, p)| paths_refer_to_same_exe(old_exe, &p));
                        if !still_running {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            let _ = remove_old_exe_with_retry(old_exe, &current_exe);
        }
    } else {
        tracing::warn!("older daemon did not release mutex in time; continuing startup");
    }
    released
}

pub fn ensure_daemon_and_connect(
    repaint: egui::Context,
    is_send_client: bool,
) -> Result<DaemonHandle> {
    let _ = takeover_older_daemon_if_needed();
    if let Ok(h) = connect_client(repaint.clone(), is_send_client) {
        return Ok(h);
    }
    spawn_daemon_detached()?;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(80));
        if let Ok(h) = connect_client(repaint.clone(), is_send_client) {
            return Ok(h);
        }
    }
    anyhow::bail!("无法连接到后台轻量服务")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_token_comparison_matches_exact_values_only() {
        assert!(tokens_equal("abc123def456", "abc123def456"));
        assert!(!tokens_equal("abc123def456", "abc123def457"));
        assert!(!tokens_equal("abc123", "abc1234"));
        assert!(!tokens_equal("", "a"));
    }

    #[test]
    fn open_send_broadcasts_when_client_exists_and_skips_respawn() {
        let (bcast_tx, mut bcast_rx) = broadcast::channel(8);
        let snapshot = Mutex::new(DaemonSnapshot::default());
        let send_clients = AtomicUsize::new(1);
        let calls = AtomicUsize::new(0);
        let file = PathBuf::from("demo.txt");

        handle_open_send_request(
            std::slice::from_ref(&file),
            &send_clients,
            &snapshot,
            &bcast_tx,
            &|_| {
                calls.fetch_add(1, Ordering::Relaxed);
            },
        );
        // When a send window client is already connected, broadcast instead of respawning
        // (avoids recursive `--send-ui` fork loop when title focusing returns false).
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        match bcast_rx.try_recv().unwrap() {
            DaemonEvent::AppendSendFiles(files) => assert_eq!(files, vec![file]),
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(snapshot.lock().unwrap().pending_send_files.is_empty());

        // When no client is connected, files are queued once without duplicates.
        send_clients.store(0, Ordering::Release);
        let file2 = PathBuf::from("queued.txt");
        handle_open_send_request(
            &[file2.clone(), file2.clone()],
            &send_clients,
            &snapshot,
            &bcast_tx,
            &|_| {
                calls.fetch_add(1, Ordering::Relaxed);
            },
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(snapshot.lock().unwrap().pending_send_files, vec![file2]);
    }

    #[test]
    fn read_line_limited_rejects_oversized_unterminated_input() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let big = vec![b'a'; MAX_IPC_LINE_BYTES + 1024];
            let mut reader = TokioBufReader::new(big.as_slice());
            let res = read_line_limited(&mut reader, MAX_IPC_LINE_BYTES).await;
            assert!(res.is_err());

            let ok_data = b"{\"ok\":true}\n";
            let mut ok_reader = TokioBufReader::new(ok_data.as_slice());
            let line = read_line_limited(&mut ok_reader, MAX_IPC_LINE_BYTES)
                .await
                .unwrap();
            assert_eq!(line.as_deref(), Some("{\"ok\":true}\n"));
        });
    }

    #[test]
    fn line_limit_accepts_128kib_and_rejects_over_512kib() {
        let mut line_128k = vec![b'x'; 128 * 1024];
        line_128k.push(b'\n');
        let mut sync_reader = BufReader::new(line_128k.as_slice());
        assert_eq!(
            read_line_sync_limited(&mut sync_reader, MAX_IPC_LINE_BYTES)
                .unwrap()
                .map(|s| s.len()),
            Some(line_128k.len())
        );

        let mut too_big = vec![b'y'; MAX_IPC_LINE_BYTES];
        too_big.push(b'\n');
        let mut sync_big = BufReader::new(too_big.as_slice());
        assert!(read_line_sync_limited(&mut sync_big, MAX_IPC_LINE_BYTES).is_err());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut async_ok = TokioBufReader::new(line_128k.as_slice());
            assert_eq!(
                read_line_limited(&mut async_ok, MAX_IPC_LINE_BYTES)
                    .await
                    .unwrap()
                    .map(|s| s.len()),
                Some(line_128k.len())
            );
            let mut async_big = TokioBufReader::new(too_big.as_slice());
            assert!(
                read_line_limited(&mut async_big, MAX_IPC_LINE_BYTES)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn hmac_proofs_are_domain_separated_and_distinct_per_nonce() {
        let token = "secret-ipc-token-0123456789abcdef";
        let s1 = compute_server_proof(token, "1111111111111111", "2222222222222222");
        let s2 = compute_server_proof(token, "1111111111111111", "3333333333333333");
        let c1 = compute_client_proof(token, "1111111111111111", "2222222222222222");
        assert_eq!(s1.len(), 64);
        assert_ne!(s1, s2);
        assert_ne!(s1, c1);
        assert!(!s1.contains(token));
        assert!(!c1.contains(token));
    }

    #[test]
    fn fake_server_without_token_is_rejected_before_client_sends_proof() {
        let token = "real-daemon-secret-token-abcdef01";
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let fake_server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut init_line = String::new();
            let n = reader.read_line(&mut init_line).unwrap();
            assert!(n > 0);
            assert!(init_line.contains("hello_init"));
            assert!(!init_line.contains(token));

            let fake = HelloChallenge {
                server_nonce: "aaaaaaaaaaaaaaaa".into(),
                server_proof: "0".repeat(64),
            };
            writeln!(writer, "{}", serde_json::to_string(&fake).unwrap()).unwrap();
            writer.flush().unwrap();

            // Client MUST close without transmitting client_proof or raw token.
            let mut second = String::new();
            let n2 = reader.read_line(&mut second).unwrap();
            (n2, second)
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let res = perform_client_handshake(&mut stream, token, false, false, false, &[]);
        drop(stream);
        assert!(res.is_err());

        let (n2, second) = fake_server.join().unwrap();
        assert_eq!(n2, 0, "client leaked auth frame to fake server: {second}");
    }

    #[test]
    fn mutual_handshake_succeeds_without_raw_token_on_wire() {
        let token = "super-secret-ipc-token-9876543210";
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let recorder = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            let mut init_line = String::new();
            reader.read_line(&mut init_line).unwrap();
            let init: HelloInit = serde_json::from_str(init_line.trim()).unwrap();
            assert_eq!(init.op, "hello_init");

            let server_nonce = "fedcba9876543210".to_string();
            let challenge = HelloChallenge {
                server_proof: compute_server_proof(token, &init.client_nonce, &server_nonce),
                server_nonce: server_nonce.clone(),
            };
            let challenge_json = serde_json::to_string(&challenge).unwrap();
            writeln!(writer, "{challenge_json}").unwrap();
            writer.flush().unwrap();

            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            let auth: HelloAuth = serde_json::from_str(auth_line.trim()).unwrap();
            assert_eq!(auth.op, "hello_auth");
            assert!(tokens_equal(
                &auth.client_proof,
                &compute_client_proof(token, &init.client_nonce, &server_nonce)
            ));
            assert!(auth.show_only);

            let ack_json = r#"{"ok":true}"#;
            writeln!(writer, "{ack_json}").unwrap();
            writer.flush().unwrap();

            for frame in [&init_line, &challenge_json, &auth_line] {
                assert!(!frame.contains(token), "raw token leaked in frame: {frame}");
            }
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        assert!(perform_client_handshake(&mut stream, token, true, false, false, &[]).is_ok());
        recorder.join().unwrap();
    }

    #[test]
    fn remove_sent_pending_files_keeps_newly_appended_items() {
        let mut pending = vec![
            PathBuf::from("a.txt"),
            PathBuf::from("b.txt"),
            PathBuf::from("c.txt"),
        ];
        let sent = vec![PathBuf::from("a.txt"), PathBuf::from("b.txt")];
        remove_sent_pending_files(&mut pending, &sent);
        assert_eq!(pending, vec![PathBuf::from("c.txt")]);
    }

    #[test]
    fn run_server_mutual_auth_accepts_valid_and_rejects_wrong_token() {
        let token = "server-integration-token-12345678".to_string();
        let (cmd_tx, _cmd_rx) = tmpsc::channel(4);
        let (bcast_tx, _bcast_rx) = broadcast::channel(8);
        let snapshot = Arc::new(Mutex::new(DaemonSnapshot::default()));
        let (stop_tx, stop_rx) = watch::channel(false);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_token = token.clone();
            let srv = tokio::spawn(run_server_on_listener(
                listener,
                srv_token,
                cmd_tx,
                bcast_tx,
                snapshot,
                stop_rx,
                || {},
                |_| {},
            ));

            let valid = tokio::task::spawn_blocking(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                perform_client_handshake(&mut stream, &token, true, false, false, &[]).is_ok()
            })
            .await
            .unwrap();
            assert!(valid);

            let wrong = tokio::task::spawn_blocking(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                perform_client_handshake(
                    &mut stream,
                    "wrong-daemon-token-12345678901234",
                    true,
                    false,
                    false,
                    &[],
                )
                .is_ok()
            })
            .await
            .unwrap();
            assert!(!wrong);

            let _ = stop_tx.send(true);
            let _ = srv.await;
        });
    }

    #[test]
    fn read_line_sync_limited_handles_eof_limits_and_invalid_utf8() {
        let mut eof = BufReader::new(&b""[..]);
        assert_eq!(read_line_sync_limited(&mut eof, 8).unwrap(), None);

        let mut exact_ok = BufReader::new(&b"abcd\n"[..]);
        assert_eq!(
            read_line_sync_limited(&mut exact_ok, 5).unwrap().as_deref(),
            Some("abcd\n")
        );

        let mut short_unterminated = BufReader::new(&b"abcd"[..]);
        assert_eq!(
            read_line_sync_limited(&mut short_unterminated, 5)
                .unwrap()
                .as_deref(),
            Some("abcd")
        );

        let mut exact_unterminated = BufReader::new(&b"abcde"[..]);
        assert!(read_line_sync_limited(&mut exact_unterminated, 5).is_err());

        let mut oversized = BufReader::new(&b"abcde\n"[..]);
        assert!(read_line_sync_limited(&mut oversized, 5).is_err());

        let mut bad_utf8 = BufReader::new(&[0xffu8, b'\n'][..]);
        assert!(read_line_sync_limited(&mut bad_utf8, 8).is_err());
    }

    #[test]
    fn connect_client_preserves_event_coalesced_with_hello_ack() {
        let token = "coalesced-ack-event-token-01234567";
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let expected = "snapshot-ready";
        let mock_server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            let mut init_line = String::new();
            reader.read_line(&mut init_line).unwrap();
            let init: HelloInit = serde_json::from_str(init_line.trim()).unwrap();

            let server_nonce = "1234567890abcdef".to_string();
            let challenge = HelloChallenge {
                server_proof: compute_server_proof(token, &init.client_nonce, &server_nonce),
                server_nonce: server_nonce.clone(),
            };
            writeln!(writer, "{}", serde_json::to_string(&challenge).unwrap()).unwrap();
            writer.flush().unwrap();

            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).unwrap();
            let auth: HelloAuth = serde_json::from_str(auth_line.trim()).unwrap();
            assert!(tokens_equal(
                &auth.client_proof,
                &compute_client_proof(token, &init.client_nonce, &server_nonce)
            ));

            // Write hello_ack and the initial DaemonEvent in a single write_all so the
            // client's BufReader buffers both lines together during the handshake.
            let event_json =
                serde_json::to_string(&DaemonEvent::SessionState(expected.to_string())).unwrap();
            let coalesced = format!("{{\"ok\":true}}\n{event_json}\n");
            writer.write_all(coalesced.as_bytes()).unwrap();
            writer.flush().unwrap();
        });

        let handle = connect_client_at(addr, token, egui::Context::default(), false).unwrap();
        let received = handle.rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(received, DaemonEvent::SessionState(ref state) if state == expected),
            "unexpected event: {received:?}"
        );
        drop(handle);
        mock_server.join().unwrap();
    }

    #[test]
    fn takeover_decision_only_replaces_strictly_older_or_legacy_daemons() {
        let old_path = PathBuf::from(r"C:\Apps\old\mi-hyperconnect.exe");
        let new_path = PathBuf::from(r"C:\Apps\new\mi-hyperconnect.exe");

        // Legacy daemon (<= v2.4.1) with no version field triggers takeover.
        let legacy = IpcEndpoint {
            port: 12345,
            token: "t".into(),
            version: None,
            exe_path: None,
            pid: None,
        };
        assert!(should_takeover_running_daemon(
            &legacy,
            "2.4.2",
            Some(&new_path)
        ));

        // Strictly older daemon from another path triggers takeover.
        let older = IpcEndpoint {
            port: 12345,
            token: "t".into(),
            version: Some("2.4.1".into()),
            exe_path: Some(old_path.clone()),
            pid: Some(100),
        };
        assert!(should_takeover_running_daemon(
            &older,
            "2.4.2",
            Some(&new_path)
        ));

        // Same version or newer running daemon must NOT be replaced.
        let same = IpcEndpoint {
            version: Some("2.4.2".into()),
            ..older.clone()
        };
        assert!(!should_takeover_running_daemon(
            &same,
            "2.4.2",
            Some(&new_path)
        ));
        let newer = IpcEndpoint {
            version: Some("2.5.0".into()),
            ..older.clone()
        };
        assert!(!should_takeover_running_daemon(
            &newer,
            "2.4.2",
            Some(&new_path)
        ));

        // Same executable path: allow takeover only when running version is strictly older.
        assert!(should_takeover_running_daemon(
            &older,
            "2.4.2",
            Some(&old_path)
        ));
        assert!(!should_takeover_running_daemon(
            &same,
            "2.4.2",
            Some(&old_path)
        ));
        let legacy_same = IpcEndpoint {
            exe_path: Some(old_path.clone()),
            ..legacy
        };
        assert!(!should_takeover_running_daemon(
            &legacy_same,
            "2.4.2",
            Some(&old_path)
        ));
    }

    #[test]
    fn safe_old_exe_cleanup_checks_filename_identity_and_dev_paths() {
        let root = std::env::temp_dir().join(format!("mhc-takeover-{}", uuid::Uuid::new_v4()));
        let old_dir = root.join("old");
        let new_dir = root.join("new");
        let dev_dir = root.join("repo").join("target").join("release");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();
        std::fs::create_dir_all(&dev_dir).unwrap();
        std::fs::write(root.join("repo").join("Cargo.toml"), b"[workspace]").unwrap();

        let exe_name = if cfg!(windows) {
            "mi-hyperconnect.exe"
        } else {
            "mi-hyperconnect"
        };
        let old_exe = old_dir.join(exe_name);
        let new_exe = new_dir.join(exe_name);
        let other_exe = old_dir.join("other.exe");
        let dev_exe = dev_dir.join(exe_name);
        std::fs::write(&old_exe, b"old").unwrap();
        std::fs::write(&new_exe, b"new").unwrap();
        std::fs::write(&other_exe, b"other").unwrap();
        std::fs::write(&dev_exe, b"dev").unwrap();

        assert!(!is_safe_old_exe_to_delete(&new_exe, &new_exe));
        assert!(!is_safe_old_exe_to_delete(&other_exe, &new_exe));
        assert!(!is_safe_old_exe_to_delete(&dev_exe, &new_exe));
        assert!(is_safe_old_exe_to_delete(&old_exe, &new_exe));
        assert!(remove_old_exe_with_retry(&old_exe, &new_exe));
        assert!(!old_exe.exists());
        assert!(dev_exe.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
