//! Isolated `mi-mirror` plugin process adapter using authenticated loopback IPC
//! (`mirror-ipc-v1`) and a Windows Job Object (`KILL_ON_JOB_CLOSE`) so plugin crashes
//! or exits never impact the host daemon or leave orphaned `MiScreenShare.exe` processes.

use anyhow::{Context, Result, bail, ensure};
use mi_core::mirror::WfdSinkConfig;
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    time::{Duration, timeout},
};

#[allow(dead_code)]
#[path = "mirror_protocol.rs"]
pub mod wire;
pub use wire::{HostEvent, PluginCommand as Msg};

#[derive(Clone, Debug)]
pub enum MirrorInputEvent {
    OfficialInput(u64, u32, Vec<u8>),
    Mouse {
        action: u32,
        state: u32,
        x: i32,
        y: i32,
        scroll: i32,
    },
    Key {
        android_keycode: u32,
        meta: u32,
        down: bool,
    },
    Text(String),
    Volume(u32),
    FirstFrame(u32, u32),
    ScreenBusy(bool),
    WindowClosed,
}

#[derive(Clone, Debug)]
pub struct PluginLaunchConfig {
    pub entry_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub log_dir: PathBuf,
    pub device_name: String,
    pub session_id: u64,
    pub screen_id: u32,
    pub width: u32,
    pub height: u32,
    pub volume: i32,
    pub supports_volume: bool,
}

struct ChildGuard {
    child: Child,
    #[cfg(windows)]
    _job: Option<WinJobObject>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        #[cfg(windows)]
        let _job = WinJobObject::attach(&child);
        Self {
            child,
            #[cfg(windows)]
            _job,
        }
    }

    async fn shutdown_gracefully(&mut self, wait_limit: Duration) {
        let deadline = tokio::time::Instant::now() + wait_limit;
        while tokio::time::Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(windows)]
struct WinJobObject(isize);

#[cfg(windows)]
impl WinJobObject {
    fn attach(child: &Child) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::{
            Foundation::{CloseHandle, HANDLE},
            System::JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            },
        };
        // SAFETY: Creates an anonymous job object and configures KILL_ON_JOB_CLOSE.
        let job = unsafe { CreateJobObjectW(None, None) }.ok()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `info` is valid stack storage with matching size.
        let configured = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if configured.is_err() {
            // SAFETY: Releases job handle on failure.
            unsafe {
                let _ = CloseHandle(job);
            }
            return None;
        }
        let proc_handle = HANDLE(child.as_raw_handle());
        // SAFETY: `child` is a live process handle owned by `ChildGuard` for the same scope.
        if unsafe { AssignProcessToJobObject(job, proc_handle) }.is_err() {
            // SAFETY: Releases job handle if assignment fails.
            unsafe {
                let _ = CloseHandle(job);
            }
            return None;
        }
        Some(Self(job.0 as isize))
    }
}

#[cfg(windows)]
impl Drop for WinJobObject {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an exclusively owned valid job object handle.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(windows::Win32::Foundation::HANDLE(
                self.0 as *mut std::ffi::c_void,
            ));
        }
    }
}

async fn read_json_line<T: serde::de::DeserializeOwned>(r: &mut BufReader<TcpStream>) -> Result<T> {
    read_buffered_line(r, &mut Vec::new()).await
}

// A concurrent host update may cancel the read after consume(). Retain that prefix.
async fn read_buffered_line<T: serde::de::DeserializeOwned>(
    r: &mut BufReader<TcpStream>,
    data: &mut Vec<u8>,
) -> Result<T> {
    loop {
        let b = r.fill_buf().await?;
        ensure!(!b.is_empty(), "plugin disconnected");
        let end = b.iter().position(|v| *v == b'\n');
        let n = end.map_or(b.len(), |i| i + 1);
        ensure!(data.len() + n <= 65_536, "oversize plugin command");
        data.extend_from_slice(&b[..n]);
        r.consume(n);
        if end.is_some() {
            let parsed = serde_json::from_slice(data)?;
            data.clear();
            return Ok(parsed);
        }
    }
}

async fn write_json_line<T: serde::Serialize>(s: &mut BufReader<TcpStream>, msg: T) -> Result<()> {
    let mut line = serde_json::to_vec(&msg)?;
    line.push(b'\n');
    timeout(Duration::from_secs(3), s.get_mut().write_all(&line)).await??;
    Ok(())
}

async fn auth_plugin(s: &mut BufReader<TcpStream>, token: &str) -> Result<()> {
    let init: wire::HelloInit = read_json_line(s).await?;
    ensure!(
        init.op == "hello_init"
            && init.role == wire::PLUGIN_ROLE
            && init.api_version == wire::API_VERSION
            && wire::is_valid_nonce(&init.client_nonce),
        "plugin protocol mismatch"
    );
    let server_nonce = hex::encode(rand::random::<[u8; 32]>());
    let server_proof = wire::compute_server_proof(token, &init.client_nonce, &server_nonce);
    write_json_line(
        s,
        wire::HelloChallenge {
            server_nonce: server_nonce.clone(),
            server_proof,
            host_version: env!("CARGO_PKG_VERSION").into(),
        },
    )
    .await?;
    let auth: wire::HelloAuth = read_json_line(s).await?;
    ensure!(
        auth.op == "hello_auth"
            && auth.role == wire::PLUGIN_ROLE
            && wire::proofs_equal(
                &auth.client_proof,
                &wire::compute_client_proof(token, &init.client_nonce, &server_nonce),
            ),
        "plugin authentication failed"
    );
    write_json_line(
        s,
        wire::AuthAck {
            ok: true,
            api_version: wire::API_VERSION.into(),
            message: None,
        },
    )
    .await
}

fn map_plugin_command(cmd: Msg, sid: u64, scid: u32) -> Option<MirrorInputEvent> {
    match cmd {
        Msg::ScreenBusy {
            session_id,
            screen_id,
            client_active,
        } if (session_id, screen_id) == (sid, scid) => {
            Some(MirrorInputEvent::ScreenBusy(client_active))
        }
        Msg::OfficialInput {
            session_id,
            screen_id,
            frame,
        } if (session_id, screen_id) == (sid, scid) && frame.len() <= 16_384 => {
            Some(MirrorInputEvent::OfficialInput(sid, scid, frame))
        }
        Msg::FirstFrame {
            session_id,
            screen_id,
            width,
            height,
        } if (session_id, screen_id) == (sid, scid) => {
            Some(MirrorInputEvent::FirstFrame(width, height))
        }
        Msg::MouseInput {
            session_id,
            screen_id,
            action,
            state,
            x,
            y,
            scroll,
        } if (session_id, screen_id) == (sid, scid) => Some(MirrorInputEvent::Mouse {
            action,
            state,
            x,
            y,
            scroll,
        }),
        Msg::KeyInput {
            session_id,
            screen_id,
            code,
            meta,
            down,
        } if (session_id, screen_id) == (sid, scid) => Some(MirrorInputEvent::Key {
            android_keycode: code,
            meta,
            down,
        }),
        Msg::TextInput {
            session_id,
            screen_id,
            text,
        } if (session_id, screen_id) == (sid, scid) && text.len() <= 16_384 => {
            Some(MirrorInputEvent::Text(text))
        }
        Msg::CloseScreen {
            session_id,
            screen_id,
        } if (session_id, screen_id) == (sid, scid) => Some(MirrorInputEvent::WindowClosed),
        Msg::VolumeSet { basis_points } => Some(MirrorInputEvent::Volume(basis_points.min(10_000))),
        _ => None,
    }
}

#[derive(Debug)]
pub struct ScreenBusy(pub bool);
impl std::fmt::Display for ScreenBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0 {
            "另一个投屏窗口正在使用妙享桌面，请关闭后重试。"
        } else {
            "投屏通道被占用或无权访问，请退出其他小米互联程序后重试。"
        })
    }
}
impl std::error::Error for ScreenBusy {}

pub async fn run_plugin(
    cfg: WfdSinkConfig,
    launch: PluginLaunchConfig,
    input_tx: mpsc::Sender<MirrorInputEvent>,
    mut host_events_rx: mpsc::Receiver<HostEvent>,
    mut cancel: watch::Receiver<bool>,
) -> Result<()> {
    if *cancel.borrow() {
        return Ok(());
    }
    ensure!(
        launch.entry_path.is_file(),
        "妙享桌面插件不存在：{}",
        launch.entry_path.display()
    );
    ensure!(
        launch.runtime_dir.is_dir(),
        "官方运行依赖目录不存在：{}",
        launch.runtime_dir.display()
    );

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let token = hex::encode(rand::random::<[u8; 32]>());
    let mut cmd = Command::new(&launch.entry_path);
    if let Some(parent) = launch.entry_path.parent() {
        cmd.current_dir(parent);
    }
    cmd.stdin(Stdio::null())
        .arg("--ipc-port")
        .arg(listener.local_addr()?.port().to_string())
        .arg("--runtime-dir")
        .arg(&launch.runtime_dir)
        .arg("--log-dir")
        .arg(&launch.log_dir)
        .env(
            "MI_MIRROR_MOUSE",
            mi_core::AppConfig::load()
                .mirror_mouse
                .map(|v| v.to_string())
                .join(","),
        )
        .env("MI_MIRROR_IPC_TOKEN", &token);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = ChildGuard::new(cmd.spawn().context("launch mi-mirror plugin")?);

    let connect = async {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let mut s = BufReader::new(stream);
        auth_plugin(&mut s, &token).await?;
        Ok::<_, anyhow::Error>(s)
    };
    let mut s = tokio::select! {
        _ = cancel.changed() => {
            child.shutdown_gracefully(Duration::from_millis(500)).await;
            return Ok(());
        }
        result = timeout(Duration::from_secs(12), connect) => {
            result.context("plugin handshake timeout")??
        }
    };
    drop(listener);

    write_json_line(
        &mut s,
        HostEvent::ScreenUpdate {
            session_id: launch.session_id,
            screen_id: launch.screen_id,
            device_name: launch.device_name,
            width: launch.width,
            height: launch.height,
            real_width: launch.width,
            real_height: launch.height,
            landscape: launch.width > launch.height,
            app_name: String::new(),
            package: String::new(),
            volume: launch.volume,
            supports_volume: launch.supports_volume,
        },
    )
    .await?;
    write_json_line(
        &mut s,
        HostEvent::MediaEndpoint {
            session_id: launch.session_id,
            screen_id: launch.screen_id,
            host: cfg.peer_ip.to_string(),
            port: cfg.peer_port,
            codec: "h264".into(),
        },
    )
    .await?;

    let mut pending_input = Vec::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.changed() => {
                let _ = timeout(
                    Duration::from_millis(250),
                    write_json_line(
                        &mut s,
                        HostEvent::Disconnected {
                            reason: "host stopped mirror".into(),
                        },
                    ),
                )
                .await;
                child.shutdown_gracefully(Duration::from_millis(800)).await;
                return Ok(());
            }
            Some(ev) = host_events_rx.recv() => {
                if let Err(err) = write_json_line(&mut s, ev).await {
                    tracing::warn!("[mirror-adapter] failed to forward host event: {err:#}");
                    child.shutdown_gracefully(Duration::from_millis(500)).await;
                    bail!("plugin host event write failed: {err}");
                }
            }
            msg = read_buffered_line::<Msg>(&mut s, &mut pending_input) => {
                let cmd = match msg {
                    Ok(m) => m,
                    Err(e) => {
                        child.shutdown_gracefully(Duration::from_millis(500)).await;
                        bail!("plugin IPC: {e}");
                    }
                };
                if let Some(event) = map_plugin_command(cmd, launch.session_id, launch.screen_id) {
                    if let MirrorInputEvent::ScreenBusy(active) = event {
                        // Exit through the generation-aware completion channel.
                        child.shutdown_gracefully(Duration::from_millis(500)).await;
                        return Err(ScreenBusy(active).into());
                    }
                    // The caller signals completion with a generation ID. A shared
                    // untagged close from a previous plugin must not stop its replacement.
                    if matches!(event, MirrorInputEvent::WindowClosed) {
                        child.shutdown_gracefully(Duration::from_millis(800)).await;
                        return Ok(());
                    }
                    tokio::select! {
                        _ = cancel.changed() => {
                            child.shutdown_gracefully(Duration::from_millis(800)).await;
                            return Ok(());
                        }
                        res = input_tx.send(event) => res.context("mirror input channel closed")?,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_busy_matches_only_current_screen() {
        let msg: Msg = serde_json::from_str(
            r#"{"type":"screen_busy","session_id":41,"screen_id":0,"client_active":false}"#,
        )
        .unwrap();
        assert!(map_plugin_command(msg.clone(), 40, 0).is_none());
        assert!(map_plugin_command(msg.clone(), 41, 1).is_none());
        assert!(matches!(
            map_plugin_command(msg, 41, 0),
            Some(MirrorInputEvent::ScreenBusy(false))
        ));
    }

    #[test]
    fn rejects_stale_plugin_input_and_maps_official_frame() {
        let cmd = Msg::TextInput {
            session_id: 9,
            screen_id: 2,
            text: "ok".into(),
        };
        assert!(map_plugin_command(cmd.clone(), 8, 2).is_none());
        assert!(map_plugin_command(cmd.clone(), 9, 3).is_none());
        assert!(matches!(
            map_plugin_command(cmd, 9, 2),
            Some(MirrorInputEvent::Text(_))
        ));

        let off = Msg::OfficialInput {
            session_id: 41,
            screen_id: 0,
            frame: vec![9, 0, 0, 0, 0],
        };
        assert!(map_plugin_command(off.clone(), 42, 0).is_none());
        assert!(matches!(
            map_plugin_command(off, 41, 0),
            Some(MirrorInputEvent::OfficialInput(41, 0, _))
        ));
    }

    #[tokio::test]
    async fn mirror_partial_input_survives_resize_interruption() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        let mut pending = Vec::new();
        client.write_all(b"[17,").await.unwrap();
        reader.fill_buf().await.unwrap();
        tokio::select! {
            biased;
            _=read_buffered_line::<Vec<u32>>(&mut reader,&mut pending)=>panic!("incomplete line"),
            _=std::future::ready(())=>{}
        }
        assert_eq!(pending, b"[17,");
        client.write_all(b"23]\n[42]\n").await.unwrap();
        for expected in [vec![17, 23], vec![42]] {
            assert_eq!(
                read_buffered_line::<Vec<u32>>(&mut reader, &mut pending)
                    .await
                    .unwrap(),
                expected
            );
            assert!(pending.is_empty());
        }
    }

    #[tokio::test]
    async fn loopback_mutual_hmac_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "loopback-test";
        let peer = tokio::spawn(async move {
            let mut r = BufReader::new(TcpStream::connect(addr).await.unwrap());
            let cn = "11".repeat(32);
            write_json_line(
                &mut r,
                wire::HelloInit {
                    op: "hello_init".into(),
                    role: "mirror".into(),
                    api_version: wire::API_VERSION.into(),
                    client_nonce: cn.clone(),
                },
            )
            .await
            .unwrap();
            let hello: wire::HelloChallenge = read_json_line(&mut r).await.unwrap();
            assert_eq!(
                hello.server_proof,
                wire::compute_server_proof(token, &cn, &hello.server_nonce)
            );
            write_json_line(
                &mut r,
                wire::HelloAuth {
                    op: "hello_auth".into(),
                    role: "mirror".into(),
                    client_proof: wire::compute_client_proof(token, &cn, &hello.server_nonce),
                    device_filter: None,
                },
            )
            .await
            .unwrap();
            assert!(read_json_line::<wire::AuthAck>(&mut r).await.unwrap().ok);
        });
        let mut s = BufReader::new(listener.accept().await.unwrap().0);
        auth_plugin(&mut s, token).await.unwrap();
        peer.await.unwrap();
    }
}
