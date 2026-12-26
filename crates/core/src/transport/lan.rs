//! LAN (and Wi-Fi Direct) KCP link.
use super::link::{BoxFuture, Link, LinkCapabilities, LinkId, LinkKind, MEDIUM_LAN};
use crate::Result;
use crate::transport::kcp::Kcp;
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::mpsc};

const MAX_LAN_PENDING_MESSAGES: usize = 512;
const MAX_LAN_PENDING_BYTES: usize = 4 * 1024 * 1024;
const MAX_LAN_MESSAGE_BYTES: usize = u16::MAX as usize;
const MAX_LAN_KCP_WAIT_SND: usize = 4096;
const MAX_INBOUND_LAN_PEERS: usize = 16;
const INBOUND_PEER_QUEUE_CAP: usize = 256;

/// Returns `true` for private RFC 1918 / loopback / transparent-proxy IPv4 peers
/// (excluding `192.168.49.0/24` temporary Wi-Fi Direct subnets).
fn is_allowed_inbound_lan_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, ..] = ip.octets();
    if a == 192 && b == 168 && c == 49 {
        return false;
    }
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    ip.is_private() || ip.is_loopback()
}

fn route_local_ipv4_for_peer(peer_ip: std::net::Ipv4Addr) -> std::net::Ipv4Addr {
    if peer_ip.is_loopback() {
        return std::net::Ipv4Addr::LOCALHOST;
    }
    // Prefer a physical LAN interface in the peer's subnet so transparent proxies /
    // TUN adapters (Clash/Mihomo/sing-box/WireGuard) do not hijack `local_ip` (M-04).
    if let Ok(Some(local_ip)) = crate::discovery::find_local_ip_in_subnet(peer_ip, None) {
        return local_ip;
    }
    std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|probe| {
            probe.connect((peer_ip, 9))?;
            probe.local_addr()
        })
        .ok()
        .and_then(|addr| match addr {
            SocketAddr::V4(v4)
                if !v4.ip().is_unspecified()
                    && !super::net_bypass::is_fake_ip_proxy(*v4.ip())
                    && !super::net_bypass::is_tunnel_or_virtual_adapter_ip(*v4.ip()) =>
            {
                Some(*v4.ip())
            }
            _ => None,
        })
        .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)
}

/// Newly accepted inbound LAN UDP/KCP peer link demuxed from a shared [`LanListener`].
pub struct IncomingLanLink {
    pub local_ip: std::net::Ipv4Addr,
    pub peer: SocketAddr,
    pub link: LanLink,
}

/// Shared UDP/KCP listener demuxing inbound LAN PC-to-PC peers onto per-peer [`LanLink`]s.
/// Stops listening immediately when dropped.
pub struct LanListener {
    local_port: u16,
    bound_ips: Vec<std::net::Ipv4Addr>,
    incoming_rx: mpsc::Receiver<IncomingLanLink>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl LanListener {
    /// Bind an inbound UDP listener on `(bind_ip, port)`. Passing `port == 0`
    /// lets the OS assign an available ephemeral port (retrieved via [`Self::local_port`]).
    ///
    /// When `bind_ip` is `0.0.0.0` (`Ipv4Addr::UNSPECIFIED`), binds one UDP socket per
    /// active physical LAN IPv4 interface on a shared port and applies `IP_UNICAST_IF`
    /// to each socket so outbound KCP replies bypass transparent proxy / TUN adapters
    /// while preserving the advertised listen port (`M-04`). Falls back to `0.0.0.0`
    /// only when no physical LAN interface is currently up.
    pub async fn bind(bind_ip: std::net::Ipv4Addr, port: u16) -> Result<Self> {
        if !bind_ip.is_unspecified() {
            return Self::bind_on_ips(&[bind_ip], port).await;
        }
        let mut phys_ips: Vec<std::net::Ipv4Addr> = crate::discovery::interfaces()
            .unwrap_or_default()
            .into_iter()
            .map(|iface| iface.address)
            .collect();
        phys_ips.sort();
        phys_ips.dedup();
        if !phys_ips.is_empty() {
            match Self::bind_on_ips(&phys_ips, port).await {
                Ok(listener) => return Ok(listener),
                Err(err) => {
                    tracing::warn!(
                        target: "session",
                        "[lan-listener] per-interface physical bind failed ({phys_ips:?}), falling back to 0.0.0.0: {err:#}"
                    );
                }
            }
        }
        Self::bind_on_ips(&[], port).await
    }

    async fn bind_on_ips(ips: &[std::net::Ipv4Addr], port: u16) -> Result<Self> {
        let mut bound_sockets: Vec<(Arc<UdpSocket>, std::net::Ipv4Addr)> = Vec::new();
        let mut bound_ips: Vec<std::net::Ipv4Addr> = Vec::new();
        let local_port: u16;

        if ips.is_empty() {
            let socket = Arc::new(UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?);
            disable_udp_connreset(&socket);
            local_port = socket.local_addr()?.port();
            bound_sockets.push((socket, std::net::Ipv4Addr::UNSPECIFIED));
        } else {
            let attempts = if port == 0 && ips.len() > 1 { 4 } else { 1 };
            let mut chosen_port = port;
            let mut last_err: Option<io::Error> = None;

            for attempt in 0..attempts {
                bound_sockets.clear();
                bound_ips.clear();
                let first_ip = ips[0];
                let first_sock =
                    match super::net_bypass::bind_udp_to_local_port(first_ip, port).await {
                        Ok(s) => s,
                        Err(err) => {
                            last_err = Some(err);
                            continue;
                        }
                    };
                disable_udp_connreset(&first_sock);
                let assigned_port = first_sock.local_addr()?.port();
                chosen_port = assigned_port;
                bound_sockets.push((Arc::new(first_sock), first_ip));
                bound_ips.push(first_ip);

                let mut retry_new_port = false;
                for &ip in &ips[1..] {
                    match super::net_bypass::bind_udp_to_local_port(ip, assigned_port).await {
                        Ok(sock) => {
                            disable_udp_connreset(&sock);
                            bound_sockets.push((Arc::new(sock), ip));
                            bound_ips.push(ip);
                        }
                        Err(err) => {
                            if attempt + 1 < attempts {
                                retry_new_port = true;
                                break;
                            }
                            tracing::warn!(
                                target: "session",
                                "[lan-listener] could not bind secondary interface {ip}:{assigned_port}: {err}"
                            );
                        }
                    }
                }
                if !retry_new_port {
                    last_err = None;
                    break;
                }
            }

            if bound_sockets.is_empty() {
                return Err(last_err
                    .map(anyhow::Error::from)
                    .unwrap_or_else(|| anyhow::anyhow!("failed to bind any LAN listener socket")));
            }
            bound_ips.sort();
            bound_ips.dedup();
            local_port = chosen_port;
        }

        let (incoming_tx, incoming_rx) = mpsc::channel::<IncomingLanLink>(16);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let peers: Arc<Mutex<std::collections::HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let mut tasks = Vec::with_capacity(bound_sockets.len());

        for (socket, sock_ip) in bound_sockets {
            let incoming_tx = incoming_tx.clone();
            let mut stop_rx = stop_rx.clone();
            let peers = peers.clone();
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let recv_res = tokio::select! {
                        biased;
                        _ = crate::session::wait_cancelled(&mut stop_rx) => break,
                        res = socket.recv_from(&mut buf) => res,
                    };
                    let (n, peer) = match recv_res {
                        Ok(v) => v,
                        Err(err) if is_transient_udp_error(&err) => {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                        Err(err) => {
                            tracing::warn!(
                                target: "session",
                                "[lan-listener] fatal recv_from error on {sock_ip}: {err}"
                            );
                            break;
                        }
                    };
                    let peer_ip = match peer.ip() {
                        std::net::IpAddr::V4(v4) => v4,
                        std::net::IpAddr::V6(_) => continue,
                    };
                    if !is_allowed_inbound_lan_ipv4(peer_ip) {
                        continue;
                    }
                    let packet = buf[..n].to_vec();
                    let existing_tx = {
                        let mut guard = peers.lock().unwrap_or_else(|e| e.into_inner());
                        guard.retain(|_, tx| !tx.is_closed());
                        guard.get(&peer).cloned()
                    };
                    if let Some(tx) = existing_tx {
                        let _ = tx.try_send(packet);
                        continue;
                    }
                    let peer_rx = {
                        let mut guard = peers.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(tx) = guard.get(&peer).cloned() {
                            drop(guard);
                            let _ = tx.try_send(packet);
                            continue;
                        }
                        if guard.len() >= MAX_INBOUND_LAN_PEERS {
                            continue;
                        }
                        let (peer_tx, peer_rx) = mpsc::channel(INBOUND_PEER_QUEUE_CAP);
                        let _ = peer_tx.try_send(packet);
                        guard.insert(peer, peer_tx);
                        peer_rx
                    };
                    let local_ip = if !sock_ip.is_unspecified() {
                        sock_ip
                    } else {
                        route_local_ipv4_for_peer(peer_ip)
                    };
                    match LanLink::new(PhysicalIo {
                        socket: socket.clone(),
                        peer,
                        incoming: Some(peer_rx),
                    }) {
                        Ok(link) => {
                            if incoming_tx
                                .try_send(IncomingLanLink {
                                    local_ip,
                                    peer,
                                    link,
                                })
                                .is_err()
                            {
                                peers
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&peer);
                            }
                        }
                        Err(err) => {
                            peers
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&peer);
                            tracing::warn!(
                                target: "session",
                                "[lan-listener] failed to create LanLink for {peer}: {err:#}"
                            );
                        }
                    }
                }
            }));
        }
        Ok(Self {
            local_port,
            bound_ips,
            incoming_rx,
            stop_tx,
            tasks,
        })
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Physical IPv4 addresses this listener is bound to (empty when using the
    /// `0.0.0.0` fallback while no physical LAN interface was available).
    pub fn bound_ips(&self) -> &[std::net::Ipv4Addr] {
        &self.bound_ips
    }

    /// Returns `true` when this listener is bound to the exact set of usable LAN
    /// IPv4 addresses in `ips` (used to decide whether `NetworkChanged` requires
    /// rebinding the listener onto new physical NICs).
    pub fn matches_ips(&self, ips: &[std::net::Ipv4Addr]) -> bool {
        let mut expected: Vec<std::net::Ipv4Addr> = ips
            .iter()
            .copied()
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
            .collect();
        expected.sort();
        expected.dedup();
        self.bound_ips == expected
    }

    pub async fn accept(&mut self) -> Option<IncomingLanLink> {
        self.incoming_rx.recv().await
    }
}

impl Drop for LanListener {
    fn drop(&mut self) {
        let _ = self.stop_tx.send_replace(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Default)]
struct PendingQueue {
    items: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl PendingQueue {
    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.bytes
    }

    fn push(&mut self, message: Vec<u8>) -> Result<()> {
        anyhow::ensure!(
            message.len() <= MAX_LAN_MESSAGE_BYTES,
            "physical link payload exceeds limit ({} bytes > {MAX_LAN_MESSAGE_BYTES})",
            message.len()
        );
        anyhow::ensure!(
            self.items.len() < MAX_LAN_PENDING_MESSAGES,
            "physical link outbound queue full ({} messages)",
            self.items.len()
        );
        let new_bytes = self
            .bytes
            .checked_add(message.len())
            .ok_or_else(|| anyhow::anyhow!("physical link outbound byte counter overflow"))?;
        anyhow::ensure!(
            new_bytes <= MAX_LAN_PENDING_BYTES,
            "physical link outbound queue full ({new_bytes} bytes > {MAX_LAN_PENDING_BYTES})"
        );
        self.bytes = new_bytes;
        self.items.push_back(message);
        Ok(())
    }

    fn pop_front(&mut self) -> Option<Vec<u8>> {
        let item = self.items.pop_front()?;
        self.bytes = self.bytes.saturating_sub(item.len());
        Some(item)
    }
}

fn drain_pending_into_kcp(
    pending: &mut PendingQueue,
    kcp: &mut Kcp,
    wait_snd_limit: usize,
) -> (usize, bool) {
    let mut drained = 0usize;
    while !pending.is_empty() {
        if kcp.wait_snd() >= wait_snd_limit {
            return (drained, true);
        }
        if let Some(message) = pending.pop_front() {
            match kcp.send(&message) {
                Ok(()) => drained += 1,
                Err(err) => {
                    tracing::warn!(target: "session", "[lan] KCP send error: {err:#}");
                }
            }
        }
    }
    (drained, false)
}

pub(crate) fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::Interrupted
    ) || matches!(err.raw_os_error(), Some(10049..=10051 | 10065))
}

/// Disables Windows `SIO_UDP_CONNRESET` (`0x9800_000C`) so ICMP Port Unreachable
/// replies do not poison subsequent UDP `recv`/`recv_from` calls with `WSAECONNRESET`.
#[cfg(target_os = "windows")]
pub(crate) fn disable_udp_connreset(socket: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *mut std::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut std::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *mut std::ffi::c_void,
        ) -> i32;
    }

    let raw = socket.as_raw_socket() as usize;
    let mut enable: i32 = 0;
    let mut bytes_returned: u32 = 0;
    // SAFETY: `raw` is a live UDP socket borrowed from `socket`; `enable` and
    // `bytes_returned` are valid stack locals matching their passed byte sizes;
    // overlapped and completion routine pointers are null for synchronous execution.
    let rc = unsafe {
        WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&mut enable as *mut i32).cast(),
            std::mem::size_of::<i32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        tracing::debug!(
            target: "session",
            "[lan] WSAIoctl(SIO_UDP_CONNRESET) failed (continuing with recv error filter): {err}"
        );
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn disable_udp_connreset(_socket: &UdpSocket) {}

/// Socket handles for one UDP/KCP peer. `incoming` is set on the listen side,
/// where a shared listener socket already owns the receive path.
pub struct PhysicalIo {
    pub socket: Arc<UdpSocket>,
    pub peer: SocketAddr,
    pub incoming: Option<mpsc::Receiver<Vec<u8>>>,
}

struct RxState {
    incoming: Option<mpsc::Receiver<Vec<u8>>>,
    buffer: Vec<u8>,
    close_rx: tokio::sync::watch::Receiver<bool>,
}

async fn recv_udp_packet(
    incoming: &mut Option<mpsc::Receiver<Vec<u8>>>,
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<Option<usize>> {
    match incoming {
        Some(incoming) => {
            let packet = incoming
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "listener stopped"))?;
            if packet.len() > buffer.len() {
                tracing::debug!(
                    target: "session",
                    "[lan] dropping oversized UDP datagram ({} bytes)",
                    packet.len()
                );
                return Ok(None);
            }
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(Some(packet.len()))
        }
        None => socket.recv(buffer).await.map(Some),
    }
}

pub struct LanLink {
    id: LinkId,
    kind: LinkKind,
    medium: u64,
    closed: AtomicBool,
    close_tx: tokio::sync::watch::Sender<bool>,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    last_received: Mutex<Instant>,
    pending: Mutex<PendingQueue>,
    kcp: Mutex<Kcp>,
    rx_state: tokio::sync::Mutex<RxState>,
    started: Instant,
    /// Relative ms (from `started`) when KCP next wants an update while packets are in flight.
    next_kcp_due_ms: AtomicU64,
    has_wait_snd: AtomicBool,
    dropped_datagrams: AtomicU64,
    saturated_flushes: AtomicU64,
    transient_send_errors: AtomicU64,
    transient_recv_errors: AtomicU64,
    local_port: Option<u16>,
}

impl LanLink {
    pub fn new(io: PhysicalIo) -> Result<Self> {
        Self::with_medium(io, LinkKind::Lan, MEDIUM_LAN)
    }

    /// Explicit medium tag for upgraded links (e.g. LAN 0x80/0x100, P2P 0x20).
    pub fn with_medium(io: PhysicalIo, kind: LinkKind, medium: u64) -> Result<Self> {
        disable_udp_connreset(&io.socket);
        let started = Instant::now();
        let local_port = io.socket.local_addr().ok().map(|a| a.port());
        let (close_tx, close_rx) = tokio::sync::watch::channel(false);
        Ok(Self {
            id: LinkId::new(kind, io.peer.to_string()),
            kind,
            medium,
            closed: AtomicBool::new(false),
            close_tx,
            socket: io.socket,
            peer: io.peer,
            last_received: Mutex::new(started),
            pending: Mutex::new(PendingQueue::default()),
            kcp: Mutex::new(Kcp::new()?),
            rx_state: tokio::sync::Mutex::new(RxState {
                incoming: io.incoming,
                buffer: vec![0; 65535],
                close_rx,
            }),
            started,
            next_kcp_due_ms: AtomicU64::new(0),
            has_wait_snd: AtomicBool::new(false),
            dropped_datagrams: AtomicU64::new(0),
            saturated_flushes: AtomicU64::new(0),
            transient_send_errors: AtomicU64::new(0),
            transient_recv_errors: AtomicU64::new(0),
            local_port,
        })
    }

    fn sync_kcp_hints(&self, kcp: &Kcp) {
        let waiting = kcp.wait_snd() > 0;
        self.has_wait_snd.store(waiting, Ordering::Release);
        if waiting {
            let now_ms = self.started.elapsed().as_millis() as u32;
            let next = kcp.check(now_ms);
            let delta = next.wrapping_sub(now_ms);
            let clamped = if delta > 60_000 {
                10u64
            } else {
                delta.clamp(10, 200) as u64
            };
            let due = (self.started.elapsed().as_millis() as u64).saturating_add(clamped);
            self.next_kcp_due_ms.store(due, Ordering::Release);
        }
    }
}

impl Link for LanLink {
    fn id(&self) -> LinkId {
        self.id.clone()
    }
    fn kind(&self) -> LinkKind {
        self.kind
    }
    fn capabilities(&self) -> LinkCapabilities {
        LinkCapabilities {
            mediums: self.medium,
            max_payload: MAX_LAN_MESSAGE_BYTES,
            rtt: None,
        }
    }
    fn medium(&self) -> u64 {
        self.medium
    }
    fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
    fn last_received(&self) -> Option<Instant> {
        Some(*self.last_received.lock().unwrap_or_else(|e| e.into_inner()))
    }
    fn next_flush_delay(&self) -> Duration {
        if self.closed.load(Ordering::Acquire) {
            return Duration::from_secs(1);
        }
        if !self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            return Duration::from_millis(10);
        }
        if !self.has_wait_snd.load(Ordering::Acquire) {
            return Duration::from_millis(500);
        }
        let now_ms = self.started.elapsed().as_millis() as u64;
        let due_ms = self.next_kcp_due_ms.load(Ordering::Acquire);
        Duration::from_millis(due_ms.saturating_sub(now_ms).clamp(10, 200))
    }
    fn local_port(&self) -> Option<u16> {
        self.local_port
    }
    fn queue(&self, message: &[u8]) -> Result<()> {
        anyhow::ensure!(
            !self.closed.load(Ordering::Acquire),
            "physical link has been retired"
        );
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.push(message.to_vec())
    }
    fn flush(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Ok(());
            }
            // Acquire KCP lock briefly without holding any lock across socket I/O `.await`.
            // Lock order is always `kcp -> pending` so unsent frames stay FIFO and bounded
            // when the KCP send window is saturated.
            let output = {
                let mut kcp = self.kcp.lock().unwrap_or_else(|e| e.into_inner());
                let (_, saturated) = {
                    let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                    let result =
                        drain_pending_into_kcp(&mut pending, &mut kcp, MAX_LAN_KCP_WAIT_SND);
                    if result.1 {
                        let count = self.saturated_flushes.fetch_add(1, Ordering::Relaxed) + 1;
                        if count == 1 || count.is_multiple_of(100) {
                            tracing::warn!(
                                target: "session",
                                "[lan] KCP send window saturated (wait_snd={}, count={count}); deferring {} queued frame(s)",
                                kcp.wait_snd(),
                                pending.len()
                            );
                        }
                    }
                    result
                };
                if !saturated {
                    self.saturated_flushes.store(0, Ordering::Relaxed);
                }
                let elapsed = self.started.elapsed().as_millis() as u32;
                kcp.update(elapsed);
                let out = kcp.output();
                self.sync_kcp_hints(&kcp);
                out
            };
            for packet in output {
                match self.socket.send_to(&packet, self.peer).await {
                    Ok(_) => {
                        self.transient_send_errors.store(0, Ordering::Relaxed);
                    }
                    Err(err) if is_transient_udp_error(&err) => {
                        let count = self.transient_send_errors.fetch_add(1, Ordering::Relaxed) + 1;
                        if count == 1 || count.is_multiple_of(100) {
                            tracing::warn!(
                                target: "session",
                                "[lan] transient UDP send_to error to {} (count={count}): {err}",
                                self.peer
                            );
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(())
        })
    }
    fn recv(&mut self) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(async move {
            let mut rx_state = self.rx_state.lock().await;
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "physical link closed",
                    )
                    .into());
                }
                {
                    let mut kcp = self.kcp.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(message) = kcp.receive()? {
                        *self.last_received.lock().unwrap_or_else(|e| e.into_inner()) =
                            Instant::now();
                        self.sync_kcp_hints(&kcp);
                        return Ok(message);
                    }
                }
                let RxState {
                    incoming,
                    buffer,
                    close_rx,
                } = &mut *rx_state;
                let count = tokio::select! {
                    biased;
                    _ = crate::session::wait_cancelled(close_rx) => {
                        return Err(
                            io::Error::new(io::ErrorKind::UnexpectedEof, "physical link closed")
                                .into(),
                        );
                    }
                    res = recv_udp_packet(incoming, &self.socket, buffer) => match res {
                        Ok(Some(n)) => {
                            self.transient_recv_errors.store(0, Ordering::Relaxed);
                            n
                        }
                        Ok(None) => continue,
                        Err(err) if is_transient_udp_error(&err) => {
                            let count =
                                self.transient_recv_errors.fetch_add(1, Ordering::Relaxed) + 1;
                            if count == 1 || count.is_multiple_of(100) {
                                tracing::debug!(
                                    target: "session",
                                    "[lan] ignored transient UDP recv error from {} (count={count}): {err}",
                                    self.peer
                                );
                            }
                            // Yield briefly so sustained 10049/10050 cannot spin-starve the actor.
                            tokio::time::sleep(Duration::from_millis(if count <= 5 {
                                2
                            } else {
                                15
                            }))
                            .await;
                            continue;
                        }
                        Err(err) => return Err(err.into()),
                    },
                };
                let accepted = {
                    let mut kcp = self.kcp.lock().unwrap_or_else(|e| e.into_inner());
                    match kcp.input(&rx_state.buffer[..count]) {
                        Ok(()) => {
                            // Refresh liveness on any valid KCP datagram (including fragments)
                            // so slow large frames never trigger false idle timeouts.
                            *self.last_received.lock().unwrap_or_else(|e| e.into_inner()) =
                                Instant::now();
                            true
                        }
                        Err(err) => {
                            let dropped =
                                self.dropped_datagrams.fetch_add(1, Ordering::Relaxed) + 1;
                            if dropped == 1 || dropped.is_multiple_of(100) {
                                tracing::debug!(
                                    target: "session",
                                    "[lan] dropped malformed UDP datagram (count={dropped}): {err:#}"
                                );
                            }
                            false
                        }
                    }
                };
                if accepted {
                    // Schedule a prompt ACK flush in case this datagram was a partial fragment.
                    let due = (self.started.elapsed().as_millis() as u64).saturating_add(25);
                    self.next_kcp_due_ms.store(due, Ordering::Release);
                    self.has_wait_snd.store(true, Ordering::Release);
                }
            }
        })
    }
    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.closed.store(true, Ordering::Release);
            let _ = self.close_tx.send_replace(true);
            Ok(())
        })
    }
}

impl Drop for LanLink {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.close_tx.send_replace(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_queue_enforces_byte_and_message_size_bounds() {
        let mut q = PendingQueue::default();
        assert!(q.push(vec![0u8; MAX_LAN_MESSAGE_BYTES + 1]).is_err());
        assert_eq!(q.len(), 0);
        assert_eq!(q.bytes(), 0);

        // 64 * 65535 = 4_194_240 <= 4_194_304 (4 MiB), leaving exactly 64 bytes.
        for _ in 0..64 {
            q.push(vec![1u8; MAX_LAN_MESSAGE_BYTES]).unwrap();
        }
        assert_eq!(q.len(), 64);
        assert_eq!(q.bytes(), 64 * MAX_LAN_MESSAGE_BYTES);
        assert!(q.push(vec![2u8; 65]).is_err());
        assert_eq!(q.len(), 64);
        assert_eq!(q.bytes(), 64 * MAX_LAN_MESSAGE_BYTES);

        q.push(vec![3u8; 64]).unwrap();
        assert_eq!(q.bytes(), MAX_LAN_PENDING_BYTES);
        assert!(q.push(vec![4u8; 1]).is_err());

        let popped = q.pop_front().unwrap();
        assert_eq!(popped.len(), MAX_LAN_MESSAGE_BYTES);
        assert_eq!(q.bytes(), MAX_LAN_PENDING_BYTES - MAX_LAN_MESSAGE_BYTES);
        q.push(vec![5u8; MAX_LAN_MESSAGE_BYTES]).unwrap();
        assert_eq!(q.bytes(), MAX_LAN_PENDING_BYTES);
    }

    #[test]
    fn drain_pending_retains_fifo_on_wait_snd_saturation() {
        let mut q = PendingQueue::default();
        q.push(b"first".to_vec()).unwrap();
        q.push(b"second".to_vec()).unwrap();
        q.push(b"third".to_vec()).unwrap();
        q.push(b"fourth".to_vec()).unwrap();

        let mut kcp = Kcp::new().unwrap();
        let (drained, saturated) = drain_pending_into_kcp(&mut q, &mut kcp, 2);
        assert_eq!(drained, 2);
        assert!(saturated);
        assert_eq!(kcp.wait_snd(), 2);
        assert_eq!(q.len(), 2);
        assert_eq!(q.pop_front().as_deref(), Some(b"third".as_slice()));
        assert_eq!(q.pop_front().as_deref(), Some(b"fourth".as_slice()));
        assert_eq!(q.bytes(), 0);
    }

    #[tokio::test]
    async fn lan_link_close_wakes_blocked_recv() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = socket.local_addr().unwrap();
        let (_tx, rx) = mpsc::channel(4);
        let mut link = LanLink::new(PhysicalIo {
            socket,
            peer,
            incoming: Some(rx),
        })
        .unwrap();
        let close_tx = link.close_tx.clone();
        let recv_task = tokio::spawn(async move { link.recv().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = close_tx.send_replace(true);
        let result = tokio::time::timeout(Duration::from_millis(200), recv_task)
            .await
            .expect("close must wake blocked recv")
            .expect("recv task must not panic");
        assert!(result.is_err());
    }

    #[test]
    fn transient_udp_error_covers_enetunreach_and_winsock_codes() {
        assert!(is_transient_udp_error(&io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "ENETUNREACH",
        )));
        assert!(is_transient_udp_error(&io::Error::new(
            io::ErrorKind::HostUnreachable,
            "EHOSTUNREACH",
        )));
        for code in [10049, 10050, 10051, 10065] {
            assert!(is_transient_udp_error(&io::Error::from_raw_os_error(code)));
        }
        assert!(!is_transient_udp_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied",
        )));
    }

    #[tokio::test]
    async fn lan_listener_binds_ephemeral_port_and_accepts_loopback_peer() {
        assert!(is_allowed_inbound_lan_ipv4(std::net::Ipv4Addr::new(
            192, 168, 1, 10
        )));
        assert!(is_allowed_inbound_lan_ipv4(std::net::Ipv4Addr::LOCALHOST));
        assert!(!is_allowed_inbound_lan_ipv4(std::net::Ipv4Addr::new(
            192, 168, 49, 2
        )));
        assert!(!is_allowed_inbound_lan_ipv4(std::net::Ipv4Addr::new(
            8, 8, 8, 8
        )));

        let mut listener = LanListener::bind(std::net::Ipv4Addr::LOCALHOST, 0)
            .await
            .unwrap();
        let port = listener.local_port();
        assert!(port > 0);
        assert_eq!(listener.bound_ips(), &[std::net::Ipv4Addr::LOCALHOST]);
        assert!(!listener.matches_ips(&[std::net::Ipv4Addr::new(192, 168, 1, 10)]));

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender_addr = sender.local_addr().unwrap();
        sender
            .send_to(b"hello-kcp", ("127.0.0.1", port))
            .await
            .unwrap();

        let incoming = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("listener must accept loopback peer")
            .expect("listener channel open");
        assert_eq!(incoming.peer, sender_addr);
        assert_eq!(incoming.local_ip, std::net::Ipv4Addr::LOCALHOST);
    }

    #[tokio::test]
    async fn lan_listener_wildcard_fallback_reports_empty_bound_ips() {
        let listener = LanListener::bind_on_ips(&[], 0).await.unwrap();
        assert!(listener.local_port() > 0);
        assert!(listener.bound_ips().is_empty());
        assert!(listener.matches_ips(&[]));
        assert!(!listener.matches_ips(&[std::net::Ipv4Addr::new(192, 168, 1, 10)]));
    }
}
