//! Pure-Rust Windows Classic Bluetooth RFCOMM server (`AF_BTH` / `BTHPROTO_RFCOMM`).
//!
//! Advertises Xiaomi Lyra's standard RFCOMM SDP UUID (`0000fcc0-36a2-11ea-8467-484d7e99a198`)
//! via standard Win32 Winsock2 APIs (`ws2_32.dll`, zero proprietary drivers, zero UAC) so
//! paired Xiaomi phones can initiate off-LAN control sessions to Windows PCs over Classic BT
//! and negotiate Wi-Fi Direct upgrades.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
};

use anyhow::{Context, Result, bail};
use tokio::sync::mpsc;

use super::frame::{Assembler, pack};
use super::{BleChannel, BleChannelInner, BleInboundConnection, PlatformChannel};

const AF_BTH: i32 = 32;
const SOCK_STREAM: i32 = 1;
const BTHPROTO_RFCOMM: i32 = 3;
const BT_PORT_ANY: u32 = 0xFFFF_FFFF;
const INVALID_SOCKET: usize = usize::MAX;
const SOCKET_ERROR: i32 = -1;
const NS_BTH: u32 = 16;
const RNRSERVICE_REGISTER: u32 = 0;
const RNRSERVICE_DELETE: u32 = 2;
const SD_BOTH: i32 = 2;
const SOL_SOCKET: i32 = 0xFFFF;
const SO_SNDTIMEO: i32 = 0x1005;

/// Default RFCOMM frame chunk size (fits comfortably within L2CAP/RFCOMM MTU).
const RFCOMM_MAX_PACKET: usize = 990;
/// Send timeout on accepted RFCOMM sockets so half-dead peers never stall the actor (R-E3).
const RFCOMM_SEND_TIMEOUT_MS: u32 = 10_000;
/// Maximum concurrent accepted Classic BT RFCOMM peers (matches GATT peripheral cap, R-E2).
const MAX_ACTIVE_RFCOMM_PEERS: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// Xiaomi Lyra Classic BT RFCOMM service UUID: `0000fcc0-36a2-11ea-8467-484d7e99a198`.
const LYRA_RFCOMM_SERVICE_UUID: Guid = Guid {
    data1: 0x0000_FCC0,
    data2: 0x36A2,
    data3: 0x11EA,
    data4: [0x84, 0x67, 0x48, 0x4D, 0x7E, 0x99, 0xA1, 0x98],
};

/// Exact packed `SOCKADDR_BTH` layout from Windows SDK `ws2bth.h` (`#include <pshpack1.h>`, 30 bytes).
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct SockAddrBth {
    address_family: u16,
    bt_addr: u64,
    service_class_id: Guid,
    port: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SocketAddress {
    lp_sockaddr: *mut u8,
    i_sockaddr_length: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CsAddrInfo {
    local_addr: SocketAddress,
    remote_addr: SocketAddress,
    i_socket_type: i32,
    i_protocol: i32,
}

#[repr(C)]
struct WsaQuerySetW {
    dw_size: u32,
    lpsz_service_instance_name: *mut u16,
    lp_service_class_id: *mut Guid,
    lp_version: *mut core::ffi::c_void,
    lpsz_comment: *mut u16,
    dw_name_space: u32,
    lp_ns_provider_id: *mut Guid,
    lpsz_context: *mut u16,
    dw_number_of_protocols: u32,
    lp_afp_protocols: *mut core::ffi::c_void,
    lpsz_query_string: *mut u16,
    dw_number_of_cs_addrs: u32,
    lp_csa_buffer: *mut CsAddrInfo,
    dw_output_flags: u32,
    lp_blob: *mut core::ffi::c_void,
}

#[repr(C)]
struct WsaData {
    w_version: u16,
    w_high_version: u16,
    i_max_sockets: u16,
    i_max_udp_dg: u16,
    lp_vendor_info: *mut u8,
    sz_description: [u8; 257],
    sz_system_status: [u8; 129],
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(w_version_requested: u16, lp_wsa_data: *mut WsaData) -> i32;
    fn WSACleanup() -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(af: i32, sock_type: i32, protocol: i32) -> usize;
    fn bind(s: usize, name: *const u8, namelen: i32) -> i32;
    fn getsockname(s: usize, name: *mut u8, namelen: *mut i32) -> i32;
    fn listen(s: usize, backlog: i32) -> i32;
    fn accept(s: usize, addr: *mut u8, addrlen: *mut i32) -> usize;
    fn recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32;
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    fn shutdown(s: usize, how: i32) -> i32;
    fn closesocket(s: usize) -> i32;
    fn WSASetServiceW(
        lp_qs_reg_info: *const WsaQuerySetW,
        ess_operation: u32,
        dw_control_flags: u32,
    ) -> i32;
}

fn wide_z(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn format_bt_mac(addr: u64) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        (addr >> 40) & 0xFF,
        (addr >> 32) & 0xFF,
        (addr >> 24) & 0xFF,
        (addr >> 16) & 0xFF,
        (addr >> 8) & 0xFF,
        addr & 0xFF
    )
}

fn register_or_delete_sdp(
    local_addr: &mut SockAddrBth,
    register: bool,
) -> std::result::Result<(), i32> {
    let mut service_name = wide_z("MiLyraRfcomm");
    let mut comment = wide_z("Mi HyperConnect Lite RFCOMM");
    let mut uuid = LYRA_RFCOMM_SERVICE_UUID;
    let mut cs_addr = CsAddrInfo {
        local_addr: SocketAddress {
            lp_sockaddr: (local_addr as *mut SockAddrBth).cast::<u8>(),
            i_sockaddr_length: core::mem::size_of::<SockAddrBth>() as i32,
        },
        remote_addr: SocketAddress {
            lp_sockaddr: core::ptr::null_mut(),
            i_sockaddr_length: 0,
        },
        i_socket_type: SOCK_STREAM,
        i_protocol: BTHPROTO_RFCOMM,
    };
    let qs = WsaQuerySetW {
        dw_size: core::mem::size_of::<WsaQuerySetW>() as u32,
        lpsz_service_instance_name: service_name.as_mut_ptr(),
        lp_service_class_id: &mut uuid,
        lp_version: core::ptr::null_mut(),
        lpsz_comment: comment.as_mut_ptr(),
        dw_name_space: NS_BTH,
        lp_ns_provider_id: core::ptr::null_mut(),
        lpsz_context: core::ptr::null_mut(),
        dw_number_of_protocols: 0,
        lp_afp_protocols: core::ptr::null_mut(),
        lpsz_query_string: core::ptr::null_mut(),
        dw_number_of_cs_addrs: 1,
        lp_csa_buffer: &mut cs_addr,
        dw_output_flags: 0,
        lp_blob: core::ptr::null_mut(),
    };
    let op = if register {
        RNRSERVICE_REGISTER
    } else {
        RNRSERVICE_DELETE
    };
    // SAFETY: `qs` and all referenced buffers (`service_name`, `comment`, `uuid`, `cs_addr`,
    // `local_addr`) stay alive for the synchronous `WSASetServiceW` call.
    let rc = unsafe { WSASetServiceW(&qs, op, 0) };
    if rc == 0 {
        Ok(())
    } else {
        // SAFETY: `WSAGetLastError` has no preconditions.
        Err(unsafe { WSAGetLastError() })
    }
}

fn extract_next_lyra_packet(stream_buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        let pos = stream_buf.windows(2).position(|w| w == [0x55, 0xAA])?;
        if pos > 0 {
            stream_buf.drain(..pos);
        }
        if stream_buf.len() < 8 {
            return None;
        }
        let pkt_len = (usize::from(stream_buf[2]) << 4) | usize::from(stream_buf[3] >> 4);
        if pkt_len < 8 {
            stream_buf.drain(..2);
            continue;
        }
        if stream_buf.len() < pkt_len {
            return None;
        }
        return Some(stream_buf.drain(..pkt_len).collect());
    }
}

struct WsaGuard;

impl WsaGuard {
    fn startup() -> Result<Arc<Self>> {
        // SAFETY: `WsaData` is a plain Win32 C POD struct of integers and byte arrays.
        let mut wsa: WsaData = unsafe { core::mem::zeroed() };
        // SAFETY: `wsa` is valid writable memory for `WSAStartup`.
        let wsa_rc = unsafe { WSAStartup(0x0202, &mut wsa) };
        if wsa_rc != 0 {
            bail!("WSAStartup failed (rc={wsa_rc})");
        }
        Ok(Arc::new(Self))
    }
}

impl Drop for WsaGuard {
    fn drop(&mut self) {
        // SAFETY: Paired with successful `WSAStartup` in `WsaGuard::startup`; runs only after
        // the server, accept thread, and all accepted client channels have closed their sockets.
        unsafe {
            let _ = WSACleanup();
        }
    }
}

/// Active Classic Bluetooth RFCOMM client connection wrapped behind `BleChannel`.
pub(super) struct WinRfcommChannel {
    sock: Arc<AtomicUsize>,
    write_lock: Arc<Mutex<()>>,
    tx_index: Arc<AtomicU16>,
    closed: Arc<AtomicBool>,
    _wsa: Arc<WsaGuard>,
}

impl WinRfcommChannel {
    fn close_sync(&self) {
        self.closed.store(true, Ordering::Release);
        let s = self.sock.swap(INVALID_SOCKET, Ordering::AcqRel);
        if s != INVALID_SOCKET {
            // SAFETY: `s` was exclusively swapped out of `self.sock` so it is closed once.
            unsafe {
                let _ = shutdown(s, SD_BOTH);
                let _ = closesocket(s);
            }
        }
    }

    pub(super) async fn send(&self, payload: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            bail!("RFCOMM channel closed");
        }
        let idx = self.tx_index.fetch_add(1, Ordering::Relaxed);
        let packets = pack(payload, idx, RFCOMM_MAX_PACKET)?;
        let sock = self.sock.clone();
        let write_lock = self.write_lock.clone();
        let closed = self.closed.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let s = sock.load(Ordering::Acquire);
            if s == INVALID_SOCKET || closed.load(Ordering::Acquire) {
                bail!("RFCOMM socket closed");
            }
            for pkt in packets {
                let mut sent = 0usize;
                while sent < pkt.len() {
                    // SAFETY: `s` is a live connected RFCOMM socket while `write_lock` is held,
                    // and `&pkt[sent..]` is a valid readable slice.
                    let n =
                        unsafe { send(s, pkt.as_ptr().add(sent), (pkt.len() - sent) as i32, 0) };
                    if n <= 0 {
                        // SAFETY: `WSAGetLastError` has no preconditions.
                        let err = unsafe { WSAGetLastError() };
                        bail!("RFCOMM send failed (wsa={err})");
                    }
                    sent += n as usize;
                }
            }
            Ok(())
        })
        .await
        .context("RFCOMM send worker panicked")?
    }

    pub(super) async fn close(&self) {
        self.close_sync();
    }
}

impl Drop for WinRfcommChannel {
    fn drop(&mut self) {
        // Always close the underlying RFCOMM socket on drop/task-abort so neither the
        // Winsock handle nor the `rfcomm-rx` reader thread can leak (R-02, R-E2).
        self.close_sync();
    }
}

type ActiveRfcommList = Arc<Mutex<Vec<(Arc<AtomicUsize>, Arc<AtomicBool>)>>>;

/// Background Classic Bluetooth RFCOMM server listening on `0000fcc0-36a2-11ea-8467-484d7e99a198`.
pub(super) struct WinRfcommServer {
    listen_sock: Arc<AtomicUsize>,
    local_addr: SockAddrBth,
    stopped: Arc<AtomicBool>,
    sdp_registered: bool,
    active_sockets: ActiveRfcommList,
    _wsa: Arc<WsaGuard>,
}

impl WinRfcommServer {
    pub(super) fn start(inbound_tx: mpsc::Sender<BleInboundConnection>) -> Result<Self> {
        let wsa = WsaGuard::startup()?;

        // SAFETY: Standard Winsock2 RFCOMM socket creation after `WSAStartup`.
        let sock = unsafe { socket(AF_BTH, SOCK_STREAM, BTHPROTO_RFCOMM) };
        if sock == INVALID_SOCKET {
            // SAFETY: `WSAGetLastError` has no preconditions.
            let err = unsafe { WSAGetLastError() };
            bail!("RFCOMM socket(AF_BTH) failed (wsa={err})");
        }

        let bind_addr = SockAddrBth {
            address_family: AF_BTH as u16,
            bt_addr: 0,
            service_class_id: Guid::default(),
            port: BT_PORT_ANY,
        };
        let addr_len = core::mem::size_of::<SockAddrBth>() as i32;
        // SAFETY: `bind_addr` is a packed `SOCKADDR_BTH` of exact `addr_len` bytes.
        if unsafe {
            bind(
                sock,
                (&bind_addr as *const SockAddrBth).cast::<u8>(),
                addr_len,
            )
        } == SOCKET_ERROR
        {
            // SAFETY: Cleaning up owned socket on error path (`wsa` drops automatically).
            let err = unsafe {
                let e = WSAGetLastError();
                let _ = closesocket(sock);
                e
            };
            bail!("RFCOMM bind(BT_PORT_ANY) failed (wsa={err})");
        }

        let mut local_addr = SockAddrBth::default();
        let mut name_len = addr_len;
        // SAFETY: `local_addr` has exact `SOCKADDR_BTH` capacity; `name_len` is writable.
        if unsafe {
            getsockname(
                sock,
                (&mut local_addr as *mut SockAddrBth).cast::<u8>(),
                &mut name_len,
            )
        } == SOCKET_ERROR
        {
            // SAFETY: Cleaning up owned socket on error path (`wsa` drops automatically).
            let err = unsafe {
                let e = WSAGetLastError();
                let _ = closesocket(sock);
                e
            };
            bail!("RFCOMM getsockname failed (wsa={err})");
        }

        // SAFETY: `sock` is bound above.
        if unsafe { listen(sock, 4) } == SOCKET_ERROR {
            // SAFETY: Cleaning up owned socket on error path (`wsa` drops automatically).
            let err = unsafe {
                let e = WSAGetLastError();
                let _ = closesocket(sock);
                e
            };
            bail!("RFCOMM listen failed (wsa={err})");
        }

        if let Err(err) = register_or_delete_sdp(&mut local_addr, true) {
            // SAFETY: Cleaning up owned socket on error path (`wsa` drops automatically).
            unsafe {
                let _ = closesocket(sock);
            }
            bail!("RFCOMM SDP WSASetServiceW(REGISTER) failed (wsa={err})");
        }

        let rfcomm_port = { local_addr.port };
        tracing::info!(
            "[bt-rfcomm] Classic BT RFCOMM server listening on channel={rfcomm_port} uuid=0000fcc0-36a2-11ea-8467-484d7e99a198"
        );

        let listen_sock = Arc::new(AtomicUsize::new(sock));
        let stopped = Arc::new(AtomicBool::new(false));
        let active_sockets: ActiveRfcommList = Arc::new(Mutex::new(Vec::new()));
        let accept_sock = listen_sock.clone();
        let accept_stopped = stopped.clone();
        let accept_wsa = wsa.clone();
        let accept_active = active_sockets.clone();

        let _accept_thread = std::thread::Builder::new()
            .name("lyra-bt-rfcomm".into())
            .spawn(move || {
                let _wsa_keepalive = accept_wsa.clone();
                while !accept_stopped.load(Ordering::Acquire) {
                    let s = accept_sock.load(Ordering::Acquire);
                    if s == INVALID_SOCKET {
                        break;
                    }
                    let mut peer = SockAddrBth::default();
                    let mut peer_len = core::mem::size_of::<SockAddrBth>() as i32;
                    // SAFETY: `s` is a live listening socket; `peer` is writable `SOCKADDR_BTH`.
                    let client = unsafe {
                        accept(s, (&mut peer as *mut SockAddrBth).cast::<u8>(), &mut peer_len)
                    };
                    if client == INVALID_SOCKET {
                        if accept_stopped.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        continue;
                    }
                    if accept_stopped.load(Ordering::Acquire) {
                        // SAFETY: Server is shutting down; close freshly accepted socket immediately.
                        unsafe {
                            let _ = closesocket(client);
                        }
                        break;
                    }
                    // Enforce bounded send timeout so stalled peers cannot block the actor (R-E3).
                    let send_timeout_ms: u32 = RFCOMM_SEND_TIMEOUT_MS;
                    // SAFETY: `client` is a valid socket and `send_timeout_ms` is a 4-byte DWORD.
                    let opt_rc = unsafe {
                        setsockopt(
                            client,
                            SOL_SOCKET,
                            SO_SNDTIMEO,
                            (&send_timeout_ms as *const u32).cast::<u8>(),
                            core::mem::size_of::<u32>() as i32,
                        )
                    };
                    if opt_rc == SOCKET_ERROR {
                        // SAFETY: `WSAGetLastError` has no preconditions.
                        let err = unsafe { WSAGetLastError() };
                        tracing::debug!("[bt-rfcomm] setsockopt(SO_SNDTIMEO) failed (wsa={err})");
                    }
                    let bt_addr = { peer.bt_addr };
                    let addr_str = format_bt_mac(bt_addr);
                    let client_sock = Arc::new(AtomicUsize::new(client));
                    let closed = Arc::new(AtomicBool::new(false));
                    {
                        let mut active = accept_active.lock().unwrap_or_else(|e| e.into_inner());
                        if accept_stopped.load(Ordering::Acquire) {
                            closed.store(true, Ordering::Release);
                            let cs = client_sock.swap(INVALID_SOCKET, Ordering::AcqRel);
                            if cs != INVALID_SOCKET {
                                // SAFETY: Server stopped before registration; close immediately.
                                unsafe {
                                    let _ = closesocket(cs);
                                }
                            }
                            break;
                        }
                        active.retain(|(entry, _)| entry.load(Ordering::Acquire) != INVALID_SOCKET);
                        if active.len() >= MAX_ACTIVE_RFCOMM_PEERS {
                            tracing::warn!(
                                "[bt-rfcomm] active peer cap ({MAX_ACTIVE_RFCOMM_PEERS}) reached; rejecting {addr_str}"
                            );
                            closed.store(true, Ordering::Release);
                            let cs = client_sock.swap(INVALID_SOCKET, Ordering::AcqRel);
                            if cs != INVALID_SOCKET {
                                // SAFETY: Exclusively owned rejected socket; close immediately.
                                unsafe {
                                    let _ = closesocket(cs);
                                }
                            }
                            continue;
                        }
                        active.push((client_sock.clone(), closed.clone()));
                    }
                    tracing::info!("[bt-rfcomm] accepted Classic BT RFCOMM client {addr_str}");

                    let (rx_tx, rx) = mpsc::channel::<Vec<u8>>(64);
                    let rfcomm_ch = WinRfcommChannel {
                        sock: client_sock.clone(),
                        write_lock: Arc::new(Mutex::new(())),
                        tx_index: Arc::new(AtomicU16::new(0)),
                        closed: closed.clone(),
                        _wsa: accept_wsa.clone(),
                    };

                    let channel = BleChannel {
                        inner: Arc::new(BleChannelInner {
                            platform: PlatformChannel::Rfcomm(rfcomm_ch),
                            rx: tokio::sync::Mutex::new(rx),
                            max_packet: RFCOMM_MAX_PACKET,
                            closed: closed.clone(),
                        }),
                    };
                    // Use non-blocking `try_send` so `WinRfcommServer::drop` calling
                    // `accept_thread.join()` on the daemon main loop can NEVER deadlock
                    // when `inbound_tx` is full (R-E1).
                    match inbound_tx.try_send(BleInboundConnection {
                        address: format!("rfcomm:{addr_str}"),
                        name: format!("BT {addr_str}"),
                        channel,
                    }) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::warn!(
                                "[bt-rfcomm] inbound queue full; dropping RFCOMM connection from {addr_str}"
                            );
                            closed.store(true, Ordering::Release);
                            let cs = client_sock.swap(INVALID_SOCKET, Ordering::AcqRel);
                            if cs != INVALID_SOCKET {
                                // SAFETY: Exclusively swapped out; close immediately.
                                unsafe {
                                    let _ = shutdown(cs, SD_BOTH);
                                    let _ = closesocket(cs);
                                }
                            }
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            closed.store(true, Ordering::Release);
                            let cs = client_sock.swap(INVALID_SOCKET, Ordering::AcqRel);
                            if cs != INVALID_SOCKET {
                                // SAFETY: Exclusively swapped out; close immediately.
                                unsafe {
                                    let _ = shutdown(cs, SD_BOTH);
                                    let _ = closesocket(cs);
                                }
                            }
                            break;
                        }
                    }

                    let reader_sock = client_sock.clone();
                    let reader_closed = closed.clone();
                    let reader_addr = addr_str.clone();
                    let reader_wsa = accept_wsa.clone();
                    if std::thread::Builder::new()
                        .name(format!("rfcomm-rx-{addr_str}"))
                        .spawn(move || {
                            let _wsa_rx = reader_wsa;
                            let mut asm = Assembler::default();
                            let mut stream_buf: Vec<u8> = Vec::with_capacity(4096);
                            let mut buf = [0u8; 4096];
                            while !reader_closed.load(Ordering::Acquire) {
                                let cs = reader_sock.load(Ordering::Acquire);
                                if cs == INVALID_SOCKET {
                                    break;
                                }
                                // SAFETY: `cs` is a live client socket and `buf` is writable.
                                let n = unsafe {
                                    recv(cs, buf.as_mut_ptr(), buf.len() as i32, 0)
                                };
                                if n <= 0 {
                                    break;
                                }
                                stream_buf.extend_from_slice(&buf[..n as usize]);
                                if stream_buf.len() > 512 * 1024 {
                                    tracing::warn!(
                                        "[bt-rfcomm] stream buffer overflow from {reader_addr}; closing"
                                    );
                                    break;
                                }
                                while let Some(pkt) = extract_next_lyra_packet(&mut stream_buf) {
                                    match asm.feed(&pkt) {
                                        Ok(Some(msg)) => {
                                            if rx_tx.blocking_send(msg).is_err() {
                                                reader_closed.store(true, Ordering::Release);
                                                break;
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            tracing::debug!(
                                                "[bt-rfcomm] frame decode error from {reader_addr}: {err:#}"
                                            );
                                        }
                                    }
                                }
                            }
                            reader_closed.store(true, Ordering::Release);
                            let cs = reader_sock.swap(INVALID_SOCKET, Ordering::AcqRel);
                            if cs != INVALID_SOCKET {
                                // SAFETY: Exclusively swapped out of `reader_sock`; close once.
                                unsafe {
                                    let _ = shutdown(cs, SD_BOTH);
                                    let _ = closesocket(cs);
                                }
                            }
                        })
                        .is_err()
                    {
                        closed.store(true, Ordering::Release);
                        let cs = client_sock.swap(INVALID_SOCKET, Ordering::AcqRel);
                        if cs != INVALID_SOCKET {
                            // SAFETY: Exclusively swapped out on spawn failure; close once.
                            unsafe {
                                let _ = shutdown(cs, SD_BOTH);
                                let _ = closesocket(cs);
                            }
                        }
                    }
                }
            })
            .context("spawn Classic BT RFCOMM accept thread")?;

        Ok(Self {
            listen_sock,
            local_addr,
            stopped,
            sdp_registered: true,
            active_sockets,
            _wsa: wsa,
        })
    }
}

impl Drop for WinRfcommServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if self.sdp_registered {
            let _ = register_or_delete_sdp(&mut self.local_addr, false);
            self.sdp_registered = false;
        }
        let s = self.listen_sock.swap(INVALID_SOCKET, Ordering::AcqRel);
        if s != INVALID_SOCKET {
            // SAFETY: Exclusively swapped out; closing unblocks `accept` in the background thread.
            unsafe {
                let _ = shutdown(s, SD_BOTH);
                let _ = closesocket(s);
            }
        }
        // Close accepted client sockets so logout/rebuild does not leave zombie RFCOMM readers (E-20).
        if let Ok(mut active) = self.active_sockets.lock() {
            for (entry, closed_flag) in active.drain(..) {
                closed_flag.store(true, Ordering::Release);
                let cs = entry.swap(INVALID_SOCKET, Ordering::AcqRel);
                if cs != INVALID_SOCKET {
                    // SAFETY: Exclusively swapped out; closing unblocks any blocked `recv`/`send`.
                    unsafe {
                        let _ = shutdown(cs, SD_BOTH);
                        let _ = closesocket(cs);
                    }
                }
            }
        }
        // Do not block the daemon event loop on `accept_thread.join()`: the detached
        // thread owns its own `Arc<WsaGuard>` and exits as soon as `closesocket` wakes
        // `accept`, preventing any driver-specific stall from freezing the daemon (R-E1).
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_bth_layout_matches_windows_sdk_30_bytes() {
        assert_eq!(core::mem::size_of::<SockAddrBth>(), 30);
        assert_eq!(format_bt_mac(0x9C_C7_D3_86_DE_4B), "9C:C7:D3:86:DE:4B");
    }

    #[test]
    fn rfcomm_stream_framer_handles_split_and_coalesced_packets() {
        let p1 = pack(b"hello-rfcomm-1", 1, 200).unwrap().remove(0);
        let p2 = pack(b"hello-rfcomm-2", 2, 200).unwrap().remove(0);
        let mut combined = Vec::new();
        combined.extend_from_slice(&[0x00, 0xFF]); // leading noise
        combined.extend_from_slice(&p1);
        combined.extend_from_slice(&p2);

        let mut buf = Vec::new();
        // Feed first 5 bytes (partial header)
        buf.extend_from_slice(&combined[..5]);
        assert!(extract_next_lyra_packet(&mut buf).is_none());
        // Feed the rest
        buf.extend_from_slice(&combined[5..]);
        let got1 = extract_next_lyra_packet(&mut buf).expect("first packet");
        let got2 = extract_next_lyra_packet(&mut buf).expect("second packet");
        assert!(extract_next_lyra_packet(&mut buf).is_none());
        assert_eq!(got1, p1);
        assert_eq!(got2, p2);
    }
}
