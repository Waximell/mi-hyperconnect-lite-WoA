//! Physical-NIC socket binding helpers so LAN UDP/KCP and MiExpress TCP traffic
//! bypasses transparent proxy / TUN adapters (e.g. Clash, Mihomo, sing-box, WireGuard).
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};
use tokio::net::{TcpSocket, UdpSocket};

#[cfg(target_os = "windows")]
mod imp {
    use std::{net::Ipv4Addr, os::windows::io::AsRawSocket};

    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const MAX_TABLE_BYTES: usize = 4 * 1024 * 1024;
    const TABLE_GROWTH_SLACK_BYTES: usize = 4096;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }

    /// Fetch a 4-byte aligned `MIB_IPADDRTABLE` buffer with growth slack and bounded
    /// retry on `ERROR_INSUFFICIENT_BUFFER` (122), matching `discovery.rs` (`R2-L01`).
    fn fetch_ip_addr_table_with(
        mut get_table: impl FnMut(*mut u8, &mut u32) -> u32,
    ) -> Option<Vec<u32>> {
        let mut size: u32 = 0;
        let rc = get_table(core::ptr::null_mut(), &mut size);
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
        if !(4..=MAX_TABLE_BYTES).contains(&(size as usize)) {
            return None;
        }
        for _ in 0..2 {
            let alloc_bytes = (size as usize)
                .saturating_add(TABLE_GROWTH_SLACK_BYTES)
                .min(MAX_TABLE_BYTES);
            let words = alloc_bytes.div_ceil(4);
            let mut buf = vec![0u32; words];
            let mut buf_size = alloc_bytes as u32;
            let rc = get_table(buf.as_mut_ptr().cast::<u8>(), &mut buf_size);
            if rc == ERROR_INSUFFICIENT_BUFFER {
                size = buf_size;
                if !(4..=MAX_TABLE_BYTES).contains(&(size as usize)) {
                    return None;
                }
                continue;
            }
            if rc == 0 && (buf_size as usize) >= 4 {
                return Some(buf);
            }
            return None;
        }
        None
    }

    fn lookup_if_index_in_table(buf: &[u32], local_ip: Ipv4Addr) -> Option<u32> {
        let target_nbo = u32::from_ne_bytes(local_ip.octets());
        let count = (*buf.first()?) as usize;
        let row_size = core::mem::size_of::<MibIpAddrRow>();
        let max_rows = (buf.len().saturating_mul(4).saturating_sub(4)) / row_size;
        let safe_count = count.min(max_rows);
        // SAFETY: `buf` is 4-byte aligned and starts with a `u32` count followed by
        // at least `safe_count` `MibIpAddrRow` entries within `buf`'s allocated bounds.
        let rows = unsafe {
            core::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MibIpAddrRow>(), safe_count)
        };
        for row in rows {
            if row.dw_addr == target_nbo && row.dw_index != 0 {
                return Some(row.dw_index);
            }
        }
        None
    }

    /// Look up the Windows interface index (`IfIndex`) owning `local_ip`.
    pub fn interface_index_for_ipv4(local_ip: Ipv4Addr) -> Option<u32> {
        if local_ip.is_unspecified() || local_ip.is_loopback() {
            return None;
        }
        let buf = fetch_ip_addr_table_with(|ptr, size| {
            // SAFETY: When `ptr` is null, `GetIpAddrTable` only writes the required byte count to
            // `size`; when non-null, `ptr` points to a 4-byte aligned writable buffer of `*size` bytes.
            unsafe { GetIpAddrTable(ptr, size, 0) }
        })?;
        lookup_if_index_in_table(&buf, local_ip)
    }

    #[cfg(test)]
    pub(super) fn test_ip_addr_table_retry() {
        let target = Ipv4Addr::new(192, 168, 5, 42);
        let row = MibIpAddrRow {
            dw_addr: u32::from_ne_bytes(target.octets()),
            dw_index: 17,
            dw_mask: u32::from_ne_bytes([255, 255, 255, 0]),
            dw_bcast_addr: 1,
            dw_reasm_size: 65535,
            unused1: 0,
            w_type: 1,
        };
        let row_bytes = core::mem::size_of::<MibIpAddrRow>();
        let mut calls = 0u32;
        let buf = fetch_ip_addr_table_with(|ptr, size| {
            calls += 1;
            if ptr.is_null() {
                *size = (4 + row_bytes) as u32;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            if calls == 2 {
                // Simulate table growing beyond initial slack between probe and fill.
                *size = (4 + row_bytes + TABLE_GROWTH_SLACK_BYTES + 64) as u32;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            assert!((*size as usize) >= 4 + row_bytes);
            // SAFETY: `ptr` points to a valid 4-byte aligned buffer of at least `4 + row_bytes`.
            unsafe {
                ptr.cast::<u32>().write(1);
                core::ptr::copy_nonoverlapping(
                    (&row as *const MibIpAddrRow).cast::<u8>(),
                    ptr.add(4),
                    row_bytes,
                );
            }
            *size = (4 + row_bytes) as u32;
            0
        })
        .expect("second attempt after ERROR_INSUFFICIENT_BUFFER must succeed");
        assert_eq!(calls, 3);
        assert_eq!(lookup_if_index_in_table(&buf, target), Some(17));
        assert_eq!(
            lookup_if_index_in_table(&buf, Ipv4Addr::new(10, 0, 0, 1)),
            None
        );
    }

    /// Force outbound packets from `socket` onto the physical interface owning `local_ip`
    /// using `IP_UNICAST_IF` (network byte order), bypassing TUN/VPN default routes.
    pub fn apply_unicast_if<S: AsRawSocket>(socket: &S, local_ip: Ipv4Addr) {
        if local_ip.is_unspecified() || local_ip.is_loopback() {
            return;
        }
        let Some(if_index) = interface_index_for_ipv4(local_ip) else {
            tracing::warn!(
                "IP_UNICAST_IF skipped: could not resolve Windows interface index for {local_ip}; traffic may follow default/proxy route"
            );
            return;
        };
        let nbo = if_index.to_be_bytes();
        let raw = socket.as_raw_socket() as usize;
        // SAFETY: `raw` is a live Winsock handle owned by `socket`, and `nbo` is a valid 4-byte buffer.
        let rc = unsafe {
            setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                nbo.as_ptr(),
                nbo.len() as i32,
            )
        };
        if rc == 0 {
            tracing::debug!(
                "LAN socket pinned to physical if_index={if_index} ({local_ip}) via IP_UNICAST_IF"
            );
        } else {
            let err = std::io::Error::last_os_error();
            tracing::warn!(
                "IP_UNICAST_IF failed on if_index={if_index} ({local_ip}), rc={rc}, err={err}; traffic may follow default/proxy route"
            );
        }
    }

    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;

    pub fn tune_tcp_stream_buffers(stream: &tokio::net::TcpStream, size_bytes: i32) {
        let raw = stream.as_raw_socket() as usize;
        let v = size_bytes.to_ne_bytes();
        // SAFETY: `raw` is a live Winsock handle owned by `stream`, and `v` is a valid 4-byte buffer.
        unsafe {
            let _ = setsockopt(raw, SOL_SOCKET, SO_RCVBUF, v.as_ptr(), v.len() as i32);
            let _ = setsockopt(raw, SOL_SOCKET, SO_SNDBUF, v.as_ptr(), v.len() as i32);
        }
    }

    /// Return `true` when `if_index` belongs to a virtual tunnel / PPP / loopback adapter.
    pub fn is_tunnel_or_virtual_adapter_ip(local_ip: Ipv4Addr) -> bool {
        // Lightweight RFC 2544 / CGNAT proxy fake-IP quick check; adapter-type query handles renamed TUNs.
        let [a, b, ..] = local_ip.octets();
        if a == 198 && (b == 18 || b == 19) {
            return true;
        }
        let Some(if_index) = interface_index_for_ipv4(local_ip) else {
            return false;
        };
        adapter_is_non_lan(if_index)
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIfRow {
        wsz_name: [u16; 256],
        dw_index: u32,
        dw_type: u32,
        dw_mtu: u32,
        dw_speed: u32,
        dw_phys_addr_len: u32,
        b_phys_addr: [u8; 8],
        dw_admin_status: u32,
        dw_oper_status: u32,
        dw_last_change: u32,
        dw_in_octets: u32,
        dw_in_ucast_pkts: u32,
        dw_in_nucast_pkts: u32,
        dw_in_discards: u32,
        dw_in_errors: u32,
        dw_in_unknown_protos: u32,
        dw_out_octets: u32,
        dw_out_ucast_pkts: u32,
        dw_out_nucast_pkts: u32,
        dw_out_discards: u32,
        dw_out_errors: u32,
        dw_out_qlen: u32,
        dw_descr_len: u32,
        b_descr: [u8; 256],
    }

    #[cfg(test)]
    pub(super) fn check_sdk_struct_sizes() {
        assert_eq!(core::mem::size_of::<MibIpAddrRow>(), 24);
        assert_eq!(core::mem::size_of::<MibIfRow>(), 860);
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIfEntry(p_if_row: *mut MibIfRow) -> u32;
    }

    fn adapter_is_non_lan(if_index: u32) -> bool {
        const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
        const IF_TYPE_IEEE80211: u32 = 71;
        const IF_TYPE_PPP: u32 = 23;
        const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
        const IF_TYPE_TUNNEL: u32 = 131;
        const IF_TYPE_PROP_VIRTUAL: u32 = 53;
        const IF_OPER_STATUS_OPERATIONAL: u32 = 5;
        const IF_OPER_STATUS_CONNECTED: u32 = 4;

        // SAFETY: `MibIfRow` is a `#[repr(C)]` POD struct of integers and byte/u16 arrays; all zeros is valid.
        let mut row: MibIfRow = unsafe { core::mem::zeroed() };
        row.dw_index = if_index;
        // SAFETY: `row` is a valid writable `MibIfRow` initialized with `dw_index`.
        let rc = unsafe { GetIfEntry(&mut row) };
        if rc != 0 {
            return false;
        }
        // Reject explicit tunnel / PPP / loopback / proprietary-virtual adapters (catches renamed TUNs!).
        if matches!(
            row.dw_type,
            IF_TYPE_PPP | IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
        ) {
            return true;
        }
        // Also inspect ASCII adapter description (e.g. "Wintun Userspace Tunnel", "Mihomo", "TAP-Windows").
        let desc_len = (row.dw_descr_len as usize).min(row.b_descr.len());
        let desc = String::from_utf8_lossy(&row.b_descr[..desc_len]).to_ascii_lowercase();
        if desc.contains("wintun")
            || desc.contains("tap-windows")
            || desc.contains("wireguard")
            || desc.contains("clash")
            || desc.contains("mihomo")
            || desc.contains("sing-box")
            || desc.contains("singbox")
            || desc.contains("tunnel")
            || desc.contains("hyper-v")
            || desc.contains("vmware")
            || desc.contains("virtualbox")
            || desc.contains("loopback")
            || desc.contains("bluetooth")
            || desc.contains("npcap")
            || desc.contains("vpn")
        {
            return true;
        }
        // Reject down interfaces.
        if !matches!(
            row.dw_oper_status,
            IF_OPER_STATUS_CONNECTED | IF_OPER_STATUS_OPERATIONAL
        ) {
            return true;
        }
        // Keep Ethernet (6) and Wi-Fi (71); filter out unknown exotic virtual types.
        !matches!(row.dw_type, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use std::net::Ipv4Addr;

    pub fn interface_index_for_ipv4(_local_ip: Ipv4Addr) -> Option<u32> {
        None
    }

    pub fn apply_unicast_if<S>(_socket: &S, _local_ip: Ipv4Addr) {}

    pub fn tune_tcp_stream_buffers(_stream: &tokio::net::TcpStream, _size_bytes: i32) {}

    pub fn is_tunnel_or_virtual_adapter_ip(local_ip: Ipv4Addr) -> bool {
        let [a, b, ..] = local_ip.octets();
        a == 198 && (b == 18 || b == 19)
    }
}

pub use imp::{interface_index_for_ipv4, is_tunnel_or_virtual_adapter_ip, tune_tcp_stream_buffers};

/// Bind an IPv4 UDP socket to `(local_ip, port)` and pin outbound routing to that physical NIC
/// (bypassing Clash/Mihomo/sing-box TUN routes on Windows).
pub async fn bind_udp_to_local_port(local_ip: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind((local_ip, port))?;
    std_sock.set_nonblocking(true)?;
    imp::apply_unicast_if(&std_sock, local_ip);
    UdpSocket::from_std(std_sock)
}

/// Bind an IPv4 UDP socket to `local_ip:0` and pin outbound routing to that physical NIC
/// (bypassing Clash/Mihomo/sing-box TUN routes on Windows).
pub async fn bind_udp_to_local(local_ip: Ipv4Addr) -> io::Result<UdpSocket> {
    bind_udp_to_local_port(local_ip, 0).await
}

/// Create an IPv4 TCP socket with large transfer buffers, pinned to `local_ip`'s physical NIC
/// (bypassing Clash/Mihomo/sing-box TUN routes on Windows), bound to `local_ip:0`.
pub fn bind_tcp_to_local(local_ip: Ipv4Addr) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    if !local_ip.is_unspecified() && !local_ip.is_loopback() {
        imp::apply_unicast_if(&socket, local_ip);
    }
    socket.bind(SocketAddr::from((local_ip, 0)))?;
    Ok(socket)
}

/// Check if an IPv4 address belongs to RFC 2544 fake-IP pool (`198.18.0.0/15`), used by
/// local transparent proxies such as Clash/Mihomo/sing-box.
pub fn is_fake_ip_proxy(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_detection_matches_rfc2544_only() {
        assert!(is_fake_ip_proxy(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip_proxy(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip_proxy(Ipv4Addr::new(192, 168, 5, 7)));
        assert!(!is_fake_ip_proxy(Ipv4Addr::new(198, 20, 0, 1)));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_iphlpapi_struct_sizes_match_sdk() {
        // Verify ABI struct layouts match <ipmib.h> / <ifmib.h> on Windows.
        imp::check_sdk_struct_sizes();
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn ip_addr_table_retry_recovers_from_insufficient_buffer() {
        imp::test_ip_addr_table_retry();
    }

    #[tokio::test]
    async fn bind_udp_and_tcp_to_loopback_succeed() {
        let udp = bind_udp_to_local(Ipv4Addr::LOCALHOST).await.unwrap();
        assert_ne!(udp.local_addr().unwrap().port(), 0);
        let tcp = bind_tcp_to_local(Ipv4Addr::LOCALHOST).unwrap();
        assert_ne!(tcp.local_addr().unwrap().port(), 0);
    }
}
