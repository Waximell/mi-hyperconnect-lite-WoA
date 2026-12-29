//! Lyra mDNS discovery on an explicitly chosen local IPv4 interface via `mdns-sd` + `if-addrs`.
use crate::Result;
use anyhow::Context;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use mdns_sd::{IfKind, ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    path::Path,
    time::Duration,
};

const SERVICE: &str = "_lyra-mdns._udp.local.";
const MAX_DISCOVERED_DEVICES: usize = 128;
const MAX_WATCHER_EVENTS_PER_SEC: u32 = 64;
const WATCHER_INSTANCE_TTL: Duration = Duration::from_secs(300);
const WATCHER_UPSERT_DEDUP: Duration = Duration::from_millis(250);
const MAX_APP_DATA_NAME_BYTES: usize = 64;
const MAX_MDNS_INSTANCE_LEN: usize = 48;
/// Bounded flush window for RFC 6762 `Goodbye (TTL=0)` multicast packets on unregister/shutdown.
const MDNS_GOODBYE_WAIT: Duration = Duration::from_millis(250);
/// Default advertised SRV / `AppData` port for peer discovery records.
pub const DEFAULT_ADVERTISE_PORT: u16 = 34886;

/// Process-wide registry of our own active `_lyra-mdns._udp.local.` service fullnames
/// (lowercased) so both `MdnsWatcher` and one-shot `discover()` / `discover_all()` calls
/// reject self-advertisements even across dual-NIC / multi-homed hosts (`D-01`).
static ACTIVE_SELF_FULLNAMES: std::sync::LazyLock<std::sync::Mutex<BTreeSet<String>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(BTreeSet::new()));

fn is_active_self_instance(lower_fullname: &str) -> bool {
    crate::common::lock_or_recover(&ACTIVE_SELF_FULLNAMES, "discovery.active_self_fullnames")
        .contains(lower_fullname)
}

/// Local `_lyra-mdns._udp.local.` service advertisement payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsAdvertisement {
    /// DNS-safe instance label stem (sanitized to lowercase ASCII `[a-z0-9-]`).
    pub instance_id: String,
    /// User-visible PC name encoded into the `AppData` TXT record.
    pub device_name: String,
    /// Lyra device type (PC = `1`).
    pub device_type: u32,
    /// Advertised SRV / `AppData` port (must be nonzero so peers accept the TXT record).
    pub port: u16,
}

fn sanitize_mdns_instance_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_MDNS_INSTANCE_LEN));
    let mut prev_dash = false;
    for ch in raw.chars() {
        if out.len() >= MAX_MDNS_INSTANCE_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "mi-hyperconnect".to_owned()
    } else {
        out
    }
}

fn sanitize_app_data_name(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= MAX_APP_DATA_NAME_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_APP_DATA_NAME_BYTES;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

fn encode_app_data(name: &str, port: u16, device_type: u32) -> String {
    let safe_name = sanitize_app_data_name(name);
    let name_bytes = safe_name.as_bytes();
    let mut raw = Vec::with_capacity(7 + 2 + name_bytes.len() + 5);
    raw.extend_from_slice(&[
        0x00,
        0x00,
        device_type.min(u8::MAX as u32) as u8,
        0,
        0,
        0,
        0,
    ]);
    raw.push(2);
    raw.push(name_bytes.len() as u8);
    raw.extend_from_slice(name_bytes);
    raw.push(10);
    raw.push(3);
    raw.push(0x01);
    raw.extend_from_slice(&port.to_be_bytes());
    STANDARD.encode(&raw)
}

fn build_service_info(advert: &MdnsAdvertisement, local_ip: Ipv4Addr) -> Result<ServiceInfo> {
    if advert.port == 0 {
        anyhow::bail!("mDNS advertisement port must be nonzero");
    }
    let instance = sanitize_mdns_instance_id(&advert.instance_id);
    let host_name = format!("{instance}.local.");
    let app_data = encode_app_data(&advert.device_name, advert.port, advert.device_type);
    ServiceInfo::new(
        SERVICE,
        &instance,
        &host_name,
        IpAddr::V4(local_ip),
        advert.port,
        &[("AppData", app_data.as_str())][..],
    )
    .with_context(|| format!("failed to construct mDNS ServiceInfo for {instance} on {local_ip}"))
}

/// Peer IPv4 check for mDNS discovery: rejects public/non-private targets (blocking spoofed
/// redirection to public hosts) while permitting RFC 1918 LAN addresses and `198.18.0.0/15`
/// transparent-proxy fake-IP pools (e.g. Clash/Mihomo/sing-box). Excludes `192.168.49.0/24`
/// reserved for temporary Wi-Fi Direct upgrades.
fn is_allowed_discovered_peer_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, ..] = ip.octets();
    if a == 192 && b == 168 && c == 49 {
        return false;
    }
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    ip.is_private()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceEndpoint {
    pub local_ip: Ipv4Addr,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub name: String,
    pub device_type: u32,
    pub instance: String,
}

impl DeviceEndpoint {
    pub fn new(local_ip: Ipv4Addr, ip: Ipv4Addr, port: u16) -> Self {
        Self {
            local_ip,
            ip,
            port,
            name: ip.to_string(),
            device_type: 1,
            instance: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NetworkInterface {
    pub name: String,
    pub address: Ipv4Addr,
}

fn is_excluded_lan_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_virtual_wifi_name(&lower)
        || lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower.starts_with("virbr")
        || lower.starts_with("veth")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("tailscale")
        || lower.starts_with("zt")
        || lower.starts_with("cni")
        || lower.starts_with("flannel")
        || lower.starts_with("podman")
        || lower.contains("clash")
        || lower.contains("mihomo")
        || lower.contains("wintun")
        || lower.contains("wireguard")
        || lower.contains("zerotier")
        || lower.contains("vethernet")
        || lower.contains("vmware")
        || lower.contains("virtualbox")
        || lower.contains("hyper-v")
        || lower.contains("npcap")
        || lower.contains("bluetooth")
        || lower.contains("sing-box")
        || lower.contains("singbox")
        || lower.contains("flclash")
        || lower.contains("nekoray")
        || lower.contains("verge")
        || lower.contains("shadowsocks")
        || lower.contains("surge")
        || lower.contains("hiddify")
        || lower.contains("openvpn")
        || lower.contains("anyconnect")
        || lower.contains("outline")
        || lower.contains("mullvad")
        || lower.contains("proton")
        || lower.contains("warp")
        || lower == "meta"
        || lower.starts_with("meta ")
        || lower.contains("vpn")
}

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return false;
    }
    // RFC 2544 benchmarking / proxy TUN fake-IP pool (198.18.0.0/15, e.g. Clash/Mihomo/sing-box).
    let [a, b, c, ..] = ip.octets();
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // Temporary Wi-Fi Direct / P2P SoftAP subnet (192.168.49.0/24) used only during MiShare upgrades.
    !(a == 192 && b == 168 && c == 49)
}

fn is_safe_sysfs_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/')
}

fn is_interface_usable_in(name: &str, net_root: &Path) -> bool {
    if is_excluded_lan_interface_name(name) {
        return false;
    }
    if is_safe_sysfs_name(name) {
        let dir = net_root.join(name);
        // Any Linux kernel TUN/TAP device exposes `tun_flags` regardless of interface name.
        if dir.join("tun_flags").exists() {
            return false;
        }
        // Require ARPHRD_ETHER (1) when sysfs exposes `type`; excludes ARPHRD_NONE (65534)
        // TUN/WireGuard/mesh VPN interfaces, loopback (772), and monitor-mode (803).
        if let Ok(kind) = std::fs::read_to_string(dir.join("type"))
            && kind.trim() != "1"
        {
            return false;
        }
        if let Ok(state) = std::fs::read_to_string(dir.join("operstate"))
            && state.trim().eq_ignore_ascii_case("down")
        {
            return false;
        }
    }
    true
}

fn is_physical_interface_in(name: &str, net_root: &Path) -> bool {
    is_safe_sysfs_name(name) && net_root.join(name).join("device").exists()
}

fn raw_ipv4_interfaces() -> Result<Vec<(String, Ipv4Addr, Ipv4Addr)>> {
    let mut out = Vec::new();
    for iface in if_addrs::get_if_addrs().context("failed to read local network interfaces")? {
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            out.push((iface.name, v4.ip, v4.netmask));
        }
    }
    Ok(out)
}

fn filter_lan_candidates(
    raw: Vec<(String, Ipv4Addr, Ipv4Addr)>,
    net_root: &Path,
) -> Vec<(String, Ipv4Addr, Ipv4Addr)> {
    let mut candidates: Vec<_> = raw
        .into_iter()
        .filter(|(name, ip, _)| {
            is_usable_lan_ipv4(*ip)
                && is_interface_usable_in(name, net_root)
                && !crate::transport::net_bypass::is_tunnel_or_virtual_adapter_ip(*ip)
        })
        .collect();
    // Physical hardware NICs (sysfs `device` symlink present) always sort before virtual Ethernet.
    candidates.sort_by(|a, b| {
        let a_virtual = !is_physical_interface_in(&a.0, net_root);
        let b_virtual = !is_physical_interface_in(&b.0, net_root);
        a_virtual
            .cmp(&b_virtual)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    candidates
}

pub fn interfaces() -> Result<Vec<NetworkInterface>> {
    let candidates = filter_lan_candidates(raw_ipv4_interfaces()?, Path::new("/sys/class/net"));
    Ok(candidates
        .into_iter()
        .map(|(name, address, _)| NetworkInterface { name, address })
        .collect())
}

/// Returns `true` when `local_ip` and `peer_ip` share the same IPv4 subnet under `netmask`.
/// Rejects zero netmasks, loopback, and unspecified addresses.
pub fn same_ipv4_subnet(local_ip: Ipv4Addr, netmask: Ipv4Addr, peer_ip: Ipv4Addr) -> bool {
    let mask = u32::from(netmask);
    if mask == 0
        || local_ip.is_loopback()
        || local_ip.is_unspecified()
        || peer_ip.is_loopback()
        || peer_ip.is_unspecified()
    {
        return false;
    }
    (u32::from(local_ip) & mask) == (u32::from(peer_ip) & mask)
}

fn select_local_ip_for_peer(
    peer_ip: Ipv4Addr,
    preferred_local_ip: Option<Ipv4Addr>,
    candidates: &[(Ipv4Addr, Ipv4Addr)],
) -> Option<Ipv4Addr> {
    let mut best: Option<(Ipv4Addr, u32)> = None;
    for &(local_ip, netmask) in candidates {
        if !same_ipv4_subnet(local_ip, netmask, peer_ip) {
            continue;
        }
        if preferred_local_ip == Some(local_ip) {
            return Some(local_ip);
        }
        let prefix_len = u32::from(netmask).count_ones();
        if best.is_none_or(|(_, best_prefix)| prefix_len > best_prefix) {
            best = Some((local_ip, prefix_len));
        }
    }
    best.map(|(ip, _)| ip)
}

fn find_local_ip_in_subnet_from(
    peer_ip: Ipv4Addr,
    preferred_local_ip: Option<Ipv4Addr>,
    raw: Vec<(String, Ipv4Addr, Ipv4Addr)>,
    net_root: &Path,
) -> Option<Ipv4Addr> {
    let pairs: Vec<(Ipv4Addr, Ipv4Addr)> = filter_lan_candidates(raw, net_root)
        .into_iter()
        .map(|(_, ip, mask)| (ip, mask))
        .collect();
    select_local_ip_for_peer(peer_ip, preferred_local_ip, &pairs)
}

/// Check all usable local non-loopback IPv4 interfaces (excluding virtual,
/// container, VPN, tunnel, and down interfaces) and return a local IPv4 address
/// sharing a subnet (masked with the interface's IPv4 netmask) with `peer_ip`.
/// Prefers `preferred_local_ip` when it matches `peer_ip`'s subnet.
pub fn find_local_ip_in_subnet(
    peer_ip: Ipv4Addr,
    preferred_local_ip: Option<Ipv4Addr>,
) -> Result<Option<Ipv4Addr>> {
    Ok(find_local_ip_in_subnet_from(
        peer_ip,
        preferred_local_ip,
        raw_ipv4_interfaces()?,
        Path::new("/sys/class/net"),
    ))
}

fn prefer_other_interface_in_subnet_from(
    peer_ip: Ipv4Addr,
    current_local_ip: Ipv4Addr,
    avoid_iface: &str,
    raw: Vec<(String, Ipv4Addr, Ipv4Addr)>,
    net_root: &Path,
) -> Option<Ipv4Addr> {
    let on_avoid = raw
        .iter()
        .any(|(name, ip, _)| *ip == current_local_ip && name.eq_ignore_ascii_case(avoid_iface));
    if !on_avoid {
        return None;
    }
    let others: Vec<(Ipv4Addr, Ipv4Addr)> = filter_lan_candidates(raw, net_root)
        .into_iter()
        .filter(|(name, _, _)| !name.eq_ignore_ascii_case(avoid_iface))
        .map(|(_, ip, mask)| (ip, mask))
        .collect();
    select_local_ip_for_peer(peer_ip, None, &others)
}

/// If `current_local_ip` belongs to `avoid_iface` (e.g. a WLAN adapter that may temporarily
/// join a phone's P2P SoftAP), prefer another usable LAN interface in `peer_ip`'s subnet.
pub fn prefer_other_interface_in_subnet(
    peer_ip: Ipv4Addr,
    current_local_ip: Ipv4Addr,
    avoid_iface: &str,
) -> Option<Ipv4Addr> {
    let raw = raw_ipv4_interfaces().ok()?;
    prefer_other_interface_in_subnet_from(
        peer_ip,
        current_local_ip,
        avoid_iface,
        raw,
        Path::new("/sys/class/net"),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DefaultRoute {
    iface: String,
    gateway: Ipv4Addr,
    metric: u32,
}

/// Parse Linux `/proc/net/route` default IPv4 gateway routes (`Destination == 0`,
/// `Mask == 0`, flags containing `RTF_UP | RTF_GATEWAY`), sorted by ascending metric.
fn parse_default_routes(table: &str) -> Vec<DefaultRoute> {
    const RTF_UP_GATEWAY: u32 = 0x3;
    let mut routes = Vec::new();
    for line in table.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (
            Some(iface),
            Some(dest),
            Some(gw),
            Some(flags),
            Some(_),
            Some(_),
            Some(metric),
            Some(mask),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            continue;
        };
        if dest != "00000000" || mask != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags, 16) else {
            continue;
        };
        if (flags & RTF_UP_GATEWAY) != RTF_UP_GATEWAY {
            continue;
        }
        let Ok(raw_gw) = u32::from_str_radix(gw, 16) else {
            continue;
        };
        if raw_gw == 0 {
            continue;
        }
        let gateway = Ipv4Addr::from(raw_gw.to_ne_bytes());
        if !is_usable_lan_ipv4(gateway) {
            continue;
        }
        let Ok(metric) = metric.parse::<u32>() else {
            continue;
        };
        routes.push(DefaultRoute {
            iface: iface.to_owned(),
            gateway,
            metric,
        });
    }
    routes.sort_by_key(|route| route.metric);
    routes
}

fn select_default_gateway_from(
    routes: &[DefaultRoute],
    preferred_local_ip: Option<Ipv4Addr>,
    raw_ifaces: Vec<(String, Ipv4Addr, Ipv4Addr)>,
    net_root: &Path,
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let usable = filter_lan_candidates(raw_ifaces, net_root);
    let mut best_fallback: Option<(Ipv4Addr, Ipv4Addr)> = None;
    for route in routes {
        let iface_pairs: Vec<(Ipv4Addr, Ipv4Addr)> = usable
            .iter()
            .filter(|(name, _, _)| name == &route.iface)
            .map(|&(_, ip, mask)| (ip, mask))
            .collect();
        let Some(local_ip) =
            select_local_ip_for_peer(route.gateway, preferred_local_ip, &iface_pairs)
        else {
            continue;
        };
        if preferred_local_ip == Some(local_ip) {
            return Some((local_ip, route.gateway));
        }
        if best_fallback.is_none() {
            best_fallback = Some((local_ip, route.gateway));
        }
    }
    best_fallback
}

/// Resolve `(local_ip, gateway_ip)` for an active usable LAN default gateway.
/// Prefers the default route matching `preferred_local_ip` (the NIC selected in UI),
/// otherwise selects the lowest-metric usable non-VPN default gateway.
pub fn find_default_gateway_for_lan(
    preferred_local_ip: Option<Ipv4Addr>,
) -> Result<Option<(Ipv4Addr, Ipv4Addr)>> {
    let Ok(table) = std::fs::read_to_string("/proc/net/route") else {
        return Ok(None);
    };
    let routes = parse_default_routes(&table);
    Ok(select_default_gateway_from(
        &routes,
        preferred_local_ip,
        raw_ipv4_interfaces()?,
        Path::new("/sys/class/net"),
    ))
}

/// Pure gateway-list decision behind [`is_peer_default_gateway`], split out so
/// hotspot / multi-NIC cases can be regression-tested without reading the host
/// routing table. `interface_gateways` holds `(interface local_ip, gateway)`
/// pairs; `peer_ip` only counts when it is the gateway of the interface that
/// owns `local_ip`, never when it merely appears as another NIC's (or a VPN
/// adapter's) gateway.
fn is_gateway_in_list(
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    interface_gateways: &[(Ipv4Addr, Ipv4Addr)],
) -> bool {
    if !is_usable_lan_ipv4(local_ip) || !is_usable_lan_ipv4(peer_ip) || local_ip == peer_ip {
        return false;
    }
    interface_gateways
        .iter()
        .any(|&(src, gateway)| src == local_ip && gateway == peer_ip)
}

/// Returns `true` when `peer_ip` is the IPv4 default gateway for the interface
/// owning `local_ip` (for example, when the PC is connected directly to a phone's
/// Personal Hotspot). Returns `false` for normal home-router clients where the
/// router IP differs from the phone IP.
pub fn is_peer_default_gateway(local_ip: Ipv4Addr, peer_ip: Ipv4Addr) -> bool {
    if !is_usable_lan_ipv4(local_ip) || !is_usable_lan_ipv4(peer_ip) || local_ip == peer_ip {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        let interface_gateways: Vec<(Ipv4Addr, Ipv4Addr)> =
            windows_interface_default_gateways(local_ip)
                .into_iter()
                .map(|gateway| (local_ip, gateway))
                .collect();
        is_gateway_in_list(local_ip, peer_ip, &interface_gateways)
    }
    #[cfg(not(target_os = "windows"))]
    {
        match find_default_gateway_for_lan(Some(local_ip)).ok().flatten() {
            Some(pair) => is_gateway_in_list(local_ip, peer_ip, &[pair]),
            None => false,
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_interface_default_gateways(local_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const MAX_TABLE_BYTES: usize = 1024 * 1024;
    // P2-4: slack added to the probed table size when allocating, so the
    // table growing between the size probe and the fill call (new address
    // or route) does not immediately fail with
    // `ERROR_INSUFFICIENT_BUFFER`. Allocation stays capped at
    // `MAX_TABLE_BYTES`.
    const TABLE_GROWTH_SLACK_BYTES: usize = 4096;
    // `MIB_IPROUTE_TYPE_INVALID`: route entry is invalid and must not be
    // treated as a usable default gateway.
    const MIB_IPROUTE_TYPE_INVALID: u32 = 2;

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

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
        fn GetIpForwardTable(p_ip_forward_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    let local_be = u32::from_ne_bytes(local_ip.octets());
    let mut if_index: Option<u32> = None;

    let mut addr_size: u32 = 0;
    // SAFETY: Passing null buffer with `addr_size = 0` queries the required buffer size.
    let rc = unsafe { GetIpAddrTable(std::ptr::null_mut(), &mut addr_size, 0) };
    if (rc == ERROR_INSUFFICIENT_BUFFER || rc == 0)
        && (4..=MAX_TABLE_BYTES).contains(&(addr_size as usize))
    {
        for _ in 0..2 {
            // P2-4: allocate probed size + slack, capped at MAX_TABLE_BYTES.
            // `saturating_add` keeps a near-`usize::MAX` probed size from
            // wrapping before the cap is applied.
            let alloc_bytes = (addr_size as usize)
                .saturating_add(TABLE_GROWTH_SLACK_BYTES)
                .min(MAX_TABLE_BYTES);
            let words = alloc_bytes.div_ceil(4);
            let mut buf = vec![0u32; words];
            // Report the full allocation (slack included) so the fill call
            // can actually use it; `alloc_bytes <= MAX_TABLE_BYTES` fits u32.
            let mut buf_size = alloc_bytes as u32;
            // SAFETY: `buf` is 4-byte aligned with at least `buf_size` writable bytes.
            let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr().cast::<u8>(), &mut buf_size, 0) };
            if rc == ERROR_INSUFFICIENT_BUFFER {
                // `buf_size` now holds the newly required size.
                addr_size = buf_size;
                if addr_size as usize > MAX_TABLE_BYTES {
                    break;
                }
                continue;
            }
            if rc == 0 && (buf_size as usize) >= 4 {
                let count = buf[0] as usize;
                let row_size = std::mem::size_of::<MibIpAddrRow>();
                let max_count = (buf.len().saturating_mul(4).saturating_sub(4)) / row_size;
                let safe_count = count.min(max_count);
                // SAFETY: `buf` starts with `u32` count followed by `safe_count` properly
                // aligned `MibIpAddrRow` entries within `buf`'s allocated bounds.
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(1).cast::<MibIpAddrRow>(),
                        safe_count,
                    )
                };
                if_index = rows
                    .iter()
                    .find(|r| r.dw_addr == local_be)
                    .map(|r| r.dw_index);
            }
            break;
        }
    }

    let Some(target_if) = if_index else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut fwd_size: u32 = 0;
    // SAFETY: Passing null buffer with `fwd_size = 0` queries the required buffer size.
    let rc = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut fwd_size, 0) };
    if (rc == ERROR_INSUFFICIENT_BUFFER || rc == 0)
        && (4..=MAX_TABLE_BYTES).contains(&(fwd_size as usize))
    {
        for _ in 0..2 {
            // P2-4: allocate probed size + slack, capped at MAX_TABLE_BYTES
            // (see the `GetIpAddrTable` loop above).
            let alloc_bytes = (fwd_size as usize)
                .saturating_add(TABLE_GROWTH_SLACK_BYTES)
                .min(MAX_TABLE_BYTES);
            let words = alloc_bytes.div_ceil(4);
            let mut buf = vec![0u32; words];
            // Report the full allocation (slack included) so the fill call
            // can actually use it; `alloc_bytes <= MAX_TABLE_BYTES` fits u32.
            let mut buf_size = alloc_bytes as u32;
            // SAFETY: `buf` is 4-byte aligned with at least `buf_size` writable bytes.
            let rc = unsafe { GetIpForwardTable(buf.as_mut_ptr().cast::<u8>(), &mut buf_size, 0) };
            if rc == ERROR_INSUFFICIENT_BUFFER {
                // `buf_size` now holds the newly required size.
                fwd_size = buf_size;
                if fwd_size as usize > MAX_TABLE_BYTES {
                    break;
                }
                continue;
            }
            if rc == 0 && (buf_size as usize) >= 4 {
                let count = buf[0] as usize;
                let row_size = std::mem::size_of::<MibIpForwardRow>();
                let max_count = (buf.len().saturating_mul(4).saturating_sub(4)) / row_size;
                let safe_count = count.min(max_count);
                // SAFETY: `buf` starts with `u32` count followed by `safe_count` properly
                // aligned `MibIpForwardRow` entries within `buf`'s allocated bounds.
                let rows = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().add(1).cast::<MibIpForwardRow>(),
                        safe_count,
                    )
                };
                for r in rows {
                    if r.dw_forward_if_index == target_if
                        && r.dw_forward_dest == 0
                        && r.dw_forward_mask == 0
                        && r.dw_forward_next_hop != 0
                        // P2-4: skip invalid route entries.
                        && r.dw_forward_type != MIB_IPROUTE_TYPE_INVALID
                    {
                        let gw = Ipv4Addr::from(r.dw_forward_next_hop.to_ne_bytes());
                        if is_usable_lan_ipv4(gw) && !out.contains(&gw) {
                            out.push(gw);
                        }
                    }
                }
            }
            break;
        }
    }
    out
}

/// Enumerate physical Wi-Fi interfaces via Linux sysfs (`/sys/class/net/*/phy80211`),
/// excluding virtual P2P / HyperClix interfaces (`hcp2p*`, `p2p-*`, `xcp*`, `xclab*`).
pub fn wireless_interfaces() -> Vec<String> {
    wireless_interfaces_in(Path::new("/sys/class/net"))
}

fn is_virtual_wifi_name(name: &str) -> bool {
    name.starts_with("xcp")
        || name.starts_with("xclab")
        || name.starts_with("p2p-")
        || name.starts_with("hcp2p")
}

fn wireless_interfaces_in(net_root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(net_root) else {
        return Vec::new();
    };
    let mut interfaces = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if is_virtual_wifi_name(&name) {
            continue;
        }
        let path = entry.path();
        if !path.join("phy80211").exists() {
            continue;
        }
        // ARPHRD_ETHER (1) excludes monitor-mode interfaces (803).
        if let Ok(kind) = std::fs::read_to_string(path.join("type"))
            && kind.trim() != "1"
        {
            continue;
        }
        interfaces.push(name);
    }
    interfaces.sort();
    interfaces.dedup();
    interfaces
}

/// Discover current phone IP/KCP endpoints via `mdns-sd`. The SRV port is not the KCP port.
pub async fn discover(local_ip: Ipv4Addr, duration: Duration) -> Result<Vec<DeviceEndpoint>> {
    tracing::debug!(
        "mDNS discovery start: local_ip={local_ip}, duration_ms={}",
        duration.as_millis()
    );
    let daemon = ServiceDaemon::new().context("failed to start mDNS client")?;
    let receiver = (|| -> Result<_> {
        daemon
            .disable_interface(IfKind::All)
            .context("failed to disable default mDNS interfaces")?;
        daemon
            .enable_interface(IfKind::Addr(IpAddr::V4(local_ip)))
            .with_context(|| format!("failed to enable mDNS interface local_ip={local_ip}"))?;
        daemon
            .browse(SERVICE)
            .context("failed to start mDNS service browse")
    })();
    let receiver = match receiver {
        Ok(receiver) => receiver,
        Err(err) => {
            let _ = daemon.shutdown();
            return Err(err);
        }
    };

    let deadline = tokio::time::sleep(duration);
    tokio::pin!(deadline);
    let mut found: BTreeMap<String, DeviceEndpoint> = BTreeMap::new();
    let mut settle_deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;

    loop {
        tokio::select! {
            _ = &mut deadline => break,
            _ = async {
                match &mut settle_deadline {
                    Some(s) => s.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            } => break,
            event = receiver.recv_async() => {
                match event {
                    Ok(ServiceEvent::ServiceResolved(info)) => {
                        if let Some(ep) = resolve_service_info(&info, local_ip)
                            && (found.contains_key(&ep.instance)
                                || found.len() < MAX_DISCOVERED_DEVICES)
                        {
                            let was_empty = found.is_empty();
                            found.insert(ep.instance.clone(), ep);
                            if was_empty {
                                settle_deadline = Some(Box::pin(tokio::time::sleep(Duration::from_millis(450))));
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }

    let _ = daemon.stop_browse(SERVICE);
    let _ = daemon.shutdown();

    let devices: Vec<DeviceEndpoint> = found.into_values().collect();
    for device in &devices {
        tracing::debug!(
            "mDNS device: name={:?}, ip={}, port={}, type={}, instance={}",
            device.name,
            device.ip,
            device.port,
            device.device_type,
            device.instance
        );
    }
    if devices.is_empty() {
        tracing::debug!(
            "mDNS discovery finished without a peer; multicast may be blocked or the phone did not answer; use BLE discovery"
        );
    } else {
        tracing::debug!("mDNS discovery finished: devices={}", devices.len());
    }
    Ok(devices)
}

/// Browse `_lyra-mdns._udp.local.` concurrently across all usable LAN IPv4 interfaces
/// and deduplicate endpoints by `(peer_ip, port)`.
pub async fn discover_all(duration: Duration) -> Result<Vec<DeviceEndpoint>> {
    let mut local_ips: Vec<Ipv4Addr> = interfaces()?.into_iter().map(|i| i.address).collect();
    local_ips.dedup();
    if local_ips.is_empty() {
        tracing::warn!("mDNS discover_all skipped: no usable LAN IPv4 interfaces found");
        return Ok(Vec::new());
    }
    if local_ips.len() == 1 {
        return discover(local_ips[0], duration).await;
    }

    let mut set = tokio::task::JoinSet::new();
    for ip in local_ips {
        set.spawn(async move { (ip, discover(ip, duration).await) });
    }

    let mut by_peer: BTreeMap<(Ipv4Addr, u16), DeviceEndpoint> = BTreeMap::new();
    let mut any_ok = false;
    let mut last_err = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((_ip, Ok(list))) => {
                any_ok = true;
                for dev in list {
                    let key = (dev.ip, dev.port);
                    by_peer.entry(key).or_insert(dev);
                }
            }
            Ok((ip, Err(err))) => {
                tracing::warn!("mDNS discovery failed on local_ip={ip}: {err:#}");
                last_err = Some(err);
            }
            Err(err) => {
                tracing::warn!("mDNS discovery task aborted: {err}");
            }
        }
    }
    if !any_ok && let Some(err) = last_err {
        return Err(err);
    }
    Ok(by_peer.into_values().collect())
}

fn resolve_service_info(info: &mdns_sd::ServiceInfo, local_ip: Ipv4Addr) -> Option<DeviceEndpoint> {
    let instance = info.get_fullname().to_lowercase();
    if is_active_self_instance(&instance) {
        return None;
    }
    let encoded: Vec<u8> = info
        .get_properties()
        .iter()
        .filter(|prop| prop.key().eq_ignore_ascii_case("AppData"))
        .filter_map(|prop| prop.val())
        .flatten()
        .copied()
        .collect();
    if encoded.is_empty() {
        return None;
    }
    let parsed = parse_app_data(&encoded)?;
    let ip = info
        .get_addresses_v4()
        .into_iter()
        .find(|&&ip| ip != local_ip && is_allowed_discovered_peer_ipv4(ip))?;
    if parsed.name.chars().any(char::is_control) {
        return None;
    }
    Some(DeviceEndpoint {
        local_ip,
        ip: *ip,
        port: parsed.port,
        name: parsed.name,
        device_type: parsed.device_type,
        instance,
    })
}

/// Long-lived mDNS watcher event stream for instant discovery and leave detection.
#[derive(Debug, Clone)]
pub enum MdnsEvent {
    Upsert(DeviceEndpoint),
    Removed { instance: String },
    NetworkChanged(Vec<Ipv4Addr>),
}

struct WatcherLimiter {
    window_start: std::time::Instant,
    window_count: u32,
    instances: BTreeMap<String, (std::time::Instant, DeviceEndpoint)>,
}

impl WatcherLimiter {
    fn new() -> Self {
        Self {
            window_start: std::time::Instant::now(),
            window_count: 0,
            instances: BTreeMap::new(),
        }
    }

    fn take_rate_slot(&mut self, now: std::time::Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.window_count = 0;
        }
        if self.window_count >= MAX_WATCHER_EVENTS_PER_SEC {
            return false;
        }
        self.window_count += 1;
        true
    }

    fn allow_upsert(&mut self, ep: &DeviceEndpoint, now: std::time::Instant) -> bool {
        self.instances
            .retain(|_, (seen, _)| now.duration_since(*seen) <= WATCHER_INSTANCE_TTL);
        if let Some((seen, prev)) = self.instances.get(&ep.instance)
            && prev == ep
            && now.duration_since(*seen) < WATCHER_UPSERT_DEDUP
        {
            return false;
        }
        if !self.instances.contains_key(&ep.instance)
            && self.instances.len() >= MAX_DISCOVERED_DEVICES
        {
            return false;
        }
        if !self.take_rate_slot(now) {
            return false;
        }
        self.instances
            .insert(ep.instance.clone(), (now, ep.clone()));
        true
    }

    fn allow_removed(&mut self, instance: &str, now: std::time::Instant) -> bool {
        // Ignore removals for unknown instances so spoofed Goodbye frames cannot drain the
        // shared global rate budget and starve legitimate peer discovery.
        if self.instances.remove(instance).is_none() {
            return false;
        }
        self.take_rate_slot(now)
    }

    fn clear(&mut self) {
        self.instances.clear();
    }
}

/// Debounce windows for `MdnsWatcher::sync_interfaces` so transient NIC flaps
/// (`[IP] -> [] -> [IP]` during Wi-Fi power-save/roaming or proxy toggles) do not
/// trigger redundant `stop_all()` + `NetworkChanged` storms (BUG-3).
const EMPTY_INTERFACE_DEBOUNCE: Duration = Duration::from_secs(2);
const INTERFACE_CHANGE_DEBOUNCE: Duration = Duration::from_millis(300);

#[derive(Default)]
struct InterfaceDebounce {
    pending: Option<(Vec<Ipv4Addr>, std::time::Instant)>,
}

impl InterfaceDebounce {
    fn evaluate(
        &mut self,
        current: &[Ipv4Addr],
        next: &[Ipv4Addr],
        now: std::time::Instant,
        force: bool,
        needs_rebind: bool,
    ) -> bool {
        if force || needs_rebind {
            self.pending = None;
            return true;
        }
        if next == current {
            self.pending = None;
            return false;
        }
        let threshold = if next.is_empty() {
            EMPTY_INTERFACE_DEBOUNCE
        } else {
            INTERFACE_CHANGE_DEBOUNCE
        };
        if let Some((ref pending_ips, since)) = self.pending
            && pending_ips.as_slice() == next
        {
            if now.saturating_duration_since(since) >= threshold {
                self.pending = None;
                return true;
            }
            return false;
        }
        self.pending = Some((next.to_vec(), now));
        false
    }
}

/// Persistent single-daemon mDNS watcher eliminating periodic daemon create/destroy churn.
/// Automatically rebinds when local IPv4 interfaces change (e.g. Wi-Fi switch / wake),
/// optionally advertises this PC on `_lyra-mdns._udp.local.`, and sends RFC 6762
/// `Goodbye (TTL=0)` frames when unregistering or shutting down.
pub struct MdnsWatcher {
    daemons: Vec<(Ipv4Addr, ServiceDaemon)>,
    local_ips: Vec<Ipv4Addr>,
    registered_services: BTreeMap<Ipv4Addr, String>,
    advertisement: Option<MdnsAdvertisement>,
    self_fullnames: std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>,
    forward_tasks: Vec<tokio::task::JoinHandle<()>>,
    tx: tokio::sync::mpsc::Sender<MdnsEvent>,
    net_tx: tokio::sync::watch::Sender<(u64, Vec<Ipv4Addr>)>,
    net_seq: u64,
    net_relay_task: Option<tokio::task::JoinHandle<()>>,
    limiter: std::sync::Arc<std::sync::Mutex<WatcherLimiter>>,
    needs_rebind: bool,
    iface_debounce: InterfaceDebounce,
}

impl MdnsWatcher {
    pub fn start() -> (Self, tokio::sync::mpsc::Receiver<MdnsEvent>) {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let (net_tx, mut net_rx) = tokio::sync::watch::channel((0u64, Vec::<Ipv4Addr>::new()));
        let relay_tx = tx.clone();
        let net_relay_task = tokio::spawn(async move {
            while net_rx.changed().await.is_ok() {
                let (seq, ips) = net_rx.borrow_and_update().clone();
                if seq == 0 {
                    continue;
                }
                // Deliver `NetworkChanged` reliably with backpressure instead of dropping via `try_send`.
                if relay_tx.send(MdnsEvent::NetworkChanged(ips)).await.is_err() {
                    break;
                }
            }
        });
        let mut watcher = Self {
            daemons: Vec::new(),
            local_ips: Vec::new(),
            registered_services: BTreeMap::new(),
            advertisement: None,
            self_fullnames: std::sync::Arc::new(std::sync::Mutex::new(BTreeSet::new())),
            forward_tasks: Vec::new(),
            tx,
            net_tx,
            net_seq: 0,
            net_relay_task: Some(net_relay_task),
            limiter: std::sync::Arc::new(std::sync::Mutex::new(WatcherLimiter::new())),
            needs_rebind: false,
            iface_debounce: InterfaceDebounce::default(),
        };
        watcher.sync_interfaces(true);
        (watcher, rx)
    }

    pub fn pending_interface_change(&self) -> bool {
        self.iface_debounce.pending.is_some()
    }

    /// Reconcile LAN peers after a protected Wi-Fi Direct migration without
    /// restarting mDNS or discarding the current discovery cache.
    pub fn replay_interfaces(&mut self) {
        self.net_seq = self.net_seq.wrapping_add(1).max(1);
        self.net_tx
            .send_replace((self.net_seq, self.local_ips.clone()));
    }

    pub fn local_ips(&self) -> &[Ipv4Addr] {
        &self.local_ips
    }

    /// Starts, updates, or stops local `_lyra-mdns._udp.local.` service registration.
    /// Passing `None` or changing the advertisement sends RFC 6762 `Goodbye (TTL=0)`
    /// for the previous registration before registering the new one.
    pub fn set_advertisement(&mut self, advert: Option<MdnsAdvertisement>) {
        let advert = advert.filter(|a| a.port != 0);
        if self.advertisement == advert {
            return;
        }
        self.unregister_all();
        self.advertisement = advert;
        if let Some(adv) = self.advertisement.clone() {
            let targets: Vec<(Ipv4Addr, ServiceDaemon)> = self
                .daemons
                .iter()
                .map(|(ip, d)| (*ip, d.clone()))
                .collect();
            for (ip, daemon) in targets {
                self.register_on_daemon(ip, &daemon, &adv);
            }
        }
    }

    /// Explicitly stops browsing, unregisters advertised services (`Goodbye TTL=0`),
    /// waits briefly for multicast flush, and shuts down all mDNS daemons.
    pub fn shutdown(&mut self) {
        if let Some(task) = self.net_relay_task.take() {
            task.abort();
        }
        self.stop_all();
    }

    fn register_on_daemon(
        &mut self,
        local_ip: Ipv4Addr,
        daemon: &ServiceDaemon,
        advert: &MdnsAdvertisement,
    ) {
        let info = match build_service_info(advert, local_ip) {
            Ok(info) => info,
            Err(err) => {
                tracing::warn!("mDNS ServiceInfo build failed on {local_ip}: {err:#}");
                return;
            }
        };
        let fullname = info.get_fullname().to_owned();
        let lower = fullname.to_lowercase();
        // Insert into both local and process-wide self registries BEFORE `daemon.register`
        // so any immediate multicast echo on the same or another NIC is ignored as self-traffic.
        crate::common::lock_or_recover(&self.self_fullnames, "discovery.self_fullnames")
            .insert(lower.clone());
        crate::common::lock_or_recover(&ACTIVE_SELF_FULLNAMES, "discovery.active_self_fullnames")
            .insert(lower);
        match daemon.register(info) {
            Ok(()) => {
                self.registered_services.insert(local_ip, fullname.clone());
                tracing::info!(
                    "mDNS service registered on {local_ip}: {fullname} (name={:?}, port={})",
                    advert.device_name,
                    advert.port
                );
            }
            Err(err) => {
                tracing::warn!("mDNS register failed on {local_ip}: {err:#}");
                self.needs_rebind = true;
                let still_used = self
                    .registered_services
                    .values()
                    .any(|f| f.eq_ignore_ascii_case(&fullname));
                if !still_used {
                    let lower_rm = fullname.to_lowercase();
                    crate::common::lock_or_recover(
                        &self.self_fullnames,
                        "discovery.self_fullnames",
                    )
                    .remove(&lower_rm);
                    crate::common::lock_or_recover(
                        &ACTIVE_SELF_FULLNAMES,
                        "discovery.active_self_fullnames",
                    )
                    .remove(&lower_rm);
                }
            }
        }
    }

    fn unregister_all(&mut self) {
        if self.registered_services.is_empty() {
            let owned: Vec<String> = {
                let mut g = crate::common::lock_or_recover(
                    &self.self_fullnames,
                    "discovery.self_fullnames",
                );
                std::mem::take(&mut *g).into_iter().collect()
            };
            if !owned.is_empty() {
                let mut global = crate::common::lock_or_recover(
                    &ACTIVE_SELF_FULLNAMES,
                    "discovery.active_self_fullnames",
                );
                for name in owned {
                    global.remove(&name);
                }
            }
            return;
        }
        let entries: Vec<(Ipv4Addr, String)> = std::mem::take(&mut self.registered_services)
            .into_iter()
            .collect();
        let mut waiters = Vec::with_capacity(entries.len());
        for (ip, fullname) in entries {
            if let Some((_, daemon)) = self.daemons.iter().find(|(d_ip, _)| *d_ip == ip) {
                match daemon.unregister(&fullname) {
                    Ok(rx) => {
                        tracing::info!("mDNS Goodbye (TTL=0) queued on {ip}: {fullname}");
                        waiters.push((ip, rx));
                    }
                    Err(err) => {
                        tracing::debug!("mDNS unregister failed on {ip}: {err:#}");
                    }
                }
            }
        }
        if !waiters.is_empty() {
            let deadline = std::time::Instant::now() + MDNS_GOODBYE_WAIT;
            for (ip, rx) in waiters {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    tracing::debug!("mDNS Goodbye wait budget elapsed before {ip} confirmed");
                    break;
                }
                let _ = rx.recv_timeout(remaining);
            }
        }
        let owned: Vec<String> = {
            let mut g =
                crate::common::lock_or_recover(&self.self_fullnames, "discovery.self_fullnames");
            std::mem::take(&mut *g).into_iter().collect()
        };
        if !owned.is_empty() {
            let mut global = crate::common::lock_or_recover(
                &ACTIVE_SELF_FULLNAMES,
                "discovery.active_self_fullnames",
            );
            for name in owned {
                global.remove(&name);
            }
        }
    }

    /// Re-check usable IPv4 interfaces; rebuilds mDNS daemons only if the set changed,
    /// a dead daemon needs rebinding, or `force` is true.
    /// Returns `true` when interfaces changed or a rebuild happened.
    pub fn sync_interfaces(&mut self, force: bool) -> bool {
        // Enumeration failure is not evidence that all routes disappeared.
        let Ok(snapshot) = interfaces() else {
            self.iface_debounce.pending = None;
            return false;
        };
        let mut next_ips: Vec<Ipv4Addr> = snapshot.into_iter().map(|i| i.address).collect();
        next_ips.sort();
        next_ips.dedup();
        if !self.iface_debounce.evaluate(
            &self.local_ips,
            &next_ips,
            std::time::Instant::now(),
            force,
            self.needs_rebind,
        ) {
            return false;
        }
        let changed = next_ips != self.local_ips;
        self.stop_all();
        self.local_ips = next_ips.clone();
        self.needs_rebind = false;
        if changed {
            crate::common::lock_or_recover(&self.limiter, "discovery.limiter").clear();
            tracing::info!("mDNS network interfaces updated: {next_ips:?}");
            self.net_seq = self.net_seq.wrapping_add(1).max(1);
            self.net_tx.send_replace((self.net_seq, next_ips.clone()));
        }
        for ip in next_ips {
            if let Err(err) = self.spawn_for_ip(ip) {
                tracing::warn!("mDNS watcher bind failed on {ip}: {err:#}");
                self.needs_rebind = true;
            }
        }
        true
    }

    /// Trigger an immediate fresh browse query without waiting for TTL expiry.
    pub fn refresh(&mut self) {
        if self.daemons.is_empty() {
            self.sync_interfaces(true);
            return;
        }
        // Abort previous listener tasks before re-issuing browse so tasks never accumulate.
        for task in self.forward_tasks.drain(..) {
            task.abort();
        }
        // Re-issuing browse on live ServiceDaemons sends immediate PTR queries on the wire;
        // shut down and remove any dead daemon whose `browse()` fails so it gets rebuilt.
        let old = std::mem::take(&mut self.daemons);
        let mut alive = Vec::with_capacity(old.len());
        let mut dead_any = false;
        for (ip, daemon) in old {
            let _ = daemon.stop_browse(SERVICE);
            match daemon.browse(SERVICE) {
                Ok(receiver) => {
                    let tx = self.tx.clone();
                    let limiter = self.limiter.clone();
                    let self_fullnames = self.self_fullnames.clone();
                    self.forward_tasks.push(tokio::spawn(async move {
                        while let Ok(ev) = receiver.recv_async().await {
                            forward_event(ev, ip, &tx, &limiter, &self_fullnames).await;
                        }
                    }));
                    alive.push((ip, daemon));
                }
                Err(err) => {
                    tracing::warn!(
                        "mDNS refresh browse failed on {ip}: {err:#}; shutting down daemon"
                    );
                    if let Some(fullname) = self.registered_services.remove(&ip) {
                        let _ = daemon.unregister(&fullname);
                    }
                    let _ = daemon.shutdown();
                    dead_any = true;
                }
            }
        }
        self.daemons = alive;
        if dead_any {
            self.needs_rebind = true;
        }
        if self.needs_rebind {
            let active: Vec<Ipv4Addr> = self.daemons.iter().map(|(ip, _)| *ip).collect();
            let missing: Vec<Ipv4Addr> = self
                .local_ips
                .iter()
                .copied()
                .filter(|ip| !active.contains(ip))
                .collect();
            let mut still_missing = false;
            for ip in missing {
                if let Err(err) = self.spawn_for_ip(ip) {
                    tracing::warn!("mDNS watcher rebind failed on {ip}: {err:#}");
                    still_missing = true;
                }
            }
            self.needs_rebind = still_missing;
        }
        let ips: Vec<Ipv4Addr> = self.daemons.iter().map(|(ip, _)| *ip).collect();
        tracing::debug!("mDNS active refresh sent on {ips:?}");
    }

    fn spawn_for_ip(&mut self, local_ip: Ipv4Addr) -> Result<()> {
        let daemon = ServiceDaemon::new().context("failed to start persistent mDNS daemon")?;
        let receiver = (|| -> Result<_> {
            daemon
                .disable_interface(IfKind::All)
                .context("failed to disable default mDNS interfaces")?;
            daemon
                .enable_interface(IfKind::Addr(IpAddr::V4(local_ip)))
                .with_context(|| format!("failed to enable mDNS interface local_ip={local_ip}"))?;
            daemon
                .browse(SERVICE)
                .context("failed to browse _lyra-mdns._udp.local.")
        })();
        let receiver = match receiver {
            Ok(receiver) => receiver,
            Err(err) => {
                let _ = daemon.shutdown();
                return Err(err);
            }
        };
        let tx = self.tx.clone();
        let limiter = self.limiter.clone();
        let self_fullnames = self.self_fullnames.clone();
        self.forward_tasks.push(tokio::spawn(async move {
            while let Ok(ev) = receiver.recv_async().await {
                forward_event(ev, local_ip, &tx, &limiter, &self_fullnames).await;
            }
        }));
        if let Some(adv) = self.advertisement.clone() {
            self.register_on_daemon(local_ip, &daemon, &adv);
        }
        self.daemons.push((local_ip, daemon));
        Ok(())
    }

    fn stop_all(&mut self) {
        for task in self.forward_tasks.drain(..) {
            task.abort();
        }
        self.unregister_all();
        for (_, daemon) in self.daemons.drain(..) {
            let _ = daemon.stop_browse(SERVICE);
            let _ = daemon.shutdown();
        }
    }
}

impl Drop for MdnsWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn forward_event(
    ev: ServiceEvent,
    local_ip: Ipv4Addr,
    tx: &tokio::sync::mpsc::Sender<MdnsEvent>,
    limiter: &std::sync::Arc<std::sync::Mutex<WatcherLimiter>>,
    self_fullnames: &std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>,
) {
    let now = std::time::Instant::now();
    match ev {
        ServiceEvent::ServiceResolved(info) => {
            let lower_fullname = info.get_fullname().to_lowercase();
            if crate::common::lock_or_recover(self_fullnames, "discovery.self_fullnames")
                .contains(&lower_fullname)
            {
                return;
            }
            if let Some(ep) = resolve_service_info(&info, local_ip)
                && crate::common::lock_or_recover(limiter, "discovery.limiter")
                    .allow_upsert(&ep, now)
            {
                let _ = tx.send(MdnsEvent::Upsert(ep)).await;
            }
        }
        ServiceEvent::ServiceRemoved(_, fullname) => {
            let instance = fullname.to_lowercase();
            if crate::common::lock_or_recover(self_fullnames, "discovery.self_fullnames")
                .contains(&instance)
            {
                return;
            }
            if crate::common::lock_or_recover(limiter, "discovery.limiter")
                .allow_removed(&instance, now)
            {
                let _ = tx.send(MdnsEvent::Removed { instance }).await;
            }
        }
        _ => {}
    }
}

struct ParsedAppData {
    name: String,
    port: u16,
    device_type: u32,
}

fn parse_app_data(encoded: &[u8]) -> Option<ParsedAppData> {
    let data = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .ok()?;
    if data.len() < 7 {
        return None;
    }
    let flags = u16::from_be_bytes([data[0], data[1]]);
    let mut offset = 7;
    for (bit, width) in [(0, 2), (1, 2), (2, 3)] {
        if flags & (1 << bit) != 0 {
            offset += width;
        }
    }
    let mut name = String::new();
    let mut port = 0u16;
    while offset + 2 <= data.len() {
        let kind = data[offset];
        let len = data[offset + 1] as usize;
        offset += 2;
        let value = data.get(offset..offset + len)?;
        if kind == 2 {
            name = String::from_utf8_lossy(value).into_owned();
        }
        if kind == 10 && len >= 3 && value[0] & 1 != 0 {
            port = u16::from_be_bytes([value[1], value[2]]);
        }
        offset += len;
    }
    if port == 0 {
        return None;
    }
    Some(ParsedAppData {
        name,
        port,
        device_type: data[2] as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_lyra_app_data_extracts_name_port_and_device_type() {
        let mut raw = vec![0x00, 0x00, 0x03, 0, 0, 0, 0];
        let name = b"Xiaomi 14";
        raw.push(2);
        raw.push(name.len() as u8);
        raw.extend_from_slice(name);
        raw.push(10);
        raw.push(3);
        raw.push(0x01);
        raw.extend_from_slice(&34886u16.to_be_bytes());
        let encoded = STANDARD.encode(&raw);
        let parsed = parse_app_data(encoded.as_bytes()).unwrap();
        assert_eq!(parsed.name, "Xiaomi 14");
        assert_eq!(parsed.port, 34886);
        assert_eq!(parsed.device_type, 3);
    }

    #[test]
    fn wireless_interfaces_in_filters_virtual_wired_and_monitor() {
        let root = std::env::temp_dir().join(format!(
            "hyperclix-sysnet-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mk = |name: &str, has_phy: bool, kind: &str| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            if has_phy {
                std::fs::create_dir_all(dir.join("phy80211")).unwrap();
            }
            std::fs::write(dir.join("type"), format!("{kind}\n")).unwrap();
        };
        mk("eth0", false, "1");
        mk("hcp2p0", true, "1");
        mk("p2p-dev-wlp1s0", true, "1");
        mk("mon0", true, "803");
        mk("wlp1s0", true, "1");
        mk("wlan0", true, "1");
        assert_eq!(wireless_interfaces_in(&root), vec!["wlan0", "wlp1s0"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn same_ipv4_subnet_matches_24_16_and_custom_masks() {
        // Same /24
        assert!(same_ipv4_subnet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 168, 1, 200),
        ));
        // Different /24
        assert!(!same_ipv4_subnet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 168, 2, 200),
        ));
        // Same /16
        assert!(same_ipv4_subnet(
            Ipv4Addr::new(172, 16, 1, 5),
            Ipv4Addr::new(255, 255, 0, 0),
            Ipv4Addr::new(172, 16, 250, 99),
        ));
        // Different /16
        assert!(!same_ipv4_subnet(
            Ipv4Addr::new(172, 16, 1, 5),
            Ipv4Addr::new(255, 255, 0, 0),
            Ipv4Addr::new(172, 17, 1, 5),
        ));
        // Non-byte-aligned /20 (10.1.0.0 - 10.1.15.255)
        assert!(same_ipv4_subnet(
            Ipv4Addr::new(10, 1, 0, 5),
            Ipv4Addr::new(255, 255, 240, 0),
            Ipv4Addr::new(10, 1, 15, 254),
        ));
        assert!(!same_ipv4_subnet(
            Ipv4Addr::new(10, 1, 0, 5),
            Ipv4Addr::new(255, 255, 240, 0),
            Ipv4Addr::new(10, 1, 16, 1),
        ));
        // Reject zero mask, loopback, and unspecified addresses
        assert!(!same_ipv4_subnet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(10, 0, 0, 1),
        ));
        assert!(!same_ipv4_subnet(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(255, 0, 0, 0),
            Ipv4Addr::new(127, 0, 0, 2),
        ));
        assert!(!same_ipv4_subnet(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::UNSPECIFIED,
        ));
    }

    #[test]
    fn select_local_ip_prefers_matching_preferred_or_most_specific_subnet() {
        let candidates = [
            (Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(255, 255, 0, 0)),
            (Ipv4Addr::new(10, 0, 5, 10), Ipv4Addr::new(255, 255, 255, 0)),
            (
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(255, 255, 255, 0),
            ),
            (
                Ipv4Addr::new(192, 168, 1, 20),
                Ipv4Addr::new(255, 255, 255, 0),
            ),
        ];

        // Prefers preferred_local_ip when it shares the peer's subnet
        assert_eq!(
            select_local_ip_for_peer(
                Ipv4Addr::new(192, 168, 1, 99),
                Some(Ipv4Addr::new(192, 168, 1, 20)),
                &candidates,
            ),
            Some(Ipv4Addr::new(192, 168, 1, 20))
        );

        // Falls back to matching local interface when preferred_local_ip is in a different subnet
        assert_eq!(
            select_local_ip_for_peer(
                Ipv4Addr::new(192, 168, 1, 99),
                Some(Ipv4Addr::new(10, 0, 0, 5)),
                &candidates,
            ),
            Some(Ipv4Addr::new(192, 168, 1, 10))
        );

        // Prefers more specific /24 over /16 when preferred is None
        assert_eq!(
            select_local_ip_for_peer(Ipv4Addr::new(10, 0, 5, 42), None, &candidates),
            Some(Ipv4Addr::new(10, 0, 5, 10))
        );

        // Still matches /16 when /24 does not match
        assert_eq!(
            select_local_ip_for_peer(Ipv4Addr::new(10, 0, 8, 42), None, &candidates),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );

        // Returns None when peer is in an unrelated subnet
        assert_eq!(
            select_local_ip_for_peer(
                Ipv4Addr::new(192, 168, 99, 10),
                Some(Ipv4Addr::new(192, 168, 1, 10)),
                &candidates,
            ),
            None
        );
    }

    #[test]
    fn find_local_ip_excludes_virtual_container_vpn_and_down_interfaces() {
        let root = std::env::temp_dir().join(format!(
            "hyperclix-lanfilter-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mk_state = |name: &str, state: &str| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("operstate"), format!("{state}\n")).unwrap();
        };
        mk_state("docker0", "up");
        mk_state("br-1234abcd", "up");
        mk_state("virbr0", "up");
        mk_state("veth0123", "up");
        mk_state("hcp2p0", "up");
        mk_state("tun0", "unknown");
        mk_state("tap0", "up");
        mk_state("wg0", "unknown");
        mk_state("tailscale0", "unknown");
        mk_state("zt0", "up");
        mk_state("cni0", "up");
        mk_state("flannel.1", "up");
        mk_state("podman0", "up");
        mk_state("eth0", "down");
        mk_state("wlan0", "up");

        let mask24 = Ipv4Addr::new(255, 255, 255, 0);
        let mask16 = Ipv4Addr::new(255, 255, 0, 0);
        let raw = vec![
            (
                "lo".into(),
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(255, 0, 0, 0),
            ),
            ("docker0".into(), Ipv4Addr::new(172, 17, 0, 1), mask16),
            ("br-1234abcd".into(), Ipv4Addr::new(172, 18, 0, 1), mask16),
            ("virbr0".into(), Ipv4Addr::new(192, 168, 122, 1), mask24),
            ("veth0123".into(), Ipv4Addr::new(172, 19, 0, 2), mask16),
            ("hcp2p0".into(), Ipv4Addr::new(192, 168, 49, 2), mask24),
            ("tun0".into(), Ipv4Addr::new(10, 10, 0, 2), mask24),
            ("tap0".into(), Ipv4Addr::new(10, 11, 0, 2), mask24),
            ("wg0".into(), Ipv4Addr::new(10, 12, 0, 2), mask24),
            ("tailscale0".into(), Ipv4Addr::new(100, 64, 0, 2), mask16),
            ("zt0".into(), Ipv4Addr::new(10, 147, 0, 2), mask24),
            ("cni0".into(), Ipv4Addr::new(10, 88, 0, 1), mask16),
            ("flannel.1".into(), Ipv4Addr::new(10, 244, 0, 1), mask24),
            ("podman0".into(), Ipv4Addr::new(10, 89, 0, 1), mask24),
            ("eth0".into(), Ipv4Addr::new(192, 168, 1, 50), mask24),
            ("wlan0".into(), Ipv4Addr::new(192, 168, 1, 10), mask24),
            // No operstate file present -> allowed when name is not excluded
            ("enp3s0".into(), Ipv4Addr::new(10, 0, 0, 5), mask24),
        ];

        // Docker / bridge / hcp2p / VPN / container interfaces must all be excluded.
        assert_eq!(
            find_local_ip_in_subnet_from(Ipv4Addr::new(172, 17, 0, 9), None, raw.clone(), &root),
            None
        );
        assert_eq!(
            find_local_ip_in_subnet_from(Ipv4Addr::new(172, 18, 0, 9), None, raw.clone(), &root),
            None
        );
        assert_eq!(
            find_local_ip_in_subnet_from(Ipv4Addr::new(192, 168, 49, 1), None, raw.clone(), &root),
            None
        );
        assert_eq!(
            find_local_ip_in_subnet_from(Ipv4Addr::new(10, 12, 0, 9), None, raw.clone(), &root),
            None
        );
        assert_eq!(
            find_local_ip_in_subnet_from(Ipv4Addr::new(100, 64, 0, 9), None, raw.clone(), &root),
            None
        );
        assert_eq!(
            find_local_ip_in_subnet_from(Ipv4Addr::new(10, 89, 0, 9), None, raw.clone(), &root),
            None
        );

        // Down interface eth0 (192.168.1.50) must be ignored even if preferred; up wlan0 wins.
        assert_eq!(
            find_local_ip_in_subnet_from(
                Ipv4Addr::new(192, 168, 1, 99),
                Some(Ipv4Addr::new(192, 168, 1, 50)),
                raw.clone(),
                &root,
            ),
            Some(Ipv4Addr::new(192, 168, 1, 10))
        );

        // Interface without an operstate sysfs file is kept.
        assert_eq!(
            find_local_ip_in_subnet_from(Ipv4Addr::new(10, 0, 0, 42), None, raw.clone(), &root),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );

        let kept_names: Vec<String> = filter_lan_candidates(raw, &root)
            .into_iter()
            .map(|(name, _, _)| name)
            .collect();
        assert_eq!(kept_names, vec!["enp3s0", "wlan0"]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn filter_lan_candidates_excludes_arbitrary_named_tun_tap_and_prefers_physical_nics() {
        let root = std::env::temp_dir().join(format!(
            "hyperclix-sysfs-tun-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mk_iface = |name: &str, kind: &str, state: &str, is_tun: bool, is_physical: bool| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("type"), format!("{kind}\n")).unwrap();
            std::fs::write(dir.join("operstate"), format!("{state}\n")).unwrap();
            if is_tun {
                std::fs::write(dir.join("tun_flags"), "0x1001\n").unwrap();
            }
            if is_physical {
                std::fs::create_dir_all(dir.join("device")).unwrap();
            }
        };

        // Real-world proxy / mesh TUN/TAP interfaces with arbitrary names (no "tun"/"wg" prefix)
        mk_iface("Mihomo", "65534", "unknown", true, false);
        mk_iface("easytier0", "65534", "unknown", true, false);
        mk_iface("MetaTap", "1", "up", true, false);
        // Virtual Ethernet (no `device` symlink) with alphabetically earlier name
        mk_iface("aeth0", "1", "up", false, false);
        // Physical Wi-Fi NIC (`device` symlink present)
        mk_iface("wlp1s0", "1", "up", false, true);
        // Physical Ethernet carrying link-local & RFC 2544 addresses (must be filtered by IP)
        mk_iface("enp2s0", "1", "up", false, true);

        let mask24 = Ipv4Addr::new(255, 255, 255, 0);
        let mask30 = Ipv4Addr::new(255, 255, 255, 252);
        let raw = vec![
            ("Mihomo".into(), Ipv4Addr::new(198, 18, 0, 1), mask30),
            ("easytier0".into(), Ipv4Addr::new(10, 66, 0, 2), mask24),
            ("MetaTap".into(), Ipv4Addr::new(10, 77, 0, 2), mask24),
            ("aeth0".into(), Ipv4Addr::new(192, 168, 50, 2), mask24),
            ("wlp1s0".into(), Ipv4Addr::new(10, 10, 0, 130), mask24),
            ("enp2s0".into(), Ipv4Addr::new(169, 254, 10, 5), mask24),
            ("enp2s0".into(), Ipv4Addr::new(198, 19, 0, 5), mask24),
        ];

        let kept: Vec<(String, Ipv4Addr)> = filter_lan_candidates(raw, &root)
            .into_iter()
            .map(|(name, ip, _)| (name, ip))
            .collect();
        // Physical `wlp1s0` must sort ahead of virtual `aeth0`, while Mihomo/easytier0/MetaTap/link-local/fake-IP are dropped.
        assert_eq!(
            kept,
            vec![
                ("wlp1s0".into(), Ipv4Addr::new(10, 10, 0, 130)),
                ("aeth0".into(), Ipv4Addr::new(192, 168, 50, 2)),
            ]
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn excludes_p2p_softap_subnet_and_prefers_non_wlan_on_same_subnet() {
        assert!(!is_usable_lan_ipv4(Ipv4Addr::new(192, 168, 49, 228)));
        assert!(is_usable_lan_ipv4(Ipv4Addr::new(192, 168, 5, 7)));
        let root = std::env::temp_dir().join(format!(
            "hyperclix-nonwlan-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mask24 = Ipv4Addr::new(255, 255, 255, 0);
        let raw = vec![
            ("WLAN".into(), Ipv4Addr::new(192, 168, 5, 35), mask24),
            ("以太网 3".into(), Ipv4Addr::new(192, 168, 5, 7), mask24),
        ];
        assert_eq!(
            prefer_other_interface_in_subnet_from(
                Ipv4Addr::new(192, 168, 5, 36),
                Ipv4Addr::new(192, 168, 5, 35),
                "WLAN",
                raw.clone(),
                &root,
            ),
            Some(Ipv4Addr::new(192, 168, 5, 7))
        );
        assert_eq!(
            prefer_other_interface_in_subnet_from(
                Ipv4Addr::new(192, 168, 5, 36),
                Ipv4Addr::new(192, 168, 5, 7),
                "WLAN",
                raw,
                &root,
            ),
            None
        );
        // Wi-Fi-only host keeps None.
        assert_eq!(
            prefer_other_interface_in_subnet_from(
                Ipv4Addr::new(192, 168, 5, 36),
                Ipv4Addr::new(192, 168, 5, 35),
                "WLAN",
                vec![("WLAN".into(), Ipv4Addr::new(192, 168, 5, 35), mask24)],
                &root,
            ),
            None
        );
    }

    #[test]
    fn parse_default_routes_filters_flags_mask_and_sorts_by_metric() {
        let gw_hex = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
        let table = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             wlan0\t00000000\t{gw_wifi}\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{gw_eth}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             tun0\t00000000\t{gw_fake}\t0003\t0\t0\t50\t00000000\t0\t0\t0\n\
             wlan0\t00000000\t{gw_wifi}\t0001\t0\t0\t10\t00000000\t0\t0\t0\n\
             wlan0\t00000000\t{gw_wifi}\t0003\t0\t0\t10\t00FFFFFF\t0\t0\t0\n\
             wlan0\t002BA8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n",
            gw_wifi = gw_hex(Ipv4Addr::new(192, 168, 43, 1)),
            gw_eth = gw_hex(Ipv4Addr::new(192, 168, 1, 1)),
            gw_fake = gw_hex(Ipv4Addr::new(198, 18, 0, 1)),
        );
        let routes = parse_default_routes(&table);
        assert_eq!(
            routes,
            vec![
                DefaultRoute {
                    iface: "eth0".into(),
                    gateway: Ipv4Addr::new(192, 168, 1, 1),
                    metric: 100,
                },
                DefaultRoute {
                    iface: "wlan0".into(),
                    gateway: Ipv4Addr::new(192, 168, 43, 1),
                    metric: 600,
                },
            ]
        );
    }

    #[test]
    fn select_default_gateway_prefers_selected_nic_and_skips_vpn() {
        let root = std::env::temp_dir().join(format!(
            "hyperclix-sysfs-gw-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mk_iface = |name: &str, kind: &str, state: &str, is_tun: bool, is_physical: bool| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("type"), format!("{kind}\n")).unwrap();
            std::fs::write(dir.join("operstate"), format!("{state}\n")).unwrap();
            if is_tun {
                std::fs::write(dir.join("tun_flags"), "0x1001\n").unwrap();
            }
            if is_physical {
                std::fs::create_dir_all(dir.join("device")).unwrap();
            }
        };

        mk_iface("tun0", "65534", "unknown", true, false);
        mk_iface("enp3s0", "1", "up", false, true);
        mk_iface("wlan0", "1", "up", false, true);

        let routes = vec![
            DefaultRoute {
                iface: "tun0".into(),
                gateway: Ipv4Addr::new(10, 8, 0, 1),
                metric: 50,
            },
            DefaultRoute {
                iface: "enp3s0".into(),
                gateway: Ipv4Addr::new(192, 168, 1, 1),
                metric: 100,
            },
            DefaultRoute {
                iface: "wlan0".into(),
                gateway: Ipv4Addr::new(192, 168, 43, 1),
                metric: 600,
            },
        ];
        let mask24 = Ipv4Addr::new(255, 255, 255, 0);
        let raw = vec![
            ("tun0".into(), Ipv4Addr::new(10, 8, 0, 2), mask24),
            ("enp3s0".into(), Ipv4Addr::new(192, 168, 1, 10), mask24),
            ("wlan0".into(), Ipv4Addr::new(192, 168, 43, 100), mask24),
        ];

        assert_eq!(
            select_default_gateway_from(
                &routes,
                Some(Ipv4Addr::new(192, 168, 43, 100)),
                raw.clone(),
                &root
            ),
            Some((
                Ipv4Addr::new(192, 168, 43, 100),
                Ipv4Addr::new(192, 168, 43, 1)
            ))
        );
        assert_eq!(
            select_default_gateway_from(&routes, None, raw, &root),
            Some((
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(192, 168, 1, 1)
            ))
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn gateway_in_list_matches_common_personal_hotspot_subnets() {
        // (PC address on the hotspot interface, phone acting as gateway)
        let hotspots = [
            // Android personal hotspot.
            (
                Ipv4Addr::new(192, 168, 43, 100),
                Ipv4Addr::new(192, 168, 43, 1),
            ),
            // Windows Internet Connection Sharing / mobile hotspot host.
            (
                Ipv4Addr::new(192, 168, 137, 100),
                Ipv4Addr::new(192, 168, 137, 1),
            ),
            // iPhone personal hotspot (172.20.10.0/28, clients .2-.14).
            (Ipv4Addr::new(172, 20, 10, 2), Ipv4Addr::new(172, 20, 10, 1)),
            // Xiaomi hotspot / router-style 192.168.x.1 gateways.
            (
                Ipv4Addr::new(192, 168, 31, 100),
                Ipv4Addr::new(192, 168, 31, 1),
            ),
            (
                Ipv4Addr::new(192, 168, 123, 100),
                Ipv4Addr::new(192, 168, 123, 1),
            ),
        ];
        for (local_ip, gateway) in hotspots {
            assert!(
                is_gateway_in_list(local_ip, gateway, &[(local_ip, gateway)]),
                "hotspot gateway {gateway} for local {local_ip} must match"
            );
            // A neighbouring hotspot client is not the gateway.
            let mut client = gateway.octets();
            client[3] = client[3].saturating_add(50);
            assert!(!is_gateway_in_list(
                local_ip,
                Ipv4Addr::from(client),
                &[(local_ip, gateway)]
            ));
        }
    }

    #[test]
    fn gateway_in_list_requires_gateway_on_the_same_interface() {
        // Ethernet + WLAN hotspot + VPN virtual adapter coexisting, each with
        // its own default gateway record.
        let eth_local = Ipv4Addr::new(192, 168, 1, 10);
        let eth_gateway = Ipv4Addr::new(192, 168, 1, 1);
        let wlan_local = Ipv4Addr::new(192, 168, 43, 100);
        let wlan_gateway = Ipv4Addr::new(192, 168, 43, 1);
        let vpn_local = Ipv4Addr::new(10, 8, 0, 2);
        let vpn_gateway = Ipv4Addr::new(10, 8, 0, 1);
        let gateways = [
            (vpn_local, vpn_gateway),
            (eth_local, eth_gateway),
            (wlan_local, wlan_gateway),
        ];

        // Hit: peer is the gateway of the interface owning local_ip, even
        // when it is not the first / lowest-metric record in the list.
        assert!(is_gateway_in_list(wlan_local, wlan_gateway, &gateways));
        assert!(is_gateway_in_list(eth_local, eth_gateway, &gateways));

        // Miss: the same gateway IP belongs to a different interface, so a
        // phone reachable via Ethernet is not that interface's gateway.
        assert!(!is_gateway_in_list(eth_local, wlan_gateway, &gateways));
        assert!(!is_gateway_in_list(wlan_local, vpn_gateway, &gateways));
        assert!(!is_gateway_in_list(vpn_local, eth_gateway, &gateways));

        // Miss: peer is an ordinary LAN client, not any recorded gateway.
        assert!(!is_gateway_in_list(
            eth_local,
            Ipv4Addr::new(192, 168, 1, 50),
            &gateways
        ));
        assert!(!is_gateway_in_list(
            wlan_local,
            Ipv4Addr::new(192, 168, 43, 2),
            &gateways
        ));

        // Miss: no gateway records at all (e.g. route table unreadable).
        assert!(!is_gateway_in_list(wlan_local, wlan_gateway, &[]));
    }

    #[test]
    fn gateway_in_list_rejects_self_and_unusable_addresses() {
        let local_ip = Ipv4Addr::new(192, 168, 43, 100);
        let gateway = Ipv4Addr::new(192, 168, 43, 1);
        // Peer == local address never counts, even if listed as a gateway.
        assert!(!is_gateway_in_list(
            local_ip,
            local_ip,
            &[(local_ip, local_ip)]
        ));
        // Loopback / unspecified peers never count.
        assert!(!is_gateway_in_list(
            local_ip,
            Ipv4Addr::LOCALHOST,
            &[(local_ip, Ipv4Addr::LOCALHOST)]
        ));
        assert!(!is_gateway_in_list(
            local_ip,
            Ipv4Addr::UNSPECIFIED,
            &[(local_ip, Ipv4Addr::UNSPECIFIED)]
        ));
        // The temporary Wi-Fi Direct subnet (192.168.49.0/24) is excluded.
        let p2p_local = Ipv4Addr::new(192, 168, 49, 2);
        let p2p_gateway = Ipv4Addr::new(192, 168, 49, 1);
        assert!(!is_gateway_in_list(
            p2p_local,
            p2p_gateway,
            &[(p2p_local, p2p_gateway)]
        ));
        // Sanity: the ordinary hotspot pair still matches.
        assert!(is_gateway_in_list(
            local_ip,
            gateway,
            &[(local_ip, gateway)]
        ));
    }

    #[test]
    fn discovered_peer_ip_rejects_public_and_allows_rfc1918_and_fake_ip() {
        assert!(is_allowed_discovered_peer_ipv4(Ipv4Addr::new(
            192, 168, 1, 5
        )));
        assert!(is_allowed_discovered_peer_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_allowed_discovered_peer_ipv4(Ipv4Addr::new(
            172, 16, 5, 1
        )));
        assert!(is_allowed_discovered_peer_ipv4(Ipv4Addr::new(
            198, 18, 0, 4
        )));
        assert!(!is_allowed_discovered_peer_ipv4(Ipv4Addr::new(
            192, 168, 49, 1
        )));
        assert!(!is_allowed_discovered_peer_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_allowed_discovered_peer_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_allowed_discovered_peer_ipv4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn watcher_limiter_dedups_and_caps_instances_and_rate() {
        let mut limiter = WatcherLimiter::new();
        let now = std::time::Instant::now();
        let ep0 = DeviceEndpoint::new(
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(192, 168, 1, 10),
            34886,
        );
        let mut first = ep0.clone();
        first.instance = "dev-0".into();
        assert!(limiter.allow_upsert(&first, now));
        // Duplicate upsert within dedup window is suppressed.
        assert!(!limiter.allow_upsert(&first, now + Duration::from_millis(50)));
        // After dedup window it passes.
        assert!(limiter.allow_upsert(&first, now + Duration::from_millis(300)));

        // Fill up to MAX_DISCOVERED_DEVICES across multiple seconds, then ensure new instance is rejected.
        for i in 1..MAX_DISCOVERED_DEVICES {
            let mut ep = ep0.clone();
            ep.instance = format!("dev-{i}");
            let t = now + Duration::from_secs(2 + (i as u64 / 32));
            assert!(limiter.allow_upsert(&ep, t));
        }
        let mut overflow = ep0;
        overflow.instance = "dev-overflow".into();
        assert!(!limiter.allow_upsert(&overflow, now + Duration::from_secs(20)));
    }

    #[test]
    fn encode_and_parse_app_data_round_trip_with_utf8_truncation() {
        let encoded = encode_app_data("我的电脑\n\tPC", DEFAULT_ADVERTISE_PORT, 1);
        let parsed = parse_app_data(encoded.as_bytes()).unwrap();
        assert_eq!(parsed.name, "我的电脑PC");
        assert_eq!(parsed.port, DEFAULT_ADVERTISE_PORT);
        assert_eq!(parsed.device_type, 1);

        // Long UTF-8 string must truncate cleanly on a char boundary <= 64 bytes.
        let long_name = "小米".repeat(30);
        let encoded_long = encode_app_data(&long_name, 34886, 1);
        let parsed_long = parse_app_data(encoded_long.as_bytes()).unwrap();
        assert!(parsed_long.name.len() <= MAX_APP_DATA_NAME_BYTES);
        assert_eq!(parsed_long.port, 34886);
    }

    #[test]
    fn sanitize_mdns_instance_id_produces_valid_dns_label() {
        assert_eq!(
            sanitize_mdns_instance_id("MIHC_Alice.PC!! 2026--"),
            "mihc-alice-pc-2026"
        );
        assert_eq!(sanitize_mdns_instance_id("...   "), "mi-hyperconnect");
        let very_long = "A".repeat(120);
        assert_eq!(
            sanitize_mdns_instance_id(&very_long).len(),
            MAX_MDNS_INSTANCE_LEN
        );
    }

    #[test]
    fn build_service_info_rejects_zero_port_and_embeds_app_data() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let zero = MdnsAdvertisement {
            instance_id: "mihc-test".into(),
            device_name: "TestPC".into(),
            device_type: 1,
            port: 0,
        };
        assert!(build_service_info(&zero, ip).is_err());

        let valid = MdnsAdvertisement {
            instance_id: "mihc-Test_1".into(),
            device_name: "我的电脑".into(),
            device_type: 1,
            port: DEFAULT_ADVERTISE_PORT,
        };
        let info = build_service_info(&valid, ip).unwrap();
        assert_eq!(info.get_fullname(), "mihc-test-1._lyra-mdns._udp.local.");
        assert_eq!(info.get_port(), DEFAULT_ADVERTISE_PORT);
        let app_data = info
            .get_properties()
            .get_property_val_str("AppData")
            .expect("AppData TXT property missing");
        let parsed = parse_app_data(app_data.as_bytes()).unwrap();
        assert_eq!(parsed.name, "我的电脑");
        assert_eq!(parsed.port, DEFAULT_ADVERTISE_PORT);
        assert_eq!(parsed.device_type, 1);
    }

    #[test]
    fn resolve_service_info_skips_active_self_instance_across_dual_nics() {
        let nic_a = Ipv4Addr::new(192, 168, 5, 7);
        let nic_b = Ipv4Addr::new(192, 168, 5, 35);
        let advert = MdnsAdvertisement {
            instance_id: "mihc-self-dualnic".into(),
            device_name: "MyPC".into(),
            device_type: 1,
            port: DEFAULT_ADVERTISE_PORT,
        };
        let info = build_service_info(&advert, nic_b).unwrap();
        let lower = info.get_fullname().to_lowercase();
        // Before registering as active self, another NIC sees it.
        assert!(resolve_service_info(&info, nic_a).is_some());
        crate::common::lock_or_recover(&ACTIVE_SELF_FULLNAMES, "discovery.active_self_fullnames")
            .insert(lower.clone());
        // Once registered as active self, even a different NIC must ignore it (D-01).
        let rejected = resolve_service_info(&info, nic_a);
        crate::common::lock_or_recover(&ACTIVE_SELF_FULLNAMES, "discovery.active_self_fullnames")
            .remove(&lower);
        assert!(rejected.is_none());
    }

    #[test]
    fn interface_debounce_absorbs_transient_flap_and_commits_stable_change() {
        let mut deb = InterfaceDebounce::default();
        let ip_a = vec![Ipv4Addr::new(192, 168, 1, 10)];
        let ip_b = vec![Ipv4Addr::new(192, 168, 1, 20)];
        let empty: Vec<Ipv4Addr> = Vec::new();
        let t0 = std::time::Instant::now();

        // Transient 200ms flap: [IP_A] -> [] -> [IP_A] must NOT trigger rebuild.
        assert!(!deb.evaluate(&ip_a, &empty, t0, false, false));
        assert!(!deb.evaluate(&ip_a, &empty, t0 + Duration::from_millis(200), false, false));
        assert!(!deb.evaluate(&ip_a, &ip_a, t0 + Duration::from_millis(250), false, false));

        // Stable IP change: [IP_A] -> [IP_B] triggers once after INTERFACE_CHANGE_DEBOUNCE.
        let t1 = t0 + Duration::from_secs(1);
        assert!(!deb.evaluate(&ip_a, &ip_b, t1, false, false));
        assert!(!deb.evaluate(&ip_a, &ip_b, t1 + Duration::from_millis(299), false, false));
        assert!(deb.evaluate(&ip_a, &ip_b, t1 + INTERFACE_CHANGE_DEBOUNCE, false, false));

        // Stable drop to empty: requires EMPTY_INTERFACE_DEBOUNCE (2s).
        let t2 = t1 + Duration::from_secs(2);
        assert!(!deb.evaluate(&ip_b, &empty, t2, false, false));
        assert!(!deb.evaluate(&ip_b, &empty, t2 + Duration::from_secs(1), false, false));
        assert!(deb.evaluate(&ip_b, &empty, t2 + EMPTY_INTERFACE_DEBOUNCE, false, false));

        // Force/rebind bypasses debounce immediately.
        assert!(deb.evaluate(&ip_b, &empty, t2, true, false));
        assert!(deb.evaluate(&ip_b, &ip_b, t2, false, true));
    }
}
