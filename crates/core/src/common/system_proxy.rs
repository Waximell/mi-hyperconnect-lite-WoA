//! Windows system-proxy detection shared by the updater and the Xiaomi
//! login HTTP client.
//!
//! Only the per-user Internet Settings registry values are read
//! (`ProxyEnable` / `ProxyServer`); environment variables are deliberately
//! left to the HTTP client / caller. Non-Windows platforms return `None`.

/// Parses a Windows `ProxyServer` registry value into an HTTP/HTTPS/SOCKS
/// proxy URL usable by reqwest. Handles both the plain `host:port` form and
/// the per-scheme `http=host:port;https=host:port;socks=host:port` form
/// (preferring `https`, then `http`, then `socks`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_windows_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (default_scheme, candidate) = if trimmed.contains(';') || trimmed.contains('=') {
        let find_scheme = |target: &str| {
            trimmed.split(';').find_map(|entry| {
                let (k, v) = entry.trim().split_once('=')?;
                k.trim().eq_ignore_ascii_case(target).then_some(v.trim())
            })
        };
        if let Some(v) = find_scheme("https") {
            ("http", v)
        } else if let Some(v) = find_scheme("http") {
            ("http", v)
        } else {
            ("socks5h", find_scheme("socks")?)
        }
    } else {
        ("http", trimmed)
    };
    if candidate.is_empty() {
        return None;
    }
    if let Some((scheme, _rest)) = candidate.split_once("://") {
        if matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "socks5" | "socks5h" | "socks4" | "socks4a"
        ) {
            Some(candidate.to_owned())
        } else {
            None
        }
    } else {
        Some(format!("{default_scheme}://{candidate}"))
    }
}

/// Returns the Windows per-user system proxy as an `http(s)://` URL, or
/// `None` when the proxy is disabled, unset, unusable, or the platform is
/// not Windows.
#[cfg(target_os = "windows")]
pub fn windows_system_proxy() -> Option<String> {
    const HKEY_CURRENT_USER: isize = -2_147_483_647;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut u8,
            pcb_data: *mut u32,
        ) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let sub_key = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide("ProxyEnable");
    let mut enabled: u32 = 0;
    let mut enable_size: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: Output buffer matches `enable_size` (4 bytes) and strings are NUL-terminated UTF-16.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            enable_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut enabled as *mut u32).cast::<u8>(),
            &mut enable_size,
        )
    };
    if rc != 0 || enabled == 0 {
        return None;
    }

    let server_name = to_wide("ProxyServer");
    let mut buf = vec![0u16; 512];
    let mut buf_bytes: u32 = (buf.len() * 2) as u32;
    // SAFETY: Output buffer has `buf_bytes` writable bytes and strings are NUL-terminated UTF-16.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            server_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<u8>(),
            &mut buf_bytes,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = (buf_bytes as usize / 2).min(buf.len());
    let slice = &buf[..len];
    let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let raw = String::from_utf16_lossy(&slice[..nul]);
    parse_windows_proxy_server(&raw)
}

/// Non-Windows platforms have no Internet Settings registry proxy.
#[cfg(not(target_os = "windows"))]
pub fn windows_system_proxy() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_windows_proxy_formats() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_owned())
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:1080;https=127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_owned())
        );
        assert_eq!(
            parse_windows_proxy_server("socks=127.0.0.1:10808"),
            Some("socks5h://127.0.0.1:10808".to_owned())
        );
        assert_eq!(
            parse_windows_proxy_server("socks5://127.0.0.1:1080"),
            Some("socks5://127.0.0.1:1080".to_owned())
        );
        assert_eq!(parse_windows_proxy_server("ftp://127.0.0.1:21"), None);
        assert_eq!(parse_windows_proxy_server(""), None);
        assert_eq!(
            parse_windows_proxy_server("http://127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_owned())
        );
    }
}
