//! In-app Windows Defender Firewall inbound rule configuration via native COM API
//! (`INetFwPolicy2` / `INetFwRule`) + self-elevation (`--configure-firewall`).
//!
//! Avoids spawning `powershell.exe` or `cmd.exe` with hidden/encoded command lines
//! so antivirus heuristics (e.g. Kaspersky PDM) do not flag firewall setup as a script dropper.

use std::io::Write;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallOutcome {
    Configured,
    Cancelled,
    Failed(String),
}

#[cfg(any(windows, test))]
const MAX_ERR_DETAIL_BYTES: usize = 1024;

/// Write elevated COM failure detail into a caller-pre-created regular file so the
/// non-elevated GUI parent can display and log the exact HRESULT/step in `windows_subsystem = "windows"` builds.
pub fn write_elevated_error_file(path: &Path, err: &str) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
    {
        let _ = file.write_all(err.as_bytes());
        let _ = file.flush();
    }
}

#[cfg(any(windows, test))]
fn read_elevated_error_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let slice = &bytes[..bytes.len().min(MAX_ERR_DETAIL_BYTES)];
    let text = String::from_utf8_lossy(slice).trim().to_owned();
    if text.is_empty() { None } else { Some(text) }
}

#[cfg(any(windows, test))]
fn format_elevated_args(err_file: Option<&Path>) -> String {
    match err_file {
        Some(path) => {
            let escaped = strip_verbatim_prefix(&path.to_string_lossy()).replace('"', "");
            format!("--configure-firewall --configure-firewall-err \"{escaped}\"")
        }
        None => "--configure-firewall".to_owned(),
    }
}

#[cfg(windows)]
fn create_elevated_error_file() -> Option<PathBuf> {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..4 {
        let name = format!("mi-hc-fw-err-{pid}-{}.txt", uuid::Uuid::new_v4().simple());
        let path = dir.join(name);
        if std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .is_ok()
        {
            return Some(path);
        }
    }
    None
}

#[cfg(windows)]
struct TempFileGuard(Option<PathBuf>);

#[cfg(windows)]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(any(windows, test))]
const RULE_NAMES: [&str; 4] = [
    "MiHyperConnectLite-Rust-TCP",
    "MiHyperConnectLite-Rust-UDP",
    "MiHyperConnectLite-Rust-P2P-TCP",
    "MiHyperConnectLite-Rust-P2P-UDP",
];

#[cfg(any(windows, test))]
const RULE_DESCRIPTION: &str =
    "Allow inbound local-subnet TCP/UDP for Mi HyperConnect Lite (LAN, Hotspot, Wi-Fi Direct)";

#[cfg(any(windows, test))]
fn strip_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        path.to_owned()
    }
}

#[cfg(windows)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallInspection {
    pub has_tcp_allow: bool,
    pub has_udp_allow: bool,
    pub blocking_rules: Vec<String>,
}

#[cfg(windows)]
fn expand_env_vars(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ExpandEnvironmentStringsW(lp_src: *const u16, lp_dst: *mut u16, n_size: u32) -> u32;
    }
    let wide: Vec<u16> = OsStr::new(raw)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: First call queries required buffer size in UTF-16 code units.
    let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 || needed > 32_768 {
        return raw.to_owned();
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` has capacity `needed` UTF-16 code units.
    let written = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), buf.as_mut_ptr(), needed) };
    if written == 0 || written > needed {
        return raw.to_owned();
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[cfg(windows)]
fn normalize_fw_app_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let expanded = expand_env_vars(trimmed);
    let stripped = strip_verbatim_prefix(&expanded);
    let resolved = std::fs::canonicalize(&stripped)
        .map(|p| strip_verbatim_prefix(&p.to_string_lossy()))
        .unwrap_or(stripped);
    resolved.replace('/', "\\").to_ascii_lowercase()
}

/// Enumerates Windows Firewall rules via `INetFwRules::_NewEnum` to inspect active inbound
/// Allow/Block rules matching `exe_norm` (lowercased, verbatim-stripped).
#[cfg(windows)]
fn inspect_rules_for_exe(
    rules: &windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules,
    exe_norm: &str,
) -> FirewallInspection {
    use windows::{
        Win32::{
            Foundation::VARIANT_TRUE,
            NetworkManagement::WindowsFirewall::{
                INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_RULE_DIR_IN,
            },
            System::{Com::IDispatch, Ole::IEnumVARIANT},
        },
        core::{IUnknown, Interface, VARIANT},
    };

    const IPPROTO_ANY: i32 = 256;
    const IPPROTO_TCP: i32 = 6;
    const IPPROTO_UDP: i32 = 17;

    let mut out = FirewallInspection::default();
    // SAFETY: `rules` is a valid `INetFwRules` COM interface pointer.
    let Ok(unk) = (unsafe { rules._NewEnum() }) else {
        return out;
    };
    let Ok(enum_var) = unk.cast::<IEnumVARIANT>() else {
        return out;
    };

    for _ in 0..8192 {
        let mut batch = [VARIANT::default()];
        let mut fetched = 0u32;
        // SAFETY: `batch` is a valid 1-element `VARIANT` slice and `fetched` is writable.
        let hr = unsafe { enum_var.Next(&mut batch, &mut fetched) };
        if hr.is_err() || fetched == 0 {
            break;
        }
        // `INetFwRules::_NewEnum` yields `VT_DISPATCH` variants (Automation collection);
        // `IUnknown::try_from` only matches `VT_UNKNOWN` in `windows 0.58`, so extract
        // `IDispatch` first and fall back to `IUnknown` (Issue #36).
        let rule = IDispatch::try_from(&batch[0])
            .and_then(|disp| disp.cast::<INetFwRule>())
            .or_else(|_| IUnknown::try_from(&batch[0]).and_then(|u| u.cast::<INetFwRule>()));
        let Ok(rule) = rule else {
            continue;
        };
        // SAFETY: `rule` is a valid `INetFwRule` COM pointer extracted from the enumerator.
        let (enabled, dir, action, proto, app_name, rule_name) = unsafe {
            let enabled = rule.Enabled().ok() == Some(VARIANT_TRUE);
            let dir = rule.Direction().ok();
            let action = rule.Action().ok();
            let proto = rule.Protocol().ok().unwrap_or(-1);
            let app_name = rule.ApplicationName().ok().map(|b| b.to_string());
            let rule_name = rule.Name().ok().map(|b| b.to_string()).unwrap_or_default();
            (enabled, dir, action, proto, app_name, rule_name)
        };
        if !enabled || dir != Some(NET_FW_RULE_DIR_IN) {
            continue;
        }
        let Some(app_name) = app_name else {
            continue;
        };
        if normalize_fw_app_path(&app_name) != exe_norm {
            continue;
        }
        if action == Some(NET_FW_ACTION_BLOCK) {
            if matches!(proto, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_ANY)
                && !rule_name.is_empty()
                && !out.blocking_rules.contains(&rule_name)
            {
                out.blocking_rules.push(rule_name);
            }
        } else if action == Some(NET_FW_ACTION_ALLOW) {
            match proto {
                IPPROTO_TCP => out.has_tcp_allow = true,
                IPPROTO_UDP => out.has_udp_allow = true,
                IPPROTO_ANY => {
                    out.has_tcp_allow = true;
                    out.has_udp_allow = true;
                }
                _ => {}
            }
        }
    }
    out
}

/// Read-only COM inspection of Windows Defender Firewall rules for the current executable
/// (no UAC required; avoids localized `netsh` GBK encoding issues, A-FW-02+03).
#[cfg(windows)]
pub fn inspect_windows_firewall_rules() -> Option<FirewallInspection> {
    use windows::Win32::{
        NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2},
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize,
        },
    };

    let exe = std::env::current_exe()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .ok()?;
    let exe_norm = normalize_fw_app_path(&exe.to_string_lossy());

    // SAFETY: Standard STA COM initialization paired with `CoUninitialize` only on success.
    let com_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let need_uninit = com_hr.is_ok();
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Paired with successful `CoInitializeEx` on the same thread.
                unsafe { CoUninitialize() };
            }
        }
    }
    let _guard = ComGuard(need_uninit);

    // SAFETY: `NetFwPolicy2` is a built-in Windows Firewall COM class (`FirewallAPI.dll`).
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.ok()?;
    // SAFETY: `policy` is a valid `INetFwPolicy2` COM interface pointer.
    let rules = unsafe { policy.Rules() }.ok()?;
    Some(inspect_rules_for_exe(&rules, &exe_norm))
}

/// Invoked inside the UAC-elevated `mi-hyperconnect.exe --configure-firewall` child process.
/// Writes inbound local-subnet TCP/UDP rules directly via Windows `INetFwPolicy2` COM API.
#[cfg(windows)]
pub fn apply_firewall_rules_elevated() -> Result<(), String> {
    use windows::{
        Win32::{
            Foundation::VARIANT_TRUE,
            NetworkManagement::WindowsFirewall::{
                INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_ALL,
                NET_FW_RULE_DIR_IN, NetFwPolicy2, NetFwRule,
            },
            System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize,
            },
        },
        core::BSTR,
    };

    const IPPROTO_TCP: i32 = 6;
    const IPPROTO_UDP: i32 = 17;

    let exe = std::env::current_exe()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .map_err(|e| format!("无法定位当前程序路径：{e}"))?;
    let exe_str = strip_verbatim_prefix(&exe.to_string_lossy());
    if !exe.is_file() {
        return Err(format!("未找到当前可执行文件：{exe_str}"));
    }

    // SAFETY: Standard STA COM initialization on this short-lived helper thread;
    // paired with `CoUninitialize` only when `CoInitializeEx` succeeded.
    let com_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let need_uninit = com_hr.is_ok();
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Paired with successful `CoInitializeEx` on the same thread.
                unsafe { CoUninitialize() };
            }
        }
    }
    let _guard = ComGuard(need_uninit);

    // SAFETY: `NetFwPolicy2` is a built-in Windows Firewall COM class (`FirewallAPI.dll`).
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("无法初始化 Windows 防火墙 COM 接口：{e}"))?;

    // SAFETY: `policy` is a valid `INetFwPolicy2` COM interface pointer.
    let rules = unsafe { policy.Rules() }.map_err(|e| format!("无法读取防火墙规则列表：{e}"))?;

    // Remove ALL legacy/duplicate rules matching each name so stale paths never linger (FA-M1).
    for name in RULE_NAMES {
        let bstr = BSTR::from(name);
        for _ in 0..32 {
            // SAFETY: `rules` is valid; check presence before removing one matching entry.
            if unsafe { rules.Item(&bstr) }.is_err() {
                break;
            }
            // SAFETY: `rules` is valid and `bstr` exists in the collection.
            if unsafe { rules.Remove(&bstr) }.is_err() {
                break;
            }
        }
    }

    for (name, protocol) in [(RULE_NAMES[0], IPPROTO_TCP), (RULE_NAMES[1], IPPROTO_UDP)] {
        // SAFETY: `NetFwRule` is a built-in Windows Firewall COM class.
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("无法创建防火墙规则对象：{e}"))?;
        // SAFETY: All setters operate on the newly created valid `INetFwRule` COM object.
        unsafe {
            rule.SetName(&BSTR::from(name))
                .map_err(|e| format!("SetName({name}) 失败：{e}"))?;
            rule.SetDescription(&BSTR::from(RULE_DESCRIPTION))
                .map_err(|e| format!("SetDescription({name}) 失败：{e}"))?;
            rule.SetApplicationName(&BSTR::from(exe_str.as_str()))
                .map_err(|e| format!("SetApplicationName({name}) 失败：{e}"))?;
            rule.SetProtocol(protocol)
                .map_err(|e| format!("SetProtocol({name}) 失败：{e}"))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)
                .map_err(|e| format!("SetDirection({name}) 失败：{e}"))?;
            rule.SetAction(NET_FW_ACTION_ALLOW)
                .map_err(|e| format!("SetAction({name}) 失败：{e}"))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("SetProfiles({name}) 失败：{e}"))?;
            rule.SetRemoteAddresses(&BSTR::from("LocalSubnet"))
                .map_err(|e| format!("SetRemoteAddresses({name}) 失败：{e}"))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(|e| format!("SetEnabled({name}) 失败：{e}"))?;
            rules
                .Add(&rule)
                .map_err(|e| format!("添加防火墙规则 {name} 失败：{e}"))?;
        }
    }

    // Detect higher-priority inbound Block rules for this executable (e.g. from clicking
    // "Cancel" on Windows Defender Firewall's first-run prompt) so we never falsely report
    // "configured" while inbound traffic is still blocked (A-FW-01).
    let exe_norm = normalize_fw_app_path(&exe_str);
    let audit = inspect_rules_for_exe(&rules, &exe_norm);
    if !audit.blocking_rules.is_empty() {
        return Err(format!(
            "已写入放行规则，但检测到更高优先级的入站阻止规则（{}），请在 Windows 高级安全防火墙中禁用或删除该阻止规则",
            audit.blocking_rules.join(" / ")
        ));
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn apply_firewall_rules_elevated() -> Result<(), String> {
    Err("仅 Windows 系统支持配置 Windows 防火墙".into())
}

#[cfg(windows)]
pub fn configure_windows_firewall() -> FirewallOutcome {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SW_HIDE: i32 = 0;
    const ERROR_CANCELLED: u32 = 1223;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const WAIT_MS: u32 = 30_000;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: *mut std::ffi::c_void,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: *mut std::ffi::c_void,
        lp_id_list: *mut std::ffi::c_void,
        lp_class: *const u16,
        hkey_class: *mut std::ffi::c_void,
        dw_hot_key: u32,
        h_icon_or_monitor: *mut std::ffi::c_void,
        h_process: *mut std::ffi::c_void,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
        fn WaitForSingleObject(h_handle: *mut std::ffi::c_void, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: *mut std::ffi::c_void, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let exe = match std::env::current_exe() {
        Ok(p) => std::fs::canonicalize(&p).unwrap_or(p),
        Err(e) => return FirewallOutcome::Failed(format!("无法定位当前程序路径：{e}")),
    };
    let exe_str = strip_verbatim_prefix(&exe.to_string_lossy());
    if !exe.is_file() {
        return FirewallOutcome::Failed(format!("未找到当前可执行文件：{exe_str}"));
    }

    let err_file_guard = TempFileGuard(create_elevated_error_file());
    let params = format_elevated_args(err_file_guard.0.as_deref());

    let verb_w = wide("runas");
    let file_w = wide(&exe_str);
    let params_w = wide(&params);

    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: null_mut(),
        lp_verb: verb_w.as_ptr(),
        lp_file: file_w.as_ptr(),
        lp_parameters: params_w.as_ptr(),
        lp_directory: null(),
        n_show: SW_HIDE,
        h_inst_app: null_mut(),
        lp_id_list: null_mut(),
        lp_class: null(),
        hkey_class: null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: null_mut(),
        h_process: null_mut(),
    };

    // SAFETY: `info` is properly initialized with its exact struct size and all wide-string
    // buffers (`verb_w`, `file_w`, `params_w`) stay alive across the synchronous FFI call.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        // SAFETY: `GetLastError` has no preconditions and reads thread-local Win32 error state.
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return FirewallOutcome::Cancelled;
        }
        return FirewallOutcome::Failed(format!("无法发起管理员授权（错误码 {err}）"));
    }

    if info.h_process.is_null() {
        return FirewallOutcome::Failed(
            "无法确认防火墙配置进程状态，请通过「解析日志」核实规则是否生效".into(),
        );
    }

    // SAFETY: `info.h_process` is a valid non-null process handle returned by `ShellExecuteExW`
    // with `SEE_MASK_NOCLOSEPROCESS`; we wait with a bounded timeout and always close it.
    unsafe {
        let wait = WaitForSingleObject(info.h_process, WAIT_MS);
        let res = if wait == WAIT_OBJECT_0 {
            let mut exit_code: u32 = 1;
            if GetExitCodeProcess(info.h_process, &mut exit_code) != 0 && exit_code == 0 {
                FirewallOutcome::Configured
            } else if let Some(detail) = err_file_guard
                .0
                .as_deref()
                .and_then(read_elevated_error_file)
            {
                FirewallOutcome::Failed(format!(
                    "防火墙规则写入失败（退出码 {exit_code}）：{detail}"
                ))
            } else {
                FirewallOutcome::Failed(format!(
                    "防火墙规则写入失败（退出码 {exit_code}），请确认 Windows Defender 防火墙服务已开启"
                ))
            }
        } else if wait == WAIT_TIMEOUT {
            FirewallOutcome::Failed("防火墙配置超时，请稍后重试".into())
        } else {
            FirewallOutcome::Failed(format!("等待防火墙配置进程失败（状态 {wait}）"))
        };
        let _ = CloseHandle(info.h_process as isize);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_verbatim_prefix_handles_drive_and_unc() {
        assert_eq!(
            strip_verbatim_prefix(r"\\?\C:\Apps\mi-hyperconnect\mi-hyperconnect.exe"),
            r"C:\Apps\mi-hyperconnect\mi-hyperconnect.exe"
        );
        assert_eq!(
            strip_verbatim_prefix(r"\\?\UNC\server\share\mi-hyperconnect.exe"),
            r"\\server\share\mi-hyperconnect.exe"
        );
        assert_eq!(
            strip_verbatim_prefix(r"C:\Tools\mi-hyperconnect.exe"),
            r"C:\Tools\mi-hyperconnect.exe"
        );
    }

    #[test]
    fn firewall_rule_names_and_description_are_well_formed() {
        assert_eq!(RULE_NAMES[0], "MiHyperConnectLite-Rust-TCP");
        assert_eq!(RULE_NAMES[1], "MiHyperConnectLite-Rust-UDP");
        assert!(!RULE_DESCRIPTION.is_empty());
    }

    #[test]
    fn elevated_error_file_roundtrip_and_no_create() {
        let dir = std::env::temp_dir();
        let missing = dir.join(format!(
            "mi-hc-fw-missing-{}.txt",
            uuid::Uuid::new_v4().simple()
        ));
        // Must not create a non-existent file.
        write_elevated_error_file(&missing, "should not be created");
        assert!(!missing.exists());

        let existing = dir.join(format!(
            "mi-hc-fw-test-{}.txt",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&existing)
            .expect("create temp error file");
        assert_eq!(read_elevated_error_file(&existing), None);

        write_elevated_error_file(&existing, "无法初始化 Windows 防火墙 COM 接口：0x80070005");
        assert_eq!(
            read_elevated_error_file(&existing).as_deref(),
            Some("无法初始化 Windows 防火墙 COM 接口：0x80070005")
        );
        let _ = std::fs::remove_file(&existing);
    }

    #[test]
    fn format_elevated_args_quotes_paths_with_spaces() {
        let p = Path::new(r"\\?\C:\Users\Test User\Temp\mi-hc-fw.txt");
        assert_eq!(
            format_elevated_args(Some(p)),
            "--configure-firewall --configure-firewall-err \"C:\\Users\\Test User\\Temp\\mi-hc-fw.txt\""
        );
        assert_eq!(format_elevated_args(None), "--configure-firewall");
    }

    #[cfg(windows)]
    #[test]
    fn normalize_fw_app_path_expands_env_and_strips_quotes() {
        let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let expected = format!("{}\\explorer.exe", win_dir.to_ascii_lowercase());
        assert_eq!(
            normalize_fw_app_path("\"%SystemRoot%\\explorer.exe\""),
            expected
        );
    }

    #[cfg(windows)]
    #[test]
    fn inspect_windows_firewall_rules_enumerates_vt_dispatch_items() {
        // Live Windows COM smoke test: verifies `INetFwPolicy2` + `IDispatch`
        // enumeration succeeds without panicking or erroring.
        let insp = inspect_windows_firewall_rules();
        assert!(insp.is_some());
    }
}
