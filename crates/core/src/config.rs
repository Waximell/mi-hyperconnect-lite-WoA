//! Persisted Light-Mode application preferences shared across Windows and Linux.
use crate::{Result, common::write_private_file_sync, paths};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrayOpenMode {
    #[default]
    DoubleClick,
    RightClick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    #[default]
    #[serde(rename = "github")]
    GitHub,
    Mirror,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MirrorBackend {
    /// Built-in native Win32 + Media Foundation / D3D11 mirror window (default).
    #[default]
    Builtin,
    /// Isolated external `mi-mirror` plugin process installed via Module Selector.
    Plugin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardSyncMode {
    /// Sync clipboard with all connected devices (default).
    #[default]
    All,
    /// Only sync clipboard with devices explicitly selected in `clipboard_target_peers`.
    AllowList,
}

/// Stable identifier used to match a peer in `AppConfig::clipboard_target_peers`.
/// Prefers the mDNS instance label (survives DHCP IP changes) and falls back to
/// the peer display name for ephemeral inbound endpoints.
pub fn clipboard_peer_target_key(instance: &str, name: &str) -> String {
    let inst = instance.trim();
    if !inst.is_empty()
        && !inst.starts_with("lan-in:")
        && !inst.starts_with("ble-in:")
        && !inst.starts_with("rfcomm:")
    {
        inst.to_ascii_lowercase()
    } else {
        name.trim().to_owned()
    }
}

/// Returns `true` when `device_type` represents a Windows/Linux PC peer
/// (`Account::PC_DEVICE_TYPE = 4` or `Account::OTHER_PC_DEVICE_TYPE = 21`).
pub const fn is_pc_device_type(device_type: u32) -> bool {
    matches!(
        device_type,
        crate::identity::Account::PC_DEVICE_TYPE | crate::identity::Account::OTHER_PC_DEVICE_TYPE
    )
}

/// Schema version for one-shot migrations on loaded `config.json` files:
/// - `v2`: On Windows 10 (`default_native_titlebar() == true`), migrate legacy
///   `"native_titlebar": false` written by pre-v2.5.0 builds to `true` once,
///   while preserving any explicit user toggle thereafter (P2-H1).
pub const CURRENT_CONFIG_VERSION: u32 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub config_version: u32,
    pub receive_dir: PathBuf,
    pub auto_start: bool,
    pub show_tray_icon: bool,
    pub tray_open_mode: TrayOpenMode,
    pub update_source: UpdateSource,
    pub high_speed_transfer: bool,
    /// Right, middle, X1, X2. Values: home, back, recents, disabled.
    pub mirror_mouse: [u8; 4],
    pub send_success_count: u32,
    pub star_prompt_dismissed: bool,
    pub clipboard_sync_enabled: bool,
    pub clipboard_sync_mode: ClipboardSyncMode,
    pub clipboard_target_peers: Vec<String>,
    /// Experimental LAN PC-to-PC transfer toggle (default `false` for zero impact
    /// on existing phone↔PC transfers when disabled).
    pub lan_pc_transfer_enabled: bool,
    /// Experimental Mirror rendering backend (`builtin` vs isolated `plugin`).
    pub mirror_backend: MirrorBackend,
    /// Prefer RTSP TCP interleaved transport for Mirror (default `false`: UDP first with TCP fallback).
    pub mirror_prefer_tcp: bool,
    pub auto_accept_incoming: bool,
    pub show_transfer_popup: bool,
    pub show_clipboard_popup: bool,
    pub auto_open_folder_on_receive: bool,
    pub show_shell_menu: bool,
    pub native_titlebar: bool,
    pub setup_completed: bool,
    pub device_name: String,
    pub settings_window_pos: Option<[f32; 2]>,
    pub send_window_pos: Option<[f32; 2]>,
}

/// Returns `true` when `(major, build)` represents Windows 10 or older
/// (Windows 11 starts at build `22000`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_win10_or_older_version(major: u32, build: u32) -> bool {
    major < 10 || (major == 10 && build < 22_000)
}

/// Default value for `AppConfig::native_titlebar`: automatically enabled on
/// Windows 10 (and older Windows builds `< 22000`) to avoid DPI cursor offset
/// under frameless custom titlebars; disabled on Windows 11 (`>= 22000`) and
/// non-Windows platforms.
pub fn default_native_titlebar() -> bool {
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct RtlOsVersionInfoW {
            dw_os_version_info_size: u32,
            dw_major_version: u32,
            dw_minor_version: u32,
            dw_build_number: u32,
            dw_platform_id: u32,
            sz_csd_version: [u16; 128],
        }
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn RtlGetVersion(lp_version_information: *mut RtlOsVersionInfoW) -> i32;
        }
        let mut info = RtlOsVersionInfoW {
            dw_os_version_info_size: std::mem::size_of::<RtlOsVersionInfoW>() as u32,
            dw_major_version: 0,
            dw_minor_version: 0,
            dw_build_number: 0,
            dw_platform_id: 0,
            sz_csd_version: [0; 128],
        };
        // SAFETY: `info` is a valid stack-allocated `RTL_OSVERSIONINFOW` with
        // `dwOSVersionInfoSize` set to its exact byte size per `ntdll!RtlGetVersion`.
        let status = unsafe { RtlGetVersion(&mut info) };
        status == 0 && is_win10_or_older_version(info.dw_major_version, info.dw_build_number)
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        let host = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| {
                if cfg!(windows) {
                    "Windows PC".into()
                } else {
                    "Linux PC".into()
                }
            });
        Self {
            config_version: CURRENT_CONFIG_VERSION,
            receive_dir: paths::default_receive_dir(),
            auto_start: true,
            show_tray_icon: true,
            tray_open_mode: TrayOpenMode::DoubleClick,
            update_source: UpdateSource::GitHub,
            high_speed_transfer: false,
            mirror_mouse: [1, 0, 2, 2],
            send_success_count: 0,
            star_prompt_dismissed: false,
            clipboard_sync_enabled: true,
            clipboard_sync_mode: ClipboardSyncMode::All,
            clipboard_target_peers: Vec::new(),
            lan_pc_transfer_enabled: false,
            mirror_backend: MirrorBackend::Builtin,
            mirror_prefer_tcp: false,
            auto_accept_incoming: false,
            show_transfer_popup: true,
            show_clipboard_popup: true,
            auto_open_folder_on_receive: false,
            show_shell_menu: true,
            native_titlebar: default_native_titlebar(),
            setup_completed: false,
            device_name: host,
            settings_window_pos: None,
            send_window_pos: None,
        }
    }
}

static CONFIG_WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn backup_corrupt_config(path: &std::path::Path, raw: &[u8]) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy();
    let prefix = format!("{name}.corrupt.");
    if let Some(parent) = path.parent()
        && let Ok(entries) = std::fs::read_dir(parent)
    {
        let mut latest: Option<(String, PathBuf)> = None;
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with(&prefix) && latest.as_ref().is_none_or(|(best, _)| fname > *best) {
                latest = Some((fname, entry.path()));
            }
        }
        if let Some((_, latest_path)) = latest
            && let Ok(existing) = std::fs::read(&latest_path)
            && existing == raw
        {
            return Some(latest_path);
        }
    }
    let ts = crate::common::epoch_secs();
    for suffix in 0..100u32 {
        let candidate_name = if suffix == 0 {
            format!("{prefix}{ts}")
        } else {
            format!("{prefix}{ts}-{suffix}")
        };
        let backup = path.with_file_name(candidate_name);
        if backup.exists() {
            continue;
        }
        if write_private_file_sync(&backup, raw).is_ok() {
            return Some(backup);
        }
        break;
    }
    None
}

fn backup_unreadable_config(path: &std::path::Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy();
    let prefix = format!("{name}.corrupt.");
    let ts = crate::common::epoch_secs();
    for suffix in 0..100u32 {
        let candidate_name = if suffix == 0 {
            format!("{prefix}{ts}")
        } else {
            format!("{prefix}{ts}-{suffix}")
        };
        let backup = path.with_file_name(candidate_name);
        if backup.exists() {
            continue;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let Ok(mut src) = std::fs::File::open(path) else {
            return None;
        };
        match opts.open(&backup) {
            Ok(mut dst) => {
                if std::io::copy(&mut src, &mut dst).is_ok() {
                    return Some(backup);
                }
                let _ = std::fs::remove_file(&backup);
                return None;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

fn migrate_loaded_config(cfg: &mut AppConfig, win10_default_native_titlebar: bool) {
    if cfg.config_version < 2 {
        if win10_default_native_titlebar && !cfg.native_titlebar {
            cfg.native_titlebar = true;
        }
        cfg.config_version = CURRENT_CONFIG_VERSION;
    }
}

fn parse_and_migrate_config_with(
    bytes: &[u8],
    win10_default_native_titlebar: bool,
) -> serde_json::Result<AppConfig> {
    let mut cfg = serde_json::from_slice::<AppConfig>(bytes)?;
    // Legacy pre-v2.5.0 JSON files omit `config_version`; serde's
    // struct `#[serde(default)]` would fill `CURRENT_CONFIG_VERSION`,
    // so inspect the raw JSON for an explicit `config_version` key (FA-H1).
    let has_explicit_version = serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.get("config_version").and_then(|n| n.as_u64()))
        .is_some();
    if !has_explicit_version {
        cfg.config_version = 0;
    }
    migrate_loaded_config(&mut cfg, win10_default_native_titlebar);
    Ok(cfg)
}

fn parse_and_migrate_config(bytes: &[u8]) -> serde_json::Result<AppConfig> {
    parse_and_migrate_config_with(bytes, default_native_titlebar())
}

fn load_from_path(path: &std::path::Path) -> AppConfig {
    match std::fs::read(path) {
        Ok(bytes) => match parse_and_migrate_config(&bytes) {
            Ok(cfg) => cfg,
            Err(err) => {
                let backup = backup_corrupt_config(path, &bytes);
                tracing::warn!(
                    "failed to parse config file {} (backup={:?}); falling back to safe disabled defaults: {err}",
                    path.display(),
                    backup
                );
                AppConfig::safe_fallback_defaults()
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => AppConfig::default(),
        Err(err) => {
            tracing::warn!(
                "failed to read config file {}; falling back to safe disabled defaults: {err}",
                path.display()
            );
            AppConfig::safe_fallback_defaults()
        }
    }
}

fn save_to_path(path: &std::path::Path, cfg: &AppConfig) -> Result<()> {
    match std::fs::read(path) {
        Ok(existing) if serde_json::from_slice::<AppConfig>(&existing).is_err() => {
            let backup = backup_corrupt_config(path, &existing);
            tracing::warn!(
                "backing up corrupt config file {} before save (backup={:?})",
                path.display(),
                backup
            );
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            let backup = backup_unreadable_config(path);
            tracing::warn!(
                "existing config file {} could not be read before save (backup={:?}): {err}",
                path.display(),
                backup
            );
        }
    }
    let json = serde_json::to_vec_pretty(cfg)?;
    write_private_file_sync(path, &json)
}

/// Cross-process advisory lock file serializing read-modify-write updates to
/// `config.json` across daemon, Settings, SendFiles, and Update windows (M-21).
/// Carries a per-acquisition unique ownership token so a stalled process waking
/// after the 10s stale-lock window cannot delete a newer holder's lock on `Drop` (L-03).
struct CrossProcessConfigLock {
    path: std::path::PathBuf,
    token: String,
}

impl CrossProcessConfigLock {
    fn acquire(config_path: &std::path::Path) -> Result<Self> {
        use std::io::Write as _;
        let lock_path = config_path.with_extension("json.lock");
        if let Some(parent) = lock_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let token = format!("{}:{}\n", std::process::id(), uuid::Uuid::new_v4().simple());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    if let Err(err) = file.write_all(token.as_bytes()).and_then(|()| file.flush()) {
                        drop(file);
                        let _ = std::fs::remove_file(&lock_path);
                        return Err(anyhow::Error::new(err).context(format!(
                            "failed to write cross-process config lock token {}",
                            lock_path.display()
                        )));
                    }
                    return Ok(Self {
                        path: lock_path,
                        token,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Break obviously stale locks left behind by crashed processes.
                    if let Ok(meta) = std::fs::metadata(&lock_path)
                        && let Ok(modified) = meta.modified()
                        && std::time::SystemTime::now()
                            .duration_since(modified)
                            .is_ok_and(|age| age > std::time::Duration::from_secs(10))
                    {
                        let _ = std::fs::remove_file(&lock_path);
                        continue;
                    }
                    if std::time::Instant::now() >= deadline {
                        anyhow::bail!(
                            "timed out acquiring cross-process config lock {}",
                            lock_path.display()
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => {
                    return Err(anyhow::Error::new(err).context(format!(
                        "failed to acquire cross-process config lock {}",
                        lock_path.display()
                    )));
                }
            }
        }
    }
}

impl Drop for CrossProcessConfigLock {
    fn drop(&mut self) {
        if std::fs::read_to_string(&self.path).ok().as_deref() == Some(self.token.as_str()) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl AppConfig {
    /// Conservative defaults used when an existing `config.json` cannot be read or parsed,
    /// avoiding silently enabling autostart, clipboard sync, auto-accept, or shell integration.
    pub fn safe_fallback_defaults() -> Self {
        Self {
            auto_start: false,
            clipboard_sync_enabled: false,
            clipboard_sync_mode: ClipboardSyncMode::All,
            clipboard_target_peers: Vec::new(),
            lan_pc_transfer_enabled: false,
            show_clipboard_popup: false,
            auto_accept_incoming: false,
            show_shell_menu: false,
            ..Self::default()
        }
    }

    /// Returns `true` when clipboard sync is enabled and the given peer is allowed
    /// by the current `clipboard_sync_mode` / `clipboard_target_peers` policy.
    pub fn clipboard_allows_peer(&self, peer_instance: &str, peer_name: &str) -> bool {
        if !self.clipboard_sync_enabled {
            return false;
        }
        match self.clipboard_sync_mode {
            ClipboardSyncMode::All => true,
            ClipboardSyncMode::AllowList => {
                let key = clipboard_peer_target_key(peer_instance, peer_name);
                let trimmed_name = peer_name.trim();
                self.clipboard_target_peers.iter().any(|entry| {
                    let e = entry.trim();
                    !e.is_empty()
                        && (e.eq_ignore_ascii_case(&key)
                            || (!trimmed_name.is_empty() && e.eq_ignore_ascii_case(trimmed_name)))
                })
            }
        }
    }

    pub fn load() -> Self {
        let path = paths::config_file();
        if let Some(parent) = path.parent()
            && let Err(err) = crate::common::verify_private_dir_if_exists(parent)
        {
            tracing::warn!(
                "refusing to read config from untrusted directory {}: {err}",
                parent.display()
            );
            return Self::safe_fallback_defaults();
        }
        load_from_path(&path)
    }

    pub fn save(&self) -> Result<()> {
        let _guard = crate::common::lock_or_recover(&CONFIG_WRITE_LOCK, "config.write");
        let path = paths::config_file();
        let _proc_lock = CrossProcessConfigLock::acquire(&path)?;
        save_to_path(&path, self)
    }

    /// Re-read `config.json`, apply `merge` against the on-disk snapshot, and
    /// write the result while holding `CrossProcessConfigLock` across the entire
    /// read-merge-write critical section (M-21).
    pub fn save_merging_disk_fields<F>(&self, merge: F) -> Result<Self>
    where
        F: FnOnce(Self, Option<&Self>) -> Self,
    {
        let _guard = crate::common::lock_or_recover(&CONFIG_WRITE_LOCK, "config.write");
        let path = paths::config_file();
        let _proc_lock = CrossProcessConfigLock::acquire(&path)?;
        let disk = std::fs::read(&path)
            .ok()
            .and_then(|bytes| parse_and_migrate_config(&bytes).ok());
        let merged = merge(self.clone(), disk.as_ref());
        save_to_path(&path, &merged)?;
        Ok(merged)
    }

    /// Persist only one window's saved position without clobbering concurrent changes
    /// made by another GUI process (e.g. Settings vs SendFiles).
    pub fn save_window_pos(is_send: bool, pos: [f32; 2]) -> Result<()> {
        let _guard = crate::common::lock_or_recover(&CONFIG_WRITE_LOCK, "config.write");
        let path = paths::config_file();
        let _proc_lock = CrossProcessConfigLock::acquire(&path)?;
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match parse_and_migrate_config(&bytes) {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::warn!(
                        "refusing to overwrite corrupt config file {} while saving window position: {err}",
                        path.display()
                    );
                    return Ok(());
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                tracing::warn!(
                    "skipping window position save because config file {} could not be read: {err}",
                    path.display()
                );
                return Ok(());
            }
        };
        if is_send {
            latest.send_window_pos = Some(pos);
        } else {
            latest.settings_window_pos = Some(pos);
        }
        let json = serde_json::to_vec_pretty(&latest)?;
        write_private_file_sync(&path, &json)
    }

    /// Persist only the preferred update download source without clobbering
    /// concurrent changes made by another GUI process.
    pub fn save_update_source(source: UpdateSource) -> Result<()> {
        let _guard = crate::common::lock_or_recover(&CONFIG_WRITE_LOCK, "config.write");
        let path = paths::config_file();
        let _proc_lock = CrossProcessConfigLock::acquire(&path)?;
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match parse_and_migrate_config(&bytes) {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::warn!(
                        "refusing to overwrite corrupt config file {} while saving update_source: {err}",
                        path.display()
                    );
                    return Ok(());
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                tracing::warn!(
                    "skipping update_source save because config file {} could not be read: {err}",
                    path.display()
                );
                return Ok(());
            }
        };
        latest.update_source = source;
        let json = serde_json::to_vec_pretty(&latest)?;
        write_private_file_sync(&path, &json)
    }

    /// Atomically increment the successful file-send counter and return
    /// `(new_count, star_prompt_dismissed)` without clobbering concurrent saves.
    pub fn record_send_success() -> Result<(u32, bool)> {
        let _guard = crate::common::lock_or_recover(&CONFIG_WRITE_LOCK, "config.write");
        let path = paths::config_file();
        let _proc_lock = CrossProcessConfigLock::acquire(&path)?;
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match parse_and_migrate_config(&bytes) {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::warn!(
                        "refusing to overwrite corrupt config file {} while recording send success: {err}",
                        path.display()
                    );
                    return Ok((0, true));
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                tracing::warn!(
                    "skipping send_success_count save because config file {} could not be read: {err}",
                    path.display()
                );
                return Ok((0, true));
            }
        };
        latest.send_success_count = latest.send_success_count.saturating_add(1);
        let json = serde_json::to_vec_pretty(&latest)?;
        write_private_file_sync(&path, &json)?;
        Ok((latest.send_success_count, latest.star_prompt_dismissed))
    }

    /// Permanently dismiss the GitHub Star prompt without clobbering concurrent saves.
    pub fn dismiss_star_prompt() -> Result<()> {
        let _guard = crate::common::lock_or_recover(&CONFIG_WRITE_LOCK, "config.write");
        let path = paths::config_file();
        let _proc_lock = CrossProcessConfigLock::acquire(&path)?;
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match parse_and_migrate_config(&bytes) {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::warn!(
                        "refusing to overwrite corrupt config file {} while dismissing star prompt: {err}",
                        path.display()
                    );
                    return Ok(());
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                tracing::warn!(
                    "skipping star_prompt_dismissed save because config file {} could not be read: {err}",
                    path.display()
                );
                return Ok(());
            }
        };
        latest.star_prompt_dismissed = true;
        let json = serde_json::to_vec_pretty(&latest)?;
        write_private_file_sync(&path, &json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_config_json_defaults_new_v222_fields() {
        let legacy = r#"{"auto_start":false,"show_tray_icon":true,"device_name":"TestPC"}"#;
        let cfg: AppConfig = serde_json::from_str(legacy).unwrap();
        assert!(!cfg.auto_start);
        assert!(cfg.show_tray_icon);
        assert_eq!(cfg.tray_open_mode, TrayOpenMode::DoubleClick);
        assert_eq!(cfg.update_source, UpdateSource::GitHub);
        assert!(!cfg.high_speed_transfer);
        assert_eq!(cfg.settings_window_pos, None);
        assert_eq!(cfg.send_window_pos, None);
        assert_eq!(cfg.device_name, "TestPC");
        assert_eq!(cfg.native_titlebar, default_native_titlebar());
    }

    #[test]
    fn win10_version_detection_distinguishes_win10_from_win11() {
        assert!(is_win10_or_older_version(6, 7601)); // Win7
        assert!(is_win10_or_older_version(10, 19045)); // Win10 22H2
        assert!(is_win10_or_older_version(10, 21999)); // Pre-Win11
        assert!(!is_win10_or_older_version(10, 22000)); // Win11 21H2
        assert!(!is_win10_or_older_version(10, 26300)); // Win11 26H2
        assert!(!is_win10_or_older_version(11, 1));
    }

    #[test]
    fn cross_process_config_lock_drop_does_not_remove_replaced_lock() {
        let dir =
            std::env::temp_dir().join(format!("mi-hc-cfg-lock-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let lock_path = cfg_path.with_extension("json.lock");

        let lock_a = CrossProcessConfigLock::acquire(&cfg_path).unwrap();
        assert!(lock_path.exists());
        // Simulate another process breaking a stale lock and installing its own token.
        std::fs::write(&lock_path, "99999:otherholder\n").unwrap();
        drop(lock_a);
        assert!(
            lock_path.exists(),
            "dropping stale holder must not delete a lock replaced by another holder"
        );
        assert_eq!(
            std::fs::read_to_string(&lock_path).unwrap(),
            "99999:otherholder\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v240_fields_roundtrip_snake_case() {
        let cfg = AppConfig {
            update_source: UpdateSource::Mirror,
            high_speed_transfer: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"mirror\""));
        assert!(json.contains("\"high_speed_transfer\":true"));
        let decoded: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.update_source, UpdateSource::Mirror);
        assert!(decoded.high_speed_transfer);
    }

    #[test]
    fn tray_open_mode_roundtrips_snake_case() {
        let cfg = AppConfig {
            tray_open_mode: TrayOpenMode::RightClick,
            settings_window_pos: Some([120.5, 80.0]),
            send_window_pos: Some([300.0, 210.25]),
            ..Default::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"right_click\""));
        let decoded: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.tray_open_mode, TrayOpenMode::RightClick);
        assert_eq!(decoded.settings_window_pos, Some([120.5, 80.0]));
        assert_eq!(decoded.send_window_pos, Some([300.0, 210.25]));
    }

    #[test]
    fn corrupt_config_backs_up_and_returns_safe_defaults() {
        let dir = std::env::temp_dir().join(format!("mhc-cfg-corrupt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        // Fresh install (NotFound) preserves default spec (`auto_start: true`).
        let fresh = load_from_path(&cfg_path);
        assert!(fresh.auto_start);
        assert!(fresh.clipboard_sync_enabled);

        // Corrupt existing file triggers backup and safe disabled defaults without overwriting.
        let bad_bytes = b"{not-valid-json";
        std::fs::write(&cfg_path, bad_bytes).unwrap();
        let recovered = load_from_path(&cfg_path);
        assert!(!recovered.auto_start);
        assert!(!recovered.clipboard_sync_enabled);
        assert!(!recovered.show_clipboard_popup);
        assert!(!recovered.auto_accept_incoming);
        assert!(!recovered.show_shell_menu);
        assert_eq!(std::fs::read(&cfg_path).unwrap(), bad_bytes);

        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("config.json.corrupt.")
            })
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(std::fs::read(backups[0].path()).unwrap(), bad_bytes);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn targeted_clipboard_policy_filters_allow_list_and_defaults_safely() {
        let mut cfg = AppConfig::default();
        assert_eq!(cfg.clipboard_sync_mode, ClipboardSyncMode::All);
        assert!(!cfg.lan_pc_transfer_enabled);
        assert!(cfg.clipboard_allows_peer("inst-a", "Xiaomi 17 Pro"));

        cfg.clipboard_sync_mode = ClipboardSyncMode::AllowList;
        assert!(!cfg.clipboard_allows_peer("inst-a", "Xiaomi 17 Pro"));

        cfg.clipboard_target_peers
            .push(clipboard_peer_target_key("INST-A", "Xiaomi 17 Pro"));
        assert!(cfg.clipboard_allows_peer("inst-a", "Xiaomi 17 Pro"));
        assert!(!cfg.clipboard_allows_peer("inst-b", "Xiaomi Pad"));

        // Global toggle off overrides allow-list.
        cfg.clipboard_sync_enabled = false;
        assert!(!cfg.clipboard_allows_peer("inst-a", "Xiaomi 17 Pro"));
    }

    #[test]
    fn win10_legacy_config_migrates_native_titlebar_once_and_respects_user_override() {
        let mut legacy: AppConfig =
            serde_json::from_str(r#"{"native_titlebar":false,"setup_completed":true}"#).unwrap();
        legacy.config_version = 0;
        migrate_loaded_config(&mut legacy, true);
        assert!(legacy.native_titlebar);
        assert_eq!(legacy.config_version, CURRENT_CONFIG_VERSION);

        legacy.native_titlebar = false;
        migrate_loaded_config(&mut legacy, true);
        assert!(!legacy.native_titlebar);

        let mut win11_legacy: AppConfig =
            serde_json::from_str(r#"{"native_titlebar":false}"#).unwrap();
        win11_legacy.config_version = 0;
        migrate_loaded_config(&mut win11_legacy, false);
        assert!(!win11_legacy.native_titlebar);
        assert_eq!(win11_legacy.config_version, CURRENT_CONFIG_VERSION);

        // Regression for FA-H1: partial disk save helpers parse legacy JSON via
        // `parse_and_migrate_config_with` so Win10 migration is never lost when
        // window position / counters are saved before a full config save.
        let legacy_raw = br#"{"native_titlebar":false,"setup_completed":true}"#;
        let mut parsed = parse_and_migrate_config_with(legacy_raw, true).unwrap();
        assert!(parsed.native_titlebar);
        assert_eq!(parsed.config_version, CURRENT_CONFIG_VERSION);
        parsed.settings_window_pos = Some([100.0, 200.0]);
        let roundtripped =
            parse_and_migrate_config_with(&serde_json::to_vec(&parsed).unwrap(), true).unwrap();
        assert!(roundtripped.native_titlebar);
        assert_eq!(roundtripped.settings_window_pos, Some([100.0, 200.0]));
    }
}
