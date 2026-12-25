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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub receive_dir: PathBuf,
    pub auto_start: bool,
    pub show_tray_icon: bool,
    pub tray_open_mode: TrayOpenMode,
    pub update_source: UpdateSource,
    pub high_speed_transfer: bool,
    pub send_success_count: u32,
    pub star_prompt_dismissed: bool,
    pub clipboard_sync_enabled: bool,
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
            receive_dir: paths::default_receive_dir(),
            auto_start: true,
            show_tray_icon: true,
            tray_open_mode: TrayOpenMode::DoubleClick,
            update_source: UpdateSource::GitHub,
            high_speed_transfer: false,
            send_success_count: 0,
            star_prompt_dismissed: false,
            clipboard_sync_enabled: true,
            auto_accept_incoming: false,
            show_transfer_popup: true,
            show_clipboard_popup: true,
            auto_open_folder_on_receive: false,
            show_shell_menu: true,
            native_titlebar: false,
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

fn load_from_path(path: &std::path::Path) -> AppConfig {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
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

impl AppConfig {
    /// Conservative defaults used when an existing `config.json` cannot be read or parsed,
    /// avoiding silently enabling autostart, clipboard sync, auto-accept, or shell integration.
    pub fn safe_fallback_defaults() -> Self {
        Self {
            auto_start: false,
            clipboard_sync_enabled: false,
            show_clipboard_popup: false,
            auto_accept_incoming: false,
            show_shell_menu: false,
            ..Self::default()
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
        save_to_path(&paths::config_file(), self)
    }

    /// Persist only one window's saved position without clobbering concurrent changes
    /// made by another GUI process (e.g. Settings vs SendFiles).
    pub fn save_window_pos(is_send: bool, pos: [f32; 2]) -> Result<()> {
        let _guard = crate::common::lock_or_recover(&CONFIG_WRITE_LOCK, "config.write");
        let path = paths::config_file();
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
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
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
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
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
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
        let mut latest = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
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
}
