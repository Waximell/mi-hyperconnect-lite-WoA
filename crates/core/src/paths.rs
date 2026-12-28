//! Cross-platform application directories and config paths.
use crate::{Result, common::ensure_private_dir_sync};
use directories::ProjectDirs;
use std::path::PathBuf;

pub fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("io", "aurum807", "mi-hyperconnect-lite")
}

fn try_fallback_dir() -> Result<PathBuf> {
    #[cfg(unix)]
    {
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
            && !runtime.is_empty()
        {
            let rt = PathBuf::from(runtime);
            if rt.is_absolute() {
                return Ok(rt.join("mi-hyperconnect-lite"));
            }
        }
        anyhow::bail!(
            "cannot resolve private application directory: HOME/XDG data/config dirs and absolute XDG_RUNTIME_DIR are all unset"
        );
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA")
            && !local.is_empty()
        {
            return Ok(PathBuf::from(local)
                .join("aurum807")
                .join("mi-hyperconnect-lite"));
        }
        if let Some(home) = std::env::var_os("USERPROFILE")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home).join(".mi-hyperconnect-lite"));
        }
        anyhow::bail!(
            "cannot resolve private application directory: LOCALAPPDATA and USERPROFILE are unset"
        );
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        anyhow::bail!("cannot resolve private application directory on this platform");
    }
}

pub fn try_config_dir() -> Result<PathBuf> {
    match project_dirs() {
        Some(d) => Ok(d.config_dir().to_path_buf()),
        None => try_fallback_dir(),
    }
}

pub fn try_data_dir() -> Result<PathBuf> {
    match project_dirs() {
        Some(d) => Ok(d.data_local_dir().to_path_buf()),
        None => try_fallback_dir(),
    }
}

/// Validates (and privately creates with `0700` on Unix) the application's root directories
/// before any config, logs, or account credentials are read or created.
pub fn ensure_trusted_app_dirs() -> Result<()> {
    let cfg = try_config_dir()?;
    let data = try_data_dir()?;
    ensure_private_dir_sync(&cfg)?;
    ensure_private_dir_sync(&data)?;
    ensure_private_dir_sync(&data.join("accounts"))?;
    ensure_private_dir_sync(&data.join("logs"))?;
    Ok(())
}

pub fn config_dir() -> PathBuf {
    try_config_dir().unwrap_or_else(|err| panic!("{err}"))
}

pub fn data_dir() -> PathBuf {
    try_data_dir().unwrap_or_else(|err| panic!("{err}"))
}

pub fn accounts_dir() -> PathBuf {
    data_dir().join("accounts")
}

pub fn icons_cache_dir() -> PathBuf {
    data_dir().join("icons")
}

pub fn try_logs_dir() -> Result<PathBuf> {
    Ok(try_data_dir()?.join("logs"))
}

pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

pub fn modules_dir() -> PathBuf {
    data_dir().join("modules")
}

pub fn config_file() -> PathBuf {
    config_dir().join("config.json")
}

pub fn default_receive_dir() -> PathBuf {
    directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| data_dir().join("Received"))
        .join("MiHyperConnect")
}

/// Returns the legacy v1.x (C# edition) data directory when present on Windows.
pub fn legacy_v1_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let local = std::env::var_os("LOCALAPPDATA")?;
        let candidate = PathBuf::from(local).join("mi-hyperconnect-lite");
        if candidate != data_dir() && candidate.exists() {
            return Some(candidate);
        }
    }
    None
}
