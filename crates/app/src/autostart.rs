//! Cross-platform auto-start helper (Windows HKCU Run / Linux XDG autostart `.desktop`).
use anyhow::Result;

#[cfg(target_os = "windows")]
fn system_reg_exe() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
    std::path::PathBuf::from(root)
        .join("System32")
        .join("reg.exe")
}

#[cfg(target_os = "windows")]
fn run_reg(args: &[&str]) -> Result<(std::process::ExitStatus, String)> {
    use std::{
        io::Read,
        os::windows::process::CommandExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    const TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_STDERR_BYTES: usize = 64 * 1024;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut child = Command::new(system_reg_exe())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;

    let stderr_reader = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut chunk = [0u8; 2048];
            while let Ok(n) = pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if out.len() < MAX_STDERR_BYTES {
                    let keep = (MAX_STDERR_BYTES - out.len()).min(n);
                    out.extend_from_slice(&chunk[..keep]);
                }
            }
            out
        })
    });

    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    anyhow::bail!("reg.exe timed out after {}s", TIMEOUT.as_secs());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err.into());
            }
        }
    };

    let stderr = stderr_reader
        .and_then(|h| h.join().ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Ok((status, stderr))
}

pub fn set_enabled(enabled: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let name = "MiHyperConnectLite";
        if enabled {
            let cmd = format!("\"{}\" --daemon", exe.display());
            let (status, stderr) =
                run_reg(&["add", key, "/v", name, "/t", "REG_SZ", "/d", &cmd, "/f"])?;
            if !status.success() {
                anyhow::bail!("reg add autostart failed ({}): {}", status, stderr.trim());
            }
        } else {
            let (status, stderr) = run_reg(&["delete", key, "/v", name, "/f"])?;
            if !status.success() {
                tracing::debug!(
                    "reg delete autostart exited {} (may already be absent): {}",
                    status,
                    stderr.trim()
                );
            }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
            })
            .ok_or_else(|| anyhow::anyhow!("cannot locate ~/.config"))?;
        let dir = base.join("autostart");
        let file = dir.join("mi-hyperconnect.desktop");
        if enabled {
            std::fs::create_dir_all(&dir)?;
            let content = render_linux_desktop_entry(&exe);
            std::fs::write(file, content)?;
        } else if file.exists() {
            std::fs::remove_file(file)?;
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (enabled, exe);
        Ok(())
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn render_linux_desktop_entry(exe: &std::path::Path) -> String {
    // Escape per XDG Desktop Entry Exec quoting rules (N-05, V250-M01).
    let raw = exe.display().to_string();
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '`' => escaped.push_str("\\`"),
            '$' => escaped.push_str("\\$"),
            '%' => escaped.push_str("%%"),
            other => escaped.push(other),
        }
    }
    format!(
        "[Desktop Entry]\nType=Application\nName=Mi HyperConnect Lite\nExec=\"{escaped}\" --daemon\nX-GNOME-Autostart-enabled=true\nNoDisplay=false\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_linux_desktop_entry_escapes_xdg_special_chars() {
        let path = std::path::Path::new(r#"/opt/a$b`c%d"e\f/mi-hyperconnect"#);
        let entry = render_linux_desktop_entry(path);
        assert!(entry.contains(r#"Exec="/opt/a\$b\`c%%d\"e\\f/mi-hyperconnect" --daemon"#));
    }
}
