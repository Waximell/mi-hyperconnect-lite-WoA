//! Embed the Windows icon with rc.exe (MSVC) or windres (GNU).
//! MSVC merges the DPI manifest separately through link.exe.
use std::path::{Path, PathBuf};

fn asset_path(name: &str) -> PathBuf {
    Path::new(&std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join(name)
}

/// Forward-slash path string for embedding in a `.rc` file.
fn rc_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn emit_build_sha() {
    let repo_root =
        Path::new(&std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")).join("../..");
    // Support both normal `.git/` directories and worktree `.git` files, and
    // watch the branch ref + `packed-refs` so incremental builds refresh the SHA (L-04).
    let dot_git = repo_root.join(".git");
    let git_dir = if dot_git.is_dir() {
        Some(dot_git)
    } else if dot_git.is_file() {
        std::fs::read_to_string(&dot_git)
            .ok()
            .and_then(|s| s.strip_prefix("gitdir:").map(|p| repo_root.join(p.trim())))
    } else {
        None
    };
    if let Some(git_dir) = git_dir {
        // Resolve `commondir` for linked worktrees so branch refs and
        // `packed-refs` are watched in the shared repository directory (L-04).
        let commondir_file = git_dir.join("commondir");
        let common_dir = std::fs::read_to_string(&commondir_file)
            .ok()
            .map(|s| git_dir.join(s.trim()))
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| git_dir.clone());
        let head = git_dir.join("HEAD");
        if head.exists() {
            println!("cargo:rerun-if-changed={}", head.display());
            if let Ok(contents) = std::fs::read_to_string(&head)
                && let Some(ref_rel) = contents.trim().strip_prefix("ref:")
            {
                let ref_rel = ref_rel.trim();
                let ref_in_git = git_dir.join(ref_rel);
                let ref_in_common = common_dir.join(ref_rel);
                if ref_in_git.exists() {
                    println!("cargo:rerun-if-changed={}", ref_in_git.display());
                } else if ref_in_common.exists() {
                    println!("cargo:rerun-if-changed={}", ref_in_common.display());
                }
            }
        }
        let packed_in_git = git_dir.join("packed-refs");
        let packed_in_common = common_dir.join("packed-refs");
        if packed_in_git.exists() {
            println!("cargo:rerun-if-changed={}", packed_in_git.display());
        } else if packed_in_common.exists() {
            println!("cargo:rerun-if-changed={}", packed_in_common.display());
        }
    }
    let sha = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=MI_HC_BUILD_SHA={sha}");
}

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    emit_build_sha();

    // Note: `cfg(target_os)` in a build script describes the *host*, so gate
    // on the target env vars instead (also enables Linux -> Windows cross).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest = asset_path("app.manifest");
    let has_manifest = manifest.exists();

    match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => {
            let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
            let script = out.join("app_icon.rc");
            let resource = out.join("app_icon.res");
            let ico = asset_path("app.ico");
            // Resolve the ICO relative to the working directory for non-ASCII checkout paths.
            std::fs::write(&script, "1 ICON \"app.ico\"\n").expect("write icon script");
            let target = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
            let compiler = find_msvc_tools::find_windows_sdk(&target)
                .and_then(|sdk| {
                    sdk.path()
                        .map(|dir| dir.join("rc.exe"))
                        .find(|p| p.is_file())
                })
                .unwrap_or_else(|| PathBuf::from("rc.exe"));
            let status = std::process::Command::new(compiler)
                .current_dir(ico.parent().unwrap())
                .arg("/nologo")
                .arg("/fo")
                .arg(&resource)
                .arg(&script)
                .status()
                .expect("Windows SDK rc.exe required for the Explorer icon");
            assert!(status.success(), "icon resource compilation failed");
            println!("cargo:rustc-link-arg={}", resource.display());
            if has_manifest {
                // link.exe merges this into the generated manifest.
                println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
                println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
            }
        }
        Ok("gnu") => {
            let ico = asset_path("app.ico");
            let mut rc = String::new();
            if ico.exists() {
                rc.push_str(&format!("1 ICON \"{}\"\n", rc_path(&ico)));
            }
            if has_manifest {
                // CREATEPROCESS_MANIFEST_RESOURCE_ID (1), RT_MANIFEST (24).
                rc.push_str(&format!("1 24 \"{}\"\n", rc_path(&manifest)));
            }
            if rc.is_empty() {
                return;
            }
            let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
            let rc_path = format!("{out_dir}/app.rc");
            let res_path = format!("{out_dir}/app_res.o");
            std::fs::write(&rc_path, rc).expect("write rc");

            // Prefer the target-prefixed windres (Linux cross builds), fall
            // back to a plain `windres` (MSYS2/MinGW on Windows).
            let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
            let prefixed = format!("{arch}-w64-mingw32-windres");
            let mut last_err = String::new();
            for tool in [prefixed.as_str(), "windres"] {
                match std::process::Command::new(tool)
                    .args([&rc_path, "-O", "coff", "-o", &res_path])
                    .status()
                {
                    Ok(status) if status.success() => {
                        println!("cargo:rustc-link-arg={res_path}");
                        return;
                    }
                    Ok(status) => last_err = format!("{tool} exited with {status}"),
                    Err(e) => last_err = format!("{tool}: {e}"),
                }
            }
            // Keep building (previous icon-only behaviour was silent), but
            // make a missing manifest/icon visible instead of silent.
            println!(
                "cargo:warning=windres failed ({last_err}); app icon and PerMonitorV2 manifest will NOT be embedded"
            );
        }
        _ => {}
    }
}
