//! Optional module registry, manifest/compatibility checker, GitHub/mirror
//! downloader, offline local-ZIP installer, update checker, rollback, and
//! uninstaller.
//!
//! Currently ships the built-in entry for `mi-mirror` (additional modules can
//! be appended to `BUILTIN_MODULES` in future releases). Official files are fetched only by mirror_setup.

#[path = "mirror_setup.rs"]
pub mod mirror_setup;

use crate::{
    Result,
    config::UpdateSource,
    paths,
    updater::{MIRROR_HOST, MIRROR_PREFIX},
};
use anyhow::{Context, bail, ensure};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::AsyncWriteExt;

pub const MODULE_ID_MIRROR: &str = "mi-mirror";
pub const MIRROR_API_VERSION: &str = "mirror-ipc-v1";
pub const MANIFEST_FILE_NAME: &str = "module-manifest.json";
pub const MODULE_GITHUB_REPO: &str = "Aurum807/mi-hyperconnect-modules";
pub const ALLOWED_MODULE_DOWNLOAD_PREFIX: &str =
    "https://github.com/Aurum807/mi-hyperconnect-modules/releases/download/";
const ALLOWED_MODULE_DOWNLOAD_PATH_PREFIX: &str =
    "/Aurum807/mi-hyperconnect-modules/releases/download/";

const ALLOWED_MODULE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    MIRROR_HOST,
];
const MAX_API_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTRACTED_FILES: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const DIRECT_CHECKSUM_PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Static descriptor for an optional downloadable module with built-in GitHub URL & SHA-256.
#[derive(Clone, Copy, Debug)]
pub struct ModuleSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
    pub version: &'static str,
    pub api_version: &'static str,
    pub min_host_version: &'static str,
    pub release_tag_prefix: &'static str,
    pub release_tag: &'static str,
    pub asset_name: &'static str,
    pub checksums_asset: &'static str,
    pub download_url: &'static str,
    pub sha256: &'static str,
    pub size_bytes: u64,
    pub entry_file: &'static str,
    pub extractor_file: Option<&'static str>,
    pub runtime_dir_name: Option<&'static str>,
    pub portable_subdir: &'static str,
    pub windows_only: bool,
}

/// Built-in optional module catalog.
/// Only `mi-mirror` is enabled for the initial modular release; future modules
/// will be added here once packaged and published to GitHub Releases.
pub const BUILTIN_MODULES: &[ModuleSpec] = &[ModuleSpec {
    id: MODULE_ID_MIRROR,
    name: "妙享桌面模块 (mi-mirror)",
    summary: "独立进程投屏与底部导航栏模块（不含小米官方二进制，安装后从本地官方安装包自动提取校验）",
    version: "1.0.1",
    api_version: MIRROR_API_VERSION,
    min_host_version: "2.6.0",
    release_tag_prefix: "mi-mirror-v",
    release_tag: "mi-mirror-v1.0.1",
    asset_name: "mi-mirror-win64.zip",
    checksums_asset: "mi-mirror-SHA256SUMS.txt",
    download_url: "https://github.com/Aurum807/mi-hyperconnect-modules/releases/download/mi-mirror-v1.0.1/mi-mirror-win64.zip",
    sha256: "784fca53ba52b2de4e602569dee5a63a691f82ee4b7cd2a467845dc7b41fb9dc",
    size_bytes: 511704,
    entry_file: "mi-mirror.exe",
    extractor_file: Some("mi-mirror-extract.exe"),
    runtime_dir_name: Some("mi-mirror-runtime"),
    portable_subdir: "plugins",
    windows_only: true,
}];

/// On-disk module manifest (`module-manifest.json`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleManifest {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: String,
    pub min_host_version: String,
    pub max_host_version: String,
    pub platform: String,
    pub entry: String,
    #[serde(default)]
    pub extractor: Option<String>,
    #[serde(default)]
    pub files: Vec<ManifestFile>,
    #[serde(default)]
    pub official_dependencies: Option<OfficialDepsSpec>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestFile {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfficialDepsSpec {
    pub archive_subpath: String,
    pub required_signer_cn: String,
    #[serde(default)]
    pub note: String,
    pub files: Vec<OfficialDepFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfficialDepFile {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub file_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledReceipt {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub installed_at_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleStatus {
    NotInstalled,
    Incompatible {
        version: String,
        reason: String,
        install_dir: PathBuf,
        managed: bool,
        can_rollback: bool,
    },
    NeedsOfficialDeps {
        version: String,
        entry_path: PathBuf,
        extractor_path: Option<PathBuf>,
        manifest_path: PathBuf,
        install_dir: PathBuf,
        runtime_dir: PathBuf,
        missing_count: usize,
        total_count: usize,
        managed: bool,
        can_rollback: bool,
    },
    Ready {
        version: String,
        entry_path: PathBuf,
        extractor_path: Option<PathBuf>,
        manifest_path: PathBuf,
        install_dir: PathBuf,
        runtime_dir: PathBuf,
        official_note: String,
        managed: bool,
        can_rollback: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleDownloadProgress {
    pub downloaded: u64,
    pub total: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleReleaseInfo {
    pub module_id: &'static str,
    pub tag: String,
    pub version: String,
    pub asset_name: String,
    pub download_url: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub notes: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleUpdateCheck {
    UpToDate { current: String },
    UpdateAvailable(ModuleReleaseInfo),
}

pub fn find_module(id: &str) -> Option<&'static ModuleSpec> {
    BUILTIN_MODULES.iter().find(|m| m.id == id)
}

pub fn module_install_dir(id: &str) -> PathBuf {
    paths::modules_dir().join(id)
}

pub fn module_rollback_dir(id: &str) -> PathBuf {
    paths::modules_dir().join(".rollback").join(id)
}

pub fn mirror_runtime_dir() -> PathBuf {
    paths::modules_dir()
        .join("mi-mirror-runtime")
        .join("Xiaomi")
}

/// Fast semver parser accepting optional leading `v` and numeric `major.minor.patch`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let core = s.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn check_manifest_compatibility(manifest: &ModuleManifest, host_version: &str) -> Result<()> {
    ensure!(
        manifest.schema_version == 1,
        "不支持的模块清单版本: {}",
        manifest.schema_version
    );
    ensure!(
        manifest.api_version == MIRROR_API_VERSION,
        "接口版本不兼容（需要 {MIRROR_API_VERSION}，模块为 {}）",
        manifest.api_version
    );
    let host = parse_semver(host_version)
        .with_context(|| format!("无法解析宿主版本号: {host_version}"))?;
    let min = parse_semver(&manifest.min_host_version)
        .with_context(|| format!("无法解析最低宿主版本号: {}", manifest.min_host_version))?;
    let max = parse_semver(&manifest.max_host_version)
        .with_context(|| format!("无法解析最高宿主版本号: {}", manifest.max_host_version))?;
    ensure!(
        host >= min,
        "当前主程序版本 v{host_version} 过低（该模块要求 >= v{}）",
        manifest.min_host_version
    );
    ensure!(
        host <= max,
        "当前主程序版本 v{host_version} 超出模块支持范围（<= v{}）",
        manifest.max_host_version
    );
    Ok(())
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Validates that `dir/module-manifest.json` exists, matches `spec.id`, is host-compatible,
/// and every file listed in `manifest.files` matches its pinned SHA-256 hash.
pub fn validate_module_dir(
    dir: &Path,
    spec: &ModuleSpec,
    host_version: &str,
) -> Result<ModuleManifest> {
    let manifest_path = dir.join(MANIFEST_FILE_NAME);
    ensure!(
        manifest_path.is_file(),
        "模块缺少清单文件 {MANIFEST_FILE_NAME}"
    );
    let raw = fs::read(&manifest_path)
        .with_context(|| format!("读取清单失败: {}", manifest_path.display()))?;
    let manifest: ModuleManifest =
        serde_json::from_slice(&raw).context("解析 module-manifest.json 失败")?;
    ensure!(
        manifest.id == spec.id,
        "模块 ID 不匹配（期望 {}，实际 {}）",
        spec.id,
        manifest.id
    );
    check_manifest_compatibility(&manifest, host_version)?;
    ensure!(!manifest.files.is_empty(), "模块清单未列出校验文件");
    for f in &manifest.files {
        let rel = sanitize_zip_rel_path(&f.name)?;
        let fp = dir.join(&rel);
        ensure!(fp.is_file(), "模块缺少文件: {}", f.name);
        let actual = sha256_file_hex(&fp)?;
        ensure!(
            actual.eq_ignore_ascii_case(&f.sha256),
            "模块文件校验失败（{}）：期望 {}，实际 {}",
            f.name,
            f.sha256,
            actual
        );
    }
    ensure!(
        dir.join(&manifest.entry).is_file(),
        "模块缺少入口文件: {}",
        manifest.entry
    );
    Ok(manifest)
}

/// Strictly verifies the installed `mi-mirror` module manifest, host compatibility,
/// exact SHA-256 of every listed module binary, and presence of official runtime files
/// immediately before launching `mi-mirror.exe`.
pub fn verify_ready_mirror_module() -> Result<(PathBuf, PathBuf)> {
    let spec = find_module(MODULE_ID_MIRROR).context("mi-mirror module spec missing")?;
    let (install_dir, _) = locate_module_dir(spec).context("妙享桌面模块未安装")?;
    let manifest = validate_module_dir(&install_dir, spec, env!("CARGO_PKG_VERSION"))?;
    let runtime_dir = resolve_runtime_dir(&install_dir);
    if let Some(deps) = &manifest.official_dependencies {
        for f in &deps.files {
            ensure!(
                runtime_dir.join(&f.name).is_file(),
                "缺少官方运行依赖文件: {}",
                f.name
            );
        }
    }
    Ok((install_dir.join(manifest.entry), runtime_dir))
}

fn locate_module_dir(spec: &ModuleSpec) -> Option<(PathBuf, bool)> {
    let managed_dir = module_install_dir(spec.id);
    if managed_dir.join(MANIFEST_FILE_NAME).is_file() && managed_dir.join(spec.entry_file).is_file()
    {
        return Some((managed_dir, true));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside_modules = dir.join("modules").join(spec.id);
        if beside_modules.join(MANIFEST_FILE_NAME).is_file()
            && beside_modules.join(spec.entry_file).is_file()
        {
            return Some((beside_modules, false));
        }
        let portable = dir.join(spec.portable_subdir);
        if portable.join(MANIFEST_FILE_NAME).is_file() && portable.join(spec.entry_file).is_file() {
            return Some((portable, false));
        }
    }
    None
}

fn resolve_runtime_dir(install_dir: &Path) -> PathBuf {
    let portable = install_dir.join("Xiaomi");
    if portable.join("MiScreenShare.exe").is_file() {
        return portable;
    }
    mirror_runtime_dir()
}

/// Fast UI/host inspection of an installed module (presence, manifest compatibility,
/// and official runtime file presence; full Authenticode/SHA-256 verification runs inside
/// `mi-mirror-extract.exe` and `mi-mirror.exe` before launching `MiScreenShare.exe`).
pub fn inspect_module(id: &str) -> ModuleStatus {
    let Some(spec) = find_module(id) else {
        return ModuleStatus::NotInstalled;
    };
    let can_rollback = module_rollback_dir(id).join(MANIFEST_FILE_NAME).is_file();
    let Some((install_dir, managed)) = locate_module_dir(spec) else {
        return ModuleStatus::NotInstalled;
    };
    let manifest_path = install_dir.join(MANIFEST_FILE_NAME);
    let manifest: ModuleManifest = match fs::read(&manifest_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
    {
        Some(m) => m,
        None => {
            return ModuleStatus::Incompatible {
                version: "unknown".into(),
                reason: "module-manifest.json 损坏或无法读取".into(),
                install_dir,
                managed,
                can_rollback,
            };
        }
    };
    if let Err(err) = check_manifest_compatibility(&manifest, env!("CARGO_PKG_VERSION")) {
        return ModuleStatus::Incompatible {
            version: manifest.version,
            reason: format!("{err:#}"),
            install_dir,
            managed,
            can_rollback,
        };
    }
    let entry_path = install_dir.join(&manifest.entry);
    let extractor_path = manifest
        .extractor
        .as_deref()
        .or(spec.extractor_file)
        .map(|name| install_dir.join(name))
        .filter(|p| p.is_file());
    let runtime_dir = resolve_runtime_dir(&install_dir);

    if let Some(deps) = &manifest.official_dependencies {
        let total_count = deps.files.len();
        let missing_count = deps
            .files
            .iter()
            .filter(|f| !runtime_dir.join(&f.name).is_file())
            .count();
        if missing_count > 0 {
            return ModuleStatus::NeedsOfficialDeps {
                version: manifest.version,
                entry_path,
                extractor_path,
                manifest_path,
                install_dir,
                runtime_dir,
                missing_count,
                total_count,
                managed,
                can_rollback,
            };
        }
        let official_note = if runtime_dir.join("components.lock.json").is_file() {
            let signed_override = fs::read_to_string(runtime_dir.join("components.lock.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v.get("signed_override").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            if signed_override {
                format!("{total_count}/{total_count} 项已就绪（新版官方签名）")
            } else {
                format!(
                    "{total_count}/{total_count} 项已验证（{}）",
                    deps.required_signer_cn
                )
            }
        } else {
            format!("{total_count}/{total_count} 项已存在（待校验）")
        };
        return ModuleStatus::Ready {
            version: manifest.version,
            entry_path,
            extractor_path,
            manifest_path,
            install_dir,
            runtime_dir,
            official_note,
            managed,
            can_rollback,
        };
    }

    ModuleStatus::Ready {
        version: manifest.version,
        entry_path,
        extractor_path,
        manifest_path,
        install_dir,
        runtime_dir,
        official_note: String::new(),
        managed,
        can_rollback,
    }
}

fn is_valid_module_download_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    let lower_raw = raw.to_ascii_lowercase();
    parsed.scheme() == "https"
        && parsed.host_str() == Some("github.com")
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && !raw.contains("..")
        && !lower_raw.contains("%2e")
        && !lower_raw.contains("%252e")
        && !raw.contains('\\')
        && parsed
            .path_segments()
            .is_some_and(|mut segs| !segs.any(|s| s == "." || s == ".."))
        && parsed
            .path()
            .starts_with(ALLOWED_MODULE_DOWNLOAD_PATH_PREFIX)
}

pub fn effective_download_url(raw_url: &str, source: UpdateSource) -> Result<String> {
    ensure!(
        is_valid_module_download_url(raw_url),
        "module download URL must point to official module repository ({MODULE_GITHUB_REPO})"
    );
    let parsed = Url::parse(raw_url).with_context(|| format!("invalid module URL: {raw_url}"))?;
    let url = match source {
        UpdateSource::GitHub => parsed.as_str().to_owned(),
        UpdateSource::Mirror => format!("{MIRROR_PREFIX}{}", parsed.as_str()),
    };
    validate_module_url(&url)?;
    Ok(url)
}

fn validate_module_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).with_context(|| format!("invalid module URL: {raw}"))?;
    ensure!(url.scheme() == "https", "only HTTPS module URLs allowed");
    let host = url
        .host_str()
        .context("module URL missing host")?
        .to_ascii_lowercase();
    ensure!(
        ALLOWED_MODULE_HOSTS.iter().any(|allowed| *allowed == host),
        "disallowed module download host: {host}"
    );
    Ok(url)
}

fn build_http_client(read_timeout: Duration) -> Result<Client> {
    let policy = redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 8 {
            return attempt.error("too many redirects");
        }
        let u = attempt.url();
        let ok = u.scheme() == "https"
            && u.host_str()
                .is_some_and(|h| ALLOWED_MODULE_HOSTS.contains(&h.to_ascii_lowercase().as_str()));
        if ok {
            attempt.follow()
        } else {
            attempt.error("redirect to untrusted host blocked")
        }
    });
    Client::builder()
        .user_agent(format!(
            "mi-hyperconnect-lite/{}",
            env!("CARGO_PKG_VERSION")
        ))
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(read_timeout)
        .redirect(policy)
        .build()
        .context("build module HTTP client")
}

fn stable_module_version(
    tag: &str,
    prefix: &str,
    draft: bool,
    prerelease: bool,
) -> Option<(u64, u64, u64)> {
    let version = tag.strip_prefix(prefix)?;
    if draft || prerelease || version.split('+').next()?.contains('-') {
        return None;
    }
    parse_semver(version)
}

fn bundled_upgrade(spec: &'static ModuleSpec, current: &str) -> Option<ModuleReleaseInfo> {
    if parse_semver(current)? >= parse_semver(spec.version)? {
        return None;
    }
    let data = bundled_archive(spec)?;
    verify_archive(data, spec.sha256).ok()?;
    Some(ModuleReleaseInfo {
        module_id: spec.id,
        tag: spec.release_tag.into(),
        version: spec.version.into(),
        asset_name: spec.asset_name.into(),
        download_url: spec.download_url.into(),
        sha256: spec.sha256.into(),
        size_bytes: data.len() as u64,
        notes: "随主程序提供，可离线升级".into(),
    })
}

/// Checks GitHub Releases for a newer version of `id` matching `spec.release_tag_prefix`.
/// Always fetches `SHA256SUMS` from direct GitHub (never trusting mirror checksums alone).
pub async fn check_module_update(id: &str, _source: UpdateSource) -> Result<ModuleUpdateCheck> {
    let spec = find_module(id).with_context(|| format!("unknown module id: {id}"))?;
    let current = match inspect_module(id) {
        ModuleStatus::Ready { version, .. }
        | ModuleStatus::NeedsOfficialDeps { version, .. }
        | ModuleStatus::Incompatible { version, .. } => version,
        ModuleStatus::NotInstalled => spec.version.to_owned(),
    };
    if let Some(info) = bundled_upgrade(spec, &current) {
        return Ok(ModuleUpdateCheck::UpdateAvailable(info));
    }
    let current_sv = parse_semver(&current).unwrap_or((0, 0, 0));

    #[derive(Deserialize)]
    struct ReleaseDto {
        tag_name: String,
        #[serde(default)]
        body: Option<String>,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        prerelease: bool,
        #[serde(default)]
        assets: Vec<AssetDto>,
    }
    #[derive(Clone, Deserialize)]
    struct AssetDto {
        name: String,
        browser_download_url: String,
        #[serde(default)]
        size: u64,
    }

    let api_url = format!("https://api.github.com/repos/{MODULE_GITHUB_REPO}/releases?per_page=20");
    let client = build_http_client(Duration::from_secs(12))?;
    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .context("连接 GitHub Releases API 失败")?;
    ensure!(
        resp.status().is_success(),
        "检查模块更新失败（HTTP {}）",
        resp.status().as_u16()
    );
    let body = resp.bytes().await?;
    ensure!(body.len() <= MAX_API_BYTES, "GitHub API 响应超出上限");
    let releases: Vec<ReleaseDto> = serde_json::from_slice(&body)?;

    struct Candidate {
        tag: String,
        version: (u64, u64, u64),
        asset: AssetDto,
        sums: Option<AssetDto>,
        notes: String,
    }
    let mut best: Option<Candidate> = None;
    for rel in releases {
        let Some(sv) = stable_module_version(
            &rel.tag_name,
            spec.release_tag_prefix,
            rel.draft,
            rel.prerelease,
        ) else {
            continue;
        };
        if sv <= current_sv {
            continue;
        }
        let Some(asset) = rel
            .assets
            .iter()
            .find(|a| a.name == spec.asset_name)
            .cloned()
        else {
            continue;
        };
        if !is_valid_module_download_url(&asset.browser_download_url) {
            continue;
        }
        let sums = rel
            .assets
            .iter()
            .find(|a| {
                a.name == spec.checksums_asset
                    && is_valid_module_download_url(&a.browser_download_url)
            })
            .cloned();
        if best.as_ref().is_none_or(|c| sv > c.version) {
            best = Some(Candidate {
                tag: rel.tag_name,
                version: sv,
                asset,
                sums,
                notes: rel.body.unwrap_or_default(),
            });
        }
    }

    let Some(Candidate {
        tag,
        version: sv,
        asset,
        sums,
        notes,
    }) = best
    else {
        return Ok(ModuleUpdateCheck::UpToDate { current });
    };
    let Some(sums_asset) = sums else {
        bail!("新版本 {tag} 缺少校验文件 {}", spec.checksums_asset);
    };
    let probe_client = build_http_client(DIRECT_CHECKSUM_PROBE_TIMEOUT)?;
    let sums_text = probe_client
        .get(&sums_asset.browser_download_url)
        .send()
        .await
        .context("无法从 GitHub 直连获取模块 SHA256 校验文件")?
        .error_for_status()?
        .text()
        .await?;
    let expected_sha = sums_text
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let name = parts.next()?.trim_start_matches('*');
            (name == spec.asset_name
                && hash.len() == 64
                && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
        })
        .context("校验文件中未找到目标模块包的 SHA-256")?;

    Ok(ModuleUpdateCheck::UpdateAvailable(ModuleReleaseInfo {
        module_id: spec.id,
        tag,
        version: format!("{}.{}.{}", sv.0, sv.1, sv.2),
        asset_name: asset.name,
        download_url: asset.browser_download_url,
        sha256: expected_sha,
        size_bytes: asset.size,
        notes,
    }))
}

/// Downloads, verifies SHA-256, checks manifest compatibility, and installs `id`
/// using the pinned built-in GitHub URL (with optional China mirror proxy).
pub async fn install_module<F>(
    id: &str,
    source: UpdateSource,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(ModuleDownloadProgress) + Send,
{
    let spec = find_module(id).with_context(|| format!("unknown module id: {id}"))?;
    install_module_from_url(
        spec,
        spec.download_url,
        spec.sha256,
        spec.size_bytes,
        source,
        cancel,
        on_progress,
    )
    .await
}

/// Downloads and installs a specific verified release from `check_module_update`.
pub async fn install_module_release<F>(
    info: &ModuleReleaseInfo,
    source: UpdateSource,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(ModuleDownloadProgress) + Send,
{
    let spec = find_module(info.module_id)
        .with_context(|| format!("unknown module id: {}", info.module_id))?;
    install_module_from_url(
        spec,
        &info.download_url,
        &info.sha256,
        info.size_bytes,
        source,
        cancel,
        on_progress,
    )
    .await
}

impl ModuleSpec {
    pub fn install_size(&self) -> u64 {
        bundled_archive(self).map_or(self.size_bytes, |bytes| bytes.len() as u64)
    }
}

/// Only the Windows x64 module is embedded. Updates still use the release URL.
pub fn bundled_archive(spec: &ModuleSpec) -> Option<&'static [u8]> {
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    if spec.id == MODULE_ID_MIRROR {
        return Some(include_bytes!("../assets/mi-mirror-win64.zip"));
    }
    let _ = spec;
    None
}

fn verify_archive(data: &[u8], digest: &str) -> Result<()> {
    ensure!(data.len() as u64 <= MAX_ARCHIVE_BYTES, "模块包超过大小限制");
    ensure!(data.starts_with(b"PK\x03\x04"), "返回的内容不是 ZIP 模块包");
    ensure!(
        hex::encode(Sha256::digest(data)).eq_ignore_ascii_case(digest),
        "模块包 SHA-256 校验失败"
    );
    Ok(())
}

fn http_problem(code: u16) -> String {
    let why = match code {
        404 => "仓库或发布附件不存在，或未公开",
        403 | 429 => "访问受限或请求过于频繁",
        500..=599 => "下载服务暂时不可用",
        _ => "下载请求失败",
    };
    format!("HTTP {code} {why}")
}

async fn fetch_archive(
    client: &Client,
    url: &str,
    expected_size: u64,
    digest: &str,
    progress: &mut (impl FnMut(ModuleDownloadProgress) + Send),
) -> Result<Vec<u8>> {
    let mut resp = client.get(url).send().await.map_err(|e| {
        if e.is_timeout() {
            anyhow::anyhow!("连接超时")
        } else if e.is_redirect() {
            anyhow::anyhow!("重定向地址不受信任")
        } else {
            anyhow::anyhow!("连接失败，请检查网络或代理设置")
        }
    })?;
    ensure!(
        resp.status().is_success(),
        "{}",
        http_problem(resp.status().as_u16())
    );
    let total = resp.content_length().unwrap_or(expected_size);
    ensure!(total <= MAX_ARCHIVE_BYTES, "模块包超过大小限制");
    let mut data = Vec::new();
    progress(ModuleDownloadProgress {
        downloaded: 0,
        total,
    });
    while let Some(chunk) = resp.chunk().await.context("读取模块数据失败")? {
        ensure!(
            data.len() + chunk.len() <= MAX_ARCHIVE_BYTES as usize,
            "模块包超过大小限制"
        );
        data.extend_from_slice(&chunk);
        progress(ModuleDownloadProgress {
            downloaded: data.len() as u64,
            total,
        });
    }
    verify_archive(&data, digest)?;
    Ok(data)
}

async fn acquire_archive(
    spec: &ModuleSpec,
    raw_url: &str,
    source: UpdateSource,
    expected_size: u64,
    digest: &str,
    cancel: &AtomicBool,
    progress: &mut (impl FnMut(ModuleDownloadProgress) + Send),
) -> Result<Vec<u8>> {
    ensure!(!cancel.load(Ordering::Acquire), "已取消下载");
    let mut errors = Vec::new();
    if raw_url == spec.download_url
        && digest.eq_ignore_ascii_case(spec.sha256)
        && let Some(data) = bundled_archive(spec)
    {
        match verify_archive(data, spec.sha256) {
            Ok(()) => {
                let n = data.len() as u64;
                progress(ModuleDownloadProgress {
                    downloaded: n,
                    total: n,
                });
                return Ok(data.to_vec());
            }
            Err(e) => errors.push(format!("随附包不可用（{e}）")),
        }
    }
    let client = build_http_client(READ_TIMEOUT)?;
    let alt = if source == UpdateSource::GitHub {
        UpdateSource::Mirror
    } else {
        UpdateSource::GitHub
    };
    for src in [source, alt] {
        let label = if src == UpdateSource::GitHub {
            "GitHub"
        } else {
            "国内镜像"
        };
        let url = effective_download_url(raw_url, src)?;
        let result = tokio::select! {
            _=async {while !cancel.load(Ordering::Acquire){tokio::time::sleep(Duration::from_millis(120)).await;}}=>bail!("已取消下载"),
            r=fetch_archive(&client,&url,expected_size,digest,progress)=>r,
        };
        match result {
            Ok(data) => return Ok(data),
            Err(e) => errors.push(format!("{label}（{e}）")),
        }
    }
    bail!(
        "{}。可选择「从本地 ZIP 安装」导入 {}。",
        errors.join("；"),
        spec.asset_name
    )
}

async fn install_module_from_url<F>(
    spec: &'static ModuleSpec,
    raw_url: &str,
    expected_sha256: &str,
    expected_size: u64,
    source: UpdateSource,
    cancel: Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<PathBuf>
where
    F: FnMut(ModuleDownloadProgress) + Send,
{
    if spec.windows_only && !cfg!(target_os = "windows") {
        bail!("模块「{}」仅支持 Windows x64", spec.name);
    }

    effective_download_url(raw_url, source)?;
    let root = paths::modules_dir();
    let tmp_root = root.join(".tmp");
    fs::create_dir_all(&tmp_root).context("create module staging directory")?;

    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let part_path = tmp_root.join(format!("{}-{nonce}.zip.part", spec.id));
    let extract_dir = tmp_root.join(format!("{}-{nonce}-extract", spec.id));

    let result = async {
        let data = acquire_archive(
            spec,
            raw_url,
            source,
            expected_size,
            expected_sha256,
            &cancel,
            &mut on_progress,
        )
        .await?;
        ensure!(!cancel.load(Ordering::Acquire), "已取消下载");
        let actual_sha = hex::encode(Sha256::digest(&data));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)
            .await?;
        file.write_all(&data).await?;
        file.flush().await?;
        drop(file);
        drop(data);

        let part_clone = part_path.clone();
        let extract_clone = extract_dir.clone();
        tokio::task::spawn_blocking(move || extract_zip_safe(&part_clone, &extract_clone))
            .await
            .context("module extract task panicked")??;

        let manifest = validate_module_dir(&extract_dir, spec, env!("CARGO_PKG_VERSION"))?;
        let receipt = InstalledReceipt {
            id: spec.id.to_owned(),
            version: manifest.version.clone(),
            sha256: actual_sha,
            installed_at_secs: crate::common::epoch_secs(),
        };
        fs::write(
            extract_dir.join("module.json"),
            serde_json::to_vec_pretty(&receipt)?,
        )
        .context("write module.json receipt")?;

        if cancel.load(Ordering::Acquire) {
            bail!("已取消下载");
        }

        swap_staged_module(spec, &extract_dir, &root)?;
        Ok(module_install_dir(spec.id).join(manifest.entry))
    }
    .await;

    let _ = fs::remove_file(&part_path);
    if extract_dir.exists() {
        let _ = fs::remove_dir_all(&extract_dir);
    }
    result
}

/// Installs a module offline from a local `.zip` archive after verifying
/// `module-manifest.json`, host compatibility, and every file's SHA-256.
pub fn install_module_from_local_zip(id: &str, zip_path: &Path) -> Result<PathBuf> {
    let spec = find_module(id).with_context(|| format!("unknown module id: {id}"))?;
    ensure!(
        zip_path.is_file(),
        "模块压缩包不存在: {}",
        zip_path.display()
    );
    install_local_zip_into(
        spec,
        zip_path,
        &paths::modules_dir(),
        env!("CARGO_PKG_VERSION"),
    )
}

fn install_local_zip_into(
    spec: &ModuleSpec,
    zip_path: &Path,
    modules_root: &Path,
    host_version: &str,
) -> Result<PathBuf> {
    let tmp_root = modules_root.join(".tmp");
    fs::create_dir_all(&tmp_root)?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let extract_dir = tmp_root.join(format!("{}-{nonce}-local", spec.id));
    let res = (|| -> Result<PathBuf> {
        extract_zip_safe(zip_path, &extract_dir)?;
        let manifest = validate_module_dir(&extract_dir, spec, host_version)?;
        let zip_sha = sha256_file_hex(zip_path)?;
        let receipt = InstalledReceipt {
            id: spec.id.to_owned(),
            version: manifest.version.clone(),
            sha256: zip_sha,
            installed_at_secs: crate::common::epoch_secs(),
        };
        fs::write(
            extract_dir.join("module.json"),
            serde_json::to_vec_pretty(&receipt)?,
        )?;
        swap_staged_module(spec, &extract_dir, modules_root)?;
        Ok(modules_root.join(spec.id).join(manifest.entry))
    })();
    if extract_dir.exists() {
        let _ = fs::remove_dir_all(&extract_dir);
    }
    res
}

fn swap_staged_module(spec: &ModuleSpec, extract_dir: &Path, modules_root: &Path) -> Result<()> {
    let target_dir = modules_root.join(spec.id);
    let rollback_root = modules_root.join(".rollback");
    let rollback_dir = rollback_root.join(spec.id);
    let tmp_old = modules_root.join(".tmp").join(format!(
        "{}-{}-prev",
        spec.id,
        uuid::Uuid::new_v4().simple()
    ));

    fs::create_dir_all(&rollback_root)?;
    if target_dir.exists() {
        fs::rename(&target_dir, &tmp_old).with_context(|| {
            format!(
                "无法替换旧版模块目录（请先结束投屏并关闭 {}）",
                spec.entry_file
            )
        })?;
    }
    if let Err(err) = fs::rename(extract_dir, &target_dir) {
        if tmp_old.exists() {
            let _ = fs::rename(&tmp_old, &target_dir);
        }
        return Err(err).context("写入新模块目录失败");
    }
    if tmp_old.exists() {
        if rollback_dir.exists() {
            let _ = fs::remove_dir_all(&rollback_dir);
        }
        if fs::rename(&tmp_old, &rollback_dir).is_err() {
            let _ = fs::remove_dir_all(&tmp_old);
        }
    }
    Ok(())
}

/// Rolls back a managed module to its previously installed version in `.rollback/<id>/`.
pub fn rollback_module(id: &str) -> Result<String> {
    let spec = find_module(id).with_context(|| format!("unknown module id: {id}"))?;
    rollback_module_in(spec, &paths::modules_dir(), env!("CARGO_PKG_VERSION"))
}

fn rollback_module_in(
    spec: &ModuleSpec,
    modules_root: &Path,
    host_version: &str,
) -> Result<String> {
    let rollback_dir = modules_root.join(".rollback").join(spec.id);
    let target_dir = modules_root.join(spec.id);
    ensure!(rollback_dir.is_dir(), "没有可回退的旧版本备份");
    let manifest = validate_module_dir(&rollback_dir, spec, host_version)?;
    let tmp_cur = modules_root.join(".tmp").join(format!(
        "{}-{}-cur",
        spec.id,
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(modules_root.join(".tmp"))?;

    if target_dir.exists() {
        fs::rename(&target_dir, &tmp_cur)
            .with_context(|| format!("无法替换当前模块目录（请先关闭 {}）", spec.entry_file))?;
    }
    if let Err(err) = fs::rename(&rollback_dir, &target_dir) {
        if tmp_cur.exists() {
            let _ = fs::rename(&tmp_cur, &target_dir);
        }
        return Err(err).context("回退模块失败");
    }
    if tmp_cur.exists() {
        let _ = fs::rename(&tmp_cur, &rollback_dir);
    }
    Ok(manifest.version)
}

/// Removes a managed module installed under `<data_dir>/modules/<id>/` (and optionally
/// removes its extracted official runtime directory).
pub fn uninstall_module(id: &str, remove_official_runtime: bool) -> Result<()> {
    let spec = find_module(id).with_context(|| format!("unknown module id: {id}"))?;
    let target = module_install_dir(spec.id);
    if target.exists() {
        fs::remove_dir_all(&target)
            .with_context(|| format!("卸载模块失败（请先关闭正在运行的 {}）", spec.entry_file))?;
    }
    let rollback = module_rollback_dir(spec.id);
    if rollback.exists() {
        let _ = fs::remove_dir_all(&rollback);
    }
    if remove_official_runtime && let Some(rt_name) = spec.runtime_dir_name {
        let rt_root = paths::modules_dir().join(rt_name);
        if rt_root.exists() {
            fs::remove_dir_all(&rt_root)
                .with_context(|| "清理官方运行依赖失败（请先结束投屏窗口）")?;
        }
    }
    Ok(())
}

/// Pure-Rust ZIP extractor supporting Stored (method 0) and Deflate (method 8)
/// entries, with strict Zip-Slip, symlink, file count, and total unpacked size limits.
pub(crate) fn extract_zip_safe(zip_path: &Path, dest_dir: &Path) -> Result<()> {
    let data = fs::read(zip_path).with_context(|| format!("read zip {}", zip_path.display()))?;
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("create extract dir {}", dest_dir.display()))?;

    ensure!(data.len() >= 22, "zip archive too small");
    let min_eocd = data.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    for i in (min_eocd..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + comment_len == data.len() {
                eocd_pos = Some(i);
                break;
            }
        }
    }
    let eocd = eocd_pos.context("invalid zip: EOCD record not found")?;
    let total_entries = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes(data[eocd + 12..eocd + 16].try_into()?) as usize;
    let cd_offset = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into()?) as usize;
    ensure!(total_entries > 0, "zip archive is empty");
    ensure!(
        total_entries <= MAX_EXTRACTED_FILES,
        "zip entry count exceeds limit ({total_entries})"
    );
    ensure!(
        cd_offset
            .checked_add(cd_size)
            .is_some_and(|end| end <= eocd),
        "invalid zip central directory bounds"
    );

    let mut pos = cd_offset;
    let mut total_unpacked: u64 = 0;

    for _ in 0..total_entries {
        ensure!(
            pos + 46 <= cd_offset + cd_size,
            "truncated central directory"
        );
        ensure!(
            &data[pos..pos + 4] == b"PK\x01\x02",
            "invalid central directory entry signature"
        );
        let version_made_by = u16::from_le_bytes([data[pos + 4], data[pos + 5]]);
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let comp_size = u32::from_le_bytes(data[pos + 20..pos + 24].try_into()?) as usize;
        let uncomp_size = u32::from_le_bytes(data[pos + 24..pos + 28].try_into()?) as u64;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let ext_attr = u32::from_le_bytes(data[pos + 38..pos + 42].try_into()?);
        let local_offset = u32::from_le_bytes(data[pos + 42..pos + 46].try_into()?) as usize;
        let is_unix_symlink =
            (version_made_by >> 8) == 3 && ((ext_attr >> 16) & 0o170000) == 0o120000;
        ensure!(!is_unix_symlink, "zip symlink entry rejected");

        let name_end = pos + 46 + name_len;
        ensure!(name_end <= cd_offset + cd_size, "truncated entry name");
        let raw_name = std::str::from_utf8(&data[pos + 46..name_end])
            .context("non-UTF8 zip entry filename")?;
        pos = name_end + extra_len + comment_len;

        let rel_path = sanitize_zip_rel_path(raw_name)?;
        if raw_name.ends_with('/') || raw_name.ends_with('\\') {
            if !rel_path.as_os_str().is_empty() {
                fs::create_dir_all(dest_dir.join(&rel_path))?;
            }
            continue;
        }
        ensure!(!rel_path.as_os_str().is_empty(), "empty zip entry filename");

        total_unpacked = total_unpacked.saturating_add(uncomp_size);
        ensure!(
            total_unpacked <= MAX_EXTRACTED_BYTES,
            "unpacked zip exceeds size limit"
        );

        ensure!(
            local_offset + 30 <= data.len()
                && &data[local_offset..local_offset + 4] == b"PK\x03\x04",
            "invalid local file header for {raw_name}"
        );
        let lf_name_len =
            u16::from_le_bytes([data[local_offset + 26], data[local_offset + 27]]) as usize;
        let lf_extra_len =
            u16::from_le_bytes([data[local_offset + 28], data[local_offset + 29]]) as usize;
        let payload_start = local_offset + 30 + lf_name_len + lf_extra_len;
        let payload_end = payload_start
            .checked_add(comp_size)
            .context("zip payload offset overflow")?;
        ensure!(
            payload_end <= data.len(),
            "truncated zip payload for {raw_name}"
        );
        let compressed = &data[payload_start..payload_end];

        let out_path = dest_dir.join(&rel_path);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = fs::File::create(&out_path)
            .with_context(|| format!("create extracted file {}", out_path.display()))?;

        match method {
            0 => {
                ensure!(
                    compressed.len() as u64 == uncomp_size,
                    "stored zip entry size mismatch for {raw_name}"
                );
                out_file.write_all(compressed)?;
            }
            8 => {
                let mut decoder = flate2::read::DeflateDecoder::new(compressed);
                let mut buf = [0u8; 32 * 1024];
                let mut written: u64 = 0;
                loop {
                    let n = decoder.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    written = written.saturating_add(n as u64);
                    ensure!(
                        written <= uncomp_size && written <= MAX_EXTRACTED_BYTES,
                        "deflate stream exceeded declared size for {raw_name}"
                    );
                    out_file.write_all(&buf[..n])?;
                }
                ensure!(
                    written == uncomp_size,
                    "deflate size mismatch for {raw_name} ({written} != {uncomp_size})"
                );
            }
            other => bail!("unsupported zip compression method {other} for {raw_name}"),
        }
        out_file.flush()?;
    }

    Ok(())
}

fn sanitize_zip_rel_path(raw: &str) -> Result<PathBuf> {
    let normalized = raw.replace('\\', "/");
    ensure!(
        !normalized.starts_with('/') && !normalized.contains(':'),
        "unsafe absolute or drive-prefixed zip path: {raw}"
    );
    let mut out = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("zip path traversal blocked: {raw}");
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_multi_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = Vec::new();
        let mut cd = Vec::new();
        for (name, payload) in entries {
            let local_offset = z.len() as u32;
            z.extend_from_slice(b"PK\x03\x04");
            z.extend_from_slice(&20u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes()); // stored
            z.extend_from_slice(&0u32.to_le_bytes());
            z.extend_from_slice(&0u32.to_le_bytes());
            z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(name.as_bytes());
            z.extend_from_slice(payload);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = z.len() as u32;
        let cd_size = cd.len() as u32;
        z.extend_from_slice(&cd);
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        z.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_offset.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn builtin_modules_has_only_mi_mirror_with_valid_urls_and_sha256() {
        assert_eq!(BUILTIN_MODULES.len(), 1);
        let spec = &BUILTIN_MODULES[0];
        assert_eq!(spec.id, MODULE_ID_MIRROR);
        let direct = effective_download_url(spec.download_url, UpdateSource::GitHub).unwrap();
        assert!(direct.starts_with(ALLOWED_MODULE_DOWNLOAD_PREFIX));
        let mirror = effective_download_url(spec.download_url, UpdateSource::Mirror).unwrap();
        assert!(mirror.starts_with(MIRROR_PREFIX));
        assert_eq!(spec.sha256.len(), 64);
        assert!(spec.sha256.bytes().all(|b| b.is_ascii_hexdigit()));

        // Reject wrong repository (including host repo), traversal, backslashes, userinfo, ports, and HTTP.
        let rejected = [
            "https://github.com/Aurum807/mi-hyperconnect-lite/releases/download/mi-mirror-v1.0.0/mi-mirror-win64.zip",
            "https://github.com/Aurum807/mi-hyperconnect-modules/releases/download/../../other/repo/releases/download/v1.0.0/a.zip",
            "https://github.com/Aurum807/mi-hyperconnect-modules/releases/download/%2e%2e/other/a.zip",
            "https://github.com/Aurum807/mi-hyperconnect-modules/releases/download/mi-mirror-v1.0.0\\a.zip",
            "https://user:pass@github.com/Aurum807/mi-hyperconnect-modules/releases/download/mi-mirror-v1.0.0/a.zip",
            "https://github.com:8443/Aurum807/mi-hyperconnect-modules/releases/download/mi-mirror-v1.0.0/a.zip",
            "http://github.com/Aurum807/mi-hyperconnect-modules/releases/download/mi-mirror-v1.0.0/a.zip",
        ];
        for bad in rejected {
            assert!(
                effective_download_url(bad, UpdateSource::GitHub).is_err(),
                "expected rejection for {bad}"
            );
            assert!(
                effective_download_url(bad, UpdateSource::Mirror).is_err(),
                "expected mirror rejection for {bad}"
            );
        }
    }

    #[test]
    fn module_notice_only_recommends_stable_releases() {
        let check = |tag: &str, draft, pre| stable_module_version(tag, "mi-mirror-v", draft, pre);
        assert_eq!(check("mi-mirror-v1.2.0", false, false), Some((1, 2, 0)));
        assert_eq!(check("mi-mirror-v1.2.0", false, true), None);
        assert_eq!(check("mi-mirror-v1.2.0", true, false), None);
        assert_eq!(check("mi-mirror-v1.2.0-rc1", false, false), None);
        assert_eq!(check("other-v1.2.0", false, false), None);
    }

    #[test]
    fn semver_and_manifest_compatibility_checks() {
        let mut m = ModuleManifest {
            schema_version: 1,
            id: MODULE_ID_MIRROR.into(),
            name: "test".into(),
            version: "1.0.0".into(),
            api_version: MIRROR_API_VERSION.into(),
            min_host_version: "2.6.0".into(),
            max_host_version: "2.99.99".into(),
            platform: "windows-x86_64".into(),
            entry: "mi-mirror.exe".into(),
            extractor: None,
            files: vec![],
            official_dependencies: None,
        };
        assert!(check_manifest_compatibility(&m, "2.6.0").is_ok());
        assert!(check_manifest_compatibility(&m, "2.10.3").is_ok());
        assert!(check_manifest_compatibility(&m, "2.5.1").is_err());
        assert!(check_manifest_compatibility(&m, "3.0.0").is_err());
        m.api_version = "mirror-ipc-v99".into();
        assert!(check_manifest_compatibility(&m, "2.6.0").is_err());
    }

    #[test]
    fn local_zip_install_upgrade_rollback_and_tamper_rejection() {
        let root = std::env::temp_dir().join(format!("mi_mod_rb_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let spec = &BUILTIN_MODULES[0];

        let make_pkg = |ver: &str, exe_body: &[u8]| -> Vec<u8> {
            let exe_sha = hex::encode(Sha256::digest(exe_body));
            let man = ModuleManifest {
                schema_version: 1,
                id: spec.id.into(),
                name: spec.name.into(),
                version: ver.into(),
                api_version: MIRROR_API_VERSION.into(),
                min_host_version: "2.6.0".into(),
                max_host_version: "2.99.99".into(),
                platform: "windows-x86_64".into(),
                entry: "mi-mirror.exe".into(),
                extractor: None,
                files: vec![ManifestFile {
                    name: "mi-mirror.exe".into(),
                    sha256: exe_sha,
                    size_bytes: exe_body.len() as u64,
                }],
                official_dependencies: None,
            };
            let man_bytes = serde_json::to_vec(&man).unwrap();
            build_multi_zip(&[
                ("mi-mirror.exe", exe_body),
                (MANIFEST_FILE_NAME, &man_bytes),
            ])
        };

        let z1 = root.join("v1.zip");
        fs::write(&z1, make_pkg("1.0.0", b"plugin-v1")).unwrap();
        install_local_zip_into(spec, &z1, &root, "2.6.0").unwrap();
        assert_eq!(
            fs::read(root.join(spec.id).join("mi-mirror.exe")).unwrap(),
            b"plugin-v1"
        );

        let z2 = root.join("v2.zip");
        fs::write(&z2, make_pkg("1.1.0", b"plugin-v2")).unwrap();
        install_local_zip_into(spec, &z2, &root, "2.6.0").unwrap();
        assert_eq!(
            fs::read(root.join(spec.id).join("mi-mirror.exe")).unwrap(),
            b"plugin-v2"
        );

        // Tampered file inside installed dir must be caught by validation.
        fs::write(root.join(spec.id).join("mi-mirror.exe"), b"evil").unwrap();
        assert!(validate_module_dir(&root.join(spec.id), spec, "2.6.0").is_err());

        // Rollback restores verified v1.0.0.
        let rolled = rollback_module_in(spec, &root, "2.6.0").unwrap();
        assert_eq!(rolled, "1.0.0");
        assert_eq!(
            fs::read(root.join(spec.id).join("mi-mirror.exe")).unwrap(),
            b"plugin-v1"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn zip_slip_paths_are_rejected() {
        assert!(sanitize_zip_rel_path("../evil.exe").is_err());
        assert!(sanitize_zip_rel_path("a/../../evil.exe").is_err());
        assert!(sanitize_zip_rel_path("/etc/passwd").is_err());
        assert!(sanitize_zip_rel_path("C:\\Windows\\evil.exe").is_err());
        assert_eq!(
            sanitize_zip_rel_path("sub/ok.txt").unwrap(),
            PathBuf::from("sub").join("ok.txt")
        );
    }
}

#[cfg(test)]
mod archive_tests {
    use super::*;
    #[test]
    fn rejects_html_and_wrong_hash() {
        assert!(verify_archive(b"<html>", "bad").is_err());
        assert!(verify_archive(b"PK\x03\x04", "bad").is_err());
        assert!(http_problem(404).contains("未公开"));
    }
    #[test]
    fn check_supplied_bundle() {
        let spec = &BUILTIN_MODULES[0];
        let data = bundled_archive(spec).unwrap();
        assert_eq!(data.len() as u64, spec.size_bytes);
        let upgrade = bundled_upgrade(spec, "1.0.0").unwrap();
        assert_eq!(upgrade.version, spec.version);
        assert!(bundled_upgrade(spec, spec.version).is_none());
        assert!(bundled_upgrade(spec, "99.0.0").is_none());
        verify_archive(data, spec.sha256).unwrap();
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir_all(&root).unwrap();
        let path = root.join(spec.asset_name);
        fs::write(&path, data).unwrap();
        let installed =
            install_local_zip_into(spec, &path, &root, env!("CARGO_PKG_VERSION")).unwrap();
        assert!(installed.is_file());
        let manifest: ModuleManifest =
            serde_json::from_slice(&fs::read(root.join(spec.id).join(MANIFEST_FILE_NAME)).unwrap())
                .unwrap();
        assert_eq!(manifest.version, spec.version);
        fs::remove_dir_all(root).unwrap();
    }
}
