//! Infrastructure shared by every layer: errors, time, private file storage and pure-Rust AES-256-GCM.
pub mod logging;
pub mod system_proxy;
pub use crate::paths;
pub use anyhow::{Error, Result};
pub use system_proxy::windows_system_proxy;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::ensure;
use rand::RngCore;
use std::{
    path::Path,
    sync::{Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};

/// Logs a non-fatal error with context instead of silently swallowing it via `let _ =`.
#[doc(hidden)]
pub fn log_warn_err(context: &str, err: &dyn std::fmt::Display) {
    tracing::warn!("{context}: {err}");
}

/// Logs a warning when a `Result` expression evaluates to `Err`.
#[macro_export]
macro_rules! warn_on_err {
    ($expr:expr, $($arg:tt)+) => {
        if let Err(ref __err) = $expr {
            $crate::common::log_warn_err(&format!($($arg)+), __err);
        }
    };
}

/// Acquires a `std::sync::Mutex`, logging and recovering if a prior holder panicked.
#[inline]
pub fn lock_or_recover<'a, T>(mutex: &'a Mutex<T>, label: &str) -> MutexGuard<'a, T> {
    mutex.lock().unwrap_or_else(|err| {
        tracing::warn!("mutex `{label}` was poisoned by a previous panic; recovering");
        err.into_inner()
    })
}

pub(crate) fn aes_encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key length"))?;
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    #[allow(deprecated)]
    let ct_and_tag = cipher
        .encrypt(Nonce::from_slice(&iv), data)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encryption failed"))?;
    let mut out = Vec::with_capacity(12 + ct_and_tag.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

pub(crate) fn aes_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    ensure!(data.len() >= 28, "Truncated AES-GCM packet");
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key length"))?;
    #[allow(deprecated)]
    cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .map_err(|_| anyhow::anyhow!("AES-256-GCM decryption failed"))
}

#[cfg(unix)]
fn verify_unix_ancestors(dir: &Path, euid: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for ancestor in dir.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let Ok(lmeta) = std::fs::symlink_metadata(ancestor) else {
            continue;
        };
        let meta = if lmeta.file_type().is_symlink() {
            ensure!(
                lmeta.uid() == 0,
                "refusing to traverse user-owned symlink ancestor: {}",
                ancestor.display()
            );
            std::fs::metadata(ancestor)?
        } else {
            lmeta
        };
        ensure!(
            meta.is_dir(),
            "refusing to traverse non-directory ancestor: {}",
            ancestor.display()
        );
        let uid = meta.uid();
        ensure!(
            uid == euid || uid == 0,
            "refusing to traverse ancestor owned by another user: {}",
            ancestor.display()
        );
        let mode = meta.mode();
        if (mode & 0o022) != 0 {
            ensure!(
                uid == 0 && (mode & 0o1000) != 0,
                "refusing to traverse group/world-writable non-sticky ancestor: {}",
                ancestor.display()
            );
        }
    }
    Ok(())
}

/// Verifies an existing private directory without creating it (no-op if it does not exist).
pub fn verify_private_dir_if_exists(dir: &Path) -> Result<()> {
    if std::fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    ensure_private_dir_sync(dir)
}

pub fn ensure_private_dir_sync(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: `geteuid` takes no arguments and always succeeds.
        let euid = unsafe { geteuid() };
        verify_unix_ancestors(dir, euid)?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let meta = std::fs::symlink_metadata(dir)?;
        ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            "refusing to use non-directory or symlink path: {}",
            dir.display()
        );
        ensure!(
            meta.uid() == euid,
            "refusing to use private directory owned by another user: {}",
            dir.display()
        );
        ensure!(
            (meta.mode() & 0o022) == 0,
            "refusing to use group/world-writable private directory: {}",
            dir.display()
        );
        if (meta.mode() & 0o077) != 0 {
            let dir_file = std::fs::File::open(dir)?;
            let fmeta = dir_file.metadata()?;
            ensure!(
                fmeta.dev() == meta.dev() && fmeta.ino() == meta.ino(),
                "private directory changed while tightening permissions: {}",
                dir.display()
            );
            dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            let meta = std::fs::symlink_metadata(dir)?;
            ensure!(
                meta.is_dir() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                "refusing to use reparse-point or non-directory path: {}",
                dir.display()
            );
        }
    }
    Ok(())
}

/// Best-effort permission tightening (`0600`) for an existing owned regular file (e.g. rotated
/// legacy `daemon.log` / `daemon.log.1` after upgrading on Unix).
pub(crate) fn tighten_existing_private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        let Ok(lmeta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if !lmeta.file_type().is_file() {
            return;
        }
        // SAFETY: `geteuid` takes no arguments and always succeeds.
        let euid = unsafe { geteuid() };
        if lmeta.uid() != euid || (lmeta.mode() & 0o077) == 0 {
            return;
        }
        if let Ok(file) = std::fs::File::open(path)
            && let Ok(fmeta) = file.metadata()
            && fmeta.dev() == lmeta.dev()
            && fmeta.ino() == lmeta.ino()
            && fmeta.uid() == euid
        {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Opens (or creates) an append-only private file, rejecting symlinks/reparse points and
/// tightening permissions to `0600` (Unix) or protected current-user+SYSTEM DACL (Windows).
pub(crate) fn open_private_append_file(path: &Path) -> std::io::Result<std::fs::File> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to append to symlink",
            ));
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to append to reparse point",
                ));
            }
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        #[cfg(target_os = "linux")]
        {
            // Linux `O_NOFOLLOW` and `O_CLOEXEC` vary by architecture; only pass verified constants
            // and fall back to the `symlink_metadata` check above (std already sets O_CLOEXEC) on
            // other Linux architectures such as mips, powerpc, sparc, alpha, and parisc.
            #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
            const OPEN_FLAGS: i32 = 0o100000 | 0o2000000; // O_NOFOLLOW | O_CLOEXEC
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            const OPEN_FLAGS: i32 = 0o400000 | 0o2000000; // O_NOFOLLOW | O_CLOEXEC
            #[cfg(any(
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "x86_64",
            ))]
            opts.custom_flags(OPEN_FLAGS);
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_APPEND_DATA (0x0004) | FILE_READ_ATTRIBUTES (0x0080) | READ_CONTROL (0x0002_0000) | WRITE_DAC (0x0004_0000) | SYNCHRONIZE (0x0010_0000)
        // `FILE_READ_ATTRIBUTES` is required so `File::metadata()` (`GetFileInformationByHandle`)
        // can read the actual file size for rotating logs instead of failing with ACCESS_DENIED.
        opts.access_mode(0x0016_0084);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: `geteuid` takes no arguments and always succeeds.
        let euid = unsafe { geteuid() };
        let fmeta = file.metadata()?;
        if !fmeta.file_type().is_file() || fmeta.uid() != euid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to append to file not owned by current user",
            ));
        }
        if (fmeta.mode() & 0o077) != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(target_os = "windows")]
    if let Err(code) = win_acl::restrict_file_to_current_user(&file) {
        // Must not call `tracing::warn!` here: `logging.rs` invokes this function while
        // holding the non-reentrant `FileGuard` mutex, so tracing would self-deadlock.
        eprintln!(
            "could not tighten Windows ACL for {} (code={code})",
            path.display()
        );
    }
    Ok(file)
}

const MAX_IMAGE_DIMENSION: u32 = 8192;
const MAX_IMAGE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;

fn safe_image_limits() -> image::Limits {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_IMAGE_ALLOC_BYTES);
    limits
}

/// Decodes an untrusted image buffer with strict dimension and allocation caps.
pub fn decode_image_limited(bytes: &[u8]) -> Result<image::DynamicImage> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| anyhow::anyhow!("detect image format failed: {e}"))?;
    reader.limits(safe_image_limits());
    reader
        .decode()
        .map_err(|e| anyhow::anyhow!("decode image failed: {e}"))
}

/// Opens and decodes an image file with strict dimension and allocation caps.
pub fn open_image_limited(path: &Path) -> Result<image::DynamicImage> {
    let mut reader = image::ImageReader::open(path)
        .map_err(|e| anyhow::anyhow!("open image failed: {e}"))?
        .with_guessed_format()
        .map_err(|e| anyhow::anyhow!("detect image format failed: {e}"))?;
    reader.limits(safe_image_limits());
    reader
        .decode()
        .map_err(|e| anyhow::anyhow!("decode image failed: {e}"))
}

#[cfg(target_os = "windows")]
mod win_acl {
    use core::ffi::c_void;
    use std::{fs::File, os::windows::io::AsRawHandle};

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h_object: isize) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: isize,
            desired_access: u32,
            token_handle: *mut isize,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: isize,
            token_information_class: u32,
            token_information: *mut u8,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: isize,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            pdacl: *mut c_void,
            psacl: *mut c_void,
        ) -> u32;
    }

    fn current_user_sid_string() -> Option<String> {
        let mut token: isize = 0;
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle valid for the current process,
        // and `token` points to valid writable stack storage.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token == 0 {
            return None;
        }
        let mut needed: u32 = 0;
        // SAFETY: Null buffer with length 0 queries the required buffer size without writing.
        unsafe {
            let _ = GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                core::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 || needed > 64 * 1024 {
            // SAFETY: `token` was successfully opened by `OpenProcessToken` above.
            unsafe {
                let _ = CloseHandle(token);
            }
            return None;
        }
        // Use u64 backing storage so `TOKEN_USER` (`SID_AND_ATTRIBUTES`) is 8-byte aligned.
        let words = (needed as usize).div_ceil(8);
        let mut buf = vec![0u64; words];
        // SAFETY: `buf` has capacity >= `needed` bytes and 8-byte alignment for `TOKEN_USER`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<u8>(),
                (words * 8) as u32,
                &mut needed,
            )
        };
        // SAFETY: `token` is no longer needed after querying user SID.
        unsafe {
            let _ = CloseHandle(token);
        }
        if ok == 0 {
            return None;
        }
        // SAFETY: `TOKEN_USER` begins with `PSID User.Sid` at offset 0.
        let sid_ptr = unsafe { *(buf.as_ptr().cast::<*const c_void>()) };
        if sid_ptr.is_null() {
            return None;
        }
        let mut str_ptr: *mut u16 = core::ptr::null_mut();
        // SAFETY: `sid_ptr` points inside live `buf` memory; `str_ptr` receives a LocalAlloc string.
        if unsafe { ConvertSidToStringSidW(sid_ptr, &mut str_ptr) } == 0 || str_ptr.is_null() {
            return None;
        }
        // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 buffer freed via `LocalFree`.
        let sid_string = unsafe {
            let mut len = 0usize;
            while *str_ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(core::slice::from_raw_parts(str_ptr, len));
            let _ = LocalFree(str_ptr.cast::<c_void>());
            s
        };
        (!sid_string.is_empty()).then_some(sid_string)
    }

    /// Replaces the file handle's DACL with a protected DACL granting full control only to
    /// `LOCAL SYSTEM` and the current user (blocking inherited `Users`/`Everyone` ACEs).
    pub(super) fn restrict_file_to_current_user(file: &File) -> std::result::Result<(), u32> {
        let Some(sid) = current_user_sid_string() else {
            return Err(0);
        };
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;{sid})");
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = core::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `sd` receives a LocalAlloc security descriptor.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                core::ptr::null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(1);
        }
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut c_void = core::ptr::null_mut();
        // SAFETY: `sd` is valid until `LocalFree` below; `dacl` borrows from `sd`.
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        let rc = if ok != 0 && present != 0 && !dacl.is_null() {
            // SAFETY: `file.as_raw_handle()` is live for the duration of this call and `dacl`
            // borrows from live `sd`.
            unsafe {
                SetSecurityInfo(
                    file.as_raw_handle() as isize,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    dacl,
                    core::ptr::null_mut(),
                )
            }
        } else {
            2
        };
        // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe {
            let _ = LocalFree(sd);
        }
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    #[cfg(test)]
    pub(super) fn read_file_sddl(path: &std::path::Path) -> Option<String> {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn GetNamedSecurityInfoW(
                object_name: *const u16,
                object_type: u32,
                security_info: u32,
                psid_owner: *mut *mut c_void,
                psid_group: *mut *mut c_void,
                pdacl: *mut *mut c_void,
                psacl: *mut *mut c_void,
                psecurity_descriptor: *mut *mut c_void,
            ) -> u32;
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd: *mut c_void,
                requested_sddl_revision: u32,
                security_information: u32,
                string_sd: *mut *mut u16,
                string_sd_len: *mut u32,
            ) -> i32;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: *mut c_void = core::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `sd` receives a LocalAlloc descriptor freed below.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 || sd.is_null() {
            return None;
        }
        let mut out_ptr: *mut u16 = core::ptr::null_mut();
        // SAFETY: `sd` is valid until `LocalFree`; `out_ptr` receives a LocalAlloc UTF-16 string.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut out_ptr,
                core::ptr::null_mut(),
            )
        };
        let res = if ok != 0 && !out_ptr.is_null() {
            // SAFETY: `out_ptr` is NUL-terminated UTF-16 allocated by Windows API.
            unsafe {
                let mut len = 0usize;
                while *out_ptr.add(len) != 0 {
                    len += 1;
                }
                let s = String::from_utf16_lossy(core::slice::from_raw_parts(out_ptr, len));
                let _ = LocalFree(out_ptr.cast::<c_void>());
                Some(s)
            }
        } else {
            None
        };
        // SAFETY: `sd` was allocated by `GetNamedSecurityInfoW`.
        unsafe {
            let _ = LocalFree(sd);
        }
        res
    }
}

/// Removes ASCII control chars, Windows-illegal chars (`<>:"/\|?*`, preventing NTFS ADS injection),
/// leading/trailing dots and whitespace, prefixes `_` on Windows reserved device names, and clamps
/// length to 200 UTF-8 bytes and 200 UTF-16 code units while preserving short extensions.
const MAX_SAFE_NAME_UNITS: usize = 200;

fn is_windows_illegal_char(c: char) -> bool {
    matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.']);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn truncate_to_limits(s: &str, max_bytes: usize, max_utf16: usize) -> &str {
    let mut bytes = 0usize;
    let mut utf16 = 0usize;
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let b = ch.len_utf8();
        let u = ch.len_utf16();
        if bytes + b > max_bytes || utf16 + u > max_utf16 {
            break;
        }
        bytes += b;
        utf16 += u;
        end = idx + b;
    }
    &s[..end]
}

fn clamp_filename_length(name: &str) -> String {
    if name.len() <= MAX_SAFE_NAME_UNITS && name.encode_utf16().count() <= MAX_SAFE_NAME_UNITS {
        return name.to_owned();
    }
    if let Some((stem, ext)) = name.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
        && ext.len() <= 24
        && ext.encode_utf16().count() <= 24
    {
        let budget_bytes = MAX_SAFE_NAME_UNITS.saturating_sub(ext.len() + 1);
        let budget_utf16 = MAX_SAFE_NAME_UNITS.saturating_sub(ext.encode_utf16().count() + 1);
        let cut_stem = truncate_to_limits(stem, budget_bytes, budget_utf16)
            .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
        if !cut_stem.is_empty() {
            return format!("{cut_stem}.{ext}");
        }
    }
    let cut = truncate_to_limits(name, MAX_SAFE_NAME_UNITS, MAX_SAFE_NAME_UNITS)
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    if cut.is_empty() {
        "file".into()
    } else {
        cut.to_owned()
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .map(|c| if is_windows_illegal_char(c) { '_' } else { c })
        .collect();
    let trimmed = cleaned
        .trim_start_matches(|c: char| c.is_whitespace() || c == '.')
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    if trimmed.is_empty() {
        return "file".into();
    }
    let prefixed = if is_windows_reserved_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_owned()
    };
    clamp_filename_length(&prefixed)
}

pub fn write_private_file_sync(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        ensure_private_dir_sync(parent)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
    let res = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // GENERIC_WRITE (0x4000_0000) | READ_CONTROL (0x0002_0000) | WRITE_DAC (0x0004_0000)
            opts.access_mode(0x4006_0000);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(target_os = "windows")]
        if let Err(code) = win_acl::restrict_file_to_current_user(&file) {
            tracing::warn!(
                "could not tighten Windows ACL for {} (code={code})",
                path.display()
            );
        }
        file.write_all(data)?;
        file.sync_all()?;
        // Release the handle before renaming so Windows AV/indexers do not hit sharing violations.
        drop(file);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

pub(crate) async fn save_private(path: &Path, data: &[u8]) -> Result<()> {
    let path = path.to_path_buf();
    let data = data.to_vec();
    tokio::task::spawn_blocking(move || write_private_file_sync(&path, &data)).await?
}

/// On-disk header marking a DPAPI-encrypted secret file (`DPAPI_MAGIC || ciphertext`).
#[cfg(target_os = "windows")]
const DPAPI_MAGIC: &[u8; 8] = b"MIHCDP1\0";
/// Fixed optional entropy bound into every DPAPI blob. This is not a secret: it only scopes
/// decryption to this application on top of the current Windows user's DPAPI master key.
#[cfg(target_os = "windows")]
const DPAPI_ENTROPY: &[u8] = b"mi-hyperconnect-lite-v1";

#[cfg(target_os = "windows")]
mod dpapi {
    use super::{DPAPI_ENTROPY, Result};
    use anyhow::ensure;
    use core::ffi::c_void;

    /// `CRYPTPROTECT_UI_FORBIDDEN`: never show DPAPI UI; fail instead of prompting.
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    /// Win32 `DATA_BLOB` (`wincrypt.h`): byte count followed by the data pointer.
    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    /// Runs `CryptProtectData` (`protect == true`) or `CryptUnprotectData` over `input`,
    /// copying the output blob into a `Vec` and `LocalFree`-ing it on success. On failure
    /// the output blob's contents are undefined per the Win32 docs, so it is neither
    /// read nor freed.
    pub(super) fn transform(protect: bool, input: &[u8]) -> Result<Vec<u8>> {
        // An empty secret carries nothing to protect; short-circuit so the on-disk form is
        // just `DPAPI_MAGIC` and round-trips without depending on DPAPI zero-length blobs.
        if input.is_empty() {
            return Ok(Vec::new());
        }
        ensure!(
            input.len() <= u32::MAX as usize,
            "secret too large for DPAPI"
        );
        // The entropy bytes live in static storage for the whole call; DPAPI only reads them.
        let entropy = DataBlob {
            cb_data: DPAPI_ENTROPY.len() as u32,
            pb_data: DPAPI_ENTROPY.as_ptr().cast_mut(),
        };
        let input_blob = DataBlob {
            cb_data: input.len() as u32,
            pb_data: input.as_ptr().cast_mut(),
        };
        let mut output_blob = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        // SAFETY: `input_blob`/`entropy` borrow live slices for the call; description,
        // reserved and prompt pointers are null as documented; `output_blob` is writable
        // stack storage that DPAPI fills with a `LocalAlloc` buffer owned by the caller.
        let ok = unsafe {
            if protect {
                CryptProtectData(
                    &input_blob,
                    core::ptr::null(),
                    &entropy,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output_blob,
                )
            } else {
                CryptUnprotectData(
                    &input_blob,
                    core::ptr::null_mut(),
                    &entropy,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output_blob,
                )
            }
        };
        if ok == 0 {
            // Capture the error before any other Win32 call can reset it.
            // SAFETY: `GetLastError` takes no arguments and reads thread-local state.
            let error_code = unsafe { GetLastError() };
            // Failure path: `output_blob` contents are undefined (the docs only
            // define `pDataOut` on success), so do not read or `LocalFree` it.
            return Err(anyhow::anyhow!(
                "DPAPI {} failed (win32 error {error_code:#010x})",
                if protect { "encryption" } else { "decryption" }
            ));
        }
        let result = if output_blob.cb_data == 0 {
            Ok(Vec::new())
        } else if output_blob.pb_data.is_null() {
            Err(anyhow::anyhow!(
                "DPAPI returned a null buffer with a non-zero length"
            ))
        } else {
            // SAFETY: On success DPAPI guarantees `pb_data` points to `cb_data` readable
            // bytes in a `LocalAlloc` buffer that stays valid until `LocalFree` below.
            Ok(unsafe {
                core::slice::from_raw_parts(output_blob.pb_data, output_blob.cb_data as usize)
                    .to_vec()
            })
        };
        if !output_blob.pb_data.is_null() {
            // SAFETY: Success path only (failure returned above): a non-null
            // `pb_data` was allocated by DPAPI via `LocalAlloc`, its bytes have
            // been copied out above, and it has not been freed yet.
            unsafe {
                let _ = LocalFree(output_blob.pb_data.cast::<c_void>());
            }
        }
        result
    }
}

/// Writes a secret file, DPAPI-encrypting it on Windows (`DPAPI_MAGIC || ciphertext`) while
/// keeping [`write_private_file_sync`]'s atomic rename and ACL/permission tightening.
/// Non-Windows platforms store the plaintext under the same private-file protections.
pub(crate) fn write_secret_file_sync(path: &Path, plaintext: &[u8]) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let ciphertext = dpapi::transform(true, plaintext)?;
        let mut framed = Vec::with_capacity(DPAPI_MAGIC.len() + ciphertext.len());
        framed.extend_from_slice(DPAPI_MAGIC);
        framed.extend_from_slice(&ciphertext);
        write_private_file_sync(path, &framed)
    }
    #[cfg(not(target_os = "windows"))]
    {
        write_private_file_sync(path, plaintext)
    }
}

/// Reads a secret file written by [`write_secret_file_sync`]. On Windows, a file without the
/// `DPAPI_MAGIC` header is treated as legacy plaintext: it is returned as-is and migrated in
/// place to DPAPI ciphertext (a failed migration only warns and never blocks the read).
/// Non-Windows platforms read the plaintext directly.
pub(crate) fn read_secret_file_sync(path: &Path) -> Result<Vec<u8>> {
    #[cfg(target_os = "windows")]
    {
        let raw = std::fs::read(path)?;
        if let Some(ciphertext) = raw.strip_prefix(DPAPI_MAGIC.as_slice()) {
            dpapi::transform(false, ciphertext)
        } else {
            tracing::info!(
                "migrating legacy plaintext secret file {} to DPAPI encryption",
                path.display()
            );
            if let Err(err) = write_secret_file_sync(path, &raw) {
                tracing::warn!(
                    "could not migrate legacy plaintext secret file {} to DPAPI: {err}",
                    path.display()
                );
            }
            Ok(raw)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(std::fs::read(path)?)
    }
}

/// Async wrapper over [`write_secret_file_sync`] (DPAPI + file IO run on a blocking thread).
pub(crate) async fn save_secret(path: &Path, data: &[u8]) -> Result<()> {
    let path = path.to_path_buf();
    let data = data.to_vec();
    tokio::task::spawn_blocking(move || write_secret_file_sync(&path, &data)).await?
}

/// Async wrapper over [`read_secret_file_sync`] (DPAPI + file IO run on a blocking thread).
pub(crate) async fn load_secret(path: &Path) -> Result<Vec<u8>> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_secret_file_sync(&path)).await?
}

pub(crate) fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Computes lowercase hex-encoded HMAC-SHA256 (RFC 2104) using `sha2::Sha256`.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use zeroize::Zeroize;
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = hex::encode(outer.finalize());
    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_or_recover_survives_poisoned_mutex() {
        let mutex = std::sync::Arc::new(Mutex::new(41usize));
        let m2 = mutex.clone();
        let _ = std::thread::spawn(move || {
            let mut g = m2.lock().unwrap();
            *g = 42;
            panic!("intentional poison test");
        })
        .join();
        assert_eq!(*lock_or_recover(&mutex, "test-poison"), 42);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn write_private_file_applies_protected_dacl_on_ntfs() {
        let dir = std::env::temp_dir().join(format!("mhc-acl-{}", uuid::Uuid::new_v4()));
        let file = dir.join("secret.pem");
        write_private_file_sync(&file, b"top-secret").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"top-secret");
        // Verify atomic replacement over an existing file succeeds without sharing violations.
        write_private_file_sync(&file, b"updated-secret").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"updated-secret");
        if let Some(sddl) = win_acl::read_file_sddl(&file) {
            assert!(
                sddl.starts_with("D:P"),
                "expected protected DACL (D:P), got: {sddl}"
            );
            assert!(
                sddl.contains(";;;SY"),
                "expected SYSTEM ACE in SDDL: {sddl}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn dpapi_secret_roundtrip_hides_plaintext_on_disk() {
        let dir = std::env::temp_dir().join(format!("mhc-dpapi-{}", uuid::Uuid::new_v4()));
        let credentials = dir.join("credentials.json");
        let json = br#"{"sid":"miconnect","passToken":"s3cr3t-token"}"#;
        save_secret(&credentials, json).await.unwrap();
        let on_disk = std::fs::read(&credentials).unwrap();
        assert!(
            on_disk.starts_with(DPAPI_MAGIC.as_slice()),
            "secret file must start with DPAPI_MAGIC"
        );
        assert!(
            !on_disk
                .windows(b"passToken".len())
                .any(|window| window == b"passToken"),
            "plaintext marker must not appear on disk"
        );
        assert_eq!(load_secret(&credentials).await.unwrap(), json);

        let key = dir.join("device-key.pem");
        let pem = b"-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n";
        save_secret(&key, pem).await.unwrap();
        let on_disk = std::fs::read(&key).unwrap();
        assert!(on_disk.starts_with(DPAPI_MAGIC.as_slice()));
        assert!(
            !on_disk
                .windows(b"PRIVATE KEY".len())
                .any(|window| window == b"PRIVATE KEY"),
            "plaintext marker must not appear on disk"
        );
        assert_eq!(load_secret(&key).await.unwrap(), pem);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn dpapi_load_migrates_legacy_plaintext_in_place() {
        let dir = std::env::temp_dir().join(format!("mhc-dpapi-legacy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credentials.json");
        let legacy = br#"{"sid":"miconnect","passToken":"legacy-token"}"#;
        std::fs::write(&path, legacy).unwrap();

        assert_eq!(load_secret(&path).await.unwrap(), legacy);
        let on_disk = std::fs::read(&path).unwrap();
        assert!(
            on_disk.starts_with(DPAPI_MAGIC.as_slice()),
            "legacy plaintext must be upgraded to DPAPI ciphertext in place"
        );
        assert!(
            !on_disk
                .windows(b"passToken".len())
                .any(|window| window == b"passToken"),
            "migrated file must not contain the plaintext marker"
        );
        // A second load now goes through the decrypt path and still returns the original.
        assert_eq!(load_secret(&path).await.unwrap(), legacy);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hmac_sha256_hex_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 1
        assert_eq!(
            hmac_sha256_hex(&[0x0bu8; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 6 (key > 64-byte block size)
        assert_eq!(
            hmac_sha256_hex(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn open_private_append_file_exposes_metadata_len() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("mhc-append-meta-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("daemon.log");
        {
            let mut f = open_private_append_file(&log).unwrap();
            f.write_all(b"first-line\n").unwrap();
            f.flush().unwrap();
        }
        let reopened = open_private_append_file(&log).unwrap();
        let meta = reopened
            .metadata()
            .expect("open_private_append_file handle must support metadata() for log rotation");
        assert_eq!(meta.len(), b"first-line\n".len() as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_tightens_legacy_log_and_dir_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mhc-unix-perm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir_sync(&dir).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let log = dir.join("daemon.log");
        std::fs::write(&log, b"old-line\n").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
        let f = open_private_append_file(&log).unwrap();
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
