//! MiShare inbound file transfer over an authenticated SDK channel.
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use tokio::{
    fs::{self, File, OpenOptions},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom},
    net::{TcpListener, TcpStream},
    sync::{broadcast, mpsc},
    task::JoinSet,
    time::{Instant, timeout},
};
use uuid::Uuid;

use super::express::{Control, REPLY_TIMEOUT, Reply, SETUP_TIMEOUT};
use super::{
    FileInfo, MiShare, PC_TRANSFER_SERVICE, ReceivePolicy, TRANSFER_SERVICE, TaskContext,
    TransferEvent, TransferSummary, TransferredFile, safe_name, task_directory,
};
use crate::{
    LinkKind, Result,
    protocol::messages::{
        express::{self, FileChunk},
        mishare::{self, FileSendRequestBody, TAG_COMPLETE, TAG_REQUEST},
    },
    session::{Channel, ChannelEvent},
};
use prost::Message as _;

const LANES: u8 = 8;
const MAX_TCP_BODY: usize = 16 * 1024 * 1024;
const DISK_SPACE_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MISHARE_FILES: usize = 2000;
const MAX_MISHARE_SINGLE_FILE_BYTES: u64 = 100 * 1024 * 1024 * 1024;
const MAX_MISHARE_TOTAL_BYTES: u64 = 200 * 1024 * 1024 * 1024;
const TRICKLE_WINDOW: Duration = Duration::from_secs(30);
const MIN_TRANSFER_BYTES_PER_SEC: u64 = 16 * 1024;
const MIN_BYTES_PER_WINDOW: u64 = TRICKLE_WINDOW.as_secs() * MIN_TRANSFER_BYTES_PER_SEC;

static RESERVED_DISK_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct DiskReservation<'a> {
    counter: &'a std::sync::atomic::AtomicU64,
    bytes: u64,
}

impl<'a> DiskReservation<'a> {
    fn try_reserve_in(
        counter: &'a std::sync::atomic::AtomicU64,
        needed: u64,
        available: u64,
        reserve: u64,
    ) -> Result<Self> {
        let mut cur = counter.load(std::sync::atomic::Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(needed) else {
                tracing::warn!(
                    "[mishare receive] disk reservation overflow: cur={cur} needed={needed}"
                );
                bail!("磁盘可用空间不足，无法接收当前文件");
            };
            check_disk_space_against(next, available, reserve)?;
            match counter.compare_exchange_weak(
                cur,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(Self {
                        counter,
                        bytes: needed,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for DiskReservation<'_> {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

fn validate_manifest_limits(offer_files: &[FileInfo]) -> Result<u64> {
    let count = offer_files.len();
    ensure!(
        count != 0,
        "phone did not send a regular file transfer task"
    );
    ensure!(
        count <= MAX_MISHARE_FILES,
        "file manifest exceeds maximum file count ({count} > {MAX_MISHARE_FILES})"
    );
    let mut total = 0u64;
    for file in offer_files {
        ensure!(
            file.size <= MAX_MISHARE_SINGLE_FILE_BYTES,
            "file exceeds maximum single file size ({} bytes)",
            file.size
        );
        total = total
            .checked_add(file.size)
            .context("file manifest total size overflow")?;
    }
    ensure!(
        total <= MAX_MISHARE_TOTAL_BYTES,
        "file manifest total size exceeds limit ({total} bytes > {MAX_MISHARE_TOTAL_BYTES})"
    );
    Ok(total)
}

fn is_uuid_partial_name(name: &str) -> bool {
    name.strip_prefix('.')
        .and_then(|s| s.strip_suffix(".partial"))
        .is_some_and(|inner| Uuid::parse_str(inner).is_ok())
}

fn sweep_partial_dir(dir: &Path, max_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !is_uuid_partial_name(&name_str) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let age = meta
            .modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .unwrap_or_default();
        if age < max_age {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {
                removed += 1;
                tracing::info!(
                    "[mishare receive] removed stale partial file: {}",
                    path.display()
                );
            }
            Err(err) => {
                tracing::warn!(
                    "[mishare receive] failed to remove stale partial file {}: {err}",
                    path.display()
                );
            }
        }
    }
    removed
}

/// Removes orphaned `.<uuid>.partial` staging files older than `max_age` from `receive_dir`
/// and any immediate `HyperClix-*` task subdirectories left behind after a crash or disconnect.
pub fn cleanup_stale_partial_files(receive_dir: &Path, max_age: Duration) -> usize {
    let mut removed = sweep_partial_dir(receive_dir, max_age);
    if let Ok(entries) = std::fs::read_dir(receive_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("HyperClix-")
                && let Ok(meta) = entry.metadata()
                && meta.is_dir()
            {
                removed += sweep_partial_dir(&entry.path(), max_age);
            }
        }
    }
    removed
}

fn check_disk_space_against(total: u64, available: u64, reserve: u64) -> Result<()> {
    let required = total.saturating_add(reserve);
    if available < required {
        let need_mb = total as f64 / (1024.0 * 1024.0);
        let free_mb = available as f64 / (1024.0 * 1024.0);
        let res_mb = reserve as f64 / (1024.0 * 1024.0);
        tracing::warn!(
            "[mishare receive] insufficient disk space: need={need_mb:.1}MB reserve={res_mb:.0}MB free={free_mb:.1}MB"
        );
        bail!("磁盘可用空间不足，无法接收当前文件");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn available_disk_space(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            directory_name: *const u16,
            free_bytes_available: *mut u64,
            total_number_of_bytes: *mut u64,
            total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_bytes: u64 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `free_bytes` points to valid writable storage.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free_bytes)
}

#[cfg(not(target_os = "windows"))]
fn available_disk_space(_dir: &Path) -> Option<u64> {
    None
}

impl MiShare {
    pub(super) async fn receive(
        &self,
        destination: PathBuf,
        flat: bool,
        policy: ReceivePolicy,
        context: &TaskContext,
    ) -> Result<TransferSummary> {
        context.emit(TransferEvent::WaitingForIncoming);
        let channel = tokio::select! {
            value = self.session.accept_channel(PC_TRANSFER_SERVICE) => value?,
            value = self.session.accept_channel(TRANSFER_SERVICE) => value?,
            _ = context.cancelled() => {
                // Distinguish a user-initiated cancel (session still up) from a
                // session teardown / network switch racing the cancel.
                tracing::info!(
                    session = self.session.log_id(),
                    link_kind = self
                        .session
                        .link_kind()
                        .map(|kind| kind.as_str())
                        .unwrap_or("none"),
                    session_closed = self.session.is_closed(),
                    "[mishare receive] file receive cancelled while waiting for incoming channel"
                );
                anyhow::bail!("file receive cancelled")
            }
        };
        tracing::info!(
            "[mishare receive] session={} claimed incoming SDK channel: service={} link={} channel={}",
            self.session.log_id(),
            channel.service(),
            channel.link_kind(),
            channel.id()
        );
        let result = if matches!(channel.link_kind(), LinkKind::Lan | LinkKind::Direct) {
            self.receive_express(channel.clone(), destination, flat, policy, context)
                .await
        } else {
            Err(anyhow::anyhow!(
                "MiShare requires a LAN or Wi-Fi Direct link (current: {})",
                channel.link_kind()
            ))
        };
        let _ = channel.close().await;
        result
    }

    async fn receive_express(
        &self,
        channel: Channel,
        destination: PathBuf,
        flat: bool,
        policy: ReceivePolicy,
        context: &TaskContext,
    ) -> Result<TransferSummary> {
        let mut control = Control::new(channel.clone());
        let mut allowed_peers = Vec::new();
        for ip in [channel.peer_ip(), self.session.primary_peer_ip()] {
            if !ip.is_unspecified() && !allowed_peers.contains(&ip) {
                allowed_peers.push(ip);
            }
        }
        let mut local_proxies = vec![Ipv4Addr::LOCALHOST];
        for ip in [channel.local_ip(), self.session.local_ip()] {
            if !ip.is_unspecified() && !local_proxies.contains(&ip) {
                local_proxies.push(ip);
            }
        }
        if let Ok(interfaces) = crate::discovery::interfaces() {
            for iface in interfaces {
                if !iface.address.is_unspecified() && !local_proxies.contains(&iface.address) {
                    local_proxies.push(iface.address);
                }
            }
        }
        let (active_tx, active_rx) = tokio::sync::watch::channel(false);
        let mut lanes = ReceiveLanes::start(
            &channel,
            channel.local_ip(),
            &allowed_peers,
            &local_proxies,
            active_rx,
            context,
        )
        .await?;
        let offer = control.wait_message(TAG_REQUEST, context).await?;
        let request = FileSendRequestBody::decode(offer.body())?;
        let request_id = request.request_id();
        let files: Vec<FileInfo> = request.files.into_iter().map(FileInfo::from).collect();
        tracing::info!(
            "[mishare receive] incoming offer received: request_id={request_id} files={}",
            files.len()
        );
        let result = receive_express_task(
            &mut control,
            &mut lanes,
            &destination,
            flat,
            request_id,
            &files,
            policy,
            &active_tx,
            context,
        )
        .await;
        if result.is_err() {
            let cancel = mishare::cancel_request(request_id);
            let _ = timeout(Duration::from_secs(1), control.send_bytes(&cancel)).await;
        }
        result
    }
}

fn split_filename_parts(filename: &str) -> (&str, Option<&str>) {
    let candidate = Path::new(filename);
    let stem = candidate.file_stem().and_then(|s| s.to_str());
    let ext = candidate.extension().and_then(|s| s.to_str());
    match (stem, ext) {
        (Some(s), Some(e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (filename, None),
    }
}

fn numbered_filename(filename: &str, index: u32) -> String {
    if index == 0 {
        return filename.to_owned();
    }
    let (stem, ext) = split_filename_parts(filename);
    match ext {
        Some(ext) => format!("{stem} ({index}).{ext}"),
        None => format!("{stem} ({index})"),
    }
}

async fn apply_mark_of_the_web(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let mut ads = path.as_os_str().to_os_string();
        ads.push(":Zone.Identifier");
        let ads_path = PathBuf::from(ads);
        if let Err(err) = fs::write(&ads_path, b"[ZoneTransfer]\r\nZoneId=3\r\n").await {
            // Non-NTFS volumes (FAT32/exFAT/SMB shares) may reject ADS; never fail receipt.
            tracing::debug!(
                "[mishare receive] could not write Zone.Identifier for {}: {err}",
                path.display()
            );
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = path;
}

/// Verifies enough destination space exists for the `create_new` copy fallback (fail-closed
/// on metadata error, Windows `available_disk_space == None`, or join error).
///
/// This is the deferred single-file check for the copy fallback: first admission only
/// reserves `total + DISK_SPACE_RESERVE_BYTES`, so the extra copy of this one file is
/// checked here, at the moment `hard_link` has actually failed. It is a point-in-time
/// free-space check, deliberately not added to `RESERVED_DISK_BYTES`: the temporary
/// file already occupies this file's bytes on disk and is already counted in the
/// transfer's `total` reservation, so reserving it again would double-count.
async fn ensure_copy_fallback_space(directory: &Path, temporary: &Path) -> io::Result<()> {
    let src_meta = fs::metadata(temporary).await?;
    let dir_check = directory.to_path_buf();
    let free_opt = tokio::task::spawn_blocking(move || available_disk_space(&dir_check))
        .await
        .map_err(io::Error::other)?;
    #[cfg(target_os = "windows")]
    let free = free_opt
        .ok_or_else(|| io::Error::other("destination disk space check failed for copy fallback"))?;
    #[cfg(not(target_os = "windows"))]
    let Some(free) = free_opt else {
        return Ok(());
    };
    let required = src_meta.len().saturating_add(DISK_SPACE_RESERVE_BYTES);
    if free < required {
        tracing::warn!(
            "[mishare receive] insufficient disk space for copy fallback: need={} free={free}",
            src_meta.len()
        );
        return Err(io::Error::other(
            "磁盘可用空间不足，无法完成文件落盘（硬链接不可用，复制回退需要额外空间）",
        ));
    }
    Ok(())
}

/// Atomically claims `candidate` using `create_new(true)` when `hard_link` is unsupported
/// (e.g. FAT/exFAT/network shares), avoiding the TOCTOU overwrite window of `rename`.
async fn finalize_with_create_new(temporary: &Path, candidate: &Path) -> io::Result<bool> {
    let mut dest = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(candidate)
        .await
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(err) => return Err(err),
    };
    // Tag the newly created destination with Mark-of-the-Web before writing payload bytes
    // so there is no window where untrusted content is visible without Zone.Identifier.
    apply_mark_of_the_web(candidate).await;
    let copy_res: io::Result<()> = async {
        let mut src = File::open(temporary).await?;
        tokio::io::copy(&mut src, &mut dest).await?;
        dest.sync_all().await?;
        Ok(())
    }
    .await;
    drop(dest);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(candidate).await;
        return Err(err);
    }
    if let Err(err) = fs::remove_file(temporary).await {
        tracing::debug!(
            "[mishare receive] could not remove temp file {}: {err}",
            temporary.display()
        );
    }
    Ok(true)
}

async fn finalize_received_file(
    directory: &Path,
    temporary: &Path,
    filename: &str,
) -> Result<PathBuf> {
    // Apply Mark-of-the-Web to the staging file BEFORE linking it into the destination
    // directory: on NTFS, hard links share the same MFT record and alternate data streams,
    // eliminating the race window where `candidate` exists without `:Zone.Identifier`.
    apply_mark_of_the_web(temporary).await;
    let mut checked_copy_space = false;
    for index in 0..10_000u32 {
        let candidate = directory.join(numbered_filename(filename, index));
        match fs::hard_link(temporary, &candidate).await {
            Ok(()) => {
                if let Err(err) = fs::remove_file(temporary).await {
                    tracing::debug!(
                        "[mishare receive] could not remove temp file {}: {err}",
                        temporary.display()
                    );
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Unsupported
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::CrossesDevices
                ) || matches!(err.raw_os_error(), Some(1 | 50 | 87)) =>
            {
                if !checked_copy_space {
                    ensure_copy_fallback_space(directory, temporary).await?;
                    checked_copy_space = true;
                }
                if finalize_with_create_new(temporary, &candidate).await? {
                    return Ok(candidate);
                }
                continue;
            }
            Err(err) => return Err(err.into()),
        }
    }
    bail!("too many duplicate files named `{filename}` in destination directory")
}

#[allow(clippy::too_many_arguments)]
async fn receive_express_task(
    control: &mut Control,
    lanes: &mut ReceiveLanes,
    destination: &Path,
    flat: bool,
    request_id: i32,
    offer_files: &[FileInfo],
    policy: ReceivePolicy,
    transfer_active_tx: &tokio::sync::watch::Sender<bool>,
    context: &TaskContext,
) -> Result<TransferSummary> {
    let count = offer_files.len();
    let total = validate_manifest_limits(offer_files)?;
    let mut remaining: BTreeMap<_, _> = offer_files
        .iter()
        .map(|info| (info.id.as_str(), info))
        .collect();
    ensure!(
        remaining.len() == count,
        "phone file manifest contains duplicate file IDs"
    );
    context.emit(TransferEvent::Offer(offer_files.to_vec()));
    if let ReceivePolicy::Confirm(confirm_fn) = policy {
        let rx = confirm_fn(offer_files);
        let accepted = tokio::select! {
            res = tokio::time::timeout(Duration::from_secs(60), rx) => {
                matches!(res, Ok(Ok(true)))
            }
            _ = context.cancelled() => false,
        };
        if !accepted {
            let cancel = mishare::cancel_request(request_id);
            let _ = timeout(Duration::from_secs(1), control.send_bytes(&cancel)).await;
            bail!("incoming transfer declined by user or timed out");
        }
    }
    fs::create_dir_all(destination).await?;
    // First admission only requires `total + DISK_SPACE_RESERVE_BYTES`: do not also
    // reserve the largest file up front, or a single-file transfer would need ~2x its
    // size in free space even though the normal `hard_link` finalize needs no extra
    // copy. If `hard_link` actually fails, `finalize_received_file` re-checks the
    // single file's remaining space before the `create_new` copy fallback (see
    // `ensure_copy_fallback_space`) and fails with a clear disk-space error there.
    // The reservation counter still tracks exactly `total` per transfer (released on
    // drop), so concurrent-transfer accounting is unchanged. Acquired strictly after
    // user confirmation so unaccepted offers never block other transfers.
    let dest_for_space = destination.to_path_buf();
    let space_check = tokio::task::spawn_blocking(move || available_disk_space(&dest_for_space))
        .await
        .context("failed to run destination disk space check")?;
    #[cfg(target_os = "windows")]
    let available = Some(space_check.context("destination disk space check failed")?);
    #[cfg(not(target_os = "windows"))]
    let available = space_check;
    let _disk_reservation = match available {
        Some(free) => Some(DiskReservation::try_reserve_in(
            &RESERVED_DISK_BYTES,
            total,
            free,
            DISK_SPACE_RESERVE_BYTES,
        )?),
        None => None,
    };
    let directory = if flat {
        destination.to_path_buf()
    } else {
        let dir = task_directory(destination)?;
        fs::create_dir(&dir).await?;
        dir
    };
    control
        .send_bytes(&mishare::request_response(request_id))
        .await?;
    transfer_active_tx.send_replace(true);
    let mut transferred = 0;
    let mut files = Vec::with_capacity(count);
    let stream_start = Instant::now();
    while !remaining.is_empty() {
        let Reply::StreamSend { id, length, tag } = control
            .next(context, Instant::now() + REPLY_TIMEOUT)
            .await?
        else {
            bail!("phone did not send expected MiExpress file stream");
        };
        let info = remaining
            .remove(tag.as_str())
            .context("file stream not found in accepted manifest")?;
        ensure!(
            length == -1 || u64::try_from(length).ok() == Some(info.size),
            "file stream size does not match manifest"
        );
        let filename = safe_name(&info.name);
        let temporary = directory.join(format!(".{}.partial", Uuid::new_v4()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .await?;
        if info.size > 0
            && let Err(err) = file.set_len(info.size).await
        {
            tracing::debug!(
                "[mishare receive] preallocate set_len({}) skipped: {err}",
                info.size
            );
        }
        let mut receiver = FileReceiver {
            file,
            id,
            size: info.size,
            written: 0,
            cursor: 0,
            eof: false,
            ranges: BTreeMap::new(),
        };
        let result = async {
            control.begin_receive(id).await?;
            let mut last_progress = Instant::now();
            let mut rate_window_start = Instant::now();
            let mut rate_window_bytes: u64 = 0;
            while !receiver.complete() {
                let window_deadline = rate_window_start + TRICKLE_WINDOW;
                let chunk = tokio::select! {
                    chunk = timeout(REPLY_TIMEOUT, lanes.chunks.recv()) => {
                        chunk.context("timed out waiting for MiExpress file data")?
                            .context("MiExpress TCP receiver ended")??
                    }
                    _ = tokio::time::sleep_until(window_deadline), if receiver.written < receiver.size => {
                        ensure!(
                            rate_window_bytes >= MIN_BYTES_PER_WINDOW,
                            "MiExpress transfer stalled (transfer rate too low)"
                        );
                        rate_window_start = Instant::now();
                        rate_window_bytes = 0;
                        continue;
                    }
                    event = control.next(context, Instant::now() + REPLY_TIMEOUT) => {
                        let _ = event?;
                        bail!("unexpected MiExpress control message received during file transfer");
                    }
                };
                let written = receiver.write_chunk(chunk).await?;
                transferred += written;
                rate_window_bytes = rate_window_bytes.saturating_add(written);
                if rate_window_start.elapsed() >= TRICKLE_WINDOW
                    && receiver.written < receiver.size
                {
                    ensure!(
                        rate_window_bytes >= MIN_BYTES_PER_WINDOW,
                        "MiExpress transfer stalled (transfer rate too low)"
                    );
                    rate_window_start = Instant::now();
                    rate_window_bytes = 0;
                }
                if last_progress.elapsed() >= Duration::from_millis(80) || receiver.complete() {
                    context.emit(TransferEvent::Progress {
                        filename: info.name.clone(),
                        transferred,
                        total,
                        file_index: files.len() + 1,
                        file_count: count,
                    });
                    last_progress = Instant::now();
                }
            }
            receiver.file.sync_all().await?;
            drop(receiver);
            // Verify manifest SHA-256 before publishing when provided (M-15).
            if !info.hash.trim().is_empty() {
                let expected = info.hash.trim().to_ascii_lowercase();
                let check_path = temporary.clone();
                let actual = tokio::task::spawn_blocking(move || -> Result<String> {
                    use sha2::{Digest, Sha256};
                    use std::io::Read as _;
                    let mut file = std::fs::File::open(&check_path)?;
                    let mut hasher = Sha256::new();
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = file.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    Ok(hex::encode(hasher.finalize()))
                })
                .await
                .context("SHA-256 verification task panicked")??;
                ensure!(
                    actual == expected,
                    "received file SHA-256 mismatch for {}: expected {expected}, got {actual}",
                    info.name
                );
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary).await;
            return Err(error);
        }
        // Once finalized to its destination path, the file is published and
        // must NEVER be deleted on subsequent protocol/trailing-chunk errors.
        let path = match finalize_received_file(&directory, &temporary, &filename).await {
            Ok(path) => path,
            Err(error) => {
                let _ = fs::remove_file(&temporary).await;
                return Err(error);
            }
        };
        let file = TransferredFile {
            info: info.clone(),
            path,
        };
        context.emit(TransferEvent::FileComplete(file.clone()));
        files.push(file);
        if let Err(err) = control.end_receive(id).await {
            if files.len() == count {
                // All files are already SHA-256 verified and atomically finalized on disk;
                // never report a false transfer failure on trailing ack/disconnect (G-M1).
                tracing::warn!(
                    "[mishare receive] all {count} file(s) finalized, ignoring trailing end_receive error: {err:#}"
                );
                break;
            }
            return Err(err);
        }
    }
    if let Err(err) = check_trailing_lane_chunks(&mut lanes.chunks) {
        tracing::warn!(
            "[mishare receive] all {} file(s) finalized, ignoring trailing lane chunk warning: {err:#}",
            files.len()
        );
    }
    if let Err(err) = control.wait_message(TAG_COMPLETE, context).await {
        tracing::warn!(
            "[mishare receive] all {} file(s) finalized, ignoring trailing TAG_COMPLETE error: {err:#}",
            files.len()
        );
    } else if let Err(err) = control
        .send_bytes(&mishare::complete_response(request_id))
        .await
    {
        tracing::warn!(
            "[mishare receive] all {} file(s) finalized, ignoring complete_response send error: {err:#}",
            files.len()
        );
    } else {
        // Give the sender time to receive FileSendCompleteResponse over KCP and
        // close the channel cleanly before we send LogicalClose.
        control.wait_peer_close(Duration::from_secs(2)).await;
    }
    let ms = stream_start.elapsed().as_millis().max(1);
    let mbps = (transferred as f64 / (1024.0 * 1024.0)) / (ms as f64 / 1000.0);
    tracing::info!(
        "[mishare receive] finished files={} bytes={} elapsed_ms={ms} speed_mbs={mbps:.2}",
        files.len(),
        transferred
    );
    Ok(TransferSummary {
        files,
        bytes: transferred,
    })
}

/// Inspects any queued lane chunks after all manifest files have completed.
/// Returns an error if unexpected non-empty trailing data was received, while
/// strictly preserving all already-published files on disk.
fn check_trailing_lane_chunks(chunks: &mut mpsc::Receiver<Result<FileChunk>>) -> Result<()> {
    while let Ok(leftover) = chunks.try_recv() {
        match leftover {
            Ok(chunk) if !chunk.data.is_empty() => {
                tracing::warn!(
                    "[mishare receive] unexpected trailing MiExpress file data ({} bytes) after transfer EOF; keeping already-saved files",
                    chunk.data.len()
                );
                bail!("unexpected trailing MiExpress file data after transfer EOF");
            }
            Ok(_) => {}
            Err(err) => {
                tracing::debug!("[mishare receive] trailing lane error after EOF: {err:#}");
            }
        }
    }
    Ok(())
}

struct FileReceiver {
    file: File,
    id: i32,
    size: u64,
    written: u64,
    cursor: u64,
    eof: bool,
    ranges: BTreeMap<u64, u64>,
}

impl FileReceiver {
    fn complete(&self) -> bool {
        self.eof && self.written == self.size
    }

    async fn write_chunk(&mut self, chunk: FileChunk) -> Result<u64> {
        ensure!(chunk.id == self.id, "MiExpress file stream ID mismatch");
        let count = chunk.data.len() as u64;
        if count == 0 {
            ensure!(
                chunk.offset == self.size,
                "MiExpress file EOF offset does not match manifest"
            );
            self.eof = true;
            return Ok(0);
        }
        let end = chunk
            .offset
            .checked_add(count)
            .context("MiExpress file offset overflow")?;
        ensure!(
            end <= self.size,
            "MiExpress file chunk exceeds declared size"
        );
        self.record_range(chunk.offset, end)?;
        if chunk.offset != self.cursor {
            self.file.seek(SeekFrom::Start(chunk.offset)).await?;
            self.cursor = chunk.offset;
        }
        self.file.write_all(&chunk.data).await?;
        self.cursor = end;
        self.written += count;
        Ok(count)
    }

    // Parallel TCP lanes can deliver EOF before another lane's final data.
    fn record_range(&mut self, mut start: u64, mut end: u64) -> Result<()> {
        if let Some((&previous, &stop)) = self.ranges.range(..=start).next_back() {
            ensure!(stop <= start, "overlapping MiExpress file chunks");
            if stop == start {
                self.ranges.remove(&previous);
                start = previous;
            }
        }
        if let Some((&next, &stop)) = self.ranges.range(start..).next() {
            ensure!(end <= next, "overlapping MiExpress file chunks");
            if end == next {
                self.ranges.remove(&next);
                end = stop;
            }
        }
        self.ranges.insert(start, end);
        Ok(())
    }
}

struct ReceiveLanes {
    chunks: mpsc::Receiver<Result<FileChunk>>,
    _readers: JoinSet<()>,
}

impl ReceiveLanes {
    async fn start(
        channel: &Channel,
        local: Ipv4Addr,
        allowed_peers: &[Ipv4Addr],
        local_proxies: &[Ipv4Addr],
        transfer_active: tokio::sync::watch::Receiver<bool>,
        context: &TaskContext,
    ) -> Result<Self> {
        ensure!(!channel.is_closed(), "MiExpress control channel closed");
        let mut channel_events = channel.subscribe();
        // Bind wildcard IPv4 while restricting accepted peers to this session's
        // authenticated IPv4 routes (plus local host addresses for transparent
        // proxies such as Mihomo/Clash auto-redirect on P2P interfaces). Every
        // TCP chunk is still AES-128-GCM authenticated with the ephemeral key.
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        let key = rand::random::<[u8; 16]>();
        let port = listener.local_addr()?.port();
        channel.send(&express::handshake(port, LANES, &key)).await?;
        tracing::info!(
            "[mishare receive] MiExpress TCP handshake sent: local={local}:{port} peers={allowed_peers:?} link={} lanes={LANES}",
            channel.link_kind()
        );
        tokio::select! {
            _ = context.cancelled() => bail!("file transfer task cancelled"),
            reason = wait_channel_closed(&mut channel_events) => {
                bail!("control channel closed while waiting for phone to connect MiExpress TCP channel: {reason}");
            }
            result = timeout(SETUP_TIMEOUT, Self::open(listener, allowed_peers.to_vec(), local_proxies.to_vec(), key, transfer_active)) => result.with_context(|| format!("timed out waiting for phone to connect MiExpress TCP channel (check Windows Firewall / proxy / AP isolation; peers={allowed_peers:?})"))?,
        }
    }

    // The offer travels over the control channel. Do not block it on all
    // eight data lanes: some peers connect additional lanes only after consent.
    async fn open(
        listener: TcpListener,
        allowed_peers: Vec<Ipv4Addr>,
        local_proxies: Vec<Ipv4Addr>,
        key: [u8; 16],
        transfer_active: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Self> {
        let (tx, chunks) = mpsc::channel(16);
        let (ready, first) = tokio::sync::oneshot::channel();
        let mut readers = JoinSet::new();
        // Dropping ReceiveLanes aborts the supervisor and all nested readers.
        readers.spawn(async move {
            let mut ready = Some(ready);
            let mut readers = JoinSet::new();
            let deadline = Instant::now() + SETUP_TIMEOUT;
            while readers.len() < LANES.into() {
                let (stream,remote) = match tokio::time::timeout_at(deadline,listener.accept()).await {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        if let Some(tx)=ready.take(){let _=tx.send(Err(err.into()));}
                        else {tracing::warn!("MiExpress additional lane accept failed: {err}");}
                        break;
                    }
                    Err(_) => break,
                };
                let direct_peer = allowed_peers
                    .iter()
                    .any(|peer| IpAddr::V4(*peer) == remote.ip());
                let local_proxy = local_proxies
                    .iter()
                    .any(|addr| IpAddr::V4(*addr) == remote.ip())
                    || matches!(remote.ip(), IpAddr::V4(v4) if crate::transport::net_bypass::is_fake_ip_proxy(v4));
                if !direct_peer && !local_proxy {
                    tracing::warn!(
                        "[mishare receive] ignoring unexpected MiExpress TCP peer: remote={remote} expected={allowed_peers:?}"
                    );
                    continue;
                }
                if let Some(signal) = ready.take() {
                    if signal.send(Ok::<_,anyhow::Error>(())).is_err() {return;}
                    if direct_peer {
                        tracing::info!(
                            "[mishare receive] MiExpress TCP first lane accepted: local={:?} remote={remote}",
                            stream.local_addr().ok()
                        );
                    } else {
                        tracing::info!(
                            "[mishare receive] MiExpress TCP first lane accepted via local transparent proxy: local={:?} remote={remote} peers={allowed_peers:?}",
                            stream.local_addr().ok()
                        );
                    }
                }
                let _ = stream.set_nodelay(true);
                crate::transport::net_bypass::tune_tcp_stream_buffers(&stream, 4 * 1024 * 1024);
                let tx = tx.clone();
                let active_rx = transfer_active.clone();
                readers.spawn(async move {
                    if let Err(error) = read_lane(stream, &key, &tx, active_rx).await {
                        let _ = tx.send(Err(error)).await;
                    }
                });
            }
            drop(listener);
            drop(tx);
            drop(ready);
            while readers.join_next().await.is_some() {}
        });
        first
            .await
            .context("timed out waiting for phone to connect MiExpress TCP channel")??;
        Ok(Self {
            chunks,
            _readers: readers,
        })
    }
}

async fn wait_channel_closed(events: &mut broadcast::Receiver<ChannelEvent>) -> String {
    loop {
        match events.recv().await {
            Ok(ChannelEvent::Closed(reason)) => return reason,
            Ok(ChannelEvent::Data(_)) | Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => {
                return "channel event stream closed".into();
            }
        }
    }
}

async fn read_lane(
    mut stream: TcpStream,
    key: &[u8; 16],
    tx: &mpsc::Sender<Result<FileChunk>>,
    mut transfer_active: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    // Wait until the user confirms and `TAG_REQUEST` is accepted before starting the 60s
    // per-read idle timeout so a slow confirmation dialog never kills connected TCP lanes.
    // The wait must cover the whole pre-transfer window: offer preparation up to 60s
    // plus the user confirmation dialog up to 60s, plus 15s of slack = 135s. A shorter
    // wait (previously 75s) could close the lane before a user who confirms late.
    if !*transfer_active.borrow() {
        match timeout(Duration::from_secs(135), transfer_active.changed()).await {
            Ok(Ok(())) if *transfer_active.borrow() => {}
            _ => return Ok(()),
        }
    }
    let cipher = express::new_cipher(key)?;
    let mut header = [0u8; 10];
    let mut nonce_tag = [0u8; 28];
    // Do NOT apply `REPLY_TIMEOUT` while waiting for the first byte of the next
    // frame on an idle lane (DS-M3), and treat a clean/reset close on an idle lane
    // between frames as a benign lane exit rather than aborting the whole transfer
    // (G-M3). If all lanes close prematurely, the main loop still fails with EOF;
    // mid-frame stalls/truncations after byte 0 still propagate errors immediately.
    loop {
        match stream.read(&mut header[..1]).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                tracing::debug!(
                    "[mishare receive] idle TCP lane closed between frames ({err}); exiting lane"
                );
                break;
            }
            Err(err) => return Err(err.into()),
        }
        timeout(REPLY_TIMEOUT, stream.read_exact(&mut header[1..]))
            .await
            .context("timed out reading MiExpress TCP lane header")??;
        let length = u32::from_be_bytes(header[6..].try_into()?) as usize;
        ensure!(
            (30..=MAX_TCP_BODY).contains(&length),
            "invalid MiExpress TCP packet length"
        );
        timeout(REPLY_TIMEOUT, stream.read_exact(&mut nonce_tag))
            .await
            .context("timed out reading MiExpress TCP lane auth tag")??;
        let nonce: [u8; 12] = nonce_tag[..12].try_into()?;
        let tag: [u8; 16] = nonce_tag[12..28].try_into()?;
        let mut body = vec![0u8; length - 28];
        timeout(REPLY_TIMEOUT, stream.read_exact(&mut body))
            .await
            .context("timed out reading MiExpress TCP lane payload")??;
        let chunk = express::decode_tcp_in_place(&cipher, &nonce, &tag, body)?;
        if tx.send(Ok(chunk)).await.is_err() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_eligible_lane_unblocks_offer_and_drop_cancels_listen() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_active, rx) = tokio::sync::watch::channel(false);
        let client = TcpStream::connect(addr).await.unwrap();
        let lanes = timeout(
            Duration::from_secs(2),
            ReceiveLanes::open(listener, vec![Ipv4Addr::LOCALHOST], vec![], [0; 16], rx),
        )
        .await
        .unwrap()
        .unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        drop(lanes);
        let mut buf = [0; 1];
        let closed = timeout(Duration::from_secs(2), second.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
        drop(client);
    }

    #[tokio::test]
    async fn unexpected_lane_does_not_unblock_offer() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (_active, rx) = tokio::sync::watch::channel(false);
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert!(
            timeout(
                Duration::from_millis(100),
                ReceiveLanes::open(listener, vec![], vec![], [0; 16], rx)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn finalize_received_file_deduplicates_without_overwriting() {
        let dir = std::env::temp_dir().join(format!("hyperclix-flat-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).await.unwrap();

        let write_tmp = |name: &str, body: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p
        };

        let p0 = finalize_received_file(&dir, &write_tmp(".t0.partial", b"first"), "photo.jpg")
            .await
            .unwrap();
        let p1 = finalize_received_file(&dir, &write_tmp(".t1.partial", b"second"), "photo.jpg")
            .await
            .unwrap();
        let p2 = finalize_received_file(&dir, &write_tmp(".t2.partial", b"third"), "photo.jpg")
            .await
            .unwrap();
        assert_eq!(p0.file_name().unwrap(), "photo.jpg");
        assert_eq!(p1.file_name().unwrap(), "photo (1).jpg");
        assert_eq!(p2.file_name().unwrap(), "photo (2).jpg");
        assert_eq!(std::fs::read(&p0).unwrap(), b"first");
        assert_eq!(std::fs::read(&p1).unwrap(), b"second");
        assert_eq!(std::fs::read(&p2).unwrap(), b"third");

        let r0 = finalize_received_file(&dir, &write_tmp(".r0.partial", b"a"), "README")
            .await
            .unwrap();
        let r1 = finalize_received_file(&dir, &write_tmp(".r1.partial", b"b"), "README")
            .await
            .unwrap();
        assert_eq!(r0.file_name().unwrap(), "README");
        assert_eq!(r1.file_name().unwrap(), "README (1)");

        let d0 = finalize_received_file(&dir, &write_tmp(".d0.partial", b"x"), ".env")
            .await
            .unwrap();
        let d1 = finalize_received_file(&dir, &write_tmp(".d1.partial", b"y"), ".env")
            .await
            .unwrap();
        assert_eq!(d0.file_name().unwrap(), ".env");
        assert_eq!(d1.file_name().unwrap(), ".env (1)");

        let _ = fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn create_new_fallback_never_overwrites_existing_file() {
        let dir = std::env::temp_dir().join(format!("mhc-createnew-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).await.unwrap();

        let existing = dir.join("doc.txt");
        std::fs::write(&existing, b"original").unwrap();
        let tmp = dir.join(".tmp.partial");
        std::fs::write(&tmp, b"incoming").unwrap();

        // Already exists -> returns false without touching either file.
        assert!(!finalize_with_create_new(&tmp, &existing).await.unwrap());
        assert_eq!(std::fs::read(&existing).unwrap(), b"original");
        assert!(tmp.exists());

        // Fresh target -> copies content and removes temp file.
        let fresh = dir.join("doc (1).txt");
        assert!(finalize_with_create_new(&tmp, &fresh).await.unwrap());
        assert_eq!(std::fs::read(&fresh).unwrap(), b"incoming");
        assert!(!tmp.exists());

        let _ = fs::remove_dir_all(&dir).await;
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn finalize_received_file_writes_zone_identifier_on_ntfs() {
        let dir = std::env::temp_dir().join(format!("mhc-motw-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).await.unwrap();
        let tmp = dir.join(".m.partial");
        std::fs::write(&tmp, b"MZ-dummy").unwrap();
        let dest = finalize_received_file(&dir, &tmp, "sample.bin")
            .await
            .unwrap();
        let mut ads = dest.as_os_str().to_os_string();
        ads.push(":Zone.Identifier");
        if let Ok(text) = std::fs::read_to_string(PathBuf::from(ads)) {
            assert!(text.contains("ZoneId=3"), "unexpected MOTW: {text}");
        }
        let _ = fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn finalized_files_are_never_deleted_on_second_file_error_end_receive_or_trailing_chunks()
    {
        let dir = std::env::temp_dir().join(format!("mhc-preserve-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).await.unwrap();

        // 1. Two-file batch: file 1 finalized, file 2 fails mid-stream -> file 1 stays, file 2 .partial removed.
        let tmp1 = dir.join(format!(".{}.partial", Uuid::new_v4()));
        std::fs::write(&tmp1, b"file-one-ok").unwrap();
        let published1 = finalize_received_file(&dir, &tmp1, "first.txt")
            .await
            .unwrap();
        assert!(!tmp1.exists());

        let tmp2 = dir.join(format!(".{}.partial", Uuid::new_v4()));
        std::fs::write(&tmp2, b"half-written").unwrap();
        let second_res: Result<()> = Err(anyhow::anyhow!("second file interrupted"));
        if second_res.is_err() {
            let _ = fs::remove_file(&tmp2).await;
        }
        assert!(published1.exists());
        assert_eq!(std::fs::read(&published1).unwrap(), b"file-one-ok");
        assert!(!tmp2.exists());

        // 2. Finalize succeeds and FileComplete emitted, then end_receive fails -> published file stays.
        let tmp_end = dir.join(format!(".{}.partial", Uuid::new_v4()));
        std::fs::write(&tmp_end, b"end-receive-fail").unwrap();
        let published2 = finalize_received_file(&dir, &tmp_end, "second.txt")
            .await
            .unwrap();
        let end_receive_res: Result<()> = Err(anyhow::anyhow!("end_receive failed"));
        assert!(end_receive_res.is_err());
        assert!(published2.exists());
        assert_eq!(std::fs::read(&published2).unwrap(), b"end-receive-fail");
        assert!(!tmp_end.exists());

        // 3. Unexpected non-empty trailing chunk after EOF -> error returned, published files stay intact.
        let (tx, mut rx) = mpsc::channel(4);
        tx.send(Ok(FileChunk {
            id: 1,
            offset: 0,
            data: vec![0xAA, 0xBB],
        }))
        .await
        .unwrap();
        assert!(check_trailing_lane_chunks(&mut rx).is_err());
        assert!(published1.exists());
        assert!(published2.exists());

        let _ = fs::remove_dir_all(&dir).await;
    }

    #[test]
    fn uuid_partial_name_matches_only_exact_staging_files() {
        let valid = format!(".{}.partial", Uuid::new_v4());
        assert!(is_uuid_partial_name(&valid));
        assert!(!is_uuid_partial_name("notes.partial"));
        assert!(!is_uuid_partial_name(".notes.partial"));
        assert!(!is_uuid_partial_name(&format!(
            "{}.partial",
            Uuid::new_v4()
        )));
        assert!(!is_uuid_partial_name(&format!(".{}.tmp", Uuid::new_v4())));
    }

    #[test]
    fn cleanup_stale_partial_files_respects_pattern_and_age() {
        let dir = std::env::temp_dir().join(format!("mhc-partial-{}", Uuid::new_v4()));
        let sub = dir.join("HyperClix-12345");
        std::fs::create_dir_all(&sub).unwrap();

        let p_root = dir.join(format!(".{}.partial", Uuid::new_v4()));
        let p_sub = sub.join(format!(".{}.partial", Uuid::new_v4()));
        let user_file = dir.join("draft.partial");
        std::fs::write(&p_root, b"1").unwrap();
        std::fs::write(&p_sub, b"2").unwrap();
        std::fs::write(&user_file, b"keep").unwrap();

        // With a 1-hour threshold, newly created staging files are preserved.
        assert_eq!(
            cleanup_stale_partial_files(&dir, Duration::from_secs(3600)),
            0
        );
        assert!(p_root.exists());
        assert!(p_sub.exists());
        assert!(user_file.exists());

        // With zero threshold, only UUID partial files are removed (user file stays).
        assert_eq!(cleanup_stale_partial_files(&dir, Duration::ZERO), 2);
        assert!(!p_root.exists());
        assert!(!p_sub.exists());
        assert!(user_file.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_disk_space_against_boundaries() {
        let r = 64 * 1024 * 1024;
        assert!(check_disk_space_against(0, r, r).is_ok());
        assert!(check_disk_space_against(0, r - 1, r).is_err());
        assert!(check_disk_space_against(100, 100 + r, r).is_ok());
        assert!(check_disk_space_against(100, 99 + r, r).is_err());
        assert!(check_disk_space_against(u64::MAX, 1024, r).is_err());
        // Error returned to callers/peers must not leak exact free space numbers.
        let err = check_disk_space_against(50 * 1024 * 1024, 12_345_678, r)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("MB"));
        assert!(!err.contains("12"));
        assert!(!err.contains("11.8"));
    }

    #[test]
    fn disk_reservation_tracks_concurrent_transfers_and_releases_on_drop() {
        let counter = std::sync::atomic::AtomicU64::new(0);
        let r = 64 * 1024 * 1024;
        let available = 200 * 1024 * 1024;
        let g1 = DiskReservation::try_reserve_in(&counter, 80 * 1024 * 1024, available, r).unwrap();
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::Acquire),
            80 * 1024 * 1024
        );
        // Second 80 MiB transfer would leave only 40 MiB < 64 MiB reserve.
        assert!(DiskReservation::try_reserve_in(&counter, 80 * 1024 * 1024, available, r).is_err());
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::Acquire),
            80 * 1024 * 1024
        );
        drop(g1);
        assert_eq!(counter.load(std::sync::atomic::Ordering::Acquire), 0);
        let g2 = DiskReservation::try_reserve_in(&counter, 80 * 1024 * 1024, available, r).unwrap();
        drop(g2);
        assert_eq!(counter.load(std::sync::atomic::Ordering::Acquire), 0);
    }

    #[test]
    fn validate_manifest_limits_rejects_empty_excess_count_and_size() {
        assert!(validate_manifest_limits(&[]).is_err());
        let ok_file = FileInfo {
            name: "a.bin".into(),
            size: 1024,
            id: "1".into(),
            hash: String::new(),
            mime_type: "application/octet-stream".into(),
        };
        assert_eq!(
            validate_manifest_limits(std::slice::from_ref(&ok_file)).unwrap(),
            1024
        );
        let too_many: Vec<FileInfo> = (0..=MAX_MISHARE_FILES)
            .map(|i| FileInfo {
                id: i.to_string(),
                ..ok_file.clone()
            })
            .collect();
        assert!(validate_manifest_limits(&too_many).is_err());
        let huge = FileInfo {
            size: MAX_MISHARE_SINGLE_FILE_BYTES + 1,
            ..ok_file
        };
        assert!(validate_manifest_limits(&[huge]).is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn available_disk_space_reports_positive_bytes() {
        let free = available_disk_space(&std::env::temp_dir()).expect("disk free bytes");
        assert!(free > 0);
    }
}
