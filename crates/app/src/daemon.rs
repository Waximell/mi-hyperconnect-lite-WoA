//! Background Tokio runtime orchestrating persistent mDNS watching, QR login,
//! multi-device simultaneous Lyra sessions (phone + tablet online together!),
//! MiShare bidirectional transfer (with directory expansion), and centralized
//! cross-device clipboard sync with zero idle churn.
#[path = "mirror_adapter.rs"]
mod mirror_adapter;

use mi_core::{
    Account, AccountRecord, AccountStore, AppConfig, ConnectOptions, DeviceProfile, QrLogin,
    ServiceRegion, Session, UpdateSource,
    clipboard::{Clipboard, ClipboardContent, ClipboardFile},
    discovery::{self, DeviceEndpoint, MdnsEvent, MdnsWatcher},
    identity::qr::fetch_user_profile,
    mishare::{MiShare, TransferEvent},
    paths,
    session::SessionEvent,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc as tmpsc;

type PeerKey = (Ipv4Addr, u16);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonCommand {
    StartQrLogin,
    CancelQrLogin,
    Logout,
    RefreshDevices,
    ConnectDevice(DeviceEndpoint),
    SendFiles(DeviceEndpoint, Vec<PathBuf>),
    StartMirror(DeviceEndpoint),
    StopMirror,
    ReloadModules,
    UpdateConfig(AppConfig),
    UpdateWindowPos { is_send: bool, pos: [f32; 2] },
    StartService,
    Shutdown,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferSnapshot {
    pub direction: String,
    pub filename: String,
    pub transferred: u64,
    pub total: u64,
    pub status: String,
    pub done: bool,
    pub failed: bool,
    #[serde(default = "default_true")]
    pub show_popup: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonEvent {
    AccountUpdated(Option<AccountRecord>),
    QrReady {
        png_bytes: Vec<u8>,
    },
    QrStatus(String),
    DevicesUpdated(Vec<DeviceEndpoint>),
    ConnectedPeersUpdated(Vec<PeerKey>),
    AppendSendFiles(Vec<PathBuf>),
    SessionState(String),
    TransferUpdated(Option<TransferSnapshot>),
    ClipboardToast {
        direction: String,
        preview: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        meta: String,
        #[serde(default)]
        thumb_path: Option<String>,
    },
    LanPcStatus {
        listening_port: Option<u16>,
        advertising: bool,
    },
    MirrorUnavailable(String),
    MirrorStateChanged {
        active: bool,
        device_name: Option<String>,
    },
    Log(String),
}

pub type PeerConfirmOfferFn = Arc<
    dyn Fn(String, &[mi_core::mishare::FileInfo]) -> tokio::sync::oneshot::Receiver<bool>
        + Send
        + Sync
        + 'static,
>;

pub enum IpcOutMsg {
    Cmd(DaemonCommand),
    Flush(mpsc::Sender<()>),
}

pub struct DaemonHandle {
    pub tx: tmpsc::Sender<DaemonCommand>,
    pub rx: mpsc::Receiver<DaemonEvent>,
    pub is_remote_ipc: bool,
    pub shutdown_flushed: Option<Arc<(Mutex<bool>, std::sync::Condvar)>>,
    pub ipc_out_tx: Option<tmpsc::Sender<IpcOutMsg>>,
}

impl DaemonHandle {
    /// Enqueue a command with bounded retry so critical settings/window/start/exit
    /// commands are never silently dropped when the bounded channel is full (H-05).
    pub fn send_reliable(&self, cmd: DaemonCommand, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        if let Some(ref out_tx) = self.ipc_out_tx {
            let mut pending = IpcOutMsg::Cmd(cmd);
            loop {
                match out_tx.try_send(pending) {
                    Ok(()) => return true,
                    Err(tmpsc::error::TrySendError::Closed(_)) => return false,
                    Err(tmpsc::error::TrySendError::Full(returned)) => {
                        if Instant::now() >= deadline {
                            tracing::warn!("timed out enqueueing reliable IPC command");
                            return false;
                        }
                        pending = returned;
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
        }
        let mut pending = cmd;
        loop {
            match self.tx.try_send(pending) {
                Ok(()) => return true,
                Err(tmpsc::error::TrySendError::Closed(_)) => return false,
                Err(tmpsc::error::TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        tracing::warn!("timed out enqueueing IPC command");
                        return false;
                    }
                    pending = returned;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    /// Sends `DaemonCommand::Shutdown` (retrying briefly if the bounded queue is
    /// momentarily full) and waits up to `timeout` for the IPC writer thread to
    /// flush it onto the socket so closing the GUI process never drops the exit command (H-05).
    pub fn send_shutdown_and_flush(&self, timeout: Duration) {
        if !self.send_reliable(DaemonCommand::Shutdown, timeout) {
            tracing::warn!("DaemonCommand::Shutdown was not enqueued before timeout");
            return;
        }
        if let Some(ref flushed) = self.shutdown_flushed {
            let (lock, cvar) = &**flushed;
            let guard = lock_unpoisoned(lock);
            let _ = cvar.wait_timeout_while(guard, timeout, |done| !*done);
        }
    }

    /// Enqueue a FIFO `Flush` barrier on the IPC writer channel and wait until
    /// the writer confirms every preceding reliable command has been serialized,
    /// written, and flushed to the socket (H-05).
    pub fn flush_pending_before_exit(&self, timeout: Duration) {
        let Some(ref out_tx) = self.ipc_out_tx else {
            return;
        };
        let deadline = Instant::now() + timeout;
        let (ack_tx, ack_rx) = mpsc::channel();
        let mut pending = IpcOutMsg::Flush(ack_tx);
        loop {
            match out_tx.try_send(pending) {
                Ok(()) => break,
                Err(tmpsc::error::TrySendError::Closed(_)) => return,
                Err(tmpsc::error::TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        tracing::warn!("timed out enqueueing IPC flush barrier before exit");
                        return;
                    }
                    pending = returned;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if ack_rx.recv_timeout(remaining).is_err() {
            tracing::warn!("timed out waiting for IPC flush acknowledgement before exit");
        }
    }
}

struct SupervisedTask {
    active_worker: Arc<Mutex<Option<tokio::task::AbortHandle>>>,
    monitor: tokio::task::JoinHandle<()>,
}

impl SupervisedTask {
    fn is_finished(&self) -> bool {
        self.monitor.is_finished()
    }

    fn abort(&self) {
        if let Some(handle) = lock_unpoisoned(&self.active_worker).take() {
            handle.abort();
        }
        self.monitor.abort();
    }
}

impl Drop for SupervisedTask {
    fn drop(&mut self) {
        self.abort();
    }
}

struct ConnectedPeer {
    endpoint: DeviceEndpoint,
    session: Session,
    live_key: Arc<Mutex<PeerKey>>,
    peer_identity: Arc<Mutex<(String, String)>>,
    events: tokio::sync::broadcast::Receiver<SessionEvent>,
    receive_task: SupervisedTask,
    clipboard_task: SupervisedTask,
}

impl ConnectedPeer {
    fn abort_workers(self) -> Session {
        self.receive_task.abort();
        self.clipboard_task.abort();
        self.session
    }
}

type PeerClipboardMap =
    Arc<Mutex<BTreeMap<PeerKey, (u64, Arc<Mutex<(String, String)>>, Clipboard)>>>;

/// Atomically updates `live_key` and migrates any already-registered entry in
/// `cb_peers` from `old_key` to `new_key` under a single lock order (`cb_peers`
/// then `live_key`) so a concurrently opening clipboard worker can never insert
/// under a stale ephemeral port key (`R-01`).
fn promote_cb_peer_key<V>(
    cb_peers: &Mutex<BTreeMap<PeerKey, V>>,
    live_key: &Mutex<PeerKey>,
    old_key: PeerKey,
    new_key: PeerKey,
) {
    let mut map = lock_unpoisoned(cb_peers);
    *lock_unpoisoned(live_key) = new_key;
    if old_key != new_key
        && let Some(entry) = map.remove(&old_key)
    {
        map.insert(new_key, entry);
    }
}

/// Inserts a clipboard entry into `cb_peers` under the peer's current `live_key`
/// using the same lock order (`cb_peers` then `live_key`) as [`promote_cb_peer_key`].
fn insert_cb_peer_under_live_key<V>(
    cb_peers: &Mutex<BTreeMap<PeerKey, V>>,
    live_key: &Mutex<PeerKey>,
    value: V,
) -> PeerKey {
    let mut map = lock_unpoisoned(cb_peers);
    let current_key = *lock_unpoisoned(live_key);
    map.insert(current_key, value);
    current_key
}

fn find_live_session_key_for_endpoint(
    sessions: &BTreeMap<PeerKey, ConnectedPeer>,
    ep: &DeviceEndpoint,
) -> Option<PeerKey> {
    let direct = (ep.ip, ep.port);
    if sessions
        .get(&direct)
        .is_some_and(|p| !p.session.is_closed())
    {
        return Some(direct);
    }
    if mi_core::config::is_pc_device_type(ep.device_type) {
        return sessions.iter().find_map(|(&k, p)| {
            (!p.session.is_closed()
                && mi_core::config::is_pc_device_type(p.endpoint.device_type)
                && p.endpoint.ip == ep.ip)
                .then_some(k)
        });
    }
    None
}

#[derive(Clone)]
struct SharedClipboardState {
    cache_dir: PathBuf,
    outbound_dir: PathBuf,
    peers: PeerClipboardMap,
    last_text: Arc<Mutex<String>>,
    /// Dedicated signature for skipped oversized (>8 MiB) text so it never shares
    /// namespace with normal user text in `last_text` (R2-F1).
    last_oversized_text_sig: Arc<Mutex<Option<(usize, u64)>>>,
    last_img_hash: Arc<AtomicU64>,
    last_seq: Arc<AtomicU32>,
    in_flight_writes: Arc<AtomicUsize>,
    write_gen: Arc<AtomicU64>,
    // Serializes clipboard watcher (check -> read -> send -> commit) with
    // inbound OS clipboard writes (check -> write -> commit) so the two can
    // never interleave across `.await` points (M-11).
    clip_op_lock: Arc<tokio::sync::Mutex<()>>,
    #[cfg(not(windows))]
    baseline_pending: Arc<AtomicBool>,
}

struct InFlightWriteGuard {
    counter: Arc<AtomicUsize>,
    write_gen: Arc<AtomicU64>,
}
impl InFlightWriteGuard {
    fn new(counter: Arc<AtomicUsize>, write_gen: Arc<AtomicU64>) -> Self {
        write_gen.fetch_add(1, Ordering::AcqRel);
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter, write_gen }
    }
}
impl Drop for InFlightWriteGuard {
    fn drop(&mut self) {
        self.write_gen.fetch_add(1, Ordering::AcqRel);
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClipWriteOutcome {
    Written { seq: Option<u32> },
    Cancelled,
    Busy(String),
    Failed(String),
}

fn classify_arboard_error(err: arboard::Error) -> ClipWriteOutcome {
    match err {
        arboard::Error::ClipboardOccupied => ClipWriteOutcome::Busy(err.to_string()),
        other => ClipWriteOutcome::Failed(other.to_string()),
    }
}

fn apply_text_write_outcome(
    last_text: &Mutex<String>,
    last_seq: &AtomicU32,
    text: &str,
    outcome: &ClipWriteOutcome,
) -> bool {
    let ClipWriteOutcome::Written { seq } = outcome else {
        return false;
    };
    *lock_unpoisoned(last_text) = text.to_owned();
    if let Some(s) = seq {
        last_seq.store(*s, Ordering::Release);
    }
    true
}

fn apply_image_write_outcome(
    last_text: &Mutex<String>,
    last_img_hash: &AtomicU64,
    last_seq: &AtomicU32,
    digest: u64,
    outcome: &ClipWriteOutcome,
) -> bool {
    let ClipWriteOutcome::Written { seq } = outcome else {
        return false;
    };
    last_img_hash.store(digest, Ordering::Release);
    *lock_unpoisoned(last_text) = String::new();
    if let Some(s) = seq {
        last_seq.store(*s, Ordering::Release);
    }
    true
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LogoutOutcome {
    cleaned: bool,
    log_message: String,
}

fn format_logout_outcome(
    index_ok: bool,
    remove_ok: bool,
    dir_removed: bool,
    residual_active: Option<&str>,
) -> LogoutOutcome {
    if index_ok && remove_ok && dir_removed && residual_active.is_none() {
        LogoutOutcome {
            cleaned: true,
            log_message: "已退出当前小米账号并清理本机证书。".into(),
        }
    } else {
        let mut reasons = Vec::new();
        if !index_ok {
            reasons.push("账号索引读写失败");
        }
        if !remove_ok || !dir_removed {
            reasons.push("本机凭证目录未完全删除");
        }
        if residual_active.is_some() {
            reasons.push("仍检测到激活的本机账号记录");
        }
        LogoutOutcome {
            cleaned: false,
            log_message: format!(
                "已断开当前会话，但本机凭证清理未完成（{}），请检查文件占用后重试退出。",
                reasons.join("；")
            ),
        }
    }
}

enum ConfigSaveMsg {
    Full {
        autostart_changed: bool,
        shell_changed: bool,
    },
    WindowPos {
        is_send: bool,
        pos: [f32; 2],
    },
}

struct SendCancelGuard {
    task: mi_core::mishare::TransferTask,
    owned_session: Option<Session>,
}

impl SendCancelGuard {
    fn take_owned_session(&mut self) -> Option<Session> {
        self.owned_session.take()
    }
}

impl Drop for SendCancelGuard {
    fn drop(&mut self) {
        self.task.cancel();
        if let Some(sess) = self.owned_session.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                let _ = sess.close().await;
            });
        }
    }
}

static NEXT_CLIP_PEER_GEN: AtomicU64 = AtomicU64::new(1);

fn current_os_clipboard_seq() -> u32 {
    #[cfg(windows)]
    {
        // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
        unsafe { win_clip::GetClipboardSequenceNumber() }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

fn should_baseline_on_sync_enable(was_enabled: bool, is_enabled: bool) -> bool {
    !was_enabled && is_enabled
}

/// Whether an `update-info-*.json` entry may be deleted by startup cleanup. The
/// metadata must come from `symlink_metadata` (never following links): symlinks,
/// Windows reparse points (junctions), and non-regular files are all skipped so
/// cleanup can never delete through a link to a target outside the data dir.
fn is_deletable_update_info_file(metadata: &std::fs::Metadata) -> bool {
    let deletable = !metadata.file_type().is_symlink() && metadata.is_file();
    #[cfg(target_os = "windows")]
    let deletable = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        deletable && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    };
    deletable
}

fn is_symlink_or_reparse(metadata: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_type().is_symlink()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Whether startup autostart reconciliation must write anything.
/// `registration` is `Some(true)` when an entry pointing at the current exe
/// already exists, `Some(false)` when an entry exists but points elsewhere
/// (or is a dangling residual), and `None` when nothing is registered.
/// `autostart::set_enabled` itself is not idempotent (it always rewrites the
/// registry value / `.desktop` file), so the guard lives here.
fn autostart_write_needed(enabled: bool, registration: Option<bool>) -> bool {
    if enabled {
        registration != Some(true)
    } else {
        registration.is_some()
    }
}

#[cfg(target_os = "windows")]
fn current_autostart_registration() -> std::io::Result<Option<bool>> {
    use std::os::windows::ffi::OsStrExt;

    const HKEY_CURRENT_USER: isize = -2147483647; // 0x8000_0001
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_MORE_DATA: u32 = 234;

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
        ) -> u32;
    }

    let exe = std::env::current_exe()?;
    let expected = format!("\"{}\" --daemon", exe.display());

    let sub_key: Vec<u16> = std::ffi::OsStr::new(r"Software\Microsoft\Windows\CurrentVersion\Run")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let value_name: Vec<u16> = std::ffi::OsStr::new("MiHyperConnectLite")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // Query UTF-16 REG_SZ natively via `RegGetValueW` so Chinese / non-ASCII paths
    // are decoded losslessly without spawning `reg.exe` or suffering OEM/GBK mojibake (V250-M01).
    let mut size: u32 = 0;
    // SAFETY: `sub_key` and `value_name` are NUL-terminated UTF-16 buffers; null `pv_data`
    // queries the required byte length into `size`.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    if !(2..=64 * 1024).contains(&size) {
        return Ok(Some(false));
    }

    let mut buf: Vec<u16> = vec![0u16; (size as usize).div_ceil(2)];
    let mut byte_len = (buf.len() * 2) as u32;
    // SAFETY: `buf` is a writable UTF-16 buffer of `byte_len` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub_key.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    let units = (byte_len as usize / 2).min(buf.len());
    let slice = &buf[..units];
    let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
    let actual = String::from_utf16_lossy(trimmed);
    Ok(Some(actual == expected))
}

#[cfg(target_os = "linux")]
fn linux_autostart_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart").join("mi-hyperconnect.desktop"))
}

#[cfg(target_os = "linux")]
fn current_autostart_registration() -> std::io::Result<Option<bool>> {
    let exe = std::env::current_exe()?;
    let file = linux_autostart_file().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "cannot locate ~/.config")
    })?;
    // Shared with `autostart::set_enabled` so XDG Exec escaping matches byte-for-byte (V250-M01).
    let expected = crate::autostart::render_linux_desktop_entry(&exe);
    match std::fs::read_to_string(&file) {
        Ok(content) => Ok(Some(content == expected)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // A dangling symlink still counts as a residual registration.
            if std::fs::symlink_metadata(&file).is_ok() {
                Ok(Some(false))
            } else {
                Ok(None)
            }
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn current_autostart_registration() -> std::io::Result<Option<bool>> {
    // `autostart::set_enabled` is a no-op on other platforms.
    Ok(None)
}

/// Startup reconciliation for the persisted `auto_start` preference (F1):
/// the default is `true`, but registration previously only happened when a
/// settings save changed the value, so a fresh install never registered.
/// Runs only from the primary daemon (`run_startup_cleanup == true`) and
/// writes only when unregistered / the exe path changed / a residual entry
/// must be removed for `auto_start == false`.
fn reconcile_autostart(enabled: bool) {
    match current_autostart_registration() {
        Ok(registration) if !autostart_write_needed(enabled, registration) => {
            tracing::debug!("开机自启注册状态已与设置一致（enabled={enabled}），跳过写入");
            return;
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!("检查开机自启注册状态失败，将直接对账：{err}");
        }
    }
    mi_core::warn_on_err!(
        crate::autostart::set_enabled(enabled),
        "启动时对账开机自启设置失败"
    );
    #[cfg(target_os = "linux")]
    if !enabled
        && let Some(file) = linux_autostart_file()
        && std::fs::symlink_metadata(&file).is_ok()
    {
        // `set_enabled(false)` only removes the file when `exists()` (which
        // follows links) is true, so clear a dangling-symlink residual here.
        mi_core::warn_on_err!(std::fs::remove_file(&file), "清理残留开机自启文件失败");
    }
}

/// Old versions stored clipboard payloads directly under
/// `clipboard-cache/<uuid>/`; the current layout uses the known
/// inbound/outbound subdirectories. Only hyphenated-UUID directory names
/// count as legacy leftovers.
fn is_legacy_clipboard_uuid_dir_name(name: &str) -> bool {
    name.len() == 36 && uuid::Uuid::parse_str(name).is_ok()
}

fn remove_dir_tree_without_following_links(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse(&metadata) {
                // Never delete through a link; leaving it also keeps the
                // parent directory in place, which is the safe outcome.
                continue;
            }
            if metadata.is_dir() {
                remove_dir_tree_without_following_links(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

/// Startup cleanup of legacy `clipboard-cache/<uuid>/` directories
/// (D-4c-1), excluding the current inbound/outbound subdirectories and
/// skipping symlinks / Windows reparse points entirely.
fn remove_legacy_clipboard_cache_dirs(cache_root: &Path) {
    let Ok(entries) = std::fs::read_dir(cache_root) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if [
            "inbound",
            "outbound",
            mi_core::clipboard::INBOUND_CACHE_SUBDIR,
            mi_core::clipboard::OUTBOUND_IMAGE_CACHE_SUBDIR,
        ]
        .contains(&name)
            || !is_legacy_clipboard_uuid_dir_name(name)
        {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir() || is_symlink_or_reparse(&metadata) {
            continue;
        }
        tracing::info!("清理旧版剪贴板缓存目录：{}", path.display());
        remove_dir_tree_without_following_links(&path);
    }
}

/// User-facing message for a declined incoming offer (F2, scheme A). On
/// Windows a real confirm popup exists, so `false` means the user (or its
/// timeout) rejected; on Linux there is no confirm popup yet and the stub
/// fails closed, which must not be reported as a user rejection.
fn incoming_offer_declined_message(peer: &str) -> String {
    if cfg!(target_os = "linux") {
        format!(
            "已拒收来自 {peer} 的文件传输：Linux 暂无确认弹窗，已按安全默认拒收；如需接收，请在设置中开启「自动接收来文件」后让对端重发。"
        )
    } else if cfg!(target_os = "windows") {
        format!("已拒绝来自 {peer} 的文件传输。")
    } else {
        format!(
            "已拒收来自 {peer} 的文件传输：当前平台暂无确认弹窗，已按安全默认拒收；如需接收，请在设置中开启「自动接收来文件」后让对端重发。"
        )
    }
}

fn obsolete_lan_attempt(local: Ipv4Addr, active: &[Ipv4Addr]) -> bool {
    !local.is_unspecified() && !active.is_empty() && !active.contains(&local)
}

// The discovery endpoint may predate a LAN/P2P route migration.
fn session_route_ip(live: Ipv4Addr, discovered: Ipv4Addr) -> Ipv4Addr {
    if live.is_unspecified() {
        discovered
    } else {
        live
    }
}

/// Produced in core (`session/actor/sdk.rs`); the daemon only annotates it
/// at the status/error-text layer.
const SDK_MEDIA_ASSOCIATION_TIMEOUT: &str = "SDK media association timed out";
/// Produced in core (`features/mishare/receive.rs`) when KCP succeeds but the
/// phone cannot open any inbound MiExpress TCP lane back to the PC.
const MIEXPRESS_TCP_CONNECT_TIMEOUT: &str =
    "timed out waiting for phone to connect MiExpress TCP channel";

fn append_high_speed_transfer_hint(
    err: &str,
    high_speed_transfer: bool,
    peer_is_default_gateway: bool,
) -> String {
    if high_speed_transfer
        || peer_is_default_gateway
        || !err.contains(SDK_MEDIA_ASSOCIATION_TIMEOUT)
        || err.contains("高速传输")
    {
        return err.to_owned();
    }
    format!("{err}。如与手机在同一路由器下，可尝试在设置中开启「高速传输（Wi-Fi 直连）」后重试")
}

/// Annotate inbound UDP/TCP timeouts with actionable direction-specific
/// triage guidance while preserving the existing high-speed-transfer hint.
fn append_inbound_timeout_hint(
    err: &str,
    high_speed_transfer: bool,
    peer_is_default_gateway: bool,
) -> String {
    if err.contains(MIEXPRESS_TCP_CONNECT_TIMEOUT) && !err.contains("入站 TCP") {
        return format!(
            "{err}。控制通道已连通但手机无法连入电脑入站 TCP，请运行防火墙放行脚本、确认网络为专用网络，并关闭路由器 AP 隔离或代理 TUN 后重试"
        );
    }
    if err.contains(SDK_MEDIA_ASSOCIATION_TIMEOUT) {
        let base =
            append_high_speed_transfer_hint(err, high_speed_transfer, peer_is_default_gateway);
        if !base.contains("入站 UDP") {
            let detail = if err.contains("unexpected source IP") {
                "入站 UDP 来源与会话不符，请检查多网卡、热点切换和代理路由"
            } else if err.contains("UDP received, association incomplete") {
                "已收到入站 UDP，但关联未完成，请重新连接并记录双方版本"
            } else if err.contains("malformed UDP only") {
                "入站 UDP 数据无法解析，请核对对端版本并在同一局域网重试"
            } else {
                "请检查入站 UDP 放行规则、网络配置和代理路由"
            };
            return format!("{base}（{detail}）");
        }
        return base;
    }
    err.to_owned()
}

/// Annotate an SDK association or MiExpress TCP timeout with actionable
/// inbound troubleshooting hints (#15/#18/#20). The gateway lookup only runs
/// for `SDK media association timed out` when high-speed transfer is off.
fn error_with_high_speed_transfer_hint(
    err: &str,
    high_speed_transfer: bool,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
) -> String {
    if err.contains(MIEXPRESS_TCP_CONNECT_TIMEOUT) {
        return append_inbound_timeout_hint(err, high_speed_transfer, false);
    }
    if !err.contains(SDK_MEDIA_ASSOCIATION_TIMEOUT) {
        return err.to_owned();
    }
    let peer_is_gateway =
        !high_speed_transfer && discovery::is_peer_default_gateway(local_ip, peer_ip);
    append_inbound_timeout_hint(err, high_speed_transfer, peer_is_gateway)
}

/// How one enabled period of a per-peer clipboard task ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClipPeerOutcome {
    /// Sync was turned off; the channel has been closed and unregistered, and
    /// the task should wait (without reopening) until sync is turned back on.
    Disabled,
    /// Opening the channel failed while sync is still on (e.g. the peer has
    /// not enabled cross-device clipboard). Nothing was registered. The task
    /// must not retry immediately — `borrow()` is still `true`, so returning
    /// [`ClipPeerOutcome::Disabled`] would busy-loop reopening and hammer
    /// `set_clipboard_active` on the peer. Instead it waits for the user to
    /// toggle sync off and back on, then retries the open.
    WaitForToggle,
    /// Session closed, account epoch moved on, or the channel ended; the task
    /// should exit for good.
    Ended,
    /// The enable/disable watch sender is gone (daemon shutting down); exit.
    SenderGone,
}

/// Drives the enable/disable lifecycle of one peer's clipboard channel.
///
/// While sync is disabled this never calls `open_and_run` (so production never
/// calls `Clipboard::open_with_cache` and never registers the peer for outbound
/// broadcast); it only waits for the watch channel to flip, polling `is_gone`
/// (session closed / epoch stale) so a dead peer's task still exits. While
/// enabled, `open_and_run` owns opening, registering, serving inbound content,
/// and — on disable — unregistering and closing before returning
/// [`ClipPeerOutcome::Disabled`], after which the wait resumes. Re-enabling
/// therefore reopens from scratch with a fresh subscription; nothing is
/// registered twice because each enabled period is strictly sequential. If
/// opening fails ([`ClipPeerOutcome::WaitForToggle`]) the task stays alive
/// and retries only after sync has been toggled off and back on, so enabling
/// cross-device clipboard on the peer plus an off→on toggle here recovers
/// without reconnecting the device.
/// Snapshot of the user's clipboard sync policy broadcast to every per-peer
/// clipboard task via `tokio::sync::watch` so toggling sync or editing target
/// devices takes effect immediately without reconnecting.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ClipboardSyncPolicy {
    enabled: bool,
    mode: mi_core::ClipboardSyncMode,
    targets: Vec<String>,
}

impl ClipboardSyncPolicy {
    fn from_config(cfg: &AppConfig) -> Self {
        Self {
            enabled: cfg.clipboard_sync_enabled,
            mode: cfg.clipboard_sync_mode,
            targets: cfg.clipboard_target_peers.clone(),
        }
    }

    fn allows(&self, instance: &str, name: &str) -> bool {
        if !self.enabled {
            return false;
        }
        match self.mode {
            mi_core::ClipboardSyncMode::All => true,
            mi_core::ClipboardSyncMode::AllowList => {
                let key = mi_core::config::clipboard_peer_target_key(instance, name);
                let trimmed_name = name.trim();
                self.targets.iter().any(|entry| {
                    let e = entry.trim();
                    !e.is_empty()
                        && (e.eq_ignore_ascii_case(&key)
                            || (!trimmed_name.is_empty() && e.eq_ignore_ascii_case(trimmed_name)))
                })
            }
        }
    }
}

/// Deterministic tie-breaker for LAN PC-to-PC connections: when two PCs
/// discover each other over mDNS, only the one with the lexicographically
/// smaller `(own_instance, local_ip)` initiates outbound `Session::connect`,
/// while the peer waits to accept on its `LanListener`.
fn should_initiate_pc_connection(
    own_instance: &str,
    peer_instance: &str,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
) -> bool {
    let normalize = |raw: &str| -> String {
        raw.trim()
            .split('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let own = normalize(own_instance);
    let peer = normalize(peer_instance);
    match own.cmp(&peer) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => local_ip < peer_ip,
    }
}

async fn run_clip_peer_lifecycle_with_policy<T, P, F, Fut, G>(
    policy_rx: &mut tokio::sync::watch::Receiver<T>,
    is_allowed: P,
    is_gone: G,
    disabled_poll: Duration,
    mut open_and_run: F,
) where
    P: Fn(&T) -> bool,
    F: FnMut(tokio::sync::watch::Receiver<T>) -> Fut,
    Fut: std::future::Future<Output = ClipPeerOutcome>,
    G: Fn() -> bool,
{
    loop {
        if is_gone() {
            return;
        }
        if !is_allowed(&policy_rx.borrow()) {
            tokio::select! {
                res = policy_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                }
                _ = tokio::time::sleep(disabled_poll) => {}
            }
            continue;
        }
        let _ = policy_rx.borrow_and_update();
        match open_and_run(policy_rx.clone()).await {
            ClipPeerOutcome::Disabled => continue,
            ClipPeerOutcome::WaitForToggle => loop {
                if is_gone() {
                    return;
                }
                if !is_allowed(&policy_rx.borrow()) {
                    break;
                }
                tokio::select! {
                    res = policy_rx.changed() => {
                        if res.is_err() {
                            return;
                        }
                        if !is_allowed(&policy_rx.borrow()) {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(disabled_poll) => {}
                }
            },
            ClipPeerOutcome::Ended | ClipPeerOutcome::SenderGone => return,
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
async fn run_clip_peer_lifecycle<F, Fut, G>(
    clip_enabled_rx: &mut tokio::sync::watch::Receiver<bool>,
    is_gone: G,
    disabled_poll: Duration,
    open_and_run: F,
) where
    F: FnMut(tokio::sync::watch::Receiver<bool>) -> Fut,
    Fut: std::future::Future<Output = ClipPeerOutcome>,
    G: Fn() -> bool,
{
    run_clip_peer_lifecycle_with_policy(
        clip_enabled_rx,
        |enabled| *enabled,
        is_gone,
        disabled_poll,
        open_and_run,
    )
    .await;
}

fn should_end_session_on_receive_error(session_closed: bool, _err: &str) -> bool {
    session_closed
}

fn resolve_receive_policy(
    auto_accept_flag: Arc<AtomicBool>,
    confirm_offer: Option<PeerConfirmOfferFn>,
    peer_name: String,
) -> Option<mi_core::mishare::ReceivePolicy> {
    let cb = confirm_offer?;
    let confirm_cb: mi_core::mishare::OfferConfirmFn =
        Arc::new(move |files: &[mi_core::mishare::FileInfo]| {
            if auto_accept_flag.load(Ordering::Acquire) {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let _ = tx.send(true);
                return rx;
            }
            cb(peer_name.clone(), files)
        });
    Some(mi_core::mishare::ReceivePolicy::Confirm(confirm_cb))
}

struct PeerClipboardGuard {
    peers: PeerClipboardMap,
    peer_gen: u64,
}

impl Drop for PeerClipboardGuard {
    fn drop(&mut self) {
        let mut g = lock_unpoisoned(&self.peers);
        g.retain(|_, (cur_gen, _, _)| *cur_gen != self.peer_gen);
    }
}

fn emit_send_terminal(
    emit: &dyn Fn(DaemonEvent),
    cfg: &Arc<Mutex<AppConfig>>,
    direction: &str,
    filename: &str,
    status: &str,
    show_popup: bool,
) {
    let _ = cfg;
    emit(DaemonEvent::TransferUpdated(Some(TransferSnapshot {
        direction: direction.into(),
        filename: filename.into(),
        transferred: 0,
        total: 1,
        status: status.into(),
        done: true,
        failed: true,
        show_popup,
    })));
}

fn build_mdns_advertisement_on_port(
    acc: &Account,
    device_name: &str,
    port: u16,
) -> mi_core::discovery::MdnsAdvertisement {
    mi_core::discovery::MdnsAdvertisement {
        instance_id: format!("mihc-{}", acc.short_id()),
        device_name: device_name.to_owned(),
        device_type: acc.device_type,
        port,
    }
}

async fn connect_ble_with_p2p(
    acc: &Account,
    ble_dev: &mi_core::ble::BleDevice,
    device_name: String,
    high_speed_transfer: bool,
    on_stage: impl Fn(&str),
) -> Result<Session, String> {
    let wlan = tokio::task::spawn_blocking(mi_core::transport::p2p_win::detect_windows_wlan)
        .await
        .ok()
        .flatten()
        .ok_or_else(|| {
            "本机未检测到可用 Wi-Fi 网卡，无法通过蓝牙升级至 Wi-Fi 直连发送文件".to_string()
        })?;
    let opts = ConnectOptions {
        device_name,
        wifi_capabilities: Some(mi_core::WifiCapabilities::gc_capable()),
        p2p_device_address: Some(wlan.mac_address.clone()),
        prefer_p2p_upgrade: high_speed_transfer,
        ..Default::default()
    };
    on_stage("正在连接蓝牙设备…");
    let sess = Session::connect_ble(acc, ble_dev, opts)
        .await
        .map_err(|e| format!("{e:#}"))?;
    let _inbound_guard = mi_core::transport::p2p_win::spawn_inbound_p2p_handler(
        sess.clone(),
        wlan.interface_name.clone(),
        wlan.mac_address.clone(),
    );
    if sess.link_kind() == Some(mi_core::session::LinkKind::Ble) {
        on_stage("正在唤醒手机 Wi-Fi 直连…");
        if let Err(err) = mi_core::transport::p2p_win::upgrade_ble_to_p2p(
            &sess,
            wlan.interface_name,
            wlan.mac_address,
            Duration::from_secs(25),
        )
        .await
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), sess.close()).await;
            return Err(format!("蓝牙升级 Wi-Fi 直连失败：{err:#}"));
        }
    }
    Ok(sess)
}

const BLE_FG_CYCLE_IDLE: Duration = Duration::from_secs(4);
const BLE_FG_CYCLE_ACTIVE: Duration = Duration::from_secs(8);
const BLE_BG_CYCLE_IDLE: Duration = Duration::from_secs(12);
const BLE_RESTART_RETRY_FG: Duration = Duration::from_secs(3);
const BLE_RESTART_RETRY_BG: Duration = Duration::from_secs(15);

fn should_cycle_ble_watcher(
    foreground: bool,
    stats: mi_core::ble::BleWatcherStats,
    elapsed_since_cycle: Duration,
) -> (bool, bool) {
    let no_recent_lyra = stats.ms_since_last_lyra.is_none_or(|ms| ms >= 3_500);
    if foreground {
        if no_recent_lyra {
            let toggle_ext = stats.raw_ads == 0;
            (elapsed_since_cycle >= BLE_FG_CYCLE_IDLE, toggle_ext)
        } else {
            (elapsed_since_cycle >= BLE_FG_CYCLE_ACTIVE, false)
        }
    } else {
        let no_recent_raw = stats.ms_since_last_raw.is_none_or(|ms| ms >= 10_000);
        if no_recent_raw || no_recent_lyra {
            let toggle_ext = stats.raw_ads == 0;
            (elapsed_since_cycle >= BLE_BG_CYCLE_IDLE, toggle_ext)
        } else {
            (false, false)
        }
    }
}

fn spawn_ble_restart(
    watcher: &Option<Arc<mi_core::ble::BleWatcher>>,
    restarting: &Arc<AtomicBool>,
    toggle_extended_if_empty: bool,
) -> bool {
    let Some(w) = watcher.clone() else {
        return false;
    };
    if restarting
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    let flag = restarting.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(err) = w.restart(toggle_extended_if_empty) {
            tracing::warn!(target: "ble", "[ble] watcher restart failed: {err:#}");
        }
        flag.store(false, Ordering::Release);
    });
    true
}

fn start_ble_watcher_for(
    uid: &str,
) -> (
    Option<Arc<mi_core::ble::BleWatcher>>,
    Option<tmpsc::Receiver<mi_core::ble::BleEvent>>,
) {
    match mi_core::ble::BleWatcher::start(uid) {
        Ok((w, rx)) => (Some(Arc::new(w)), Some(rx)),
        Err(err) => {
            tracing::warn!("BLE nearby discovery unavailable (continuing LAN-only): {err:#}");
            (None, None)
        }
    }
}

fn start_ble_peripheral_for(
    uid: &str,
    device_name: &str,
    device_type: u32,
) -> (
    Option<mi_core::ble::BlePeripheral>,
    Option<tmpsc::Receiver<mi_core::ble::BleInboundConnection>>,
) {
    match mi_core::ble::BlePeripheral::start(uid, device_name, device_type as u8) {
        Ok((p, rx)) => (Some(p), Some(rx)),
        Err(err) => {
            tracing::warn!(
                "BLE peripheral advertiser unavailable (Phone->PC off-LAN disabled): {err:#}"
            );
            (None, None)
        }
    }
}

async fn recv_ble_inbound(
    rx: Option<&mut tmpsc::Receiver<mi_core::ble::BleInboundConnection>>,
) -> Option<mi_core::ble::BleInboundConnection> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_ble_connection<F>(
    conn: mi_core::ble::BleInboundConnection,
    synthetic_key: PeerKey,
    acc: Account,
    device_name: String,
    cfg: Arc<Mutex<AppConfig>>,
    auto_accept_flag: Arc<AtomicBool>,
    account_epoch_shared: Arc<AtomicU64>,
    cb_state: SharedClipboardState,
    clip_policy_rx: tokio::sync::watch::Receiver<ClipboardSyncPolicy>,
    confirm_offer: Option<PeerConfirmOfferFn>,
    emit: F,
) where
    F: Fn(DaemonEvent) + Send + Sync + Clone + 'static,
{
    let peer_addr = conn.address.clone();
    let peer_label = if conn.name.is_empty() || conn.name == "Xiaomi Device" {
        format!("蓝牙设备 ({peer_addr})")
    } else {
        conn.name.clone()
    };
    let wlan = tokio::task::spawn_blocking(mi_core::transport::p2p_win::detect_windows_wlan)
        .await
        .ok()
        .flatten();
    let opts = ConnectOptions {
        device_name: device_name.clone(),
        wifi_capabilities: wlan
            .as_ref()
            .map(|_| mi_core::WifiCapabilities::gc_capable()),
        p2p_device_address: wlan.as_ref().map(|w| w.mac_address.clone()),
        // An inbound BLE session has no shared LAN; it MUST allow Wi-Fi Direct
        // upgrade whenever a WLAN adapter is present, regardless of the LAN
        // `high_speed_transfer` preference.
        prefer_p2p_upgrade: wlan.is_some(),
        ..Default::default()
    };
    let (sess, waiting) = match Session::accept_ble(
        &acc,
        peer_addr.clone(),
        peer_label.clone(),
        conn.channel,
        opts,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(target: "ble", "[ble-srv] accept_ble failed ({peer_addr}): {err:#}");
            return;
        }
    };
    let _inbound_guard = wlan.map(|w| {
        mi_core::transport::p2p_win::spawn_inbound_p2p_handler(
            sess.clone(),
            w.interface_name,
            w.mac_address,
        )
    });
    let mut events = sess.events();
    let ble_peer_identity = Arc::new(Mutex::new((
        format!("ble-in:{peer_addr}"),
        peer_label.clone(),
    )));
    let (receive_task, clipboard_task) = spawn_peer_workers(
        Arc::new(Mutex::new(synthetic_key)),
        Ipv4Addr::UNSPECIFIED,
        &sess,
        ble_peer_identity,
        device_name,
        cfg,
        auto_accept_flag,
        account_epoch_shared,
        cb_state,
        clip_policy_rx,
        confirm_offer,
        None,
        emit.clone(),
    );
    emit(DaemonEvent::Log(format!(
        "手机已通过蓝牙连接本机：{peer_label}"
    )));
    match tokio::time::timeout(Duration::from_secs(25), waiting).await {
        Ok(Ok(Ok(()))) => {
            tracing::info!(target: "ble", "[ble-srv] inbound BLE Networking ready ({peer_label})");
        }
        Ok(Ok(Err(err))) => {
            tracing::warn!(target: "ble", "[ble-srv] inbound BLE Networking failed ({peer_label}): {err:#}");
        }
        Ok(Err(_)) | Err(_) => {
            tracing::debug!(target: "ble", "[ble-srv] inbound BLE Networking wait ended ({peer_label})");
        }
    }
    loop {
        if sess.is_closed() {
            break;
        }
        match events.recv().await {
            Ok(SessionEvent::Disconnected(reason)) => {
                tracing::info!(target: "ble", "[ble-srv] inbound BLE session disconnected ({peer_label}): {reason}");
                break;
            }
            Ok(_) => {}
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
    receive_task.abort();
    clipboard_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), sess.close()).await;
}

async fn recv_ble_event(
    rx: Option<&mut tmpsc::Receiver<mi_core::ble::BleEvent>>,
) -> Option<mi_core::ble::BleEvent> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

fn ble_name_matches_lan(ble_name: &str, lan_name: &str) -> bool {
    let b = ble_name.trim().to_ascii_lowercase();
    let l = lan_name.trim().to_ascii_lowercase();
    if b.is_empty() || l.is_empty() {
        return false;
    }
    if b == l {
        return true;
    }
    b.chars().count() >= 4 && l.starts_with(&b)
}

fn is_connectable_same_account_ble(dev: &mi_core::ble::BleDevice) -> bool {
    dev.advertisement.same_account == Some(true) && dev.service_uuid == mi_core::ble::UUID_FCC0_16
}

fn resolve_display_name_from_known(ble_name: &str, known_lan_names: &[String]) -> String {
    if let Some(full) = known_lan_names
        .iter()
        .find(|ln| ble_name_matches_lan(ble_name, ln) && ln.len() > ble_name.len())
    {
        return full.clone();
    }
    ble_name.to_owned()
}

fn merge_devices_for_ui(
    lan_map: &BTreeMap<String, DeviceEndpoint>,
    unreachable_lan: &BTreeSet<PeerKey>,
    ble_map: &BTreeMap<String, (mi_core::ble::BleDevice, Instant)>,
    known_lan_names: &[String],
) -> Vec<DeviceEndpoint> {
    let mut dedup: BTreeMap<PeerKey, DeviceEndpoint> = BTreeMap::new();
    let mut reachable_lan_names: Vec<String> = Vec::new();
    for ep in lan_map.values() {
        let key = (ep.ip, ep.port);
        if unreachable_lan.contains(&key) {
            continue;
        }
        reachable_lan_names.push(ep.name.clone());
        dedup.entry(key).or_insert_with(|| ep.clone());
    }
    let mut out: Vec<DeviceEndpoint> = dedup.into_values().collect();
    let mut ble_dedup: BTreeMap<(u8, u32), &mi_core::ble::BleDevice> = BTreeMap::new();
    for (dev, _) in ble_map.values() {
        if !is_connectable_same_account_ble(dev) {
            continue;
        }
        if reachable_lan_names
            .iter()
            .any(|ln| ble_name_matches_lan(&dev.name, ln))
        {
            continue;
        }
        let key = (
            dev.advertisement.device_type,
            dev.advertisement.advertising_id,
        );
        match ble_dedup.get(&key) {
            Some(prev) if prev.rssi.unwrap_or(-127) >= dev.rssi.unwrap_or(-127) => {}
            _ => {
                ble_dedup.insert(key, dev);
            }
        }
    }
    for dev in ble_dedup.into_values() {
        out.push(DeviceEndpoint {
            local_ip: Ipv4Addr::UNSPECIFIED,
            ip: Ipv4Addr::UNSPECIFIED,
            port: 0,
            name: resolve_display_name_from_known(&dev.name, known_lan_names),
            device_type: u32::from(dev.advertisement.device_type),
            instance: format!("ble:{}", dev.address),
        });
    }
    out
}

/// Builds `ConnectOptions` for a LAN peer.
///
/// For non-PC peers (phones/tablets) with a usable local WLAN adapter, always
/// advertise `WifiCapabilities::gc_capable()` and `p2p_device_address` in
/// `PhysicalSync` so HyperOS devices do not immediately abort `miLyraShareTransfer`
/// with `Close(36018)` (BUG-1), while gating actual P2P upgrades strictly on
/// `prefer_p2p_upgrade = high_speed_transfer`.
fn build_lan_connect_options(
    device_name: String,
    is_pc_peer: bool,
    high_speed_transfer: bool,
    wlan: Option<&mi_core::transport::p2p_win::WlanAdapterInfo>,
) -> ConnectOptions {
    let advertise_gc = !is_pc_peer && wlan.is_some();
    let allow_p2p = !is_pc_peer && high_speed_transfer;
    ConnectOptions {
        device_name,
        wifi_capabilities: if advertise_gc {
            Some(mi_core::WifiCapabilities::gc_capable())
        } else {
            None
        },
        p2p_device_address: if advertise_gc {
            wlan.map(|w| w.mac_address.clone())
        } else {
            None
        },
        prefer_p2p_upgrade: allow_p2p,
        ..Default::default()
    }
}

async fn connect_with_p2p(
    acc: &Account,
    mut ep: DeviceEndpoint,
    device_name: String,
    high_speed_transfer: bool,
) -> (DeviceEndpoint, Result<Session, String>) {
    let wlan = tokio::task::spawn_blocking(mi_core::transport::p2p_win::detect_windows_wlan)
        .await
        .ok()
        .flatten();
    if let Some(ref w) = wlan
        && let Some(wired_ip) = mi_core::discovery::prefer_other_interface_in_subnet(
            ep.ip,
            ep.local_ip,
            &w.interface_name,
        )
    {
        tracing::info!(
            "preferring non-WLAN interface {} over {} for {}",
            wired_ip,
            ep.local_ip,
            ep.name
        );
        ep.local_ip = wired_ip;
    }
    let is_pc_peer = mi_core::config::is_pc_device_type(ep.device_type);
    let allow_p2p = !is_pc_peer && high_speed_transfer;
    let opts =
        build_lan_connect_options(device_name, is_pc_peer, high_speed_transfer, wlan.as_ref());
    tracing::info!(
        target: "session",
        "[session] connect_with_p2p peer={} is_pc={} high_speed={} advertise_gc={}",
        ep.name,
        is_pc_peer,
        high_speed_transfer,
        opts.wifi_capabilities.is_some()
    );
    let res = Session::connect(acc, &ep, opts)
        .await
        .map_err(|e| format!("{e:#}"));
    if allow_p2p
        && let Ok(ref sess) = res
        && let Some(w) = wlan
    {
        mi_core::transport::p2p_win::spawn_inbound_p2p_handler(
            sess.clone(),
            w.interface_name,
            w.mac_address,
        );
    }
    (ep, res)
}

impl SharedClipboardState {
    fn new(cache_root: PathBuf) -> Self {
        let cache_dir = cache_root.join(mi_core::clipboard::INBOUND_CACHE_SUBDIR);
        let outbound_dir = cache_root.join(mi_core::clipboard::OUTBOUND_IMAGE_CACHE_SUBDIR);
        Self {
            cache_dir,
            outbound_dir,
            peers: Arc::new(Mutex::new(BTreeMap::new())),
            last_text: Arc::new(Mutex::new(String::new())),
            last_oversized_text_sig: Arc::new(Mutex::new(None)),
            last_img_hash: Arc::new(AtomicU64::new(0)),
            // Baseline to current OS clipboard sequence number so pre-existing clipboard
            // contents are never broadcast on startup or first connect.
            last_seq: Arc::new(AtomicU32::new(current_os_clipboard_seq())),
            in_flight_writes: Arc::new(AtomicUsize::new(0)),
            write_gen: Arc::new(AtomicU64::new(0)),
            clip_op_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(not(windows))]
            baseline_pending: Arc::new(AtomicBool::new(true)),
        }
    }

    fn reset_baseline(&self) {
        self.last_seq
            .store(current_os_clipboard_seq(), Ordering::Release);
        #[cfg(not(windows))]
        self.baseline_pending.store(true, Ordering::Release);
    }
}

#[inline]
fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Spawns a restartable async task with exponential backoff on panic (and optionally on
/// unexpected `Ok(())` exit for daemon-lifetime loops), notifying the UI via `emit`.
/// Dropping or aborting the returned `SupervisedTask` stops both the active worker and monitor.
fn spawn_supervised<Make, Fut, E>(
    name: &'static str,
    restart_on_ok: bool,
    emit: E,
    mut make_future: Make,
) -> SupervisedTask
where
    Make: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
    E: Fn(DaemonEvent) + Send + Sync + 'static,
{
    const MAX_RAPID_RESTARTS: u32 = 5;
    const HEALTHY_UPTIME: Duration = Duration::from_secs(30);

    let active_worker: Arc<Mutex<Option<tokio::task::AbortHandle>>> = Arc::new(Mutex::new(None));
    let worker_slot = active_worker.clone();
    let monitor = tokio::spawn(async move {
        let mut rapid_restarts: u32 = 0;
        loop {
            let started = Instant::now();
            let inner = tokio::spawn(make_future());
            *lock_unpoisoned(&worker_slot) = Some(inner.abort_handle());
            let result = inner.await;
            *lock_unpoisoned(&worker_slot) = None;
            let exited_unexpectedly = match result {
                Ok(()) => restart_on_ok,
                Err(err) if err.is_cancelled() => false,
                Err(err) => {
                    tracing::error!(
                        "supervised task `{name}` panicked (attempt {}/{MAX_RAPID_RESTARTS}): {err}",
                        rapid_restarts + 1
                    );
                    true
                }
            };
            if !exited_unexpectedly {
                break;
            }
            if started.elapsed() >= HEALTHY_UPTIME {
                rapid_restarts = 0;
            }
            rapid_restarts += 1;
            if rapid_restarts > MAX_RAPID_RESTARTS {
                emit(DaemonEvent::Log(format!(
                    "后台任务「{name}」连续异常退出超过 {MAX_RAPID_RESTARTS} 次，已停止自动重启，请重连设备或查看日志。"
                )));
                break;
            }
            let backoff_ms = (250u64 << (rapid_restarts - 1)).min(4_000);
            emit(DaemonEvent::Log(format!(
                "后台任务「{name}」异常退出，将在 {backoff_ms} ms 后自动重启（第 {rapid_restarts}/{MAX_RAPID_RESTARTS} 次）。"
            )));
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    });
    SupervisedTask {
        active_worker,
        monitor,
    }
}

fn sanitize_updated_config(mut next: AppConfig, current: &AppConfig) -> AppConfig {
    let trimmed_name = next.device_name.trim();
    if trimmed_name.is_empty() || trimmed_name.chars().any(char::is_control) {
        next.device_name = current.device_name.clone();
    } else {
        next.device_name = trimmed_name.chars().take(64).collect();
    }
    let dir_s = next.receive_dir.to_string_lossy();
    if dir_s.trim().is_empty() || dir_s.contains('\0') || !next.receive_dir.is_absolute() {
        tracing::warn!(
            "ignoring invalid receive_dir update: {}",
            next.receive_dir.display()
        );
        next.receive_dir = current.receive_dir.clone();
    }
    // Preserve latest window positions owned by UpdateWindowPos so concurrent
    // Settings and SendFiles processes never clobber each other.
    next.settings_window_pos = current.settings_window_pos.or(next.settings_window_pos);
    next.send_window_pos = current.send_window_pos.or(next.send_window_pos);
    next
}

/// Allow-list check for retrying a `SendFiles` attempt that ran on a cached
/// session: retry on a fresh session only when the offer never reached the
/// phone (`offer_dispatched_or_progressed == false`, i.e. no `Offer` /
/// `Progress` event was observed; `WaitingForPhone` is emitted before
/// `open_channel` and does not count as dispatched) AND the
/// failure explicitly indicates the cached session / underlying connection
/// is dead. Anything else (timeout waiting for the phone, rejection,
/// cancellation, decode/ack or local-file errors, ...) must not retry, or
/// the phone would see a duplicate offer popup. The error arrives as the
/// `String` payload of `TransferEvent::Failed`, so this takes `&str`
/// rather than `&anyhow::Error`.
fn should_retry_cached_send_session(offer_dispatched_or_progressed: bool, err: &str) -> bool {
    if offer_dispatched_or_progressed {
        return false;
    }
    let lower = err.to_ascii_lowercase();
    // Grounded in the actual send-path error strings: `connection is closed`
    // (session open_channel), `SDK channel is closed`, `MiExpress control
    // channel closed: …`, `session closed`, plus OS-level broken pipe /
    // connection reset / aborted from the TCP lanes.
    const DEAD_SESSION_MARKERS: &[&str] = &[
        "connection is closed",
        "channel closed",
        "channel is closed",
        "session closed",
        "session is closed",
        // Session actor / Networking layer already gone (command.rs,
        // handle.rs): the cached session can never serve the offer.
        "networking is closed",
        "networking logical is closed",
        // open_channel reply channel dropped because the actor exited.
        "service channel setup interrupted",
        "broken pipe",
        "connection reset",
        "connection aborted",
        "not connected",
        "disconnected",
        "会话已关闭",
        "会话关闭",
        "通道已关闭",
        "通道断开",
        "连接已断开",
        "连接断开",
    ];
    DEAD_SESSION_MARKERS
        .iter()
        .any(|marker| lower.contains(marker) || err.contains(marker))
}

/// Read the config currently persisted on disk, if the file exists and
/// parses. Returns `None` on any read/parse failure so callers can fall
/// back to the daemon's in-memory values.
///
/// `AppConfig::load()` cannot be used for this: it returns `Self` (never an
/// error) and silently substitutes safe-fallback defaults
/// (`update_source = GitHub`, `send_success_count = 0`,
/// `star_prompt_dismissed = false`) for a corrupt/unreadable file, which
/// would clobber persisted values exactly like the stale-memory bugs this
/// guards against.
fn read_disk_config_from(path: &Path) -> Option<AppConfig> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn read_disk_config() -> Option<AppConfig> {
    read_disk_config_from(&paths::config_file())
}

/// Merge disk-owned fields into a config about to be persisted / kept in
/// daemon memory:
///
/// - `update_source`: the standalone update window writes it straight to
///   disk via `AppConfig::save_update_source` without notifying the
///   daemon, so both the settings page's `next` and the daemon's in-memory
///   copy may be stale; the disk value is the only fresh one. When the
///   disk read failed (`disk == None`), fall back to `fallback_source`
///   (the daemon's current in-memory value), never to `next`'s
///   possibly-stale copy.
/// - `send_success_count` / `star_prompt_dismissed` (D-S1): other
///   processes update these directly on disk
///   (`AppConfig::record_send_success` / `dismiss_star_prompt`) without
///   notifying the daemon, so merge monotonically —
///   `count = max(disk, mem)`, `dismissed = disk || mem` — instead of
///   letting a stale daemon copy resurrect the Star prompt or rewind the
///   counter.
fn merge_disk_config_fields(
    mut next: AppConfig,
    disk: Option<&AppConfig>,
    fallback_source: UpdateSource,
) -> AppConfig {
    next.update_source = disk.map(|d| d.update_source).unwrap_or(fallback_source);
    if let Some(disk) = disk {
        next.send_success_count = next.send_success_count.max(disk.send_success_count);
        next.star_prompt_dismissed = next.star_prompt_dismissed || disk.star_prompt_dismissed;
    }
    next
}

pub fn spawn_daemon_with_sink<F>(
    initial_config: AppConfig,
    run_startup_cleanup: bool,
    on_event: F,
    repaint: Option<(egui::Context, Arc<AtomicBool>)>,
    confirm_offer: Option<PeerConfirmOfferFn>,
) -> DaemonHandle
where
    F: Fn(&DaemonEvent) + Send + Sync + Clone + 'static,
{
    let (cmd_tx, mut cmd_rx) = tmpsc::channel::<DaemonCommand>(64);
    // Lets the daemon loop enqueue its own commands (e.g. a gentle
    // `RefreshDevices` after a device-name change) through the exact same
    // handler external commands use.
    let cmd_tx_self = cmd_tx.clone();
    let (evt_tx, evt_rx) = mpsc::sync_channel::<DaemonEvent>(256);

    std::thread::Builder::new()
        .name("mi-hyperconnect-runtime".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime");

            let emit = move |ev: DaemonEvent| {
                match &ev {
                    DaemonEvent::Log(s) => tracing::info!(target: "ui", "{s}"),
                    DaemonEvent::SessionState(s) => tracing::info!(target: "ui", "session_state={s}"),
                    DaemonEvent::QrStatus(s) => tracing::info!(target: "ui", "qr_status={s}"),
                    _ => {}
                }
                on_event(&ev);
                let _ = evt_tx.try_send(ev);
                if let Some((ctx, visible)) = &repaint
                    && visible.load(Ordering::Acquire)
                {
                    ctx.request_repaint();
                }
            };

            rt.block_on(async move {
                let cache_dir = paths::data_dir().join("clipboard-cache");

                // Destructive startup cleanup (including shared cache pruning) MUST only run from
                // the primary daemon instance (after `single_instance::acquire_daemon()` succeeded).
                if run_startup_cleanup {
                    // Reconcile autostart registration with the persisted
                    // preference once at primary-daemon startup (F1), not
                    // only when a settings save changes `auto_start`.
                    // Awaited so a settings toggle racing startup cannot be
                    // overwritten by a stale reconciliation afterwards.
                    let initial_auto_start = initial_config.auto_start;
                    let _ = tokio::task::spawn_blocking(move || {
                        reconcile_autostart(initial_auto_start);
                    })
                    .await;
                    let prune_inbound = cache_dir.join(mi_core::clipboard::INBOUND_CACHE_SUBDIR);
                    let prune_outbound =
                        cache_dir.join(mi_core::clipboard::OUTBOUND_IMAGE_CACHE_SUBDIR);
                    let legacy_cache_root = cache_dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        mi_core::clipboard::prune_cache_dir(&prune_inbound);
                        mi_core::clipboard::prune_cache_dir(&prune_outbound);
                        remove_legacy_clipboard_cache_dirs(&legacy_cache_root);
                    })
                    .await;
                    let emit_cleanup = emit.clone();
                    let receive_dir_cleanup = initial_config.receive_dir.clone();
                    let data_dir_cleanup = paths::data_dir();
                    tokio::task::spawn_blocking(move || {
                        mi_core::transport::p2p_win::cleanup_stale_p2p_state();
                        mi_core::identity::account::cleanup_stale_staging_dirs();
                        mi_core::mishare::cleanup_stale_partial_files(
                            &receive_dir_cleanup,
                            Duration::from_secs(3600),
                        );
                        // Remove orphaned `--update-ui` payloads (`update-info-<uuid>.json`)
                        // left behind when the update window never consumed them. Only
                        // regular files older than one hour are touched, so a payload a
                        // just-spawned update window is about to read is never deleted.
                        if let Ok(entries) = std::fs::read_dir(&data_dir_cleanup) {
                            let now = std::time::SystemTime::now();
                            for entry in entries.flatten() {
                                let file_name = entry.file_name();
                                let Some(file_name) = file_name.to_str() else {
                                    continue;
                                };
                                if !file_name.starts_with("update-info-")
                                    || !file_name.ends_with(".json")
                                    || file_name.len() <= "update-info-".len() + ".json".len()
                                {
                                    continue;
                                }
                                let path = entry.path();
                                let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                                    continue;
                                };
                                if !is_deletable_update_info_file(&metadata) {
                                    continue;
                                }
                                let Ok(modified) = metadata.modified() else {
                                    continue;
                                };
                                // `duration_since` errs when `modified` is in the future
                                // (clock rollback); such files are kept, not deleted.
                                if now
                                    .duration_since(modified)
                                    .is_ok_and(|age| age > Duration::from_secs(3600))
                                {
                                    let _ = std::fs::remove_file(&path);
                                }
                            }
                        }
                        if let Some(legacy_dir) = paths::legacy_v1_data_dir() {
                            emit_cleanup(DaemonEvent::Log(format!(
                                "检测到旧版 v1.x 数据目录（{}）：v2.x 使用独立目录，不会自动迁移；如不再使用可手动删除。开机自启项同名 MiHyperConnectLite 会自动指向当前版本。",
                                legacy_dir.display()
                            )));
                        }
                    });
                }

                let auto_accept_flag = Arc::new(AtomicBool::new(initial_config.auto_accept_incoming));
                // Dynamic clipboard-sync policy: per-peer clipboard tasks only open
                // their channel while allowed by this policy (supports both global
                // toggle and targeted device allow-list).
                let (clip_policy_tx, clip_policy_rx) =
                    tokio::sync::watch::channel(ClipboardSyncPolicy::from_config(&initial_config));
                let cfg = Arc::new(Mutex::new(initial_config));
                let (cfg_save_tx, mut cfg_save_rx) = tmpsc::channel::<ConfigSaveMsg>(32);
                let mut cfg_save_tx = Some(cfg_save_tx);
                let cfg_writer = cfg.clone();
                let emit_cfg = emit.clone();
                let cfg_writer_handle = tokio::spawn(async move {
                    while let Some(first) = cfg_save_rx.recv().await {
                        // Coalesce bursty updates; WindowPos-only batches use AppConfig::save_window_pos
                        // so dragging or closing the GUI never overwrites a corrupt config.json.
                        let mut do_full = false;
                        let mut do_autostart = false;
                        let mut do_shell = false;
                        let mut pending_send_pos = None;
                        let mut pending_settings_pos = None;
                        let mut fold = |msg: ConfigSaveMsg| match msg {
                            ConfigSaveMsg::Full {
                                autostart_changed,
                                shell_changed,
                            } => {
                                do_full = true;
                                do_autostart |= autostart_changed;
                                do_shell |= shell_changed;
                            }
                            ConfigSaveMsg::WindowPos { is_send: true, pos } => {
                                pending_send_pos = Some(pos);
                            }
                            ConfigSaveMsg::WindowPos {
                                is_send: false,
                                pos,
                            } => {
                                pending_settings_pos = Some(pos);
                            }
                        };
                        fold(first);
                        while let Ok(msg) = cfg_save_rx.try_recv() {
                            fold(msg);
                        }
                        let save_res = if do_full {
                            let latest = lock_unpoisoned(&cfg_writer).clone();
                            tokio::task::spawn_blocking(move || {
                                // Re-merge disk-owned fields at the last moment
                                // before writing: the standalone update window
                                // persists `update_source` directly to disk and
                                // other processes update `send_success_count` /
                                // `star_prompt_dismissed` there, all without
                                // notifying the daemon, so the in-memory copy
                                // may be stale and must not clobber the disk
                                // values. Disk-read failure falls back to the
                                // in-memory values. The merged values are
                                // returned so daemon memory can be refreshed
                                // after the save.
                                let fallback = latest.update_source;
                                let mut merged_fields = (
                                    latest.update_source,
                                    latest.send_success_count,
                                    latest.star_prompt_dismissed,
                                );
                                let res = latest
                                    .save_merging_disk_fields(|mem, disk| {
                                        merge_disk_config_fields(mem, disk, fallback)
                                    })
                                    .map(|merged| {
                                        merged_fields = (
                                            merged.update_source,
                                            merged.send_success_count,
                                            merged.star_prompt_dismissed,
                                        );
                                    });
                                if do_autostart {
                                    mi_core::warn_on_err!(
                                        crate::autostart::set_enabled(latest.auto_start),
                                        "更新开机自启设置失败"
                                    );
                                }
                                if do_shell {
                                    mi_core::warn_on_err!(
                                        crate::shell_menu::set_enabled(latest.show_shell_menu),
                                        "更新右键菜单设置失败"
                                    );
                                }
                                (res, Some(merged_fields))
                            })
                            .await
                        } else {
                            tokio::task::spawn_blocking(move || {
                                let mut res = Ok(());
                                if let Some(pos) = pending_send_pos {
                                    res = AppConfig::save_window_pos(true, pos);
                                }
                                if let Some(pos) = pending_settings_pos
                                    && let Err(e) = AppConfig::save_window_pos(false, pos)
                                    && res.is_ok()
                                {
                                    res = Err(e);
                                }
                                (res, None)
                            })
                            .await
                        };
                        match save_res {
                            Ok((Ok(()), merged_fields)) => {
                                // Refresh the disk-owned fields in daemon
                                // memory from the values actually persisted,
                                // so a later settings save starts from the
                                // disk truth. Count/dismissed merge
                                // monotonically in case memory moved on
                                // while the save was in flight.
                                if let Some((source, count, dismissed)) = merged_fields {
                                    let mut g = lock_unpoisoned(&cfg_writer);
                                    g.update_source = source;
                                    g.send_success_count = g.send_success_count.max(count);
                                    g.star_prompt_dismissed =
                                        g.star_prompt_dismissed || dismissed;
                                }
                            }
                            Ok((Err(err), _)) => {
                                tracing::warn!("保存配置失败: {err:#}");
                                emit_cfg(DaemonEvent::Log(format!("保存配置失败：{err:#}")));
                            }
                            Err(err) => {
                                tracing::warn!("配置写入任务异常: {err}");
                            }
                        }
                    }
                });

                const MAX_DEVICES: usize = 64;
                const MAX_CONCURRENT_CONNECTS: usize = 4;
                const MAX_CONCURRENT_SENDS: usize = 8;
                const MANUAL_CONNECT_COOLDOWN: Duration = Duration::from_millis(500);
                const DEVICE_TTL: Duration = Duration::from_secs(120);
                const BLE_DEVICE_TTL: Duration = Duration::from_secs(30);

                let store = AccountStore::default_store();
                let mut active_account: Option<(AccountRecord, Account)> = None;
                let mut account_epoch: u64 = 1;
                let account_epoch_shared = Arc::new(AtomicU64::new(account_epoch));
                // Monotonic generation bumped on every StartQrLogin, CancelQrLogin,
                // Logout, and QR commit so profile fetches and concurrent refreshes
                // can never collide with an unrelated epoch bump (H-02).
                let mut qr_generation: u64 = 1;
                let qr_generation_shared = Arc::new(AtomicU64::new(qr_generation));
                struct LoginCommitGate {
                    epoch: u64,
                    qr_gen: u64,
                    pending: std::collections::VecDeque<(u64, u64, AccountRecord, Account)>,
                }
                let login_gate = Arc::new(Mutex::new(LoginCommitGate {
                    epoch: account_epoch,
                    qr_gen: qr_generation,
                    pending: std::collections::VecDeque::new(),
                }));
                let login_notify = Arc::new(tokio::sync::Notify::new());
                let mut sessions: BTreeMap<PeerKey, ConnectedPeer> = BTreeMap::new();
                type InFlightConnect = (u64, DeviceEndpoint, tokio::task::AbortHandle);
                type ConnectDoneMsg = (u64, u64, PeerKey, DeviceEndpoint, Result<Session, String>);
                let mut connecting: BTreeSet<PeerKey> = BTreeSet::new();
                let next_connect_attempt = Arc::new(AtomicU64::new(1));
                let mut active_connect_aborts: BTreeMap<PeerKey, InFlightConnect> =
                    BTreeMap::new();
                let mut active_send_aborts: Vec<tokio::task::AbortHandle> = Vec::new();
                let mut last_manual_connect: Option<Instant> = None;
                let mut connect_backoff: BTreeMap<PeerKey, (u32, Instant)> = BTreeMap::new();
                let mut devices_by_instance: BTreeMap<String, DeviceEndpoint> = BTreeMap::new();
                let mut device_last_seen: BTreeMap<String, Instant> = BTreeMap::new();
                let mut known_lan_names: Vec<String> = Vec::new();
                let lan_unreachable: BTreeSet<PeerKey> = BTreeSet::new();
                let mut ble_devices: BTreeMap<String, (mi_core::ble::BleDevice, Instant)> =
                    BTreeMap::new();
                let mut ble_watcher: Option<Arc<mi_core::ble::BleWatcher>> = None;
                let mut ble_rx: Option<tmpsc::Receiver<mi_core::ble::BleEvent>> = None;
                let mut ble_peripheral: Option<mi_core::ble::BlePeripheral> = None;
                let mut ble_inbound_rx: Option<tmpsc::Receiver<mi_core::ble::BleInboundConnection>> =
                    None;
                let mut ble_inbound_seq: u16 = 50000;
                let mut ble_inbound_aborts: Vec<tokio::task::AbortHandle> = Vec::new();
                let mirror_slot = ActiveMirrorSlot::default();
                let initial_mirror_ready = matches!(
                    mi_core::modules::inspect_module(mi_core::modules::MODULE_ID_MIRROR),
                    mi_core::modules::ModuleStatus::Ready { .. }
                );
                let (mirror_ready_tx, mirror_ready_rx) =
                    tokio::sync::watch::channel(initial_mirror_ready);
                let ble_restarting = Arc::new(AtomicBool::new(false));
                let mut ble_last_cycle = Instant::now();
                let mut ble_last_start_attempt = Instant::now();
                let fg_scan_until: Option<Instant> = None;
                let mut qr_abort: Option<tokio::task::JoinHandle<()>> = None;
                let mut service_running = false;

                let cb_state = SharedClipboardState::new(cache_dir);
                let cb_state_w = cb_state.clone();
                let cfg_w = cfg.clone();
                let epoch_w = account_epoch_shared.clone();
                let emit_w = emit.clone();
                let mut cb_watcher = spawn_supervised(
                    "central-clipboard-watcher",
                    true,
                    emit.clone(),
                    move || {
                        central_clipboard_watcher_loop(
                            cb_state_w.clone(),
                            cfg_w.clone(),
                            epoch_w.clone(),
                            emit_w.clone(),
                        )
                    },
                );

                let (connect_done_tx, mut connect_done_rx) = tmpsc::channel::<ConnectDoneMsg>(16);

                let (mut mdns_watcher, mut mdns_rx) = MdnsWatcher::start();
                let mut lan_listener: Option<mi_core::transport::lan::LanListener> = None;
                // Separate address changes from the 3 s maintenance sweep.
                let mut interface_check = tokio::time::Instant::now()+Duration::from_millis(750);
                let mut reconcile_after_direct = false;
                let mut net_check_tick = tokio::time::interval(Duration::from_secs(3));
                net_check_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut reconnect_tick = tokio::time::interval(Duration::from_secs(2));
                reconnect_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut ble_scan_tick = tokio::time::interval(Duration::from_secs(2));
                ble_scan_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                // Recover any interrupted `.<id>.bak.<uuid>` account swaps BEFORE
                // `store.load_active()` runs so a crash mid-swap recovers on the
                // very first startup (M-19).
                let _ = tokio::task::spawn_blocking(
                    mi_core::identity::account::recover_interrupted_swaps,
                )
                .await;

                // Load saved account if present.
                match store.load_active().await {
                    Ok(Some((rec, acc))) => {
                        emit(DaemonEvent::Log(format!(
                            "已加载本机账号：{} ({})",
                            rec.display_name(),
                            rec.profile.label()
                        )));
                        emit(DaemonEvent::AccountUpdated(Some(rec.clone())));
                        let uid = rec.user_id.clone();
                        let rid = rec.id.clone();
                        let profile_epoch = account_epoch;
                        let profile_epoch_check = account_epoch_shared.clone();
                        let store_bg = store.clone();
                        let emit_bg = emit.clone();
                        tokio::spawn(async move {
                            if let Ok(profile) =
                                fetch_user_profile(&uid, &paths::icons_cache_dir()).await
                            {
                                if profile_epoch_check.load(Ordering::Acquire) != profile_epoch {
                                    return;
                                }
                                mi_core::warn_on_err!(
                                    store_bg.update_profile(
                                        &rid,
                                        profile.nickname.clone(),
                                        profile.avatar_path.clone(),
                                    ),
                                    "更新本机账号资料失败"
                                );
                                if profile_epoch_check.load(Ordering::Acquire) != profile_epoch {
                                    return;
                                }
                                if let Ok(Some(updated)) = store_bg.get(&rid) {
                                    emit_bg(DaemonEvent::AccountUpdated(Some(updated)));
                                }
                            }
                        });
                        let uid_ble = rec.user_id.clone();
                        let dev_name_ble = lock_unpoisoned(&cfg).device_name.clone();
                        let dev_type_ble = acc.device_type;
                        let acc_cloud = acc.clone();
                        let dev_name_cloud = dev_name_ble.clone();
                        tokio::spawn(async move {
                            match tokio::time::timeout(
                                Duration::from_secs(10),
                                acc_cloud.sync_cloud_device_name(&dev_name_cloud),
                            )
                            .await
                            {
                                Ok(Ok(resp)) => tracing::info!(
                                    "cloud updateDevice synced device_name={dev_name_cloud} resp={resp}"
                                ),
                                Ok(Err(err)) => tracing::debug!(
                                    "cloud updateDevice skipped/failed on startup: {err:#}"
                                ),
                                Err(_) => tracing::debug!("cloud updateDevice timed out on startup"),
                            }
                        });
                        active_account = Some((rec, acc));
                        if service_running {
                            let (w, rx) = start_ble_watcher_for(&uid_ble);
                            ble_watcher = w;
                            ble_rx = rx;
                            let (p, irx) =
                                start_ble_peripheral_for(&uid_ble, &dev_name_ble, dev_type_ble);
                            ble_peripheral = p;
                            ble_inbound_rx = irx;
                            ble_last_cycle = Instant::now();
                            ble_last_start_attempt = Instant::now();
                        }
                    }
                    Ok(None) => emit(DaemonEvent::AccountUpdated(None)),
                    Err(e) => {
                        emit(DaemonEvent::Log(format!("读取本机账号失败：{e:#}")));
                        emit(DaemonEvent::AccountUpdated(None));
                    }
                }

                let pop_pending_login = |gate: &Arc<Mutex<LoginCommitGate>>| {
                    lock_unpoisoned(gate).pending.pop_front()
                };

                let broadcast_devices =
                    |map: &BTreeMap<String, DeviceEndpoint>,
                     unreachable_lan: &BTreeSet<PeerKey>,
                     ble_map: &BTreeMap<String, (mi_core::ble::BleDevice, Instant)>,
                     known_names: &[String],
                     emit_fn: &dyn Fn(DaemonEvent)| {
                        emit_fn(DaemonEvent::DevicesUpdated(merge_devices_for_ui(
                            map,
                            unreachable_lan,
                            ble_map,
                            known_names,
                        )));
                    };

                let broadcast_connected =
                    |pool: &BTreeMap<PeerKey, ConnectedPeer>, emit_fn: &dyn Fn(DaemonEvent)| {
                        let keys: Vec<PeerKey> = pool.keys().copied().collect();
                        emit_fn(DaemonEvent::ConnectedPeersUpdated(keys));
                        if pool.is_empty() {
                            emit_fn(DaemonEvent::SessionState(
                                "后台服务运行中，正在监听附近设备…".into(),
                            ));
                        } else if let Some(first) = pool.values().next()
                            && pool.len() == 1
                        {
                            let ep = &first.endpoint;
                            emit_fn(DaemonEvent::SessionState(format!(
                                "已连接：{} ({})",
                                ep.name, ep.ip
                            )));
                        } else {
                            let names: Vec<String> = pool
                                .values()
                                .map(|p| p.endpoint.name.clone())
                                .collect();
                            emit_fn(DaemonEvent::SessionState(format!(
                                "已同时连接 {} 台设备：{}",
                                pool.len(),
                                names.join("、")
                            )));
                        }
                    };

                let next_attempt_for_sched = next_connect_attempt.clone();
                let schedule_connect = |epoch: u64,
                                        ep: DeviceEndpoint,
                                        acc: &Account,
                                        cfg_arc: &Arc<Mutex<AppConfig>>,
                                        sessions_ref: &BTreeMap<PeerKey, ConnectedPeer>,
                                        connecting_ref: &mut BTreeSet<PeerKey>,
                                        connect_aborts_ref: &mut BTreeMap<
                                            PeerKey,
                                            InFlightConnect,
                                        >,
                                        backoff_ref: &BTreeMap<PeerKey, (u32, Instant)>,
                                        done_tx: &tmpsc::Sender<ConnectDoneMsg>,
                                        force: bool| {
                    let key = (ep.ip, ep.port);
                    // Ignore the temporary Wi-Fi Direct SoftAP subnet (192.168.49.0/24) so
                    // we do not open a duplicate LAN session while a secondary P2P transfer runs.
                    if ep.ip.octets()[..3] == [192, 168, 49] {
                        return;
                    }
                    if !force && connecting_ref.len() >= MAX_CONCURRENT_CONNECTS {
                        return;
                    }
                    if !force {
                        if sessions_ref.contains_key(&key) || connecting_ref.contains(&key) {
                            return;
                        }
                        if let Some((_, retry_after)) = backoff_ref.get(&key)
                            && Instant::now() < *retry_after
                        {
                            return;
                        }
                    } else if connecting_ref.contains(&key) {
                        return;
                    }
                    let acc_c = acc.clone();
                    let (dev_name, high_speed, lan_pc_enabled) = {
                        let g = lock_unpoisoned(cfg_arc);
                        (
                            g.device_name.clone(),
                            g.high_speed_transfer,
                            g.lan_pc_transfer_enabled,
                        )
                    };
                    let is_pc_peer = mi_core::config::is_pc_device_type(ep.device_type);
                    if is_pc_peer {
                        if !lan_pc_enabled {
                            return;
                        }
                        if sessions_ref.values().any(|p| p.endpoint.ip == ep.ip) {
                            return;
                        }
                        let own_instance = format!("mihc-{}", acc.short_id());
                        if !force
                            && !should_initiate_pc_connection(
                                &own_instance,
                                &ep.instance,
                                ep.local_ip,
                                ep.ip,
                            )
                        {
                            return;
                        }
                    }
                    let effective_high_speed = if is_pc_peer { false } else { high_speed };
                    let attempt_id = next_attempt_for_sched.fetch_add(1, Ordering::Relaxed);
                    let ep_for_track = ep.clone();
                    connecting_ref.insert(key);
                    let tx_c = done_tx.clone();
                    let handle = tokio::spawn(async move {
                        let (ep, res) =
                            connect_with_p2p(&acc_c, ep, dev_name, effective_high_speed).await;
                        let _ = tx_c.send((epoch, attempt_id, key, ep, res)).await;
                    });
                    connect_aborts_ref.insert(key, (attempt_id, ep_for_track, handle.abort_handle()));
                };

                loop {
                    // Reap disconnected sessions cleanly without stalling other live peers.
                    let mut dropped_keys = Vec::new();
                    for (&key, peer) in &mut sessions {
                        let mut disconnected = None;
                        while let Ok(ev) = peer.events.try_recv() {
                            if let SessionEvent::Disconnected(reason) = ev {
                                disconnected = Some(reason);
                            }
                        }
                        if disconnected.is_none() && peer.receive_task.is_finished() {
                            tracing::warn!(
                                "receive worker exited unexpectedly for {} ({}:{})",
                                peer.endpoint.name, key.0, key.1
                            );
                            disconnected = Some("receive worker exited".into());
                        }
                        if disconnected.is_none() && peer.session.is_closed() {
                            disconnected = Some("session closed".into());
                        }
                        if let Some(reason) = disconnected {
                            dropped_keys.push((key, peer.endpoint.name.clone(), reason));
                        }
                    }
                    if !dropped_keys.is_empty() {
                        for (key, name, reason) in dropped_keys {
                            if let Some(peer) = sessions.remove(&key) {
                                let _ = peer.abort_workers();
                            }
                            mirror_slot.cancel_if_peer(key);
                            lock_unpoisoned(&cb_state.peers).remove(&key);
                            tracing::warn!("peer disconnected: {name} ({}:{}): {reason}", key.0, key.1);
                            emit(DaemonEvent::Log(format!("设备 {name} 已断开：{reason}")));
                        }
                        broadcast_connected(&sessions, &emit);
                        mdns_watcher.refresh();
                    }

                    tokio::select! {
                        Some((epoch, attempt_id, key, ep, res)) = connect_done_rx.recv() => {
                            // Ignore stale completions from aborted/superseded attempts so they
                            // never clobber a newer in-flight connection's tracking or session (RA-M2).
                            let is_current = active_connect_aborts
                                .get(&key)
                                .is_some_and(|(cur_id, _, _)| *cur_id == attempt_id);
                            if !is_current {
                                if let Ok(stale_sess) = res {
                                    tokio::spawn(async move { let _ = stale_sess.close().await; });
                                }
                                continue;
                            }
                            connecting.remove(&key);
                            active_connect_aborts.remove(&key);
                            if epoch != account_epoch || active_account.is_none() {
                                if let Ok(stale_sess) = res {
                                    tokio::spawn(async move { let _ = stale_sess.close().await; });
                                }
                                continue;
                            }
                            match res {
                                Ok(sess) => {
                                    connect_backoff.remove(&key);
                                    if let Some(old) = sessions.remove(&key) {
                                        let old_sess = old.abort_workers();
                                        mirror_slot.cancel_if_peer(key);
                                        lock_unpoisoned(&cb_state.peers).remove(&key);
                                        tokio::spawn(async move { let _ = old_sess.close().await; });
                                    }
                                    let events = sess.events();
                                    let dev_name = lock_unpoisoned(&cfg).device_name.clone();
                                    let live_key = Arc::new(Mutex::new(key));
                                    let peer_identity = Arc::new(Mutex::new((
                                        ep.instance.clone(),
                                        ep.name.clone(),
                                    )));
                                    let (receive_task, clipboard_task) = spawn_peer_workers(
                                        live_key.clone(),
                                        ep.local_ip,
                                        &sess,
                                        peer_identity.clone(),
                                        dev_name,
                                        cfg.clone(),
                                        auto_accept_flag.clone(),
                                        account_epoch_shared.clone(),
                                        cb_state.clone(),
                                        clip_policy_rx.clone(),
                                        confirm_offer.clone(),
                                        Some((mirror_ready_rx.clone(), mirror_slot.clone())),
                                        emit.clone(),
                                    );
                                    emit(DaemonEvent::Log(format!(
                                        "Lyra 会话建立成功：{} ({})",
                                        ep.name, ep.ip
                                    )));
                                    if mi_core::config::is_pc_device_type(ep.device_type)
                                        && !devices_by_instance.values().any(|d| d.ip == ep.ip)
                                    {
                                        device_last_seen.insert(ep.instance.clone(), Instant::now());
                                        devices_by_instance.insert(ep.instance.clone(), ep.clone());
                                        broadcast_devices(
                                            &devices_by_instance,
                                            &lan_unreachable,
                                            &ble_devices,
                                            &known_lan_names,
                                            &emit,
                                        );
                                    }
                                    sessions.insert(
                                        key,
                                        ConnectedPeer {
                                            endpoint: ep,
                                            session: sess,
                                            live_key,
                                            peer_identity,
                                            events,
                                            receive_task,
                                            clipboard_task,
                                        },
                                    );
                                    broadcast_connected(&sessions, &emit);
                                }
                                Err(err) => {
                                    let attempts = connect_backoff.get(&key).map(|(n, _)| *n + 1).unwrap_or(1);
                                    let wait_secs = (1u64 << attempts.min(4)).min(15);
                                    connect_backoff.insert(key, (attempts, Instant::now() + Duration::from_secs(wait_secs)));
                                    let err = error_with_high_speed_transfer_hint(
                                        &err,
                                        lock_unpoisoned(&cfg).high_speed_transfer,
                                        ep.local_ip,
                                        ep.ip,
                                    );
                                    tracing::warn!("connect {} ({}:{}) failed (retry in {wait_secs}s): {err}", ep.name, key.0, key.1);
                                    if sessions.is_empty() {
                                        emit(DaemonEvent::SessionState(format!(
                                            "等待设备重连（{wait_secs}s 后重试：{err}）"
                                        )));
                                    }
                                }
                            }
                        }
                        Some(incoming) = async {
                            match lan_listener.as_mut() {
                                Some(l) => l.accept().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let lan_pc_enabled = lock_unpoisoned(&cfg).lan_pc_transfer_enabled;
                            if !service_running || !lan_pc_enabled {
                                continue;
                            }
                            let Some((_, acc)) = &active_account else {
                                continue;
                            };
                            let peer_ip = match incoming.peer.ip() {
                                std::net::IpAddr::V4(v4) => v4,
                                std::net::IpAddr::V6(_) => continue,
                            };
                            if sessions.values().any(|p| p.endpoint.ip == peer_ip) {
                                tracing::debug!(
                                    "ignoring duplicate inbound LAN PC connection from already-connected peer {peer_ip}"
                                );
                                continue;
                            }
                            let discovered = devices_by_instance
                                .values()
                                .find(|d| d.ip == peer_ip)
                                .cloned();
                            let peer_name = discovered
                                .as_ref()
                                .map(|d| d.name.clone())
                                .unwrap_or_else(|| format!("PC ({peer_ip})"));
                            let peer_type = discovered
                                .as_ref()
                                .map(|d| d.device_type)
                                .unwrap_or(Account::PC_DEVICE_TYPE);
                            let peer_instance = discovered
                                .as_ref()
                                .map(|d| d.instance.clone())
                                .unwrap_or_else(|| format!("lan-in:{peer_ip}"));
                            let canonical_port = discovered
                                .as_ref()
                                .map(|d| d.port)
                                .unwrap_or(incoming.peer.port());
                            let key: PeerKey = (peer_ip, canonical_port);
                            if connecting.contains(&key) {
                                continue;
                            }
                            connecting.insert(key);
                            let dev_name = lock_unpoisoned(&cfg).device_name.clone();
                            let acc_c = acc.clone();
                            let tx_c = connect_done_tx.clone();
                            let emit_in = emit.clone();
                            let epoch = account_epoch;
                            let ep = DeviceEndpoint {
                                local_ip: incoming.local_ip,
                                ip: peer_ip,
                                port: canonical_port,
                                name: peer_name.clone(),
                                device_type: peer_type,
                                instance: peer_instance,
                            };
                            let attempt_id =
                                next_connect_attempt.fetch_add(1, Ordering::Relaxed);
                            let ep_for_track = ep.clone();
                            let handle = tokio::spawn(async move {
                                let opts = ConnectOptions {
                                    device_name: dev_name,
                                    prefer_p2p_upgrade: false,
                                    ..ConnectOptions::default()
                                };
                                let res = match Session::accept_lan(
                                    &acc_c,
                                    incoming.local_ip,
                                    incoming.peer,
                                    peer_name,
                                    peer_type,
                                    incoming.link,
                                    opts,
                                ) {
                                    Ok((sess, waiting)) => {
                                        match tokio::time::timeout(Duration::from_secs(15), waiting).await {
                                            Ok(Ok(Ok(()))) => Ok(sess),
                                            Ok(Ok(Err(e))) => {
                                                let _ = sess.close().await;
                                                let msg = format!("{e:#}");
                                                if msg.contains("missing verified phone certificate cache") {
                                                    emit_in(DaemonEvent::Log(
                                                        "首次收到该设备连接，正在自动刷新局域网设备认证，请稍候 3 秒重试。".into(),
                                                    ));
                                                }
                                                Err(msg)
                                            }
                                            Ok(Err(_)) => {
                                                let _ = sess.close().await;
                                                Err("inbound LAN PC session closed before auth".into())
                                            }
                                            Err(_) => {
                                                let _ = sess.close().await;
                                                Err("inbound LAN PC session auth timed out".into())
                                            }
                                        }
                                    }
                                    Err(e) => Err(format!("{e:#}")),
                                };
                                let _ = tx_c.send((epoch, attempt_id, key, ep, res)).await;
                            });
                            active_connect_aborts.insert(
                                key,
                                (attempt_id, ep_for_track, handle.abort_handle()),
                            );
                        }
                        _ = login_notify.notified() => {
                            while let Some((qr_epoch, _done_qr_gen, rec, acc)) = pop_pending_login(&login_gate) {
                                // `complete_login_guarded` already verified `qr_gen` under
                                // `login_gate` before writing to disk. Only `Logout` (which
                                // increments `account_epoch` and clears `gate.pending`)
                                // invalidates an already-committed login; accepting it even
                                // if a newer `StartQrLogin`/`CancelQrLogin` followed keeps
                                // disk and memory 100% consistent without ever calling
                                // `store.remove(id)` (H-02, R-01).
                                if qr_epoch != account_epoch {
                                    tracing::info!(
                                        "ignoring QR login completion invalidated by Logout"
                                    );
                                    continue;
                                }
                                account_epoch = account_epoch.wrapping_add(1);
                                account_epoch_shared.store(account_epoch, Ordering::Release);
                                lock_unpoisoned(&login_gate).epoch = account_epoch;
                                for (_, (_, _, h)) in std::mem::take(&mut active_connect_aborts) {
                                    h.abort();
                                }
                                let mut aborted_sends = 0usize;
                                for h in active_send_aborts.drain(..) {
                                    h.abort();
                                    aborted_sends += 1;
                                }
                                if aborted_sends > 0 {
                                    emit_send_terminal(
                                        &emit,
                                        &cfg,
                                        "发送",
                                        "已中止",
                                        "账号已切换，发送已中止",
                                        false,
                                    );
                                }
                                let old_keys: Vec<PeerKey> = sessions.keys().copied().collect();
                                mirror_slot.stop_and_wait(Duration::from_millis(1000)).await;
                                for k in old_keys {
                                    if let Some(peer) = sessions.remove(&k) {
                                        let s = peer.abort_workers();
                                        tokio::spawn(async move { let _ = s.close().await; });
                                    }
                                }
                                lock_unpoisoned(&cb_state.peers).clear();
                                *lock_unpoisoned(&cb_state.last_text) = String::new();
                                cb_state.last_img_hash.store(0, Ordering::Release);
                                cb_state.reset_baseline();
                                connecting.clear();
                                emit(DaemonEvent::AccountUpdated(Some(rec.clone())));
                                emit(DaemonEvent::QrStatus("登录成功，设备证书已签发。".into()));
                                emit(DaemonEvent::Log(format!(
                                    "账号已登录：{} ({})",
                                    rec.display_name(),
                                    acc.short_id()
                                )));
                                let uid_for_ble = rec.user_id.clone();
                                let dev_name_ble = lock_unpoisoned(&cfg).device_name.clone();
                                let dev_type_ble = acc.device_type;
                                let acc_cloud = acc.clone();
                                let dev_name_cloud = dev_name_ble.clone();
                                tokio::spawn(async move {
                                    match tokio::time::timeout(
                                        Duration::from_secs(10),
                                        acc_cloud.sync_cloud_device_name(&dev_name_cloud),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_)) => tracing::info!(
                                            "cloud updateDevice synced device_name={dev_name_cloud}"
                                        ),
                                        Ok(Err(err)) => tracing::debug!(
                                            "cloud updateDevice failed after login: {err:#}"
                                        ),
                                        Err(_) => tracing::debug!(
                                            "cloud updateDevice timed out after login"
                                        ),
                                    }
                                });
                                active_account = Some((rec, acc.clone()));
                                ble_devices.clear();
                                for h in ble_inbound_aborts.drain(..) {
                                    h.abort();
                                }
                                if service_running {
                                    let (w, rx) = start_ble_watcher_for(&uid_for_ble);
                                    ble_watcher = w;
                                    ble_rx = rx;
                                    let (p, irx) = start_ble_peripheral_for(
                                        &uid_for_ble,
                                        &dev_name_ble,
                                        dev_type_ble,
                                    );
                                    ble_peripheral = p;
                                    ble_inbound_rx = irx;
                                    ble_last_cycle = Instant::now();
                                    ble_last_start_attempt = Instant::now();
                                } else {
                                    ble_watcher = None;
                                    ble_rx = None;
                                    ble_peripheral = None;
                                    ble_inbound_rx = None;
                                }
                                connect_backoff.clear();
                                if service_running && lock_unpoisoned(&cfg).lan_pc_transfer_enabled && lan_listener.is_none() {
                                    match mi_core::transport::lan::LanListener::bind(Ipv4Addr::UNSPECIFIED, 0).await {
                                        Ok(listener) => {
                                            let port = listener.local_port();
                                            let dev_name = lock_unpoisoned(&cfg).device_name.clone();
                                            mdns_watcher.set_advertisement(Some(
                                                build_mdns_advertisement_on_port(&acc, &dev_name, port),
                                            ));
                                            lan_listener = Some(listener);
                                            emit(DaemonEvent::LanPcStatus {
                                                listening_port: Some(port),
                                                advertising: true,
                                            });
                                            emit(DaemonEvent::Log(format!(
                                                "局域网 PC 互传监听已启动（UDP 端口 {port}），已广播本机服务。"
                                            )));
                                        }
                                        Err(err) => {
                                            tracing::warn!("启动局域网 PC 互传监听失败: {err:#}");
                                        }
                                    }
                                }
                                mdns_watcher.refresh();
                                if service_running {
                                    let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                        .values()
                                        .map(|e| ((e.ip, e.port), e.clone()))
                                        .collect();
                                    for ep in unique.into_values() {
                                        schedule_connect(account_epoch, ep, &acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                    }
                                }
                            }
                        }
                        Some(conn) = recv_ble_inbound(ble_inbound_rx.as_mut()) => {
                            if let Some((_, acc)) = &active_account {
                                ble_inbound_aborts.retain(|h| !h.is_finished());
                                ble_inbound_seq = ble_inbound_seq.wrapping_add(1);
                                if ble_inbound_seq < 50000 {
                                    ble_inbound_seq = 50000;
                                }
                                let synthetic_key: PeerKey = (Ipv4Addr::UNSPECIFIED, ble_inbound_seq);
                                let dev_name_in = lock_unpoisoned(&cfg).device_name.clone();
                                let mut conn = conn;
                                if let Some((known, _)) = ble_devices.get(&conn.address) {
                                    conn.name = resolve_display_name_from_known(&known.name, &known_lan_names);
                                }
                                let h = tokio::spawn(handle_inbound_ble_connection(
                                    conn,
                                    synthetic_key,
                                    acc.clone(),
                                    dev_name_in,
                                    cfg.clone(),
                                    auto_accept_flag.clone(),
                                    account_epoch_shared.clone(),
                                    cb_state.clone(),
                                    clip_policy_tx.subscribe(),
                                    confirm_offer.clone(),
                                    emit.clone(),
                                )).abort_handle();
                                ble_inbound_aborts.push(h);
                            }
                        }
                        Some(ble_ev) = recv_ble_event(ble_rx.as_mut()) => {
                            match ble_ev {
                                mi_core::ble::BleEvent::Upsert(dev) => {
                                    if !is_connectable_same_account_ble(&dev) {
                                        continue;
                                    }
                                    let is_new = !ble_devices.contains_key(&dev.address);
                                    if is_new {
                                        tracing::info!(
                                            target: "ble",
                                            "[ble] nearby same-account device discovered: {} ({}) uuid=0x{:04X} rssi={:?}",
                                            dev.name,
                                            dev.address,
                                            dev.service_uuid,
                                            dev.rssi
                                        );
                                        emit(DaemonEvent::Log(format!(
                                            "通过蓝牙发现同账号附近设备：{} ({})",
                                            dev.name, dev.address
                                        )));
                                    }
                                    ble_devices.insert(dev.address.clone(), (dev, Instant::now()));
                                    broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                                }
                                mi_core::ble::BleEvent::Removed { address } => {
                                    if ble_devices.remove(&address).is_some() {
                                        broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                                    }
                                }
                            }
                        }
                        _ = ble_scan_tick.tick(), if service_running => {
                            let now = Instant::now();
                            let fg_active = fg_scan_until.is_some_and(|until| now < until);
                            if let Some((rec, acc)) = &active_account {
                                let watcher_unhealthy = ble_watcher
                                    .as_ref()
                                    .is_none_or(|w| !w.is_healthy());
                                let peripheral_unhealthy = ble_peripheral
                                    .as_ref()
                                    .is_none_or(|p| !p.is_healthy());
                                if watcher_unhealthy || peripheral_unhealthy {
                                    let retry_gap = if fg_active {
                                        BLE_RESTART_RETRY_FG
                                    } else {
                                        BLE_RESTART_RETRY_BG
                                    };
                                    if now.saturating_duration_since(ble_last_start_attempt) >= retry_gap {
                                        ble_last_start_attempt = now;
                                        if watcher_unhealthy {
                                            let (w, rx) = start_ble_watcher_for(&rec.user_id);
                                            ble_watcher = w;
                                            ble_rx = rx;
                                            ble_last_cycle = now;
                                        }
                                        if peripheral_unhealthy {
                                            let _ = ble_peripheral.take();
                                            drop(ble_inbound_rx.take());
                                            let dev_name_ble = lock_unpoisoned(&cfg).device_name.clone();
                                            let (p, irx) = start_ble_peripheral_for(
                                                &rec.user_id,
                                                &dev_name_ble,
                                                acc.device_type,
                                            );
                                            ble_peripheral = p;
                                            ble_inbound_rx = irx;
                                        }
                                    }
                                } else if let Some(ref w) = ble_watcher {
                                    let stats = w.stats();
                                    let (do_cycle, toggle_ext) = should_cycle_ble_watcher(
                                        fg_active,
                                        stats,
                                        now.saturating_duration_since(ble_last_cycle),
                                    );
                                    if do_cycle
                                        && spawn_ble_restart(&ble_watcher, &ble_restarting, toggle_ext)
                                    {
                                        ble_last_cycle = now;
                                    }
                                }
                            }
                        }
                        Some(mdns_ev) = mdns_rx.recv() => {
                            match mdns_ev {
                                MdnsEvent::Upsert(ep) => {
                                    // A stopped browser can still have events queued for its old NIC.
                                    if !mdns_watcher.local_ips().contains(&ep.local_ip) { continue; }
                                    if ep.ip.octets()[..3] == [192, 168, 49] {
                                        tracing::debug!(
                                            "ignoring temporary P2P subnet mDNS endpoint: {} ({}:{})",
                                            ep.name, ep.ip, ep.port
                                        );
                                        continue;
                                    }
                                    if mi_core::config::is_pc_device_type(ep.device_type)
                                        && !lock_unpoisoned(&cfg).lan_pc_transfer_enabled
                                    {
                                        tracing::debug!(
                                            "ignoring LAN PC mDNS endpoint while lan_pc_transfer_enabled=false: {} ({}:{})",
                                            ep.name, ep.ip, ep.port
                                        );
                                        continue;
                                    }
                                    let is_new = !devices_by_instance.contains_key(&ep.instance);
                                    let key = (ep.ip, ep.port);
                                    if is_new && devices_by_instance.len() >= MAX_DEVICES {
                                        let oldest = device_last_seen
                                            .iter()
                                            .filter(|(inst, _)| {
                                                devices_by_instance
                                                    .get(*inst)
                                                    .is_none_or(|d| !sessions.contains_key(&(d.ip, d.port)))
                                            })
                                            .min_by_key(|(_, seen)| *seen)
                                            .map(|(inst, _)| inst.clone());
                                        if let Some(evict) = oldest {
                                            devices_by_instance.remove(&evict);
                                            device_last_seen.remove(&evict);
                                        } else {
                                            continue;
                                        }
                                    }
                                    if is_new {
                                        tracing::info!(
                                            "mDNS instant device discovered: {} ({}:{}) via {}",
                                            ep.name, ep.ip, ep.port, ep.local_ip
                                        );
                                        emit(DaemonEvent::Log(format!(
                                            "发现设备：{} ({})",
                                            ep.name, ep.ip
                                        )));
                                        connect_backoff.remove(&key);
                                    }
                                    if !ep.name.is_empty() && !known_lan_names.contains(&ep.name) {
                                        if known_lan_names.len() >= 64 {
                                            known_lan_names.remove(0);
                                        }
                                        known_lan_names.push(ep.name.clone());
                                    }
                                    device_last_seen.insert(ep.instance.clone(), Instant::now());
                                    devices_by_instance.insert(ep.instance.clone(), ep.clone());
                                    if mi_core::config::is_pc_device_type(ep.device_type) {
                                        let placeholder_inst = format!("lan-in:{}", ep.ip);
                                        if placeholder_inst != ep.instance {
                                            devices_by_instance.remove(&placeholder_inst);
                                            device_last_seen.remove(&placeholder_inst);
                                        }
                                        if let Some(old_key) =
                                            find_live_session_key_for_endpoint(&sessions, &ep)
                                        {
                                            let new_key = (ep.ip, ep.port);
                                            let key_changed = old_key != new_key;
                                            let identity_changed = sessions
                                                .get(&old_key)
                                                .is_some_and(|peer| {
                                                    let cur = lock_unpoisoned(&peer.peer_identity);
                                                    cur.0 != ep.instance || cur.1 != ep.name
                                                });
                                            if key_changed {
                                                if let Some(mut peer) = sessions.remove(&old_key) {
                                                    if identity_changed {
                                                        let mut id =
                                                            lock_unpoisoned(&peer.peer_identity);
                                                        *id = (ep.instance.clone(), ep.name.clone());
                                                    }
                                                    peer.endpoint = ep.clone();
                                                    promote_cb_peer_key(
                                                        &cb_state.peers,
                                                        &peer.live_key,
                                                        old_key,
                                                        new_key,
                                                    );
                                                    sessions.insert(new_key, peer);
                                                }
                                            } else if let Some(peer) = sessions.get_mut(&old_key) {
                                                if identity_changed {
                                                    let mut id =
                                                        lock_unpoisoned(&peer.peer_identity);
                                                    *id = (ep.instance.clone(), ep.name.clone());
                                                }
                                                peer.endpoint = ep.clone();
                                            }
                                            // Only wake clipboard tasks / rebroadcast when the
                                            // session key or peer identity actually changed (R-01).
                                            if identity_changed {
                                                clip_policy_tx.send_modify(|_| {});
                                            }
                                            if key_changed || identity_changed {
                                                broadcast_connected(&sessions, &emit);
                                            }
                                        }
                                    }
                                    broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                                    if service_running
                                        && let Some((_, acc)) = &active_account
                                    {
                                        schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                    }
                                }
                                MdnsEvent::Removed { instance } => {
                                    if let Some(removed) = devices_by_instance.remove(&instance) {
                                        let key = (removed.ip, removed.port);
                                        let is_connected = find_live_session_key_for_endpoint(
                                            &sessions, &removed,
                                        )
                                        .is_some();
                                        if is_connected {
                                            tracing::debug!(
                                                "ignoring transient mDNS goodbye for active peer {} ({})",
                                                removed.name, removed.ip
                                            );
                                            devices_by_instance.insert(instance, removed);
                                        } else {
                                            tracing::info!(
                                                "mDNS device removed: {} ({})",
                                                removed.name, removed.ip
                                            );
                                            emit(DaemonEvent::Log(format!(
                                                "设备已离开局域网：{}",
                                                removed.name
                                            )));
                                            device_last_seen.remove(&instance);
                                            connect_backoff.remove(&key);
                                            broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                                        }
                                    }
                                }
                                MdnsEvent::NetworkChanged(new_ips) => {
                                    if new_ips.as_slice()!=mdns_watcher.local_ips(){continue;}
                                    let p2p_busy = mi_core::transport::p2p_win::is_p2p_busy();
                                    let has_direct = sessions.values().any(|p| {
                                        p.session.link_kind() == Some(mi_core::session::LinkKind::Direct)
                                    });
                                    reconcile_after_direct = p2p_busy || has_direct;
                                    // Old attempts can occupy all connection slots until timeout.
                                    // Their late replies are rejected by the attempt-id guard.
                                    if !new_ips.is_empty() && !p2p_busy {
                                        active_connect_aborts.retain(|key,(_,ep,task)| {
                                            if !obsolete_lan_attempt(ep.local_ip,&new_ips) { return true; }
                                            task.abort();
                                            connecting.remove(key);
                                            connect_backoff.remove(key);
                                            false
                                        });
                                    }
                                    if new_ips.is_empty() && !sessions.is_empty() {
                                        // Guard against transient empty interface snapshots (e.g. phone
                                        // personal-hotspot hiccups) killing live transfers mid-flight.
                                        tracing::info!(
                                            "ignoring transient empty NetworkChanged while {} session(s) active",
                                            sessions.len()
                                        );
                                        emit(DaemonEvent::Log(
                                            "检测到网络接口瞬间波动（空列表），已保留当前会话与传输任务。".into(),
                                        ));
                                    } else if p2p_busy || has_direct {
                                        emit(DaemonEvent::Log(format!(
                                            "检测到网络变更：{new_ips:?}（P2P 直连传输中，保留当前会话与设备列表）"
                                        )));
                                    } else {
                                        emit(DaemonEvent::Log(format!(
                                            "检测到网络变更：{new_ips:?}，已立即重置发现通道"
                                        )));
                                        // Keep devices whose live session survives on one of
                                        // the new local IPs (e.g. recovery after a transient
                                        // empty interface snapshot): clearing them would leave
                                        // the UI "connected" with an empty sendable list until
                                        // the next mDNS rediscovery. Everything else is reset.
                                        devices_by_instance.retain(|_, ep| {
                                            let Some(peer) = find_live_session_key_for_endpoint(&sessions, ep)
                                                .and_then(|key| sessions.get(&key)) else {
                                                // A fresh browse reply may beat the network-change relay.
                                                return new_ips.contains(&ep.local_ip);
                                            };
                                            let local = session_route_ip(peer.session.local_ip(), peer.endpoint.local_ip);
                                            if !new_ips.contains(&local) {return false;}
                                            ep.local_ip = local;
                                            true
                                        });
                                        device_last_seen.retain(|instance, _| {
                                            devices_by_instance.contains_key(instance)
                                        });
                                        let retained_peers: BTreeSet<PeerKey> =
                                            devices_by_instance
                                                .values()
                                                .map(|ep| (ep.ip, ep.port))
                                                .collect();
                                        connect_backoff.retain(|key, _| retained_peers.contains(key) && sessions.contains_key(key));
                                        broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                                    }
                                    if !new_ips.is_empty() {
                                        let stale: Vec<PeerKey> = sessions
                                            .iter()
                                            .filter(|(_, p)| {
                                                !new_ips.contains(&session_route_ip(p.session.local_ip(), p.endpoint.local_ip))
                                                    && !p2p_busy
                                                    && p.session.link_kind() != Some(mi_core::session::LinkKind::Direct)
                                            })
                                            .map(|(&k, _)| k)
                                            .collect();
                                        for key in stale {
                                            if let Some(peer) = sessions.remove(&key) {
                                                let s = peer.abort_workers();
                                                mirror_slot.cancel_if_peer(key);
                                                lock_unpoisoned(&cb_state.peers).remove(&key);
                                                tokio::spawn(async move { let _ = s.close().await; });
                                            }
                                        }
                                    }
                                    if sessions.is_empty() {
                                        emit(DaemonEvent::ConnectedPeersUpdated(Vec::new()));
                                        emit(DaemonEvent::SessionState(
                                            "网络已切换，正在重新搜索设备…".into(),
                                        ));
                                    } else {
                                        broadcast_connected(&sessions, &emit);
                                    }
                                    // Rebind the per-interface LAN PC listener when physical
                                    // LAN IPs change so outbound KCP replies always stay bound
                                    // to active physical NICs via `IP_UNICAST_IF` (M-04).
                                    if !new_ips.is_empty()
                                        && !p2p_busy
                                        && !has_direct
                                        && service_running
                                        && lock_unpoisoned(&cfg).lan_pc_transfer_enabled
                                        && let Some((_, acc)) = &active_account
                                        && lan_listener
                                            .as_ref()
                                            .is_none_or(|l| !l.matches_ips(&new_ips))
                                    {
                                        lan_listener = None;
                                        match mi_core::transport::lan::LanListener::bind(
                                            Ipv4Addr::UNSPECIFIED,
                                            0,
                                        )
                                        .await
                                        {
                                            Ok(listener) => {
                                                let port = listener.local_port();
                                                let dev_name =
                                                    lock_unpoisoned(&cfg).device_name.clone();
                                                mdns_watcher.set_advertisement(Some(
                                                    build_mdns_advertisement_on_port(
                                                        acc, &dev_name, port,
                                                    ),
                                                ));
                                                lan_listener = Some(listener);
                                                emit(DaemonEvent::LanPcStatus {
                                                    listening_port: Some(port),
                                                    advertising: true,
                                                });
                                                emit(DaemonEvent::Log(format!(
                                                    "网络接口变更，局域网 PC 互传监听已重新绑定物理网卡（UDP 端口 {port}）。"
                                                )));
                                            }
                                            Err(err) => {
                                                mdns_watcher.set_advertisement(None);
                                                emit(DaemonEvent::LanPcStatus {
                                                    listening_port: None,
                                                    advertising: false,
                                                });
                                                tracing::warn!(
                                                    "网络变更后重新绑定局域网 PC 互传监听失败: {err:#}"
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ = tokio::time::sleep_until(interface_check) => {
                            let changed=mdns_watcher.sync_interfaces(false);
                            let pending=mdns_watcher.pending_interface_change();
                            interface_check=tokio::time::Instant::now()+Duration::from_millis(if pending {325} else {750});
                            if !changed && !pending && reconcile_after_direct
                                && !mi_core::transport::p2p_win::is_p2p_busy()
                                && !sessions.values().any(|p|p.session.link_kind()==Some(mi_core::session::LinkKind::Direct)) {
                                reconcile_after_direct=false;
                                mdns_watcher.replay_interfaces();
                            }
                        }
                        _ = net_check_tick.tick() => {
                            if cb_watcher.is_finished() {
                                tracing::error!("central clipboard watcher exited unexpectedly; restarting");
                                emit(DaemonEvent::Log("剪贴板监听任务已停止，正在重新拉起。".into()));
                                let cb_state_w = cb_state.clone();
                                let cfg_w = cfg.clone();
                                let epoch_w = account_epoch_shared.clone();
                                let emit_w = emit.clone();
                                cb_watcher = spawn_supervised(
                                    "central-clipboard-watcher",
                                    true,
                                    emit.clone(),
                                    move || {
                                        central_clipboard_watcher_loop(
                                            cb_state_w.clone(),
                                            cfg_w.clone(),
                                            epoch_w.clone(),
                                            emit_w.clone(),
                                        )
                                    },
                                );
                            }
                            active_send_aborts.retain(|h| !h.is_finished());
                            let now = Instant::now();
                            let stale_instances: Vec<String> = device_last_seen
                                .iter()
                                .filter(|(inst, seen)| {
                                    now.saturating_duration_since(**seen) >= DEVICE_TTL
                                        && devices_by_instance.get(*inst).is_none_or(|ep| {
                                            find_live_session_key_for_endpoint(&sessions, ep)
                                                .is_none()
                                        })
                                })
                                .map(|(inst, _)| inst.clone())
                                .collect();
                            if !stale_instances.is_empty() {
                                for inst in stale_instances {
                                    if let Some(ep) = devices_by_instance.remove(&inst) {
                                        connect_backoff.remove(&(ep.ip, ep.port));
                                    }
                                    device_last_seen.remove(&inst);
                                }
                                broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                            }
                            let stale_ble: Vec<String> = ble_devices
                                .iter()
                                .filter(|(_, (_, seen))| {
                                    now.saturating_duration_since(*seen) >= BLE_DEVICE_TTL
                                })
                                .map(|(addr, _)| addr.clone())
                                .collect();
                            if !stale_ble.is_empty() {
                                for addr in stale_ble {
                                    ble_devices.remove(&addr);
                                }
                                broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                            }
                            if !mdns_watcher.pending_interface_change() && service_running && devices_by_instance.is_empty() {
                                static EMPTY_COUNTER: AtomicU32 = AtomicU32::new(0);
                                let n = EMPTY_COUNTER.fetch_add(1, Ordering::Relaxed);
                                if n % 4 == 3 {
                                    mdns_watcher.refresh();
                                }
                            }
                        }
                        _ = reconnect_tick.tick(), if service_running => {
                            if let Some((_, acc)) = &active_account {
                                let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                    .values()
                                    .map(|e| ((e.ip, e.port), e.clone()))
                                    .collect();
                                for ep in unique.into_values() {
                                    schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                }
                            }
                        }
                        Some(cmd) = cmd_rx.recv() => {
                            match cmd {
                                DaemonCommand::StartQrLogin => {
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    let (qr_epoch, my_qr_gen) = {
                                        let mut gate = lock_unpoisoned(&login_gate);
                                        qr_generation = qr_generation.wrapping_add(1);
                                        gate.qr_gen = qr_generation;
                                        qr_generation_shared.store(qr_generation, Ordering::Release);
                                        (gate.epoch, gate.qr_gen)
                                    };
                                    let gen_check_q = qr_generation_shared.clone();
                                    let gate_q = login_gate.clone();
                                    let notify_q = login_notify.clone();
                                    let emit_q = emit.clone();
                                    let store_q = store.clone();
                                    qr_abort = Some(tokio::spawn(async move {
                                        emit_q(DaemonEvent::QrStatus("正在向小米账号服务申请二维码…".into()));
                                        let mut staging = match store_q.new_staging_guard() {
                                            Ok(d) => d,
                                            Err(e) => {
                                                emit_q(DaemonEvent::QrStatus(format!("创建临时目录失败：{e:#}")));
                                                return;
                                            }
                                        };
                                        let qr = match QrLogin::begin_with_options(staging.path(), "miconnect", ServiceRegion::Cn, "zh_CN").await {
                                            Ok(q) => q,
                                            Err(e) => {
                                                emit_q(DaemonEvent::QrStatus(format!("获取二维码失败：{e:#}")));
                                                return;
                                            }
                                        };
                                        emit_q(DaemonEvent::QrReady { png_bytes: qr.qr_bytes.clone() });
                                        emit_q(DaemonEvent::QrStatus("请使用小米手机/平板扫码并在设备上确认".into()));
                                        match qr.wait().await {
                                            Ok(creds) => {
                                                emit_q(DaemonEvent::QrStatus("已扫码，正在签发本机设备证书…".into()));
                                                match store_q
                                                    .complete_login_guarded(
                                                        staging.path(),
                                                        &creds,
                                                        DeviceProfile::Pc,
                                                        &gate_q,
                                                        |g| g.epoch == qr_epoch && g.qr_gen == my_qr_gen,
                                                        |g, rec, acc| {
                                                            g.pending.push_back((
                                                                qr_epoch,
                                                                my_qr_gen,
                                                                rec.clone(),
                                                                acc.clone(),
                                                            ));
                                                            notify_q.notify_one();
                                                        },
                                                    )
                                                    .await
                                                {
                                                    Ok(Some((rec, _acc))) => {
                                                        staging.disarm();
                                                        let profile_emit = emit_q.clone();
                                                        let profile_store = store_q.clone();
                                                        let profile_gen = gen_check_q.clone();
                                                        tokio::spawn(async move {
                                                            if let Ok(profile) = fetch_user_profile(&rec.user_id, &paths::icons_cache_dir()).await
                                                                && profile_gen.load(Ordering::Acquire) == my_qr_gen
                                                            {
                                                                mi_core::warn_on_err!(
                                                                    profile_store.update_profile(&rec.id, profile.nickname.clone(), profile.avatar_path.clone()),
                                                                    "保存扫码账号资料失败"
                                                                );
                                                                if profile_gen.load(Ordering::Acquire) != my_qr_gen {
                                                                    return;
                                                                }
                                                                let mut updated = rec;
                                                                if !profile.nickname.is_empty() {
                                                                    updated.label = profile.nickname;
                                                                }
                                                                if profile.avatar_path.is_some() {
                                                                    updated.avatar_path = profile.avatar_path;
                                                                }
                                                                profile_emit(DaemonEvent::AccountUpdated(Some(updated)));
                                                            }
                                                        });
                                                    }
                                                    Ok(None) => {
                                                        tracing::info!(
                                                            "aborted stale QR login commit before writing credentials"
                                                        );
                                                    }
                                                    Err(e) => emit_q(DaemonEvent::QrStatus(format!("签发设备证书失败：{e:#}"))),
                                                }
                                            }
                                            Err(e) => emit_q(DaemonEvent::QrStatus(format!("扫码登录未完成：{e:#}"))),
                                        }
                                    }));
                                }
                                DaemonCommand::CancelQrLogin => {
                                    {
                                        let mut gate = lock_unpoisoned(&login_gate);
                                        qr_generation = qr_generation.wrapping_add(1);
                                        gate.qr_gen = qr_generation;
                                        qr_generation_shared.store(qr_generation, Ordering::Release);
                                    }
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    emit(DaemonEvent::QrStatus("已取消扫码登录。".into()));
                                }
                                DaemonCommand::Logout => {
                                    mirror_slot.stop_and_wait(Duration::from_millis(1200)).await;
                                    {
                                        let mut gate = lock_unpoisoned(&login_gate);
                                        account_epoch = account_epoch.wrapping_add(1);
                                        qr_generation = qr_generation.wrapping_add(1);
                                        gate.epoch = account_epoch;
                                        gate.qr_gen = qr_generation;
                                        gate.pending.clear();
                                        account_epoch_shared.store(account_epoch, Ordering::Release);
                                        qr_generation_shared.store(qr_generation, Ordering::Release);
                                    }
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    for (_, (_, _, h)) in std::mem::take(&mut active_connect_aborts) {
                                        h.abort();
                                    }
                                    let mut aborted_sends = 0usize;
                                    for h in active_send_aborts.drain(..) {
                                        h.abort();
                                        aborted_sends += 1;
                                    }
                                    if aborted_sends > 0 {
                                        emit_send_terminal(
                                            &emit,
                                            &cfg,
                                            "发送",
                                            "已中止",
                                            "已退出账号，发送已中止",
                                            false,
                                        );
                                    }
                                    let keys: Vec<PeerKey> = sessions.keys().copied().collect();
                                    for key in keys {
                                        if let Some(peer) = sessions.remove(&key) {
                                            let s = peer.abort_workers();
                                            let _ = s.close_for_logout().await;
                                        }
                                    }
                                    lock_unpoisoned(&cb_state.peers).clear();
                                    *lock_unpoisoned(&cb_state.last_text) = String::new();
                                    cb_state.last_img_hash.store(0, Ordering::Release);
                                    cb_state.reset_baseline();
                                    connecting.clear();
                                    connect_backoff.clear();
                                    ble_devices.clear();
                                    ble_watcher = None;
                                    ble_rx = None;
                                    ble_peripheral = None;
                                    ble_inbound_rx = None;
                                    for h in ble_inbound_aborts.drain(..) {
                                        h.abort();
                                    }
                                    lan_listener = None;
                                    mdns_watcher.set_advertisement(None);
                                    emit(DaemonEvent::LanPcStatus {
                                        listening_port: None,
                                        advertising: false,
                                    });
                                    // Remove the account that would auto-online
                                    // on next startup: normally the in-memory
                                    // active account, but if loading it failed
                                    // earlier (`active_account == None`) the
                                    // on-disk active record must still go, or
                                    // logout would silently resurrect it.
                                    // `AccountStore::remove` sets `active_id`
                                    // to `None` (never falls back to another
                                    // stored account) and leaves the shared
                                    // `install-id` untouched.
                                    let mut index_ok = true;
                                    let mut remove_ok = true;
                                    let mut dir_removed = true;
                                    let mut logout_ids: Vec<String> = Vec::new();
                                    if let Some((rec, acc)) = active_account.take() {
                                        // Best-effort cloud unbind (`dm/lyra/deleteDevice`) before
                                        // removing local credentials so phones drop stale PC icons.
                                        match tokio::time::timeout(
                                            Duration::from_secs(5),
                                            acc.delete_cloud_device(),
                                        )
                                        .await
                                        {
                                            Ok(Ok(resp)) => {
                                                tracing::info!(
                                                    "cloud deleteDevice succeeded for {}: {resp}",
                                                    rec.id
                                                );
                                            }
                                            Ok(Err(err)) => {
                                                tracing::warn!(
                                                    "cloud deleteDevice failed for {} (continuing local logout): {err:#}",
                                                    rec.id
                                                );
                                            }
                                            Err(_) => {
                                                tracing::warn!(
                                                    "cloud deleteDevice timed out for {} (continuing local logout)",
                                                    rec.id
                                                );
                                            }
                                        }
                                        logout_ids.push(rec.id);
                                    }
                                    match store.active_id() {
                                        Ok(Some(disk_id)) => {
                                            if !logout_ids.contains(&disk_id) {
                                                logout_ids.push(disk_id);
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            index_ok = false;
                                            tracing::warn!(
                                                "退出登录时读取本机账号索引失败: {err:#}"
                                            );
                                        }
                                    }
                                    for id in logout_ids {
                                        if let Err(err) = store.remove(&id) {
                                            remove_ok = false;
                                            tracing::warn!("删除本机账号凭证失败: {err:#}");
                                        }
                                        let removed_here = store
                                            .account_dir(&id)
                                            .map(|dir| !dir.exists())
                                            .unwrap_or(false);
                                        if !removed_here {
                                            dir_removed = false;
                                        }
                                    }
                                    // Confirm no residual account will
                                    // auto-online: after logout the index must
                                    // have no active record. Any other stored
                                    // account stays inactive until an explicit
                                    // sign-in; it is not deleted here.
                                    let residual_active = match store.active_id() {
                                        Ok(None) => None,
                                        Ok(Some(residual)) => {
                                            tracing::warn!(
                                                "退出登录后仍存在激活账号记录（{residual}），下次启动可能自动上线"
                                            );
                                            Some(residual)
                                        }
                                        Err(err) => {
                                            index_ok = false;
                                            tracing::warn!(
                                                "退出登录后校验本机账号索引失败: {err:#}"
                                            );
                                            None
                                        }
                                    };
                                    let logout_outcome = format_logout_outcome(
                                        index_ok,
                                        remove_ok,
                                        dir_removed,
                                        residual_active.as_deref(),
                                    );
                                    emit(DaemonEvent::AccountUpdated(None));
                                    emit(DaemonEvent::ConnectedPeersUpdated(Vec::new()));
                                    emit(DaemonEvent::SessionState(
                                        if logout_outcome.cleaned {
                                            "未登录".into()
                                        } else {
                                            "已断开（凭证清理未完成）".into()
                                        },
                                    ));
                                    emit(DaemonEvent::Log(logout_outcome.log_message));
                                }
                                DaemonCommand::RefreshDevices => {
                                    emit(DaemonEvent::Log("正在刷新局域网小米设备…".into()));
                                    mdns_watcher.sync_interfaces(false);
                                    mdns_watcher.refresh();
                                    connect_backoff.clear();
                                    if devices_by_instance.is_empty() {
                                        let found = discovery::discover_all(Duration::from_millis(1800)).await.unwrap_or_default();
                                        let lan_pc_enabled =
                                            lock_unpoisoned(&cfg).lan_pc_transfer_enabled;
                                        let now = Instant::now();
                                        for ep in found {
                                            if ep.ip.octets()[..3] == [192, 168, 49] {
                                                continue;
                                            }
                                            if mi_core::config::is_pc_device_type(ep.device_type)
                                                && !lan_pc_enabled
                                            {
                                                continue;
                                            }
                                            if !devices_by_instance.contains_key(&ep.instance)
                                                && devices_by_instance.len() >= MAX_DEVICES
                                            {
                                                break;
                                            }
                                            device_last_seen.insert(ep.instance.clone(), now);
                                            devices_by_instance.insert(ep.instance.clone(), ep);
                                        }
                                    }
                                    broadcast_devices(&devices_by_instance, &lan_unreachable, &ble_devices, &known_lan_names, &emit);
                                    if service_running
                                        && let Some((_, acc)) = &active_account
                                    {
                                        let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                            .values()
                                            .map(|e| ((e.ip, e.port), e.clone()))
                                            .collect();
                                        for ep in unique.into_values() {
                                            schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                        }
                                    }
                                    emit(DaemonEvent::Log(format!(
                                        "当前已发现 {} 台局域网设备，已连接 {} 台。",
                                        devices_by_instance.len(),
                                        sessions.len()
                                    )));
                                }
                                DaemonCommand::ConnectDevice(ep) => {
                                    let Some((_, acc)) = &active_account else {
                                        emit(DaemonEvent::SessionState("请先登录小米账号".into()));
                                        continue;
                                    };
                                    let now = Instant::now();
                                    let cooldown_active = last_manual_connect
                                        .is_some_and(|t| now.saturating_duration_since(t) < MANUAL_CONNECT_COOLDOWN);
                                    if cooldown_active || connecting.len() >= MAX_CONCURRENT_CONNECTS {
                                        emit(DaemonEvent::Log("当前连接请求较多，请稍后再试。".into()));
                                        continue;
                                    }
                                    last_manual_connect = Some(now);
                                    let key = (ep.ip, ep.port);
                                    connect_backoff.remove(&key);
                                    emit(DaemonEvent::Log(format!("正在连接 {} ({})…", ep.name, ep.ip)));
                                    schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, true);
                                }
                                DaemonCommand::SendFiles(ep, raw_paths) => {
                                    let Some((_, acc)) = active_account.clone() else {
                                        emit(DaemonEvent::Log("发送失败：请先登录小米账号。".into()));
                                        emit_send_terminal(
                                            &emit,
                                            &cfg,
                                            "发送",
                                            "发送失败",
                                            "请先登录小米账号",
                                            lock_unpoisoned(&cfg).show_transfer_popup,
                                        );
                                        continue;
                                    };
                                    active_send_aborts.retain(|h| !h.is_finished());
                                    if active_send_aborts.len() >= MAX_CONCURRENT_SENDS {
                                        emit(DaemonEvent::Log("发送任务已达上限，请等待当前任务完成。".into()));
                                        emit_send_terminal(
                                            &emit,
                                            &cfg,
                                            "发送",
                                            "任务过多",
                                            "当前并行发送任务已达上限",
                                            lock_unpoisoned(&cfg).show_transfer_popup,
                                        );
                                        continue;
                                    }
                                    let send_epoch = account_epoch;
                                    let epoch_check = account_epoch_shared.clone();
                                    let cached_live = find_live_session_key_for_endpoint(
                                        &sessions, &ep,
                                    )
                                    .and_then(|k| sessions.get(&k))
                                    .map(|p| p.session.clone());
                                    let ble_target = ep
                                        .instance
                                        .strip_prefix("ble:")
                                        .and_then(|addr| ble_devices.get(addr).map(|(d, _)| d.clone()));
                                    let ble_fallback = if ep.instance.starts_with("ble:") {
                                        None
                                    } else {
                                        ble_devices.values().find_map(|(d, _)| {
                                            (is_connectable_same_account_ble(d)
                                                && ble_name_matches_lan(&d.name, &ep.name))
                                            .then(|| d.clone())
                                        })
                                    };
                                    let lan_known_offline =
                                        connect_backoff.contains_key(&(ep.ip, ep.port));
                                    let device_name = lock_unpoisoned(&cfg).device_name.clone();
                                    let cfg_s = cfg.clone();
                                    let emit_s = emit.clone();
                                    let send_handle = tokio::spawn(async move {
                                        let dir_label = format!("发送 → {}", ep.name);
                                        let files = tokio::task::spawn_blocking(move || expand_send_paths(raw_paths))
                                            .await
                                            .unwrap_or_default();
                                        if epoch_check.load(Ordering::Acquire) != send_epoch {
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                "已中止",
                                                "账号已切换或已退出，发送已中止",
                                                false,
                                            );
                                            return;
                                        }
                                        if files.is_empty() {
                                            emit_s(DaemonEvent::Log("发送失败：未找到可发送的常规文件。".into()));
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                "发送",
                                                "无有效文件",
                                                "所选路径为空或不包含常规文件",
                                                lock_unpoisoned(&cfg_s).show_transfer_popup,
                                            );
                                            return;
                                        }
                                        let show_popup = lock_unpoisoned(&cfg_s).show_transfer_popup;
                                        let first_name = files
                                            .first()
                                            .and_then(|p| p.file_name())
                                            .map(|n| n.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "文件".into());
                                        emit_s(DaemonEvent::TransferUpdated(Some(TransferSnapshot {
                                            direction: dir_label.clone(),
                                            filename: first_name.clone(),
                                            transferred: 0,
                                            total: 1,
                                            status: format!("正在准备发送（共 {} 个文件）…", files.len()),
                                            done: false,
                                            failed: false,
                                            show_popup,
                                        })));
                                        let (sess, owns_session) = match cached_live {
                                            Some(s) => (s, false),
                                            None => {
                                                let hs = lock_unpoisoned(&cfg_s).high_speed_transfer;
                                                let stage_cb = |status: &str| {
                                                    emit_s(DaemonEvent::TransferUpdated(Some(TransferSnapshot {
                                                        direction: dir_label.clone(),
                                                        filename: first_name.clone(),
                                                        transferred: 0,
                                                        total: 1,
                                                        status: status.to_string(),
                                                        done: false,
                                                        failed: false,
                                                        show_popup,
                                                    })));
                                                };
                                                let conn_res = if let Some(ref ble_dev) = ble_target {
                                                    connect_ble_with_p2p(&acc, ble_dev, device_name.clone(), hs, stage_cb).await
                                                } else if ep.instance.starts_with("ble:") {
                                                    Err("蓝牙附近设备已离开范围，请重新扫描".into())
                                                } else if let Some(ref fb_ble) = ble_fallback {
                                                    if lan_known_offline {
                                                        tracing::info!(
                                                            target: "ble",
                                                            "[ble] LAN endpoint {}:{} already in offline backoff; connecting via BLE directly for {}",
                                                            ep.ip,
                                                            ep.port,
                                                            ep.name
                                                        );
                                                        connect_ble_with_p2p(&acc, fb_ble, device_name.clone(), hs, stage_cb).await
                                                    } else {
                                                        // Same-LAN UDP handshake completes in <0.5s; cap the LAN probe to 2.5s
                                                        // when a nearby BLE fallback is ready so off-LAN sends don't stall 18s.
                                                        stage_cb("正在尝试局域网连接…");
                                                        match tokio::time::timeout(
                                                            Duration::from_millis(2500),
                                                            connect_with_p2p(&acc, ep.clone(), device_name.clone(), hs),
                                                        )
                                                        .await
                                                        {
                                                            Ok((_, Ok(s))) => Ok(s),
                                                            Ok((_, Err(lan_err))) => {
                                                                tracing::info!(
                                                                    target: "ble",
                                                                    "[ble] LAN connect failed ({lan_err}); falling back to BLE for {}",
                                                                    ep.name
                                                                );
                                                                connect_ble_with_p2p(&acc, fb_ble, device_name.clone(), hs, stage_cb).await
                                                            }
                                                            Err(_) => {
                                                                tracing::info!(
                                                                    target: "ble",
                                                                    "[ble] LAN connect timed out after 2.5s; falling back to BLE for {}",
                                                                    ep.name
                                                                );
                                                                connect_ble_with_p2p(&acc, fb_ble, device_name.clone(), hs, stage_cb).await
                                                            }
                                                        }
                                                    }
                                                } else {
                                                    connect_with_p2p(&acc, ep.clone(), device_name.clone(), hs).await.1
                                                };
                                                match conn_res {
                                                    Ok(s) => {
                                                    if epoch_check.load(Ordering::Acquire) != send_epoch {
                                                        let _ = s.close().await;
                                                        emit_send_terminal(
                                                            &emit_s,
                                                            &cfg_s,
                                                            &dir_label,
                                                            &first_name,
                                                            "账号已切换或已退出，发送已中止",
                                                            false,
                                                        );
                                                        return;
                                                    }
                                                    (s, true)
                                                }
                                                Err(e) => {
                                                    if epoch_check.load(Ordering::Acquire) != send_epoch {
                                                        emit_send_terminal(
                                                            &emit_s,
                                                            &cfg_s,
                                                            &dir_label,
                                                            &first_name,
                                                            "账号已切换或已退出，发送已中止",
                                                            false,
                                                        );
                                                        return;
                                                    }
                                                    let e = error_with_high_speed_transfer_hint(
                                                        &e,
                                                        lock_unpoisoned(&cfg_s)
                                                            .high_speed_transfer,
                                                        ep.local_ip,
                                                        ep.ip,
                                                    );
                                                    let msg = format!("发送建连失败：{e}");
                                                    tracing::error!("{msg}");
                                                    emit_s(DaemonEvent::Log(msg.clone()));
                                                    emit_send_terminal(
                                                        &emit_s,
                                                        &cfg_s,
                                                        &dir_label,
                                                        &first_name,
                                                        &msg,
                                                        lock_unpoisoned(&cfg_s).show_transfer_popup,
                                                    );
                                                    return;
                                                }
                                                }
                                            }
                                        };
                                        let dir_c = dir_label.clone();
                                        let ep_c = epoch_check.clone();
                                        let send_once = |target_sess: Session, target_files: Vec<PathBuf>, owned_sess: Option<Session>| {
                                            let dname = device_name.clone();
                                            let em = emit_s.clone();
                                            let cf = cfg_s.clone();
                                            let dl = dir_c.clone();
                                            let ec = ep_c.clone();
                                            async move {
                                                let mishare = MiShare::new(target_sess, dname);
                                                let mut task_guard = SendCancelGuard {
                                                    task: mishare.send_files(target_files),
                                                    owned_session: owned_sess,
                                                };
                                                let mut events = task_guard.task.subscribe();
                                                let mut failed_err = None;
                                                // Set once the offer has been dispatched to the
                                                // phone (Offer) or bytes are flowing (Progress /
                                                // FileComplete / Complete). After that, a
                                                // failure must never trigger a fresh-session
                                                // retry: the phone would show a duplicate
                                                // offer popup. `WaitingForPhone` deliberately
                                                // does NOT set this: core emits it at the very
                                                // start of `send_express`, before
                                                // `open_channel`, so it does not mean the
                                                // request reached the phone — counting it
                                                // would make the dead-cached-session retry
                                                // unreachable.
                                                let mut offer_dispatched_or_progressed = false;
                                                loop {
                                                    if ec.load(Ordering::Acquire) != send_epoch {
                                                        task_guard.task.cancel();
                                                        break;
                                                    }
                                                    match events.recv().await {
                                                        Ok(ev) => {
                                                            if matches!(
                                                                ev,
                                                                TransferEvent::Offer(_)
                                                                    | TransferEvent::Progress { .. }
                                                                    | TransferEvent::FileComplete(_)
                                                                    | TransferEvent::Complete(_)
                                                            ) {
                                                                offer_dispatched_or_progressed = true;
                                                            }
                                                            let is_terminal = matches!(
                                                                ev,
                                                                TransferEvent::Complete(_)
                                                                    | TransferEvent::Failed(_)
                                                                    | TransferEvent::Cancelled
                                                            );
                                                            if let TransferEvent::Failed(ref err) = ev {
                                                                failed_err = Some(err.clone());
                                                            } else {
                                                                let sp = lock_unpoisoned(&cf).show_transfer_popup;
                                                                em(DaemonEvent::TransferUpdated(Some(map_transfer_event(&dl, &ev, sp))));
                                                            }
                                                            if is_terminal {
                                                                break;
                                                            }
                                                        }
                                                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                                            tracing::warn!("MiShare send events lagged by {skipped} messages; continuing");
                                                            continue;
                                                        }
                                                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                                    }
                                                }
                                                let owned = task_guard.take_owned_session();
                                                (failed_err, owned, offer_dispatched_or_progressed)
                                            }
                                        };
                                        let owned_initial = if owns_session { Some(sess.clone()) } else { None };
                                        let (mut err, closed_initial, offer_dispatched_or_progressed) = send_once(sess, files.clone(), owned_initial).await;
                                        if let Some(s) = closed_initial {
                                            let _ = s.close().await;
                                        }
                                        if epoch_check.load(Ordering::Acquire) != send_epoch {
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                &first_name,
                                                "账号已切换或已退出，发送已中止",
                                                false,
                                            );
                                            return;
                                        }
                                        // Retry once on a fresh session only when the
                                        // cached session died before the offer reached
                                        // the phone (allow-list check; see
                                        // `should_retry_cached_send_session`).
                                        if !owns_session
                                            && let Some(ref first_err) = err
                                            && should_retry_cached_send_session(
                                                offer_dispatched_or_progressed,
                                                first_err,
                                            )
                                        {
                                            tracing::warn!("send on cached session failed before offer dispatch ({first_err}); retrying on fresh session");
                                            let hs = lock_unpoisoned(&cfg_s).high_speed_transfer;
                                            if let Ok(fresh) = connect_with_p2p(&acc, ep.clone(), device_name.clone(), hs).await.1 {
                                                if epoch_check.load(Ordering::Acquire) != send_epoch {
                                                    let _ = fresh.close().await;
                                                    emit_send_terminal(
                                                        &emit_s,
                                                        &cfg_s,
                                                        &dir_label,
                                                        &first_name,
                                                        "账号已切换或已退出，发送已中止",
                                                        false,
                                                    );
                                                    return;
                                                }
                                                let (retry_err, retry_owned, _) = send_once(fresh.clone(), files, Some(fresh)).await;
                                                err = retry_err;
                                                if let Some(s) = retry_owned {
                                                    let _ = s.close().await;
                                                }
                                            }
                                        }
                                        if epoch_check.load(Ordering::Acquire) != send_epoch {
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                &first_name,
                                                "账号已切换或已退出，发送已中止",
                                                false,
                                            );
                                            return;
                                        }
                                        if let Some(err_msg) = err {
                                            let err_msg = error_with_high_speed_transfer_hint(
                                                &err_msg,
                                                lock_unpoisoned(&cfg_s).high_speed_transfer,
                                                ep.local_ip,
                                                ep.ip,
                                            );
                                            tracing::error!("MiShare send failed: {err_msg}");
                                            emit_s(DaemonEvent::Log(format!("发送失败：{err_msg}")));
                                            emit_send_terminal(
                                                &emit_s,
                                                &cfg_s,
                                                &dir_label,
                                                &first_name,
                                                &err_msg,
                                                lock_unpoisoned(&cfg_s).show_transfer_popup,
                                            );
                                        }
                                    });
                                    active_send_aborts.push(send_handle.abort_handle());
                                }
                                DaemonCommand::UpdateConfig(new_cfg) => {
                                    let (
                                        autostart_changed,
                                        shell_changed,
                                        re_enabled_sync,
                                        high_speed_now,
                                        clip_policy_change,
                                        lan_pc_now,
                                        device_name_change,
                                    ) = {
                                        let disk = read_disk_config();
                                        let mut g = lock_unpoisoned(&cfg);
                                        let prev_sync = g.clipboard_sync_enabled;
                                        let prev_high_speed = g.high_speed_transfer;
                                        let prev_policy = ClipboardSyncPolicy::from_config(&g);
                                        let prev_device_name = g.device_name.clone();
                                        let clean = sanitize_updated_config(new_cfg, &g);
                                        let mut clean = merge_disk_config_fields(
                                            clean,
                                            disk.as_ref(),
                                            g.update_source,
                                        );
                                        clean.send_success_count =
                                            clean.send_success_count.max(g.send_success_count);
                                        clean.star_prompt_dismissed =
                                            clean.star_prompt_dismissed || g.star_prompt_dismissed;
                                        let a = g.auto_start != clean.auto_start;
                                        let s = g.show_shell_menu != clean.show_shell_menu;
                                        let re_sync = should_baseline_on_sync_enable(
                                            prev_sync,
                                            clean.clipboard_sync_enabled,
                                        );
                                        let hs = clean.high_speed_transfer;
                                        let hs_changed = prev_high_speed != hs;
                                        let next_policy = ClipboardSyncPolicy::from_config(&clean);
                                        let policy_change =
                                            (prev_policy != next_policy).then_some(next_policy);
                                        let lan_pc = clean.lan_pc_transfer_enabled;
                                        let device_name_change = (prev_device_name
                                            != clean.device_name)
                                            .then(|| {
                                                (prev_device_name, clean.device_name.clone())
                                            });
                                        auto_accept_flag.store(
                                            clean.auto_accept_incoming,
                                            Ordering::Release,
                                        );
                                        *g = clean;
                                        (
                                            a,
                                            s,
                                            re_sync,
                                            (hs, hs_changed),
                                            policy_change,
                                            lan_pc,
                                            device_name_change,
                                        )
                                    };
                                    let (high_speed_now, high_speed_changed) = high_speed_now;
                                    if high_speed_changed {
                                        // Reconnect active phone LAN sessions AND abort/reschedule any
                                        // in-flight phone handshakes so physical handshake re-advertises
                                        // updated `wifi_capabilities` (P1-H1, FA-M3).
                                        let mut to_reconnect: Vec<(PeerKey, DeviceEndpoint)> =
                                            sessions
                                                .iter()
                                                .filter(|(_, p)| {
                                                    !mi_core::config::is_pc_device_type(
                                                        p.endpoint.device_type,
                                                    )
                                                })
                                                .map(|(k, p)| (*k, p.endpoint.clone()))
                                                .collect();
                                        let inflight_phone_keys: Vec<(PeerKey, DeviceEndpoint)> =
                                            active_connect_aborts
                                                .iter()
                                                .filter(|(_, (_, ep, _))| {
                                                    !mi_core::config::is_pc_device_type(
                                                        ep.device_type,
                                                    )
                                                })
                                                .map(|(k, (_, ep, _))| (*k, ep.clone()))
                                                .collect();
                                        for (key, ep) in inflight_phone_keys {
                                            if let Some((_, _, h)) =
                                                active_connect_aborts.remove(&key)
                                            {
                                                h.abort();
                                            }
                                            connecting.remove(&key);
                                            if !to_reconnect.iter().any(|(k, _)| *k == key) {
                                                to_reconnect.push((key, ep));
                                            }
                                        }
                                        for (key, ep) in to_reconnect {
                                            if let Some(peer) = sessions.remove(&key) {
                                                let s = peer.abort_workers();
                                                mirror_slot.cancel_if_peer(key);
                                                tokio::spawn(async move {
                                                    let _ = s.close().await;
                                                });
                                            }
                                            connect_backoff.remove(&key);
                                            if let Some((_, ref acc)) = active_account {
                                                schedule_connect(
                                                    account_epoch,
                                                    ep,
                                                    acc,
                                                    &cfg,
                                                    &sessions,
                                                    &mut connecting,
                                                    &mut active_connect_aborts,
                                                    &connect_backoff,
                                                    &connect_done_tx,
                                                    false,
                                                );
                                            }
                                        }
                                    } else {
                                        for peer in sessions.values() {
                                            if !mi_core::config::is_pc_device_type(
                                                peer.endpoint.device_type,
                                            ) {
                                                peer.session.set_prefer_p2p_upgrade(high_speed_now);
                                            }
                                        }
                                    }
                                    // Wake per-peer clipboard tasks so disabling sync
                                    // or changing targeted peer selection closes/reopens
                                    // channels immediately without waiting for reconnect.
                                    if let Some(policy) = clip_policy_change {
                                        let _ = clip_policy_tx.send(policy);
                                    }
                                    if re_enabled_sync {
                                        cb_state.reset_baseline();
                                    }
                                    // Refresh BLE 0xFCC0 advertisement payload and Xiaomi cloud
                                    // `dm/lyra/updateDevice` metadata immediately when renamed.
                                    if let (Some((_, next_name)), Some((rec, acc))) =
                                        (&device_name_change, &active_account)
                                    {
                                        if service_running {
                                            let _ = ble_peripheral.take();
                                            drop(ble_inbound_rx.take());
                                            let (p, irx) = start_ble_peripheral_for(
                                                &rec.user_id,
                                                next_name,
                                                acc.device_type,
                                            );
                                            ble_peripheral = p;
                                            ble_inbound_rx = irx;
                                        }
                                        let acc_cloud = acc.clone();
                                        let next_name_cloud = next_name.clone();
                                        tokio::spawn(async move {
                                            match tokio::time::timeout(
                                                Duration::from_secs(10),
                                                acc_cloud.sync_cloud_device_name(&next_name_cloud),
                                            )
                                            .await
                                            {
                                                Ok(Ok(resp)) => tracing::info!(
                                                    "cloud updateDevice synced renamed device_name={next_name_cloud} resp={resp}"
                                                ),
                                                Ok(Err(err)) => tracing::warn!(
                                                    "cloud updateDevice failed after rename: {err:#}"
                                                ),
                                                Err(_) => tracing::warn!(
                                                    "cloud updateDevice timed out after rename"
                                                ),
                                            }
                                        });
                                    }
                                    // Reconcile LAN PC-to-PC listener & mDNS advertisement.
                                    if lan_pc_now && service_running {
                                        if let Some((_, acc)) = &active_account {
                                            if lan_listener.is_none() {
                                                match mi_core::transport::lan::LanListener::bind(
                                                    Ipv4Addr::UNSPECIFIED,
                                                    0,
                                                )
                                                .await
                                                {
                                                    Ok(listener) => {
                                                        let port = listener.local_port();
                                                        let dev_name =
                                                            lock_unpoisoned(&cfg).device_name.clone();
                                                        mdns_watcher.set_advertisement(Some(
                                                            build_mdns_advertisement_on_port(
                                                                acc, &dev_name, port,
                                                            ),
                                                        ));
                                                        lan_listener = Some(listener);
                                                        emit(DaemonEvent::LanPcStatus {
                                                            listening_port: Some(port),
                                                            advertising: true,
                                                        });
                                                        emit(DaemonEvent::Log(format!(
                                                            "局域网 PC 互传已开启：UDP 端口 {port} 监听中并已广播本机。"
                                                        )));
                                                        mdns_watcher.refresh();
                                                    }
                                                    Err(err) => {
                                                        tracing::warn!(
                                                            "启动局域网 PC 互传监听失败: {err:#}"
                                                        );
                                                        emit(DaemonEvent::Log(format!(
                                                            "局域网 PC 互传启动失败：{err:#}"
                                                        )));
                                                    }
                                                }
                                            } else if let (Some(listener), Some((_, next_name))) =
                                                (&lan_listener, &device_name_change)
                                            {
                                                mdns_watcher.set_advertisement(Some(
                                                    build_mdns_advertisement_on_port(
                                                        acc,
                                                        next_name,
                                                        listener.local_port(),
                                                    ),
                                                ));
                                            }
                                        }
                                    } else if !lan_pc_now {
                                        let had_listener = lan_listener.take().is_some();
                                        if had_listener {
                                            mdns_watcher.set_advertisement(None);
                                            emit(DaemonEvent::LanPcStatus {
                                                listening_port: None,
                                                advertising: false,
                                            });
                                            emit(DaemonEvent::Log(
                                                "局域网 PC 互传已关闭，已停止入站监听并发送 mDNS Goodbye。".into(),
                                            ));
                                        }
                                        // Remove discovered PC endpoints and close PC sessions.
                                        let pc_instances: Vec<String> = devices_by_instance
                                            .iter()
                                            .filter(|(_, d)| {
                                                mi_core::config::is_pc_device_type(d.device_type)
                                            })
                                            .map(|(k, _)| k.clone())
                                            .collect();
                                        if !pc_instances.is_empty() {
                                            for inst in pc_instances {
                                                devices_by_instance.remove(&inst);
                                                device_last_seen.remove(&inst);
                                            }
                                            broadcast_devices(
                                                &devices_by_instance,
                                                &lan_unreachable,
                                                &ble_devices,
                                                &known_lan_names,
                                                &emit,
                                            );
                                        }
                                        let pc_keys: Vec<PeerKey> = sessions
                                            .iter()
                                            .filter(|(_, p)| {
                                                mi_core::config::is_pc_device_type(
                                                    p.endpoint.device_type,
                                                )
                                            })
                                            .map(|(&k, _)| k)
                                            .collect();
                                        if !pc_keys.is_empty() {
                                            for k in pc_keys {
                                                if let Some(peer) = sessions.remove(&k) {
                                                    let s = peer.abort_workers();
                                                    lock_unpoisoned(&cb_state.peers).remove(&k);
                                                    tokio::spawn(async move {
                                                        let _ = s.close().await;
                                                    });
                                                }
                                            }
                                            broadcast_connected(&sessions, &emit);
                                        }
                                    }
                                    if let Some((prev_name, next_name)) = device_name_change {
                                        tracing::info!(
                                            "本机设备名称已更新：{prev_name} -> {next_name}；触发设备刷新（已连接会话不断开，新名称将在下次连接或重新发现时生效）"
                                        );
                                        emit(DaemonEvent::Log(format!(
                                            "本机设备名称已更新为「{next_name}」，正在刷新设备发现（已连接会话不断开，新名称将在下次连接时生效）。"
                                        )));
                                        // Gentle refresh through the same handler as
                                        // an external `RefreshDevices`: it re-runs
                                        // discovery and only schedules connects for
                                        // peers without a live session.
                                        if let Err(err) =
                                            cmd_tx_self.try_send(DaemonCommand::RefreshDevices)
                                        {
                                            tracing::warn!(
                                                "设备名称更新后触发 RefreshDevices 失败: {err}"
                                            );
                                        }
                                    }
                                    if let Some(ref tx) = cfg_save_tx
                                        && let Err(err) = tx
                                            .send(ConfigSaveMsg::Full {
                                                autostart_changed,
                                                shell_changed,
                                            })
                                            .await
                                    {
                                        tracing::warn!("配置写入队列不可用: {err}");
                                    }
                                    emit(DaemonEvent::Log("设置已应用，正在后台保存。".into()));
                                }
                                DaemonCommand::UpdateWindowPos { is_send, pos } => {
                                    {
                                        let mut g = lock_unpoisoned(&cfg);
                                        if is_send {
                                            g.send_window_pos = Some(pos);
                                        } else {
                                            g.settings_window_pos = Some(pos);
                                        }
                                    }
                                    if let Some(ref tx) = cfg_save_tx
                                        && let Err(err) =
                                            tx.try_send(ConfigSaveMsg::WindowPos { is_send, pos })
                                    {
                                        tracing::debug!("窗口位置保存已合并或队列满: {err}");
                                    }
                                }
                                DaemonCommand::StartService => {
                                    if !service_running {
                                        service_running = true;
                                        emit(DaemonEvent::SessionState("后台服务运行中，正在监听附近设备…".into()));
                                        emit(DaemonEvent::Log("独立纯 Rust 协议后台服务已启动（多设备同时在线 + 代理直连绕过）。".into()));
                                        mdns_watcher.sync_interfaces(false);
                                        mdns_watcher.refresh();
                                    }
                                    if let Some((rec, acc)) = &active_account {
                                        if ble_watcher.is_none() {
                                            let (w, rx) = start_ble_watcher_for(&rec.user_id);
                                            ble_watcher = w;
                                            ble_rx = rx;
                                            ble_last_cycle = Instant::now();
                                            ble_last_start_attempt = Instant::now();
                                        }
                                        if ble_peripheral.is_none() {
                                            let dev_name_ble =
                                                lock_unpoisoned(&cfg).device_name.clone();
                                            let (p, irx) = start_ble_peripheral_for(
                                                &rec.user_id,
                                                &dev_name_ble,
                                                acc.device_type,
                                            );
                                            ble_peripheral = p;
                                            ble_inbound_rx = irx;
                                        }
                                        if lock_unpoisoned(&cfg).lan_pc_transfer_enabled && lan_listener.is_none() {
                                            match mi_core::transport::lan::LanListener::bind(
                                                Ipv4Addr::UNSPECIFIED,
                                                0,
                                            )
                                            .await
                                            {
                                                Ok(listener) => {
                                                    let port = listener.local_port();
                                                    let dev_name =
                                                        lock_unpoisoned(&cfg).device_name.clone();
                                                    mdns_watcher.set_advertisement(Some(
                                                        build_mdns_advertisement_on_port(
                                                            acc, &dev_name, port,
                                                        ),
                                                    ));
                                                    lan_listener = Some(listener);
                                                    emit(DaemonEvent::LanPcStatus {
                                                        listening_port: Some(port),
                                                        advertising: true,
                                                    });
                                                    emit(DaemonEvent::Log(format!(
                                                        "局域网 PC 互传监听已启动（UDP 端口 {port}），已广播本机服务。"
                                                    )));
                                                }
                                                Err(err) => {
                                                    tracing::warn!(
                                                        "启动局域网 PC 互传监听失败: {err:#}"
                                                    );
                                                }
                                            }
                                        }
                                        let unique: BTreeMap<PeerKey, DeviceEndpoint> = devices_by_instance
                                            .values()
                                            .map(|e| ((e.ip, e.port), e.clone()))
                                            .collect();
                                        for ep in unique.into_values() {
                                            schedule_connect(account_epoch, ep, acc, &cfg, &sessions, &mut connecting, &mut active_connect_aborts, &connect_backoff, &connect_done_tx, false);
                                        }
                                    }
                                }
                                DaemonCommand::ReloadModules => {
                                    let ready = matches!(
                                        mi_core::modules::inspect_module(
                                            mi_core::modules::MODULE_ID_MIRROR
                                        ),
                                        mi_core::modules::ModuleStatus::Ready { .. }
                                    );
                                    let _ = mirror_ready_tx.send(ready);
                                    if !ready {
                                        mirror_slot
                                            .stop_and_wait(Duration::from_millis(1200))
                                            .await;
                                    }
                                    emit(DaemonEvent::Log(if ready {
                                        "已识别妙享桌面模块且官方依赖就绪，已启用投屏入口。".into()
                                    } else {
                                        "妙享桌面模块未就绪或已卸载，已停用投屏监听。".into()
                                    }));
                                }
                                DaemonCommand::StartMirror(ep) => {
                                    mirror_slot.stop_and_wait(Duration::from_millis(1500)).await;
                                    if mi_core::config::is_pc_device_type(ep.device_type) {
                                        emit(DaemonEvent::Log(
                                            "妙享桌面暂不支持投屏电脑端设备，请选择手机或平板。".into(),
                                        ));
                                        continue;
                                    }
                                    let Some((entry_path, runtime_dir)) = ready_mirror_module_paths()
                                    else {
                                        emit(DaemonEvent::Log(
                                            "妙享桌面模块尚未安装或缺少官方运行依赖，请在「模块下载与管理」中安装并提取依赖。".into(),
                                        ));
                                        continue;
                                    };
                                    let Some(live_session) =
                                        find_live_session_key_for_endpoint(&sessions, &ep)
                                            .and_then(|k| sessions.get(&k))
                                            .map(|p| p.session.clone())
                                    else {
                                        emit(DaemonEvent::Log(format!(
                                            "无法启动 {} 的妙享桌面：请先点击「连接」建立局域网会话。",
                                            ep.name
                                        )));
                                        continue;
                                    };
                                    let peer_key = (ep.ip, ep.port);
                                    let (cancel_tx, cancel_rx) =
                                        tokio::sync::watch::channel(false);
                                    let Some(guard) = mirror_slot.try_claim(
                                        peer_key,
                                        ep.name.clone(),
                                        cancel_tx,
                                        emit.clone(),
                                    ) else {
                                        emit(DaemonEvent::Log(
                                            "当前已有正在进行的妙享桌面投屏，请先结束当前投屏。".into(),
                                        ));
                                        continue;
                                    };
                                    let emit_m = emit.clone();
                                    let ep_m = ep.clone();
                                    let slot_for_task = mirror_slot.clone();
                                    let handle = tokio::spawn(async move {
                                        let _guard = guard;
                                        emit_m(DaemonEvent::Log(format!(
                                            "正在启动 {} 的妙享桌面（请在手机端确认投屏授权）…",
                                            ep_m.name
                                        )));
                                        let (mirror, mirror_rx) =
                                            match mi_core::mirror::MirrorSession::open(&live_session)
                                                .await
                                            {
                                                Ok(v) => v,
                                                Err(err) => {
                                                    emit_m(DaemonEvent::Log(format!(
                                                        "打开妙享桌面控制通道失败: {err:#}"
                                                    )));
                                                    return;
                                                }
                                            };
                                        if let Err(err) = mirror.request_desktop().await {
                                            emit_m(DaemonEvent::Log(format!(
                                                "请求手机投屏失败: {err:#}"
                                            )));
                                            return;
                                        }
                                        let live_peer_ip = if live_session.peer_ip().is_unspecified() {
                                            ep_m.ip
                                        } else {
                                            live_session.peer_ip()
                                        };
                                        let live_local_ip = if live_session.local_ip().is_unspecified() {
                                            ep_m.local_ip
                                        } else {
                                            live_session.local_ip()
                                        };
                                        run_mirror_session_loop(
                                            mirror,
                                            mirror_rx,
                                            ep_m.name.clone(),
                                            live_peer_ip,
                                            live_local_ip,
                                            entry_path,
                                            runtime_dir,
                                            cancel_rx,
                                            false,
                                            emit_m.clone(),
                                        )
                                        .await;
                                        emit_m(DaemonEvent::Log(format!(
                                            "已关闭 {} 的妙享桌面。",
                                            ep_m.name
                                        )));
                                    });
                                    slot_for_task.set_handle(handle);
                                }
                                DaemonCommand::StopMirror => {
                                    mirror_slot.stop_and_wait(Duration::from_millis(1200)).await;
                                }
                                DaemonCommand::Shutdown => {
                                    mirror_slot.stop_and_wait(Duration::from_millis(1200)).await;
                                    if let Some(h) = qr_abort.take() {
                                        h.abort();
                                    }
                                    for (_, (_, _, h)) in std::mem::take(&mut active_connect_aborts) {
                                        h.abort();
                                    }
                                    for h in active_send_aborts.drain(..) {
                                        h.abort();
                                    }
                                    for h in ble_inbound_aborts.drain(..) {
                                        h.abort();
                                    }
                                    let _ = ble_watcher.take();
                                    drop(ble_rx.take());
                                    let _ = ble_peripheral.take();
                                    drop(ble_inbound_rx.take());
                                    drop(lan_listener.take());
                                    mdns_watcher.shutdown();
                                    // Flush any parked wired-reuse P2P SoftAP profile so exiting
                                    // inside the 15s window never leaves a stale Wi-Fi profile (R-01).
                                    let _ = tokio::task::spawn_blocking(
                                        mi_core::transport::p2p_win::flush_parked_p2p_guard,
                                    )
                                    .await;
                                    let keys: Vec<PeerKey> = sessions.keys().copied().collect();
                                    for key in keys {
                                        if let Some(peer) = sessions.remove(&key) {
                                            let s = peer.abort_workers();
                                            let _ = s.close_for_logout().await;
                                        }
                                    }
                                    lock_unpoisoned(&cb_state.peers).clear();
                                    // Flush any pending serialized config save before exiting.
                                    if let Some(tx) = cfg_save_tx.take() {
                                        drop(tx);
                                    }
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(3),
                                        cfg_writer_handle,
                                    )
                                    .await;
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        })
        .expect("spawn runtime thread");

    DaemonHandle {
        tx: cmd_tx,
        rx: evt_rx,
        is_remote_ipc: false,
        shutdown_flushed: None,
        ipc_out_tx: None,
    }
}

/// Recursively expand directories into regular files (capped at 500 files for safety).
pub fn expand_send_paths(inputs: Vec<PathBuf>) -> Vec<PathBuf> {
    const MAX_FILES: usize = 500;
    let mut out = Vec::new();
    let mut stack = inputs;
    stack.reverse();
    while let Some(path) = stack.pop() {
        if out.len() >= MAX_FILES {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            out.push(path);
        } else if meta.is_dir()
            && let Ok(entries) = std::fs::read_dir(&path)
        {
            let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            children.sort();
            for c in children.into_iter().rev() {
                stack.push(c);
            }
        }
    }
    out
}

type ActiveMirrorEntry = (
    PeerKey,
    tokio::sync::watch::Sender<bool>,
    Option<tokio::task::JoinHandle<()>>,
);

#[derive(Clone, Default)]
struct ActiveMirrorSlot {
    inner: Arc<Mutex<Option<ActiveMirrorEntry>>>,
    idle_notify: Arc<tokio::sync::Notify>,
}

struct MirrorSessionGuard {
    slot: ActiveMirrorSlot,
    emit: Arc<dyn Fn(DaemonEvent) + Send + Sync>,
}

impl Drop for MirrorSessionGuard {
    fn drop(&mut self) {
        *lock_unpoisoned(&self.slot.inner) = None;
        self.slot.idle_notify.notify_waiters();
        (self.emit)(DaemonEvent::MirrorStateChanged {
            active: false,
            device_name: None,
        });
    }
}

impl ActiveMirrorSlot {
    fn try_claim<F>(
        &self,
        peer: PeerKey,
        device_name: String,
        cancel_tx: tokio::sync::watch::Sender<bool>,
        emit: F,
    ) -> Option<MirrorSessionGuard>
    where
        F: Fn(DaemonEvent) + Send + Sync + 'static,
    {
        let mut g = lock_unpoisoned(&self.inner);
        if g.is_some() {
            return None;
        }
        *g = Some((peer, cancel_tx, None));
        drop(g);
        let emit_arc: Arc<dyn Fn(DaemonEvent) + Send + Sync> = Arc::new(emit);
        emit_arc(DaemonEvent::MirrorStateChanged {
            active: true,
            device_name: Some(device_name),
        });
        Some(MirrorSessionGuard {
            slot: self.clone(),
            emit: emit_arc,
        })
    }

    fn set_handle(&self, handle: tokio::task::JoinHandle<()>) {
        if let Some(entry) = lock_unpoisoned(&self.inner).as_mut() {
            entry.2 = Some(handle);
        }
    }

    fn cancel_if_peer(&self, peer: PeerKey) {
        let g = lock_unpoisoned(&self.inner);
        if let Some((active_peer, cancel, _)) = g.as_ref()
            && *active_peer == peer
        {
            let _ = cancel.send(true);
        }
    }

    async fn stop_and_wait(&self, wait_limit: Duration) {
        let notified = self.idle_notify.notified();
        tokio::pin!(notified);
        let (was_active, handle) = {
            let mut g = lock_unpoisoned(&self.inner);
            if let Some((_, cancel, handle)) = g.as_mut() {
                let _ = cancel.send(true);
                (true, handle.take())
            } else {
                (false, None)
            }
        };
        if let Some(mut h) = handle
            && tokio::time::timeout(wait_limit, &mut h).await.is_err()
        {
            h.abort();
        }
        if was_active && lock_unpoisoned(&self.inner).is_some() {
            let _ = tokio::time::timeout(wait_limit, notified).await;
        }
    }
}

fn ready_mirror_module_paths() -> Option<(PathBuf, PathBuf)> {
    match mi_core::modules::verify_ready_mirror_module() {
        Ok(paths) => Some(paths),
        Err(err) => {
            tracing::warn!("[mirror] module verification failed before launch: {err:#}");
            None
        }
    }
}

fn mirror_resize(
    identity: (u64, u32),
    previous: (u32, u32),
    size: (u32, u32),
) -> Option<mirror_adapter::HostEvent> {
    (previous != size).then_some(mirror_adapter::HostEvent::ScreenResize {
        session_id: identity.0,
        screen_id: identity.1,
        width: size.0,
        height: size.1,
        real_width: size.0,
        real_height: size.1,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_mirror_session_loop<F>(
    mirror: mi_core::mirror::MirrorSession,
    mut mirror_rx: tmpsc::Receiver<mi_core::mirror::MirrorEvent>,
    device_name: String,
    peer_ip: Ipv4Addr,
    local_ip: Ipv4Addr,
    entry_path: PathBuf,
    runtime_dir: PathBuf,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
    allow_send_app_confirm: bool,
    emit: F,
) where
    F: Fn(DaemonEvent) + Send + Sync + Clone + 'static,
{
    let (input_tx, mut input_rx) = tmpsc::channel::<mirror_adapter::MirrorInputEvent>(256);
    let mut cur_session_id: u64 = 0;
    let mut cur_screen_id: u32 = 0;
    let mut screen_size: (u32, u32) = (1080, 2400);
    let mut plugin_cancel: Option<tokio::sync::watch::Sender<bool>> = None;
    let mut host_events_tx: Option<tmpsc::Sender<mirror_adapter::HostEvent>> = None;
    let mut plugin_port_active: u16 = 0;
    let mut plugin_identity = None;
    let (done_tx, mut done_rx) = tmpsc::channel::<(u64, Option<String>)>(4);
    let mut generation: u64 = 0;
    let mut send_app_ready = false;

    loop {
        tokio::select! {
            biased;
            _ = async {
                if *cancel_rx.borrow() {
                    return;
                }
                while cancel_rx.changed().await.is_ok() {
                    if *cancel_rx.borrow() {
                        return;
                    }
                }
            } => {
                break;
            }
            Some((done_gen, reason)) = done_rx.recv() => {
                if done_gen == generation {
                    if let Some(msg) = reason { emit(DaemonEvent::MirrorUnavailable(msg)); }
                    break;
                }
            }
            Some(ev) = mirror_rx.recv() => {
                match ev {
                    mi_core::mirror::MirrorEvent::SimpleEvent(ev)
                        if allow_send_app_confirm
                            && !send_app_ready
                            && plugin_port_active == 0
                            && ev.event == Some(16)
                            && ev.int_value == Some(2) =>
                    {
                        if let Err(e) = mirror.accept_send_app().await {
                            tracing::warn!("[mirror] send-app confirmation failed: {e:#}");
                            break;
                        }
                        tracing::info!("[mirror] confirmed phone send-app preparation");
                        send_app_ready = true;
                    }
                    mi_core::mirror::MirrorEvent::ScreenUpdated(upd) => {
                        let sid = upd.session_id.unwrap_or(cur_session_id);
                        let scid = upd.screen_id.unwrap_or(cur_screen_id);
                        let identity_changed = (cur_session_id, cur_screen_id) != (sid, scid);
                        cur_session_id = sid;
                        cur_screen_id = scid;
                        if identity_changed {
                            screen_size = (1080, 2400);
                        }
                        let rw = upd
                            .real_width
                            .filter(|v| *v > 0)
                            .or(upd.width.filter(|v| *v > 0))
                            .unwrap_or(screen_size.0)
                            .min(8192);
                        let rh = upd
                            .real_height
                            .filter(|v| *v > 0)
                            .or(upd.height.filter(|v| *v > 0))
                            .unwrap_or(screen_size.1)
                            .min(8192);
                        let previous_size = screen_size;
                        screen_size = (rw, rh);
                        if let Err(e) = mirror.ack_screen(sid, scid).await {
                            tracing::warn!("[mirror] ScreenAck failed: {e:#}");
                            break;
                        }
                        if let Some(port) = upd.port
                            && port > 0
                            && port <= u32::from(u16::MAX)
                            && (plugin_identity != Some((sid, scid)) || (port as u16) != plugin_port_active)
                        {
                            if let Some(old_c) = plugin_cancel.take() {
                                let _ = old_c.send(true);
                            }
                            if let Err(e) = mirror.sync_audio_focus(sid, scid).await {
                                tracing::warn!("[mirror] audio focus sync: {e}");
                            }
                            plugin_port_active = port as u16;
                            plugin_identity = Some((sid, scid));
                            let (p_tx, p_rx) = tokio::sync::watch::channel(false);
                            plugin_cancel = Some(p_tx);
                            let (he_tx, he_rx) = tmpsc::channel::<mirror_adapter::HostEvent>(16);
                            host_events_tx = Some(he_tx);
                            let launch = mirror_adapter::PluginLaunchConfig {
                                entry_path: entry_path.clone(),
                                runtime_dir: runtime_dir.clone(),
                                log_dir: paths::logs_dir(),
                                device_name: device_name.clone(),
                                session_id: sid,
                                screen_id: scid,
                                width: rw,
                                height: rh,
                                volume: upd.volume.unwrap_or_default(),
                                supports_volume: upd.supports_volume.unwrap_or_default(),
                            };
                            let cfg_rtsp = mi_core::mirror::WfdSinkConfig {
                                peer_ip,
                                peer_port: plugin_port_active,
                                local_ip,
                                prefer_tcp_interleaved: false,
                                support_hevc: false,
                            };
                            let emit_r = emit.clone();
                            let input_tx_r = input_tx.clone();
                            let done_tx_r = done_tx.clone();
                            generation = generation.wrapping_add(1);
                            let current = generation;
                            emit(DaemonEvent::Log(format!(
                                "妙享桌面插件已启动：{device_name}（{rw}×{rh}）"
                            )));
                            tokio::spawn(async move {
                                let mut reason = None;
                                if let Err(err) = mirror_adapter::run_plugin(
                                    cfg_rtsp,
                                    launch,
                                    input_tx_r,
                                    he_rx,
                                    p_rx,
                                )
                                .await
                                {
                                    reason = err.downcast_ref::<mirror_adapter::ScreenBusy>().map(ToString::to_string);
                                    tracing::warn!("[mirror-plugin] ended: {err:#}");
                                    emit_r(DaemonEvent::Log(format!(
                                        "妙享桌面插件已退出: {err:#}"
                                    )));
                                }
                                let _ = done_tx_r.send((current, reason)).await;
                            });
                        } else if plugin_identity == Some((sid, scid))
                            && let Some(tx) = &host_events_tx
                            && let Some(resize) = mirror_resize((sid, scid), previous_size, screen_size)
                            && tx.try_send(resize).is_err()
                        {
                            // Retry on the next update instead of losing the resize permanently.
                            screen_size = previous_size;
                        }
                    }
                    mi_core::mirror::MirrorEvent::Closed(reason) => {
                        emit(DaemonEvent::Log(format!("妙享桌面已断开: {reason}")));
                        break;
                    }
                    mi_core::mirror::MirrorEvent::AudioFocus(_)
                    | mi_core::mirror::MirrorEvent::SimpleEvent(_) => {}
                }
            }
            Some(inp) = input_rx.recv() => {
                match inp {
                    mirror_adapter::MirrorInputEvent::OfficialInput(sid, scid, frame) => {
                        if (sid, scid) == (cur_session_id, cur_screen_id)
                            && let Err(e) = mirror.forward_input(scid, &frame).await
                        {
                            tracing::warn!("[mirror] input forwarding failed: {e:#}");
                        }
                    }
                    mirror_adapter::MirrorInputEvent::Mouse { action, state, x, y, scroll } => {
                        let _ = mirror
                            .send_mouse(cur_session_id, cur_screen_id, action, state, x, y, scroll)
                            .await;
                    }
                    mirror_adapter::MirrorInputEvent::Key { android_keycode, meta, down } => {
                        let _ = mirror
                            .send_key(cur_session_id, cur_screen_id, android_keycode, meta, down)
                            .await;
                    }
                    mirror_adapter::MirrorInputEvent::Text(text) => {
                        let _ = mirror.send_text(cur_session_id, cur_screen_id, &text).await;
                    }
                    mirror_adapter::MirrorInputEvent::FirstFrame(w, h) => {
                        emit(DaemonEvent::Log(format!("妙享桌面首帧已提交显示 {w}×{h}")));
                    }
                    mirror_adapter::MirrorInputEvent::Volume(level) => {
                        let _ = mirror.set_volume(level).await;
                    }
                    mirror_adapter::MirrorInputEvent::ScreenBusy(_) | mirror_adapter::MirrorInputEvent::WindowClosed => break,
                }
            }
            else => break,
        }
    }

    if let Some(pc) = plugin_cancel.take() {
        let _ = pc.send(true);
    }
    if cur_session_id != 0 {
        let _ = mirror.destroy_screen(cur_session_id, cur_screen_id).await;
    }
    mirror.stop();
}

#[allow(clippy::too_many_arguments)]
fn spawn_peer_workers<F>(
    live_key: Arc<Mutex<PeerKey>>,
    local_ip: Ipv4Addr,
    session: &Session,
    peer_identity: Arc<Mutex<(String, String)>>,
    device_name: String,
    cfg: Arc<Mutex<AppConfig>>,
    auto_accept_flag: Arc<AtomicBool>,
    account_epoch_shared: Arc<AtomicU64>,
    cb_state: SharedClipboardState,
    clip_policy_rx: tokio::sync::watch::Receiver<ClipboardSyncPolicy>,
    confirm_offer: Option<PeerConfirmOfferFn>,
    mirror_ctx: Option<(tokio::sync::watch::Receiver<bool>, ActiveMirrorSlot)>,
    emit: F,
) -> (SupervisedTask, SupervisedTask)
where
    F: Fn(DaemonEvent) + Send + Sync + Clone + 'static,
{
    let peer_label = lock_unpoisoned(&peer_identity).1.clone();
    let peer_ip = lock_unpoisoned(&live_key).0;
    // 0. Optional inbound phone-initiated Mirror ("妙享桌面") listener.
    // Sleeps silently with zero `accept_channel(CAST)` overhead when `mi-mirror` is not Ready.
    if let Some((mut ready_rx, mirror_slot)) = mirror_ctx {
        let sess_cast = session.clone();
        let emit_cast = emit.clone();
        let peer_name_cast = peer_label.clone();
        let live_key_cast = live_key.clone();
        let local_ip_cast = local_ip;
        let peer_ip_cast = peer_ip;
        tokio::spawn(async move {
            loop {
                if sess_cast.is_closed() {
                    break;
                }
                while !*ready_rx.borrow() {
                    if sess_cast.is_closed() || ready_rx.changed().await.is_err() {
                        return;
                    }
                }
                let Ok((mirror, mirror_rx)) =
                    mi_core::mirror::MirrorSession::accept(&sess_cast).await
                else {
                    break;
                };
                let Some((entry_path, runtime_dir)) = ready_mirror_module_paths() else {
                    mirror.stop();
                    continue;
                };
                let key = *lock_unpoisoned(&live_key_cast);
                let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
                let Some(guard) = mirror_slot.try_claim(
                    key,
                    peer_name_cast.clone(),
                    cancel_tx,
                    emit_cast.clone(),
                ) else {
                    emit_cast(DaemonEvent::Log(
                        "收到手机发起的妙享桌面请求，但当前已有活跃投屏会话。".into(),
                    ));
                    mirror.stop();
                    continue;
                };
                emit_cast(DaemonEvent::Log(format!(
                    "收到 {} 主动发起的妙享桌面投屏请求，正在启动插件…",
                    peer_name_cast
                )));
                run_mirror_session_loop(
                    mirror,
                    mirror_rx,
                    peer_name_cast.clone(),
                    peer_ip_cast,
                    local_ip_cast,
                    entry_path,
                    runtime_dir,
                    cancel_rx,
                    true,
                    emit_cast.clone(),
                )
                .await;
                drop(guard);
            }
        });
    }
    // 1. Per-device MiShare receive loop.
    let mishare = MiShare::new(session.clone(), device_name);
    let sess_r = session.clone();
    let cfg_r = cfg.clone();
    let auto_accept_r = auto_accept_flag;
    let emit_r = emit.clone();
    let peer_r = peer_label.clone();
    let confirm_r = confirm_offer.clone();
    let receive_task = spawn_supervised("mishare-receive", false, emit.clone(), move || {
        let mishare = mishare.clone();
        let sess_r = sess_r.clone();
        let cfg_r = cfg_r.clone();
        let auto_accept_r = auto_accept_r.clone();
        let emit_r = emit_r.clone();
        let peer_r = peer_r.clone();
        let confirm_r = confirm_r.clone();
        let local_ip_r = local_ip;
        let peer_ip_r = peer_ip;
        async move {
            let dir_label = format!("来自 {peer_r}");
            loop {
                if sess_r.is_closed() {
                    break;
                }
                let dest = lock_unpoisoned(&cfg_r).receive_dir.clone();
                mi_core::warn_on_err!(
                    tokio::fs::create_dir_all(&dest).await,
                    "创建接收目录 {} 失败",
                    dest.display()
                );
                let task = if let Some(policy) =
                    resolve_receive_policy(auto_accept_r.clone(), confirm_r.clone(), peer_r.clone())
                {
                    mishare.receive_files_with_policy(dest.clone(), true, policy)
                } else if auto_accept_r.load(Ordering::Acquire) {
                    mishare.receive_files_with_policy(
                        dest.clone(),
                        true,
                        mi_core::mishare::ReceivePolicy::AutoAccept,
                    )
                } else {
                    mishare.receive_files_with_confirm(dest.clone(), true, None)
                };
                let mut events = task.subscribe();
                let mut session_ended = false;
                loop {
                    let ev = match events.recv().await {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                "MiShare receive events lagged ({peer_r}, skipped={skipped}); continuing"
                            );
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    if confirm_r.is_none()
                        && matches!(ev, TransferEvent::Offer(_))
                        && !auto_accept_r.load(Ordering::Acquire)
                    {
                        task.cancel();
                        break;
                    }
                    if matches!(
                        ev,
                        TransferEvent::WaitingForIncoming | TransferEvent::Preparing
                    ) {
                        continue;
                    }
                    let show_popup = lock_unpoisoned(&cfg_r).show_transfer_popup;
                    if let TransferEvent::Failed(ref err) = ev {
                        if should_end_session_on_receive_error(sess_r.is_closed(), err) {
                            tracing::info!("MiShare receive stopped cleanly ({peer_r}): {err}");
                            session_ended = true;
                            break;
                        }
                        if err.contains("confirmation callback is required") {
                            tracing::info!("MiShare receive paused cleanly ({peer_r}): {err}");
                            emit_r(DaemonEvent::Log(format!(
                                "已拒收来自 {peer_r} 的文件传输：暂无确认弹窗且未开启自动接收，已按安全默认拒收；如需接收，请在设置中开启「自动接收来文件」后让对端重发。"
                            )));
                            while !sess_r.is_closed() && !auto_accept_r.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                            break;
                        }
                        if err.contains("declined by user") {
                            tracing::info!("MiShare receive declined ({peer_r}): {err}");
                            emit_r(DaemonEvent::Log(incoming_offer_declined_message(&peer_r)));
                            break;
                        }
                        let err = error_with_high_speed_transfer_hint(
                            err,
                            lock_unpoisoned(&cfg_r).high_speed_transfer,
                            local_ip_r,
                            peer_ip_r,
                        );
                        tracing::error!("MiShare receive failed ({peer_r}): {err}");
                        emit_r(DaemonEvent::Log(format!("接收失败 ({peer_r})：{err}")));
                        if show_popup {
                            let mut snapshot = map_transfer_event(&dir_label, &ev, true);
                            snapshot.status = err;
                            emit_r(DaemonEvent::TransferUpdated(Some(snapshot)));
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        break;
                    }
                    if show_popup {
                        emit_r(DaemonEvent::TransferUpdated(Some(map_transfer_event(
                            &dir_label, &ev, true,
                        ))));
                    }
                    if let TransferEvent::Complete(_) = ev {
                        if lock_unpoisoned(&cfg_r).auto_open_folder_on_receive {
                            let open_dest = dest.clone();
                            tokio::task::spawn_blocking(move || {
                                mi_core::warn_on_err!(
                                    open::that(&open_dest),
                                    "打开接收目录 {} 失败",
                                    open_dest.display()
                                );
                            });
                        }
                        break;
                    }
                    if matches!(ev, TransferEvent::Cancelled) {
                        break;
                    }
                }
                if session_ended || sess_r.is_closed() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    });

    // 2. Per-device UniversalClipboard inbound listener (registers into shared pool for outbound broadcast).
    // The channel is only opened while clipboard sync is enabled: while disabled the
    // task waits without calling `open_with_cache` or registering into
    // `cb_state.peers`, so no inbound content is fetched/cached and the central
    // watcher cannot broadcast to this peer.
    let peer_epoch = account_epoch_shared.load(Ordering::Acquire);
    let sess_cb = session.clone();
    let live_key_cb = live_key;
    let peer_id_cb = peer_identity;
    let cb_state_cb = cb_state.clone();
    let cfg_cb = cfg.clone();
    let epoch_cb = account_epoch_shared;
    let emit_cb = emit.clone();
    let clip_rx_cb = clip_policy_rx;
    let cb_task = spawn_supervised("clipboard-peer", false, emit.clone(), move || {
        let sess_cb = sess_cb.clone();
        let live_key = live_key_cb.clone();
        let peer_id = peer_id_cb.clone();
        let cb_state = cb_state_cb.clone();
        let cfg = cfg_cb.clone();
        let epoch_cb = epoch_cb.clone();
        let emit = emit_cb.clone();
        let mut clip_policy_rx = clip_rx_cb.clone();
        async move {
            let sess_gone = sess_cb.clone();
            let epoch_gone = epoch_cb.clone();
            let peer_id_allow = peer_id.clone();
            run_clip_peer_lifecycle_with_policy(
                &mut clip_policy_rx,
                move |policy| {
                    let (inst, name) = lock_unpoisoned(&peer_id_allow).clone();
                    policy.allows(&inst, &name)
                },
                move || {
                    sess_gone.is_closed() || epoch_gone.load(Ordering::Acquire) != peer_epoch
                },
                Duration::from_secs(1),
                move |mut clip_policy_rx| {
                    let sess_cb = sess_cb.clone();
                    let live_key = live_key.clone();
                    let peer_id = peer_id.clone();
                    let cb_state = cb_state.clone();
                    let cfg = cfg.clone();
                    let epoch_cb = epoch_cb.clone();
                    let emit = emit.clone();
                    async move {
                        let current_identity = || lock_unpoisoned(&peer_id).clone();
                        let (_, peer_label) = current_identity();
                        let Ok(cb) = Clipboard::open_with_cache(&sess_cb, &cb_state.cache_dir).await else {
                            emit(DaemonEvent::Log(format!(
                                "剪贴板通道未就绪 ({peer_label})，请确认对端已开启跨设备剪贴板；开启后将本机剪贴板同步关闭再打开即可重试。"
                            )));
                            return ClipPeerOutcome::WaitForToggle;
                        };
                        if sess_cb.is_closed() || epoch_cb.load(Ordering::Acquire) != peer_epoch {
                            let _ = cb.close().await;
                            return ClipPeerOutcome::Ended;
                        }
                        {
                            let (inst, name) = current_identity();
                            if !clip_policy_rx.borrow().allows(&inst, &name) {
                                let _ = cb.close().await;
                                return ClipPeerOutcome::Disabled;
                            }
                        }
                        let peer_gen = NEXT_CLIP_PEER_GEN.fetch_add(1, Ordering::Relaxed);
                        insert_cb_peer_under_live_key(
                            &cb_state.peers,
                            &live_key,
                            (peer_gen, peer_id.clone(), cb.clone()),
                        );
                        let _peer_guard = PeerClipboardGuard {
                            peers: cb_state.peers.clone(),
                            peer_gen,
                        };
                        emit(DaemonEvent::Log(format!(
                            "跨设备剪贴板通道已连接：{peer_label}"
                        )));

                        let mut incoming = cb.subscribe();
                        let mut outcome = ClipPeerOutcome::Ended;
                        loop {
                            let content = tokio::select! {
                                res = clip_policy_rx.changed() => {
                                    if res.is_err() {
                                        outcome = ClipPeerOutcome::SenderGone;
                                        break;
                                    }
                                    let (inst, name) = current_identity();
                                    if !clip_policy_rx.borrow().allows(&inst, &name) {
                                        outcome = ClipPeerOutcome::Disabled;
                                        break;
                                    }
                                    continue;
                                }
                                recv = incoming.recv() => match recv {
                                    Ok(content) => content,
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                        tracing::warn!(
                                            "clipboard events lagged ({peer_label}, skipped={skipped}); continuing"
                                        );
                                        continue;
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                },
                            };
                            if sess_cb.is_closed() || epoch_cb.load(Ordering::Acquire) != peer_epoch {
                                break;
                            }
                            let (peer_inst, peer_label) = current_identity();
                            if !clip_policy_rx.borrow().allows(&peer_inst, &peer_label) {
                                outcome = ClipPeerOutcome::Disabled;
                                break;
                            }
                            if let Some(text) = content.text {
                                let _clip_op = cb_state.clip_op_lock.lock().await;
                                if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                                    break;
                                }
                                if *lock_unpoisoned(&cb_state.last_text) == text {
                                    continue;
                                }
                                let (preview, meta) = clip_text_preview(&text);
                                let text_for_cb = text.clone();
                                let epoch_cb_w = epoch_cb.clone();
                                let cfg_w = cfg.clone();
                                let peer_inst_w = peer_inst.clone();
                                let peer_lbl_w = peer_label.clone();
                                let _in_flight = InFlightWriteGuard::new(
                                    cb_state.in_flight_writes.clone(),
                                    cb_state.write_gen.clone(),
                                );
                                let write_outcome = tokio::task::spawn_blocking(move || {
                                    let mut attempt = 0u8;
                                    loop {
                                        if epoch_cb_w.load(Ordering::Acquire) != peer_epoch
                                            || !lock_unpoisoned(&cfg_w)
                                                .clipboard_allows_peer(&peer_inst_w, &peer_lbl_w)
                                        {
                                            return ClipWriteOutcome::Cancelled;
                                        }
                                        let write_res = arboard::Clipboard::new().and_then(|mut sys_cb| {
                                            #[cfg(windows)]
                                            {
                                                use arboard::SetExtWindows;
                                                sys_cb
                                                    .set()
                                                    .exclude_from_monitoring()
                                                    .exclude_from_cloud()
                                                    .exclude_from_history()
                                                    .text(text_for_cb.clone())
                                            }
                                            #[cfg(not(windows))]
                                            {
                                                sys_cb.set_text(text_for_cb.clone())
                                            }
                                        });
                                        match write_res {
                                            Ok(()) => {
                                                #[cfg(windows)]
                                                let seq = Some(
                                                    // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                                                    unsafe { win_clip::GetClipboardSequenceNumber() },
                                                );
                                                #[cfg(not(windows))]
                                                let seq = None;
                                                return ClipWriteOutcome::Written { seq };
                                            }
                                            Err(err) => {
                                                let mapped = classify_arboard_error(err);
                                                if matches!(mapped, ClipWriteOutcome::Busy(_)) && attempt < 3 {
                                                    attempt += 1;
                                                    std::thread::sleep(Duration::from_millis(40));
                                                    continue;
                                                }
                                                return mapped;
                                            }
                                        }
                                    }
                                })
                                .await
                                .unwrap_or_else(|err| {
                                    ClipWriteOutcome::Failed(format!("剪贴板写入任务异常: {err}"))
                                });
                                if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                                    break;
                                }
                                if !clip_policy_rx.borrow().allows(&peer_inst, &peer_label) {
                                    outcome = ClipPeerOutcome::Disabled;
                                    break;
                                }
                                if apply_text_write_outcome(
                                    &cb_state.last_text,
                                    &cb_state.last_seq,
                                    &text,
                                    &write_outcome,
                                ) {
                                    emit(DaemonEvent::Log(format!(
                                        "已同步来自 {peer_label} 的文本剪贴板。"
                                    )));
                                    if lock_unpoisoned(&cfg).show_clipboard_popup {
                                        emit(DaemonEvent::ClipboardToast {
                                            direction: format!("{peer_label} → 电脑"),
                                            preview,
                                            kind: "text".into(),
                                            meta,
                                            thumb_path: None,
                                        });
                                    }
                                } else if let ClipWriteOutcome::Busy(err) | ClipWriteOutcome::Failed(err) = write_outcome {
                                    tracing::warn!("写入系统文本剪贴板失败: {err}");
                                }
                                // No phone-to-phone relay: inbound content only lands on this
                                // PC. The central watcher still broadcasts genuine local
                                // clipboard changes to every connected peer.
                            } else if let Some(first_img) = content.files.first()
                                && first_img.mime_type.starts_with("image/")
                            {
                                const MAX_CLIP_IMG_FILE_BYTES: u64 = 64 * 1024 * 1024;
                                #[cfg(windows)]
                                let seq_before_decode =
                                    // SAFETY: `GetClipboardSequenceNumber` takes no arguments.
                                    unsafe { win_clip::GetClipboardSequenceNumber() };
                                let img_path = first_img.path.clone();
                                let decoded = tokio::task::spawn_blocking(move || {
                                    let meta = std::fs::metadata(&img_path).ok()?;
                                    if meta.len() > MAX_CLIP_IMG_FILE_BYTES {
                                        tracing::warn!(
                                            "ignoring oversized inbound clipboard image ({} bytes)",
                                            meta.len()
                                        );
                                        return None;
                                    }
                                    let bytes = std::fs::read(&img_path).ok()?;
                                    let img = mi_core::common::decode_image_limited(&bytes).ok()?;
                                    let rgba = img.to_rgba8();
                                    let w = rgba.width();
                                    let h = rgba.height();
                                    let raw = rgba.into_raw();
                                    let digest = image_hash(w as usize, h as usize, &raw);
                                    Some((w, h, raw, digest, bytes.len() as u64))
                                })
                                .await
                                .ok()
                                .flatten();
                                let Some((w, h, raw, digest, byte_len)) = decoded else {
                                    continue;
                                };
                                let _clip_op = cb_state.clip_op_lock.lock().await;
                                #[cfg(windows)]
                                {
                                    // SAFETY: `GetClipboardSequenceNumber` takes no arguments.
                                    let seq_now = unsafe { win_clip::GetClipboardSequenceNumber() };
                                    if seq_before_decode != 0 && seq_now != seq_before_decode {
                                        tracing::debug!(
                                            "skipping stale inbound clipboard image: local clipboard changed during decode ({seq_before_decode} -> {seq_now})"
                                        );
                                        continue;
                                    }
                                }
                                if cb_state.last_img_hash.load(Ordering::Acquire) == digest {
                                    continue;
                                }
                                if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                                    break;
                                }
                                if !clip_policy_rx.borrow().allows(&peer_inst, &peer_label) {
                                    outcome = ClipPeerOutcome::Disabled;
                                    break;
                                }
                                let epoch_cb_w = epoch_cb.clone();
                                let cfg_w = cfg.clone();
                                let peer_inst_w = peer_inst.clone();
                                let peer_lbl_w = peer_label.clone();
                                let _in_flight = InFlightWriteGuard::new(
                                    cb_state.in_flight_writes.clone(),
                                    cb_state.write_gen.clone(),
                                );
                                let write_outcome = tokio::task::spawn_blocking(move || {
                                    let mut attempt = 0u8;
                                    loop {
                                        if epoch_cb_w.load(Ordering::Acquire) != peer_epoch
                                            || !lock_unpoisoned(&cfg_w)
                                                .clipboard_allows_peer(&peer_inst_w, &peer_lbl_w)
                                        {
                                            return ClipWriteOutcome::Cancelled;
                                        }
                                        let data = arboard::ImageData {
                                            width: w as usize,
                                            height: h as usize,
                                            bytes: std::borrow::Cow::Borrowed(raw.as_slice()),
                                        };
                                        let write_res = arboard::Clipboard::new().and_then(|mut sys_cb| {
                                            #[cfg(windows)]
                                            {
                                                use arboard::SetExtWindows;
                                                sys_cb
                                                    .set()
                                                    .exclude_from_monitoring()
                                                    .exclude_from_cloud()
                                                    .exclude_from_history()
                                                    .image(data)
                                            }
                                            #[cfg(not(windows))]
                                            {
                                                sys_cb.set_image(data)
                                            }
                                        });
                                        match write_res {
                                            Ok(()) => {
                                                #[cfg(windows)]
                                                let seq = {
                                                    // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                                                    let seq_written = unsafe { win_clip::GetClipboardSequenceNumber() };
                                                    win_clip::ensure_exclusion_formats(seq_written);
                                                    // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                                                    Some(unsafe { win_clip::GetClipboardSequenceNumber() })
                                                };
                                                #[cfg(not(windows))]
                                                let seq = None;
                                                return ClipWriteOutcome::Written { seq };
                                            }
                                            Err(err) => {
                                                let mapped = classify_arboard_error(err);
                                                if matches!(mapped, ClipWriteOutcome::Busy(_)) && attempt < 3 {
                                                    attempt += 1;
                                                    std::thread::sleep(Duration::from_millis(40));
                                                    continue;
                                                }
                                                return mapped;
                                            }
                                        }
                                    }
                                })
                                .await
                                .unwrap_or_else(|err| {
                                    ClipWriteOutcome::Failed(format!("图片剪贴板写入任务异常: {err}"))
                                });
                                if epoch_cb.load(Ordering::Acquire) != peer_epoch {
                                    break;
                                }
                                if !clip_policy_rx.borrow().allows(&peer_inst, &peer_label) {
                                    outcome = ClipPeerOutcome::Disabled;
                                    break;
                                }
                                if apply_image_write_outcome(
                                    &cb_state.last_text,
                                    &cb_state.last_img_hash,
                                    &cb_state.last_seq,
                                    digest,
                                    &write_outcome,
                                ) {
                                    emit(DaemonEvent::Log(format!(
                                        "已同步来自 {peer_label} 的图片剪贴板。"
                                    )));
                                    if lock_unpoisoned(&cfg).show_clipboard_popup {
                                        emit(DaemonEvent::ClipboardToast {
                                            direction: format!("{peer_label} → 电脑"),
                                            preview: format!("图片 · {w}×{h}"),
                                            kind: "image".into(),
                                            meta: format!("{} · 已写入系统剪贴板", format_bytes(byte_len)),
                                            thumb_path: Some(first_img.path.to_string_lossy().into_owned()),
                                        });
                                    }
                                } else if let ClipWriteOutcome::Busy(err) | ClipWriteOutcome::Failed(err) = write_outcome {
                                    tracing::warn!("写入系统图片剪贴板失败: {err}");
                                }
                                // No phone-to-phone relay (see the text branch above).
                            } else if !content.files.is_empty() {
                                let count = content.files.len();
                                let first_name = content.files[0]
                                    .path
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| "文件".into());
                                emit(DaemonEvent::Log(format!(
                                    "收到来自 {peer_label} 的 {count} 个剪贴板文件。"
                                )));
                                if lock_unpoisoned(&cfg).show_clipboard_popup {
                                    emit(DaemonEvent::ClipboardToast {
                                        direction: format!("{peer_label} → 电脑"),
                                        preview: if count > 1 {
                                            format!("{first_name} 等 {count} 个文件")
                                        } else {
                                            first_name
                                        },
                                        kind: "file".into(),
                                        meta: "已接收至剪贴板缓存".into(),
                                        thumb_path: None,
                                    });
                                }
                            }
                        }

                        // Unregister before closing so the central watcher stops targeting
                        // this peer immediately; `close` then deactivates the channel on the
                        // phone (`set_clipboard_active(false)`) and stops in-flight fetches.
                        // Dropping `incoming` with `cb` discards anything still queued.
                        drop(_peer_guard);
                        let _ = cb.close().await;
                        outcome

                    }
                },
            )
            .await;
        }
    });

    (receive_task, cb_task)
}

enum LocalClipSnapshot {
    #[cfg(windows)]
    Sensitive,
    #[cfg(windows)]
    Retry,
    Empty,
    Text(String),
    Image {
        width: u32,
        height: u32,
        digest: u64,
        raw: Vec<u8>,
    },
}

#[cfg(any(windows, test))]
fn retry_delayed_image(state: &mut (u32, u8), seq: u32) -> bool {
    if state.0 != seq {
        *state = (seq, 0);
    }
    if state.1 >= 2 {
        return false;
    }
    state.1 += 1;
    true
}

/// Single centralized OS clipboard watcher broadcasting changes to every connected peer.
async fn central_clipboard_watcher_loop<F>(
    cb_state: SharedClipboardState,
    cfg: Arc<Mutex<AppConfig>>,
    account_epoch_shared: Arc<AtomicU64>,
    emit: F,
) where
    F: Fn(DaemonEvent) + Send + Sync + Clone + 'static,
{
    #[cfg(windows)]
    let poll_ms = 600;
    #[cfg(not(windows))]
    let poll_ms = 1400;

    let mut was_sync_enabled = lock_unpoisoned(&cfg).clipboard_sync_enabled;
    #[cfg(windows)]
    let mut delayed_image = (0u32, 0u8);
    let mut had_peers = false;
    let mut poll = tokio::time::interval(Duration::from_millis(poll_ms));
    loop {
        poll.tick().await;
        let sync_enabled = lock_unpoisoned(&cfg).clipboard_sync_enabled;
        if !sync_enabled {
            was_sync_enabled = false;
            had_peers = false;
            continue;
        }
        if should_baseline_on_sync_enable(was_sync_enabled, sync_enabled) {
            was_sync_enabled = true;
            had_peers = false;
            cb_state.reset_baseline();
            continue;
        }
        let _clip_op = cb_state.clip_op_lock.lock().await;
        if cb_state.in_flight_writes.load(Ordering::Acquire) > 0 {
            continue;
        }
        let start_write_gen = cb_state.write_gen.load(Ordering::Acquire);
        let watch_epoch = account_epoch_shared.load(Ordering::Acquire);
        let targets: Vec<(String, String, Clipboard)> = lock_unpoisoned(&cb_state.peers)
            .values()
            .map(|(_, peer_id, cb)| {
                let (inst, name) = lock_unpoisoned(peer_id).clone();
                (inst, name, cb.clone())
            })
            .collect();
        if targets.is_empty() {
            // Keep baseline tracking fresh while no peer is attached so items
            // copied before the first device connects are never broadcast (H-07).
            had_peers = false;
            cb_state.reset_baseline();
            continue;
        }
        if !had_peers {
            had_peers = true;
            cb_state.reset_baseline();
            continue;
        }
        #[cfg(windows)]
        let (prev_seq, cur_seq) = {
            let prev = cb_state.last_seq.load(Ordering::Acquire);
            // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
            let seq = unsafe { win_clip::GetClipboardSequenceNumber() };
            if seq != 0 && seq == prev {
                continue;
            }
            (prev, seq)
        };
        let snap = tokio::task::spawn_blocking(move || -> LocalClipSnapshot {
            #[cfg(windows)]
            {
                match win_clip::check_sensitivity() {
                    win_clip::ClipboardSensitivity::SkipSensitive => {
                        return LocalClipSnapshot::Sensitive;
                    }
                    win_clip::ClipboardSensitivity::Retry => {
                        return LocalClipSnapshot::Retry;
                    }
                    win_clip::ClipboardSensitivity::Allow => {}
                }
                // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
                if unsafe { win_clip::GetClipboardSequenceNumber() } != cur_seq {
                    return LocalClipSnapshot::Retry;
                }
            }
            let Ok(mut sys_cb) = arboard::Clipboard::new() else {
                #[cfg(windows)]
                return LocalClipSnapshot::Retry;
                #[cfg(not(windows))]
                return LocalClipSnapshot::Empty;
            };
            let read = {
                #[cfg(windows)]
                {
                    let has_win_img = win_clip::has_image_format();
                    match sys_cb.get_text() {
                        Ok(txt)
                            if !txt.is_empty()
                                && !(has_win_img && looks_like_single_image_path(&txt)) =>
                        {
                            LocalClipSnapshot::Text(txt)
                        }
                        Err(arboard::Error::ClipboardOccupied) => {
                            return LocalClipSnapshot::Retry;
                        }
                        _ => match win_clip::read_clipboard_image() {
                            win_clip::WinClipImageRead::Image { width, height, raw } => {
                                let digest = image_hash(width as usize, height as usize, &raw);
                                LocalClipSnapshot::Image {
                                    width,
                                    height,
                                    digest,
                                    raw,
                                }
                            }
                            win_clip::WinClipImageRead::Retry => {
                                return LocalClipSnapshot::Retry;
                            }
                            win_clip::WinClipImageRead::Empty => match sys_cb.get_image() {
                                Ok(img) => {
                                    let raw = img.bytes.into_owned();
                                    let digest = image_hash(img.width, img.height, &raw);
                                    LocalClipSnapshot::Image {
                                        width: img.width as u32,
                                        height: img.height as u32,
                                        digest,
                                        raw,
                                    }
                                }
                                Err(arboard::Error::ClipboardOccupied) => {
                                    return LocalClipSnapshot::Retry;
                                }
                                Err(_) => LocalClipSnapshot::Empty,
                            },
                        },
                    }
                }
                #[cfg(not(windows))]
                {
                    match sys_cb.get_text() {
                        Ok(txt) if !txt.is_empty() => LocalClipSnapshot::Text(txt),
                        Err(arboard::Error::ClipboardOccupied) => {
                            return LocalClipSnapshot::Empty;
                        }
                        _ => match sys_cb.get_image() {
                            Ok(img) => {
                                let raw = img.bytes.into_owned();
                                let digest = image_hash(img.width, img.height, &raw);
                                LocalClipSnapshot::Image {
                                    width: img.width as u32,
                                    height: img.height as u32,
                                    digest,
                                    raw,
                                }
                            }
                            Err(arboard::Error::ClipboardOccupied) => {
                                return LocalClipSnapshot::Empty;
                            }
                            Err(_) => LocalClipSnapshot::Empty,
                        },
                    }
                }
            };
            #[cfg(windows)]
            // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
            if unsafe { win_clip::GetClipboardSequenceNumber() } != cur_seq {
                return LocalClipSnapshot::Retry;
            }
            read
        })
        .await
        .unwrap_or(LocalClipSnapshot::Empty);
        if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
            || !lock_unpoisoned(&cfg).clipboard_sync_enabled
            || cb_state.in_flight_writes.load(Ordering::Acquire) > 0
            || cb_state.write_gen.load(Ordering::Acquire) != start_write_gen
        {
            continue;
        }
        #[cfg(not(windows))]
        if cb_state.baseline_pending.swap(false, Ordering::AcqRel) {
            match snap {
                LocalClipSnapshot::Text(txt) => {
                    *lock_unpoisoned(&cb_state.last_text) = txt;
                }
                LocalClipSnapshot::Image { digest, .. } => {
                    cb_state.last_img_hash.store(digest, Ordering::Release);
                    *lock_unpoisoned(&cb_state.last_text) = String::new();
                }
                LocalClipSnapshot::Empty => {}
            }
            continue;
        }
        #[cfg(windows)]
        {
            if matches!(snap, LocalClipSnapshot::Retry) {
                continue;
            }
            if matches!(snap, LocalClipSnapshot::Empty)
                && win_clip::has_image_format()
                && retry_delayed_image(&mut delayed_image, cur_seq)
            {
                continue;
            }
            // Abort if an inbound clipboard write raced while reading the OS
            // clipboard so stale text is never broadcast back to peers (M-11).
            if cb_state
                .last_seq
                .compare_exchange(prev_seq, cur_seq, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            if matches!(snap, LocalClipSnapshot::Sensitive) {
                // Clear dedup baseline so re-copying an earlier non-sensitive item
                // afterwards is never swallowed (C-03).
                *lock_unpoisoned(&cb_state.last_text) = String::new();
                *lock_unpoisoned(&cb_state.last_oversized_text_sig) = None;
                cb_state.last_img_hash.store(0, Ordering::Release);
                tracing::debug!("skipping sensitive clipboard item (exclusion marker present)");
                continue;
            }
        }
        const MAX_OUTBOUND_CLIP_TEXT_BYTES: usize = 8 * 1024 * 1024;
        const MAX_OUTBOUND_CLIP_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
        match snap {
            LocalClipSnapshot::Text(txt) => {
                if txt.len() > MAX_OUTBOUND_CLIP_TEXT_BYTES {
                    // Store signature in a dedicated field so non-Windows polling does
                    // not spam logs every 1.4s and user text can never collide (R-F2, R2-F1).
                    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                    for &b in txt.as_bytes() {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0100_0000_01b3);
                    }
                    let sig = Some((txt.len(), h));
                    let mut last_sig = lock_unpoisoned(&cb_state.last_oversized_text_sig);
                    if *last_sig != sig {
                        *last_sig = sig;
                        drop(last_sig);
                        *lock_unpoisoned(&cb_state.last_text) = String::new();
                        tracing::warn!(
                            "skipping oversized outbound clipboard text ({} bytes > 8 MiB limit)",
                            txt.len()
                        );
                        emit(DaemonEvent::Log(
                            "剪贴板文本超过 8 MiB 上限，已跳过跨设备同步。".into(),
                        ));
                    }
                    continue;
                }
                *lock_unpoisoned(&cb_state.last_oversized_text_sig) = None;
                #[cfg(windows)]
                let changed = cur_seq != prev_seq || *lock_unpoisoned(&cb_state.last_text) != txt;
                #[cfg(not(windows))]
                let changed = *lock_unpoisoned(&cb_state.last_text) != txt;
                if changed {
                    let mut eligible_count = 0usize;
                    let mut sent_names = Vec::new();
                    for (inst, name, cb) in &targets {
                        if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
                            || cb_state.in_flight_writes.load(Ordering::Acquire) > 0
                            || cb_state.write_gen.load(Ordering::Acquire) != start_write_gen
                        {
                            break;
                        }
                        if !lock_unpoisoned(&cfg).clipboard_allows_peer(inst, name) {
                            continue;
                        }
                        eligible_count += 1;
                        if cb.send_text(&txt).await.is_ok() {
                            sent_names.push(name.clone());
                        }
                    }
                    // Commit dedup state only when ALL eligible peers succeeded AND no
                    // inbound clipboard write raced during the send (C-01, M-11, M-12).
                    let raced_inbound = cb_state.in_flight_writes.load(Ordering::Acquire) > 0
                        || cb_state.write_gen.load(Ordering::Acquire) != start_write_gen;
                    if !sent_names.is_empty() && !raced_inbound {
                        if sent_names.len() == eligible_count {
                            *lock_unpoisoned(&cb_state.last_text) = txt.clone();
                        } else {
                            // Partial delivery: clear text dedup so re-copying retries failed peers.
                            *lock_unpoisoned(&cb_state.last_text) = String::new();
                        }
                        let target_label = if sent_names.len() == 1 {
                            sent_names[0].clone()
                        } else {
                            format!("{} 台设备", sent_names.len())
                        };
                        emit(DaemonEvent::Log(format!(
                            "已同步文本剪贴板至 {target_label}。"
                        )));
                        if lock_unpoisoned(&cfg).show_clipboard_popup {
                            let (preview, meta) = clip_text_preview(&txt);
                            emit(DaemonEvent::ClipboardToast {
                                direction: format!("电脑 → {target_label}"),
                                preview,
                                kind: "text".into(),
                                meta,
                                thumb_path: None,
                            });
                        }
                    } else if eligible_count > 0 {
                        #[cfg(windows)]
                        let _ = cb_state.last_seq.compare_exchange(
                            cur_seq,
                            prev_seq,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                }
            }
            LocalClipSnapshot::Image {
                width: w,
                height: he,
                digest,
                raw,
            } if {
                #[cfg(windows)]
                {
                    cur_seq != prev_seq || digest != cb_state.last_img_hash.load(Ordering::Acquire)
                }
                #[cfg(not(windows))]
                {
                    digest != cb_state.last_img_hash.load(Ordering::Acquire)
                }
            } =>
            {
                if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
                    || !lock_unpoisoned(&cfg).clipboard_sync_enabled
                {
                    continue;
                }
                let outbound_dir = cb_state.outbound_dir.clone();
                let epoch_save = account_epoch_shared.clone();
                let saved = tokio::task::spawn_blocking(move || {
                    if epoch_save.load(Ordering::Acquire) != watch_epoch {
                        return None;
                    }
                    let _ = std::fs::create_dir_all(&outbound_dir);
                    let final_path = outbound_dir.join(format!("clip-{digest}.png"));
                    let tmp_path = outbound_dir
                        .join(format!("clip-{digest}-{}.tmp.png", uuid::Uuid::new_v4()));
                    let buf = image::RgbaImage::from_raw(w, he, raw)?;
                    if buf.save(&tmp_path).is_err() {
                        let _ = std::fs::remove_file(&tmp_path);
                        return None;
                    }
                    if epoch_save.load(Ordering::Acquire) != watch_epoch {
                        let _ = std::fs::remove_file(&tmp_path);
                        return None;
                    }
                    let byte_len = std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
                    if byte_len > MAX_OUTBOUND_CLIP_IMAGE_BYTES {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Some((None, byte_len));
                    }
                    if std::fs::rename(&tmp_path, &final_path).is_err() {
                        let _ = std::fs::remove_file(&tmp_path);
                        return None;
                    }
                    mi_core::clipboard::prune_cache_dir_with_protect(
                        &outbound_dir,
                        Some(&final_path),
                    );
                    Some((Some(final_path), byte_len))
                })
                .await
                .ok()
                .flatten();
                if let Some((None, byte_len)) = saved {
                    // Commit image digest and clear text baselines so non-Windows polling
                    // does not re-encode PNG every 1.4s and re-copying old text works (R-F2).
                    cb_state.last_img_hash.store(digest, Ordering::Release);
                    *lock_unpoisoned(&cb_state.last_text) = String::new();
                    *lock_unpoisoned(&cb_state.last_oversized_text_sig) = None;
                    tracing::warn!(
                        "skipping oversized outbound clipboard image ({byte_len} bytes > 64 MiB limit)"
                    );
                    emit(DaemonEvent::Log(
                        "剪贴板图片超过 64 MiB 上限，已跳过跨设备同步。".into(),
                    ));
                    continue;
                }
                if let Some((Some(tmp), byte_len)) = saved {
                    let mut eligible_count = 0usize;
                    let mut sent_names = Vec::new();
                    for (inst, name, cb) in &targets {
                        if account_epoch_shared.load(Ordering::Acquire) != watch_epoch
                            || cb_state.in_flight_writes.load(Ordering::Acquire) > 0
                            || cb_state.write_gen.load(Ordering::Acquire) != start_write_gen
                        {
                            break;
                        }
                        if !lock_unpoisoned(&cfg).clipboard_allows_peer(inst, name) {
                            continue;
                        }
                        eligible_count += 1;
                        if cb
                            .publish(&ClipboardContent {
                                text: None,
                                html: None,
                                files: vec![ClipboardFile {
                                    path: tmp.clone(),
                                    mime_type: "image/png".into(),
                                }],
                            })
                            .await
                            .is_ok()
                        {
                            sent_names.push(name.clone());
                        }
                    }
                    let raced_inbound = cb_state.in_flight_writes.load(Ordering::Acquire) > 0
                        || cb_state.write_gen.load(Ordering::Acquire) != start_write_gen;
                    if !sent_names.is_empty() && !raced_inbound {
                        // Commit image dedup state only when ALL eligible peers succeeded (C-01).
                        if sent_names.len() == eligible_count {
                            cb_state.last_img_hash.store(digest, Ordering::Release);
                        } else {
                            cb_state.last_img_hash.store(0, Ordering::Release);
                        }
                        *lock_unpoisoned(&cb_state.last_text) = String::new();
                        let target_label = if sent_names.len() == 1 {
                            sent_names[0].clone()
                        } else {
                            format!("{} 台设备", sent_names.len())
                        };
                        emit(DaemonEvent::Log(format!(
                            "已同步图片剪贴板至 {target_label}。"
                        )));
                        if lock_unpoisoned(&cfg).show_clipboard_popup {
                            emit(DaemonEvent::ClipboardToast {
                                direction: format!("电脑 → {target_label}"),
                                preview: format!("图片 · {w}×{he}"),
                                kind: "image".into(),
                                meta: format!("{} · 已同步至对端", format_bytes(byte_len)),
                                thumb_path: Some(tmp.to_string_lossy().into_owned()),
                            });
                        }
                    } else if eligible_count > 0 {
                        #[cfg(windows)]
                        let _ = cb_state.last_seq.compare_exchange(
                            cur_seq,
                            prev_seq,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                } else {
                    #[cfg(windows)]
                    let _ = cb_state.last_seq.compare_exchange(
                        cur_seq,
                        prev_seq,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
            }
            LocalClipSnapshot::Empty => {
                // Non-text/non-image copy (e.g. Explorer file copy): clear dedup baseline so
                // re-copying the previous text/image afterwards is never swallowed (C-03).
                *lock_unpoisoned(&cb_state.last_text) = String::new();
                *lock_unpoisoned(&cb_state.last_oversized_text_sig) = None;
                cb_state.last_img_hash.store(0, Ordering::Release);
            }
            _ => {}
        }
    }
}

fn map_transfer_event(direction: &str, ev: &TransferEvent, show_popup: bool) -> TransferSnapshot {
    match ev {
        TransferEvent::Preparing => TransferSnapshot {
            direction: direction.into(),
            filename: "正在准备…".into(),
            transferred: 0,
            total: 1,
            status: "准备中".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::WaitingForIncoming => TransferSnapshot {
            direction: direction.into(),
            filename: "等待对端发送".into(),
            transferred: 0,
            total: 1,
            status: "等待中".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::WaitingForPhone => TransferSnapshot {
            direction: direction.into(),
            filename: "等待对端确认接收…".into(),
            transferred: 0,
            total: 1,
            status: "等待确认".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::Offer(files) => TransferSnapshot {
            direction: direction.into(),
            filename: files
                .first()
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "文件".into()),
            transferred: 0,
            total: files.iter().map(|f| f.size).sum::<u64>().max(1),
            status: format!("共 {} 个文件", files.len()),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::Progress {
            filename,
            transferred,
            total,
            file_index,
            file_count,
        } => TransferSnapshot {
            direction: direction.into(),
            filename: filename.clone(),
            transferred: *transferred,
            total: (*total).max(1),
            status: format!("正在传输 ({file_index}/{file_count})"),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::FileComplete(f) => TransferSnapshot {
            direction: direction.into(),
            filename: f.info.name.clone(),
            transferred: f.info.size,
            total: f.info.size.max(1),
            status: "文件已完成".into(),
            done: false,
            failed: false,
            show_popup,
        },
        TransferEvent::Complete(s) => TransferSnapshot {
            direction: direction.into(),
            filename: format!("已完成 {} 个文件", s.files.len()),
            transferred: s.bytes,
            total: s.bytes.max(1),
            status: "传输完成".into(),
            done: true,
            failed: false,
            show_popup,
        },
        TransferEvent::Cancelled => TransferSnapshot {
            direction: direction.into(),
            filename: "已取消".into(),
            transferred: 0,
            total: 1,
            status: "已取消".into(),
            done: true,
            failed: true,
            show_popup,
        },
        TransferEvent::Failed(e) => TransferSnapshot {
            direction: direction.into(),
            filename: "传输失败".into(),
            transferred: 0,
            total: 1,
            status: e.clone(),
            done: true,
            failed: true,
            show_popup,
        },
    }
}

fn clip_text_preview(text: &str) -> (String, String) {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let total_chars = normalized.chars().count();
    let lines: Vec<&str> = normalized
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let joined = if lines.is_empty() {
        normalized.trim().to_string()
    } else if lines.len() <= 3 {
        lines.join("\n")
    } else {
        format!("{}\n{}\n{}…", lines[0], lines[1], lines[2])
    };
    let chars: Vec<char> = joined.chars().collect();
    let preview = if chars.len() <= 140 {
        joined
    } else {
        let head: String = chars[..139].iter().collect();
        format!("{head}…")
    };
    let line_note = if lines.len() > 1 {
        format!("共 {total_chars} 字符 · {} 行", lines.len())
    } else {
        format!("共 {total_chars} 字符")
    };
    (preview, line_note)
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn image_hash(width: usize, height: usize, bytes: &[u8]) -> u64 {
    // Fast full-buffer 64-bit FNV-1a mixing 8-byte words + tail bytes so identical-resolution
    // screenshots differing only in the middle never collide.
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = FNV_OFFSET;
    for v in [width as u64, height as u64, bytes.len() as u64] {
        h ^= v;
        h = h.wrapping_mul(FNV_PRIME);
    }
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for chunk in chunks {
        h ^= u64::from_le_bytes(*chunk);
        h = h.wrapping_mul(FNV_PRIME);
    }
    for &b in remainder {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// Returns `true` when `txt` is a single local image file path (e.g. placed on the
/// clipboard alongside `"PNG"`/`CF_DIB` by screenshot tools like PixPin / Snipaste).
#[cfg_attr(not(windows), allow(dead_code))]
fn looks_like_single_image_path(txt: &str) -> bool {
    let trimmed = txt.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_image_ext = lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".bmp");
    if !is_image_ext {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let has_win_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    has_win_drive
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with('/')
        || lower.starts_with("file:///")
}

/// Prepends a 14-byte `BITMAPFILEHEADER` to a raw Windows `CF_DIB` / `CF_DIBV5` payload
/// so `image::load_from_memory` can decode 24bpp/32bpp/BI_BITFIELDS/top-down DIBs cleanly.
#[cfg_attr(not(windows), allow(dead_code))]
fn wrap_dib_as_bmp(dib: &[u8]) -> Option<Vec<u8>> {
    if dib.len() < 40 {
        return None;
    }
    let header_size = u32::from_le_bytes(dib[0..4].try_into().ok()?) as usize;
    if header_size < 40 || header_size > dib.len() {
        return None;
    }
    let bit_count = u16::from_le_bytes(dib[14..16].try_into().ok()?);
    let compression = u32::from_le_bytes(dib[16..20].try_into().ok()?);
    let colors_used = u32::from_le_bytes(dib[32..36].try_into().ok()?) as usize;

    let palette_entries = if colors_used > 0 {
        colors_used
    } else if bit_count <= 8 {
        1usize << bit_count
    } else {
        0
    };
    let palette_bytes = palette_entries.checked_mul(4)?;
    // For BITMAPINFOHEADER (40 bytes) with BI_BITFIELDS (3), 3 DWORD color masks follow
    // immediately after the 40-byte header; V4/V5 headers already embed the masks.
    let extra_masks = if header_size == 40 && compression == 3 {
        12
    } else {
        0
    };
    let pixel_offset = 14usize
        .checked_add(header_size)?
        .checked_add(extra_masks)?
        .checked_add(palette_bytes)?;
    let total_size = 14usize.checked_add(dib.len())?;
    if pixel_offset > total_size || total_size > u32::MAX as usize {
        return None;
    }

    let mut bmp = Vec::with_capacity(total_size);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(total_size as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(pixel_offset as u32).to_le_bytes());
    bmp.extend_from_slice(dib);
    Some(bmp)
}

/// Qt/GDI screenshot tools (e.g. PixPin, Snipaste) often write 32bpp `CF_DIB` (`BI_RGB`)
/// with the unused 4th byte set to `0x00`. If every pixel's alpha is `0`, treat the frame
/// as opaque (`0xFF`) so the synced PNG is never blank/transparent.
#[cfg_attr(not(windows), allow(dead_code))]
fn fix_all_zero_alpha(rgba: &mut [u8]) {
    let (pixels, _) = rgba.as_chunks_mut::<4>();
    if !pixels.is_empty() && pixels.iter().all(|px| px[3] == 0) {
        for px in pixels {
            px[3] = 255;
        }
    }
}

#[cfg(windows)]
mod win_clip {
    use core::ffi::c_void;
    use std::sync::OnceLock;

    const GMEM_MOVEABLE: u32 = 0x0002;
    const CF_DIB: u32 = 8;
    const CF_HDROP: u32 = 15;
    const CF_DIBV5: u32 = 17;
    const MAX_WIN_CLIP_IMAGE_RAW_BYTES: usize = 48 * 1024 * 1024;
    const MAX_WIN_CLIP_IMAGE_DIM: u32 = 12_000;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn DragQueryFileW(h_drop: isize, i_file: u32, lpsz_file: *mut u16, cch: u32) -> u32;
    }

    pub(super) enum WinClipImageRead {
        Image {
            width: u32,
            height: u32,
            raw: Vec<u8>,
        },
        Empty,
        Retry,
    }

    fn fmt_png() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "PNG")
    }

    pub(super) fn has_image_format() -> bool {
        is_available(fmt_png()) || is_available(CF_DIBV5) || is_available(CF_DIB)
    }

    /// Requires an active `OpenClipboard` lock held by the caller.
    unsafe fn copy_clipboard_hglobal(fmt: u32) -> Option<Vec<u8>> {
        // SAFETY: Caller holds `OpenClipboard`.
        let h = unsafe { GetClipboardData(fmt) };
        if h == 0 {
            return None;
        }
        // SAFETY: `h` is a valid clipboard HGLOBAL until `CloseClipboard`.
        let size = unsafe { GlobalSize(h) };
        if size == 0 || size > MAX_WIN_CLIP_IMAGE_RAW_BYTES {
            return None;
        }
        // SAFETY: `h` is locked for the duration of the copy and always unlocked.
        let ptr = unsafe { GlobalLock(h) };
        if ptr.is_null() {
            return None;
        }
        let mut out = vec![0u8; size];
        // SAFETY: `ptr` is readable for `size` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(ptr as *const u8, out.as_mut_ptr(), size);
            GlobalUnlock(h);
        }
        Some(out)
    }

    /// Requires an active `OpenClipboard` lock held by the caller.
    unsafe fn single_hdrop_image_path() -> Option<std::path::PathBuf> {
        // SAFETY: Caller holds `OpenClipboard`.
        let h = unsafe { GetClipboardData(CF_HDROP) };
        if h == 0 {
            return None;
        }
        // SAFETY: Querying file count with `i_file = 0xFFFF_FFFF`.
        let count = unsafe { DragQueryFileW(h, 0xFFFF_FFFF, std::ptr::null_mut(), 0) };
        if count != 1 {
            return None;
        }
        // SAFETY: Querying UTF-16 length of the single file path.
        let len = unsafe { DragQueryFileW(h, 0, std::ptr::null_mut(), 0) };
        if len == 0 || len > 4096 {
            return None;
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        // SAFETY: `buf` has capacity `len + 1` UTF-16 code units.
        let written = unsafe { DragQueryFileW(h, 0, buf.as_mut_ptr(), len + 1) };
        if written == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..written as usize]);
        let path = std::path::PathBuf::from(&s);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())?;
        if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "bmp") {
            Some(path)
        } else {
            None
        }
    }

    fn decode_image_bytes(bytes: &[u8], repair_zero_alpha: bool) -> Option<(u32, u32, Vec<u8>)> {
        let img = image::load_from_memory(bytes).ok()?;
        let rgba = img.to_rgba8();
        let (w, h) = rgba.dimensions();
        if w == 0 || h == 0 || w > MAX_WIN_CLIP_IMAGE_DIM || h > MAX_WIN_CLIP_IMAGE_DIM {
            return None;
        }
        let mut raw = rgba.into_raw();
        if repair_zero_alpha {
            super::fix_all_zero_alpha(&mut raw);
        }
        Some((w, h, raw))
    }

    /// Reads screenshot / image data from the Windows clipboard across `"PNG"`,
    /// `CF_DIBV5`, `CF_DIB`, and single-image-file `CF_HDROP` formats (Issues #34/#35).
    pub(super) fn read_clipboard_image() -> WinClipImageRead {
        let png_fmt = fmt_png();
        // Each advertised format can be corrupt or delayed independently. Copy
        // one at a time, release the clipboard before decoding, and never mix
        // data from two different clipboard generations.
        let seq = unsafe { GetClipboardSequenceNumber() };
        for format in [png_fmt, CF_DIBV5, CF_DIB, CF_HDROP] {
            if format == 0 || !is_available(format) {
                continue;
            }
            if unsafe { OpenClipboard(0) } == 0 {
                return WinClipImageRead::Retry;
            }
            let guard = ClipboardOpenGuard;
            if unsafe { GetClipboardSequenceNumber() } != seq {
                return WinClipImageRead::Retry;
            }
            let decoded = if format == CF_HDROP {
                let path = unsafe { single_hdrop_image_path() };
                drop(guard);
                path.and_then(|path| {
                    let meta = std::fs::metadata(&path).ok()?;
                    if !meta.is_file()
                        || meta.len() == 0
                        || meta.len() > MAX_WIN_CLIP_IMAGE_RAW_BYTES as u64
                    {
                        return None;
                    }
                    use std::io::Read;
                    let mut bytes = Vec::new();
                    std::fs::File::open(path)
                        .ok()?
                        .take(MAX_WIN_CLIP_IMAGE_RAW_BYTES as u64 + 1)
                        .read_to_end(&mut bytes)
                        .ok()?;
                    if bytes.len() > MAX_WIN_CLIP_IMAGE_RAW_BYTES {
                        return None;
                    }
                    decode_image_bytes(&bytes, false)
                })
            } else {
                let bytes = unsafe { copy_clipboard_hglobal(format) };
                drop(guard);
                bytes.and_then(|bytes| {
                    if format == png_fmt {
                        decode_image_bytes(&bytes, false)
                    } else {
                        super::wrap_dib_as_bmp(&bytes)
                            .and_then(|bmp| decode_image_bytes(&bmp, true))
                    }
                })
            };
            if let Some((width, height, raw)) = decoded {
                return WinClipImageRead::Image { width, height, raw };
            }
        }
        WinClipImageRead::Empty
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        pub(super) fn GetClipboardSequenceNumber() -> u32;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
        fn IsClipboardFormatAvailable(format: u32) -> i32;
        fn OpenClipboard(hwnd_new_owner: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(u_format: u32) -> isize;
        fn SetClipboardData(u_format: u32, h_mem: isize) -> isize;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> isize;
        fn GlobalFree(h_mem: isize) -> isize;
        fn GlobalLock(h_mem: isize) -> *mut c_void;
        fn GlobalUnlock(h_mem: isize) -> i32;
        fn GlobalSize(h_mem: isize) -> usize;
    }

    struct ClipboardOpenGuard;
    impl Drop for ClipboardOpenGuard {
        fn drop(&mut self) {
            // SAFETY: Constructed only after `OpenClipboard(0)` returned nonzero.
            unsafe {
                CloseClipboard();
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum ClipboardSensitivity {
        Allow,
        SkipSensitive,
        Retry,
    }

    fn format_id(slot: &'static OnceLock<u32>, name: &str) -> u32 {
        *slot.get_or_init(|| {
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
            unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
        })
    }

    fn fmt_exclude_monitor() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "ExcludeClipboardContentFromMonitorProcessing")
    }

    fn fmt_can_history() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "CanIncludeInClipboardHistory")
    }

    fn fmt_can_cloud() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "CanUploadToCloudClipboard")
    }

    fn fmt_viewer_ignore() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        format_id(&FMT, "Clipboard Viewer Ignore")
    }

    fn is_available(fmt: u32) -> bool {
        // SAFETY: `IsClipboardFormatAvailable` does not require an open clipboard.
        fmt != 0 && unsafe { IsClipboardFormatAvailable(fmt) } != 0
    }

    /// Requires an active `OpenClipboard` lock held by the caller.
    unsafe fn format_dword_disallowed(fmt: u32) -> bool {
        // SAFETY: Caller holds `OpenClipboard`; returned handle is owned by the clipboard.
        let h = unsafe { GetClipboardData(fmt) };
        if h == 0 {
            return true;
        }
        // SAFETY: `h` is a non-null clipboard HGLOBAL valid until `CloseClipboard`.
        let size = unsafe { GlobalSize(h) };
        if size < 4 {
            return true;
        }
        // SAFETY: `h` is valid; lock and copy 4 bytes within `size >= 4`, then unlock.
        let ptr = unsafe { GlobalLock(h) };
        if ptr.is_null() {
            return true;
        }
        let mut bytes = [0u8; 4];
        // SAFETY: `ptr` is non-null and at least 4 bytes are readable.
        unsafe {
            std::ptr::copy_nonoverlapping(ptr as *const u8, bytes.as_mut_ptr(), 4);
            GlobalUnlock(h);
        }
        u32::from_le_bytes(bytes) == 0
    }

    fn set_dword_zero(fmt: u32) -> bool {
        // SAFETY: Allocates a 4-byte moveable HGLOBAL for clipboard transfer.
        let h = unsafe { GlobalAlloc(GMEM_MOVEABLE, 4) };
        if h == 0 {
            return false;
        }
        // SAFETY: `h` is a newly allocated valid 4-byte HGLOBAL.
        let ptr = unsafe { GlobalLock(h) };
        if ptr.is_null() {
            // SAFETY: `h` was not transferred to the clipboard; release it.
            unsafe { GlobalFree(h) };
            return false;
        }
        // SAFETY: `ptr` points to 4 writable bytes; unlocked prior to `SetClipboardData`.
        unsafe {
            std::ptr::write_unaligned(ptr as *mut u32, 0u32);
            GlobalUnlock(h);
        }
        // SAFETY: Caller holds `OpenClipboard`; on success the OS assumes ownership of `h`.
        if unsafe { SetClipboardData(fmt, h) } == 0 {
            // SAFETY: `SetClipboardData` failed, so caller retains ownership of `h`.
            unsafe { GlobalFree(h) };
            return false;
        }
        true
    }

    pub(super) fn check_sensitivity() -> ClipboardSensitivity {
        let f_exclude = fmt_exclude_monitor();
        let f_ignore = fmt_viewer_ignore();
        let f_history = fmt_can_history();
        let f_cloud = fmt_can_cloud();

        if is_available(f_exclude) || is_available(f_ignore) {
            return ClipboardSensitivity::SkipSensitive;
        }
        let has_history = is_available(f_history);
        let has_cloud = is_available(f_cloud);
        if !has_history && !has_cloud {
            return ClipboardSensitivity::Allow;
        }
        // SAFETY: `OpenClipboard(0)` is paired with `ClipboardOpenGuard` drop.
        if unsafe { OpenClipboard(0) } == 0 {
            return ClipboardSensitivity::Retry;
        }
        let _guard = ClipboardOpenGuard;
        // SAFETY: `_guard` holds an active `OpenClipboard` lock.
        unsafe {
            if (has_history && format_dword_disallowed(f_history))
                || (has_cloud && format_dword_disallowed(f_cloud))
            {
                return ClipboardSensitivity::SkipSensitive;
            }
        }
        ClipboardSensitivity::Allow
    }

    /// Best-effort fallback to attach exclusion markers when the writer backend omits them
    /// (e.g. `arboard` 3.7 `Set::image` does not invoke `add_clipboard_exclusions`).
    /// Only modifies the clipboard if the OS sequence number still matches `expected_seq`.
    pub(super) fn ensure_exclusion_formats(expected_seq: u32) {
        let fmts = [fmt_exclude_monitor(), fmt_can_history(), fmt_can_cloud()];
        if fmts.iter().all(|&f| f == 0 || is_available(f)) {
            return;
        }
        // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
        if expected_seq != 0 && unsafe { GetClipboardSequenceNumber() } != expected_seq {
            return;
        }
        // SAFETY: `OpenClipboard(0)` is paired with `ClipboardOpenGuard` drop.
        if unsafe { OpenClipboard(0) } == 0 {
            tracing::debug!("failed to open clipboard to attach exclusion markers");
            return;
        }
        let _guard = ClipboardOpenGuard;
        // Re-check under the clipboard lock so a concurrent user copy is never tainted.
        // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic u32.
        if expected_seq != 0 && unsafe { GetClipboardSequenceNumber() } != expected_seq {
            return;
        }
        for fmt in fmts {
            if fmt != 0 && !is_available(fmt) && !set_dword_zero(fmt) {
                tracing::debug!("failed to attach clipboard exclusion format {fmt}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_home_is_not_a_second_create() {
        let size = (1220, 2656);
        assert!(mirror_resize((41, 0), size, size).is_none());
        let rotation = mirror_resize((41, 0), size, (2656, 1220)).unwrap();
        let json = serde_json::to_value(rotation).unwrap();
        assert_eq!(json["type"], "screen_resize");
        assert_eq!(json["real_width"], 2656);
        assert!(json.get("port").is_none());
    }

    #[test]
    fn expand_send_paths_recursively_collects_regular_files() {
        let root = std::env::temp_dir().join(format!("mh-expand-{}", uuid::Uuid::new_v4()));
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let f1 = root.join("a.txt");
        let f2 = sub.join("b.txt");
        std::fs::write(&f1, b"1").unwrap();
        std::fs::write(&f2, b"22").unwrap();
        let expanded = expand_send_paths(vec![root.clone()]);
        assert_eq!(expanded.len(), 2);
        assert!(expanded.contains(&f1));
        assert!(expanded.contains(&f2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clip_text_preview_caps_lines_and_reports_count() {
        let (preview, meta) = clip_text_preview("line1\nline2\nline3\nline4");
        assert!(preview.contains("line1\nline2\nline3…"));
        assert!(!preview.contains("line4"));
        assert!(meta.contains("4 行"));
    }

    #[test]
    fn image_hash_detects_middle_pixel_changes() {
        let mut a = vec![0x11u8; 16 * 1024];
        let mut b = a.clone();
        b[8192] = 0x99;
        assert_ne!(image_hash(64, 64, &a), image_hash(64, 64, &b));
        a[8192] = 0x99;
        assert_eq!(image_hash(64, 64, &a), image_hash(64, 64, &b));
    }

    #[test]
    fn delayed_image_retries_are_bounded_per_copy() {
        let mut state = (0, 0);
        assert!(retry_delayed_image(&mut state, 41));
        assert!(retry_delayed_image(&mut state, 41));
        assert!(!retry_delayed_image(&mut state, 41));
        assert!(retry_delayed_image(&mut state, 42));
    }

    #[cfg(windows)]
    #[test]
    fn looks_like_single_image_path_matches_screenshot_temp_paths_only() {
        assert!(looks_like_single_image_path(
            r"C:\Users\alice\AppData\Local\Temp\PixPin_2026-12-27.png"
        ));
        assert!(looks_like_single_image_path(r#""D:\shot.JPG""#));
        assert!(!looks_like_single_image_path("hello world"));
        assert!(!looks_like_single_image_path(
            "C:\\shot1.png\nC:\\shot2.png"
        ));
        assert!(!looks_like_single_image_path(r"C:\Users\alice\doc.txt"));
    }

    #[test]
    fn wrap_dib_as_bmp_and_fix_zero_alpha_decode_32bpp_dib() {
        // Minimal 2x2 32bpp BI_RGB top-down DIB with alpha=0 (typical Qt/GDI screenshot).
        let mut dib = vec![0u8; 40 + 2 * 2 * 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes()); // biSize
        dib[4..8].copy_from_slice(&2i32.to_le_bytes()); // biWidth
        dib[8..12].copy_from_slice(&(-2i32).to_le_bytes()); // biHeight (top-down)
        dib[12..14].copy_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib[14..16].copy_from_slice(&32u16.to_le_bytes()); // biBitCount
        dib[16..20].copy_from_slice(&0u32.to_le_bytes()); // BI_RGB
        for px in dib[40..].as_chunks_mut::<4>().0 {
            *px = [0x10, 0x20, 0xF0, 0x00]; // BGRA with alpha=0
        }
        let bmp = wrap_dib_as_bmp(&dib).expect("wrap dib");
        let mut rgba = image::load_from_memory(&bmp).unwrap().to_rgba8().into_raw();
        fix_all_zero_alpha(&mut rgba);
        assert_eq!(rgba.len(), 16);
        assert_eq!(&rgba[0..4], &[0xF0, 0x20, 0x10, 0xFF]);
    }

    #[test]
    fn prune_clipboard_cache_removes_nested_uuid_dirs_by_count_and_capacity() {
        let root = std::env::temp_dir().join(format!("mhc-cb-prune-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();

        // Create 66 nested `<uuid>/<uuid>/file.bin` directories (exceeding the 64-item limit).
        for i in 0..66 {
            let inner = root
                .join(format!("job-{i:02}"))
                .join(uuid::Uuid::new_v4().to_string());
            std::fs::create_dir_all(&inner).unwrap();
            std::fs::write(inner.join("clip.bin"), vec![0u8; 1024]).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        mi_core::clipboard::prune_cache_dir(&root);
        let remaining_after_count: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
        assert_eq!(remaining_after_count.len(), 64);

        // A single valid 33 MiB nested file must survive pruning (cache cap >= 256 MiB > 64 MiB max file).
        let big_inner = root.join("big-job").join("inner");
        std::fs::create_dir_all(&big_inner).unwrap();
        let big_file = std::fs::File::create(big_inner.join("huge.bin")).unwrap();
        big_file.set_len(33 * 1024 * 1024).unwrap();
        drop(big_file);
        mi_core::clipboard::prune_cache_dir(&root);
        assert!(root.join("big-job").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn receive_error_only_ends_session_when_session_is_closed() {
        for err in [
            "MiExpress control channel closed",
            "channel closed",
            "connection is closed",
            "peer returned 36018",
        ] {
            assert!(!should_end_session_on_receive_error(false, err));
            assert!(should_end_session_on_receive_error(true, err));
        }
    }

    #[test]
    fn dynamic_receive_policy_reflects_toggled_auto_accept_flag() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let flag = Arc::new(AtomicBool::new(true));
            let prompted = Arc::new(AtomicU32::new(0));
            let prompted_c = prompted.clone();
            let confirm: PeerConfirmOfferFn = Arc::new(move |_peer, _files| {
                prompted_c.fetch_add(1, Ordering::AcqRel);
                let (tx, rx) = tokio::sync::oneshot::channel();
                let _ = tx.send(false);
                rx
            });
            let Some(mi_core::mishare::ReceivePolicy::Confirm(cb)) =
                resolve_receive_policy(flag.clone(), Some(confirm), "Phone".into())
            else {
                panic!("expected Confirm policy wrapper");
            };

            assert!(cb(&[]).await.unwrap());
            assert_eq!(prompted.load(Ordering::Acquire), 0);

            flag.store(false, Ordering::Release);
            assert!(!cb(&[]).await.unwrap());
            assert_eq!(prompted.load(Ordering::Acquire), 1);
        });
    }

    #[test]
    fn clipboard_baseline_prevents_initial_and_reenable_burst() {
        let state = SharedClipboardState::new(PathBuf::from("dummy-cache"));
        assert_eq!(
            state.last_seq.load(Ordering::Acquire),
            current_os_clipboard_seq()
        );
        assert!(state.outbound_dir.ends_with("outbound_images"));
        assert!(should_baseline_on_sync_enable(false, true));
        assert!(!should_baseline_on_sync_enable(true, true));
        assert!(!should_baseline_on_sync_enable(true, false));
        assert!(!should_baseline_on_sync_enable(false, false));
    }

    #[test]
    fn logout_outcome_reports_clean_or_failure_details() {
        let ok = format_logout_outcome(true, true, true, None);
        assert!(ok.cleaned);
        assert_eq!(ok.log_message, "已退出当前小米账号并清理本机证书。");

        let rm_fail = format_logout_outcome(true, false, false, None);
        assert!(!rm_fail.cleaned);
        assert!(rm_fail.log_message.contains("本机凭证目录未完全删除"));
        assert!(
            !rm_fail
                .log_message
                .contains("已退出当前小米账号并清理本机证书")
        );

        let residual = format_logout_outcome(true, true, true, Some("10001-pc"));
        assert!(!residual.cleaned);
        assert!(residual.log_message.contains("仍检测到激活的本机账号记录"));

        let idx_fail = format_logout_outcome(false, true, true, None);
        assert!(!idx_fail.cleaned);
        assert!(idx_fail.log_message.contains("账号索引读写失败"));
    }

    #[test]
    fn clip_write_outcome_only_commits_dedup_on_written_and_allows_retry() {
        let last_text = Mutex::new(String::new());
        let last_img_hash = AtomicU64::new(0);
        let last_seq = AtomicU32::new(7);

        // Failed/Busy/Cancelled text writes must not poison `last_text` or `last_seq`.
        for outcome in [
            ClipWriteOutcome::Failed("denied".into()),
            ClipWriteOutcome::Busy("occupied".into()),
            ClipWriteOutcome::Cancelled,
        ] {
            assert!(!apply_text_write_outcome(
                &last_text, &last_seq, "hello", &outcome
            ));
            assert!(last_text.lock().unwrap().is_empty());
            assert_eq!(last_seq.load(Ordering::Acquire), 7);
        }
        // Retrying the same text succeeds and commits dedup + sequence.
        assert!(apply_text_write_outcome(
            &last_text,
            &last_seq,
            "hello",
            &ClipWriteOutcome::Written { seq: Some(9) }
        ));
        assert_eq!(*last_text.lock().unwrap(), "hello");
        assert_eq!(last_seq.load(Ordering::Acquire), 9);

        // Failed/Cancelled image writes must not poison `last_img_hash` or clear `last_text`.
        assert!(!apply_image_write_outcome(
            &last_text,
            &last_img_hash,
            &last_seq,
            42,
            &ClipWriteOutcome::Failed("err".into())
        ));
        assert_eq!(last_img_hash.load(Ordering::Acquire), 0);
        assert_eq!(*last_text.lock().unwrap(), "hello");
        assert!(!apply_image_write_outcome(
            &last_text,
            &last_img_hash,
            &last_seq,
            42,
            &ClipWriteOutcome::Cancelled
        ));
        assert_eq!(last_img_hash.load(Ordering::Acquire), 0);
        // Retrying the same image succeeds and commits hash + clears last_text.
        assert!(apply_image_write_outcome(
            &last_text,
            &last_img_hash,
            &last_seq,
            42,
            &ClipWriteOutcome::Written { seq: None }
        ));
        assert_eq!(last_img_hash.load(Ordering::Acquire), 42);
        assert!(last_text.lock().unwrap().is_empty());
    }

    #[test]
    fn spawn_supervised_restarts_panicking_task_and_notifies() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let runs = Arc::new(AtomicU32::new(0));
            let logs = Arc::new(Mutex::new(Vec::<String>::new()));
            let runs_f = runs.clone();
            let logs_e = logs.clone();
            let mut task = spawn_supervised(
                "test-worker",
                false,
                move |ev| {
                    if let DaemonEvent::Log(msg) = ev {
                        logs_e.lock().unwrap().push(msg);
                    }
                },
                move || {
                    let r = runs_f.clone();
                    async move {
                        if r.fetch_add(1, Ordering::AcqRel) == 0 {
                            panic!("boom");
                        }
                    }
                },
            );
            let _ = tokio::time::timeout(Duration::from_secs(3), &mut task.monitor).await;
            assert_eq!(runs.load(Ordering::Acquire), 2);
            assert!(
                logs.lock()
                    .unwrap()
                    .iter()
                    .any(|m| m.contains("test-worker") && m.contains("自动重启"))
            );
        });
    }
    async fn wait_until<F: Fn() -> bool>(cond: F) {
        for _ in 0..200 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not met within 2s");
    }

    /// Handbook #4c test 1: with sync disabled the lifecycle must never invoke
    /// the open step (production: `Clipboard::open_with_cache`), never register
    /// the peer, and never create cache files; it exits once the peer is gone.
    /// The injected closure stands in for open+register+cache-write so the
    /// gating logic under test is the real `run_clip_peer_lifecycle`.
    #[test]
    fn clip_peer_disabled_never_opens_registers_or_caches() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let cache_dir =
                std::env::temp_dir().join(format!("mhc-cb-disabled-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&cache_dir).unwrap();
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            let opens = Arc::new(AtomicU32::new(0));
            let peers = Arc::new(Mutex::new(BTreeMap::<&'static str, u32>::new()));
            let gone = Arc::new(AtomicBool::new(false));
            let opens_c = opens.clone();
            let peers_c = peers.clone();
            let gone_c = gone.clone();
            let cache_c = cache_dir.clone();
            let task = tokio::spawn(async move {
                run_clip_peer_lifecycle(
                    &mut rx,
                    move || gone_c.load(Ordering::Acquire),
                    Duration::from_millis(5),
                    move |_rx| {
                        opens_c.fetch_add(1, Ordering::AcqRel);
                        peers_c.lock().unwrap().insert("peer", 1);
                        let _ = std::fs::write(cache_c.join("inbound.bin"), b"x");
                        async { ClipPeerOutcome::Ended }
                    },
                )
                .await;
            });
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(opens.load(Ordering::Acquire), 0, "open must not be called");
            assert!(peers.lock().unwrap().is_empty(), "peer must not register");
            assert_eq!(
                std::fs::read_dir(&cache_dir).unwrap().count(),
                0,
                "no cache files may be created while disabled"
            );
            assert!(!task.is_finished(), "task waits while disabled");
            gone.store(true, Ordering::Release);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("lifecycle exits when peer is gone")
                .unwrap();
            drop(tx);
            let _ = std::fs::remove_dir_all(&cache_dir);
        });
    }

    /// Handbook #4c test 2: toggling true -> false runs the close step
    /// (production: drop peer guard, then `cb.close()` which deactivates via
    /// `set_clipboard_active(false)`), unregisters the peer, and a later
    /// re-enable reopens exactly once with no duplicate registration.
    #[test]
    fn clip_peer_toggle_off_closes_and_reopen_registers_once() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = tokio::sync::watch::channel(true);
            let opens = Arc::new(AtomicU32::new(0));
            let closes = Arc::new(AtomicU32::new(0));
            let peers = Arc::new(Mutex::new(BTreeMap::<&'static str, u32>::new()));
            let opens_c = opens.clone();
            let closes_c = closes.clone();
            let peers_c = peers.clone();
            let task = tokio::spawn(async move {
                run_clip_peer_lifecycle(
                    &mut rx,
                    || false,
                    Duration::from_millis(5),
                    move |mut rx| {
                        let opens = opens_c.clone();
                        let closes = closes_c.clone();
                        let peers = peers_c.clone();
                        async move {
                            opens.fetch_add(1, Ordering::AcqRel);
                            peers.lock().unwrap().insert("peer", 1);
                            loop {
                                if rx.changed().await.is_err() {
                                    peers.lock().unwrap().remove("peer");
                                    closes.fetch_add(1, Ordering::AcqRel);
                                    return ClipPeerOutcome::SenderGone;
                                }
                                if !*rx.borrow() {
                                    // Mirrors production order: unregister, then close.
                                    peers.lock().unwrap().remove("peer");
                                    closes.fetch_add(1, Ordering::AcqRel);
                                    return ClipPeerOutcome::Disabled;
                                }
                            }
                        }
                    },
                )
                .await;
            });
            let opens_w = opens.clone();
            let peers_w = peers.clone();
            wait_until(move || {
                opens_w.load(Ordering::Acquire) == 1 && peers_w.lock().unwrap().len() == 1
            })
            .await;

            tx.send(false).unwrap();
            let closes_w = closes.clone();
            let peers_w = peers.clone();
            wait_until(move || {
                closes_w.load(Ordering::Acquire) == 1 && peers_w.lock().unwrap().is_empty()
            })
            .await;

            tx.send(true).unwrap();
            let opens_w = opens.clone();
            let peers_w = peers.clone();
            wait_until(move || {
                opens_w.load(Ordering::Acquire) == 2 && peers_w.lock().unwrap().len() == 1
            })
            .await;

            tx.send(false).unwrap();
            let closes_w = closes.clone();
            wait_until(move || closes_w.load(Ordering::Acquire) == 2).await;

            drop(tx);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("lifecycle exits when watch sender drops")
                .unwrap();
            assert!(peers.lock().unwrap().is_empty());
        });
    }

    /// S1: a failed open (peer has not enabled cross-device clipboard) must
    /// not kill the task or busy-loop reopening while sync stays on. It waits
    /// for an off→on toggle, then retries; the second open registers once.
    #[test]
    fn clip_peer_open_failure_waits_for_toggle_then_retries() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = tokio::sync::watch::channel(true);
            let opens = Arc::new(AtomicU32::new(0));
            let closes = Arc::new(AtomicU32::new(0));
            let peers = Arc::new(Mutex::new(BTreeMap::<&'static str, u32>::new()));
            let opens_c = opens.clone();
            let closes_c = closes.clone();
            let peers_c = peers.clone();
            let task = tokio::spawn(async move {
                run_clip_peer_lifecycle(
                    &mut rx,
                    || false,
                    Duration::from_millis(5),
                    move |mut rx| {
                        let opens = opens_c.clone();
                        let closes = closes_c.clone();
                        let peers = peers_c.clone();
                        async move {
                            if opens.fetch_add(1, Ordering::AcqRel) == 0 {
                                // First open fails (peer clipboard off):
                                // nothing registered, wait for a toggle.
                                return ClipPeerOutcome::WaitForToggle;
                            }
                            peers.lock().unwrap().insert("peer", 1);
                            loop {
                                if rx.changed().await.is_err() {
                                    peers.lock().unwrap().remove("peer");
                                    closes.fetch_add(1, Ordering::AcqRel);
                                    return ClipPeerOutcome::SenderGone;
                                }
                                if !*rx.borrow() {
                                    peers.lock().unwrap().remove("peer");
                                    closes.fetch_add(1, Ordering::AcqRel);
                                    return ClipPeerOutcome::Disabled;
                                }
                            }
                        }
                    },
                )
                .await;
            });
            let opens_w = opens.clone();
            wait_until(move || opens_w.load(Ordering::Acquire) == 1).await;

            // Sync stays on after the failure: no immediate retry (busy loop
            // would rack up opens), nothing registered, task still alive.
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(opens.load(Ordering::Acquire), 1, "must not busy-retry");
            assert!(peers.lock().unwrap().is_empty());
            assert!(!task.is_finished(), "task waits for a toggle");

            // Toggling off alone must not retry either; it moves to the
            // disabled wait.
            tx.send(false).unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(opens.load(Ordering::Acquire), 1, "off alone must not retry");
            assert!(!task.is_finished());

            // Off→on retries the open, which now succeeds and registers once.
            tx.send(true).unwrap();
            let opens_w = opens.clone();
            let peers_w = peers.clone();
            wait_until(move || {
                opens_w.load(Ordering::Acquire) == 2 && peers_w.lock().unwrap().len() == 1
            })
            .await;

            tx.send(false).unwrap();
            let closes_w = closes.clone();
            wait_until(move || closes_w.load(Ordering::Acquire) == 1).await;

            drop(tx);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("lifecycle exits when watch sender drops")
                .unwrap();
            assert!(peers.lock().unwrap().is_empty());
        });
    }

    /// S1 companion: while waiting for a toggle after a failed open, the task
    /// still exits when the peer/session goes away, without needing a toggle.
    #[test]
    fn clip_peer_open_failure_wait_exits_when_peer_gone() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = tokio::sync::watch::channel(true);
            let opens = Arc::new(AtomicU32::new(0));
            let gone = Arc::new(AtomicBool::new(false));
            let opens_c = opens.clone();
            let gone_c = gone.clone();
            let task = tokio::spawn(async move {
                run_clip_peer_lifecycle(
                    &mut rx,
                    move || gone_c.load(Ordering::Acquire),
                    Duration::from_millis(5),
                    move |_rx| {
                        opens_c.fetch_add(1, Ordering::AcqRel);
                        async { ClipPeerOutcome::WaitForToggle }
                    },
                )
                .await;
            });
            let opens_w = opens.clone();
            wait_until(move || opens_w.load(Ordering::Acquire) == 1).await;
            gone.store(true, Ordering::Release);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("lifecycle exits when peer is gone")
                .unwrap();
            assert_eq!(opens.load(Ordering::Acquire), 1, "no retry after gone");
            drop(tx);
        });
    }

    #[test]
    fn update_info_cleanup_skips_symlinks_and_non_files() {
        let root = std::env::temp_dir().join(format!("mhc-upd-info-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("update-info-x.json");
        std::fs::write(&file, b"{}").unwrap();
        let dir = root.join("update-info-dir.json");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(is_deletable_update_info_file(
            &std::fs::symlink_metadata(&file).unwrap()
        ));
        assert!(!is_deletable_update_info_file(
            &std::fs::symlink_metadata(&dir).unwrap()
        ));
        #[cfg(unix)]
        {
            let link = root.join("update-info-link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(!is_deletable_update_info_file(
                &std::fs::symlink_metadata(&link).unwrap()
            ));
            assert!(file.exists(), "link target must be untouched");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn retry_cached_send_session_when_offer_not_dispatched_and_session_closed() {
        // No Offer/Progress observed (WaitingForPhone alone does not set
        // the flag; it is emitted before open_channel) and the cached
        // session is explicitly dead: one fresh-session retry is allowed.
        for err in [
            "connection is closed",
            "SDK channel is closed",
            "MiExpress control channel closed: peer gone",
            "session closed",
            "Networking is closed",
            "Networking Logical is closed",
            "service channel setup interrupted",
            "Broken pipe (os error 32)",
            "Connection reset by peer (os error 104)",
            "会话已关闭",
            "连接已断开",
        ] {
            assert!(
                should_retry_cached_send_session(false, err),
                "expected retry for {err:?}"
            );
        }
    }

    #[test]
    fn no_retry_cached_send_session_after_offer_dispatched() {
        // Pure-function semantics: flag = true means an Offer (or Progress)
        // event was observed, i.e. the offer reached the phone. Even a
        // timeout or a dead stream must not retry then, or the phone would
        // show a duplicate offer popup. (WaitingForPhone does not set the
        // flag — see the event mapping in the SendFiles handler.)
        for err in [
            "timed out waiting for phone MiExpress message",
            "MiExpress control channel closed: peer gone",
            "phone ended file stream 1 early (0)",
            "Connection reset by peer (os error 104)",
        ] {
            assert!(
                !should_retry_cached_send_session(true, err),
                "expected no retry after dispatch for {err:?}"
            );
        }
    }

    #[test]
    fn no_retry_cached_send_session_after_progress() {
        // Progress observed sets the same flag; no error class retries.
        for err in [
            "connection is closed",
            "Broken pipe (os error 32)",
            "file size changed during transfer: a.txt",
            "phone rejected file transfer (1)",
        ] {
            assert!(
                !should_retry_cached_send_session(true, err),
                "expected no retry after progress for {err:?}"
            );
        }
    }

    #[test]
    fn no_retry_cached_send_session_for_unrelated_pre_offer_errors() {
        // Before dispatch, only explicit dead-session/connection errors
        // retry; timeouts, rejection, cancellation and local errors do not.
        for err in [
            "timed out establishing service channel",
            "timed out waiting for phone MiExpress message",
            "phone rejected file transfer (1)",
            "file transfer task cancelled",
            "MiShare requires a LAN or Wi-Fi Direct link",
            "failed to open file /tmp/a.txt: No such file or directory",
            "SDK channel send queue full or closed",
        ] {
            assert!(
                !should_retry_cached_send_session(false, err),
                "expected no retry for {err:?}"
            );
        }
    }

    #[test]
    fn update_config_merge_keeps_disk_fields_over_stale_memory() {
        // Disk already holds the update window's new choice (Mirror), a
        // higher send counter and a dismissed Star prompt, while both the
        // settings page's `next` and the daemon memory still hold stale
        // values: the merged config to persist (and keep in memory) must
        // retain the disk values (`count = max(disk, mem)`,
        // `dismissed = disk || mem`).
        let root = std::env::temp_dir().join(format!("mhc-upd-src-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let config_path = root.join("config.json");
        std::fs::write(
            &config_path,
            br#"{"update_source":"mirror","send_success_count":7,"star_prompt_dismissed":true}"#,
        )
        .unwrap();
        let disk = read_disk_config_from(&config_path).unwrap();
        assert_eq!(disk.update_source, UpdateSource::Mirror);

        let next = AppConfig {
            update_source: UpdateSource::GitHub,
            send_success_count: 3,
            star_prompt_dismissed: false,
            ..AppConfig::default()
        };
        let merged = merge_disk_config_fields(next, Some(&disk), UpdateSource::GitHub);
        assert_eq!(merged.update_source, UpdateSource::Mirror);
        assert_eq!(merged.send_success_count, 7);
        assert!(merged.star_prompt_dismissed);
        // The value that would be written to disk carries the disk choice.
        let persisted = serde_json::to_string(&merged).unwrap();
        assert!(persisted.contains(r#""update_source":"mirror""#));

        // Memory ahead of disk must not be rewound either.
        let ahead = AppConfig {
            send_success_count: 9,
            star_prompt_dismissed: true,
            ..AppConfig::default()
        };
        let disk_behind = AppConfig {
            send_success_count: 2,
            star_prompt_dismissed: false,
            ..AppConfig::default()
        };
        let merged = merge_disk_config_fields(ahead, Some(&disk_behind), UpdateSource::GitHub);
        assert_eq!(merged.send_success_count, 9);
        assert!(merged.star_prompt_dismissed);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn update_config_merge_falls_back_to_current_when_disk_unreadable() {
        // Corrupt or missing disk config: read returns None and the merge
        // falls back to the daemon's current in-memory value, never to the
        // settings page's possibly-stale `next` copy. (AppConfig::load()
        // would silently substitute GitHub here.)
        let root = std::env::temp_dir().join(format!("mhc-upd-src-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let corrupt_path = root.join("config.json");
        std::fs::write(&corrupt_path, b"{not json").unwrap();
        assert!(read_disk_config_from(&corrupt_path).is_none());
        assert!(read_disk_config_from(&root.join("missing.json")).is_none());

        let next = AppConfig {
            update_source: UpdateSource::GitHub,
            send_success_count: 4,
            ..AppConfig::default()
        };
        let merged = merge_disk_config_fields(next, None, UpdateSource::Mirror);
        assert_eq!(merged.update_source, UpdateSource::Mirror);
        assert_eq!(merged.send_success_count, 4);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn autostart_reconcile_writes_only_when_registration_differs() {
        // Enabled: write when unregistered or pointing at another exe,
        // skip when the current exe is already registered.
        assert!(autostart_write_needed(true, None));
        assert!(autostart_write_needed(true, Some(false)));
        assert!(!autostart_write_needed(true, Some(true)));
        // Disabled: remove any residual entry, skip when none exists.
        assert!(autostart_write_needed(false, Some(true)));
        assert!(autostart_write_needed(false, Some(false)));
        assert!(!autostart_write_needed(false, None));
    }

    #[test]
    fn legacy_clipboard_cleanup_removes_only_uuid_dirs() {
        let root = std::env::temp_dir().join(format!("mhc-cb-legacy-{}", uuid::Uuid::new_v4()));
        let legacy = root.join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(legacy.join("nested")).unwrap();
        std::fs::write(legacy.join("nested").join("clip.bin"), b"x").unwrap();
        for kept in [
            mi_core::clipboard::INBOUND_CACHE_SUBDIR,
            mi_core::clipboard::OUTBOUND_IMAGE_CACHE_SUBDIR,
            "inbound",
            "outbound",
            "not-a-uuid",
        ] {
            std::fs::create_dir_all(root.join(kept)).unwrap();
        }
        // A regular file with a UUID name is not a legacy directory.
        let uuid_file = root.join(uuid::Uuid::new_v4().to_string());
        std::fs::write(&uuid_file, b"x").unwrap();

        remove_legacy_clipboard_cache_dirs(&root);

        assert!(!legacy.exists());
        assert!(uuid_file.exists());
        for kept in [
            mi_core::clipboard::INBOUND_CACHE_SUBDIR,
            mi_core::clipboard::OUTBOUND_IMAGE_CACHE_SUBDIR,
            "inbound",
            "outbound",
            "not-a-uuid",
        ] {
            assert!(root.join(kept).exists(), "{kept} must be kept");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn legacy_clipboard_cleanup_skips_symlinked_uuid_dir() {
        let root = std::env::temp_dir().join(format!("mhc-cb-legacy-{}", uuid::Uuid::new_v4()));
        let target = root.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.bin"), b"x").unwrap();
        let link = root.join(uuid::Uuid::new_v4().to_string());
        std::os::unix::fs::symlink(&target, &link).unwrap();

        remove_legacy_clipboard_cache_dirs(&root);

        assert!(target.join("keep.bin").exists());
        assert!(std::fs::symlink_metadata(&link).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn declined_offer_message_distinguishes_no_popup_platforms() {
        let msg = incoming_offer_declined_message("Phone");
        assert!(msg.contains("Phone"));
        if cfg!(target_os = "windows") {
            assert!(msg.contains("已拒绝"));
        } else {
            assert!(msg.contains("安全默认拒收"));
            assert!(msg.contains("自动接收来文件"));
            if cfg!(target_os = "linux") {
                assert!(msg.contains("Linux"));
            }
        }
    }

    #[test]
    fn network_switch_only_retires_attempts_on_departed_interfaces() {
        let a = Ipv4Addr::new(192, 168, 5, 10);
        let b = Ipv4Addr::new(192, 168, 8, 10);
        assert!(obsolete_lan_attempt(a, &[b]));
        assert!(!obsolete_lan_attempt(a, &[a, b]));
        assert!(!obsolete_lan_attempt(a, &[]));
        assert!(!obsolete_lan_attempt(Ipv4Addr::UNSPECIFIED, &[b]));
    }

    #[test]
    fn live_route_wins_after_network_migration() {
        let old = Ipv4Addr::new(192, 168, 1, 2);
        let new = Ipv4Addr::new(192, 168, 5, 2);
        assert_eq!(session_route_ip(new, old), new);
        assert_eq!(session_route_ip(Ipv4Addr::UNSPECIFIED, old), old);
        let hint = append_inbound_timeout_hint(
            "SDK media association timed out (UDP received, association incomplete)",
            true,
            false,
        );
        assert!(hint.contains("已收到入站 UDP") && !hint.contains("防火墙"));
    }

    #[test]
    fn high_speed_hint_only_for_association_timeout_off_hotspot() {
        let err = "SDK media association timed out";
        let hinted = append_high_speed_transfer_hint(err, false, false);
        assert!(hinted.contains("高速传输（Wi-Fi 直连）"));
        // Already on, peer is the hotspot gateway, unrelated error, or
        // already annotated: no hint appended.
        assert_eq!(append_high_speed_transfer_hint(err, true, false), err);
        assert_eq!(append_high_speed_transfer_hint(err, false, true), err);
        assert_eq!(
            append_high_speed_transfer_hint("connection closed", false, false),
            "connection closed"
        );
        assert_eq!(
            append_high_speed_transfer_hint(&hinted, false, false),
            hinted
        );
        let udp_hint = append_inbound_timeout_hint(err, false, false);
        assert!(udp_hint.contains("高速传输"));
        assert!(udp_hint.contains("入站 UDP"));
        assert_eq!(
            append_inbound_timeout_hint(&udp_hint, false, false),
            udp_hint
        );
        let tcp_hint = append_inbound_timeout_hint(MIEXPRESS_TCP_CONNECT_TIMEOUT, false, false);
        assert!(tcp_hint.contains("入站 TCP"));
        assert!(tcp_hint.contains("AP 隔离"));
    }

    #[test]
    fn should_cycle_ble_watcher_is_more_aggressive_in_foreground() {
        let idle = mi_core::ble::BleWatcherStats::default();
        assert_eq!(
            should_cycle_ble_watcher(true, idle, Duration::from_secs(3)),
            (false, true)
        );
        assert_eq!(
            should_cycle_ble_watcher(true, idle, Duration::from_secs(4)),
            (true, true)
        );
        assert_eq!(
            should_cycle_ble_watcher(false, idle, Duration::from_secs(11)),
            (false, true)
        );
        assert_eq!(
            should_cycle_ble_watcher(false, idle, Duration::from_secs(12)),
            (true, true)
        );

        let active_lyra = mi_core::ble::BleWatcherStats {
            raw_ads: 10,
            lyra_ads: 3,
            ms_since_last_raw: Some(500),
            ms_since_last_lyra: Some(800),
            ..Default::default()
        };
        assert_eq!(
            should_cycle_ble_watcher(false, active_lyra, Duration::from_secs(60)),
            (false, false)
        );
        assert_eq!(
            should_cycle_ble_watcher(true, active_lyra, Duration::from_secs(7)),
            (false, false)
        );
        assert_eq!(
            should_cycle_ble_watcher(true, active_lyra, Duration::from_secs(8)),
            (true, false)
        );
    }

    #[test]
    fn cb_peer_key_promotion_covers_pre_and_post_registration() {
        let old_key: PeerKey = (Ipv4Addr::new(192, 168, 1, 50), 54321);
        let new_key: PeerKey = (Ipv4Addr::new(192, 168, 1, 50), 39000);

        let cb_peers: Mutex<BTreeMap<PeerKey, u64>> = Mutex::new(BTreeMap::new());
        let live_key = Mutex::new(old_key);
        assert_eq!(
            insert_cb_peer_under_live_key(&cb_peers, &live_key, 1),
            old_key
        );
        promote_cb_peer_key(&cb_peers, &live_key, old_key, new_key);
        assert_eq!(*lock_unpoisoned(&live_key), new_key);
        assert!(lock_unpoisoned(&cb_peers).get(&old_key).is_none());
        assert_eq!(lock_unpoisoned(&cb_peers).remove(&new_key), Some(1));

        let cb_peers2: Mutex<BTreeMap<PeerKey, u64>> = Mutex::new(BTreeMap::new());
        let live_key2 = Mutex::new(old_key);
        promote_cb_peer_key(&cb_peers2, &live_key2, old_key, new_key);
        assert_eq!(
            insert_cb_peer_under_live_key(&cb_peers2, &live_key2, 2),
            new_key
        );
        assert!(lock_unpoisoned(&cb_peers2).get(&old_key).is_none());
        assert_eq!(lock_unpoisoned(&cb_peers2).remove(&new_key), Some(2));
    }

    #[test]
    fn connect_options_advertises_gc_capable_even_when_high_speed_disabled_for_phones() {
        let wlan = mi_core::transport::p2p_win::WlanAdapterInfo {
            interface_name: "WLAN 3".into(),
            mac_address: "9c:c7:d3:86:de:4a".into(),
            connected_ssid: Some("HomeWiFi".into()),
        };
        // Phone + WLAN + high_speed_transfer=false: advertise gc_capable to prevent 36018,
        // while keeping prefer_p2p_upgrade=false so LAN stays primary (BUG-1).
        let phone_lan = build_lan_connect_options("MyPC".into(), false, false, Some(&wlan));
        assert!(phone_lan.wifi_capabilities.is_some());
        assert_eq!(
            phone_lan.p2p_device_address.as_deref(),
            Some("9c:c7:d3:86:de:4a")
        );
        assert!(!phone_lan.prefer_p2p_upgrade);

        // Phone + WLAN + high_speed_transfer=true: both gc_capable and prefer_p2p_upgrade enabled.
        let phone_p2p = build_lan_connect_options("MyPC".into(), false, true, Some(&wlan));
        assert!(phone_p2p.wifi_capabilities.is_some());
        assert!(phone_p2p.prefer_p2p_upgrade);

        // PC peer + WLAN: never advertise P2P or gc_capable.
        let pc_peer = build_lan_connect_options("MyPC".into(), true, true, Some(&wlan));
        assert!(pc_peer.wifi_capabilities.is_none());
        assert!(pc_peer.p2p_device_address.is_none());
        assert!(!pc_peer.prefer_p2p_upgrade);
    }
}
