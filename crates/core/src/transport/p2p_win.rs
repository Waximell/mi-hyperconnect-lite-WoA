//! Native Windows Wi-Fi Direct GC (SoftAP client) joiner for inbound MiShare transfers.
//!
//! HyperOS (CN) phones insist on upgrading `pcmanager:miLyraShareTransfer` to `MEDIUM_P2P` (32):
//! the phone starts a regular 5 GHz WPA2-PSK SoftAP (`DIRECT-...`) and sends credentials in
//! `LinkUpgradeFrame::ServerAvailable`. On Windows PCs with a Wi-Fi adapter, this module joins
//! that SoftAP temporarily via native `wlanapi.dll` (with hidden `netsh wlan` fallback), runs the
//! secondary KCP link pinned to the `192.168.49.x` interface (never dropping wired Ethernet), and
//! removes the profile + restores the previous WLAN SSID once the direct link ends.

use std::{
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

static P2P_ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
static P2P_LAST_BUSY_END: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
/// Post-restore grace window covering Windows Wi-Fi re-association & DHCP renewal
/// after `P2pBusyGuard` drops so `NetworkChanged` does not reset discovery (BUG-2).
const P2P_RESTORE_GRACE: Duration = Duration::from_secs(6);
/// Per-session cooldown after a failed P2P SoftAP join to prevent repeated Wi-Fi disconnects (BUG-2).
#[cfg(any(target_os = "windows", test))]
const P2P_SESSION_FAILURE_COOLDOWN: Duration = Duration::from_secs(90);

fn p2p_last_busy_end() -> &'static Mutex<Option<Instant>> {
    P2P_LAST_BUSY_END.get_or_init(|| Mutex::new(None))
}

fn is_p2p_busy_at(active: usize, last_end: Option<Instant>, now: Instant, grace: Duration) -> bool {
    if active > 0 {
        return true;
    }
    last_end.is_some_and(|ended| now.saturating_duration_since(ended) < grace)
}

#[cfg(any(target_os = "windows", test))]
fn is_in_p2p_failure_cooldown(
    last_failed: Option<Instant>,
    now: Instant,
    cooldown: Duration,
) -> bool {
    last_failed.is_some_and(|failed| now.saturating_duration_since(failed) < cooldown)
}
#[cfg(target_os = "windows")]
static JOIN_IN_PROGRESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(any(target_os = "windows", test))]
const P2P_SETTLE_GRACE: Duration = Duration::from_secs(9);

/// Decides whether the post-join P2P watcher should exit, clean up the temporary WLAN profile,
/// and release `JOIN_IN_PROGRESS`. Waits up to `grace` when `Direct` has not been observed yet
/// so a phone cancelling before the watcher's first poll still triggers cleanup instead of leaking.
#[cfg(any(target_os = "windows", test))]
fn should_exit_p2p_watch(
    is_closed: bool,
    current_kind: Option<crate::session::LinkKind>,
    observed_direct: &mut bool,
    elapsed: Duration,
    grace: Duration,
) -> bool {
    if is_closed {
        return true;
    }
    if current_kind == Some(crate::session::LinkKind::Direct) {
        *observed_direct = true;
        return false;
    }
    *observed_direct || elapsed >= grace
}

/// Returns `true` while an inbound P2P SoftAP join, active direct transfer,
/// WLAN profile restore, or the short post-restore DHCP settling grace window is active
/// so network-change handlers do not tear down sessions or reset discovery (BUG-2).
pub fn is_p2p_busy() -> bool {
    let active = P2P_ACTIVE_COUNT.load(Ordering::Acquire);
    let last_end = *p2p_last_busy_end()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    is_p2p_busy_at(active, last_end, Instant::now(), P2P_RESTORE_GRACE)
}

#[cfg(target_os = "windows")]
struct P2pBusyGuard;

#[cfg(target_os = "windows")]
impl P2pBusyGuard {
    fn enter() -> Self {
        P2P_ACTIVE_COUNT.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

#[cfg(target_os = "windows")]
impl Drop for P2pBusyGuard {
    fn drop(&mut self) {
        if P2P_ACTIVE_COUNT.fetch_sub(1, Ordering::AcqRel) == 1 {
            *p2p_last_busy_end()
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        }
    }
}

#[derive(Clone, Debug)]
pub struct WlanAdapterInfo {
    pub interface_name: String,
    pub mac_address: String,
    pub connected_ssid: Option<String>,
}

#[cfg(target_os = "windows")]
mod imp {
    use super::WlanAdapterInfo;
    use crate::{
        Result,
        common::write_private_file_sync,
        protocol::messages::upgrade::{self, UpgradeOffer},
        session::{LinkKind, Session, SessionEvent, SessionState, UpgradePhysicalParams},
        transport::{lan::PhysicalIo, link::MEDIUM_P2P, net_bypass},
    };
    use anyhow::{Context, bail, ensure};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        os::windows::process::CommandExt,
        path::PathBuf,
        process::Command,
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::sync::broadcast;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const JOIN_TIMEOUT: Duration = Duration::from_secs(14);
    const WLAN_PROFILE_USER: u32 = 2;
    const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;
    const WLAN_NOTIFICATION_SOURCE_NONE: u32 = 0;
    const WLAN_NOTIFICATION_SOURCE_ACM: u32 = 0x0000_0008;
    const WLAN_NOTIFICATION_ACM_CONNECTION_COMPLETE: u32 = 10;
    const WLAN_NOTIFICATION_ACM_CONNECTION_ATTEMPT_FAIL: u32 = 11;
    const WLAN_NOTIFICATION_ACM_DISCONNECTED: u32 = 21;
    const P2P_WIRED_REUSE_GRACE: Duration = Duration::from_secs(15);
    const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;
    const WLAN_CONNECTION_MODE_PROFILE: u32 = 0;
    const DOT11_BSS_TYPE_INFRASTRUCTURE: u32 = 1;
    const P2P_PROFILE_PREFIX: &str = "MiHC-P2P-";
    const TEMP_XML_PREFIX: &str = "mi-p2p-";
    const TEMP_XML_MAX_AGE: Duration = Duration::from_secs(300);

    #[derive(serde::Serialize, serde::Deserialize)]
    struct P2pRestoreState {
        profile_name: String,
        prev_profile_name: Option<String>,
        iface: String,
        #[serde(default)]
        owner_pid: u32,
        #[serde(default)]
        owner_start_time: u64,
    }

    pub(super) fn should_skip_restore_cleanup(
        owner_pid: Option<u32>,
        owner_start_time: Option<u64>,
        self_pid: u32,
        is_alive: impl Fn(u32, Option<u64>) -> bool,
    ) -> bool {
        matches!(
            owner_pid,
            Some(pid) if pid != 0 && pid != self_pid && is_alive(pid, owner_start_time)
        )
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn as_u64(self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    fn query_handle_creation_time(handle: isize) -> Option<u64> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetProcessTimes(
                process: isize,
                creation_time: *mut FileTime,
                exit_time: *mut FileTime,
                kernel_time: *mut FileTime,
                user_time: *mut FileTime,
            ) -> i32;
        }
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: `handle` is an open process handle and all out-pointers are valid stack locals.
        let ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        (ok != 0).then_some(creation.as_u64())
    }

    pub(super) fn process_creation_time(pid: u32) -> Option<u64> {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn CloseHandle(h_object: isize) -> i32;
        }
        if pid == 0 {
            return None;
        }
        // SAFETY: `OpenProcess` takes plain scalars; any returned handle is closed below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            return None;
        }
        let created = query_handle_creation_time(handle);
        // SAFETY: `handle` was acquired above and is closed once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        created
    }

    pub(super) fn is_process_alive(pid: u32, expected_start_time: Option<u64>) -> bool {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        const ERROR_ACCESS_DENIED: u32 = 5;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
            fn GetLastError() -> u32;
            fn CloseHandle(h_object: isize) -> i32;
        }

        if pid == 0 {
            return false;
        }
        // SAFETY: `OpenProcess` takes plain scalars; any returned handle is closed below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            // Conservatively treat access-denied PIDs as alive to avoid interrupting another process.
            // SAFETY: `GetLastError` reads the calling thread's error slot with no preconditions.
            return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        // SAFETY: `handle` is open and `exit_code` points to valid writable stack storage.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        let actual_start = query_handle_creation_time(handle);
        // SAFETY: `handle` was acquired above and is closed once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok == 0 || exit_code != STILL_ACTIVE {
            return false;
        }
        // Reject reused PIDs when the saved creation timestamp does not match the live process.
        if let (Some(expected), Some(actual)) = (expected_start_time, actual_start)
            && expected != 0
            && actual != expected
        {
            return false;
        }
        true
    }

    fn restore_state_path() -> PathBuf {
        crate::paths::data_dir().join("p2p_restore.json")
    }

    fn p2p_profile_name(ssid: &str) -> String {
        format!("{P2P_PROFILE_PREFIX}{ssid}")
    }

    fn save_restore_state(state: &P2pRestoreState) {
        if let Ok(json) = serde_json::to_vec(state) {
            crate::warn_on_err!(
                write_private_file_sync(&restore_state_path(), &json),
                "[p2p] save restore state failed"
            );
        }
    }

    fn clear_restore_state() {
        let path = restore_state_path();
        if path.exists()
            && let Err(err) = std::fs::remove_file(&path)
        {
            tracing::debug!("[p2p] remove restore state {}: {err}", path.display());
        }
    }

    /// Removes `p2p_restore.json` only if it still belongs to `profile_name` so an
    /// expiring parked cleanup never wipes a newer join's restore record (R-E5).
    fn clear_restore_state_for_profile(profile_name: &str) {
        let path = restore_state_path();
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let matches = serde_json::from_slice::<P2pRestoreState>(&bytes)
            .ok()
            .is_none_or(|state| state.profile_name == profile_name);
        if matches && let Err(err) = std::fs::remove_file(&path) {
            tracing::debug!("[p2p] remove restore state {}: {err}", path.display());
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanInterfaceInfo {
        guid: Guid,
        description: [u16; 256],
        state: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanInterfaceInfoList {
        num_items: u32,
        index: u32,
        items: [WlanInterfaceInfo; 1],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanProfileInfo {
        profile_name: [u16; 256],
        flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanProfileInfoList {
        num_items: u32,
        index: u32,
        items: [WlanProfileInfo; 1],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Dot11Ssid {
        ssid_length: u32,
        ssid: [u8; 32],
    }

    impl Dot11Ssid {
        fn from_str(s: &str) -> Option<Self> {
            let bytes = s.as_bytes();
            if bytes.is_empty() || bytes.len() > 32 {
                return None;
            }
            let mut ssid = [0u8; 32];
            ssid[..bytes.len()].copy_from_slice(bytes);
            Some(Self {
                ssid_length: bytes.len() as u32,
                ssid,
            })
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanNotificationData {
        notification_source: u32,
        notification_code: u32,
        interface_guid: Guid,
        data_size: u32,
        data: *mut core::ffi::c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanConnectionParameters {
        mode: u32,
        profile: *const u16,
        dot11_ssid: *const core::ffi::c_void,
        desired_bssid_list: *const core::ffi::c_void,
        bss_type: u32,
        flags: u32,
    }

    #[link(name = "wlanapi")]
    unsafe extern "system" {
        fn WlanOpenHandle(
            client_version: u32,
            reserved: *mut core::ffi::c_void,
            negotiated_version: *mut u32,
            client_handle: *mut isize,
        ) -> u32;
        fn WlanCloseHandle(client_handle: isize, reserved: *mut core::ffi::c_void) -> u32;
        fn WlanEnumInterfaces(
            client_handle: isize,
            reserved: *mut core::ffi::c_void,
            interface_list: *mut *mut WlanInterfaceInfoList,
        ) -> u32;
        fn WlanGetProfileList(
            client_handle: isize,
            interface_guid: *const Guid,
            reserved: *mut core::ffi::c_void,
            profile_list: *mut *mut WlanProfileInfoList,
        ) -> u32;
        fn WlanFreeMemory(memory: *mut core::ffi::c_void);
        fn WlanSetProfile(
            client_handle: isize,
            interface_guid: *const Guid,
            flags: u32,
            profile_xml: *const u16,
            all_user_profile_security: *const u16,
            overwrite: i32,
            reserved: *mut core::ffi::c_void,
            reason_code: *mut u32,
        ) -> u32;
        fn WlanConnect(
            client_handle: isize,
            interface_guid: *const Guid,
            params: *const WlanConnectionParameters,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanScan(
            client_handle: isize,
            interface_guid: *const Guid,
            dot11_ssid: *const core::ffi::c_void,
            ie_data: *const core::ffi::c_void,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanDisconnect(
            client_handle: isize,
            interface_guid: *const Guid,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanDeleteProfile(
            client_handle: isize,
            interface_guid: *const Guid,
            profile_name: *const u16,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanQueryInterface(
            client_handle: isize,
            interface_guid: *const Guid,
            op_code: u32,
            reserved: *mut core::ffi::c_void,
            data_size: *mut u32,
            data: *mut *mut u8,
            value_type: *mut u32,
        ) -> u32;
        fn WlanRegisterNotification(
            client_handle: isize,
            notif_source: u32,
            ignore_duplicate: i32,
            func_callback: Option<
                unsafe extern "system" fn(*mut WlanNotificationData, *mut core::ffi::c_void),
            >,
            callback_context: *mut core::ffi::c_void,
            reserved: *mut core::ffi::c_void,
            prev_notif_source: *mut u32,
        ) -> u32;
    }

    struct AcmNotifyState {
        target_guid: Guid,
        target_profile_utf16: Vec<u16>,
        connected: std::sync::atomic::AtomicBool,
        attempt_failures: std::sync::atomic::AtomicU32,
        last_reason: std::sync::atomic::AtomicU32,
    }

    struct WlanAcmGuard {
        handle: isize,
        // Held behind a raw pointer so `Drop` unregisters the callback synchronously
        // BEFORE freeing the `Box<AcmNotifyState>` (zero use-after-free).
        state_ptr: *mut AcmNotifyState,
    }

    impl WlanAcmGuard {
        fn is_connected(&self) -> bool {
            // SAFETY: `state_ptr` stays valid until `Drop` frees it after unregistering.
            unsafe {
                (*self.state_ptr)
                    .connected
                    .load(std::sync::atomic::Ordering::Acquire)
            }
        }

        fn reset_connected(&self) {
            // SAFETY: `state_ptr` stays valid until `Drop` frees it after unregistering.
            unsafe {
                (*self.state_ptr)
                    .connected
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }

        fn attempt_failures(&self) -> u32 {
            // SAFETY: `state_ptr` stays valid until `Drop` frees it after unregistering.
            unsafe {
                (*self.state_ptr)
                    .attempt_failures
                    .load(std::sync::atomic::Ordering::Acquire)
            }
        }

        fn last_reason(&self) -> u32 {
            // SAFETY: `state_ptr` stays valid until `Drop` frees it after unregistering.
            unsafe {
                (*self.state_ptr)
                    .last_reason
                    .load(std::sync::atomic::Ordering::Acquire)
            }
        }
    }

    impl Drop for WlanAcmGuard {
        fn drop(&mut self) {
            // SAFETY: Unregistering with `WLAN_NOTIFICATION_SOURCE_NONE` synchronously waits
            // for any in-flight callback to finish before returning, after which reclaiming
            // `Box::from_raw(self.state_ptr)` is exclusively owned.
            unsafe {
                let _ = WlanRegisterNotification(
                    self.handle,
                    WLAN_NOTIFICATION_SOURCE_NONE,
                    1,
                    None,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                );
                drop(Box::from_raw(self.state_ptr));
            }
        }
    }

    unsafe extern "system" fn wlan_acm_callback(
        data: *mut WlanNotificationData,
        context: *mut core::ffi::c_void,
    ) {
        if data.is_null() || context.is_null() {
            return;
        }
        // SAFETY: `data` is provided by Windows `wlanapi` for the duration of this callback,
        // and `context` points to the live `AcmNotifyState` owned by `WlanAcmGuard`.
        let (notif, state) = unsafe { (&*data, &*(context as *const AcmNotifyState)) };
        if notif.notification_source != WLAN_NOTIFICATION_SOURCE_ACM {
            return;
        }
        // Ignore notifications from unrelated WLAN adapters or non-connection ACM codes (R-E4).
        if notif.interface_guid != state.target_guid
            || !matches!(
                notif.notification_code,
                WLAN_NOTIFICATION_ACM_CONNECTION_COMPLETE
                    | WLAN_NOTIFICATION_ACM_CONNECTION_ATTEMPT_FAIL
                    | WLAN_NOTIFICATION_ACM_DISCONNECTED
            )
        {
            return;
        }
        // `WLAN_CONNECTION_NOTIFICATION_DATA` layout:
        // offset 0: `u32 wlanConnectionMode`
        // offset 4: `[u16; 256] strProfileName` (512 bytes)
        // offset 516: `DOT11_SSID` (36 bytes)
        // offset 552: `u32 dot11BssType`
        // offset 556: `i32 bSecurityEnabled`
        // offset 560: `u32 wlanReasonCode`
        if notif.data.is_null() || (notif.data_size as usize) < 516 {
            return;
        }
        let profile_matches = {
            let mut buf = [0u16; 256];
            // SAFETY: Checked `data_size >= 516` before copying 256 `u16`s starting at offset 4.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    notif.data.cast::<u8>().add(4),
                    buf.as_mut_ptr().cast::<u8>(),
                    512,
                );
            }
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            buf[..len] == state.target_profile_utf16[..]
        };
        if !profile_matches {
            return;
        }
        let reason_code = if (notif.data_size as usize) >= 564 {
            // SAFETY: Checked `data_size >= 564` before reading `u32` at offset 560.
            unsafe { core::ptr::read_unaligned(notif.data.cast::<u8>().add(560).cast::<u32>()) }
        } else {
            0
        };
        match notif.notification_code {
            WLAN_NOTIFICATION_ACM_CONNECTION_COMPLETE => {
                if reason_code == 0 {
                    state
                        .connected
                        .store(true, std::sync::atomic::Ordering::Release);
                } else {
                    state
                        .connected
                        .store(false, std::sync::atomic::Ordering::Release);
                    state
                        .last_reason
                        .store(reason_code, std::sync::atomic::Ordering::Release);
                    state
                        .attempt_failures
                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                }
            }
            WLAN_NOTIFICATION_ACM_DISCONNECTED => {
                state
                    .connected
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            WLAN_NOTIFICATION_ACM_CONNECTION_ATTEMPT_FAIL => {
                state
                    .connected
                    .store(false, std::sync::atomic::Ordering::Release);
                if reason_code != 0 {
                    state
                        .last_reason
                        .store(reason_code, std::sync::atomic::Ordering::Release);
                }
                state
                    .attempt_failures
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
            _ => {}
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    struct WlanSession {
        handle: isize,
        guid: Guid,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum CurrentWlanProfile {
        Connected(String),
        Disconnected,
        Unknown,
    }

    impl WlanSession {
        fn open_primary() -> Option<Self> {
            let mut negotiated = 0u32;
            let mut handle = 0isize;
            // SAFETY: Out-pointers reference valid writable locals; `reserved` is null per Win32 spec.
            let rc =
                unsafe { WlanOpenHandle(2, core::ptr::null_mut(), &mut negotiated, &mut handle) };
            if rc != 0 || handle == 0 {
                return None;
            }
            let mut list_ptr: *mut WlanInterfaceInfoList = core::ptr::null_mut();
            // SAFETY: `handle` is live from `WlanOpenHandle`; `list_ptr` receives a wlanapi buffer.
            let rc = unsafe { WlanEnumInterfaces(handle, core::ptr::null_mut(), &mut list_ptr) };
            if rc != 0 || list_ptr.is_null() {
                // SAFETY: `handle` is owned by this function on error return.
                unsafe {
                    let _ = WlanCloseHandle(handle, core::ptr::null_mut());
                }
                return None;
            }
            // SAFETY: `WlanEnumInterfaces` returned success with non-null `list_ptr` containing
            // `num_items` contiguous `WlanInterfaceInfo` entries; freed via `WlanFreeMemory` below.
            let guid = unsafe {
                let count = (*list_ptr).num_items as usize;
                let base = (*list_ptr).items.as_ptr();
                let mut chosen: Option<Guid> = None;
                for idx in 0..count {
                    let item = &*base.add(idx);
                    if item.state == WLAN_INTERFACE_STATE_CONNECTED {
                        chosen = Some(item.guid);
                        break;
                    }
                    if chosen.is_none() {
                        chosen = Some(item.guid);
                    }
                }
                WlanFreeMemory(list_ptr.cast());
                chosen
            };
            let Some(guid) = guid else {
                // SAFETY: `handle` is owned by this function on error return.
                unsafe {
                    let _ = WlanCloseHandle(handle, core::ptr::null_mut());
                }
                return None;
            };
            Some(Self { handle, guid })
        }

        /// Open a session bound to a previously captured interface `guid`
        /// (P0-6) instead of re-selecting the primary interface. Cleanup must
        /// only ever touch the adapter that joined the P2P profile; on a
        /// dual-Wi-Fi machine `open_primary` could pick the other, still
        /// connected adapter and disconnect it by mistake.
        ///
        /// Note `WlanOpenHandle` talks to the WLAN service, not the adapter,
        /// so this can succeed even if the adapter was since removed; the
        /// subsequent disconnect/delete/connect calls then fail with a
        /// non-zero rc, which callers log and degrade on (see
        /// `P2pProfileGuard::cleanup`). `None` means the handle itself could
        /// not be opened. Handle ownership/`Drop` semantics match
        /// `open_primary`: the handle is closed exactly once on drop.
        fn open_guid(guid: Guid) -> Option<Self> {
            let mut negotiated = 0u32;
            let mut handle = 0isize;
            // SAFETY: Out-pointers reference valid writable locals; `reserved` is null per Win32 spec.
            let rc =
                unsafe { WlanOpenHandle(2, core::ptr::null_mut(), &mut negotiated, &mut handle) };
            if rc != 0 || handle == 0 {
                return None;
            }
            Some(Self { handle, guid })
        }

        fn list_profiles(&self) -> Vec<String> {
            let mut list_ptr: *mut WlanProfileInfoList = core::ptr::null_mut();
            // SAFETY: `self.handle` and `self.guid` are valid; `list_ptr` receives a wlanapi buffer.
            let rc = unsafe {
                WlanGetProfileList(
                    self.handle,
                    &self.guid,
                    core::ptr::null_mut(),
                    &mut list_ptr,
                )
            };
            if rc != 0 || list_ptr.is_null() {
                return Vec::new();
            }
            // SAFETY: `list_ptr` holds `num_items` contiguous `WlanProfileInfo` structs and is
            // released via `WlanFreeMemory` before returning.
            unsafe {
                let count = (*list_ptr).num_items as usize;
                let base = (*list_ptr).items.as_ptr();
                let mut names = Vec::with_capacity(count);
                for idx in 0..count {
                    let item = &*base.add(idx);
                    let name = utf16_z_to_string(&item.profile_name);
                    if !name.is_empty() {
                        names.push(name);
                    }
                }
                WlanFreeMemory(list_ptr.cast());
                names
            }
        }

        fn current_profile_state(&self) -> CurrentWlanProfile {
            const ERROR_INVALID_STATE: u32 = 5023;
            let mut size = 0u32;
            let mut data: *mut u8 = core::ptr::null_mut();
            let mut vtype = 0u32;
            // SAFETY: Valid handle, guid pointer, and writable out-parameters.
            let rc = unsafe {
                WlanQueryInterface(
                    self.handle,
                    &self.guid,
                    WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                    core::ptr::null_mut(),
                    &mut size,
                    &mut data,
                    &mut vtype,
                )
            };
            if rc == ERROR_INVALID_STATE {
                if !data.is_null() {
                    // SAFETY: `data` was allocated by `WlanQueryInterface`.
                    unsafe { WlanFreeMemory(data.cast()) };
                }
                return CurrentWlanProfile::Disconnected;
            }
            if rc != 0 || data.is_null() || (size as usize) < 8 + 512 {
                if !data.is_null() {
                    // SAFETY: `data` was allocated by `WlanQueryInterface`.
                    unsafe { WlanFreeMemory(data.cast()) };
                }
                return CurrentWlanProfile::Unknown;
            }
            // SAFETY: Checked `size >= 8 + 512`; `WLAN_CONNECTION_ATTRIBUTES` begins with
            // `WLAN_INTERFACE_STATE` (u32 at offset 0) and `strProfileName[256]` (u16 at offset 8).
            unsafe {
                let is_state = core::ptr::read_unaligned(data.cast::<u32>());
                let out = if is_state == WLAN_INTERFACE_STATE_CONNECTED {
                    let mut buf = [0u16; 256];
                    core::ptr::copy_nonoverlapping(
                        data.add(8),
                        buf.as_mut_ptr().cast::<u8>(),
                        buf.len() * 2,
                    );
                    let s = utf16_z_to_string(&buf);
                    if s.is_empty() {
                        CurrentWlanProfile::Unknown
                    } else {
                        CurrentWlanProfile::Connected(s)
                    }
                } else {
                    CurrentWlanProfile::Disconnected
                };
                WlanFreeMemory(data.cast());
                out
            }
        }

        fn current_profile_name(&self) -> Option<String> {
            match self.current_profile_state() {
                CurrentWlanProfile::Connected(name) => Some(name),
                CurrentWlanProfile::Disconnected | CurrentWlanProfile::Unknown => None,
            }
        }

        fn set_profile(&self, xml: &str) -> std::result::Result<(), (u32, u32)> {
            let wxml = wide(xml);
            let mut reason = 0u32;
            // SAFETY: `wxml` is NUL-terminated UTF-16 and lives across the call; `reason` is writable.
            let rc = unsafe {
                WlanSetProfile(
                    self.handle,
                    &self.guid,
                    WLAN_PROFILE_USER,
                    wxml.as_ptr(),
                    core::ptr::null(),
                    1,
                    core::ptr::null_mut(),
                    &mut reason,
                )
            };
            if rc == 0 { Ok(()) } else { Err((rc, reason)) }
        }

        fn scan(&self, ssid: Option<&str>) -> u32 {
            let dot11 = ssid.and_then(Dot11Ssid::from_str);
            let ssid_ptr = dot11
                .as_ref()
                .map_or(core::ptr::null(), |s| (s as *const Dot11Ssid).cast());
            // SAFETY: `self.handle` and `self.guid` remain valid while `&self` is borrowed;
            // `dot11` lives across the synchronous `WlanScan` call when present.
            unsafe {
                WlanScan(
                    self.handle,
                    &self.guid,
                    ssid_ptr,
                    core::ptr::null(),
                    core::ptr::null_mut(),
                )
            }
        }

        fn register_acm_notifications(&self, target_profile: &str) -> Option<WlanAcmGuard> {
            let state_ptr = Box::into_raw(Box::new(AcmNotifyState {
                target_guid: self.guid,
                target_profile_utf16: target_profile.encode_utf16().collect(),
                connected: std::sync::atomic::AtomicBool::new(false),
                attempt_failures: std::sync::atomic::AtomicU32::new(0),
                last_reason: std::sync::atomic::AtomicU32::new(0),
            }));
            let mut prev_source = 0u32;
            // SAFETY: `self.handle` is valid; `state_ptr` remains valid until `WlanAcmGuard::drop`
            // unregisters the callback synchronously.
            let rc = unsafe {
                WlanRegisterNotification(
                    self.handle,
                    WLAN_NOTIFICATION_SOURCE_ACM,
                    1,
                    Some(wlan_acm_callback),
                    state_ptr.cast(),
                    core::ptr::null_mut(),
                    &mut prev_source,
                )
            };
            if rc == 0 {
                Some(WlanAcmGuard {
                    handle: self.handle,
                    state_ptr,
                })
            } else {
                // SAFETY: Registration failed so no callback can run; reclaim immediately.
                unsafe {
                    drop(Box::from_raw(state_ptr));
                }
                None
            }
        }

        fn connect_profile(&self, name: &str) -> u32 {
            let wname = wide(name);
            let params = WlanConnectionParameters {
                mode: WLAN_CONNECTION_MODE_PROFILE,
                profile: wname.as_ptr(),
                dot11_ssid: core::ptr::null(),
                desired_bssid_list: core::ptr::null(),
                bss_type: DOT11_BSS_TYPE_INFRASTRUCTURE,
                flags: 0,
            };
            // SAFETY: `params` and the referenced `wname` live for the duration of `WlanConnect`.
            unsafe { WlanConnect(self.handle, &self.guid, &params, core::ptr::null_mut()) }
        }

        fn disconnect(&self) -> u32 {
            // SAFETY: `self.handle` and `self.guid` remain valid while `&self` is borrowed.
            unsafe { WlanDisconnect(self.handle, &self.guid, core::ptr::null_mut()) }
        }

        fn delete_profile(&self, name: &str) -> u32 {
            let wname = wide(name);
            // SAFETY: `wname` is NUL-terminated UTF-16 and lives across the call.
            unsafe {
                WlanDeleteProfile(
                    self.handle,
                    &self.guid,
                    wname.as_ptr(),
                    core::ptr::null_mut(),
                )
            }
        }
    }

    impl Drop for WlanSession {
        fn drop(&mut self) {
            // SAFETY: `self.handle` was returned by `WlanOpenHandle` and is closed exactly once.
            unsafe {
                let _ = WlanCloseHandle(self.handle, core::ptr::null_mut());
            }
        }
    }

    #[cfg(test)]
    pub(super) fn check_wlan_struct_sizes() {
        assert_eq!(core::mem::size_of::<Guid>(), 16);
        assert_eq!(core::mem::size_of::<WlanInterfaceInfo>(), 532);
        assert_eq!(core::mem::size_of::<WlanInterfaceInfoList>(), 540);
        assert_eq!(core::mem::size_of::<WlanProfileInfo>(), 516);
        assert_eq!(core::mem::size_of::<WlanProfileInfoList>(), 524);
        assert_eq!(core::mem::size_of::<WlanConnectionParameters>(), 40);
    }

    fn system32_exe(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(name)
    }

    fn hidden_cmd(program: &std::path::Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

    fn spawn_pipe_reader(
        mut pipe: impl std::io::Read + Send + 'static,
    ) -> std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut retained = Vec::new();
            let mut scratch = [0u8; 8192];
            let res = loop {
                match std::io::Read::read(&mut pipe, &mut scratch) {
                    Ok(0) => break Ok(retained),
                    Ok(n) => {
                        let room = MAX_SUBPROCESS_OUTPUT_BYTES.saturating_sub(retained.len());
                        if room > 0 {
                            retained.extend_from_slice(&scratch[..n.min(room)]);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => break Err(err),
                }
            };
            let _ = tx.send(res);
        });
        rx
    }

    fn output_with_timeout(
        mut cmd: Command,
        timeout: Duration,
    ) -> std::io::Result<std::process::Output> {
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdin(std::process::Stdio::null());
        let mut child = cmd.spawn()?;
        let stdout_rx = child.stdout.take().map(spawn_pipe_reader);
        let stderr_rx = child.stderr.take().map(spawn_pipe_reader);
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    // Kill child process tree (e.g. `netsh.exe` spawned under `cmd.exe`)
                    // so timed-out probes never leak subprocesses or pipe readers (M-10).
                    let pid = child.id();
                    let _ = Command::new(system32_exe("taskkill.exe"))
                        .args(["/T", "/F", "/PID", &pid.to_string()])
                        .creation_flags(CREATE_NO_WINDOW)
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "subprocess timed out",
                    ));
                }
                None => std::thread::sleep(Duration::from_millis(25)),
            }
        };
        let collect = |rx: Option<std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
                       label: &str|
         -> std::io::Result<Vec<u8>> {
            let Some(rx) = rx else {
                return Ok(Vec::new());
            };
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("timed out draining subprocess {label}"),
                )),
            }
        };
        let stdout = collect(stdout_rx, "stdout")?;
        let stderr = collect(stderr_rx, "stderr")?;
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    }

    fn run_netsh(args: &[&str]) -> std::io::Result<std::process::Output> {
        let mut cmd = hidden_cmd(&system32_exe("netsh.exe"));
        cmd.args(args);
        output_with_timeout(cmd, Duration::from_secs(10))
    }

    fn read_interfaces_utf8() -> Option<String> {
        let netsh = system32_exe("netsh.exe");
        let netsh_str = netsh.to_str()?;
        if netsh_str.contains(['"', '\r', '\n', '%']) {
            return None;
        }
        let mut cmd = hidden_cmd(&system32_exe("cmd.exe"));
        cmd.raw_arg(format!(
            "/d /s /c \"chcp 65001 >nul && \"{netsh_str}\" wlan show interfaces\""
        ));
        let out = output_with_timeout(cmd, Duration::from_secs(8)).ok()?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn parse_current_wlan_profile(text: &str) -> Option<String> {
        parse_current_wlan_profile_for_iface(text, "")
    }

    /// Return the connected WLAN profile name strictly for `target_iface`
    /// (or the first connected adapter when `target_iface` is empty) so
    /// multi-WLAN cleanup never reads another adapter's state (M-06).
    pub fn parse_current_wlan_profile_for_iface(text: &str, target_iface: &str) -> Option<String> {
        let target = target_iface.trim();
        let mut cur_name: Option<String> = None;
        let mut connected = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "name" || key == "名称" {
                cur_name = Some(val.to_string());
                connected = false;
            } else if key == "state" || key == "状态" {
                let lv = val.to_ascii_lowercase();
                connected = lv == "connected" || lv == "已连接";
            } else if (key == "profile" || key == "配置文件") && !val.is_empty() && connected {
                let iface_matches = target.is_empty()
                    || cur_name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(target));
                if iface_matches {
                    return Some(val.to_string());
                }
            }
        }
        None
    }

    pub fn parse_wlan_interfaces(text: &str) -> Option<WlanAdapterInfo> {
        // Parse each adapter block independently so state/SSID/radio-off never
        // bleed across multiple WLAN interfaces (M-08).
        #[derive(Default)]
        struct Block {
            iface: Option<String>,
            mac: Option<String>,
            connected: bool,
            ssid: Option<String>,
            radio_hw_off: bool,
            radio_sw_off: bool,
        }
        let mut blocks: Vec<Block> = Vec::new();
        let mut cur = Block::default();

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if (key == "name" || key == "名称") && !val.is_empty() {
                if cur.iface.is_some() {
                    blocks.push(std::mem::take(&mut cur));
                }
                cur.iface = Some(val.to_string());
            } else if (key == "physical address" || key == "物理地址") && val.len() >= 17 {
                cur.mac = Some(val.to_ascii_lowercase());
            } else if key == "state" || key == "状态" {
                let lv = val.to_ascii_lowercase();
                cur.connected = lv == "connected" || lv == "已连接";
            } else if key == "ssid" && !val.is_empty() && cur.connected && cur.ssid.is_none() {
                cur.ssid = Some(val.to_string());
            } else if (key == "hardware" || key == "硬件")
                && (val.eq_ignore_ascii_case("off") || val == "关")
            {
                cur.radio_hw_off = true;
            } else if (key == "software" || key == "软件")
                && (val.eq_ignore_ascii_case("off") || val == "关")
            {
                cur.radio_sw_off = true;
            }
        }
        if cur.iface.is_some() {
            blocks.push(cur);
        }

        let usable = blocks
            .into_iter()
            .filter(|b| !b.radio_hw_off && !b.radio_sw_off && b.iface.is_some() && b.mac.is_some())
            .collect::<Vec<_>>();
        let chosen = usable
            .iter()
            .find(|b| b.connected)
            .or_else(|| usable.first())?;
        Some(WlanAdapterInfo {
            interface_name: chosen.iface.clone()?,
            mac_address: chosen.mac.clone()?,
            connected_ssid: if chosen.connected {
                chosen.ssid.clone()
            } else {
                None
            },
        })
    }

    pub fn detect_windows_wlan() -> Option<WlanAdapterInfo> {
        let text = read_interfaces_utf8()?;
        parse_wlan_interfaces(&text)
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    pub(super) fn build_wpa2_profile_xml(profile_name: &str, ssid: &str, password: &str) -> String {
        let escaped_profile = xml_escape(profile_name);
        let escaped_ssid = xml_escape(ssid);
        let escaped_pw = xml_escape(password);
        let hex_ssid = hex::encode_upper(ssid.as_bytes());
        format!(
            r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{escaped_profile}</name>
  <SSIDConfig>
    <SSID>
      <hex>{hex_ssid}</hex>
      <name>{escaped_ssid}</name>
    </SSID>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM>
    <security>
      <authEncryption>
        <authentication>WPA2PSK</authentication>
        <encryption>AES</encryption>
        <useOneX>false</useOneX>
      </authEncryption>
      <sharedKey>
        <keyType>passPhrase</keyType>
        <protected>false</protected>
        <keyMaterial>{escaped_pw}</keyMaterial>
      </sharedKey>
    </security>
  </MSM>
</WLANProfile>
"#
        )
    }

    /// Removes leftover `mi-p2p-*.xml` temp files (older than 5 min) and any orphaned
    /// `MiHC-P2P-*` WLAN profiles left behind after a crash or forced termination, restoring
    /// the prior profile only when disconnected or still attached to a `MiHC-P2P-*` profile.
    ///
    /// Must only run from the primary daemon instance (after `single_instance::acquire_daemon()`).
    /// Also skips destructive cleanup if `p2p_restore.json` records a different still-live PID.
    struct ParkedP2pGuard {
        generation: u64,
        guard: P2pProfileGuard,
    }

    static PARKED_P2P_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    static PARKED_P2P_GUARD: std::sync::OnceLock<std::sync::Mutex<Option<ParkedP2pGuard>>> =
        std::sync::OnceLock::new();

    fn parked_p2p_slot() -> &'static std::sync::Mutex<Option<ParkedP2pGuard>> {
        PARKED_P2P_GUARD.get_or_init(|| std::sync::Mutex::new(None))
    }

    fn take_parked_p2p_guard() -> Option<P2pProfileGuard> {
        let mut slot = parked_p2p_slot().lock().unwrap_or_else(|e| e.into_inner());
        slot.take().map(|p| p.guard)
    }

    /// Immediately tears down any parked wired-reuse P2P profile under `P2pBusyGuard`
    /// (called on daemon shutdown so exiting inside the 15s reuse window never leaves a
    /// stale `MiHC-P2P-*` connection behind, R-01).
    pub fn flush_parked_p2p_guard() {
        if let Some(mut parked) = take_parked_p2p_guard() {
            let _busy = super::P2pBusyGuard::enter();
            tracing::info!("[p2p] flushing parked P2P profile on shutdown");
            parked.cleanup();
        }
    }

    fn park_p2p_guard_for_wired_reuse(guard: P2pProfileGuard) {
        let generation = PARKED_P2P_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let replaced = {
            let mut slot = parked_p2p_slot().lock().unwrap_or_else(|e| e.into_inner());
            slot.replace(ParkedP2pGuard { generation, guard })
        };
        if let Some(mut old) = replaced {
            tokio::task::spawn_blocking(move || {
                let _busy = super::P2pBusyGuard::enter();
                old.guard.cleanup();
                std::thread::sleep(Duration::from_secs(2));
            });
        }
        tracing::info!(
            "[p2p] wired LAN detected: keeping SoftAP profile warm for {}s reuse window (gen={generation})",
            P2P_WIRED_REUSE_GRACE.as_secs()
        );
        tokio::spawn(async move {
            tokio::time::sleep(P2P_WIRED_REUSE_GRACE).await;
            let expired = {
                let mut slot = parked_p2p_slot().lock().unwrap_or_else(|e| e.into_inner());
                if slot.as_ref().is_some_and(|p| p.generation == generation) {
                    slot.take().map(|p| p.guard)
                } else {
                    None
                }
            };
            if let Some(mut guard) = expired {
                tracing::info!(
                    "[p2p] wired reuse window expired (gen={generation}); restoring Wi-Fi"
                );
                let _ = tokio::task::spawn_blocking(move || {
                    let _busy = super::P2pBusyGuard::enter();
                    guard.cleanup();
                    std::thread::sleep(Duration::from_secs(2));
                })
                .await;
            }
        });
    }

    /// Returns `true` when an active non-WLAN private IPv4 interface (typically wired Ethernet)
    /// is present, meaning holding the temporary Wi-Fi SoftAP profile warm for a short reuse
    /// window will not interrupt the PC's primary internet/LAN connectivity.
    fn has_wired_lan_interface(wlan_iface: &str) -> bool {
        let Ok(ifaces) = if_addrs::get_if_addrs() else {
            return false;
        };
        let wlan_lower = wlan_iface.to_ascii_lowercase();
        for iface in ifaces {
            let std::net::IpAddr::V4(ip) = iface.ip() else {
                continue;
            };
            let oct = ip.octets();
            let is_fake_ip = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
            if ip.is_loopback()
                || ip.is_link_local()
                || oct[..3] == [192, 168, 49]
                || is_fake_ip
                || !ip.is_private()
            {
                continue;
            }
            let name = iface.name.to_ascii_lowercase();
            if name == wlan_lower
                || name.contains("wi-fi")
                || name.contains("wifi")
                || name.contains("wlan")
                || name.contains("wireless")
                || name.contains("vethernet")
                || name.contains("vmware")
                || name.contains("virtualbox")
                || name.contains("tailscale")
                || name.contains("wintun")
                || name.contains("tun")
                || name.contains("tap")
                || name.contains("mihomo")
                || name.contains("clash")
            {
                continue;
            }
            return true;
        }
        false
    }

    pub fn cleanup_stale_p2p_state() {
        if let Some(mut parked) = take_parked_p2p_guard() {
            parked.cleanup();
        }
        let now = std::time::SystemTime::now();
        if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(TEMP_XML_PREFIX) && name_str.ends_with(".xml") {
                    let path = entry.path();
                    let age = std::fs::metadata(&path)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| now.duration_since(t).ok())
                        .unwrap_or_default();
                    if age < TEMP_XML_MAX_AGE {
                        continue;
                    }
                    match std::fs::remove_file(&path) {
                        Ok(()) => {
                            tracing::info!("[p2p] removed stale temp XML: {}", path.display())
                        }
                        Err(err) => tracing::warn!(
                            "[p2p] failed to remove stale temp XML {}: {err}",
                            path.display()
                        ),
                    }
                }
            }
        }

        let restore = std::fs::read(restore_state_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<P2pRestoreState>(&bytes).ok());
        if should_skip_restore_cleanup(
            restore.as_ref().map(|r| r.owner_pid),
            restore.as_ref().map(|r| r.owner_start_time),
            std::process::id(),
            is_process_alive,
        ) {
            tracing::warn!(
                "[p2p] skipping stale P2P cleanup because owner PID {:?} is still alive",
                restore.as_ref().map(|r| r.owner_pid)
            );
            return;
        }
        let Some(wlan) = WlanSession::open_primary() else {
            // Keep restore state when WLAN handle cannot be opened so the next
            // startup can retry crash recovery (M-06).
            return;
        };
        let current_state = wlan.current_profile_state();
        let on_stale_p2p = matches!(
            &current_state,
            CurrentWlanProfile::Connected(name) if name.starts_with(P2P_PROFILE_PREFIX)
        );
        if on_stale_p2p {
            let rc = wlan.disconnect();
            tracing::info!("[p2p] disconnected from stale P2P profile {current_state:?} (rc={rc})");
        }
        let mut removed = 0usize;
        let mut all_ok = true;
        for name in wlan.list_profiles() {
            if name.starts_with(P2P_PROFILE_PREFIX) {
                let rc = wlan.delete_profile(&name);
                if rc == 0 {
                    removed += 1;
                    tracing::info!("[p2p] deleted stale P2P WLAN profile: {name}");
                } else {
                    all_ok = false;
                    tracing::warn!("[p2p] failed to delete stale profile {name} (rc={rc})");
                }
            }
        }
        let confirmed_disconnected = matches!(current_state, CurrentWlanProfile::Disconnected);
        if (confirmed_disconnected || on_stale_p2p)
            && let Some(prev) = restore
                .and_then(|r| r.prev_profile_name)
                .filter(|s| !s.starts_with(P2P_PROFILE_PREFIX))
        {
            let rc = wlan.connect_profile(&prev);
            if rc != 0 {
                all_ok = false;
            }
            tracing::info!(
                "[p2p] restored previous WLAN profile after crash recovery: {prev} (rc={rc})"
            );
        } else if removed > 0 {
            tracing::info!("[p2p] startup cleanup removed {removed} stale P2P WLAN profile(s)");
        }
        if matches!(current_state, CurrentWlanProfile::Unknown) {
            // Keep restore state when adapter state was unreadable (E-03).
            all_ok = false;
        }
        if all_ok {
            clear_restore_state();
        }
    }

    struct P2pProfileGuard {
        iface: String,
        profile_name: String,
        prev_ssid: Option<String>,
        /// Interface that joined via the native wlanapi path (P0-6).
        /// `None` on the netsh fallback path, which never captured a guid.
        guid: Option<Guid>,
        cleaned: bool,
    }

    impl P2pProfileGuard {
        fn cleanup(&mut self) {
            if self.cleaned {
                return;
            }
            self.cleaned = true;
            // P0-6: when the joining adapter is known, clean up only that
            // adapter. Deliberately not
            // `self.guid.and_then(open_guid).or_else(open_primary)`: if
            // opening the captured guid fails, falling back to the primary
            // interface could disconnect a different, healthy adapter on a
            // dual-Wi-Fi machine. That case degrades to the netsh path
            // below, which is scoped to `self.iface` by name. Only the
            // netsh-joined guard (`guid: None`, no guid ever captured)
            // keeps the previous `open_primary` behaviour, so the
            // single-adapter normal path is unchanged.
            let wlan = match self.guid {
                Some(guid) => WlanSession::open_guid(guid),
                None => WlanSession::open_primary(),
            };
            if let Some(wlan) = wlan {
                // Only disconnect/restore when confirmed on our temporary P2P profile or
                // explicitly Disconnected — never on `Unknown` query failure (M-06, E-03).
                let current_state = wlan.current_profile_state();
                // Match ONLY our own profile name so an expiring parked guard never
                // disconnects a newer P2P SoftAP join (R-E5).
                let still_on_temp = matches!(
                    &current_state,
                    CurrentWlanProfile::Connected(name) if name == &self.profile_name
                );
                let confirmed_disconnected =
                    matches!(current_state, CurrentWlanProfile::Disconnected);
                let mut restore_ok = !matches!(current_state, CurrentWlanProfile::Unknown);
                if still_on_temp {
                    let d_rc = wlan.disconnect();
                    if d_rc != 0 {
                        tracing::debug!("[p2p] WlanDisconnect rc={d_rc}");
                    }
                }
                let del_rc = wlan.delete_profile(&self.profile_name);
                if del_rc != 0 {
                    tracing::debug!("[p2p] WlanDeleteProfile({}) rc={del_rc}", self.profile_name);
                }
                if (still_on_temp || confirmed_disconnected)
                    && let Some(ref prev) = self.prev_ssid
                {
                    tracing::info!(
                        "[p2p] restoring previous WLAN profile on interface={} (profile={prev})",
                        self.iface
                    );
                    let c_rc = wlan.connect_profile(prev);
                    if c_rc != 0 {
                        restore_ok = false;
                        tracing::warn!("[p2p] WlanConnect({prev}) failed rc={c_rc}");
                    }
                } else {
                    tracing::info!(
                        "[p2p] removed temporary P2P WLAN profile on interface={}",
                        self.iface
                    );
                }
                if restore_ok {
                    clear_restore_state_for_profile(&self.profile_name);
                }
                return;
            }
            let current_profile = read_interfaces_utf8()
                .and_then(|text| parse_current_wlan_profile_for_iface(&text, &self.iface));
            // Match ONLY our own profile name so an expiring parked guard never
            // disconnects a newer P2P SoftAP join (R-E5).
            let still_on_temp = current_profile
                .as_deref()
                .is_some_and(|name| name == self.profile_name);
            let mut restore_ok = true;
            if still_on_temp {
                crate::warn_on_err!(
                    run_netsh(&["wlan", "disconnect", &format!("interface={}", self.iface),]),
                    "[p2p] netsh wlan disconnect failed"
                );
            }
            crate::warn_on_err!(
                run_netsh(&[
                    "wlan",
                    "delete",
                    "profile",
                    &format!("name={}", self.profile_name),
                    &format!("interface={}", self.iface),
                ]),
                "[p2p] netsh wlan delete profile failed"
            );
            if (still_on_temp || current_profile.is_none())
                && let Some(ref prev) = self.prev_ssid
            {
                tracing::info!(
                    "[p2p] restoring previous WLAN profile on interface={} (profile={prev})",
                    self.iface
                );
                match run_netsh(&[
                    "wlan",
                    "connect",
                    &format!("name={prev}"),
                    &format!("interface={}", self.iface),
                ]) {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        restore_ok = false;
                        tracing::warn!(
                            "[p2p] netsh wlan connect restore failed status={} stderr={}",
                            out.status,
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                    }
                    Err(err) => {
                        restore_ok = false;
                        tracing::warn!("[p2p] netsh wlan connect restore failed: {err:#}");
                    }
                }
            } else {
                tracing::info!(
                    "[p2p] removed temporary P2P WLAN profile on interface={}",
                    self.iface
                );
            }
            if restore_ok {
                clear_restore_state_for_profile(&self.profile_name);
            }
        }
    }

    impl Drop for P2pProfileGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    fn is_virtual_p2p_adapter_name(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.contains("wi-fi direct")
            || lower.contains("wifi direct")
            || lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|tok| matches!(tok, "p2p" | "wfd"))
    }

    fn is_non_p2p_adapter_name(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.contains("ethernet")
            || lower.contains("vethernet")
            || lower.contains("docker")
            || lower.contains("vmware")
            || lower.contains("virtualbox")
            || lower.contains("wintun")
            || lower.contains("tailscale")
            || lower.contains("wireguard")
            || lower.contains("tun")
            || lower.contains("tap")
            || lower.contains("vpn")
    }

    fn find_p2p_local_ip(
        iface: &str,
        kcp_ip: Ipv4Addr,
        client_ip: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        let ifaces = if_addrs::get_if_addrs().ok()?;
        let is_p2p_subnet = kcp_ip.octets()[..3] == [192, 168, 49];
        if let Some(exact) = client_ip {
            let exact_is_p2p_subnet = exact.octets()[..3] == [192, 168, 49];
            if exact_is_p2p_subnet {
                for i in &ifaces {
                    if let std::net::IpAddr::V4(v4) = i.ip()
                        && v4 == exact
                        && !v4.is_loopback()
                        && !v4.is_unspecified()
                        && !is_non_p2p_adapter_name(&i.name)
                    {
                        return Some(v4);
                    }
                }
            } else if exact.octets()[..3] == kcp_ip.octets()[..3] {
                // Outside 192.168.49.0/24, only accept `exact` on the joined Wi-Fi interface or a
                // Wi-Fi Direct virtual adapter so crafted offers cannot match wired Ethernet/VPN.
                for i in &ifaces {
                    if let std::net::IpAddr::V4(v4) = i.ip()
                        && v4 == exact
                        && !v4.is_loopback()
                        && !v4.is_unspecified()
                        && (i.name.eq_ignore_ascii_case(iface)
                            || is_virtual_p2p_adapter_name(&i.name))
                        && !is_non_p2p_adapter_name(&i.name)
                    {
                        return Some(v4);
                    }
                }
            }
        }
        // Only fall back to subnet matching inside the standard Wi-Fi Direct SoftAP /24
        // so a forged offer cannot trick us into treating an existing LAN adapter as joined.
        if !is_p2p_subnet {
            return None;
        }
        let prefix = kcp_ip.octets();
        for i in &ifaces {
            if let std::net::IpAddr::V4(v4) = i.ip()
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !is_non_p2p_adapter_name(&i.name)
                && v4.octets()[..3] == prefix[..3]
            {
                return Some(v4);
            }
        }
        None
    }

    fn validate_p2p_offer(offer: &UpgradeOffer) -> Result<()> {
        ensure!(
            !offer.wifi.ssid.is_empty()
                && offer.wifi.ssid.len() <= 32
                && !offer.wifi.ssid.chars().any(char::is_control),
            "invalid P2P offer SSID"
        );
        ensure!(!offer.wifi.password.is_empty(), "empty P2P passphrase");
        ensure!(
            offer.wifi.kcp_port != 0
                && !offer.wifi.kcp_ip.is_unspecified()
                && !offer.wifi.kcp_ip.is_loopback()
                && !offer.wifi.kcp_ip.is_multicast(),
            "invalid P2P KCP endpoint {}:{}",
            offer.wifi.kcp_ip,
            offer.wifi.kcp_port
        );
        Ok(())
    }

    pub(super) fn is_addr_not_ready(err: &std::io::Error) -> bool {
        err.kind() == std::io::ErrorKind::AddrNotAvailable
            || matches!(err.raw_os_error(), Some(10049..=10051))
    }

    fn probe_p2p_udp_ready(local_ip: Ipv4Addr, peer: SocketAddr) -> std::io::Result<()> {
        if crate::transport::net_bypass::interface_index_for_ipv4(local_ip).is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "interface index not yet registered in IP table",
            ));
        }
        let sock = std::net::UdpSocket::bind((local_ip, 0))?;
        sock.connect(peer)?;
        Ok(())
    }

    async fn bind_and_connect_p2p_socket(
        local_ip: Ipv4Addr,
        peer: SocketAddr,
        deadline: Instant,
    ) -> Result<Arc<tokio::net::UdpSocket>> {
        let retry_deadline = deadline.min(Instant::now() + Duration::from_secs(3));
        let mut logged_retry = false;
        loop {
            let err = if net_bypass::interface_index_for_ipv4(local_ip).is_none() {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "interface index not yet registered in IP table",
                )
            } else {
                match net_bypass::bind_udp_to_local(local_ip).await {
                    Ok(sock) => match sock.connect(peer).await {
                        Ok(()) => return Ok(Arc::new(sock)),
                        Err(e) => e,
                    },
                    Err(e) => e,
                }
            };
            if is_addr_not_ready(&err) && Instant::now() < retry_deadline {
                if !logged_retry {
                    tracing::debug!(
                        "[p2p] local IP {local_ip} not yet bindable/routable ({err}); retrying"
                    );
                    logged_retry = true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            return Err(anyhow::Error::from(err).context("bind secondary P2P UDP socket"));
        }
    }

    pub(super) fn should_cancel_p2p_join_event(
        target_full: u32,
        recv: &std::result::Result<
            crate::session::SessionEvent,
            tokio::sync::broadcast::error::RecvError,
        >,
    ) -> bool {
        match recv {
            Ok(crate::session::SessionEvent::LinkUpgradeFailed { full, .. }) => {
                *full == target_full
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => true,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) | Ok(_) => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn join_softap_blocking(
        iface: &str,
        ssid: &str,
        password: &str,
        kcp_ip: Ipv4Addr,
        kcp_port: u16,
        client_ip: Option<Ipv4Addr>,
        deadline: Instant,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<(Ipv4Addr, P2pProfileGuard)> {
        ensure!(
            !ssid.is_empty() && ssid.len() <= 32,
            "invalid P2P SSID length"
        );
        ensure!(!password.is_empty(), "empty P2P passphrase");

        let peer_kcp = SocketAddr::from((kcp_ip, kcp_port));
        let profile_name = p2p_profile_name(ssid);
        let xml = build_wpa2_profile_xml(&profile_name, ssid, password);

        // Fast native path via wlanapi.dll: zero subprocess spawns, WPA2 passphrase never touches disk!
        if let Some(wlan) = WlanSession::open_primary() {
            let prev_ssid = wlan
                .current_profile_name()
                .filter(|s| s != ssid && !s.starts_with(P2P_PROFILE_PREFIX));
            save_restore_state(&P2pRestoreState {
                profile_name: profile_name.clone(),
                prev_profile_name: prev_ssid.clone(),
                iface: iface.to_string(),
                owner_pid: std::process::id(),
                owner_start_time: process_creation_time(std::process::id()).unwrap_or(0),
            });
            match wlan.set_profile(&xml) {
                Ok(()) => {
                    let mut guard = P2pProfileGuard {
                        iface: iface.to_string(),
                        profile_name: profile_name.clone(),
                        prev_ssid,
                        // `Guid` is `Copy`, so `wlan` stays usable below.
                        guid: Some(wlan.guid),
                        cleaned: false,
                    };
                    let acm = wlan.register_acm_notifications(&profile_name);
                    let mut connected_issued = false;
                    let mut scanned_once = false;
                    let mut last_connect_try = Instant::now() - Duration::from_secs(5);
                    let mut logged_settle = false;
                    let is_standard_p2p = kcp_ip.octets()[..3] == [192, 168, 49];
                    while Instant::now() < deadline {
                        if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                            guard.cleanup();
                            bail!("P2P join cancelled because session closed");
                        }
                        if connected_issued
                            && let Some(ref acm_guard) = acm
                            && acm_guard.attempt_failures() >= 2
                            && !acm_guard.is_connected()
                            && find_p2p_local_ip(iface, kcp_ip, client_ip).is_none()
                        {
                            let reason = acm_guard.last_reason();
                            tracing::info!(
                                "[p2p] ACM reported {} connect failure(s) (reason=0x{reason:x}); fast-falling back to LAN",
                                acm_guard.attempt_failures()
                            );
                            guard.cleanup();
                            bail!("P2P WLAN connect failed (ACM reason=0x{reason:x})");
                        }
                        let candidate_ip = if is_standard_p2p
                            || connected_issued
                            || acm.as_ref().is_some_and(WlanAcmGuard::is_connected)
                        {
                            find_p2p_local_ip(iface, kcp_ip, client_ip)
                        } else {
                            None
                        };
                        if let Some(local_ip) = candidate_ip {
                            match probe_p2p_udp_ready(local_ip, peer_kcp) {
                                Ok(()) => {
                                    tracing::info!(
                                        "[p2p] joined phone GO subnet via wlanapi interface={iface} local_ip={local_ip} peer_kcp={kcp_ip}"
                                    );
                                    return Ok((local_ip, guard));
                                }
                                Err(err) if is_addr_not_ready(&err) => {
                                    if !logged_settle {
                                        tracing::debug!(
                                            "[p2p] waiting for P2P local IP {local_ip} on {iface} to settle: {err}"
                                        );
                                        logged_settle = true;
                                    }
                                    std::thread::sleep(Duration::from_millis(30));
                                    continue;
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        "[p2p] probe UDP on {local_ip} failed unexpectedly: {err}"
                                    );
                                }
                            }
                        }
                        let retry_after = if acm.as_ref().is_some_and(WlanAcmGuard::is_connected) {
                            // Already associated at L2; wait for DHCP/IP without issuing redundant WlanConnect.
                            Duration::from_secs(10)
                        } else if connected_issued {
                            Duration::from_millis(2500)
                        } else {
                            Duration::from_millis(200)
                        };
                        if !connected_issued || last_connect_try.elapsed() >= retry_after {
                            if !scanned_once {
                                let scan_rc = wlan.scan(Some(ssid));
                                scanned_once = true;
                                tracing::debug!(
                                    "[p2p] triggered directed WlanScan(ssid) before connect on {iface} (rc={scan_rc})"
                                );
                                if scan_rc == 0 {
                                    for _ in 0..3 {
                                        if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                                            guard.cleanup();
                                            bail!("P2P join cancelled because session closed");
                                        }
                                        std::thread::sleep(Duration::from_millis(50));
                                    }
                                }
                            }
                            if let Some(ref acm_guard) = acm {
                                acm_guard.reset_connected();
                            }
                            let rc = wlan.connect_profile(&profile_name);
                            last_connect_try = Instant::now();
                            if rc == 0 {
                                connected_issued = true;
                            }
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    guard.cleanup();
                    bail!(
                        "timed out waiting for DHCP address in P2P subnet {kcp_ip}/24 on {iface}"
                    );
                }
                Err((rc, reason)) => {
                    clear_restore_state();
                    tracing::warn!(
                        "[p2p] WlanSetProfile failed (code={rc} reason={reason}); falling back to netsh"
                    );
                }
            }
        }

        // Fallback if wlanapi handle could not be opened: capture the Windows
        // WLAN profile name (not SSID) for `netsh wlan connect name=` (M-07).
        let temp_profile = profile_name.clone();
        let prev_handle = std::thread::spawn(move || {
            read_interfaces_utf8()
                .and_then(|text| parse_current_wlan_profile(&text))
                .filter(|p| p != &temp_profile && !p.starts_with(P2P_PROFILE_PREFIX))
        });

        let xml_path: PathBuf = std::env::temp_dir().join(format!(
            "{TEMP_XML_PREFIX}{}.xml",
            uuid::Uuid::new_v4().simple()
        ));
        write_private_file_sync(&xml_path, xml.as_bytes())
            .context("write temporary WLAN profile XML")?;

        let add_res = run_netsh(&[
            "wlan",
            "add",
            "profile",
            &format!("filename={}", xml_path.display()),
            &format!("interface={iface}"),
            "user=current",
        ]);
        let _ = std::fs::remove_file(&xml_path);
        let prev_ssid = prev_handle.join().ok().flatten();

        let add_out = add_res.context("invoke netsh wlan add profile")?;
        if !add_out.status.success() {
            bail!(
                "netsh wlan add profile failed: status={:?}",
                add_out.status.code()
            );
        }

        save_restore_state(&P2pRestoreState {
            profile_name: profile_name.clone(),
            prev_profile_name: prev_ssid.clone(),
            iface: iface.to_string(),
            owner_pid: std::process::id(),
            owner_start_time: process_creation_time(std::process::id()).unwrap_or(0),
        });

        let mut guard = P2pProfileGuard {
            iface: iface.to_string(),
            profile_name: profile_name.clone(),
            prev_ssid,
            // netsh path never captured an interface guid (P0-6).
            guid: None,
            cleaned: false,
        };

        let mut connected_issued = false;
        let mut last_connect_try = Instant::now() - Duration::from_secs(5);
        let mut logged_settle = false;
        let is_standard_p2p = kcp_ip.octets()[..3] == [192, 168, 49];
        while Instant::now() < deadline {
            if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                guard.cleanup();
                bail!("P2P join cancelled because session closed");
            }
            let candidate_ip = if is_standard_p2p || connected_issued {
                find_p2p_local_ip(iface, kcp_ip, client_ip)
            } else {
                None
            };
            if let Some(local_ip) = candidate_ip {
                match probe_p2p_udp_ready(local_ip, peer_kcp) {
                    Ok(()) => {
                        tracing::info!(
                            "[p2p] joined phone GO subnet on interface={iface} local_ip={local_ip} peer_kcp={kcp_ip}"
                        );
                        return Ok((local_ip, guard));
                    }
                    Err(err) if is_addr_not_ready(&err) => {
                        if !logged_settle {
                            tracing::debug!(
                                "[p2p] waiting for P2P local IP {local_ip} on {iface} to settle: {err}"
                            );
                            logged_settle = true;
                        }
                        std::thread::sleep(Duration::from_millis(40));
                        continue;
                    }
                    Err(err) => {
                        tracing::debug!("[p2p] probe UDP on {local_ip} failed unexpectedly: {err}");
                    }
                }
            }
            let retry_after = if connected_issued {
                Duration::from_millis(2500)
            } else {
                Duration::from_millis(350)
            };
            if !connected_issued || last_connect_try.elapsed() >= retry_after {
                let conn = run_netsh(&[
                    "wlan",
                    "connect",
                    &format!("name={profile_name}"),
                    &format!("interface={iface}"),
                ]);
                last_connect_try = Instant::now();
                if let Ok(out) = conn
                    && out.status.success()
                {
                    connected_issued = true;
                }
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        guard.cleanup();
        bail!("timed out waiting for DHCP address in P2P subnet {kcp_ip}/24 on {iface}");
    }

    async fn handle_offer(
        session: &Session,
        full: u32,
        offer: UpgradeOffer,
        iface: String,
        own_mac: String,
        timeout: Duration,
        mut session_events: broadcast::Receiver<SessionEvent>,
    ) -> Result<()> {
        if !offer.medium.is_p2p() {
            return Ok(());
        }
        validate_p2p_offer(&offer)?;
        if super::JOIN_IN_PROGRESS
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            bail!("another P2P SoftAP join is already in progress");
        }
        struct JoinSlotGuard;
        impl Drop for JoinSlotGuard {
            fn drop(&mut self) {
                super::JOIN_IN_PROGRESS.store(false, std::sync::atomic::Ordering::Release);
            }
        }
        struct P2pJoinLease {
            guard: P2pProfileGuard,
            _busy: super::P2pBusyGuard,
            _slot: JoinSlotGuard,
        }
        let join_slot = JoinSlotGuard;
        let busy_guard = super::P2pBusyGuard::enter();
        let deadline = Instant::now() + timeout;
        let ssid = offer.wifi.ssid.clone();
        let password = offer.wifi.password.clone();
        let kcp_ip = offer.wifi.kcp_ip;
        let kcp_port = offer.wifi.kcp_port;
        let client_ip = offer.wifi.client_ip;
        let server_id = offer.server_id.clone();

        tracing::info!(
            "[p2p] joining phone GO ch={} via interface={iface}",
            offer.wifi.channel
        );
        tracing::debug!("[p2p] joining phone GO details ssid={ssid} kcp={kcp_ip}:{kcp_port}");

        // Reuse the pre-drain receiver so no `LinkUpgradeFailed` emitted between
        // draining and starting the join can be lost (M-09).
        let mut session_events_open = true;
        // Move `busy_guard` and `join_slot` into the blocking task so cancelling `handle_offer`
        // cannot release `JOIN_IN_PROGRESS` while `join_softap_blocking` is still executing.
        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_worker = cancel_flag.clone();
        let mut join_handle = tokio::task::spawn_blocking(move || {
            let expected_profile = p2p_profile_name(&ssid);
            let peer_kcp = SocketAddr::from((kcp_ip, kcp_port));
            if let Some(mut parked) = take_parked_p2p_guard() {
                if parked.profile_name == expected_profile
                    && parked.iface.eq_ignore_ascii_case(&iface)
                    && let Some(local_ip) = find_p2p_local_ip(&iface, kcp_ip, client_ip)
                    && probe_p2p_udp_ready(local_ip, peer_kcp).is_ok()
                {
                    tracing::info!(
                        "[p2p] reused warm SoftAP association (0ms rejoin) interface={iface} local_ip={local_ip}"
                    );
                    return Ok((
                        local_ip,
                        P2pJoinLease {
                            guard: parked,
                            _busy: busy_guard,
                            _slot: join_slot,
                        },
                    ));
                }
                // Different SSID or IP expired: clean up parked profile before fresh join.
                parked.cleanup();
            }
            let res = join_softap_blocking(
                &iface,
                &ssid,
                &password,
                kcp_ip,
                kcp_port,
                client_ip,
                deadline,
                &cancel_worker,
            );
            res.map(|(ip, guard)| {
                (
                    ip,
                    P2pJoinLease {
                        guard,
                        _busy: busy_guard,
                        _slot: join_slot,
                    },
                )
            })
        });
        let (local_ip, mut lease) = loop {
            let cancel_reason = tokio::select! {
                joined = &mut join_handle => {
                    break joined.context("P2P join worker panicked")??;
                }
                ev = session_events.recv(), if session_events_open => {
                    match &ev {
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::debug!(
                                "[p2p] session events lagged by {skipped} while waiting for P2P join; relying on is_closed/deadline"
                            );
                            None
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            session_events_open = false;
                            Some("session event channel closed")
                        }
                        Ok(crate::session::SessionEvent::LinkUpgradeFailed { full: failed_full, reason })
                            if should_cancel_p2p_join_event(full, &ev) =>
                        {
                            tracing::info!(
                                "[p2p] cancelling in-flight join on full={failed_full} after LinkUpgradeFailed: {reason}"
                            );
                            Some("link upgrade failed")
                        }
                        Ok(_) => None,
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(120)) => {
                    session.is_closed().then_some("session closed")
                }
            };
            if let Some(reason) = cancel_reason {
                cancel_flag.store(true, std::sync::atomic::Ordering::Release);
                let _ = session.cancel_link_upgrade(full).await;
                // Wait for blocking cleanup so Wi-Fi is restored before returning.
                let joined = join_handle.await.context("P2P join worker panicked")?;
                if let Ok((_, mut lease)) = joined {
                    let _ = tokio::task::spawn_blocking(move || {
                        lease.guard.cleanup();
                        drop(lease);
                    })
                    .await;
                }
                bail!("P2P join cancelled ({reason})");
            }
        };

        let peer_addr = SocketAddr::from((kcp_ip, kcp_port));
        let socket = match bind_and_connect_p2p_socket(local_ip, peer_addr, deadline).await {
            Ok(sock) => sock,
            Err(e) => {
                let _ = tokio::task::spawn_blocking(move || {
                    lease.guard.cleanup();
                    drop(lease);
                })
                .await;
                return Err(e);
            }
        };
        let tunnel_port = socket.local_addr().ok().map(|a| a.port());
        let introduction = upgrade::introduction(
            session.account().short_id().as_bytes(),
            &server_id,
            &own_mac,
            offer.medium,
        );
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(4));

        if let Err(e) = session
            .upgrade_physical(UpgradePhysicalParams {
                io: PhysicalIo {
                    socket,
                    peer: SocketAddr::from((kcp_ip, kcp_port)),
                    incoming: None,
                },
                medium: MEDIUM_P2P,
                full,
                introduction,
                tunnel_port,
                local: local_ip,
                peer: kcp_ip,
                timeout: remaining,
            })
            .await
        {
            let _ = session.cancel_link_upgrade(full).await;
            let _ = tokio::task::spawn_blocking(move || {
                lease.guard.cleanup();
                drop(lease);
            })
            .await;
            return Err(e.context("attach secondary P2P physical link"));
        }

        tracing::info!(
            "[p2p] session={} secondary P2P link active",
            session.log_id()
        );
        tracing::debug!(
            "[p2p] session={} secondary P2P link endpoints: {local_ip} -> {kcp_ip}:{kcp_port}",
            session.log_id()
        );

        // Keep temporary WLAN association alive while secondary Direct link is active;
        // clean up and restore previous Wi-Fi once the phone tears down P2P, session closes,
        // or the settling grace expires without ever observing `LinkKind::Direct`.
        let sess_watch = session.clone();
        let mut events = session.events();
        tokio::spawn(async move {
            let watch_started = Instant::now();
            let mut observed_direct = sess_watch.link_kind() == Some(LinkKind::Direct);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {
                        if super::should_exit_p2p_watch(
                            sess_watch.is_closed(),
                            sess_watch.link_kind(),
                            &mut observed_direct,
                            watch_started.elapsed(),
                            super::P2P_SETTLE_GRACE,
                        ) {
                            break;
                        }
                    }
                    ev = events.recv() => match ev {
                        Ok(SessionEvent::State(SessionState::Active { kind })) => {
                            if super::should_exit_p2p_watch(
                                false,
                                Some(kind),
                                &mut observed_direct,
                                watch_started.elapsed(),
                                super::P2P_SETTLE_GRACE,
                            ) {
                                break;
                            }
                        }
                        Ok(SessionEvent::Disconnected(_))
                        | Err(broadcast::error::RecvError::Closed) => break,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        _ => {}
                    }
                }
            }
            if observed_direct
                && !sess_watch.is_closed()
                && has_wired_lan_interface(&lease.guard.iface)
            {
                let P2pJoinLease {
                    guard,
                    _busy,
                    _slot,
                } = lease;
                park_p2p_guard_for_wired_reuse(guard);
                drop(_busy);
                drop(_slot);
            } else {
                let _ = tokio::task::spawn_blocking(move || {
                    lease.guard.cleanup();
                    drop(lease);
                })
                .await;
            }
        });

        Ok(())
    }

    /// Initiates an outbound `PhysicalLink` upgrade from an active BLE session to Wi-Fi Direct /
    /// P2P SoftAP (`medium = P2P`).
    pub async fn upgrade_ble_to_p2p(
        session: &Session,
        wlan_iface: String,
        own_mac: String,
        timeout: std::time::Duration,
    ) -> crate::Result<()> {
        let mut events = session.events();
        let query = crate::protocol::messages::upgrade::query(
            &own_mac,
            crate::protocol::messages::upgrade::UpgradeMedium::P2p,
        );
        let full = session.begin_link_upgrade(&query, timeout).await?;
        let deadline = tokio::time::Instant::now() + timeout;
        let res: crate::Result<()> = async {
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    bail!("等待手机开启 Wi-Fi 直连热点超时");
                }
                match tokio::time::timeout(remaining, events.recv()).await {
                    Ok(Ok(SessionEvent::LinkUpgrade {
                        full: ev_full,
                        outgoing: true,
                        frame,
                        ..
                    })) if ev_full == full => {
                        let offer = UpgradeOffer::decode(&frame)
                            .context("decode BLE->P2P ServerAvailable")?
                            .context("BLE->P2P ServerAvailable missing Wi-Fi Direct credentials")?;
                        ensure!(
                            offer.medium.is_p2p(),
                            "phone replied with non-P2P upgrade medium ({:?})",
                            offer.medium
                        );
                        handle_offer(session, full, offer, wlan_iface, own_mac, timeout, events)
                            .await?;
                        // Wait briefly for `PhysicalActor` to flip `session.link_kind()` to `Direct`.
                        let wait_direct = tokio::time::Instant::now() + Duration::from_secs(10);
                        while session.link_kind() != Some(LinkKind::Direct) {
                            if session.is_closed() {
                                bail!("BLE session closed during Wi-Fi Direct promotion");
                            }
                            if tokio::time::Instant::now() >= wait_direct {
                                bail!("Wi-Fi Direct link did not become active in time");
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        return Ok(());
                    }
                    Ok(Ok(SessionEvent::LinkUpgradeFailed {
                        full: ev_full,
                        reason,
                    })) if ev_full == full => {
                        bail!("手机拒绝或取消了 Wi-Fi 直连升级：{reason}");
                    }
                    Ok(Ok(SessionEvent::Disconnected(reason))) => {
                        bail!("蓝牙会话在升级 Wi-Fi 直连期间断开：{reason}");
                    }
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        bail!("session event stream closed during Wi-Fi Direct upgrade");
                    }
                    Ok(Ok(_)) => continue,
                    Err(_) => {
                        bail!("等待手机开启 Wi-Fi 直连热点超时");
                    }
                }
            }
        }
        .await;
        if res.is_err() {
            // Ensure `UpgradeState::Client` is cleared on every failure exit path (DS-L2).
            let _ = session.cancel_link_upgrade(full).await;
        }
        res
    }

    pub fn spawn_inbound_p2p_handler(
        session: Session,
        wlan_iface: String,
        own_mac: String,
    ) -> tokio::task::JoinHandle<()> {
        let mut events = session.events();
        let mut failed_fulls = std::collections::HashSet::<u32>::new();
        let mut pending_offers = std::collections::VecDeque::<(u32, Vec<u8>)>::new();
        let mut last_p2p_failure: Option<Instant> = None;
        tokio::spawn(async move {
            loop {
                let (full, frame) = if let Some(queued) = pending_offers.pop_front() {
                    queued
                } else {
                    let ev = tokio::select! {
                        ev = events.recv() => ev,
                        // Exit promptly if the actor panicked/aborted without emitting
                        // `Disconnected` (this task holds a `Session` Arc, L-03).
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {
                            if session.is_closed() {
                                break;
                            }
                            continue;
                        }
                    };
                    match ev {
                        Ok(SessionEvent::LinkUpgradeFailed { full, .. }) => {
                            if failed_fulls.len() >= 256 {
                                failed_fulls.clear();
                            }
                            failed_fulls.insert(full);
                            continue;
                        }
                        Ok(SessionEvent::LinkUpgrade {
                            full,
                            outgoing: false,
                            frame,
                            ..
                        }) => (full, frame),
                        Ok(SessionEvent::Disconnected(_))
                        | Err(broadcast::error::RecvError::Closed) => break,
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        _ => continue,
                    }
                };
                // Subscribe BEFORE draining so any `LinkUpgradeFailed` emitted
                // concurrently after drain returns `Empty` is captured in
                // `offer_events` (M-09). Preserve any concurrently queued inbound
                // `LinkUpgrade` offers instead of silently dropping them (M-03).
                let offer_events = session.events();
                loop {
                    match events.try_recv() {
                        Ok(SessionEvent::LinkUpgradeFailed { full: f, .. }) => {
                            if failed_fulls.len() >= 256 {
                                failed_fulls.clear();
                            }
                            failed_fulls.insert(f);
                        }
                        Ok(SessionEvent::LinkUpgrade {
                            full: q_full,
                            outgoing: false,
                            frame: q_frame,
                            ..
                        }) => {
                            if pending_offers.len() < 16 {
                                pending_offers.push_back((q_full, q_frame));
                            } else {
                                let _ = session.cancel_link_upgrade(q_full).await;
                            }
                        }
                        Ok(SessionEvent::Disconnected(_))
                        | Err(broadcast::error::TryRecvError::Closed) => {
                            return;
                        }
                        Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                        Err(broadcast::error::TryRecvError::Empty) => break,
                    }
                }
                if failed_fulls.remove(&full) {
                    tracing::debug!(
                        "[p2p] session={} skipping already-failed queued offer full={full}",
                        session.log_id()
                    );
                    continue;
                }
                match UpgradeOffer::decode(&frame) {
                    Ok(Some(offer)) if offer.medium.is_p2p() => {
                        let is_lan = session.link_kind() == Some(LinkKind::Lan);
                        let prefer_p2p = session.prefer_p2p_upgrade();
                        let hotspot_gw = is_lan
                            && prefer_p2p
                            && crate::discovery::is_peer_default_gateway(
                                session.local_ip(),
                                session.peer_ip(),
                            );
                        if is_lan && (!prefer_p2p || hotspot_gw) {
                            tracing::info!(
                                "[p2p] session={} skipping inbound P2P offer full={full} (prefer_p2p={prefer_p2p}, hotspot_gw={hotspot_gw})",
                                session.log_id()
                            );
                            let _ = session.cancel_link_upgrade(full).await;
                            continue;
                        }
                        if is_lan
                            && super::is_in_p2p_failure_cooldown(
                                last_p2p_failure,
                                Instant::now(),
                                super::P2P_SESSION_FAILURE_COOLDOWN,
                            )
                        {
                            tracing::info!(
                                "[p2p] session={} skipping inbound P2P offer full={full} during {}s failure cooldown (staying on LAN)",
                                session.log_id(),
                                super::P2P_SESSION_FAILURE_COOLDOWN.as_secs()
                            );
                            let _ = session.cancel_link_upgrade(full).await;
                            continue;
                        }
                        if let Err(err) = handle_offer(
                            &session,
                            full,
                            offer,
                            wlan_iface.clone(),
                            own_mac.clone(),
                            JOIN_TIMEOUT,
                            offer_events,
                        )
                        .await
                        {
                            last_p2p_failure = Some(Instant::now());
                            tracing::warn!(
                                "[p2p] session={} inbound P2P upgrade failed full={full}: {err:#}",
                                session.log_id()
                            );
                            // Immediately cancel so the session falls back to LAN
                            // instead of stalling until the 24s/30s deadline (H-03).
                            let _ = session.cancel_link_upgrade(full).await;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(
                            "[p2p] session={} failed to decode LinkUpgrade offer full={full}: {err:#}",
                            session.log_id()
                        );
                        let _ = session.cancel_link_upgrade(full).await;
                    }
                }
            }
        })
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::WlanAdapterInfo;
    use crate::session::Session;

    pub fn cleanup_stale_p2p_state() {}

    pub fn flush_parked_p2p_guard() {}

    pub fn detect_windows_wlan() -> Option<WlanAdapterInfo> {
        None
    }

    pub async fn upgrade_ble_to_p2p(
        _session: &Session,
        _wlan_iface: String,
        _own_mac: String,
        _timeout: std::time::Duration,
    ) -> crate::Result<()> {
        anyhow::bail!("BLE -> Wi-Fi Direct upgrade is not implemented on this platform yet")
    }

    pub fn spawn_inbound_p2p_handler(
        _session: Session,
        _wlan_iface: String,
        _own_mac: String,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async {})
    }
}

pub use imp::{
    cleanup_stale_p2p_state, detect_windows_wlan, flush_parked_p2p_guard,
    spawn_inbound_p2p_handler, upgrade_ble_to_p2p,
};

/// Helper for tests and diagnostics.
pub const DEFAULT_P2P_JOIN_TIMEOUT: Duration = Duration::from_secs(14);

#[cfg(test)]
mod watch_tests {
    use super::*;
    use crate::session::LinkKind;

    #[test]
    fn p2p_busy_grace_covers_post_restore_dhcp_window() {
        let now = Instant::now();
        assert!(is_p2p_busy_at(1, None, now, P2P_RESTORE_GRACE));
        assert!(!is_p2p_busy_at(0, None, now, P2P_RESTORE_GRACE));
        assert!(is_p2p_busy_at(
            0,
            Some(now),
            now + Duration::from_secs(3),
            P2P_RESTORE_GRACE
        ));
        assert!(!is_p2p_busy_at(
            0,
            Some(now),
            now + P2P_RESTORE_GRACE,
            P2P_RESTORE_GRACE
        ));
    }

    #[test]
    fn p2p_session_failure_cooldown_blocks_rapid_retries() {
        let now = Instant::now();
        assert!(!is_in_p2p_failure_cooldown(
            None,
            now,
            P2P_SESSION_FAILURE_COOLDOWN
        ));
        assert!(is_in_p2p_failure_cooldown(
            Some(now),
            now + Duration::from_secs(30),
            P2P_SESSION_FAILURE_COOLDOWN
        ));
        assert!(!is_in_p2p_failure_cooldown(
            Some(now),
            now + P2P_SESSION_FAILURE_COOLDOWN,
            P2P_SESSION_FAILURE_COOLDOWN
        ));
    }

    #[test]
    fn p2p_watch_grace_exits_on_cancel_before_first_poll_and_after_direct_drop() {
        let mut observed = false;
        // Within settling grace before Direct is observed: keep waiting.
        assert!(!should_exit_p2p_watch(
            false,
            Some(LinkKind::Lan),
            &mut observed,
            Duration::from_secs(1),
            P2P_SETTLE_GRACE,
        ));
        assert!(!observed);

        // Phone cancelled before watcher ever saw Direct: exit once grace elapses.
        assert!(should_exit_p2p_watch(
            false,
            Some(LinkKind::Lan),
            &mut observed,
            P2P_SETTLE_GRACE,
            P2P_SETTLE_GRACE,
        ));

        // Direct observed: stay alive while Direct, exit immediately once reverted to Lan.
        assert!(!should_exit_p2p_watch(
            false,
            Some(LinkKind::Direct),
            &mut observed,
            Duration::from_secs(1),
            P2P_SETTLE_GRACE,
        ));
        assert!(observed);
        assert!(should_exit_p2p_watch(
            false,
            Some(LinkKind::Lan),
            &mut observed,
            Duration::from_secs(2),
            P2P_SETTLE_GRACE,
        ));

        // Closed session always exits immediately.
        let mut fresh = false;
        assert!(should_exit_p2p_watch(
            true,
            Some(LinkKind::Direct),
            &mut fresh,
            Duration::ZERO,
            P2P_SETTLE_GRACE,
        ));
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::imp::parse_wlan_interfaces;

    #[test]
    fn addr_not_ready_matches_windows_dad_and_unreachable_errors() {
        assert!(super::imp::is_addr_not_ready(&std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "not ready",
        )));
        assert!(super::imp::is_addr_not_ready(
            &std::io::Error::from_raw_os_error(10049)
        ));
        assert!(super::imp::is_addr_not_ready(
            &std::io::Error::from_raw_os_error(10050)
        ));
        assert!(super::imp::is_addr_not_ready(
            &std::io::Error::from_raw_os_error(10051)
        ));
        assert!(!super::imp::is_addr_not_ready(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        )));
    }

    #[test]
    fn should_cancel_p2p_join_event_filters_full_and_lagged() {
        assert!(super::imp::should_cancel_p2p_join_event(
            42,
            &Ok(crate::session::SessionEvent::LinkUpgradeFailed {
                full: 42,
                reason: "timeout".into(),
            })
        ));
        assert!(!super::imp::should_cancel_p2p_join_event(
            42,
            &Ok(crate::session::SessionEvent::LinkUpgradeFailed {
                full: 99,
                reason: "other".into(),
            })
        ));
        assert!(!super::imp::should_cancel_p2p_join_event(
            42,
            &Err(tokio::sync::broadcast::error::RecvError::Lagged(5))
        ));
        assert!(super::imp::should_cancel_p2p_join_event(
            42,
            &Err(tokio::sync::broadcast::error::RecvError::Closed)
        ));
    }

    #[test]
    fn parses_english_and_disconnected_wlan() {
        let sample = "\
There is 1 interface on the system:
    Name                   : WLAN
    Description            : Realtek 8852CE WiFi 6E PCI-E NIC
    Physical address       : 9C:C7:D3:86:DE:4A
    State                  : disconnected
    Radio status           : Hardware On
                             Software On
";
        let info = parse_wlan_interfaces(sample).unwrap();
        assert_eq!(info.interface_name, "WLAN");
        assert_eq!(info.mac_address, "9c:c7:d3:86:de:4a");
        assert_eq!(info.connected_ssid, None);
    }

    #[test]
    fn wlan_api_struct_layouts_match_windows_sdk() {
        super::imp::check_wlan_struct_sizes();
    }

    #[test]
    fn parses_connected_utf8_ssid() {
        let sample = "\
    名称                   : WLAN
    物理地址               : 9c:c7:d3:86:de:4a
    状态                   : 已连接
    SSID                   : 示例WiFi
    硬件                   : 开
    软件                   : 开
";
        let info = parse_wlan_interfaces(sample).unwrap();
        assert_eq!(info.interface_name, "WLAN");
        assert_eq!(info.connected_ssid.as_deref(), Some("示例WiFi"));
    }

    #[test]
    fn profile_xml_separates_prefixed_profile_name_from_ssid() {
        let xml = super::imp::build_wpa2_profile_xml(
            "MiHC-P2P-DIRECT-AB-1234",
            "DIRECT-AB-1234",
            "pass&word<1>",
        );
        assert!(xml.contains("<name>MiHC-P2P-DIRECT-AB-1234</name>"));
        assert!(xml.contains("<name>DIRECT-AB-1234</name>"));
        assert!(xml.contains("pass&amp;word&lt;1&gt;"));
    }

    #[test]
    fn skip_restore_cleanup_respects_live_owner_pid_and_start_time() {
        let me = std::process::id();
        let my_start = super::imp::process_creation_time(me);
        assert!(my_start.is_some_and(|t| t != 0));
        assert!(!super::imp::should_skip_restore_cleanup(
            None,
            None,
            me,
            |_, _| true
        ));
        assert!(!super::imp::should_skip_restore_cleanup(
            Some(0),
            Some(1),
            me,
            |_, _| true
        ));
        assert!(!super::imp::should_skip_restore_cleanup(
            Some(me),
            my_start,
            me,
            |_, _| true
        ));
        assert!(super::imp::should_skip_restore_cleanup(
            Some(me + 1),
            Some(123),
            me,
            |_, _| true
        ));
        assert!(!super::imp::should_skip_restore_cleanup(
            Some(me + 1),
            Some(123),
            me,
            |_, _| false
        ));
        assert!(super::imp::is_process_alive(me, my_start));
        // Mismatched creation time simulates PID reuse by another process.
        assert!(!super::imp::is_process_alive(
            me,
            my_start.map(|t| t.saturating_add(1))
        ));
    }
}
