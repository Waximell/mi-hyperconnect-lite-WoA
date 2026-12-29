//! Pixel-faithful Light-Mode 3-step wizard + Feature Hub matching Mi HyperConnect Lite v1.4.2.
//! Every row uses explicit computed widths (zero nested right-to-left clipping/overlap bugs).
use crate::{
    daemon::{DaemonCommand, DaemonEvent, DaemonHandle, TransferSnapshot},
    diagnostics::{self, DiagnosticReport, Severity},
    tray::{AppTray, TrayAction},
    win32_window,
};
use egui::{
    Align, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame,
    Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, TextureHandle, TextureOptions,
    Vec2, ViewportCommand,
};
use mi_core::{
    AccountRecord, AppConfig, UpdateSource,
    config::TrayOpenMode,
    discovery::DeviceEndpoint,
    paths,
    updater::{self, CheckOutcome, DownloadProgress, DownloadResult, ReleaseInfo},
};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

// Exact v1.4.2 Light-Mode palette
const WIN_BG: Color32 = Color32::WHITE;
const OUTER_BORDER: Color32 = Color32::from_rgb(203, 213, 225);
const CARD_BG: Color32 = Color32::from_rgb(248, 250, 252);
const CARD_BORDER: Color32 = Color32::from_rgb(226, 232, 240);
const STEP_TRACK_BG: Color32 = Color32::from_rgb(241, 245, 249);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(15, 23, 42);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(71, 85, 105);
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);
const BLUE: Color32 = Color32::from_rgb(24, 119, 242);
const BLUE_HOVER: Color32 = Color32::from_rgb(17, 98, 206);
const BLUE_LINK: Color32 = Color32::from_rgb(37, 99, 235);
const GREEN: Color32 = Color32::from_rgb(22, 163, 74);
const GREEN_TEXT: Color32 = Color32::from_rgb(21, 128, 61);
const GREEN_BG: Color32 = Color32::from_rgb(230, 247, 237);
const GREEN_BORDER: Color32 = Color32::from_rgb(187, 230, 204);
const AMBER: Color32 = Color32::from_rgb(180, 83, 9);
const RED: Color32 = Color32::from_rgb(220, 38, 38);
const BTN_SOFT_BG: Color32 = Color32::from_rgb(237, 242, 247);
const BTN_SOFT_HOVER: Color32 = Color32::from_rgb(226, 232, 240);
const TOGGLE_OFF: Color32 = Color32::from_rgb(203, 213, 225);
const DIVIDER: Color32 = Color32::from_rgb(226, 232, 240);

pub const WIN_W: f32 = 448.0;
pub const WIN_H_LOGIN: f32 = 536.0;
pub const WIN_H_SETTINGS: f32 = 888.0;
pub const WIN_H_LAUNCH: f32 = 564.0;
pub const WIN_H_SEND: f32 = 496.0;
pub const WIN_H_SEND_CONTEXT: f32 = 392.0;
const MAX_AVATAR_BYTES: u64 = 20 * 1024 * 1024;
const DIAG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const SEND_AWAITING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const UPDATE_UP_TO_DATE_DURATION: std::time::Duration = std::time::Duration::from_secs(3);
const UPDATE_ERROR_BANNER_DURATION: std::time::Duration = std::time::Duration::from_secs(4);
const MAX_SEND_ITEMS_INLINE: usize = 1;
pub const UPDATE_WIN_W: f32 = 460.0;
pub const UPDATE_WIN_H: f32 = 524.0;
const GITHUB_REPO_URL: &str = "https://github.com/Aurum807/mi-hyperconnect-lite";
const STAR_PROMPT_THRESHOLD: u32 = 5;
const MAX_UPDATE_PAYLOAD_BYTES: u64 = 256 * 1024;

enum UpdateDownloadMsg {
    Progress(DownloadProgress),
    Done(Result<DownloadResult, String>),
}

pub fn demo_release_info() -> ReleaseInfo {
    ReleaseInfo {
        tag: "v2.5.0".into(),
        version: "2.5.0".into(),
        name: "v2.5.0 示例更新".into(),
        body: "## 更新亮点\n- 新增自动检查更新与国内镜像加速下载\n- 优化局域网与手机个人热点文件传输稳定性\n- 支持用户按需开启高速传输（Wi-Fi 直连）\n\n## 修复内容\n- 修复部分机型在热点场景下发送文件提示连接失败的问题\n- 增强网络接口瞬间波动时的会话容错能力".into(),
        published_at: "2026-12-23".into(),
        html_url: updater::GITHUB_RELEASES_PAGE.into(),
        asset: Some(updater::ReleaseAsset {
            name: updater::expected_asset_name().into(),
            url: format!(
                "{}v2.5.0/{}",
                updater::ALLOWED_DOWNLOAD_PREFIX,
                updater::expected_asset_name()
            ),
            size: 5_600_000,
        }),
        checksums_url: None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SendUiMode {
    /// Launched from Windows right-click / SendTo with preselected files (compact view).
    ContextMenu,
    /// Launched from Settings / Tray or transitioned after a right-click send completes.
    InApp,
}

impl SendUiMode {
    pub fn window_height(self) -> f32 {
        match self {
            SendUiMode::ContextMenu => WIN_H_SEND_CONTEXT,
            SendUiMode::InApp => WIN_H_SEND,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Login,
    Settings,
    Launch,
    SendFiles,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsSubPage {
    Local,
    Main,
    Mirror,
    ClipboardSync,
    Modules,
    LanPcTransfer,
}

enum ModuleOpEvent {
    Progress(mi_core::modules::ModuleDownloadProgress),
    Done {
        id: &'static str,
        result: Result<PathBuf, String>,
    },
    UpdateChecked {
        id: &'static str,
        result: Result<mi_core::modules::ModuleUpdateCheck, String>,
    },
    ExtractProgress(String),
    ExtractDone(Result<String, String>),
}

impl Screen {
    pub fn window_height(self) -> f32 {
        match self {
            Screen::Login => WIN_H_LOGIN,
            Screen::Settings => WIN_H_SETTINGS,
            Screen::Launch => WIN_H_LAUNCH,
            Screen::SendFiles => WIN_H_SEND,
        }
    }
}

/// Returns true when the window should use OS-native decorations instead of
/// the borderless custom chrome (either via persisted config or the
/// `MI_HC_NATIVE_TITLEBAR=1` override for Win10 DPI troubleshooting).
pub fn should_use_native_titlebar(config: &AppConfig) -> bool {
    config.native_titlebar
        || std::env::var("MI_HC_NATIVE_TITLEBAR")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// Pure helper capping a desired `[width, height]` (egui logical points) to
/// `work_area` so the window never overflows the current monitor at high DPI
/// scaling (e.g. 1080p @ 150%/200%, 768p @ 125%).
///
/// When `native_titlebar` is enabled, reserves extra vertical space (`40pt`)
/// for the OS titlebar and window frame so the inner client area + non-client
/// chrome stays strictly inside `work_area` (P2-M1).
fn clamped_window_size_for_work_area(
    desired: [f32; 2],
    work_area: Option<[f32; 2]>,
    native_titlebar: bool,
) -> [f32; 2] {
    let Some([work_w, work_h]) = work_area else {
        return desired;
    };
    let chrome_h = if native_titlebar { 40.0 } else { 0.0 };
    let usable_h = (work_h - chrome_h).max(320.0);
    let max_w = if work_w >= 384.0 {
        (work_w - 24.0).max(360.0)
    } else {
        work_w.max(300.0)
    };
    let max_h = if usable_h >= 484.0 {
        (usable_h - 24.0).max(460.0)
    } else {
        (usable_h - 16.0).max(320.0)
    };
    [desired[0].min(max_w), desired[1].min(max_h)]
}

/// Cap a desired `[width, height]` (egui logical points) to the primary work
/// area before a window handle exists.
pub fn clamped_window_size(desired: [f32; 2], native_titlebar: bool) -> [f32; 2] {
    clamped_window_size_for_work_area(
        desired,
        win32_window::primary_work_area_logical_size(),
        native_titlebar,
    )
}

pub struct MiApp {
    screen: Screen,
    settings_sub_page: SettingsSubPage,
    config: AppConfig,
    account: Option<AccountRecord>,
    avatar_tex: Option<TextureHandle>,
    avatar_loaded_path: Option<PathBuf>,
    qr_tex: Option<TextureHandle>,
    show_qr_panel: bool,
    qr_status: String,
    session_status: String,
    lan_pc_listening_port: Option<u16>,
    lan_pc_advertising: bool,
    mirror_active: bool,
    mirror_device_name: Option<String>,
    mirror_problem: Option<String>,
    devices: Vec<DeviceEndpoint>,
    connected_peers: Vec<(std::net::Ipv4Addr, u16)>,
    send_queue: Vec<PathBuf>,
    send_mode: SendUiMode,
    send_awaiting_result: bool,
    send_awaiting_since: Option<std::time::Instant>,
    /// Snapshot of the queue taken when the in-flight send was dispatched.
    /// The success terminal state removes only these entries, so files
    /// appended while sending are never swallowed (FIX_PLAN 2.2).
    sending_files: Vec<PathBuf>,
    send_result_overlay: Option<(bool, String, std::time::Instant)>,
    transfer: Option<TransferSnapshot>,
    logs: VecDeque<String>,
    daemon: Option<DaemonHandle>,
    /// Held when GUI falls back to an in-process daemon so no duplicate daemon
    /// can ever run concurrently with a background daemon (F-M4).
    _in_process_daemon_guard: Option<crate::single_instance::InstanceGuard>,
    /// True when IPC failed AND another daemon already holds the single-instance mutex:
    /// blocks direct config writes, duplicate tray creation, and hide-to-tray (R-F1).
    ipc_blocked: bool,
    preview_mode: bool,
    feature_hub_mode: bool,
    tray: Option<AppTray>,
    tray_state_mode: TrayOpenMode,
    allow_quit: bool,
    daemon_close_requested: bool,
    native_titlebar: bool,
    last_window_w: f32,
    last_window_h: f32,
    last_pixels_per_point: f32,
    last_work_area: Option<[f32; 2]>,
    last_outer_pos: Option<[f32; 2]>,
    pos_dirty_at: Option<std::time::Instant>,
    show_devices_modal: bool,
    show_logs_modal: bool,
    show_diagnostics_modal: bool,
    show_star_prompt: bool,
    /// Set when the Star prompt is closed via its × button: do not pop it
    /// again this session (FIX_PLAN 3.2). In-memory only, not persisted.
    star_prompt_snoozed_this_session: bool,
    /// Last emitted UI-size diagnostic signature, for de-duplication so
    /// identical frames do not spam the log (FIX_PLAN 2.6-5).
    last_ui_size_diag: Option<String>,
    diag_report: Option<DiagnosticReport>,
    diag_rx: Option<std::sync::mpsc::Receiver<DiagnosticReport>>,
    diag_deadline: Option<std::time::Instant>,
    diag_timed_out: bool,
    diag_copied: bool,
    path_text: String,
    device_name_text: String,
    device_name_ime_composing: bool,
    dir_presets: Vec<(&'static str, PathBuf)>,
    dir_exists: bool,
    dir_check_rx: Option<std::sync::mpsc::Receiver<(u64, bool)>>,
    dir_check_gen: u64,
    dir_check_due_at: Option<std::time::Instant>,
    dir_check_started_at: Option<std::time::Instant>,
    rounded_applied: bool,
    window_visible: Arc<AtomicBool>,
    update_checking: bool,
    update_check_manual: bool,
    update_check_rx: Option<std::sync::mpsc::Receiver<Result<CheckOutcome, String>>>,
    update_status_banner: Option<(String, Color32, std::time::Instant)>,
    update_available: Option<ReleaseInfo>,
    #[cfg(windows)]
    firewall_busy: bool,
    #[cfg(windows)]
    firewall_status: Option<(bool, String)>,
    #[cfg(windows)]
    firewall_rx: Option<std::sync::mpsc::Receiver<crate::firewall::FirewallOutcome>>,
    module_op_id: Option<&'static str>,
    module_op_progress: Option<mi_core::modules::ModuleDownloadProgress>,
    module_op_cancel: Option<Arc<AtomicBool>>,
    module_op_rx: Option<std::sync::mpsc::Receiver<ModuleOpEvent>>,
    module_extract_busy: bool,
    module_extract_status: Option<String>,
    module_auto_rx: Option<std::sync::mpsc::Receiver<ModuleOpEvent>>,
    module_auto_checked: Option<(String, std::time::Instant)>,
    module_update_checking: bool,
    module_update_available: Option<mi_core::modules::ModuleReleaseInfo>,
    module_remove_runtime_on_uninstall: bool,
    module_status_banner: Option<(bool, String)>,
    module_states: Vec<(&'static str, mi_core::modules::ModuleStatus)>,
    module_states_at: std::time::Instant,
}

impl MiApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        config: AppConfig,
        initial_screen: Screen,
        preview_step: Option<u8>,
        initial_send_files: Vec<PathBuf>,
        send_mode: SendUiMode,
    ) -> Self {
        install_light_theme_and_fonts(&cc.egui_ctx);
        let preview_mode = preview_step.is_some();
        let feature_hub_mode = config.setup_completed && preview_step.is_none();
        let path_text = config.receive_dir.display().to_string();
        let device_name_text = config.device_name.clone();

        let (account, qr_status, session_status, devices) = if preview_mode {
            let demo_acc = AccountRecord {
                id: "demo-pc".into(),
                user_id: "1234567890".into(),
                profile: mi_core::DeviceProfile::Pc,
                region: mi_core::ServiceRegion::Cn,
                label: "小米用户".into(),
                avatar_path: None,
            };
            let demo_dev = vec![
                DeviceEndpoint {
                    local_ip: std::net::Ipv4Addr::new(192, 168, 1, 10),
                    ip: std::net::Ipv4Addr::new(192, 168, 1, 24),
                    port: 51888,
                    name: "Xiaomi 17 Pro".into(),
                    device_type: 1,
                    instance: "demo1".into(),
                },
                DeviceEndpoint {
                    local_ip: std::net::Ipv4Addr::new(192, 168, 1, 10),
                    ip: std::net::Ipv4Addr::new(192, 168, 1, 25),
                    port: 51888,
                    name: "Xiaomi Pad".into(),
                    device_type: 2,
                    instance: "demo2".into(),
                },
            ];
            (
                Some(demo_acc),
                "扫码登录已就绪".into(),
                "已就绪 · 在线 2 台设备".into(),
                demo_dev,
            )
        } else {
            (
                None,
                "点击下方按钮生成二维码，使用小米手机/平板扫码登录".into(),
                "等待启动".into(),
                Vec::new(),
            )
        };

        let window_visible = Arc::new(AtomicBool::new(true));
        let (daemon, tray, in_process_daemon_guard, ipc_fallback_err) = if preview_mode {
            (None, None, None, None)
        } else {
            match crate::ipc::ensure_daemon_and_connect(
                cc.egui_ctx.clone(),
                initial_screen == Screen::SendFiles,
            ) {
                Ok(h) => {
                    if config.setup_completed {
                        let _ = h.tx.try_send(DaemonCommand::StartService);
                    }
                    // Remote daemon owns the system tray icon (avoids duplicate icons!).
                    (Some(h), None, None, None)
                }
                Err(e) => {
                    // Never spawn a second daemon if a primary background daemon already holds
                    // the single-instance mutex (prevents account/config/port races, F-M4).
                    if let Some(daemon_guard) = crate::single_instance::acquire_daemon() {
                        tracing::warn!("IPC unavailable, falling back to in-process daemon: {e:#}");
                        let popup_tx = crate::popup_win32::spawn_popup_thread();
                        let popup_sink = popup_tx.clone();
                        let confirm_fn = crate::popup_win32::make_confirm_offer_fn(popup_tx);
                        // Non-primary fallback: skip destructive P2P/partial startup cleanup,
                        // but still forward transfer & clipboard popups like `main.rs` (M-26).
                        let h = crate::daemon::spawn_daemon_with_sink(
                            config.clone(),
                            false,
                            move |ev: &DaemonEvent| match ev {
                                DaemonEvent::TransferUpdated(snap) => {
                                    if snap.as_ref().is_none_or(|s| s.show_popup) {
                                        let _ = popup_sink.send(
                                            crate::popup_win32::PopupUpdate::Transfer(snap.clone()),
                                        );
                                    }
                                }
                                DaemonEvent::ClipboardToast {
                                    direction,
                                    preview,
                                    kind,
                                    meta,
                                    thumb_path,
                                } => {
                                    let _ = popup_sink.send(
                                        crate::popup_win32::PopupUpdate::Clipboard(
                                            crate::popup_win32::ClipboardToastPayload {
                                                direction: direction.clone(),
                                                preview: preview.clone(),
                                                kind: kind.clone(),
                                                meta: meta.clone(),
                                                thumb_path: thumb_path.clone(),
                                            },
                                        ),
                                    );
                                }
                                _ => {}
                            },
                            Some((cc.egui_ctx.clone(), window_visible.clone())),
                            Some(confirm_fn),
                        );
                        if config.setup_completed {
                            let _ = h.tx.try_send(DaemonCommand::StartService);
                        }
                        let tr = if config.show_tray_icon {
                            let ctx_wake = cc.egui_ctx.clone();
                            AppTray::new(
                                Arc::new(move || ctx_wake.request_repaint()),
                                config.tray_open_mode,
                            )
                            .ok()
                        } else {
                            None
                        };
                        (Some(h), tr, Some(daemon_guard), None)
                    } else {
                        let msg = format!(
                            "后台服务正在运行但本地 IPC 连接失败（{e}），已阻止重复启动服务；请从托盘重新打开或重启程序。"
                        );
                        tracing::error!("{msg}");
                        (None, None, None, Some(msg))
                    }
                }
            }
        };
        let daemon_is_none = daemon.is_none();
        let dir_presets = build_dir_presets();
        let (dir_exists, dir_check_rx, dir_check_gen, dir_check_started_at) = if preview_mode {
            (true, None, 0, None)
        } else {
            let (tx, rx) = std::sync::mpsc::channel();
            let path = config.receive_dir.clone();
            let ctx_wake = cc.egui_ctx.clone();
            let started = std::thread::Builder::new()
                .name("mi-dir-check".into())
                .spawn(move || {
                    let exists = path.exists();
                    let _ = tx.send((1u64, exists));
                    ctx_wake.request_repaint();
                })
                .ok();
            if started.is_some() {
                (false, Some(rx), 1, Some(std::time::Instant::now()))
            } else {
                (false, None, 1, None)
            }
        };

        let connected_peers = if preview_mode {
            vec![
                (std::net::Ipv4Addr::new(192, 168, 1, 24), 51888),
                (std::net::Ipv4Addr::new(192, 168, 1, 25), 51888),
            ]
        } else {
            Vec::new()
        };

        let tray_state_mode = config.tray_open_mode;
        let native_titlebar = should_use_native_titlebar(&config);
        let [initial_w, initial_h] = clamped_window_size(
            [
                WIN_W,
                match initial_screen {
                    Screen::SendFiles => send_mode.window_height(),
                    other => other.window_height(),
                },
            ],
            native_titlebar,
        );
        let initial_ppp = cc.egui_ctx.pixels_per_point();
        let mut app = Self {
            screen: initial_screen,
            settings_sub_page: SettingsSubPage::Main,
            config,
            account,
            avatar_tex: None,
            avatar_loaded_path: None,
            qr_tex: None,
            show_qr_panel: false,
            qr_status,
            session_status: ipc_fallback_err.clone().unwrap_or(session_status),
            lan_pc_listening_port: None,
            lan_pc_advertising: false,
            mirror_active: false,
            mirror_device_name: None,
            mirror_problem: None,
            devices,
            connected_peers,
            send_queue: initial_send_files,
            send_mode,
            send_awaiting_result: false,
            send_awaiting_since: None,
            sending_files: Vec::new(),
            send_result_overlay: None,
            transfer: None,
            logs: {
                let mut logs = VecDeque::from([format!(
                    "小米互联轻量版 v{}（纯 Rust 原生协议）已启动",
                    env!("CARGO_PKG_VERSION")
                )]);
                if let Some(err) = ipc_fallback_err {
                    logs.push_back(err);
                }
                logs
            },
            daemon,
            _in_process_daemon_guard: in_process_daemon_guard,
            ipc_blocked: !preview_mode && daemon_is_none,
            preview_mode,
            feature_hub_mode: if preview_step == Some(4) || preview_step == Some(7) {
                true
            } else {
                feature_hub_mode
            },
            tray,
            tray_state_mode,
            allow_quit: false,
            daemon_close_requested: false,
            native_titlebar,
            last_window_w: initial_w,
            last_window_h: initial_h,
            last_pixels_per_point: initial_ppp,
            last_work_area: win32_window::primary_work_area_logical_size(),
            last_outer_pos: None,
            pos_dirty_at: None,
            show_devices_modal: false,
            show_logs_modal: false,
            show_diagnostics_modal: preview_step == Some(4),
            show_star_prompt: preview_step == Some(8),
            star_prompt_snoozed_this_session: false,
            last_ui_size_diag: None,
            diag_report: (preview_step == Some(4)).then(diagnostics::demo_report),
            diag_rx: None,
            diag_deadline: None,
            diag_timed_out: false,
            diag_copied: false,
            path_text,
            device_name_text,
            device_name_ime_composing: false,
            dir_presets,
            dir_exists,
            dir_check_rx,
            dir_check_gen,
            dir_check_due_at: None,
            dir_check_started_at,
            rounded_applied: false,
            window_visible,
            update_checking: false,
            update_check_manual: false,
            update_check_rx: None,
            update_status_banner: None,
            update_available: None,
            #[cfg(windows)]
            firewall_busy: false,
            #[cfg(windows)]
            firewall_status: None,
            #[cfg(windows)]
            firewall_rx: None,
            module_op_id: None,
            module_op_progress: None,
            module_op_cancel: None,
            module_op_rx: None,
            module_extract_busy: false,
            module_extract_status: None,
            module_auto_rx: None,
            module_auto_checked: None,
            module_update_checking: false,
            module_update_available: None,
            module_remove_runtime_on_uninstall: false,
            module_status_banner: None,
            module_states: mi_core::modules::BUILTIN_MODULES
                .iter()
                .map(|m| (m.id, mi_core::modules::inspect_module(m.id)))
                .collect(),
            module_states_at: std::time::Instant::now(),
        };
        if !preview_mode && initial_screen != Screen::SendFiles {
            app.start_update_check(&cc.egui_ctx, false);
        }
        app
    }

    fn desired_window_height(&self) -> f32 {
        match self.screen {
            Screen::SendFiles => self.send_mode.window_height(),
            other => other.window_height(),
        }
    }

    fn apply_clamped_window_size(
        &mut self,
        ctx: &egui::Context,
        desired: [f32; 2],
        work_area: Option<[f32; 2]>,
    ) {
        let [w, h] = clamped_window_size_for_work_area(desired, work_area, self.native_titlebar);
        if (self.last_window_w - w).abs() > 1.0 || (self.last_window_h - h).abs() > 1.0 {
            self.last_window_w = w;
            self.last_window_h = h;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(w, h)));
        }
    }

    fn sync_dpi_window_size(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        let work_area = win32_window::window_work_area_logical_size(frame);
        let work_area_changed = match (self.last_work_area, work_area) {
            (Some(a), Some(b)) => (a[0] - b[0]).abs() > 1.0 || (a[1] - b[1]).abs() > 1.0,
            (None, Some(_)) => true,
            _ => false,
        };
        if work_area.is_some() {
            self.last_work_area = work_area;
        }
        let ppp = ctx.pixels_per_point();
        if (ppp - self.last_pixels_per_point).abs() <= 0.01 && !work_area_changed {
            return;
        }
        self.last_pixels_per_point = ppp;
        let desired = [WIN_W, self.desired_window_height()];
        self.apply_clamped_window_size(ctx, desired, work_area);
    }

    fn navigate(&mut self, ctx: &egui::Context, next: Screen, hub_mode: bool) {
        self.screen = next;
        self.settings_sub_page = SettingsSubPage::Main;
        self.feature_hub_mode = hub_mode;
        self.show_devices_modal = false;
        self.show_logs_modal = false;
        self.show_diagnostics_modal = false;
        let desired = [WIN_W, self.desired_window_height()];
        let work_area = self
            .last_work_area
            .or_else(win32_window::primary_work_area_logical_size);
        self.apply_clamped_window_size(ctx, desired, work_area);
    }

    fn sync_window_height(&mut self, ctx: &egui::Context, h: f32) {
        let work_area = self
            .last_work_area
            .or_else(win32_window::primary_work_area_logical_size);
        self.apply_clamped_window_size(ctx, [WIN_W, h], work_area);
    }

    fn record_window_pos(&mut self, ctx: &egui::Context) {
        if self.preview_mode {
            return;
        }
        if let Some(rect) = ctx.input(|i| i.viewport().outer_rect) {
            // Convert host-monitor egui logical points -> physical pixels -> system-DPI
            // logical points so saved positions share the exact coordinate space used by
            // `clamp_pos_to_virtual_screen` and winit `with_position` on mixed-DPI setups (FA-H2).
            let host_ppp = ctx.pixels_per_point();
            let sys_scale = win32_window::system_dpi_scale();
            let ratio = if host_ppp.is_finite() && host_ppp > 0.0 && sys_scale > 0.0 {
                host_ppp / sys_scale
            } else {
                1.0
            };
            let p = [rect.min.x * ratio, rect.min.y * ratio];
            if !p[0].is_finite() || !p[1].is_finite() {
                return;
            }
            let moved = self
                .last_outer_pos
                .is_none_or(|prev| (prev[0] - p[0]).abs() > 1.5 || (prev[1] - p[1]).abs() > 1.5);
            if moved {
                self.last_outer_pos = Some(p);
                if self.screen == Screen::SendFiles {
                    self.config.send_window_pos = Some(p);
                } else {
                    self.config.settings_window_pos = Some(p);
                }
                self.pos_dirty_at = Some(std::time::Instant::now());
            }
        }
    }

    fn persist_window_pos_sync(&mut self, ctx: &egui::Context) {
        if self.preview_mode {
            return;
        }
        self.record_window_pos(ctx);
        if self.pos_dirty_at.take().is_some()
            && let Some(pos) = self.last_outer_pos
        {
            let is_send = self.screen == Screen::SendFiles;
            if let Some(d) = &self.daemon {
                if !d.send_reliable(
                    DaemonCommand::UpdateWindowPos { is_send, pos },
                    std::time::Duration::from_millis(250),
                ) {
                    tracing::warn!(
                        "UpdateWindowPos IPC enqueue timed out; persisting directly to disk"
                    );
                    let _ = AppConfig::save_window_pos(is_send, pos);
                }
            } else if !self.ipc_blocked {
                let _ = AppConfig::save_window_pos(is_send, pos);
            }
        }
    }

    fn start_diagnostics(&mut self, ctx: &egui::Context) {
        if self.diag_rx.is_some() {
            return;
        }
        self.diag_report = None;
        self.diag_copied = false;
        self.diag_timed_out = false;
        let cfg = self.config.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_wake = ctx.clone();
        match std::thread::Builder::new()
            .name("mi-diagnostics".into())
            .spawn(move || {
                let report = diagnostics::run_diagnostics(&cfg);
                let _ = tx.send(report);
                ctx_wake.request_repaint();
            }) {
            Ok(_) => {
                self.diag_rx = Some(rx);
                self.diag_deadline = Some(std::time::Instant::now() + DIAG_TIMEOUT);
            }
            Err(err) => {
                self.diag_deadline = None;
                tracing::warn!("failed to spawn diagnostics thread: {err}");
            }
        }
    }

    fn poll_diagnostics(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.diag_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(report) => {
                self.diag_report = Some(report);
                self.diag_rx = None;
                self.diag_deadline = None;
                self.diag_timed_out = false;
                ctx.request_repaint();
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if self
                    .diag_deadline
                    .is_some_and(|d| std::time::Instant::now() >= d)
                {
                    tracing::warn!("diagnostics timed out after {}s", DIAG_TIMEOUT.as_secs());
                    self.diag_rx = None;
                    self.diag_deadline = None;
                    self.diag_timed_out = true;
                    ctx.request_repaint();
                } else {
                    ctx.request_repaint_after(std::time::Duration::from_millis(120));
                }
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.diag_rx = None;
                self.diag_deadline = None;
            }
        }
    }

    fn spawn_dir_exists_check(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.preview_mode {
            return;
        }
        self.dir_check_gen = self.dir_check_gen.wrapping_add(1);
        let check_gen = self.dir_check_gen;
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_wake = ctx.clone();
        if std::thread::Builder::new()
            .name("mi-dir-check".into())
            .spawn(move || {
                let exists = path.exists();
                let _ = tx.send((check_gen, exists));
                ctx_wake.request_repaint();
            })
            .is_ok()
        {
            self.dir_check_rx = Some(rx);
            self.dir_check_started_at = Some(std::time::Instant::now());
        }
    }

    fn schedule_dir_exists_check(&mut self, ctx: &egui::Context, delay_ms: u64) {
        if self.preview_mode {
            return;
        }
        if delay_ms == 0 {
            self.dir_check_due_at = None;
            let path = self.config.receive_dir.clone();
            self.spawn_dir_exists_check(ctx, path);
        } else {
            self.dir_check_due_at =
                Some(std::time::Instant::now() + std::time::Duration::from_millis(delay_ms));
            ctx.request_repaint_after(std::time::Duration::from_millis(delay_ms));
        }
    }

    fn poll_dir_exists_check(&mut self, ctx: &egui::Context) {
        if let Some(due) = self.dir_check_due_at {
            if std::time::Instant::now() >= due {
                self.dir_check_due_at = None;
                let path = self.config.receive_dir.clone();
                self.spawn_dir_exists_check(ctx, path);
            } else {
                let wait = due.saturating_duration_since(std::time::Instant::now());
                ctx.request_repaint_after(wait);
            }
        }
        let Some(rx) = self.dir_check_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok((check_gen, exists)) => {
                if check_gen == self.dir_check_gen {
                    self.dir_exists = exists;
                    self.dir_check_rx = None;
                    self.dir_check_started_at = None;
                    ctx.request_repaint();
                }
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if self
                    .dir_check_started_at
                    .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(10))
                {
                    ctx.request_repaint_after(std::time::Duration::from_millis(120));
                }
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.dir_check_rx = None;
                self.dir_check_started_at = None;
            }
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        let Some(daemon) = &self.daemon else {
            return;
        };
        let mut pending_avatar: Option<PathBuf> = None;
        let mut daemon_disconnected = false;
        loop {
            let ev = match daemon.rx.try_recv() {
                Ok(ev) => ev,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    daemon_disconnected = true;
                    break;
                }
            };
            match ev {
                DaemonEvent::AccountUpdated(rec) => {
                    pending_avatar = rec.as_ref().and_then(|r| r.avatar_path.clone());
                    let account_changed = self.account.as_ref().map(|a| a.id.as_str())
                        != rec.as_ref().map(|a| a.id.as_str());
                    if account_changed {
                        handle_account_updated_send_state(
                            &mut self.send_awaiting_result,
                            &mut self.send_awaiting_since,
                        );
                    }
                    if rec.is_some() {
                        self.show_qr_panel = false;
                        // Release QR texture immediately after login (fixes AUDIT 1.3).
                        self.qr_tex = None;
                    }
                    self.account = rec;
                }
                DaemonEvent::QrReady { png_bytes } => {
                    if let Ok(img) = mi_core::common::decode_image_limited(&png_bytes) {
                        let rgba = img.to_rgba8();
                        let size = [rgba.width() as usize, rgba.height() as usize];
                        let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                        self.qr_tex =
                            Some(ctx.load_texture("xiaomi-qr", color, TextureOptions::LINEAR));
                    }
                }
                DaemonEvent::QrStatus(s) => self.qr_status = s,
                DaemonEvent::DevicesUpdated(list) => self.devices = list,
                DaemonEvent::ConnectedPeersUpdated(keys) => self.connected_peers = keys,
                DaemonEvent::AppendSendFiles(paths) => {
                    // External appends (e.g. Explorer right-click) are kept
                    // even while a send is in flight: the success terminal
                    // state only removes the `sending_files` snapshot, so
                    // these additions cannot be swallowed (FIX_PLAN 2.2).
                    if self.screen == Screen::SendFiles {
                        for p in paths {
                            if !self.send_queue.contains(&p) {
                                self.send_queue.push(p);
                            }
                        }
                    }
                }
                DaemonEvent::SessionState(s) => self.session_status = s,
                DaemonEvent::TransferUpdated(t) => {
                    if let Some(ref tr) = t {
                        let now = std::time::Instant::now();
                        if self.send_awaiting_result && !tr.done && tr.direction.starts_with("发送")
                        {
                            self.send_awaiting_since = Some(now);
                        }
                        if handle_terminal_send_transfer(
                            tr,
                            self.screen == Screen::SendFiles,
                            &mut self.send_awaiting_result,
                            &mut self.send_awaiting_since,
                            &mut self.send_queue,
                            &mut self.sending_files,
                            &mut self.send_result_overlay,
                            now,
                        ) {
                            if !tr.failed
                                && !self.preview_mode
                                && let Ok((count, dismissed)) = AppConfig::record_send_success()
                            {
                                self.config.send_success_count = count;
                                self.config.star_prompt_dismissed = dismissed;
                                if count >= STAR_PROMPT_THRESHOLD
                                    && !dismissed
                                    && !self.star_prompt_snoozed_this_session
                                {
                                    self.show_star_prompt = true;
                                }
                            }
                            ctx.request_repaint_after(std::time::Duration::from_millis(80));
                        }
                    }
                    self.transfer = t;
                }
                DaemonEvent::ClipboardToast { .. } => {}
                DaemonEvent::LanPcStatus {
                    listening_port,
                    advertising,
                } => {
                    self.lan_pc_listening_port = listening_port;
                    self.lan_pc_advertising = advertising;
                }
                DaemonEvent::MirrorUnavailable(msg) => self.mirror_problem = Some(msg),
                DaemonEvent::MirrorStateChanged {
                    active,
                    device_name,
                } => {
                    if active {
                        self.mirror_problem = None;
                    }
                    self.mirror_active = active;
                    self.mirror_device_name = device_name;
                }
                DaemonEvent::Log(line) => {
                    self.logs.push_back(line);
                    while self.logs.len() > 120 {
                        self.logs.pop_front();
                    }
                }
            }
        }
        if daemon_disconnected {
            if self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc)
                && !self.preview_mode
                && !self.daemon_close_requested
            {
                tracing::info!("daemon IPC disconnected; closing idle GUI window");
                self.daemon_close_requested = true;
                self.allow_quit = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            if handle_send_channel_disconnected(
                &mut self.send_awaiting_result,
                &mut self.send_awaiting_since,
                &mut self.send_result_overlay,
                std::time::Instant::now(),
            ) {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            }
        }
        if let Some(path) = pending_avatar
            && self.avatar_loaded_path.as_ref() != Some(&path)
            && let Ok(bytes) = read_file_capped(&path, MAX_AVATAR_BYTES)
            && let Ok(img) = mi_core::common::decode_image_limited(&bytes)
        {
            let masked = make_circular_rgba(&img, 152);
            let color = egui::ColorImage::from_rgba_unmultiplied([152, 152], &masked);
            self.avatar_tex =
                Some(ctx.load_texture("xiaomi-avatar", color, TextureOptions::LINEAR));
            self.avatar_loaded_path = Some(path);
        }
    }

    fn save_config(&mut self, ctx: &egui::Context) {
        self.schedule_dir_exists_check(ctx, 0);
        if let Some(d) = &self.daemon {
            if !d.send_reliable(
                DaemonCommand::UpdateConfig(self.config.clone()),
                std::time::Duration::from_millis(250),
            ) {
                self.logs
                    .push_back("保存设置指令未能入队（IPC 通道繁忙或已断开），请重试。".into());
            }
        } else if self.ipc_blocked {
            self.logs.push_back(
                "未连接到后台服务，已阻止直接覆盖配置文件；请从系统托盘重新打开设置或重启程序。"
                    .into(),
            );
            return;
        } else if !self.preview_mode {
            let cfg = self.config.clone();
            std::thread::spawn(move || {
                let _ = cfg.save();
            });
        }
        let is_remote = self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc);
        if !is_remote && !self.ipc_blocked {
            if self.tray.is_none() && self.config.show_tray_icon && !self.preview_mode {
                self.tray_state_mode = self.config.tray_open_mode;
                let ctx_wake = ctx.clone();
                self.tray = AppTray::new(
                    Arc::new(move || ctx_wake.request_repaint()),
                    self.config.tray_open_mode,
                )
                .ok();
            } else if let Some(tray) = &mut self.tray {
                if self.tray_state_mode != self.config.tray_open_mode {
                    self.tray_state_mode = self.config.tray_open_mode;
                    tray.set_mode(self.config.tray_open_mode);
                }
                tray.set_visible(self.config.show_tray_icon);
            }
        }
    }

    fn close_or_hide(&mut self, ctx: &egui::Context) {
        self.persist_window_pos_sync(ctx);
        let is_remote = self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc);
        if is_remote || self.ipc_blocked {
            // Drain recently queued UpdateConfig / StartService commands before
            // exiting the GUI process so settings are never dropped (H-05).
            if let Some(d) = &self.daemon {
                d.flush_pending_before_exit(std::time::Duration::from_millis(300));
            }
            // Exit GUI child process cleanly so OpenGL/CJK font/textures return to 0 MB!
            self.allow_quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        } else if self.config.setup_completed
            && self.config.show_tray_icon
            && self.tray.is_some()
            && !self.allow_quit
        {
            self.window_visible
                .store(false, std::sync::atomic::Ordering::Release);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        } else {
            self.allow_quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    fn render_header(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        frame: &eframe::Frame,
        width: f32,
    ) {
        let _ = frame;
        let ver = {
            let v = env!("CARGO_PKG_VERSION");
            let sha = option_env!("MI_HC_BUILD_SHA").unwrap_or("unknown");
            if sha.is_empty() || sha == "unknown" {
                format!("v{v}")
            } else {
                format!("v{v} ({sha})")
            }
        };
        let subtitle = match self.screen {
            Screen::Login => format!("{ver} · 轻量后台版"),
            Screen::Settings if self.feature_hub_mode => {
                format!("{ver} · 功能与设置")
            }
            Screen::Settings => format!("{ver} · 偏好设置"),
            Screen::Launch => format!("{ver} · 启动运行"),
            Screen::SendFiles => format!("{ver} · 发送文件"),
        };

        let (row_rect, _) = ui.allocate_exact_size(Vec2::new(width, 32.0), Sense::hover());

        // Close button rect on far right (never overlapped by drag handle!)
        let close_rect = Rect::from_min_size(
            Pos2::new(row_rect.right() - 28.0, row_rect.top() + 2.0),
            Vec2::splat(28.0),
        );
        if !self.native_titlebar {
            // Entire top 56px strip (including outer margins) drags the window immediately on press!
            let drag_zone =
                Rect::from_min_max(Pos2::ZERO, Pos2::new(ctx.screen_rect().width(), 56.0));
            let ptr_down_in_drag = ctx.input(|i| {
                i.pointer.primary_pressed()
                    && i.pointer.press_origin().is_some_and(|p| {
                        drag_zone.contains(p) && !close_rect.expand(4.0).contains(p)
                    })
            });
            if ptr_down_in_drag {
                #[cfg(target_os = "windows")]
                win32_window::begin_drag(frame);
                #[cfg(not(target_os = "windows"))]
                ctx.send_viewport_cmd(ViewportCommand::StartDrag);
            }
        }

        // Title left
        ui.painter().text(
            Pos2::new(row_rect.left(), row_rect.center().y),
            Align2::LEFT_CENTER,
            "小米互联轻量版",
            FontId::proportional(19.0),
            TEXT_PRIMARY,
        );

        // Version subtitle right of title; omit duplicate close button when OS native titlebar is active (P2-L1).
        let subtitle_right = if self.native_titlebar {
            row_rect.right()
        } else {
            close_rect.left() - 10.0
        };
        ui.painter().text(
            Pos2::new(subtitle_right, row_rect.center().y + 1.0),
            Align2::RIGHT_CENTER,
            subtitle,
            FontId::proportional(12.0),
            TEXT_MUTED,
        );

        if !self.native_titlebar {
            // Close × button
            let close_resp = ui
                .interact(close_rect, ui.id().with("header_close"), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if close_resp.hovered() {
                ui.painter()
                    .rect_filled(close_rect, CornerRadius::same(6), BTN_SOFT_BG);
            }
            let c = close_rect.center();
            let d = 4.8_f32;
            let stroke = Stroke::new(
                1.6_f32,
                if close_resp.hovered() {
                    TEXT_PRIMARY
                } else {
                    TEXT_MUTED
                },
            );
            ui.painter().line_segment(
                [Pos2::new(c.x - d, c.y - d), Pos2::new(c.x + d, c.y + d)],
                stroke,
            );
            ui.painter().line_segment(
                [Pos2::new(c.x + d, c.y - d), Pos2::new(c.x - d, c.y + d)],
                stroke,
            );
            if close_resp.clicked() {
                self.close_or_hide(ctx);
            }
        }
    }

    fn render_step_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        let (track, _) = ui.allocate_exact_size(Vec2::new(width, 32.0), Sense::hover());
        ui.painter()
            .rect_filled(track, CornerRadius::same(9), STEP_TRACK_BG);
        ui.painter().rect_stroke(
            track,
            CornerRadius::same(9),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );

        let seg_w = (width - 8.0) / 3.0;
        let steps = [
            (Screen::Login, "1 账号登录", "● 账号登录"),
            (Screen::Settings, "2 偏好设置", "● 偏好设置"),
            (Screen::Launch, "3 启动运行", "3 启动运行"),
        ];
        let active_idx = match self.screen {
            Screen::Login => 0,
            Screen::Settings | Screen::SendFiles => 1,
            Screen::Launch => 2,
        };

        for (i, (target, label, done_label)) in steps.into_iter().enumerate() {
            let r = Rect::from_min_size(
                Pos2::new(track.left() + 4.0 + i as f32 * seg_w, track.top() + 3.0),
                Vec2::new(seg_w - 2.0, 26.0),
            );
            let is_active = i == active_idx;
            let is_done = i < active_idx;
            let bg = if is_active {
                BLUE
            } else if is_done {
                GREEN_BG
            } else {
                Color32::TRANSPARENT
            };
            let fg = if is_active {
                Color32::WHITE
            } else if is_done {
                GREEN_TEXT
            } else {
                TEXT_MUTED
            };
            if bg != Color32::TRANSPARENT {
                ui.painter().rect_filled(r, CornerRadius::same(7), bg);
            }
            let text = if is_done { done_label } else { label };
            ui.painter().text(
                r.center(),
                Align2::CENTER_CENTER,
                text,
                FontId::proportional(12.0),
                fg,
            );
            let resp = ui
                .interact(r, ui.id().with(("step_seg", i)), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if resp.clicked() && target != self.screen {
                self.navigate(ctx, target, false);
            }
        }
    }

    fn render_login(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        self.render_step_bar(ui, ctx, width);
        ui.add_space(16.0);

        // Main centered soft card matching step-1-login.png (smoother rounded corners)
        let card_h = 264.0_f32;
        let (card_rect, _) = ui.allocate_exact_size(Vec2::new(width, card_h), Sense::hover());
        ui.painter()
            .rect_filled(card_rect, CornerRadius::same(18), CARD_BG);
        ui.painter().rect_stroke(
            card_rect,
            CornerRadius::same(18),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );

        let child_rect = card_rect.shrink2(Vec2::new(20.0, 18.0));
        let mut child_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(child_rect)
                .layout(Layout::top_down(Align::Center)),
        );

        if let Some(acc) = self.account.clone()
            && !self.show_qr_panel
        {
            child_ui.add_space(10.0);
            let av_size = 76.0_f32;
            let (av_rect, _) = child_ui.allocate_exact_size(Vec2::splat(av_size), Sense::hover());
            if let Some(tex) = &self.avatar_tex {
                child_ui.painter().image(
                    tex.id(),
                    av_rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );
            } else {
                draw_default_avatar(&child_ui, av_rect);
            }
            child_ui.painter().circle_stroke(
                av_rect.center(),
                av_size * 0.5,
                Stroke::new(1.0_f32, CARD_BORDER),
            );

            child_ui.add_space(14.0);
            let name = acc.display_name();
            let galley = child_ui.painter().layout_no_wrap(
                name.clone(),
                FontId::proportional(19.0),
                TEXT_PRIMARY,
            );
            let row_w = 16.0 + galley.size().x;
            let (nr, _) = child_ui.allocate_exact_size(Vec2::new(row_w, 26.0), Sense::hover());
            child_ui
                .painter()
                .circle_filled(Pos2::new(nr.left() + 5.0, nr.center().y), 4.5, GREEN);
            child_ui.painter().galley(
                Pos2::new(nr.left() + 16.0, nr.center().y - galley.size().y * 0.5),
                galley,
                TEXT_PRIMARY,
            );

            child_ui.add_space(6.0);
            child_ui.label(
                RichText::new(format!("小米账号 ID：{} · 凭证就绪", acc.user_id))
                    .size(12.5)
                    .color(TEXT_MUTED),
            );

            child_ui.add_space(14.0);
            let pill_text = if self.devices.is_empty() {
                "纯 Rust 引擎就绪 · 剪贴板已开启".to_string()
            } else {
                format!(
                    "在线可互传设备：{} 台 · 剪贴板{}",
                    self.devices.len(),
                    if self.config.clipboard_sync_enabled {
                        "已开启"
                    } else {
                        "已关闭"
                    }
                )
            };
            let pill_rect = Rect::from_center_size(
                Pos2::new(child_rect.center().x, child_ui.cursor().top() + 14.0),
                Vec2::new((child_rect.width() - 28.0).min(276.0), 28.0),
            );
            child_ui.advance_cursor_after_rect(pill_rect);
            child_ui
                .painter()
                .rect_filled(pill_rect, CornerRadius::same(14), GREEN_BG);
            child_ui.painter().text(
                pill_rect.center(),
                Align2::CENTER_CENTER,
                pill_text,
                FontId::proportional(12.0),
                GREEN_TEXT,
            );
        } else {
            // QR Login panel (either logged out or user clicked "切换账号")
            if let Some(tex) = &self.qr_tex {
                let (qr_rect, _) = child_ui.allocate_exact_size(Vec2::splat(146.0), Sense::hover());
                child_ui.painter().rect_filled(
                    qr_rect.expand(4.0),
                    CornerRadius::same(8),
                    Color32::WHITE,
                );
                child_ui.painter().image(
                    tex.id(),
                    qr_rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );
            } else if self.preview_mode {
                draw_demo_qr(&mut child_ui, 146.0);
            } else {
                let (qr_rect, _) = child_ui.allocate_exact_size(Vec2::splat(134.0), Sense::hover());
                child_ui
                    .painter()
                    .rect_filled(qr_rect, CornerRadius::same(10), Color32::WHITE);
                child_ui.painter().rect_stroke(
                    qr_rect,
                    CornerRadius::same(10),
                    Stroke::new(1.0_f32, CARD_BORDER),
                    StrokeKind::Inside,
                );
                child_ui.painter().text(
                    qr_rect.center(),
                    Align2::CENTER_CENTER,
                    "点击下方按钮\n生成登录二维码",
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
            }
            child_ui.add_space(10.0);
            child_ui.label(RichText::new(&self.qr_status).size(12.0).color(TEXT_MUTED));
            child_ui.add_space(10.0);
            if soft_button(
                &mut child_ui,
                "生成 / 刷新扫码二维码",
                Vec2::new(180.0, 32.0),
            )
            .clicked()
                && let Some(d) = &self.daemon
            {
                self.qr_tex = None;
                let _ = d.tx.try_send(DaemonCommand::StartQrLogin);
            }
        }

        // Centered quiet links: 切换账号 · 退出登录 · 刷新
        ui.add_space(16.0);
        if let Some(clicked) = centered_link_bar(ui, width, &["切换账号", "退出登录", "刷新"])
        {
            match clicked {
                0 => {
                    self.qr_tex = None;
                    self.show_qr_panel = true;
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::StartQrLogin);
                    }
                }
                1 => {
                    self.avatar_tex = None;
                    self.avatar_loaded_path = None;
                    self.show_qr_panel = false;
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::Logout);
                    }
                }
                2 => {
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                    }
                }
                _ => {}
            }
        }

        // Primary full-width CTA button
        ui.add_space(18.0);
        if primary_button(ui, "下一步：偏好设置 →", width, 46.0).clicked() {
            self.navigate(ctx, Screen::Settings, false);
        }

        ui.add_space(12.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 20.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("凭据保存在本机私有目录，零原厂依赖，不接触或上传任何密码")
                        .size(11.0)
                        .color(TEXT_MUTED),
                );
            },
        );
    }

    fn render_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        match self.settings_sub_page {
            SettingsSubPage::Local => {
                if paint_subpage_header(ui, width, "本机与存储", "back_local") {
                    self.settings_sub_page = SettingsSubPage::Main;
                }
                ui.add_space(10.0);
                egui::ScrollArea::vertical()
                    .id_salt("device_storage")
                    .show(ui, |ui| {
                        // Card 0: 本机设备名称 (editable; persisted via save_config)
                        let dev_card_h = 88.0_f32;
                        let (dc, _) =
                            ui.allocate_exact_size(Vec2::new(width, dev_card_h), Sense::hover());
                        ui.painter()
                            .rect_filled(dc, CornerRadius::same(16), CARD_BG);
                        ui.painter().rect_stroke(
                            dc,
                            CornerRadius::same(16),
                            Stroke::new(1.0_f32, CARD_BORDER),
                            StrokeKind::Inside,
                        );
                        let pad = 14.0_f32;
                        let inner_w = width - pad * 2.0;
                        ui.painter().text(
                            Pos2::new(dc.left() + pad, dc.top() + 18.0),
                            Align2::LEFT_CENTER,
                            "本机设备名称",
                            FontId::proportional(13.0),
                            TEXT_PRIMARY,
                        );
                        ui.painter().text(
                            Pos2::new(dc.right() - pad, dc.top() + 18.0),
                            Align2::RIGHT_CENTER,
                            "用于区分多台电脑",
                            FontId::proportional(11.0),
                            TEXT_MUTED,
                        );
                        let restore_w = 76.0_f32;
                        let dev_input_w = inner_w - restore_w - 8.0;
                        let dev_input_rect = Rect::from_min_size(
                            Pos2::new(dc.left() + pad, dc.top() + 32.0),
                            Vec2::new(dev_input_w, 30.0),
                        );
                        let mut dev_edit_ui =
                            ui.new_child(egui::UiBuilder::new().max_rect(dev_input_rect));
                        let dev_te = egui::TextEdit::singleline(&mut self.device_name_text)
                            .char_limit(64)
                            .desired_width(dev_input_w)
                            .font(FontId::proportional(12.0))
                            .vertical_align(Align::Center)
                            .margin(Margin::symmetric(10, 5));
                        let dev_resp = dev_edit_ui.add_sized(Vec2::new(dev_input_w, 30.0), dev_te);
                        let (enter_pressed, next_ime_composing, suppress_enter) = ui.input(|i| {
                            let enter = i.key_pressed(egui::Key::Enter);
                            let (composing, suppress) = resolve_device_name_ime_state(
                                self.device_name_ime_composing,
                                &i.events,
                            );
                            (enter, composing, suppress)
                        });
                        if dev_resp.has_focus() || dev_resp.lost_focus() {
                            self.device_name_ime_composing = next_ime_composing;
                        } else {
                            self.device_name_ime_composing = false;
                        }
                        // While an IME composition is active (or just committed in this frame),
                        // pressing Enter confirms the IME candidate rather than finishing
                        // device-name editing. Re-focus the TextEdit if egui blurred it on Enter.
                        let ime_enter_consumed = enter_pressed && suppress_enter;
                        if ime_enter_consumed && dev_resp.lost_focus() {
                            dev_resp.request_focus();
                        }
                        let dev_enter = !suppress_enter
                            && enter_pressed
                            && (dev_resp.has_focus() || dev_resp.lost_focus());
                        let dev_finished =
                            (!ime_enter_consumed && dev_resp.lost_focus()) || dev_enter;
                        // Resolve the restore button before the lost-focus save:
                        // clicking it also makes the text field lose focus in the
                        // same frame, and handling lost_focus first would save the
                        // typed name (one refresh) only to overwrite it with the
                        // hostname (a second save/refresh). The rects are disjoint,
                        // so painting the button here changes nothing visually.
                        let restore_rect = Rect::from_min_size(
                            Pos2::new(dev_input_rect.right() + 8.0, dc.top() + 32.0),
                            Vec2::new(restore_w, 30.0),
                        );
                        let restore_clicked = paint_soft_button(
                            ui,
                            restore_rect,
                            "恢复主机名",
                            "btn_restore_hostname",
                        )
                        .clicked();
                        if restore_clicked {
                            // Skip any same-frame lost_focus/Enter save; the final
                            // (and only) saved value is the hostname.
                            self.device_name_ime_composing = false;
                            let host = AppConfig::default().device_name;
                            self.device_name_text = host.clone();
                            self.config.device_name = host;
                            self.save_config(ctx);
                        } else if dev_finished {
                            self.device_name_ime_composing = false;
                            if dev_enter && dev_resp.has_focus() {
                                dev_resp.surrender_focus();
                            }
                            // Same rule as the daemon's `sanitize_updated_config`:
                            // trim, then reject empty or control-character names
                            // (rolling the text field back to the current config
                            // value instead of saving a name the daemon would
                            // silently revert), otherwise keep at most 64 chars.
                            let trimmed_name = self.device_name_text.trim();
                            if trimmed_name.is_empty() || trimmed_name.chars().any(char::is_control)
                            {
                                self.device_name_text = self.config.device_name.clone();
                            } else {
                                let trimmed: String = trimmed_name.chars().take(64).collect();
                                self.device_name_text = trimmed.clone();
                                if self.config.device_name != trimmed {
                                    self.config.device_name = trimmed;
                                    self.save_config(ctx);
                                }
                            }
                        }
                        ui.painter().text(
                            Pos2::new(dc.left() + pad, dc.top() + 76.0),
                            Align2::LEFT_CENTER,
                            "保存后将在下次连接或重新发现设备时生效",
                            FontId::proportional(10.8),
                            TEXT_MUTED,
                        );

                        ui.add_space(6.0);

                        // Card 1: 接收文件存储位置 (exact fixed geometry, zero clipping!)
                        let card1_h = 108.0_f32;
                        let (c1, _) =
                            ui.allocate_exact_size(Vec2::new(width, card1_h), Sense::hover());
                        ui.painter()
                            .rect_filled(c1, CornerRadius::same(16), CARD_BG);
                        ui.painter().rect_stroke(
                            c1,
                            CornerRadius::same(16),
                            Stroke::new(1.0_f32, CARD_BORDER),
                            StrokeKind::Inside,
                        );
                        let pad = 14.0_f32;
                        let inner_w = width - pad * 2.0;

                        // Top row of card 1
                        ui.painter().text(
                            Pos2::new(c1.left() + pad, c1.top() + 18.0),
                            Align2::LEFT_CENTER,
                            "接收文件存储位置",
                            FontId::proportional(13.0),
                            TEXT_PRIMARY,
                        );
                        let open_rect = Rect::from_min_size(
                            Pos2::new(c1.right() - pad - 60.0, c1.top() + 6.0),
                            Vec2::new(60.0, 24.0),
                        );
                        let open_resp = ui
                            .interact(open_rect, ui.id().with("open_dir_lnk"), Sense::click())
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        ui.painter().text(
                            Pos2::new(open_rect.right(), open_rect.center().y),
                            Align2::RIGHT_CENTER,
                            "打开目录",
                            FontId::proportional(12.0),
                            if open_resp.hovered() {
                                BLUE_HOVER
                            } else {
                                BLUE_LINK
                            },
                        );
                        if open_resp.clicked() {
                            let _ = std::fs::create_dir_all(&self.config.receive_dir);
                            let _ = open::that(&self.config.receive_dir);
                        }

                        // Input + Browse row
                        let browse_w = 72.0_f32;
                        let input_w = inner_w - browse_w - 8.0;
                        let input_rect = Rect::from_min_size(
                            Pos2::new(c1.left() + pad, c1.top() + 34.0),
                            Vec2::new(input_w, 30.0),
                        );
                        let mut edit_ui = ui.new_child(egui::UiBuilder::new().max_rect(input_rect));
                        let te = egui::TextEdit::singleline(&mut self.path_text)
                            .desired_width(input_w)
                            .font(FontId::proportional(12.0))
                            .vertical_align(Align::Center)
                            .margin(Margin::symmetric(10, 5));
                        let te_resp = edit_ui.add_sized(Vec2::new(input_w, 30.0), te);
                        if te_resp.changed() {
                            // Do not mutate `self.config.receive_dir` until validated on
                            // blur so invalid edits never leak into unrelated saves (M-14).
                            self.schedule_dir_exists_check(ctx, 250);
                        }
                        if te_resp.lost_focus() {
                            let trimmed = self.path_text.trim();
                            let candidate = PathBuf::from(trimmed);
                            if !trimmed.is_empty()
                                && !trimmed.contains('\0')
                                && candidate.is_absolute()
                            {
                                if self.config.receive_dir != candidate {
                                    self.config.receive_dir = candidate;
                                }
                                self.save_config(ctx);
                            } else {
                                // Roll back the invalid draft to the last valid directory (M-14).
                                self.path_text = self.config.receive_dir.display().to_string();
                                self.logs.push_back(
                                    "接收目录无效（须为非空绝对路径），已恢复原目录。".into(),
                                );
                            }
                        }

                        let browse_rect = Rect::from_min_size(
                            Pos2::new(input_rect.right() + 8.0, c1.top() + 34.0),
                            Vec2::new(browse_w, 30.0),
                        );
                        if paint_soft_button(ui, browse_rect, "浏览...", "btn_browse_dir").clicked()
                            && let Some(dir) = rfd::FileDialog::new().pick_folder()
                        {
                            self.path_text = dir.display().to_string();
                            self.config.receive_dir = dir;
                            self.save_config(ctx);
                        }

                        // Exists hint (cached — zero per-frame disk I/O!)
                        let exists = self.dir_exists;
                        ui.painter().text(
                            Pos2::new(c1.left() + pad, c1.top() + 71.0),
                            Align2::LEFT_CENTER,
                            if exists {
                                "● 目录已存在，后续新功能将统一收纳于本页"
                            } else {
                                "• 目录暂不存在，接收文件时会自动创建"
                            },
                            FontId::proportional(10.8),
                            if exists { GREEN_TEXT } else { AMBER },
                        );

                        // 4 Quick Preset Buttons (cached once at startup)
                        let presets = self.dir_presets.clone();
                        let gap = 6.0_f32;
                        let pw = (inner_w - gap * 3.0) / 4.0;
                        for (i, (label, path)) in presets.into_iter().enumerate() {
                            let pr = Rect::from_min_size(
                                Pos2::new(c1.left() + pad + i as f32 * (pw + gap), c1.top() + 81.0),
                                Vec2::new(pw, 21.0),
                            );
                            if paint_preset_button(ui, pr, label, ("preset_dir", i)).clicked() {
                                self.path_text = path.display().to_string();
                                self.config.receive_dir = path;
                                self.save_config(ctx);
                            }
                        }

                        ui.add_space(6.0);
                    });
                return;
            }
            SettingsSubPage::Mirror => {
                self.render_mirror_subpage(ui, ctx, width);
                return;
            }
            SettingsSubPage::ClipboardSync => {
                self.render_clipboard_subpage(ui, ctx, width);
                return;
            }
            SettingsSubPage::Modules => {
                self.render_modules_subpage(ui, ctx, width);
                return;
            }
            SettingsSubPage::LanPcTransfer => {
                self.render_lan_pc_subpage(ui, ctx, width);
                return;
            }
            SettingsSubPage::Main => {}
        }
        if self.feature_hub_mode {
            // Compact account status chip matching step-2-settings.png
            let (chip_rect, _) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::hover());
            ui.painter()
                .rect_filled(chip_rect, CornerRadius::same(10), CARD_BG);
            ui.painter().rect_stroke(
                chip_rect,
                CornerRadius::same(10),
                Stroke::new(1.0_f32, CARD_BORDER),
                StrokeKind::Inside,
            );
            let status_color = if self.account.is_some() {
                GREEN_TEXT
            } else {
                TEXT_MUTED
            };
            let status_text = match &self.account {
                Some(a) => format!("●  {}（已连接）", a.display_name()),
                None => "●  未登录小米账号".into(),
            };
            ui.painter().text(
                Pos2::new(chip_rect.left() + 14.0, chip_rect.center().y),
                Align2::LEFT_CENTER,
                status_text,
                FontId::proportional(12.5),
                status_color,
            );
            let link_rect = Rect::from_min_size(
                Pos2::new(chip_rect.right() - 102.0, chip_rect.top() + 3.0),
                Vec2::new(92.0, 28.0),
            );
            let link_resp = ui
                .interact(link_rect, ui.id().with("acct_link"), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            ui.painter().text(
                Pos2::new(link_rect.right(), link_rect.center().y),
                Align2::RIGHT_CENTER,
                "账号与登录 →",
                FontId::proportional(12.0),
                if link_resp.hovered() {
                    BLUE_HOVER
                } else {
                    BLUE_LINK
                },
            );
            if link_resp.clicked() {
                self.navigate(ctx, Screen::Login, false);
            }

            // Prominent Quick Send Files card inside Settings Hub
            ui.add_space(6.0);
            let (qcard, _) = ui.allocate_exact_size(Vec2::new(width, 46.0), Sense::hover());
            ui.painter().rect_filled(
                qcard,
                CornerRadius::same(14),
                Color32::from_rgb(239, 246, 255),
            );
            ui.painter().rect_stroke(
                qcard,
                CornerRadius::same(14),
                Stroke::new(1.0_f32, Color32::from_rgb(191, 219, 254)),
                StrokeKind::Inside,
            );
            ui.painter().text(
                Pos2::new(qcard.left() + 14.0, qcard.center().y - 7.0),
                Align2::LEFT_CENTER,
                "发送文件",
                FontId::proportional(13.0),
                TEXT_PRIMARY,
            );
            ui.painter().text(
                Pos2::new(qcard.left() + 14.0, qcard.center().y + 9.0),
                Align2::LEFT_CENTER,
                "唤起发送界面，拖拽或添加文件直发设备",
                FontId::proportional(11.0),
                TEXT_SECONDARY,
            );
            let send_btn = Rect::from_min_size(
                Pos2::new(qcard.right() - 86.0, qcard.center().y - 14.0),
                Vec2::new(72.0, 28.0),
            );
            let sb = ui
                .interact(send_btn, ui.id().with("hub_open_send"), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            ui.painter().rect_filled(
                send_btn,
                CornerRadius::same(8),
                if sb.hovered() { BLUE_HOVER } else { BLUE },
            );
            ui.painter().text(
                send_btn.center(),
                Align2::CENTER_CENTER,
                "发文件",
                FontId::proportional(12.5),
                Color32::WHITE,
            );
            if sb.clicked() {
                if self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc) {
                    crate::ipc::spawn_send_window(&[]);
                } else {
                    self.send_mode = SendUiMode::InApp;
                    self.navigate(ctx, Screen::SendFiles, true);
                    if let Some(d) = &self.daemon {
                        let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                    }
                }
            }
        } else {
            self.render_step_bar(ui, ctx, width);
        }

        // Show the optional 「妙享桌面」 homepage entry ONLY when the module is installed & compatible.
        self.refresh_module_states(false);
        let mirror_status = self.cached_module_state(mi_core::modules::MODULE_ID_MIRROR);
        let show_mirror_entry = matches!(
            mirror_status,
            mi_core::modules::ModuleStatus::Ready { .. }
                | mi_core::modules::ModuleStatus::NeedsOfficialDeps { .. }
        );
        if self.feature_hub_mode && show_mirror_entry {
            ui.add_space(6.0);
            let (mcard, _) = ui.allocate_exact_size(Vec2::new(width, 46.0), Sense::hover());
            ui.painter()
                .rect_filled(mcard, CornerRadius::same(14), CARD_BG);
            let is_ready = matches!(mirror_status, mi_core::modules::ModuleStatus::Ready { .. });
            let (subtitle, badge, active_color) = if self.mirror_active {
                ("正在投屏，点击管理或结束投屏", "投屏中", true)
            } else if is_ready {
                ("选择手机或平板并管理投屏", "选择设备", false)
            } else {
                ("模块已安装，点击自动补齐组件", "待启用", false)
            };
            if paint_nav_row(
                ui,
                mcard,
                14.0,
                "妙享桌面",
                subtitle,
                badge,
                active_color,
                "nav_mirror_home",
            ) {
                self.refresh_module_states(true);
                self.settings_sub_page = SettingsSubPage::Mirror;
            }
        }

        ui.add_space(6.0);

        // Middle cards scroll when the window is clamped into a small work
        // area (e.g. 1080p @ 150% DPI); the header/top block above and the
        // caption + CTA + link bar + update footer below stay fixed.
        // footer_reserve_h = fixed block below the scroll area:
        //   6 (space) + 14 (caption) + 5 + 38 (CTA) + 6 + 22 (link bar)
        //   + 2 + 18 (update footer) = 111 logical points.
        let footer_reserve_h = 111.0_f32;
        let avail_h = (ui.available_height() - footer_reserve_h).max(180.0);
        let mut dirty = false;
        egui::ScrollArea::vertical()
            .id_salt("settings_cards_scroll")
            .auto_shrink([false, false])
            .max_height(avail_h)
            .show(ui, |ui| {
                let row_h = 38.0_f32;
                let pad = 14.0_f32;
                if settings_group(ui, width, "设备与扩展", true) {
                    let row_rect = group_rows(ui, width, 2);
                    if paint_nav_row(
                        ui,
                        row_rect(0),
                        pad,
                        "本机与存储",
                        "设备名称、接收文件保存位置",
                        "设置",
                        false,
                        "nav_local",
                    ) {
                        self.settings_sub_page = SettingsSubPage::Local;
                    }
                    // Row 4: 二级页面入口 — 扩展中心（内置 GitHub / 国内镜像下载）
                    let r4 = row_rect(1);
                    let mods_badge = if self.module_op_id.is_some() {
                        "下载中…".to_owned()
                    } else if self.module_extract_busy {
                        "提取依赖…".to_owned()
                    } else {
                        match &mirror_status {
                            mi_core::modules::ModuleStatus::Ready { .. } => {
                                format!(
                                    "已安装 {}",
                                    mi_core::modules::BUILTIN_MODULES
                                        .iter()
                                        .filter(|m| !matches!(
                                            self.cached_module_state(m.id),
                                            mi_core::modules::ModuleStatus::NotInstalled
                                        ))
                                        .count()
                                )
                            }
                            mi_core::modules::ModuleStatus::NeedsOfficialDeps { .. } => {
                                "待启用".to_owned()
                            }
                            mi_core::modules::ModuleStatus::Incompatible { .. } => {
                                "版本不兼容".to_owned()
                            }
                            mi_core::modules::ModuleStatus::NotInstalled => "可选扩展".to_owned(),
                        }
                    };
                    if paint_nav_row(
                        ui,
                        r4,
                        pad,
                        "扩展中心",
                        "安装、更新和管理可选模块",
                        &mods_badge,
                        matches!(mirror_status, mi_core::modules::ModuleStatus::Ready { .. }),
                        "nav_modules_sub",
                    ) {
                        self.refresh_module_states(true);
                        self.settings_sub_page = SettingsSubPage::Modules;
                    }
                }
                if settings_group(ui, width, "文件传输", true) {
                    let row_rect = group_rows(ui, width, 5);
                    #[cfg(target_os = "windows")]
                    let auto_accept_sub = "免确认弹窗，收到发送请求后直接接收";
                    #[cfg(not(target_os = "windows"))]
                    let auto_accept_sub = "Linux 暂不支持弹窗确认；关闭此项将拒收全部来文件";
                    // Row 2: 自动接收来文件
                    let r2 = row_rect(0);
                    dirty |= paint_toggle_row(
                        ui,
                        r2,
                        pad,
                        "自动接收来文件",
                        auto_accept_sub,
                        &mut self.config.auto_accept_incoming,
                        "tg_auto_acc",
                    );

                    // Row 3: 高速传输（Wi-Fi 直连）
                    let r3 = row_rect(1);
                    dirty |= paint_toggle_row(
                        ui,
                        r3,
                        pad,
                        "高速传输（Wi-Fi 直连）",
                        "默认优先局域网；仅无线网卡时传大文件会短暂切手机热点，传完自动切回",
                        &mut self.config.high_speed_transfer,
                        "tg_high_speed",
                    );

                    // Row 5: 二级页面入口 — 局域网 PC 互传（实验性）
                    let r5_pc = row_rect(2);
                    let lan_pc_badge = if !self.config.lan_pc_transfer_enabled {
                        "已关闭".to_owned()
                    } else if let Some(port) = self.lan_pc_listening_port {
                        format!("端口 {port}")
                    } else {
                        "已开启".to_owned()
                    };
                    if paint_nav_row(
                        ui,
                        r5_pc,
                        pad,
                        "局域网 PC 互传（实验性）",
                        "同账号双电脑局域网直传，默认关闭零风险",
                        &lan_pc_badge,
                        self.config.lan_pc_transfer_enabled,
                        "nav_lan_pc_sub",
                    ) {
                        self.settings_sub_page = SettingsSubPage::LanPcTransfer;
                    }

                    // Row 6: 显示传输进度悬浮窗
                    let r6_pop = row_rect(3);
                    dirty |= paint_toggle_row(
                        ui,
                        r6_pop,
                        pad,
                        "显示传输进度悬浮窗",
                        "收发文件时在右下角显示圆角进度卡片",
                        &mut self.config.show_transfer_popup,
                        "tg_popup",
                    );

                    // Row 7: 接收完成后打开目录
                    let r7_open = row_rect(4);
                    dirty |= paint_toggle_row(
                        ui,
                        r7_open,
                        pad,
                        "接收完成后打开目录",
                        "单批接收完成自动弹出保存文件夹",
                        &mut self.config.auto_open_folder_on_receive,
                        "tg_open_dir",
                    );
                }
                if settings_group(ui, width, "剪贴板", false) {
                    let row_rect = group_rows(ui, width, 2);
                    // Row 0: 跨设备剪贴板同步
                    let r0 = row_rect(0);
                    dirty |= paint_toggle_row(
                        ui,
                        r0,
                        pad,
                        "跨设备剪贴板同步",
                        "文字、图片双向同步（实时生效）",
                        &mut self.config.clipboard_sync_enabled,
                        "tg_clip",
                    );

                    // Row 1: 二级页面入口 — 剪贴板定向同步与提示
                    let r1 = row_rect(1);
                    let clip_badge = if !self.config.clipboard_sync_enabled {
                        "已关闭".to_owned()
                    } else {
                        match self.config.clipboard_sync_mode {
                            mi_core::ClipboardSyncMode::All => "全部设备".to_owned(),
                            mi_core::ClipboardSyncMode::AllowList => {
                                format!("指定 {} 台", self.config.clipboard_target_peers.len())
                            }
                        }
                    };
                    if paint_nav_row(
                        ui,
                        r1,
                        pad,
                        "剪贴板定向同步与提示",
                        "按设备白名单定向同步，并配置同步提示弹窗",
                        &clip_badge,
                        self.config.clipboard_sync_enabled
                            && self.config.clipboard_sync_mode
                                == mi_core::ClipboardSyncMode::AllowList,
                        "nav_clip_sub",
                    ) {
                        self.settings_sub_page = SettingsSubPage::ClipboardSync;
                    }
                }
                if settings_group(ui, width, "启动与系统", false) {
                    // Card 3: 4 System toggles + Tray icon open mode sliding switch (+ Windows Firewall row)
                    let c3_rows = if cfg!(windows) { 6.0_f32 } else { 5.0_f32 };
                    let (c3, _) = ui.allocate_exact_size(
                        Vec2::new(width, row_h * c3_rows + 4.0),
                        Sense::hover(),
                    );
                    ui.painter()
                        .rect_filled(c3, CornerRadius::same(16), CARD_BG);
                    ui.painter().rect_stroke(
                        c3,
                        CornerRadius::same(16),
                        Stroke::new(1.0_f32, CARD_BORDER),
                        StrokeKind::Inside,
                    );
                    let sys_rows: [(&str, &str, &mut bool, &str); 4] = [
                        (
                            "开机自动启动",
                            "登录系统后后台静默运行（默认开启）",
                            &mut self.config.auto_start,
                            "tg_autostart",
                        ),
                        (
                            "在系统托盘显示图标",
                            "隐藏后保留托盘入口以便随时唤起",
                            &mut self.config.show_tray_icon,
                            "tg_tray",
                        ),
                        (
                            "右键菜单与「发送到」入口",
                            "注册资源管理器「发送到」与「显示更多选项」发送项",
                            &mut self.config.show_shell_menu,
                            "tg_shell_menu",
                        ),
                        (
                            "系统原生标题栏（高 DPI 兼容）",
                            "Win10 默认自动开启；切换后重开窗口生效",
                            &mut self.config.native_titlebar,
                            "tg_native_titlebar",
                        ),
                    ];
                    for (i, (title, sub, val, id)) in sys_rows.into_iter().enumerate() {
                        let y = c3.top() + 2.0 + i as f32 * row_h;
                        let r =
                            Rect::from_min_size(Pos2::new(c3.left(), y), Vec2::new(width, row_h));
                        if i > 0 {
                            ui.painter().line_segment(
                                [
                                    Pos2::new(r.left() + pad, r.top()),
                                    Pos2::new(r.right() - pad, r.top()),
                                ],
                                Stroke::new(1.0_f32, DIVIDER),
                            );
                        }
                        dirty |= paint_toggle_row(ui, r, pad, title, sub, val, id);
                    }
                    // Row 5: Tray open mode sliding segmented control (双击 / 右键)
                    let mode_row = Rect::from_min_size(
                        Pos2::new(c3.left(), c3.top() + 2.0 + 4.0 * row_h),
                        Vec2::new(width, row_h),
                    );
                    ui.painter().line_segment(
                        [
                            Pos2::new(mode_row.left() + pad, mode_row.top()),
                            Pos2::new(mode_row.right() - pad, mode_row.top()),
                        ],
                        Stroke::new(1.0_f32, DIVIDER),
                    );
                    dirty |=
                        paint_tray_mode_row(ui, mode_row, pad, &mut self.config.tray_open_mode);

                    #[cfg(windows)]
                    {
                        let fw_row = Rect::from_min_size(
                            Pos2::new(c3.left(), c3.top() + 2.0 + 5.0 * row_h),
                            Vec2::new(width, row_h),
                        );
                        ui.painter().line_segment(
                            [
                                Pos2::new(fw_row.left() + pad, fw_row.top()),
                                Pos2::new(fw_row.right() - pad, fw_row.top()),
                            ],
                            Stroke::new(1.0_f32, DIVIDER),
                        );
                        let btn_w = 76.0_f32;
                        let btn_h = 26.0_f32;
                        let btn_rect = Rect::from_min_size(
                            Pos2::new(
                                fw_row.right() - pad - btn_w,
                                fw_row.center().y - btn_h * 0.5,
                            ),
                            Vec2::new(btn_w, btn_h),
                        );
                        let text_left = fw_row.left() + pad;
                        let text_right = (btn_rect.left() - 8.0).max(text_left);
                        let text_clip = Rect::from_min_max(
                            Pos2::new(text_left, fw_row.top()),
                            Pos2::new(text_right, fw_row.bottom()),
                        );
                        let text_painter = ui.painter().with_clip_rect(text_clip);
                        text_painter.text(
                            Pos2::new(text_left, fw_row.top() + 6.0),
                            Align2::LEFT_TOP,
                            "Windows 防火墙入站放行",
                            FontId::proportional(12.8),
                            TEXT_PRIMARY,
                        );
                        let (sub_text, sub_color) = if self.firewall_busy {
                            ("正在等待管理员（UAC）授权并写入规则…", BLUE)
                        } else if let Some((ok, ref msg)) = self.firewall_status {
                            (msg.as_str(), if ok { GREEN } else { AMBER })
                        } else {
                            ("手机无法发电脑时点此放行（将弹出 UAC 授权）", TEXT_MUTED)
                        };
                        text_painter.text(
                            Pos2::new(text_left, fw_row.top() + 22.0),
                            Align2::LEFT_TOP,
                            sub_text,
                            FontId::proportional(10.5),
                            sub_color,
                        );
                        if let Some((false, ref full_err)) = self.firewall_status {
                            let sub_hover_rect = Rect::from_min_max(
                                Pos2::new(text_left, fw_row.top() + 18.0),
                                Pos2::new(text_right, fw_row.bottom()),
                            );
                            ui.interact(
                                sub_hover_rect,
                                egui::Id::new("fw_status_tip"),
                                Sense::hover(),
                            )
                            .on_hover_text(full_err);
                        }
                        let btn_sense = if self.firewall_busy {
                            Sense::hover()
                        } else {
                            Sense::click()
                        };
                        let btn_resp =
                            ui.interact(btn_rect, egui::Id::new("btn_config_firewall"), btn_sense);
                        if !self.firewall_busy && btn_resp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        let btn_fill = if self.firewall_busy {
                            BTN_SOFT_BG
                        } else if btn_resp.hovered() {
                            Color32::from_rgb(0xE8, 0xF1, 0xFF)
                        } else {
                            BTN_SOFT_BG
                        };
                        let btn_stroke = if self.firewall_busy {
                            CARD_BORDER
                        } else if btn_resp.hovered() {
                            BLUE
                        } else {
                            CARD_BORDER
                        };
                        ui.painter()
                            .rect_filled(btn_rect, CornerRadius::same(8), btn_fill);
                        ui.painter().rect_stroke(
                            btn_rect,
                            CornerRadius::same(8),
                            Stroke::new(1.0_f32, btn_stroke),
                            StrokeKind::Inside,
                        );
                        ui.painter().text(
                            btn_rect.center(),
                            Align2::CENTER_CENTER,
                            if self.firewall_busy {
                                "配置中…"
                            } else {
                                "一键配置"
                            },
                            FontId::proportional(11.5),
                            if self.firewall_busy { TEXT_MUTED } else { BLUE },
                        );
                        if !self.firewall_busy && btn_resp.clicked() {
                            self.start_firewall_config(ctx);
                        }
                    }
                }
            });
        if dirty {
            self.save_config(ctx);
        }

        // Caption + Primary CTA + Footer links
        ui.add_space(6.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 14.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("所有功能开关即时生效并自动保存")
                        .size(10.8)
                        .color(TEXT_MUTED),
                );
            },
        );

        ui.add_space(5.0);
        let cta_label = if self.feature_hub_mode {
            "保存并收起至后台"
        } else {
            "下一步：启动运行 →"
        };
        if primary_button(ui, cta_label, width, 38.0).clicked() {
            self.save_config(ctx);
            if self.feature_hub_mode {
                self.close_or_hide(ctx);
            } else {
                self.navigate(ctx, Screen::Launch, false);
            }
        }

        ui.add_space(6.0);
        if self.feature_hub_mode {
            if let Some(idx) = centered_link_bar(
                ui,
                width,
                &["局域网设备", "解析日志", "运行日志", "退出程序"],
            ) {
                match idx {
                    0 => {
                        self.show_devices_modal = true;
                        if let Some(d) = &self.daemon {
                            let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                        }
                    }
                    1 => {
                        self.start_diagnostics(ctx);
                        self.show_diagnostics_modal = true;
                    }
                    2 => self.show_logs_modal = true,
                    3 => {
                        self.persist_window_pos_sync(ctx);
                        if let Some(d) = &self.daemon {
                            d.send_shutdown_and_flush(std::time::Duration::from_millis(800));
                        }
                        self.allow_quit = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                    _ => {}
                }
            }
        } else if let Some(0) = centered_link_bar(ui, width, &["← 返回账号登录"]) {
            self.navigate(ctx, Screen::Login, false);
        }
        ui.add_space(2.0);
        self.render_check_update_footer(ui, ctx, width);
    }

    fn render_clipboard_subpage(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        if paint_subpage_header(ui, width, "剪贴板定向同步与提示", "sub_back_clip") {
            self.settings_sub_page = SettingsSubPage::Main;
            return;
        }
        ui.add_space(8.0);
        let pad = 14.0_f32;
        let row_h = 38.0_f32;
        let mut dirty = false;

        // Card 1: Base clipboard toggles
        let (c1, _) = ui.allocate_exact_size(Vec2::new(width, row_h * 2.0 + 4.0), Sense::hover());
        ui.painter()
            .rect_filled(c1, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c1,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        let r0 = Rect::from_min_size(
            Pos2::new(c1.left(), c1.top() + 2.0),
            Vec2::new(width, row_h),
        );
        dirty |= paint_toggle_row(
            ui,
            r0,
            pad,
            "跨设备剪贴板同步",
            "文字、图片双向同步（实时生效）",
            &mut self.config.clipboard_sync_enabled,
            "sub_tg_clip",
        );
        let r1 = Rect::from_min_size(
            Pos2::new(c1.left(), c1.top() + 2.0 + row_h),
            Vec2::new(width, row_h),
        );
        ui.painter().line_segment(
            [
                Pos2::new(r1.left() + pad, r1.top()),
                Pos2::new(r1.right() - pad, r1.top()),
            ],
            Stroke::new(1.0_f32, DIVIDER),
        );
        dirty |= paint_toggle_row(
            ui,
            r1,
            pad,
            "显示剪贴板同步提示",
            "剪贴板收发时在右下角短暂弹出圆角提示",
            &mut self.config.show_clipboard_popup,
            "sub_tg_clip_popup",
        );

        ui.add_space(8.0);

        // Card 2: Sync mode segmented selector (All vs AllowList)
        let (c2, _) = ui.allocate_exact_size(Vec2::new(width, 76.0), Sense::hover());
        ui.painter()
            .rect_filled(c2, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c2,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        ui.painter().text(
            Pos2::new(c2.left() + pad, c2.top() + 18.0),
            Align2::LEFT_CENTER,
            "同步范围",
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );
        ui.painter().text(
            Pos2::new(c2.left() + pad, c2.top() + 34.0),
            Align2::LEFT_CENTER,
            match self.config.clipboard_sync_mode {
                mi_core::ClipboardSyncMode::All => "默认同步到所有已连接的同账号设备",
                mi_core::ClipboardSyncMode::AllowList => "仅与下方已勾选的设备双向同步剪贴板",
            },
            FontId::proportional(10.8),
            TEXT_MUTED,
        );
        let seg_rect = Rect::from_min_size(
            Pos2::new(c2.left() + pad, c2.top() + 45.0),
            Vec2::new(width - pad * 2.0, 24.0),
        );
        ui.painter()
            .rect_filled(seg_rect, CornerRadius::same(12), STEP_TRACK_BG);
        ui.painter().rect_stroke(
            seg_rect,
            CornerRadius::same(12),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        let half_w = seg_rect.width() / 2.0;
        let opts = [
            (mi_core::ClipboardSyncMode::All, "全部已连接设备"),
            (mi_core::ClipboardSyncMode::AllowList, "仅指定设备（定向）"),
        ];
        for (idx, (mode, label)) in opts.into_iter().enumerate() {
            let item = Rect::from_min_size(
                Pos2::new(
                    seg_rect.left() + idx as f32 * half_w + 2.0,
                    seg_rect.top() + 2.0,
                ),
                Vec2::new(half_w - 4.0, seg_rect.height() - 4.0),
            );
            let active = self.config.clipboard_sync_mode == mode;
            let resp = ui
                .interact(item, ui.id().with(("clip_mode_seg", idx)), Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if active {
                ui.painter().rect_filled(item, CornerRadius::same(10), BLUE);
            } else if resp.hovered() {
                ui.painter()
                    .rect_filled(item, CornerRadius::same(10), BTN_SOFT_HOVER);
            }
            ui.painter().text(
                item.center(),
                Align2::CENTER_CENTER,
                label,
                FontId::proportional(11.5),
                if active {
                    Color32::WHITE
                } else {
                    TEXT_SECONDARY
                },
            );
            if resp.clicked() && !active {
                self.config.clipboard_sync_mode = mode;
                dirty = true;
            }
        }

        ui.add_space(8.0);

        // Card 3: Target device allow-list
        let list_max_h = (ui.available_height() - 56.0).max(180.0);
        let (c3, _) = ui.allocate_exact_size(Vec2::new(width, list_max_h), Sense::hover());
        ui.painter()
            .rect_filled(c3, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c3,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        ui.painter().text(
            Pos2::new(c3.left() + pad, c3.top() + 18.0),
            Align2::LEFT_CENTER,
            format!(
                "定向同步设备列表（已选 {} 台）",
                self.config.clipboard_target_peers.len()
            ),
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );

        // Quick actions: 全选在线 / 清空
        let clear_rect = Rect::from_min_size(
            Pos2::new(c3.right() - pad - 44.0, c3.top() + 7.0),
            Vec2::new(44.0, 22.0),
        );
        if paint_preset_button(ui, clear_rect, "清空", "clip_clear_all").clicked()
            && !self.config.clipboard_target_peers.is_empty()
        {
            self.config.clipboard_target_peers.clear();
            dirty = true;
        }
        let all_rect = Rect::from_min_size(
            Pos2::new(clear_rect.left() - 70.0, c3.top() + 7.0),
            Vec2::new(64.0, 22.0),
        );
        if paint_preset_button(ui, all_rect, "全选在线", "clip_sel_all").clicked() {
            for ep in &self.devices {
                let key = mi_core::config::clipboard_peer_target_key(&ep.instance, &ep.name);
                if !self
                    .config
                    .clipboard_target_peers
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&key))
                {
                    self.config.clipboard_target_peers.push(key);
                    dirty = true;
                }
            }
        }

        // Build unified list: discovered devices + offline remembered entries
        let mut entries: Vec<(String, String, u32, bool, bool)> = Vec::new();
        for ep in &self.devices {
            let key = mi_core::config::clipboard_peer_target_key(&ep.instance, &ep.name);
            let online = self.connected_peers.contains(&(ep.ip, ep.port));
            let selected =
                self.config.clipboard_target_peers.iter().any(|e| {
                    e.eq_ignore_ascii_case(&key) || e.eq_ignore_ascii_case(ep.name.trim())
                });
            entries.push((key, ep.name.clone(), ep.device_type, online, selected));
        }
        for saved in &self.config.clipboard_target_peers {
            let s = saved.trim();
            if s.is_empty() {
                continue;
            }
            if !entries
                .iter()
                .any(|(k, n, _, _, _)| k.eq_ignore_ascii_case(s) || n.eq_ignore_ascii_case(s))
            {
                entries.push((s.to_owned(), format!("{s}（离线）"), 1, false, true));
            }
        }

        let scroll_rect = Rect::from_min_max(
            Pos2::new(c3.left() + 6.0, c3.top() + 36.0),
            Pos2::new(c3.right() - 6.0, c3.bottom() - 8.0),
        );
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(scroll_rect));
        egui::ScrollArea::vertical()
            .id_salt("clip_target_devices_scroll")
            .auto_shrink([false, false])
            .show(&mut child, |ui| {
                if entries.is_empty() {
                    ui.add_space(28.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(scroll_rect.width(), 44.0),
                        Layout::top_down(Align::Center),
                        |ui| {
                            ui.label(
                                RichText::new("暂未发现局域网设备")
                                    .size(12.5)
                                    .color(TEXT_SECONDARY),
                            );
                            ui.label(
                                RichText::new("设备连接后将自动出现在此列表供勾选")
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        },
                    );
                } else {
                    for (idx, (key, name, dev_type, online, selected)) in
                        entries.into_iter().enumerate()
                    {
                        let row_w = scroll_rect.width() - 8.0;
                        let (r, _) = ui.allocate_exact_size(Vec2::new(row_w, 40.0), Sense::hover());
                        if idx > 0 {
                            ui.painter().line_segment(
                                [
                                    Pos2::new(r.left() + 8.0, r.top()),
                                    Pos2::new(r.right() - 8.0, r.top()),
                                ],
                                Stroke::new(1.0_f32, DIVIDER),
                            );
                        }
                        let resp = ui
                            .interact(r, ui.id().with(("clip_dev_row", idx)), Sense::click())
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if resp.hovered() {
                            ui.painter().rect_filled(
                                r.shrink(2.0),
                                CornerRadius::same(8),
                                STEP_TRACK_BG,
                            );
                        }
                        // Device icon
                        draw_device_glyph(
                            ui,
                            Pos2::new(r.left() + 20.0, r.center().y),
                            dev_type,
                            if online { GREEN_TEXT } else { TEXT_MUTED },
                            0.85,
                        );
                        // Name & status
                        ui.painter().text(
                            Pos2::new(r.left() + 38.0, r.center().y - 6.0),
                            Align2::LEFT_CENTER,
                            &name,
                            FontId::proportional(12.5),
                            TEXT_PRIMARY,
                        );
                        ui.painter().text(
                            Pos2::new(r.left() + 38.0, r.center().y + 9.0),
                            Align2::LEFT_CENTER,
                            if online {
                                "● 已连接"
                            } else {
                                "• 未连接"
                            },
                            FontId::proportional(10.5),
                            if online { GREEN_TEXT } else { TEXT_MUTED },
                        );
                        // Right checkbox pill
                        let cb_rect = Rect::from_center_size(
                            Pos2::new(r.right() - 18.0, r.center().y),
                            Vec2::new(18.0, 18.0),
                        );
                        ui.painter().rect_filled(
                            cb_rect,
                            CornerRadius::same(5),
                            if selected { BLUE } else { Color32::WHITE },
                        );
                        ui.painter().rect_stroke(
                            cb_rect,
                            CornerRadius::same(5),
                            Stroke::new(1.2_f32, if selected { BLUE } else { OUTER_BORDER }),
                            StrokeKind::Inside,
                        );
                        if selected {
                            let ck = Stroke::new(2.0_f32, Color32::WHITE);
                            ui.painter().line_segment(
                                [
                                    Pos2::new(cb_rect.left() + 4.0, cb_rect.center().y),
                                    Pos2::new(cb_rect.center().x - 1.0, cb_rect.bottom() - 4.5),
                                ],
                                ck,
                            );
                            ui.painter().line_segment(
                                [
                                    Pos2::new(cb_rect.center().x - 1.0, cb_rect.bottom() - 4.5),
                                    Pos2::new(cb_rect.right() - 3.5, cb_rect.top() + 4.5),
                                ],
                                ck,
                            );
                        }
                        if resp.clicked() {
                            if selected {
                                self.config.clipboard_target_peers.retain(|e| {
                                    !e.eq_ignore_ascii_case(&key)
                                        && !e.eq_ignore_ascii_case(name.trim())
                                });
                            } else {
                                self.config.clipboard_target_peers.push(key);
                            }
                            if self.config.clipboard_sync_mode
                                != mi_core::ClipboardSyncMode::AllowList
                            {
                                self.config.clipboard_sync_mode =
                                    mi_core::ClipboardSyncMode::AllowList;
                            }
                            dirty = true;
                        }
                    }
                }
            });

        if dirty {
            self.save_config(ctx);
        }
        ui.add_space(6.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 16.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("定向同步修改实时生效，未勾选设备不会收发任何剪贴板内容")
                        .size(10.8)
                        .color(TEXT_MUTED),
                );
            },
        );
    }

    fn refresh_module_states(&mut self, force: bool) {
        if !force
            && self.module_states_at.elapsed() < std::time::Duration::from_secs(2)
            && !self.module_states.is_empty()
        {
            return;
        }
        self.module_states = mi_core::modules::BUILTIN_MODULES
            .iter()
            .map(|m| (m.id, mi_core::modules::inspect_module(m.id)))
            .collect();
        self.module_states_at = std::time::Instant::now();
    }

    fn cached_module_state(&self, id: &str) -> mi_core::modules::ModuleStatus {
        self.module_states
            .iter()
            .find(|(k, _)| *k == id)
            .map(|(_, v)| v.clone())
            .unwrap_or(mi_core::modules::ModuleStatus::NotInstalled)
    }

    fn notify_daemon_reload_modules(&self) {
        if let Some(d) = &self.daemon {
            let _ = d.tx.try_send(DaemonCommand::ReloadModules);
        }
    }

    fn start_module_install(
        &mut self,
        ctx: &egui::Context,
        id: &'static str,
        release_override: Option<mi_core::modules::ModuleReleaseInfo>,
    ) {
        if self.module_op_id.is_some() || self.module_extract_busy {
            return;
        }
        let source = self.config.update_source;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let total = release_override
            .as_ref()
            .map(|r| r.size_bytes)
            .or_else(|| mi_core::modules::find_module(id).map(|m| m.install_size()))
            .unwrap_or(0);
        self.module_op_id = Some(id);
        self.module_op_progress = Some(mi_core::modules::ModuleDownloadProgress {
            downloaded: 0,
            total,
        });
        self.module_op_cancel = Some(cancel);
        self.module_op_rx = Some(rx);
        self.module_status_banner = None;
        let ctx_wake = ctx.clone();
        if std::thread::Builder::new()
            .name(format!("mi-mod-{id}"))
            .spawn(move || {
                let tx_prog = tx.clone();
                let ctx_prog = ctx_wake.clone();
                let res = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        let fut = async {
                            if let Some(rel) = release_override {
                                mi_core::modules::install_module_release(
                                    &rel,
                                    source,
                                    cancel_bg,
                                    move |prog| {
                                        let _ = tx_prog.send(ModuleOpEvent::Progress(prog));
                                        ctx_prog.request_repaint();
                                    },
                                )
                                .await
                            } else {
                                mi_core::modules::install_module(
                                    id,
                                    source,
                                    cancel_bg,
                                    move |prog| {
                                        let _ = tx_prog.send(ModuleOpEvent::Progress(prog));
                                        ctx_prog.request_repaint();
                                    },
                                )
                                .await
                            }
                        };
                        rt.block_on(fut).map_err(|e| format!("{e:#}"))
                    }
                    Err(e) => Err(format!("创建异步运行时失败：{e}")),
                };
                let _ = tx.send(ModuleOpEvent::Done { id, result: res });
                ctx_wake.request_repaint();
            })
            .is_err()
        {
            self.module_op_id = None;
            self.module_op_progress = None;
            self.module_op_cancel = None;
            self.module_op_rx = None;
            self.module_status_banner = Some((false, "启动模块下载线程失败".into()));
        }
    }

    fn check_installed_mirror(&mut self, ctx: &egui::Context) {
        use mi_core::modules::{MODULE_ID_MIRROR, ModuleStatus};
        if self.preview_mode {
            return;
        }
        let version = match self.cached_module_state(MODULE_ID_MIRROR) {
            ModuleStatus::Ready { version, .. }
            | ModuleStatus::NeedsOfficialDeps { version, .. }
            | ModuleStatus::Incompatible { version, .. } => version,
            ModuleStatus::NotInstalled => {
                self.module_auto_checked = None;
                self.module_auto_rx = None;
                self.module_update_available = None;
                return;
            }
        };
        if self
            .module_auto_checked
            .as_ref()
            .is_some_and(|(v, _)| v != &version)
        {
            self.module_auto_rx = None;
            self.module_update_available = None;
            self.module_auto_checked = None;
        }
        if self.module_op_rx.is_some() {
            return;
        }
        if let Some(rx) = &self.module_auto_rx {
            match rx.try_recv() {
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Ok(ModuleOpEvent::UpdateChecked {
                    result: Ok(status), ..
                }) => {
                    self.module_update_available = match status {
                        mi_core::modules::ModuleUpdateCheck::UpdateAvailable(info) => Some(info),
                        _ => None,
                    };
                }
                _ => {}
            }
            self.module_auto_rx = None;
        }
        if self
            .module_auto_checked
            .as_ref()
            .is_none_or(|(_, at)| at.elapsed().as_secs() >= 3600)
        {
            self.module_auto_checked = Some((version, std::time::Instant::now()));
            self.start_module_update_check(ctx, MODULE_ID_MIRROR, true);
        }
    }

    fn start_module_update_check(
        &mut self,
        ctx: &egui::Context,
        id: &'static str,
        automatic: bool,
    ) {
        if self.module_update_checking || self.module_op_id.is_some() {
            return;
        }
        let source = self.config.update_source;
        let (tx, rx) = std::sync::mpsc::channel();
        if automatic {
            self.module_auto_rx = Some(rx);
        } else {
            self.module_auto_rx = None;
            self.module_update_checking = true;
            self.module_op_rx = Some(rx);
            self.module_status_banner = None;
        }
        let ctx_wake = ctx.clone();
        if std::thread::Builder::new()
            .name(format!("mi-mod-chk-{id}"))
            .spawn(move || {
                let res = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt
                        .block_on(mi_core::modules::check_module_update(id, source))
                        .map_err(|e| format!("{e:#}")),
                    Err(e) => Err(format!("创建异步运行时失败：{e}")),
                };
                let _ = tx.send(ModuleOpEvent::UpdateChecked { id, result: res });
                ctx_wake.request_repaint();
            })
            .is_err()
        {
            if automatic {
                self.module_auto_rx = None;
                return;
            }
            self.module_update_checking = false;
            self.module_op_rx = None;
            self.module_status_banner = Some((false, "启动更新检查线程失败".into()));
        }
    }

    fn complete_mirror_setup(&mut self, ctx: &egui::Context) {
        use mi_core::modules::{MODULE_ID_MIRROR, ModuleStatus};
        match self.cached_module_state(MODULE_ID_MIRROR) {
            ModuleStatus::NeedsOfficialDeps {
                extractor_path: Some(ext),
                manifest_path,
                runtime_dir,
                ..
            }
            | ModuleStatus::Ready {
                extractor_path: Some(ext),
                manifest_path,
                runtime_dir,
                ..
            } => {
                self.start_official_extract(ctx, ext, manifest_path, runtime_dir, None, false);
            }
            _ => self.module_status_banner = Some((false, "提取器缺失，请重新安装妙享模块".into())),
        }
    }

    fn start_official_extract(
        &mut self,
        ctx: &egui::Context,
        extractor_path: PathBuf,
        manifest_path: PathBuf,
        runtime_dir: PathBuf,
        source_path: Option<PathBuf>,
        verify_only: bool,
    ) {
        if self.module_extract_busy || self.module_op_id.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.module_extract_busy = true;
        self.module_extract_status = Some(if verify_only {
            "正在校验官方依赖签名与完整性…".into()
        } else {
            "正在从本机官方安装包提取并校验依赖（不会运行安装包）…".into()
        });
        self.module_op_rx = Some(rx);
        self.module_status_banner = None;
        let ctx_wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("mi-mirror-extract".into())
            .spawn(move || {
                use std::io::{BufRead, BufReader};
                if !verify_only && source_path.is_none() {
                    let res = mi_core::modules::mirror_setup::prepare(
                        &extractor_path,
                        &manifest_path,
                        &runtime_dir,
                        |msg| {
                            let _ = tx.send(ModuleOpEvent::ExtractProgress(msg));
                            ctx_wake.request_repaint();
                        },
                    )
                    .and_then(|_| mi_core::modules::verify_ready_mirror_module())
                    .map(|_| "妙享桌面已启用，可在首页选择设备".to_string())
                    .map_err(|e| format!("{e:#}"));
                    let _ = tx.send(ModuleOpEvent::ExtractDone(res));
                    ctx_wake.request_repaint();
                    return;
                }
                let mut cmd = std::process::Command::new(&extractor_path);
                cmd.arg("--manifest")
                    .arg(&manifest_path)
                    .arg("--out")
                    .arg(&runtime_dir)
                    .arg("--json")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                if verify_only {
                    cmd.arg("--verify-only");
                } else if let Some(src) = source_path {
                    cmd.arg("--source").arg(src);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                let res = match cmd.spawn() {
                    Ok(mut child) => {
                        let mut last_err = String::new();
                        let mut done_ok = false;
                        let mut done_msg = String::new();
                        if let Some(stdout) = child.stdout.take() {
                            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                                    let ev = v.get("event").and_then(|s| s.as_str()).unwrap_or("");
                                    match ev {
                                        "progress" => {
                                            if let Some(msg) =
                                                v.get("message").and_then(|s| s.as_str())
                                            {
                                                let _ = tx.send(ModuleOpEvent::ExtractProgress(
                                                    msg.to_owned(),
                                                ));
                                                ctx_wake.request_repaint();
                                            }
                                        }
                                        "file" => {
                                            let stage = v
                                                .get("stage")
                                                .and_then(|s| s.as_str())
                                                .unwrap_or("");
                                            let file = v
                                                .get("file")
                                                .and_then(|s| s.as_str())
                                                .unwrap_or("");
                                            let cur = v
                                                .get("current")
                                                .and_then(|n| n.as_u64())
                                                .unwrap_or(0);
                                            let total = v
                                                .get("total")
                                                .and_then(|n| n.as_u64())
                                                .unwrap_or(0);
                                            let label = if stage == "verify" {
                                                "校验"
                                            } else {
                                                "提取"
                                            };
                                            let _ = tx.send(ModuleOpEvent::ExtractProgress(
                                                format!("{label} ({cur}/{total}): {file}"),
                                            ));
                                            ctx_wake.request_repaint();
                                        }
                                        "done" => {
                                            done_ok = v
                                                .get("ok")
                                                .and_then(|b| b.as_bool())
                                                .unwrap_or(false);
                                            done_msg = v
                                                .get("message")
                                                .and_then(|s| s.as_str())
                                                .unwrap_or("")
                                                .to_owned();
                                            if !done_ok {
                                                last_err = done_msg.clone();
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        let status = child.wait();
                        if done_ok && matches!(status, Ok(st) if st.success()) {
                            Ok(if done_msg.is_empty() {
                                "官方依赖已提取并校验完成".into()
                            } else {
                                done_msg
                            })
                        } else if !last_err.is_empty() {
                            Err(last_err)
                        } else {
                            Err(format!("提取工具退出异常: {status:?}"))
                        }
                    }
                    Err(e) => Err(format!("启动提取工具失败：{e}")),
                };
                let _ = tx.send(ModuleOpEvent::ExtractDone(res));
                ctx_wake.request_repaint();
            });
        if spawned.is_err() {
            self.module_extract_busy = false;
            self.module_extract_status = None;
            self.module_op_rx = None;
            self.module_status_banner = Some((false, "启动依赖提取线程失败".into()));
        }
    }

    fn render_mirror_subpage(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        if paint_subpage_header(ui, width, "妙享桌面", "sub_back_mirror") {
            self.settings_sub_page = SettingsSubPage::Main;
            return;
        }
        self.refresh_module_states(false);
        let status = self.cached_module_state(mi_core::modules::MODULE_ID_MIRROR);
        ui.add_space(8.0);

        match status {
            mi_core::modules::ModuleStatus::NeedsOfficialDeps {
                extractor_path,
                manifest_path,
                runtime_dir,
                missing_count,
                total_count,
                ..
            } => {
                let frame = egui::Frame::NONE
                    .fill(CARD_BG)
                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                    .corner_radius(CornerRadius::same(16))
                    .inner_margin(egui::Margin::symmetric(16, 14));
                frame.show(ui, |ui| {
                    ui.set_width((width - 32.0).max(200.0));
                    ui.label(
                        RichText::new("自动配置妙享桌面")
                            .size(14.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "当前缺少 {missing_count}/{total_count} 个小米官方组件。优先复用已有组件或本机安装包，缺失时自动从小米官网下载约 408 MB。"
                        ))
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                    );
                    if let Some(msg) = &self.module_extract_status {
                        ui.add_space(6.0);
                        ui.label(RichText::new(msg).size(11.2).color(BLUE_LINK));
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let pick_btn = egui::Button::new(
                            RichText::new("一键启用")
                                .size(11.8)
                                .color(Color32::WHITE),
                        )
                        .fill(if self.module_extract_busy {
                            Color32::from_rgb(180, 198, 224)
                        } else {
                            BLUE_LINK
                        })
                        .corner_radius(CornerRadius::same(8));
                        if ui
                            .add_enabled(!self.module_extract_busy, pick_btn)
                            .clicked()
                            && let Some(ext) = extractor_path.clone()
                            {
self.start_official_extract(
                                ctx,
                                ext,
                                manifest_path.clone(),
                                runtime_dir.clone(),
                                None,
                                false,
                            );
                        }
                        if soft_button(ui, "模块管理", Vec2::new(78.0, 28.0)).clicked() {
                            self.settings_sub_page = SettingsSubPage::Modules;
                        }
                    });
                });
                return;
            }
            mi_core::modules::ModuleStatus::Ready { .. } => {}
            _ => {
                self.settings_sub_page = SettingsSubPage::Main;
                return;
            }
        }

        let mut devices: Vec<_> = self
            .devices
            .iter()
            .filter(|ep| !mi_core::config::is_pc_device_type(ep.device_type))
            .cloned()
            .collect();
        devices.sort_by_key(|ep| !self.connected_peers.contains(&(ep.ip, ep.port)));

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("选择投屏设备")
                    .strong()
                    .size(13.5)
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if soft_button(ui, "刷新扫描", Vec2::new(78.0, 28.0)).clicked()
                    && let Some(d) = &self.daemon
                {
                    let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                }
            });
        });
        ui.add_space(6.0);

        if self.mirror_active {
            let name = self.mirror_device_name.as_deref().unwrap_or("已连接设备");
            let frame = egui::Frame::NONE
                .fill(GREEN_BG)
                .stroke(Stroke::new(1.0_f32, GREEN_BORDER))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(egui::Margin::symmetric(12, 8));
            frame.show(ui, |ui| {
                ui.set_width((width - 26.0).max(180.0));
                if mirror_status_row(ui, name).clicked()
                    && let Some(d) = &self.daemon
                {
                    let _ = d.tx.try_send(DaemonCommand::StopMirror);
                }
            });
        } else if let Some(msg) = &self.mirror_problem {
            ui.label(RichText::new(msg).size(12.0).color(AMBER));
        } else {
            ui.label(
                RichText::new("未连接设备请先点「连接」，连接后点击「开始投屏」。")
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
        }
        ui.add_space(8.0);

        if devices.is_empty() {
            ui.label(
                RichText::new("未发现手机或平板，请确认设备在同一局域网。")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );
        }

        egui::ScrollArea::vertical()
            .id_salt("mirror_devices_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for ep in devices {
                    let connected = self.connected_peers.contains(&(ep.ip, ep.port));
                    let (row, _) = ui.allocate_exact_size(
                        Vec2::new(ui.available_width().min(width), 58.0),
                        Sense::hover(),
                    );
                    ui.painter()
                        .rect_filled(row, CornerRadius::same(12), CARD_BG);
                    ui.painter().rect_stroke(
                        row,
                        CornerRadius::same(12),
                        Stroke::new(1.0_f32, CARD_BORDER),
                        StrokeKind::Inside,
                    );
                    let name_area =
                        Rect::from_min_max(row.min, Pos2::new(row.right() - 106.0, row.bottom()));
                    let painter = ui
                        .painter()
                        .with_clip_rect(name_area.intersect(ui.clip_rect()));
                    painter.text(
                        row.left_top() + Vec2::new(14.0, 20.0),
                        Align2::LEFT_CENTER,
                        &ep.name,
                        FontId::proportional(13.0),
                        TEXT_PRIMARY,
                    );
                    painter.text(
                        row.left_top() + Vec2::new(14.0, 40.0),
                        Align2::LEFT_CENTER,
                        if connected { "已连接" } else { "已发现" },
                        FontId::proportional(11.2),
                        if connected { GREEN_TEXT } else { TEXT_MUTED },
                    );
                    if !self.mirror_active {
                        let btn_rect = Rect::from_center_size(
                            Pos2::new(row.right() - 54.0, row.center().y),
                            Vec2::new(86.0, 30.0),
                        );
                        ui.push_id((ep.ip, ep.port), |ui| {
                            let label = if connected { "开始投屏" } else { "连接" };
                            if paint_soft_button(ui, btn_rect, label, "do_mirror_dev").clicked()
                                && let Some(d) = &self.daemon
                            {
                                let cmd = if connected {
                                    DaemonCommand::StartMirror(ep.clone())
                                } else {
                                    DaemonCommand::ConnectDevice(ep.clone())
                                };
                                let _ = d.tx.try_send(cmd);
                            }
                        });
                    }
                    ui.add_space(6.0);
                }
                ui.add_space(6.0);
                egui::Frame::NONE
                    .fill(CARD_BG)
                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(egui::Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width((ui.available_width().min(width - 30.0)).max(160.0));
                        ui.label(
                            RichText::new("鼠标快捷操作")
                                .strong()
                                .size(13.0)
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("先激活投屏窗口，再将鼠标移到手机画面内。")
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(8.0);
                        let old = self.config.mirror_mouse;
                        let actions = ["回到主屏幕", "返回上一级", "最近任务", "不映射"];
                        egui::Grid::new("mirror_mouse_help")
                            .num_columns(2)
                            .spacing([18.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("左键");
                                ui.label("点击、长按或拖动");
                                ui.end_row();
                                for (idx, key) in ["右键", "中键（按下滚轮）", "侧键 1", "侧键 2"]
                                    .iter()
                                    .enumerate()
                                {
                                    ui.label(*key);
                                    let code = &mut self.config.mirror_mouse[idx];
                                    egui::ComboBox::from_id_salt(("mouse_map", idx))
                                        .selected_text(
                                            actions.get(*code as usize).copied().unwrap_or("默认"),
                                        )
                                        .show_ui(ui, |ui| {
                                            for (n, label) in actions.iter().enumerate() {
                                                ui.selectable_value(code, n as u8, *label);
                                            }
                                        });
                                    ui.end_row();
                                }
                            });
                        ui.horizontal_wrapped(|ui| {
                            if ui.small_button("恢复默认").clicked() {
                                self.config.mirror_mouse = [1, 0, 2, 2];
                            }
                            ui.label(
                                RichText::new("需模块 v1.0.1 或更高版本，下次投屏生效。")
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                        });
                        if old != self.config.mirror_mouse {
                            self.save_config(ctx);
                        }
                    });
            });
    }

    fn render_modules_subpage(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        if paint_subpage_header(ui, width, "扩展中心", "sub_back_modules") {
            self.settings_sub_page = SettingsSubPage::Main;
            return;
        }
        self.refresh_module_states(false);
        self.check_installed_mirror(ctx);
        ui.add_space(8.0);
        let mut dirty = false;
        let mut need_refresh_mods = false;
        let mut need_reload_daemon = false;
        let mut setup_mirror = false;

        egui::ScrollArea::vertical()
            .id_salt("modules_sub_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Card 1: Download source switcher + module list
                let frame = egui::Frame::NONE
                    .fill(CARD_BG)
                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                    .corner_radius(CornerRadius::same(16))
                    .inner_margin(egui::Margin::symmetric(14, 12));
                frame.show(ui, |ui| {
                    ui.set_width((width - 28.0).max(200.0));
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("可选扩展")
                                .size(13.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let is_mirror =
                                self.config.update_source == mi_core::UpdateSource::Mirror;
                            let src_label = if is_mirror {
                                "首选国内镜像 ⇄"
                            } else {
                                "首选 GitHub ⇄"
                            };
                            let btn = egui::Button::new(
                                RichText::new(src_label).size(10.8).color(BLUE_LINK),
                            )
                            .fill(Color32::from_rgb(239, 245, 255))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(209, 226, 255)))
                            .corner_radius(CornerRadius::same(8));
                            if ui.add(btn).clicked() {
                                self.config.update_source = if is_mirror {
                                    mi_core::UpdateSource::GitHub
                                } else {
                                    mi_core::UpdateSource::Mirror
                                };
                                dirty = true;
                            }
                        });
                    });
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(
                            "优先使用内置包及本机组件，缺失时自动下载。妙享首次安装可能需从小米官网下载约 408 MB。",
                        )
                        .size(10.8)
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(8.0);



                    for spec in mi_core::modules::BUILTIN_MODULES {
                        let state = self.cached_module_state(spec.id);
                        let is_busy_this = self.module_op_id == Some(spec.id);
                        let any_busy = self.module_op_id.is_some()
                            || self.module_extract_busy
                            || self.module_update_checking;
                        let unsupported_os = spec.windows_only && !cfg!(target_os = "windows");

                        let mod_frame = egui::Frame::NONE
                            .fill(Color32::from_rgb(248, 250, 253))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(228, 234, 242)))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(egui::Margin::symmetric(10, 8));
                        mod_frame.show(ui, |ui| {
                            ui.set_width((width - 50.0).max(180.0));
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(spec.name)
                                        .size(12.3)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let (badge_text, badge_color) = if is_busy_this {
                                        let pct = self
                                            .module_op_progress
                                            .filter(|p| p.total > 0)
                                            .map(|p| ((p.downloaded * 100) / p.total).min(100))
                                            .unwrap_or(0);
                                        (format!("下载中 {pct}%"), BLUE_LINK)
                                    } else {
                                        match &state {
                                            mi_core::modules::ModuleStatus::Ready {
                                                version,
                                                ..
                                            } => (format!("已就绪 v{version}"), GREEN_TEXT),
                                            mi_core::modules::ModuleStatus::NeedsOfficialDeps {
                                                version,
                                                ..
                                            } => (format!("v{version} · 待启用"), AMBER),
                                            mi_core::modules::ModuleStatus::Incompatible {
                                                version,
                                                ..
                                            } => (format!("v{version} · 不兼容"), RED),
                                            mi_core::modules::ModuleStatus::NotInstalled => {
                                                let kb = spec.install_size() as f64 / 1024.0;
                                                let size_str = if kb >= 1024.0 {
                                                    format!("{:.2} MB", kb / 1024.0)
                                                } else {
                                                    format!("{kb:.0} KB")
                                                };
                                                (format!("未安装 · {size_str}"), TEXT_MUTED)
                                            }
                                        }
                                    };
                                    ui.label(
                                        RichText::new(badge_text).size(10.8).color(badge_color),
                                    );
                                });
                            });

                            ui.add_space(2.0);
                            ui.label(RichText::new(spec.summary).size(10.8).color(TEXT_SECONDARY));
                            if matches!(state, mi_core::modules::ModuleStatus::NotInstalled) {
                                let size=spec.install_size() as f64/1024.0;
                                let route=if mi_core::modules::bundled_archive(spec).is_some(){"已内置模块包"}else{"需联网下载或导入 ZIP"};
                                ui.label(RichText::new(format!("v{}  ·  {size:.0} KiB  ·  {route}",spec.version)).size(11.0).color(BLUE_LINK));
                            }
                            ui.label(
                                RichText::new(format!(
                                    "{}  ·  需主程序 v{} 起",
                                    spec.api_version, spec.min_host_version
                                ))
                                .size(10.3)
                                .color(TEXT_MUTED),
                            );

                            if is_busy_this && let Some(prog) = self.module_op_progress {
                                ui.add_space(5.0);
                                let frac = if prog.total > 0 {
                                    (prog.downloaded as f32 / prog.total as f32).clamp(0.0, 1.0)
                                } else {
                                    0.0
                                };
                                ui.add(
                                    egui::ProgressBar::new(frac)
                                        .desired_height(6.0)
                                        .fill(BLUE_LINK),
                                );
                            }

                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if is_busy_this {
                                    if soft_button(ui, "取消下载", Vec2::new(78.0, 26.0)).clicked()
                                        && let Some(flag) = &self.module_op_cancel
                                    {
                                        flag.store(true, std::sync::atomic::Ordering::Relaxed);
                                    }
                                } else {
                                    match &state {
                                        mi_core::modules::ModuleStatus::NotInstalled => {
                                            let btn_text = if unsupported_os {
                                                "仅支持 Windows x64"
                                             } else { "一键安装" };
                                            let dl_btn = egui::Button::new(
                                                RichText::new(btn_text)
                                                    .size(11.2)
                                                    .color(Color32::WHITE),
                                            )
                                            .fill(if any_busy || unsupported_os {
                                                Color32::from_rgb(180, 198, 224)
                                            } else {
                                                BLUE_LINK
                                            })
                                            .corner_radius(CornerRadius::same(8));
                                            if ui
                                                .add_enabled(!any_busy && !unsupported_os, dl_btn)
                                                .clicked()
                                            {
                                                self.start_module_install(ctx, spec.id, None);
                                            }
                                        }
                                        mi_core::modules::ModuleStatus::Ready {
                                            managed,
                                            can_rollback,
                                            ..
                                        }
                                        | mi_core::modules::ModuleStatus::NeedsOfficialDeps {
                                            managed,
                                            can_rollback,
                                            ..
                                        }
                                        | mi_core::modules::ModuleStatus::Incompatible {
                                            managed,
                                            can_rollback,
                                            ..
                                        } => {
                                            if let Some(upd) = self
                                                .module_update_available
                                                .clone()
                                                .filter(|u| u.module_id == spec.id)
                                            {
                                                let upd_btn = egui::Button::new(
                                                    RichText::new(format!("更新至 v{}", upd.version))
                                                        .size(11.2)
                                                        .color(Color32::WHITE),
                                                )
                                                .fill(BLUE_LINK)
                                                .corner_radius(CornerRadius::same(8));
                                                if ui.add_enabled(!any_busy, upd_btn).clicked() {
                                                    self.module_update_available = None;
                                                    self.start_module_install(
                                                        ctx,
                                                        spec.id,
                                                        Some(upd),
                                                    );
                                                }
                                            } else {
                                                let chk_label = if self.module_update_checking {
                                                    "检查中…"
                                                } else {
                                                    "检查更新"
                                                };
                                                if ui
                                                    .add_enabled(
                                                        !any_busy,
                                                        egui::Button::new(
                                                            RichText::new(chk_label)
                                                                .size(11.0)
                                                                .color(BLUE_LINK),
                                                        )
                                                        .fill(Color32::from_rgb(239, 245, 255))
                                                        .stroke(Stroke::new(
                                                            1.0_f32,
                                                            Color32::from_rgb(209, 226, 255),
                                                        ))
                                                        .corner_radius(CornerRadius::same(8)),
                                                    )
                                                    .clicked()
                                                {
                                                    self.start_module_update_check(ctx, spec.id, false);
                                                }
                                            }

                                            if *can_rollback
                                                && ui
                                                    .add_enabled(
                                                        !any_busy,
                                                        egui::Button::new(
                                                            RichText::new("回退版本")
                                                                .size(11.0)
                                                                .color(TEXT_SECONDARY),
                                                        )
                                                        .fill(CARD_BG)
                                                        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                                                        .corner_radius(CornerRadius::same(8)),
                                                    )
                                                    .clicked()
                                            {
                                                if let Some(d) = &self.daemon {
                                                    let _ = d.tx.try_send(DaemonCommand::StopMirror);
                                                }
                                                match mi_core::modules::rollback_module(spec.id) {
                                                    Ok(v) => {
                                                        self.module_status_banner = Some((
                                                            true,
                                                            format!("已回退至 v{v}"),
                                                        ));
                                                        need_refresh_mods = true;
                                                        need_reload_daemon = true;
                                                    }
                                                    Err(e) => {
                                                        self.module_status_banner = Some((
                                                            false,
                                                            format!("回退失败：{e:#}"),
                                                        ));
                                                    }
                                                }
                                            }

                                            if *managed
                                                && ui
                                                    .add_enabled(
                                                        !any_busy,
                                                        egui::Button::new(
                                                            RichText::new("卸载")
                                                                .size(11.0)
                                                                .color(Color32::from_rgb(196, 56, 56)),
                                                        )
                                                        .fill(Color32::from_rgb(255, 245, 245))
                                                        .stroke(Stroke::new(
                                                            1.0_f32,
                                                            Color32::from_rgb(245, 212, 212),
                                                        ))
                                                        .corner_radius(CornerRadius::same(8)),
                                                    )
                                                    .clicked()
                                            {
                                                if let Some(d) = &self.daemon {
                                                    let _ =
                                                        d.tx.try_send(DaemonCommand::StopMirror);
                                                }
                                                match mi_core::modules::uninstall_module(
                                                    spec.id,
                                                    self.module_remove_runtime_on_uninstall,
                                                ) {
                                                    Ok(()) => {
                                                        self.module_status_banner = Some((
                                                            true,
                                                            format!("已卸载「{}」", spec.name),
                                                        ));
                                                        need_refresh_mods = true;
                                                        need_reload_daemon = true;
                                                    }
                                                    Err(e) => {
                                                        self.module_status_banner = Some((
                                                            false,
                                                            format!("卸载失败：{e:#}"),
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    // Always offer offline local ZIP installation for Windows users
                                    if !unsupported_os
                                        && ui
                                            .add_enabled(
                                                !any_busy,
                                                egui::Button::new(
                                                    RichText::new("本地包安装…")
                                                        .size(11.0)
                                                        .color(TEXT_SECONDARY),
                                                )
                                                .fill(CARD_BG)
                                                .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                                                .corner_radius(CornerRadius::same(8)),
                                            )
                                            .clicked()
                                        && let Some(zip) = rfd::FileDialog::new()
                                            .add_filter("模块压缩包", &["zip"])
                                            .pick_file()
                                    {
                                        if let Some(d) = &self.daemon {
                                            let _ = d.tx.try_send(DaemonCommand::StopMirror);
                                        }
                                        match mi_core::modules::install_module_from_local_zip(
                                            spec.id, &zip,
                                        ) {
                                            Ok(_) => {
                                                self.module_status_banner = Some((
                                                    true,
                                                    format!("已从本地包安装「{}」", spec.name),
                                                ));
                                                need_refresh_mods = true;
                                                setup_mirror =
                                                    spec.id == mi_core::modules::MODULE_ID_MIRROR;
                                                need_reload_daemon = !setup_mirror;
                                            }
                                            Err(e) => {
                                                self.module_status_banner = Some((
                                                    false,
                                                    format!("本地包安装失败：{e:#}"),
                                                ));
                                            }
                                        }
                                    }
                                }
                            });

                            if matches!(
                                state,
                                mi_core::modules::ModuleStatus::Ready { managed: true, .. }
                                    | mi_core::modules::ModuleStatus::NeedsOfficialDeps {
                                        managed: true,
                                        ..
                                    }
                            ) {
                                ui.add_space(4.0);
                                ui.checkbox(
                                    &mut self.module_remove_runtime_on_uninstall,
                                    RichText::new("卸载时一并清理已提取的官方运行依赖")
                                        .size(10.5)
                                        .color(TEXT_MUTED),
                                );
                            }

                            if let mi_core::modules::ModuleStatus::Incompatible { reason, .. } =
                                &state
                            {
                                ui.add_space(3.0);
                                ui.label(RichText::new(reason).size(10.8).color(RED));
                            }
                        });
                    }

                    if let Some((ok, msg)) = &self.module_status_banner {
                        ui.add_space(6.0);
                        ui.label(RichText::new(msg).size(11.0).color(if *ok {
                            GREEN_TEXT
                        } else {
                            AMBER
                        }));
                    }
                });

                // Card 2: Local official dependency extraction & verification (only when mi-mirror installed)
                let mirror_state = self.cached_module_state(mi_core::modules::MODULE_ID_MIRROR);
                if let mi_core::modules::ModuleStatus::NeedsOfficialDeps {
                    extractor_path,
                    manifest_path,
                    runtime_dir,
                    ..
                }
                | mi_core::modules::ModuleStatus::Ready {
                    extractor_path,
                    manifest_path,
                    runtime_dir,
                    ..
                } = &mirror_state
                {
                    let (summary_text, summary_color) = match &mirror_state {
                        mi_core::modules::ModuleStatus::Ready { official_note, .. } => {
                            (format!("● {official_note}"), GREEN_TEXT)
                        }
                        mi_core::modules::ModuleStatus::NeedsOfficialDeps {
                            missing_count,
                            total_count,
                            ..
                        } => (
                            format!(
                                "● 缺少 {missing_count}/{total_count} 项官方运行依赖，可自动补齐"
                            ),
                            AMBER,
                        ),
                        _ => (String::new(), TEXT_MUTED),
                    };

                    ui.add_space(8.0);
                    let dep_frame = egui::Frame::NONE
                        .fill(CARD_BG)
                        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(egui::Margin::symmetric(14, 12));
                    dep_frame.show(ui, |ui| {
                        ui.set_width((width - 28.0).max(200.0));
                        ui.label(
                            RichText::new("妙享桌面运行环境")
                                .size(13.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(3.0);
                        ui.label(RichText::new(summary_text).size(11.0).color(summary_color));
                        ui.label(
                            RichText::new(
                                "优先复用本机文件，缺失时从小米官网下载约 408 MB。仅提取并校验，不运行安装程序。",
                            )
                            .size(10.5)
                            .color(TEXT_MUTED),
                        );
                        if let Some(msg) = &self.module_extract_status {
                            ui.add_space(4.0);
                            ui.label(RichText::new(msg).size(11.0).color(BLUE_LINK));
                        }
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            let can_extract = !self.module_extract_busy
                                && self.module_op_id.is_none()
                                && extractor_path.is_some();
                            if ui
                                .add_enabled(
                                    can_extract,
                                    egui::Button::new(
                                        RichText::new("一键安装并启用")
                                            .size(11.0)
                                            .color(Color32::WHITE),
                                    )
                                    .fill(if can_extract {
                                        BLUE_LINK
                                    } else {
                                        Color32::from_rgb(180, 198, 224)
                                    })
                                    .corner_radius(CornerRadius::same(8)),
                                )
                                .clicked()
                                && let Some(ext) = extractor_path.clone()
                                {
self.start_official_extract(
                                    ctx,
                                    ext,
                                    manifest_path.clone(),
                                    runtime_dir.clone(),
                                    None,
                                    false,
                                );
                            }
                            if ui
                                .add_enabled(
                                    can_extract,
                                    egui::Button::new(
                                        RichText::new("从已有目录导入…")
                                            .size(11.0)
                                            .color(TEXT_PRIMARY),
                                    )
                                    .fill(CARD_BG)
                                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                                    .corner_radius(CornerRadius::same(8)),
                                )
                                .clicked()
                                && let Some(ext) = extractor_path.clone()
                                && let Some(dir) = rfd::FileDialog::new().pick_folder()
                            {
                                self.start_official_extract(
                                    ctx,
                                    ext,
                                    manifest_path.clone(),
                                    runtime_dir.clone(),
                                    Some(dir),
                                    false,
                                );
                            }
                            if ui
                                .add_enabled(
                                    can_extract,
                                    egui::Button::new(
                                        RichText::new("校验完整性")
                                            .size(11.0)
                                            .color(TEXT_SECONDARY),
                                    )
                                    .fill(CARD_BG)
                                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                                    .corner_radius(CornerRadius::same(8)),
                                )
                                .clicked()
                                && let Some(ext) = extractor_path.clone()
                            {
                                self.start_official_extract(
                                    ctx,
                                    ext,
                                    manifest_path.clone(),
                                    runtime_dir.clone(),
                                    None,
                                    true,
                                );
                            }
                            if runtime_dir.exists()
                                && soft_button(ui, "打开目录", Vec2::new(72.0, 26.0)).clicked()
                            {
                                let _ = open::that(runtime_dir);
                            }
                        });
                    });
                }
            });

        if need_refresh_mods {
            self.refresh_module_states(true);
        }
        if setup_mirror {
            self.complete_mirror_setup(ctx);
        } else if need_reload_daemon {
            self.notify_daemon_reload_modules();
        }
        if dirty {
            self.save_config(ctx);
        }
    }

    fn render_lan_pc_subpage(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        if paint_subpage_header(ui, width, "局域网 PC 互传（实验性）", "sub_back_lan_pc")
        {
            self.settings_sub_page = SettingsSubPage::Main;
            return;
        }
        ui.add_space(8.0);
        let pad = 14.0_f32;
        let mut dirty = false;

        // Card 1: Master toggle
        let (c1, _) = ui.allocate_exact_size(Vec2::new(width, 46.0), Sense::hover());
        ui.painter()
            .rect_filled(c1, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c1,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        dirty |= paint_toggle_row(
            ui,
            c1,
            pad,
            "启用局域网 PC 互传",
            "关闭时零端口监听、零 mDNS 广播，对手机互传零影响",
            &mut self.config.lan_pc_transfer_enabled,
            "sub_tg_lan_pc",
        );

        ui.add_space(8.0);

        // Card 2: Live runtime status
        let (c2, _) = ui.allocate_exact_size(Vec2::new(width, 114.0), Sense::hover());
        ui.painter()
            .rect_filled(c2, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c2,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        ui.painter().text(
            Pos2::new(c2.left() + pad, c2.top() + 18.0),
            Align2::LEFT_CENTER,
            "当前运行状态",
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );
        let listen_val = if !self.config.lan_pc_transfer_enabled {
            ("未启用（零监听）".to_owned(), TEXT_MUTED)
        } else if let Some(port) = self.lan_pc_listening_port {
            (format!("● 监听中 · UDP 端口 {port}"), GREEN_TEXT)
        } else if self.account.is_none() {
            ("等待登录小米账号后启动".to_owned(), AMBER)
        } else {
            ("正在启动入站监听…".to_owned(), BLUE_LINK)
        };
        let mdns_val = if self.lan_pc_advertising {
            (
                "● 已广播（关闭或退出自动发 Goodbye）".to_owned(),
                GREEN_TEXT,
            )
        } else {
            ("已暂停".to_owned(), TEXT_MUTED)
        };
        let pc_count = self
            .devices
            .iter()
            .filter(|d| mi_core::config::is_pc_device_type(d.device_type))
            .count();
        let status_rows = [
            ("入站 UDP 监听", listen_val.0, listen_val.1),
            ("mDNS 服务广播", mdns_val.0, mdns_val.1),
            (
                "已发现同账号 PC",
                format!("{pc_count} 台"),
                if pc_count > 0 {
                    GREEN_TEXT
                } else {
                    TEXT_SECONDARY
                },
            ),
        ];
        for (i, (k, v, vc)) in status_rows.into_iter().enumerate() {
            let y = c2.top() + 44.0 + i as f32 * 24.0;
            ui.painter().text(
                Pos2::new(c2.left() + pad, y),
                Align2::LEFT_CENTER,
                k,
                FontId::proportional(11.8),
                TEXT_SECONDARY,
            );
            ui.painter().text(
                Pos2::new(c2.right() - pad, y),
                Align2::RIGHT_CENTER,
                v,
                FontId::proportional(11.8),
                vc,
            );
        }

        ui.add_space(8.0);

        // Card 3: Safety & mechanism notes
        let (c3, _) = ui.allocate_exact_size(Vec2::new(width, 136.0), Sense::hover());
        ui.painter()
            .rect_filled(c3, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c3,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        ui.painter().text(
            Pos2::new(c3.left() + pad, c3.top() + 18.0),
            Align2::LEFT_CENTER,
            "安全边界与使用说明",
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );
        let notes = [
            "1. 两台电脑需登录同一小米账号并处于同一局域网，且均开启此开关。",
            "2. 采用动态 UDP 端口与 Lyra 同账号双向证书认证，拒绝公网来源。",
            "3. 自动按设备 ID 决定连接发起方避免双连冲突，且跳过 Wi-Fi 直连",
            "   切网流程，避免双 Windows 电脑抢连 P2P 导致断网。",
            "4. 关闭开关或退出程序会立即释放端口并发送 RFC 6762 Goodbye。",
        ];
        for (i, line) in notes.into_iter().enumerate() {
            ui.painter().text(
                Pos2::new(c3.left() + pad, c3.top() + 42.0 + i as f32 * 18.0),
                Align2::LEFT_CENTER,
                line,
                FontId::proportional(11.0),
                TEXT_SECONDARY,
            );
        }

        if dirty {
            self.save_config(ctx);
        }
    }

    fn render_launch(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        self.render_step_bar(ui, ctx, width);
        ui.add_space(20.0);

        // Centered green circle checkmark matching step-3-launch.png
        let (cr, _) = ui.allocate_exact_size(Vec2::new(width, 68.0), Sense::hover());
        let center = cr.center();
        ui.painter().circle_filled(center, 31.0, GREEN_BG);
        ui.painter()
            .circle_stroke(center, 31.0, Stroke::new(1.5_f32, GREEN_BORDER));
        let ck_stroke = Stroke::new(3.2_f32, GREEN_TEXT);
        ui.painter().line_segment(
            [
                Pos2::new(center.x - 11.0, center.y + 1.0),
                Pos2::new(center.x - 3.0, center.y + 9.0),
            ],
            ck_stroke,
        );
        ui.painter().line_segment(
            [
                Pos2::new(center.x - 3.0, center.y + 9.0),
                Pos2::new(center.x + 12.0, center.y - 8.0),
            ],
            ck_stroke,
        );

        ui.add_space(10.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 46.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("准备就绪，启动轻量服务")
                        .size(19.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("启动后关闭本窗口并静默驻留后台（实测约 ~22 MB）")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            },
        );

        ui.add_space(14.0);

        // Summary card: 4 fixed rows with clipped/elided values (ZERO overlap!)
        let row_h = 37.0_f32;
        let (card, _) = ui.allocate_exact_size(Vec2::new(width, row_h * 4.0 + 4.0), Sense::hover());
        ui.painter()
            .rect_filled(card, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            card,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        let pad = 16.0_f32;
        let acc_label = self
            .account
            .as_ref()
            .map(|a| a.display_name())
            .unwrap_or_else(|| "未登录".into());
        let dir_label = ellipsize_path(&self.config.receive_dir.display().to_string(), 30);
        let tray_label = format!(
            "{} · {}",
            if self.config.auto_start {
                "自启开启"
            } else {
                "自启关闭"
            },
            if self.config.show_tray_icon {
                "托盘显示"
            } else {
                "托盘隐藏"
            }
        );
        let engine_label = if self.devices.is_empty() {
            "纯 Rust 就绪 · 等待设备发现".to_string()
        } else {
            format!("纯 Rust 就绪 · 在线 {} 台设备", self.devices.len())
        };
        let rows = [
            ("登录账号", acc_label, TEXT_PRIMARY),
            ("接收目录", dir_label, TEXT_PRIMARY),
            ("启动与托盘", tray_label, TEXT_PRIMARY),
            ("独立引擎", engine_label, GREEN_TEXT),
        ];
        for (i, (k, v, vc)) in rows.into_iter().enumerate() {
            let y = card.top() + 2.0 + i as f32 * row_h;
            let r = Rect::from_min_size(Pos2::new(card.left(), y), Vec2::new(width, row_h));
            if i > 0 {
                ui.painter().line_segment(
                    [
                        Pos2::new(r.left() + pad, r.top()),
                        Pos2::new(r.right() - pad, r.top()),
                    ],
                    Stroke::new(1.0_f32, DIVIDER),
                );
            }
            ui.painter().text(
                Pos2::new(r.left() + pad, r.center().y),
                Align2::LEFT_CENTER,
                k,
                FontId::proportional(12.5),
                TEXT_MUTED,
            );
            ui.painter().text(
                Pos2::new(r.right() - pad, r.center().y),
                Align2::RIGHT_CENTER,
                v,
                FontId::proportional(12.5),
                vc,
            );
        }

        ui.add_space(16.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 20.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new("● 零原厂依赖 · 跨设备剪贴板同步将一并启动")
                        .size(12.0)
                        .color(GREEN_TEXT),
                );
            },
        );

        ui.add_space(14.0);
        if primary_button(ui, "启动服务并关闭窗口", width, 46.0).clicked() {
            self.config.setup_completed = true;
            self.save_config(ctx);
            if let Some(d) = &self.daemon
                && !d.send_reliable(
                    DaemonCommand::StartService,
                    std::time::Duration::from_millis(250),
                )
            {
                self.logs
                    .push_back("启动服务指令未能入队（IPC 通道繁忙或已断开），请重试。".into());
            }
            self.feature_hub_mode = true;
            self.screen = Screen::Settings;
            self.close_or_hide(ctx);
        }

        ui.add_space(12.0);
        if let Some(0) = centered_link_bar(ui, width, &["← 返回偏好设置"]) {
            self.navigate(ctx, Screen::Settings, false);
        }
    }

    fn render_send_files(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        // 1. Check 2-second full-window completion overlay (Blue ✓ or Red ✕).
        if let Some((success, detail, expires_at)) = self.send_result_overlay.clone() {
            if std::time::Instant::now() >= expires_at {
                self.send_result_overlay = None;
                self.transfer = None;
                if self.send_mode == SendUiMode::ContextMenu {
                    self.send_mode = SendUiMode::InApp;
                    self.sync_window_height(ctx, self.send_mode.window_height());
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
                let avail_h = (self.last_window_h - 86.0).max(240.0);
                let (box_rect, _) =
                    ui.allocate_exact_size(Vec2::new(width, avail_h), Sense::hover());
                let center = Pos2::new(box_rect.center().x, box_rect.center().y - 22.0);
                let r = 46.0_f32;
                let circle_color = if success { BLUE } else { RED };
                ui.painter().circle_filled(center, r, circle_color);
                let st = Stroke::new(5.5_f32, Color32::WHITE);
                let cap_r = st.width * 0.5;
                if success {
                    // Use round end caps and a circular elbow join so egui's
                    // flat-capped line segments never show a crack at the bend.
                    let p0 = Pos2::new(center.x - 17.5, center.y + 1.5);
                    let p1 = Pos2::new(center.x - 4.5, center.y + 14.5);
                    let p2 = Pos2::new(center.x + 19.5, center.y - 12.5);
                    ui.painter().line_segment([p0, p1], st);
                    ui.painter().line_segment([p1, p2], st);
                    ui.painter().circle_filled(p0, cap_r, Color32::WHITE);
                    ui.painter().circle_filled(p1, cap_r, Color32::WHITE);
                    ui.painter().circle_filled(p2, cap_r, Color32::WHITE);
                } else {
                    let p0 = Pos2::new(center.x - 15.0, center.y - 15.0);
                    let p1 = Pos2::new(center.x + 15.0, center.y + 15.0);
                    let p2 = Pos2::new(center.x + 15.0, center.y - 15.0);
                    let p3 = Pos2::new(center.x - 15.0, center.y + 15.0);
                    ui.painter().line_segment([p0, p1], st);
                    ui.painter().line_segment([p2, p3], st);
                    for p in [p0, p1, p2, p3, center] {
                        ui.painter().circle_filled(p, cap_r, Color32::WHITE);
                    }
                }
                ui.painter().text(
                    Pos2::new(center.x, center.y + r + 24.0),
                    Align2::CENTER_CENTER,
                    if success {
                        "发送成功"
                    } else {
                        "发送失败"
                    },
                    FontId::proportional(19.0),
                    TEXT_PRIMARY,
                );
                let sub = if detail.is_empty() {
                    if success {
                        "文件已发送至对方设备".to_string()
                    } else {
                        "请稍后重试或查看解析日志".to_string()
                    }
                } else {
                    ellipsize_path(&detail, 36)
                };
                ui.painter().text(
                    Pos2::new(center.x, center.y + r + 48.0),
                    Align2::CENTER_CENTER,
                    sub,
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
                return;
            }
        }

        let is_ctx = self.send_mode == SendUiMode::ContextMenu;
        // Accept files/folders dragged directly from Explorer in InApp mode.
        // While a send is awaiting its result the queue is frozen for local
        // edits (drag-drop / add / clear / remove); the hint text below and
        // the button hover texts tell the user to wait (FIX_PLAN 2.2).
        if !is_ctx && !self.send_awaiting_result {
            let dropped: Vec<PathBuf> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .filter_map(|f| f.path.clone())
                    .collect()
            });
            for p in dropped {
                if !self.send_queue.contains(&p) {
                    self.send_queue.push(p);
                }
            }
        }
        let hovering_drop =
            !is_ctx && !self.send_awaiting_result && ctx.input(|i| !i.raw.hovered_files.is_empty());

        let pad = 14.0_f32;
        let inner_w = width - pad * 2.0;

        // Card 1: compact file-name card (ContextMenu) OR full add/drag queue (InApp)
        if is_ctx {
            let extra_h = if self.send_queue.len() <= MAX_SEND_ITEMS_INLINE {
                0.0
            } else {
                26.0
            };
            if self.send_result_overlay.is_none() {
                let target_h = WIN_H_SEND_CONTEXT + extra_h;
                if self
                    .transfer
                    .as_ref()
                    .is_some_and(|t| !t.done && t.direction.starts_with("发送"))
                {
                    self.sync_window_height(ctx, target_h + 30.0);
                } else {
                    self.sync_window_height(ctx, target_h);
                }
            }
            let card1_h = 62.0 + extra_h;
            let (c1, _) = ui.allocate_exact_size(Vec2::new(width, card1_h), Sense::hover());
            ui.painter()
                .rect_filled(c1, CornerRadius::same(14), CARD_BG);
            ui.painter().rect_stroke(
                c1,
                CornerRadius::same(14),
                Stroke::new(1.0_f32, CARD_BORDER),
                StrokeKind::Inside,
            );
            let total_bytes: u64 = self
                .send_queue
                .iter()
                .filter_map(|p| {
                    std::fs::metadata(p)
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| m.len())
                })
                .sum();
            let header = if self.send_queue.len() <= 1 {
                "当前文件".to_string()
            } else {
                format!(
                    "当前所选（{} 项 · {}）",
                    self.send_queue.len(),
                    crate::daemon::format_bytes(total_bytes)
                )
            };
            ui.painter().text(
                Pos2::new(c1.left() + pad, c1.top() + 18.0),
                Align2::LEFT_CENTER,
                header,
                FontId::proportional(11.5),
                TEXT_MUTED,
            );
            let body_y = c1.top() + 31.0;
            let body_h = card1_h - 38.0;
            let body_rect = Rect::from_min_size(
                Pos2::new(c1.left() + pad, body_y),
                Vec2::new(inner_w, body_h),
            );
            if self.send_queue.len() <= 1 {
                let (name, meta) = self
                    .send_queue
                    .first()
                    .map(|p| {
                        let n = p
                            .file_name()
                            .map(|x| x.to_string_lossy().into_owned())
                            .unwrap_or_else(|| p.display().to_string());
                        let m = match std::fs::metadata(p) {
                            Ok(md) if md.is_dir() => "文件夹".to_string(),
                            Ok(md) => crate::daemon::format_bytes(md.len()),
                            Err(_) => String::new(),
                        };
                        (n, m)
                    })
                    .unwrap_or_else(|| ("未选择文件".into(), String::new()));
                ui.painter().text(
                    Pos2::new(body_rect.left(), body_rect.center().y),
                    Align2::LEFT_CENTER,
                    ellipsize_path(&name, 30),
                    FontId::proportional(13.5),
                    TEXT_PRIMARY,
                );
                if !meta.is_empty() {
                    ui.painter().text(
                        Pos2::new(body_rect.right(), body_rect.center().y),
                        Align2::RIGHT_CENTER,
                        meta,
                        FontId::proportional(11.5),
                        TEXT_MUTED,
                    );
                }
            } else {
                let mut list_ui = ui.new_child(egui::UiBuilder::new().max_rect(body_rect));
                egui::ScrollArea::vertical()
                    .id_salt("ctx_send_scroll")
                    .max_height(body_h)
                    .show(&mut list_ui, |ui| {
                        for path in &self.send_queue {
                            let name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.display().to_string());
                            let meta = match std::fs::metadata(path) {
                                Ok(md) if md.is_dir() => "文件夹".to_string(),
                                Ok(md) => crate::daemon::format_bytes(md.len()),
                                Err(_) => String::new(),
                            };
                            let (rr, _) = ui.allocate_exact_size(
                                Vec2::new(inner_w - 6.0, 21.0),
                                Sense::hover(),
                            );
                            ui.painter().text(
                                Pos2::new(rr.left(), rr.center().y),
                                Align2::LEFT_CENTER,
                                ellipsize_path(&name, 30),
                                FontId::proportional(12.5),
                                TEXT_PRIMARY,
                            );
                            if !meta.is_empty() {
                                ui.painter().text(
                                    Pos2::new(rr.right(), rr.center().y),
                                    Align2::RIGHT_CENTER,
                                    meta,
                                    FontId::proportional(11.0),
                                    TEXT_MUTED,
                                );
                            }
                        }
                    });
            }
        } else {
            let card1_h = 154.0_f32;
            let (c1, _) = ui.allocate_exact_size(Vec2::new(width, card1_h), Sense::hover());
            ui.painter().rect_filled(
                c1,
                CornerRadius::same(16),
                if hovering_drop {
                    Color32::from_rgb(239, 246, 255)
                } else {
                    CARD_BG
                },
            );
            ui.painter().rect_stroke(
                c1,
                CornerRadius::same(16),
                Stroke::new(
                    if hovering_drop { 1.6_f32 } else { 1.0_f32 },
                    if hovering_drop { BLUE } else { CARD_BORDER },
                ),
                StrokeKind::Inside,
            );

            let total_bytes: u64 = self
                .send_queue
                .iter()
                .filter_map(|p| {
                    std::fs::metadata(p)
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| m.len())
                })
                .sum();
            let queue_title = if self.send_queue.is_empty() {
                "待发送文件".to_string()
            } else if total_bytes > 0 {
                format!(
                    "待发送文件（{} 项 · {}）",
                    self.send_queue.len(),
                    crate::daemon::format_bytes(total_bytes)
                )
            } else {
                format!("待发送文件（{} 项）", self.send_queue.len())
            };
            ui.painter().text(
                Pos2::new(c1.left() + pad, c1.top() + 20.0),
                Align2::LEFT_CENTER,
                queue_title,
                FontId::proportional(13.0),
                TEXT_PRIMARY,
            );

            let clear_rect = Rect::from_min_size(
                Pos2::new(c1.right() - pad - 42.0, c1.top() + 8.0),
                Vec2::new(42.0, 24.0),
            );
            if !self.send_queue.is_empty() {
                let cr = ui
                    .interact(clear_rect, ui.id().with("send_clear"), Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                ui.painter().text(
                    Pos2::new(clear_rect.right(), clear_rect.center().y),
                    Align2::RIGHT_CENTER,
                    "清空",
                    FontId::proportional(12.0),
                    if self.send_awaiting_result {
                        // Greyed out while sending: clearing now would drop
                        // the in-flight snapshot from the queue (2.2).
                        Color32::from_rgb(203, 213, 225)
                    } else if cr.hovered() {
                        RED
                    } else {
                        TEXT_MUTED
                    },
                );
                if self.send_awaiting_result {
                    let _ = cr.on_hover_text("正在发送，完成后可继续添加或清空");
                } else if cr.clicked() {
                    self.send_queue.clear();
                }
            }

            let list_rect = Rect::from_min_size(
                Pos2::new(c1.left() + pad, c1.top() + 36.0),
                Vec2::new(inner_w, 72.0),
            );
            if self.send_queue.is_empty() {
                ui.painter()
                    .rect_filled(list_rect, CornerRadius::same(10), Color32::WHITE);
                ui.painter().rect_stroke(
                    list_rect,
                    CornerRadius::same(10),
                    Stroke::new(1.0_f32, CARD_BORDER),
                    StrokeKind::Inside,
                );
                ui.painter().text(
                    list_rect.center(),
                    Align2::CENTER_CENTER,
                    "拖拽文件/文件夹到这里，或点击下方按钮添加",
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
            } else {
                let mut list_ui = ui.new_child(egui::UiBuilder::new().max_rect(list_rect));
                let mut remove_idx: Option<usize> = None;
                egui::ScrollArea::vertical()
                    .id_salt("send_queue_scroll")
                    .max_height(72.0)
                    .show(&mut list_ui, |ui| {
                        for (idx, path) in self.send_queue.iter().enumerate() {
                            let name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| path.display().to_string());
                            let meta_tag = match std::fs::metadata(path) {
                                Ok(m) if m.is_dir() => "文件夹".to_string(),
                                Ok(m) => crate::daemon::format_bytes(m.len()),
                                Err(_) => "预览".to_string(),
                            };
                            let (rr, _) = ui.allocate_exact_size(
                                Vec2::new(inner_w - 6.0, 22.0),
                                Sense::hover(),
                            );
                            ui.painter().text(
                                Pos2::new(rr.left() + 2.0, rr.center().y),
                                Align2::LEFT_CENTER,
                                ellipsize_path(&name, 30),
                                FontId::proportional(12.0),
                                TEXT_PRIMARY,
                            );
                            ui.painter().text(
                                Pos2::new(rr.right() - 22.0, rr.center().y),
                                Align2::RIGHT_CENTER,
                                meta_tag,
                                FontId::proportional(11.0),
                                TEXT_MUTED,
                            );
                            let x_rect = Rect::from_min_size(
                                Pos2::new(rr.right() - 18.0, rr.center().y - 9.0),
                                Vec2::splat(18.0),
                            );
                            let xr = ui
                                .interact(x_rect, ui.id().with(("rm_q", idx)), Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            ui.painter().text(
                                x_rect.center(),
                                Align2::CENTER_CENTER,
                                "×",
                                FontId::proportional(13.0),
                                if self.send_awaiting_result {
                                    Color32::from_rgb(203, 213, 225)
                                } else if xr.hovered() {
                                    RED
                                } else {
                                    TEXT_MUTED
                                },
                            );
                            if self.send_awaiting_result {
                                let _ = xr.on_hover_text("正在发送，完成后可继续添加或移除");
                            } else if xr.clicked() {
                                remove_idx = Some(idx);
                            }
                        }
                    });
                if let Some(i) = remove_idx {
                    self.send_queue.remove(i);
                }
            }

            let btn_w = (inner_w - 8.0) * 0.5;
            let add_f_rect = Rect::from_min_size(
                Pos2::new(c1.left() + pad, c1.top() + 115.0),
                Vec2::new(btn_w, 28.0),
            );
            let add_f_resp = paint_soft_button(ui, add_f_rect, "添加文件...", "btn_add_files");
            if self.send_awaiting_result {
                let _ = add_f_resp.on_hover_text("正在发送，完成后可继续添加");
            } else if add_f_resp.clicked()
                && let Some(files) = rfd::FileDialog::new().pick_files()
            {
                for p in files {
                    if !self.send_queue.contains(&p) {
                        self.send_queue.push(p);
                    }
                }
            }
            let add_d_rect = Rect::from_min_size(
                Pos2::new(add_f_rect.right() + 8.0, c1.top() + 115.0),
                Vec2::new(btn_w, 28.0),
            );
            let add_d_resp = paint_soft_button(ui, add_d_rect, "添加文件夹...", "btn_add_folder");
            if self.send_awaiting_result {
                let _ = add_d_resp.on_hover_text("正在发送，完成后可继续添加");
            } else if add_d_resp.clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
                && !self.send_queue.contains(&dir)
            {
                self.send_queue.push(dir);
            }
        }

        ui.add_space(10.0);

        // Card 2: Circular Device Orbs (click orb directly to send!)
        let card2_h = if is_ctx { 216.0_f32 } else { 196.0_f32 };
        let (c2, _) = ui.allocate_exact_size(Vec2::new(width, card2_h), Sense::hover());
        ui.painter()
            .rect_filled(c2, CornerRadius::same(16), CARD_BG);
        ui.painter().rect_stroke(
            c2,
            CornerRadius::same(16),
            Stroke::new(1.0_f32, CARD_BORDER),
            StrokeKind::Inside,
        );
        ui.painter().text(
            Pos2::new(c2.left() + pad, c2.top() + 20.0),
            Align2::LEFT_CENTER,
            if self.devices.is_empty() {
                "附近小米设备".to_string()
            } else {
                format!("点击设备发送（在线 {} 台）", self.devices.len())
            },
            FontId::proportional(13.0),
            TEXT_PRIMARY,
        );
        let refresh_rect = Rect::from_min_size(
            Pos2::new(c2.right() - pad - 56.0, c2.top() + 8.0),
            Vec2::new(56.0, 24.0),
        );
        let rf = ui
            .interact(
                refresh_rect,
                ui.id().with("send_refresh_dev"),
                Sense::click(),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        ui.painter().text(
            Pos2::new(refresh_rect.right(), refresh_rect.center().y),
            Align2::RIGHT_CENTER,
            "刷新扫描",
            FontId::proportional(12.0),
            if rf.hovered() { BLUE_HOVER } else { BLUE_LINK },
        );
        if rf.clicked()
            && let Some(d) = &self.daemon
        {
            let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
        }

        let orb_area = Rect::from_min_size(
            Pos2::new(c2.left() + pad, c2.top() + 40.0),
            Vec2::new(inner_w, card2_h - 52.0),
        );
        if self.devices.is_empty() {
            ui.painter().text(
                orb_area.center(),
                Align2::CENTER_CENTER,
                "暂未发现小米设备\n请确认手机/平板同一局域网并已开启互传",
                FontId::proportional(12.0),
                TEXT_MUTED,
            );
        } else {
            let devices = self.devices.clone();
            let can_send = !self.send_queue.is_empty() && !self.send_awaiting_result;
            let cols = 3usize.min(devices.len()).max(1);
            let scroll_inner_w = if devices.len() > 3 {
                inner_w - 10.0
            } else {
                inner_w
            };
            let cell_w = (scroll_inner_w / cols as f32).min(134.0);
            let row_h = 118.0_f32;
            let rows = devices.len().div_ceil(cols);
            let grid_h = rows as f32 * row_h;
            let top_pad = if rows == 1 {
                ((orb_area.height() - grid_h) * 0.5).max(4.0)
            } else {
                4.0
            };
            let content_h = top_pad + grid_h + 4.0;
            let mut orb_ui = ui.new_child(egui::UiBuilder::new().max_rect(orb_area));
            egui::ScrollArea::vertical()
                .id_salt("send_orb_scroll")
                .max_height(orb_area.height())
                .show(&mut orb_ui, |ui| {
                    let (grid_rect, _) = ui
                        .allocate_exact_size(Vec2::new(scroll_inner_w, content_h), Sense::hover());
                    for (r_idx, chunk) in devices.chunks(cols).enumerate() {
                        let y = grid_rect.top() + top_pad + r_idx as f32 * row_h;
                        let total_row_w = chunk.len() as f32 * cell_w;
                        let start_x = grid_rect.center().x - total_row_w * 0.5;
                        for (c_idx, ep) in chunk.iter().enumerate() {
                            let idx = r_idx * cols + c_idx;
                            let is_conn = self.connected_peers.contains(&(ep.ip, ep.port));
                            let cell_rect = Rect::from_min_size(
                                Pos2::new(start_x + c_idx as f32 * cell_w, y),
                                Vec2::new(cell_w, row_h),
                            );
                            let orb_center =
                                Pos2::new(cell_rect.center().x, cell_rect.top() + 38.0);
                            let orb_r = 31.0_f32;
                            let resp = ui
                                .interact(
                                    cell_rect,
                                    ui.id().with(("send_orb", idx)),
                                    Sense::click(),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(if can_send {
                                    format!("点击发送至 {} ({})", ep.name, ep.ip)
                                } else if self.send_awaiting_result {
                                    "正在等待当前发送完成…".into()
                                } else {
                                    format!("请先添加文件（{}）", ep.name)
                                });

                            let bg = if resp.hovered() && can_send {
                                Color32::from_rgb(219, 234, 254)
                            } else if is_conn {
                                GREEN_BG
                            } else {
                                Color32::WHITE
                            };
                            let border = if resp.hovered() && can_send {
                                Stroke::new(2.0_f32, BLUE)
                            } else if is_conn {
                                Stroke::new(1.5_f32, GREEN_BORDER)
                            } else {
                                Stroke::new(1.2_f32, CARD_BORDER)
                            };
                            ui.painter().circle_filled(orb_center, orb_r, bg);
                            ui.painter().circle_stroke(orb_center, orb_r, border);

                            let icon_fg = if resp.hovered() && can_send {
                                BLUE
                            } else if is_conn {
                                GREEN_TEXT
                            } else {
                                TEXT_SECONDARY
                            };
                            draw_device_glyph(ui, orb_center, ep.device_type, icon_fg, 1.35);

                            // Subtle online dot on bottom-right edge of the orb
                            let dot_pos = Pos2::new(orb_center.x + 21.0, orb_center.y + 21.0);
                            let is_ble = ep.instance.starts_with("ble:");
                            ui.painter().circle_filled(dot_pos, 6.5, CARD_BG);
                            ui.painter().circle_filled(
                                dot_pos,
                                4.5,
                                if is_conn {
                                    GREEN
                                } else if is_ble {
                                    BLUE
                                } else {
                                    Color32::from_rgb(148, 163, 184)
                                },
                            );

                            // Clean centered 2-line device label below orb
                            let label_color = if resp.hovered() && can_send {
                                BLUE_HOVER
                            } else {
                                TEXT_PRIMARY
                            };
                            let (line1, line2) = wrap_orb_name_two_lines(&ep.name, 16);
                            let label_y = orb_center.y + orb_r + 14.0;
                            ui.painter().text(
                                Pos2::new(cell_rect.center().x, label_y),
                                Align2::CENTER_CENTER,
                                line1,
                                FontId::proportional(11.5),
                                label_color,
                            );
                            if let Some(l2) = line2 {
                                ui.painter().text(
                                    Pos2::new(cell_rect.center().x, label_y + 16.0),
                                    Align2::CENTER_CENTER,
                                    l2,
                                    FontId::proportional(11.5),
                                    label_color,
                                );
                            }
                            if resp.clicked() && can_send {
                                if let Some(d) = &self.daemon {
                                    // Snapshot exactly what this send carries;
                                    // only these entries are removed on
                                    // success (FIX_PLAN 2.2).
                                    let sending_snapshot = self.send_queue.clone();
                                    let ok =
                                        d.tx.try_send(DaemonCommand::SendFiles(
                                            ep.clone(),
                                            sending_snapshot.clone(),
                                        ))
                                        .is_ok();
                                    if ok {
                                        self.sending_files = sending_snapshot;
                                    } else {
                                        self.sending_files.clear();
                                    }
                                    handle_send_dispatch_result(
                                        ok,
                                        &mut self.send_awaiting_result,
                                        &mut self.send_awaiting_since,
                                        &mut self.send_result_overlay,
                                        std::time::Instant::now(),
                                    );
                                    if !ok {
                                        ctx.request_repaint_after(
                                            std::time::Duration::from_millis(80),
                                        );
                                    }
                                } else if self.preview_mode {
                                    self.send_awaiting_result = false;
                                    self.send_result_overlay = Some((
                                        true,
                                        format!("发送 → {}", ep.name),
                                        std::time::Instant::now()
                                            + std::time::Duration::from_secs(2),
                                    ));
                                    let sending_snapshot = self.send_queue.clone();
                                    remove_sent_files(&mut self.send_queue, &sending_snapshot);
                                    self.sending_files.clear();
                                    ctx.request_repaint_after(std::time::Duration::from_millis(80));
                                }
                            }
                        }
                    }
                });
        }

        // Inline subtle progress bar only while an active send is in flight.
        if let Some(tr) = &self.transfer
            && !tr.done
            && tr.direction.starts_with("发送")
        {
            ui.add_space(6.0);
            let ratio = (tr.transferred as f32 / tr.total.max(1) as f32).clamp(0.0, 1.0);
            let (pr, _) = ui.allocate_exact_size(Vec2::new(width, 24.0), Sense::hover());
            let bar =
                Rect::from_min_size(Pos2::new(pr.left(), pr.top() + 16.0), Vec2::new(width, 6.0));
            ui.painter()
                .rect_filled(bar, CornerRadius::same(3), STEP_TRACK_BG);
            if ratio > 0.01 {
                ui.painter().rect_filled(
                    Rect::from_min_size(bar.min, Vec2::new((width * ratio).max(6.0), 6.0)),
                    CornerRadius::same(3),
                    BLUE,
                );
            }
            ui.painter().text(
                Pos2::new(pr.center().x, pr.top() + 6.0),
                Align2::CENTER_CENTER,
                format!("{} · {}%", tr.status, (ratio * 100.0).round() as i32),
                FontId::proportional(10.5),
                TEXT_SECONDARY,
            );
        }

        if !is_ctx {
            if self.send_result_overlay.is_none() {
                if self
                    .transfer
                    .as_ref()
                    .is_some_and(|t| !t.done && t.direction.starts_with("发送"))
                {
                    self.sync_window_height(ctx, WIN_H_SEND + 30.0);
                } else {
                    self.sync_window_height(ctx, WIN_H_SEND);
                }
            }
            ui.add_space(10.0);
            if let Some(idx) = centered_link_bar(ui, width, &["功能与设置", "解析日志"]) {
                match idx {
                    0 => {
                        if self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc) {
                            crate::ipc::spawn_settings_window();
                        } else {
                            self.navigate(ctx, Screen::Settings, true);
                        }
                    }
                    1 => {
                        self.start_diagnostics(ctx);
                        self.show_diagnostics_modal = true;
                    }
                    _ => {}
                }
            }
        }

        // Subtle tiny NIC mode footnote at very bottom (replaces big card box).
        ui.add_space(6.0);
        ui.allocate_ui_with_layout(
            Vec2::new(width, 16.0),
            Layout::top_down(Align::Center),
            |ui| {
                ui.label(
                    RichText::new(if self.send_awaiting_result {
                        "正在发送，完成后可继续添加文件"
                    } else {
                        "物理网卡直连已开启 · 点击设备图标发送"
                    })
                    .size(10.5)
                    .color(TEXT_MUTED),
                );
            },
        );
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        let star_modal_visible = self.show_star_prompt && self.send_result_overlay.is_none();
        if self.show_devices_modal
            || self.show_logs_modal
            || self.show_diagnostics_modal
            || star_modal_visible
        {
            egui::Area::new(egui::Id::new("modal_scrim"))
                .fixed_pos(Pos2::ZERO)
                .order(egui::Order::Middle)
                .interactable(true)
                .show(ctx, |ui| {
                    let rect = ctx.screen_rect();
                    ui.allocate_exact_size(rect.size(), Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        CornerRadius::same(14),
                        Color32::from_rgba_unmultiplied(15, 23, 42, 42),
                    );
                });
        }
        if self.show_devices_modal {
            let mut open = true;
            egui::Window::new("局域网设备")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .fixed_size(Vec2::new(444.0, 260.0))
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&self.session_status)
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        if soft_button(ui, "刷新扫描", Vec2::new(76.0, 26.0)).clicked()
                            && let Some(d) = &self.daemon
                        {
                            let _ = d.tx.try_send(DaemonCommand::RefreshDevices);
                        }
                    });
                    ui.separator();
                    if self.devices.is_empty() {
                        ui.label(
                            RichText::new(
                                "暂未发现设备，请确保与手机/平板同一局域网并登录同一小米账号。",
                            )
                            .size(12.0)
                            .color(TEXT_MUTED),
                        );
                    } else {
                        for ep in self.devices.clone() {
                            let is_conn = self.connected_peers.contains(&(ep.ip, ep.port));
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "● {} ({})",
                                        ep.name,
                                        if is_conn { "已连接" } else { "已发现" }
                                    ))
                                    .size(12.5)
                                    .color(if is_conn {
                                        GREEN_TEXT
                                    } else {
                                        TEXT_PRIMARY
                                    }),
                                );
                                if soft_button(ui, "连接", Vec2::new(48.0, 24.0)).clicked()
                                    && let Some(d) = &self.daemon
                                {
                                    let _ = d.tx.try_send(DaemonCommand::ConnectDevice(ep.clone()));
                                }
                                if soft_button(ui, "发送文件", Vec2::new(66.0, 24.0)).clicked()
                                {
                                    self.show_devices_modal = false;
                                    self.send_mode = SendUiMode::InApp;
                                    self.navigate(ctx, Screen::SendFiles, true);
                                }
                                let mirror_ready = matches!(
                                    self.cached_module_state(mi_core::modules::MODULE_ID_MIRROR),
                                    mi_core::modules::ModuleStatus::Ready { .. }
                                );
                                if mirror_ready
                                    && !mi_core::config::is_pc_device_type(ep.device_type)
                                    && soft_button(ui, "妙享桌面", Vec2::new(66.0, 24.0)).clicked()
                                    && let Some(d) = &self.daemon
                                {
                                    self.show_devices_modal = false;
                                    let _ = d.tx.try_send(DaemonCommand::StartMirror(ep.clone()));
                                }
                            });
                        }
                    }
                    if let Some(tr) = &self.transfer {
                        ui.separator();
                        let ratio =
                            (tr.transferred as f32 / tr.total.max(1) as f32).clamp(0.0, 1.0);
                        ui.label(
                            RichText::new(format!("{} · {}", tr.status, tr.filename))
                                .size(12.0)
                                .color(if tr.failed { RED } else { TEXT_PRIMARY }),
                        );
                        ui.add(egui::ProgressBar::new(ratio).fill(if tr.failed {
                            RED
                        } else {
                            BLUE
                        }));
                        if tr.failed
                            && soft_button(ui, "解析日志定位原因", Vec2::new(124.0, 26.0)).clicked()
                        {
                            self.show_devices_modal = false;
                            self.start_diagnostics(ctx);
                            self.show_diagnostics_modal = true;
                        }
                    }
                });
            if !open {
                self.show_devices_modal = false;
            }
        }
        if self.show_logs_modal {
            let mut open = true;
            egui::Window::new("运行日志")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .fixed_size(Vec2::new(388.0, 290.0))
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(206.0)
                        .show(ui, |ui| {
                            for line in self.logs.iter().rev() {
                                ui.label(RichText::new(line).size(11.5).color(TEXT_SECONDARY));
                            }
                        });
                    ui.separator();
                    ui.horizontal(|ui| {
                        if soft_button(ui, "解析日志", Vec2::new(84.0, 26.0)).clicked() {
                            self.show_logs_modal = false;
                            self.start_diagnostics(ctx);
                            self.show_diagnostics_modal = true;
                        }
                        if ui.link("打开日志目录").clicked() {
                            let _ = std::fs::create_dir_all(paths::logs_dir());
                            let _ = open::that(paths::logs_dir());
                        }
                    });
                });
            if !open {
                self.show_logs_modal = false;
            }
        }
        if self.show_diagnostics_modal {
            let mut open = true;
            egui::Window::new("日志诊断与反馈")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .fixed_size(Vec2::new(408.0, 440.0))
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    let mut reanalyze = false;
                    let mut copy_md: Option<String> = None;
                    if self.diag_report.is_none() {
                        ui.add_space(120.0);
                        ui.vertical_centered(|ui| {
                            if self.diag_rx.is_some() {
                                ui.add(egui::Spinner::new().size(24.0).color(BLUE));
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("正在后台分析日志与网络环境，请稍候…")
                                        .size(12.5)
                                        .color(TEXT_SECONDARY),
                                );
                            } else {
                                let msg = if self.diag_timed_out {
                                    "日志诊断超时（15 秒），请点击重试。"
                                } else {
                                    "未能生成诊断报告，请重试。"
                                };
                                ui.label(RichText::new(msg).size(12.5).color(TEXT_SECONDARY));
                                ui.add_space(10.0);
                                if soft_button(ui, "重新解析", Vec2::new(88.0, 28.0)).clicked() {
                                    reanalyze = true;
                                }
                            }
                        });
                    }
                    if let Some(report) = &self.diag_report {
                        let (badge_bg, badge_fg) = match report.overall {
                            Severity::Ok => (GREEN_BG, GREEN_TEXT),
                            Severity::Warn => (Color32::from_rgb(254, 243, 199), AMBER),
                            Severity::Error => (Color32::from_rgb(254, 226, 226), RED),
                        };
                        ui.horizontal(|ui| {
                            Frame::new()
                                .fill(badge_bg)
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(report.overall_label())
                                            .size(12.0)
                                            .strong()
                                            .color(badge_fg),
                                    );
                                });
                            ui.label(
                                RichText::new(format!(
                                    "扫描 {} 行 · {} KB",
                                    report.stats.lines_scanned,
                                    report.log_size_bytes / 1024
                                ))
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if soft_button(ui, "重新解析", Vec2::new(72.0, 26.0)).clicked() {
                                    reanalyze = true;
                                }
                            });
                        });
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "发现设备 {} · 建连 {} · 成功 {} · 失败 {} · 36018: {} · 超时 {}",
                                report.stats.discovered_events,
                                report.stats.sessions_connected,
                                report.stats.transfers_completed,
                                report.stats.transfers_failed,
                                report.stats.code_36018_count,
                                report.stats.tcp_timeout_count,
                            ))
                            .size(11.0)
                            .color(TEXT_SECONDARY),
                        );
                        ui.separator();
                        egui::ScrollArea::vertical().max_height(266.0).show(ui, |ui| {
                            if report.issues.is_empty() {
                                Frame::new()
                                    .fill(GREEN_BG)
                                    .stroke(Stroke::new(1.0_f32, GREEN_BORDER))
                                    .corner_radius(CornerRadius::same(12))
                                    .inner_margin(Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(
                                            RichText::new("近期日志未检测到典型传输错误。")
                                                .size(12.5)
                                                .strong()
                                                .color(GREEN_TEXT),
                                        );
                                        ui.label(
                                            RichText::new("如刚刚传输失败，请先复现一次后点击右上角「重新解析」。")
                                                .size(11.5)
                                                .color(TEXT_SECONDARY),
                                        );
                                    });
                            } else {
                                for issue in &report.issues {
                                    let (bg, border, title_fg) = match issue.severity {
                                        Severity::Error => (
                                            Color32::from_rgb(254, 242, 242),
                                            Color32::from_rgb(254, 202, 202),
                                            RED,
                                        ),
                                        Severity::Warn => (
                                            Color32::from_rgb(255, 251, 235),
                                            Color32::from_rgb(253, 230, 138),
                                            AMBER,
                                        ),
                                        Severity::Ok => (GREEN_BG, GREEN_BORDER, GREEN_TEXT),
                                    };
                                    Frame::new()
                                        .fill(bg)
                                        .stroke(Stroke::new(1.0_f32, border))
                                        .corner_radius(CornerRadius::same(12))
                                        .inner_margin(Margin::same(10))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.label(
                                                RichText::new(format!(
                                                    "{}（{}次）",
                                                    issue.title, issue.count
                                                ))
                                                .size(12.0)
                                                .strong()
                                                .color(title_fg),
                                            );
                                            if !issue.evidence.is_empty() {
                                                ui.label(
                                                    RichText::new(diagnostics::redact_sensitive(&issue.evidence))
                                                        .size(10.5)
                                                        .color(TEXT_MUTED),
                                                );
                                            }
                                            ui.add_space(2.0);
                                            ui.label(
                                                RichText::new(format!("原因：{}", issue.cause))
                                                    .size(11.0)
                                                    .color(TEXT_PRIMARY),
                                            );
                                            ui.label(
                                                RichText::new(format!("建议：{}", issue.suggestion))
                                                    .size(11.0)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        });
                                    ui.add_space(6.0);
                                }
                            }
                            if !report.env_notes.is_empty() {
                                ui.add_space(2.0);
                                Frame::new()
                                    .fill(CARD_BG)
                                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(Margin::same(9))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(
                                            RichText::new("环境检查").size(11.5).strong().color(TEXT_PRIMARY),
                                        );
                                        for note in &report.env_notes {
                                            ui.label(
                                                RichText::new(format!("• {}", diagnostics::redact_sensitive(note)))
                                                    .size(11.0)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        }
                                    });
                            }
                        });
                        ui.separator();
                        ui.horizontal(|ui| {
                            let label = if self.diag_copied {
                                "已复制报告"
                            } else {
                                "复制反馈报告"
                            };
                            if soft_button(ui, label, Vec2::new(108.0, 28.0)).clicked() {
                                copy_md = Some(report.to_feedback_markdown());
                            }
                            if soft_button(ui, "打开日志目录", Vec2::new(96.0, 28.0)).clicked() {
                                let _ = std::fs::create_dir_all(paths::logs_dir());
                                let _ = open::that(paths::logs_dir());
                            }
                            if ui.link("邮件反馈").clicked() {
                                let _ = open::that(format!(
                                    "mailto:lizijin542@gmail.com?subject=MiHyperConnect%20v{}%20Feedback",
                                    env!("CARGO_PKG_VERSION")
                                ));
                            }
                        });
                    }
                    if reanalyze {
                        self.start_diagnostics(ctx);
                    }
                    if let Some(md) = copy_md {
                        ctx.copy_text(md);
                        self.diag_copied = true;
                    }
                });
            if !open {
                self.show_diagnostics_modal = false;
            }
        }
        if star_modal_visible {
            let mut open_repo = false;
            let mut dismiss = false;
            let mut snooze = false;
            egui::Window::new("star_prompt_modal")
                .title_bar(false)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .fixed_size(Vec2::new(340.0, 196.0))
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .frame(
                    Frame::new()
                        .fill(WIN_BG)
                        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(Margin::same(20)),
                )
                .show(ctx, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let w = ui.available_width();
                    // × in the top-right corner: closes without persisting
                    // `star_prompt_dismissed`, but snoozes the prompt for
                    // the rest of this session (FIX_PLAN 3.2).
                    let close_rect = Rect::from_min_size(
                        Pos2::new(ui.max_rect().right() - 24.0, ui.max_rect().top()),
                        Vec2::splat(24.0),
                    );
                    let close_resp = ui
                        .interact(close_rect, ui.id().with("star_prompt_close"), Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    ui.painter().text(
                        close_rect.center(),
                        Align2::CENTER_CENTER,
                        "×",
                        FontId::proportional(16.0),
                        if close_resp.hovered() {
                            TEXT_PRIMARY
                        } else {
                            TEXT_MUTED
                        },
                    );
                    if close_resp.clicked() {
                        snooze = true;
                    }
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new("如果觉得好用，就点一个 Star")
                                .size(16.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!(
                                "您已成功发送 {} 次文件！\n开源不易，前往 GitHub 点亮 Star 是最大的鼓励。",
                                self.config.send_success_count.max(STAR_PROMPT_THRESHOLD)
                            ))
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                        );
                    });
                    ui.add_space(20.0);
                    if primary_button(ui, "点 Star", w, 38.0).clicked() {
                        open_repo = true;
                        dismiss = true;
                    }
                    ui.add_space(10.0);
                    if soft_button(ui, "知道了", Vec2::new(w, 36.0)).clicked() {
                        dismiss = true;
                    }
                });
            if open_repo {
                let _ = open::that(GITHUB_REPO_URL);
            }
            if snooze {
                self.show_star_prompt = false;
                self.star_prompt_snoozed_this_session = true;
            }
            if dismiss {
                self.show_star_prompt = false;
                self.config.star_prompt_dismissed = true;
                if !self.preview_mode {
                    let _ = AppConfig::dismiss_star_prompt();
                }
            }
        }
    }

    fn push_log(&mut self, line: String) {
        self.logs.push_back(line);
        while self.logs.len() > 120 {
            self.logs.pop_front();
        }
    }

    fn start_update_check(&mut self, ctx: &egui::Context, manual: bool) {
        if self.update_checking {
            if manual {
                self.update_check_manual = true;
            }
            return;
        }
        self.update_checking = true;
        self.update_check_manual = manual;
        if manual {
            self.update_status_banner = None;
            // Pick up any download-source change saved from the standalone Update window.
            self.config.update_source = AppConfig::load().update_source;
        }
        let source = self.config.update_source;
        let current = env!("CARGO_PKG_VERSION").to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        self.update_check_rx = Some(rx);
        let ctx_wake = ctx.clone();
        if std::thread::Builder::new()
            .name("mi-update-check".into())
            .spawn(move || {
                let res = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt
                        .block_on(updater::check_for_updates(&current, source))
                        .map_err(|e| format!("{e:#}")),
                    Err(e) => Err(format!("创建异步运行时失败：{e}")),
                };
                let _ = tx.send(res);
                ctx_wake.request_repaint();
            })
            .is_err()
        {
            self.update_checking = false;
            self.update_check_rx = None;
            if manual {
                self.update_status_banner = Some((
                    "检查失败，点击重试".into(),
                    AMBER,
                    std::time::Instant::now() + UPDATE_ERROR_BANNER_DURATION,
                ));
            }
        }
    }

    #[cfg(windows)]
    fn start_firewall_config(&mut self, ctx: &egui::Context) {
        if self.firewall_busy {
            return;
        }
        self.firewall_busy = true;
        self.firewall_status = None;
        let (tx, rx) = std::sync::mpsc::channel();
        self.firewall_rx = Some(rx);
        let ctx_bg = ctx.clone();
        std::thread::spawn(move || {
            let outcome = crate::firewall::configure_windows_firewall();
            let _ = tx.send(outcome);
            ctx_bg.request_repaint();
        });
    }

    fn poll_updates(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        if let Some(rx) = self.firewall_rx.as_ref() {
            match rx.try_recv() {
                Ok(outcome) => {
                    self.firewall_busy = false;
                    self.firewall_rx = None;
                    match outcome {
                        crate::firewall::FirewallOutcome::Configured => {
                            self.firewall_status =
                                Some((true, "已放行当前程序（局域网 / 热点 / Wi-Fi 直连）".into()));
                            self.push_log(
                                "已通过 UAC 添加 Windows 防火墙本地子网 TCP/UDP 入站放行规则"
                                    .into(),
                            );
                        }
                        crate::firewall::FirewallOutcome::Cancelled => {
                            self.firewall_status = Some((false, "已取消管理员授权".into()));
                        }
                        crate::firewall::FirewallOutcome::Failed(err) => {
                            self.firewall_status = Some((false, err.clone()));
                            self.push_log(format!("防火墙配置失败：{err}"));
                        }
                    }
                    ctx.request_repaint();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(120));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.firewall_busy = false;
                    self.firewall_rx = None;
                    self.firewall_status = Some((false, "防火墙配置任务异常中断".into()));
                    ctx.request_repaint();
                }
            }
        }

        if let Some((_, _, expires_at)) = &self.update_status_banner {
            let now = std::time::Instant::now();
            if now >= *expires_at {
                self.update_status_banner = None;
            } else {
                ctx.request_repaint_after(expires_at.saturating_duration_since(now));
            }
        }

        if let Some(rx) = self.module_op_rx.as_ref() {
            let mut finished_install = None;
            let mut finished_update = None;
            let mut finished_extract = None;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    ModuleOpEvent::Progress(p) => {
                        self.module_op_progress = Some(p);
                    }
                    ModuleOpEvent::Done { id, result } => {
                        finished_install = Some((id, result));
                    }
                    ModuleOpEvent::UpdateChecked { id, result } => {
                        finished_update = Some((id, result));
                    }
                    ModuleOpEvent::ExtractProgress(msg) => {
                        self.module_extract_status = Some(msg);
                    }
                    ModuleOpEvent::ExtractDone(result) => {
                        finished_extract = Some(result);
                    }
                }
            }
            if let Some((id, result)) = finished_install {
                self.module_op_id = None;
                self.module_op_progress = None;
                self.module_op_cancel = None;
                self.module_op_rx = None;
                let mod_name = mi_core::modules::find_module(id)
                    .map(|m| m.name)
                    .unwrap_or(id);
                match result {
                    Ok(entry) => {
                        self.refresh_module_states(true);
                        if id == mi_core::modules::MODULE_ID_MIRROR {
                            self.complete_mirror_setup(ctx);
                        } else {
                            self.notify_daemon_reload_modules();
                            self.push_log(format!(
                                "模块「{mod_name}」安装完成：{}",
                                entry.display()
                            ));
                            self.module_status_banner =
                                Some((true, format!("模块「{mod_name}」已安装并校验通过")));
                        }
                    }
                    Err(err) => {
                        self.refresh_module_states(true);
                        self.push_log(format!("模块「{mod_name}」安装失败：{err}"));
                        self.module_status_banner = Some((false, format!("安装失败：{err}")));
                    }
                }
            } else if let Some((_id, result)) = finished_update {
                self.module_update_checking = false;
                self.module_op_rx = None;
                match result {
                    Ok(mi_core::modules::ModuleUpdateCheck::UpToDate { current }) => {
                        self.module_update_available = None;
                        self.module_status_banner =
                            Some((true, format!("模块已是最新版本（v{current}）")));
                    }
                    Ok(mi_core::modules::ModuleUpdateCheck::UpdateAvailable(info)) => {
                        let msg = format!(
                            "发现新版本 v{}，点击「更新至 v{}」即可升级",
                            info.version, info.version
                        );
                        self.module_update_available = Some(info);
                        self.module_status_banner = Some((true, msg));
                    }
                    Err(err) => {
                        self.module_status_banner = Some((false, format!("检查更新失败：{err}")));
                    }
                }
            } else if let Some(result) = finished_extract {
                self.module_extract_busy = false;
                self.module_op_rx = None;
                match result {
                    Ok(msg) => {
                        self.module_extract_status = Some(msg.clone());
                        self.module_status_banner = Some((true, msg));
                        self.refresh_module_states(true);
                        self.notify_daemon_reload_modules();
                    }
                    Err(err) => {
                        self.module_extract_status = Some(format!("提取/校验失败：{err}"));
                        self.module_status_banner = Some((false, format!("提取/校验失败：{err}")));
                        self.refresh_module_states(true);
                    }
                }
            }
        }

        if let Some(rx) = self.update_check_rx.as_ref() {
            match rx.try_recv() {
                Ok(res) => {
                    self.update_checking = false;
                    self.update_check_rx = None;
                    let manual = self.update_check_manual;
                    self.update_check_manual = false;
                    match res {
                        Ok(CheckOutcome::UpdateAvailable(info)) => {
                            self.push_log(format!(
                                "发现新版本 {}（当前 v{}）",
                                info.tag,
                                env!("CARGO_PKG_VERSION")
                            ));
                            self.update_status_banner = None;
                            if manual && let Err(err) = spawn_update_window_process(&info) {
                                self.push_log(format!("打开更新窗口失败：{err:#}"));
                                self.update_status_banner = Some((
                                    "打开更新窗口失败".into(),
                                    AMBER,
                                    std::time::Instant::now() + UPDATE_ERROR_BANNER_DURATION,
                                ));
                                ctx.request_repaint_after(UPDATE_ERROR_BANNER_DURATION);
                            }
                            self.update_available = Some(info);
                        }
                        Ok(CheckOutcome::UpToDate { .. }) => {
                            self.update_available = None;
                            if manual {
                                self.update_status_banner = Some((
                                    "已是最新版本".into(),
                                    GREEN_TEXT,
                                    std::time::Instant::now() + UPDATE_UP_TO_DATE_DURATION,
                                ));
                                ctx.request_repaint_after(UPDATE_UP_TO_DATE_DURATION);
                            }
                        }
                        Err(err) => {
                            self.push_log(format!("检查更新失败：{err}"));
                            if manual {
                                self.update_status_banner = Some((
                                    "检查失败，点击重试".into(),
                                    AMBER,
                                    std::time::Instant::now() + UPDATE_ERROR_BANNER_DURATION,
                                ));
                                ctx.request_repaint_after(UPDATE_ERROR_BANNER_DURATION);
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(120));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.update_checking = false;
                    self.update_check_rx = None;
                    if self.update_check_manual {
                        self.update_status_banner = Some((
                            "检查失败，点击重试".into(),
                            AMBER,
                            std::time::Instant::now() + UPDATE_ERROR_BANNER_DURATION,
                        ));
                    }
                    self.update_check_manual = false;
                }
            }
        }
    }

    fn render_check_update_footer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, width: f32) {
        let (label, color, can_click, opens_existing) = if self.update_checking {
            ("正在检查更新…".to_owned(), TEXT_MUTED, false, false)
        } else if let Some((ref text, col, _)) = self.update_status_banner {
            (text.clone(), col, text != "已是最新版本", false)
        } else if let Some(ref info) = self.update_available {
            (
                format!("发现新版本 {} · 点击更新", info.tag),
                BLUE_LINK,
                true,
                true,
            )
        } else {
            ("检查更新".to_owned(), TEXT_MUTED, true, false)
        };

        let (row, _) = ui.allocate_exact_size(Vec2::new(width, 18.0), Sense::hover());
        let font = FontId::proportional(11.5);
        let text_w = ui
            .painter()
            .layout_no_wrap(label.clone(), font.clone(), color)
            .size()
            .x
            + 16.0;
        let hit = Rect::from_center_size(row.center(), Vec2::new(text_w.min(width), 18.0));
        let sense = if can_click {
            Sense::click()
        } else {
            Sense::hover()
        };
        let resp = ui.interact(hit, ui.id().with("footer_check_update"), sense);
        let resp = if can_click {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            resp
        };
        let fg = if resp.hovered() && can_click {
            BLUE_HOVER
        } else {
            color
        };
        ui.painter()
            .text(hit.center(), Align2::CENTER_CENTER, label, font, fg);
        if resp.clicked() && can_click {
            if opens_existing && let Some(ref info) = self.update_available {
                let info_clone = info.clone();
                if let Err(err) = spawn_update_window_process(&info_clone) {
                    self.push_log(format!("打开更新窗口失败：{err:#}"));
                }
            } else {
                self.start_update_check(ctx, true);
            }
        }
    }
}

fn spawn_update_window_process(info: &ReleaseInfo) -> anyhow::Result<()> {
    let dir = paths::try_data_dir()?;
    mi_core::common::ensure_private_dir_sync(&dir)?;
    let payload_path = dir.join(format!("update-info-{}.json", uuid::Uuid::new_v4()));
    let json = serde_json::to_vec(info)?;
    mi_core::common::write_private_file_sync(&payload_path, &json)?;
    let exe = std::env::current_exe()?;
    match std::process::Command::new(exe)
        .arg("--update-ui")
        .arg("--update-payload")
        .arg(&payload_path)
        .spawn()
    {
        Ok(_) => Ok(()),
        Err(err) => {
            let _ = std::fs::remove_file(&payload_path);
            Err(err.into())
        }
    }
}

/// Reads and deletes a transient update payload file only if it lives directly
/// inside the trusted app data directory and stays within size limits.
pub fn load_update_payload(path: &std::path::Path) -> Option<ReleaseInfo> {
    let data_dir = paths::try_data_dir().ok()?.canonicalize().ok()?;
    let canonical = path.canonicalize().ok()?;
    if canonical.parent() != Some(data_dir.as_path()) {
        tracing::warn!(
            "refusing to read update payload outside data dir: {}",
            path.display()
        );
        return None;
    }
    let meta = std::fs::metadata(&canonical).ok()?;
    if !meta.is_file() || meta.len() > MAX_UPDATE_PAYLOAD_BYTES {
        let _ = std::fs::remove_file(&canonical);
        return None;
    }
    let bytes = std::fs::read(&canonical).ok();
    let _ = std::fs::remove_file(&canonical);
    let raw = bytes?;
    let mut info: ReleaseInfo = serde_json::from_slice(&raw).ok()?;
    // Re-validate `html_url` on payload load so a tampered local JSON file
    // cannot open an arbitrary URL or local path (X2-2).
    if !updater::is_safe_release_html_url(&info.html_url) {
        info.html_url = updater::GITHUB_RELEASES_PAGE.to_owned();
    }
    Some(info)
}

/// Sets the download-done signal on drop, so every download-thread exit path
/// (success, failure, cancellation, or panic unwind) releases `on_exit`'s wait.
struct DownloadDoneGuard(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);

impl Drop for DownloadDoneGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        match lock.lock() {
            Ok(mut done) => *done = true,
            Err(poisoned) => *poisoned.into_inner() = true,
        }
        cvar.notify_all();
    }
}

pub struct UpdateWindowApp {
    info: ReleaseInfo,
    config: AppConfig,
    preview_mode: bool,
    native_titlebar: bool,
    rounded_applied: bool,
    last_window_w: f32,
    last_window_h: f32,
    last_pixels_per_point: f32,
    last_work_area: Option<[f32; 2]>,
    dl_rx: Option<std::sync::mpsc::Receiver<UpdateDownloadMsg>>,
    dl_cancel: Option<Arc<AtomicBool>>,
    dl_done_signal: Option<Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>>,
    dl_progress: Option<DownloadProgress>,
    dl_result: Option<DownloadResult>,
    dl_error: Option<String>,
    /// Background self-install thread result channel (FIX_PLAN 2.1-3):
    /// `launch_self_install` extracts and version-checks synchronously, so
    /// it runs off the UI thread while the window shows 正在准备安装….
    install_rx: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
    /// Last emitted UI-size diagnostic signature (FIX_PLAN 2.6-5).
    last_ui_size_diag: Option<String>,
}

impl UpdateWindowApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        config: AppConfig,
        info: ReleaseInfo,
        preview_mode: bool,
    ) -> Self {
        install_light_theme_and_fonts(&cc.egui_ctx);
        let native_titlebar = should_use_native_titlebar(&config);
        let [initial_w, initial_h] =
            clamped_window_size([UPDATE_WIN_W, UPDATE_WIN_H], native_titlebar);
        let initial_ppp = cc.egui_ctx.pixels_per_point();
        Self {
            info,
            config,
            preview_mode,
            native_titlebar,
            rounded_applied: false,
            last_window_w: initial_w,
            last_window_h: initial_h,
            last_pixels_per_point: initial_ppp,
            last_work_area: None,
            dl_rx: None,
            dl_cancel: None,
            dl_done_signal: None,
            dl_progress: None,
            dl_result: None,
            dl_error: None,
            install_rx: None,
            last_ui_size_diag: None,
        }
    }

    fn start_download(&mut self, ctx: &egui::Context) {
        if self.dl_rx.is_some() || self.install_rx.is_some() {
            return;
        }
        if self.preview_mode {
            self.dl_error =
                Some("预览模式下不执行实际下载（正式更新时将直接下载并校验 SHA-256）".into());
            return;
        }
        let info = self.info.clone();
        let source = self.config.update_source;
        let dest_dir = directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(PathBuf::from))
            .unwrap_or_else(|| self.config.receive_dir.clone());
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        // Fresh signal per download attempt: a previous thread's guard can only
        // set its own (already discarded) signal, never this attempt's.
        let done_signal = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let done_guard = DownloadDoneGuard(done_signal.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        self.dl_rx = Some(rx);
        self.dl_cancel = Some(cancel);
        self.dl_done_signal = Some(done_signal);
        self.dl_progress = Some(DownloadProgress {
            downloaded: 0,
            total: info.asset.as_ref().map_or(0, |a| a.size),
        });
        self.dl_result = None;
        self.dl_error = None;
        let ctx_wake = ctx.clone();

        if std::thread::Builder::new()
            .name("mi-update-download".into())
            .spawn(move || {
                // Dropped on every exit path (incl. panic unwind): marks the
                // download thread finished so `on_exit` stops waiting.
                let _done_guard = done_guard;
                let res = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt
                        .block_on(updater::download_release_asset(
                            &info,
                            source,
                            &dest_dir,
                            cancel_bg,
                            |p| {
                                let _ = tx.send(UpdateDownloadMsg::Progress(p));
                                ctx_wake.request_repaint();
                            },
                        ))
                        .map_err(|e| format!("{e:#}")),
                    Err(e) => Err(format!("创建下载运行时失败：{e}")),
                };
                let _ = tx.send(UpdateDownloadMsg::Done(res));
                ctx_wake.request_repaint();
            })
            .is_err()
        {
            self.dl_rx = None;
            self.dl_cancel = None;
            self.dl_done_signal = None;
            self.dl_progress = None;
            self.dl_error = Some("无法启动后台下载线程".into());
        }
    }

    fn poll_download(&mut self, ctx: &egui::Context) {
        let mut done = false;
        let mut disconnected = false;
        let mut msgs = Vec::new();
        if let Some(rx) = self.dl_rx.as_ref() {
            loop {
                match rx.try_recv() {
                    Ok(msg) => msgs.push(msg),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
        let mut auto_install_zip: Option<PathBuf> = None;
        for msg in msgs {
            match msg {
                UpdateDownloadMsg::Progress(p) => {
                    self.dl_progress = Some(p);
                }
                UpdateDownloadMsg::Done(res) => {
                    done = true;
                    match res {
                        Ok(res) => {
                            #[cfg(target_os = "windows")]
                            if !self.preview_mode {
                                auto_install_zip = Some(res.path.clone());
                            }
                            self.dl_result = Some(res);
                            self.dl_error = None;
                        }
                        Err(err) => {
                            self.dl_error = Some(err);
                        }
                    }
                    ctx.request_repaint();
                }
            }
        }
        if done {
            self.dl_rx = None;
            self.dl_cancel = None;
            self.dl_done_signal = None;
            if let Some(zip_path) = auto_install_zip {
                self.start_install(ctx, zip_path);
            }
        } else if disconnected {
            // Download thread exited without sending Done (e.g. panicked):
            // unstick the UI instead of leaving it in "downloading" forever.
            self.dl_rx = None;
            self.dl_cancel = None;
            self.dl_done_signal = None;
            self.dl_error = Some("下载线程意外中断，请重试".into());
        }
    }

    /// Spawn `updater::launch_self_install` on a background thread so its
    /// synchronous extract / `--version` check cannot freeze the UI
    /// (FIX_PLAN 2.1-3). The result is polled in `poll_install` and folded
    /// back into `dl_error`; `dl_result` is kept so the 打开文件夹 /
    /// 浏览器打开 fallbacks stay available after a failure (J5).
    fn start_install(&mut self, ctx: &egui::Context, zip_path: PathBuf) {
        if self.install_rx.is_some() || self.dl_rx.is_some() {
            return;
        }
        if self.preview_mode {
            self.dl_error = Some("预览模式下不执行实际安装".into());
            return;
        }
        self.dl_error = None;
        let tag = self.info.tag.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("mi-update-install".into())
            .spawn(move || {
                let res =
                    updater::launch_self_install(&zip_path, &tag).map_err(|err| format!("{err:#}"));
                let _ = tx.send(res);
                ctx_wake.request_repaint();
            });
        match spawned {
            Ok(_) => self.install_rx = Some(rx),
            Err(_) => {
                self.dl_error = Some(
                    "无法启动后台安装线程，请点击「打开文件夹」手动解压替换，或通过浏览器重新下载"
                        .into(),
                );
            }
        }
    }

    fn poll_install(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.install_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(())) => {
                self.install_rx = None;
                // Helper script is running; close like the old synchronous
                // path did so it can replace the executable.
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
            Ok(Err(err)) => {
                self.install_rx = None;
                self.dl_error = Some(format!("自动安装失败：{err}"));
                ctx.request_repaint();
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                // Keep the spinner / 正在准备安装… state animating.
                ctx.request_repaint_after(std::time::Duration::from_millis(120));
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.install_rx = None;
                self.dl_error =
                    Some("安装线程意外中断，请重试，或点击「打开文件夹」手动解压替换".into());
                ctx.request_repaint();
            }
        }
    }
}

impl eframe::App for UpdateWindowApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        if self.native_titlebar {
            WIN_BG.to_normalized_gamma_f32()
        } else {
            egui::Rgba::TRANSPARENT.to_array()
        }
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if !self.rounded_applied && !self.native_titlebar {
            win32_window::apply_rounded_corners(frame);
            self.rounded_applied = true;
        }
        let ppp = ctx.pixels_per_point();
        let work_area = win32_window::window_work_area_logical_size(frame);
        let work_area_changed = match (self.last_work_area, work_area) {
            (Some([pw, ph]), Some([cw, ch])) => (pw - cw).abs() > 1.0 || (ph - ch).abs() > 1.0,
            (None, Some(_)) => true,
            _ => false,
        };
        if (ppp - self.last_pixels_per_point).abs() > 0.01 || work_area_changed {
            self.last_pixels_per_point = ppp;
            self.last_work_area = work_area;
            let [w, h] = clamped_window_size_for_work_area(
                [UPDATE_WIN_W, UPDATE_WIN_H],
                work_area,
                self.native_titlebar,
            );
            if (self.last_window_w - w).abs() > 1.0 || (self.last_window_h - h).abs() > 1.0 {
                self.last_window_w = w;
                self.last_window_h = h;
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(w, h)));
            }
        }
        self.poll_download(ctx);
        self.poll_install(ctx);
        log_ui_size_diag(ctx, &mut self.last_ui_size_diag, "update");
        let downloading = self.dl_rx.is_some();
        let installing = self.install_rx.is_some();

        let outer_frame = Frame::new()
            .fill(WIN_BG)
            .stroke(Stroke::new(1.0_f32, OUTER_BORDER))
            .inner_margin(Margin::same(20));

        egui::CentralPanel::default()
            .frame(outer_frame)
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let w = ui.available_width();

                // Custom draggable header matching the main app aesthetic
                let (row_rect, _) = ui.allocate_exact_size(Vec2::new(w, 32.0), Sense::hover());
                let close_rect = Rect::from_min_size(
                    Pos2::new(row_rect.right() - 28.0, row_rect.top() + 2.0),
                    Vec2::splat(28.0),
                );
                if !self.native_titlebar {
                    let drag_zone =
                        Rect::from_min_max(Pos2::ZERO, Pos2::new(ctx.screen_rect().width(), 56.0));
                    let ptr_down = ctx.input(|i| {
                        i.pointer.primary_pressed()
                            && i.pointer.press_origin().is_some_and(|p| {
                                drag_zone.contains(p) && !close_rect.expand(4.0).contains(p)
                            })
                    });
                    if ptr_down {
                        #[cfg(target_os = "windows")]
                        win32_window::begin_drag(frame);
                        #[cfg(not(target_os = "windows"))]
                        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                    }
                }
                ui.painter().text(
                    Pos2::new(row_rect.left(), row_rect.center().y),
                    Align2::LEFT_CENTER,
                    "小米互联轻量版",
                    FontId::proportional(18.0),
                    TEXT_PRIMARY,
                );
                let subtitle_right = if self.native_titlebar {
                    row_rect.right()
                } else {
                    close_rect.left() - 10.0
                };
                ui.painter().text(
                    Pos2::new(subtitle_right, row_rect.center().y + 1.0),
                    Align2::RIGHT_CENTER,
                    format!("{} · 发现新版本", self.info.tag),
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
                if !self.native_titlebar {
                    let close_resp = ui
                        .interact(close_rect, ui.id().with("upd_close"), Sense::click())
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if close_resp.hovered() {
                        ui.painter()
                            .rect_filled(close_rect, CornerRadius::same(6), BTN_SOFT_BG);
                    }
                    let c = close_rect.center();
                    let d = 4.8_f32;
                    let st = Stroke::new(
                        1.6_f32,
                        if close_resp.hovered() {
                            TEXT_PRIMARY
                        } else {
                            TEXT_MUTED
                        },
                    );
                    ui.painter().line_segment(
                        [Pos2::new(c.x - d, c.y - d), Pos2::new(c.x + d, c.y + d)],
                        st,
                    );
                    ui.painter().line_segment(
                        [Pos2::new(c.x + d, c.y - d), Pos2::new(c.x - d, c.y + d)],
                        st,
                    );
                    if close_resp.clicked() {
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                }

                ui.add_space(12.0);

                // Version banner card
                Frame::new()
                    .fill(Color32::from_rgb(239, 246, 255))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(191, 219, 254)))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("发现新版本 {}", self.info.tag))
                                    .size(16.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if !self.info.published_at.is_empty() {
                                    ui.label(
                                        RichText::new(&self.info.published_at)
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
                                }
                            });
                        });
                        ui.add_space(4.0);
                        let size_hint = self
                            .info
                            .asset
                            .as_ref()
                            .map(|a| format!("  ·  约 {}", format_bytes_mb(a.size)))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!(
                                "当前版本 v{}  →  最新版本 {}{}",
                                env!("CARGO_PKG_VERSION"),
                                self.info.tag,
                                size_hint
                            ))
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                        );
                    });

                ui.add_space(12.0);
                ui.label(
                    RichText::new("更新内容")
                        .size(12.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(6.0);

                // Release notes scrollable box — reserves exact space for the
                // cards, optional status banner, button row, and frame margins
                // so the bottom gap always matches the 20px outer padding.
                // Error and result render independently (J5), so reserve
                // space for both when both are present; estimate wrapped
                // line counts so a long error cannot push the buttons out.
                // Card heights measured from the actual layout below:
                // inner_margin 8+8, title ~18, body lines ~15-16 each,
                // plus the 10px gap after each card. Chars-per-line is
                // derived from the window width so long paths/errors wrap
                // to the same line count the reserve assumes; under-
                // reserving here is what pushed the button row flush
                // against the bottom edge after a download finished.
                let chars_per_line = ((w - 24.0) / 6.0).max(20.0);
                let error_reserve = self.dl_error.as_ref().map_or(0.0, |err| {
                    let lines = (err.chars().count() as f32 / chars_per_line)
                        .ceil()
                        .clamp(1.0, 6.0);
                    16.0 + lines * 16.0 + 10.0
                });
                let result_reserve = self.dl_result.as_ref().map_or(0.0, |res| {
                    let path_len = res.path.display().to_string().chars().count();
                    let lines = (path_len as f32 / chars_per_line).ceil().clamp(1.0, 4.0);
                    16.0 + 18.0 + lines * 15.0 + 10.0
                });
                let status_reserve = if downloading {
                    44.0 + error_reserve + result_reserve
                } else if installing {
                    34.0 + error_reserve + result_reserve
                } else {
                    error_reserve + result_reserve
                };
                // 24 (notes Frame inner_margin v) + 12 (gap) + 52 (source slider)
                // + 12 (gap) + status_reserve + 40 (button row). No extra
                // slack: the outer frame's 20px inner_margin is the bottom
                // padding, equal to the left/right/top padding.
                let reserve_bottom = 24.0 + 12.0 + 52.0 + 12.0 + status_reserve + 40.0;
                let notes_h = (ui.available_height() - reserve_bottom).max(48.0);
                Frame::new()
                    .fill(CARD_BG)
                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        egui::ScrollArea::vertical()
                            .max_height(notes_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                render_release_notes(ui, &self.info.body);
                            });
                    });

                ui.add_space(12.0);

                // Download source slider card (GitHub / 国内镜像源)
                let (scard, _) = ui.allocate_exact_size(Vec2::new(w, 52.0), Sense::hover());
                ui.painter()
                    .rect_filled(scard, CornerRadius::same(14), CARD_BG);
                ui.painter().rect_stroke(
                    scard,
                    CornerRadius::same(14),
                    Stroke::new(1.0_f32, CARD_BORDER),
                    StrokeKind::Inside,
                );
                if paint_update_source_slider(
                    ui,
                    scard,
                    14.0,
                    &mut self.config.update_source,
                    !downloading,
                ) && !self.preview_mode
                {
                    let src = self.config.update_source;
                    std::thread::spawn(move || {
                        let _ = AppConfig::save_update_source(src);
                    });
                }

                ui.add_space(12.0);

                // Progress / completion / error status
                if downloading && let Some(p) = self.dl_progress {
                    let ratio = if p.total > 0 {
                        (p.downloaded as f32 / p.total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let text = if p.total > 0 {
                        format!(
                            "正在下载… {} / {}（{}%）",
                            format_bytes_mb(p.downloaded),
                            format_bytes_mb(p.total),
                            (ratio * 100.0).round() as i32
                        )
                    } else {
                        format!("正在下载… {}", format_bytes_mb(p.downloaded))
                    };
                    ui.label(RichText::new(text).size(11.5).color(TEXT_SECONDARY));
                    ui.add_space(5.0);
                    ui.add(
                        egui::ProgressBar::new(ratio)
                            .fill(BLUE)
                            .corner_radius(CornerRadius::same(4))
                            .desired_height(8.0),
                    );
                    ui.add_space(10.0);
                }
                if installing {
                    // FIX_PLAN 2.1-3: self-install prep runs in background.
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(14.0).color(BLUE));
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("正在自动解压并启动新版…")
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                    });
                    ui.add_space(10.0);
                }
                // J5: the error card renders independently and first, so a
                // failed install is never masked by the earlier download
                // success card; both can be visible at once.
                if let Some(ref err) = self.dl_error {
                    Frame::new()
                        .fill(Color32::from_rgb(254, 242, 242))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(254, 202, 202)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(err).size(11.0).color(RED));
                        });
                    ui.add_space(10.0);
                }
                if let Some(ref res) = self.dl_result {
                    Frame::new()
                        .fill(GREEN_BG)
                        .stroke(Stroke::new(1.0_f32, GREEN_BORDER))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let title = if res.verified {
                                "✓ 下载完成，已通过 SHA-256 校验"
                            } else {
                                "✓ 下载完成（该版本未附带校验文件）"
                            };
                            ui.label(RichText::new(title).size(12.0).strong().color(GREEN_TEXT));
                            ui.label(
                                RichText::new(res.path.display().to_string())
                                    .size(10.5)
                                    .color(TEXT_SECONDARY),
                            );
                        });
                    ui.add_space(10.0);
                }

                // Bottom action row — full-width balanced & centered with cards above
                // Typed explicitly: on non-Windows nothing assigns it, and
                // an untyped `None` fails type inference there (FIX_PLAN 1.1).
                #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
                let mut install_now: Option<PathBuf> = None;
                let mut open_dir = None;
                let mut open_browser = false;
                let mut start_dl = false;
                let mut cancel_dl = false;
                let btn_h = 40.0_f32;
                let gap = 10.0_f32;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if downloading {
                        let bw = (w - gap) * 0.5;
                        if soft_button(ui, "取消下载", Vec2::new(bw, btn_h)).clicked() {
                            cancel_dl = true;
                        }
                        ui.add_space(gap);
                        if soft_button(ui, "浏览器打开", Vec2::new(bw, btn_h)).clicked() {
                            open_browser = true;
                        }
                    } else if installing {
                        // Install prep in background: no second install click,
                        // but the folder / browser fallbacks stay available.
                        let bw = (w - 16.0) / 3.0;
                        let _ = soft_button(ui, "正在准备安装…", Vec2::new(bw, btn_h));
                        ui.add_space(8.0);
                        if soft_button(ui, "打开文件夹", Vec2::new(bw, btn_h)).clicked()
                            && let Some(ref res) = self.dl_result
                        {
                            open_dir = res.path.parent().map(PathBuf::from);
                        }
                        ui.add_space(8.0);
                        if soft_button(ui, "浏览器打开", Vec2::new(bw, btn_h)).clicked() {
                            open_browser = true;
                        }
                    } else if let Some(ref res) = self.dl_result {
                        #[cfg(target_os = "windows")]
                        {
                            let bw = (w - 16.0) / 3.0;
                            let install_label = if self.dl_error.is_some() {
                                "重试安装重启"
                            } else {
                                "立即安装重启"
                            };
                            if primary_button(ui, install_label, bw, btn_h).clicked() {
                                install_now = Some(res.path.clone());
                            }
                            ui.add_space(8.0);
                            if soft_button(ui, "打开文件夹", Vec2::new(bw, btn_h)).clicked() {
                                open_dir = res.path.parent().map(PathBuf::from);
                            }
                            ui.add_space(8.0);
                            if soft_button(ui, "浏览器打开", Vec2::new(bw, btn_h)).clicked() {
                                open_browser = true;
                            }
                        }
                        #[cfg(not(target_os = "windows"))]
                        {
                            let bw = (w - gap) * 0.5;
                            if primary_button(ui, "打开文件夹", bw, btn_h).clicked() {
                                open_dir = res.path.parent().map(PathBuf::from);
                            }
                            ui.add_space(gap);
                            if soft_button(ui, "浏览器打开", Vec2::new(bw, btn_h)).clicked() {
                                open_browser = true;
                            }
                        }
                    } else if self.info.asset.is_some() {
                        let label = if self.dl_error.is_some() {
                            "重试下载"
                        } else {
                            "立即下载"
                        };
                        let bw = (w - gap) * 0.5;
                        if primary_button(ui, label, bw, btn_h).clicked() {
                            start_dl = true;
                        }
                        ui.add_space(gap);
                        if soft_button(ui, "浏览器打开", Vec2::new(bw, btn_h)).clicked() {
                            open_browser = true;
                        }
                    } else if soft_button(ui, "浏览器打开", Vec2::new(w, btn_h)).clicked() {
                        open_browser = true;
                    }
                });
                if start_dl {
                    self.start_download(ctx);
                }
                if cancel_dl && let Some(flag) = &self.dl_cancel {
                    flag.store(true, std::sync::atomic::Ordering::Release);
                }
                if open_browser {
                    let _ = open::that(&self.info.html_url);
                }
                if let Some(zip_path) = install_now {
                    // Background thread + 正在准备安装… state (FIX_PLAN 2.1-3);
                    // failures land in `dl_error` via `poll_install`.
                    self.start_install(ctx, zip_path);
                }
                if let Some(dir) = open_dir {
                    let _ = open::that(dir);
                }
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(cancel) = &self.dl_cancel {
            cancel.store(true, std::sync::atomic::Ordering::Release);
        }
        // Briefly wait for the download thread to finish `.part` cleanup
        // before the process exits; bounded so closing never hangs.
        if let Some(signal) = &self.dl_done_signal {
            let (lock, cvar) = &**signal;
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(600);
            let mut done = match lock.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            while !*done {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (guard, _timeout) = match cvar.wait_timeout(done, remaining) {
                    Ok(pair) => pair,
                    Err(poisoned) => poisoned.into_inner(),
                };
                done = guard;
            }
        }
    }
}

fn format_bytes_mb(bytes: u64) -> String {
    if bytes < 1024 * 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn render_release_notes(ui: &mut egui::Ui, body: &str) {
    let text = if body.trim().is_empty() {
        "暂无更新说明，可前往 GitHub Release 页面查看详情。"
    } else {
        body
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            ui.add_space(5.0);
            continue;
        }
        if let Some(heading) = trimmed
            .strip_prefix("### ")
            .or_else(|| trimmed.strip_prefix("## "))
            .or_else(|| trimmed.strip_prefix("# "))
        {
            ui.add_space(2.0);
            ui.label(
                RichText::new(heading.trim())
                    .size(12.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(2.0);
        } else if let Some(bullet) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            ui.label(
                RichText::new(format!("• {}", bullet.replace("**", "").replace('`', "")))
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
        } else {
            ui.label(
                RichText::new(trimmed.replace("**", ""))
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
        }
    }
}

fn paint_update_source_slider(
    ui: &mut egui::Ui,
    row: Rect,
    pad: f32,
    source: &mut UpdateSource,
    enabled: bool,
) -> bool {
    let is_mirror = *source == UpdateSource::Mirror;
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y - 7.5),
        Align2::LEFT_CENTER,
        "下载源",
        FontId::proportional(13.0),
        TEXT_PRIMARY,
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y + 9.0),
        Align2::LEFT_CENTER,
        if is_mirror {
            "当前：国内镜像源（gh-proxy.com）"
        } else {
            "当前：GitHub 官方源（github.com）"
        },
        FontId::proportional(10.6),
        TEXT_MUTED,
    );
    let track_w = 136.0_f32;
    let track_h = 28.0_f32;
    let track = Rect::from_min_size(
        Pos2::new(row.right() - pad - track_w, row.center().y - track_h * 0.5),
        Vec2::new(track_w, track_h),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let resp = ui.interact(track, ui.id().with("update_source_slider"), sense);
    let resp = if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    };
    let mut changed = false;
    if enabled && resp.clicked() {
        let next = if let Some(p) = resp.interact_pointer_pos() {
            if p.x >= track.center().x {
                UpdateSource::Mirror
            } else {
                UpdateSource::GitHub
            }
        } else if is_mirror {
            UpdateSource::GitHub
        } else {
            UpdateSource::Mirror
        };
        if next != *source {
            *source = next;
            changed = true;
        }
    }
    let now_mirror = *source == UpdateSource::Mirror;
    let t = ui.ctx().animate_bool_responsive(resp.id, now_mirror);
    ui.painter()
        .rect_filled(track, CornerRadius::same(14), STEP_TRACK_BG);
    ui.painter().rect_stroke(
        track,
        CornerRadius::same(14),
        Stroke::new(1.0_f32, CARD_BORDER),
        StrokeKind::Inside,
    );
    let thumb_w = (track_w - 6.0) * 0.5;
    let thumb_x = egui::lerp(track.left() + 3.0..=track.left() + 3.0 + thumb_w, t);
    let thumb = Rect::from_min_size(
        Pos2::new(thumb_x, track.top() + 3.0),
        Vec2::new(thumb_w, track_h - 6.0),
    );
    ui.painter().rect_filled(
        thumb,
        CornerRadius::same(11),
        if enabled { BLUE } else { TOGGLE_OFF },
    );
    ui.painter().text(
        Pos2::new(track.left() + track_w * 0.25 + 1.0, track.center().y),
        Align2::CENTER_CENTER,
        "GitHub",
        FontId::proportional(11.0),
        if now_mirror {
            TEXT_SECONDARY
        } else {
            Color32::WHITE
        },
    );
    ui.painter().text(
        Pos2::new(track.left() + track_w * 0.75 - 1.0, track.center().y),
        Align2::CENTER_CENTER,
        "国内镜像",
        FontId::proportional(11.0),
        if now_mirror {
            Color32::WHITE
        } else {
            TEXT_SECONDARY
        },
    );
    changed
}

impl eframe::App for MiApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        if self.native_titlebar {
            WIN_BG.to_normalized_gamma_f32()
        } else {
            egui::Rgba::TRANSPARENT.to_array()
        }
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if !self.rounded_applied && !self.native_titlebar {
            win32_window::apply_rounded_corners(frame);
            self.rounded_applied = true;
        }
        self.sync_dpi_window_size(ctx, frame);
        log_ui_size_diag(ctx, &mut self.last_ui_size_diag, "main");
        self.drain_events(ctx);
        if self.send_awaiting_result {
            let now = std::time::Instant::now();
            if check_send_awaiting_timeout(
                &mut self.send_awaiting_result,
                &mut self.send_awaiting_since,
                now,
            ) {
                self.logs
                    .push_back("后台仍在准备文件或等待手机确认，请稍候…".into());
                if let Some(t) = self.transfer.as_mut()
                    && !t.done
                {
                    t.status = "后台仍在准备或等待设备确认…".into();
                }
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
            } else if let Some(since) = self.send_awaiting_since {
                let rem =
                    SEND_AWAITING_TIMEOUT.saturating_sub(now.saturating_duration_since(since));
                ctx.request_repaint_after(rem.max(std::time::Duration::from_millis(80)));
            }
        }
        self.poll_diagnostics(ctx);
        self.poll_dir_exists_check(ctx);
        self.poll_updates(ctx);
        self.record_window_pos(ctx);
        if let Some(dirty_at) = self.pos_dirty_at
            && dirty_at.elapsed() >= std::time::Duration::from_millis(450)
        {
            self.persist_window_pos_sync(ctx);
        }
        if let Some(tray) = &self.tray
            && let Some(action) = tray.poll_action()
        {
            match action {
                TrayAction::ShowSend => {
                    self.window_visible
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.send_mode = SendUiMode::InApp;
                    self.navigate(ctx, Screen::SendFiles, true);
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                TrayAction::ShowHub => {
                    self.window_visible
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.navigate(ctx, Screen::Settings, true);
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                TrayAction::Quit => {
                    self.persist_window_pos_sync(ctx);
                    if let Some(d) = &self.daemon {
                        d.send_shutdown_and_flush(std::time::Duration::from_millis(800));
                    }
                    self.allow_quit = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
        let is_remote = self.daemon.as_ref().is_some_and(|d| d.is_remote_ipc);
        if ctx.input(|i| i.viewport().close_requested())
            && !self.allow_quit
            && !is_remote
            && self.config.show_tray_icon
            && self.tray.is_some()
            && self.config.setup_completed
        {
            self.window_visible
                .store(false, std::sync::atomic::Ordering::Release);
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }

        let outer_frame = Frame::new()
            .fill(WIN_BG)
            .stroke(Stroke::new(1.0_f32, OUTER_BORDER))
            .inner_margin(Margin::same(20));

        egui::CentralPanel::default()
            .frame(outer_frame)
            .show(ctx, |ui| {
                // Exact manual vertical spacing across all pages so fixed window heights never clip!
                ui.spacing_mut().item_spacing.y = 0.0;
                // Derive from the actual panel width instead of assuming
                // WIN_W, so DPI / window-size changes cannot clip or leave
                // a dead margin (FIX_PLAN 2.6-2).
                let width = ui.available_width().max(120.0);
                self.render_header(ui, ctx, frame, width);
                ui.add_space(10.0);
                match self.screen {
                    Screen::Settings => {
                        if ui.available_height() < 430.0 {
                            egui::ScrollArea::vertical()
                                .id_salt("settings_outer_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    let width = ui.available_width().max(120.0);
                                    self.render_settings(ui, ctx, width);
                                });
                        } else {
                            self.render_settings(ui, ctx, width);
                        }
                    }
                    // Login / Launch / SendFiles get an outer vertical
                    // scroll area so small logical-height screens (e.g.
                    // 1080p@175%, 768p@125%) can reach the bottom buttons
                    // instead of clipping them (FIX_PLAN 2.6-3). Settings
                    // already scrolls its cards internally.
                    Screen::Login | Screen::Launch | Screen::SendFiles => {
                        let scroll_id = match self.screen {
                            Screen::Login => "login_scroll",
                            Screen::Launch => "launch_scroll",
                            _ => "send_files_scroll",
                        };
                        egui::ScrollArea::vertical()
                            .id_salt(scroll_id)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                // Re-derive inside the scroll area so a
                                // visible scrollbar narrows the content
                                // instead of clipping its right edge.
                                let width = ui.available_width().max(120.0);
                                match self.screen {
                                    Screen::Login => self.render_login(ui, ctx, width),
                                    Screen::Launch => self.render_launch(ui, ctx, width),
                                    Screen::SendFiles => self.render_send_files(ui, ctx, width),
                                    Screen::Settings => {}
                                }
                            });
                    }
                }
            });

        self.render_modals(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if !self.preview_mode
            && self.pos_dirty_at.take().is_some()
            && let Some(pos) = self.last_outer_pos
        {
            let is_send = self.screen == Screen::SendFiles;
            let _ = AppConfig::save_window_pos(is_send, pos);
            if let Some(d) = &self.daemon {
                let _ = d.send_reliable(
                    DaemonCommand::UpdateWindowPos { is_send, pos },
                    std::time::Duration::from_millis(150),
                );
            }
        }
        // Never shut down the background daemon when closing the Settings window!
        if let Some(d) = &self.daemon
            && !d.is_remote_ipc
        {
            let _ = d.tx.try_send(DaemonCommand::Shutdown);
        }
    }
}

fn paint_tray_mode_row(ui: &mut egui::Ui, row: Rect, pad: f32, mode: &mut TrayOpenMode) -> bool {
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y - 7.5),
        Align2::LEFT_CENTER,
        "托盘打开设置方式",
        FontId::proportional(13.0),
        TEXT_PRIMARY,
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y + 9.0),
        Align2::LEFT_CENTER,
        "双击模式支持托盘右键退出；也可在设置底栏退出",
        FontId::proportional(10.6),
        TEXT_MUTED,
    );
    let track_w = 96.0_f32;
    let track_h = 26.0_f32;
    let track = Rect::from_min_size(
        Pos2::new(row.right() - pad - track_w, row.center().y - track_h * 0.5),
        Vec2::new(track_w, track_h),
    );
    let resp = ui
        .interact(track, ui.id().with("tray_open_mode_slider"), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let mut changed = false;
    if resp.clicked() {
        let clicked_right = resp
            .interact_pointer_pos()
            .is_some_and(|p| p.x >= track.center().x);
        let next = if clicked_right {
            TrayOpenMode::RightClick
        } else if resp.interact_pointer_pos().is_some() {
            TrayOpenMode::DoubleClick
        } else if *mode == TrayOpenMode::DoubleClick {
            TrayOpenMode::RightClick
        } else {
            TrayOpenMode::DoubleClick
        };
        if next != *mode {
            *mode = next;
            changed = true;
        }
    }
    let is_right = *mode == TrayOpenMode::RightClick;
    let t = ui.ctx().animate_bool_responsive(resp.id, is_right);
    ui.painter()
        .rect_filled(track, CornerRadius::same(13), STEP_TRACK_BG);
    ui.painter().rect_stroke(
        track,
        CornerRadius::same(13),
        Stroke::new(1.0_f32, CARD_BORDER),
        StrokeKind::Inside,
    );
    let thumb_w = (track_w - 6.0) * 0.5;
    let thumb_x = egui::lerp(track.left() + 3.0..=track.left() + 3.0 + thumb_w, t);
    let thumb = Rect::from_min_size(
        Pos2::new(thumb_x, track.top() + 3.0),
        Vec2::new(thumb_w, track_h - 6.0),
    );
    ui.painter()
        .rect_filled(thumb, CornerRadius::same(10), BLUE);
    ui.painter().text(
        Pos2::new(track.left() + track_w * 0.25 + 1.0, track.center().y),
        Align2::CENTER_CENTER,
        "双击",
        FontId::proportional(11.0),
        if is_right {
            TEXT_SECONDARY
        } else {
            Color32::WHITE
        },
    );
    ui.painter().text(
        Pos2::new(track.left() + track_w * 0.75 - 1.0, track.center().y),
        Align2::CENTER_CENTER,
        "右键",
        FontId::proportional(11.0),
        if is_right {
            Color32::WHITE
        } else {
            TEXT_SECONDARY
        },
    );
    changed
}

fn settings_group(ui: &mut egui::Ui, width: f32, title: &str, default_open: bool) -> bool {
    let id = ui.make_persistent_id(("settings_group", title));
    let mut open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(default_open);
    let (r, resp) = ui.allocate_exact_size(Vec2::new(width, 31.0), Sense::click());
    if resp
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
    {
        open = !open;
        ui.data_mut(|d| d.insert_temp(id, open));
    }
    ui.painter().text(
        Pos2::new(r.left() + 6.0, r.center().y),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(13.0),
        TEXT_PRIMARY,
    );
    let pos = Pos2::new(r.right() - 16.0, r.center().y);
    let dir = if open { 1.0 } else { -1.0 };
    ui.painter().line_segment(
        [
            pos + Vec2::new(-4.0, -dir * 2.0),
            pos + Vec2::new(0.0, dir * 2.0),
        ],
        Stroke::new(1.5_f32, TEXT_MUTED),
    );
    ui.painter().line_segment(
        [
            pos + Vec2::new(0.0, dir * 2.0),
            pos + Vec2::new(4.0, -dir * 2.0),
        ],
        Stroke::new(1.5_f32, TEXT_MUTED),
    );
    open
}
fn group_rows(ui: &mut egui::Ui, width: f32, count: usize) -> impl Fn(usize) -> Rect + use<> {
    let (card, _) =
        ui.allocate_exact_size(Vec2::new(width, 42.0 * count as f32 + 4.0), Sense::hover());
    ui.painter()
        .rect_filled(card, CornerRadius::same(14), CARD_BG);
    ui.painter().rect_stroke(
        card,
        CornerRadius::same(14),
        Stroke::new(1.0_f32, CARD_BORDER),
        StrokeKind::Inside,
    );
    let row = move |i: usize| {
        Rect::from_min_size(
            card.min + Vec2::new(0.0, 2.0 + i as f32 * 42.0),
            Vec2::new(width, 42.0),
        )
    };
    for i in 1..count {
        let r = row(i);
        ui.painter().line_segment(
            [
                r.left_top() + Vec2::new(14.0, 0.0),
                r.right_top() - Vec2::new(14.0, 0.0),
            ],
            Stroke::new(1.0_f32, DIVIDER),
        );
    }
    row
}

#[allow(clippy::too_many_arguments)]
fn paint_nav_row(
    ui: &mut egui::Ui,
    row: Rect,
    pad: f32,
    title: &str,
    sub: &str,
    badge: &str,
    highlight: bool,
    id: &str,
) -> bool {
    let resp = ui
        .interact(row, ui.id().with(id), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.hovered() {
        ui.painter()
            .rect_filled(row.shrink(2.0), CornerRadius::same(10), STEP_TRACK_BG);
    }
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y - 7.5),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(13.0),
        TEXT_PRIMARY,
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y + 9.0),
        Align2::LEFT_CENTER,
        sub,
        FontId::proportional(11.0),
        TEXT_MUTED,
    );
    ui.painter().text(
        Pos2::new(row.right() - pad, row.center().y),
        Align2::RIGHT_CENTER,
        format!("{badge} ›"),
        FontId::proportional(11.8),
        if highlight { BLUE_LINK } else { TEXT_SECONDARY },
    );
    resp.clicked()
}

fn paint_subpage_header(ui: &mut egui::Ui, width: f32, title: &str, back_id: &str) -> bool {
    let (hdr, _) = ui.allocate_exact_size(Vec2::new(width, 36.0), Sense::hover());
    ui.painter()
        .rect_filled(hdr, CornerRadius::same(10), CARD_BG);
    ui.painter().rect_stroke(
        hdr,
        CornerRadius::same(10),
        Stroke::new(1.0_f32, CARD_BORDER),
        StrokeKind::Inside,
    );
    let back_rect = Rect::from_min_size(
        Pos2::new(hdr.left() + 6.0, hdr.top() + 5.0),
        Vec2::new(66.0, 26.0),
    );
    let back_resp = ui
        .interact(back_rect, ui.id().with(back_id), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if back_resp.hovered() {
        ui.painter()
            .rect_filled(back_rect, CornerRadius::same(7), BTN_SOFT_HOVER);
    }
    ui.painter().text(
        back_rect.center(),
        Align2::CENTER_CENTER,
        "← 返回",
        FontId::proportional(12.2),
        BLUE_LINK,
    );
    ui.painter().text(
        hdr.center(),
        Align2::CENTER_CENTER,
        title,
        FontId::proportional(13.2),
        TEXT_PRIMARY,
    );
    back_resp.clicked()
}

fn paint_toggle_row(
    ui: &mut egui::Ui,
    row: Rect,
    pad: f32,
    title: &str,
    sub: &str,
    on: &mut bool,
    id: &str,
) -> bool {
    let toggle_w = 40.0_f32;
    let toggle_h = 22.0_f32;
    let toggle_rect = Rect::from_min_size(
        Pos2::new(
            row.right() - pad - toggle_w,
            row.center().y - toggle_h * 0.5,
        ),
        Vec2::new(toggle_w, toggle_h),
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y - 7.5),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(13.0),
        TEXT_PRIMARY,
    );
    ui.painter().text(
        Pos2::new(row.left() + pad, row.center().y + 9.0),
        Align2::LEFT_CENTER,
        sub,
        FontId::proportional(11.0),
        TEXT_MUTED,
    );

    // Entire right-hand pill + row click toggles reliably
    let resp = ui
        .interact(row, ui.id().with(id), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let mut changed = false;
    if resp.clicked() {
        *on = !*on;
        changed = true;
    }
    let how_on = ui.ctx().animate_bool_responsive(resp.id, *on);
    let fill = if *on { BLUE } else { TOGGLE_OFF };
    ui.painter()
        .rect_filled(toggle_rect, CornerRadius::same(11), fill);
    let knob_x = egui::lerp(
        toggle_rect.left() + 11.0..=toggle_rect.right() - 11.0,
        how_on,
    );
    ui.painter().circle_filled(
        Pos2::new(knob_x, toggle_rect.center().y),
        8.5,
        Color32::WHITE,
    );
    changed
}

fn primary_button(ui: &mut egui::Ui, label: &str, width: f32, height: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let fill = if resp.is_pointer_button_down_on() {
        BLUE_HOVER
    } else if resp.hovered() {
        Color32::from_rgb(20, 108, 224)
    } else {
        BLUE
    };
    ui.painter().rect_filled(rect, CornerRadius::same(12), fill);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(14.0),
        Color32::WHITE,
    );
    resp
}

fn mirror_status_row(ui: &mut egui::Ui, name: &str) -> egui::Response {
    let button = Vec2::new(78.0, 26.0);
    let width = ui.available_width();
    let text_width = (width - button.x - 10.0).max(1.0);
    let title = ui.painter().layout(
        format!("● 正在投屏：{name}"),
        FontId::proportional(12.0),
        GREEN_TEXT,
        text_width,
    );
    let hint = ui.painter().layout(
        "切换设备前，请先结束当前投屏".into(),
        FontId::proportional(11.0),
        TEXT_SECONDARY,
        text_width,
    );
    let height = title.size().y + 3.0 + hint.size().y;
    let (row, _) = ui.allocate_exact_size(Vec2::new(width, height.max(button.y)), Sense::hover());
    let text = Rect::from_min_size(row.min, Vec2::new(text_width, row.height()));
    let painter = ui.painter().with_clip_rect(text.intersect(ui.clip_rect()));
    let second = row.min + Vec2::new(0.0, title.size().y + 3.0);
    painter.galley(row.min, title, GREEN_TEXT);
    painter.galley(second, hint, TEXT_SECONDARY);
    let rect = Rect::from_center_size(
        Pos2::new(row.right() - button.x / 2.0, row.center().y),
        button,
    );
    paint_soft_button(ui, rect, "结束投屏", "stop_active_mirror")
}

fn soft_button(ui: &mut egui::Ui, label: &str, size: Vec2) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    paint_button_body(
        ui,
        rect,
        &resp,
        label,
        BTN_SOFT_BG,
        BTN_SOFT_HOVER,
        TEXT_PRIMARY,
        12.0,
    );
    resp
}

fn paint_soft_button(ui: &mut egui::Ui, rect: Rect, label: &str, id: &str) -> egui::Response {
    let resp = ui
        .interact(rect, ui.id().with(id), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    paint_button_body(
        ui,
        rect,
        &resp,
        label,
        BTN_SOFT_BG,
        BTN_SOFT_HOVER,
        TEXT_PRIMARY,
        12.0,
    );
    resp
}

fn paint_preset_button(
    ui: &mut egui::Ui,
    rect: Rect,
    label: &str,
    id: impl std::hash::Hash,
) -> egui::Response {
    let resp = ui
        .interact(rect, ui.id().with(id), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    paint_button_body(
        ui,
        rect,
        &resp,
        label,
        Color32::WHITE,
        BTN_SOFT_BG,
        TEXT_SECONDARY,
        11.0,
    );
    resp
}

#[allow(clippy::too_many_arguments)]
fn paint_button_body(
    ui: &mut egui::Ui,
    rect: Rect,
    resp: &egui::Response,
    label: &str,
    bg: Color32,
    hover_bg: Color32,
    fg: Color32,
    font_size: f32,
) {
    let fill = if resp.hovered() { hover_bg } else { bg };
    ui.painter().rect_filled(rect, CornerRadius::same(9), fill);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0_f32, CARD_BORDER),
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(font_size),
        fg,
    );
}

fn centered_link_bar(ui: &mut egui::Ui, width: f32, items: &[&str]) -> Option<usize> {
    let sep = "   ·   ";
    let font = FontId::proportional(12.0);
    let widths: Vec<f32> = items
        .iter()
        .map(|s| {
            ui.painter()
                .layout_no_wrap((*s).into(), font.clone(), TEXT_SECONDARY)
                .size()
                .x
                + 8.0
        })
        .collect();
    let sep_w = ui
        .painter()
        .layout_no_wrap(sep.into(), font.clone(), TEXT_MUTED)
        .size()
        .x;
    let total_w: f32 = widths.iter().sum::<f32>() + sep_w * items.len().saturating_sub(1) as f32;

    let (row, _) = ui.allocate_exact_size(Vec2::new(width, 22.0), Sense::hover());
    let mut x = row.center().x - total_w * 0.5;
    let mut clicked = None;
    for (i, label) in items.iter().enumerate() {
        let r = Rect::from_min_size(Pos2::new(x, row.top()), Vec2::new(widths[i], 22.0));
        let resp = ui
            .interact(r, ui.id().with(("link_bar", items[0], i)), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        let color = if resp.hovered() {
            BLUE_LINK
        } else {
            TEXT_SECONDARY
        };
        ui.painter().text(
            r.center(),
            Align2::CENTER_CENTER,
            *label,
            font.clone(),
            color,
        );
        if resp.clicked() {
            clicked = Some(i);
        }
        x += widths[i];
        if i + 1 < items.len() {
            ui.painter().text(
                Pos2::new(x + sep_w * 0.5, row.center().y),
                Align2::CENTER_CENTER,
                sep,
                font.clone(),
                Color32::from_rgb(148, 163, 184),
            );
            x += sep_w;
        }
    }
    clicked
}

fn draw_device_glyph(ui: &egui::Ui, c: Pos2, device_type: u32, fg: Color32, scale: f32) {
    let stroke = Stroke::new(1.6_f32 * scale.max(1.0), fg);
    match device_type {
        // Tablet (2)
        2 => {
            let r = Rect::from_center_size(c, Vec2::new(18.0 * scale, 14.0 * scale));
            ui.painter()
                .rect_stroke(r, CornerRadius::same(2), stroke, StrokeKind::Middle);
            ui.painter()
                .circle_filled(Pos2::new(r.right() - 2.6 * scale, c.y), 1.1 * scale, fg);
        }
        // PC / Laptop (4, 21)
        4 | 21 => {
            let screen = Rect::from_center_size(
                Pos2::new(c.x, c.y - 1.5 * scale),
                Vec2::new(16.0 * scale, 11.0 * scale),
            );
            ui.painter()
                .rect_stroke(screen, CornerRadius::same(2), stroke, StrokeKind::Middle);
            ui.painter().line_segment(
                [
                    Pos2::new(c.x - 10.0 * scale, c.y + 6.0 * scale),
                    Pos2::new(c.x + 10.0 * scale, c.y + 6.0 * scale),
                ],
                stroke,
            );
        }
        // Phone (1 or default)
        _ => {
            let r = Rect::from_center_size(c, Vec2::new(12.0 * scale, 19.0 * scale));
            ui.painter()
                .rect_stroke(r, CornerRadius::same(2), stroke, StrokeKind::Middle);
            ui.painter().line_segment(
                [
                    Pos2::new(c.x - 2.2 * scale, r.bottom() - 2.5 * scale),
                    Pos2::new(c.x + 2.2 * scale, r.bottom() - 2.5 * scale),
                ],
                stroke,
            );
        }
    }
}

fn char_display_units(ch: char) -> usize {
    if ch.is_ascii() { 1 } else { 2 }
}

/// Wraps a device orb label into up to two centered lines using half-width display units
/// (ASCII = 1, CJK/wide = 2), adding an ellipsis only when the name exceeds two lines.
fn wrap_orb_name_two_lines(s: &str, max_units_per_line: usize) -> (String, Option<String>) {
    let trimmed = s.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut line1 = String::new();
    let mut units1 = 0usize;
    let mut idx = 0usize;
    while idx < chars.len() {
        let w = char_display_units(chars[idx]);
        if units1 + w > max_units_per_line && !line1.is_empty() {
            break;
        }
        line1.push(chars[idx]);
        units1 += w;
        idx += 1;
    }
    if idx < chars.len()
        && chars[idx].is_ascii_alphanumeric()
        && let Some(prev_space) = (0..idx).rev().find(|&i| chars[i].is_whitespace())
        && prev_space > 0
        && idx - prev_space <= 6
    {
        idx = prev_space;
        line1 = chars[..idx].iter().collect();
    }
    let line1 = line1.trim_end().to_owned();
    if idx >= chars.len() {
        return (line1, None);
    }
    // Skip leading whitespace on the second line for cleaner centering.
    while idx < chars.len() && chars[idx].is_whitespace() {
        idx += 1;
    }
    if idx >= chars.len() {
        return (line1, None);
    }
    let rest = &chars[idx..];
    let rest_units: usize = rest.iter().map(|&c| char_display_units(c)).sum();
    if rest_units <= max_units_per_line {
        let line2: String = rest.iter().collect();
        return (line1, Some(line2));
    }
    let budget = max_units_per_line.saturating_sub(2);
    let mut line2 = String::new();
    let mut units2 = 0usize;
    for &ch in rest {
        let w = char_display_units(ch);
        if units2 + w > budget && !line2.is_empty() {
            break;
        }
        line2.push(ch);
        units2 += w;
    }
    line2.push('…');
    (line1, Some(line2))
}

#[allow(dead_code)]
fn draw_device_icon(ui: &egui::Ui, rect: Rect, device_type: u32, connected: bool) {
    let bg = if connected { GREEN_BG } else { STEP_TRACK_BG };
    let fg = if connected {
        GREEN_TEXT
    } else {
        TEXT_SECONDARY
    };
    ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
    draw_device_glyph(ui, rect.center(), device_type, fg, 1.0);
}

fn draw_default_avatar(ui: &egui::Ui, rect: Rect) {
    let c = rect.center();
    let rad = rect.width() * 0.5;
    ui.painter()
        .circle_filled(c, rad, Color32::from_rgb(99, 130, 246));
    ui.painter()
        .circle_filled(Pos2::new(c.x, c.y - rad * 0.16), rad * 0.30, Color32::WHITE);
    ui.painter().circle_filled(
        Pos2::new(c.x, c.y + rad * 0.56),
        rad * 0.52,
        Color32::from_rgb(241, 245, 249),
    );
}

fn make_circular_rgba(img: &image::DynamicImage, size: u32) -> Vec<u8> {
    let resized = img.resize_to_fill(size, size, image::imageops::FilterType::CatmullRom);
    let mut raw = resized.to_rgba8().into_raw();
    let center = size as f32 * 0.5;
    let r = size as f32 * 0.5 - 0.5;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 + 0.5 - center;
            let dy = y as f32 + 0.5 - center;
            let dist = (dx * dx + dy * dy).sqrt() - r;
            let a = (0.7 - dist).clamp(0.0, 1.0);
            let idx = ((y * size + x) * 4 + 3) as usize;
            raw[idx] = (raw[idx] as f32 * a) as u8;
        }
    }
    raw
}

fn build_dir_presets() -> Vec<(&'static str, PathBuf)> {
    #[cfg(target_os = "windows")]
    {
        let dl = directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(paths::default_receive_dir);
        let desk = directories::UserDirs::new()
            .and_then(|u| u.desktop_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| dl.clone());
        vec![
            ("D:\\小米互联", PathBuf::from(r"D:\小米互联服务")),
            ("下载\\接收", dl.join("MiHyperConnect")),
            ("桌面", desk),
            ("下载目录", dl),
        ]
    }
    #[cfg(not(target_os = "windows"))]
    {
        let home = directories::UserDirs::new()
            .map(|u| u.home_dir().to_path_buf())
            .unwrap_or_else(paths::data_dir);
        let dl = directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| home.join("Downloads"));
        let desk = directories::UserDirs::new()
            .and_then(|u| u.desktop_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| home.join("Desktop"));
        vec![
            ("主目录\\互传", home.join("MiHyperConnect")),
            ("下载\\接收", dl.join("MiHyperConnect")),
            ("桌面", desk),
            ("下载目录", dl),
        ]
    }
}

fn ellipsize_path(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    let tail: String = chars[chars.len() - (max_chars - 12)..].iter().collect();
    let head: String = chars[..9].iter().collect();
    format!("{head}…{tail}")
}

fn draw_demo_qr(ui: &mut egui::Ui, size: f32) {
    if let Ok(code) = qrcode::QrCode::new("https://example.com/mi-hyperconnect-demo") {
        let matrix = code.to_colors();
        let w = code.width();
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), Color32::WHITE);
        let cell = (size - 16.0) / w as f32;
        for y in 0..w {
            for x in 0..w {
                if matrix[y * w + x] == qrcode::Color::Dark {
                    let r = Rect::from_min_size(
                        Pos2::new(
                            rect.left() + 8.0 + x as f32 * cell,
                            rect.top() + 8.0 + y as f32 * cell,
                        ),
                        Vec2::splat(cell),
                    );
                    ui.painter()
                        .rect_filled(r, CornerRadius::ZERO, TEXT_PRIMARY);
                }
            }
        }
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn is_supported_font_path(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            let ext = ext.to_ascii_lowercase();
            matches!(ext.as_str(), "ttf" | "otf" | "ttc" | "otc")
        })
}

const MAX_FONTCONFIG_CJK_CANDIDATES: usize = 32;
#[cfg(not(target_os = "windows"))]
const FC_MATCH_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1800);

/// fontconfig encodes a variable-font instance in the upper 16 bits of `%{index}`
/// (`namedinstance << 16 | face_index`), while `ab_glyph` only understands a plain
/// face index inside a collection. Mask the instance off so a fontconfig hit like
/// `262146` (Noto Sans CJK SC Regular) resolves to face 2 instead of being rejected.
#[cfg_attr(target_os = "windows", allow(dead_code))]
fn normalize_fc_index(index: u32) -> u32 {
    index & 0xffff
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn parse_fc_match_output(output: &str) -> Vec<(String, u32)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in output.lines() {
        let Some((raw_path, raw_index)) = line.split_once('\t') else {
            continue;
        };
        let path = raw_path.trim();
        if path.is_empty() || !is_supported_font_path(path) {
            continue;
        }
        let Ok(index) = raw_index.trim().parse::<u32>() else {
            continue;
        };
        let index = normalize_fc_index(index);
        let key = (path.to_owned(), index);
        if seen.insert(key.clone()) {
            out.push(key);
            if out.len() >= MAX_FONTCONFIG_CJK_CANDIDATES {
                break;
            }
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
fn query_fontconfig_sorted(pattern: &str) -> Vec<(String, u32)> {
    use std::io::Read as _;
    let Ok(mut child) = std::process::Command::new("fc-match")
        .args(["-s", "-f", "%{file}\t%{index}\n", pattern])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    // Drain stdout on a worker thread so a large font list cannot deadlock the pipe buffer
    // while polling for exit under `FC_MATCH_TIMEOUT`.
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + FC_MATCH_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                tracing::warn!(
                    "fc-match -s timed out after {:?}; falling back to static CJK font paths",
                    FC_MATCH_TIMEOUT
                );
                break None;
            }
            Err(err) => {
                tracing::warn!("fc-match -s wait failed: {err}");
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let raw = reader.join().unwrap_or_default();
    let Some(status) = status else {
        return Vec::new();
    };
    if !status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&raw);
    parse_fc_match_output(&text)
}

#[cfg(not(target_os = "windows"))]
fn query_fontconfig_cjk_candidates() -> Vec<(String, u32)> {
    query_fontconfig_sorted("sans-serif:lang=zh-cn")
}

#[cfg(not(target_os = "windows"))]
fn query_fontconfig_symbol_candidates() -> Vec<(String, u32)> {
    query_fontconfig_sorted(":charset=2192")
}

fn try_load_cjk_font_bytes(bytes: Vec<u8>, index: u32) -> Option<FontData> {
    use ab_glyph::{Font as _, GlyphId};
    let font = ab_glyph::FontRef::try_from_slice_and_index(&bytes, index).ok()?;
    let gid_zh = font.glyph_id('中');
    let gid_she = font.glyph_id('设');
    if gid_zh == GlyphId(0) || gid_she == GlyphId(0) {
        return None;
    }
    // 校验字形确实能栅格化，避免选中空轮廓或仅位图字体
    font.outline_glyph(gid_zh.with_scale(16.0))?;
    let mut data = FontData::from_owned(bytes);
    data.index = index;
    Some(data)
}

fn try_load_cjk_font(path: &str, index: u32) -> Option<FontData> {
    let bytes = std::fs::read(path).ok()?;
    try_load_cjk_font_bytes(bytes, index)
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn try_load_symbol_font(path: &str, index: u32) -> Option<FontData> {
    use ab_glyph::{Font as _, GlyphId};
    let bytes = std::fs::read(path).ok()?;
    let font = ab_glyph::FontRef::try_from_slice_and_index(&bytes, index).ok()?;
    for ch in ['\u{2192}', '\u{2190}'] {
        let gid = font.glyph_id(ch);
        if gid == GlyphId(0) || font.outline_glyph(gid.with_scale(16.0)).is_none() {
            return None;
        }
    }
    let mut data = FontData::from_owned(bytes);
    data.index = index;
    Some(data)
}

fn install_light_theme_and_fonts(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.window_fill = WIN_BG;
    visuals.panel_fill = WIN_BG;
    visuals.window_stroke = Stroke::new(1.0_f32, OUTER_BORDER);
    visuals.window_corner_radius = CornerRadius::same(16);
    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.inactive.corner_radius = CornerRadius::same(9);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(9);
    visuals.widgets.active.corner_radius = CornerRadius::same(9);
    visuals.selection.bg_fill = Color32::from_rgb(191, 219, 254);
    ctx.set_visuals(visuals);
    ctx.style_mut(|s| {
        s.animation_time = 0.08;
    });

    #[cfg(target_os = "windows")]
    let candidates: Vec<(String, u32)> = {
        let mut list = vec![
            (r"C:\Windows\Fonts\MiSans-Regular.otf".to_string(), 0),
            (r"C:\Windows\Fonts\MiSans-Normal.otf".to_string(), 0),
            (r"C:\Windows\Fonts\MiSans-Regular.ttf".to_string(), 0),
        ];
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            list.push((
                format!(r"{local}\Microsoft\Windows\Fonts\MiSans-Regular.otf"),
                0,
            ));
            list.push((
                format!(r"{local}\Microsoft\Windows\Fonts\MiSans-Regular.ttf"),
                0,
            ));
        }
        list.push((r"C:\Windows\Fonts\msyh.ttc".to_string(), 0));
        list.push((r"C:\Windows\Fonts\simhei.ttf".to_string(), 0));
        list
    };
    #[cfg(not(target_os = "windows"))]
    let candidates: Vec<(String, u32)> = {
        let mut list = vec![
            (
                "/usr/share/fonts/opentype/misans/MiSans-Regular.otf".to_string(),
                0,
            ),
            (
                "/usr/share/fonts/truetype/misans/MiSans-Regular.ttf".to_string(),
                0,
            ),
            ("/usr/share/fonts/misans/MiSans-Regular.otf".to_string(), 0),
            ("/usr/share/fonts/misans/MiSans-Regular.ttf".to_string(), 0),
        ];
        // 首选 fontconfig 解析结果，覆盖各发行版/Flatpak 的字体实际路径与 face index
        list.extend(query_fontconfig_cjk_candidates());
        for (path, index) in [
            // Noto Sans CJK 的 OTC 中 index 2 为简体中文（SC）字形
            ("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 2),
            ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 2),
            ("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc", 2),
            (
                "/usr/share/fonts/google-noto-sans-cjk-fonts/NotoSansCJK-Regular.ttc",
                2,
            ),
            (
                "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
                2,
            ),
            (
                "/usr/share/fonts/adobe-source-han-sans/SourceHanSansCN-Regular.otf",
                0,
            ),
            (
                "/usr/share/fonts/adobe-source-han-sans/SourceHanSans.ttc",
                0,
            ),
            ("/usr/share/fonts/wenquanyi/wqy-zenhei/wqy-zenhei.ttc", 0),
            (
                "/usr/share/fonts/wenquanyi/wqy-microhei/wqy-microhei.ttc",
                0,
            ),
            ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
            ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
            ("/System/Library/Fonts/PingFang.ttc", 0),
        ] {
            list.push((path.to_string(), index));
        }
        list
    };

    let mut fonts = FontDefinitions::default();
    let mut loaded = false;
    for (path, index) in &candidates {
        if let Some(data) = try_load_cjk_font(path, *index) {
            tracing::info!("loaded CJK font: {path} (index={index})");
            fonts.font_data.insert("cjk".into(), Arc::new(data));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk".into());
            loaded = true;
            break;
        }
    }
    if !loaded {
        tracing::warn!("no usable CJK font found; Chinese text may render as tofu");
    }
    // egui's bundled fonts lack the arrows (U+2190/U+2192) used by wizard
    // labels; the CJK font picked above often lacks them too (e.g.
    // DroidSansFallbackFull). Append a system symbol font as a last resort.
    #[cfg(not(target_os = "windows"))]
    if loaded {
        for (path, index) in query_fontconfig_symbol_candidates() {
            if let Some(data) = try_load_symbol_font(&path, index) {
                tracing::info!("loaded symbol font: {path} (index={index})");
                fonts.font_data.insert("symbols".into(), Arc::new(data));
                fonts
                    .families
                    .entry(FontFamily::Proportional)
                    .or_default()
                    .push("symbols".into());
                fonts
                    .families
                    .entry(FontFamily::Monospace)
                    .or_default()
                    .push("symbols".into());
                break;
            }
        }
    }
    ctx.set_fonts(fonts);
}

fn read_file_capped(path: &std::path::Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size limit",
        ));
    }
    Ok(buf)
}

fn handle_send_dispatch_result(
    dispatch_ok: bool,
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    send_result_overlay: &mut Option<(bool, String, std::time::Instant)>,
    now: std::time::Instant,
) {
    if dispatch_ok {
        *send_awaiting_result = true;
        *send_awaiting_since = Some(now);
    } else {
        *send_awaiting_result = false;
        *send_awaiting_since = None;
        *send_result_overlay = Some((
            false,
            "发送请求未能送达后台服务，请稍后重试".into(),
            now + std::time::Duration::from_secs(2),
        ));
    }
}

fn handle_account_updated_send_state(
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
) {
    *send_awaiting_result = false;
    *send_awaiting_since = None;
}

fn handle_send_channel_disconnected(
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    send_result_overlay: &mut Option<(bool, String, std::time::Instant)>,
    now: std::time::Instant,
) -> bool {
    if *send_awaiting_result {
        *send_awaiting_result = false;
        *send_awaiting_since = None;
        *send_result_overlay = Some((
            false,
            "与后台服务连接已断开，请重试".into(),
            now + std::time::Duration::from_secs(2),
        ));
        true
    } else {
        *send_awaiting_since = None;
        false
    }
}

fn check_send_awaiting_timeout(
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    if *send_awaiting_result
        && send_awaiting_since
            .is_some_and(|since| now.saturating_duration_since(since) >= SEND_AWAITING_TIMEOUT)
    {
        // Do NOT falsely report failure or fake success (H-06 / M-15):
        // large file hashing or slow peer confirmation may still succeed in
        // daemon. Push the next reminder window without raising a terminal overlay.
        *send_awaiting_since = Some(now);
        true
    } else {
        false
    }
}

/// Remove exactly the files one send carried from the queue, keeping
/// anything appended while that send was in flight (FIX_PLAN 2.2).
/// Never an unconditional `clear()`.
fn remove_sent_files(send_queue: &mut Vec<PathBuf>, sending_files: &[PathBuf]) {
    send_queue.retain(|p| !sending_files.contains(p));
}

#[allow(clippy::too_many_arguments)]
fn handle_terminal_send_transfer(
    tr: &TransferSnapshot,
    on_send_screen: bool,
    send_awaiting_result: &mut bool,
    send_awaiting_since: &mut Option<std::time::Instant>,
    send_queue: &mut Vec<PathBuf>,
    sending_files: &mut Vec<PathBuf>,
    send_result_overlay: &mut Option<(bool, String, std::time::Instant)>,
    now: std::time::Instant,
) -> bool {
    if on_send_screen && *send_awaiting_result && tr.done && tr.direction.starts_with("发送") {
        *send_awaiting_result = false;
        *send_awaiting_since = None;
        let detail = if tr.failed {
            tr.status.clone()
        } else {
            tr.direction.clone()
        };
        *send_result_overlay = Some((!tr.failed, detail, now + std::time::Duration::from_secs(2)));
        if !tr.failed {
            // Only this send's snapshot leaves the queue; files added
            // during the send survive for the next one.
            remove_sent_files(send_queue, sending_files);
        }
        sending_files.clear();
        true
    } else {
        false
    }
}

/// Best-effort OS version string for the UI-size diagnostic log, resolved
/// once and cached (FIX_PLAN 2.6-5). Windows reads the registry via
/// `reg query` (no extra dependency); Linux reads `/etc/os-release`.
fn os_version_string() -> &'static str {
    static OS_VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    OS_VERSION.get_or_init(|| {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let output = std::process::Command::new("reg")
                .args([
                    "query",
                    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if let Ok(output) = output {
                let text = String::from_utf8_lossy(&output.stdout);
                let mut product = None;
                let mut display = None;
                let mut build = None;
                for line in text.lines() {
                    let mut parts = line.split_whitespace();
                    let (Some(name), Some(_kind)) = (parts.next(), parts.next()) else {
                        continue;
                    };
                    let value = parts.collect::<Vec<_>>().join(" ");
                    if value.is_empty() {
                        continue;
                    }
                    match name {
                        "ProductName" => product = Some(value),
                        "DisplayVersion" => display = Some(value),
                        "CurrentBuildNumber" => build = Some(value),
                        _ => {}
                    }
                }
                let mut segments = vec![product.unwrap_or_else(|| "Windows".into())];
                if let Some(display) = display {
                    segments.push(display);
                }
                if let Some(build) = build {
                    segments.push(format!("build {build}"));
                }
                return format!("{} ({})", segments.join(" "), std::env::consts::ARCH);
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
                for line in text.lines() {
                    if let Some(name) = line.strip_prefix("PRETTY_NAME=") {
                        let name = name.trim().trim_matches('"');
                        if !name.is_empty() {
                            return format!("{name} ({})", std::env::consts::ARCH);
                        }
                    }
                }
            }
        }
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    })
}

/// Emit one UI-size diagnostic line at startup and whenever the window
/// geometry / DPI changes, de-duplicated by signature so identical frames
/// do not spam the log (FIX_PLAN 2.6-5, for the Win10 high-DPI reports).
fn log_ui_size_diag(ctx: &egui::Context, last: &mut Option<String>, window: &'static str) {
    let (outer_rect, inner_rect) = ctx.input(|i| {
        let viewport = i.viewport();
        (viewport.outer_rect, viewport.inner_rect)
    });
    let screen_rect = ctx.screen_rect();
    let inner_size = match inner_rect {
        Some(r) => r.size(),
        None => screen_rect.size(),
    };
    let pixels_per_point = ctx.pixels_per_point();
    // Rounded signature: sub-point jitter does not count as a change.
    let outer_sig = match outer_rect {
        Some(r) => format!("{:.0}x{:.0}", r.width(), r.height()),
        None => "none".to_string(),
    };
    let signature = format!(
        "ppp={pixels_per_point:.2} screen={:.0}x{:.0} outer={outer_sig} inner={:.0}x{:.0}",
        screen_rect.width(),
        screen_rect.height(),
        inner_size.x,
        inner_size.y,
    );
    if last.as_deref() == Some(signature.as_str()) {
        return;
    }
    tracing::info!(
        window,
        pixels_per_point,
        screen_rect = ?screen_rect,
        outer_rect = ?outer_rect,
        inner_size = ?inner_size,
        os_version = os_version_string(),
        "UI size diagnostic"
    );
    *last = Some(signature);
}

/// Tracks IME composition state for the custom device-name field across frames.
/// Returns `(next_is_composing, suppress_enter_commit)`: `suppress_enter_commit`
/// is `true` while IME preedit is active OR in the exact frame IME commits/ends
/// composition, so pressing Enter to confirm IME candidates never ends editing.
fn resolve_device_name_ime_state(was_composing: bool, events: &[egui::Event]) -> (bool, bool) {
    let mut composing = was_composing;
    let mut ime_transitioned = false;
    for ev in events {
        if let egui::Event::Ime(ime) = ev {
            match ime {
                egui::ImeEvent::Preedit(text) => {
                    composing = !text.is_empty();
                    ime_transitioned = true;
                }
                egui::ImeEvent::Commit(_) => {
                    composing = false;
                    ime_transitioned = true;
                }
                egui::ImeEvent::Disabled => {
                    composing = false;
                    ime_transitioned = true;
                }
                egui::ImeEvent::Enabled => {}
            }
        }
    }
    let suppress_enter = was_composing || composing || ime_transitioned;
    (composing, suppress_enter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_mirror_row_reserves_button_and_wraps() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                for width in [226.0, 380.0, 480.0] {
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        let left = ui.cursor().left();
                        let y = ui.cursor().top();
                        let short = mirror_status_row(ui, "今川金的Xiaomi 17 Pro");
                        let next = ui.cursor().top();
                        let long = ui
                            .push_id("long", |ui| {
                                mirror_status_row(ui, &"Xiaomi 17 Pro ".repeat(12))
                            })
                            .inner;
                        assert!(ui.cursor().top() - next > next - y);
                        for button in [short, long] {
                            assert!((button.rect.right() - left - width).abs() < 1.0);
                            assert!(button.rect.width() >= 77.0);
                        }
                    });
                }
            });
        });
    }

    fn sample_send_transfer(failed: bool) -> TransferSnapshot {
        TransferSnapshot {
            direction: "发送 → Xiaomi Pad".into(),
            filename: "report.pdf".into(),
            transferred: if failed { 10 } else { 100 },
            total: 100,
            status: if failed {
                "连接中断".into()
            } else {
                "已完成".into()
            },
            done: true,
            failed,
            show_popup: true,
        }
    }

    #[test]
    fn send_dispatch_failure_keeps_queue_and_sets_error_overlay() {
        let mut awaiting = false;
        let mut since = None;
        let queue = vec![PathBuf::from("keep.pdf")];
        let mut overlay = None;
        let now = std::time::Instant::now();

        handle_send_dispatch_result(false, &mut awaiting, &mut since, &mut overlay, now);
        assert!(!awaiting);
        assert!(since.is_none());
        assert_eq!(queue, vec![PathBuf::from("keep.pdf")]);
        let Some((ok, ref detail, _)) = overlay else {
            panic!("expected error overlay on try_send failure");
        };
        assert!(!ok);
        assert!(!detail.is_empty());

        handle_send_dispatch_result(true, &mut awaiting, &mut since, &mut overlay, now);
        assert!(awaiting);
        assert_eq!(since, Some(now));
        assert_eq!(queue, vec![PathBuf::from("keep.pdf")]);
    }

    #[test]
    fn send_awaiting_resets_on_timeout_and_disconnect_preserving_queue() {
        let queue = [PathBuf::from("report.pdf")];
        let t0 = std::time::Instant::now();
        let mut awaiting = true;
        let mut since = Some(t0);
        let mut overlay = None;

        assert!(!check_send_awaiting_timeout(
            &mut awaiting,
            &mut since,
            t0 + std::time::Duration::from_secs(59),
        ));
        assert!(awaiting);
        assert!(check_send_awaiting_timeout(
            &mut awaiting,
            &mut since,
            t0 + SEND_AWAITING_TIMEOUT,
        ));
        // H-06 / M-15: 60s timeout pushes the reminder window without falsely
        // reporting failure OR fake success (`overlay` stays `None`).
        assert!(awaiting);
        assert_eq!(since, Some(t0 + SEND_AWAITING_TIMEOUT));
        assert!(overlay.is_none());
        assert_eq!(queue.len(), 1);

        awaiting = true;
        since = Some(t0);
        overlay = None;
        assert!(handle_send_channel_disconnected(
            &mut awaiting,
            &mut since,
            &mut overlay,
            t0 + std::time::Duration::from_secs(1),
        ));
        assert!(!awaiting);
        assert!(since.is_none());
        assert!(matches!(overlay, Some((false, _, _))));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn account_updated_resets_send_awaiting_result() {
        let mut awaiting = true;
        let mut since = Some(std::time::Instant::now());
        handle_account_updated_send_state(&mut awaiting, &mut since);
        assert!(!awaiting);
        assert!(since.is_none());
    }

    #[test]
    fn failed_send_transfer_preserves_queue_while_success_removes_sent_snapshot() {
        let mut awaiting = true;
        let mut since = Some(std::time::Instant::now());
        let mut queue = vec![PathBuf::from("a.pdf"), PathBuf::from("b.jpg")];
        let mut sending = queue.clone();
        let mut overlay = None;
        let now = std::time::Instant::now();

        assert!(handle_terminal_send_transfer(
            &sample_send_transfer(true),
            true,
            &mut awaiting,
            &mut since,
            &mut queue,
            &mut sending,
            &mut overlay,
            now,
        ));
        assert!(!awaiting);
        assert!(since.is_none());
        assert_eq!(queue.len(), 2);
        assert!(sending.is_empty());
        assert!(matches!(overlay, Some((false, _, _))));

        awaiting = true;
        since = Some(now);
        sending = queue.clone();
        assert!(handle_terminal_send_transfer(
            &sample_send_transfer(false),
            true,
            &mut awaiting,
            &mut since,
            &mut queue,
            &mut sending,
            &mut overlay,
            now,
        ));
        assert!(!awaiting);
        assert!(since.is_none());
        assert!(queue.is_empty());
        assert!(sending.is_empty());
        assert!(matches!(overlay, Some((true, _, _))));
    }

    #[test]
    fn files_added_during_send_survive_success_terminal_state() {
        // FIX_PLAN 2.2: the send carried a.pdf + b.jpg; c.zip was appended
        // while it was in flight and must not be swallowed on success.
        let mut awaiting = true;
        let mut since = Some(std::time::Instant::now());
        let mut queue = vec![
            PathBuf::from("a.pdf"),
            PathBuf::from("b.jpg"),
            PathBuf::from("c.zip"),
        ];
        let mut sending = vec![PathBuf::from("a.pdf"), PathBuf::from("b.jpg")];
        let mut overlay = None;
        let now = std::time::Instant::now();

        assert!(handle_terminal_send_transfer(
            &sample_send_transfer(false),
            true,
            &mut awaiting,
            &mut since,
            &mut queue,
            &mut sending,
            &mut overlay,
            now,
        ));
        assert_eq!(queue, vec![PathBuf::from("c.zip")]);
        assert!(sending.is_empty());

        // The pure helper itself: retain-only, never clear.
        let mut queue = vec![PathBuf::from("x.pdf"), PathBuf::from("y.pdf")];
        remove_sent_files(&mut queue, &[PathBuf::from("x.pdf")]);
        assert_eq!(queue, vec![PathBuf::from("y.pdf")]);
        remove_sent_files(&mut queue, &[]);
        assert_eq!(queue, vec![PathBuf::from("y.pdf")]);
    }

    #[test]
    fn read_file_capped_enforces_size_limit() {
        let path = std::env::temp_dir().join(format!("mhc-cap-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, b"0123456789").unwrap();
        assert_eq!(read_file_capped(&path, 10).unwrap(), b"0123456789");
        assert!(read_file_capped(&path, 9).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn clamped_window_size_adapts_across_dpi_work_areas() {
        // Unknown work area keeps desired size unchanged.
        assert_eq!(
            clamped_window_size_for_work_area([WIN_W, WIN_H_SETTINGS], None, false),
            [WIN_W, WIN_H_SETTINGS]
        );
        // 1080p @ 100% (work area ~1920x1040): fits without clamping.
        assert_eq!(
            clamped_window_size_for_work_area(
                [WIN_W, WIN_H_SETTINGS],
                Some([1920.0, 1040.0]),
                false
            ),
            [WIN_W, WIN_H_SETTINGS]
        );
        // 1080p @ 150% (work area ~1280x693): clamps height to work_h - 24 (or -64 with native titlebar).
        assert_eq!(
            clamped_window_size_for_work_area(
                [WIN_W, WIN_H_SETTINGS],
                Some([1280.0, 693.0]),
                false
            ),
            [WIN_W, 669.0]
        );
        assert_eq!(
            clamped_window_size_for_work_area([WIN_W, WIN_H_SETTINGS], Some([1280.0, 693.0]), true),
            [WIN_W, 629.0]
        );
        // 1080p @ 250% or tiny logical viewport (work area 420x400): clamps both axes.
        assert_eq!(
            clamped_window_size_for_work_area([WIN_W, WIN_H_LOGIN], Some([420.0, 400.0]), false),
            [396.0, 384.0]
        );
    }

    #[test]
    fn parse_fc_match_output_filters_invalid_and_deduplicates() {
        let raw = "\
/usr/share/fonts/SF-Pro/SF-Pro-Text-Regular.otf\t0
/usr/share/fonts/wenquanyi/wenquanyi_11pt.pcf\t0
/usr/share/fonts/wenquanyi/wenquanyi_11pt.pcf.gz\t0
malformed-line
/usr/share/fonts/PingFang/PingFang.ttc\tnotanumber
/usr/share/fonts/PingFang/PingFang.ttc\t2
/usr/share/fonts/PingFang/PingFang.ttc\t2
/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.TTC\t1
";
        let parsed = parse_fc_match_output(raw);
        assert_eq!(
            parsed,
            vec![
                ("/usr/share/fonts/SF-Pro/SF-Pro-Text-Regular.otf".into(), 0),
                ("/usr/share/fonts/PingFang/PingFang.ttc".into(), 2),
                (
                    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.TTC".into(),
                    1
                ),
            ]
        );

        let mut many = String::new();
        for i in 0..64u32 {
            many.push_str(&format!("/usr/share/fonts/font-{i}.ttf\t{i}\n"));
            // Duplicate immediately after to verify dedup runs before the cap.
            many.push_str(&format!("/usr/share/fonts/font-{i}.ttf\t{i}\n"));
        }
        let capped = parse_fc_match_output(&many);
        assert_eq!(capped.len(), MAX_FONTCONFIG_CJK_CANDIDATES);
        assert_eq!(capped[0], ("/usr/share/fonts/font-0.ttf".into(), 0));
        assert_eq!(
            capped[MAX_FONTCONFIG_CJK_CANDIDATES - 1],
            (
                format!(
                    "/usr/share/fonts/font-{}.ttf",
                    MAX_FONTCONFIG_CJK_CANDIDATES - 1
                ),
                (MAX_FONTCONFIG_CJK_CANDIDATES - 1) as u32
            )
        );
    }

    #[test]
    fn normalize_fc_index_strips_variable_font_instance_bits() {
        // Noto Sans CJK SC Regular: namedinstance 4, face 2 -> 262146.
        assert_eq!(normalize_fc_index(262146), 2);
        assert_eq!(normalize_fc_index(262144), 0);
        assert_eq!(normalize_fc_index(131073), 1);
        // Plain collection indices (no instance bits) pass through unchanged.
        assert_eq!(normalize_fc_index(2), 2);
        assert_eq!(normalize_fc_index(0), 0);
    }

    #[test]
    fn try_load_cjk_font_bytes_rejects_invalid_data() {
        assert!(try_load_cjk_font_bytes(Vec::new(), 0).is_none());
        assert!(try_load_cjk_font_bytes(b"not a font".to_vec(), 0).is_none());
    }

    #[test]
    fn device_name_ime_state_suppresses_enter_during_composition_and_commit() {
        // Plain Enter with no IME: commits immediately.
        assert_eq!(resolve_device_name_ime_state(false, &[]), (false, false));

        // Active IME preedit: stays composing and suppresses Enter.
        let (composing, suppress) = resolve_device_name_ime_state(
            false,
            &[egui::Event::Ime(egui::ImeEvent::Preedit("xiaomi".into()))],
        );
        assert!(composing);
        assert!(suppress);

        // Same-frame Commit + Enter: composition ends, but Enter is still suppressed
        // because it confirmed the IME text rather than finishing device-name edit.
        let (composing, suppress) = resolve_device_name_ime_state(
            composing,
            &[egui::Event::Ime(egui::ImeEvent::Commit("小米".into()))],
        );
        assert!(!composing);
        assert!(suppress);

        // Next frame after IME commit: Enter now finishes device-name editing.
        assert_eq!(
            resolve_device_name_ime_state(composing, &[]),
            (false, false)
        );
    }

    #[test]
    fn wrap_orb_name_two_lines_splits_long_cjk_and_ascii_cleanly() {
        assert_eq!(
            wrap_orb_name_two_lines("Xiaomi 14", 16),
            ("Xiaomi 14".into(), None)
        );
        let (l1, l2) = wrap_orb_name_two_lines("示例者的Xiaomi 17 Pro", 16);
        assert_eq!(l1, "示例者的Xiaomi");
        assert_eq!(l2.as_deref(), Some("17 Pro"));

        let (p1, p2) = wrap_orb_name_two_lines("示例用户我的平板7S Pro", 16);
        assert_eq!(p1, "示例用户我的平板");
        assert_eq!(p2.as_deref(), Some("7S Pro"));

        let (_, overflow) = wrap_orb_name_two_lines("这是一台非常非常非常非常长的设备名称测试", 16);
        assert!(overflow.unwrap().ends_with('…'));
    }
}
