#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod autostart;
mod daemon;
mod diagnostics;
mod firewall;
mod icon;
mod ipc;
mod popup_win32;
mod shell_menu;
mod single_instance;
mod tray;
mod ui;
mod win32_window;

use anyhow::Result;
use clap::Parser;
use daemon::{DaemonCommand, DaemonEvent};
use mi_core::{AccountStore, AppConfig, discovery, paths};
use std::{path::PathBuf, sync::Arc, time::Duration};
use ui::{MiApp, Screen, SendUiMode};

#[derive(Parser, Debug)]
#[command(
    name = "mi-hyperconnect",
    version,
    about = "Mi HyperConnect Lite (Rust Edition)"
)]
struct Cli {
    /// Run lightweight background host (daemon + tray + native popups, ~22 MB RAM).
    #[arg(long)]
    daemon: bool,

    /// Open Settings / Feature Hub GUI attached to the running background daemon.
    #[arg(long)]
    settings: bool,

    /// Open the Light-Mode Send Files window, optionally preloaded with files/folders.
    #[arg(long, num_args = 0..)]
    send_ui: Option<Vec<PathBuf>>,

    /// Print status, active account, and discovered LAN Xiaomi devices.
    #[arg(long)]
    status: bool,

    /// Scan nearby Xiaomi Lyra BLE devices for SECS seconds (non-LAN discovery test).
    #[arg(long)]
    ble_scan: Option<u64>,

    /// Send one or more files directly to the first discovered Xiaomi device (headless CLI).
    #[arg(long, num_args = 1..)]
    send: Vec<PathBuf>,

    /// Open the standalone Light-Mode Update window (spawned when a newer release is found).
    #[arg(long)]
    update_ui: bool,

    /// Internal path to a transient release payload JSON inside the app data directory.
    #[arg(long)]
    update_payload: Option<PathBuf>,

    /// Print detailed version including short Git commit SHA.
    #[arg(long)]
    version_verbose: bool,

    /// Open directly on step 1..7 with synthetic demo preview data (6 = right-click Send UI, 7 = update window).
    #[arg(long)]
    preview_step: Option<u8>,

    /// Internal elevated helper: write local-subnet Windows Firewall inbound rules via COM API and exit.
    #[arg(long, hide = true)]
    configure_firewall: bool,

    /// Internal elevated helper: pre-created UTF-8 file path to record COM failure details.
    #[arg(long, hide = true)]
    configure_firewall_err: Option<std::path::PathBuf>,
}

fn main() -> Result<()> {
    win32_window::enable_dpi_awareness();
    let cli = Cli::parse();
    if cli.configure_firewall {
        match firewall::apply_firewall_rules_elevated() {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                if let Some(ref path) = cli.configure_firewall_err {
                    firewall::write_elevated_error_file(path, &err);
                }
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
    }
    // Attach parent console ONLY for CLI commands in Windows Release builds (fixes AUDIT 3.3).
    let is_cli =
        cli.status || cli.ble_scan.is_some() || !cli.send.is_empty() || cli.version_verbose;
    if is_cli {
        win32_window::attach_parent_console();
    }
    if cli.version_verbose {
        let sha = option_env!("MI_HC_BUILD_SHA").unwrap_or("unknown");
        println!("mi-hyperconnect {} ({sha})", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // Use distinct log files per GUI window mode so concurrent Settings,
    // SendFiles, and Update windows never contend on `ui.log` rotation (M-22).
    let log_role = if is_cli {
        "cli"
    } else if cli.daemon {
        "daemon"
    } else if cli.send_ui.is_some() {
        "ui-send"
    } else if cli.update_ui {
        "ui-update"
    } else {
        "ui"
    };
    let config = if cli.preview_step.is_none() {
        paths::ensure_trusted_app_dirs()?;
        mi_core::common::logging::init_logging_for(log_role, "info");
        AppConfig::load()
    } else {
        mi_core::common::logging::init_logging_for(log_role, "info");
        AppConfig {
            device_name: "我的Windows电脑".into(),
            receive_dir: if cfg!(windows) {
                PathBuf::from(r"C:\Users\Demo\Downloads\MiHyperConnect")
            } else {
                PathBuf::from("/home/demo/Downloads/MiHyperConnect")
            },
            ..AppConfig::default()
        }
    };

    if let Some(secs) = cli.ble_scan {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async move {
            let store = AccountStore::default_store();
            let uid = store
                .active_record()
                .ok()
                .flatten()
                .map(|a| a.user_id)
                .unwrap_or_default();
            let dur = Duration::from_secs(secs.clamp(2, 60));
            println!(
                "Scanning nearby Xiaomi Lyra BLE devices for {}s (account filter={})...",
                dur.as_secs(),
                if uid.is_empty() { "none" } else { "active" }
            );
            let (watcher, mut rx) = mi_core::ble::BleWatcher::start(&uid)?;
            let mut seen = std::collections::BTreeMap::<String, mi_core::ble::BleDevice>::new();
            let deadline = tokio::time::Instant::now() + dur;
            let mut diag_tick = tokio::time::interval(Duration::from_secs(2));
            diag_tick.tick().await;
            let mut cycled = false;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => break,
                    _ = diag_tick.tick() => {
                        let st = watcher.stats();
                        println!(
                            "  [tick] status={:?} ext={} stopped={} raw_ads={} lyra_ads={} restarts={}",
                            st.status_code, st.allow_extended, st.stopped, st.raw_ads, st.lyra_ads, st.restarts
                        );
                        if !cycled && st.raw_ads == 0 {
                            cycled = true;
                            println!("  [tick] raw_ads=0, cycling watcher with ext toggle...");
                            if let Err(err) = watcher.restart(true) {
                                println!("  [tick] restart error: {err:#}");
                            }
                        }
                    }
                    ev = rx.recv() => match ev {
                        Some(mi_core::ble::BleEvent::Upsert(dev)) => {
                            let is_new = !seen.contains_key(&dev.address);
                            if is_new {
                                println!(
                                    "  + {} ({}) uuid=0x{:04X} type={} rssi={:?} same_account={:?}",
                                    dev.name,
                                    dev.address,
                                    dev.service_uuid,
                                    dev.advertisement.device_type,
                                    dev.rssi,
                                    dev.advertisement.same_account
                                );
                            }
                            seen.insert(dev.address.clone(), dev);
                        }
                        Some(mi_core::ble::BleEvent::Removed { .. }) => {}
                        None => break,
                    }
                }
            }
            let st = watcher.stats();
            println!(
                "BLE summary: status={:?} ext={} raw_ads={} lyra_ads={} restarts={} found={}",
                st.status_code, st.allow_extended, st.raw_ads, st.lyra_ads, st.restarts, seen.len()
            );
            Ok::<(), anyhow::Error>(())
        })?;
        return Ok(());
    }

    if cli.status {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async move {
            let store = AccountStore::default_store();
            let active = store.active_record().ok().flatten();
            println!("Config file : {}", paths::config_file().display());
            println!("Receive dir : {}", config.receive_dir.display());
            println!("Clipboard   : {}", config.clipboard_sync_enabled);
            println!("Clip Popup  : {}", config.show_clipboard_popup);
            println!("Shell Menu  : {}", config.show_shell_menu);
            println!(
                "Account     : {}",
                active
                    .map(|a| format!("{} ({})", a.display_name(), a.profile.label()))
                    .unwrap_or_else(|| "not logged in".into())
            );
            let found = discovery::discover_all(Duration::from_secs(3))
                .await
                .unwrap_or_default();
            println!("LAN devices : {}", found.len());
            for ep in found {
                println!("  - {} ({}:{})", ep.name, ep.ip, ep.port);
            }
        });
        return Ok(());
    }

    if !cli.send.is_empty() {
        let rt = tokio::runtime::Runtime::new()?;
        let files = daemon::expand_send_paths(cli.send);
        rt.block_on(async move {
            anyhow::ensure!(!files.is_empty(), "未找到可发送的常规文件");
            let store = AccountStore::default_store();
            let Some((_, account)) = store.load_active().await? else {
                anyhow::bail!("请先登录小米账号（运行 GUI 完成扫码登录）");
            };
            let found = discovery::discover_all(Duration::from_secs(4)).await?;
            let Some(ep) = found.into_iter().next() else {
                anyhow::bail!("未在局域网发现小米设备");
            };
            let cli_device_name = config.device_name.clone();
            let sess = mi_core::Session::connect(
                &account,
                &ep,
                mi_core::ConnectOptions {
                    device_name: config.device_name,
                    prefer_p2p_upgrade: config.high_speed_transfer,
                    ..Default::default()
                },
            )
            .await?;
            let mishare = mi_core::mishare::MiShare::new(sess.clone(), cli_device_name);
            let task = mishare.send_files(files);
            let summary = task.wait().await?;
            let _ = sess.close().await;
            println!(
                "Sent {} files ({} bytes)",
                summary.files.len(),
                summary.bytes
            );
            Ok::<_, anyhow::Error>(())
        })?;
        return Ok(());
    }

    if cli.daemon {
        run_daemon_host(config);
        return Ok(());
    }

    // Dedicated Send Files window (Explorer right-click / SendTo / tray).
    if let Some(files) = cli.send_ui {
        let Some(_send_guard) = single_instance::acquire_send() else {
            // Coalesce multi-select Explorer invocations into the single open Send Window.
            let _ = win32_window::focus_existing_window_by_title("发送文件 · 小米互联轻量版");
            let _ = ipc::ping_existing_send(&files);
            return Ok(());
        };
        let send_mode = if files.is_empty() {
            SendUiMode::InApp
        } else {
            SendUiMode::ContextMenu
        };
        return open_gui(
            config,
            Screen::SendFiles,
            None,
            files,
            send_mode,
            _send_guard,
        );
    }

    if cli.update_ui {
        let Some(_update_guard) = single_instance::acquire_update() else {
            let _ = win32_window::focus_existing_window_by_title("发现新版本 · 小米互联轻量版");
            return Ok(());
        };
        let info = cli
            .update_payload
            .as_deref()
            .and_then(ui::load_update_payload)
            .or_else(|| {
                let rt = tokio::runtime::Runtime::new().ok()?;
                match rt.block_on(mi_core::updater::check_for_updates(
                    env!("CARGO_PKG_VERSION"),
                    config.update_source,
                )) {
                    Ok(mi_core::updater::CheckOutcome::UpdateAvailable(found)) => Some(found),
                    _ => None,
                }
            });
        let Some(info) = info else {
            tracing::info!("no update payload or newer release available; exiting --update-ui");
            return Ok(());
        };
        return open_update_gui(config, info, false);
    }

    if cli.preview_step == Some(7) {
        return open_update_gui(config, ui::demo_release_info(), true);
    }

    // Normal launch / --settings: single settings window instance.
    if cli.preview_step.is_none() {
        // If an older version's daemon/tray is still running, shut it down and clean up its exe
        // before acquiring the settings lock so the newly launched binary fully takes over.
        let _ = ipc::takeover_older_daemon_if_needed();
        let Some(_settings_guard) = single_instance::acquire_settings() else {
            let _ = win32_window::focus_existing_window_by_title("小米互联轻量版");
            let _ = ipc::ping_existing_show();
            return Ok(());
        };
        let initial_screen = if cli.settings || config.setup_completed {
            Screen::Settings
        } else {
            Screen::Login
        };
        open_gui(
            config,
            initial_screen,
            None,
            Vec::new(),
            SendUiMode::InApp,
            _settings_guard,
        )
    } else {
        let initial_screen = match cli.preview_step {
            Some(1) => Screen::Login,
            Some(2) | Some(4) | Some(7) => Screen::Settings,
            Some(3) => Screen::Launch,
            Some(5) | Some(6) | Some(8) => Screen::SendFiles,
            _ => Screen::Settings,
        };
        let dummy = single_instance::acquire_settings();
        let demo_files = match cli.preview_step {
            Some(5) => vec![PathBuf::from("报告文档.pdf"), PathBuf::from("照片合影.jpg")],
            Some(6) => vec![PathBuf::from("报告文档.pdf")],
            _ => Vec::new(),
        };
        let mode = if cli.preview_step == Some(6) {
            SendUiMode::ContextMenu
        } else {
            SendUiMode::InApp
        };
        open_gui(
            config,
            initial_screen,
            cli.preview_step,
            demo_files,
            mode,
            dummy,
        )
    }
}

fn open_gui(
    config: AppConfig,
    initial_screen: Screen,
    preview_step: Option<u8>,
    initial_send_files: Vec<PathBuf>,
    send_mode: SendUiMode,
    _guard: impl Send + 'static,
) -> Result<()> {
    let title = if initial_screen == Screen::SendFiles {
        "发送文件 · 小米互联轻量版"
    } else {
        "小米互联轻量版"
    };
    let native_titlebar = ui::should_use_native_titlebar(&config);
    let [win_w, win_h] = ui::clamped_window_size(
        [
            ui::WIN_W,
            match initial_screen {
                Screen::SendFiles => send_mode.window_height(),
                other => other.window_height(),
            },
        ],
        native_titlebar,
    );
    let saved_pos = if initial_screen == Screen::SendFiles {
        config.send_window_pos
    } else {
        config.settings_window_pos
    };
    let valid_pos =
        saved_pos.and_then(|p| win32_window::clamp_pos_to_virtual_screen(p, win_w, win_h));
    let (rgba, iw, ih) = icon::build_brand_rgba(64);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([win_w, win_h])
        .with_resizable(false)
        .with_decorations(native_titlebar)
        .with_drag_and_drop(true)
        .with_icon(egui::IconData {
            rgba,
            width: iw,
            height: ih,
        })
        .with_title(title);
    if !native_titlebar {
        // Transparent borderless viewport avoids winit 0.30's Win10 WM_NCCALCSIZE
        // rendering/cursor offset on affected GPU drivers (#5).
        viewport = viewport.with_transparent(true);
    }
    if let Some([x, y]) = valid_pos {
        viewport = viewport.with_position([x, y]);
    }
    let renderers = [eframe::Renderer::Wgpu, eframe::Renderer::Glow];
    let mut last_error = String::new();
    for renderer in renderers {
        let options = native_options_for(renderer, viewport.clone());
        let config = config.clone();
        let initial_send_files = initial_send_files.clone();
        let result = eframe::run_native(
            title,
            options,
            Box::new(move |cc| {
                Ok(Box::new(MiApp::new(
                    cc,
                    config,
                    initial_screen,
                    preview_step,
                    initial_send_files,
                    send_mode,
                )))
            }),
        );
        match result {
            Ok(()) => return Ok(()),
            Err(err) => {
                tracing::warn!("GUI renderer {renderer} failed: {err}");
                last_error = err.to_string();
                if renderer == eframe::Renderer::Wgpu {
                    tracing::info!("retrying GUI with OpenGL (glow) fallback");
                }
            }
        }
    }
    Err(anyhow::anyhow!("eframe error: {last_error}"))
}

/// Builds eframe options for the requested renderer. The Direct3D 12 (wgpu)
/// attempt is pinned to the DX12 backend so the OpenGL fallback only kicks in
/// when DX12 adapter/surface creation actually fails.
fn native_options_for(
    renderer: eframe::Renderer,
    viewport: egui::ViewportBuilder,
) -> eframe::NativeOptions {
    let mut options = eframe::NativeOptions {
        viewport,
        renderer,
        ..Default::default()
    };
    if renderer == eframe::Renderer::Wgpu {
        let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::default();
        setup.instance_descriptor.backends = wgpu::Backends::DX12;
        options.wgpu_options.wgpu_setup = eframe::egui_wgpu::WgpuSetup::CreateNew(setup);
    }
    options
}

fn open_update_gui(
    config: AppConfig,
    info: mi_core::updater::ReleaseInfo,
    preview_mode: bool,
) -> Result<()> {
    let title = "发现新版本 · 小米互联轻量版";
    let (rgba, iw, ih) = icon::build_brand_rgba(64);
    let native_titlebar = ui::should_use_native_titlebar(&config);
    let [win_w, win_h] =
        ui::clamped_window_size([ui::UPDATE_WIN_W, ui::UPDATE_WIN_H], native_titlebar);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([win_w, win_h])
        .with_resizable(false)
        .with_decorations(native_titlebar)
        .with_icon(egui::IconData {
            rgba,
            width: iw,
            height: ih,
        })
        .with_title(title);
    if !native_titlebar {
        viewport = viewport.with_transparent(true);
    }
    let renderers = [eframe::Renderer::Wgpu, eframe::Renderer::Glow];
    let mut last_error = String::new();
    for renderer in renderers {
        let options = native_options_for(renderer, viewport.clone());
        let config = config.clone();
        let info = info.clone();
        let result = eframe::run_native(
            title,
            options,
            Box::new(move |cc| {
                Ok(Box::new(ui::UpdateWindowApp::new(
                    cc,
                    config,
                    info,
                    preview_mode,
                )))
            }),
        );
        match result {
            Ok(()) => return Ok(()),
            Err(err) => {
                tracing::warn!("GUI renderer {renderer} failed: {err}");
                last_error = err.to_string();
                if renderer == eframe::Renderer::Wgpu {
                    tracing::info!("retrying update window with OpenGL (glow) fallback");
                }
            }
        }
    }
    Err(anyhow::anyhow!("eframe update window error: {last_error}"))
}

/// True lightweight background host (~22 MB RAM):
/// single-instance mutex + multi-device Tokio daemon + IPC server + Win32 tray + crisp rounded popups.
fn run_daemon_host(config: AppConfig) {
    let _ = ipc::takeover_older_daemon_if_needed();
    let Some(_daemon_guard) = single_instance::acquire_daemon() else {
        tracing::info!("daemon already running; exiting duplicate instance");
        return;
    };
    // Only the winning primary daemon instance updates shell menu entries (M-24);
    // `reconcile_autostart` already runs inside `spawn_daemon_with_sink`.
    shell_menu::ensure_registered(config.show_shell_menu);

    let initial_show_tray = config.show_tray_icon;
    let initial_tray_mode = config.tray_open_mode;
    let popup_tx = popup_win32::spawn_popup_thread();
    let (tray_state_tx, tray_state_rx) =
        std::sync::mpsc::channel::<(bool, mi_core::config::TrayOpenMode)>();
    let (ipc_bcast_tx, _) = tokio::sync::broadcast::channel::<DaemonEvent>(128);
    let snapshot = Arc::new(std::sync::Mutex::new(ipc::DaemonSnapshot::default()));
    let shutdown_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let bcast_ev = ipc_bcast_tx.clone();
    let snap_ev = snapshot.clone();
    let popup_ev = popup_tx.clone();
    let popup_confirm = popup_tx.clone();
    let tray_state_ev = tray_state_tx.clone();

    let confirm_fn = popup_win32::make_confirm_offer_fn(popup_confirm);

    // `run_startup_cleanup = true` is safe only because `acquire_daemon()` succeeded above.
    let handle = daemon::spawn_daemon_with_sink(
        config.clone(),
        true,
        move |ev: &DaemonEvent| {
            {
                let mut g = snap_ev.lock().unwrap_or_else(|e| e.into_inner());
                g.apply(ev);
            }
            let _ = bcast_ev.send(ev.clone());
            match ev {
                DaemonEvent::TransferUpdated(snap) => {
                    if snap.as_ref().is_none_or(|s| s.show_popup) {
                        let _ = popup_ev.send(popup_win32::PopupUpdate::Transfer(snap.clone()));
                    }
                }
                DaemonEvent::ClipboardToast {
                    direction,
                    preview,
                    kind,
                    meta,
                    thumb_path,
                } => {
                    let _ = popup_ev.send(popup_win32::PopupUpdate::Clipboard(
                        popup_win32::ClipboardToastPayload {
                            direction: direction.clone(),
                            preview: preview.clone(),
                            kind: kind.clone(),
                            meta: meta.clone(),
                            thumb_path: thumb_path.clone(),
                        },
                    ));
                }
                _ => {}
            }
        },
        None,
        Some(confirm_fn),
    );

    // Intercept UpdateConfig (for live tray updates) and Shutdown (to exit tray + IPC cleanly).
    let (proxy_cmd_tx, mut proxy_cmd_rx) = tokio::sync::mpsc::channel::<DaemonCommand>(64);
    let inner_tx = handle.tx.clone();
    let ipc_server_tx = proxy_cmd_tx.clone();
    let ipc_bcast_srv = ipc_bcast_tx.clone();
    let snap_srv = snapshot.clone();
    let shutdown_flag_ipc = shutdown_flag.clone();

    let ipc_host = std::thread::Builder::new()
        .name("daemon-ipc-host".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("ipc runtime");
            rt.block_on(async move {
                let (ipc_stop_tx, ipc_stop_rx) = tokio::sync::watch::channel(false);
                let fwd = tokio::spawn(async move {
                    while let Some(cmd) = proxy_cmd_rx.recv().await {
                        let is_shutdown = matches!(cmd, DaemonCommand::Shutdown);
                        if let DaemonCommand::UpdateConfig(ref c) = cmd {
                            let _ = tray_state_ev.send((c.show_tray_icon, c.tray_open_mode));
                            tray::wake_daemon_tray_loop();
                        }
                        let _ = inner_tx.send(cmd).await;
                        if is_shutdown {
                            shutdown_flag_ipc.store(true, std::sync::atomic::Ordering::Release);
                            let _ = ipc_stop_tx.send(true);
                            tray::wake_daemon_tray_loop();
                            break;
                        }
                    }
                });
                mi_core::warn_on_err!(
                    ipc::run_server(
                        ipc_server_tx,
                        ipc_bcast_srv,
                        snap_srv,
                        ipc_stop_rx,
                        || {
                            ipc::spawn_settings_window();
                        },
                        |files| {
                            ipc::focus_or_spawn_send_window(files);
                        },
                    )
                    .await,
                    "daemon IPC server stopped with error"
                );
                fwd.abort();
                if let Err(err) = fwd.await
                    && !err.is_cancelled()
                {
                    tracing::error!("IPC config forwarder exited abnormally: {err}");
                }
            });
        })
        .expect("spawn ipc host");

    let _ = proxy_cmd_tx.blocking_send(DaemonCommand::StartService);

    let shutdown_tx = proxy_cmd_tx.clone();
    let shutdown_flag_tray = shutdown_flag.clone();
    tray::run_daemon_tray_loop(
        initial_show_tray,
        initial_tray_mode,
        tray_state_rx,
        shutdown_flag_tray,
        || {
            ipc::focus_or_spawn_send_window(&[]);
        },
        || {
            ipc::spawn_settings_window();
        },
        move || {
            let _ = shutdown_tx.blocking_send(DaemonCommand::Shutdown);
        },
    );

    // Ensure shutdown is signaled if tray loop exited directly, then clean up IPC and popup threads.
    shutdown_flag.store(true, std::sync::atomic::Ordering::Release);
    let _ = proxy_cmd_tx.try_send(DaemonCommand::Shutdown);
    ipc::remove_endpoint();
    drop(popup_tx);
    let _ = ipc_host.join();
    ipc::remove_endpoint();
    let wait_deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < wait_deadline {
        match handle.rx.recv_timeout(Duration::from_millis(80)) {
            Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(handle.rx);
}
