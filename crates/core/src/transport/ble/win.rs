//! Native Windows WinRT BLE advertisement watcher & GATT byte channel.
//!
//! All WinRT COM/GATT handles live on dedicated blocking worker threads and
//! communicate with Tokio via bounded `mpsc` channels, avoiding cross-thread
//! `!Send` issues and guaranteeing deterministic teardown (`RemoveValueChanged`).
use super::{
    BleAdvertisement, BleChannel, BleChannelInner, BleDevice, BleEvent, BleWatcherStats,
    LYRA_NOTIFY_CHAR_U128, LYRA_SERVICE_ALT_U128, LYRA_SERVICE_BASE_U128, LYRA_WRITE_CHAR_U128,
    account_filter_bytes, extract_lyra_service_data,
    frame::{self, Assembler},
    resolve_ble_device_name,
};
use crate::Result;
use anyhow::{Context, bail, ensure};
use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};
use windows::{
    Devices::Bluetooth::{
        Advertisement::{
            BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementWatcherStatus, BluetoothLEScanningMode,
        },
        BluetoothCacheMode, BluetoothLEDevice, BluetoothSignalStrengthFilter,
        GenericAttributeProfile::{
            GattCharacteristic, GattCharacteristicProperties,
            GattClientCharacteristicConfigurationDescriptorValue, GattCommunicationStatus,
            GattDeviceService, GattSession, GattValueChangedEventArgs, GattWriteOption,
        },
    },
    Foundation::{EventRegistrationToken, IReference, PropertyValue, TimeSpan, TypedEventHandler},
    Storage::Streams::{DataReader, DataWriter, IBuffer},
    core::{GUID, Interface},
};

const MAX_WRITE_QUEUE: usize = 64;
const MAX_RX_FRAMES: usize = 64;
const MAX_RAW_NTF: usize = 256;
const MAX_SEEN_OTHER_ADS: usize = 64;
const WATCHER_RESTART_GAP: Duration = Duration::from_millis(120);

fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let origin = START.get_or_init(Instant::now);
    origin.elapsed().as_millis().saturating_add(1) as u64
}

struct SharedWatcherState {
    raw_ads: AtomicU64,
    lyra_ads: AtomicU64,
    last_raw_ms: AtomicU64,
    last_lyra_ms: AtomicU64,
    restarts: AtomicU32,
    stopped: AtomicBool,
    expecting_stop: AtomicBool,
    allow_extended: AtomicBool,
}

impl SharedWatcherState {
    fn new() -> Self {
        Self {
            raw_ads: AtomicU64::new(0),
            lyra_ads: AtomicU64::new(0),
            last_raw_ms: AtomicU64::new(0),
            last_lyra_ms: AtomicU64::new(0),
            restarts: AtomicU32::new(0),
            stopped: AtomicBool::new(false),
            expecting_stop: AtomicBool::new(false),
            allow_extended: AtomicBool::new(true),
        }
    }

    fn snapshot(&self) -> BleWatcherStats {
        let now = monotonic_ms();
        let last_raw = self.last_raw_ms.load(Ordering::Acquire);
        let last_lyra = self.last_lyra_ms.load(Ordering::Acquire);
        BleWatcherStats {
            raw_ads: self.raw_ads.load(Ordering::Acquire),
            lyra_ads: self.lyra_ads.load(Ordering::Acquire),
            restarts: self.restarts.load(Ordering::Acquire),
            stopped: self.stopped.load(Ordering::Acquire),
            allow_extended: self.allow_extended.load(Ordering::Acquire),
            status_code: None,
            ms_since_last_raw: (last_raw > 0).then(|| now.saturating_sub(last_raw)),
            ms_since_last_lyra: (last_lyra > 0).then(|| now.saturating_sub(last_lyra)),
        }
    }
}

fn configure_watcher(
    watcher: &BluetoothLEAdvertisementWatcher,
    allow_extended: bool,
) -> Result<()> {
    watcher
        .SetScanningMode(BluetoothLEScanningMode::Active)
        .context("set BLE scanning mode to Active")?;
    let _ = watcher.SetAllowExtendedAdvertisements(allow_extended);
    // Disable WinRT duplicate throttling where supported so repeated BLE beacons & SCAN_RSP
    // frames arrive promptly while scanning aggressively in the foreground.
    if let Ok(filter) = BluetoothSignalStrengthFilter::new()
        && let Ok(boxed) = PropertyValue::CreateTimeSpan(TimeSpan { Duration: 0 })
        && let Ok(interval) = boxed.cast::<IReference<TimeSpan>>()
    {
        let _ = filter.SetSamplingInterval(&interval);
        let _ = watcher.SetSignalStrengthFilter(&filter);
    }
    Ok(())
}

fn read_ibuffer(buffer: &IBuffer) -> Result<Vec<u8>> {
    let reader = DataReader::FromBuffer(buffer).context("DataReader::FromBuffer failed")?;
    let len = reader
        .UnconsumedBufferLength()
        .context("UnconsumedBufferLength failed")? as usize;
    let mut bytes = vec![0u8; len];
    if len > 0 {
        reader
            .ReadBytes(&mut bytes)
            .context("DataReader::ReadBytes failed")?;
    }
    Ok(bytes)
}

fn write_ibuffer(bytes: &[u8]) -> Result<IBuffer> {
    let writer = DataWriter::new().context("DataWriter::new failed")?;
    writer
        .WriteBytes(bytes)
        .context("DataWriter::WriteBytes failed")?;
    writer
        .DetachBuffer()
        .context("DataWriter::DetachBuffer failed")
}

/// Active Windows BLE advertisement watcher handle. Dropping stops scanning.
pub(super) struct WinBleWatcher {
    watcher: BluetoothLEAdvertisementWatcher,
    received_token: EventRegistrationToken,
    stopped_token: EventRegistrationToken,
    state: Arc<SharedWatcherState>,
    lifecycle: Mutex<()>,
}

// SAFETY: `BluetoothLEAdvertisementWatcher` is an agile WinRT object whose
// `Start`/`Stop`/`Status`/`RemoveReceived`/`RemoveStopped` methods are thread-safe,
// and lifecycle transitions are serialized by `self.lifecycle`.
unsafe impl Send for WinBleWatcher {}
// SAFETY: Shared references only invoke thread-safe WinRT methods serialized by `self.lifecycle`
// or lock-free atomics inside `self.state`.
unsafe impl Sync for WinBleWatcher {}

impl Drop for WinBleWatcher {
    fn drop(&mut self) {
        let _guard = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        self.state.expecting_stop.store(true, Ordering::Release);
        let _ = self.watcher.Stop();
        let _ = self.watcher.RemoveReceived(self.received_token);
        let _ = self.watcher.RemoveStopped(self.stopped_token);
    }
}

impl WinBleWatcher {
    pub(super) fn start(account_uid: &str) -> Result<(Self, mpsc::Receiver<BleEvent>)> {
        let (tx, rx) = mpsc::channel(128);
        let filter = account_filter_bytes(account_uid);
        let state = Arc::new(SharedWatcherState::new());
        let watcher = BluetoothLEAdvertisementWatcher::new()
            .context("create BluetoothLEAdvertisementWatcher")?;
        configure_watcher(&watcher, true)?;

        let stopped_state = state.clone();
        let stopped_handler = TypedEventHandler::<
            BluetoothLEAdvertisementWatcher,
            windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcherStoppedEventArgs,
        >::new(move |_sender, args| {
            let err = args.as_ref().and_then(|a| a.Error().ok());
            if stopped_state.expecting_stop.swap(false, Ordering::AcqRel) {
                // Expected Stop during restart/teardown: do NOT flip `stopped = true`
                // because WinRT can deliver this event asynchronously after `Start()` (E-16).
                tracing::debug!(target: "ble", "[ble] watcher stopped for restart/teardown: error={err:?}");
            } else {
                stopped_state.stopped.store(true, Ordering::Release);
                tracing::warn!(target: "ble", "[ble] watcher stopped unexpectedly: error={err:?}");
            }
            Ok(())
        });
        let stopped_token = watcher
            .Stopped(&stopped_handler)
            .context("register BLE Stopped handler")?;

        let rx_state = state.clone();
        let seen_other = Arc::new(Mutex::new(HashSet::<(u64, u16)>::new()));
        let handler = TypedEventHandler::<
            BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementReceivedEventArgs,
        >::new(move |_sender, args| {
            let prev = rx_state.raw_ads.fetch_add(1, Ordering::Relaxed);
            rx_state
                .last_raw_ms
                .store(monotonic_ms(), Ordering::Release);
            if prev == 0 {
                tracing::info!(
                    target: "ble",
                    "[ble] first raw BLE advertisement received (ext={})",
                    rx_state.allow_extended.load(Ordering::Relaxed)
                );
            }
            let Some(args) = args.as_ref() else {
                return Ok(());
            };
            let Ok(adv) = args.Advertisement() else {
                return Ok(());
            };
            let Ok(sections) = adv.DataSections() else {
                return Ok(());
            };
            let bt_address = args.BluetoothAddress().unwrap_or(0);
            if bt_address == 0 {
                return Ok(());
            }
            let rssi = args.RawSignalStrengthInDBm().ok();
            let local_name = adv.LocalName().ok().map(|s| s.to_string());

            let count = sections.Size().unwrap_or(0);
            for i in 0..count {
                let Ok(section) = sections.GetAt(i) else {
                    continue;
                };
                let Ok(ad_type) = section.DataType() else {
                    continue;
                };
                if ad_type != 0x16 && ad_type != 0x21 && ad_type != 0xFF {
                    continue;
                }
                let Ok(buf) = section.Data() else {
                    continue;
                };
                let Ok(raw) = read_ibuffer(&buf) else {
                    continue;
                };
                if ad_type == 0xFF {
                    if raw.len() >= 2 && u16::from_le_bytes([raw[0], raw[1]]) == 0x038F {
                        let mut g = seen_other.lock().unwrap_or_else(|e| e.into_inner());
                        if g.len() < MAX_SEEN_OTHER_ADS && g.insert((bt_address, 0x038F)) {
                            tracing::info!(
                                target: "ble",
                                "[ble] saw Xiaomi mfg adv (0x038F) addr={} len={} name={:?}",
                                BleDevice::format_bt_address(bt_address),
                                raw.len() - 2,
                                local_name
                            );
                        }
                    }
                    continue;
                }
                let Some((uuid16, payload)) = extract_lyra_service_data(ad_type, &raw) else {
                    if ad_type == 0x16 && raw.len() >= 2 {
                        let other = u16::from_le_bytes([raw[0], raw[1]]);
                        if other == 0xFE95 || other == 0xFDAA || other == 0xFDAB {
                            let mut g = seen_other.lock().unwrap_or_else(|e| e.into_inner());
                            if g.len() < MAX_SEEN_OTHER_ADS && g.insert((bt_address, other)) {
                                tracing::info!(
                                    target: "ble",
                                    "[ble] saw Xiaomi non-Lyra adv uuid=0x{other:04X} addr={} len={} name={:?}",
                                    BleDevice::format_bt_address(bt_address),
                                    raw.len() - 2,
                                    local_name
                                );
                            }
                        }
                    }
                    continue;
                };
                match BleAdvertisement::parse(payload, filter) {
                    Ok(parsed) => {
                        rx_state.lyra_ads.fetch_add(1, Ordering::Relaxed);
                        rx_state
                            .last_lyra_ms
                            .store(monotonic_ms(), Ordering::Release);
                        let addr_str = BleDevice::format_bt_address(bt_address);
                        let name = resolve_ble_device_name(
                            parsed.name.as_deref(),
                            local_name.as_deref(),
                            "Xiaomi Device",
                        );
                        tracing::debug!(
                            target: "ble",
                            "[ble] adv uuid=0x{uuid16:04X} addr={addr_str} flags=0x{:04X} adv_id=0x{:08X} name={name} rssi={rssi:?} type={} same_account={:?} hex={}",
                            parsed.flags,
                            parsed.advertising_id,
                            parsed.device_type,
                            parsed.same_account,
                            hex::encode(payload)
                        );
                        let _ = tx.try_send(BleEvent::Upsert(BleDevice {
                            bt_address,
                            address: addr_str,
                            name,
                            rssi,
                            service_uuid: uuid16,
                            advertisement: parsed,
                        }));
                    }
                    Err(err) => {
                        tracing::info!(
                            target: "ble",
                            "[ble] failed to parse Lyra 0x{uuid16:04X} adv from {} ({}B, hex={}): {err:#}",
                            BleDevice::format_bt_address(bt_address),
                            payload.len(),
                            hex::encode(payload)
                        );
                    }
                }
            }
            Ok(())
        });

        let received_token = watcher
            .Received(&handler)
            .context("register BLE Received handler")?;
        if let Err(err) = watcher.Start() {
            tracing::warn!(
                target: "ble",
                "[ble] watcher start failed with ext=true ({err}); retrying legacy-only"
            );
            state.allow_extended.store(false, Ordering::Release);
            let _ = configure_watcher(&watcher, false);
            if let Err(err2) = watcher.Start() {
                let _ = watcher.RemoveReceived(received_token);
                let _ = watcher.RemoveStopped(stopped_token);
                return Err(err2).context("start BluetoothLEAdvertisementWatcher");
            }
        }
        let status = watcher.Status().ok();
        tracing::info!(
            target: "ble",
            "[ble] Windows BLE advertisement watcher started (Active mode, ext={}, status={status:?})",
            state.allow_extended.load(Ordering::Acquire)
        );
        Ok((
            Self {
                watcher,
                received_token,
                stopped_token,
                state,
                lifecycle: Mutex::new(()),
            },
            rx,
        ))
    }

    pub(super) fn restart(&self, toggle_extended_if_empty: bool) -> Result<()> {
        let _guard = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        self.state.expecting_stop.store(true, Ordering::Release);
        let _ = self.watcher.Stop();
        std::thread::sleep(WATCHER_RESTART_GAP);

        let mut allow_ext = self.state.allow_extended.load(Ordering::Acquire);
        if toggle_extended_if_empty && self.state.raw_ads.load(Ordering::Acquire) == 0 {
            allow_ext = !allow_ext;
        }
        let _ = configure_watcher(&self.watcher, allow_ext);
        if let Err(err) = self.watcher.Start() {
            if allow_ext {
                allow_ext = false;
                let _ = configure_watcher(&self.watcher, false);
                self.watcher
                    .Start()
                    .context("restart BluetoothLEAdvertisementWatcher (legacy fallback)")?;
            } else {
                self.state.stopped.store(true, Ordering::Release);
                return Err(err).context("restart BluetoothLEAdvertisementWatcher");
            }
        }
        self.state
            .allow_extended
            .store(allow_ext, Ordering::Release);
        self.state.stopped.store(false, Ordering::Release);
        let n = self.state.restarts.fetch_add(1, Ordering::AcqRel) + 1;
        let snap = self.state.snapshot();
        tracing::debug!(
            target: "ble",
            "[ble] watcher cycled #{n} (ext={allow_ext}, raw_ads={}, lyra_ads={})",
            snap.raw_ads,
            snap.lyra_ads
        );
        Ok(())
    }

    pub(super) fn is_healthy(&self) -> bool {
        if self.state.stopped.load(Ordering::Acquire) {
            return false;
        }
        !matches!(
            self.watcher.Status().ok(),
            Some(BluetoothLEAdvertisementWatcherStatus::Stopped)
                | Some(BluetoothLEAdvertisementWatcherStatus::Aborted)
        )
    }

    pub(super) fn stats(&self) -> BleWatcherStats {
        let mut s = self.state.snapshot();
        s.status_code = self.watcher.Status().ok().map(|st| st.0);
        s
    }
}

enum WinBleCmd {
    Send(Vec<u8>, oneshot::Sender<Result<()>>),
    Close(oneshot::Sender<()>),
}

pub(super) struct WinBleChannel {
    cmd_tx: mpsc::Sender<WinBleCmd>,
}

impl WinBleChannel {
    pub(super) async fn send(&self, payload: &[u8]) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(WinBleCmd::Send(payload.to_vec(), tx))
            .await
            .map_err(|_| anyhow::anyhow!("BLE GATT worker exited"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("BLE GATT send interrupted"))?
    }

    pub(super) async fn close(&self) {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(WinBleCmd::Close(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn find_lyra_service(device: &BluetoothLEDevice) -> Result<GattDeviceService> {
    for uuid128 in [LYRA_SERVICE_BASE_U128, LYRA_SERVICE_ALT_U128] {
        let guid = GUID::from_u128(uuid128);
        for mode in [BluetoothCacheMode::Cached, BluetoothCacheMode::Uncached] {
            let Ok(op) = device.GetGattServicesForUuidWithCacheModeAsync(guid, mode) else {
                continue;
            };
            let Ok(res) = op.get() else {
                continue;
            };
            if res.Status().ok() != Some(GattCommunicationStatus::Success) {
                continue;
            }
            if let Ok(svcs) = res.Services()
                && svcs.Size().unwrap_or(0) > 0
                && let Ok(svc) = svcs.GetAt(0)
            {
                return Ok(svc);
            }
        }
    }
    bail!("peer does not expose Lyra BLE GATT service (0xFCC0)")
}

fn find_lyra_characteristics(
    service: &GattDeviceService,
) -> Result<(GattCharacteristic, GattCharacteristic)> {
    let write_guid = GUID::from_u128(LYRA_WRITE_CHAR_U128);
    let notify_guid = GUID::from_u128(LYRA_NOTIFY_CHAR_U128);
    let mut write_char = None;
    let mut notify_char = None;

    for mode in [BluetoothCacheMode::Cached, BluetoothCacheMode::Uncached] {
        let op = service
            .GetCharacteristicsWithCacheModeAsync(mode)
            .context("GetCharacteristicsWithCacheModeAsync")?;
        let res = op.get().context("await GATT characteristics")?;
        ensure!(
            res.Status().ok() == Some(GattCommunicationStatus::Success),
            "GATT characteristic discovery failed: {:?}",
            res.Status().ok()
        );
        let chars = res.Characteristics().context("read Characteristics list")?;
        let count = chars.Size().unwrap_or(0);
        for i in 0..count {
            let Ok(ch) = chars.GetAt(i) else {
                continue;
            };
            let Ok(uuid) = ch.Uuid() else {
                continue;
            };
            if uuid == write_guid {
                write_char = Some(ch);
            } else if uuid == notify_guid {
                notify_char = Some(ch);
            }
        }
        if write_char.is_some() && notify_char.is_some() {
            break;
        }
    }

    let write_char = write_char.context("Lyra GATT write characteristic not found")?;
    let notify_char = notify_char.context("Lyra GATT notify characteristic not found")?;
    Ok((write_char, notify_char))
}

pub(super) async fn connect_gatt(bt_address: u64, timeout: Duration) -> Result<BleChannel> {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<WinBleCmd>(MAX_WRITE_QUEUE);
    let (frame_tx, frame_rx) = mpsc::channel::<Vec<u8>>(MAX_RX_FRAMES);
    let (ready_tx, ready_rx) = oneshot::channel::<Result<usize>>();
    let closed = Arc::new(AtomicBool::new(false));
    let closed_worker = closed.clone();

    struct GattWorkerState {
        device: BluetoothLEDevice,
        session: Option<GattSession>,
        service: GattDeviceService,
        write_char: GattCharacteristic,
        notify_char: GattCharacteristic,
        token: EventRegistrationToken,
        max_packet: usize,
        write_option: GattWriteOption,
        raw_rx: mpsc::Receiver<Vec<u8>>,
    }

    std::thread::Builder::new()
        .name(format!("mi-ble-gatt-{bt_address:012X}"))
        .spawn(move || {
            let init_res: Result<GattWorkerState> = (|| {
                let device = BluetoothLEDevice::FromBluetoothAddressAsync(bt_address)
                    .context("FromBluetoothAddressAsync")?
                    .get()
                    .context("open BluetoothLEDevice")?;

                let session = device
                    .BluetoothDeviceId()
                    .ok()
                    .and_then(|id| GattSession::FromDeviceIdAsync(&id).ok())
                    .and_then(|op| op.get().ok());
                if let Some(ref s) = session {
                    let _ = s.SetMaintainConnection(true);
                }

                let service = find_lyra_service(&device)?;
                let (write_char, notify_char) = find_lyra_characteristics(&service)?;

                let props = write_char
                    .CharacteristicProperties()
                    .unwrap_or(GattCharacteristicProperties::None);
                // Prefer acknowledged WriteWithResponse when supported so Android's
                // BluetoothGattServer never silently drops back-to-back handshake fragments.
                let write_option = if props.0 & GattCharacteristicProperties::Write.0 != 0 {
                    GattWriteOption::WriteWithResponse
                } else {
                    GattWriteOption::WriteWithoutResponse
                };

                let (raw_tx, raw_rx) = mpsc::channel::<Vec<u8>>(MAX_RAW_NTF);
                let handler = TypedEventHandler::<GattCharacteristic, GattValueChangedEventArgs>::new(
                    move |_sender, args| {
                        let Some(args) = args.as_ref() else {
                            return Ok(());
                        };
                        let Ok(buf) = args.CharacteristicValue() else {
                            return Ok(());
                        };
                        if let Ok(bytes) = read_ibuffer(&buf) {
                            let _ = raw_tx.try_send(bytes);
                        }
                        Ok(())
                    },
                );
                let token = notify_char
                    .ValueChanged(&handler)
                    .context("register GATT ValueChanged handler")?;

                let cccd_status = notify_char
                    .WriteClientCharacteristicConfigurationDescriptorAsync(
                        GattClientCharacteristicConfigurationDescriptorValue::Notify,
                    )
                    .context("WriteClientCharacteristicConfigurationDescriptorAsync")?
                    .get()
                    .context("enable GATT Notify CCCD")?;
                if cccd_status != GattCommunicationStatus::Success {
                    let _ = notify_char.RemoveValueChanged(token);
                    bail!("enabling Lyra GATT notifications failed: {cccd_status:?}");
                }

                // Wait briefly after opening the ATT link & enabling CCCD so Windows finishes
                // MTU exchange (typically jumping from 23 bytes to 247-517 bytes).
                let mut max_pdu = session
                    .as_ref()
                    .and_then(|s| s.MaxPduSize().ok())
                    .unwrap_or(23);
                if max_pdu <= 23 {
                    for _ in 0..25 {
                        std::thread::sleep(Duration::from_millis(20));
                        let cur = session
                            .as_ref()
                            .and_then(|s| s.MaxPduSize().ok())
                            .unwrap_or(23);
                        if cur > max_pdu {
                            max_pdu = cur;
                            break;
                        }
                    }
                }
                // Cap ATT MTU at 483 bytes (packet_size 480) to match Android Lyra GATT server.
                let max_packet = usize::from(max_pdu.min(483)).saturating_sub(3).clamp(20, 480);
                let svc_uuid = service.Uuid().ok();
                let write_uuid = write_char.Uuid().ok();
                let notify_uuid = notify_char.Uuid().ok();

                tracing::info!(
                    target: "ble",
                    "[ble] GATT connected addr={} svc={svc_uuid:?} write={write_uuid:?} notify={notify_uuid:?} props=0x{:X} max_pdu={max_pdu} max_packet={max_packet} write_opt={write_option:?}",
                    BleDevice::format_bt_address(bt_address),
                    props.0
                );

                Ok(GattWorkerState {
                    device,
                    session,
                    service,
                    write_char,
                    notify_char,
                    token,
                    max_packet,
                    write_option,
                    raw_rx,
                })
            })();

            let GattWorkerState {
                device,
                session,
                service,
                write_char,
                notify_char,
                token,
                max_packet,
                write_option,
                mut raw_rx,
            } = match init_res {
                Ok(state) => {
                    let _ = ready_tx.send(Ok(state.max_packet));
                    state
                }
                Err(err) => {
                    closed_worker.store(true, Ordering::Release);
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };

            // Lyra BLE GATT expects the first packet index on a new connection to start at 0.
            let next_index = AtomicU16::new(0);
            let mut assembler = Assembler::default();
            let mut rx_logged: u32 = 0;
            let mut tx_logged: u32 = 0;
            loop {
                // Drain incoming GATT notifications before checking outbound writes.
                let mut got_activity = false;
                while let Ok(pkt) = raw_rx.try_recv() {
                    got_activity = true;
                    if rx_logged < 8 {
                        rx_logged += 1;
                        tracing::info!(
                            target: "ble",
                            "[ble] GATT RX pkt#{rx_logged} ({}B): {}",
                            pkt.len(),
                            hex::encode(&pkt[..pkt.len().min(48)])
                        );
                    }
                    match assembler.feed(&pkt) {
                        Ok(Some(frame)) => {
                            tracing::info!(
                                target: "ble",
                                "[ble] GATT RX assembled frame ({}B)",
                                frame.len()
                            );
                            if frame_tx.try_send(frame).is_err() {
                                tracing::warn!(target: "ble", "[ble] RX frame channel full or closed");
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            tracing::warn!(target: "ble", "[ble] dropped malformed BLE packet ({}B, hex={}): {err:#}", pkt.len(), hex::encode(&pkt[..pkt.len().min(48)]));
                        }
                    }
                }
                match cmd_rx.try_recv() {
                    Ok(WinBleCmd::Send(payload, reply)) => {
                        got_activity = true;
                        let idx = next_index.fetch_add(1, Ordering::AcqRel);
                        let res = (|| {
                            let cur_max = session
                                .as_ref()
                                .and_then(|s| s.MaxPduSize().ok())
                                .map(|p| usize::from(p.min(483)).saturating_sub(3).clamp(20, 480))
                                .unwrap_or(max_packet)
                                .max(max_packet);
                            let packets = frame::pack(&payload, idx, cur_max)?;
                            if tx_logged < 6 {
                                tx_logged += 1;
                                tracing::info!(
                                    target: "ble",
                                    "[ble] GATT TX frame#{tx_logged} idx={idx} payload={}B pkts={} max_pkt={cur_max} opt={write_option:?} first_hdr={}",
                                    payload.len(),
                                    packets.len(),
                                    packets.first().map(|p| hex::encode(&p[..p.len().min(16)])).unwrap_or_default()
                                );
                            }
                            let pkt_count = packets.len();
                            for (i, pkt) in packets.into_iter().enumerate() {
                                let buf = write_ibuffer(&pkt)?;
                                let status = write_char
                                    .WriteValueWithOptionAsync(&buf, write_option)
                                    .context("WriteValueWithOptionAsync")?
                                    .get()
                                    .context("await GATT write")?;
                                ensure!(
                                    status == GattCommunicationStatus::Success,
                                    "BLE GATT write failed: {status:?}"
                                );
                                if write_option == GattWriteOption::WriteWithoutResponse
                                    && i + 1 < pkt_count
                                {
                                    std::thread::sleep(Duration::from_millis(12));
                                }
                            }
                            Ok(())
                        })();
                        if let Err(ref err) = res {
                            tracing::warn!(target: "ble", "[ble] GATT TX failed: {err:#}");
                        }
                        let _ = reply.send(res);
                    }
                    Ok(WinBleCmd::Close(done)) => {
                        let _ = done.send(());
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                    Err(mpsc::error::TryRecvError::Empty) => {}
                }
                if closed_worker.load(Ordering::Acquire) {
                    break;
                }
                if !got_activity {
                    std::thread::sleep(Duration::from_millis(3));
                }
            }

            closed_worker.store(true, Ordering::Release);
            let _ = notify_char.RemoveValueChanged(token);
            let _ = service.Close();
            if let Some(s) = session {
                let _ = s.Close();
            }
            let _ = device.Close();
        })
        .context("spawn BLE GATT worker thread")?;

    let max_packet = tokio::time::timeout(timeout, ready_rx)
        .await
        .context("timed out connecting BLE GATT")?
        .context("BLE GATT worker exited before ready")??;

    Ok(BleChannel {
        inner: Arc::new(BleChannelInner {
            platform: super::PlatformChannel::Client(WinBleChannel { cmd_tx }),
            rx: tokio::sync::Mutex::new(frame_rx),
            max_packet,
            closed,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "live hardware BLE probe; run manually on Windows"]
    fn ble_live_matrix_probe() {
        let adapter_info = windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync()
            .and_then(|op| op.get())
            .map(|a| {
                (
                    a.IsLowEnergySupported().ok(),
                    a.IsCentralRoleSupported().ok(),
                    a.IsExtendedAdvertisingSupported().ok(),
                    a.BluetoothAddress().ok(),
                )
            });
        println!("adapter={adapter_info:?}");

        let configs = [
            (
                "Passive ext=false no-filter",
                BluetoothLEScanningMode::Passive,
                false,
                false,
            ),
            (
                "Active  ext=false no-filter",
                BluetoothLEScanningMode::Active,
                false,
                false,
            ),
            (
                "Passive ext=true  no-filter",
                BluetoothLEScanningMode::Passive,
                true,
                false,
            ),
            (
                "Active  ext=true  no-filter",
                BluetoothLEScanningMode::Active,
                true,
                false,
            ),
            (
                "Active  ext=false ssf=0",
                BluetoothLEScanningMode::Active,
                false,
                true,
            ),
        ];
        for (label, mode, ext, use_filter) in configs {
            let w = BluetoothLEAdvertisementWatcher::new().expect("watcher");
            w.SetScanningMode(mode).expect("mode");
            let _ = w.SetAllowExtendedAdvertisements(ext);
            if use_filter
                && let Ok(filter) = BluetoothSignalStrengthFilter::new()
                && let Ok(boxed) = PropertyValue::CreateTimeSpan(TimeSpan { Duration: 0 })
                && let Ok(interval) = boxed.cast::<IReference<TimeSpan>>()
            {
                let _ = filter.SetSamplingInterval(&interval);
                let _ = w.SetSignalStrengthFilter(&filter);
            }
            let count = Arc::new(AtomicU64::new(0));
            let c2 = count.clone();
            let stop_err = Arc::new(Mutex::new(String::from("none")));
            let s2 = stop_err.clone();
            let rt = w
                .Received(&TypedEventHandler::new(
                    move |_, args: &Option<BluetoothLEAdvertisementReceivedEventArgs>| {
                        if let Some(a) = args.as_ref() {
                            let prev = c2.fetch_add(1, Ordering::Relaxed);
                            if prev < 3 {
                                println!(
                                    "    sample addr={} rssi={:?}",
                                    BleDevice::format_bt_address(a.BluetoothAddress().unwrap_or(0)),
                                    a.RawSignalStrengthInDBm().ok()
                                );
                            }
                        }
                        Ok(())
                    },
                ))
                .expect("received");
            let st = w
                .Stopped(&TypedEventHandler::new(move |_, args: &Option<windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcherStoppedEventArgs>| {
                    let e = args.as_ref().and_then(|a| a.Error().ok());
                    *s2.lock().unwrap_or_else(|e| e.into_inner()) = format!("{e:?}");
                    Ok(())
                }))
                .expect("stopped");
            w.Start().expect("start");
            std::thread::sleep(Duration::from_secs(3));
            let status = w.Status().ok();
            let _ = w.Stop();
            let _ = w.RemoveReceived(rt);
            let _ = w.RemoveStopped(st);
            println!(
                "  [{label}] status={status:?} stop_err={} raw_ads={}",
                stop_err.lock().unwrap_or_else(|e| e.into_inner()),
                count.load(Ordering::Relaxed)
            );
        }
    }
}
