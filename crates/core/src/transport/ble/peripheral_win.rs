//! Native Windows WinRT BLE Peripheral advertiser & pairing-free GATT server
//! for inbound Phone -> PC off-LAN discovery and connection.
//!
//! Advertises Xiaomi Lyra `0xFCC0` service data via `BluetoothLEAdvertisementPublisher`
//! and hosts `GattServiceProvider` (`0000fcc0-...`) with plain Write (`00000001-...`)
//! and Notify (`00000002-...`) characteristics. Each subscribed phone gets its own
//! `BleChannel` (with independent `Assembler` and `next_index = 0`).
use super::{
    BleChannel, BleChannelInner, BleInboundConnection, LYRA_NOTIFY_CHAR_U128,
    LYRA_SERVICE_BASE_U128, LYRA_WRITE_CHAR_U128, UUID_FCC0_16, encode_lyra_advertisement,
    frame::{self, Assembler},
    stable_advertising_id,
};
use crate::Result;
use anyhow::{Context, ensure};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot};
use windows::{
    Devices::Bluetooth::{
        Advertisement::{
            BluetoothLEAdvertisement, BluetoothLEAdvertisementDataSection,
            BluetoothLEAdvertisementPublisher,
            BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
        },
        GenericAttributeProfile::{
            GattCharacteristicProperties, GattCommunicationStatus, GattLocalCharacteristic,
            GattLocalCharacteristicParameters, GattProtectionLevel, GattServiceProvider,
            GattServiceProviderAdvertisementStatusChangedEventArgs,
            GattServiceProviderAdvertisingParameters, GattServiceProviderResult,
            GattSubscribedClient, GattWriteOption, GattWriteRequestedEventArgs,
        },
    },
    Foundation::{EventRegistrationToken, TypedEventHandler},
    Storage::Streams::{DataReader, DataWriter, IBuffer},
    core::GUID,
};

const MAX_WRITE_QUEUE: usize = 64;
const MAX_RX_FRAMES: usize = 64;
const MAX_SERVER_PEERS: usize = 16;
const GATT_NOTIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const LEGACY_FCC0_MAX_PAYLOAD: usize = 24;
const EXTENDED_FCC0_MAX_PAYLOAD: usize = 25;

/// Returns the local Windows default Bluetooth adapter MAC (`AA:BB:CC:DD:EE:FF`), if available.
pub(super) fn local_bluetooth_mac() -> Option<String> {
    use windows::Devices::Bluetooth::BluetoothAdapter;
    let adapter = BluetoothAdapter::GetDefaultAsync().ok()?.get().ok()?;
    let addr = adapter.BluetoothAddress().ok()?;
    if addr == 0 {
        return None;
    }
    Some(super::BleDevice::format_bt_address(addr))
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

struct ServerCmd {
    payload: Vec<u8>,
    reply: oneshot::Sender<Result<()>>,
}

struct ServerPeer {
    client: Option<GattSubscribedClient>,
    assembler: Assembler,
    next_index: AtomicU16,
    frame_tx: mpsc::Sender<Vec<u8>>,
    closed: Arc<AtomicBool>,
    max_packet: usize,
    notify_char: GattLocalCharacteristic,
}

impl ServerPeer {
    fn max_packet_now(&self) -> usize {
        self.client
            .as_ref()
            .and_then(|c| c.Session().ok())
            .and_then(|s| s.MaxPduSize().ok())
            .map(|p| usize::from(p.min(483)).saturating_sub(3).clamp(20, 480))
            .unwrap_or(self.max_packet)
    }
}

struct WinBleServerChannel {
    cmd_tx: mpsc::Sender<ServerCmd>,
    close_tx: mpsc::Sender<()>,
}

impl WinBleServerChannel {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ServerCmd {
                payload: payload.to_vec(),
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("BLE GATT server channel closed"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("BLE GATT server notify interrupted"))?
    }

    async fn close(&self) {
        let _ = self.close_tx.try_send(());
    }
}

pub(super) struct WinBleServerHandle {
    inner: WinBleServerChannel,
}

impl WinBleServerHandle {
    pub(super) async fn send(&self, payload: &[u8]) -> Result<()> {
        self.inner.send(payload).await
    }
    pub(super) async fn close(&self) {
        self.inner.close().await;
    }
}

struct ServerShared {
    runtime: tokio::runtime::Handle,
    peers: Mutex<HashMap<String, Arc<Mutex<ServerPeer>>>>,
    inbound_tx: mpsc::Sender<BleInboundConnection>,
    notify_char: GattLocalCharacteristic,
}

fn spawn_peer_sender(
    runtime: &tokio::runtime::Handle,
    peer_id: String,
    peer_ref: Arc<Mutex<ServerPeer>>,
    mut cmd_rx: mpsc::Receiver<ServerCmd>,
    mut close_rx: mpsc::Receiver<()>,
    closed: Arc<AtomicBool>,
) {
    let rt_for_blocking = runtime.clone();
    runtime.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = close_rx.recv() => break,
                cmd = cmd_rx.recv() => {
                    let Some(ServerCmd { payload, reply }) = cmd else {
                        break;
                    };
                    if closed.load(Ordering::Acquire) {
                        let _ = reply.send(Err(anyhow::anyhow!("BLE GATT server channel closed")));
                        break;
                    }
                    let peer_for_send = peer_ref.clone();
                    let pid = peer_id.clone();
                    let closed_for_send = closed.clone();
                    let mut send_task = rt_for_blocking.spawn_blocking(move || -> Result<()> {
                        let (notify_char, client, idx, max_pkt) = {
                            let guard = peer_for_send.lock().unwrap_or_else(|e| e.into_inner());
                            let client = guard
                                .client
                                .clone()
                                .context("phone is not subscribed to GATT notifications yet")?;
                            let idx = guard.next_index.fetch_add(1, Ordering::AcqRel);
                            let max_pkt = guard.max_packet_now();
                            (guard.notify_char.clone(), client, idx, max_pkt)
                        };
                        let packets = frame::pack(&payload, idx, max_pkt)?;
                        tracing::debug!(
                            target: "ble",
                            "[ble-srv] TX notify peer={pid} idx={idx} payload={}B pkts={} max_pkt={max_pkt}",
                            payload.len(),
                            packets.len()
                        );
                        for pkt in packets {
                            if closed_for_send.load(Ordering::Acquire) {
                                anyhow::bail!("BLE GATT server channel closed during notify");
                            }
                            let buf = write_ibuffer(&pkt)?;
                            let op = notify_char
                                .NotifyValueForSubscribedClientAsync(&buf, &client)
                                .context("NotifyValueForSubscribedClientAsync")?;
                            let notify_res = op.get().context("await GATT notify")?;
                            if let Ok(status) = notify_res.Status()
                                && status != GattCommunicationStatus::Success
                            {
                                anyhow::bail!("BLE GATT notify failed: status={status:?}");
                            }
                        }
                        Ok(())
                    });
                    // Bound notify wait and allow `close_rx` to preempt hung WinRT calls (SWARM-L01).
                    let res = tokio::select! {
                        biased;
                        _ = close_rx.recv() => {
                            closed.store(true, Ordering::Release);
                            let _ = reply.send(Err(anyhow::anyhow!("BLE GATT server channel closed during notify")));
                            break;
                        }
                        _ = tokio::time::sleep(GATT_NOTIFY_TIMEOUT) => {
                            closed.store(true, Ordering::Release);
                            tracing::warn!(
                                target: "ble",
                                "[ble-srv] notify timed out after {}s peer={peer_id}",
                                GATT_NOTIFY_TIMEOUT.as_secs()
                            );
                            let _ = reply.send(Err(anyhow::anyhow!("BLE GATT notify timed out")));
                            break;
                        }
                        join_res = &mut send_task => {
                            join_res.unwrap_or_else(|e| Err(anyhow::anyhow!("BLE notify task panicked: {e}")))
                        }
                    };
                    if let Err(ref err) = res {
                        tracing::warn!(target: "ble", "[ble-srv] notify failed peer={peer_id}: {err:#}");
                    }
                    let _ = reply.send(res);
                }
            }
        }
        closed.store(true, Ordering::Release);
    });
}

fn format_peer_id_short(id: &str) -> String {
    // Windows DeviceId strings typically end with the BLE MAC (`...-aa:bb:cc:dd:ee:ff`).
    let tail = id
        .rsplit('-')
        .next()
        .unwrap_or(id)
        .replace(':', "")
        .to_ascii_uppercase();
    if tail.len() == 12 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!(
            "{}:{}:{}:{}:{}:{}",
            &tail[0..2],
            &tail[2..4],
            &tail[4..6],
            &tail[6..8],
            &tail[8..10],
            &tail[10..12]
        )
    } else {
        id.chars().take(17).collect()
    }
}

fn ensure_peer(
    shared: &Arc<ServerShared>,
    peer_id: &str,
    client: Option<GattSubscribedClient>,
) -> Option<Arc<Mutex<ServerPeer>>> {
    let mut map = shared.peers.lock().unwrap_or_else(|e| e.into_inner());
    // Reap closed/timed-out entries so stale peers never occupy slots (SWARM-M01).
    map.retain(|_, p| {
        !p.lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed
            .load(Ordering::Acquire)
    });
    if let Some(existing) = map.get(peer_id) {
        if let Some(c) = client {
            let mut g = existing.lock().unwrap_or_else(|e| e.into_inner());
            g.client = Some(c);
            g.max_packet = g.max_packet_now();
        }
        return Some(existing.clone());
    }
    if map.len() >= MAX_SERVER_PEERS {
        tracing::warn!(
            target: "ble",
            "[ble-srv] rejecting inbound BLE peer {}: peer table full (limit={MAX_SERVER_PEERS})",
            format_peer_id_short(peer_id)
        );
        return None;
    }

    let (frame_tx, frame_rx) = mpsc::channel::<Vec<u8>>(MAX_RX_FRAMES);
    let (cmd_tx, cmd_rx) = mpsc::channel::<ServerCmd>(MAX_WRITE_QUEUE);
    let (close_tx, close_rx) = mpsc::channel::<()>(1);
    let closed = Arc::new(AtomicBool::new(false));

    let max_packet = client
        .as_ref()
        .and_then(|c| c.Session().ok())
        .and_then(|s| s.MaxPduSize().ok())
        .map(|p| usize::from(p.min(483)).saturating_sub(3).clamp(20, 480))
        .unwrap_or(20);

    let short_addr = format_peer_id_short(peer_id);
    let channel = BleChannel {
        inner: Arc::new(BleChannelInner {
            platform: super::PlatformChannel::Server(WinBleServerHandle {
                inner: WinBleServerChannel { cmd_tx, close_tx },
            }),
            rx: tokio::sync::Mutex::new(frame_rx),
            max_packet,
            closed: closed.clone(),
        }),
    };
    // Enqueue before inserting into `shared.peers` / spawning sender so a full or
    // closed `inbound_tx` never leaves an orphan peer entry or leaked task (SWARM-M01).
    if shared
        .inbound_tx
        .try_send(BleInboundConnection {
            address: short_addr.clone(),
            name: "Xiaomi Device".into(),
            channel,
        })
        .is_err()
    {
        closed.store(true, Ordering::Release);
        tracing::warn!(
            target: "ble",
            "[ble-srv] inbound BLE queue full/closed; dropping peer {short_addr}"
        );
        return None;
    }

    let peer_ref = Arc::new(Mutex::new(ServerPeer {
        client,
        assembler: Assembler::default(),
        next_index: AtomicU16::new(0),
        frame_tx,
        closed: closed.clone(),
        max_packet,
        notify_char: shared.notify_char.clone(),
    }));
    map.insert(peer_id.to_owned(), peer_ref.clone());
    drop(map);

    spawn_peer_sender(
        &shared.runtime,
        peer_id.to_owned(),
        peer_ref.clone(),
        cmd_rx,
        close_rx,
        closed,
    );

    tracing::info!(
        target: "ble",
        "[ble-srv] inbound phone connected: addr={short_addr} max_packet={max_packet}"
    );
    Some(peer_ref)
}

fn build_fcc0_advertisement(
    account_uid: &str,
    device_name: &str,
    device_type: u8,
    max_payload: usize,
) -> Result<BluetoothLEAdvertisement> {
    let adv_id = stable_advertising_id(account_uid);
    let payload = encode_lyra_advertisement(
        0x0309,
        device_type,
        adv_id,
        account_uid,
        device_name,
        max_payload,
    );
    let mut section_bytes = Vec::with_capacity(2 + payload.len());
    section_bytes.extend_from_slice(&UUID_FCC0_16.to_le_bytes());
    section_bytes.extend_from_slice(&payload);

    let adv = BluetoothLEAdvertisement::new().context("create BluetoothLEAdvertisement")?;
    let buf = write_ibuffer(&section_bytes)?;
    let section = BluetoothLEAdvertisementDataSection::Create(0x16, &buf)
        .context("create 0x16 Service Data AD section")?;
    adv.DataSections()
        .context("get DataSections")?
        .Append(&section)
        .context("append 0xFCC0 DataSection")?;
    tracing::info!(
        target: "ble",
        "[ble-srv] prepared 0xFCC0 adv payload ({}B, adv_id=0x{adv_id:08X}, type={device_type}, hex={})",
        payload.len(),
        hex::encode(&payload)
    );
    Ok(adv)
}

/// Active Windows BLE Peripheral (0xFCC0 advertiser + pairing-free Lyra GATT server).
/// Dropping stops advertising and closes all active inbound channels.
pub(super) struct WinBlePeripheral {
    service_provider: GattServiceProvider,
    write_char: GattLocalCharacteristic,
    notify_char: GattLocalCharacteristic,
    publisher: Option<(BluetoothLEAdvertisementPublisher, EventRegistrationToken)>,
    write_token: EventRegistrationToken,
    sub_token: EventRegistrationToken,
    adv_status_token: EventRegistrationToken,
    shared: Arc<ServerShared>,
    unhealthy: Arc<AtomicBool>,
}

// SAFETY: WinRT `GattServiceProvider`, `GattLocalCharacteristic`, and
// `BluetoothLEAdvertisementPublisher` are agile objects whose stop/remove methods
// are thread-safe, and `shared.peers` is protected by a `Mutex`.
unsafe impl Send for WinBlePeripheral {}
// SAFETY: Shared access only reads thread-safe WinRT handles or `Mutex`-guarded state.
unsafe impl Sync for WinBlePeripheral {}

impl Drop for WinBlePeripheral {
    fn drop(&mut self) {
        if let Some((ref pub_handle, token)) = self.publisher {
            let _ = pub_handle.Stop();
            let _ = pub_handle.RemoveStatusChanged(token);
        }
        let _ = self.service_provider.StopAdvertising();
        let _ = self
            .service_provider
            .RemoveAdvertisementStatusChanged(self.adv_status_token);
        let _ = self.write_char.RemoveWriteRequested(self.write_token);
        let _ = self
            .notify_char
            .RemoveSubscribedClientsChanged(self.sub_token);
        let mut peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        for (_, p) in peers.drain() {
            let g = p.lock().unwrap_or_else(|e| e.into_inner());
            g.closed.store(true, Ordering::Release);
        }
        tracing::info!(target: "ble", "[ble-srv] Windows BLE peripheral stopped");
    }
}

impl WinBlePeripheral {
    pub(super) fn is_healthy(&self) -> bool {
        if self.unhealthy.load(Ordering::Acquire) {
            return false;
        }
        // Publisher status: 0=Created, 1=Waiting, 2=Started, 3=Stopping, 4=Stopped, 5=Aborted.
        if let Some((ref pub_handle, _)) = self.publisher
            && let Ok(st) = pub_handle.Status()
            && matches!(st.0, 4 | 5)
        {
            return false;
        }
        // GattServiceProviderAdvertisementStatus: 0=Created, 1=Stopped, 2=Started,
        // 3=Aborted, 4=StartedWithoutAllAdvertisementData (still connectable & running).
        if let Ok(st) = self.service_provider.AdvertisementStatus()
            && matches!(st.0, 1 | 3)
        {
            return false;
        }
        true
    }

    pub(super) fn start(
        account_uid: &str,
        device_name: &str,
        device_type: u8,
    ) -> Result<(Self, mpsc::Receiver<BleInboundConnection>)> {
        let runtime = tokio::runtime::Handle::try_current()
            .context("WinBlePeripheral::start requires an active Tokio runtime")?;
        let (inbound_tx, inbound_rx) = mpsc::channel(16);

        let svc_guid = GUID::from_u128(LYRA_SERVICE_BASE_U128);
        let res: GattServiceProviderResult = GattServiceProvider::CreateAsync(svc_guid)
            .context("GattServiceProvider::CreateAsync")?
            .get()
            .context("await GattServiceProvider::CreateAsync")?;
        ensure!(
            res.Error().ok() == Some(windows::Devices::Bluetooth::BluetoothError::Success),
            "GattServiceProvider creation failed: {:?}",
            res.Error().ok()
        );
        let service_provider = res.ServiceProvider().context("read ServiceProvider")?;
        let service = service_provider
            .Service()
            .context("read local GATT Service")?;

        let write_params =
            GattLocalCharacteristicParameters::new().context("create write char params")?;
        write_params
            .SetCharacteristicProperties(
                GattCharacteristicProperties::Write
                    | GattCharacteristicProperties::WriteWithoutResponse,
            )
            .context("set write char props")?;
        write_params
            .SetWriteProtectionLevel(GattProtectionLevel::Plain)
            .context("set write char plain protection")?;
        let write_res = service
            .CreateCharacteristicAsync(GUID::from_u128(LYRA_WRITE_CHAR_U128), &write_params)
            .context("create write characteristic")?
            .get()
            .context("await write characteristic")?;
        let write_char = write_res
            .Characteristic()
            .context("read created write characteristic")?;

        let notify_params =
            GattLocalCharacteristicParameters::new().context("create notify char params")?;
        notify_params
            .SetCharacteristicProperties(GattCharacteristicProperties::Notify)
            .context("set notify char props")?;
        notify_params
            .SetReadProtectionLevel(GattProtectionLevel::Plain)
            .context("set notify char plain protection")?;
        let notify_res = service
            .CreateCharacteristicAsync(GUID::from_u128(LYRA_NOTIFY_CHAR_U128), &notify_params)
            .context("create notify characteristic")?
            .get()
            .context("await notify characteristic")?;
        let notify_char = notify_res
            .Characteristic()
            .context("read created notify characteristic")?;

        let shared = Arc::new(ServerShared {
            runtime,
            peers: Mutex::new(HashMap::new()),
            inbound_tx,
            notify_char: notify_char.clone(),
        });

        let sub_shared = shared.clone();
        let sub_handler =
            TypedEventHandler::<GattLocalCharacteristic, windows::core::IInspectable>::new(
                move |sender, _| {
                    // Guard against unwinding across the WinRT `extern "system"` COM boundary (SWARM-H01).
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let Some(ch) = sender.as_ref() else {
                            return;
                        };
                        let Ok(clients) = ch.SubscribedClients() else {
                            return;
                        };
                        let Ok(count) = clients.Size() else {
                            return;
                        };
                        let mut active_ids =
                            std::collections::HashSet::with_capacity(count as usize);
                        let mut enum_incomplete = false;
                        for i in 0..count {
                            let Ok(client) = clients.GetAt(i) else {
                                enum_incomplete = true;
                                continue;
                            };
                            let Ok(session) = client.Session() else {
                                enum_incomplete = true;
                                continue;
                            };
                            let Ok(dev_id) = session.DeviceId() else {
                                enum_incomplete = true;
                                continue;
                            };
                            let Ok(id_hstr) = dev_id.Id() else {
                                enum_incomplete = true;
                                continue;
                            };
                            let id = id_hstr.to_string();
                            active_ids.insert(id.clone());
                            let _ = ensure_peer(&sub_shared, &id, Some(client));
                        }
                        if enum_incomplete {
                            tracing::debug!(
                                target: "ble",
                                "[ble-srv] skipping disconnect sweep after partial SubscribedClients enumeration"
                            );
                            return;
                        }
                        let mut map = sub_shared.peers.lock().unwrap_or_else(|e| e.into_inner());
                        let disconnected: Vec<String> = map
                            .iter()
                            .filter(|(k, p)| {
                                !active_ids.contains(*k)
                                    && p.lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .client
                                        .is_some()
                            })
                            .map(|(k, _)| k.clone())
                            .collect();
                        for id in disconnected {
                            if let Some(p) = map.remove(&id) {
                                let g = p.lock().unwrap_or_else(|e| e.into_inner());
                                g.closed.store(true, Ordering::Release);
                                tracing::info!(
                                    target: "ble",
                                    "[ble-srv] inbound phone disconnected: {}",
                                    format_peer_id_short(&id)
                                );
                            }
                        }
                    }))
                    .is_err()
                    {
                        tracing::error!(
                            target: "ble",
                            "[ble-srv] panic caught inside SubscribedClientsChanged callback"
                        );
                    }
                    Ok(())
                },
            );
        let sub_token = notify_char
            .SubscribedClientsChanged(&sub_handler)
            .context("register SubscribedClientsChanged")?;

        let write_shared = shared.clone();
        let write_handler =
            TypedEventHandler::<GattLocalCharacteristic, GattWriteRequestedEventArgs>::new(
                move |_sender, args| {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let Some(args) = args.as_ref() else {
                            return;
                        };
                        let deferral = args.GetDeferral().ok();
                        let peer_id = args
                            .Session()
                            .ok()
                            .and_then(|s| s.DeviceId().ok())
                            .and_then(|d| d.Id().ok())
                            .map(|h| h.to_string())
                            .unwrap_or_default();
                        let res = (|| -> Result<()> {
                            let req = args
                                .GetRequestAsync()
                                .context("GetRequestAsync")?
                                .get()
                                .context("await GattWriteRequest")?;
                            let buf = req.Value().context("read write value")?;
                            let pkt = read_ibuffer(&buf)?;
                            let write_opt = req
                                .Option()
                                .unwrap_or(GattWriteOption::WriteWithoutResponse);
                            let mut respond_err = false;
                            if !peer_id.is_empty() && !pkt.is_empty() {
                                if let Some(peer_ref) = ensure_peer(&write_shared, &peer_id, None) {
                                    let mut g = peer_ref.lock().unwrap_or_else(|e| e.into_inner());
                                    match g.assembler.feed(&pkt) {
                                        Ok(Some(frame)) => {
                                            tracing::info!(
                                                target: "ble",
                                                "[ble-srv] RX assembled frame ({}B) from {}",
                                                frame.len(),
                                                format_peer_id_short(&peer_id)
                                            );
                                            if g.frame_tx.try_send(frame).is_err() {
                                                tracing::warn!(target: "ble", "[ble-srv] RX frame channel full");
                                                respond_err = true;
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            tracing::warn!(
                                                target: "ble",
                                                "[ble-srv] dropped malformed RX pkt ({}B, hex={}): {err:#}",
                                                pkt.len(),
                                                hex::encode(&pkt[..pkt.len().min(32)])
                                            );
                                            respond_err = true;
                                        }
                                    }
                                } else {
                                    respond_err = true;
                                }
                            }
                            if write_opt == GattWriteOption::WriteWithResponse {
                                if respond_err {
                                    // `0x0E` = ATT Unlikely Error so peer knows write was not accepted (E-14).
                                    let _ = req.RespondWithProtocolError(0x0E);
                                } else {
                                    let _ = req.Respond();
                                }
                            }
                            Ok(())
                        })();
                        if let Err(err) = res {
                            tracing::warn!(target: "ble", "[ble-srv] WriteRequested error: {err:#}");
                        }
                        if let Some(d) = deferral {
                            let _ = d.Complete();
                        }
                    }))
                    .is_err()
                    {
                        tracing::error!(
                            target: "ble",
                            "[ble-srv] panic caught inside WriteRequested callback"
                        );
                    }
                    Ok(())
                },
            );
        let write_token = write_char
            .WriteRequested(&write_handler)
            .context("register WriteRequested")?;

        let unhealthy = Arc::new(AtomicBool::new(false));
        let adv_unhealthy = unhealthy.clone();
        let adv_status_token = service_provider
            .AdvertisementStatusChanged(&TypedEventHandler::<
                GattServiceProvider,
                GattServiceProviderAdvertisementStatusChangedEventArgs,
            >::new(move |_, args| {
                if let Some(a) = args.as_ref() {
                    let st = a.Status().ok();
                    if let Some(s) = st {
                        if matches!(s.0, 1 | 3) {
                            adv_unhealthy.store(true, Ordering::Release);
                        } else if matches!(s.0, 2 | 4) {
                            adv_unhealthy.store(false, Ordering::Release);
                        }
                    }
                    tracing::info!(
                        target: "ble",
                        "[ble-srv] GATT service advertising status={st:?} err={:?}",
                        a.Error().ok()
                    );
                }
                Ok(())
            }))
            .context("register GATT AdvertisementStatusChanged")?;

        let adv_params = GattServiceProviderAdvertisingParameters::new()
            .context("create GattServiceProviderAdvertisingParameters")?;
        // Match official HyperConnect (`micont_rtm.dll` BleServiceProvider):
        // advertise the GATT 0xFCC0 service with `IsConnectable=true, IsDiscoverable=true`
        // and NO inline `SetServiceData` (on Windows Realtek/Intel BT stacks, calling
        // `SetServiceData` on a 128-bit/16-bit `GattServiceProvider` forces status=4
        // `StartedWithoutAllAdvertisementData` and drops the payload). In parallel, run
        // `BluetoothLEAdvertisementPublisher` carrying our 0xFCC0 ServiceData payload so
        // phones discover our same-account beacon AND connect to the connectable `ADV_IND`.
        adv_params.SetIsConnectable(true).ok();
        adv_params.SetIsDiscoverable(true).ok();
        service_provider
            .StartAdvertisingWithParameters(&adv_params)
            .context("GattServiceProvider::StartAdvertisingWithParameters")?;

        // RAII guard ensures GATT advertising & WinRT event handlers are always cleaned
        // up on any early `?` return while setting up `BluetoothLEAdvertisementPublisher` (DS-L1).
        struct StartCleanupGuard {
            service_provider: GattServiceProvider,
            write_char: GattLocalCharacteristic,
            notify_char: GattLocalCharacteristic,
            write_token: EventRegistrationToken,
            sub_token: EventRegistrationToken,
            adv_status_token: EventRegistrationToken,
            armed: bool,
        }
        impl Drop for StartCleanupGuard {
            fn drop(&mut self) {
                if self.armed {
                    let _ = self.service_provider.StopAdvertising();
                    let _ = self
                        .service_provider
                        .RemoveAdvertisementStatusChanged(self.adv_status_token);
                    let _ = self.write_char.RemoveWriteRequested(self.write_token);
                    let _ = self
                        .notify_char
                        .RemoveSubscribedClientsChanged(self.sub_token);
                }
            }
        }
        let mut cleanup_guard = StartCleanupGuard {
            service_provider: service_provider.clone(),
            write_char: write_char.clone(),
            notify_char: notify_char.clone(),
            write_token,
            sub_token,
            adv_status_token,
            armed: true,
        };

        let legacy_adv = build_fcc0_advertisement(
            account_uid,
            device_name,
            device_type,
            LEGACY_FCC0_MAX_PAYLOAD,
        )?;
        let publisher = BluetoothLEAdvertisementPublisher::Create(&legacy_adv)
            .context("create BluetoothLEAdvertisementPublisher")?;
        let pub_unhealthy = unhealthy.clone();
        let pub_status_token = publisher
            .StatusChanged(&TypedEventHandler::<
                BluetoothLEAdvertisementPublisher,
                BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
            >::new(move |_, args| {
                if let Some(a) = args.as_ref() {
                    let st = a.Status().ok();
                    if let Some(s) = st {
                        if matches!(s.0, 4 | 5) {
                            pub_unhealthy.store(true, Ordering::Release);
                        } else if s.0 == 2 {
                            pub_unhealthy.store(false, Ordering::Release);
                        }
                    }
                    tracing::info!(
                        target: "ble",
                        "[ble-srv] 0xFCC0 adv publisher status={st:?} err={:?}",
                        a.Error().ok()
                    );
                }
                Ok(())
            }))
            .context("register publisher StatusChanged")?;

        let _ = publisher.SetUseExtendedAdvertisement(false);
        if let Err(err) = publisher.Start() {
            tracing::warn!(
                target: "ble",
                "[ble-srv] legacy 0xFCC0 adv start failed ({err}); retrying extended"
            );
            let _ = publisher.RemoveStatusChanged(pub_status_token);
            let ext_adv = build_fcc0_advertisement(
                account_uid,
                device_name,
                device_type,
                EXTENDED_FCC0_MAX_PAYLOAD,
            )?;
            let ext_pub = BluetoothLEAdvertisementPublisher::Create(&ext_adv)
                .context("create extended BluetoothLEAdvertisementPublisher")?;
            let ext_unhealthy = unhealthy.clone();
            let ext_token = ext_pub
                .StatusChanged(&TypedEventHandler::<
                    BluetoothLEAdvertisementPublisher,
                    BluetoothLEAdvertisementPublisherStatusChangedEventArgs,
                >::new(move |_, args| {
                    if let Some(a) = args.as_ref() {
                        let st = a.Status().ok();
                        if let Some(s) = st {
                            if matches!(s.0, 4 | 5) {
                                ext_unhealthy.store(true, Ordering::Release);
                            } else if s.0 == 2 {
                                ext_unhealthy.store(false, Ordering::Release);
                            }
                        }
                        tracing::info!(
                            target: "ble",
                            "[ble-srv] 0xFCC0 ext adv publisher status={st:?} err={:?}",
                            a.Error().ok()
                        );
                    }
                    Ok(())
                }))
                .context("register ext publisher StatusChanged")?;
            let _ = ext_pub.SetUseExtendedAdvertisement(true);
            if let Err(err2) = ext_pub.Start() {
                let _ = ext_pub.RemoveStatusChanged(ext_token);
                return Err(err2).context("start 0xFCC0 BluetoothLEAdvertisementPublisher");
            }
            cleanup_guard.armed = false;
            tracing::info!(
                target: "ble",
                "[ble-srv] Windows BLE peripheral started (GATT 0xFCC0 + extended adv)"
            );
            return Ok((
                Self {
                    service_provider,
                    write_char,
                    notify_char,
                    publisher: Some((ext_pub, ext_token)),
                    write_token,
                    sub_token,
                    adv_status_token,
                    shared,
                    unhealthy,
                },
                inbound_rx,
            ));
        }

        cleanup_guard.armed = false;
        tracing::info!(
            target: "ble",
            "[ble-srv] Windows BLE peripheral started (GATT 0xFCC0 + legacy adv)"
        );
        Ok((
            Self {
                service_provider,
                write_char,
                notify_char,
                publisher: Some((publisher, pub_status_token)),
                write_token,
                sub_token,
                adv_status_token,
                shared,
                unhealthy,
            },
            inbound_rx,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    #[ignore = "live hardware BLE peripheral smoke test; run manually on Windows"]
    async fn ble_peripheral_start_smoke() {
        let (srv, _rx) =
            WinBlePeripheral::start("1234567890", "今川金PC", 4).expect("WinBlePeripheral::start");
        std::thread::sleep(Duration::from_secs(3));
        println!(
            "gatt_adv_status={:?} pub_status={:?}",
            srv.service_provider.AdvertisementStatus().ok(),
            srv.publisher.as_ref().and_then(|(p, _)| p.Status().ok())
        );
        drop(srv);
    }

    #[test]
    #[ignore = "live hardware BLE coexistence matrix probe; run manually on Windows"]
    fn ble_coexist_matrix() {
        use std::sync::atomic::AtomicU64;
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisementWatcher, BluetoothLEScanningMode,
        };

        let svc_guid = GUID::from_u128(LYRA_SERVICE_BASE_U128);
        let res = GattServiceProvider::CreateAsync(svc_guid)
            .expect("create")
            .get()
            .expect("await");
        let sp = res.ServiceProvider().expect("sp");
        let svc = sp.Service().expect("svc");
        let wp = GattLocalCharacteristicParameters::new().expect("wp");
        let _ = wp.SetCharacteristicProperties(
            GattCharacteristicProperties::Write
                | GattCharacteristicProperties::WriteWithoutResponse,
        );
        let _ = wp.SetWriteProtectionLevel(GattProtectionLevel::Plain);
        let _wc = svc
            .CreateCharacteristicAsync(GUID::from_u128(LYRA_WRITE_CHAR_U128), &wp)
            .expect("wc")
            .get()
            .expect("wc_await");
        let np = GattLocalCharacteristicParameters::new().expect("np");
        let _ = np.SetCharacteristicProperties(GattCharacteristicProperties::Notify);
        let _ = np.SetReadProtectionLevel(GattProtectionLevel::Plain);
        let _nc = svc
            .CreateCharacteristicAsync(GUID::from_u128(LYRA_NOTIFY_CHAR_U128), &np)
            .expect("nc")
            .get()
            .expect("nc_await");

        let gatt_events = Arc::new(Mutex::new(Vec::<String>::new()));
        let ge = gatt_events.clone();
        let at = sp
            .AdvertisementStatusChanged(&TypedEventHandler::<
                GattServiceProvider,
                GattServiceProviderAdvertisementStatusChangedEventArgs,
            >::new(move |_, args| {
                if let Some(a) = args.as_ref() {
                    ge.lock().unwrap_or_else(|e| e.into_inner()).push(format!(
                        "{}({:?})",
                        a.Status().map(|s| s.0).unwrap_or(-1),
                        a.Error().ok()
                    ));
                }
                Ok(())
            }))
            .expect("at");

        let run_case = |label: &str,
                        disc: bool,
                        with_service_data: bool,
                        with_pub: Option<bool>,
                        scan_ext: bool| {
            gatt_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let params = GattServiceProviderAdvertisingParameters::new().expect("params");
            let _ = params.SetIsConnectable(true);
            let _ = params.SetIsDiscoverable(disc);
            if with_service_data {
                let payload = encode_lyra_advertisement(
                    0x0309,
                    4,
                    0xFEF4_9D89,
                    "1234567890",
                    "LITMOON的天",
                    24,
                );
                let buf = write_ibuffer(&payload).expect("sd_buf");
                let r = params.SetServiceData(&buf);
                println!("  [{label}] SetServiceData={r:?}");
            }
            let r_start = sp.StartAdvertisingWithParameters(&params);
            let pub_handle = with_pub.map(|ext| {
                let adv = build_fcc0_advertisement(
                    "1234567890",
                    "LITMOON的天",
                    4,
                    if ext { 25 } else { 24 },
                )
                .expect("adv");
                let p = BluetoothLEAdvertisementPublisher::Create(&adv).expect("pub");
                let _ = p.SetUseExtendedAdvertisement(ext);
                let ps = p.Start();
                println!("  [{label}] pub(ext={ext}).Start()={ps:?}");
                p
            });
            let w = BluetoothLEAdvertisementWatcher::new().expect("watcher");
            let _ = w.SetScanningMode(BluetoothLEScanningMode::Active);
            let _ = w.SetAllowExtendedAdvertisements(scan_ext);
            let count = Arc::new(AtomicU64::new(0));
            let c2 = count.clone();
            let rt = w
                .Received(&TypedEventHandler::new(move |_, _| {
                    c2.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }))
                .expect("rt");
            let _ = w.Start();
            std::thread::sleep(Duration::from_secs(4));
            let ads = count.load(Ordering::Relaxed);
            let _ = w.Stop();
            let _ = w.RemoveReceived(rt);
            if let Some(p) = pub_handle {
                let _ = p.Stop();
            }
            let _ = sp.StopAdvertising();
            std::thread::sleep(Duration::from_millis(500));
            let evs = gatt_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            println!("  [{label}] gatt_start={r_start:?} raw_ads={ads} gatt_events={evs:?}");
        };

        run_case("A: gatt(c=1,d=1)+sd NO-pub", true, true, None, true);
        run_case(
            "B: gatt(c=1,d=0) + pub(legacy)",
            false,
            false,
            Some(false),
            true,
        );
        run_case("C: gatt(c=1,d=1) + pub(ext)", true, false, Some(true), true);
        run_case(
            "D: gatt(c=1,d=0) + pub(ext)",
            false,
            false,
            Some(true),
            true,
        );
        run_case("E: gatt(c=1,d=1) NO-pub", true, false, None, true);

        let _ = sp.RemoveAdvertisementStatusChanged(at);
    }

    #[tokio::test]
    async fn captured_runtime_handle_spawns_from_non_tokio_os_thread() {
        // Regression test for SWARM-H01: WinRT TypedEventHandler callbacks execute on OS
        // COM/RPC threads without a thread-local Tokio reactor; spawning via a captured
        // `Handle` must succeed without panicking.
        let handle = tokio::runtime::Handle::current();
        let (tx, rx) = oneshot::channel::<u32>();
        std::thread::spawn(move || {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "OS thread must not have a Tokio context"
            );
            handle.spawn(async move {
                let _ = tx.send(42);
            });
        })
        .join()
        .expect("OS thread must not panic");
        assert_eq!(rx.await.expect("spawned task must complete"), 42);
    }

    #[test]
    #[ignore = "live hardware probe for GattServiceProvider ServiceData length limit"]
    fn ble_sd_len_probe() {
        use windows::Devices::Bluetooth::BluetoothAdapter;
        if let Ok(op) = BluetoothAdapter::GetDefaultAsync()
            && let Ok(ad) = op.get()
        {
            println!(
                "adapter addr={:012X} peripheral={} ext_adv={} max_adv_len={:?}",
                ad.BluetoothAddress().unwrap_or(0),
                ad.IsPeripheralRoleSupported().unwrap_or(false),
                ad.IsExtendedAdvertisingSupported().unwrap_or(false),
                ad.MaxAdvertisementDataLength().ok(),
            );
        }
        let svc_guid = GUID::from_u128(LYRA_SERVICE_BASE_U128);
        let res = GattServiceProvider::CreateAsync(svc_guid)
            .expect("create")
            .get()
            .expect("await");
        let sp = res.ServiceProvider().expect("sp");
        let svc = sp.Service().expect("svc");
        let wp = GattLocalCharacteristicParameters::new().expect("wp");
        let _ = wp.SetCharacteristicProperties(
            GattCharacteristicProperties::Write
                | GattCharacteristicProperties::WriteWithoutResponse,
        );
        let _ = wp.SetWriteProtectionLevel(GattProtectionLevel::Plain);
        let _wc = svc
            .CreateCharacteristicAsync(GUID::from_u128(LYRA_WRITE_CHAR_U128), &wp)
            .expect("wc")
            .get()
            .expect("wc_await");

        let evs = Arc::new(Mutex::new(Vec::<String>::new()));
        let evs2 = evs.clone();
        let tok = sp
            .AdvertisementStatusChanged(&TypedEventHandler::<
                GattServiceProvider,
                GattServiceProviderAdvertisementStatusChangedEventArgs,
            >::new(move |_, args| {
                if let Some(a) = args.as_ref() {
                    evs2.lock().unwrap().push(format!(
                        "{}({:?})",
                        a.Status().map(|s| s.0).unwrap_or(-1),
                        a.Error().ok()
                    ));
                }
                Ok(())
            }))
            .expect("tok");

        for disc in [true, false] {
            for len in [0usize, 4, 7, 9, 11, 13, 15, 16, 17, 18, 20, 22, 24] {
                evs.lock().unwrap().clear();
                let p = GattServiceProviderAdvertisingParameters::new().expect("p");
                let _ = p.SetIsConnectable(true);
                let _ = p.SetIsDiscoverable(disc);
                let sd_res = if len > 0 {
                    let data = vec![0xAAu8; len];
                    write_ibuffer(&data).and_then(|b| p.SetServiceData(&b).map_err(Into::into))
                } else {
                    Ok(())
                };
                let start_res = sp.StartAdvertisingWithParameters(&p);
                std::thread::sleep(Duration::from_millis(500));
                let cur = sp.AdvertisementStatus().ok();
                let _ = sp.StopAdvertising();
                std::thread::sleep(Duration::from_millis(150));
                let log = evs.lock().unwrap().clone();
                println!(
                    "disc={disc:<5} len={len:>2} sd_ok={} start_ok={} cur={cur:?} evs={log:?}",
                    sd_res.is_ok(),
                    start_res.is_ok()
                );
            }
        }
        let _ = sp.RemoveAdvertisementStatusChanged(tok);
    }
}
