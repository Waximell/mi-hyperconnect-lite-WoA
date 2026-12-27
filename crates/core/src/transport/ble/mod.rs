//! Cross-platform Xiaomi Lyra BLE nearby discovery & GATT control transport.
//!
//! Currently implements native Windows WinRT `BluetoothLEAdvertisementWatcher` +
//! pairing-free `GattDeviceService` client (`win.rs`). Non-Windows platforms
//! compile cleanly against a no-op backend until Linux `AF_BLUETOOTH` L2CAP is added.
pub mod frame;
pub mod link;
#[cfg(target_os = "windows")]
mod peripheral_win;
#[cfg(target_os = "windows")]
mod rfcomm_win;
pub mod scan;
#[cfg(target_os = "windows")]
mod win;

pub use link::BleLink;
pub use scan::{
    BleAdvertisement, BleDevice, BleEvent, LYRA_NOTIFY_CHAR_U128, LYRA_SERVICE_ALT_U128,
    LYRA_SERVICE_BASE_U128, LYRA_WRITE_CHAR_U128, UUID_FC66_16, UUID_FCC0_16, account_filter_bytes,
    decode_truncated_utf8, encode_lyra_advertisement, extract_lyra_service_data,
    resolve_ble_device_name, stable_advertising_id, truncate_utf8,
};

use crate::Result;
use std::time::Duration;
use tokio::sync::mpsc;

/// Framed bidirectional byte channel over one BLE GATT connection.
#[derive(Clone)]
pub struct BleChannel {
    inner: std::sync::Arc<BleChannelInner>,
}

#[cfg(target_os = "windows")]
enum PlatformChannel {
    Client(win::WinBleChannel),
    Server(peripheral_win::WinBleServerHandle),
    Rfcomm(rfcomm_win::WinRfcommChannel),
}

struct BleChannelInner {
    #[cfg(target_os = "windows")]
    platform: PlatformChannel,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    max_packet: usize,
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl BleChannel {
    pub fn max_packet(&self) -> usize {
        self.inner.max_packet
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(std::sync::atomic::Ordering::Acquire)
    }

    pub async fn send(&self, payload: &[u8]) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            match &self.inner.platform {
                PlatformChannel::Client(ch) => ch.send(payload).await,
                PlatformChannel::Server(ch) => ch.send(payload).await,
                PlatformChannel::Rfcomm(ch) => ch.send(payload).await,
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = payload;
            anyhow::bail!("BLE GATT transport is not implemented on this platform yet")
        }
    }

    pub async fn recv(&self) -> Result<Vec<u8>> {
        let mut rx = self.inner.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("BLE GATT channel closed"))
    }

    pub async fn close(&self) -> Result<()> {
        self.inner
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
        #[cfg(target_os = "windows")]
        {
            match &self.inner.platform {
                PlatformChannel::Client(ch) => ch.close().await,
                PlatformChannel::Server(ch) => ch.close().await,
                PlatformChannel::Rfcomm(ch) => ch.close().await,
            }
        }
        Ok(())
    }
}

/// An incoming BLE GATT session accepted by `BlePeripheral`.
pub struct BleInboundConnection {
    pub address: String,
    pub name: String,
    pub channel: BleChannel,
}

/// Active background BLE Peripheral (0xFCC0 advertiser + GATT server) and optional
/// Classic Bluetooth RFCOMM server (`0000fcc0-36a2-11ea-8467-484d7e99a198`). Dropping stops both.
pub struct BlePeripheral {
    #[cfg(target_os = "windows")]
    inner: peripheral_win::WinBlePeripheral,
    #[cfg(target_os = "windows")]
    _rfcomm: Option<rfcomm_win::WinRfcommServer>,
}

impl BlePeripheral {
    /// Starts advertising Xiaomi Lyra `0xFCC0` service data, hosting the pairing-free GATT server,
    /// and (on Windows) opening the standard Classic Bluetooth RFCOMM server (`AF_BTH`).
    pub fn start(
        account_uid: &str,
        device_name: &str,
        device_type: u8,
    ) -> Result<(Self, mpsc::Receiver<BleInboundConnection>)> {
        #[cfg(target_os = "windows")]
        {
            let (inner, mut ble_rx) =
                peripheral_win::WinBlePeripheral::start(account_uid, device_name, device_type)?;
            let (merged_tx, merged_rx) = mpsc::channel::<BleInboundConnection>(16);
            let rfcomm = match rfcomm_win::WinRfcommServer::start(merged_tx.clone()) {
                Ok(srv) => Some(srv),
                Err(err) => {
                    tracing::debug!(
                        "[bt-rfcomm] Classic BT RFCOMM server unavailable (non-fatal): {err:#}"
                    );
                    None
                }
            };
            tokio::spawn(async move {
                while let Some(conn) = ble_rx.recv().await {
                    if merged_tx.send(conn).await.is_err() {
                        break;
                    }
                }
            });
            Ok((
                Self {
                    inner,
                    _rfcomm: rfcomm,
                },
                merged_rx,
            ))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (account_uid, device_name, device_type);
            let (_tx, rx) = mpsc::channel(1);
            Ok((Self {}, rx))
        }
    }

    /// Returns `false` if the OS GATT provider or BLE advertisement publisher
    /// stopped or aborted (e.g. after sleep/resume or Bluetooth radio toggle).
    pub fn is_healthy(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.inner.is_healthy()
        }
        #[cfg(not(target_os = "windows"))]
        {
            true
        }
    }
}

/// Live diagnostic counters for an active BLE advertisement watcher.
#[derive(Clone, Copy, Debug, Default)]
pub struct BleWatcherStats {
    pub raw_ads: u64,
    pub lyra_ads: u64,
    pub restarts: u32,
    pub stopped: bool,
    pub allow_extended: bool,
    pub status_code: Option<i32>,
    pub ms_since_last_raw: Option<u64>,
    pub ms_since_last_lyra: Option<u64>,
}

/// Active background BLE advertisement watcher handle. Dropping stops scanning.
pub struct BleWatcher {
    #[cfg(target_os = "windows")]
    inner: win::WinBleWatcher,
}

impl BleWatcher {
    /// Starts active BLE scanning for Xiaomi Lyra advertisements matching `account_uid`.
    pub fn start(account_uid: &str) -> Result<(Self, mpsc::Receiver<BleEvent>)> {
        #[cfg(target_os = "windows")]
        {
            let (inner, rx) = win::WinBleWatcher::start(account_uid)?;
            Ok((Self { inner }, rx))
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = account_uid;
            let (_tx, rx) = mpsc::channel(1);
            Ok((Self {}, rx))
        }
    }

    /// Cycles the underlying BLE scan (`Stop` -> brief pause -> `Start`) to wake stalled radios
    /// and force fresh active `SCAN_REQ`/`SCAN_RSP` cycles.
    pub fn restart(&self, toggle_extended_if_empty: bool) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            self.inner.restart(toggle_extended_if_empty)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = toggle_extended_if_empty;
            Ok(())
        }
    }

    /// Returns `false` if the OS watcher reported stopped/aborted.
    pub fn is_healthy(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            self.inner.is_healthy()
        }
        #[cfg(not(target_os = "windows"))]
        {
            true
        }
    }

    /// Snapshot of raw/Lyra packet counters and elapsed times since last receipt.
    pub fn stats(&self) -> BleWatcherStats {
        #[cfg(target_os = "windows")]
        {
            self.inner.stats()
        }
        #[cfg(not(target_os = "windows"))]
        {
            BleWatcherStats::default()
        }
    }
}

/// Opens a framed BLE GATT connection to a discovered Xiaomi device.
pub async fn connect_gatt(bt_address: u64, timeout: Duration) -> Result<BleChannel> {
    #[cfg(target_os = "windows")]
    {
        win::connect_gatt(bt_address, timeout).await
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (bt_address, timeout);
        anyhow::bail!("BLE GATT transport is not implemented on this platform yet")
    }
}

/// Returns the local Bluetooth adapter MAC (`AA:BB:CC:DD:EE:FF`) when available.
pub fn local_bluetooth_mac() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        peripheral_win::local_bluetooth_mac()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}
