//! Cross-platform pure-Rust Xiaomi HyperConnect / Lyra LAN core.
//! Zero proprietary Xiaomi binaries, zero OpenSSL, zero FFmpeg.
pub mod common;
pub mod config;
pub mod features;
pub mod identity;
pub mod modules;
pub mod paths;
pub mod proximity;
pub mod session;
pub mod transport;
pub mod updater;

pub const DEFAULT_DEVICE_NAME: &str = "MiHyperConnect";
pub use common::{Error, Result};
pub use config::{AppConfig, ClipboardSyncMode, MirrorBackend, UpdateSource};
pub use features::{clipboard, mirror, mishare};
pub use identity::{
    Account, AccountRecord, AccountStore, Credentials, DeviceProfile, QrLogin, ServiceRegion,
};
pub use mi_proto as protocol;
pub use proximity::{BleDevice, WifiCapabilities};
pub use session::{ConnectOptions, LinkKind, Session};
pub use transport::ble;
pub use transport::discovery;
