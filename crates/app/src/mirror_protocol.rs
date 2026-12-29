//! Host ↔ `mi-mirror` plugin protocol (`mirror-ipc-v1`) with mutual HMAC-SHA256 auth.
//! Matches the wire protocol spoken by the standalone `mi-mirror` plugin module.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Plugin IPC protocol version negotiated during handshake.
pub const API_VERSION: &str = "mirror-ipc-v1";
/// Role string enforced by the host daemon for least-privilege mirror access.
pub const PLUGIN_ROLE: &str = "mirror";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HelloInit {
    pub op: String,
    pub role: String,
    pub api_version: String,
    pub client_nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HelloChallenge {
    pub server_nonce: String,
    pub server_proof: String,
    #[serde(default)]
    pub host_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HelloAuth {
    pub op: String,
    pub role: String,
    pub client_proof: String,
    pub device_filter: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthAck {
    pub ok: bool,
    #[serde(default)]
    pub api_version: String,
    #[serde(default)]
    pub message: Option<String>,
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

pub fn compute_server_proof(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("srv:{client_nonce}:{server_nonce}");
    hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

pub fn compute_client_proof(token: &str, client_nonce: &str, server_nonce: &str) -> String {
    let msg = format!("cli:{client_nonce}:{server_nonce}");
    hmac_sha256_hex(token.as_bytes(), msg.as_bytes())
}

pub fn proofs_equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn is_valid_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecentAppItem {
    pub package: String,
    pub name: String,
    #[serde(default)]
    pub accent_rgb: [u8; 3],
}

/// Events pushed from the host daemon to the `mi-mirror` plugin.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostEvent {
    ScreenUpdate {
        session_id: u64,
        screen_id: u32,
        device_name: String,
        width: u32,
        height: u32,
        real_width: u32,
        real_height: u32,
        landscape: bool,
        app_name: String,
        package: String,
        volume: i32,
        supports_volume: bool,
    },
    // Older bridges ignore this event instead of recreating an active screen.
    ScreenResize {
        session_id: u64,
        screen_id: u32,
        width: u32,
        height: u32,
        real_width: u32,
        real_height: u32,
    },
    MediaEndpoint {
        session_id: u64,
        screen_id: u32,
        host: String,
        port: u16,
        codec: String,
    },
    AudioFocus {
        session_id: u64,
        screen_id: u32,
        muted: bool,
        package_name: String,
    },
    RecentApps {
        items: Vec<RecentAppItem>,
    },
    Telemetry {
        fps: f32,
        latency_ms: u32,
        bitrate_kbps: u32,
        decoder: String,
    },
    Log {
        message: String,
    },
    Disconnected {
        reason: String,
    },
}

/// Commands sent from the `mi-mirror` plugin to the host daemon.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PluginCommand {
    OfficialInput {
        session_id: u64,
        screen_id: u32,
        frame: Vec<u8>,
    },
    FirstFrame {
        session_id: u64,
        screen_id: u32,
        width: u32,
        height: u32,
    },
    ScreenBusy {
        session_id: u64,
        screen_id: u32,
        client_active: bool,
    },
    RequestDesktop,
    LaunchApp {
        package: String,
        width: u32,
        height: u32,
        density: u32,
        screen_id: u32,
    },
    CloseScreen {
        session_id: u64,
        screen_id: u32,
    },
    ScreenAck {
        session_id: u64,
        screen_id: u32,
    },
    MouseInput {
        session_id: u64,
        screen_id: u32,
        action: u32,
        state: u32,
        x: i32,
        y: i32,
        scroll: i32,
    },
    KeyInput {
        session_id: u64,
        screen_id: u32,
        code: u32,
        meta: u32,
        down: bool,
    },
    TextInput {
        session_id: u64,
        screen_id: u32,
        text: String,
    },
    VolumeSet {
        basis_points: u32,
    },
    SetMuted {
        session_id: u64,
        screen_id: u32,
        muted: bool,
    },
    RequestRecentApps,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_proofs_match_known_vectors() {
        let token = "mirror-secret-token-0123456789abcdef";
        let s1 = compute_server_proof(token, "1111222233334444", "aaaabbbbccccdddd");
        let c1 = compute_client_proof(token, "1111222233334444", "aaaabbbbccccdddd");
        assert_eq!(
            s1,
            "57ac4f11b15edf40e995f3c5d9c3cff1a3d7504aaac5225ea679dd2e589bc706"
        );
        assert_eq!(
            c1,
            "13f8eae131ec53bb182beeca1d89681dd1ada18bfa662e24f1cca673927668a3"
        );
        assert!(proofs_equal(&s1, &s1));
        assert!(!proofs_equal(&s1, &c1));
    }
}
