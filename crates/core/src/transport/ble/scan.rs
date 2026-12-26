//! Pure-Rust Xiaomi Lyra BLE advertisement parser and device types.
use crate::Result;
use anyhow::{Context, ensure};
use sha2::{Digest, Sha256};

/// 16-bit Service UUIDs carried in Xiaomi Lyra BLE advertisements.
pub const UUID_FCC0_16: u16 = 0xFCC0;
pub const UUID_FC66_16: u16 = 0xFC66;

/// Standard 128-bit Lyra GATT Service & Characteristic UUIDs (big-endian hex).
pub const LYRA_SERVICE_BASE_U128: u128 = 0x0000_fcc0_0000_1000_8000_0080_5f9b_34fb;
pub const LYRA_SERVICE_ALT_U128: u128 = 0x0000_fcc0_36a2_11ea_8467_484d_7e99_a198;
pub const LYRA_WRITE_CHAR_U128: u128 = 0x0000_0001_09da_4bed_9652_f507_366f_cfc5;
pub const LYRA_NOTIFY_CHAR_U128: u128 = 0x0000_0002_09da_4bed_9652_f507_366f_cfc5;

/// Computes the 2-byte SHA-256 account prefix advertised by Lyra BLE devices.
pub fn account_filter_bytes(uid: &str) -> [u8; 2] {
    let digest = Sha256::digest(uid.as_bytes());
    [digest[0], digest[1]]
}

/// Decodes a UTF-8 byte slice that may have been truncated mid-codepoint by a 15-byte TLV cap.
pub fn decode_truncated_utf8(bytes: &[u8]) -> Option<String> {
    let mut end = bytes.len();
    while end > 0 {
        if let Ok(s) = std::str::from_utf8(&bytes[..end]) {
            let trimmed = s.trim_matches(char::from(0)).trim();
            return (!trimmed.is_empty()).then(|| trimmed.to_owned());
        }
        end -= 1;
    }
    None
}

fn looks_like_mac(name: &str) -> bool {
    let parts: Vec<&str> = name.split([':', '-']).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Picks the richest non-MAC device label between the advertisement TLV name and OS local name.
pub fn resolve_ble_device_name(
    adv_name: Option<&str>,
    local_name: Option<&str>,
    fallback: &str,
) -> String {
    let local = local_name
        .map(str::trim)
        .filter(|s| !s.is_empty() && !looks_like_mac(s));
    let adv = adv_name
        .map(str::trim)
        .filter(|s| !s.is_empty() && !looks_like_mac(s));
    match (adv, local) {
        (Some(a), Some(l)) if l.starts_with(a) && l.len() > a.len() => l.to_owned(),
        (Some(a), _) => a.to_owned(),
        (None, Some(l)) => l.to_owned(),
        (None, None) => fallback.to_owned(),
    }
}

/// Parsed Lyra BLE service-data TLV payload (`0xFCC0` / `0xFC66`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleAdvertisement {
    pub flags: u16,
    pub device_type: u8,
    pub advertising_id: u32,
    pub same_account: Option<bool>,
    pub name: Option<String>,
    pub records: Vec<(u8, Vec<u8>)>,
}

impl BleAdvertisement {
    /// Parses a raw Lyra service-data payload (excluding the 2-byte/16-byte UUID prefix).
    pub fn parse(data: &[u8], account_filter: [u8; 2]) -> Result<Self> {
        ensure!(
            data.len() >= 7,
            "Lyra BLE advertisement header is incomplete ({} bytes)",
            data.len()
        );
        let flags = u16::from_be_bytes([data[0], data[1]]);
        let mut pos = 7;
        let same_account = if flags & 1 != 0 {
            ensure!(
                data.len() >= pos + 2,
                "Lyra BLE account filter is incomplete"
            );
            let matched = data[pos] == account_filter[0] && data[pos + 1] == account_filter[1];
            pos += 2;
            Some(matched)
        } else {
            None
        };
        for (flag, skip_len) in [(2u16, 2usize), (4u16, 3usize)] {
            if flags & flag != 0 {
                pos += skip_len;
            }
        }
        ensure!(
            pos <= data.len(),
            "Lyra BLE optional filter fields exceed packet length"
        );
        let mut records = Vec::new();
        let mut name = None;
        while pos < data.len() {
            let head = data[pos];
            pos += 1;
            let (kind, len) = if head < 0xA0 {
                (head >> 4, usize::from(head & 0x0F))
            } else {
                let raw_len = *data
                    .get(pos)
                    .context("Lyra BLE extended record length missing")?;
                pos += 1;
                (
                    head,
                    usize::from(if flags & 0x0100 != 0 {
                        raw_len
                    } else {
                        raw_len >> 4
                    }),
                )
            };
            let end = pos
                .checked_add(len)
                .context("Lyra BLE record length overflow")?;
            let value = data
                .get(pos..end)
                .context("Lyra BLE record payload truncated")?;
            if kind == 2 {
                name = decode_truncated_utf8(value);
            }
            records.push((kind, value.to_vec()));
            pos = end;
        }
        Ok(Self {
            flags,
            device_type: data[2],
            advertising_id: u32::from_be_bytes([data[3], data[4], data[5], data[6]]),
            same_account,
            name,
            records,
        })
    }
}

/// Discovered nearby Xiaomi Lyra device over BLE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleDevice {
    /// Raw 48-bit Bluetooth LE address (suitable for Windows `FromBluetoothAddressAsync`).
    pub bt_address: u64,
    /// Human-readable colon-separated uppercase MAC (`AA:BB:CC:DD:EE:FF`).
    pub address: String,
    pub name: String,
    pub rssi: Option<i16>,
    pub service_uuid: u16,
    pub advertisement: BleAdvertisement,
}

impl BleDevice {
    pub fn format_bt_address(addr: u64) -> String {
        let b = addr.to_be_bytes();
        format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            b[2], b[3], b[4], b[5], b[6], b[7]
        )
    }
}

#[derive(Clone, Debug)]
pub enum BleEvent {
    Upsert(BleDevice),
    Removed { address: String },
}

/// Truncates `s` to at most `max_bytes` along a valid UTF-8 character boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &[u8] {
    let bytes = s.as_bytes();
    if bytes.len() <= max_bytes {
        return bytes;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &bytes[..end]
}

/// Derives a stable 32-bit Lyra BLE advertising ID from the account UID.
pub fn stable_advertising_id(uid: &str) -> u32 {
    let digest = Sha256::digest(uid.as_bytes());
    let id = u32::from_be_bytes([digest[2], digest[3], digest[4], digest[5]]);
    if id == 0 { 0x0001_0001 } else { id }
}

/// Encodes a Lyra `0xFCC0` BLE Service Data payload (excluding the 2-byte UUID prefix).
///
/// Uses `flags = 0x0309` matching real Xiaomi HyperOS devices (`same_account` filter present).
/// Truncates `device_name` on a UTF-8 boundary so the total payload fits within `max_payload_bytes`
/// (e.g. `24` bytes for legacy 31-byte BLE AD packets once Flags `3B` + AD header `4B` are added).
pub fn encode_lyra_advertisement(
    flags: u16,
    device_type: u8,
    advertising_id: u32,
    account_uid: &str,
    device_name: &str,
    max_payload_bytes: usize,
) -> Vec<u8> {
    let filter = account_filter_bytes(account_uid);
    let mut out = Vec::with_capacity(max_payload_bytes.max(9));
    let flags = flags | 0x0001; // always include 2-byte account filter
    out.extend_from_slice(&flags.to_be_bytes());
    out.push(device_type);
    out.extend_from_slice(&advertising_id.to_be_bytes());
    out.extend_from_slice(&filter);

    if let Some(name_cap) = max_payload_bytes.checked_sub(out.len() + 1) {
        let cap = name_cap.min(15);
        let name_bytes = truncate_utf8(device_name.trim(), cap);
        if !name_bytes.is_empty() {
            out.push((2 << 4) | (name_bytes.len() as u8));
            out.extend_from_slice(name_bytes);
        }
    }
    out
}

/// Extracts a `(service_uuid16, payload_slice)` pair from a raw BLE AD Service Data section.
/// Handles AD type `0x16` (16-bit UUID LE) and `0x21` (128-bit UUID LE).
pub fn extract_lyra_service_data(ad_type: u8, data: &[u8]) -> Option<(u16, &[u8])> {
    match ad_type {
        0x16 if data.len() >= 2 => {
            let uuid = u16::from_le_bytes([data[0], data[1]]);
            if uuid == UUID_FCC0_16 || uuid == UUID_FC66_16 {
                Some((uuid, &data[2..]))
            } else {
                None
            }
        }
        0x21 if data.len() >= 16 => {
            let mut le = [0u8; 16];
            le.copy_from_slice(&data[..16]);
            let uuid = u128::from_le_bytes(le);
            if uuid == LYRA_SERVICE_BASE_U128 || uuid == LYRA_SERVICE_ALT_U128 {
                Some((UUID_FCC0_16, &data[16..]))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lyra_fcc0_advertisement_with_account_match_and_name() {
        let filter = account_filter_bytes("1234567890");
        let name = b"Xiaomi 17 Pro";
        // flags=0x0001 (has 2-byte account filter), device_type=1 (phone), adv_id=0x01020304
        let mut raw = vec![0x00, 0x01, 0x01, 0x01, 0x02, 0x03, 0x04];
        raw.extend_from_slice(&filter);
        // TLV kind=2, len=13 -> head = (2 << 4) | 13 = 0x2D
        raw.push((2 << 4) | (name.len() as u8));
        raw.extend_from_slice(name);

        let adv = BleAdvertisement::parse(&raw, filter).unwrap();
        assert_eq!(adv.device_type, 1);
        assert_eq!(adv.advertising_id, 0x0102_0304);
        assert_eq!(adv.same_account, Some(true));
        assert_eq!(adv.name.as_deref(), Some("Xiaomi 17 Pro"));

        let mismatch = BleAdvertisement::parse(&raw, [filter[0] ^ 0xFF, filter[1]]).unwrap();
        assert_eq!(mismatch.same_account, Some(false));
    }

    #[test]
    fn extracts_service_data_from_16bit_and_128bit_ad_sections() {
        let mut ad16 = vec![0xC0, 0xFC, 0x00, 0x01, 0x01];
        assert_eq!(
            extract_lyra_service_data(0x16, &ad16),
            Some((UUID_FCC0_16, &ad16[2..]))
        );
        ad16[0] = 0x95;
        ad16[1] = 0xFE;
        assert_eq!(extract_lyra_service_data(0x16, &ad16), None);

        let mut ad128 = LYRA_SERVICE_BASE_U128.to_le_bytes().to_vec();
        ad128.extend_from_slice(&[0xAA, 0xBB]);
        assert_eq!(
            extract_lyra_service_data(0x21, &ad128),
            Some((UUID_FCC0_16, &ad128[16..]))
        );
    }

    #[test]
    fn truncated_utf8_and_name_resolution_work() {
        let mid_cjk = b"Phone.\xe7";
        assert_eq!(decode_truncated_utf8(mid_cjk).as_deref(), Some("Phone."));
        assert_eq!(
            resolve_ble_device_name(Some("Xiaomi 17"), Some("Xiaomi 17 Pro"), "fallback"),
            "Xiaomi 17 Pro"
        );
        assert_eq!(
            resolve_ble_device_name(Some("Xiaomi 17"), Some("AA:BB:CC:DD:EE:FF"), "fallback"),
            "Xiaomi 17"
        );
    }

    #[test]
    fn formats_48bit_bluetooth_address() {
        assert_eq!(
            BleDevice::format_bt_address(0x0000_AABB_CCDD_EEFF),
            "AA:BB:CC:DD:EE:FF"
        );
    }

    #[test]
    fn encode_lyra_advertisement_roundtrips_and_truncates_utf8() {
        let uid = "1234567890";
        let adv_id = stable_advertising_id(uid);
        let payload = encode_lyra_advertisement(0x0309, 4, adv_id, uid, "今川金的电脑PC", 24);
        assert!(payload.len() <= 24, "len={}", payload.len());
        let parsed = BleAdvertisement::parse(&payload, account_filter_bytes(uid)).unwrap();
        assert_eq!(parsed.flags, 0x0309);
        assert_eq!(parsed.device_type, 4);
        assert_eq!(parsed.advertising_id, adv_id);
        assert_eq!(parsed.same_account, Some(true));
        // "今川金的" is 12 bytes, "电" would push it to 15 bytes (> 14 max)
        assert_eq!(parsed.name.as_deref(), Some("今川金的"));
        let mismatch = BleAdvertisement::parse(&payload, [0x00, 0x01]).unwrap();
        assert_eq!(mismatch.same_account, Some(false));
    }
}
