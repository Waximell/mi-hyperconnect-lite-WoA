//! Pure-Rust Lyra BLE link-layer packet framing (`0x55 0xAA`, 12-bit length, sequence flags, IEEE CRC-32).
#![cfg_attr(not(target_os = "windows"), allow(dead_code))]
use crate::Result;
use anyhow::{Context, ensure};

const MAGIC: [u8; 2] = [0x55, 0xAA];
const HEADER_LEN: usize = 8;
const CRC_LEN: usize = 4;
const FLAG_FIRST: u8 = 0x80;
const FLAG_LAST: u8 = 0x40;
const FLAG_CRC: u8 = 0x20;
const KIND_MASK: u8 = 0x03;
const KIND_DATA: u8 = 0x00;
const KIND_CONTROL: u8 = 0x01;
const MAX_ASSEMBLER_BYTES: usize = 256 * 1024;

/// Standard IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial).
pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Splits a Lyra frame into BLE GATT packets up to `max_packet` bytes each.
pub(crate) fn pack(payload: &[u8], index: u16, max_packet: usize) -> Result<Vec<Vec<u8>>> {
    ensure!(
        max_packet > HEADER_LEN && max_packet <= 4095,
        "unsupported BLE packet size ({max_packet})"
    );
    let chunk_cap = max_packet - HEADER_LEN;
    let count = payload.len().div_ceil(chunk_cap).max(1);
    ensure!(count <= 256, "BLE payload too large ({count} fragments)");
    let mut packets = Vec::with_capacity(count);
    for seq in 0..count {
        let start = seq * chunk_cap;
        let end = (start + chunk_cap).min(payload.len());
        let length = HEADER_LEN + (end - start);
        let flags =
            if seq == 0 { FLAG_FIRST } else { 0 } | if seq + 1 == count { FLAG_LAST } else { 0 };
        let mut packet = Vec::with_capacity(length);
        packet.extend_from_slice(&[
            MAGIC[0],
            MAGIC[1],
            (length >> 4) as u8,
            ((length << 4) as u8) | (HEADER_LEN as u8),
            (index >> 8) as u8,
            index as u8,
            seq as u8,
            flags,
        ]);
        packet.extend_from_slice(&payload[start..end]);
        packets.push(packet);
    }
    Ok(packets)
}

#[derive(Default)]
pub(crate) struct Assembler {
    pending: Option<(u16, u8, Vec<u8>)>,
}

impl Assembler {
    /// Feeds one raw GATT notification packet and returns a reassembled Lyra frame
    /// once the `FLAG_LAST` fragment arrives.
    pub(crate) fn feed(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        ensure!(
            packet.len() >= HEADER_LEN && packet[..2] == MAGIC,
            "invalid Lyra BLE packet header"
        );
        let length = (usize::from(packet[2]) << 4) | usize::from(packet[3] >> 4);
        ensure!(length == packet.len(), "Lyra BLE packet length mismatch");
        let header_length = usize::from(packet[3] & 0x0F);
        ensure!(
            header_length >= HEADER_LEN && header_length <= length,
            "invalid Lyra BLE header length"
        );
        let flags = packet[7];
        let payload_end = if flags & FLAG_CRC != 0 {
            ensure!(
                length >= HEADER_LEN + CRC_LEN,
                "Lyra BLE CRC packet is incomplete"
            );
            let end = length - CRC_LEN;
            let expected = u32::from_be_bytes([
                packet[end],
                packet[end + 1],
                packet[end + 2],
                packet[end + 3],
            ]);
            ensure!(
                crc32_ieee(&packet[..end]) == expected,
                "Lyra BLE CRC mismatch"
            );
            end
        } else {
            length
        };
        ensure!(
            header_length <= payload_end,
            "invalid Lyra BLE header/CRC overlap"
        );
        if flags & KIND_MASK == KIND_CONTROL {
            tracing::debug!(target: "ble", "[ble] transport control packet received");
            return Ok(None);
        }
        ensure!(
            flags & KIND_MASK == KIND_DATA,
            "unsupported Lyra BLE packet kind"
        );

        let index = u16::from_be_bytes([packet[4], packet[5]]);
        let seq = packet[6];
        let chunk = &packet[header_length..payload_end];
        if flags & FLAG_FIRST != 0 {
            ensure!(
                chunk.len() <= MAX_ASSEMBLER_BYTES,
                "Lyra BLE payload exceeds limit"
            );
            self.pending = Some((index, seq, chunk.to_vec()));
        } else {
            let (prev_index, prev_seq, data) = self
                .pending
                .as_mut()
                .context("Lyra BLE continuation without first fragment")?;
            ensure!(
                *prev_index == index && prev_seq.wrapping_add(1) == seq,
                "Lyra BLE fragment sequence mismatch"
            );
            ensure!(
                data.len()
                    .checked_add(chunk.len())
                    .is_some_and(|n| n <= MAX_ASSEMBLER_BYTES),
                "Lyra BLE reassembled payload exceeds limit"
            );
            data.extend_from_slice(chunk);
            *prev_seq = seq;
        }
        if flags & FLAG_LAST != 0 {
            Ok(self.pending.take().map(|(_, _, data)| data))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_reassemble_multi_fragment_roundtrip() {
        let payload: Vec<u8> = (0..180u8).collect();
        let packets = pack(&payload, 42, 32).unwrap();
        assert!(packets.len() > 1);
        let mut asm = Assembler::default();
        let mut out = None;
        for pkt in &packets {
            out = asm.feed(pkt).unwrap();
        }
        assert_eq!(out, Some(payload));
    }

    #[test]
    fn crc32_packet_verifies_and_rejects_corruption() {
        let payload = b"hello-lyra-ble";
        let length = HEADER_LEN + payload.len() + CRC_LEN;
        let mut pkt = vec![
            MAGIC[0],
            MAGIC[1],
            (length >> 4) as u8,
            ((length << 4) as u8) | (HEADER_LEN as u8),
            0x00,
            0x07,
            0x00,
            FLAG_FIRST | FLAG_LAST | FLAG_CRC,
        ];
        pkt.extend_from_slice(payload);
        let crc = crc32_ieee(&pkt);
        pkt.extend_from_slice(&crc.to_be_bytes());

        let mut asm = Assembler::default();
        assert_eq!(asm.feed(&pkt).unwrap(), Some(payload.to_vec()));

        pkt[HEADER_LEN] ^= 0x01;
        assert!(
            asm.feed(&pkt)
                .unwrap_err()
                .to_string()
                .contains("CRC mismatch")
        );
    }

    #[test]
    fn rejects_overlapping_header_and_crc() {
        let length = 12usize;
        let header_length = 12u8;
        let mut pkt = vec![
            MAGIC[0],
            MAGIC[1],
            (length >> 4) as u8,
            ((length << 4) as u8) | header_length,
            0x00,
            0x01,
            0x00,
            FLAG_CRC | FLAG_FIRST | FLAG_LAST,
        ];
        pkt.extend_from_slice(&crc32_ieee(&pkt).to_be_bytes());
        let mut asm = Assembler::default();
        let err = asm.feed(&pkt).unwrap_err();
        assert!(err.to_string().contains("header/CRC overlap"));
    }
}
