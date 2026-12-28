//! RTP packet unwrapper and MPEG-TS demultiplexer for Xiaomi WFD / Miracast streams.
//!
//! Demultiplexes 188-byte MPEG-TS packets carried inside RTP (either over RTSP TCP
//! interleaved `$` frames or UDP datagrams), dynamically discovers Video (H.264 / HEVC)
//! and Audio (ADTS AAC / LATM AAC / LPCM) elementary stream PIDs via PAT + PMT, and
//! reassembles PES access units with 90 kHz PTS timestamps.

use std::collections::HashMap;

const TS_PACKET_LEN: usize = 188;
const TS_SYNC_BYTE: u8 = 0x47;
const MAX_PES_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_TS_RESYNC_BUFFER_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    Hevc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioCodec {
    AacAdts,
    AacLatm,
    Lpcm,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaSample {
    Video {
        codec: VideoCodec,
        pts_90k: Option<u64>,
        data: Vec<u8>,
    },
    Audio {
        codec: AudioCodec,
        pts_90k: Option<u64>,
        data: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrackKind {
    Video(VideoCodec),
    Audio(AudioCodec),
}

struct PesAccumulator {
    kind: TrackKind,
    pts_90k: Option<u64>,
    buf: Vec<u8>,
    active: bool,
    overflowed: bool,
}

impl PesAccumulator {
    fn new(kind: TrackKind) -> Self {
        Self {
            kind,
            pts_90k: None,
            buf: Vec::with_capacity(8192),
            active: false,
            overflowed: false,
        }
    }

    fn flush(&mut self) -> Option<MediaSample> {
        if !self.active || self.overflowed || self.buf.is_empty() {
            self.active = false;
            self.overflowed = false;
            self.buf.clear();
            self.pts_90k = None;
            return None;
        }
        let data = std::mem::take(&mut self.buf);
        let pts_90k = self.pts_90k.take();
        self.active = false;
        self.overflowed = false;
        Some(match self.kind {
            TrackKind::Video(codec) => MediaSample::Video {
                codec,
                pts_90k,
                data,
            },
            TrackKind::Audio(codec) => MediaSample::Audio {
                codec,
                pts_90k,
                data,
            },
        })
    }

    fn push_pes_start(&mut self, payload: &[u8]) -> Option<MediaSample> {
        let emitted = self.flush();
        if payload.len() < 9 || payload[0] != 0x00 || payload[1] != 0x00 || payload[2] != 0x01 {
            return emitted;
        }
        let flags = payload[7];
        let hdr_data_len = payload[8] as usize;
        let data_start = 9usize.saturating_add(hdr_data_len);
        if data_start > payload.len() {
            return emitted;
        }
        let pts_90k = if (flags & 0x80) != 0 && hdr_data_len >= 5 && payload.len() >= 14 {
            parse_pes_pts(&payload[9..14])
        } else {
            None
        };
        self.active = true;
        self.overflowed = false;
        self.pts_90k = pts_90k;
        self.buf.clear();
        self.append_bytes(&payload[data_start..]);
        emitted
    }

    fn append_bytes(&mut self, bytes: &[u8]) {
        if !self.active || self.overflowed || bytes.is_empty() {
            return;
        }
        if self.buf.len().saturating_add(bytes.len()) > MAX_PES_BUFFER_BYTES {
            tracing::warn!(
                "[mirror-ts] PES buffer exceeded {} bytes; dropping corrupted access unit",
                MAX_PES_BUFFER_BYTES
            );
            self.buf.clear();
            self.overflowed = true;
            return;
        }
        self.buf.extend_from_slice(bytes);
    }
}

/// Unwraps a standard RFC 3550 RTP packet and returns its payload slice (usually 1..N 188-byte TS packets).
pub fn unwrap_rtp_payload(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 12 {
        return None;
    }
    let v = (packet[0] >> 6) & 0x03;
    if v != 2 {
        return None;
    }
    let has_padding = (packet[0] & 0x20) != 0;
    let has_extension = (packet[0] & 0x10) != 0;
    let csrc_count = (packet[0] & 0x0F) as usize;
    let mut offset = 12usize.saturating_add(csrc_count * 4);
    if offset > packet.len() {
        return None;
    }
    if has_extension {
        if offset + 4 > packet.len() {
            return None;
        }
        let ext_words = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset = offset.saturating_add(4 + ext_words * 4);
        if offset > packet.len() {
            return None;
        }
    }
    let mut end = packet.len();
    if has_padding {
        let pad_len = *packet.last()? as usize;
        if pad_len == 0 || pad_len > end.saturating_sub(offset) {
            return None;
        }
        end -= pad_len;
    }
    Some(&packet[offset..end])
}

fn parse_pes_pts(b: &[u8]) -> Option<u64> {
    if b.len() < 5 {
        return None;
    }
    // 33-bit PTS encoded across 5 bytes:
    // [32..30] in b[0] bits 3..1, [29..22] in b[1], [21..15] in b[2] bits 7..1,
    // [14..7] in b[3], [6..0] in b[4] bits 7..1.
    let p32_30 = u64::from((b[0] >> 1) & 0x07) << 30;
    let p29_22 = u64::from(b[1]) << 22;
    let p21_15 = u64::from((b[2] >> 1) & 0x7F) << 15;
    let p14_7 = u64::from(b[3]) << 7;
    let p6_0 = u64::from((b[4] >> 1) & 0x7F);
    Some(p32_30 | p29_22 | p21_15 | p14_7 | p6_0)
}

/// Stateful MPEG-TS demultiplexer supporting dynamic PAT/PMT discovery and PES reassembly.
#[derive(Default)]
pub struct TsDemuxer {
    sync_buf: Vec<u8>,
    pmt_pid: Option<u16>,
    tracks: HashMap<u16, PesAccumulator>,
}

impl TsDemuxer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds raw MPEG-TS bytes (e.g. unwrapped RTP payload) and appends any completed
    /// elementary stream samples into `out`.
    pub fn push_ts_bytes(&mut self, data: &[u8], out: &mut Vec<MediaSample>) {
        if data.is_empty() {
            return;
        }
        if self.sync_buf.len().saturating_add(data.len()) > MAX_TS_RESYNC_BUFFER_BYTES {
            self.sync_buf.clear();
        }
        self.sync_buf.extend_from_slice(data);

        let mut consumed = 0usize;
        while self.sync_buf.len().saturating_sub(consumed) >= TS_PACKET_LEN {
            if self.sync_buf[consumed] != TS_SYNC_BYTE {
                if let Some(rel) = self.sync_buf[consumed..]
                    .iter()
                    .position(|&b| b == TS_SYNC_BYTE)
                {
                    consumed += rel;
                    if self.sync_buf.len().saturating_sub(consumed) < TS_PACKET_LEN {
                        break;
                    }
                } else {
                    consumed = self.sync_buf.len();
                    break;
                }
            }
            // Verify next packet's sync byte if available to avoid false 0x47 inside payload.
            if self.sync_buf.len().saturating_sub(consumed) > TS_PACKET_LEN
                && self.sync_buf[consumed + TS_PACKET_LEN] != TS_SYNC_BYTE
            {
                consumed += 1;
                continue;
            }
            let pkt: [u8; TS_PACKET_LEN] =
                match self.sync_buf[consumed..consumed + TS_PACKET_LEN].try_into() {
                    Ok(p) => p,
                    Err(_) => break,
                };
            consumed += TS_PACKET_LEN;
            self.process_packet(&pkt, out);
        }
        if consumed > 0 {
            self.sync_buf.drain(..consumed);
        }
    }

    /// Feeds a raw RTP packet (unwraps RTP header then demultiplexes MPEG-TS).
    pub fn push_rtp_packet(&mut self, rtp_packet: &[u8], out: &mut Vec<MediaSample>) {
        if let Some(ts_payload) = unwrap_rtp_payload(rtp_packet) {
            self.push_ts_bytes(ts_payload, out);
        }
    }

    /// Flushes any buffered final access units (e.g. on stream EOF).
    pub fn flush(&mut self, out: &mut Vec<MediaSample>) {
        for acc in self.tracks.values_mut() {
            if let Some(sample) = acc.flush() {
                out.push(sample);
            }
        }
    }

    fn process_packet(&mut self, pkt: &[u8; TS_PACKET_LEN], out: &mut Vec<MediaSample>) {
        if (pkt[1] & 0x80) != 0 {
            // Transport Error Indicator set; skip damaged packet.
            return;
        }
        let pusi = (pkt[1] & 0x40) != 0;
        let pid = u16::from_be_bytes([pkt[1] & 0x1F, pkt[2]]);
        let afc = (pkt[3] >> 4) & 0x03;
        if afc == 0 || afc == 2 {
            // No payload.
            return;
        }
        let mut offset = 4usize;
        if afc == 3 {
            let af_len = pkt[4] as usize;
            offset = 5usize.saturating_add(af_len);
            if offset >= TS_PACKET_LEN {
                return;
            }
        }
        let payload = &pkt[offset..];
        if pid == 0x0000 {
            self.parse_pat(payload, pusi);
        } else if self.pmt_pid == Some(pid) {
            self.parse_pmt(payload, pusi);
        } else if let Some(acc) = self.tracks.get_mut(&pid) {
            if pusi {
                if let Some(sample) = acc.push_pes_start(payload) {
                    out.push(sample);
                }
            } else {
                acc.append_bytes(payload);
            }
        }
    }

    fn parse_pat(&mut self, payload: &[u8], pusi: bool) {
        if !pusi || payload.is_empty() {
            return;
        }
        let pointer = payload[0] as usize;
        let start = 1usize.saturating_add(pointer);
        if start + 8 > payload.len() {
            return;
        }
        let sec = &payload[start..];
        if sec[0] != 0x00 {
            return;
        }
        let sec_len = usize::from(u16::from_be_bytes([sec[1] & 0x0F, sec[2]]));
        let sec_end = 3usize.saturating_add(sec_len).min(sec.len());
        if sec_end < 12 {
            return;
        }
        // Program entries start at offset 8, end 4 bytes before sec_end (CRC32).
        let mut pos = 8usize;
        while pos + 4 <= sec_end.saturating_sub(4) {
            let prog_num = u16::from_be_bytes([sec[pos], sec[pos + 1]]);
            let prog_pid = u16::from_be_bytes([sec[pos + 2] & 0x1F, sec[pos + 3]]);
            if prog_num != 0 && prog_pid != 0 {
                self.pmt_pid = Some(prog_pid);
                break;
            }
            pos += 4;
        }
    }

    fn parse_pmt(&mut self, payload: &[u8], pusi: bool) {
        if !pusi || payload.is_empty() {
            return;
        }
        let pointer = payload[0] as usize;
        let start = 1usize.saturating_add(pointer);
        if start + 12 > payload.len() {
            return;
        }
        let sec = &payload[start..];
        if sec[0] != 0x02 {
            return;
        }
        let sec_len = usize::from(u16::from_be_bytes([sec[1] & 0x0F, sec[2]]));
        let sec_end = 3usize.saturating_add(sec_len).min(sec.len());
        if sec_end < 16 {
            return;
        }
        let prog_info_len = usize::from(u16::from_be_bytes([sec[10] & 0x0F, sec[11]]));
        let mut pos = 12usize.saturating_add(prog_info_len);
        let limit = sec_end.saturating_sub(4);
        while pos + 5 <= limit {
            let stream_type = sec[pos];
            let es_pid = u16::from_be_bytes([sec[pos + 1] & 0x1F, sec[pos + 2]]);
            let es_info_len = usize::from(u16::from_be_bytes([sec[pos + 3] & 0x0F, sec[pos + 4]]));
            let kind = match stream_type {
                0x1B => Some(TrackKind::Video(VideoCodec::H264)),
                0x24 => Some(TrackKind::Video(VideoCodec::Hevc)),
                0x0F => Some(TrackKind::Audio(AudioCodec::AacAdts)),
                0x11 => Some(TrackKind::Audio(AudioCodec::AacLatm)),
                0x83 => Some(TrackKind::Audio(AudioCodec::Lpcm)),
                _ => None,
            };
            if let Some(kind) = kind {
                self.tracks
                    .entry(es_pid)
                    .or_insert_with(|| PesAccumulator::new(kind));
            }
            pos = pos.saturating_add(5 + es_info_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ts_packet(pid: u16, pusi: bool, payload: &[u8]) -> [u8; TS_PACKET_LEN] {
        let mut pkt = [0xFFu8; TS_PACKET_LEN];
        pkt[0] = TS_SYNC_BYTE;
        pkt[1] = (if pusi { 0x40 } else { 0x00 }) | ((pid >> 8) as u8 & 0x1F);
        pkt[2] = (pid & 0xFF) as u8;
        pkt[3] = 0x10; // payload only
        let copy_len = payload.len().min(TS_PACKET_LEN - 4);
        pkt[4..4 + copy_len].copy_from_slice(&payload[..copy_len]);
        pkt
    }

    fn encode_pts(pts: u64) -> [u8; 5] {
        [
            0x21 | (((pts >> 30) as u8 & 0x07) << 1),
            ((pts >> 22) & 0xFF) as u8,
            0x01 | (((pts >> 15) as u8 & 0x7F) << 1),
            ((pts >> 7) & 0xFF) as u8,
            0x01 | ((pts as u8 & 0x7F) << 1),
        ]
    }

    #[test]
    fn rtp_unwrap_handles_basic_and_padding() {
        let mut rtp = vec![0x80, 0x21, 0x00, 0x01, 0, 0, 0, 1, 0, 0, 0, 2];
        rtp.extend_from_slice(b"PAYLOAD");
        assert_eq!(unwrap_rtp_payload(&rtp), Some(&b"PAYLOAD"[..]));

        let mut padded = vec![0xA0, 0x21, 0x00, 0x02, 0, 0, 0, 1, 0, 0, 0, 2];
        padded.extend_from_slice(b"DATA\x00\x00\x03");
        assert_eq!(unwrap_rtp_payload(&padded), Some(&b"DATA"[..]));
    }

    #[test]
    fn ts_demuxer_discovers_pat_pmt_and_reassembles_h264_and_aac() {
        // PAT: program 1 -> PMT PID 0x0100
        let pat_sec = [
            0x00, // pointer_field
            0x00, // table_id = PAT
            0xB0, 0x0D, // section_length = 13 (5 header + 4 entry + 4 CRC)
            0x00, 0x01, 0xC1, 0x00, 0x00, // ts_id, ver, sec_num
            0x00, 0x01, 0xE1, 0x00, // prog 1 -> PID 0x0100
            0x00, 0x00, 0x00, 0x00, // dummy CRC
        ];
        // PMT: H.264 on PID 0x1011, ADTS AAC on PID 0x1100
        let pmt_sec = [
            0x00, // pointer_field
            0x02, // table_id = PMT
            0xB0, 0x17, // section_length = 23 (9 header + 10 entries + 4 CRC)
            0x00, 0x01, 0xC1, 0x00, 0x00, 0xE1, 0x00, 0xF0, 0x00, // prog_info_len = 0
            0x1B, 0xF0, 0x11, 0xF0, 0x00, // H.264 PID 0x1011
            0x0F, 0xF1, 0x00, 0xF0, 0x00, // AAC PID 0x1100
            0x00, 0x00, 0x00, 0x00, // dummy CRC
        ];

        let mut pes_v = vec![0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05];
        pes_v.extend_from_slice(&encode_pts(90_000));
        pes_v.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1E]);

        let mut pes_a = vec![0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x80, 0x05];
        pes_a.extend_from_slice(&encode_pts(45_000));
        pes_a.extend_from_slice(&[0xFF, 0xF1, 0x50, 0x80, 0x02, 0x1F, 0xFC]);

        let mut stream = Vec::new();
        // Leading garbage to test resync.
        stream.extend_from_slice(&[0x12, 0x34, 0x56]);
        stream.extend_from_slice(&make_ts_packet(0x0000, true, &pat_sec));
        stream.extend_from_slice(&make_ts_packet(0x0100, true, &pmt_sec));
        stream.extend_from_slice(&make_ts_packet(0x1011, true, &pes_v));
        stream.extend_from_slice(&make_ts_packet(0x1100, true, &pes_a));

        let mut demux = TsDemuxer::new();
        let mut out = Vec::new();
        demux.push_ts_bytes(&stream, &mut out);
        demux.flush(&mut out);

        assert_eq!(out.len(), 2);
        let has_video = out.iter().any(|s| {
            matches!(
                s,
                MediaSample::Video {
                    codec: VideoCodec::H264,
                    pts_90k: Some(90_000),
                    data
                } if data.starts_with(&[0x00, 0x00, 0x00, 0x01, 0x67])
            )
        });
        let has_audio = out.iter().any(|s| {
            matches!(
                s,
                MediaSample::Audio {
                    codec: AudioCodec::AacAdts,
                    pts_90k: Some(45_000),
                    data
                } if data.starts_with(&[0xFF, 0xF1])
            )
        });
        assert!(has_video);
        assert!(has_audio);
    }
}
