//! Xiaomi WFD / Miracast RTSP/1.0 Sink client (`libmirror.dll` protocol equivalent).
//!
//! Connects to the RTSP port advertised in `ScreenUpdate.port`, executes the WFD M1~M7
//! negotiation (`OPTIONS`, `GET_PARAMETER`, `SET_PARAMETER`, `SETUP`, `PLAY`, `TEARDOWN`),
//! negotiates `RTP/AVP/TCP;interleaved=0-1` (with automatic fallback to `RTP/AVP/UDP`),
//! and streams demultiplexed H.264/HEVC + AAC/LPCM `MediaSample`s to the player.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

use super::ts::{MediaSample, TsDemuxer};
use crate::transport::net_bypass;

const MAX_RTSP_HEADER_BYTES: usize = 16 * 1024;
const MAX_RTSP_BODY_BYTES: usize = 64 * 1024;
const MAX_INTERLEAVED_FRAME_BYTES: usize = 1024 * 1024;
const RTSP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);
const RTSP_READ_TIMEOUT: Duration = Duration::from_secs(20);

/// Default WFD H.264 capability line matching Xiaomi `libmirror.dll` Sink defaults
/// (Constrained Baseline + High Profile up to 1080p60 / 2K).
const DEFAULT_WFD_VIDEO_FORMATS: &str =
    "40 00 02 04 0001DEFF 157C7FFF 00000FFF 00 0000 0000 11 none none";

/// Configuration for connecting to a phone's WFD RTSP source.
#[derive(Clone, Debug)]
pub struct WfdSinkConfig {
    pub peer_ip: Ipv4Addr,
    pub peer_port: u16,
    pub local_ip: Ipv4Addr,
    pub prefer_tcp_interleaved: bool,
    pub support_hevc: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RtspPacket {
    Interleaved {
        channel: u8,
        payload: Vec<u8>,
    },
    Message {
        start_line: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

/// Incremental parser handling both RTSP text messages and `$`-prefixed RFC 2326 TCP interleaved RTP frames.
#[derive(Default)]
pub struct RtspStreamParser {
    buf: BytesMut,
}

impl RtspStreamParser {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn next_packet(&mut self) -> Result<Option<RtspPacket>> {
        while !self.buf.is_empty() && matches!(self.buf[0], b'\r' | b'\n') {
            let _ = self.buf.split_to(1);
        }
        if self.buf.is_empty() {
            return Ok(None);
        }
        // RFC 2326 Section 10.12: `$` + channel(1B) + length(2B BE) + payload
        if self.buf[0] == b'$' {
            if self.buf.len() < 4 {
                return Ok(None);
            }
            let channel = self.buf[1];
            let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
            ensure!(
                len <= MAX_INTERLEAVED_FRAME_BYTES,
                "RTSP interleaved frame too large ({len} bytes)"
            );
            if self.buf.len() < 4 + len {
                return Ok(None);
            }
            let _ = self.buf.split_to(4);
            let payload = self.buf.split_to(len).to_vec();
            return Ok(Some(RtspPacket::Interleaved { channel, payload }));
        }

        let Some(hdr_end) = find_crlf_crlf(&self.buf) else {
            ensure!(
                self.buf.len() <= MAX_RTSP_HEADER_BYTES,
                "RTSP header exceeded {} bytes",
                MAX_RTSP_HEADER_BYTES
            );
            return Ok(None);
        };
        ensure!(
            hdr_end <= MAX_RTSP_HEADER_BYTES,
            "RTSP header exceeded {} bytes",
            MAX_RTSP_HEADER_BYTES
        );
        let header_text =
            std::str::from_utf8(&self.buf[..hdr_end]).context("RTSP header is not valid UTF-8")?;
        let mut lines = header_text.split("\r\n");
        let start_line = lines.next().unwrap_or_default().trim().to_string();
        let mut headers = Vec::new();
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_string();
                let val = v.trim().to_string();
                if key.eq_ignore_ascii_case("Content-Length") {
                    content_len = val
                        .parse::<usize>()
                        .context("invalid RTSP Content-Length")?;
                    ensure!(
                        content_len <= MAX_RTSP_BODY_BYTES,
                        "RTSP body too large ({content_len} bytes)"
                    );
                }
                headers.push((key, val));
            }
        }
        let total = hdr_end + 4 + content_len;
        if self.buf.len() < total {
            return Ok(None);
        }
        let _ = self.buf.split_to(hdr_end + 4);
        let body = self.buf.split_to(content_len).to_vec();
        Ok(Some(RtspPacket::Message {
            start_line,
            headers,
            body,
        }))
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Builds the WFD `GET_PARAMETER` response body for the parameters requested by the phone.
pub fn build_wfd_get_parameter_reply(
    requested_body: &str,
    udp_rtp_port: Option<u16>,
    prefer_tcp_interleaved: bool,
    support_hevc: bool,
) -> String {
    let mut out = String::new();
    for raw_line in requested_body.lines() {
        let param = raw_line.trim();
        if param.is_empty() {
            continue;
        }
        match param {
            "wfd_msg_type: m3rq" => out.push_str("wfd_msg_type: m3rs\r\n"),
            "wfd_video_formats" => {
                out.push_str("wfd_video_formats: ");
                out.push_str(DEFAULT_WFD_VIDEO_FORMATS);
                out.push_str("\r\n");
            }
            "wfd_video_enctype" => {
                // 0 = H.264, 1 = H.265/HEVC (advertise both when HEVC MFT is available).
                if support_hevc {
                    out.push_str("wfd_video_enctype: 1 0\r\n");
                } else {
                    out.push_str("wfd_video_enctype: 0 0\r\n");
                }
            }
            "wfd_video_gamuttype" => {
                out.push_str("wfd_video_gamuttype: none\r\n");
            }
            "wfd_video_bitrate" => {
                out.push_str("wfd_video_bitrate: none\r\n");
            }
            "wfd_current_video_info" => {
                out.push_str("wfd_current_video_info: none\r\n");
            }
            "wfd_slice_codec" => {
                out.push_str("wfd_slice_codec: none\r\n");
            }
            "wfd_audio_codecs" => {
                out.push_str("wfd_audio_codecs: AAC 00000001 00\r\n");
            }
            "wfd_audio_codecs_v2" => {
                out.push_str("wfd_audio_codecs_v2: none\r\n");
            }
            "wfd_3d_video_formats" => {
                out.push_str("wfd_3d_video_formats: none\r\n");
            }
            "wfd_content_protection" => {
                out.push_str("wfd_content_protection: none\r\n");
            }
            "wfd_content_SP_protection" => {
                out.push_str("wfd_content_SP_protection: 0 0 0 0 0 0 0 0\r\n");
            }
            "wfd_coupled_sink" => {
                out.push_str("wfd_coupled_sink: 00 none\r\n");
            }
            "wfd_uibc_capability" => {
                out.push_str("wfd_uibc_capability: none\r\n");
            }
            "wfd_standby_resume_capability" => {
                out.push_str("wfd_standby_resume_capability: supported\r\n");
            }
            "wfd_idr_request_capability" => {
                out.push_str("wfd_idr_request_capability: 1\r\n");
            }
            "wfd_connector_type" => {
                out.push_str("wfd_connector_type: 07\r\n");
            }
            "wfd_mirror_control_enable" => {
                out.push_str("wfd_mirror_control_enable:enable\r\n");
            }
            "wfd_support_secure_win" => {
                out.push_str("wfd_support_secure_win:enable\r\n");
            }
            "wfd_client_rtp_ports" => {
                if prefer_tcp_interleaved {
                    out.push_str("wfd_client_rtp_ports: RTP/AVP/TCP;interleaved mode=play\r\n");
                } else if let Some(port) = udp_rtp_port {
                    out.push_str(&format!(
                        "wfd_client_rtp_ports: RTP/AVP/UDP;unicast {port} 0 mode=play\r\n"
                    ));
                } else {
                    out.push_str("wfd_client_rtp_ports: RTP/AVP/TCP;interleaved mode=play\r\n");
                }
            }
            _ => {}
        }
    }
    out
}

/// Parses `wfd_presentation_URL: rtsp://.../wfd1.0/streamid=0 none` from a `SET_PARAMETER` body.
pub fn parse_presentation_url(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("wfd_presentation_URL:") {
            let first = rest.split_whitespace().next()?;
            if first.starts_with("rtsp://") {
                return Some(first.to_string());
            }
        }
    }
    None
}

/// Parses `wfd_trigger_method: SETUP|PLAY|PAUSE|TEARDOWN` from a `SET_PARAMETER` body.
pub fn parse_trigger_method(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("wfd_trigger_method:") {
            let method = rest.trim();
            if !method.is_empty() {
                return Some(method.to_ascii_uppercase());
            }
        }
    }
    None
}

/// Runs the WFD RTSP/1.0 Sink session until cancelled, torn down, or errored.
///
/// Emits demultiplexed `MediaSample`s to `sample_tx` (dropping oldest/excess video frames
/// via `try_send` so a slow decoder never deadlocks the RTSP read loop).
pub async fn run_wfd_sink(
    cfg: WfdSinkConfig,
    sample_tx: mpsc::Sender<MediaSample>,
    mut idr_rx: mpsc::Receiver<()>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut cfg = cfg;
    let first = run_attempt(&cfg, &sample_tx, &mut idr_rx, cancel_rx.clone()).await;
    if matches!(first, Ok(Attempt::RetryTcp)) {
        tracing::warn!("[mirror-rtsp] no UDP media, reconnecting once with TCP interleaved");
        tokio::select! {
            _ = wait_cancel(&mut cancel_rx) => return Ok(()),
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        cfg.prefer_tcp_interleaved = true;
        run_attempt(&cfg, &sample_tx, &mut idr_rx, cancel_rx).await?;
    } else {
        first?;
    }
    Ok(())
}

enum Attempt {
    Finished,
    RetryTcp,
}

async fn run_attempt(
    cfg: &WfdSinkConfig,
    sample_tx: &mpsc::Sender<MediaSample>,
    idr_rx: &mut mpsc::Receiver<()>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Attempt> {
    ensure!(cfg.peer_port > 0, "invalid WFD RTSP port 0");
    let peer_addr = SocketAddr::new(IpAddr::V4(cfg.peer_ip), cfg.peer_port);
    tracing::info!(
        "[mirror-rtsp] connecting WFD RTSP Sink to {peer_addr} (local_ip={})",
        cfg.local_ip
    );

    let tcp_sock = net_bypass::bind_tcp_to_local(cfg.local_ip)
        .context("bind local LAN interface for WFD RTSP")?;
    let mut stream: TcpStream = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_rx) => bail!("WFD RTSP cancelled before connect"),
        res = tokio::time::timeout(
            RTSP_HANDSHAKE_TIMEOUT,
            tcp_sock.connect(peer_addr),
        ) => res.context("WFD RTSP connect timed out")??,
    };
    let _ = stream.set_nodelay(true);

    // Pre-bind an ephemeral even/odd UDP RTP+RTCP port pair with 4 MiB receive buffer (H-03).
    let (udp_sock, _rtcp_reservation) = bind_pair(cfg.local_ip).await;
    let udp_port = udp_sock
        .as_ref()
        .and_then(|s| s.local_addr().ok())
        .map(|a| a.port())
        .filter(|&p| p > 0 && p < u16::MAX);

    let mut parser = RtspStreamParser::default();
    let mut demux = TsDemuxer::new();
    let mut cseq: u32 = 1;
    let mut presentation_url = format!("rtsp://{}/wfd1.0/streamid=0", cfg.peer_ip);
    let mut rtsp_session: Option<String> = None;
    let mut use_tcp = cfg.prefer_tcp_interleaved || udp_port.is_none();
    let mut first_packet_deadline = None;
    let mut idr_probe_sent = false;
    let mut m2_sent = false;
    let mut setup_cseq: Option<u32> = None;
    let mut play_sent = false;
    let mut play_cseq = None;
    let mut missed_keepalives: u32 = 0;
    let mut logged_first_rtp = false;
    let mut logged_first_video = false;
    let mut last_idr_sent = std::time::Instant::now() - Duration::from_secs(5);
    let mut read_buf = [0u8; 16 * 1024];
    let mut udp_buf = [0u8; 64 * 1024];
    let mut samples = Vec::with_capacity(16);

    tracing::info!(
        "[mirror-rtsp] TCP connected to {peer_addr}; waiting for phone M1 OPTIONS (udp_port={udp_port:?}, prefer_tcp={use_tcp})"
    );

    loop {
        if play_sent && !logged_first_video && first_packet_deadline.is_none() {
            first_packet_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(4));
        }
        tokio::select! {
            biased;
            _ = async {
                if let Some(deadline) = first_packet_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if !logged_first_video => {
                if !idr_probe_sent {
                    idr_probe_sent = true;
                    if let Some(ref sess) = rtsp_session {
                        tracing::warn!("[mirror-rtsp] no video after 4s, requesting IDR; rtp={logged_first_rtp}");
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            send_rtsp_request(
                                &mut stream,
                                "SET_PARAMETER",
                                &presentation_url,
                                cseq,
                                &[("Session", sess.as_str()), ("Content-Type", "text/parameters")],
                                Some("wfd_idr_request\r\n"),
                            ),
                        )
                        .await;
                        cseq += 1;
                    }
                    first_packet_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(8));
                    continue;
                }
                if logged_first_rtp {
                    bail!("已收到 RTP，但 12 秒内没有解析出视频样本，请检查负载类型和 TS 封装");
                }
                if !use_tcp && !cfg.prefer_tcp_interleaved {
                    return Ok(Attempt::RetryTcp);
                }
                bail!("PLAY 后 12 秒未收到有效 RTP 数据，当前 TCP={use_tcp}，本机 UDP={udp_port:?}");
            }
            _ = wait_cancel(&mut cancel_rx) => {
                if let Some(ref sess) = rtsp_session {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        send_rtsp_request(
                            &mut stream,
                            "TEARDOWN",
                            &presentation_url,
                            cseq,
                            &[("Session", sess.as_str())],
                            None,
                        ),
                    )
                    .await;
                }
                break;
            }
            Some(()) = idr_rx.recv() => {
                if let Some(ref sess) = rtsp_session
                    && last_idr_sent.elapsed() >= Duration::from_secs(1)
                {
                    last_idr_sent = std::time::Instant::now();
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        send_rtsp_request(
                            &mut stream,
                            "SET_PARAMETER",
                            &presentation_url,
                            cseq,
                            &[
                                ("Session", sess.as_str()),
                                ("Content-Type", "text/parameters"),
                            ],
                            Some("wfd_idr_request\r\n"),
                        ),
                    )
                    .await;
                    cseq += 1;
                }
            }
            udp_res = recv_udp_if_active(&udp_sock, !use_tcp && play_sent, &mut udp_buf) => {
                let (n, peer) = udp_res.context("WFD UDP receive")?;
                if peer.ip() != IpAddr::V4(cfg.peer_ip)
                    || super::ts::unwrap_rtp_payload(&udp_buf[..n]).is_none()
                {
                    continue;
                }
                if n > 0 {
                    if !logged_first_rtp {
                        logged_first_rtp = true;
                        tracing::info!("[mirror-rtsp] received first UDP RTP packet ({n} bytes)");
                    }
                    samples.clear();
                    demux.push_rtp_packet(&udp_buf[..n], &mut samples);
                    let dropped = forward_samples(sample_tx, &mut samples, &mut logged_first_video);
                    if dropped
                        && let Some(ref sess) = rtsp_session
                        && last_idr_sent.elapsed() >= Duration::from_secs(1)
                    {
                        last_idr_sent = std::time::Instant::now();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            send_rtsp_request(
                                &mut stream,
                                "SET_PARAMETER",
                                &presentation_url,
                                cseq,
                                &[
                                    ("Session", sess.as_str()),
                                    ("Content-Type", "text/parameters"),
                                ],
                                Some("wfd_idr_request\r\n"),
                            ),
                        )
                        .await;
                        cseq += 1;
                    }
                }
            }
            read_res = tokio::time::timeout(RTSP_READ_TIMEOUT, stream.read(&mut read_buf)) => {
                let n = match read_res {
                    Ok(Ok(0)) => {
                        tracing::info!("[mirror-rtsp] peer closed RTSP connection");
                        break;
                    }
                    Ok(Ok(n)) => {
                        missed_keepalives = 0;
                        n
                    }
                    Ok(Err(err)) => return Err(err).context("WFD RTSP read error"),
                    Err(_) => {
                        // Send lightweight keepalive GET_PARAMETER on idle read timeout,
                        // and disconnect after 2 consecutive unanswered timeouts (M-05).
                        if let Some(ref sess) = rtsp_session {
                            missed_keepalives += 1;
                            if missed_keepalives > 2 {
                                bail!("WFD RTSP keepalive timed out (peer unresponsive)");
                            }
                            tokio::time::timeout(
                                Duration::from_secs(3),
                                send_rtsp_request(
                                    &mut stream,
                                    "GET_PARAMETER",
                                    &presentation_url,
                                    cseq,
                                    &[("Session", sess.as_str())],
                                    None,
                                ),
                            )
                            .await
                            .context("WFD RTSP keepalive write timed out")??;
                            cseq += 1;
                            continue;
                        }
                        bail!("WFD RTSP handshake timed out waiting for phone");
                    }
                };
                parser.push(&read_buf[..n]);
                while let Some(pkt) = parser.next_packet()? {
                    match pkt {
                        RtspPacket::Interleaved { channel, payload } => {
                            if channel == 0 && super::ts::unwrap_rtp_payload(&payload).is_some() {
                                if !logged_first_rtp {
                                    logged_first_rtp = true;
                                    tracing::info!(
                                        "[mirror-rtsp] received first TCP interleaved RTP packet ({} bytes)",
                                        payload.len()
                                    );
                                }
                                samples.clear();
                                demux.push_rtp_packet(&payload, &mut samples);
                                let _ = forward_samples(sample_tx, &mut samples, &mut logged_first_video);
                            }
                        }
                        RtspPacket::Message { start_line, headers, body } => {
                            let req_cseq = headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("CSeq"))
                                .and_then(|(_, v)| v.trim().parse::<u32>().ok());
                            let resp_session = headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("Session"))
                                .and_then(|(_, v)| v.split(';').next())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                            if start_line.starts_with("RTSP/") {
                                tracing::info!(
                                    "[mirror-rtsp] <- {start_line} (cseq={req_cseq:?}, session={resp_session:?})"
                                );
                                let status_ok = start_line.split_whitespace().nth(1) == Some("200");
                                let is_setup_resp = setup_cseq.is_some() && req_cseq == setup_cseq;
                                if status_ok {
                                    if is_setup_resp {
                                        if let Some((_, transport)) = headers
                                            .iter()
                                            .find(|(k, _)| k.eq_ignore_ascii_case("Transport"))
                                        {
                                            tracing::info!(
                                                "[mirror-rtsp] transport protocol={} server_port={:?}",
                                                transport.split(';').next().unwrap_or(""),
                                                transport
                                                    .split(';')
                                                    .find_map(|p| p.trim().strip_prefix("server_port="))
                                            );
                                            use_tcp = transport
                                                .to_ascii_lowercase()
                                                .contains("interleaved=")
                                                || transport.to_ascii_uppercase().contains("/TCP");
                                            ensure!(
                                                use_tcp || udp_port.is_some(),
                                                "peer selected UDP without a local socket"
                                            );
                                        }
                                        ensure!(
                                            resp_session.is_some() || rtsp_session.is_some(),
                                            "SETUP response missing Session"
                                        );
                                    }
                                    if let Some(sess) = resp_session {
                                        rtsp_session = Some(sess);
                                    }
                                    if is_setup_resp
                                        && !play_sent
                                        && let Some(ref sess) = rtsp_session
                                    {
                                        tracing::info!(
                                            "[mirror-rtsp] -> M7 PLAY {presentation_url} (Session={sess})"
                                        );
                                        send_rtsp_request(
                                            &mut stream,
                                            "PLAY",
                                            &presentation_url,
                                            cseq,
                                            &[("Session", sess.as_str())],
                                            None,
                                        )
                                        .await?;
                                        cseq += 1;
                                        play_cseq = Some(cseq - 1);
                                        play_sent = true;
                                    }
                                } else {
                                    tracing::warn!("[mirror-rtsp] non-200 response: {start_line}");
                                    if play_cseq.is_some() && req_cseq == play_cseq {
                                        bail!("WFD PLAY rejected: {start_line}");
                                    }
                                    if is_setup_resp && use_tcp && !play_sent {
                                        if udp_port.is_none() {
                                            bail!("TCP SETUP rejected and UDP unavailable");
                                        }
                                        use_tcp = false;
                                        if let Some(rtp_port) = udp_port {
                                            let transport = format!(
                                                "RTP/AVP/UDP;unicast;client_port={rtp_port}-{}",
                                                rtp_port + 1
                                            );
                                            setup_cseq = Some(cseq);
                                            send_rtsp_request(
                                                &mut stream,
                                                "SETUP",
                                                &presentation_url,
                                                cseq,
                                                &[("Transport", transport.as_str())],
                                                None,
                                            )
                                            .await?;
                                            cseq += 1;
                                            continue;
                                        }
                                    }
                                    if is_setup_resp {
                                        bail!("WFD SETUP rejected: {start_line}");
                                    }
                                }
                            } else {
                                if start_line.starts_with("GET_PARAMETER ")
                                    && is_new_m3(&body)
                                    && setup_cseq.is_some()
                                {
                                    setup_cseq = None;
                                    play_cseq = None;
                                    rtsp_session = None;
                                    play_sent = false;
                                    first_packet_deadline = None;
                                    idr_probe_sent = false;
                                    demux = TsDemuxer::new();
                                    logged_first_rtp = false;
                                    logged_first_video = false;
                                    tracing::info!("[mirror-rtsp] restarting requested M3 negotiation");
                                }
                                handle_source_request(
                                    &mut stream,
                                    &start_line,
                                    req_cseq.unwrap_or(1),
                                    &body,
                                    &mut presentation_url,
                                    &mut rtsp_session,
                                    &mut cseq,
                                    udp_port,
                                    &mut use_tcp,
                                    cfg.support_hevc,
                                    &mut m2_sent,
                                    &mut setup_cseq,
                                    &mut play_sent,
                                )
                                .await?;
                            }
                        }
                    }
                }
            }
        }
    }

    samples.clear();
    demux.flush(&mut samples);
    let _ = forward_samples(sample_tx, &mut samples, &mut logged_first_video);
    Ok(Attempt::Finished)
}

/// Reserve an even RTP + odd RTCP UDP port pair for the session.
async fn bind_pair(ip: Ipv4Addr) -> (Option<UdpSocket>, Option<UdpSocket>) {
    for _ in 0..24 {
        let Some(rtp) = bind_wfd_udp_socket(ip).await else {
            break;
        };
        let Ok(addr) = rtp.local_addr() else {
            continue;
        };
        let p = addr.port();
        if p != 0
            && p % 2 == 0
            && let Ok(rtcp) = net_bypass::bind_udp_to_local_port(ip, p + 1).await
        {
            return (Some(rtp), Some(rtcp));
        }
    }
    tracing::warn!("[mirror-rtsp] no usable UDP port pair on {ip}, selecting TCP");
    (None, None)
}

async fn bind_wfd_udp_socket(local_ip: Ipv4Addr) -> Option<UdpSocket> {
    let sock = net_bypass::bind_udp_to_local(local_ip).await.ok()?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        const SOL_SOCKET: i32 = 0xFFFF;
        const SO_RCVBUF: i32 = 0x1002;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn setsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *const u8,
                optlen: i32,
            ) -> i32;
        }
        let rcvbuf: i32 = 4 * 1024 * 1024;
        let raw = sock.as_raw_socket() as usize;
        // SAFETY: `raw` is a live Winsock UDP handle owned by `sock`, and `rcvbuf` is a 4-byte i32.
        unsafe {
            let _ = setsockopt(
                raw,
                SOL_SOCKET,
                SO_RCVBUF,
                (&rcvbuf as *const i32).cast::<u8>(),
                core::mem::size_of::<i32>() as i32,
            );
        }
    }
    Some(sock)
}

async fn recv_udp_if_active(
    sock: &Option<UdpSocket>,
    active: bool,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    if active && let Some(s) = sock {
        s.recv_from(buf).await
    } else {
        std::future::pending().await
    }
}

fn forward_samples(
    tx: &mpsc::Sender<MediaSample>,
    samples: &mut Vec<MediaSample>,
    logged_first_video: &mut bool,
) -> bool {
    let mut dropped_video = false;
    for sample in samples.drain(..) {
        if !*logged_first_video
            && let MediaSample::Video {
                codec, ref data, ..
            } = sample
        {
            *logged_first_video = true;
            tracing::info!(
                "[mirror-rtsp] demuxed first video sample codec={codec:?} bytes={}",
                data.len()
            );
        }
        let is_video = matches!(sample, MediaSample::Video { .. });
        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(sample) {
            if is_video {
                dropped_video = true;
            }
            tracing::trace!("[mirror-rtsp] media sample queue full; dropping frame to avoid stall");
        }
    }
    dropped_video
}

#[allow(clippy::too_many_arguments)]
async fn handle_source_request(
    stream: &mut TcpStream,
    start_line: &str,
    reply_cseq: u32,
    body: &[u8],
    presentation_url: &mut String,
    rtsp_session: &mut Option<String>,
    cseq: &mut u32,
    udp_port: Option<u16>,
    use_tcp: &mut bool,
    support_hevc: bool,
    m2_sent: &mut bool,
    setup_cseq: &mut Option<u32>,
    play_sent: &mut bool,
) -> Result<()> {
    let method = start_line.split_whitespace().next().unwrap_or("");
    let body_str = String::from_utf8_lossy(body);
    tracing::info!(
        "[mirror-rtsp] <- {start_line} (CSeq={reply_cseq}, body_len={})",
        body.len()
    );
    if !body.is_empty() {
        tracing::info!("[mirror-rtsp] <- body:\n{}", body_str.trim());
    }

    match method {
        "OPTIONS" => {
            let resp = format!(
                "RTSP/1.0 200 OK\r\nCSeq: {reply_cseq}\r\nPublic: org.wfa.wfd1.0, GET_PARAMETER, SET_PARAMETER\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).await?;
            // Standard WFD M2: Sink sends OPTIONS * immediately AFTER replying to Source's M1.
            if !*m2_sent {
                *m2_sent = true;
                tracing::info!("[mirror-rtsp] -> M2 OPTIONS * (CSeq={})", *cseq);
                send_rtsp_request(
                    stream,
                    "OPTIONS",
                    "*",
                    *cseq,
                    &[("Require", "org.wfa.wfd1.0")],
                    None,
                )
                .await?;
                *cseq += 1;
            }
        }
        "GET_PARAMETER" => {
            let reply_body =
                build_wfd_get_parameter_reply(&body_str, udp_port, *use_tcp, support_hevc);
            tracing::info!("[mirror-rtsp] -> M3 reply:\n{}", reply_body.trim());
            let resp = format!(
                "RTSP/1.0 200 OK\r\nCSeq: {reply_cseq}\r\nContent-Type: text/parameters\r\nContent-Length: {}\r\n\r\n{}",
                reply_body.len(),
                reply_body
            );
            stream.write_all(resp.as_bytes()).await?;
        }
        "SET_PARAMETER" => {
            if let Some(url) = parse_presentation_url(&body_str) {
                *presentation_url = url;
            }
            if body_str.contains("RTP/AVP/UDP") {
                *use_tcp = false;
            } else if body_str.contains("RTP/AVP/TCP") {
                *use_tcp = true;
            }
            let resp = parameter_ack(reply_cseq, &body_str);
            stream.write_all(resp.as_bytes()).await?;

            if let Some(trigger) = parse_trigger_method(&body_str) {
                match trigger.as_str() {
                    "SETUP" if setup_cseq.is_none() => {
                        let transport = if *use_tcp {
                            "RTP/AVP/TCP;interleaved=0-1".to_string()
                        } else {
                            let Some(port) = udp_port else {
                                bail!(
                                    "WFD UDP transport selected but no local UDP socket was bound"
                                );
                            };
                            format!("RTP/AVP/UDP;unicast;client_port={port}-{}", port + 1)
                        };
                        tracing::info!(
                            "[mirror-rtsp] -> M6 SETUP {presentation_url} Transport={transport}"
                        );
                        *setup_cseq = Some(*cseq);
                        send_rtsp_request(
                            stream,
                            "SETUP",
                            presentation_url,
                            *cseq,
                            &[("Transport", transport.as_str())],
                            None,
                        )
                        .await?;
                        *cseq += 1;
                    }
                    "PLAY" if !*play_sent => {
                        if let Some(ref sess) = *rtsp_session {
                            send_rtsp_request(
                                stream,
                                "PLAY",
                                presentation_url,
                                *cseq,
                                &[("Session", sess.as_str())],
                                None,
                            )
                            .await?;
                            *cseq += 1;
                            *play_sent = true;
                        }
                    }
                    "TEARDOWN" => {
                        bail!("phone requested WFD TEARDOWN");
                    }
                    _ => {}
                }
            }
        }
        _ => {
            let resp = parameter_ack(reply_cseq, &body_str);
            stream.write_all(resp.as_bytes()).await?;
        }
    }
    Ok(())
}

async fn send_rtsp_request(
    stream: &mut TcpStream,
    method: &str,
    url: &str,
    cseq: u32,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<()> {
    let mut req = format!("{method} {url} RTSP/1.0\r\nCSeq: {cseq}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n\r\n{b}", b.len()));
    } else {
        req.push_str("\r\n");
    }
    stream
        .write_all(req.as_bytes())
        .await
        .with_context(|| format!("write RTSP {method}"))
}

fn is_new_m3(body: &[u8]) -> bool {
    String::from_utf8_lossy(body)
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case("wfd_msg_type: m3rq"))
}

fn parameter_ack(seq: u32, body: &str) -> String {
    let prefix = format!("RTSP/1.0 200 OK\r\nCSeq: {seq}\r\n");
    if body
        .lines()
        .any(|s| s.trim().eq_ignore_ascii_case("wfd_msg_type: m4rq"))
    {
        let reply = "wfd_msg_type: m4rs\r\n";
        format!(
            "{prefix}Content-Type: text/parameters\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        )
    } else {
        format!("{prefix}\r\n")
    }
}

async fn wait_cancel(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtsp_parser_handles_mixed_text_and_interleaved_rtp() {
        let mut p = RtspStreamParser::default();
        let mut raw = Vec::new();
        raw.extend_from_slice(
            b"GET_PARAMETER rtsp://localhost/wfd1.0 RTSP/1.0\r\nCSeq: 3\r\nContent-Length: 17\r\n\r\nwfd_video_formats",
        );
        raw.push(b'$');
        raw.push(0); // RTP channel 0
        raw.extend_from_slice(&4u16.to_be_bytes());
        raw.extend_from_slice(&[0x80, 0x21, 0xAA, 0xBB]);
        // Feed byte-by-byte to test incremental framing.
        let mut out = Vec::new();
        for chunk in raw.chunks(5) {
            p.push(chunk);
            while let Some(pkt) = p.next_packet().unwrap() {
                out.push(pkt);
            }
        }
        assert_eq!(out.len(), 2);
        assert!(matches!(
            &out[0],
            RtspPacket::Message { start_line, body, .. }
                if start_line.starts_with("GET_PARAMETER") && body == b"wfd_video_formats"
        ));
        assert_eq!(
            out[1],
            RtspPacket::Interleaved {
                channel: 0,
                payload: vec![0x80, 0x21, 0xAA, 0xBB]
            }
        );
    }

    #[test]
    fn wfd_get_parameter_reply_covers_xiaomi_extensions() {
        let req = "wfd_video_formats\r\nwfd_audio_codecs\r\nwfd_client_rtp_ports\r\nwfd_content_protection\r\nwfd_content_SP_protection\r\nwfd_idr_request_capability\r\n";
        let reply = build_wfd_get_parameter_reply(req, Some(19000), true, false);
        assert!(reply.contains("wfd_video_formats: 40 00 02 04"));
        assert!(reply.contains("wfd_audio_codecs: AAC 00000001 00"));
        assert!(reply.contains("RTP/AVP/TCP;interleaved mode=play"));
        assert!(reply.contains("wfd_content_protection: none"));
        assert!(reply.contains("wfd_content_SP_protection: 0 0 0 0 0 0 0 0"));
        assert!(reply.contains("wfd_idr_request_capability: 1"));
    }

    #[test]
    fn parses_presentation_url_and_trigger_method() {
        let body = "wfd_presentation_URL: rtsp://192.168.1.55/wfd1.0/streamid=0 none\r\nwfd_trigger_method: SETUP\r\n";
        assert_eq!(
            parse_presentation_url(body).as_deref(),
            Some("rtsp://192.168.1.55/wfd1.0/streamid=0")
        );
        assert_eq!(parse_trigger_method(body).as_deref(), Some("SETUP"));
    }
}
