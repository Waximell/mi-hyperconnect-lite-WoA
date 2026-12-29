//! KCP SDK media channels and CAST readiness reporting.
use super::super::{Channel, ChannelEvent, ChannelInner, MediaCommand, MediaEvent};
use super::{LogicalConnection, PhysicalActor, UpgradeState};
use crate::{
    Result,
    common::aes_decrypt,
    protocol::messages::media::{self, MAGIC, MediaPacket},
    transport::kcp::Kcp,
};
use anyhow::{Context, ensure};
use zeroize::Zeroizing;

const MAX_SDK_FRAGMENTS: usize = 256;
const MAX_SDK_REASSEMBLED_BYTES: usize = 16 * 1024 * 1024;
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(15);
const ASSOCIATION_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_KCP_WAIT_SND: usize = 2048;
// Leave 36 bytes for `media::encrypt` (12B nonce + 16B tag + 8B header) so every
// accepted outbound frame fits inside the 16-bit wire length limit (65535).
const MAX_SDK_SEND_BYTES: usize = u16::MAX as usize - 36;
const CHANNEL_EVENTS_CAP: usize = 256;
const MAX_CHANNEL_EVENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEFERRED_EVENT_WAIT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadyDecision {
    Accept,
    Drop(&'static str),
}

fn classify_ready_event(
    has_connection: bool,
    expected_generation: Option<u64>,
    event_generation: u64,
    closing: bool,
    channel_closed: bool,
    already_ready: bool,
    clipboard_blocked: bool,
) -> ReadyDecision {
    if !has_connection {
        return ReadyDecision::Drop("logical connection closed");
    }
    if expected_generation != Some(event_generation) {
        return ReadyDecision::Drop("stale media channel generation");
    }
    if clipboard_blocked {
        return ReadyDecision::Drop("clipboard paused");
    }
    if closing || channel_closed {
        return ReadyDecision::Drop("channel closing");
    }
    if already_ready {
        return ReadyDecision::Drop("duplicate media ready");
    }
    ReadyDecision::Accept
}

fn matches_failed_generation(expected_generation: Option<u64>, event_generation: u64) -> bool {
    expected_generation == Some(event_generation)
}

fn stop_dropped_ready_channel(channel: &Channel, reason: &str) {
    channel.notify_closed(reason.to_owned());
}

use crate::transport::lan::is_transient_udp_error;

fn is_transient_media_udp_error(err: &std::io::Error) -> bool {
    is_transient_udp_error(err)
}

#[derive(Default)]
struct FragmentBuffer {
    expected_count: Option<u16>,
    total_bytes: usize,
    parts: BTreeMap<u16, Vec<u8>>,
    started_at: Option<Instant>,
}

impl FragmentBuffer {
    fn clear(&mut self) {
        self.expected_count = None;
        self.total_bytes = 0;
        self.parts.clear();
        self.started_at = None;
    }

    fn push(&mut self, index: u16, count: u16, piece: Vec<u8>) -> Result<Option<Vec<u8>>> {
        ensure!(
            count > 0 && index < count && usize::from(count) <= MAX_SDK_FRAGMENTS,
            "invalid SDK fragment bounds: index={index} count={count}"
        );
        if self
            .started_at
            .is_some_and(|t| t.elapsed() >= FRAGMENT_TIMEOUT)
        {
            self.clear();
        }
        // The SDK fragment header carries only `(index, count)` with no message ID, and KCP
        // delivers frames strictly in order; resetting on `index == 0` (or `count` change)
        // prevents splicing a truncated prior message's fragment into a new packet.
        if index == 0 || self.expected_count != Some(count) {
            self.clear();
            self.expected_count = Some(count);
            self.started_at = Some(Instant::now());
        }
        let prev_len = self.parts.get(&index).map_or(0, Vec::len);
        let new_total = self
            .total_bytes
            .checked_sub(prev_len)
            .and_then(|v| v.checked_add(piece.len()))
            .context("SDK fragment size overflow")?;
        if new_total > MAX_SDK_REASSEMBLED_BYTES {
            self.clear();
            anyhow::bail!("SDK reassembled packet exceeds limit ({new_total} bytes)");
        }
        self.total_bytes = new_total;
        self.parts.insert(index, piece);
        if self.parts.len() != usize::from(count) {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(self.total_bytes);
        for i in 0..count {
            out.extend(
                self.parts
                    .remove(&i)
                    .context("missing SDK fragment sequence")?,
            );
        }
        self.clear();
        Ok(Some(out))
    }
}

fn validate_media_packet_encryption(is_encrypted: bool, kind: u16) -> Result<()> {
    if !is_encrypted {
        ensure!(
            kind == 0 || kind == 4,
            "rejected unencrypted SDK media frame kind={kind}"
        );
    }
    Ok(())
}
use std::{
    collections::{BTreeMap, VecDeque},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{broadcast, mpsc},
};

impl PhysicalActor {
    pub(super) fn media_event(&mut self, event: MediaEvent) {
        match event {
            MediaEvent::Ready {
                full,
                generation,
                channel,
            } => {
                let clipboard_blocked = channel.service()
                    == crate::protocol::service::CLIPBOARD_LOCAL
                    && !self.clipboard_active;
                let decision = if channel.generation() != generation {
                    ReadyDecision::Drop("stale media channel generation")
                } else {
                    match self.connections.get(&full) {
                        Some(c) => classify_ready_event(
                            true,
                            c.channel_generation,
                            generation,
                            c.closing,
                            channel.is_closed(),
                            c.channel_ready,
                            clipboard_blocked,
                        ),
                        None => classify_ready_event(
                            false,
                            None,
                            generation,
                            false,
                            channel.is_closed(),
                            false,
                            clipboard_blocked,
                        ),
                    }
                };
                if let ReadyDecision::Drop(reason) = decision {
                    tracing::debug!(
                        target: "session",
                        "[session] dropping MediaEvent::Ready full={full} gen={generation}: {reason}"
                    );
                    stop_dropped_ready_channel(&channel, reason);
                    if reason == "clipboard paused" {
                        self.force_close_channel_by_id(channel.id(), reason);
                    } else if reason == "channel closing"
                        && let Some(c) = self.connections.get_mut(&full)
                        && c.channel_generation == Some(generation)
                    {
                        let remove_dead = c.upgrade == UpgradeState::None;
                        let sdk_id = c.sdk_id;
                        if let Some(reply) = c.reply.take() {
                            let _ = reply.send(Err(anyhow::anyhow!(reason)));
                        }
                        c.channel = None;
                        c.channel_generation = None;
                        c.channel_ready = false;
                        c.sdk_port = None;
                        if remove_dead {
                            self.force_close_channel_by_id(sdk_id, reason);
                        }
                    }
                    return;
                }
                if self
                    .upgrade
                    .as_ref()
                    .is_some_and(|upgrade| upgrade.full == full)
                {
                    let Some(upgrade) = self.upgrade.take() else {
                        stop_dropped_ready_channel(&channel, "upgrade state missing");
                        return;
                    };
                    if let Some(c) = self.connections.get_mut(&full) {
                        c.upgrade = UpgradeState::None;
                    }
                    self.phase(&format!("P2P CAST SDK ready full={full}"));
                    let _ = upgrade.reply.send(Ok(()));
                }
                let mut overflow_channel_id = None;
                let mut cancelled_channel_id = None;
                if let Some(c) = self.connections.get_mut(&full) {
                    c.channel_ready = true;
                    c.channel = Some(channel.clone());
                    if let Some(reply) = c.reply.take() {
                        if let Err(Ok(channel)) = reply.send(Ok(channel)) {
                            // The caller timed out or cancelled while the SDK was opening.
                            // Stop `MediaActor` immediately and tear down the logical channel.
                            cancelled_channel_id = Some(channel.id());
                            stop_dropped_ready_channel(&channel, "caller cancelled");
                        }
                    } else {
                        let service = c.service.clone();
                        let mut unclaimed = Some(channel);
                        if let Some(waiters) = self.waiters.get_mut(&service) {
                            while let Some(waiter) = waiters.pop_front() {
                                let Some(channel) = unclaimed.take() else {
                                    break;
                                };
                                match waiter.send(Ok(channel)) {
                                    Ok(()) => break,
                                    Err(Ok(channel)) => unclaimed = Some(channel),
                                    Err(Err(_)) => unreachable!(),
                                }
                            }
                        }
                        if let Some(channel) = unclaimed {
                            for channels in self.accepted.values_mut() {
                                channels.retain(|ch| !ch.is_closed());
                            }
                            self.accepted.retain(|_, channels| !channels.is_empty());
                            let total_accepted: usize = self
                                .accepted
                                .values()
                                .map(std::collections::VecDeque::len)
                                .sum();
                            if total_accepted >= super::MAX_ACCEPTED_CHANNELS {
                                tracing::warn!(
                                    target: "session",
                                    "[session] accepted channel limit reached ({total_accepted}/{}); dropping full={full} service={service}",
                                    super::MAX_ACCEPTED_CHANNELS
                                );
                                overflow_channel_id = Some(channel.id());
                                stop_dropped_ready_channel(
                                    &channel,
                                    "accepted channel limit reached",
                                );
                            } else {
                                self.accepted.entry(service).or_default().push_back(channel);
                            }
                        }
                    }
                }
                if let Some(channel_id) = cancelled_channel_id {
                    self.force_close_channel_by_id(channel_id, "caller cancelled");
                }
                if let Some(channel_id) = overflow_channel_id {
                    self.force_close_channel_by_id(channel_id, "accepted channel limit reached");
                }
            }
            MediaEvent::Failed {
                full,
                generation,
                reason,
            } => {
                let expected = self
                    .connections
                    .get(&full)
                    .and_then(|c| c.channel_generation);
                if !matches_failed_generation(expected, generation) {
                    tracing::debug!(
                        target: "session",
                        "[session] ignoring stale MediaEvent::Failed full={full} gen={generation}: {reason}"
                    );
                    return;
                }
                if self
                    .connections
                    .get(&full)
                    .is_some_and(|c| c.upgrade.is_client())
                {
                    self.fail_upgrade(full, reason.clone());
                }
                let mut dead_non_upgrade_id = None;
                if let Some(c) = self.connections.get_mut(&full) {
                    if c.upgrade == UpgradeState::None {
                        dead_non_upgrade_id = Some(c.sdk_id);
                    }
                    if let Some(reply) = c.reply.take() {
                        let _ = reply.send(Err(anyhow::anyhow!(reason.clone())));
                    }
                    if let Some(channel) = c.channel.take() {
                        channel.notify_closed(reason.clone());
                    }
                    c.channel_generation = None;
                    c.channel_ready = false;
                    c.sdk_port = None;
                    c.closing = false;
                }
                if let Some(sdk_id) = dead_non_upgrade_id {
                    self.force_close_channel_by_id(sdk_id, &reason);
                }
                for channels in self.accepted.values_mut() {
                    channels.retain(|ch| !ch.is_closed());
                }
                self.accepted.retain(|_, channels| !channels.is_empty());
                self.phase(&format!("SDK channel ended: {reason}"));
            }
        }
    }
    pub(super) fn spawn_media(
        &mut self,
        c: &mut LogicalConnection,
        socket: UdpSocket,
        peer: Option<SocketAddr>,
        sdk_id: u32,
        server: bool,
    ) -> Result<Channel> {
        crate::transport::lan::disable_udp_connreset(&socket);
        let generation = self.next_channel_generation;
        self.next_channel_generation = generation.wrapping_add(1).max(1);
        c.channel_generation = Some(generation);
        c.channel_ready = false;
        let (local_ip, peer_ip) = self.route_for(c.physical);
        let primary_peer_ip = self.session.primary_peer_ip();
        let alt_peer_ip = (!primary_peer_ip.is_unspecified() && primary_peer_ip != peer_ip)
            .then_some(primary_peer_ip);
        let mut local_ips = vec![local_ip];
        if let Ok(ifaces) = crate::transport::discovery::interfaces() {
            for iface in ifaces {
                if !iface.address.is_unspecified() && !local_ips.contains(&iface.address) {
                    local_ips.push(iface.address);
                }
            }
        }
        let link_kind = self.link_kind_for(c.physical);
        let (commands, receiver) = mpsc::channel(64);
        let (key_tx, key_rx) = tokio::sync::watch::channel(None);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (events, initial) = broadcast::channel(CHANNEL_EVENTS_CAP);
        let channel = Channel {
            inner: Arc::new(ChannelInner {
                id: c.sdk_id,
                generation,
                service: c.service.clone(),
                link_kind,
                local_ip,
                peer_ip,
                commands,
                key_tx,
                stop_tx,
                control: self.session.inner.commands.clone(),
                events: events.clone(),
                initial: Mutex::new(Some(initial)),
                closed: AtomicBool::new(false),
                pending_bytes: Arc::new(AtomicUsize::new(0)),
                last_activity: Mutex::new(Instant::now()),
            }),
            lease: None,
        };
        let service_name = c.service.clone();
        let notify_inner = channel.inner.clone();
        let inner_ref = Arc::downgrade(&channel.inner);
        let actor = MediaActor {
            socket,
            kcp: Kcp::new()?,
            key: c.trans_key.clone(),
            peer,
            candidate_peer: peer,
            peer_ip,
            alt_peer_ip,
            local_ips,
            sdk_id,
            generation,
            server,
            service: service_name,
            // Held only until `mark_ready()` delivers it to `PhysicalActor`; never retained
            // long-term so closing the channel always terminates `MediaActor` cleanly.
            ready_channel: Some(channel.clone()),
            inner_ref,
            events,
            event_sizes: VecDeque::new(),
            event_bytes: 0,
            deferred_event: None,
            commands: receiver,
            key_rx,
            key_rx_open: true,
            stop_rx,
            report: self.media_sender.clone(),
            full: c.full,
            associated: false,
            associate_deadline: Instant::now() + ASSOCIATION_TIMEOUT,
            pending_ready: None,
            fragments: FragmentBuffer::default(),
            started: Instant::now(),
        };
        tokio::spawn(async move {
            let full = actor.full;
            let report = actor.report.clone();
            if let Err(error) = actor.run().await {
                let reason = error.to_string();
                notify_inner.closed.store(true, Ordering::Release);
                let _ = notify_inner
                    .events
                    .send(ChannelEvent::Closed(reason.clone()));
                let _ = report
                    .send(MediaEvent::Failed {
                        full,
                        generation,
                        reason,
                    })
                    .await;
            } else {
                notify_inner.closed.store(true, Ordering::Release);
            }
        });
        Ok(channel)
    }
}

/// Wait for the phone to ACK `server_info` (sn=0) plus a short settle window
/// before sending encrypted sn=1, avoiding a startup race that can drop the
/// first application handshake frame.
struct ServerReadyGate {
    ack_deadline: Instant,
    settle_until: Option<Instant>,
}

/// Matches local transparent-proxy / TUN fake-IP loopback ranges (`127.0.0.0/8`
/// and `198.18.0.0/15`, consistent with `receive.rs` MiExpress TCP allowlist).
fn is_transparent_proxy_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback() || (o[0] == 198 && (o[1] & 0xfe) == 18)
}

/// Verify an inbound SDK UDP packet comes from the expected peer IP (or an
/// alternate known peer IP / local multi-NIC / transparent-proxy source before
/// authenticated lock-in), and once locked, the exact peer socket address.
///
/// KCP payloads remain authenticated by `sdk_id` + 32-byte `trans_key` AEAD,
/// and `self.peer` is only locked after an authenticated/verified SDK packet
/// arrives (`FA-M2`).
fn should_accept_udp_source(
    expected_ip: Ipv4Addr,
    alt_peer_ip: Option<Ipv4Addr>,
    local_ips: &[Ipv4Addr],
    locked_peer: Option<SocketAddr>,
    actual: SocketAddr,
) -> bool {
    if let Some(p) = locked_peer {
        return p == actual;
    }
    match actual.ip() {
        std::net::IpAddr::V4(v4) => {
            v4 == expected_ip
                || alt_peer_ip == Some(v4)
                || local_ips.contains(&v4)
                || is_transparent_proxy_ipv4(v4)
        }
        std::net::IpAddr::V6(_) => false,
    }
}

struct MediaActor {
    socket: UdpSocket,
    kcp: Kcp,
    key: Zeroizing<Vec<u8>>,
    peer: Option<SocketAddr>,
    candidate_peer: Option<SocketAddr>,
    peer_ip: Ipv4Addr,
    alt_peer_ip: Option<Ipv4Addr>,
    local_ips: Vec<Ipv4Addr>,
    sdk_id: u32,
    generation: u64,
    server: bool,
    service: String,
    ready_channel: Option<Channel>,
    inner_ref: Weak<ChannelInner>,
    events: broadcast::Sender<ChannelEvent>,
    event_sizes: VecDeque<usize>,
    event_bytes: usize,
    // Holds at most one inbound event while the broadcast ring is saturated so
    // KCP's receive window exerts real backpressure instead of dropping data (M-16).
    deferred_event: Option<(Vec<u8>, Instant)>,
    commands: mpsc::Receiver<MediaCommand>,
    key_rx: tokio::sync::watch::Receiver<Option<Zeroizing<Vec<u8>>>>,
    key_rx_open: bool,
    stop_rx: tokio::sync::watch::Receiver<bool>,
    report: mpsc::Sender<MediaEvent>,
    full: u32,
    associated: bool,
    associate_deadline: Instant,
    pending_ready: Option<ServerReadyGate>,
    fragments: FragmentBuffer,
    started: Instant,
}
impl MediaActor {
    fn touch_activity(&self) {
        if let Some(inner) = self.inner_ref.upgrade() {
            *crate::common::lock_or_recover(&inner.last_activity, "channel.last_activity") =
                Instant::now();
        }
    }
    fn apply_pending_key_update(&mut self) {
        if !self.key_rx_open {
            return;
        }
        match self.key_rx.has_changed() {
            Ok(true) => {
                if let Some(new_key) = self.key_rx.borrow_and_update().clone() {
                    self.key = new_key;
                    self.fragments = FragmentBuffer::default();
                }
            }
            Ok(false) => {}
            Err(_) => {
                self.key_rx_open = false;
            }
        }
    }
    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>> {
        media::encrypt(&self.key, plain)
    }
    fn sync_event_sizes(&mut self) {
        while self.event_sizes.len() > self.events.len() {
            if let Some(old) = self.event_sizes.pop_front() {
                self.event_bytes = self.event_bytes.saturating_sub(old);
            }
        }
    }
    fn flush_deferred_event(&mut self) {
        let Some((data, since)) = self.deferred_event.take() else {
            return;
        };
        if self.events.receiver_count() == 0 {
            return;
        }
        self.sync_event_sizes();
        let len = data.len();
        let fits = self.event_sizes.len() < CHANNEL_EVENTS_CAP
            && (self.event_bytes.saturating_add(len) <= MAX_CHANNEL_EVENT_BYTES
                || self.event_sizes.is_empty());
        if fits {
            if self.events.send(ChannelEvent::Data(data)).is_ok() {
                self.event_sizes.push_back(len);
                self.event_bytes = self.event_bytes.saturating_add(len);
            }
            return;
        }
        if since.elapsed() >= MAX_DEFERRED_EVENT_WAIT {
            tracing::warn!(
                target: "session",
                "[session] dropping stalled SDK event ({len} bytes) after {:?} backpressure ({}/{} bytes, {}/{} events)",
                since.elapsed(),
                self.event_bytes,
                MAX_CHANNEL_EVENT_BYTES,
                self.event_sizes.len(),
                CHANNEL_EVENTS_CAP
            );
            return;
        }
        self.deferred_event = Some((data, since));
    }
    fn send_data_event(&mut self, data: Vec<u8>) {
        if self.events.receiver_count() == 0 {
            return;
        }
        self.sync_event_sizes();
        let len = data.len();
        let fits = self.event_sizes.len() < CHANNEL_EVENTS_CAP
            && (self.event_bytes.saturating_add(len) <= MAX_CHANNEL_EVENT_BYTES
                || self.event_sizes.is_empty());
        if fits {
            if self.events.send(ChannelEvent::Data(data)).is_ok() {
                self.event_sizes.push_back(len);
                self.event_bytes = self.event_bytes.saturating_add(len);
            }
        } else {
            self.deferred_event = Some((data, Instant::now()));
        }
    }
    async fn send_kcp_packets(&mut self, packets: Vec<Vec<u8>>) -> Result<()> {
        let Some(peer) = self.peer.or(self.candidate_peer) else {
            return Ok(());
        };
        for packet in packets {
            if let Err(err) = self.socket.send_to(&packet, peer).await {
                if is_transient_media_udp_error(&err) {
                    tracing::debug!(
                        target: "session",
                        "[session] transient SDK UDP send_to error to {peer}: {err}"
                    );
                    continue;
                }
                return Err(err.into());
            }
        }
        Ok(())
    }
    async fn flush(&mut self) -> Result<()> {
        self.kcp.update(self.started.elapsed().as_millis() as u32);
        let packets = self.kcp.output();
        self.send_kcp_packets(packets).await
    }
    async fn flush_now(&mut self) -> Result<()> {
        self.kcp.update(self.started.elapsed().as_millis() as u32);
        self.kcp.flush();
        let packets = self.kcp.output();
        self.send_kcp_packets(packets).await
    }
    async fn mark_ready(&mut self) -> Result<()> {
        self.pending_ready = None;
        if !self.associated {
            self.associated = true;
            if let Some(channel) = self.ready_channel.take() {
                let stop_channel = channel.clone();
                let event = MediaEvent::Ready {
                    full: self.full,
                    generation: self.generation,
                    channel,
                };
                tokio::select! {
                    biased;
                    _ = super::super::wait_cancelled(&mut self.stop_rx) => {
                        stop_dropped_ready_channel(&stop_channel, "service closed");
                        return Ok(());
                    }
                    res = self.report.send(event) => {
                        res?;
                    }
                }
            }
        }
        Ok(())
    }
    async fn run(mut self) -> Result<()> {
        if !self.server {
            self.kcp.send(&media::association(self.sdk_id)?)?;
        }
        let mut heartbeat = tokio::time::interval(Duration::from_secs(3));
        heartbeat.tick().await;
        let mut buffer = vec![0; 65535];
        let mut transient_recv_errors: u32 = 0;
        let mut dropped_udp: u32 = 0;
        let mut accepted_udp = 0u32;
        let mut dropped_unexpected_source: u32 = 0;
        let mut next_kcp_tick: Option<tokio::time::Instant> = None;
        loop {
            if !self.associated && Instant::now() >= self.associate_deadline {
                self.ready_channel.take();
                tracing::warn!(target:"session",
                    "[session] SDK association timeout full={} service={} accepted_udp={accepted_udp} malformed_udp={dropped_udp} unexpected_udp={dropped_unexpected_source}",
                    self.full,self.service);
                if accepted_udp > 0 {
                    anyhow::bail!(
                        "SDK media association timed out (UDP received, association incomplete)"
                    );
                }
                if dropped_unexpected_source > 0 {
                    anyhow::bail!(
                        "SDK media association timed out (dropped {dropped_unexpected_source} UDP packets from unexpected source IP; check proxy/multi-NIC routing)"
                    );
                }
                if dropped_udp > 0 {
                    anyhow::bail!("SDK media association timed out (malformed UDP only)");
                }
                anyhow::bail!("SDK media association timed out (no UDP received)");
            }
            let now_ms = self.started.elapsed().as_millis() as u32;
            let backpressured = self.kcp.wait_snd() >= MAX_KCP_WAIT_SND;
            let kcp_delay = if self.deferred_event.is_some() {
                Duration::from_millis(5)
            } else if let Some(gate) = &self.pending_ready {
                let target = gate.settle_until.unwrap_or(gate.ack_deadline);
                target
                    .saturating_duration_since(Instant::now())
                    .clamp(Duration::from_millis(10), Duration::from_millis(100))
            } else if !self.associated {
                self.associate_deadline
                    .saturating_duration_since(Instant::now())
                    .clamp(Duration::from_millis(10), Duration::from_millis(250))
            } else if self.kcp.wait_snd() == 0 {
                Duration::from_secs(1)
            } else {
                let next = self.kcp.check(now_ms);
                let delta = next.wrapping_sub(now_ms);
                if delta > 60_000 {
                    Duration::from_millis(10)
                } else {
                    Duration::from_millis(delta.clamp(10, 200) as u64)
                }
            };
            // Anchor the tick deadline across loop iterations so continuous UDP
            // packets or transient recv errors cannot push KCP ticks out forever.
            let desired_tick = tokio::time::Instant::now() + kcp_delay;
            let tick_deadline = match next_kcp_tick {
                Some(existing) => existing.min(desired_tick),
                None => desired_tick,
            };
            next_kcp_tick = Some(tick_deadline);
            let tick = tokio::time::sleep_until(tick_deadline);
            tokio::select! {
                biased;
                _ = super::super::wait_cancelled(&mut self.stop_rx) => {
                    self.ready_channel.take();
                    self.flush_now().await?;
                    let _ = self.events.send(ChannelEvent::Closed("service closed".into()));
                    return Ok(());
                }
                changed = self.key_rx.changed(), if self.key_rx_open => {
                    if changed.is_ok() {
                        if let Some(new_key) = self.key_rx.borrow_and_update().clone() {
                            self.key = new_key;
                            self.fragments = FragmentBuffer::default();
                        }
                    } else {
                        self.key_rx_open = false;
                    }
                }
                _ = tick => {
                    next_kcp_tick = None;
                }
                _ = heartbeat.tick() => {
                    self.apply_pending_key_update();
                    if self.associated && self.service == "com.xiaomi.mirror:cast" {
                        self.kcp.send(&self.encrypt(&media::application_data(&[0, 0, 0, 0, 0]))?)?;
                    }
                }
                command = self.commands.recv(), if !backpressured => match command {
                    Some(MediaCommand::Send(data, _guard, reply)) => {
                        // Ensure any key published via the watch channel before
                        // this Send is applied strictly before encrypting (FIFO).
                        self.apply_pending_key_update();
                        let result = if data.len() > MAX_SDK_REASSEMBLED_BYTES {
                            Err(anyhow::anyhow!(
                                "SDK media payload exceeds limit ({} bytes > {MAX_SDK_REASSEMBLED_BYTES})",
                                data.len()
                            ))
                        } else if data.len() <= MAX_SDK_SEND_BYTES {
                            self.encrypt(&data).and_then(|packet| self.kcp.send(&packet))
                        } else {
                            // Fragment oversized outbound payloads symmetrically with
                            // `FragmentBuffer` so >64 KiB clipboard text, thumbnails,
                            // and large MiShare manifests succeed (H-04).
                            let chunks: Vec<&[u8]> = data.chunks(MAX_SDK_SEND_BYTES).collect();
                            if chunks.len() > MAX_SDK_FRAGMENTS {
                                Err(anyhow::anyhow!(
                                    "SDK media payload requires too many fragments ({} > {MAX_SDK_FRAGMENTS})",
                                    chunks.len()
                                ))
                            } else {
                                let count = chunks.len() as u16;
                                let mut send_res = Ok(());
                                for (idx, chunk) in chunks.into_iter().enumerate() {
                                    match media::encrypt_fragment(
                                        &self.key,
                                        chunk,
                                        idx as u16,
                                        count,
                                    )
                                    .and_then(|packet| self.kcp.send(&packet))
                                    {
                                        Ok(()) => {}
                                        Err(err) => {
                                            send_res = Err(err);
                                            break;
                                        }
                                    }
                                }
                                send_res
                            }
                        };
                        if result.is_ok() {
                            self.touch_activity();
                        }
                        let _ = reply.send(result);
                    }
                    Some(MediaCommand::Stop) | None => {
                        self.ready_channel.take();
                        self.flush_now().await?;
                        let _ = self.events.send(ChannelEvent::Closed("service closed".into()));
                        return Ok(());
                    }
                },
                packet = self.socket.recv_from(&mut buffer) => {
                    let (n, source) = match packet {
                        Ok(item) => {
                            transient_recv_errors = 0;
                            item
                        }
                        Err(err) if is_transient_media_udp_error(&err) => {
                            transient_recv_errors = transient_recv_errors.saturating_add(1);
                            if transient_recv_errors == 1
                                || transient_recv_errors.is_multiple_of(100)
                            {
                                tracing::debug!(
                                    target: "session",
                                    "[session] ignored transient SDK UDP recv_from error (count={transient_recv_errors}): {err}"
                                );
                            }
                            tokio::time::sleep(Duration::from_millis(
                                if transient_recv_errors <= 5 { 2 } else { 15 },
                            ))
                            .await;
                            continue;
                        }
                        Err(err) => return Err(err.into()),
                    };
                    if !should_accept_udp_source(
                        self.peer_ip,
                        self.alt_peer_ip,
                        &self.local_ips,
                        self.peer,
                        source,
                    ) {
                        dropped_unexpected_source = dropped_unexpected_source.saturating_add(1);
                        if dropped_unexpected_source == 1
                            || dropped_unexpected_source.is_multiple_of(100)
                        {
                            tracing::warn!(
                                target: "session",
                                "[session] dropped inbound SDK UDP packet from unexpected source full={} service={} associated={} expected_peer_ip={} expected_peer={:?} actual_source={} count={dropped_unexpected_source}",
                                self.full,
                                self.service,
                                self.associated,
                                self.peer_ip,
                                self.peer,
                                source
                            );
                        }
                        continue;
                    }
                    if let Err(error) = self.kcp.input(&buffer[..n]) {
                        dropped_udp = dropped_udp.saturating_add(1);
                        if dropped_udp == 1 || dropped_udp.is_multiple_of(100) {
                            tracing::debug!(
                                target: "session",
                                "[session] dropped malformed SDK UDP packet (count={dropped_udp}): {error:#}"
                            );
                        }
                        continue;
                    }
                    accepted_udp = accepted_udp.saturating_add(1);
                    // Record as candidate until an authenticated/verified SDK frame arrives,
                    // preventing unauthenticated local KCP_CONV spoof packets from locking `self.peer` (FA-M2).
                    if self.peer.is_none() {
                        self.candidate_peer = Some(source);
                    }
                }
            }
            self.flush_deferred_event();
            while self.deferred_event.is_none() {
                let Some(packet) = self.kcp.receive()? else {
                    break;
                };
                // Apply any key published before decrypting inbound packets (FIFO).
                self.apply_pending_key_update();
                let (clear, is_encrypted) = if packet.starts_with(&MAGIC) {
                    (packet, false)
                } else {
                    let fragment = match media::fragment(&packet) {
                        Ok(Some(f)) => f,
                        Ok(None) | Err(_) => {
                            tracing::debug!(target: "session", "[session] ignored invalid SDK fragment");
                            continue;
                        }
                    };
                    let piece = match aes_decrypt(&self.key, fragment.ciphertext) {
                        Ok(p) => p,
                        Err(_) => {
                            tracing::debug!(target: "session", "[session] ignored undecryptable SDK fragment");
                            continue;
                        }
                    };
                    let Some(out) = self.fragments.push(fragment.index, fragment.count, piece)?
                    else {
                        continue;
                    };
                    (out, true)
                };
                let packet = match MediaPacket::decode(&clear) {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::debug!(target: "session", "[session] ignored malformed MediaPacket");
                        continue;
                    }
                };
                if let Err(err) = validate_media_packet_encryption(is_encrypted, packet.kind) {
                    tracing::warn!(target: "session", "[session] {err:#}");
                    continue;
                }
                if is_encrypted && self.peer.is_none() {
                    self.peer = self.candidate_peer;
                }
                if packet.kind == 0 || packet.kind == 4 {
                    if packet.id() != self.sdk_id {
                        tracing::debug!(
                            target: "session",
                            "[session] ignoring SDK control packet with mismatched id={} (expected={}) full={}",
                            packet.id(),
                            self.sdk_id,
                            self.full
                        );
                        continue;
                    }
                    if self.peer.is_none() {
                        self.peer = self.candidate_peer;
                    }
                    if self.server {
                        self.kcp.send(&media::server_info(self.sdk_id))?;
                        self.flush_now().await?;
                        if !self.associated && self.pending_ready.is_none() {
                            self.pending_ready = Some(ServerReadyGate {
                                ack_deadline: Instant::now() + Duration::from_millis(300),
                                settle_until: None,
                            });
                        }
                    } else {
                        self.mark_ready().await?;
                    }
                } else if packet.kind == 1 {
                    if self.pending_ready.is_some() {
                        self.mark_ready().await?;
                    }
                    self.touch_activity();
                    if let Some(data) = packet.value(0) {
                        self.send_data_event(data.to_vec());
                    }
                } else if packet.kind == 2 || packet.kind == 3 {
                    if self.pending_ready.is_some() {
                        self.mark_ready().await?;
                    }
                    self.touch_activity();
                    self.send_data_event(clear);
                }
            }
            self.flush().await?;
            if let Some(gate) = &mut self.pending_ready {
                let now = Instant::now();
                if gate.settle_until.is_none()
                    && (self.kcp.wait_snd() == 0 || now >= gate.ack_deadline)
                {
                    gate.settle_until = Some(now + Duration::from_millis(100));
                }
                if gate.settle_until.is_some_and(|until| now >= until) {
                    self.mark_ready().await?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unencrypted_application_data_frames() {
        assert!(validate_media_packet_encryption(false, 0).is_ok());
        assert!(validate_media_packet_encryption(false, 4).is_ok());
        assert!(validate_media_packet_encryption(false, 1).is_err());
        assert!(validate_media_packet_encryption(false, 2).is_err());
        assert!(validate_media_packet_encryption(false, 3).is_err());
        assert!(validate_media_packet_encryption(true, 1).is_ok());
        assert!(validate_media_packet_encryption(true, 2).is_ok());
        assert!(validate_media_packet_encryption(true, 3).is_ok());
    }

    #[test]
    fn fragment_buffer_bounds_and_reassembly() {
        let mut buf = FragmentBuffer::default();
        assert!(buf.push(0, 0, vec![1]).is_err());
        assert!(buf.push(2, 2, vec![1]).is_err());
        assert!(
            buf.push(0, (MAX_SDK_FRAGMENTS + 1) as u16, vec![1])
                .is_err()
        );

        // Skipping index 0 still rejects oversized total payloads and clears state.
        let half = MAX_SDK_REASSEMBLED_BYTES / 2 + 1;
        assert_eq!(buf.push(1, 3, vec![0u8; half]).unwrap(), None);
        assert!(buf.push(2, 3, vec![0u8; half]).is_err());
        assert!(buf.parts.is_empty());

        // Changing `count` resets stale fragments cleanly.
        assert_eq!(buf.push(0, 3, b"stale".to_vec()).unwrap(), None);
        assert_eq!(buf.push(1, 2, b"world".to_vec()).unwrap(), None);
        assert_eq!(buf.parts.len(), 1);
        buf.clear();

        // Valid multi-fragment reassembly works in order.
        assert_eq!(buf.push(0, 2, b"hello ".to_vec()).unwrap(), None);
        assert_eq!(
            buf.push(1, 2, b"world".to_vec()).unwrap(),
            Some(b"hello world".to_vec())
        );
    }

    #[test]
    fn should_accept_udp_source_filters_wrong_ip_and_port() {
        let expected_ip = Ipv4Addr::new(192, 168, 1, 20);
        let alt_ip = Ipv4Addr::new(192, 168, 1, 21);
        let local_ips = [Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(10, 0, 0, 5)];
        let peer_a: SocketAddr = "192.168.1.20:50000".parse().unwrap();
        let peer_b: SocketAddr = "192.168.1.20:50001".parse().unwrap();
        let peer_alt: SocketAddr = "192.168.1.21:50000".parse().unwrap();
        let local_nic: SocketAddr = "10.0.0.5:50000".parse().unwrap();
        let proxy: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let fake_ip_proxy: SocketAddr = "198.18.0.5:50000".parse().unwrap();
        let other: SocketAddr = "192.168.1.99:50000".parse().unwrap();

        assert!(should_accept_udp_source(
            expected_ip,
            Some(alt_ip),
            &local_ips,
            None,
            peer_a
        ));
        assert!(should_accept_udp_source(
            expected_ip,
            Some(alt_ip),
            &local_ips,
            None,
            peer_alt
        ));
        assert!(should_accept_udp_source(
            expected_ip,
            None,
            &local_ips,
            None,
            local_nic
        ));
        assert!(should_accept_udp_source(
            expected_ip,
            None,
            &local_ips,
            None,
            proxy
        ));
        assert!(should_accept_udp_source(
            expected_ip,
            None,
            &local_ips,
            None,
            fake_ip_proxy
        ));
        assert!(!should_accept_udp_source(
            expected_ip,
            Some(alt_ip),
            &local_ips,
            None,
            other
        ));
        assert!(should_accept_udp_source(
            expected_ip,
            Some(alt_ip),
            &local_ips,
            Some(peer_a),
            peer_a
        ));
        assert!(!should_accept_udp_source(
            expected_ip,
            Some(alt_ip),
            &local_ips,
            Some(peer_a),
            peer_b
        ));
        assert!(!should_accept_udp_source(
            expected_ip,
            Some(alt_ip),
            &local_ips,
            Some(peer_a),
            proxy
        ));
    }

    #[test]
    fn ready_drop_stops_channel_and_generation_filters_stale_events() {
        let (commands, mut cmd_rx) = mpsc::channel(4);
        let (key_tx, _key_rx) = tokio::sync::watch::channel(None);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (control, _ctrl_rx) = mpsc::channel(4);
        let (events, mut event_rx) = broadcast::channel(4);
        let ch = Channel {
            inner: Arc::new(ChannelInner {
                id: 9,
                generation: 2,
                service: crate::protocol::service::CLIPBOARD_LOCAL.into(),
                link_kind: crate::session::LinkKind::Lan,
                local_ip: Ipv4Addr::LOCALHOST,
                peer_ip: Ipv4Addr::LOCALHOST,
                commands,
                key_tx,
                stop_tx,
                control,
                events,
                initial: Mutex::new(None),
                closed: AtomicBool::new(false),
                pending_bytes: Arc::new(AtomicUsize::new(0)),
                last_activity: Mutex::new(Instant::now()),
            }),
            lease: None,
        };

        assert_eq!(ch.generation(), 2);
        assert_eq!(
            classify_ready_event(false, None, 2, false, false, false, false),
            ReadyDecision::Drop("logical connection closed")
        );
        assert_eq!(
            classify_ready_event(true, Some(3), 2, false, false, false, false),
            ReadyDecision::Drop("stale media channel generation")
        );
        assert_eq!(
            classify_ready_event(true, Some(2), 2, true, false, false, false),
            ReadyDecision::Drop("channel closing")
        );
        assert_eq!(
            classify_ready_event(true, Some(2), 2, false, false, true, false),
            ReadyDecision::Drop("duplicate media ready")
        );
        assert_eq!(
            classify_ready_event(true, Some(2), 2, false, false, false, true),
            ReadyDecision::Drop("clipboard paused")
        );
        assert_eq!(
            classify_ready_event(true, Some(2), 2, false, false, false, false),
            ReadyDecision::Accept
        );

        assert!(!matches_failed_generation(Some(3), 2));
        assert!(!matches_failed_generation(None, 2));
        assert!(matches_failed_generation(Some(2), 2));

        stop_dropped_ready_channel(&ch, "duplicate media ready");
        assert!(ch.is_closed());
        assert!(*stop_rx.borrow());
        assert!(matches!(cmd_rx.try_recv(), Ok(MediaCommand::Stop)));
        assert!(matches!(
            event_rx.try_recv(),
            Ok(ChannelEvent::Closed(msg)) if msg == "duplicate media ready"
        ));
    }
}
