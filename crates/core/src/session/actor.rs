//! Physical actor state shared across physical, logical and SDK handling.
mod command;
mod data;
mod logical;
mod physical;
mod receive;
mod sdk;

use super::{
    Channel, Command, MediaEvent, Session, SessionEvent,
    device::{network_device, physical_sync},
    random_id, random_key,
};
use crate::{
    Result,
    common::epoch_ms,
    protocol::messages::lyra::PhysicalFrame,
    transport::{auth::Auth, link::Link},
};
use anyhow::ensure;
use p256::ecdsa::VerifyingKey;
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

const MAX_CONSECUTIVE_FRAME_ERRORS: u32 = 32;
const MAX_UNAUTH_INBOUND_LOGICALS: usize = 8;
pub(super) const MAX_ACCEPTED_CHANNELS: usize = 64;
const DEFAULT_UNAUTH_DEADLINE: Duration = Duration::from_secs(15);
pub(super) const UPGRADE_CLIENT_DEADLINE: Duration = Duration::from_secs(30);
/// Must stay strictly above `p2p_win::DEFAULT_P2P_JOIN_TIMEOUT` (14s) plus
/// DHCP/DAD retry and secondary physical-link attach margin, while remaining
/// within `UPGRADE_CLIENT_DEADLINE`.
pub(super) const UPGRADE_LAN_FALLBACK_DEADLINE: Duration = Duration::from_secs(24);
const ACCEPTED_CHANNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const FALLBACK_GRACE_DURATION: Duration = Duration::from_secs(10);
const ACTOR_TICK_INTERVAL: Duration = Duration::from_millis(50);

/// Wrapper signaling a fatal pre-auth `NETWORKING` handshake failure (such as
/// explicit peer auth rejection) that should fail fast instead of being ignored
/// as an unauthenticated malformed frame.
pub(super) struct FatalHandshakeError(pub(super) anyhow::Error);

impl fmt::Debug for FatalHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for FatalHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for FatalHandshakeError {}

#[derive(Default)]
struct LinkErrorTracker {
    counted: [u32; 2],
    unauth: [u64; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkErrorDecision {
    IgnoredUnauthenticated { unauth_count: u64, should_log: bool },
    Counted { count: u32, exceeded: bool },
}

impl LinkErrorTracker {
    fn slot(physical_id: u8) -> usize {
        if physical_id == 0 { 0 } else { 1 }
    }

    fn reset(&mut self, physical_id: u8) {
        self.counted[Self::slot(physical_id)] = 0;
    }

    fn record(&mut self, physical_id: u8, is_authenticated: bool) -> LinkErrorDecision {
        let idx = Self::slot(physical_id);
        if !is_authenticated {
            self.unauth[idx] = self.unauth[idx].saturating_add(1);
            let unauth_count = self.unauth[idx];
            return LinkErrorDecision::IgnoredUnauthenticated {
                unauth_count,
                should_log: unauth_count == 1 || unauth_count.is_multiple_of(100),
            };
        }
        self.counted[idx] = self.counted[idx].saturating_add(1);
        let count = self.counted[idx];
        LinkErrorDecision::Counted {
            count,
            exceeded: count >= MAX_CONSECUTIVE_FRAME_ERRORS,
        }
    }
}

fn frame_is_authenticated(message: &[u8]) -> bool {
    let Ok((mesh_kind, _)) = crate::protocol::wire::unmesh(message) else {
        return false;
    };
    match mesh_kind {
        2 => crate::protocol::messages::lyra::LogicalEnvelope::decode(message)
            .is_ok_and(|env| env.encrypted),
        4 => crate::protocol::messages::data::DataFrame::decode(message).is_ok(),
        5 => crate::protocol::messages::data::DataFrame::decode(message)
            .is_ok_and(|frame| frame.encrypted),
        _ => false,
    }
}

/// Unified per-logical-channel medium upgrade state (GC-only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum UpgradeState {
    #[default]
    None,
    /// GC / client role (outbound `ServiceRequest+SERVER_QUERY` or inbound
    /// `ServiceResponse+SERVER_QUERY`), awaiting peer's `SERVER_AVAILABLE` and
    /// secondary-link migration.
    Client { query: Vec<u8>, deadline: Instant },
}

impl UpgradeState {
    pub(super) fn is_client(&self) -> bool {
        matches!(self, Self::Client { .. })
    }

    pub(super) fn is_expired(&self, now: Instant) -> bool {
        matches!(self, Self::Client { deadline, .. } if now >= *deadline)
    }

    pub(super) fn query(&self) -> Option<&[u8]> {
        match self {
            Self::Client { query, .. } => Some(query),
            Self::None => None,
        }
    }

    pub(super) fn response_attachment(&self) -> Option<Vec<u8>> {
        match self {
            Self::Client { query, .. } => Some(query.clone()),
            Self::None => None,
        }
    }
}

struct LogicalConnection {
    physical: u8,
    upgrade: UpgradeState,
    quick_request: Option<Vec<u8>>,
    quick_peer_port: Option<Vec<u8>>,
    service_request_sent: bool,
    service_responded: bool,
    sdk_port: Option<u16>,
    timeout_ms: u64,
    created_at: Instant,
    local: u8,
    remote: u8,
    /// Peer's local logical id, used as the first byte of SDK wrappers.
    peer_local: u8,
    full: u32,
    service: String,
    trust: u32,
    user_data: Vec<u8>,
    auth: Auth,
    outgoing: bool,
    phase: u8,
    sdk_id: u32,
    trans_key: Zeroizing<Vec<u8>>,
    reply: Option<oneshot::Sender<Result<Channel>>>,
    channel: Option<Channel>,
    channel_generation: Option<u64>,
    channel_ready: bool,
    closing: bool,
    closing_since: Option<Instant>,
}

pub(super) struct LogicalConnectionInit {
    pub(super) physical: u8,
    pub(super) local: u8,
    pub(super) remote: u8,
    pub(super) full: u32,
    pub(super) service: String,
    pub(super) trust: u32,
    pub(super) user_data: Vec<u8>,
    pub(super) auth: Auth,
    pub(super) outgoing: bool,
    pub(super) timeout_ms: u64,
    pub(super) reply: Option<oneshot::Sender<Result<Channel>>>,
    pub(super) quick_request: Option<Vec<u8>>,
}

impl LogicalConnection {
    fn new(init: LogicalConnectionInit) -> Self {
        Self {
            physical: init.physical,
            upgrade: UpgradeState::None,
            quick_request: init.quick_request,
            quick_peer_port: None,
            service_request_sent: false,
            service_responded: false,
            sdk_port: None,
            timeout_ms: init.timeout_ms,
            created_at: Instant::now(),
            local: init.local,
            remote: init.remote,
            peer_local: 0,
            full: init.full,
            service: init.service,
            trust: init.trust,
            user_data: init.user_data,
            auth: init.auth,
            outgoing: init.outgoing,
            phase: 0,
            sdk_id: random_id() & 0x7fff_ffff,
            trans_key: Zeroizing::new(if init.outgoing {
                random_key()
            } else {
                Vec::new()
            }),
            reply: init.reply,
            channel: None,
            channel_generation: None,
            channel_ready: false,
            closing: false,
            closing_since: None,
        }
    }
}

struct PendingPhysical {
    full: u32,
    introduction: Vec<u8>,
    tunnel_port: Option<u16>,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    previous_route: (Ipv4Addr, Ipv4Addr),
    deadline: Instant,
    introduced: bool,
    reply: oneshot::Sender<Result<()>>,
}

pub(super) struct PhysicalActor {
    session: Session,
    transport: Box<dyn Link>,
    primary_route: (Ipv4Addr, Ipv4Addr),
    secondary: Option<Box<dyn Link>>,
    secondary_route: Option<(Ipv4Addr, Ipv4Addr)>,
    secondary_ready: bool,
    upgrade: Option<PendingPhysical>,
    commands: mpsc::Receiver<Command>,
    connections: BTreeMap<u32, LogicalConnection>,
    inbound: bool,
    physical_ready: bool,
    ready: Option<oneshot::Sender<Result<()>>>,
    own_device: crate::protocol::messages::device::NetworkDevice,
    service_version: u64,
    clipboard_active: bool,
    network_full: u32,
    media_events: mpsc::Receiver<MediaEvent>,
    media_sender: mpsc::Sender<MediaEvent>,
    accepted: BTreeMap<String, VecDeque<Channel>>,
    waiters: BTreeMap<String, VecDeque<oneshot::Sender<Result<Channel>>>>,
    cached_peer: Option<VerifyingKey>,
    next_local: u8,
    peer_type: u32,
    peer_short: String,
    started: Instant,
    closing: Option<(Instant, oneshot::Sender<Result<()>>, bool)>,
    error_tracker: LinkErrorTracker,
    next_channel_generation: u64,
    next_auth_exchange_id: u64,
    fallback_grace_until: Option<Instant>,
    heartbeat_queue_failures: [u64; 2],
    last_mesh_clamp_count: u64,
}

impl PhysicalActor {
    pub(super) fn new(
        session: Session,
        transport: Box<dyn Link>,
        commands: mpsc::Receiver<Command>,
        ready: oneshot::Sender<Result<()>>,
    ) -> Result<Self> {
        let peer_type = session.inner.endpoint.device_type;
        let primary_route = (session.inner.endpoint.local_ip, session.inner.endpoint.ip);
        let own_device =
            network_device(session.account(), &session.inner.options, primary_route.0)?;
        let (network_events, media_events) = mpsc::channel(32);
        Ok(Self {
            session,
            transport,
            primary_route,
            secondary: None,
            secondary_route: None,
            secondary_ready: false,
            upgrade: None,
            commands,
            connections: BTreeMap::new(),
            inbound: false,
            physical_ready: false,
            ready: Some(ready),
            own_device,
            service_version: 0,
            clipboard_active: false,
            network_full: 0,
            media_events,
            media_sender: network_events,
            accepted: BTreeMap::new(),
            waiters: BTreeMap::new(),
            cached_peer: None,
            next_local: 1,
            peer_type,
            peer_short: String::new(),
            started: Instant::now(),
            closing: None,
            error_tracker: LinkErrorTracker::default(),
            next_channel_generation: 1,
            next_auth_exchange_id: 1,
            fallback_grace_until: None,
            heartbeat_queue_failures: [0, 0],
            last_mesh_clamp_count: crate::protocol::wire::mesh_clamp_count(),
        })
    }
    pub(super) fn set_inbound(&mut self, inbound: bool) {
        self.inbound = inbound;
    }

    pub(super) fn route_for(&self, physical: u8) -> (Ipv4Addr, Ipv4Addr) {
        if physical == 1
            && let Some(route) = self.secondary_route
        {
            return route;
        }
        self.primary_route
    }

    pub(super) fn link_kind_for(&self, physical: u8) -> crate::session::LinkKind {
        if physical == 1
            && let Some(secondary) = &self.secondary
        {
            return secondary.kind();
        }
        self.transport.kind()
    }

    fn phase(&self, value: &str) {
        // The UI log pane consumes tracing directly; also keep the structured
        // event for the headless service and feature code.
        tracing::info!(
            target: "session",
            "[session] session={} link={} {value}",
            self.session.log_id(),
            self.transport.kind()
        );
        let _ = self
            .session
            .inner
            .events
            .send(SessionEvent::Phase(value.into()));
    }
}

impl PhysicalActor {
    pub(super) fn next_auth_exchange_kind(&mut self) -> u64 {
        let id = self.next_auth_exchange_id;
        self.next_auth_exchange_id = self.next_auth_exchange_id.wrapping_add(1).max(1);
        id
    }

    pub(super) fn grant_fallback_grace(&mut self) {
        self.fallback_grace_until = Some(Instant::now() + FALLBACK_GRACE_DURATION);
    }

    fn link_is_authenticated(&self, physical_id: u8) -> bool {
        self.connections
            .values()
            .any(|c| c.physical == physical_id && c.auth.complete())
    }

    pub(super) fn log_heartbeat_queue_failure(&mut self, physical_id: u8, err: &anyhow::Error) {
        let idx = LinkErrorTracker::slot(physical_id);
        self.heartbeat_queue_failures[idx] = self.heartbeat_queue_failures[idx].saturating_add(1);
        let count = self.heartbeat_queue_failures[idx];
        if count == 1 || count.is_multiple_of(20) {
            tracing::warn!(
                target: "session",
                "[session] session={} heartbeat queue saturated on physical={physical_id} (count={count}): {err:#}",
                self.session.log_id()
            );
        }
    }

    pub(super) async fn run(mut self) -> Result<()> {
        if self.inbound {
            self.phase("awaiting inbound Physical device handshake");
        } else {
            self.phase("Physical device handshake");
            self.transport.queue(
                &physical_sync(
                    self.session.account(),
                    &self.session.inner.options.device_name,
                    self.session.account().device_type,
                    self.transport.medium(),
                    self.session.inner.options.wifi_capabilities.as_ref(),
                )
                .try_encode()?,
            )?;
            self.flush().await?;
        }
        let mut last_heartbeat = Instant::now();
        // Persistent interval so continuous frame traffic can never starve
        // heartbeat, reap, closing, idle, or upgrade deadlines (DA-1).
        let mut deadline_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + ACTOR_TICK_INTERVAL,
            ACTOR_TICK_INTERVAL,
        );
        deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let outcome: Result<()> = async {
            loop {
                let flush_delay = if self.closing.is_some() || self.upgrade.is_some() {
                    Duration::from_millis(25)
                } else {
                    let mut d = self.transport.next_flush_delay();
                    if let Some(secondary) = &self.secondary {
                        d = d.min(secondary.next_flush_delay());
                    }
                    d.min(Duration::from_millis(200))
                };
                match next_actor_event(
                    &mut deadline_tick,
                    flush_delay,
                    &mut self.media_events,
                    &mut self.commands,
                    &mut self.transport,
                    &mut self.secondary,
                )
                .await
                {
                    ActorLoopEvent::Tick => {
                        if let Some(last) = self.transport.last_received()
                            && last.elapsed() >= self.session.inner.options.idle_timeout
                        {
                            let pending_upgrade = self.upgrade.is_some()
                                || self
                                    .connections
                                    .values()
                                    .any(|c| matches!(c.upgrade, UpgradeState::Client { .. }))
                                || self
                                    .fallback_grace_until
                                    .is_some_and(|until| Instant::now() < until);
                            if pending_upgrade {
                                // Grace period while a P2P join or attach is actively in flight
                                // (bounded by `UpgradeState::Client` / `upgrade.deadline`).
                                let over_ms = last
                                    .elapsed()
                                    .saturating_sub(self.session.inner.options.idle_timeout)
                                    .as_millis();
                                if over_ms % 5000 < 60 {
                                    tracing::debug!(
                                        target: "session",
                                        "[session] session={} deferring primary {} idle timeout while P2P upgrade is pending (over={}ms)",
                                        self.session.log_id(),
                                        self.transport.kind(),
                                        over_ms
                                    );
                                }
                            } else if self.secondary_ready && self.physical_active(1) {
                                tracing::warn!(
                                    target: "session",
                                    "[session] session={} primary {} link timed out while secondary is active; retiring primary",
                                    self.session.log_id(),
                                    self.transport.kind()
                                );
                                self.retire_primary().await?;
                                continue;
                            } else {
                                anyhow::bail!("Physical link timed out: peer offline");
                            }
                        }
                        if let Some(upgrade) = &self.upgrade
                            && (Instant::now() >= upgrade.deadline || upgrade.reply.is_closed())
                        {
                            let full = upgrade.full;
                            self.fail_upgrade(
                                full,
                                "P2P Physical attachment timed out or cancelled".into(),
                            );
                            self.fallback_quick_peer_port_to_lan(full).await;
                        }
                        self.reap_stale_logicals().await;
                        if self.secondary_ready
                            && let Some(secondary) = &self.secondary
                            && let Some(last) = secondary.last_received()
                            && last.elapsed() >= self.session.inner.options.idle_timeout
                        {
                            if self.transport.is_active()
                                && self.transport.kind() == crate::session::LinkKind::Lan
                            {
                                self.retire_secondary("P2P Physical link timed out").await?;
                            } else {
                                anyhow::bail!("P2P Physical link timed out");
                            }
                        }
                        if self.closing.is_none()
                            && last_heartbeat.elapsed() >= Duration::from_secs(5)
                        {
                            let uptime = self.started.elapsed().as_millis() as u64;
                            if self.physical_ready && self.transport.is_active() {
                                match PhysicalFrame::heartbeat(uptime, 1)
                                    .try_encode()
                                    .and_then(|bytes| self.transport.queue(&bytes))
                                {
                                    Ok(()) => self.heartbeat_queue_failures[0] = 0,
                                    Err(err) => self.log_heartbeat_queue_failure(0, &err),
                                }
                            }
                            if self.secondary_ready
                                && let Some(secondary) = &mut self.secondary
                            {
                                match PhysicalFrame::heartbeat(uptime, 1)
                                    .try_encode()
                                    .and_then(|bytes| secondary.queue(&bytes))
                                {
                                    Ok(()) => self.heartbeat_queue_failures[1] = 0,
                                    Err(err) => self.log_heartbeat_queue_failure(1, &err),
                                }
                            }
                            last_heartbeat = Instant::now();
                        }
                        if let Some((deadline, _, sent)) = &self.closing
                            && Instant::now() >= *deadline
                        {
                            if *sent {
                                break;
                            }
                            if self.transport.is_active()
                                && let Err(err) = PhysicalFrame::close(epoch_ms())
                                    .try_encode()
                                    .and_then(|bytes| self.transport.queue(&bytes))
                            {
                                tracing::debug!(
                                    target: "session",
                                    "[session] session={} failed to queue primary Physical close: {err:#}",
                                    self.session.log_id()
                                );
                            }
                            if let Some(secondary) = &mut self.secondary
                                && let Err(err) = PhysicalFrame::close(epoch_ms())
                                    .try_encode()
                                    .and_then(|bytes| secondary.queue(&bytes))
                            {
                                tracing::debug!(
                                    target: "session",
                                    "[session] session={} failed to queue secondary Physical close: {err:#}",
                                    self.session.log_id()
                                );
                            }
                            if let Some((deadline, _, sent)) = &mut self.closing {
                                *deadline = Instant::now() + Duration::from_millis(800);
                                *sent = true;
                            }
                        }
                    }
                    ActorLoopEvent::Flush => {}
                    ActorLoopEvent::Primary(message) => match message {
                        Ok(message) => match self.receive(&message, 0).await {
                            Ok(()) => self.error_tracker.reset(0),
                            Err(error) if error.downcast_ref::<FatalHandshakeError>().is_some() => {
                                return Err(error);
                            }
                            Err(error) => {
                                let is_auth = self.link_is_authenticated(0)
                                    && frame_is_authenticated(&message);
                                match self.error_tracker.record(0, is_auth) {
                                    LinkErrorDecision::IgnoredUnauthenticated {
                                        unauth_count,
                                        should_log,
                                    } => {
                                        if should_log {
                                            tracing::debug!(
                                                target: "session",
                                                "[session] session={} ignored unauthenticated primary frame error (count={unauth_count}): {error:#}",
                                                self.session.log_id()
                                            );
                                        }
                                    }
                                    LinkErrorDecision::Counted { count, exceeded } => {
                                        tracing::warn!(
                                            target: "session",
                                            "[session] session={} dropped malformed primary frame ({count}/{MAX_CONSECUTIVE_FRAME_ERRORS}): {error:#}",
                                            self.session.log_id()
                                        );
                                        if exceeded {
                                            if self.secondary_ready && self.physical_active(1) {
                                                self.error_tracker.reset(0);
                                                self.retire_primary().await?;
                                            } else if self.closing.is_none()
                                                && self.has_pending_p2p_upgrade()
                                            {
                                                self.abandon_primary_for_pending_upgrade(&error)
                                                    .await;
                                            } else {
                                                return Err(error.context(
                                                    "too many consecutive malformed frames",
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        Err(error) if self.physical_close_eof(&error) => {
                            self.phase("Physical close negotiated, transport ended");
                            break;
                        }
                        Err(error) if self.secondary_ready && self.physical_active(1) => {
                            tracing::warn!(
                                target: "session",
                                "[session] session={} primary {} link ended while secondary is active ({error:#}); retiring primary",
                                self.session.log_id(),
                                self.transport.kind()
                            );
                            self.retire_primary().await?;
                            continue;
                        }
                        Err(error)
                            if self.closing.is_none() && self.has_pending_p2p_upgrade() =>
                        {
                            self.abandon_primary_for_pending_upgrade(&error).await;
                            continue;
                        }
                        Err(error) => return Err(error),
                    },
                    ActorLoopEvent::Secondary(message) => {
                        let result = match message {
                            Ok(message) => match self.receive(&message, 1).await {
                                Ok(()) => {
                                    self.error_tracker.reset(1);
                                    Ok(())
                                }
                                Err(error)
                                    if error.downcast_ref::<FatalHandshakeError>().is_some() =>
                                {
                                    Err(error)
                                }
                                Err(error) => {
                                    let is_auth = self.link_is_authenticated(1)
                                        && frame_is_authenticated(&message);
                                    match self.error_tracker.record(1, is_auth) {
                                        LinkErrorDecision::IgnoredUnauthenticated {
                                            unauth_count,
                                            should_log,
                                        } => {
                                            if should_log {
                                                tracing::debug!(
                                                    target: "session",
                                                    "[session] session={} ignored unauthenticated secondary frame error (count={unauth_count}): {error:#}",
                                                    self.session.log_id()
                                                );
                                            }
                                            Ok(())
                                        }
                                        LinkErrorDecision::Counted { count, exceeded } => {
                                            tracing::warn!(
                                                target: "session",
                                                "[session] session={} dropped malformed secondary frame ({count}/{MAX_CONSECUTIVE_FRAME_ERRORS}): {error:#}",
                                                self.session.log_id()
                                            );
                                            if exceeded {
                                                self.error_tracker.reset(1);
                                                Err(error.context(
                                                    "too many consecutive malformed secondary frames",
                                                ))
                                            } else {
                                                Ok(())
                                            }
                                        }
                                    }
                                }
                            },
                            Err(error) => Err(error),
                        };
                        if let Err(error) = result {
                            if self.physical_close_eof(&error) {
                                self.phase("Physical close negotiated, transport ended");
                                break;
                            }
                            if let Some(upgrade) = &self.upgrade {
                                let full = upgrade.full;
                                self.fail_upgrade(full, error.to_string());
                                self.fallback_quick_peer_port_to_lan(full).await;
                            } else if self.transport.is_active() {
                                self.retire_secondary(&format!(
                                    "secondary Physical ended: {error}"
                                ))
                                .await?;
                            } else {
                                return Err(error);
                            }
                        }
                    }
                    ActorLoopEvent::Media(event) => {
                        if let Some(event) = event {
                            self.media_event(event);
                        }
                    }
                    ActorLoopEvent::Command(command) => match command {
                        Some(command) => {
                            if let Err(error) = self.command(command).await {
                                tracing::warn!(
                                    target: "session",
                                    "[session] session={} recoverable command error: {error:#}",
                                    self.session.log_id()
                                );
                            }
                        }
                        None => break,
                    },
                }
                ensure!(
                    self.transport.is_active()
                        || self.secondary.as_ref().is_some_and(|link| link.is_active())
                        || (self.closing.is_none() && self.has_pending_p2p_upgrade()),
                    "no available Physical link"
                );
                self.flush().await?;
            }
            Ok(())
        }
        .await;
        for connection in self.connections.values_mut() {
            if let Some(channel) = &connection.channel {
                channel.notify_closed("connection closed".into());
            }
            if let Some(reply) = connection.reply.take() {
                let _ = reply.send(Err(anyhow::anyhow!(
                    outcome
                        .as_ref()
                        .err()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "connection closed".into())
                )));
            }
        }
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Err(anyhow::anyhow!(
                outcome
                    .as_ref()
                    .err()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "connection closed".into())
            )));
        }
        if let Some(upgrade) = self.upgrade.take() {
            let _ = upgrade.reply.send(Err(anyhow::anyhow!(
                "session closed, link upgrade terminated"
            )));
        }
        let closed = self.transport.close().await;
        let secondary_closed = if let Some(secondary) = self.secondary.take() {
            secondary.close().await
        } else {
            Ok(())
        };
        let outcome = outcome.and(closed).and(secondary_closed);
        if let Some((_, reply, _)) = self.closing.take() {
            let _ = reply.send(
                outcome
                    .as_ref()
                    .map(|_| ())
                    .map_err(|error| anyhow::anyhow!(error.to_string())),
            );
        }
        self.session
            .lifecycle()
            .transition(crate::session::SessionState::Closed);
        let _ = self.session.inner.events.send(SessionEvent::Disconnected(
            outcome
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_else(|| "disconnected".into()),
        ));
        outcome
    }

    async fn reap_stale_logicals(&mut self) {
        let now = Instant::now();
        let expired_unauth: Vec<u32> = self
            .connections
            .iter()
            .filter_map(|(&full, c)| {
                let is_stale_closing = c
                    .closing_since
                    .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(2));
                if is_stale_closing {
                    return Some(full);
                }
                // Evict BOTH expired inbound AND outgoing unauthenticated logicals
                // so unresponsive peers can never exhaust the 1..127 slot table (M-01, M-02).
                let is_unauth = !c.auth.complete();
                if !is_unauth {
                    return None;
                }
                let base_ttl = if c.timeout_ms == 0 {
                    DEFAULT_UNAUTH_DEADLINE
                } else {
                    Duration::from_millis(c.timeout_ms.clamp(5_000, 30_000))
                };
                let ttl = if c.outgoing {
                    base_ttl + Duration::from_secs(2)
                } else {
                    base_ttl
                };
                (now.saturating_duration_since(c.created_at) >= ttl).then_some(full)
            })
            .collect();
        for full in expired_unauth {
            if let Some(mut c) = self.connections.remove(&full) {
                tracing::debug!(
                    target: "session",
                    "[session] evicted expired unauthenticated inbound logical full={full} service={}",
                    c.service
                );
                if self.network_full == full {
                    self.reelect_network_full();
                }
                if let Some(reply) = c.reply.take() {
                    let _ = reply.send(Err(anyhow::anyhow!("inbound logical handshake timed out")));
                }
                if let Some(channel) = c.channel.take() {
                    channel.notify_closed("handshake timed out".into());
                }
                c.channel_generation = None;
                c.channel_ready = false;
            }
        }

        let active_upgrade_full = self.upgrade.as_ref().map(|u| u.full);
        let expired_upgrades: Vec<u32> = self
            .connections
            .iter()
            .filter_map(|(&full, c)| {
                (active_upgrade_full != Some(full) && c.upgrade.is_expired(now)).then_some(full)
            })
            .collect();
        for full in expired_upgrades {
            tracing::warn!(
                target: "session",
                "[session] clearing timed-out UpgradeState::Client on full={full}"
            );
            let had_upgrade = self
                .connections
                .get_mut(&full)
                .map(|c| {
                    let was = c.upgrade.is_client();
                    c.upgrade = UpgradeState::None;
                    was
                })
                .unwrap_or(false);
            if had_upgrade
                && self.transport.is_active()
                && self.transport.kind() == crate::session::LinkKind::Lan
            {
                self.grant_fallback_grace();
            }
            self.fail_upgrade(full, "link upgrade negotiation timed out".into());
            self.fallback_quick_peer_port_to_lan(full).await;
        }

        let mut expired_accepted: Vec<u32> = Vec::new();
        for channels in self.accepted.values_mut() {
            channels.retain(|channel| {
                if channel.is_closed() {
                    return false;
                }
                if channel.service() != crate::session::CAST_SERVICE
                    && channel.idle_elapsed() >= ACCEPTED_CHANNEL_IDLE_TIMEOUT
                {
                    channel.notify_closed("accepted channel idle timeout".into());
                    expired_accepted.push(channel.id());
                    return false;
                }
                true
            });
        }
        self.accepted.retain(|_, channels| !channels.is_empty());
        for channel_id in expired_accepted {
            tracing::info!(
                target: "session",
                "[session] session={} closing idle unclaimed accepted channel id={channel_id}",
                self.session.log_id()
            );
            self.force_close_channel_by_id(channel_id, "accepted channel idle timeout");
        }
    }
}

enum ActorLoopEvent {
    Tick,
    Flush,
    Media(Option<MediaEvent>),
    Command(Option<Command>),
    Primary(Result<Vec<u8>>),
    Secondary(Result<Vec<u8>>),
}

async fn next_actor_event(
    deadline_tick: &mut tokio::time::Interval,
    flush_delay: Duration,
    media_events: &mut mpsc::Receiver<MediaEvent>,
    commands: &mut mpsc::Receiver<Command>,
    primary: &mut Box<dyn Link>,
    secondary: &mut Option<Box<dyn Link>>,
) -> ActorLoopEvent {
    let flush_tick = tokio::time::sleep(flush_delay);
    tokio::select! {
        biased;
        _ = deadline_tick.tick() => ActorLoopEvent::Tick,
        event = media_events.recv() => ActorLoopEvent::Media(event),
        command = commands.recv() => ActorLoopEvent::Command(command),
        _ = flush_tick => ActorLoopEvent::Flush,
        (physical_id, message) = recv_any(primary, secondary) => {
            if physical_id == 0 {
                ActorLoopEvent::Primary(message)
            } else {
                ActorLoopEvent::Secondary(message)
            }
        }
    }
}

async fn recv_any(
    primary: &mut Box<dyn Link>,
    secondary: &mut Option<Box<dyn Link>>,
) -> (u8, Result<Vec<u8>>) {
    tokio::select! {
        message = primary.recv() => (0, message),
        message = recv_secondary(secondary) => (1, message),
    }
}

async fn recv_secondary(secondary: &mut Option<Box<dyn Link>>) -> Result<Vec<u8>> {
    match secondary {
        Some(transport) => transport.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::messages::data::{DataFrame, DataKind};
    use crate::protocol::messages::lyra::LogicalEnvelope;
    use crate::transport::link::{LinkCapabilities, LinkId, LinkKind};

    struct ContinuousLink {
        id: LinkId,
        frame: Vec<u8>,
    }

    impl Link for ContinuousLink {
        fn id(&self) -> LinkId {
            self.id.clone()
        }
        fn kind(&self) -> LinkKind {
            LinkKind::Lan
        }
        fn capabilities(&self) -> LinkCapabilities {
            LinkCapabilities::default()
        }
        fn is_active(&self) -> bool {
            true
        }
        fn last_received(&self) -> Option<std::time::Instant> {
            Some(std::time::Instant::now())
        }
        fn queue(&self, _message: &[u8]) -> Result<()> {
            Ok(())
        }
        fn flush(&self) -> crate::transport::link::BoxFuture<'_, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn recv(&mut self) -> crate::transport::link::BoxFuture<'_, Result<Vec<u8>>> {
            let frame = self.frame.clone();
            Box::pin(async move {
                tokio::task::yield_now().await;
                Ok(frame)
            })
        }
        fn close(&self) -> crate::transport::link::BoxFuture<'_, Result<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn per_link_frame_error_counters_are_independent() {
        let mut tracker = LinkErrorTracker::default();
        for i in 1..MAX_CONSECUTIVE_FRAME_ERRORS {
            assert_eq!(
                tracker.record(0, true),
                LinkErrorDecision::Counted {
                    count: i,
                    exceeded: false,
                }
            );
        }
        // 31 errors on primary + 1 on secondary must not exceed on either link.
        assert_eq!(
            tracker.record(1, true),
            LinkErrorDecision::Counted {
                count: 1,
                exceeded: false,
            }
        );
        // 32nd error on primary exceeds only primary; secondary stays at 1.
        assert_eq!(
            tracker.record(0, true),
            LinkErrorDecision::Counted {
                count: MAX_CONSECUTIVE_FRAME_ERRORS,
                exceeded: true,
            }
        );
        tracker.reset(0);
        assert_eq!(
            tracker.record(1, true),
            LinkErrorDecision::Counted {
                count: 2,
                exceeded: false,
            }
        );
    }

    #[test]
    fn unauthenticated_frame_errors_never_kill_or_increment_counted() {
        let mut tracker = LinkErrorTracker::default();
        for expected in 1..=105u64 {
            assert_eq!(
                tracker.record(0, false),
                LinkErrorDecision::IgnoredUnauthenticated {
                    unauth_count: expected,
                    should_log: expected == 1 || expected == 100,
                }
            );
        }
        assert_eq!(tracker.counted[0], 0);
        assert_eq!(
            tracker.record(0, true),
            LinkErrorDecision::Counted {
                count: 1,
                exceeded: false,
            }
        );

        assert!(!frame_is_authenticated(b"garbage"));
        let plain_logical = LogicalEnvelope {
            local: 1,
            remote: 2,
            full: 3,
            encrypted: false,
            body: vec![0xaa],
        }
        .encode();
        assert!(!frame_is_authenticated(&plain_logical));
        let enc_logical = LogicalEnvelope {
            local: 1,
            remote: 2,
            full: 3,
            encrypted: true,
            body: vec![0xaa],
        }
        .encode();
        assert!(frame_is_authenticated(&enc_logical));
        let plain_sdk = DataFrame {
            kind: DataKind::Sdk,
            slot: 1,
            encrypted: false,
            payload: vec![1, 2],
        }
        .encode();
        assert!(!frame_is_authenticated(&plain_sdk));
        let enc_sdk = DataFrame {
            kind: DataKind::Sdk,
            slot: 1,
            encrypted: true,
            payload: vec![1, 2],
        }
        .encode();
        assert!(frame_is_authenticated(&enc_sdk));
    }

    #[tokio::test]
    async fn persistent_deadline_tick_not_starved_by_continuous_frames() {
        let mut deadline_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + ACTOR_TICK_INTERVAL,
            ACTOR_TICK_INTERVAL,
        );
        deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (_media_tx, mut media_rx) = mpsc::channel(4);
        let (_cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let mut primary: Box<dyn Link> = Box::new(ContinuousLink {
            id: LinkId::new(LinkKind::Lan, "flood"),
            frame: vec![0u8; 4],
        });
        let mut secondary: Option<Box<dyn Link>> = None;

        let end = Instant::now() + Duration::from_millis(160);
        let mut ticks = 0u32;
        let mut frames = 0u32;
        while Instant::now() < end {
            match next_actor_event(
                &mut deadline_tick,
                Duration::from_millis(200),
                &mut media_rx,
                &mut cmd_rx,
                &mut primary,
                &mut secondary,
            )
            .await
            {
                ActorLoopEvent::Tick => ticks += 1,
                ActorLoopEvent::Primary(Ok(_)) => frames += 1,
                _ => {}
            }
        }
        assert!(frames > 0, "expected continuous frame traffic");
        assert!(
            ticks >= 2,
            "persistent interval tick starved under continuous frames: ticks={ticks}, frames={frames}"
        );
    }
}
