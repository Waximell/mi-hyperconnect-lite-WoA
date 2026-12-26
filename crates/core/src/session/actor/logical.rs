//! Logical service handshake and Networking device helpers.
use super::super::{Channel, NETWORKING, SdkPlatform, random_id};
use super::{LogicalConnection, PhysicalActor, UpgradeState};
use crate::{
    Result,
    protocol::{
        messages::{
            camera::{CameraEnvelope, metadata_response},
            data::{DataFrame, DataKind},
            device::{NetworkDevice, NetworkDeviceExt},
            lyra::{
                LogicalBody, LogicalEnvelope, LogicalSync, ServiceRequest, decode_quick_peer_port,
                encode_user_info, make_service_response, uid_feature,
            },
            sdk::{self, ChannelControl},
            upgrade,
        },
        wire::{self, lyra as pb},
    },
    session::ChannelEvent,
    transport::auth::Auth,
};
use anyhow::{Context, ensure};
use prost::Message as _;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

pub(super) fn try_encode_logical_envelope(env: &LogicalEnvelope) -> Result<Vec<u8>> {
    let outer = pb::LogicalOuter {
        envelope: Some(pb::LogicalEnvelopeMsg {
            frame: Some(pb::LogicalFrameMsg {
                local: Some(u32::from(env.local)),
                remote: (env.remote != 0).then_some(u32::from(env.remote)),
                full: Some(env.full),
                encrypted: env.encrypted.then_some(true),
                body: Some(env.body.clone()),
            }),
        }),
    };
    wire::try_mesh(2, &outer.encode_to_vec())
}

pub(super) fn try_wrap_sdk(slot: u8, encrypted: &[u8]) -> Result<Vec<u8>> {
    DataFrame {
        kind: DataKind::Sdk,
        slot,
        encrypted: true,
        payload: encrypted.to_vec(),
    }
    .try_encode()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InboundP2pDecision {
    None,
    Upgrade,
    SkipLanFirst,
    SkipHotspotGateway,
}

fn decide_inbound_p2p(
    can_upgrade: bool,
    current_link: crate::session::LinkKind,
    service: &str,
    request_medium: Option<u64>,
    prefer_p2p_upgrade: bool,
    peer_is_hotspot_gateway: bool,
) -> InboundP2pDecision {
    let requested = can_upgrade
        && (request_medium == Some(crate::session::MEDIUM_P2P)
            || (service == crate::protocol::service::PC_MISHARE_TRANSFER
                && request_medium.is_none()
                && current_link == crate::session::LinkKind::Ble));
    if !requested {
        return InboundP2pDecision::None;
    }
    if current_link == crate::session::LinkKind::Lan {
        if !prefer_p2p_upgrade {
            return InboundP2pDecision::SkipLanFirst;
        }
        if peer_is_hotspot_gateway {
            return InboundP2pDecision::SkipHotspotGateway;
        }
    }
    InboundP2pDecision::Upgrade
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DuplicatePeerPortKeyAction {
    /// Repeat request carried the same key; keep `trans_key` as-is.
    KeepMatching,
    /// Repeat request arrived on an authenticated encrypted frame with a
    /// different key (e.g. re-negotiation); adopt the new key.
    UpdateFromEncrypted,
    /// Repeat request arrived on a plaintext frame with a different key;
    /// never let unauthenticated plaintext overwrite the authenticated
    /// `trans_key` (see `is_valid_plaintext_peer_port_request` in data.rs).
    KeepRejectPlaintext,
}

struct DuplicatePeerPortPlan {
    port: u16,
    key_match: bool,
    action: DuplicatePeerPortKeyAction,
    pending_key: Option<Zeroizing<Vec<u8>>>,
}

/// Decide what a duplicate `PeerPortRequest` (one arriving after `sdk_port`
/// was already assigned) should do to `trans_key` without mutating state yet.
/// Callers must queue the reply and sync `MediaActor` before committing any
/// returned replacement key so `LogicalConnection.trans_key` and
/// `MediaActor.key` can never diverge.
fn plan_duplicate_peer_port_key(
    current_key: &[u8],
    key: &[u8],
    from_encrypted_frame: bool,
    existing_port: u16,
) -> Result<DuplicatePeerPortPlan> {
    ensure!(key.len() == 32, "invalid PeerPort key length");
    let key_match = current_key == key;
    let (action, pending_key) = match (key_match, from_encrypted_frame) {
        (true, _) => (DuplicatePeerPortKeyAction::KeepMatching, None),
        (false, true) => (
            DuplicatePeerPortKeyAction::UpdateFromEncrypted,
            Some(Zeroizing::new(key.to_vec())),
        ),
        (false, false) => (DuplicatePeerPortKeyAction::KeepRejectPlaintext, None),
    };
    Ok(DuplicatePeerPortPlan {
        port: existing_port,
        key_match,
        action,
        pending_key,
    })
}

/// Atomically execute a planned duplicate `PeerPortRequest` reply + key sync:
/// `queue_reply` runs first, then `sync_media_key` (only when replacing the
/// key from an encrypted frame), and `trans_key` is updated last. If either
/// step fails, `trans_key` remains unchanged.
async fn commit_duplicate_peer_port_key<Q, S, Fut>(
    trans_key: &mut Zeroizing<Vec<u8>>,
    key: &[u8],
    from_encrypted_frame: bool,
    existing_port: u16,
    queue_reply: Q,
    sync_media_key: S,
) -> Result<(u16, bool, DuplicatePeerPortKeyAction)>
where
    Q: FnOnce(u16) -> Result<()>,
    S: FnOnce(Zeroizing<Vec<u8>>) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let plan = plan_duplicate_peer_port_key(
        trans_key.as_slice(),
        key,
        from_encrypted_frame,
        existing_port,
    )?;
    queue_reply(plan.port)?;
    if let Some(new_key) = plan.pending_key {
        sync_media_key(new_key.clone()).await?;
        *trans_key = new_key;
    }
    Ok((plan.port, plan.key_match, plan.action))
}

impl PhysicalActor {
    pub(super) fn start_logical(
        &mut self,
        service: &str,
        trust: u32,
        platform: SdkPlatform,
        user_data: &str,
        timeout: Duration,
        reply: Option<oneshot::Sender<Result<Channel>>>,
    ) -> Result<u32> {
        let local = self
            .allocate_local()
            .context("concurrent logical channel limit reached")?;
        let full = random_id();
        let auth = Auth::client_with_expected(
            self.session.account(),
            self.peer_type,
            (!self.peer_short.is_empty()).then(|| self.peer_short.clone()),
        )?;
        let timeout_ms = timeout.as_millis() as u64;
        let physical = if self.secondary_ready { 1 } else { 0 };
        let envelope = LogicalEnvelope {
            local,
            remote: 0,
            full,
            encrypted: false,
            body: LogicalBody::Sync(LogicalSync {
                timeout_ms: Some(timeout_ms),
                trust: Some(trust),
                service: Some(service.to_owned()),
                uid_feature: Some(uid_feature(&self.session.account().uid)),
                key_index: None,
                cache: None,
            })
            .encode_inner(),
        };
        self.queue_on(physical, &try_encode_logical_envelope(&envelope)?)?;
        self.connections.insert(
            full,
            LogicalConnection::new(super::LogicalConnectionInit {
                physical,
                local,
                remote: 0,
                full,
                service: service.to_owned(),
                trust,
                user_data: if service == NETWORKING {
                    Vec::new()
                } else {
                    encode_user_info(platform as u32, user_data)
                },
                auth,
                outgoing: true,
                timeout_ms,
                reply,
                quick_request: None,
            }),
        );
        Ok(full)
    }
    fn allocate_local(&mut self) -> Option<u8> {
        for _ in 0..127 {
            let id = self.next_local;
            self.next_local = if id >= 127 { 1 } else { id + 1 };
            if !self.connections.values().any(|c| c.local == id) {
                return Some(id);
            }
        }
        None
    }
    pub(super) fn send_inner(
        &mut self,
        c: &LogicalConnection,
        body: &LogicalBody,
        encrypted: bool,
    ) -> Result<()> {
        let body = body.encode_inner();
        let body = if encrypted {
            c.auth.encrypt(&body)?
        } else {
            body
        };
        let envelope = LogicalEnvelope {
            local: c.local,
            remote: if c.peer_local != 0 {
                c.peer_local
            } else {
                c.remote
            },
            full: c.full,
            encrypted,
            body,
        };
        self.queue_on(c.physical, &try_encode_logical_envelope(&envelope)?)
    }
    pub(super) async fn respond_request(
        &mut self,
        c: &mut LogicalConnection,
        request: ServiceRequest,
        upgrade_query: Option<Vec<u8>>,
    ) -> Result<bool> {
        ensure!(
            c.auth.complete(),
            "rejected service request before authentication completed"
        );
        ensure!(
            request.service() == c.service,
            "logical service name changed"
        );
        if c.service_responded {
            // The phone retransmits the same ServiceRequest when its ACK was
            // delayed. Re-send the cached acceptance (including any pending
            // upgrade payload) without creating a duplicate SDK port.
            self.send_inner(
                c,
                &LogicalBody::ServiceResponse {
                    response: make_service_response(0, c.user_data.clone(), Some(1)),
                    upgrade: c.upgrade.response_attachment(),
                },
                true,
            )?;
            return Ok(true);
        }
        let req_user_data = request.user_data();
        tracing::info!(
            target: "session",
            "[session] inbound ServiceRequest full={} service={} trust={} medium={:?} flag={:?} user_data_bytes={}",
            c.full,
            c.service,
            request.trust(),
            request.medium,
            request.flag,
            req_user_data.len(),
        );
        if let Some(query) = &upgrade_query {
            self.upgrade_event(c.full, c.local, c.remote, c.outgoing, query);
        }
        if c.service != NETWORKING
            && !req_user_data.is_empty()
            && let Some(quick) = decode_quick_peer_port(req_user_data)?
        {
            c.quick_peer_port = Some(quick);
            self.phase(&format!(
                "inbound QuickConnect included SDK port request: full={} service={}",
                c.full, c.service
            ));
        }
        c.service_responded = true;
        self.phase(&format!(
            "inbound Logical accepted: full={} service={} medium={:?} upgrade_query={}, awaiting ACK",
            c.full,
            c.service,
            request.medium,
            upgrade_query.is_some()
        ));
        let current_link = self.link_kind_for(c.physical);
        let can_upgrade = current_link != crate::session::LinkKind::Direct
            && !self.secondary_ready
            && self.secondary.is_none()
            && self.upgrade.is_none()
            && !self
                .connections
                .values()
                .any(|other| other.upgrade.is_client());
        let (local_ip, peer_ip) = self.route_for(c.physical);
        let prefer_p2p = self.session.prefer_p2p_upgrade();
        let peer_is_hotspot_gw = current_link == crate::session::LinkKind::Lan
            && prefer_p2p
            && crate::discovery::is_peer_default_gateway(local_ip, peer_ip);
        let p2p_decision = decide_inbound_p2p(
            can_upgrade,
            current_link,
            &c.service,
            request.medium,
            prefer_p2p,
            peer_is_hotspot_gw,
        );
        let response = make_service_response(0, c.user_data.clone(), Some(1));
        if p2p_decision == InboundP2pDecision::Upgrade {
            if self
                .session
                .inner
                .options
                .wifi_capabilities
                .is_some_and(crate::WifiCapabilities::supports_gc)
            {
                // Reply with an accepted `ServiceResponse` carrying a GC-only `ServerQuery`
                // so the phone starts its own P2P GO while PC joins as GC.
                let address = self
                    .session
                    .inner
                    .options
                    .p2p_device_address
                    .as_deref()
                    .unwrap_or("02:00:00:00:00:00");
                let query = upgrade::query(address, upgrade::UpgradeMedium::P2p);
                self.send_inner(
                    c,
                    &LogicalBody::ServiceResponse {
                        response,
                        upgrade: Some(query.clone()),
                    },
                    true,
                )?;
                let deadline = if current_link == crate::session::LinkKind::Lan
                    && c.quick_peer_port.is_some()
                {
                    Instant::now() + super::UPGRADE_LAN_FALLBACK_DEADLINE
                } else {
                    Instant::now() + super::UPGRADE_CLIENT_DEADLINE
                };
                c.upgrade = UpgradeState::Client { query, deadline };
                c.phase = 3;
                self.phase(&format!(
                    "replied SERVER_QUERY(GC-only) to inbound P2P request full={} service={}, awaiting SERVER_AVAILABLE from phone GO",
                    c.full, c.service
                ));
                return Ok(true);
            } else if self.transport.medium() == crate::session::MEDIUM_BLE {
                tracing::warn!(
                    target: "session",
                    "[session] session={} rejecting inbound P2P upgrade channel full={} service={} on BLE: P2P GC capability unavailable",
                    self.session.log_id(),
                    c.full,
                    c.service
                );
                let reject = make_service_response(1, Vec::new(), Some(1));
                self.send_inner(
                    c,
                    &LogicalBody::ServiceResponse {
                        response: reject,
                        upgrade: None,
                    },
                    true,
                )?;
                c.quick_peer_port = None;
                if self.network_full == c.full {
                    self.reelect_network_full();
                }
                self.phase(
                    "inbound BLE service requested P2P upgrade, but P2P GC capability is disabled; rejected upgrade channel",
                );
                return Ok(false);
            } else {
                self.send_inner(
                    c,
                    &LogicalBody::ServiceResponse {
                        response,
                        upgrade: None,
                    },
                    true,
                )?;
                self.phase(
                    "inbound service requested P2P link upgrade, but P2P capability is disabled",
                );
            }
        } else {
            self.send_inner(
                c,
                &LogicalBody::ServiceResponse {
                    response,
                    upgrade: None,
                },
                true,
            )?;
            match p2p_decision {
                InboundP2pDecision::SkipLanFirst => self.phase(&format!(
                    "inbound P2P request stayed on LAN (high-speed transfer disabled): full={} service={}",
                    c.full, c.service
                )),
                InboundP2pDecision::SkipHotspotGateway => self.phase(&format!(
                    "inbound P2P request stayed on direct hotspot LAN (peer {peer_ip} is default gateway): full={} service={}",
                    c.full, c.service
                )),
                InboundP2pDecision::None | InboundP2pDecision::Upgrade => {}
            }
        }
        // This phone does not send a separate logical Ack for the inbound
        // MiShare channel; it closes the channel if the advertised SDK port
        // is not answered. Reply right after the acceptance when not upgrading.
        if c.upgrade == UpgradeState::None
            && let Some(request) = c.quick_peer_port.take()
        {
            let (id, key) = sdk::decode_quick_peer_port(&request)?;
            // quick_peer_port only originates from an authenticated
            // (encrypted) ServiceRequest / embedded private data.
            self.respond_peer_port(c, id, &key, true).await?;
        }
        Ok(true)
    }
    pub(super) async fn fallback_quick_peer_port_to_lan(&mut self, full: u32) {
        if !(self.transport.is_active() && self.transport.kind() == crate::session::LinkKind::Lan) {
            return;
        }
        let Some(mut c) = self.connections.remove(&full) else {
            return;
        };
        let was_client_upgrade = c.upgrade.is_client();
        let should_fallback = !c.outgoing
            && c.physical == 0
            && !c.closing
            && c.sdk_port.is_none()
            && c.quick_peer_port.is_some();
        if was_client_upgrade {
            c.upgrade = UpgradeState::None;
            // Grant bounded 10s LAN idle-timeout grace whenever an active P2P upgrade
            // transitions back to primary LAN (even if quick_peer_port is absent or
            // respond_peer_port fails), while remaining a no-op when no upgrade was
            // active (M-02).
            self.grant_fallback_grace();
        }
        if should_fallback {
            c.upgrade = UpgradeState::None;
            if let Some(request) = c.quick_peer_port.take() {
                #[cfg(target_os = "windows")]
                let lan_ip_gone = {
                    let (local_ip, _) = self.route_for(0);
                    !local_ip.is_unspecified()
                        && !local_ip.is_loopback()
                        && crate::transport::net_bypass::interface_index_for_ipv4(local_ip)
                            .is_none()
                };
                #[cfg(not(target_os = "windows"))]
                let lan_ip_gone = false;
                if lan_ip_gone {
                    let (local_ip, _) = self.route_for(0);
                    tracing::warn!(
                        target: "session",
                        "[session] session={} skipping quick_peer_port LAN fallback full={full} service={}: local LAN IP {local_ip} is no longer assigned",
                        self.session.log_id(),
                        c.service
                    );
                } else {
                    tracing::info!(
                        target: "session",
                        "[session] session={} falling back quick_peer_port to active LAN carrier full={full} service={}",
                        self.session.log_id(),
                        c.service
                    );
                    match sdk::decode_quick_peer_port(&request) {
                        Ok((id, key)) => {
                            // Deferred quick_peer_port: authenticated origin,
                            // as in respond_request. Grant idle-timeout grace
                            // only after all fallback guards pass and the port
                            // response succeeds (never on no-op branches).
                            match self.respond_peer_port(&mut c, id, &key, true).await {
                                Ok(()) => self.grant_fallback_grace(),
                                Err(error) => {
                                    tracing::warn!(
                                        target: "session",
                                        "[session] quick_peer_port LAN fallback failed full={full}: {error:#}"
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                target: "session",
                                "[session] quick_peer_port LAN fallback decode failed full={full}: {error:#}"
                            );
                        }
                    }
                }
            }
        }
        self.connections.insert(full, c);
    }

    /// `from_encrypted_frame` must reflect whether the frame carrying this
    /// request was AEAD-authenticated (or, for deferred `quick_peer_port`,
    /// whether its authenticated origin was encrypted). A plaintext repeat
    /// request must never overwrite the authenticated `trans_key`.
    pub(super) async fn respond_peer_port(
        &mut self,
        c: &mut LogicalConnection,
        request_id: u64,
        key: &[u8],
        from_encrypted_frame: bool,
    ) -> Result<()> {
        if let Some(existing_port) = c.sdk_port {
            let plan = plan_duplicate_peer_port_key(
                c.trans_key.as_slice(),
                key,
                from_encrypted_frame,
                existing_port,
            )?;
            if plan.pending_key.is_some() {
                let Some(channel) = c.channel.as_ref() else {
                    anyhow::bail!(
                        "SDK media channel missing for duplicate encrypted PeerPortRequest"
                    );
                };
                ensure!(
                    !channel.is_closed(),
                    "SDK media channel closed before duplicate PeerPortRequest key update"
                );
            }
            let reply = ChannelControl::peer_port_response(request_id, c.sdk_id, plan.port);
            let wrapped = try_wrap_sdk(c.peer_local, &c.auth.encrypt(&reply.encode())?)?;
            let channel_for_sync = c.channel.clone();
            let physical = c.physical;
            let (port, key_match, action) = commit_duplicate_peer_port_key(
                &mut c.trans_key,
                key,
                from_encrypted_frame,
                existing_port,
                |_| self.queue_on(physical, &wrapped),
                |new_key| async move {
                    let channel = channel_for_sync
                        .context("SDK media channel missing for duplicate PeerPortRequest")?;
                    channel.update_key(new_key).await
                },
            )
            .await?;
            match action {
                DuplicatePeerPortKeyAction::KeepMatching => {
                    self.phase(&format!(
                        "duplicate inbound SDK port request, reusing full={} service={} port={port}",
                        c.full, c.service
                    ));
                }
                DuplicatePeerPortKeyAction::UpdateFromEncrypted => {
                    tracing::warn!(
                        target: "session",
                        "[session] duplicate inbound SDK port request on encrypted frame carried a different key; synced trans_key to MediaActor full={} service={} port={port} key_match={key_match} from_encrypted={from_encrypted_frame}",
                        c.full,
                        c.service
                    );
                }
                DuplicatePeerPortKeyAction::KeepRejectPlaintext => {
                    tracing::warn!(
                        target: "session",
                        "[session] duplicate inbound SDK port request on plaintext frame carried a different key; keeping authenticated trans_key full={} service={} port={port} key_match={key_match} from_encrypted={from_encrypted_frame}",
                        c.full,
                        c.service
                    );
                }
            }
            return Ok(());
        }
        ensure!(key.len() == 32, "invalid PeerPort key length");
        let prev_key = std::mem::replace(&mut c.trans_key, Zeroizing::new(key.to_vec()));
        // Bind `0.0.0.0:0` for inbound SDK UDP (symmetric with `receive.rs` MiExpress TCP)
        // so loopback/multi-NIC transparent-proxy forwarded packets remain reachable (FA-M2).
        let socket = match tokio::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(sock) => sock,
            Err(err) => {
                c.trans_key = prev_key;
                return Err(err.into());
            }
        };
        let port = match socket.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => {
                c.trans_key = prev_key;
                return Err(err.into());
            }
        };
        let reply = ChannelControl::peer_port_response(request_id, c.sdk_id, port);
        let wrapped_reply = match c
            .auth
            .encrypt(&reply.encode())
            .and_then(|enc| try_wrap_sdk(c.peer_local, &enc))
        {
            Ok(pkt) => pkt,
            Err(err) => {
                c.trans_key = prev_key;
                return Err(err);
            }
        };
        let channel = match self.spawn_media(c, socket, None, c.sdk_id, true) {
            Ok(ch) => ch,
            Err(err) => {
                c.trans_key = prev_key;
                return Err(err);
            }
        };
        if let Err(err) = self.queue_on(c.physical, &wrapped_reply) {
            channel.notify_closed("failed to queue PeerPortResponse".into());
            c.channel_generation = None;
            c.channel_ready = false;
            c.trans_key = prev_key;
            return Err(err);
        }
        if c.service == crate::protocol::service::CAMERA_METADATA {
            let channel = channel.clone();
            let own_id = self.session.account().short_id();
            let device_type = self.session.account().device_type as u64;
            tokio::spawn(async move {
                let mut events = channel.subscribe();
                loop {
                    let data = match events.recv().await {
                        Ok(ChannelEvent::Data(data)) => data,
                        Ok(ChannelEvent::Closed(_))
                        | Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                target: "session",
                                "[session] reverse hardware channel lagged by {skipped} events; continuing"
                            );
                            continue;
                        }
                    };
                    let request = match <CameraEnvelope as prost::Message>::decode(data.as_slice())
                    {
                        Ok(request) => request,
                        Err(error) => {
                            tracing::warn!(
                                target: "session",
                                "[session] reverse hardware decode failed: {error:#} bytes={}",
                                data.len(),
                            );
                            continue;
                        }
                    };
                    let req_action = request.body.as_ref().map_or(0, |b| b.action());
                    if req_action != 3 {
                        tracing::debug!(
                            target: "session",
                            "[session] reverse hardware ignored action={req_action} seq={}",
                            request.seq_id()
                        );
                        continue;
                    }
                    let response = metadata_response(&own_id, request.seq_id(), device_type, 4, 0);
                    if let Err(error) = channel.send(&response).await {
                        tracing::warn!(
                            target: "session",
                            "[session] reverse hardware response failed: {error:#}"
                        );
                        break;
                    }
                    tracing::info!(
                        target: "session",
                        "[session] reverse hardware RESPONSE seq={} bytes={}",
                        request.seq_id(),
                        response.len()
                    );
                }
            });
        }
        c.channel = Some(channel);
        c.sdk_port = Some(port);
        self.phase(&format!(
            "responded to inbound SDK port request: full={} service={} port={port}, awaiting association",
            c.full, c.service
        ));
        Ok(())
    }
    pub(super) fn start_sdk(&mut self, c: &LogicalConnection) -> Result<()> {
        tracing::info!(
            target: "session",
            "[session] start_sdk full={} service={} physical={} sdk_id={} key_len={} remote={}",
            c.full,
            c.service,
            c.physical,
            c.sdk_id,
            c.trans_key.len(),
            c.peer_local
        );
        let request =
            ChannelControl::peer_port_request(c.sdk_id as u64, c.full, c.trans_key.to_vec());
        let clear = request.encode();
        let encrypted = c.auth.encrypt(&clear)?;
        let wrapped = try_wrap_sdk(
            if c.peer_local != 0 {
                c.peer_local
            } else {
                c.remote
            },
            &encrypted,
        )?;
        tracing::debug!(
            target: "session",
            "[session] start_sdk queued bytes={} slot={}",
            wrapped.len(),
            c.peer_local,
        );
        self.queue_on(c.physical, &wrapped)
    }

    pub(super) fn remember_networking_peer(&mut self, device: &NetworkDevice) -> Result<bool> {
        let id = String::from_utf8(device.full_id().to_vec())?;
        if !id.is_empty() {
            ensure!(
                id.len() >= 8 && id.is_ascii(),
                "phone Networking DeviceInfo.f3 is not a valid public device ID"
            );
            *crate::common::lock_or_recover(&self.session.inner.peer_short, "session.peer_short") =
                id[..8].to_owned();
        }
        let region = device.region().to_owned();
        let services_map: std::collections::BTreeMap<String, Vec<u8>> =
            device.services_map().into_iter().collect();
        let service_summary: Vec<String> = services_map
            .iter()
            .filter(|(k, _)| {
                k.contains("mishare")
                    || k.contains("MiShare")
                    || k.contains("LyraShare")
                    || k.contains("universalClipboard")
            })
            .map(|(k, v)| format!("{k}({}B:{})", v.len(), hex::encode(v)))
            .collect();
        {
            let mut prev = self
                .session
                .inner
                .peer_services
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let changed = *prev != services_map;
            *prev = services_map;
            if changed && !service_summary.is_empty() {
                tracing::info!(
                    target: "session",
                    "[session] peer transfer/clipboard services: {}",
                    service_summary.join(", ")
                );
            }
        }
        let lan_ip = device.lan_ip_addr();
        let lan_port = device.lan_port_u16();
        let wifi_ssid = device.wifi_ssid_str();
        if let Some(port) = lan_port {
            *crate::common::lock_or_recover(
                &self.session.inner.peer_lan_port,
                "session.peer_lan_port",
            ) = Some(port);
        }
        if let (Some(ip), Some(port)) = (lan_ip, lan_port) {
            *crate::common::lock_or_recover(&self.session.inner.peer_lan, "session.peer_lan") =
                Some(crate::session::PeerLanInfo {
                    ip,
                    port,
                    ssid: wifi_ssid.clone(),
                });
            tracing::info!(
                target: "session",
                "[session] session={} peer LAN info from Networking updated (has_ssid={})",
                self.session.log_id(),
                wifi_ssid.is_some(),
            );
            tracing::debug!(
                target: "session",
                "[session] session={} peer LAN info from Networking: ip={ip} port={port} ssid={wifi_ssid:?}",
                self.session.log_id(),
            );
        } else if self.transport.kind() == crate::session::LinkKind::Ble {
            tracing::info!(
                target: "session",
                "[session] session={} BLE Networking peer had incomplete LAN info (has_ip={} has_port={} has_ssid={})",
                self.session.log_id(),
                lan_ip.is_some(),
                lan_port.is_some(),
                wifi_ssid.is_some(),
            );
            tracing::debug!(
                target: "session",
                "[session] session={} BLE Networking peer had incomplete LAN info: ip={lan_ip:?} port={lan_port:?} ssid={wifi_ssid:?}",
                self.session.log_id(),
            );
        }
        let learn_region = self.session.inner.options.build_region.is_none()
            && !region.is_empty()
            && *crate::common::lock_or_recover(&self.session.inner.region, "session.region")
                != region;
        if learn_region {
            let mut own = self.own_device.clone();
            own.region = Some(region.clone());
            self.replace_own_device(own);
            *crate::common::lock_or_recover(&self.session.inner.region, "session.region") =
                region.clone();
            self.phase(&format!(
                "Networking: adopting protocol region {region} from authenticated phone"
            ));
        }
        Ok(learn_region)
    }

    pub(super) fn replace_own_device(&mut self, mut device: NetworkDevice) {
        self.service_version = self.service_version.wrapping_add(1);
        device.service_version = Some(self.service_version);
        self.own_device = device;
    }
}

pub(super) fn network_transport(c: &LogicalConnection, module: u8, data: &[u8]) -> Result<Vec<u8>> {
    let payload = crate::protocol::messages::data::NetworkingPayload {
        module,
        body: data.to_vec(),
    }
    .encode();
    let payload = c.auth.encrypt(&payload)?;
    crate::protocol::messages::data::DataFrame {
        kind: crate::protocol::messages::data::DataKind::Networking,
        slot: if c.peer_local != 0 {
            c.peer_local
        } else {
            c.remote
        },
        encrypted: true,
        payload,
    }
    .try_encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::service;
    use crate::session::{LinkKind, MEDIUM_P2P};

    #[test]
    fn upgrade_lan_fallback_deadline_covers_p2p_join_timeout() {
        let join_timeout = crate::transport::p2p_win::DEFAULT_P2P_JOIN_TIMEOUT;
        assert!(
            super::super::UPGRADE_LAN_FALLBACK_DEADLINE > join_timeout + Duration::from_secs(6),
            "UPGRADE_LAN_FALLBACK_DEADLINE ({:?}) must exceed P2P join timeout ({join_timeout:?}) plus DHCP/DAD margin",
            super::super::UPGRADE_LAN_FALLBACK_DEADLINE
        );
        assert!(
            super::super::UPGRADE_LAN_FALLBACK_DEADLINE <= super::super::UPGRADE_CLIENT_DEADLINE
        );
    }

    #[test]
    fn inbound_p2p_decision_respects_lan_first_and_hotspot_gateway() {
        assert_eq!(
            decide_inbound_p2p(
                true,
                LinkKind::Lan,
                service::PC_MISHARE_TRANSFER,
                Some(MEDIUM_P2P),
                false,
                false,
            ),
            InboundP2pDecision::SkipLanFirst
        );
        assert_eq!(
            decide_inbound_p2p(
                true,
                LinkKind::Lan,
                service::PC_MISHARE_TRANSFER,
                Some(MEDIUM_P2P),
                true,
                true,
            ),
            InboundP2pDecision::SkipHotspotGateway
        );
        assert_eq!(
            decide_inbound_p2p(
                true,
                LinkKind::Lan,
                service::PC_MISHARE_TRANSFER,
                Some(MEDIUM_P2P),
                true,
                false,
            ),
            InboundP2pDecision::Upgrade
        );
        assert_eq!(
            decide_inbound_p2p(
                true,
                LinkKind::Ble,
                service::PC_MISHARE_TRANSFER,
                None,
                false,
                false,
            ),
            InboundP2pDecision::Upgrade
        );
        assert_eq!(
            decide_inbound_p2p(
                false,
                LinkKind::Direct,
                service::PC_MISHARE_TRANSFER,
                Some(MEDIUM_P2P),
                true,
                false,
            ),
            InboundP2pDecision::None
        );
    }

    // respond_peer_port itself needs a live actor/socket, so the duplicate
    // branch's atomic reply + MediaActor key sync lives in
    // commit_duplicate_peer_port_key and is tested directly here.
    #[tokio::test]
    async fn duplicate_peer_port_encrypted_new_key_syncs_media_and_trans_key() {
        let mut trans_key = Zeroizing::new(vec![1u8; 32]);
        let (key_tx, mut key_rx) = tokio::sync::watch::channel(None);
        let tx = key_tx.clone();
        let (port, key_match, action) = commit_duplicate_peer_port_key(
            &mut trans_key,
            &[2u8; 32],
            true,
            59593,
            |_| Ok(()),
            |new_key| async move {
                tx.send(Some(new_key))
                    .map_err(|_| anyhow::anyhow!("closed"))
            },
        )
        .await
        .unwrap();
        assert_eq!(port, 59593);
        assert!(!key_match);
        assert_eq!(action, DuplicatePeerPortKeyAction::UpdateFromEncrypted);
        assert!(key_rx.has_changed().unwrap());
        let media_key = key_rx.borrow_and_update().clone().unwrap();
        assert_eq!(trans_key.as_slice(), &[2u8; 32]);
        assert_eq!(media_key.as_slice(), trans_key.as_slice());
    }

    #[tokio::test]
    async fn duplicate_peer_port_queue_failure_keeps_old_key_and_skips_media_sync() {
        let mut trans_key = Zeroizing::new(vec![1u8; 32]);
        let (key_tx, key_rx) = tokio::sync::watch::channel(None);
        let tx = key_tx.clone();
        let res = commit_duplicate_peer_port_key(
            &mut trans_key,
            &[2u8; 32],
            true,
            59593,
            |_| Err(anyhow::anyhow!("queue full")),
            |new_key| async move {
                tx.send(Some(new_key))
                    .map_err(|_| anyhow::anyhow!("closed"))
            },
        )
        .await;
        assert!(res.is_err());
        assert_eq!(trans_key.as_slice(), &[1u8; 32]);
        assert!(!key_rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn duplicate_peer_port_plaintext_new_key_keeps_trans_key_and_port() {
        let mut trans_key = Zeroizing::new(vec![1u8; 32]);
        let (key_tx, key_rx) = tokio::sync::watch::channel(None);
        let tx = key_tx.clone();
        let (port, key_match, action) = commit_duplicate_peer_port_key(
            &mut trans_key,
            &[2u8; 32],
            false,
            59593,
            |_| Ok(()),
            |new_key| async move {
                tx.send(Some(new_key))
                    .map_err(|_| anyhow::anyhow!("closed"))
            },
        )
        .await
        .unwrap();
        assert_eq!(port, 59593);
        assert!(!key_match);
        assert_eq!(action, DuplicatePeerPortKeyAction::KeepRejectPlaintext);
        assert_eq!(trans_key.as_slice(), &[1u8; 32]);
        assert!(!key_rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn duplicate_peer_port_matching_key_keeps_trans_key() {
        for from_encrypted_frame in [true, false] {
            let mut trans_key = Zeroizing::new(vec![1u8; 32]);
            let (key_tx, key_rx) = tokio::sync::watch::channel(None);
            let tx = key_tx.clone();
            let (port, key_match, action) = commit_duplicate_peer_port_key(
                &mut trans_key,
                &[1u8; 32],
                from_encrypted_frame,
                59593,
                |_| Ok(()),
                |new_key| async move {
                    tx.send(Some(new_key))
                        .map_err(|_| anyhow::anyhow!("closed"))
                },
            )
            .await
            .unwrap();
            assert_eq!(port, 59593);
            assert!(key_match);
            assert_eq!(action, DuplicatePeerPortKeyAction::KeepMatching);
            assert_eq!(trans_key.as_slice(), &[1u8; 32]);
            assert!(!key_rx.has_changed().unwrap());
        }
    }

    #[tokio::test]
    async fn duplicate_peer_port_rejects_invalid_key_length_without_mutating() {
        for from_encrypted_frame in [true, false] {
            let mut trans_key = Zeroizing::new(vec![1u8; 32]);
            let res = commit_duplicate_peer_port_key(
                &mut trans_key,
                &[2u8; 16],
                from_encrypted_frame,
                59593,
                |_| Ok(()),
                |_| async { Ok(()) },
            )
            .await;
            assert!(res.is_err());
            assert_eq!(trans_key.as_slice(), &[1u8; 32]);
        }
    }
}
