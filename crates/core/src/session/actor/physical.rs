//! Physical link lifecycle, link upgrade and close negotiation.
use super::super::SessionEvent;
use super::PhysicalActor;
use crate::transport::link::ClosedLink;
use crate::{
    Result,
    protocol::messages::lyra::{LogicalBody, LogicalClose, LogicalFrame},
};
use anyhow::Context;
use std::{io, sync::atomic::Ordering};

impl PhysicalActor {
    /// Returns `true` while a Wi-Fi Direct / secondary physical link upgrade is
    /// actively in flight (either joining the phone SoftAP or completing secondary
    /// `PhysicalSync`/`Introduction`). Bounded by `UpgradeState::Client` and
    /// `PendingPhysical` deadlines so the actor can never linger indefinitely.
    pub(super) fn has_pending_p2p_upgrade(&self) -> bool {
        self.upgrade.is_some()
            || self
                .connections
                .values()
                .any(|connection| connection.upgrade.is_client())
    }

    /// Close and replace a dead primary LAN transport (e.g. Windows `os error 10049`
    /// when a single-Wi-Fi laptop leaves its home WLAN to join the phone's SoftAP)
    /// without killing the session or dropping the upgrading MiShare logical (Issues #22/#26).
    pub(super) async fn abandon_primary_for_pending_upgrade(&mut self, error: &anyhow::Error) {
        let old = std::mem::replace(&mut self.transport, Box::new(ClosedLink));
        let old_kind = old.kind();
        if let Err(close_err) = old.close().await {
            tracing::debug!(
                target: "session",
                "[session] session={} primary {old_kind} close failed during P2P migration (ignoring): {close_err:#}",
                self.session.log_id()
            );
        }
        self.physical_ready = false;
        self.error_tracker.reset(0);
        tracing::warn!(
            target: "session",
            "[session] session={} primary {old_kind} link dropped during pending P2P upgrade ({error:#}); keeping session alive until secondary attaches or deadline expires",
            self.session.log_id()
        );
    }

    pub(super) async fn flush(&mut self) -> Result<()> {
        if let Err(error) = self.transport.flush().await {
            // Match `receive/physical.rs`: retire primary onto an active
            // secondary even during pending upgrade attachment (N-01), or
            // abandon the dead primary while single-Wi-Fi P2P join is in flight (Issues #22/#26).
            if (self.secondary_ready || self.upgrade.is_some()) && self.physical_active(1) {
                tracing::warn!(
                    target: "session",
                    "[session] session={} primary {} flush failed while secondary is active ({error:#}); retiring primary",
                    self.session.log_id(),
                    self.transport.kind()
                );
                self.retire_primary().await?;
            } else if self.closing.is_none() && self.has_pending_p2p_upgrade() {
                self.abandon_primary_for_pending_upgrade(&error).await;
            } else {
                return Err(error);
            }
        }
        if let Some(secondary) = &mut self.secondary
            && let Err(error) = secondary.flush().await
        {
            if let Some(upgrade) = &self.upgrade {
                let full = upgrade.full;
                self.fail_upgrade(full, format!("P2P Physical send failed: {error}"));
                self.fallback_quick_peer_port_to_lan(full).await;
            } else if self.transport.is_active() {
                tracing::warn!(
                    target: "session",
                    "[session] session={} secondary flush failed while primary {} is active ({error:#}); retiring secondary",
                    self.session.log_id(),
                    self.transport.kind()
                );
                let reason = format!("secondary flush failed: {error:#}");
                self.retire_secondary(&reason).await?;
            } else {
                return Err(error);
            }
        }
        Ok(())
    }
    pub(super) fn queue_on(&mut self, physical: u8, message: &[u8]) -> Result<()> {
        let clamp_count = crate::protocol::wire::mesh_clamp_count();
        if clamp_count != self.last_mesh_clamp_count {
            self.last_mesh_clamp_count = clamp_count;
            tracing::warn!(
                target: "session",
                "[session] session={} wire::mesh clamped an oversized frame (total={clamp_count})",
                self.session.log_id()
            );
        }
        if physical == 0 {
            self.transport.queue(message)
        } else {
            self.secondary
                .as_mut()
                .context("P2P Physical is not connected")?
                .queue(message)
        }
    }
    pub(super) fn force_close_channel_by_id(&mut self, id: u32, reason: &str) {
        let Some(full) = self.connections.iter().find_map(|(full, c)| {
            (c.sdk_id == id || c.channel.as_ref().is_some_and(|ch| ch.id() == id)).then_some(*full)
        }) else {
            return;
        };
        let Some(mut connection) = self.connections.remove(&full) else {
            return;
        };
        if self.network_full == full {
            self.reelect_network_full();
        }
        if let Some(reply) = connection.reply.take() {
            let _ = reply.send(Err(anyhow::anyhow!(reason.to_owned())));
        }
        if let Some(channel) = connection.channel.take() {
            channel.notify_closed(reason.to_owned());
        }
        connection.channel_generation = None;
        connection.channel_ready = false;
        connection.sdk_port = None;
        if connection.remote != 0 && self.physical_active(connection.physical) {
            let close = LogicalFrame {
                local: connection.local,
                remote: if connection.peer_local != 0 {
                    connection.peer_local
                } else {
                    connection.remote
                },
                full,
                encrypted: false,
                body: LogicalBody::Close(LogicalClose {
                    reason: Some(15001),
                }),
            }
            .encode();
            let _ = self.queue_on(connection.physical, &close);
        }
    }
    pub(super) fn physical_active(&self, physical: u8) -> bool {
        if physical == 0 {
            self.transport.is_active()
        } else {
            self.secondary.as_ref().is_some_and(|link| link.is_active())
        }
    }
    pub(super) async fn retire_primary(&mut self) -> Result<()> {
        if let Err(error) = self.transport.flush().await {
            tracing::debug!(
                target: "session",
                "[session] session={} primary flush failed during retire (ignoring): {error:#}",
                self.session.log_id()
            );
        }
        let old = std::mem::replace(&mut self.transport, Box::new(ClosedLink));
        let old_kind = old.kind();
        if let Err(error) = old.close().await {
            tracing::debug!(
                target: "session",
                "[session] session={} primary {old_kind} close failed during retire (ignoring): {error:#}",
                self.session.log_id()
            );
        }
        self.physical_ready = false;
        self.error_tracker.reset(0);
        let kind = self
            .secondary
            .as_ref()
            .map(|link| link.kind())
            .unwrap_or(crate::session::LinkKind::Direct);
        self.session
            .lifecycle()
            .transition(crate::session::SessionState::Active { kind });
        let moving = self.upgrade.as_ref().map(|upgrade| upgrade.full);
        let retired = self
            .connections
            .iter()
            .filter_map(|(full, c)| (c.physical == 0 && Some(*full) != moving).then_some(*full))
            .collect::<Vec<_>>();
        let reason = format!("previous {old_kind} Physical closed cleanly");
        for full in &retired {
            let Some(mut connection) = self.connections.remove(full) else {
                continue;
            };
            if self.network_full == *full {
                self.reelect_network_full();
            }
            if let Some(reply) = connection.reply.take() {
                let _ = reply.send(Err(anyhow::anyhow!(reason.clone())));
            }
            if let Some(channel) = &connection.channel {
                channel.notify_closed(reason.clone());
            }
        }
        for channels in self.accepted.values_mut() {
            channels.retain(|channel| !channel.inner.closed.load(Ordering::Acquire));
        }
        self.phase(&format!(
            "retired old {old_kind} Physical cleanly: logicals={} pending_upgrade={}; continuing on {kind} Physical",
            retired.len(),
            moving.is_some()
        ));
        Ok(())
    }

    pub(super) fn reelect_network_full(&mut self) {
        self.network_full = self
            .connections
            .iter()
            .find_map(|(id, c)| {
                (c.service == crate::session::NETWORKING && c.phase == 3).then_some(*id)
            })
            .or_else(|| {
                self.connections
                    .iter()
                    .find_map(|(id, c)| (c.service == crate::session::NETWORKING).then_some(*id))
            })
            .unwrap_or(0);
    }

    /// Gracefully retire the secondary physical link (e.g. P2P finished) while
    /// preserving the active primary physical link (e.g. LAN Networking/CAST).
    pub(super) async fn retire_secondary(&mut self, reason: &str) -> Result<()> {
        let old_kind = self
            .secondary
            .as_ref()
            .map(|link| link.kind())
            .unwrap_or(crate::session::LinkKind::Direct);
        self.secondary_ready = false;
        self.secondary_route = None;
        self.error_tracker.reset(1);
        if let Some(secondary) = self.secondary.take() {
            let _ = secondary.flush().await;
            let _ = secondary.close().await;
        }
        self.session.release_p2p_link();
        let retired = self
            .connections
            .iter()
            .filter_map(|(full, c)| (c.physical == 1).then_some(*full))
            .collect::<Vec<_>>();
        for full in &retired {
            let Some(mut connection) = self.connections.remove(full) else {
                continue;
            };
            if self.network_full == *full {
                self.reelect_network_full();
            }
            if let Some(reply) = connection.reply.take() {
                let _ = reply.send(Err(anyhow::anyhow!(reason.to_owned())));
            }
            if let Some(channel) = &connection.channel {
                channel.notify_closed(reason.to_owned());
            }
        }
        for channels in self.accepted.values_mut() {
            channels.retain(|channel| !channel.inner.closed.load(Ordering::Acquire));
        }
        if self.transport.is_active() {
            let primary_kind = self.transport.kind();
            self.session
                .set_link_route(self.primary_route.0, self.primary_route.1);
            self.session
                .lifecycle()
                .transition(crate::session::SessionState::Active { kind: primary_kind });
            self.phase(&format!(
                "retired secondary {old_kind} Physical ({reason}): logicals={}; primary {primary_kind} link remains active",
                retired.len()
            ));
        }
        Ok(())
    }
    pub(super) fn upgrade_event(
        &self,
        full: u32,
        local: u8,
        remote: u8,
        outgoing: bool,
        frame: &[u8],
    ) {
        if let Ok(decoded) =
            <crate::protocol::wire::lyra::LinkUpgradeFrame as prost::Message>::decode(frame)
        {
            let kind = decoded.upgrade_type();
            if let Some(q) = &decoded.server_query {
                let med = q.config.as_ref().and_then(|c| c.medium);
                tracing::info!(
                    target: "session",
                    "[session] LinkUpgrade ServerQuery full={full} type={kind} medium={med:?} can_server={:?} can_client={:?} roles={}",
                    q.can_be_server,
                    q.can_be_client,
                    q.roles.as_ref().map_or(0, |r| r.entries.len())
                );
            } else if let Some(a) = &decoded.server_available {
                let med = a.config.as_ref().and_then(|c| c.medium);
                let wifi = a.config.as_ref().and_then(|c| c.wifi.as_ref());
                let lan_kcp = a.config.as_ref().and_then(|c| c.lan_kcp.as_ref());
                tracing::info!(
                    target: "session",
                    "[session] LinkUpgrade ServerAvailable full={full} type={kind} medium={med:?} ch={:?} has_pw={} has_wifi={} has_lan_kcp={}",
                    wifi.and_then(|w| w.channel),
                    wifi.and_then(|w| w.password.as_deref()).is_some_and(|p| !p.is_empty()),
                    wifi.is_some(),
                    lan_kcp.is_some(),
                );
                tracing::debug!(
                    target: "session",
                    "[session] LinkUpgrade ServerAvailable details full={full} ssid={:?} client_ip={:?} server_mac={:?} kcp={:?} lan_kcp={:?}",
                    wifi.and_then(|w| w.ssid.as_deref()),
                    wifi.and_then(|w| w.client_ip.as_deref()),
                    wifi.and_then(|w| w.server_mac.as_deref()),
                    wifi.and_then(|w| w.kcp.as_ref()).map(|k| (k.ip.as_deref(), k.port)),
                    lan_kcp.map(|k| (k.ip.as_deref(), k.port)),
                );
            } else {
                tracing::info!(
                    target: "session",
                    "[session] LinkUpgrade frame full={full} type={kind} bytes={}",
                    frame.len()
                );
            }
        }
        let event = SessionEvent::LinkUpgrade {
            full,
            local,
            remote,
            outgoing,
            frame: frame.to_vec(),
        };
        let _ = self.session.inner.events.send(event);
    }
    pub(super) fn fail_upgrade(&mut self, full: u32, reason: String) {
        self.session.report_failure("link-upgrade", reason.clone());
        let _ = self
            .session
            .inner
            .events
            .send(SessionEvent::LinkUpgradeFailed {
                full,
                reason: reason.clone(),
            });
        // Clear any pending `UpgradeState::Client` and grant LAN fallback grace even
        // when the failure occurred during negotiation (before `self.upgrade` became
        // `PendingPhysical`, E-02).
        let had_upgrade = self
            .connections
            .get_mut(&full)
            .map(|connection| {
                let was = connection.upgrade.is_client();
                connection.upgrade = super::UpgradeState::None;
                was
            })
            .unwrap_or(false);
        if had_upgrade
            && self.transport.is_active()
            && self.transport.kind() == crate::session::LinkKind::Lan
        {
            self.grant_fallback_grace();
        }
        if self
            .upgrade
            .as_ref()
            .is_some_and(|upgrade| upgrade.full == full)
        {
            let Some(upgrade) = self.upgrade.take() else {
                return;
            };
            self.session
                .set_link_route(upgrade.previous_route.0, upgrade.previous_route.1);
            let _ = upgrade.reply.send(Err(anyhow::anyhow!(reason.clone())));
            self.secondary_ready = false;
            self.secondary_route = None;
            if self.transport.is_active() {
                self.session
                    .lifecycle()
                    .transition(crate::session::SessionState::Active {
                        kind: self.transport.kind(),
                    });
            }
            let primary_networking = full == self.network_full;
            let keep_inbound_lan = self
                .connections
                .get(&full)
                .is_some_and(|c| !c.outgoing && c.physical == 0 && self.transport.is_active());
            if !primary_networking
                && !keep_inbound_lan
                && let Some(connection) = self.connections.remove(&full)
            {
                if let Some(channel) = connection.channel {
                    channel.notify_closed(reason);
                }
                let close = LogicalFrame {
                    local: connection.local,
                    remote: if connection.peer_local != 0 {
                        connection.peer_local
                    } else {
                        connection.remote
                    },
                    full,
                    encrypted: false,
                    body: LogicalBody::Close(LogicalClose {
                        reason: Some(15001),
                    }),
                }
                .encode();
                let _ = self.queue_on(connection.physical, &close);
            }
            if let Some(secondary) = self.secondary.take() {
                tokio::spawn(async move {
                    let _ = secondary.flush().await;
                    let _ = secondary.close().await;
                });
            }
        }
    }
    pub(super) fn physical_close_eof(&self, error: &anyhow::Error) -> bool {
        self.closing.as_ref().is_some_and(|(_, _, sent)| *sent)
            && error.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::UnexpectedEof)
            })
    }
}
