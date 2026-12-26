//! Inbound Physical synchronization and close handling.
use super::super::PhysicalActor;
use crate::{
    Result,
    common::epoch_ms,
    protocol::messages::lyra::{
        LogicalBody, LogicalEnvelope, PhysicalBody, PhysicalFrame, PhysicalHeartbeatAck,
        PhysicalSyncReply,
    },
    session::NETWORKING,
};
use anyhow::{Context, ensure};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

impl PhysicalActor {
    pub(super) async fn receive_physical(
        &mut self,
        frame: PhysicalFrame,
        physical_id: u8,
    ) -> Result<()> {
        match frame.body {
            PhysicalBody::SyncRequest(sync) if physical_id == 0 => {
                self.handle_inbound_sync_request(sync)?;
            }
            PhysicalBody::SyncReply(sync) if physical_id == 1 => {
                self.handle_upgrade_sync(sync, physical_id).await?;
            }
            PhysicalBody::SyncReply(sync) => {
                self.handle_peer_sync(sync)?;
            }
            PhysicalBody::Heartbeat(heartbeat) => {
                let reply = PhysicalFrame::heartbeat_ack(PhysicalHeartbeatAck {
                    uptime_ms: Some(self.started.elapsed().as_millis() as u64),
                    request_status: Some(heartbeat.status()),
                    request_uptime_ms: Some(heartbeat.uptime_ms()),
                    request_field4: Some(0),
                });
                match reply
                    .try_encode()
                    .and_then(|bytes| self.queue_on(physical_id, &bytes))
                {
                    Ok(()) => {}
                    Err(err) => self.log_heartbeat_queue_failure(physical_id, &err),
                }
            }
            PhysicalBody::Close(_) => {
                self.handle_physical_close(physical_id).await?;
            }
            PhysicalBody::CloseAck(_) => {
                if let Some((deadline, _, sent)) = &mut self.closing
                    && *sent
                {
                    *deadline = Instant::now();
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_upgrade_sync(
        &mut self,
        _sync: PhysicalSyncReply,
        physical_id: u8,
    ) -> Result<()> {
        let upgrade = self
            .upgrade
            .as_ref()
            .context("no pending P2P Logical to attach")?;
        ensure!(!upgrade.introduced, "duplicate P2P Physical sync response");
        let full = upgrade.full;
        let introduction = upgrade.introduction.clone();
        let tunnel_port = upgrade.tunnel_port;
        let (local, frame_kind, body) = {
            let connection = self
                .connections
                .get(&full)
                .context("pending upgrade Logical is closed")?;
            // Outbound upgrade (local requestor): send `LogicalBody::Ack` with
            // `ClientIntroduction` on the new link.
            // Inbound upgrade (phone requestor): send `LogicalBody::Upgrade` with
            // `ClientIntroduction`.
            let inner = if connection.outgoing {
                LogicalBody::Ack {
                    status_code: Some(0),
                    user_data: Vec::new(),
                    tunnel_port,
                    upgrade: Some(introduction),
                }
            } else {
                LogicalBody::Upgrade(introduction)
            };
            let kind = inner.kind();
            let clear = inner.encode_inner();
            (connection.local, kind, connection.auth.encrypt(&clear)?)
        };
        let envelope = LogicalEnvelope {
            local,
            remote: 0,
            full,
            encrypted: true,
            body,
        };
        self.queue_on(
            physical_id,
            &super::super::logical::try_encode_logical_envelope(&envelope)?,
        )?;
        if let Some(upgrade) = self.upgrade.as_mut() {
            upgrade.introduced = true;
        }
        self.phase(&format!(
            "secondary Physical synced, sending authenticated Introduction full={full} local={local} frame_type={frame_kind} tunnel_port={tunnel_port:?}"
        ));
        Ok(())
    }

    fn handle_inbound_sync_request(
        &mut self,
        sync: crate::protocol::wire::lyra::PhysicalSync,
    ) -> Result<()> {
        if !self.physical_ready {
            self.physical_ready = true;
            self.session
                .lifecycle()
                .transition(crate::session::SessionState::PhysicalSynced);
            let peer_dev = sync.device.unwrap_or_default();
            self.peer_type = peer_dev.device_type() as u32;
            self.peer_short = String::from_utf8_lossy(peer_dev.short_id()).into_owned();
            if let Some(name) = peer_dev.name.as_deref()
                && !name.is_empty()
            {
                self.phase(&format!(
                    "inbound PhysicalSyncRequest from {name} (type={})",
                    self.peer_type
                ));
            }
        }
        let reply = crate::session::device::physical_sync_reply(
            self.session.account(),
            &self.session.inner.options.device_name,
            self.session.account().device_type,
            self.transport.medium(),
            self.session.inner.options.wifi_capabilities.as_ref(),
        );
        self.queue_on(0, &reply.try_encode()?)?;
        Ok(())
    }

    fn handle_peer_sync(&mut self, sync: PhysicalSyncReply) -> Result<()> {
        if !self.physical_ready {
            self.physical_ready = true;
            self.session
                .lifecycle()
                .transition(crate::session::SessionState::PhysicalSynced);
            let peer_dev = sync.device.unwrap_or_default();
            self.peer_type = peer_dev.device_type() as u32;
            self.peer_short = String::from_utf8_lossy(peer_dev.short_id()).into_owned();
            self.phase("AccountPair same-account authentication");
            self.network_full = self.start_logical(
                NETWORKING,
                crate::session::TRUST_PAIR,
                self.session.sdk_platform(),
                "",
                Duration::from_secs(10),
                None,
            )?;
        }
        Ok(())
    }

    async fn handle_physical_close(&mut self, physical_id: u8) -> Result<()> {
        let kind = self.link_kind_for(physical_id);
        self.phase(&format!(
            "phone requested Physical close: slot={physical_id} link={kind}"
        ));
        self.queue_on(
            physical_id,
            &PhysicalFrame::close_ack(epoch_ms()).try_encode()?,
        )?;
        if physical_id == 0
            && self.closing.is_none()
            && self.physical_active(1)
            && (self.secondary_ready || self.upgrade.is_some())
        {
            self.retire_primary().await?;
            return Ok(());
        }
        if physical_id == 1 {
            if let Some(upgrade) = &self.upgrade {
                let full = upgrade.full;
                self.fail_upgrade(full, "phone closed pending secondary Physical".into());
                self.fallback_quick_peer_port_to_lan(full).await;
                return Ok(());
            }
            if self.closing.is_none() && self.transport.is_active() {
                self.retire_secondary("phone closed secondary Physical")
                    .await?;
                return Ok(());
            }
        }
        if let Some((deadline, _, sent)) = &mut self.closing {
            *deadline = Instant::now() + Duration::from_millis(100);
            *sent = true;
        } else {
            let (reply, _) = oneshot::channel();
            self.closing = Some((Instant::now() + Duration::from_millis(100), reply, true));
        }
        Ok(())
    }
}
