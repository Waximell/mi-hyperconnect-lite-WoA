//! SDK byte channels and the shared CAST lease pool.
use super::{
    CastLease, CastShared, Channel, ChannelEvent, Command, MediaCommand, PendingBytesGuard,
};
use crate::{Result, protocol::messages::media};
use anyhow::{Context, ensure};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, oneshot};

pub(super) const MAX_SDK_RAW_FRAME_BYTES: usize = u16::MAX as usize - 36;
pub(super) const MAX_CHANNEL_PENDING_BYTES: usize = 1024 * 1024;
pub(super) const CHANNEL_SEND_TIMEOUT: Duration = Duration::from_secs(30);

fn try_reserve_bytes(counter: &Arc<AtomicUsize>, len: usize) -> Result<PendingBytesGuard> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        let next = current
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("SDK channel outbound byte counter overflow"))?;
        ensure!(
            next <= MAX_CHANNEL_PENDING_BYTES,
            "SDK channel outbound queue byte limit exceeded ({next} > {MAX_CHANNEL_PENDING_BYTES})"
        );
        match counter.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Ok(PendingBytesGuard {
                    counter: Arc::clone(counter),
                    bytes: len,
                });
            }
            Err(observed) => current = observed,
        }
    }
}

async fn release_cast(shared: &Arc<CastShared>) -> Result<()> {
    if shared.users.fetch_sub(1, Ordering::AcqRel) == 1 {
        // Keep one CAST channel per device session so subsequent screen opens
        // reuse the active logical channel without losing routed responses.
        tracing::info!(
            "[cast={}] last screen released; retaining CAST for device session",
            shared.channel.id()
        );
    }
    Ok(())
}
impl Drop for CastLease {
    fn drop(&mut self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            let shared = self.shared.clone();
            self.runtime.spawn(async move {
                let _ = release_cast(&shared).await;
            });
        }
    }
}

impl Channel {
    pub fn id(&self) -> u32 {
        self.inner.id
    }
    pub(super) fn generation(&self) -> u64 {
        self.inner.generation
    }
    pub(super) fn touch_activity(&self) {
        *crate::common::lock_or_recover(&self.inner.last_activity, "channel.last_activity") =
            Instant::now();
    }
    pub(super) fn idle_elapsed(&self) -> Duration {
        crate::common::lock_or_recover(&self.inner.last_activity, "channel.last_activity").elapsed()
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
            || self
                .lease
                .as_ref()
                .is_some_and(|lease| lease.released.load(Ordering::Acquire))
    }
    pub fn service(&self) -> &str {
        &self.inner.service
    }
    pub fn link_kind(&self) -> super::LinkKind {
        self.inner.link_kind
    }
    pub fn local_ip(&self) -> std::net::Ipv4Addr {
        self.inner.local_ip
    }
    pub fn peer_ip(&self) -> std::net::Ipv4Addr {
        self.inner.peer_ip
    }
    pub fn subscribe(&self) -> broadcast::Receiver<ChannelEvent> {
        if let Some(lease) = &self.lease {
            return crate::common::lock_or_recover(&lease.initial, "cast.initial")
                .take()
                .unwrap_or_else(|| self.inner.events.subscribe());
        }
        crate::common::lock_or_recover(&self.inner.initial, "channel.initial")
            .take()
            .unwrap_or_else(|| self.inner.events.subscribe())
    }
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        self.send_raw(&media::application_data(data)).await
    }
    pub async fn send_raw(&self, data: &[u8]) -> Result<()> {
        self.send_raw_with_timeout(data, CHANNEL_SEND_TIMEOUT).await
    }
    async fn send_raw_with_timeout(&self, data: &[u8], timeout: Duration) -> Result<()> {
        ensure!(!self.is_closed(), "SDK channel is closed");
        ensure!(
            data.len() <= MAX_SDK_RAW_FRAME_BYTES,
            "SDK frame exceeds maximum size ({} bytes > {MAX_SDK_RAW_FRAME_BYTES})",
            data.len()
        );
        let guard = try_reserve_bytes(&self.inner.pending_bytes, data.len())?;
        let (reply, wait) = oneshot::channel();
        let command = MediaCommand::Send(data.to_vec(), guard, reply);
        tokio::time::timeout(timeout, async {
            self.inner
                .commands
                .send(command)
                .await
                .context("SDK channel is closed")?;
            self.touch_activity();
            wait.await.context("SDK send reply dropped")?
        })
        .await
        .context("SDK send timed out")?
    }
    /// Non-blocking bounded enqueue used on actor paths so `MediaActor`
    /// backpressure can never deadlock `PhysicalActor`.
    pub(crate) fn try_send(&self, data: &[u8]) -> Result<()> {
        self.try_send_raw(&media::application_data(data))
    }
    pub(crate) fn try_send_raw(&self, data: &[u8]) -> Result<()> {
        ensure!(!self.is_closed(), "SDK channel is closed");
        ensure!(
            data.len() <= MAX_SDK_RAW_FRAME_BYTES,
            "SDK frame exceeds maximum size ({} bytes > {MAX_SDK_RAW_FRAME_BYTES})",
            data.len()
        );
        let guard = try_reserve_bytes(&self.inner.pending_bytes, data.len())?;
        let (reply, _wait) = oneshot::channel();
        self.inner
            .commands
            .try_send(MediaCommand::Send(data.to_vec(), guard, reply))
            .map_err(|_| anyhow::anyhow!("SDK channel send queue full or closed"))?;
        self.touch_activity();
        Ok(())
    }
    pub async fn close(&self) -> Result<()> {
        if let Some(lease) = &self.lease {
            if lease.released.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            return release_cast(&lease.shared).await;
        }
        self.close_transport().await
    }
    pub(super) async fn update_key(&self, key: zeroize::Zeroizing<Vec<u8>>) -> Result<()> {
        ensure!(!self.is_closed(), "SDK channel is closed");
        // Use a dedicated latest-value watch channel so MediaActor backpressure
        // on `commands` can never block or deadlock the session actor.
        self.inner
            .key_tx
            .send(Some(key))
            .map_err(|_| anyhow::anyhow!("SDK media actor closed before key update"))
    }
    pub(super) fn notify_closed(&self, reason: String) {
        self.inner.closed.store(true, Ordering::Release);
        let _ = self.inner.stop_tx.send_replace(true);
        let _ = self.inner.commands.try_send(MediaCommand::Stop);
        let _ = self.inner.events.send(ChannelEvent::Closed(reason));
    }
    pub(super) async fn close_transport(&self) -> Result<()> {
        self.inner.closed.store(true, Ordering::Release);
        let mut events = self.inner.events.subscribe();
        let (reply, wait) = oneshot::channel();
        if self
            .inner
            .control
            .send(Command::CloseChannel(self.id(), false, reply))
            .await
            .is_err()
        {
            return Ok(());
        }
        wait.await??;
        let closed = tokio::time::timeout(Duration::from_millis(1500), async {
            loop {
                match events.recv().await {
                    Ok(ChannelEvent::Closed(_)) | Err(_) => return true,
                    Ok(_) => {}
                }
            }
        })
        .await
        .unwrap_or(false);
        if !closed {
            let (reply, wait) = oneshot::channel();
            self.inner
                .control
                .send(Command::CloseChannel(self.id(), true, reply))
                .await
                .context("SDK channel is closed")?;
            wait.await??;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{ChannelInner, LinkKind};
    use std::{
        net::Ipv4Addr,
        sync::{Mutex, atomic::AtomicBool},
    };
    use tokio::sync::mpsc;

    fn test_channel(queue_cap: usize) -> (Channel, mpsc::Receiver<MediaCommand>) {
        let (commands, cmd_rx) = mpsc::channel(queue_cap);
        let (key_tx, _key_rx) = tokio::sync::watch::channel(None);
        let (stop_tx, _stop_rx) = tokio::sync::watch::channel(false);
        let (control, _ctrl_rx) = mpsc::channel(4);
        let (events, initial) = broadcast::channel(8);
        let channel = Channel {
            inner: Arc::new(ChannelInner {
                id: 7,
                generation: 1,
                service: "test.service".into(),
                link_kind: LinkKind::Lan,
                local_ip: Ipv4Addr::LOCALHOST,
                peer_ip: Ipv4Addr::LOCALHOST,
                commands,
                key_tx,
                stop_tx,
                control,
                events,
                initial: Mutex::new(Some(initial)),
                closed: AtomicBool::new(false),
                pending_bytes: Arc::new(AtomicUsize::new(0)),
                last_activity: Mutex::new(Instant::now()),
            }),
            lease: None,
        };
        (channel, cmd_rx)
    }

    #[tokio::test]
    async fn update_key_succeeds_even_when_command_queue_is_full() {
        let (commands, _cmd_rx) = mpsc::channel(1);
        let (key_tx, mut key_rx) = tokio::sync::watch::channel(None);
        let (stop_tx, _stop_rx) = tokio::sync::watch::channel(false);
        let (control, _ctrl_rx) = mpsc::channel(4);
        let (events, initial) = broadcast::channel(8);
        let channel = Channel {
            inner: Arc::new(ChannelInner {
                id: 7,
                generation: 1,
                service: "test.service".into(),
                link_kind: LinkKind::Lan,
                local_ip: Ipv4Addr::LOCALHOST,
                peer_ip: Ipv4Addr::LOCALHOST,
                commands,
                key_tx,
                stop_tx,
                control,
                events,
                initial: Mutex::new(Some(initial)),
                closed: AtomicBool::new(false),
                pending_bytes: Arc::new(AtomicUsize::new(0)),
                last_activity: Mutex::new(Instant::now()),
            }),
            lease: None,
        };
        // Fill command queue to capacity (1) to simulate MediaActor backpressure.
        channel.try_send(b"fill").unwrap();
        let new_key = zeroize::Zeroizing::new(vec![42u8; 32]);
        tokio::time::timeout(
            Duration::from_millis(100),
            channel.update_key(new_key.clone()),
        )
        .await
        .expect("update_key must not block on full command queue")
        .unwrap();
        assert!(key_rx.has_changed().unwrap());
        let received = key_rx.borrow_and_update().clone().unwrap();
        assert_eq!(received.as_slice(), new_key.as_slice());
    }

    #[tokio::test]
    async fn channel_send_bounds_try_send_and_timeout() {
        let (ch, mut rx) = test_channel(2);

        // Oversized single frame rejected before queuing or reserving bytes.
        assert!(
            ch.send_raw(&vec![0u8; MAX_SDK_RAW_FRAME_BYTES + 1])
                .await
                .is_err()
        );
        assert_eq!(ch.inner.pending_bytes.load(Ordering::Acquire), 0);
        assert!(rx.try_recv().is_err());

        // Non-blocking try_send fails immediately when queue is full and releases bytes.
        ch.try_send_raw(&[1, 2, 3]).unwrap();
        ch.try_send_raw(&[4, 5]).unwrap();
        assert_eq!(ch.inner.pending_bytes.load(Ordering::Acquire), 5);
        assert!(ch.try_send_raw(&[6, 7, 8]).is_err());
        assert_eq!(ch.inner.pending_bytes.load(Ordering::Acquire), 5);

        // Dropping queued commands releases byte reservations accurately.
        drop(rx.try_recv().unwrap());
        drop(rx.try_recv().unwrap());
        assert_eq!(ch.inner.pending_bytes.load(Ordering::Acquire), 0);

        // Pending byte cap rejects excess even when channel slots are free.
        let (ch_cap, mut rx_cap) = test_channel(32);
        let chunk = vec![0xaa; MAX_SDK_RAW_FRAME_BYTES];
        for _ in 0..16 {
            ch_cap.try_send_raw(&chunk).unwrap();
        }
        assert_eq!(
            ch_cap.inner.pending_bytes.load(Ordering::Acquire),
            16 * MAX_SDK_RAW_FRAME_BYTES
        );
        assert!(ch_cap.try_send_raw(&[0xbb; 593]).is_err());
        ch_cap.try_send_raw(&[0xbb; 592]).unwrap();
        assert_eq!(
            ch_cap.inner.pending_bytes.load(Ordering::Acquire),
            MAX_CHANNEL_PENDING_BYTES
        );
        assert!(ch_cap.try_send_raw(&[1]).is_err());
        drop(rx_cap.try_recv().unwrap());
        assert!(ch_cap.try_send_raw(&[1]).is_ok());

        // Dead peer that never answers reply triggers bounded send timeout.
        let (ch_to, mut rx_to) = test_channel(2);
        let err = ch_to
            .send_raw_with_timeout(b"ping", Duration::from_millis(40))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
        // Dropping the pending command clears its reserved bytes.
        drop(rx_to.try_recv().unwrap());
        assert_eq!(ch_to.inner.pending_bytes.load(Ordering::Acquire), 0);
    }
}
