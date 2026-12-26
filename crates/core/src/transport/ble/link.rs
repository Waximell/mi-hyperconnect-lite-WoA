//! `Link` trait implementation backed by a framed BLE GATT byte channel.
use super::BleChannel;
use crate::{
    Result,
    common::lock_or_recover,
    transport::link::{BoxFuture, Link, LinkCapabilities, LinkId, LinkKind, MEDIUM_BLE},
};
use anyhow::ensure;
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

pub struct BleLink {
    id: LinkId,
    channel: BleChannel,
    pending: Mutex<VecDeque<Vec<u8>>>,
    last_received: Mutex<Instant>,
    closed: AtomicBool,
}

impl BleLink {
    pub fn new(peer_addr: impl Into<String>, channel: BleChannel) -> Self {
        Self {
            id: LinkId::new(LinkKind::Ble, peer_addr),
            channel,
            pending: Mutex::new(VecDeque::new()),
            last_received: Mutex::new(Instant::now()),
            closed: AtomicBool::new(false),
        }
    }
}

impl Link for BleLink {
    fn id(&self) -> LinkId {
        self.id.clone()
    }
    fn kind(&self) -> LinkKind {
        LinkKind::Ble
    }
    fn capabilities(&self) -> LinkCapabilities {
        LinkCapabilities {
            mediums: MEDIUM_BLE,
            max_payload: self.channel.max_packet(),
            rtt: None,
        }
    }
    fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !self.channel.is_closed()
    }
    fn last_received(&self) -> Option<Instant> {
        Some(*lock_or_recover(&self.last_received, "ble.last_received"))
    }
    fn queue(&self, message: &[u8]) -> Result<()> {
        ensure!(
            !self.closed.load(Ordering::Acquire),
            "BLE physical link has been retired"
        );
        lock_or_recover(&self.pending, "ble.pending").push_back(message.to_vec());
        Ok(())
    }
    fn flush(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            loop {
                let message = {
                    let pending = lock_or_recover(&self.pending, "ble.pending");
                    match pending.front() {
                        Some(msg) => msg.clone(),
                        None => break,
                    }
                };
                self.channel.send(&message).await?;
                lock_or_recover(&self.pending, "ble.pending").pop_front();
            }
            Ok(())
        })
    }
    fn recv(&mut self) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(async move {
            let message = self.channel.recv().await?;
            *lock_or_recover(&self.last_received, "ble.last_received") = Instant::now();
            Ok(message)
        })
    }
    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.closed.store(true, Ordering::Release);
            self.channel.close().await
        })
    }
}
