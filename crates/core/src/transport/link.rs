//! Uniform byte link used by the Physical actor.
//!
//! LAN/KCP, BLE GATT and Wi-Fi Direct all implement [`Link`], so session code
//! shares one framing and lifecycle model across mediums.
use crate::Result;
use std::{
    fmt,
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

/// Lyra medium identifiers. They are also used as bits in a capability mask.
pub const MEDIUM_BLE: u64 = 2;
pub const MEDIUM_P2P: u64 = 32;
pub const MEDIUM_LAN: u64 = 128;
pub const MEDIUM_LAN1: u64 = 0x100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinkKind {
    Ble,
    Lan,
    Direct,
}
impl LinkKind {
    pub fn medium(self) -> u64 {
        match self {
            Self::Ble => MEDIUM_BLE,
            Self::Lan => MEDIUM_LAN,
            Self::Direct => MEDIUM_P2P,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ble => "ble",
            Self::Lan => "lan",
            Self::Direct => "direct",
        }
    }
}
impl fmt::Display for LinkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable identity of one physical link, independent of its socket handles.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId {
    kind: LinkKind,
    peer: String,
}
impl LinkId {
    pub fn new(kind: LinkKind, peer: impl Into<String>) -> Self {
        Self {
            kind,
            peer: peer.into(),
        }
    }
}
impl fmt::Display for LinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind, self.peer)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkCapabilities {
    /// Medium values this link can carry, ORed together.
    pub mediums: u64,
    pub max_payload: usize,
    pub rtt: Option<Duration>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One ordered message transport with batching (`queue`/`flush`).
pub trait Link: Send + Sync {
    fn id(&self) -> LinkId;
    fn kind(&self) -> LinkKind;
    fn capabilities(&self) -> LinkCapabilities;
    fn medium(&self) -> u64 {
        self.capabilities().mediums
    }
    fn is_active(&self) -> bool;
    fn last_received(&self) -> Option<Instant>;
    fn next_flush_delay(&self) -> Duration {
        Duration::from_millis(500)
    }
    fn local_port(&self) -> Option<u16> {
        None
    }
    fn queue(&self, message: &[u8]) -> Result<()>;
    fn flush(&self) -> BoxFuture<'_, Result<()>>;
    fn recv(&mut self) -> BoxFuture<'_, Result<Vec<u8>>>;
    fn close(&self) -> BoxFuture<'_, Result<()>>;
}

/// Retired link placeholder. It keeps the actor's field valid after an upgrade
/// without pretending the old medium is still usable.
#[derive(Debug)]
pub struct ClosedLink;

impl Link for ClosedLink {
    fn id(&self) -> LinkId {
        LinkId::new(LinkKind::Lan, "closed")
    }
    fn kind(&self) -> LinkKind {
        LinkKind::Lan
    }
    fn capabilities(&self) -> LinkCapabilities {
        LinkCapabilities::default()
    }
    fn medium(&self) -> u64 {
        0
    }
    fn is_active(&self) -> bool {
        false
    }
    fn last_received(&self) -> Option<Instant> {
        None
    }
    fn queue(&self, _message: &[u8]) -> Result<()> {
        anyhow::bail!("physical link has been retired")
    }
    fn flush(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn recv(&mut self) -> BoxFuture<'_, Result<Vec<u8>>> {
        Box::pin(std::future::pending())
    }
    fn close(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

pub(crate) async fn open_lan(
    endpoint: &crate::discovery::DeviceEndpoint,
) -> Result<super::lan::LanLink> {
    // DHCP may publish an IPv4 address before Windows can bind it. Retry
    // only this NIC, within a short budget, under connect_cancellable.
    let socket = retry_lan_route(|| async {
        let socket = super::net_bypass::bind_udp_to_local(endpoint.local_ip).await?;
        socket.connect((endpoint.ip, endpoint.port)).await?;
        Ok(socket)
    })
    .await?;
    super::lan::LanLink::new(super::lan::PhysicalIo {
        socket: std::sync::Arc::new(socket),
        peer: std::net::SocketAddr::from((endpoint.ip, endpoint.port)),
        incoming: None,
    })
}

async fn retry_lan_route<T, F, Fut>(mut open: F) -> std::io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    for delay in [50, 100, 200] {
        match open().await {
            Err(err)
                if err.kind() == std::io::ErrorKind::AddrNotAvailable
                    || (cfg!(windows) && matches!(err.raw_os_error(), Some(10049..=10051))) =>
            {
                tracing::debug!("LAN address not ready ({err}), retrying in {delay} ms");
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            other => return other,
        }
    }
    open().await
}

#[cfg(test)]
mod route_tests {
    use super::retry_lan_route;
    use std::io::{Error, ErrorKind};
    #[tokio::test]
    async fn transient_address_failure_recovers_but_permission_error_is_final() {
        let mut attempts = 0;
        let result = retry_lan_route(|| {
            attempts += 1;
            std::future::ready(if attempts == 1 {
                Err(Error::from(ErrorKind::AddrNotAvailable))
            } else {
                Ok(9)
            })
        })
        .await;
        assert_eq!(result.unwrap(), 9);
        assert_eq!(attempts, 2);
        attempts = 0;
        let result: std::io::Result<()> = retry_lan_route(|| {
            attempts += 1;
            std::future::ready(Err(Error::from(ErrorKind::PermissionDenied)))
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert_eq!(attempts, 1);
    }

    #[tokio::test]
    async fn repeated_bind_failure_stops_after_four_attempts() {
        let mut attempts = 0;
        let result: std::io::Result<()> = retry_lan_route(|| {
            attempts += 1;
            std::future::ready(Err(Error::from(ErrorKind::AddrNotAvailable)))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts, 4);
    }
}
