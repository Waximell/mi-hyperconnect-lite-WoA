//! Cross-platform LAN transport layer (mDNS-SD, TCP, KCP, P-256 ECDH Auth, TUN bypass).
pub mod auth;
pub mod ble;
pub mod discovery;
pub mod kcp;
pub mod lan;
pub mod link;
pub mod net_bypass;
pub mod p2p_win;

/// Placeholder for Wi-Fi Direct group state (used on Linux P2P builds).
pub mod upgrade {
    #[derive(Clone, Debug, Default)]
    pub struct DirectGroup;

    impl DirectGroup {
        pub async fn close(&self) -> crate::Result<()> {
            Ok(())
        }
    }
}
