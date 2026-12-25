//! The single source of truth for one session's lifecycle state and active link kind.
//!
//! Only `Lifecycle::transition` writes state; the UI and feature modules
//! read it through `Session::state`, `Session::link_kind`, or `SessionEvent::State`.
use super::SessionEvent;
use crate::transport::link::LinkKind;
use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::broadcast;

#[derive(Clone, Debug, PartialEq)]
pub enum SessionState {
    Idle,
    Discovering { deadline: Instant },
    Linking { kind: LinkKind },
    PhysicalSynced,
    Authenticated,
    NetworkingReady,
    Active { kind: LinkKind },
    Migrating { from: LinkKind, to: LinkKind },
    Closing { reason: String },
    Closed,
}

impl SessionState {
    pub fn kind(&self) -> Option<LinkKind> {
        match self {
            Self::Linking { kind } | Self::Active { kind } => Some(*kind),
            Self::Migrating { to, .. } => Some(*to),
            _ => None,
        }
    }
    pub fn describe(&self) -> String {
        match self {
            Self::Idle => "Idle".into(),
            Self::Discovering { .. } => "Discovering".into(),
            Self::Linking { kind } => format!("Establishing {} link", kind_label(*kind)),
            Self::PhysicalSynced => "Physical synced".into(),
            Self::Authenticated => "Account authenticated".into(),
            Self::NetworkingReady => "Networking ready".into(),
            Self::Active { kind } => format!("{} link active", kind_label(*kind)),
            Self::Migrating { from, to } => {
                format!(
                    "Migrating link: {} -> {}",
                    kind_label(*from),
                    kind_label(*to)
                )
            }
            Self::Closing { reason } => format!("Closing: {reason}"),
            Self::Closed => "Closed".into(),
        }
    }
    fn allows(&self, next: &Self) -> bool {
        use SessionState::*;
        matches!(
            (self, next),
            (Idle, Discovering { .. } | Linking { .. } | Closing { .. })
                | (Discovering { .. }, Linking { .. } | Closing { .. })
                | (Linking { .. }, PhysicalSynced | Closing { .. })
                | (PhysicalSynced, Authenticated | Closing { .. })
                | (
                    Authenticated,
                    NetworkingReady | Active { .. } | Closing { .. }
                )
                | (NetworkingReady, Active { .. } | Closing { .. })
                | (
                    Active { .. },
                    Active { .. } | Migrating { .. } | Closing { .. }
                )
                | (Migrating { .. }, Active { .. } | Closing { .. })
                | (_, Closed)
        )
    }
}

fn kind_label(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Ble => "BLE",
        LinkKind::Lan => "LAN",
        LinkKind::Direct => "Wi-Fi Direct",
    }
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

struct LifecycleState {
    state: SessionState,
    link_kind: Option<LinkKind>,
}

pub struct Lifecycle {
    log_id: String,
    inner: Mutex<LifecycleState>,
    generation: AtomicU64,
    events: broadcast::Sender<SessionEvent>,
}

impl Lifecycle {
    pub fn new(events: broadcast::Sender<SessionEvent>, log_id: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            log_id: log_id.into(),
            inner: Mutex::new(LifecycleState {
                state: SessionState::Idle,
                link_kind: None,
            }),
            generation: AtomicU64::new(1),
            events,
        })
    }
    pub fn state(&self) -> SessionState {
        crate::common::lock_or_recover(&self.inner, "session.lifecycle")
            .state
            .clone()
    }
    pub fn link_kind(&self) -> Option<LinkKind> {
        crate::common::lock_or_recover(&self.inner, "session.lifecycle").link_kind
    }
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    /// Called before a replacement session becomes visible; stale events from
    /// the previous generation are dropped by consumers that check it.
    pub fn advance_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }
    pub fn transition(&self, next: SessionState) {
        let mut guard = crate::common::lock_or_recover(&self.inner, "session.lifecycle");
        if guard.state == next {
            return;
        }
        if !guard.state.allows(&next) {
            tracing::warn!(
                target: "session",
                "[session] lifecycle transition not allowed: {} -> {}",
                guard.state.describe(),
                next.describe()
            );
            // `Closing` and `Closed` are monotonic terminal states: never let
            // a late upgrade/secondary error flip them back to `Active` (M-05).
            if matches!(
                guard.state,
                SessionState::Closing { .. } | SessionState::Closed
            ) {
                return;
            }
        }
        tracing::info!(
            target: "session",
            "[session] session={} gen={} state {} -> {}",
            self.log_id,
            self.generation(),
            guard.state.describe(),
            next.describe()
        );
        match &next {
            SessionState::Linking { kind } | SessionState::Active { kind } => {
                guard.link_kind = Some(*kind);
            }
            SessionState::Closed => {
                guard.link_kind = None;
            }
            _ => {}
        }
        guard.state = next.clone();
        drop(guard);
        let _ = self.events.send(SessionEvent::State(next));
    }
}
