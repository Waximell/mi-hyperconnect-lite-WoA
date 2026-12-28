//! Xiaomi Mirror / Cast ("妙享桌面") control-plane session and WFD media orchestration.
//!
//! Opens `com.xiaomi.mirror:cast` via `Session::open_cast()`, sends `ScreenCommand` frames,
//! receives `ScreenUpdate` / `AudioFocusMsg` / `SimpleEventMsg` notifications, and exposes
//! mouse/keyboard/text/volume input helpers plus letterbox-aware coordinate mapping.

pub mod rtsp;
pub mod ts;

use anyhow::{Context, Result};
use prost::Message as _;
use tokio::sync::{mpsc, watch};

use crate::protocol::messages::mirror::{
    self as wire, AudioFocusMsg, FrameDecoder, ScreenCommand, ScreenUpdate, SimpleEventMsg,
};
use crate::session::{Channel, ChannelEvent, Session};

pub use rtsp::{WfdSinkConfig, run_wfd_sink};
pub use ts::{AudioCodec, MediaSample, VideoCodec};

/// Mouse action constants matching Xiaomi `duo.screen` / HyperClix `MouseInputMsg`.
pub const MOUSE_ACTION_DOWN: u32 = 0;
pub const MOUSE_ACTION_UP: u32 = 1;
pub const MOUSE_ACTION_MOVE: u32 = 2;
pub const MOUSE_ACTION_SCROLL: u32 = 8;

/// High-level events emitted by the phone over `com.xiaomi.mirror:cast`.
#[derive(Clone, Debug)]
pub enum MirrorEvent {
    ScreenUpdated(ScreenUpdate),
    AudioFocus(AudioFocusMsg),
    SimpleEvent(SimpleEventMsg),
    Closed(String),
}

/// Active control-plane handle for a single phone's Mirror ("妙享桌面") session.
pub struct MirrorSession {
    channel: Channel,
    cancel_tx: watch::Sender<bool>,
}

impl MirrorSession {
    /// Opens (or reuses) the `com.xiaomi.mirror:cast` channel on `session` and spawns
    /// a background frame reader forwarding decoded `MirrorEvent`s to the returned receiver.
    pub async fn open(session: &Session) -> Result<(Self, mpsc::Receiver<MirrorEvent>)> {
        let channel = session
            .open_cast()
            .await
            .context("open com.xiaomi.mirror:cast channel")?;
        Ok(Self::from_channel(channel))
    }

    /// Waits for a phone-initiated inbound `com.xiaomi.mirror:cast` channel (e.g. triggered
    /// from HyperOS Control Center "妙享桌面") and wraps it into a `MirrorSession`.
    pub async fn accept(session: &Session) -> Result<(Self, mpsc::Receiver<MirrorEvent>)> {
        let channel = session
            .accept_channel(crate::protocol::service::CAST)
            .await
            .context("accept inbound com.xiaomi.mirror:cast channel")?;
        Ok(Self::from_channel(channel))
    }

    fn from_channel(channel: Channel) -> (Self, mpsc::Receiver<MirrorEvent>) {
        let (evt_tx, evt_rx) = mpsc::channel::<MirrorEvent>(64);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);

        let mut sub = channel.subscribe();
        tokio::spawn(async move {
            let mut decoder = FrameDecoder::default();
            loop {
                let raw = tokio::select! {
                    biased;
                    _ = wait_cancel(&mut cancel_rx) => break,
                    res = sub.recv() => match res {
                        Ok(ChannelEvent::Data(bytes)) => bytes,
                        Ok(ChannelEvent::Closed(reason)) => {
                            let _ = evt_tx.send(MirrorEvent::Closed(reason)).await;
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            tracing::debug!("[mirror] cast event receiver lagged by {n} frames");
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            let _ = evt_tx.send(MirrorEvent::Closed("cast channel closed".into())).await;
                            break;
                        }
                    }
                };
                match decoder.feed(&raw) {
                    Ok(frames) => {
                        for frame in frames {
                            match frame.message_type {
                                wire::TYPE_SCREEN => {
                                    if let Ok(update) =
                                        ScreenUpdate::decode(frame.payload.as_slice())
                                        && evt_tx
                                            .send(MirrorEvent::ScreenUpdated(update))
                                            .await
                                            .is_err()
                                    {
                                        return;
                                    }
                                }
                                wire::TYPE_AUDIO_FOCUS => {
                                    if let Ok(af) = AudioFocusMsg::decode(frame.payload.as_slice())
                                        && evt_tx.send(MirrorEvent::AudioFocus(af)).await.is_err()
                                    {
                                        return;
                                    }
                                }
                                wire::TYPE_SIMPLE_EVENT => {
                                    if let Ok(ev) = SimpleEventMsg::decode(frame.payload.as_slice())
                                        && evt_tx.send(MirrorEvent::SimpleEvent(ev)).await.is_err()
                                    {
                                        return;
                                    }
                                }
                                _ => {
                                    tracing::trace!(
                                        "[mirror] ignoring unhandled cast frame type={} bytes={}",
                                        frame.message_type,
                                        frame.payload.len()
                                    );
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!("[mirror] cast frame decode error: {err:#}");
                        let _ = evt_tx.send(MirrorEvent::Closed(err.to_string())).await;
                        break;
                    }
                }
            }
        });

        (Self { channel, cancel_tx }, evt_rx)
    }

    /// Confirm a phone-initiated send-app preparation on the existing cast channel.
    pub async fn accept_send_app(&self) -> Result<()> {
        self.channel
            .send(&wire::open_mirror_from_send_app())
            .await
            .context("accept Mirror send-app")
    }

    /// Requests the phone's main desktop screen mirror.
    pub async fn request_desktop(&self) -> Result<()> {
        self.channel
            .send(&ScreenCommand::Desktop.encode())
            .await
            .context("send Mirror Desktop request")
    }

    /// Acknowledges a `ScreenUpdate` so the phone starts/continues streaming on the advertised RTSP port.
    pub async fn ack_screen(&self, session_id: u64, screen_id: u32) -> Result<()> {
        self.channel
            .send(&wire::screen_ack(session_id, screen_id))
            .await
            .context("send Mirror ScreenAck")
    }

    /// Synchronizes audio focus for the active mirror screen so phone audio routes cleanly.
    pub async fn sync_audio_focus(&self, session_id: u64, screen_id: u32) -> Result<()> {
        self.channel
            .send(&wire::audio_focus_sync(session_id, screen_id))
            .await
            .context("sync Mirror audio focus")
    }

    /// Preserves the official plugin's per-event timestamp, modifiers, and touch metadata.
    pub async fn forward_input(&self, screen: u32, frame: &[u8]) -> Result<()> {
        validate_input(screen, frame)?;
        self.channel
            .send(frame)
            .await
            .context("forward official input")
    }

    /// Sends a mouse / touch-emulated pointer event in phone pixel coordinates.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_mouse(
        &self,
        session_id: u64,
        screen_id: u32,
        action: u32,
        state: u32,
        x: i32,
        y: i32,
        scroll: i32,
    ) -> Result<()> {
        self.channel
            .send(&wire::mouse_input(
                session_id, screen_id, action, state, x, y, scroll,
            ))
            .await
            .context("send Mirror mouse input")
    }

    /// Sends an Android KeyCode down/up event.
    pub async fn send_key(
        &self,
        session_id: u64,
        screen_id: u32,
        android_keycode: u32,
        meta: u32,
        down: bool,
    ) -> Result<()> {
        self.channel
            .send(&wire::key_input(
                session_id,
                screen_id,
                android_keycode,
                meta,
                down,
            ))
            .await
            .context("send Mirror key input")
    }

    /// Sends committed UTF-8 text (e.g. IME or ASCII characters) directly to the phone.
    pub async fn send_text(&self, session_id: u64, screen_id: u32, text: &str) -> Result<()> {
        self.channel
            .send(&wire::text_input(session_id, screen_id, text.to_string()))
            .await
            .context("send Mirror text input")
    }

    /// Sets phone mirror volume (0..=10000 basis points).
    pub async fn set_volume(&self, basis_points: u32) -> Result<()> {
        self.channel
            .send(&wire::volume_set(basis_points.min(10_000)))
            .await
            .context("send Mirror volume")
    }

    /// Requests closing the mirrored screen cleanly (keeps session alive when supported).
    pub async fn close_screen(&self, session_id: u64, screen_id: u32) -> Result<()> {
        self.channel
            .send(
                &ScreenCommand::Close {
                    session_id,
                    screen_id,
                }
                .encode(),
            )
            .await
            .context("send Mirror Close")
    }

    /// Requests destroying the mirrored screen cleanly.
    pub async fn destroy_screen(&self, session_id: u64, screen_id: u32) -> Result<()> {
        self.channel
            .send(
                &ScreenCommand::Destroy {
                    session_id,
                    screen_id,
                }
                .encode(),
            )
            .await
            .context("send Mirror Destroy")
    }

    /// Stops the background reader loop and releases the underlying cast channel lease.
    pub fn stop(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

impl Drop for MirrorSession {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

/// Maps window client coordinates `(wx, wy)` inside `(win_w, win_h)` to phone screen coordinates
/// `(phone_w, phone_h)` accounting for aspect-ratio preserving letterboxing.
pub fn map_window_to_phone_coords(
    wx: f32,
    wy: f32,
    win_w: f32,
    win_h: f32,
    phone_w: u32,
    phone_h: u32,
) -> Option<(i32, i32)> {
    if win_w <= 0.0 || win_h <= 0.0 || phone_w == 0 || phone_h == 0 {
        return None;
    }
    let pw = phone_w as f32;
    let ph = phone_h as f32;
    let scale = (win_w / pw).min(win_h / ph);
    if !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    let content_w = pw * scale;
    let content_h = ph * scale;
    let offset_x = (win_w - content_w) * 0.5;
    let offset_y = (win_h - content_h) * 0.5;

    let norm_x = ((wx - offset_x) / content_w).clamp(0.0, 1.0);
    let norm_y = ((wy - offset_y) / content_h).clamp(0.0, 1.0);
    let px = (norm_x * (phone_w.saturating_sub(1)) as f32).round() as i32;
    let py = (norm_y * (phone_h.saturating_sub(1)) as f32).round() as i32;
    Some((
        px.clamp(0, phone_w.saturating_sub(1) as i32),
        py.clamp(0, phone_h.saturating_sub(1) as i32),
    ))
}

async fn wait_cancel(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct OfficialNavMessage {
    #[prost(uint32, tag = "1")]
    screen: u32,
    #[prost(bool, tag = "2")]
    pressed: bool,
    #[prost(uint32, tag = "3")]
    button: u32,
}

fn validate_input(screen: u32, frame: &[u8]) -> Result<()> {
    anyhow::ensure!(
        (5..=16_384).contains(&frame.len()),
        "invalid official input size"
    );
    let len = u32::from_le_bytes(frame[1..5].try_into()?) as usize;
    anyhow::ensure!(len == frame.len() - 5, "mismatched official input length");
    let target = match frame[0] {
        wire::TYPE_MOUSE => wire::MouseInputMsg::decode(&frame[5..])?.screen_id,
        wire::TYPE_INPUT => wire::InputMsg::decode(&frame[5..])?.screen_id,
        9 => {
            let nav = OfficialNavMessage::decode(&frame[5..])?;
            anyhow::ensure!(nav.button <= 2, "unknown navigation button");
            Some(nav.screen)
        }
        _ => anyhow::bail!("unsupported official input frame type"),
    };
    anyhow::ensure!(target.unwrap_or(0) == screen, "wrong target screen");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_letterboxed_window_coords_and_clamps_edges() {
        // 1080x2400 phone inside 1000x1000 square window -> max pixel index is (1079, 2399) (L-01).
        let center = map_window_to_phone_coords(500.0, 500.0, 1000.0, 1000.0, 1080, 2400).unwrap();
        assert_eq!(center, (540, 1200));

        // Left letterbox bar clamps to x=0.
        let left = map_window_to_phone_coords(10.0, 0.0, 1000.0, 1000.0, 1080, 2400).unwrap();
        assert_eq!(left, (0, 0));

        // Right letterbox bar clamps to x=1079, bottom clamps to y=2399.
        let right = map_window_to_phone_coords(999.0, 1000.0, 1000.0, 1000.0, 1080, 2400).unwrap();
        assert_eq!(right, (1079, 2399));

        assert_eq!(
            map_window_to_phone_coords(10.0, 10.0, 0.0, 100.0, 1080, 2400),
            None
        );
    }

    #[test]
    fn official_controls_validate_screen_and_frame_layout() {
        for data in [
            wire::frame(3, &[8, 1, 24, 5, 32, 1, 40, 34, 48, 43]),
            wire::frame(3, &[8, 1, 24, 7, 56, 150, 1]),
            wire::frame(4, &[8, 1, 26, 4, 8, 13, 24, 1]),
            wire::frame(9, &[16, 1]),
            wire::frame(9, &[24, 1]),
            wire::frame(9, &[24, 2]),
            wire::frame(9, &[]),
        ] {
            assert!(validate_input(0, &data).is_ok());
            assert!(validate_input(1, &data).is_err());
        }
        assert!(validate_input(0, &wire::frame(9, &[24, 3])).is_err());
        assert!(validate_input(0, &wire::frame(12, &[])).is_err());
        assert!(validate_input(0, &[3, 2, 0, 0, 0]).is_err());
    }
}
