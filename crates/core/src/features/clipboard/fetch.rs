//! UniversalClipboard content pulling.
use std::{collections::BTreeMap, sync::atomic::Ordering};

use anyhow::{Context, bail, ensure};
use prost::Message as _;
use tokio::sync::{broadcast, watch};

const MAX_CLIPBOARD_TEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_CLIPBOARD_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CLIPBOARD_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CLIPBOARD_FILES_PER_AD: usize = 20;
const MAX_CLIPBOARD_TOTAL_BYTES_PER_AD: u64 = 128 * 1024 * 1024;

pub(super) fn clipboard_file_limit(mime_type: &str) -> u64 {
    if mime_type.starts_with("image/") {
        MAX_CLIPBOARD_IMAGE_BYTES
    } else {
        MAX_CLIPBOARD_FILE_BYTES
    }
}

pub(super) fn is_text_within_limit(text: &str) -> bool {
    text.len() <= MAX_CLIPBOARD_TEXT_BYTES
}

use super::{
    BOTH, ClipboardContent, ClipboardFile, ContextData, HTML, TEXT, TIMEOUT, TopicAdvertisement,
    mime, release, with_channel,
};
use crate::{
    Result,
    common::safe_name,
    features::files::channel as channel_file,
    protocol::messages::clipboard::{
        ClipboardEnvelope, ClipboardFileContentRequest, ClipboardFileInfoRequest,
        ClipboardTextRequest, KIND_FILE_CONTENT_REQUEST, KIND_FILE_FAILURE, KIND_FILE_INFO_REQUEST,
        KIND_FILE_INFO_RESPONSE, KIND_TEXT_REQUEST, KIND_TEXT_RESPONSE,
    },
    session::{Channel, ChannelEvent},
};
pub(super) fn inline_content(metadata: &TopicAdvertisement) -> Option<ClipboardContent> {
    // Single TEXT/HTML advertisements carry the complete UTF-8 value inline
    // when shorter than the 2048-byte preview limit.
    if metadata.advanced
        || metadata.mimes.len() != 1
        || metadata.extended.is_empty()
        || metadata.extended.len() >= 2048
    {
        return None;
    }
    let value = String::from_utf8(metadata.extended.clone()).ok()?;
    match mime::name(metadata.mimes[0]) {
        TEXT => Some(ClipboardContent {
            text: Some(value),
            ..Default::default()
        }),
        HTML => Some(ClipboardContent {
            html: Some(value),
            ..Default::default()
        }),
        _ => None,
    }
}
async fn receive_message(
    incoming: &mut broadcast::Receiver<ChannelEvent>,
    expected: u64,
) -> Result<ClipboardEnvelope> {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            match incoming.recv().await {
                Ok(ChannelEvent::Closed(reason)) => {
                    bail!("clipboard content channel closed: {reason}")
                }
                Ok(ChannelEvent::Data(data)) => {
                    if channel_file::decode(&data)?.is_some() {
                        continue;
                    }
                    let message = ClipboardEnvelope::decode(data.as_slice())?;
                    if message.kind() == expected {
                        return Ok(message);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(
                        "[clipboard] fetch control receiver lagged; skipped {skipped} event(s)"
                    );
                }
                Err(err @ broadcast::error::RecvError::Closed) => return Err(err.into()),
            }
        }
    })
    .await
    .context("timed out waiting for phone clipboard content response")?
}
async fn request_text(
    channel: &Channel,
    incoming: &mut broadcast::Receiver<ChannelEvent>,
    sequence: u8,
    item: usize,
    code: u8,
) -> Result<Option<String>> {
    let req = ClipboardEnvelope {
        kind: Some(KIND_TEXT_REQUEST),
        text_request: Some(ClipboardTextRequest {
            sequence: Some(u32::from(sequence)),
            item: Some(item as u64),
            code: Some(u32::from(code)),
        }),
        ..Default::default()
    };
    channel.send(&req.encode_to_vec()).await?;
    let reply = receive_message(incoming, KIND_TEXT_RESPONSE)
        .await
        .with_context(|| {
            format!(
                "UniversalClipboard full text request sequence={sequence} item={item} mime={code}"
            )
        })?
        .text_response
        .unwrap_or_default();
    ensure!(
        reply.sequence() == u32::from(sequence) && reply.item() as usize == item,
        "phone clipboard text response does not match request"
    );
    match reply.status() {
        0 => {
            let text = reply.text.unwrap_or_default();
            if !is_text_within_limit(&text) {
                tracing::warn!(
                    "[clipboard] ignoring oversized peer text ({} bytes > {MAX_CLIPBOARD_TEXT_BYTES})",
                    text.len()
                );
                return Ok(None);
            }
            Ok(Some(text))
        }
        1 => Ok(None),
        value => bail!("phone rejected clipboard text request: status={value}"),
    }
}
pub(super) async fn fetch(
    context: &ContextData,
    metadata: &TopicAdvertisement,
    mut stopped: watch::Receiver<bool>,
    generation: u64,
    mut updates: watch::Receiver<()>,
) -> Result<Option<ClipboardContent>> {
    if context.generation.load(Ordering::Acquire) != generation {
        return Ok(None);
    }
    context.session.report_phase(format!(
        "clipboard: fetching sequence={} items={}",
        metadata.sequence,
        metadata.mimes.len()
    ));
    let Some(channel) = with_channel(context, &mut stopped, &mut updates).await? else {
        return Ok(None);
    };
    context.session.report_phase(format!(
        "clipboard: content channel established sequence={} channel={}",
        metadata.sequence,
        channel.id()
    ));
    let mut incoming = channel.subscribe();
    if context.generation.load(Ordering::Acquire) != generation {
        release(context, &channel).await;
        return Ok(None);
    }
    let mut job = context.clone();
    job.cache = context.cache.join(uuid::Uuid::new_v4().to_string());
    let _cache_guard = super::CachePathGuard::acquire(job.cache.clone());
    let result = async {
        tokio::fs::create_dir(&job.cache).await?;
        tokio::select! {
            _ = stopped.changed() => Ok(None),
            _ = updates.changed() => Ok(None),
            result = fetch_contents(&job, &channel, &mut incoming, metadata) => result.map(Some),
        }
    }
    .await;
    release(context, &channel).await;
    if matches!(&result, Ok(None)) {
        context.session.report_phase(format!(
            "clipboard: cancelled stale fetch sequence={}",
            metadata.sequence
        ));
    }
    if !matches!(&result, Ok(Some(content)) if !content.files.is_empty()) {
        let _ = tokio::fs::remove_dir_all(&job.cache).await;
    } else {
        let prune_root = context.cache.clone();
        let protect_dir = job.cache.clone();
        let _ = tokio::task::spawn_blocking(move || {
            super::prune_cache_dir_with_protect(&prune_root, Some(&protect_dir))
        })
        .await;
    }
    result
}
async fn fetch_contents(
    context: &ContextData,
    channel: &Channel,
    incoming: &mut broadcast::Receiver<ChannelEvent>,
    metadata: &TopicAdvertisement,
) -> Result<ClipboardContent> {
    let (mut content, files) = fetch_text_contents(channel, incoming, metadata).await?;
    if !files.is_empty() {
        match fetch_files(context, channel, incoming, metadata, files).await {
            Ok(fetched_files) => content.files = fetched_files,
            Err(err) if content.text.is_some() || content.html.is_some() => {
                // Preserve already-fetched text/HTML instead of discarding it when a
                // companion file fails (C-08).
                tracing::warn!(
                    "clipboard: file fetch failed for sequence={} but text/html succeeded; delivering text/html: {err:#}",
                    metadata.sequence
                );
            }
            Err(err) => return Err(err),
        }
    }
    context.session.report_phase(format!(
        "clipboard: fetched full content sequence={} text={} html={} files={}",
        metadata.sequence,
        content.text.is_some(),
        content.html.is_some(),
        content.files.len()
    ));
    Ok(content)
}

async fn fetch_text_contents(
    channel: &Channel,
    incoming: &mut broadcast::Receiver<ChannelEvent>,
    metadata: &TopicAdvertisement,
) -> Result<(ClipboardContent, Vec<(usize, String)>)> {
    let mut content = ClipboardContent::default();
    let mut files = Vec::new();
    for (index, code) in metadata.mimes.iter().copied().enumerate() {
        match mime::name(code) {
            TEXT => {
                content.text = request_text(
                    channel,
                    incoming,
                    metadata.sequence,
                    index,
                    mime::code(TEXT),
                )
                .await?
            }
            HTML => {
                content.html = request_text(
                    channel,
                    incoming,
                    metadata.sequence,
                    index,
                    mime::code(HTML),
                )
                .await?
            }
            BOTH => {
                content.text = request_text(
                    channel,
                    incoming,
                    metadata.sequence,
                    index,
                    mime::code(TEXT),
                )
                .await?;
                content.html = request_text(
                    channel,
                    incoming,
                    metadata.sequence,
                    index,
                    mime::code(HTML),
                )
                .await?;
            }
            name => files.push((index, name.to_owned())),
        }
    }
    Ok((content, files))
}

async fn fetch_files(
    context: &ContextData,
    channel: &Channel,
    incoming: &mut broadcast::Receiver<ChannelEvent>,
    metadata: &TopicAdvertisement,
    files: Vec<(usize, String)>,
) -> Result<Vec<ClipboardFile>> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let info_req = ClipboardEnvelope {
        kind: Some(KIND_FILE_INFO_REQUEST),
        file_info_request: Some(ClipboardFileInfoRequest {
            sequence: Some(u32::from(metadata.sequence)),
        }),
        ..Default::default()
    };
    channel.send(&info_req.encode_to_vec()).await?;
    let info = receive_message(incoming, KIND_FILE_INFO_RESPONSE)
        .await
        .context("UniversalClipboard file info request")?
        .file_info_response
        .unwrap_or_default();
    ensure!(
        info.sequence() == u32::from(metadata.sequence),
        "phone clipboard file info sequence mismatch"
    );
    ensure!(
        info.status() == 0,
        "phone clipboard file no longer exists: status={}",
        info.status()
    );
    let info: BTreeMap<usize, (String, u64)> = info
        .items
        .into_iter()
        .map(|row| {
            let idx = row.index() as usize;
            let meta = row.info.unwrap_or_default();
            (idx, (meta.name.unwrap_or_default(), meta.size.unwrap_or(0)))
        })
        .collect();
    let mut out = Vec::new();
    let mut fetched_bytes: u64 = 0;
    for (item, mime_type) in files.into_iter().take(MAX_CLIPBOARD_FILES_PER_AD) {
        let (name, size) = info
            .get(&item)
            .context("phone clipboard missing file metadata for item")?;
        let max_bytes = clipboard_file_limit(&mime_type);
        if *size > max_bytes {
            tracing::warn!(
                "[clipboard] ignoring oversized peer file ({} bytes > {max_bytes}, mime={mime_type})",
                size
            );
            continue;
        }
        if fetched_bytes.saturating_add(*size) > MAX_CLIPBOARD_TOTAL_BYTES_PER_AD {
            tracing::warn!(
                "[clipboard] skipping remaining peer files: aggregate size exceeds {MAX_CLIPBOARD_TOTAL_BYTES_PER_AD} bytes"
            );
            break;
        }
        let basename = safe_name(name);
        let directory = context.cache.join(uuid::Uuid::new_v4().to_string());
        tokio::fs::create_dir(&directory).await?;
        let destination = directory.join(&basename);
        // Reuse `incoming` directly for `receive_file_limited` so no idle
        // broadcast receiver can stall `MediaActor`'s backpressure gate (R-02).
        let mut failed_rx = channel.subscribe();
        let content_req = ClipboardEnvelope {
            kind: Some(KIND_FILE_CONTENT_REQUEST),
            file_content_request: Some(ClipboardFileContentRequest {
                sequence: Some(u32::from(metadata.sequence)),
                item: Some(item as u64),
            }),
            ..Default::default()
        };
        if let Err(err) = channel.send(&content_req.encode_to_vec()).await {
            let _ = tokio::fs::remove_dir_all(&directory).await;
            return Err(err);
        }
        let received_res = tokio::select! {
            result = channel_file::receive_file_limited(channel, incoming, &destination, TIMEOUT, Some(max_bytes)) => {
                result.with_context(|| format!("UniversalClipboard file receive sequence={} item={item}", metadata.sequence))
            }
            failure = async {
                // Wait indefinitely for an explicit `KIND_FILE_FAILURE` control message
                // while file chunks stream; per-chunk idle timeout and channel closure
                // are enforced by `receive_file_limited` above (M-09).
                loop {
                    match failed_rx.recv().await {
                        Ok(ChannelEvent::Data(payload)) => {
                            if let Ok(env) = ClipboardEnvelope::decode(payload.as_slice())
                                && env.kind == Some(KIND_FILE_FAILURE)
                            {
                                break env;
                            }
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            std::future::pending::<ClipboardEnvelope>().await;
                        }
                    }
                }
            } => {
                let f = failure.file_failure.unwrap_or_default();
                Err(anyhow::anyhow!("phone rejected clipboard file content request: status={}", f.status()))
            }
        };
        let received = match received_res {
            Ok(received) => received,
            Err(err) => {
                // Remove the UUID staging subdirectory on any failure (N-03).
                let _ = tokio::fs::remove_dir_all(&directory).await;
                return Err(err);
            }
        };
        if received.bytes != *size {
            let _ = tokio::fs::remove_dir_all(&directory).await;
            bail!("clipboard file size does not match phone metadata");
        }
        fetched_bytes = fetched_bytes.saturating_add(received.bytes);
        out.push(ClipboardFile {
            path: received.path,
            mime_type,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_safe_name_and_size_caps_enforced() {
        assert_eq!(safe_name("../../CON.txt:payload"), "_CON.txt_payload");
        assert_eq!(safe_name(".."), "file");
        assert_eq!(safe_name("a\0b\nc.png"), "abc.png");
        assert!(is_text_within_limit(&"x".repeat(MAX_CLIPBOARD_TEXT_BYTES)));
        assert!(!is_text_within_limit(
            &"x".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1)
        ));
        assert_eq!(clipboard_file_limit("image/png"), MAX_CLIPBOARD_IMAGE_BYTES);
        assert_eq!(
            clipboard_file_limit("application/octet-stream"),
            MAX_CLIPBOARD_FILE_BYTES
        );
    }
}
