//! Xiaomi account HTTP helpers.
use super::account::Credentials;
use crate::{
    Result,
    common::{aes_decrypt, aes_encrypt, epoch_secs},
};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::RngCore;
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::time::Duration;

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn is_trusted_xiaomi_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    ["xiaomi.com", "mi.com", "mi-img.com", "xiaomi.net"]
        .iter()
        .any(|suffix| lower == *suffix || lower.ends_with(&format!(".{suffix}")))
}

pub(super) fn trusted_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        if is_trusted_xiaomi_url(attempt.url().as_str()) {
            attempt.follow()
        } else {
            attempt.error("blocked redirect to untrusted or non-HTTPS origin")
        }
    })
}

/// Applies the Windows system proxy (if any) to a login client builder.
///
/// Login traffic must honour the same system proxy as the updater (#5):
/// on networks that only allow egress through a proxy, a direct login
/// connection simply fails. A proxy value reqwest cannot parse is ignored
/// rather than blocking login — direct connection is the fallback.
fn apply_system_proxy(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    // Match `updater.rs` proxy priority (M-28): let explicit `*_PROXY`
    // environment variables take precedence over the Windows registry proxy.
    if std::env::var_os("HTTPS_PROXY").is_some()
        || std::env::var_os("https_proxy").is_some()
        || std::env::var_os("ALL_PROXY").is_some()
        || std::env::var_os("all_proxy").is_some()
    {
        return builder;
    }
    apply_proxy_url(builder, crate::common::windows_system_proxy().as_deref())
}

fn apply_proxy_url(
    builder: reqwest::ClientBuilder,
    proxy_url: Option<&str>,
) -> reqwest::ClientBuilder {
    if let Some(proxy_url) = proxy_url
        && let Ok(proxy) = reqwest::Proxy::all(proxy_url)
    {
        return builder.proxy(proxy);
    }
    builder
}

/// Builds an HTTPS-only `reqwest::Client` that refuses all redirects (used for cookie-bearing POSTs).
pub(super) fn build_no_redirect_client(timeout: Duration) -> Result<Client> {
    let builder = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .timeout(timeout)
        .user_agent(format!(
            "MiHyperConnectLite/{} ({})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        ));
    apply_system_proxy(builder)
        .build()
        .context("failed to build no-redirect Xiaomi HTTP client")
}

/// Builds an HTTPS-only `reqwest::Client` restricted to trusted Xiaomi domains on redirects.
pub fn build_trusted_client(timeout: Duration) -> Result<Client> {
    build_trusted_client_with_cookies(timeout, None)
}

pub(super) fn build_trusted_client_with_cookies(
    timeout: Duration,
    cookies: Option<std::sync::Arc<reqwest::cookie::Jar>>,
) -> Result<Client> {
    let mut builder = Client::builder()
        .https_only(true)
        .redirect(trusted_redirect_policy())
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .timeout(timeout)
        .user_agent(format!(
            "MiHyperConnectLite/{} ({})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        ));
    if let Some(jar) = cookies {
        builder = builder.cookie_provider(jar);
    }
    apply_system_proxy(builder)
        .build()
        .context("failed to build trusted Xiaomi HTTP client")
}

pub(super) async fn read_bytes_limited(mut response: reqwest::Response) -> Result<Vec<u8>> {
    if let Some(len) = response.content_length() {
        ensure!(
            len <= MAX_HTTP_BODY_BYTES as u64,
            "Xiaomi account HTTP response exceeds size limit ({len} bytes)"
        );
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(http_error)? {
        ensure!(
            out.len()
                .checked_add(chunk.len())
                .is_some_and(|n| n <= MAX_HTTP_BODY_BYTES),
            "Xiaomi account HTTP response exceeded size limit"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn required<'a>(v: &'a serde_json::Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .with_context(|| format!("account response missing field {key}"))
}
fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    rand::thread_rng().fill_bytes(&mut b);
    b
}
fn escape(s: &str) -> String {
    let mut out = String::new();
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char)
        } else {
            out.push_str(&format!("%{byte:02X}"))
        }
    }
    out
}
pub(super) async fn account_post_stage(
    client: &Client,
    c: &Credentials,
    stage: &str,
    path: &str,
    data: &[u8],
) -> Result<serde_json::Value> {
    let nonce = [
        random(8),
        ((epoch_secs() / 60) as u32).to_be_bytes().to_vec(),
    ]
    .concat();
    let key = Sha256::digest([STANDARD.decode(&c.security)?, nonce.clone()].concat());
    let encrypted = STANDARD.encode(aes_encrypt(&key, data)?);
    let hash: String = random(10)
        .into_iter()
        .map(|v| {
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[(v % 62) as usize]
                as char
        })
        .collect();
    let signature = STANDARD.encode(Sha256::digest(
        format!(
            "POST&{path}&data={encrypted}&rc4_hash__={hash}&{}",
            STANDARD.encode(key)
        )
        .as_bytes(),
    ));
    let body = format!(
        "_nonce={}&data={}&rc4_hash__={}&signature={}",
        escape(&STANDARD.encode(nonce)),
        escape(&encrypted),
        escape(&hash),
        escape(&signature)
    );
    let url = format!("{}/app{path}", c.region.idm_origin());
    ensure!(
        is_trusted_xiaomi_url(&url),
        "refusing to send Xiaomi account credentials to untrusted URL"
    );
    let response = client
        .post(&url)
        .header("User-Agent", "IDM")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-XIAOMI-PROTOCAL-FLAG", "PROTOCAL-HTTPS")
        .header("MIOT-ENCRYPT-ALGORITHM", "ENCRYPT-AES")
        .header("SHA-ALGORITHM", "HASH-SHA256")
        .header("Cookie", c.cookie())
        .timeout(Duration::from_secs(25))
        .body(body)
        .send()
        .await
        .map_err(|e| http_error_stage(stage, e))?
        .error_for_status()
        .map_err(|e| http_error_stage(stage, e))?;
    let raw = read_bytes_limited(response).await?;
    let clear = if raw.starts_with(b"{") {
        raw.to_vec()
    } else {
        aes_decrypt(&key, &STANDARD.decode(raw)?)?
    };
    let value: serde_json::Value = serde_json::from_slice(&clear)?;
    ensure!(
        value["code"].as_i64() == Some(0),
        "account request failed ({stage}), code={}",
        value["code"]
    );
    Ok(value["result"].clone())
}

pub(super) async fn json_response(response: reqwest::Response) -> Result<serde_json::Value> {
    json_response_stage("account", response).await
}

pub(super) async fn json_response_stage(
    stage: &str,
    response: reqwest::Response,
) -> Result<serde_json::Value> {
    let bytes = read_bytes_limited(
        response
            .error_for_status()
            .map_err(|e| http_error_stage(stage, e))?,
    )
    .await?;
    let bytes = bytes.strip_prefix(b"&&&START&&&").unwrap_or(&bytes);
    Ok(serde_json::from_slice(bytes)?)
}

// OAuth callback and polling URLs contain short-lived secrets. Remove the URL
// before converting to the user-visible error chain.
pub(super) fn http_error(error: reqwest::Error) -> anyhow::Error {
    http_error_stage("account", error)
}

pub(super) fn http_error_stage(stage: &str, error: reqwest::Error) -> anyhow::Error {
    let status = error.status();
    anyhow::anyhow!(
        "{}",
        http_error_message(stage, status, &error.without_url().to_string())
    )
}

fn http_error_message(stage: &str, status: Option<reqwest::StatusCode>, error: &str) -> String {
    let mut message = format!("Xiaomi account HTTP request failed ({stage}): {error}");
    if status == Some(reqwest::StatusCode::UNAUTHORIZED) {
        // A persistent 401 at login is often a skewed system clock (the
        // signed request timestamps fall outside the server's window) or
        // a proxy intercepting the request, not wrong credentials (#5).
        message
            .push_str("。若反复出现 401，请检查系统日期时间是否自动同步，以及是否启用了系统代理");
    }
    message
}

// A generic SSO cookie must not replace the service-specific STS token.

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn build_trusted_client_and_url_policy_enforce_https_xiaomi_origins() {
        assert!(is_trusted_xiaomi_url(
            "https://account.xiaomi.com/pass/serviceLogin"
        ));
        assert!(is_trusted_xiaomi_url("https://idm.api.io.mi.com/app/test"));
        assert!(is_trusted_xiaomi_url("https://cdn.mi-img.com/a.png"));
        assert!(!is_trusted_xiaomi_url("http://account.xiaomi.com/test"));
        assert!(!is_trusted_xiaomi_url("https://evilxiaomi.com/test"));
        assert!(!is_trusted_xiaomi_url("https://xiaomi.com.evil.test/x"));

        let client = build_trusted_client(Duration::from_secs(5)).expect("client builds");
        // Plain HTTP must be rejected locally by `https_only(true)` without connecting.
        let err = client
            .get("http://127.0.0.1:9/never")
            .send()
            .await
            .expect_err("plain HTTP must be blocked");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            err.is_builder() || msg.contains("https") || msg.contains("scheme"),
            "unexpected error for blocked HTTP URL: {err:?}"
        );
    }

    #[test]
    fn unparseable_system_proxy_does_not_block_login_client() {
        // Ensure `reqwest` keeps the `socks` feature enabled so SOCKS5 system proxies
        // never silently degrade to direct connections (#5 / V250-H01).
        assert!(
            reqwest::Proxy::all("socks5h://127.0.0.1:10808").is_ok(),
            "reqwest must support socks5h:// proxies"
        );
        // A malformed proxy value is ignored (direct-connection fallback);
        // a well-formed one and no proxy at all also build fine.
        for proxy_url in [
            None,
            Some("http://127.0.0.1:7890"),
            Some("socks5h://127.0.0.1:10808"),
            Some("://not a proxy"),
        ] {
            apply_proxy_url(Client::builder().https_only(true), proxy_url)
                .build()
                .unwrap_or_else(|err| panic!("client builds for {proxy_url:?}: {err}"));
        }
    }

    #[test]
    fn http_401_error_appends_clock_and_proxy_hint() {
        let hint = "若反复出现 401，请检查系统日期时间是否自动同步，以及是否启用了系统代理";
        let unauthorized = http_error_message(
            "serviceLogin",
            Some(reqwest::StatusCode::UNAUTHORIZED),
            "HTTP status client error (401 Unauthorized)",
        );
        assert!(
            unauthorized.contains(hint),
            "401 hint missing: {unauthorized}"
        );

        for status in [None, Some(reqwest::StatusCode::FORBIDDEN)] {
            let other = http_error_message("serviceLogin", status, "request failed");
            assert!(!other.contains(hint), "hint only for 401: {other}");
        }
    }
}
