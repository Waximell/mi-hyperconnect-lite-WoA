//! On-demand log & environment analyzer for user self-diagnosis and privacy-safe feedback.
use mi_core::{AppConfig, paths};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const MAX_READ_BYTES: u64 = 512 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Ok,
    Warn,
    Error,
}

#[derive(Clone, Debug)]
pub struct DiagnosticIssue {
    pub severity: Severity,
    pub title: String,
    pub count: usize,
    pub evidence: String,
    pub cause: String,
    pub suggestion: String,
}

#[derive(Clone, Debug, Default)]
pub struct LogStats {
    pub lines_scanned: usize,
    pub discovered_events: usize,
    pub sessions_connected: usize,
    pub transfers_completed: usize,
    pub transfers_failed: usize,
    pub code_36018_count: usize,
    pub tcp_timeout_count: usize,
    pub auth_error_count: usize,
    pub clipboard_sync_count: usize,
    pub disconnect_count: usize,
}

#[derive(Clone, Debug)]
pub struct DiagnosticReport {
    pub generated_at: String,
    pub app_version: String,
    pub os_arch: String,
    pub log_path: String,
    pub log_size_bytes: u64,
    pub overall: Severity,
    pub stats: LogStats,
    pub env_notes: Vec<String>,
    pub issues: Vec<DiagnosticIssue>,
}

impl DiagnosticReport {
    pub fn overall_label(&self) -> &'static str {
        match self.overall {
            Severity::Ok => "未发现异常",
            Severity::Warn => "发现潜在提示",
            Severity::Error => "发现异常原因",
        }
    }

    /// Generate a privacy-redacted Markdown summary ready for GitHub Issues or email feedback.
    pub fn to_feedback_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "### 小米互联轻量版日志诊断报告 (v{})\n\n",
            sanitize_markdown_inline(&self.app_version)
        ));
        out.push_str(&format!(
            "- 诊断时间：{}\n",
            sanitize_markdown_inline(&self.generated_at)
        ));
        out.push_str(&format!(
            "- 系统环境：{}\n",
            sanitize_markdown_inline(&self.os_arch)
        ));
        out.push_str(&format!(
            "- 日志文件：{}（{} KB，已扫描 {} 行）\n",
            sanitize_markdown_inline(&redact_sensitive(&self.log_path)),
            self.log_size_bytes / 1024,
            self.stats.lines_scanned
        ));
        out.push_str(&format!("- 总体状态：{}\n", self.overall_label()));
        out.push_str(&format!(
            "- 统计：发现设备 {} 次 · 建连 {} 次 · 成功传输 {} · 失败传输 {} · 36018 错误 {} · TCP 超时 {} · 剪贴板同步 {} · 断连 {}\n\n",
            self.stats.discovered_events,
            self.stats.sessions_connected,
            self.stats.transfers_completed,
            self.stats.transfers_failed,
            self.stats.code_36018_count,
            self.stats.tcp_timeout_count,
            self.stats.clipboard_sync_count,
            self.stats.disconnect_count,
        ));
        if !self.env_notes.is_empty() {
            out.push_str("#### 环境检查\n");
            for note in &self.env_notes {
                out.push_str(&format!(
                    "- {}\n",
                    escape_markdown_env_note(&redact_sensitive(note))
                ));
            }
            out.push('\n');
        }
        if self.issues.is_empty() {
            out.push_str("#### 检测结果\n未在近期日志中检测到典型传输故障。\n");
        } else {
            out.push_str("#### 检测到的问题\n");
            for (idx, issue) in self.issues.iter().enumerate() {
                let tag = match issue.severity {
                    Severity::Error => "错误",
                    Severity::Warn => "提示",
                    Severity::Ok => "正常",
                };
                out.push_str(&format!(
                    "\n{}. **[{}] {}**（出现 {} 次）\n",
                    idx + 1,
                    tag,
                    sanitize_markdown_inline(&issue.title),
                    issue.count
                ));
                if !issue.evidence.is_empty() {
                    out.push_str(&format!(
                        "   - 日志摘要：`{}`\n",
                        sanitize_markdown_inline(&redact_sensitive(&issue.evidence))
                    ));
                }
                out.push_str(&format!(
                    "   - 可能原因：{}\n",
                    sanitize_markdown_inline(&issue.cause)
                ));
                out.push_str(&format!(
                    "   - 建议操作：{}\n",
                    sanitize_markdown_inline(&issue.suggestion)
                ));
            }
        }
        out.push_str("\n> 说明：此报告已尽最大努力自动隐藏本机路径用户名、常见密钥/令牌/认证头、局域网 IP / IPv6、MAC 地址、邮箱、接收目录与本机设备名，并转义潜在 Markdown 注入字符。自动脱敏仅作尽力保护，无法保证覆盖所有自定义内容（如日志中的对端名称或文件名），对外分享至 GitHub Issue 或邮件反馈（lizijin542@gmail.com）前请务必人工复核。\n");
        out
    }
}

/// Sanitize untrusted single-line text before embedding into Markdown report output.
fn sanitize_markdown_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            '`' => out.push('\''),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_markdown_env_note(input: &str) -> String {
    let cleaned = sanitize_markdown_inline(input);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// Mask usernames, tokens, cookies, auth secrets, private LAN IPs, MAC addresses, and emails
/// before displaying or copying feedback reports.
pub fn redact_sensitive(input: &str) -> String {
    redact_sensitive_with_context(input, None, None)
}

/// Best-effort privacy redaction that also masks optional `receive_dir` and `device_name`.
pub fn redact_sensitive_with_context(
    input: &str,
    receive_dir: Option<&str>,
    device_name: Option<&str>,
) -> String {
    let mut s = input.to_string();
    if let Some(dir) = receive_dir {
        let trimmed = dir.trim().trim_end_matches(['\\', '/']);
        if trimmed.len() >= 3 && !trimmed.ends_with(':') {
            s = replace_literal_ci(&s, trimmed, "[RECEIVE_DIR]", false);
            if trimmed.contains('\\') {
                let slash = trimmed.replace('\\', "/");
                s = replace_literal_ci(&s, &slash, "[RECEIVE_DIR]", false);
            } else if trimmed.contains('/') {
                let backslash = trimmed.replace('/', "\\");
                s = replace_literal_ci(&s, &backslash, "[RECEIVE_DIR]", false);
            }
        }
    }
    if let Some(name) = device_name {
        let trimmed = name.trim();
        let char_count = trimmed.chars().count();
        if char_count >= 2 {
            s = replace_literal_ci(&s, trimmed, "[DEVICE_NAME]", char_count == 2);
        }
    }
    // Redact Windows/Unix user paths case-insensitively: C:\Users\<name> -> C:\Users\***
    // Mixed separators (C:/Users\<name>/..., /home\<name>) are handled by the same scan.
    s = redact_user_path_segments(&s);
    // Redact common key=value, key: value, or JSON secret fields case-insensitively.
    s = redact_all_kv(&s);
    // Redact IPv6 (before IPv4 so `::ffff:192.168.1.1` masks cleanly), private LAN IPv4, MAC, and email.
    s = redact_ipv6_addresses(&s);
    s = redact_private_ipv4(&s);
    s = redact_mac_addresses(&s);
    s = redact_emails(&s);
    s
}

fn chars_eq_ci(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

fn replace_literal_ci(
    input: &str,
    needle: &str,
    replacement: &str,
    require_word_boundaries: bool,
) -> String {
    let needle_chars: Vec<char> = needle.chars().collect();
    if needle_chars.is_empty() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        let rest = &input[pos..];
        let mut iter = rest.char_indices();
        let mut matched_all = true;
        for &nc in &needle_chars {
            match iter.next() {
                Some((_, hc)) if chars_eq_ci(hc, nc) => {}
                _ => {
                    matched_all = false;
                    break;
                }
            }
        }
        let matched_end = if matched_all {
            let end = iter.next().map_or(input.len(), |(idx, _)| pos + idx);
            let boundary_ok = if require_word_boundaries {
                let prev_ok = input[..pos]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
                let next_ok = input[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
                prev_ok && next_ok
            } else {
                true
            };
            boundary_ok.then_some(end)
        } else {
            None
        };
        if let Some(end) = matched_end {
            out.push_str(replacement);
            pos = end;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_path_separator(c: char) -> bool {
    matches!(c, '\\' | '/')
}

/// If a `Users`/`home` directory name starts at `pos`, return the byte index just past
/// the separator run that follows it (the start of the username segment).
///
/// The directory name must sit on a word boundary and be followed by a path separator,
/// so plain prose such as "Users are ..." or "at home today" never matches, while any
/// separator combination does: `\Users\`, `/Users\`, `C:/Users/`, `/home\`, and even the
/// doubled separator of an escaped path (`C:\\Users\\<name>`).
fn user_dir_segment_start(input: &str, pos: usize) -> Option<usize> {
    let prev_is_word = input[..pos]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_');
    if prev_is_word {
        return None;
    }
    let bytes = input.as_bytes();
    let name_len = ["users", "home"].iter().find_map(|name| {
        let end = pos + name.len();
        (end < bytes.len()
            && bytes[pos..end].eq_ignore_ascii_case(name.as_bytes())
            && is_path_separator(bytes[end] as char))
        .then_some(name.len())
    })?;
    let mut seg_start = pos + name_len;
    while seg_start < bytes.len() && is_path_separator(bytes[seg_start] as char) {
        seg_start += 1;
    }
    Some(seg_start)
}

/// Characters that end a terminal (no following subdirectory) user path.
fn is_username_terminator(c: char) -> bool {
    matches!(
        c,
        '\r' | '\n' | '"' | '\'' | ',' | ';' | ')' | ']' | '&' | '|' | '<' | '>' | '{' | '}' | '`'
    ) || is_path_separator(c)
}

/// Parse one space-separated continuation token of a multi-word username
/// (`Smith` in `John Smith`, `(Work)`, `[1]`) starting at `start`.
/// Returns the byte index just past the token, or `None` if the text there is not
/// name-like (e.g. the `dev=...` key/value pair following `/home/eve dev=PC`).
fn username_continuation_token_end(after: &str, start: usize) -> Option<usize> {
    let mut chars = after[start..].char_indices().peekable();
    let (_, first) = chars.peek().copied()?;
    if !(first.is_alphanumeric() || matches!(first, '(' | '[')) {
        return None;
    }
    let mut end = start;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut has_alphanumeric = false;
    let mut prev: Option<char> = None;
    while let Some((rel, c)) = chars.next() {
        let idx = start + rel;
        let next = chars.peek().map(|&(_, c)| c);
        let inside_brackets = paren_depth > 0 || bracket_depth > 0;
        let consumed = match c {
            c if c.is_alphanumeric() => {
                has_alphanumeric = true;
                true
            }
            '.' | '_' | '-' | '@' | '+' => true,
            // Internal apostrophe (O'Connor); a wrapping quote ends the token.
            '\'' => {
                prev.is_some_and(|p| p.is_alphanumeric())
                    && next.is_some_and(|n| n.is_alphanumeric())
            }
            '(' => {
                paren_depth += 1;
                true
            }
            '[' => {
                bracket_depth += 1;
                true
            }
            ')' if paren_depth > 0 => {
                paren_depth -= 1;
                true
            }
            ']' if bracket_depth > 0 => {
                bracket_depth -= 1;
                true
            }
            // Spaces inside a parenthesised/bracketed suffix belong to the name:
            // `User (Work Stuff)`.
            ' ' if inside_brackets => true,
            _ => false,
        };
        if !consumed {
            break;
        }
        end = idx + c.len_utf8();
        prev = Some(c);
    }
    if !has_alphanumeric || end == start {
        return None;
    }
    // An unbalanced `(Work` / `[1` only counts when the path ends right there;
    // followed by more prose it is a parenthetical remark, not part of the name.
    if paren_depth > 0 || bracket_depth > 0 {
        let followed_by_terminator = after[end..]
            .chars()
            .next()
            .is_none_or(is_username_terminator);
        if !followed_by_terminator {
            return None;
        }
    }
    Some(end)
}

/// Try to extend a username over the space at `space_start` (`John` + ` Smith`).
/// A continuation token is only taken when the whole remaining name ends at a path
/// separator, a delimiter (quote/comma/semicolon/unmatched bracket), or end of line,
/// so following prose or `key=value` text is preserved. At most `remaining` further
/// tokens are taken, bounding how much trailing prose can be swallowed.
fn username_continuation_end(after: &str, space_start: usize, remaining: usize) -> Option<usize> {
    if remaining == 0 {
        return None;
    }
    let token_start = space_start
        + after[space_start..]
            .chars()
            .take_while(|&c| c == ' ')
            .count();
    let token_end = username_continuation_token_end(after, token_start)?;
    if remaining == 1 {
        // Last permitted token: take it even if more words follow, rather than
        // leaking the whole multi-word name for exceeding the cap.
        return Some(token_end);
    }
    match after[token_end..].chars().next() {
        None => Some(token_end),
        Some(c) if is_username_terminator(c) => Some(token_end),
        Some(' ') => {
            let after_spaces =
                token_end + after[token_end..].chars().take_while(|&c| c == ' ').count();
            match after[after_spaces..].chars().next() {
                // `John Smith "` / `John Smith ,`: name ends before the spaces.
                None => Some(token_end),
                Some(c) if is_username_terminator(c) => Some(token_end),
                Some(_) => username_continuation_end(after, token_end, remaining - 1),
            }
        }
        // `dev=PC`, `PC: ...`: not part of a username.
        Some(_) => None,
    }
}

/// Byte length of the username segment at the start of `after` (the text right after
/// `Users\` / `home/`). Handles names containing spaces, apostrophes (`O'Connor`),
/// parentheses (`User (Work)`) and brackets (`User [1]`), whether followed by a
/// subdirectory separator or terminated by end of line, a quote, or `,`/`;`.
fn username_segment_len(after: &str) -> usize {
    // First token: permissive, as in a real path segment, but stop at separators,
    // whitespace, delimiters, unmatched closing brackets and wrapping quotes.
    let mut end = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut prev: Option<char> = None;
    let mut chars = after.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        let next = chars.peek().map(|&(_, c)| c);
        let consumed = match c {
            c if is_path_separator(c) || c.is_whitespace() => false,
            '"' | ',' | ';' => false,
            '\'' => {
                prev.is_some_and(|p| p.is_alphanumeric())
                    && next.is_some_and(|n| n.is_alphanumeric())
            }
            '(' => {
                paren_depth += 1;
                true
            }
            '[' => {
                bracket_depth += 1;
                true
            }
            ')' if paren_depth > 0 => {
                paren_depth -= 1;
                true
            }
            ']' if bracket_depth > 0 => {
                bracket_depth -= 1;
                true
            }
            ')' | ']' => false,
            _ => true,
        };
        if !consumed {
            break;
        }
        end = idx + c.len_utf8();
        prev = Some(c);
    }
    if end == 0 {
        return 0;
    }
    // Multi-word names: `John Smith`, `User (Work)`, `Mary Jane Watson`.
    // Cap the total at 4 space-separated tokens so a terminal path followed by a
    // sentence cannot swallow the whole line.
    if after[end..].starts_with(' ')
        && let Some(extended) = username_continuation_end(after, end, 3)
    {
        end = extended;
    }
    end
}

/// Mask the username segment after every `Users`/`home` directory component:
/// `C:\Users\John Smith\AppData` and `"C:/Users\John Smith"` both become `***`-masked
/// while separators, subdirectories and surrounding text are preserved.
fn redact_user_path_segments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        if let Some(seg_start) = user_dir_segment_start(input, pos) {
            out.push_str(&input[pos..seg_start]);
            let seg_len = username_segment_len(&input[seg_start..]);
            if seg_len > 0 {
                out.push_str("***");
            }
            pos = seg_start + seg_len;
        } else if let Some(ch) = input[pos..].chars().next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

const SENSITIVE_KEYS: &[&str] = &[
    "proxy-authorization",
    "authorization",
    "refresh_token",
    "access_token",
    "x-auth-token",
    "serviceToken",
    "passToken",
    "set-cookie",
    "ssecurity",
    "password",
    "cUserId",
    "api_key",
    "api-key",
    "apikey",
    "cookie",
    "passwd",
    "secret",
    "token",
    "nonce",
    "auth",
    "pwd",
    "key",
    "sid",
];

fn is_key_boundary_before(input: &str, pos: usize) -> bool {
    let Some(prev) = input[..pos].chars().next_back() else {
        return true;
    };
    if !prev.is_ascii_alphanumeric() {
        return true;
    }
    matches!(input[pos..].chars().next(), Some(cur) if prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
}

fn skip_hws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    idx
}

fn parse_kv_separator(bytes: &[u8], key_end: usize) -> Option<usize> {
    if key_end >= bytes.len() {
        return None;
    }
    // JSON-style quoted key: "token":"val", "token": "val", 'token':'val'
    if matches!(bytes[key_end], b'"' | b'\'') {
        let k = skip_hws(bytes, key_end + 1);
        if k < bytes.len() && bytes[k] == b':' && !(k + 1 < bytes.len() && bytes[k + 1] == b':') {
            return Some(k + 1);
        }
        return None;
    }
    let k = skip_hws(bytes, key_end);
    if k >= bytes.len() {
        return None;
    }
    match bytes[k] {
        b'=' => Some(k + 1),
        b':' if !(k + 1 < bytes.len() && bytes[k + 1] == b':') => Some(k + 1),
        _ => None,
    }
}

fn redact_all_kv(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let matched = if is_key_boundary_before(input, i) {
            SENSITIVE_KEYS.iter().find_map(|&key| {
                let key_end = i + key.len();
                if key_end <= len && bytes[i..key_end].eq_ignore_ascii_case(key.as_bytes()) {
                    parse_kv_separator(bytes, key_end).map(|after_sep| (key, after_sep))
                } else {
                    None
                }
            })
        } else {
            None
        };

        if let Some((key, after_sep)) = matched {
            let mut j = skip_hws(bytes, after_sep);
            let quote = if j < len && matches!(bytes[j], b'"' | b'\'') {
                let q = bytes[j];
                j += 1;
                Some(q)
            } else {
                None
            };

            let mut is_digest = false;
            if quote.is_none() {
                for scheme in ["Bearer", "Basic", "Digest", "Token"] {
                    let s_end = j + scheme.len();
                    if s_end < len
                        && bytes[j..s_end].eq_ignore_ascii_case(scheme.as_bytes())
                        && matches!(bytes[s_end], b' ' | b'\t')
                    {
                        is_digest = scheme.eq_ignore_ascii_case("Digest");
                        j = skip_hws(bytes, s_end);
                        break;
                    }
                }
            }

            out.push_str(&input[i..j]);

            let val_end = if let Some(q) = quote {
                let mut p = j;
                while p < len {
                    let b = bytes[p];
                    if b == b'\\' && p + 1 < len {
                        let next_len = input[p + 1..].chars().next().map_or(1, char::len_utf8);
                        p += 1 + next_len;
                        continue;
                    }
                    if b == q || b == b'\r' || b == b'\n' {
                        break;
                    }
                    p += input[p..].chars().next().map_or(1, char::len_utf8);
                }
                p
            } else if is_digest {
                let rel = input[j..].find(['\r', '\n', '}', ']']).unwrap_or(len - j);
                j + rel
            } else if key.eq_ignore_ascii_case("cookie") || key.eq_ignore_ascii_case("set-cookie") {
                let rel = input[j..]
                    .find(['\r', '\n', '}', ')', ']'])
                    .unwrap_or(len - j);
                j + rel
            } else {
                let rel = input[j..]
                    .find(|c: char| {
                        c.is_whitespace()
                            || matches!(c, '&' | '"' | '\'' | ',' | ';' | '}' | ')' | ']')
                    })
                    .unwrap_or(len - j);
                j + rel
            };

            if val_end > j {
                out.push_str("***");
            }
            i = val_end;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn parse_ipv4_at(bytes: &[u8], start: usize) -> Option<([u8; 4], usize)> {
    let mut idx = start;
    let mut octets = [0u8; 4];
    for (part, slot) in octets.iter_mut().enumerate() {
        let digit_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() && idx - digit_start < 3 {
            idx += 1;
        }
        if idx == digit_start {
            return None;
        }
        let val = std::str::from_utf8(&bytes[digit_start..idx])
            .ok()?
            .parse::<u8>()
            .ok()?;
        *slot = val;
        if part < 3 {
            if idx >= bytes.len() || bytes[idx] != b'.' {
                return None;
            }
            idx += 1;
        }
    }
    Some((octets, idx))
}

fn is_redactable_ipv4([a, b, c, d]: [u8; 4]) -> Option<&'static str> {
    // Preserve loopback, unspecified, mDNS multicast (224.0.0.251), and broadcast.
    if a == 0
        || a == 127
        || (a == 224 && b == 0 && c == 0 && d == 251)
        || (a == 255 && b == 255 && c == 255 && d == 255)
    {
        return None;
    }
    if (a == 192 && b == 168)
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
    {
        return Some("[LAN_IP]");
    }
    if a == 100 && (64..=127).contains(&b) {
        return Some("[CGNAT_IP]");
    }
    // Redact public IPv4 addresses (F-L10), preserving RFC 3927 link-local 169.254.0.0/16.
    if (1..=223).contains(&a) && !(a == 169 && b == 254) {
        return Some("[PUBLIC_IP]");
    }
    None
}

fn redact_private_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.');
        if prev_ok
            && bytes[i].is_ascii_digit()
            && let Some((octets, end)) = parse_ipv4_at(bytes, i)
            && let Some(tag) = is_redactable_ipv4(octets)
        {
            let next_ok = if end >= len {
                true
            } else if bytes[end].is_ascii_digit() {
                false
            } else if bytes[end] == b'.' {
                !(end + 1 < len && bytes[end + 1].is_ascii_digit())
            } else {
                true
            };
            if next_ok {
                out.push_str(tag);
                i = end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_ipv6_addresses(input: &str) -> String {
    use std::net::Ipv6Addr;
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let prev_ok = if i == 0 {
            true
        } else {
            let prev = bytes[i - 1];
            if prev.is_ascii_alphanumeric() || prev == b'.' {
                false
            } else if prev == b':' {
                i < 2 || bytes[i - 2] != b':'
            } else {
                true
            }
        };
        if prev_ok && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
            let mut end = i;
            while end < len && (bytes[end].is_ascii_hexdigit() || matches!(bytes[end], b':' | b'.'))
            {
                end += 1;
            }
            while end > i && bytes[end - 1] == b'.' {
                end -= 1;
            }
            let mut cand_end = end;
            let mut valid = false;
            if let Ok(cand) = std::str::from_utf8(&bytes[i..cand_end])
                && cand.contains(':')
                && cand != "::"
            {
                if cand.parse::<Ipv6Addr>().is_ok() {
                    valid = true;
                } else if cand.ends_with(':') && !cand.ends_with("::") {
                    let trimmed = &cand[..cand.len() - 1];
                    if trimmed != "::" && trimmed.parse::<Ipv6Addr>().is_ok() {
                        cand_end -= 1;
                        valid = true;
                    }
                }
            }
            if valid {
                let mut total_end = cand_end;
                if total_end < len && bytes[total_end] == b'%' {
                    let zstart = total_end + 1;
                    let mut zend = zstart;
                    while zend < len
                        && (bytes[zend].is_ascii_alphanumeric()
                            || matches!(bytes[zend], b'_' | b'-'))
                    {
                        zend += 1;
                    }
                    if zend > zstart {
                        total_end = zend;
                    }
                }
                if total_end == len || !bytes[total_end].is_ascii_alphanumeric() {
                    out.push_str("[IPV6]");
                    i = total_end;
                    continue;
                }
            }
            out.push_str(&input[i..end]);
            i = end.max(i + 1);
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_mac_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let prev_ok =
            i == 0 || !(bytes[i - 1].is_ascii_hexdigit() || matches!(bytes[i - 1], b':' | b'-'));
        if prev_ok && i + 17 <= len {
            let sep = bytes[i + 2];
            let next_ok = i + 17 == len
                || !(bytes[i + 17].is_ascii_hexdigit() || matches!(bytes[i + 17], b':' | b'-'));
            if next_ok
                && matches!(sep, b':' | b'-')
                && [2, 5, 8, 11, 14].iter().all(|&off| bytes[i + off] == sep)
                && [0, 1, 3, 4, 6, 7, 9, 10, 12, 13, 15, 16]
                    .iter()
                    .all(|&off| bytes[i + off].is_ascii_hexdigit())
            {
                out.push_str("[MAC]");
                i += 17;
                continue;
            }
        }
        let dot_prev_ok = i == 0 || !(bytes[i - 1].is_ascii_hexdigit() || bytes[i - 1] == b'.');
        if dot_prev_ok && i + 14 <= len {
            let dot_next_ok =
                i + 14 == len || !(bytes[i + 14].is_ascii_hexdigit() || bytes[i + 14] == b'.');
            if dot_next_ok
                && bytes[i + 4] == b'.'
                && bytes[i + 9] == b'.'
                && [0, 1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13]
                    .iter()
                    .all(|&off| bytes[i + off].is_ascii_hexdigit())
            {
                out.push_str("[MAC]");
                i += 14;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn redact_emails(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let prev_ok = i == 0 || !is_email_local_byte(bytes[i - 1]);
        if prev_ok && bytes[i].is_ascii_alphanumeric() {
            let mut local_end = i;
            while local_end < len && is_email_local_byte(bytes[local_end]) {
                local_end += 1;
            }
            if local_end < len && bytes[local_end] == b'@' {
                let dom_start = local_end + 1;
                let mut dom_end = dom_start;
                while dom_end < len
                    && (bytes[dom_end].is_ascii_alphanumeric()
                        || matches!(bytes[dom_end], b'.' | b'-'))
                {
                    dom_end += 1;
                }
                while dom_end > dom_start && bytes[dom_end - 1] == b'.' {
                    dom_end -= 1;
                }
                let dom = &bytes[dom_start..dom_end];
                let dom_valid = !dom.is_empty()
                    && !dom.starts_with(b".")
                    && !dom.starts_with(b"-")
                    && !dom.ends_with(b"-")
                    && !dom.windows(2).any(|w| w == b"..")
                    && dom.iter().rposition(|&b| b == b'.').is_some_and(|dot| {
                        let tld = &dom[dot + 1..];
                        (2..=24).contains(&tld.len()) && tld.iter().all(|b| b.is_ascii_alphabetic())
                    })
                    && (dom_end == len
                        || !(bytes[dom_end].is_ascii_alphanumeric()
                            || matches!(bytes[dom_end], b'_' | b'-')));
                if dom_valid {
                    out.push_str("[EMAIL]");
                    i = dom_end;
                    continue;
                }
                out.push_str(&input[i..local_end + 1]);
                i = local_end + 1;
                continue;
            }
            out.push_str(&input[i..local_end]);
            i = local_end;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn read_tail_text(path: &Path, max_bytes: u64) -> (String, u64) {
    let Ok(mut file) = File::open(path) else {
        return (String::new(), 0);
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max_bytes {
        let _ = file.seek(SeekFrom::Start(len - max_bytes));
    }
    let mut buf = Vec::new();
    let _ = file.take(max_bytes).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    (text, len)
}

fn simple_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("UNIX {secs}")
}

fn clip_line(line: &str) -> String {
    let trimmed = line.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 140 {
        trimmed.to_string()
    } else {
        let head: String = chars[..139].iter().collect();
        format!("{head}…")
    }
}

/// Core pure parser (unit-testable without touching filesystem or OS tools).
pub fn analyze_log_text(
    text: &str,
    log_path: String,
    log_size_bytes: u64,
    env_notes: Vec<String>,
    extra_issues: Vec<DiagnosticIssue>,
) -> DiagnosticReport {
    let mut stats = LogStats::default();

    let mut ev_36018 = String::new();
    let mut tcp_rx_timeouts = 0usize;
    let mut ev_tcp_rx = String::new();
    let mut tcp_tx_timeouts = 0usize;
    let mut ev_tcp_tx = String::new();
    let mut mdns_empty = 0usize;
    let mut ev_mdns_empty = String::new();
    let mut auth_errs = 0usize;
    let mut ev_auth = String::new();
    let mut rejected = 0usize;
    let mut ev_reject = String::new();
    let mut net_changes = 0usize;
    let mut ev_net = String::new();
    let mut ev_disc = String::new();

    let mut failure_evidence = String::new();
    let mut association = [0usize; 4];
    let mut closed_tasks = 0;
    let mut closed_evidence = String::new();
    for line in text.lines() {
        stats.lines_scanned += 1;
        if line.contains("instant device discovered") || line.contains("发现设备：") {
            stats.discovered_events += 1;
        }
        if line.contains("Lyra 会话建立成功") || line.contains("Networking ready ->") {
            stats.sessions_connected += 1;
        }
        if line.contains("[mishare] task completed:") {
            stats.transfers_completed += 1;
        }
        if line.contains("MiShare send failed")
            || line.contains("MiShare receive failed")
            || line.contains("[mishare] task failed:")
            || line.contains("发送失败：")
            || line.contains("接收失败：")
        {
            stats.transfers_failed += 1;
            failure_evidence = clip_line(line);
            if line.contains("[mishare] task failed:")
                && line.contains("phone closed service channel")
            {
                closed_tasks += 1;
                closed_evidence = clip_line(line);
            }
        }
        // Clipboard sync lines emitted by daemon.rs (one count per line, so a line
        // matching several patterns is never double-counted):
        //   inbound text/image:  已同步来自 {peer} 的文本剪贴板。/ 的图片剪贴板。
        //   inbound files:       收到来自 {peer} 的 {count} 个剪贴板文件。
        //   outbound text/image: 已同步文本剪贴板至 {target}。/ 已同步图片剪贴板至 {target}。
        // The first/last patterns keep older log wordings countable.
        if line.contains("已同步来自对端的")
            || line.contains("的文本剪贴板")
            || line.contains("的图片剪贴板")
            || line.contains("个剪贴板文件")
            || line.contains("已同步文本剪贴板至")
            || line.contains("已同步图片剪贴板至")
            || line.contains("剪贴板至对端")
            || line.contains("ClipboardToast")
        {
            stats.clipboard_sync_count += 1;
        }
        if line.contains("reason=Some(36018)")
            || line.contains("reason=36018")
            || line.contains("MISHARE_P2P_CONFLICT")
        {
            stats.code_36018_count += 1;
            ev_36018 = clip_line(line);
        }
        if line.contains("timed out waiting for phone to connect MiExpress TCP")
            || line.contains("超时 (1000000)")
            || line.contains("code=1000000")
        {
            tcp_rx_timeouts += 1;
            stats.tcp_timeout_count += 1;
            ev_tcp_rx = clip_line(line);
        } else if line.contains("timed out connecting MiExpress TCP")
            || line.contains("MiExpress TCP write timed out")
            || line.contains("timed out waiting for phone MiExpress message")
        {
            tcp_tx_timeouts += 1;
            stats.tcp_timeout_count += 1;
            ev_tcp_tx = clip_line(line);
        }
        if line.contains("mDNS discovery finished without a peer") {
            mdns_empty += 1;
            ev_mdns_empty = clip_line(line);
        }
        if line.contains("inbound certificate auth missing")
            || line.contains("invalid account authentication")
            || line.contains("invalid DER signature")
            || line.contains("account authentication")
                && (line.contains("ERROR") || line.contains("fail") || line.contains("mismatch"))
        {
            auth_errs += 1;
            stats.auth_error_count += 1;
            ev_auth = clip_line(line);
        }
        if line.contains("rejected service")
            || line.contains("rejected file transfer")
            || line.contains("phone rejected")
        {
            rejected += 1;
            ev_reject = clip_line(line);
        }
        if line.contains("[session] SDK association timeout ") {
            let count = |prefix: &str| {
                line.split_whitespace()
                    .find_map(|t| t.strip_prefix(prefix)?.parse::<u32>().ok())
                    .unwrap_or(0)
            };
            let stage = if count("accepted_udp=") > 0 {
                3
            } else if count("unexpected_udp=") > 0 {
                2
            } else if count("malformed_udp=") > 0 {
                1
            } else {
                0
            };
            association[stage] += 1;
        }
        if line.contains("NetworkChanged") || line.contains("检测到网络变更") {
            net_changes += 1;
            ev_net = clip_line(line);
        }
        // daemon.rs logs one disconnect as two adjacent lines:
        //   WARN peer disconnected: {name} ({ip}:{port}): {reason}
        //   INFO ui: 设备 {name} 已断开：{reason}
        // Count the daemon line only; the 已断开 line is its UI echo and would
        // double-count (its reason may itself contain "Physical link timed out").
        if line.contains("peer disconnected:")
            || line.contains("active session disconnected")
            || (line.contains("Physical link timed out") && !line.contains("已断开："))
        {
            stats.disconnect_count += 1;
            ev_disc = clip_line(line);
        }
    }

    let mut issues = extra_issues;
    if closed_tasks > 0 {
        issues.push(DiagnosticIssue {
            severity: Severity::Error,
            title: "传输失败：手机关闭了服务通道".into(),
            count: closed_tasks,
            evidence: closed_evidence,
            cause: "任务完成前对端已关闭通道，仅凭此记录无法确定原因。".into(),
            suggestion: "请保持手机解锁并开启小米互传，重试发送小文件。若仍无弹窗，请反馈手机型号、系统版本及失败时间。".into(),
        });
    }

    if stats.code_36018_count > 0 {
        issues.push(DiagnosticIssue {
            severity: Severity::Error,
            title: "平板/手机 → 电脑接收被中止（错误码 36018）".into(),
            count: stats.code_36018_count,
            evidence: ev_36018,
            cause: "对端在认证完成后 5~36ms 内主动关闭了 pcmanager:miLyraShareTransfer（错误码 36018）。在 HyperOS 上常见于：电脑端未通过 PhysicalSync 声明 WifiCapabilities（v2.2.x 已自动检测本机 Wi-Fi 网卡并支持原生 P2P 接入）、电脑无可用 Wi-Fi 网卡/无线开关被关闭，或原版后台服务冲突。".into(),
            suggestion: format!(
                "1) 确认已升级至最新版本（当前 v{}）、在设置中开启「高速传输（Wi-Fi 直连）」并确认本机存在可用 Wi-Fi 网卡且无线开关已开启（若仅插有线以太网且无 Wi-Fi 网卡，部分 HyperOS 机型因未检测到 Wi-Fi 直连能力可能会立即返回 36018；有 Wi-Fi 时无需断开有线网，开启高速传输后软件会自动临时接入手机 5GHz SoftAP 并自动恢复原 Wi-Fi）；2) 确认已卸载/停用原版 micont_service 与 MiPcContinuityService；3) 若仍出现 36018，请点击下方「复制反馈报告」发送给我们。",
                env!("CARGO_PKG_VERSION")
            ),
        });
    }
    if tcp_rx_timeouts > 0 {
        issues.push(DiagnosticIssue {
            severity: Severity::Error,
            title: "入站 MiExpress 文件数据通道连接超时".into(),
            count: tcp_rx_timeouts,
            evidence: ev_tcp_rx,
            cause: "手机/平板无法连回电脑随机开放的 TCP 数据端口，通常是 Windows 防火墙/杀软拦截、对端开启代理/VPN，或路由器开启了 AP 隔离。".into(),
            suggestion: "在 Windows 防火墙中仅针对 mi-hyperconnect.exe 放行「专用网络 / 本地子网」入站连接；对端关闭代理或启用绕过局域网（192.168.0.0/16）。".into(),
        });
    }
    if tcp_tx_timeouts > 0 {
        issues.push(DiagnosticIssue {
            severity: Severity::Error,
            title: "电脑 → 手机/平板 发送连接超时".into(),
            count: tcp_tx_timeouts,
            evidence: ev_tcp_tx,
            cause: "电脑无法建立或维持与对端的 TCP 文件流连接，可能对端息屏锁屏、代理拦截局域网直连或对方尚未点击接收。".into(),
            suggestion: "保持对端亮屏解锁、关闭或绕过局域网代理，确认双方在同一网段后重试。".into(),
        });
    }
    if auth_errs > 0 {
        issues.push(DiagnosticIssue {
            severity: Severity::Error,
            title: "设备账号证书或身份认证失败".into(),
            count: auth_errs,
            evidence: ev_auth,
            cause: "本机缓存的对端证书不匹配，或双方未登录同一小米账号。".into(),
            suggestion: "在「① 账号登录」中退出并重新扫码登录；确保手机/平板使用同一小米账号。"
                .into(),
        });
    }
    if rejected > 0 {
        issues.push(DiagnosticIssue {
            severity: Severity::Warn,
            title: "对端拒绝了服务或文件传输请求".into(),
            count: rejected,
            evidence: ev_reject,
            cause: "对端可能未开启互传/剪贴板开关，或主动取消了本次接收。".into(),
            suggestion: "检查手机/平板系统设置中的「小米互传」与「跨设备剪贴板」开关。".into(),
        });
    }
    for (idx, (title, reason)) in [
        (
            "未收到 UDP 数据",
            "协商窗口内没有收到数据包，需核对手机是否发包、网络隔离和防火墙。",
        ),
        (
            "收到的 UDP 数据无法解析",
            "收到数据但传输层无法解析，需核对对端版本和网络路径。",
        ),
        (
            "UDP 来源与预期不符",
            "请核对多网卡、热点切换与代理路由，来源校验仍然生效。",
        ),
        (
            "已收到 UDP，但关联未完成",
            "已收到传输层可解析的数据，请核对双方版本和会话切换时间。",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if association[idx] > 0 {
            issues.push(DiagnosticIssue {
                severity: Severity::Warn,
                title: format!("媒体通道超时：{title}"),
                count: association[idx],
                evidence: String::new(),
                cause: reason.into(),
                suggestion: "在同一网络重试，并记录传输方向及高速传输开关状态。".into(),
            });
        }
    }
    if stats.transfers_failed > 0
        && association == [0; 4]
        && closed_tasks == 0
        && stats.code_36018_count == 0
        && tcp_rx_timeouts == 0
        && tcp_tx_timeouts == 0
        && auth_errs == 0
        && rejected == 0
    {
        issues.push(DiagnosticIssue {
            severity: Severity::Warn,
            title: "发现传输失败记录，原因待确认".into(),
            count: stats.transfers_failed,
            evidence: failure_evidence,
            cause: "未匹配已知故障。同一次失败可能产生多条日志。".into(),
            suggestion: "请在同一局域网内分别试发一个小文件，并记录失败方向和时间。".into(),
        });
    }
    if mdns_empty > 0 && stats.discovered_events == 0 {
        issues.push(DiagnosticIssue {
            severity: Severity::Warn,
            title: "mDNS 局域网未发现任何小米设备".into(),
            count: mdns_empty,
            evidence: ev_mdns_empty,
            cause: "局域网 UDP 5353 组播可能被防火墙/路由器拦截，或虚拟网卡/代理接管了默认网卡。".into(),
            suggestion: "确认电脑网络为「专用网络」，关闭 Clash/Mihomo TUN 或添加局域网绕过，确认对端开启互传与 WLAN。".into(),
        });
    }
    if stats.disconnect_count >= 2 {
        issues.push(DiagnosticIssue {
            severity: Severity::Warn,
            title: "设备连接出现多次断开重连".into(),
            count: stats.disconnect_count,
            evidence: ev_disc,
            cause: "对端息屏休眠、Wi-Fi 信号抖动或网络切换导致心跳超时。".into(),
            suggestion: "如在传输大文件期间发生，建议保持对端亮屏并靠近路由器。".into(),
        });
    }
    if net_changes >= 2 {
        issues.push(DiagnosticIssue {
            severity: Severity::Warn,
            title: "检测到多次本机网络变更".into(),
            count: net_changes,
            evidence: ev_net,
            cause: "切换 Wi-Fi / 以太网或开关代理 TUN 网卡触发了发现通道重置。".into(),
            suggestion: "若非主动切换网络，请检查代理软件是否频繁重建虚拟网卡。".into(),
        });
    }

    issues.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.count.cmp(&a.count))
    });
    let overall = issues
        .iter()
        .map(|i| i.severity)
        .max()
        .unwrap_or(Severity::Ok);

    DiagnosticReport {
        generated_at: simple_timestamp(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os_arch: format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
        log_path,
        log_size_bytes,
        overall,
        stats,
        env_notes,
        issues,
    }
}

fn read_role_log(
    logs_dir: &Path,
    role: &str,
    max_bytes: u64,
    backup_bytes: u64,
) -> (String, u64, bool) {
    let log_file = logs_dir.join(format!("{role}.log"));
    let backup_file = logs_dir.join(format!("{role}.log.1"));
    let exists = log_file.exists() || backup_file.exists();
    if !exists {
        return (String::new(), 0, false);
    }
    let (mut text, mut size) = read_tail_text(&log_file, max_bytes);
    if size < 4096 && backup_file.exists() {
        let (old_text, old_size) = read_tail_text(&backup_file, backup_bytes);
        if !old_text.is_empty() {
            text = if text.is_empty() {
                old_text
            } else {
                format!("{old_text}\n{text}")
            };
            size = size.saturating_add(old_size);
        }
    }
    let mut labeled = String::with_capacity(text.len());
    for line in text.lines() {
        if !line.trim().is_empty() {
            labeled.push('[');
            labeled.push_str(role);
            labeled.push_str("] ");
            labeled.push_str(line);
            labeled.push('\n');
        }
    }
    (labeled, size, true)
}

/// Inspect local log files plus lightweight read-only environment checks.
pub fn run_diagnostics(config: &AppConfig) -> DiagnosticReport {
    let logs_dir = paths::logs_dir();
    let mut text = String::new();
    let mut size = 0u64;
    let mut scanned_names = Vec::new();
    let mut scanned_summary = Vec::new();
    for (role, max_bytes, backup_bytes) in [
        ("daemon", MAX_READ_BYTES, 128 * 1024),
        ("ui", 128 * 1024, 64 * 1024),
        ("ui-send", 128 * 1024, 64 * 1024),
        ("ui-update", 128 * 1024, 64 * 1024),
        ("cli", 128 * 1024, 64 * 1024),
        ("app", 128 * 1024, 64 * 1024),
    ] {
        let (role_text, role_size, existed) =
            read_role_log(&logs_dir, role, max_bytes, backup_bytes);
        if existed {
            let fname = format!("{role}.log");
            scanned_names.push(fname.clone());
            scanned_summary.push(format!("{fname} ({} KB)", role_size / 1024));
            size = size.saturating_add(role_size);
            text.push_str(&role_text);
        }
    }
    let log_path_display = match scanned_names.as_slice() {
        [] => logs_dir.join("daemon.log").display().to_string(),
        [only] => logs_dir.join(only).display().to_string(),
        many => format!("{} ({})", logs_dir.display(), many.join(", ")),
    };

    let mut env_notes = Vec::new();
    let mut extra_issues = Vec::new();
    if !scanned_summary.is_empty() {
        env_notes.push(format!("已扫描日志源：{}", scanned_summary.join(" · ")));
    }

    // 1. Check receive directory
    if config.receive_dir.exists() {
        env_notes.push(format!(
            "接收目录正常存在：{}",
            config.receive_dir.display()
        ));
    } else {
        extra_issues.push(DiagnosticIssue {
            severity: Severity::Warn,
            title: "接收文件存储目录尚不存在".into(),
            count: 1,
            evidence: config.receive_dir.display().to_string(),
            cause: "自定义目录尚未创建或所在磁盘暂不可用。".into(),
            suggestion: "点击「打开目录」或重新选择一个有效且可写的文件夹。".into(),
        });
    }

    // 2. Check active IPv4 interfaces for proxy TUN / virtual adapters
    if let Ok(ifaces) = mi_core::discovery::interfaces() {
        let summary: Vec<String> = ifaces
            .iter()
            .map(|i| format!("{} ({})", i.name, i.address))
            .collect();
        env_notes.push(format!(
            "可用局域网网卡：{}",
            if summary.is_empty() {
                "未检测到".into()
            } else {
                summary.join(", ")
            }
        ));
    }
    if let Ok(all) = if_addrs::get_if_addrs() {
        let suspects: Vec<String> = all
            .into_iter()
            .filter_map(|iface| {
                let if_addrs::IfAddr::V4(v4) = iface.addr else {
                    return None;
                };
                let [a, b, ..] = v4.ip.octets();
                let lower = iface.name.to_ascii_lowercase();
                let is_tun = (a == 198 && (b == 18 || b == 19))
                    || lower.contains("clash")
                    || lower.contains("mihomo")
                    || lower.contains("wintun")
                    || lower.contains("sing-box")
                    || lower.contains("singbox")
                    || lower.contains("flclash")
                    || lower.contains("nekoray")
                    || lower.contains("verge")
                    || lower == "meta"
                    || lower.starts_with("meta ")
                    || lower.contains("vpn");
                is_tun.then(|| format!("{} ({})", iface.name, v4.ip))
            })
            .collect();
        if !suspects.is_empty() {
            env_notes.push(format!(
                "已检测到代理 / 虚拟 TUN 网卡（已自动启用物理网卡 IP_UNICAST_IF 绕过）：{}",
                suspects.join(", ")
            ));
        }
    }

    // 3. Windows-only checks: leftover official services + firewall rule + Explorer shell menus.
    #[cfg(target_os = "windows")]
    {
        let (ctx_ok, sendto_ok) = crate::shell_menu::registration_status();
        env_notes.push(format!(
            "资源管理器入口：经典右键={} · 发送到={}",
            if ctx_ok { "已注册" } else { "未注册" },
            if sendto_ok { "已注册" } else { "未注册" }
        ));
        if let Some(conflicts) = detect_official_services() {
            extra_issues.push(DiagnosticIssue {
                severity: Severity::Error,
                title: "检测到原版小米互联后台服务同时运行".into(),
                count: conflicts.len(),
                evidence: conflicts.join(", "),
                cause: "原版服务与本独立 Rust 版同时监听/应答互传请求时可能产生端口或会话冲突。"
                    .into(),
                suggestion:
                    "如需完全独立运行，请在系统服务中停用或卸载原版小米互联服务后再重启本程序。"
                        .into(),
            });
        } else {
            env_notes.push("原版小米互联服务冲突检查：未检测到残留运行".into());
        }
        match crate::firewall::inspect_windows_firewall_rules() {
            Some(fw) if !fw.blocking_rules.is_empty() => {
                extra_issues.push(DiagnosticIssue {
                    severity: Severity::Error,
                    title: "检测到 Windows 防火墙存在针对本程序的入站阻止（Block）规则".into(),
                    count: fw.blocking_rules.len(),
                    evidence: format!("阻止规则：{}", fw.blocking_rules.join(", ")),
                    cause: "Windows 防火墙的阻止（Block）规则优先级高于允许（Allow）规则，即使已配置放行，手机仍无法连接到电脑。".into(),
                    suggestion: "打开「高级安全 Windows Defender 防火墙 → 入站规则」，禁用或删除上述针对 mi-hyperconnect.exe 的阻止规则，再点击设置页「一键配置」。".into(),
                });
            }
            Some(fw) if fw.has_tcp_allow && fw.has_udp_allow => {
                env_notes.push("Windows 防火墙规则：已检测到当前程序的 TCP+UDP 入站放行规则".into())
            }
            Some(fw) => {
                let missing = match (fw.has_tcp_allow, fw.has_udp_allow) {
                    (false, false) => "TCP 与 UDP",
                    (false, true) => "TCP",
                    (true, false) => "UDP",
                    (true, true) => "",
                };
                extra_issues.push(DiagnosticIssue {
                    severity: Severity::Warn,
                    title: "未检测到当前程序的完整防火墙入站放行规则".into(),
                    count: 1,
                    evidence: format!("INetFwPolicy2 缺少当前可执行文件的 {missing} 入站 Allow 规则"),
                    cause: "若 Windows 防火墙启用且网络为默认拒绝入站，手机/平板向电脑发文件时可能超时或无法发现。".into(),
                    suggestion: "在「功能与设置」中点击「Windows 防火墙入站放行 → 一键配置」（仅放行本地子网 TCP/UDP，无需关闭全局防火墙）。".into(),
                });
            }
            None => {}
        }
    }

    let mut report = analyze_log_text(&text, log_path_display, size, env_notes, extra_issues);
    let recv_dir_str = config.receive_dir.display().to_string();
    let recv_opt = (!recv_dir_str.trim().is_empty()).then_some(recv_dir_str.as_str());
    let dev_opt = (!config.device_name.trim().is_empty()).then_some(config.device_name.as_str());
    report.log_path = redact_sensitive_with_context(&report.log_path, recv_opt, dev_opt);
    for note in &mut report.env_notes {
        *note = redact_sensitive_with_context(note, recv_opt, dev_opt);
    }
    for issue in &mut report.issues {
        if !issue.evidence.is_empty() {
            issue.evidence = redact_sensitive_with_context(&issue.evidence, recv_opt, dev_opt);
        }
    }
    report
}

#[cfg(target_os = "windows")]
fn system32_exe(exe_name: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("WINDIR").filter(|v| !v.is_empty()))
        .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
    std::path::PathBuf::from(root)
        .join("System32")
        .join(exe_name)
}

#[cfg(target_os = "windows")]
fn run_hidden_cmd(exe_name: &str, args: &[&str]) -> Option<String> {
    use std::{
        io::Read,
        os::windows::process::CommandExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    const TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut child = Command::new(system32_exe(exe_name))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;

    let mut stdout_pipe = child.stdout.take()?;
    // Drain stdout continuously on a worker thread so the child never blocks on a full pipe,
    // while capping retained memory to MAX_CAPTURE_BYTES.
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut chunk = [0u8; 8192];
        while let Ok(n) = stdout_pipe.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if out.len() < MAX_CAPTURE_BYTES {
                let keep = (MAX_CAPTURE_BYTES - out.len()).min(n);
                out.extend_from_slice(&chunk[..keep]);
            }
        }
        out
    });

    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    tracing::warn!("diagnostic command {exe_name} timed out after 5s; killed");
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };

    if !status.success() {
        return None;
    }
    let bytes = reader.join().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(target_os = "windows")]
fn detect_official_services() -> Option<Vec<String>> {
    let stdout = run_hidden_cmd("tasklist.exe", &["/FO", "CSV", "/NH"])?;
    let mut found = Vec::new();
    for name in [
        "micont_service.exe",
        "MiPcContinuityService.exe",
        "MiPcContinuity.exe",
    ] {
        if stdout
            .to_ascii_lowercase()
            .contains(&name.to_ascii_lowercase())
        {
            found.push(name.to_string());
        }
    }
    (!found.is_empty()).then_some(found)
}

#[cfg(test)]
fn parse_firewall_inbound_allow_rule(netsh_output: &str) -> bool {
    // Parse each rule block so disabled, outbound, or Block rules never count
    // as an active inbound Allow rule (L-01).
    let mut matches_app = false;
    let mut enabled = false;
    let mut inbound = false;
    let mut allow = false;
    let flush = |m: bool, e: bool, i: bool, a: bool| m && e && i && a;

    for raw in netsh_output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if flush(matches_app, enabled, inbound, allow) {
                return true;
            }
            matches_app = false;
            enabled = false;
            inbound = false;
            allow = false;
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("rule name:") || line.starts_with("规则名称:") {
            if flush(matches_app, enabled, inbound, allow) {
                return true;
            }
            matches_app = lower.contains("mi-hyperconnect") || lower.contains("mihyperconnect");
            enabled = false;
            inbound = false;
            allow = false;
        } else if lower.contains("mi-hyperconnect.exe") {
            matches_app = true;
        } else if lower.starts_with("enabled:") || line.starts_with("已启用:") {
            enabled = lower.contains("yes") || line.contains('是');
        } else if lower.starts_with("direction:") || line.starts_with("方向:") {
            inbound = lower.ends_with("in") || line.ends_with('入') || line.contains("入站");
        } else if lower.starts_with("action:") || line.starts_with("操作:") {
            allow = lower.contains("allow") || line.contains("允许");
        }
    }
    flush(matches_app, enabled, inbound, allow)
}

/// Synthetic preview report used by `--preview-step 4` so screenshots never leak personal logs.
pub fn demo_report() -> DiagnosticReport {
    let sample = "\
2026-12-20T14:08:40Z INFO mi_hyperconnect::daemon: mDNS instant device discovered: Xiaomi Pad (192.168.1.25:54626) via 192.168.1.10\n\
2026-12-20T14:08:41Z INFO ui: Lyra 会话建立成功：Xiaomi Pad (192.168.1.25)\n\
2026-12-20T14:10:22Z INFO mi_core::features::mishare: [mishare] task completed: files=1 bytes=65536\n\
2026-12-20T14:13:08Z INFO session: [session] inbound Close full=12345 service=pcmanager:miLyraShareTransfer phase=2 reason=Some(36018)\n\
2026-12-20T14:14:50Z INFO ui: 已同步来自对端的文本剪贴板。\n";
    analyze_log_text(
        sample,
        r"C:\Users\Demo\AppData\Local\aurum807\mi-hyperconnect-lite\data\logs\daemon.log".into(),
        18 * 1024,
        vec![
            "可用局域网网卡：以太网 (192.168.1.10)".into(),
            "原版小米互联服务冲突检查：未检测到残留运行".into(),
        ],
        Vec::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn association_timeout_distinguishes_network_stages() {
        let log = "[session] SDK association timeout accepted_udp=0 malformed_udp=0 unexpected_udp=0\n[session] SDK association timeout accepted_udp=2 malformed_udp=1 unexpected_udp=9";
        let report = analyze_log_text(log, "daemon.log".into(), 100, vec![], vec![]);
        assert!(report.issues.iter().any(|i| i.title.contains("未收到 UDP")));
        assert!(report.issues.iter().any(|i| i.title.contains("关联未完成")));
        assert_eq!(report.issues.len(), 2);
    }

    #[test]
    fn unknown_transfer_failure_survives_network_warnings() {
        let report = analyze_log_text(
            "NetworkChanged\nNetworkChanged\n[mishare] task failed: unknown",
            "daemon.log".into(),
            100,
            vec![],
            vec![],
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.title.contains("原因待确认") && i.count == 1)
        );
    }

    #[test]
    fn phone_close_only_counts_failed_tasks() {
        let log = "INFO phone closed service channel\nWARN [mishare] task failed: phone closed service channel";
        let report = analyze_log_text(log, "daemon.log".into(), 100, vec![], vec![]);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.title.contains("手机关闭") && i.count == 1)
        );
        assert!(!report.to_feedback_markdown().contains("未在近期日志"));
    }

    #[test]
    fn detects_36018_timeouts_and_success_counts() {
        let log = "\
2026-12-20T14:08:40Z INFO ui: 发现设备：Pad (192.168.5.18)
2026-12-20T14:08:40Z INFO ui: Lyra 会话建立成功：Pad (192.168.5.18)
2026-12-20T14:10:22Z INFO mi_core::features::mishare: [mishare] task completed: files=1 bytes=65536
2026-12-20T14:13:08Z INFO session: [session] inbound Close full=1 service=pcmanager:miLyraShareTransfer phase=2 reason=Some(36018)
2026-12-20T14:14:00Z ERROR ui: 接收失败：timed out waiting for phone to connect MiExpress TCP channel
2026-12-20T14:14:50Z INFO ui: 已同步来自对端的文本剪贴板。
";
        let report = analyze_log_text(log, "daemon.log".into(), 1024, vec![], vec![]);
        assert_eq!(report.overall, Severity::Error);
        assert_eq!(report.stats.discovered_events, 1);
        assert_eq!(report.stats.sessions_connected, 1);
        assert_eq!(report.stats.transfers_completed, 1);
        assert_eq!(report.stats.transfers_failed, 1);
        assert_eq!(report.stats.code_36018_count, 1);
        assert_eq!(report.stats.tcp_timeout_count, 1);
        assert_eq!(report.stats.clipboard_sync_count, 1);
        assert!(report.issues.iter().any(|i| i.title.contains("36018")));
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.title.contains("入站 MiExpress"))
        );
    }

    #[test]
    fn redacts_usernames_and_secrets_in_feedback_report() {
        let raw = r#"path=C:\Users\alice\AppData\Local\logs\daemon.log /home/bob/data token=secret999 {"auth":"topsecret123","serviceToken": "tokabc"} passToken=xyz"#;
        let masked = redact_sensitive(raw);
        assert!(!masked.contains("alice"));
        assert!(!masked.contains("bob"));
        assert!(!masked.contains("secret999"));
        assert!(!masked.contains("topsecret123"));
        assert!(!masked.contains("tokabc"));
        assert!(!masked.contains("xyz"));
        assert!(masked.contains(r"C:\Users\***\AppData"));
        assert!(masked.contains("/home/***/data"));
    }

    #[test]
    fn does_not_misread_million_byte_transfer_as_error_1000000() {
        let log = "2026-12-20T14:10:22Z INFO mi_core::features::mishare: [mishare] task completed: files=1 bytes=1000000\n";
        let report = analyze_log_text(log, "daemon.log".into(), 256, vec![], vec![]);
        assert_eq!(report.overall, Severity::Ok);
        assert_eq!(report.stats.tcp_timeout_count, 0);
        assert_eq!(report.stats.transfers_completed, 1);
    }

    #[test]
    fn clean_log_reports_ok_severity() {
        let log = "2026-12-20T14:10:22Z INFO mi_core::features::mishare: [mishare] task completed: files=1 bytes=65536\n";
        let report = analyze_log_text(log, "daemon.log".into(), 512, vec![], vec![]);
        assert_eq!(report.overall, Severity::Ok);
        assert!(report.issues.is_empty());
        assert_eq!(report.overall_label(), "未发现异常");
    }

    #[test]
    fn redacts_all_secret_keys_case_insensitively_and_avoids_false_positives() {
        let raw = concat!(
            "TOKEN=t1 AUTH: a2 ServiceToken:\"st3\" passToken=\"pt4\" ",
            "{\"cUserId\": \"u5\", \"SSECURITY\": \"ss6+/==\", \"Nonce\":\"n7\"} ",
            "PASSWORD=\"my pass 8\" api_key=k9 client-secret: s10 SID=id11 ",
            "Cookie: foo=bar; extra=secret12\n",
            "auth: Bearer eyJhbGci.sig SSID=HomeWifi author=bob monkey=1 inside=2 ",
            "mi_core::auth::verify",
        );
        let masked = redact_sensitive(raw);
        for leaked in [
            "t1",
            "a2",
            "st3",
            "pt4",
            "u5",
            "ss6+/==",
            "n7",
            "my pass 8",
            "k9",
            "s10",
            "id11",
            "secret12",
            "eyJhbGci.sig",
        ] {
            assert!(
                !masked.contains(leaked),
                "expected `{leaked}` to be redacted in: {masked}"
            );
        }
        assert!(masked.contains("auth: Bearer ***"), "got: {masked}");
        assert!(masked.contains("Cookie: ***"), "got: {masked}");
        assert!(masked.contains("SSID=HomeWifi"), "got: {masked}");
        assert!(masked.contains("author=bob"), "got: {masked}");
        assert!(masked.contains("monkey=1"), "got: {masked}");
        assert!(masked.contains("inside=2"), "got: {masked}");
        assert!(masked.contains("mi_core::auth::verify"), "got: {masked}");
    }

    #[test]
    fn redacts_private_ipv4_mac_and_email() {
        let raw = concat!(
            "lan=192.168.1.25:54626 ten=10.0.0.5 b1=172.16.0.1 b2=172.31.255.254 ",
            "tun1=198.18.0.1 tun2=198.19.255.1 dotend=10.2.3.4. ",
            "pub=8.8.8.8 low172=172.15.0.1 high172=172.32.0.1 ",
            "non198=198.17.0.1 non198b=198.20.0.1 winver=10.0.19045.5011 ",
            "not10=110.1.2.3 five=10.1.2.3.4 ",
            "mac1=aa:bb:cc:dd:ee:ff mac2=AA-BB-CC-DD-EE-FF ",
            "uuid=550e8400-e29b-41d4-a716-446655440000 longmac=00:11:22:33:44:55:66 ",
            "mail=alice.smith+dev@example.com mail2=bob@sub.domain.org. notmail=foo@bar",
        );
        let masked = redact_sensitive(raw);
        for leaked in [
            "192.168.1.25",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "198.18.0.1",
            "198.19.255.1",
            "10.2.3.4",
            "aa:bb:cc:dd:ee:ff",
            "AA-BB-CC-DD-EE-FF",
            "alice.smith+dev@example.com",
            "bob@sub.domain.org",
        ] {
            assert!(
                !masked.contains(leaked),
                "expected `{leaked}` to be redacted in: {masked}"
            );
        }
        assert!(masked.contains("[LAN_IP]:54626"), "got: {masked}");
        assert!(masked.contains("dotend=[LAN_IP]."), "got: {masked}");
        assert!(masked.contains("pub=[PUBLIC_IP]"), "got: {masked}");
        assert!(masked.contains("low172=[PUBLIC_IP]"), "got: {masked}");
        assert!(masked.contains("high172=[PUBLIC_IP]"), "got: {masked}");
        assert!(masked.contains("non198=[PUBLIC_IP]"), "got: {masked}");
        assert!(masked.contains("non198b=[PUBLIC_IP]"), "got: {masked}");
        assert!(masked.contains("winver=10.0.19045.5011"), "got: {masked}");
        assert!(masked.contains("not10=[PUBLIC_IP]"), "got: {masked}");
        assert!(masked.contains("five=10.1.2.3.4"), "got: {masked}");
        assert_eq!(
            redact_sensitive("cgnat=100.64.1.5 loop=127.0.0.1"),
            "cgnat=[CGNAT_IP] loop=127.0.0.1"
        );
        assert!(
            masked.contains("uuid=550e8400-e29b-41d4-a716-446655440000"),
            "got: {masked}"
        );
        assert!(
            masked.contains("longmac=00:11:22:33:44:55:66"),
            "got: {masked}"
        );
        assert!(masked.contains("mail2=[EMAIL]."), "got: {masked}");
        assert!(masked.contains("notmail=foo@bar"), "got: {masked}");
    }

    #[test]
    fn redacts_paths_case_insensitively_and_context_fields() {
        let raw = concat!(
            r"recv=D:\MyDrops\MiReceive alt=d:/mydrops/mireceive ",
            r"u1=C:\USERS\Carol\AppData u2=/Users/dave/Documents u3=/home/eve ",
            "dev=Alice-Laptop on PC: MiPcContinuity",
        );
        let masked = redact_sensitive_with_context(raw, Some(r"D:\MyDrops\MiReceive\"), Some("PC"));
        assert!(!masked.contains("MyDrops"), "got: {masked}");
        assert!(!masked.contains("mydrops"), "got: {masked}");
        assert!(!masked.contains("Carol"), "got: {masked}");
        assert!(!masked.contains("dave"), "got: {masked}");
        assert!(!masked.contains("eve"), "got: {masked}");
        assert!(masked.contains("on [DEVICE_NAME]:"), "got: {masked}");
        assert!(masked.contains("MiPcContinuity"), "got: {masked}");
        let masked_dev =
            redact_sensitive_with_context(raw, Some(r"D:\MyDrops\MiReceive"), Some("alice-laptop"));
        assert!(!masked_dev.contains("Alice-Laptop"), "got: {masked_dev}");
        assert!(masked_dev.contains("[DEVICE_NAME]"), "got: {masked_dev}");
        // Drive root must not be stripped down to "C:" and redact unrelated drive prefixes.
        let root_safe = redact_sensitive_with_context(r"C:\Temp\a.txt", Some(r"C:\"), None);
        assert!(root_safe.contains(r"C:\Temp\a.txt"), "got: {root_safe}");
    }

    #[test]
    fn markdown_sanitizes_backticks_newlines_and_includes_honest_disclaimer() {
        let issue = DiagnosticIssue {
            severity: Severity::Warn,
            title: "测试\n# 伪造标题".into(),
            count: 1,
            evidence: "bad `code`\n> injected 192.168.1.9".into(),
            cause: "cause".into(),
            suggestion: "sugg".into(),
        };
        let report = analyze_log_text(
            "",
            "C:\\Users\\alice\\logs\\daemon.log\n> injected".into(),
            10,
            vec!["note `x`\n## fake".into()],
            vec![issue],
        );
        let md = report.to_feedback_markdown();
        assert!(!md.contains("alice"));
        assert!(!md.contains("192.168.1.9"));
        assert!(!md.contains("\n# 伪造标题"));
        assert!(!md.contains("\n## fake"));
        assert!(!md.contains("\n> injected"));
        assert!(!md.contains("`code`"));
        assert!(!md.contains("v2.2.1"));
        assert!(md.contains("人工复核"));
    }

    #[test]
    fn reason_36018_report_has_no_stale_v221_text() {
        let log = "2026-12-22T10:00:00Z INFO session: reason=Some(36018)\n";
        let report = analyze_log_text(log, "daemon.log".into(), 64, vec![], vec![]);
        let md = report.to_feedback_markdown();
        assert!(!md.contains("v2.2.1"));
        assert!(md.contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn redacts_auth_headers_multi_segment_cookies_ipv6_and_dotted_mac() {
        let raw = concat!(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n",
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n",
            "X-Auth-Token: xtok123 access_token=at456 refresh_token=rt789\n",
            "passwd=pw1 pwd=pw2 apikey=ak1 api_key=ak2 api-key=ak3\n",
            "Cookie: a=1; serviceToken=2; cUserId=3\n",
            "cookie=x=1; serviceToken=tok_eq; cUserId=uid_eq\n",
            "Set-Cookie: sid=sc1; Path=/; HttpOnly; token=sc2\n",
            "v6a=fe80::1 v6b=fe80::1%eth0 v6c=2001:db8::1 v6d=fd12:3456::abcd ",
            "v6e=2001:0db8:85a3:0000:0000:8a2e:0370:7334 v6f=::ffff:192.168.1.1 ",
            "v6g=[fe80::1]:54626 ts=14:08:40 mod=mi_core::auth::verify\n",
            "dmac=aabb.ccdd.eeff upper=AABB.CCDD.EEFF notmac=1234.5678.90ab.cdef",
        );
        let masked = redact_sensitive(raw);
        for leaked in [
            "eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "dXNlcjpwYXNz",
            "xtok123",
            "at456",
            "rt789",
            "pw1",
            "pw2",
            "ak1",
            "ak2",
            "ak3",
            "a=1",
            "serviceToken=2",
            "cUserId=3",
            "x=1",
            "tok_eq",
            "uid_eq",
            "sid=sc1",
            "sc2",
            "fe80::1",
            "2001:db8::1",
            "fd12:3456::abcd",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "::ffff:192.168.1.1",
            "aabb.ccdd.eeff",
            "AABB.CCDD.EEFF",
        ] {
            assert!(
                !masked.contains(leaked),
                "expected `{leaked}` to be redacted in:\n{masked}"
            );
        }
        assert!(
            masked.contains("Authorization: Bearer ***"),
            "got:\n{masked}"
        );
        assert!(
            masked.contains("Proxy-Authorization: Basic ***"),
            "got:\n{masked}"
        );
        assert!(masked.contains("Cookie: ***"), "got:\n{masked}");
        assert!(masked.contains("cookie=***"), "got:\n{masked}");
        assert!(masked.contains("Set-Cookie: ***"), "got:\n{masked}");
        assert!(masked.contains("v6g=[[IPV6]]:54626"), "got:\n{masked}");
        assert!(masked.contains("ts=14:08:40"), "got:\n{masked}");
        assert!(
            masked.contains("mod=mi_core::auth::verify"),
            "got:\n{masked}"
        );
        assert!(
            masked.contains("notmac=1234.5678.90ab.cdef"),
            "got:\n{masked}"
        );
    }

    #[test]
    fn env_notes_markdown_is_sanitized_and_redacted() {
        let report = analyze_log_text(
            "",
            "daemon.log".into(),
            0,
            vec![
                "net `fe80::1`\n# spoof [click](https://evil.example) <script> Authorization: Bearer secretjwt aabb.ccdd.eeff"
                    .into(),
            ],
            vec![],
        );
        let md = report.to_feedback_markdown();
        assert!(!md.contains("`fe80::1`"), "got:\n{md}");
        assert!(!md.contains("fe80::1"), "got:\n{md}");
        assert!(!md.contains("\n# spoof"), "got:\n{md}");
        assert!(!md.contains("[click]"), "got:\n{md}");
        assert!(!md.contains("<script>"), "got:\n{md}");
        assert!(md.contains("\\[click\\]"), "got:\n{md}");
        assert!(md.contains("&lt;script&gt;"), "got:\n{md}");
        assert!(!md.contains("secretjwt"), "got:\n{md}");
        assert!(!md.contains("aabb.ccdd.eeff"), "got:\n{md}");
        assert!(md.contains("\\[IPV6\\]"), "got:\n{md}");
        assert!(md.contains("\\[MAC\\]"), "got:\n{md}");
    }

    #[test]
    fn redacts_multispace_auth_token_digest_quoted_cookie_and_labeled_ipv6() {
        let raw = concat!(
            "Authorization: Bearer   \teyJ.multi.space next=ok\n",
            "Authorization: Token tok_secret_42\n",
            "Authorization: Digest   username=\"alice\", nonce=\"n1\", response=\"r1\", opaque=\"o1\"\n",
            "Cookie: a=\"1\"; serviceToken=secret99\n",
            "src:fe80::1 id:2001:db8::1 a:fe80::1",
        );
        let masked = redact_sensitive(raw);
        for leaked in [
            "eyJ.multi.space",
            "tok_secret_42",
            "alice",
            "n1",
            "r1",
            "o1",
            "a=\"1\"",
            "secret99",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(
                !masked.contains(leaked),
                "expected `{leaked}` to be redacted in:\n{masked}"
            );
        }
        assert!(
            masked.contains("Authorization: Bearer   \t*** next=ok"),
            "got:\n{masked}"
        );
        assert!(
            masked.contains("Authorization: Token ***"),
            "got:\n{masked}"
        );
        assert!(
            masked.contains("Authorization: Digest   ***"),
            "got:\n{masked}"
        );
        assert!(masked.contains("Cookie: ***"), "got:\n{masked}");
        assert!(masked.contains("src:[IPV6]"), "got:\n{masked}");
        assert!(masked.contains("id:[IPV6]"), "got:\n{masked}");
    }

    #[test]
    fn redacts_mixed_separator_user_paths() {
        for raw in [
            r"a=C:/Users\John Smith/AppData\Local",
            r"b=C:\Users/John Smith\AppData\Local",
            r"c=/home\John Smith/data",
            r"d=\home/John Smith\data",
            r"e=C:/home\John Smith/data",
        ] {
            let masked = redact_sensitive(raw);
            assert!(!masked.contains("John"), "got: {masked}");
            assert!(!masked.contains("Smith"), "got: {masked}");
            assert!(masked.contains("***"), "got: {masked}");
        }
        let masked = redact_sensitive(r"a=C:/Users\John Smith/AppData\Local");
        assert!(
            masked.contains(r"C:/Users\***/AppData\Local"),
            "got: {masked}"
        );
    }

    #[test]
    fn redacts_terminal_user_paths_at_delimiters() {
        // No subdirectory after the username: line end, wrapping quotes and
        // comma/semicolon delimiters must still mask the whole multi-word name.
        for raw in [
            r"path=C:\Users\John Smith",
            "path=C:\\Users\\John Smith\nnext line",
            r#"path="C:\Users\John Smith" done"#,
            r"path='C:\Users\John Smith' done",
            r"path=C:\Users\John Smith, retry later",
            r"path=C:\Users\John Smith; retry later",
            r"path=(C:\Users\John Smith) done",
            "home=/home/John Smith",
        ] {
            let masked = redact_sensitive(raw);
            assert!(!masked.contains("John"), "got: {masked}");
            assert!(!masked.contains("Smith"), "got: {masked}");
            assert!(masked.contains("***"), "got: {masked}");
        }
        let masked = redact_sensitive(r"path=C:\Users\John Smith, retry later");
        assert!(masked.contains(", retry later"), "got: {masked}");
        let masked = redact_sensitive("path=C:\\Users\\John Smith\nnext line");
        assert!(masked.contains("\nnext line"), "got: {masked}");
    }

    #[test]
    fn redacts_usernames_with_apostrophe_parens_and_brackets() {
        for (raw, fragments) in [
            (r"a=C:\Users\O'Connor\AppData", &["O'Connor", "Connor"][..]),
            (r#"a="C:\Users\O'Connor""#, &["O'Connor", "Connor"][..]),
            (r"a='C:\Users\O'Connor'", &["O'Connor", "Connor"][..]),
            // Note: bare "User" is not a leak fragment here — it is a substring of
            // the preserved `\Users\` path marker itself. The full username and its
            // distinctive suffix must still be absent.
            (
                r"b=C:\Users\User (Work)\AppData",
                &["User (Work)", "(Work)", "Work"][..],
            ),
            (
                r#"b="C:\Users\User (Work)""#,
                &["User (Work)", "(Work)", "Work"][..],
            ),
            (r"c=C:\Users\User [1]\AppData", &["User [1]", "[1]"][..]),
            (r"c=C:\Users\User [1], done", &["User [1]", "[1]"][..]),
        ] {
            let masked = redact_sensitive(raw);
            for fragment in fragments {
                assert!(
                    !masked.contains(fragment),
                    "fragment `{fragment}` leaked in: {masked}"
                );
            }
            assert!(masked.contains("***"), "got: {masked}");
        }
        let masked = redact_sensitive(r"b=C:\Users\User (Work)\AppData");
        assert!(masked.contains(r"C:\Users\***\AppData"), "got: {masked}");
    }

    #[test]
    fn does_not_redact_plain_users_or_home_words_in_prose() {
        let prose = "Users are happy at home today; the Users folder and home page stay.";
        assert_eq!(redact_sensitive(prose), prose);
        // A single-word terminal username must not swallow following key=value text.
        let masked = redact_sensitive(r"u=/home/eve dev=Alice-Laptop on PC: MiPcContinuity");
        assert!(!masked.contains("eve"), "got: {masked}");
        assert!(masked.contains("dev=Alice-Laptop"), "got: {masked}");
        assert!(masked.contains("on PC: MiPcContinuity"), "got: {masked}");
    }

    #[test]
    fn counts_inbound_outbound_clipboard_and_daemon_disconnect() {
        // Verbatim daemon.rs log wordings, including the UI echo line that
        // accompanies each daemon disconnect line.
        let log = "\
2026-12-23T10:00:00Z INFO ui: 已同步来自 Xiaomi Pad 的文本剪贴板。
2026-12-23T10:00:01Z INFO ui: 已同步来自 Xiaomi Pad 的图片剪贴板。
2026-12-23T10:00:02Z INFO ui: 已同步文本剪贴板至 Xiaomi Pad。
2026-12-23T10:00:03Z INFO ui: 已同步图片剪贴板至 Xiaomi Pad。
2026-12-23T10:00:04Z INFO ui: 收到来自 Xiaomi Pad 的 3 个剪贴板文件。
2026-12-23T10:00:05Z WARN daemon: peer disconnected: Xiaomi Pad (192.168.1.25:54626): session closed
2026-12-23T10:00:05Z INFO ui: 设备 Xiaomi Pad 已断开：session closed
2026-12-23T10:00:06Z WARN daemon: peer disconnected: Xiaomi Phone (192.168.1.26:54626): Physical link timed out: peer offline
2026-12-23T10:00:06Z INFO ui: 设备 Xiaomi Phone 已断开：Physical link timed out: peer offline
";
        let report = analyze_log_text(log, "daemon.log".into(), 1024, vec![], vec![]);
        assert_eq!(report.stats.clipboard_sync_count, 5);
        assert_eq!(report.stats.disconnect_count, 2);
    }

    #[test]
    fn read_tail_text_respects_max_bytes_cap() {
        let dir = std::env::temp_dir().join(format!("mhc-tail-{}", uuid::Uuid::new_v4()));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let path = dir.join("big.log");
        assert!(std::fs::write(&path, "0123456789abcdef").is_ok());
        let (tail, len) = read_tail_text(&path, 6);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(len, 16);
        assert_eq!(tail, "abcdef");
    }

    #[test]
    fn read_role_log_labels_lines_with_source_role() {
        let dir = std::env::temp_dir().join(format!("mhc-diag-{}", uuid::Uuid::new_v4()));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        assert!(std::fs::write(dir.join("ui.log"), "INFO hello\n\nWARN oops\n").is_ok());
        let (labeled, size, existed) = read_role_log(&dir, "ui", 4096, 1024);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(existed);
        assert!(size > 0);
        assert!(labeled.contains("[ui] INFO hello\n"), "got:\n{labeled}");
        assert!(labeled.contains("[ui] WARN oops\n"), "got:\n{labeled}");
    }

    #[test]
    fn parse_firewall_inbound_allow_rule_checks_block_fields() {
        let disabled_or_block = "\
Rule Name:                            MiHyperConnectLite-Rust-TCP
Enabled:                              No
Direction:                            In
Action:                               Allow

Rule Name:                            MiHyperConnectLite-Rust-UDP
Enabled:                              Yes
Direction:                            In
Action:                               Block
";
        assert!(!parse_firewall_inbound_allow_rule(disabled_or_block));

        let valid_in_allow = "\
Rule Name:                            MiHyperConnectLite-Rust-TCP
Enabled:                              Yes
Direction:                            In
Action:                               Allow
";
        assert!(parse_firewall_inbound_allow_rule(valid_in_allow));
    }
}
