/// Sanitize untrusted strings (packet payloads, DNS labels, HTTP headers,
/// process names) before rendering to a terminal so malicious ANSI/CSI/OSC/DCS
/// escape sequences or bidi controls cannot hijack the user's terminal.
pub fn sanitize_for_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            // Strip ANSI escape sequences: ESC [ ... final, ESC ] ... BEL/ST, ESC P/X/^/_ ... ST
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('X') | Some('^') | Some('_') => {
                    chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            },
            // Strip C0 control characters (keep space)
            '\0'..='\x1f' | '\x7f' => {
                out.push('.');
            }
            // Strip C1 control characters (0x80..=0x9F)
            '\u{0080}'..='\u{009f}' => {
                out.push('.');
            }
            // Strip Unicode bidirectional override / isolate controls
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' => {
                out.push('.');
            }
            _ => out.push(ch),
        }
    }

    out
}

/// Convert a single byte into a safe printable ASCII character for hex dumps.
pub fn sanitize_ascii_byte(b: u8) -> char {
    if (0x20..=0x7e).contains(&b) {
        b as char
    } else {
        '.'
    }
}

/// Returns true if an HTTP header name commonly carries credentials, secrets,
/// session identifiers, or authentication tokens.
pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-access-token"
            | "x-session-token"
            | "x-amz-security-token"
            | "private-token"
            | "www-authenticate"
            | "proxy-authenticate"
    ) {
        return true;
    }
    [
        "secret",
        "token",
        "password",
        "passwd",
        "api-key",
        "apikey",
        "credential",
        "session",
        "bearer",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Redact sensitive HTTP header values unless the user has explicitly enabled a
/// temporary reveal. Returns `(display_value, was_redacted)`.
pub fn redact_http_header(name: &str, value: &str, redact: bool, reveal: bool) -> (String, bool) {
    let safe_val = sanitize_for_terminal(value);
    if redact && !reveal && is_sensitive_header(name) {
        ("[REDACTED]".to_string(), true)
    } else {
        (safe_val, false)
    }
}

/// Returns true if a URL query parameter key commonly carries sensitive data.
pub fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "auth"
            | "key"
            | "api_key"
            | "apikey"
            | "secret"
            | "password"
            | "passwd"
            | "pwd"
            | "code"
            | "session"
            | "sessionid"
            | "sid"
            | "sig"
            | "signature"
            | "x-amz-signature"
            | "x-amz-credential"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
}

/// Redact sensitive query parameter values in an HTTP request path/target.
/// Returns `(display_path, redacted_count)`.
pub fn redact_url_query(path: &str, redact: bool, reveal: bool) -> (String, usize) {
    let safe_path = sanitize_for_terminal(path);
    if !redact || reveal {
        return (safe_path, 0);
    }
    let Some((base, query)) = safe_path.split_once('?') else {
        return (safe_path, 0);
    };
    let mut redacted_count = 0usize;
    let mut rebuilt = Vec::new();
    for pair in query.split('&') {
        if let Some((k, _v)) = pair.split_once('=') {
            if is_sensitive_query_key(k) {
                rebuilt.push(format!("{k}=[REDACTED]"));
                redacted_count += 1;
            } else {
                rebuilt.push(pair.to_string());
            }
        } else {
            rebuilt.push(pair.to_string());
        }
    }
    (format!("{base}?{}", rebuilt.join("&")), redacted_count)
}

/// Partially mask an IP address when Privacy Mode is active while preserving
/// enough context to recognize loopback or rough network prefix.
pub fn mask_ip(ip: &str, privacy: bool) -> String {
    if !privacy {
        return sanitize_for_terminal(ip);
    }
    let trimmed = ip.trim();
    if trimmed == "127.0.0.1" || trimmed == "::1" || trimmed == "localhost" {
        return trimmed.to_string();
    }
    if let Some((a, rest)) = trimmed.split_once('.') {
        if let Some((b, _)) = rest.split_once('.') {
            return format!("{a}.{b}.x.x");
        }
    }
    if trimmed.contains(':') {
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() >= 2 {
            return format!("{}:{}:*::*", parts[0], parts[1]);
        }
    }
    "░░░.░░░.░░░.░░░".to_string()
}

/// Mask a MAC address when Privacy Mode is active.
pub fn mask_mac(mac: &str, privacy: bool) -> String {
    if !privacy {
        return sanitize_for_terminal(mac);
    }
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() == 6 {
        format!("{}:{}:{}:xx:xx:xx", parts[0], parts[1], parts[2])
    } else {
        "xx:xx:xx:xx:xx:xx".to_string()
    }
}

/// Format a bounded hex + ASCII representation of captured bytes.
/// When `redact && !reveal`, bytes at and after `header_len` (application payload)
/// are masked so sensitive payload data is not casually exposed in the UI.
pub fn format_hex_ascii(
    data: &[u8],
    header_len: usize,
    redact: bool,
    reveal: bool,
    max_bytes: usize,
) -> Vec<String> {
    let slice_len = data.len().min(max_bytes);
    let mut lines = Vec::new();
    let hide_payload = redact && !reveal;

    let mut offset = 0usize;
    while offset < slice_len {
        let end = (offset + 16).min(slice_len);
        let mut hex = String::with_capacity(48);
        let mut ascii = String::with_capacity(16);
        for i in 0..16 {
            if offset + i < end {
                let idx = offset + i;
                if hide_payload && idx >= header_len {
                    hex.push_str("** ");
                    ascii.push('*');
                } else {
                    let b = data[idx];
                    hex.push_str(&format!("{b:02x} "));
                    ascii.push(sanitize_ascii_byte(b));
                }
            } else {
                hex.push_str("   ");
            }
            if i == 7 {
                hex.push(' ');
            }
        }
        lines.push(format!("{offset:04x}  {hex} |{ascii}|"));
        offset += 16;
    }

    if data.len() > max_bytes {
        lines.push(format!(
            "... ({} more bytes omitted from in-memory preview)",
            data.len() - max_bytes
        ));
    } else if hide_payload && header_len < slice_len {
        lines.push(
            "(payload bytes redacted by default — press [V] for temporary reveal)".to_string(),
        );
    }

    lines
}

/// Sanitize a free-form payload preview (used only for explicit temporary reveal
/// or metadata strings), redacting obvious credential patterns when `redact && !reveal`.
pub fn redact_text_secrets(input: &str, redact: bool, reveal: bool) -> String {
    let clean = sanitize_for_terminal(input);
    if !redact || reveal {
        return clean;
    }
    let lower = clean.to_ascii_lowercase();
    if lower.contains("bearer ")
        || lower.contains("basic ")
        || lower.contains("password=")
        || lower.contains("passwd=")
        || lower.contains("api_key=")
        || lower.contains("apikey=")
        || lower.contains("secret=")
        || lower.contains("token=")
    {
        "[REDACTED: potential credential or token pattern]".to_string()
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_strips_ansi_and_controls() {
        let evil = "example.com\x1b[31;1mINJECTED\x1b[0m\x1b]0;title\x07\u{202e}txt\x00\x7f";
        let clean = sanitize_for_terminal(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\u{202e}'));
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\x7f'));
        assert!(clean.contains("example.com"));
        assert!(clean.contains("txt"));
    }

    #[test]
    fn test_redact_http_headers_and_query() {
        let (v, r) = redact_http_header("Authorization", "Bearer super-secret", true, false);
        assert_eq!(v, "[REDACTED]");
        assert!(r);

        let (v2, r2) = redact_http_header("Authorization", "Bearer super-secret", true, true);
        assert_eq!(v2, "Bearer super-secret");
        assert!(!r2);

        let (v3, r3) = redact_http_header("User-Agent", "curl/8.0", true, false);
        assert_eq!(v3, "curl/8.0");
        assert!(!r3);

        let (p, count) = redact_url_query("/api?foo=1&api_key=xyz&token=abc", true, false);
        assert_eq!(p, "/api?foo=1&api_key=[REDACTED]&token=[REDACTED]");
        assert_eq!(count, 2);

        let (p2, count2) = redact_url_query("/api?foo=1&api_key=xyz", true, true);
        assert_eq!(p2, "/api?foo=1&api_key=xyz");
        assert_eq!(count2, 0);
    }

    #[test]
    fn test_mask_ip_and_mac() {
        assert_eq!(mask_ip("142.250.180.14", true), "142.250.x.x");
        assert_eq!(mask_ip("127.0.0.1", true), "127.0.0.1");
        assert_eq!(mask_ip("::1", true), "::1");
        assert_eq!(mask_ip("2001:4860:4860::8888", true), "2001:4860:*::*");
        assert_eq!(mask_mac("aa:bb:cc:dd:ee:ff", true), "aa:bb:cc:xx:xx:xx");
        assert_eq!(mask_mac("aa:bb:cc:dd:ee:ff", false), "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn test_hex_dump_redacts_payload_by_default() {
        let data = b"HEADsecret1234";
        let redacted = format_hex_ascii(data, 4, true, false, 64);
        assert!(redacted[0].contains("**"));
        assert!(!redacted[0].contains("secret"));

        let revealed = format_hex_ascii(data, 4, true, true, 64);
        assert!(revealed[0].contains("secret"));
    }
}
