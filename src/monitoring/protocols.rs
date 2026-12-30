use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::security::privacy::{
    redact_http_header, redact_text_secrets, redact_url_query, sanitize_for_terminal,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DecodeConfidence {
    Confirmed,
    Partial,
    Inferred,
    Unsupported,
}

impl DecodeConfidence {
    pub fn label(self) -> &'static str {
        match self {
            DecodeConfidence::Confirmed => "Confirmed",
            DecodeConfidence::Partial => "Partial",
            DecodeConfidence::Inferred => "Inferred",
            DecodeConfidence::Unsupported => "Unsupported",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qtype_name: String,
    pub qclass: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: u16,
    pub rtype_name: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsMessageInfo {
    pub id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub rcode_name: String,
    pub truncated: bool,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
    pub confidence: DecodeConfidence,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpMetadata {
    pub is_request: bool,
    pub method: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub version: String,
    pub status_code: Option<u16>,
    pub reason: Option<String>,
    pub headers: Vec<(String, String)>,
    pub redacted_count: usize,
    pub confidence: DecodeConfidence,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsMetadata {
    pub record_type: String,
    pub tls_version: String,
    pub handshake_type: Option<String>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub cipher_suites_count: Option<usize>,
    pub confidence: DecodeConfidence,
}

pub fn dns_type_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        257 => "CAA",
        _ => "TYPE?",
    }
}

pub fn dns_rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

/// Bounds-checked DNS wire name decoder with compression pointer cycle guard.
/// Returns `(decoded_name, next_offset_after_field)`.
fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    const MAX_JUMPS: usize = 16;
    const MAX_NAME_LEN: usize = 253;

    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    loop {
        let len_byte = *msg.get(pos)?;
        if len_byte == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        // Compression pointer (top two bits = 11)
        if (len_byte & 0xC0) == 0xC0 {
            let b2 = *msg.get(pos + 1)?;
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (b2 as usize);
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            if ptr >= msg.len() || jumps >= MAX_JUMPS {
                return None;
            }
            jumps += 1;
            pos = ptr;
            continue;
        }
        // Reserved label type
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        let label_len = len_byte as usize;
        pos += 1;
        let label_end = pos.checked_add(label_len)?;
        let raw_label = msg.get(pos..label_end)?;
        total_len += label_len + 1;
        if total_len > MAX_NAME_LEN + 2 {
            return None;
        }
        let s = sanitize_for_terminal(&String::from_utf8_lossy(raw_label));
        labels.push(s);
        pos = label_end;
    }

    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    Some((name, end_pos.unwrap_or(pos)))
}

/// Decode a DNS message payload (UDP payload directly, or TCP payload after the
/// 2-byte length prefix).
pub fn parse_dns(payload: &[u8], redact: bool, reveal: bool) -> Option<DnsMessageInfo> {
    if payload.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;

    // Only accept standard query (0), IQUERY (1), STATUS (2) to reduce false positives
    if opcode > 2 {
        return None;
    }

    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if qdcount == 0 && ancount == 0 {
        return None;
    }
    if qdcount > 32 || ancount > 64 {
        return None;
    }

    let mut offset = 12usize;
    let mut partial = truncated;
    let mut questions = Vec::with_capacity(qdcount.min(8));

    for _ in 0..qdcount {
        let Some((name, next)) = read_dns_name(payload, offset) else {
            partial = true;
            break;
        };
        if next + 4 > payload.len() {
            partial = true;
            break;
        }
        let qtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
        let qclass = u16::from_be_bytes([payload[next + 2], payload[next + 3]]);
        questions.push(DnsQuestion {
            name,
            qtype,
            qtype_name: dns_type_name(qtype).to_string(),
            qclass,
        });
        offset = next + 4;
    }

    if questions.is_empty() {
        return None;
    }

    let mut answers = Vec::with_capacity(ancount.min(8));
    for _ in 0..ancount {
        let Some((name, next)) = read_dns_name(payload, offset) else {
            partial = true;
            break;
        };
        if next + 10 > payload.len() {
            partial = true;
            break;
        }
        let rtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
        let ttl = u32::from_be_bytes([
            payload[next + 4],
            payload[next + 5],
            payload[next + 6],
            payload[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([payload[next + 8], payload[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            partial = true;
            break;
        };
        let Some(rdata) = payload.get(rdata_start..rdata_end) else {
            partial = true;
            break;
        };

        let data = match rtype {
            1 if rdata.len() == 4 => {
                Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string()
            }
            28 if rdata.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                Ipv6Addr::from(octets).to_string()
            }
            2 | 5 | 12 => read_dns_name(payload, rdata_start)
                .map(|(n, _)| n)
                .unwrap_or_else(|| format!("<{rdlen} bytes>")),
            15 if rdata.len() >= 3 => {
                let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                read_dns_name(payload, rdata_start + 2)
                    .map(|(n, _)| format!("{pref} {n}"))
                    .unwrap_or_else(|| format!("pref={pref} <{rdlen} bytes>"))
            }
            16 => {
                // Parse TXT character-strings, sanitize and redact obvious secrets
                let mut parts = Vec::new();
                let mut tpos = 0usize;
                while tpos < rdata.len() {
                    let slen = rdata[tpos] as usize;
                    tpos += 1;
                    if tpos + slen > rdata.len() {
                        break;
                    }
                    let txt = String::from_utf8_lossy(&rdata[tpos..tpos + slen]);
                    parts.push(redact_text_secrets(&txt, redact, reveal));
                    tpos += slen;
                }
                let joined = parts.join(" ");
                if joined.chars().count() > 80 {
                    let cut: String = joined.chars().take(77).collect();
                    format!("{cut}...")
                } else {
                    joined
                }
            }
            _ => format!("<{} bytes>", rdata.len()),
        };

        answers.push(DnsAnswer {
            name,
            rtype,
            rtype_name: dns_type_name(rtype).to_string(),
            ttl,
            data,
        });
        offset = rdata_end;
    }

    Some(DnsMessageInfo {
        id,
        is_response,
        rcode,
        rcode_name: dns_rcode_name(rcode).to_string(),
        truncated,
        questions,
        answers,
        confidence: if partial {
            DecodeConfidence::Partial
        } else {
            DecodeConfidence::Confirmed
        },
    })
}

const HTTP_METHODS: [&str; 9] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

/// Decode visible cleartext HTTP/1.x request or response metadata.
/// Sensitive headers and query values are redacted by default.
pub fn parse_http(payload: &[u8], redact: bool, reveal: bool) -> Option<HttpMetadata> {
    if payload.len() < 10 {
        return None;
    }
    let header_slice = &payload[..payload.len().min(2048)];
    // Reject obvious binary payloads early
    if header_slice.iter().take(16).any(|&b| b == 0 || (b < 0x09)) {
        return None;
    }
    let text = String::from_utf8_lossy(header_slice);
    let mut lines = text.split("\r\n");
    let first_line = lines.next()?;

    let mut is_request = false;
    let mut method = None;
    let mut path = None;
    let version;
    let mut status_code = None;
    let mut reason = None;
    let mut redacted_count = 0usize;

    if first_line.starts_with("HTTP/1.") {
        let mut parts = first_line.splitn(3, ' ');
        version = sanitize_for_terminal(parts.next()?);
        let code_str = parts.next()?;
        let code: u16 = code_str.parse().ok()?;
        if !(100..=599).contains(&code) {
            return None;
        }
        status_code = Some(code);
        reason = parts.next().map(sanitize_for_terminal);
    } else {
        let mut parts = first_line.splitn(3, ' ');
        let m = parts.next()?;
        if !HTTP_METHODS.contains(&m) {
            return None;
        }
        let target = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") {
            return None;
        }
        is_request = true;
        method = Some(m.to_string());
        let (safe_target, rcount) = redact_url_query(target, redact, reveal);
        path = Some(safe_target);
        redacted_count += rcount;
        version = sanitize_for_terminal(ver);
    }

    let mut host = None;
    let mut headers = Vec::new();
    let mut saw_end = false;
    for line in lines {
        if line.is_empty() {
            saw_end = true;
            break;
        }
        if headers.len() >= 16 {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = sanitize_for_terminal(k.trim());
            let (disp_val, was_redacted) = redact_http_header(&key, v.trim(), redact, reveal);
            if was_redacted {
                redacted_count += 1;
            }
            if key.eq_ignore_ascii_case("host") {
                host = Some(disp_val.clone());
            }
            headers.push((key, disp_val));
        }
    }

    Some(HttpMetadata {
        is_request,
        method,
        path,
        host,
        version,
        status_code,
        reason,
        headers,
        redacted_count,
        confidence: if saw_end {
            DecodeConfidence::Confirmed
        } else {
            DecodeConfidence::Partial
        },
    })
}

fn tls_version_label(major: u8, minor: u8) -> String {
    match (major, minor) {
        (3, 0) => "SSL 3.0".to_string(),
        (3, 1) => "TLS 1.0".to_string(),
        (3, 2) => "TLS 1.1".to_string(),
        (3, 3) => "TLS 1.2".to_string(),
        (3, 4) => "TLS 1.3".to_string(),
        _ => format!("TLS {major}.{minor}"),
    }
}

/// Safely decode visible TLS record & handshake metadata (SNI, ALPN, version)
/// without attempting decryption.
pub fn parse_tls(payload: &[u8]) -> Option<TlsMetadata> {
    if payload.len() < 5 {
        return None;
    }
    let content_type = payload[0];
    let rec_major = payload[1];
    let rec_minor = payload[2];
    if rec_major != 3 || rec_minor > 4 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if record_len == 0 || record_len > 18432 {
        return None;
    }

    let record_type = match content_type {
        20 => "ChangeCipherSpec",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application Data",
        _ => return None,
    }
    .to_string();

    let mut tls_version = tls_version_label(rec_major, rec_minor);
    let mut handshake_type = None;
    let mut sni = None;
    let mut alpn = Vec::new();
    let mut cipher_suites_count = None;
    let mut confidence = DecodeConfidence::Confirmed;

    if content_type == 22 && payload.len() >= 6 {
        let hs_type = payload[5];
        handshake_type = Some(
            match hs_type {
                1 => "ClientHello",
                2 => "ServerHello",
                4 => "NewSessionTicket",
                11 => "Certificate",
                16 => "ClientKeyExchange",
                20 => "Finished",
                _ => "HandshakeMessage",
            }
            .to_string(),
        );

        let hs_end = (5 + record_len).min(payload.len());
        if 5 + record_len > payload.len() {
            confidence = DecodeConfidence::Partial;
        }
        let body = payload.get(9..hs_end)?;

        if hs_type == 1 && body.len() >= 34 {
            // Legacy version (2) + random (32)
            tls_version = tls_version_label(body[0], body[1]);
            let mut pos = 34usize;
            // Session ID
            let sid_len = *body.get(pos)? as usize;
            pos = pos.checked_add(1 + sid_len)?;
            // Cipher suites
            let cs_hi = *body.get(pos)? as usize;
            let cs_lo = *body.get(pos + 1)? as usize;
            let cs_len = (cs_hi << 8) | cs_lo;
            cipher_suites_count = Some(cs_len / 2);
            pos = pos.checked_add(2 + cs_len)?;
            // Compression methods
            let comp_len = *body.get(pos)? as usize;
            pos = pos.checked_add(1 + comp_len)?;
            // Extensions
            if pos + 2 <= body.len() {
                let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                pos += 2;
                let ext_end = pos.saturating_add(ext_total).min(body.len());
                if pos.saturating_add(ext_total) > body.len() {
                    confidence = DecodeConfidence::Partial;
                }
                while pos + 4 <= ext_end {
                    let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
                    let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                    pos += 4;
                    let data_end = pos.saturating_add(elen).min(ext_end);
                    let edata = &body[pos..data_end];
                    match etype {
                        // Server Name Indication (SNI)
                        0x0000 if edata.len() >= 5 => {
                            let name_type = edata[2];
                            let name_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                            if name_type == 0 && 5 + name_len <= edata.len() {
                                let raw_sni = String::from_utf8_lossy(&edata[5..5 + name_len]);
                                sni = Some(sanitize_for_terminal(&raw_sni));
                            }
                        }
                        // ALPN
                        0x0010 if edata.len() >= 2 => {
                            let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                            let mut apos = 2usize;
                            let aend = (2 + list_len).min(edata.len());
                            while apos < aend && alpn.len() < 8 {
                                let plen = edata[apos] as usize;
                                apos += 1;
                                if apos + plen > aend {
                                    break;
                                }
                                let p = String::from_utf8_lossy(&edata[apos..apos + plen]);
                                alpn.push(sanitize_for_terminal(&p));
                                apos += plen;
                            }
                        }
                        // Supported versions (TLS 1.3 detection)
                        0x002b if edata.len() >= 3 => {
                            let vlen = edata[0] as usize;
                            let mut vpos = 1usize;
                            let vend = (1 + vlen).min(edata.len());
                            while vpos + 1 < vend {
                                if edata[vpos] == 3 && edata[vpos + 1] == 4 {
                                    tls_version = "TLS 1.3 (offered)".to_string();
                                    break;
                                }
                                vpos += 2;
                            }
                        }
                        _ => {}
                    }
                    pos = data_end;
                }
            }
        } else if hs_type == 2 && body.len() >= 34 {
            tls_version = tls_version_label(body[0], body[1]);
            let mut pos = 34usize;
            if let Some(&sid_len) = body.get(pos) {
                pos = pos.saturating_add(1 + sid_len as usize + 3); // sid + cipher(2) + comp(1)
                if pos + 2 <= body.len() {
                    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2;
                    let ext_end = pos.saturating_add(ext_total).min(body.len());
                    while pos + 4 <= ext_end {
                        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
                        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                        pos += 4;
                        let data_end = pos.saturating_add(elen).min(ext_end);
                        let edata = &body[pos..data_end];
                        if etype == 0x002b && edata.len() >= 2 {
                            tls_version = tls_version_label(edata[0], edata[1]);
                        }
                        pos = data_end;
                    }
                }
            }
        }
    }

    Some(TlsMetadata {
        record_type,
        tls_version,
        handshake_type,
        sni,
        alpn,
        cipher_suites_count,
        confidence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
        let mut buf = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        for label in domain.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // IN
        buf
    }

    #[test]
    fn test_dns_query_and_response() {
        let mut msg = build_dns_query("example.com", 1);
        let parsed = parse_dns(&msg, true, false).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert!(!parsed.is_response);
        assert_eq!(parsed.questions[0].name, "example.com");
        assert_eq!(parsed.questions[0].qtype_name, "A");
        assert_eq!(parsed.confidence, DecodeConfidence::Confirmed);

        // Turn into response with 1 A answer pointing back to offset 12
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[7] = 0x01; // ANCOUNT=1
        msg.extend_from_slice(&[0xC0, 0x0C]); // ptr to offset 12
        msg.extend_from_slice(&1u16.to_be_bytes()); // A
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
        msg.extend_from_slice(&[93, 184, 216, 34]);

        let resp = parse_dns(&msg, true, false).unwrap();
        assert!(resp.is_response);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].data, "93.184.216.34");
    }

    #[test]
    fn test_dns_compression_loop_protection() {
        // Self-referencing compression pointer at offset 12
        let msg = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns(&msg, true, false).is_none());
    }

    #[test]
    fn test_http_request_redacts_secrets() {
        let raw = b"GET /search?q=rust&token=secret123 HTTP/1.1\r\nHost: example.org\r\nAuthorization: Bearer abc\r\nUser-Agent: chaski\r\n\r\n";
        let meta = parse_http(raw, true, false).unwrap();
        assert!(meta.is_request);
        assert_eq!(meta.method.as_deref(), Some("GET"));
        assert_eq!(
            meta.path.as_deref(),
            Some("/search?q=rust&token=[REDACTED]")
        );
        assert_eq!(meta.host.as_deref(), Some("example.org"));
        assert!(meta.redacted_count >= 2);
        assert!(meta
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "[REDACTED]"));
    }

    #[test]
    fn test_tls_client_hello_sni() {
        let host = b"sentinel.example.com";
        let sni_entry_len = 1 + 2 + host.len();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&(0x0000u16).to_be_bytes());
        sni_ext.extend_from_slice(&((2 + sni_entry_len) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[3, 3]); // TLS 1.2 legacy
        hs_body.extend_from_slice(&[0u8; 32]); // random
        hs_body.push(0); // session id len
        hs_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hs_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hs_body.push(1); // compression len
        hs_body.push(0); // null compression
        hs_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&sni_ext);

        let mut rec = vec![22, 3, 1];
        let hs_total = 4 + hs_body.len();
        rec.extend_from_slice(&(hs_total as u16).to_be_bytes());
        rec.push(1); // ClientHello
        let len3 = hs_body.len();
        rec.push(((len3 >> 16) & 0xFF) as u8);
        rec.push(((len3 >> 8) & 0xFF) as u8);
        rec.push((len3 & 0xFF) as u8);
        rec.extend_from_slice(&hs_body);

        let parsed = parse_tls(&rec).unwrap();
        assert_eq!(parsed.handshake_type.as_deref(), Some("ClientHello"));
        assert_eq!(parsed.sni.as_deref(), Some("sentinel.example.com"));
        assert_eq!(parsed.cipher_suites_count, Some(1));
        assert_eq!(parsed.confidence, DecodeConfidence::Confirmed);
    }

    #[test]
    fn test_malformed_dns_http_tls_never_panic() {
        assert!(parse_dns(&[], true, false).is_none());
        assert!(parse_dns(&[0u8; 11], true, false).is_none());
        assert!(parse_http(b"", true, false).is_none());
        assert!(parse_http(b"\x00\x01\x02\x03HTTP/1.1 200 OK\r\n", true, false).is_none());
        assert!(parse_http(b"GET / HTTP/1.1\r\n", true, false).is_some());
        assert!(parse_tls(&[]).is_none());
        let trunc = parse_tls(&[22, 3, 1, 0, 10, 1, 0, 0, 2]).unwrap();
        assert_eq!(trunc.confidence, DecodeConfidence::Partial);
        assert!(trunc.sni.is_none());
        assert!(parse_tls(&[22, 3, 3, 0, 0]).is_none());
    }
}
