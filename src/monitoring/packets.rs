use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Local, TimeZone};
use etherparse::{LinkSlice, NetSlice, SlicedPacket, TransportSlice};
use serde::Serialize;

use crate::monitoring::protocols::{
    parse_dns, parse_http, parse_tls, DecodeConfidence, DnsMessageInfo, HttpMetadata, TlsMetadata,
};
use crate::security::privacy::sanitize_for_terminal;

pub const MAX_HEX_PREVIEW_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PacketDirection {
    Out,
    In,
    Local,
    Unknown,
}

impl PacketDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            PacketDirection::Out => "OUT",
            PacketDirection::In => "IN",
            PacketDirection::Local => "LOCAL",
            PacketDirection::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Layer2Info {
    pub link_type: String,
    pub src_mac: Option<String>,
    pub dst_mac: Option<String>,
    pub ethertype: Option<String>,
    pub vlan_id: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub enum NetworkInfo {
    Ipv4 {
        src: String,
        dst: String,
        ttl: u8,
        protocol: u8,
        total_len: u16,
    },
    Ipv6 {
        src: String,
        dst: String,
        hop_limit: u8,
        next_header: u8,
        payload_len: u16,
    },
    Arp {
        summary: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
}

impl TcpFlags {
    pub fn labels(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.syn {
            out.push("SYN");
        }
        if self.ack {
            out.push("ACK");
        }
        if self.fin {
            out.push("FIN");
        }
        if self.rst {
            out.push("RST");
        }
        if self.psh {
            out.push("PSH");
        }
        if self.urg {
            out.push("URG");
        }
        out
    }

    pub fn summary(self) -> String {
        let labels = self.labels();
        if labels.is_empty() {
            "NONE".to_string()
        } else {
            labels.join(", ")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum TransportInfo {
    Tcp {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        window: u16,
        flags: TcpFlags,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
        length: u16,
    },
    Icmp {
        icmp_type: u8,
        code: u8,
        description: String,
    },
    Icmpv6 {
        icmp_type: u8,
        code: u8,
        description: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub enum AppLayerInfo {
    None,
    Dns(DnsMessageInfo),
    Http(HttpMetadata),
    Tls(TlsMetadata),
    EncryptedOrOpaque { note: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedPacket {
    pub id: u64,
    pub timestamp_ms: i64,
    pub timestamp_str: String,
    pub interface: String,
    pub direction: PacketDirection,
    pub length: usize,
    pub captured_length: usize,
    pub truncated: bool,
    pub protocol: String,
    pub l2: Option<Layer2Info>,
    pub network: Option<NetworkInfo>,
    pub transport: Option<TransportInfo>,
    pub app: AppLayerInfo,
    pub src_addr: String,
    pub dst_addr: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub header_len: usize,
    pub payload_len: usize,
    pub payload_status: String,
    pub confidence: DecodeConfidence,
    pub summary: String,
    pub explanation: String,
    /// Bounded in-memory preview bytes only. Never persisted to disk.
    #[serde(skip_serializing)]
    pub hex_preview: Vec<u8>,
    pub notes: Vec<String>,
}

fn format_mac(bytes: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn icmpv4_description(icmp_type: u8, code: u8) -> &'static str {
    match (icmp_type, code) {
        (0, 0) => "Echo Reply (ping response)",
        (3, 0) => "Destination Network Unreachable",
        (3, 1) => "Destination Host Unreachable",
        (3, 3) => "Destination Port Unreachable",
        (3, _) => "Destination Unreachable",
        (5, _) => "Redirect",
        (8, 0) => "Echo Request (ping)",
        (11, 0) => "Time Exceeded (TTL expired)",
        (11, _) => "Time Exceeded",
        _ => "ICMP Message",
    }
}

fn icmpv6_description(icmp_type: u8, code: u8) -> &'static str {
    match (icmp_type, code) {
        (1, _) => "Destination Unreachable",
        (2, _) => "Packet Too Big",
        (3, _) => "Time Exceeded",
        (128, 0) => "Echo Request (ping6)",
        (129, 0) => "Echo Reply (ping6 response)",
        (133, 0) => "Router Solicitation",
        (134, 0) => "Router Advertisement",
        (135, 0) => "Neighbor Solicitation",
        (136, 0) => "Neighbor Advertisement",
        _ => "ICMPv6 Message",
    }
}

/// Cautious well-known port association (always phrased as "commonly associated with").
pub fn infer_service_hint(port: u16) -> Option<&'static str> {
    match port {
        22 => Some("SSH"),
        25 | 465 | 587 => Some("SMTP mail"),
        53 => Some("DNS"),
        67 | 68 => Some("DHCP"),
        80 | 8080 => Some("HTTP"),
        123 => Some("NTP time sync"),
        143 | 993 => Some("IMAP mail"),
        443 | 8443 => Some("HTTPS / TLS"),
        853 => Some("DNS-over-TLS"),
        5353 => Some("mDNS"),
        5355 => Some("LLMNR"),
        51820 => Some("WireGuard VPN"),
        _ => None,
    }
}

fn format_timestamp_hms(ts_ms: i64) -> String {
    let dt: Option<DateTime<Local>> = Local.timestamp_millis_opt(ts_ms).single();
    dt.map(|d| d.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "00:00:00.000".to_string())
}

fn classify_direction(
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    local_addrs: &HashSet<IpAddr>,
    sll_hint: Option<PacketDirection>,
) -> PacketDirection {
    if let (Some(s), Some(d)) = (src_ip, dst_ip) {
        if s.is_loopback() && d.is_loopback() {
            return PacketDirection::Local;
        }
        let s_local = local_addrs.contains(&s);
        let d_local = local_addrs.contains(&d);
        match (s_local, d_local) {
            (true, true) => return PacketDirection::Local,
            (true, false) => return PacketDirection::Out,
            (false, true) => return PacketDirection::In,
            (false, false) => {}
        }
    }
    if let Some(hint) = sll_hint {
        return hint;
    }
    PacketDirection::Unknown
}

fn parse_arp_summary(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 28 {
        return None;
    }
    let op = u16::from_be_bytes([bytes[6], bytes[7]]);
    let spa = Ipv4Addr::new(bytes[14], bytes[15], bytes[16], bytes[17]);
    let tpa = Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]);
    match op {
        1 => Some(format!("ARP Request: who has {tpa}? tell {spa}")),
        2 => Some(format!("ARP Reply: {spa} is at local link addr")),
        _ => Some(format!("ARP opcode {op} ({spa} -> {tpa})")),
    }
}

/// Strip outer link-layer header for supported libpcap linktypes (DLT_*).
/// Returns `(Option<Layer2Info>, Option<sll_direction_hint>, payload_slice, is_ip_only)`.
fn unwrap_link_layer(
    linktype: i32,
    raw: &[u8],
) -> (
    Option<Layer2Info>,
    Option<PacketDirection>,
    &[u8],
    bool,
    bool,
) {
    match linktype {
        // DLT_EN10MB (Ethernet)
        1 => (None, None, raw, false, false),
        // DLT_RAW (Raw IPv4 / IPv6)
        101 => (
            Some(Layer2Info {
                link_type: "Raw IP".to_string(),
                src_mac: None,
                dst_mac: None,
                ethertype: None,
                vlan_id: None,
            }),
            None,
            raw,
            true,
            false,
        ),
        // DLT_NULL (BSD loopback, 4-byte AF family header)
        0 if raw.len() >= 4 => (
            Some(Layer2Info {
                link_type: "Loopback (Null)".to_string(),
                src_mac: None,
                dst_mac: None,
                ethertype: None,
                vlan_id: None,
            }),
            Some(PacketDirection::Local),
            &raw[4..],
            true,
            false,
        ),
        // DLT_LINUX_SLL (Linux cooked v1, 16-byte header)
        113 if raw.len() >= 16 => {
            let pkt_type = u16::from_be_bytes([raw[0], raw[1]]);
            let proto = u16::from_be_bytes([raw[14], raw[15]]);
            let hint = match pkt_type {
                0 => Some(PacketDirection::In),
                4 => Some(PacketDirection::Out),
                _ => None,
            };
            let l2 = Layer2Info {
                link_type: "Linux SLL".to_string(),
                src_mac: None,
                dst_mac: None,
                ethertype: Some(format!("0x{proto:04x}")),
                vlan_id: None,
            };
            let is_ip = proto == 0x0800 || proto == 0x86DD;
            (Some(l2), hint, &raw[16..], is_ip, !is_ip)
        }
        // DLT_LINUX_SLL2 (Linux cooked v2, 20-byte header)
        276 if raw.len() >= 20 => {
            let proto = u16::from_be_bytes([raw[0], raw[1]]);
            let pkt_type = raw[10];
            let hint = match pkt_type {
                0 => Some(PacketDirection::In),
                4 => Some(PacketDirection::Out),
                _ => None,
            };
            let l2 = Layer2Info {
                link_type: "Linux SLL2".to_string(),
                src_mac: None,
                dst_mac: None,
                ethertype: Some(format!("0x{proto:04x}")),
                vlan_id: None,
            };
            let is_ip = proto == 0x0800 || proto == 0x86DD;
            (Some(l2), hint, &raw[20..], is_ip, !is_ip)
        }
        _ => (
            Some(Layer2Info {
                link_type: format!("LinkType {linktype}"),
                src_mac: None,
                dst_mac: None,
                ethertype: None,
                vlan_id: None,
            }),
            None,
            raw,
            false,
            true,
        ),
    }
}

/// Decode a captured frame into a structured `ParsedPacket` with human-readable
/// explanation, confidence classification, and bounded in-memory hex preview.
#[allow(clippy::too_many_arguments)]
pub fn decode_packet(
    linktype: i32,
    raw: &[u8],
    orig_len: u32,
    local_addrs: &HashSet<IpAddr>,
    interface: &str,
    id: u64,
    timestamp_ms: i64,
    redact: bool,
) -> ParsedPacket {
    let captured_length = raw.len();
    let length = (orig_len as usize).max(captured_length);
    let truncated = captured_length < length;
    let timestamp_str = format_timestamp_hms(timestamp_ms);
    let mut notes = Vec::new();
    if truncated {
        notes.push(format!(
            "Packet truncated during capture ({captured_length} of {length} bytes visible)."
        ));
    }

    let (mut l2_info, sll_hint, inner_bytes, is_ip_only, unsupported_l2) =
        unwrap_link_layer(linktype, raw);

    let sliced_opt = if unsupported_l2 {
        None
    } else if is_ip_only {
        SlicedPacket::from_ip(inner_bytes).ok()
    } else {
        SlicedPacket::from_ethernet(inner_bytes).ok()
    };

    let mut network = None;
    let mut transport = None;
    let mut app = AppLayerInfo::None;
    let mut src_ip: Option<IpAddr> = None;
    let mut dst_ip: Option<IpAddr> = None;
    let mut src_addr = "Unknown".to_string();
    let mut dst_addr = "Unknown".to_string();
    let mut src_port = None;
    let mut dst_port = None;
    let mut protocol = "OTHER".to_string();
    let mut confidence = DecodeConfidence::Unsupported;
    let mut app_payload: &[u8] = &[];
    let mut payload_len = 0usize;

    if let Some(sliced) = sliced_opt {
        if let Some(link) = sliced.link {
            let (link_type, eth_src, eth_dst, etype, vlan_id) = match link {
                LinkSlice::Ethernet2(h) => (
                    "Ethernet",
                    Some(format_mac(h.source())),
                    Some(format_mac(h.destination())),
                    Some(format!("0x{:04x}", h.ether_type().0)),
                    None,
                ),
                LinkSlice::LinuxSll(h) => (
                    "Linux SLL",
                    None,
                    None,
                    Some(format!("{:?}", h.protocol_type())),
                    None,
                ),
                LinkSlice::EtherPayload(p) => (
                    "Ethernet",
                    None,
                    None,
                    Some(format!("0x{:04x}", p.ether_type.0)),
                    None,
                ),
                LinkSlice::LinuxSllPayload(p) => (
                    "Linux SLL",
                    None,
                    None,
                    Some(format!("{:?}", p.protocol_type)),
                    None,
                ),
            };
            l2_info = Some(Layer2Info {
                link_type: link_type.to_string(),
                src_mac: eth_src,
                dst_mac: eth_dst,
                ethertype: etype,
                vlan_id,
            });
        }
        if let Some(vlan) = sliced.vlan {
            let vid = match vlan {
                etherparse::VlanSlice::SingleVlan(v) => v.vlan_identifier().value(),
                etherparse::VlanSlice::DoubleVlan(v) => v.inner().vlan_identifier().value(),
            };
            if let Some(ref mut l2) = l2_info {
                l2.vlan_id = Some(vid);
            }
        }

        match sliced.net {
            Some(NetSlice::Ipv4(ipv4)) => {
                let h = ipv4.header();
                let s = IpAddr::V4(h.source_addr());
                let d = IpAddr::V4(h.destination_addr());
                src_ip = Some(s);
                dst_ip = Some(d);
                src_addr = s.to_string();
                dst_addr = d.to_string();
                protocol = "IPv4".to_string();
                confidence = DecodeConfidence::Confirmed;
                network = Some(NetworkInfo::Ipv4 {
                    src: src_addr.clone(),
                    dst: dst_addr.clone(),
                    ttl: h.ttl(),
                    protocol: h.protocol().0,
                    total_len: h.total_len(),
                });
            }
            Some(NetSlice::Ipv6(ipv6)) => {
                let h = ipv6.header();
                let s = IpAddr::V6(h.source_addr());
                let d = IpAddr::V6(h.destination_addr());
                src_ip = Some(s);
                dst_ip = Some(d);
                src_addr = s.to_string();
                dst_addr = d.to_string();
                protocol = "IPv6".to_string();
                confidence = DecodeConfidence::Confirmed;
                network = Some(NetworkInfo::Ipv6 {
                    src: src_addr.clone(),
                    dst: dst_addr.clone(),
                    hop_limit: h.hop_limit(),
                    next_header: h.next_header().0,
                    payload_len: h.payload_length(),
                });
            }
            None => {
                // Check raw ARP over Ethernet if etherparse didn't classify it
                if linktype == 1
                    && inner_bytes.len() >= 14
                    && inner_bytes[12] == 0x08
                    && inner_bytes[13] == 0x06
                {
                    if let Some(summary) = parse_arp_summary(&inner_bytes[14..]) {
                        protocol = "ARP".to_string();
                        confidence = DecodeConfidence::Confirmed;
                        network = Some(NetworkInfo::Arp { summary });
                    }
                } else {
                    notes.push("Unsupported or non-IP network layer protocol.".to_string());
                }
            }
        }

        match sliced.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                let sp = tcp.source_port();
                let dp = tcp.destination_port();
                let flags = TcpFlags {
                    syn: tcp.syn(),
                    ack: tcp.ack(),
                    fin: tcp.fin(),
                    rst: tcp.rst(),
                    psh: tcp.psh(),
                    urg: tcp.urg(),
                };
                src_port = Some(sp);
                dst_port = Some(dp);
                protocol = "TCP".to_string();
                app_payload = tcp.payload();
                payload_len = app_payload.len();
                transport = Some(TransportInfo::Tcp {
                    src_port: sp,
                    dst_port: dp,
                    seq: tcp.sequence_number(),
                    ack: tcp.acknowledgment_number(),
                    window: tcp.window_size(),
                    flags,
                });
            }
            Some(TransportSlice::Udp(udp)) => {
                let sp = udp.source_port();
                let dp = udp.destination_port();
                src_port = Some(sp);
                dst_port = Some(dp);
                protocol = "UDP".to_string();
                app_payload = udp.payload();
                payload_len = app_payload.len();
                transport = Some(TransportInfo::Udp {
                    src_port: sp,
                    dst_port: dp,
                    length: udp.length(),
                });
            }
            Some(TransportSlice::Icmpv4(icmp)) => {
                let t = icmp.type_u8();
                let c = icmp.code_u8();
                protocol = "ICMP".to_string();
                app_payload = icmp.payload();
                payload_len = app_payload.len();
                transport = Some(TransportInfo::Icmp {
                    icmp_type: t,
                    code: c,
                    description: icmpv4_description(t, c).to_string(),
                });
            }
            Some(TransportSlice::Icmpv6(icmp6)) => {
                let t = icmp6.type_u8();
                let c = icmp6.code_u8();
                protocol = "ICMPv6".to_string();
                app_payload = icmp6.payload();
                payload_len = app_payload.len();
                transport = Some(TransportInfo::Icmpv6 {
                    icmp_type: t,
                    code: c,
                    description: icmpv6_description(t, c).to_string(),
                });
            }
            None => {}
        }
    } else if linktype == 1 && inner_bytes.len() >= 14 {
        let etype = u16::from_be_bytes([inner_bytes[12], inner_bytes[13]]);
        if etype == 0x0806 {
            if let Some(summary) = parse_arp_summary(&inner_bytes[14..]) {
                protocol = "ARP".to_string();
                confidence = DecodeConfidence::Confirmed;
                network = Some(NetworkInfo::Arp { summary });
            }
        } else {
            notes.push(format!(
                "Unsupported Ethernet payload (EtherType 0x{etype:04x})."
            ));
        }
    } else if unsupported_l2 {
        notes.push(format!(
            "Unsupported link-layer type {linktype}; raw preview only."
        ));
    } else {
        confidence = DecodeConfidence::Partial;
        notes.push("Packet headers could not be fully decoded.".to_string());
    }

    // Attempt safe L7 metadata decoding on TCP/UDP payloads
    let ports = (src_port, dst_port);
    if !app_payload.is_empty() {
        let is_dns_port = matches!(
            ports,
            (Some(53), _) | (_, Some(53)) | (Some(5353), _) | (_, Some(5353))
        );
        if protocol == "UDP" && is_dns_port {
            if let Some(dns) = parse_dns(app_payload, redact, false) {
                confidence = dns.confidence;
                protocol = "DNS".to_string();
                app = AppLayerInfo::Dns(dns);
            }
        } else if protocol == "TCP" && is_dns_port && app_payload.len() >= 14 {
            let tcp_dns_len = u16::from_be_bytes([app_payload[0], app_payload[1]]) as usize;
            if tcp_dns_len >= 12 && 2 + tcp_dns_len <= app_payload.len() {
                if let Some(dns) = parse_dns(&app_payload[2..2 + tcp_dns_len], redact, false) {
                    confidence = dns.confidence;
                    protocol = "DNS".to_string();
                    app = AppLayerInfo::Dns(dns);
                }
            }
        }

        if matches!(app, AppLayerInfo::None) && protocol == "TCP" {
            if let Some(tls) = parse_tls(app_payload) {
                confidence = tls.confidence;
                protocol = "TLS".to_string();
                app = AppLayerInfo::Tls(tls);
            } else if let Some(http) = parse_http(app_payload, redact, false) {
                confidence = http.confidence;
                protocol = "HTTP".to_string();
                app = AppLayerInfo::Http(http);
            } else if matches!(
                ports,
                (Some(443), _)
                    | (_, Some(443))
                    | (Some(8443), _)
                    | (_, Some(8443))
                    | (Some(853), _)
                    | (_, Some(853))
            ) {
                protocol = "TLS".to_string();
                confidence = DecodeConfidence::Inferred;
                notes.push(
                    "Port commonly carries encrypted TLS/HTTPS traffic; payload is not readable."
                        .to_string(),
                );
                app = AppLayerInfo::EncryptedOrOpaque {
                    note: "Likely encrypted TLS traffic (inferred from port); application content unavailable.".to_string(),
                };
            } else {
                app = AppLayerInfo::EncryptedOrOpaque {
                    note: "Application payload is opaque or binary; redacted by default."
                        .to_string(),
                };
            }
        } else if matches!(app, AppLayerInfo::None) && protocol == "UDP" {
            if matches!(ports, (Some(443), _) | (_, Some(443))) {
                notes.push(
                    "UDP port 443 is commonly associated with QUIC/HTTP3 (encrypted).".to_string(),
                );
                app = AppLayerInfo::EncryptedOrOpaque {
                    note: "Likely encrypted QUIC/HTTP3 traffic (inferred from port 443); payload unavailable.".to_string(),
                };
            } else {
                app = AppLayerInfo::EncryptedOrOpaque {
                    note: "UDP payload is not decoded for this port/protocol.".to_string(),
                };
            }
        }
    }

    if truncated && confidence == DecodeConfidence::Confirmed {
        confidence = DecodeConfidence::Partial;
    }

    let direction = classify_direction(src_ip, dst_ip, local_addrs, sll_hint);
    let header_len = captured_length.saturating_sub(payload_len);

    let (summary, explanation, payload_status) = build_human_description(
        direction,
        &protocol,
        &transport,
        &app,
        &network,
        &src_addr,
        &dst_addr,
        src_port,
        dst_port,
        payload_len,
    );

    let hex_preview = raw[..raw.len().min(MAX_HEX_PREVIEW_BYTES)].to_vec();

    ParsedPacket {
        id,
        timestamp_ms,
        timestamp_str,
        interface: sanitize_for_terminal(interface),
        direction,
        length,
        captured_length,
        truncated,
        protocol,
        l2: l2_info,
        network,
        transport,
        app,
        src_addr: sanitize_for_terminal(&src_addr),
        dst_addr: sanitize_for_terminal(&dst_addr),
        src_port,
        dst_port,
        header_len,
        payload_len,
        payload_status,
        confidence,
        summary: sanitize_for_terminal(&summary),
        explanation: sanitize_for_terminal(&explanation),
        hex_preview,
        notes,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_human_description(
    direction: PacketDirection,
    protocol: &str,
    transport: &Option<TransportInfo>,
    app: &AppLayerInfo,
    network: &Option<NetworkInfo>,
    src_addr: &str,
    dst_addr: &str,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    payload_len: usize,
) -> (String, String, String) {
    let dir_phrase = match direction {
        PacketDirection::Out => "Your machine sent",
        PacketDirection::In => "Your machine received",
        PacketDirection::Local => "Local loopback exchanged",
        PacketDirection::Unknown => "Observed",
    };

    match app {
        AppLayerInfo::Dns(dns) => {
            let q = dns
                .questions
                .first()
                .map(|q| format!("{} ({})", q.name, q.qtype_name))
                .unwrap_or_else(|| "unknown query".to_string());
            if dns.is_response {
                let ans = if dns.answers.is_empty() {
                    dns.rcode_name.clone()
                } else {
                    dns.answers
                        .iter()
                        .take(2)
                        .map(|a| a.data.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let summary = format!("DNS response {q} -> {ans}");
                let explanation = format!(
                    "{dir_phrase} a DNS response for {q} with status {}. Decoded answer metadata: {ans}.",
                    dns.rcode_name
                );
                return (
                    summary,
                    explanation,
                    "DNS metadata decoded (plaintext DNS)".to_string(),
                );
            }
            let summary = format!("DNS query {q}");
            let explanation = format!(
                "{dir_phrase} a DNS lookup asking for {q}. Standard unencrypted DNS reveals the queried domain name."
            );
            return (
                summary,
                explanation,
                "DNS query decoded (plaintext DNS)".to_string(),
            );
        }
        AppLayerInfo::Http(http) => {
            if http.is_request {
                let m = http.method.as_deref().unwrap_or("REQ");
                let p = http.path.as_deref().unwrap_or("/");
                let host = http.host.as_deref().unwrap_or(dst_addr);
                let summary = format!("HTTP {m} {host}{p}");
                let redact_note = if http.redacted_count > 0 {
                    format!(" ({} sensitive field(s) redacted)", http.redacted_count)
                } else {
                    String::new()
                };
                let explanation = format!(
                    "{dir_phrase} an unencrypted HTTP request ({m} {p}) to host {host}{redact_note}."
                );
                return (
                    summary,
                    explanation,
                    "Cleartext HTTP metadata decoded; sensitive headers redacted by default."
                        .to_string(),
                );
            }
            let code = http.status_code.unwrap_or(0);
            let reason = http.reason.as_deref().unwrap_or("");
            let summary = format!("HTTP {code} {reason}");
            let explanation =
                format!("{dir_phrase} an unencrypted HTTP response with status {code} {reason}.");
            return (
                summary,
                explanation,
                "Cleartext HTTP response metadata decoded; sensitive headers redacted.".to_string(),
            );
        }
        AppLayerInfo::Tls(tls) => {
            let hs = tls.handshake_type.as_deref().unwrap_or(&tls.record_type);
            let sni_txt = tls
                .sni
                .as_deref()
                .map(|s| format!(" SNI={s}"))
                .unwrap_or_default();
            let summary = format!("TLS {hs} ({}){sni_txt}", tls.tls_version);
            let explanation = if let Some(ref sni) = tls.sni {
                format!(
                    "{dir_phrase} a TLS {hs} ({}) indicating server name '{sni}'. Encrypted application data cannot be inspected.",
                    tls.tls_version
                )
            } else {
                format!(
                    "{dir_phrase} a TLS {hs} ({}). Encryption protects the application payload from inspection.",
                    tls.tls_version
                )
            };
            return (
                summary,
                explanation,
                "Encrypted TLS record — only unencrypted handshake metadata (if present) is visible."
                    .to_string(),
            );
        }
        _ => {}
    }

    match transport {
        Some(TransportInfo::Tcp {
            src_port: sp,
            dst_port: dp,
            flags,
            ..
        }) => {
            let fsum = flags.summary();
            let hint_port = if direction == PacketDirection::Out {
                *dp
            } else if direction == PacketDirection::In {
                *sp
            } else {
                (*dp).min(*sp)
            };
            let service_clause = infer_service_hint(hint_port)
                .map(|svc| format!(" Port {hint_port} is commonly associated with {svc}."))
                .unwrap_or_default();
            let summary = format!("{protocol} {src_addr}:{sp} -> {dst_addr}:{dp} [{fsum}]");
            let explanation = format!(
                "{dir_phrase} a TCP packet with flags [{fsum}] ({payload_len} payload bytes).{service_clause}"
            );
            let pstatus = if payload_len == 0 {
                "No application payload (control/header packet)".to_string()
            } else if let AppLayerInfo::EncryptedOrOpaque { note } = app {
                note.clone()
            } else {
                format!("{payload_len} payload bytes (redacted by default)")
            };
            (summary, explanation, pstatus)
        }
        Some(TransportInfo::Udp {
            src_port: sp,
            dst_port: dp,
            length,
        }) => {
            let hint_port = if direction == PacketDirection::Out {
                *dp
            } else if direction == PacketDirection::In {
                *sp
            } else {
                (*dp).min(*sp)
            };
            let service_clause = infer_service_hint(hint_port)
                .map(|svc| format!(" Port {hint_port} is commonly associated with {svc}."))
                .unwrap_or_default();
            let summary = format!("{protocol} {src_addr}:{sp} -> {dst_addr}:{dp} ({length} B)");
            let explanation = format!(
                "{dir_phrase} a UDP datagram ({length} bytes, {payload_len} payload bytes).{service_clause}"
            );
            let pstatus = if let AppLayerInfo::EncryptedOrOpaque { note } = app {
                note.clone()
            } else {
                format!("{payload_len} payload bytes")
            };
            (summary, explanation, pstatus)
        }
        Some(TransportInfo::Icmp {
            icmp_type,
            code,
            description,
        }) => (
            format!("ICMP {description} ({icmp_type}/{code})"),
            format!("{dir_phrase} an ICMP control message: {description} (type {icmp_type}, code {code})."),
            "ICMP metadata decoded".to_string(),
        ),
        Some(TransportInfo::Icmpv6 {
            icmp_type,
            code,
            description,
        }) => (
            format!("ICMPv6 {description} ({icmp_type}/{code})"),
            format!("{dir_phrase} an ICMPv6 control message: {description} (type {icmp_type}, code {code})."),
            "ICMPv6 metadata decoded".to_string(),
        ),
        None => {
            if let Some(NetworkInfo::Arp { summary }) = network {
                return (
                    summary.clone(),
                    format!("Observed link-layer address resolution: {summary}."),
                    "ARP header decoded".to_string(),
                );
            }
            let p_str = match (src_port, dst_port) {
                (Some(s), Some(d)) => format!("{src_addr}:{s} -> {dst_addr}:{d}"),
                _ => format!("{src_addr} -> {dst_addr}"),
            };
            (
                format!("{protocol} {p_str}"),
                format!("{dir_phrase} a {protocol} frame."),
                if payload_len == 0 {
                    "No decoded application payload".to_string()
                } else {
                    "Payload not decoded or unsupported".to_string()
                },
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn build_eth_ipv4_tcp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sp: u16,
        dp: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        // Ethernet header (14 bytes)
        buf.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]); // dst mac
        buf.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // src mac
        buf.extend_from_slice(&[0x08, 0x00]); // IPv4

        let total_len = (20 + 20 + payload.len()) as u16;
        // IPv4 header (20 bytes)
        buf.push(0x45);
        buf.push(0);
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&[0, 1, 0, 0]); // id, flags/frag
        buf.push(64); // ttl
        buf.push(6); // TCP
        buf.extend_from_slice(&[0, 0]); // checksum (unchecked)
        buf.extend_from_slice(&src_ip);
        buf.extend_from_slice(&dst_ip);

        // TCP header (20 bytes)
        buf.extend_from_slice(&sp.to_be_bytes());
        buf.extend_from_slice(&dp.to_be_bytes());
        buf.extend_from_slice(&100u32.to_be_bytes()); // seq
        buf.extend_from_slice(&0u32.to_be_bytes()); // ack
        buf.push(0x50); // data offset = 5 (20 bytes)
        buf.push(flags);
        buf.extend_from_slice(&64240u16.to_be_bytes()); // window
        buf.extend_from_slice(&[0, 0, 0, 0]); // cksum, urg
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_decode_ipv4_tcp_direction_out_in_local_unknown() {
        let mut locals = HashSet::new();
        locals.insert(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)));

        let out_raw =
            build_eth_ipv4_tcp([192, 168, 1, 20], [142, 250, 1, 1], 52144, 443, 0x18, b"");
        let p_out = decode_packet(
            1,
            &out_raw,
            out_raw.len() as u32,
            &locals,
            "eth0",
            1,
            1_700_000_000_000,
            true,
        );
        assert_eq!(p_out.direction, PacketDirection::Out);
        assert_eq!(p_out.protocol, "TCP");
        assert_eq!(p_out.dst_port, Some(443));
        assert!(p_out.explanation.contains("HTTPS"));

        let in_raw = build_eth_ipv4_tcp([142, 250, 1, 1], [192, 168, 1, 20], 443, 52144, 0x10, b"");
        let p_in = decode_packet(
            1,
            &in_raw,
            in_raw.len() as u32,
            &locals,
            "eth0",
            2,
            1_700_000_000_000,
            true,
        );
        assert_eq!(p_in.direction, PacketDirection::In);

        let lo_raw = build_eth_ipv4_tcp([127, 0, 0, 1], [127, 0, 0, 1], 5000, 8080, 0x02, b"");
        let p_lo = decode_packet(
            1,
            &lo_raw,
            lo_raw.len() as u32,
            &locals,
            "lo",
            3,
            1_700_000_000_000,
            true,
        );
        assert_eq!(p_lo.direction, PacketDirection::Local);

        let unk_raw = build_eth_ipv4_tcp([10, 0, 0, 5], [10, 0, 0, 6], 1234, 5678, 0x02, b"");
        let p_unk = decode_packet(
            1,
            &unk_raw,
            unk_raw.len() as u32,
            &locals,
            "eth0",
            4,
            1_700_000_000_000,
            true,
        );
        assert_eq!(p_unk.direction, PacketDirection::Unknown);
    }

    #[test]
    fn test_decode_truncated_and_invalid_packets() {
        let locals = HashSet::new();
        let short = [0x00u8, 0x01, 0x02];
        let p = decode_packet(1, &short, 100, &locals, "eth0", 1, 0, true);
        assert!(p.truncated);
        assert_ne!(p.confidence, DecodeConfidence::Confirmed);
    }

    #[test]
    fn test_decode_ipv6_udp_and_icmp() {
        let mut locals = HashSet::new();
        locals.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0; 12]);
        buf.extend_from_slice(&[0x86, 0xDD]); // IPv6
                                              // IPv6 header (40 bytes)
        buf.extend_from_slice(&[0x60, 0, 0, 0]);
        buf.extend_from_slice(&8u16.to_be_bytes()); // payload len (ICMPv6)
        buf.push(58); // ICMPv6
        buf.push(64); // hop limit
        buf.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        buf.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        // ICMPv6 Echo Request
        buf.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);

        let p = decode_packet(1, &buf, buf.len() as u32, &locals, "lo", 9, 0, true);
        assert_eq!(p.protocol, "ICMPv6");
        assert_eq!(p.direction, PacketDirection::Local);
        assert!(p.summary.contains("Echo Request"));
    }

    #[test]
    fn test_decode_linux_sll_direction_hint() {
        let locals = HashSet::new();
        // Linux SLL v1 header (16 bytes): pkt_type=4 (OUT), proto=0x0800 (IPv4)
        let mut raw = vec![0x00, 0x04, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00];
        // IPv4 header (20 bytes) + UDP (8 bytes)
        raw.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ]);
        raw.extend_from_slice(&[0xC0, 0x00, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00]);
        let p = decode_packet(113, &raw, raw.len() as u32, &locals, "eth0", 10, 0, true);
        assert_eq!(p.direction, PacketDirection::Out);
        assert_eq!(
            p.l2.as_ref().map(|l| l.link_type.as_str()),
            Some("Linux SLL")
        );
        assert_eq!(p.protocol, "UDP");
    }
}
