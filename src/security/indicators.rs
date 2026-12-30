use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use chrono::Local;
use serde::Serialize;

use crate::monitoring::connections::ConnectionEntry;
use crate::monitoring::packets::{PacketDirection, ParsedPacket, TransportInfo};
use crate::security::privacy::sanitize_for_terminal;

const MAX_INDICATORS: usize = 100;
const WINDOW_DURATION: Duration = Duration::from_secs(30);
const DEDUP_COOLDOWN: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    RepeatedConnectionAttempts,
    UnusualOutboundFrequency,
    RepeatedConnectionFailures,
    HighTrafficVolume,
    UnusualDnsFrequency,
    UncommonPort,
    UnexpectedListeningService,
    SuddenActivityChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IndicatorSeverity {
    Info,
    Notice,
    Watch,
}

impl IndicatorSeverity {
    pub fn label(self) -> &'static str {
        match self {
            IndicatorSeverity::Info => "INFO",
            IndicatorSeverity::Notice => "NOTICE",
            IndicatorSeverity::Watch => "WATCH",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityIndicator {
    pub id: u64,
    pub kind: IndicatorKind,
    pub severity: IndicatorSeverity,
    pub title: String,
    pub observation: String,
    pub why_it_matters: String,
    pub why_not_malicious: String,
    pub next_steps: String,
    pub timestamp_str: String,
    pub related_target: Option<String>,
    pub count: u64,
    pub assessment: String,
}

/// Commonly expected destination ports (used purely to flag uncommon ports for
/// user awareness — NOT a reputation or threat list).
fn is_common_port(port: u16) -> bool {
    matches!(
        port,
        20 | 21
            | 22
            | 25
            | 53
            | 67
            | 68
            | 80
            | 110
            | 123
            | 143
            | 161
            | 443
            | 465
            | 587
            | 853
            | 993
            | 995
            | 1194
            | 1900
            | 3478
            | 5222
            | 5228
            | 5353
            | 8080
            | 8443
            | 51820
    )
}

/// Commonly expected local listening ports on desktop/dev Linux hosts.
fn is_common_listen_port(port: u16) -> bool {
    matches!(port, 22 | 53 | 68 | 123 | 631 | 5353 | 5355)
}

/// Rolling-window analyzer producing explainable local-machine indicators.
/// Bounded memory; never phones home; never labels traffic malicious.
pub struct IndicatorEngine {
    next_id: u64,
    indicators: VecDeque<SecurityIndicator>,
    last_emitted: HashMap<(IndicatorKind, String), Instant>,
    syn_attempts: HashMap<String, VecDeque<Instant>>,
    rst_failures: HashMap<String, VecDeque<Instant>>,
    outbound_syns: VecDeque<Instant>,
    dns_queries: VecDeque<Instant>,
    window_bytes: VecDeque<(Instant, u64)>,
    prev_bytes_per_sec: f64,
    seen_listeners: HashSet<(String, u16)>,
    initialized_listeners: bool,
}

impl Default for IndicatorEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl IndicatorEngine {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            indicators: VecDeque::with_capacity(MAX_INDICATORS),
            last_emitted: HashMap::new(),
            syn_attempts: HashMap::new(),
            rst_failures: HashMap::new(),
            outbound_syns: VecDeque::new(),
            dns_queries: VecDeque::new(),
            window_bytes: VecDeque::new(),
            prev_bytes_per_sec: 0.0,
            seen_listeners: HashSet::new(),
            initialized_listeners: false,
        }
    }

    pub fn indicators(&self) -> Vec<SecurityIndicator> {
        self.indicators.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.indicators.len()
    }

    fn prune_times(q: &mut VecDeque<Instant>, now: Instant) {
        while let Some(&front) = q.front() {
            if now.duration_since(front) > WINDOW_DURATION {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        now: Instant,
        kind: IndicatorKind,
        severity: IndicatorSeverity,
        key: String,
        title: &str,
        observation: String,
        why_it_matters: &str,
        why_not_malicious: &str,
        next_steps: &str,
        related_target: Option<String>,
        count: u64,
    ) {
        let dedup_key = (kind, key);
        if let Some(&last) = self.last_emitted.get(&dedup_key) {
            if now.duration_since(last) < DEDUP_COOLDOWN {
                return;
            }
        }
        self.last_emitted.insert(dedup_key, now);

        // Bound dedup map size defensively
        if self.last_emitted.len() > 512 {
            self.last_emitted
                .retain(|_, t| now.duration_since(*t) < DEDUP_COOLDOWN * 2);
        }

        let indicator = SecurityIndicator {
            id: self.next_id,
            kind,
            severity,
            title: title.to_string(),
            observation: sanitize_for_terminal(&observation),
            why_it_matters: why_it_matters.to_string(),
            why_not_malicious: why_not_malicious.to_string(),
            next_steps: next_steps.to_string(),
            timestamp_str: Local::now().format("%H:%M:%S").to_string(),
            related_target: related_target.map(|s| sanitize_for_terminal(&s)),
            count,
            assessment: "This is an indicator based on local traffic patterns, not proof of malicious activity.".to_string(),
        };
        self.next_id += 1;
        if self.indicators.len() >= MAX_INDICATORS {
            self.indicators.pop_back();
        }
        self.indicators.push_front(indicator);
    }

    /// Inspect a single decoded packet and emit explainable indicators when thresholds trigger.
    pub fn observe_packet(&mut self, pkt: &ParsedPacket) {
        self.observe_packet_at(pkt, Instant::now());
    }

    pub fn observe_packet_at(&mut self, pkt: &ParsedPacket, now: Instant) {
        // Track rolling volume (ignore loopback for high-volume spike notice)
        if pkt.direction != PacketDirection::Local {
            self.window_bytes.push_back((now, pkt.length as u64));
            while let Some(&(t, _)) = self.window_bytes.front() {
                if now.duration_since(t) > WINDOW_DURATION {
                    self.window_bytes.pop_front();
                } else {
                    break;
                }
            }
            let total_bytes: u64 = self.window_bytes.iter().map(|(_, b)| *b).sum();
            let bps = total_bytes as f64 / WINDOW_DURATION.as_secs_f64();
            // Flag sustained >= 25 MB/s (200 Mbps) or sudden 10x jump above baseline (> 2 MB/s)
            if total_bytes > 250_000_000 {
                self.emit(
                    now,
                    IndicatorKind::HighTrafficVolume,
                    IndicatorSeverity::Notice,
                    "volume".to_string(),
                    "High Traffic Volume",
                    format!(
                        "Observed {:.1} MB across {} in the last {}s ({:.1} MB/s average).",
                        total_bytes as f64 / 1_000_000.0,
                        pkt.interface,
                        WINDOW_DURATION.as_secs(),
                        bps / 1_000_000.0
                    ),
                    "Unexpectedly large transfers can indicate runaway sync jobs, software downloads, streaming, or unintended data movement.",
                    "Video streaming, OS updates, backups, and speed tests routinely exceed this threshold.",
                    "Check active connections and processes in Couriers [2] to confirm which application is transferring data.",
                    Some(pkt.interface.clone()),
                    total_bytes,
                );
            } else if self.prev_bytes_per_sec > 200_000.0
                && bps > self.prev_bytes_per_sec * 10.0
                && bps > 2_000_000.0
            {
                self.emit(
                    now,
                    IndicatorKind::SuddenActivityChange,
                    IndicatorSeverity::Info,
                    "spike".to_string(),
                    "Sudden Change in Network Activity",
                    format!(
                        "Traffic rate jumped from {:.2} MB/s to {:.2} MB/s on {}.",
                        self.prev_bytes_per_sec / 1_000_000.0,
                        bps / 1_000_000.0,
                        pkt.interface
                    ),
                    "Sharp traffic shifts help highlight when a new background transfer or service became active.",
                    "Opening a web page, pulling code, or starting a download naturally creates brief spikes.",
                    "Review recent packets in The Scroll [3] and active apps in Couriers [2].",
                    Some(pkt.interface.clone()),
                    bps as u64,
                );
            }
            self.prev_bytes_per_sec = self.prev_bytes_per_sec * 0.9 + bps * 0.1;
        }

        // DNS query frequency
        if pkt.protocol == "DNS" && pkt.direction == PacketDirection::Out {
            self.dns_queries.push_back(now);
            Self::prune_times(&mut self.dns_queries, now);
            if self.dns_queries.len() >= 60 {
                let count = self.dns_queries.len() as u64;
                self.emit(
                    now,
                    IndicatorKind::UnusualDnsFrequency,
                    IndicatorSeverity::Notice,
                    "dns-rate".to_string(),
                    "Unusual DNS Query Frequency",
                    format!(
                        "Observed {count} outbound DNS packets within the last {} seconds.",
                        WINDOW_DURATION.as_secs()
                    ),
                    "A burst of DNS queries can indicate aggressive polling, misconfigured retry loops, or scripts enumerating domains.",
                    "Modern browsers loading media-heavy pages, package managers, or VPN/container startup can also trigger bursts.",
                    "Inspect recent DNS queries in Watchtower [1] or filter The Scroll [3] by 'dns'.",
                    Some("DNS".to_string()),
                    count,
                );
            }
        }

        // TCP-specific indicators
        if let Some(TransportInfo::Tcp {
            src_port,
            dst_port,
            flags,
            ..
        }) = pkt.transport
        {
            let is_syn_only = flags.syn && !flags.ack;
            if pkt.direction == PacketDirection::Out && is_syn_only {
                let target = format!("{}:{dst_port}", pkt.dst_addr);
                let q = self.syn_attempts.entry(target.clone()).or_default();
                q.push_back(now);
                Self::prune_times(q, now);
                let count = q.len() as u64;
                if count >= 6 {
                    self.emit(
                        now,
                        IndicatorKind::RepeatedConnectionAttempts,
                        IndicatorSeverity::Notice,
                        target.clone(),
                        "Repeated Connection Attempts",
                        format!(
                            "Your machine sent {count} TCP SYN attempts to {target} in {}s.",
                            WINDOW_DURATION.as_secs()
                        ),
                        "Repeated SYN packets to the same endpoint may mean a service is unreachable, firewalled, or retrying aggressively.",
                        "Temporary network drops, load-balancer failovers, or apps waiting for a local server to start cause the same pattern.",
                        "Check Couriers [2] for the owning process and verify whether the destination service should be running.",
                        Some(target.clone()),
                        count,
                    );
                }

                // Bound per-target map
                if self.syn_attempts.len() > 256 {
                    self.syn_attempts.retain(|_, v| {
                        Self::prune_times(v, now);
                        !v.is_empty()
                    });
                }

                self.outbound_syns.push_back(now);
                Self::prune_times(&mut self.outbound_syns, now);
                if self.outbound_syns.len() >= 80 {
                    let ocount = self.outbound_syns.len() as u64;
                    self.emit(
                        now,
                        IndicatorKind::UnusualOutboundFrequency,
                        IndicatorSeverity::Watch,
                        "outbound-syn".to_string(),
                        "Unusual Outbound Connection Frequency",
                        format!(
                            "Observed {ocount} outbound TCP connection attempts within {}s.",
                            WINDOW_DURATION.as_secs()
                        ),
                        "A sudden surge of new outbound connections may reflect a misconfigured background task, scanner, or unexpected process activity.",
                        "Browsers opening many tabs, torrent clients, build tools, or parallel API calls also open dozens of sockets quickly.",
                        "Inspect process names and remote addresses in Couriers [2] to verify the activity matches what you are running.",
                        Some(pkt.dst_addr.clone()),
                        ocount,
                    );
                }

                // Uncommon destination port (excluding ephemeral-to-local loopback noise)
                if pkt.direction == PacketDirection::Out
                    && dst_port < 49152
                    && !is_common_port(dst_port)
                    && !pkt.dst_addr.starts_with("127.")
                    && pkt.dst_addr != "::1"
                {
                    let target_key = format!("port-{dst_port}");
                    self.emit(
                        now,
                        IndicatorKind::UncommonPort,
                        IndicatorSeverity::Info,
                        target_key,
                        "Connection to Uncommon Port",
                        format!(
                            "Outbound TCP connection attempt from port {src_port} to {}:{} (not in the common desktop port list).",
                            pkt.dst_addr, dst_port
                        ),
                        "Applications usually talk on well-known ports (like 443, 80, 22, 53); uncommon ports can be worth confirming.",
                        "Self-hosted apps, gaming servers, databases, proxies, and corporate VPNs legitimately use non-standard ports.",
                        "Check Couriers [2] to see which local process opened the connection and whether you recognize the destination.",
                        Some(format!("{}:{dst_port}", pkt.dst_addr)),
                        1,
                    );
                }
            }

            // RST indicates refused/reset connections
            if flags.rst {
                let peer = if pkt.direction == PacketDirection::In {
                    format!("{}:{src_port}", pkt.src_addr)
                } else {
                    format!("{}:{dst_port}", pkt.dst_addr)
                };
                let q = self.rst_failures.entry(peer.clone()).or_default();
                q.push_back(now);
                Self::prune_times(q, now);
                let count = q.len() as u64;
                if count >= 6 {
                    self.emit(
                        now,
                        IndicatorKind::RepeatedConnectionFailures,
                        IndicatorSeverity::Notice,
                        peer.clone(),
                        "Repeated Connection Resets / Failures",
                        format!(
                            "Observed {count} TCP RST packets involving {peer} within {}s.",
                            WINDOW_DURATION.as_secs()
                        ),
                        "Frequent resets can indicate refused ports, firewall interference, stale sessions, or a crashing peer service.",
                        "Browsers and HTTP/2 clients also send RST packets when canceling downloads or closing idle connections.",
                        "Check whether the associated app is reporting errors and inspect packet details in The Scroll [3].",
                        Some(peer),
                        count,
                    );
                }
                if self.rst_failures.len() > 256 {
                    self.rst_failures.retain(|_, v| {
                        Self::prune_times(v, now);
                        !v.is_empty()
                    });
                }
            }
        }
    }

    /// Analyze `/proc/net` connection snapshots for newly appearing listening services
    /// and high outbound connection counts per process (works even without libpcap!).
    pub fn observe_connections(&mut self, conns: &[ConnectionEntry]) {
        self.observe_connections_at(conns, Instant::now());
    }

    pub fn observe_connections_at(&mut self, conns: &[ConnectionEntry], now: Instant) {
        let mut by_process: HashMap<String, usize> = HashMap::new();
        let mut current_listeners = HashSet::new();

        for c in conns {
            if c.state == "LISTEN" || c.direction == "LISTEN" {
                let key = (c.local_addr.clone(), c.local_port);
                let is_exposed =
                    c.local_addr == "0.0.0.0" || c.local_addr == "::" || c.local_addr == "::0";
                current_listeners.insert(key.clone());

                if self.initialized_listeners
                    && !self.seen_listeners.contains(&key)
                    && (is_exposed || !is_common_listen_port(c.local_port))
                {
                    let scope = if is_exposed {
                        "all interfaces"
                    } else {
                        "local interface"
                    };
                    self.emit(
                        now,
                        IndicatorKind::UnexpectedListeningService,
                        if is_exposed {
                            IndicatorSeverity::Watch
                        } else {
                            IndicatorSeverity::Info
                        },
                        format!("{}:{}", c.local_addr, c.local_port),
                        "New Listening Service Detected",
                        format!(
                            "Process '{}' opened a listening {} socket on {}:{} ({scope}).",
                            c.process, c.protocol, c.local_addr, c.local_port
                        ),
                        "Listening sockets allow other applications or hosts on reachable networks to connect to your machine.",
                        "Dev servers, databases, Docker containers, IDE tools, and desktop services routinely open temporary listeners.",
                        "Verify the process name and PID in Couriers [2] and confirm whether binding to all interfaces is intentional.",
                        Some(format!("{}:{}", c.local_addr, c.local_port)),
                        1,
                    );
                }
            } else if c.state == "ESTABLISHED"
                && c.direction != "LOCAL"
                && c.process != "Unavailable"
            {
                *by_process.entry(c.process.clone()).or_insert(0) += 1;
            }
        }

        for (proc_name, count) in by_process {
            if count >= 25 {
                self.emit(
                    now,
                    IndicatorKind::UnusualOutboundFrequency,
                    IndicatorSeverity::Notice,
                    format!("proc-{proc_name}"),
                    "High Active Connection Count",
                    format!(
                        "Process '{proc_name}' currently has {count} established non-local connections."
                    ),
                    "Unexpectedly high connection counts may point to background syncing, pooling, or unintended network activity.",
                    "Web browsers, IDEs, cloud-sync clients, and package managers often maintain 25+ concurrent sockets.",
                    "Filter Couriers [2] by this process name to review its remote addresses and ports.",
                    Some(proc_name),
                    count as u64,
                );
            }
        }

        self.seen_listeners = current_listeners;
        self.initialized_listeners = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitoring::packets::{AppLayerInfo, TcpFlags};
    use crate::monitoring::protocols::DecodeConfidence;

    fn sample_tcp_syn(dst: &str, dst_port: u16) -> ParsedPacket {
        ParsedPacket {
            id: 1,
            timestamp_ms: 0,
            timestamp_str: "00:00:00".to_string(),
            interface: "eth0".to_string(),
            direction: PacketDirection::Out,
            length: 74,
            captured_length: 74,
            truncated: false,
            protocol: "TCP".to_string(),
            l2: None,
            network: None,
            transport: Some(TransportInfo::Tcp {
                src_port: 50000,
                dst_port,
                seq: 1,
                ack: 0,
                window: 64240,
                flags: TcpFlags {
                    syn: true,
                    ack: false,
                    fin: false,
                    rst: false,
                    psh: false,
                    urg: false,
                },
            }),
            app: AppLayerInfo::None,
            src_addr: "192.168.1.20".to_string(),
            dst_addr: dst.to_string(),
            src_port: Some(50000),
            dst_port: Some(dst_port),
            header_len: 54,
            payload_len: 0,
            payload_status: "No application payload".to_string(),
            confidence: DecodeConfidence::Confirmed,
            summary: String::new(),
            explanation: String::new(),
            hex_preview: Vec::new(),
            notes: Vec::new(),
        }
    }

    #[test]
    fn test_repeated_syn_and_uncommon_port_indicators() {
        let mut engine = IndicatorEngine::new();
        let now = Instant::now();
        for i in 0..6 {
            let pkt = sample_tcp_syn("203.0.113.5", 4444);
            engine.observe_packet_at(&pkt, now + Duration::from_secs(i));
        }
        let list = engine.indicators();
        assert!(list.iter().any(|i| i.kind == IndicatorKind::UncommonPort));
        assert!(list
            .iter()
            .any(|i| i.kind == IndicatorKind::RepeatedConnectionAttempts));
        // Must never claim confirmed malice
        assert!(list.iter().all(|i| i.assessment.contains("not proof")));
    }

    #[test]
    fn test_new_listening_service_indicator() {
        let mut engine = IndicatorEngine::new();
        let now = Instant::now();
        // Baseline empty
        engine.observe_connections_at(&[], now);
        // New exposed listener appears
        let conn = ConnectionEntry {
            protocol: "TCP".to_string(),
            local_addr: "0.0.0.0".to_string(),
            local_port: 9090,
            remote_addr: "0.0.0.0".to_string(),
            remote_port: 0,
            state: "LISTEN".to_string(),
            direction: "LISTEN".to_string(),
            pid: Some(777),
            process: "test-srv".to_string(),
            inode: 10,
            tx_queue: 0,
            rx_queue: 0,
        };
        engine.observe_connections_at(&[conn], now + Duration::from_secs(1));
        assert!(engine
            .indicators()
            .iter()
            .any(|i| i.kind == IndicatorKind::UnexpectedListeningService));
    }
}
