pub mod capture;
pub mod connections;
pub mod interfaces;
pub mod packets;
pub mod protocols;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::monitoring::capture::{CaptureConfig, CaptureSession, CaptureStats};
use crate::monitoring::connections::{snapshot_connections, ConnectionEntry};
use crate::monitoring::interfaces::{
    discover_interfaces, pick_default_interface, read_interface_counters, NetworkInterface,
};
use crate::monitoring::packets::{AppLayerInfo, PacketDirection, ParsedPacket};
use crate::security::indicators::{IndicatorEngine, SecurityIndicator};

const MAX_DNS_EVENTS: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct DnsActivityEvent {
    pub packet_id: u64,
    pub timestamp_str: String,
    pub direction: PacketDirection,
    pub is_response: bool,
    pub query_name: String,
    pub query_type: String,
    pub response_summary: String,
    pub peer: String,
}

/// High-level monitoring orchestrator shared by the TUI and CLI.
/// Keeps all buffers strictly bounded and degrades gracefully when
/// packet capture permissions are unavailable.
pub struct MonitorEngine {
    selected_interface: String,
    interfaces: Vec<NetworkInterface>,
    capture: Option<CaptureSession>,
    capture_stats: CaptureStats,
    packets: VecDeque<ParsedPacket>,
    dns_events: VecDeque<DnsActivityEvent>,
    connections: Vec<ConnectionEntry>,
    protocol_counts: BTreeMap<String, u64>,
    inbound_bytes_total: u64,
    outbound_bytes_total: u64,
    local_packets_total: u64,
    unknown_packets_total: u64,
    rx_bytes_per_sec: f64,
    tx_bytes_per_sec: f64,
    last_counter_sample: Option<(Instant, u64, u64)>,
    last_conn_poll: Option<Instant>,
    indicators: IndicatorEngine,
    max_events: usize,
    redact_sensitive: Arc<AtomicBool>,
    paused: bool,
    rate_history_rx: VecDeque<f64>,
    rate_history_tx: VecDeque<f64>,
}

impl MonitorEngine {
    pub fn new(default_iface: Option<&str>, max_events: usize, redact_sensitive: bool) -> Self {
        let interfaces = discover_interfaces();
        let selected_interface = default_iface
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
            .map(|s| s.to_string())
            .or_else(|| pick_default_interface(&interfaces).map(|i| i.name.clone()))
            .unwrap_or_else(|| "lo".to_string());

        let mut engine = Self {
            selected_interface,
            interfaces,
            capture: None,
            capture_stats: CaptureStats::default(),
            packets: VecDeque::with_capacity(max_events.clamp(64, 5000)),
            dns_events: VecDeque::with_capacity(MAX_DNS_EVENTS),
            connections: Vec::new(),
            protocol_counts: BTreeMap::new(),
            inbound_bytes_total: 0,
            outbound_bytes_total: 0,
            local_packets_total: 0,
            unknown_packets_total: 0,
            rx_bytes_per_sec: 0.0,
            tx_bytes_per_sec: 0.0,
            last_counter_sample: None,
            last_conn_poll: None,
            indicators: IndicatorEngine::new(),
            max_events: max_events.clamp(50, 5000),
            redact_sensitive: Arc::new(AtomicBool::new(redact_sensitive)),
            paused: false,
            rate_history_rx: VecDeque::with_capacity(64),
            rate_history_tx: VecDeque::with_capacity(64),
        };
        engine.poll_system_state(true);
        engine
    }

    pub fn start_capture(
        &mut self,
        protocol_filter: Option<String>,
        host_filter: Option<String>,
    ) -> Result<(), String> {
        self.stop_capture();
        let cfg = CaptureConfig {
            interface: self.selected_interface.clone(),
            protocol_filter,
            host_filter,
            redact_sensitive: self.redact_sensitive.load(Ordering::Relaxed),
        };
        match CaptureSession::start(cfg, Arc::clone(&self.redact_sensitive)) {
            Ok(session) => {
                self.capture_stats = session.stats();
                self.capture = Some(session);
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                self.capture_stats = CaptureStats {
                    interface: self.selected_interface.clone(),
                    running: false,
                    permission_denied: matches!(
                        e,
                        crate::monitoring::capture::CaptureStartError::PermissionDenied(_)
                    ),
                    status_message: msg.clone(),
                    ..Default::default()
                };
                Err(msg)
            }
        }
    }

    pub fn stop_capture(&mut self) {
        if let Some(mut session) = self.capture.take() {
            session.stop();
            self.capture_stats = session.stats();
            self.capture_stats.running = false;
            self.capture_stats.status_message = format!("Stopped on {}", self.selected_interface);
        }
    }

    pub fn is_capturing(&self) -> bool {
        self.capture.as_ref().is_some_and(|c| c.stats().running)
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn selected_interface(&self) -> &str {
        &self.selected_interface
    }

    pub fn select_interface(&mut self, name: &str) {
        if self.selected_interface != name {
            let was_running = self.is_capturing();
            self.stop_capture();
            self.selected_interface = name.to_string();
            self.last_counter_sample = None;
            self.rx_bytes_per_sec = 0.0;
            self.tx_bytes_per_sec = 0.0;
            self.rate_history_rx.clear();
            self.rate_history_tx.clear();
            if was_running {
                let _ = self.start_capture(None, None);
            }
        }
    }

    pub fn refresh_interfaces(&mut self) {
        self.interfaces = discover_interfaces();
    }

    pub fn interfaces(&self) -> &[NetworkInterface] {
        &self.interfaces
    }

    pub fn packets(&self) -> &VecDeque<ParsedPacket> {
        &self.packets
    }

    pub fn dns_events(&self) -> &VecDeque<DnsActivityEvent> {
        &self.dns_events
    }

    pub fn connections(&self) -> &[ConnectionEntry] {
        &self.connections
    }

    pub fn indicators(&self) -> Vec<SecurityIndicator> {
        self.indicators.indicators()
    }

    pub fn protocol_counts(&self) -> &BTreeMap<String, u64> {
        &self.protocol_counts
    }

    pub fn capture_stats(&self) -> &CaptureStats {
        &self.capture_stats
    }

    pub fn rx_rate_bps(&self) -> f64 {
        self.rx_bytes_per_sec
    }

    pub fn tx_rate_bps(&self) -> f64 {
        self.tx_bytes_per_sec
    }

    pub fn rx_rate_history(&self) -> Vec<f64> {
        self.rate_history_rx.iter().copied().collect()
    }

    pub fn tx_rate_history(&self) -> Vec<f64> {
        self.rate_history_tx.iter().copied().collect()
    }

    pub fn direction_totals(&self) -> (u64, u64, u64, u64) {
        (
            self.inbound_bytes_total,
            self.outbound_bytes_total,
            self.local_packets_total,
            self.unknown_packets_total,
        )
    }

    /// Tick non-blocking packet draining + throttled `/sys/class/net` & `/proc/net` polling.
    pub fn tick(&mut self, conn_interval: Duration) {
        if let Some(ref session) = self.capture {
            self.capture_stats = session.stats();
            let batch = session.drain_packets(128);
            for pkt in batch {
                self.ingest_packet(pkt);
            }
        }

        let need_conn = self
            .last_conn_poll
            .is_none_or(|t| t.elapsed() >= conn_interval);
        if need_conn {
            self.poll_system_state(false);
        }
    }

    fn ingest_packet(&mut self, pkt: ParsedPacket) {
        *self
            .protocol_counts
            .entry(pkt.protocol.clone())
            .or_insert(0) += 1;
        match pkt.direction {
            PacketDirection::In => {
                self.inbound_bytes_total =
                    self.inbound_bytes_total.saturating_add(pkt.length as u64);
            }
            PacketDirection::Out => {
                self.outbound_bytes_total =
                    self.outbound_bytes_total.saturating_add(pkt.length as u64);
            }
            PacketDirection::Local => {
                self.local_packets_total = self.local_packets_total.saturating_add(1);
            }
            PacketDirection::Unknown => {
                self.unknown_packets_total = self.unknown_packets_total.saturating_add(1);
            }
        }

        self.indicators.observe_packet(&pkt);

        if !self.paused {
            if let AppLayerInfo::Dns(ref dns) = pkt.app {
                let qname = dns
                    .questions
                    .first()
                    .map(|q| q.name.clone())
                    .unwrap_or_else(|| "?".to_string());
                let qtype = dns
                    .questions
                    .first()
                    .map(|q| q.qtype_name.clone())
                    .unwrap_or_else(|| "?".to_string());
                let resp_sum = if dns.is_response {
                    if dns.answers.is_empty() {
                        dns.rcode_name.clone()
                    } else {
                        dns.answers
                            .iter()
                            .take(2)
                            .map(|a| a.data.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                } else {
                    "(query)".to_string()
                };
                let peer = if pkt.direction == PacketDirection::Out {
                    pkt.dst_addr.clone()
                } else {
                    pkt.src_addr.clone()
                };
                if self.dns_events.len() >= MAX_DNS_EVENTS {
                    self.dns_events.pop_back();
                }
                self.dns_events.push_front(DnsActivityEvent {
                    packet_id: pkt.id,
                    timestamp_str: pkt.timestamp_str.clone(),
                    direction: pkt.direction,
                    is_response: dns.is_response,
                    query_name: qname,
                    query_type: qtype,
                    response_summary: resp_sum,
                    peer,
                });
            }

            if self.packets.len() >= self.max_events {
                self.packets.pop_back();
            }
            self.packets.push_front(pkt);
        }
    }

    fn poll_system_state(&mut self, initial: bool) {
        let now = Instant::now();
        self.last_conn_poll = Some(now);

        if let Some((rx_b, tx_b, _, _)) = read_interface_counters(&self.selected_interface) {
            if let Some((prev_t, prev_rx, prev_tx)) = self.last_counter_sample {
                let dt = now.duration_since(prev_t).as_secs_f64();
                if dt >= 0.25 {
                    let rx_rate = rx_b.saturating_sub(prev_rx) as f64 / dt;
                    let tx_rate = tx_b.saturating_sub(prev_tx) as f64 / dt;
                    self.rx_bytes_per_sec = rx_rate;
                    self.tx_bytes_per_sec = tx_rate;
                    if self.rate_history_rx.len() >= 64 {
                        self.rate_history_rx.pop_front();
                    }
                    self.rate_history_rx.push_back(rx_rate / 1024.0);
                    if self.rate_history_tx.len() >= 64 {
                        self.rate_history_tx.pop_front();
                    }
                    self.rate_history_tx.push_back(tx_rate / 1024.0);
                    self.last_counter_sample = Some((now, rx_b, tx_b));
                }
            } else {
                self.last_counter_sample = Some((now, rx_b, tx_b));
            }
        }

        if !self.paused || initial {
            let conns = snapshot_connections(true);
            self.indicators.observe_connections(&conns);
            self.connections = conns;
        }
    }

    pub fn clear_packets(&mut self) {
        self.packets.clear();
        self.dns_events.clear();
        self.protocol_counts.clear();
    }

    pub fn set_redact_sensitive(&mut self, redact: bool) {
        self.redact_sensitive.store(redact, Ordering::Relaxed);
    }

    pub fn redact_sensitive(&self) -> bool {
        self.redact_sensitive.load(Ordering::Relaxed)
    }
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= 1_000_000.0 {
        format!("{:.2} MB/s", bytes_per_sec / 1_000_000.0)
    } else if bytes_per_sec >= 1_000.0 {
        format!("{:.1} KB/s", bytes_per_sec / 1_000.0)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.2} GB", bytes as f64 / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.2} MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", bytes as f64 / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}
