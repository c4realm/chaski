use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;

use chrono::Utc;
use pcap::{Capture, Device, Error as PcapError};
use serde::Serialize;

use crate::monitoring::interfaces::local_addrs_for_interface;
use crate::monitoring::packets::{decode_packet, ParsedPacket};

/// Strictly bounded queue capacity between capture thread and consumer/UI.
pub const CAPTURE_QUEUE_CAPACITY: usize = 1024;
/// Maximum bytes copied per packet into userspace for decoding.
const CAPTURE_SNAPLEN: i32 = 2048;
/// Read timeout in milliseconds so shutdown flag is checked promptly.
const CAPTURE_TIMEOUT_MS: i32 = 100;

#[derive(Debug, Clone, Serialize)]
pub struct CaptureStats {
    pub interface: String,
    pub running: bool,
    pub packets_received: u64,
    pub packets_os_dropped: u64,
    pub packets_queue_dropped: u64,
    pub capture_errors: u64,
    pub permission_denied: bool,
    pub status_message: String,
}

impl Default for CaptureStats {
    fn default() -> Self {
        Self {
            interface: String::new(),
            running: false,
            packets_received: 0,
            packets_os_dropped: 0,
            packets_queue_dropped: 0,
            capture_errors: 0,
            permission_denied: false,
            status_message: "Idle".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CaptureConfig {
    pub interface: String,
    pub protocol_filter: Option<String>,
    pub host_filter: Option<String>,
    pub redact_sensitive: bool,
}

/// Shared atomic counters updated by the capture worker thread without locks.
struct SharedCounters {
    stop: AtomicBool,
    running: AtomicBool,
    received: AtomicU64,
    os_dropped: AtomicU64,
    queue_dropped: AtomicU64,
    errors: AtomicU64,
    permission_denied: AtomicBool,
}

impl SharedCounters {
    fn new() -> Self {
        Self {
            stop: AtomicBool::new(false),
            running: AtomicBool::new(false),
            received: AtomicU64::new(0),
            os_dropped: AtomicU64::new(0),
            queue_dropped: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            permission_denied: AtomicBool::new(false),
        }
    }
}

#[derive(Debug)]
pub enum CaptureStartError {
    PermissionDenied(String),
    InterfaceNotFound(String),
    InvalidFilter(String),
    Other(String),
}

impl std::fmt::Display for CaptureStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CaptureStartError::PermissionDenied(s)
            | CaptureStartError::InterfaceNotFound(s)
            | CaptureStartError::InvalidFilter(s)
            | CaptureStartError::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Safely validate and build a libpcap BPF filter expression for local monitoring.
/// Accepts only safe protocol keywords and valid IP addresses.
pub fn build_bpf_filter(
    protocol: Option<&str>,
    host: Option<&str>,
) -> Result<Option<String>, CaptureStartError> {
    let mut clauses = Vec::new();

    if let Some(raw_proto) = protocol {
        let p = raw_proto.trim().to_ascii_lowercase();
        if !p.is_empty() && p != "all" {
            let expr = match p.as_str() {
                "tcp" => "tcp",
                "udp" => "udp",
                "icmp" => "icmp or icmp6",
                "icmp6" | "icmpv6" => "icmp6",
                "dns" => "port 53",
                "http" => "tcp port 80",
                "https" | "tls" => "tcp port 443",
                "arp" => "arp",
                other => {
                    return Err(CaptureStartError::InvalidFilter(format!(
                        "unsupported protocol filter '{other}' (use tcp, udp, icmp, dns, http, tls, arp)"
                    )));
                }
            };
            clauses.push(format!("({expr})"));
        }
    }

    if let Some(raw_host) = host {
        let h = raw_host.trim();
        if !h.is_empty() {
            let addr: IpAddr = h.parse().map_err(|_| {
                CaptureStartError::InvalidFilter(format!(
                    "host filter '{h}' must be a valid IPv4 or IPv6 address"
                ))
            })?;
            clauses.push(format!("(host {addr})"));
        }
    }

    if clauses.is_empty() {
        Ok(None)
    } else {
        Ok(Some(clauses.join(" and ")))
    }
}

fn is_permission_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("permission")
        || low.contains("not permitted")
        || low.contains("cap_net_raw")
        || low.contains("eperm")
        || low.contains("eacces")
}

pub fn is_pseudo_capture_device(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "any" | "nflog" | "nfqueue" | "dbus-system" | "dbus-session"
    ) || low.starts_with("bluetooth")
        || low.starts_with("usbmon")
}

/// Live local-machine packet capture session using `libpcap`.
///
/// Promiscuous mode is unconditionally disabled (`.promisc(false)`).
/// No promiscuous-mode toggle, CLI flag, config field, or fallback exists.
pub struct CaptureSession {
    interface: String,
    counters: Arc<SharedCounters>,
    status_message: Arc<std::sync::Mutex<String>>,
    rx: mpsc::Receiver<ParsedPacket>,
    handle: Option<JoinHandle<()>>,
}

impl CaptureSession {
    pub fn start(
        cfg: CaptureConfig,
        redact_flag: Arc<AtomicBool>,
    ) -> Result<Self, CaptureStartError> {
        if is_pseudo_capture_device(&cfg.interface) {
            return Err(CaptureStartError::InvalidFilter(format!(
                "Pseudo-device '{}' is not allowed; select a specific local interface (e.g., eth0, wlo1, lo).",
                cfg.interface
            )));
        }
        let bpf = build_bpf_filter(cfg.protocol_filter.as_deref(), cfg.host_filter.as_deref())?;

        // Resolve device strictly by exact name from libpcap's local device list.
        let devices = Device::list().map_err(|e| {
            let msg = e.to_string();
            if is_permission_error(&msg) {
                CaptureStartError::PermissionDenied(format!(
                    "Cannot list capture devices ({msg}). Grant CAP_NET_RAW with: sudo setcap cap_net_raw+eip \"$(which chaski)\""
                ))
            } else {
                CaptureStartError::Other(format!("Failed to list capture devices: {msg}"))
            }
        })?;

        let device = devices
            .into_iter()
            .find(|d| d.name == cfg.interface)
            .ok_or_else(|| {
                CaptureStartError::InterfaceNotFound(format!(
                    "Interface '{}' not found for packet capture.",
                    cfg.interface
                ))
            })?;

        // Explicitly disable promiscuous mode — local machine visibility only.
        let inactive = Capture::from_device(device)
            .map_err(|e| CaptureStartError::Other(format!("Capture init error: {e}")))?
            .promisc(false)
            .snaplen(CAPTURE_SNAPLEN)
            .timeout(CAPTURE_TIMEOUT_MS)
            .immediate_mode(true);

        let mut cap = inactive.open().map_err(|e| {
            let msg = e.to_string();
            if is_permission_error(&msg) {
                CaptureStartError::PermissionDenied(
                    "Insufficient permissions for non-promiscuous capture. Grant CAP_NET_RAW: sudo setcap cap_net_raw+eip \"$(which chaski)\""
                        .to_string(),
                )
            } else {
                CaptureStartError::Other(format!("Failed to open '{}': {msg}", cfg.interface))
            }
        })?;

        if let Some(ref expr) = bpf {
            cap.filter(expr, true).map_err(|e| {
                CaptureStartError::InvalidFilter(format!("Invalid BPF filter '{expr}': {e}"))
            })?;
        }

        let linktype = cap.get_datalink().0;
        let local_addrs: HashSet<IpAddr> = local_addrs_for_interface(&cfg.interface);
        let counters = Arc::new(SharedCounters::new());
        counters.running.store(true, Ordering::Relaxed);
        let status_message = Arc::new(std::sync::Mutex::new(format!(
            "Capturing on {} (non-promiscuous, local only)",
            cfg.interface
        )));

        let (tx, rx) = mpsc::sync_channel::<ParsedPacket>(CAPTURE_QUEUE_CAPACITY);

        let c_bg = Arc::clone(&counters);
        let s_bg = Arc::clone(&status_message);
        let iface_bg = cfg.interface.clone();
        redact_flag.store(cfg.redact_sensitive, Ordering::Relaxed);

        let handle = std::thread::Builder::new()
            .name("chaski-capture".to_string())
            .spawn(move || {
                let mut next_id = 1u64;
                let mut stat_tick = 0u32;

                while !c_bg.stop.load(Ordering::Relaxed) {
                    match cap.next_packet() {
                        Ok(pkt) => {
                            let ts_ms = (pkt.header.ts.tv_sec)
                                .saturating_mul(1000)
                                .saturating_add(pkt.header.ts.tv_usec / 1000);
                            let safe_ts = if ts_ms > 0 {
                                ts_ms
                            } else {
                                Utc::now().timestamp_millis()
                            };
                            let parsed = decode_packet(
                                linktype,
                                pkt.data,
                                pkt.header.len,
                                &local_addrs,
                                &iface_bg,
                                next_id,
                                safe_ts,
                                redact_flag.load(Ordering::Relaxed),
                            );
                            next_id += 1;
                            c_bg.received.fetch_add(1, Ordering::Relaxed);

                            match tx.try_send(parsed) {
                                Ok(()) => {}
                                Err(mpsc::TrySendError::Full(_)) => {
                                    c_bg.queue_dropped.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(mpsc::TrySendError::Disconnected(_)) => {
                                    break;
                                }
                            }
                        }
                        Err(PcapError::TimeoutExpired) => {}
                        Err(PcapError::NoMorePackets) => {
                            if let Ok(mut s) = s_bg.lock() {
                                *s = format!("Capture ended on {iface_bg}");
                            }
                            break;
                        }
                        Err(e) => {
                            c_bg.errors.fetch_add(1, Ordering::Relaxed);
                            let msg = e.to_string();
                            if is_permission_error(&msg) {
                                c_bg.permission_denied.store(true, Ordering::Relaxed);
                            }
                            if let Ok(mut s) = s_bg.lock() {
                                *s = format!("Capture error on {iface_bg}: {msg}");
                            }
                            // Stop if interface went away or fatal read error occurred
                            break;
                        }
                    }

                    stat_tick = stat_tick.wrapping_add(1);
                    if stat_tick.is_multiple_of(16) {
                        if let Ok(st) = cap.stats() {
                            c_bg.os_dropped.store(st.dropped as u64, Ordering::Relaxed);
                        }
                    }
                }

                if let Ok(st) = cap.stats() {
                    c_bg.os_dropped.store(st.dropped as u64, Ordering::Relaxed);
                }
                c_bg.running.store(false, Ordering::Relaxed);
            })
            .map_err(|e| {
                CaptureStartError::Other(format!("Failed to spawn capture thread: {e}"))
            })?;

        Ok(Self {
            interface: cfg.interface,
            counters,
            status_message,
            rx,
            handle: Some(handle),
        })
    }

    /// Non-blocking drain of up to `max_items` decoded packets from the bounded queue.
    pub fn drain_packets(&self, max_items: usize) -> Vec<ParsedPacket> {
        let mut out = Vec::new();
        for _ in 0..max_items {
            match self.rx.try_recv() {
                Ok(pkt) => out.push(pkt),
                Err(_) => break,
            }
        }
        out
    }

    pub fn stats(&self) -> CaptureStats {
        let msg = self
            .status_message
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "Status unavailable".to_string());
        CaptureStats {
            interface: self.interface.clone(),
            running: self.counters.running.load(Ordering::Relaxed),
            packets_received: self.counters.received.load(Ordering::Relaxed),
            packets_os_dropped: self.counters.os_dropped.load(Ordering::Relaxed),
            packets_queue_dropped: self.counters.queue_dropped.load(Ordering::Relaxed),
            capture_errors: self.counters.errors.load(Ordering::Relaxed),
            permission_denied: self.counters.permission_denied.load(Ordering::Relaxed),
            status_message: msg,
        }
    }

    pub fn stop(&mut self) {
        self.counters.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.counters.running.store(false, Ordering::Relaxed);
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Check whether libpcap can open a non-promiscuous handle on a local interface
/// (used by `chaski doctor`). Does not enable promiscuous mode.
pub fn probe_capture_capability(interface: Option<&str>) -> (bool, String) {
    let devices = match Device::list() {
        Ok(d) => d,
        Err(e) => {
            return (false, format!("libpcap cannot enumerate devices: {e}"));
        }
    };
    let target = if let Some(name) = interface {
        devices.into_iter().find(|d| d.name == name)
    } else {
        devices
            .iter()
            .find(|d| !is_pseudo_capture_device(&d.name) && d.name != "lo" && d.flags.is_up())
            .cloned()
            .or_else(|| {
                devices
                    .iter()
                    .find(|d| !is_pseudo_capture_device(&d.name) && d.flags.is_up())
                    .cloned()
            })
            .or_else(|| {
                devices
                    .into_iter()
                    .find(|d| !is_pseudo_capture_device(&d.name))
            })
    };
    let Some(dev) = target else {
        return (
            false,
            "no local network interfaces reported by libpcap".to_string(),
        );
    };
    let dev_name = dev.name.clone();
    match Capture::from_device(dev).and_then(|c| c.promisc(false).snaplen(128).timeout(50).open()) {
        Ok(_cap) => (
            true,
            format!("non-promiscuous capture available on {dev_name}"),
        ),
        Err(e) => {
            let msg = e.to_string();
            if is_permission_error(&msg) {
                (
                    false,
                    format!(
                        "permission denied on {dev_name} (grant CAP_NET_RAW: sudo setcap cap_net_raw+eip \"$(which chaski)\")"
                    ),
                )
            } else {
                (false, format!("cannot open {dev_name}: {msg}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pseudo_devices_rejected() {
        assert!(is_pseudo_capture_device("any"));
        assert!(is_pseudo_capture_device("nflog"));
        assert!(is_pseudo_capture_device("dbus-system"));
        assert!(is_pseudo_capture_device("usbmon0"));
        assert!(!is_pseudo_capture_device("lo"));
        assert!(!is_pseudo_capture_device("wlo1"));
        assert!(!is_pseudo_capture_device("eth0"));

        let flag = Arc::new(AtomicBool::new(true));
        let err = CaptureSession::start(
            CaptureConfig {
                interface: "any".to_string(),
                protocol_filter: None,
                host_filter: None,
                redact_sensitive: true,
            },
            flag,
        );
        assert!(matches!(err, Err(CaptureStartError::InvalidFilter(_))));
    }

    #[test]
    fn test_build_bpf_filter_validation() {
        assert_eq!(build_bpf_filter(None, None).unwrap(), None);
        assert_eq!(
            build_bpf_filter(Some("tcp"), None).unwrap().as_deref(),
            Some("(tcp)")
        );
        assert_eq!(
            build_bpf_filter(Some("dns"), Some("192.168.1.1"))
                .unwrap()
                .as_deref(),
            Some("(port 53) and (host 192.168.1.1)")
        );
        assert!(build_bpf_filter(Some("tcp; drop"), None).is_err());
        assert!(build_bpf_filter(None, Some("not-an-ip")).is_err());
    }
}
