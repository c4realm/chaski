use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::cli::CliPrinter;
use crate::constants::VERSION;
use crate::monitoring::capture::{CaptureConfig, CaptureSession, CaptureStartError};
use crate::monitoring::connections::{filter_connections, snapshot_connections};
use crate::monitoring::format_bytes;
use crate::monitoring::interfaces::{discover_interfaces, pick_default_interface};
use crate::monitoring::packets::{PacketDirection, ParsedPacket};
use crate::security::indicators::IndicatorEngine;
use crate::security::privacy::mask_ip;

fn print_json<T: Serialize>(value: &T) -> i32 {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("chaski: JSON serialization error: {e}");
            1
        }
    }
}

pub fn run_cli_interfaces(as_json: bool, privacy: bool, no_color: bool, theme: &str) -> i32 {
    let mut interfaces = discover_interfaces();
    if privacy {
        for iface in &mut interfaces {
            iface.ipv4_addrs = iface
                .ipv4_addrs
                .iter()
                .map(|ip| mask_ip(ip, true))
                .collect();
            iface.ipv6_addrs = iface
                .ipv6_addrs
                .iter()
                .map(|ip| mask_ip(ip, true))
                .collect();
            if iface.mac.is_some() {
                iface.mac = Some("xx:xx:xx:xx:xx:xx".to_string());
            }
        }
    }

    if as_json {
        return print_json(&serde_json::json!({
            "ok": true,
            "version": VERSION,
            "count": interfaces.len(),
            "promiscuous_mode": false,
            "interfaces": interfaces,
        }));
    }

    let is_tty = std::io::stdout().is_terminal();
    let use_color = is_tty && !no_color && std::env::var("NO_COLOR").is_err();
    let out = CliPrinter::new(use_color, is_tty, theme);

    if interfaces.is_empty() {
        println!(
            "{}",
            out.style("No local network interfaces found.", &["muted"])
        );
        return 0;
    }

    let header = format!(
        "{:<14}  {:<10}  {:<8}  {:<7}  {:<20}  {:>10}  {:>10}",
        "INTERFACE", "TYPE", "STATE", "DEFAULT", "ADDRESSES", "RX", "TX"
    );
    println!("{}", out.style(&header, &["muted", "bold"]));
    println!("{}", out.style(&"-".repeat(90), &["muted"]));

    for iface in &interfaces {
        let addr_str = iface
            .ipv4_addrs
            .first()
            .or_else(|| iface.ipv6_addrs.first())
            .cloned()
            .unwrap_or_else(|| "-".to_string());
        let state_col = if iface.is_up { "down" } else { "muted" };
        let def_str = if iface.is_default_route { "yes" } else { "-" };
        println!(
            "{}  {}  {}  {}  {}  {}  {}",
            out.style(&format!("{:<14}", iface.name), &["accent", "bold"]),
            out.style(&format!("{:<10}", iface.kind), &["white"]),
            out.style(&format!("{:<8}", iface.state), &[state_col]),
            out.style(&format!("{:<7}", def_str), &["warn"]),
            out.style(
                &format!("{:<20}", addr_str.chars().take(20).collect::<String>()),
                &["white"]
            ),
            out.style(&format!("{:>10}", format_bytes(iface.rx_bytes)), &["down"]),
            out.style(&format!("{:>10}", format_bytes(iface.tx_bytes)), &["up"]),
        );
    }

    0
}

#[allow(clippy::too_many_arguments)]
pub fn run_cli_connections(
    protocol: Option<&str>,
    host: Option<&str>,
    state: Option<&str>,
    listening: bool,
    privacy: bool,
    as_json: bool,
    no_color: bool,
    theme: &str,
) -> i32 {
    let mut conns = snapshot_connections(true);
    if privacy {
        for c in &mut conns {
            c.local_addr = mask_ip(&c.local_addr, true);
            c.remote_addr = mask_ip(&c.remote_addr, true);
        }
    }
    let filtered = filter_connections(&conns, protocol, host, state, listening);

    if as_json {
        return print_json(&serde_json::json!({
            "ok": true,
            "version": VERSION,
            "count": filtered.len(),
            "connections": filtered,
        }));
    }

    let is_tty = std::io::stdout().is_terminal();
    let use_color = is_tty && !no_color && std::env::var("NO_COLOR").is_err();
    let out = CliPrinter::new(use_color, is_tty, theme);

    if filtered.is_empty() {
        println!(
            "{}",
            out.style("No matching local connections found.", &["muted"])
        );
        return 0;
    }

    let header = format!(
        "{:<5}  {:<22}  {:<22}  {:<12}  {:<6}  {}",
        "PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS"
    );
    println!("{}", out.style(&header, &["muted", "bold"]));
    println!("{}", out.style(&"-".repeat(94), &["muted"]));

    for c in filtered {
        let local = format!("{}:{}", c.local_addr, c.local_port);
        let remote = format!("{}:{}", c.remote_addr, c.remote_port);
        let pid_str = c
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        let state_col = match c.state.as_str() {
            "ESTABLISHED" => "down",
            "LISTEN" => "accent",
            "SYN_SENT" | "SYN_RECV" => "warn",
            _ => "muted",
        };
        println!(
            "{}  {}  {}  {}  {}  {}",
            out.style(&format!("{:<5}", c.protocol), &["accent"]),
            out.style(
                &format!("{:<22}", local.chars().take(22).collect::<String>()),
                &["white"]
            ),
            out.style(
                &format!("{:<22}", remote.chars().take(22).collect::<String>()),
                &["white"]
            ),
            out.style(&format!("{:<12}", c.state), &[state_col]),
            out.style(&format!("{:<6}", pid_str), &["muted"]),
            out.style(&c.process, &["white"]),
        );
    }

    println!(
        "{}",
        out.style(
            "Note: Process names show 'Unavailable' when permissions restrict /proc/<pid>/fd access.",
            &["muted"]
        )
    );
    0
}

#[derive(Serialize)]
struct JsonPacketEvent {
    id: u64,
    timestamp: String,
    interface: String,
    direction: &'static str,
    protocol: String,
    src_addr: String,
    dst_addr: String,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    length: usize,
    truncated: bool,
    confidence: &'static str,
    summary: String,
    explanation: String,
}

fn packet_to_json_event(pkt: &ParsedPacket, privacy: bool) -> JsonPacketEvent {
    JsonPacketEvent {
        id: pkt.id,
        timestamp: pkt.timestamp_str.clone(),
        interface: pkt.interface.clone(),
        direction: pkt.direction.as_str(),
        protocol: pkt.protocol.clone(),
        src_addr: mask_ip(&pkt.src_addr, privacy),
        dst_addr: mask_ip(&pkt.dst_addr, privacy),
        src_port: pkt.src_port,
        dst_port: pkt.dst_port,
        length: pkt.length,
        truncated: pkt.truncated,
        confidence: pkt.confidence.label(),
        summary: pkt.summary.clone(),
        explanation: pkt.explanation.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_cli_monitor(
    interface_arg: Option<&str>,
    protocol: Option<&str>,
    host: Option<&str>,
    duration_secs: Option<u64>,
    max_packets: Option<usize>,
    privacy: bool,
    redact: bool,
    as_json: bool,
    no_color: bool,
    theme: &str,
) -> i32 {
    let interfaces = discover_interfaces();
    let iface = match interface_arg {
        Some(name) if !name.trim().is_empty() && !name.eq_ignore_ascii_case("auto") => {
            name.trim().to_string()
        }
        _ => match pick_default_interface(&interfaces) {
            Some(i) => i.name.clone(),
            None => {
                if as_json {
                    let _ = print_json(&serde_json::json!({
                        "ok": false,
                        "error": "no local network interfaces found"
                    }));
                    return 1;
                }
                eprintln!("chaski: no local network interfaces found.");
                return 1;
            }
        },
    };

    let mut session = match CaptureSession::start(
        CaptureConfig {
            interface: iface.clone(),
            protocol_filter: protocol.map(str::to_string),
            host_filter: host.map(str::to_string),
            redact_sensitive: redact,
        },
        Arc::new(AtomicBool::new(redact)),
    ) {
        Ok(s) => s,
        Err(e) => {
            let err_kind = match e {
                CaptureStartError::PermissionDenied(_) => "permission_denied",
                CaptureStartError::InterfaceNotFound(_) => "interface_not_found",
                CaptureStartError::InvalidFilter(_) => "invalid_filter",
                CaptureStartError::Other(_) => "capture_error",
            };
            if as_json {
                let _ = print_json(&serde_json::json!({
                    "ok": false,
                    "error_kind": err_kind,
                    "error": e.to_string(),
                }));
                return 1;
            }
            eprintln!("chaski: {e}");
            return 1;
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_sig = Arc::clone(&stop);
    let _ = ctrlc::set_handler(move || {
        stop_sig.store(true, Ordering::Relaxed);
    });

    let is_tty = std::io::stdout().is_terminal();
    let use_color = is_tty && !no_color && std::env::var("NO_COLOR").is_err() && !as_json;
    let out = CliPrinter::new(use_color, is_tty, theme);

    if !as_json {
        println!(
            "{}",
            out.style(
                &format!("Chaski — monitoring {iface} (local-machine only, non-promiscuous). Press Ctrl+C to stop."),
                &["accent", "bold"]
            )
        );
        if privacy {
            println!(
                "{}",
                out.style(
                    "Privacy Mode active: IP addresses partially masked.",
                    &["warn"]
                )
            );
        }
    }

    let start = Instant::now();
    let mut emitted = 0usize;
    let mut indicators = IndicatorEngine::new();
    let mut json_events: Vec<JsonPacketEvent> = Vec::new();
    let limit = max_packets.unwrap_or(usize::MAX);
    let max_json_events = limit.min(1000);

    while !stop.load(Ordering::Relaxed) {
        if let Some(secs) = duration_secs {
            if start.elapsed() >= Duration::from_secs(secs) {
                break;
            }
        }
        let batch = session.drain_packets(64);
        let full_batch = batch.len() == 64;
        if batch.is_empty() {
            let st = session.stats();
            if !st.running {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }

        for pkt in batch {
            indicators.observe_packet(&pkt);
            if as_json {
                if json_events.len() < max_json_events {
                    json_events.push(packet_to_json_event(&pkt, privacy));
                }
            } else {
                let dir_col = match pkt.direction {
                    PacketDirection::Out => "up",
                    PacketDirection::In => "down",
                    PacketDirection::Local => "accent",
                    PacketDirection::Unknown => "muted",
                };
                let src = mask_ip(&pkt.src_addr, privacy);
                let dst = mask_ip(&pkt.dst_addr, privacy);
                let src_disp = match pkt.src_port {
                    Some(p) => format!("{src}:{p}"),
                    None => src,
                };
                let dst_disp = match pkt.dst_port {
                    Some(p) => format!("{dst}:{p}"),
                    None => dst,
                };
                println!(
                    "{} {} {:<6} {:>5}B  {} -> {}  {}",
                    out.style(&pkt.timestamp_str, &["muted"]),
                    out.style(
                        &format!("{:<7}", pkt.direction.as_str()),
                        &[dir_col, "bold"]
                    ),
                    out.style(&pkt.protocol, &["accent", "bold"]),
                    pkt.length,
                    out.style(&src_disp, &["white"]),
                    out.style(&dst_disp, &["white"]),
                    out.style(&pkt.summary, &["muted"]),
                );
            }
            emitted += 1;
            if emitted >= limit {
                stop.store(true, Ordering::Relaxed);
                break;
            }
        }
        if !full_batch && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    session.stop();
    let stats = session.stats();

    if as_json {
        return print_json(&serde_json::json!({
            "ok": true,
            "version": VERSION,
            "interface": iface,
            "promiscuous_mode": false,
            "privacy_mode": privacy,
            "stats": stats,
            "packets_captured": emitted,
            "packets": json_events,
            "indicators": indicators.indicators(),
        }));
    }

    println!(
        "{}",
        out.style(
            &format!(
                "Stopped. Received: {}  OS dropped: {}  Queue dropped: {}  Errors: {}  Indicators: {}",
                stats.packets_received,
                stats.packets_os_dropped,
                stats.packets_queue_dropped,
                stats.capture_errors,
                indicators.len()
            ),
            &["muted"]
        )
    );
    0
}
