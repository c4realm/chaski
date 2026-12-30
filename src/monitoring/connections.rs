use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::security::privacy::sanitize_for_terminal;

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionEntry {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub direction: String,
    pub pid: Option<u32>,
    pub process: String,
    pub inode: u64,
    pub tx_queue: u64,
    pub rx_queue: u64,
}

fn tcp_state_name(code: &str) -> &'static str {
    match code {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" | "0a" => "LISTEN",
        "0B" | "0b" => "CLOSING",
        _ => "UNKNOWN",
    }
}

fn parse_proc_ipv4(hex_ip: &str) -> Option<IpAddr> {
    let val = u32::from_str_radix(hex_ip, 16).ok()?;
    // /proc/net/tcp stores IPv4 in little-endian host order on x86_64
    let bytes = val.to_ne_bytes();
    Some(IpAddr::V4(Ipv4Addr::new(
        bytes[0], bytes[1], bytes[2], bytes[3],
    )))
}

fn parse_proc_ipv6(hex_ip: &str) -> Option<IpAddr> {
    if hex_ip.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for word in 0..4 {
        let start = word * 8;
        let val = u32::from_str_radix(&hex_ip[start..start + 8], 16).ok()?;
        let bytes = val.to_ne_bytes();
        octets[word * 4..word * 4 + 4].copy_from_slice(&bytes);
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

fn parse_addr_port(token: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if is_v6 {
        parse_proc_ipv6(ip_hex)?
    } else {
        parse_proc_ipv4(ip_hex)?
    };
    Some((ip, port))
}

fn classify_conn_direction(local: IpAddr, remote: IpAddr, state: &str) -> &'static str {
    if state == "LISTEN" || remote.is_unspecified() {
        return "LISTEN";
    }
    if local.is_loopback() && remote.is_loopback() {
        return "LOCAL";
    }
    // Without initial SYN direction, existing connections cannot always be
    // proven inbound vs outbound solely from /proc/net snapshots.
    "ACTIVE"
}

/// Build an inode -> (pid, process_name) map by scanning `/proc/<pid>/fd`.
/// Runs strictly read-only without elevated privileges; sockets owned by
/// other users or restricted processes simply won't appear and are reported
/// as `"Unavailable"` rather than fabricated.
pub fn build_inode_process_map() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(fds) = fs::read_dir(proc_dir.join("fd")) else {
            continue;
        };
        let mut comm_cache: Option<String> = None;
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(tstr) = target.to_str() else {
                continue;
            };
            if let Some(rest) = tstr
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            {
                if let Ok(inode) = rest.parse::<u64>() {
                    let pname = comm_cache.get_or_insert_with(|| {
                        fs::read_to_string(proc_dir.join("comm"))
                            .map(|s| sanitize_for_terminal(s.trim()))
                            .unwrap_or_else(|_| "Unknown".to_string())
                    });
                    map.entry(inode).or_insert_with(|| (pid, pname.clone()));
                }
            }
        }
    }
    map
}

pub fn parse_proc_net_table(
    content: &str,
    protocol: &str,
    is_v6: bool,
    inode_map: &HashMap<u64, (u32, String)>,
) -> Vec<ConnectionEntry> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_addr_port(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_addr_port(cols[2], is_v6) else {
            continue;
        };
        let state = if protocol.starts_with("TCP") {
            tcp_state_name(cols[3]).to_string()
        } else if cols[3] == "07" && remote_ip.is_unspecified() {
            "UNCONNECTED".to_string()
        } else if cols[3] == "01" {
            "ESTABLISHED".to_string()
        } else {
            "OPEN".to_string()
        };

        let (tx_queue, rx_queue) = cols[4]
            .split_once(':')
            .map(|(t, r)| {
                (
                    u64::from_str_radix(t, 16).unwrap_or(0),
                    u64::from_str_radix(r, 16).unwrap_or(0),
                )
            })
            .unwrap_or((0, 0));

        let inode = cols[9].parse::<u64>().unwrap_or(0);
        let (pid, process) = if let Some((p, name)) = inode_map.get(&inode) {
            (Some(*p), name.clone())
        } else {
            (None, "Unavailable".to_string())
        };

        let direction = classify_conn_direction(local_ip, remote_ip, &state).to_string();
        out.push(ConnectionEntry {
            protocol: protocol.to_string(),
            local_addr: local_ip.to_string(),
            local_port,
            remote_addr: remote_ip.to_string(),
            remote_port,
            state,
            direction,
            pid,
            process,
            inode,
            tx_queue,
            rx_queue,
        });
    }
    out
}

/// Snapshot active TCP/UDP IPv4/IPv6 connections on the local Linux host
/// directly from `/proc/net/*` with optional best-effort PID/process attribution.
/// No shell commands are executed.
pub fn snapshot_connections(with_processes: bool) -> Vec<ConnectionEntry> {
    let inode_map = if with_processes {
        build_inode_process_map()
    } else {
        HashMap::new()
    };

    let mut entries = Vec::new();
    for (path, proto, is_v6) in [
        ("/proc/net/tcp", "TCP", false),
        ("/proc/net/tcp6", "TCP6", true),
        ("/proc/net/udp", "UDP", false),
        ("/proc/net/udp6", "UDP6", true),
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            entries.extend(parse_proc_net_table(&content, proto, is_v6, &inode_map));
        }
    }

    entries.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "ESTABLISHED" => 0,
            "SYN_SENT" | "SYN_RECV" => 1,
            "LISTEN" => 2,
            "TIME_WAIT" | "CLOSE_WAIT" => 3,
            _ => 4,
        };
        rank(&a.state)
            .cmp(&rank(&b.state))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_port.cmp(&b.local_port))
    });

    entries
}

pub fn filter_connections<'a>(
    entries: &'a [ConnectionEntry],
    protocol: Option<&str>,
    host: Option<&str>,
    state: Option<&str>,
    listening_only: bool,
) -> Vec<&'a ConnectionEntry> {
    let proto_f = protocol.map(|s| s.trim().to_ascii_lowercase());
    let host_f = host.map(|s| s.trim().to_ascii_lowercase());
    let state_f = state.map(|s| s.trim().to_ascii_lowercase());

    entries
        .iter()
        .filter(|e| {
            if listening_only && e.state != "LISTEN" && e.direction != "LISTEN" {
                return false;
            }
            if let Some(ref pf) = proto_f {
                if !pf.is_empty() && !e.protocol.to_ascii_lowercase().starts_with(pf) {
                    return false;
                }
            }
            if let Some(ref hf) = host_f {
                if !hf.is_empty()
                    && !e.local_addr.to_ascii_lowercase().contains(hf)
                    && !e.remote_addr.to_ascii_lowercase().contains(hf)
                    && !e.process.to_ascii_lowercase().contains(hf)
                {
                    return false;
                }
            }
            if let Some(ref sf) = state_f {
                if !sf.is_empty() && !e.state.to_ascii_lowercase().contains(sf) {
                    return false;
                }
            }
            true
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_net_tcp_fixture() {
        let fixture = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   1000        0 4242 1 0000 100 0 0 10 0
   1: 1401A8C0:CC10 0EB4FA8E:01BB 01 0000000A:00000000 00:00000000 00000000   1000        0 9999 1 0000 100 0 0 10 0
";
        let mut imap = HashMap::new();
        imap.insert(9999u64, (1234u32, "curl".to_string()));
        let rows = parse_proc_net_table(fixture, "TCP", false, &imap);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].local_addr, "127.0.0.1");
        assert_eq!(rows[0].local_port, 0x0CEA);
        assert_eq!(rows[0].state, "LISTEN");
        assert_eq!(rows[0].process, "Unavailable");

        assert_eq!(rows[1].remote_port, 443);
        assert_eq!(rows[1].state, "ESTABLISHED");
        assert_eq!(rows[1].pid, Some(1234));
        assert_eq!(rows[1].process, "curl");
    }

    #[test]
    fn test_filter_connections() {
        let rows = vec![
            ConnectionEntry {
                protocol: "TCP".to_string(),
                local_addr: "192.168.1.20".to_string(),
                local_port: 50000,
                remote_addr: "142.250.180.14".to_string(),
                remote_port: 443,
                state: "ESTABLISHED".to_string(),
                direction: "ACTIVE".to_string(),
                pid: Some(123),
                process: "firefox".to_string(),
                inode: 1,
                tx_queue: 0,
                rx_queue: 0,
            },
            ConnectionEntry {
                protocol: "TCP".to_string(),
                local_addr: "127.0.0.1".to_string(),
                local_port: 8080,
                remote_addr: "0.0.0.0".to_string(),
                remote_port: 0,
                state: "LISTEN".to_string(),
                direction: "LISTEN".to_string(),
                pid: Some(456),
                process: "python3".to_string(),
                inode: 2,
                tx_queue: 0,
                rx_queue: 0,
            },
        ];
        assert_eq!(filter_connections(&rows, None, None, None, true).len(), 1);
        assert_eq!(
            filter_connections(&rows, Some("tcp"), Some("firefox"), None, false).len(),
            1
        );
        assert_eq!(
            filter_connections(&rows, Some("udp"), None, None, false).len(),
            0
        );
    }
}
