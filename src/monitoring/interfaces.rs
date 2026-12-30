use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::Serialize;

use crate::constants::VPN_PREFIXES;
use crate::security::privacy::sanitize_for_terminal;

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInterface {
    pub name: String,
    pub kind: String,
    pub state: String,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_vpn: bool,
    pub is_default_route: bool,
    pub mac: Option<String>,
    pub mtu: Option<u32>,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

impl NetworkInterface {
    pub fn all_ips(&self) -> HashSet<IpAddr> {
        let mut set = HashSet::new();
        for s in &self.ipv4_addrs {
            if let Ok(ip) = s.parse::<IpAddr>() {
                set.insert(ip);
            }
        }
        for s in &self.ipv6_addrs {
            if let Ok(ip) = s.parse::<IpAddr>() {
                set.insert(ip);
            }
        }
        set
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_u64(path: &Path) -> u64 {
    read_trimmed(path)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn is_vpn_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    VPN_PREFIXES.iter().any(|p| low.starts_with(p))
        || low.contains("warp")
        || low.contains("wireguard")
        || low.contains("vpn")
}

fn classify_interface(name: &str, is_loopback: bool, is_vpn: bool) -> &'static str {
    if is_loopback {
        return "Loopback";
    }
    if is_vpn {
        return "VPN/Tunnel";
    }
    let low = name.to_ascii_lowercase();
    let wireless_path = format!("/sys/class/net/{name}/wireless");
    if Path::new(&wireless_path).exists() || low.starts_with("wl") {
        return "Wi-Fi";
    }
    if low.starts_with("en") || low.starts_with("eth") {
        return "Ethernet";
    }
    if low.starts_with("docker")
        || low.starts_with("br-")
        || low.starts_with("veth")
        || low.starts_with("virbr")
    {
        return "Virtual";
    }
    if low.starts_with("wwan") || low.starts_with("rmnet") || low.starts_with("usb") {
        return "Cellular";
    }
    "Other"
}

fn default_route_interfaces() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(content) = fs::read_to_string("/proc/net/route") {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 && parts[1] == "00000000" {
                if let Ok(flags) = u32::from_str_radix(parts[3], 16) {
                    if flags & 2 != 0 {
                        set.insert(parts[0].to_string());
                    }
                }
            }
        }
    }
    set
}

fn parse_proc_if_inet6(content: &str) -> std::collections::HashMap<String, Vec<String>> {
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 || parts[0].len() != 32 {
            continue;
        }
        let hex = parts[0];
        let mut octets = [0u8; 16];
        let mut ok = true;
        for (i, slot) in octets.iter_mut().enumerate() {
            match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => *slot = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            let addr = Ipv6Addr::from(octets).to_string();
            let iface = parts[5].to_string();
            map.entry(iface).or_default().push(addr);
        }
    }
    map
}

fn discover_ipv4_addrs() -> std::collections::HashMap<String, Vec<String>> {
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    if let Ok(devs) = pcap::Device::list() {
        for dev in devs {
            let entry = map.entry(dev.name).or_default();
            for addr in dev.addresses {
                if let IpAddr::V4(v4) = addr.addr {
                    let s = v4.to_string();
                    if !entry.contains(&s) {
                        entry.push(s);
                    }
                }
            }
        }
    }
    map
}

/// Discover local Linux network interfaces using `/sys/class/net`,
/// `/proc/net/route`, `/proc/net/if_inet6`, and `libpcap` address lookup.
/// No shell commands are executed.
pub fn discover_interfaces() -> Vec<NetworkInterface> {
    let defaults = default_route_interfaces();
    let v4_map = discover_ipv4_addrs();
    let v6_map = fs::read_to_string("/proc/net/if_inet6")
        .map(|s| parse_proc_if_inet6(&s))
        .unwrap_or_default();

    let mut interfaces = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return interfaces;
    };

    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for name in names {
        let base = Path::new("/sys/class/net").join(&name);
        if !base.is_dir() {
            continue;
        }
        let flags = read_trimmed(&base.join("flags"))
            .and_then(|s| {
                let hex = s.strip_prefix("0x").unwrap_or(&s);
                u32::from_str_radix(hex, 16).ok()
            })
            .unwrap_or(0);
        let is_up = (flags & 0x1) != 0; // IFF_UP
        let is_loopback = (flags & 0x8) != 0 || name == "lo"; // IFF_LOOPBACK
        let is_vpn = is_vpn_name(&name);
        let operstate =
            read_trimmed(&base.join("operstate")).unwrap_or_else(|| "unknown".to_string());
        let state = if is_loopback && is_up {
            "up".to_string()
        } else {
            operstate
        };
        let mac = read_trimmed(&base.join("address"))
            .filter(|m| m != "00:00:00:00:00:00" && !is_loopback);
        let mtu = read_trimmed(&base.join("mtu")).and_then(|s| s.parse::<u32>().ok());
        let stats = base.join("statistics");

        let mut ipv4_addrs = v4_map.get(&name).cloned().unwrap_or_default();
        if is_loopback && ipv4_addrs.is_empty() {
            ipv4_addrs.push(Ipv4Addr::LOCALHOST.to_string());
        }
        let ipv6_addrs = v6_map.get(&name).cloned().unwrap_or_default();

        interfaces.push(NetworkInterface {
            kind: classify_interface(&name, is_loopback, is_vpn).to_string(),
            is_default_route: defaults.contains(&name),
            name: sanitize_for_terminal(&name),
            state,
            is_up,
            is_loopback,
            is_vpn,
            mac,
            mtu,
            ipv4_addrs,
            ipv6_addrs,
            rx_bytes: read_u64(&stats.join("rx_bytes")),
            tx_bytes: read_u64(&stats.join("tx_bytes")),
            rx_packets: read_u64(&stats.join("rx_packets")),
            tx_packets: read_u64(&stats.join("tx_packets")),
        });
    }

    interfaces.sort_by(|a, b| {
        b.is_default_route
            .cmp(&a.is_default_route)
            .then_with(|| b.is_up.cmp(&a.is_up))
            .then_with(|| a.is_loopback.cmp(&b.is_loopback))
            .then_with(|| a.name.cmp(&b.name))
    });

    interfaces
}

/// Read only `(rx_bytes, tx_bytes, rx_packets, tx_packets)` for a single
/// interface from `/sys/class/net/<iface>/statistics` — lightweight and
/// works without elevated permissions.
pub fn read_interface_counters(name: &str) -> Option<(u64, u64, u64, u64)> {
    // Reject path traversal characters defensively
    if name.is_empty() || name.contains('/') || name.contains('\0') || name == "." || name == ".." {
        return None;
    }
    let stats = Path::new("/sys/class/net").join(name).join("statistics");
    if !stats.is_dir() {
        return None;
    }
    Some((
        read_u64(&stats.join("rx_bytes")),
        read_u64(&stats.join("tx_bytes")),
        read_u64(&stats.join("rx_packets")),
        read_u64(&stats.join("tx_packets")),
    ))
}

/// Pick the best default local interface: default-route interface first,
/// then first non-loopback UP interface with an address, then loopback.
pub fn pick_default_interface(interfaces: &[NetworkInterface]) -> Option<&NetworkInterface> {
    interfaces
        .iter()
        .find(|i| i.is_default_route && i.is_up)
        .or_else(|| {
            interfaces
                .iter()
                .find(|i| i.is_up && !i.is_loopback && !i.ipv4_addrs.is_empty())
        })
        .or_else(|| interfaces.iter().find(|i| i.is_up && !i.is_loopback))
        .or_else(|| interfaces.iter().find(|i| i.is_up))
        .or_else(|| interfaces.first())
}

/// Gather local IP addresses assigned to the specified interface (plus loopback
/// if loopback is selected).
pub fn local_addrs_for_interface(name: &str) -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    for iface in discover_interfaces() {
        if iface.name == name {
            set.extend(iface.all_ips());
        }
    }
    if name == "lo" {
        set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
        set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vpn_name_classification() {
        assert!(is_vpn_name("wg0"));
        assert!(is_vpn_name("tun0"));
        assert!(is_vpn_name("CloudflareWARP"));
        assert!(!is_vpn_name("wlo1"));
        assert!(!is_vpn_name("eth0"));
    }

    #[test]
    fn test_parse_proc_if_inet6() {
        let sample = "00000000000000000000000000000001 01 80 10 80 lo\nfe800000000000000000000000000001 02 40 20 80 eth0\n";
        let map = parse_proc_if_inet6(sample);
        assert_eq!(map.get("lo").map(|v| v[0].as_str()), Some("::1"));
        assert_eq!(map.get("eth0").map(|v| v[0].as_str()), Some("fe80::1"));
    }

    #[test]
    fn test_read_interface_counters_rejects_traversal() {
        assert!(read_interface_counters("../etc").is_none());
        assert!(read_interface_counters("a/b").is_none());
        assert!(read_interface_counters("").is_none());
    }

    #[test]
    fn test_pick_default_interface_priority() {
        let mk = |name: &str, is_up: bool, is_lo: bool, is_def: bool| NetworkInterface {
            name: name.to_string(),
            kind: "Other".to_string(),
            state: if is_up { "up" } else { "down" }.to_string(),
            is_up,
            is_loopback: is_lo,
            is_vpn: false,
            is_default_route: is_def,
            mac: None,
            mtu: Some(1500),
            ipv4_addrs: vec!["192.0.2.1".to_string()],
            ipv6_addrs: Vec::new(),
            rx_bytes: 0,
            tx_bytes: 0,
            rx_packets: 0,
            tx_packets: 0,
        };
        let list = vec![
            mk("lo", true, true, false),
            mk("eth0", true, false, false),
            mk("wlan0", true, false, true),
        ];
        assert_eq!(
            pick_default_interface(&list).map(|i| i.name.as_str()),
            Some("wlan0")
        );
    }
}
