<div align="center">

<img src="assets/chaski-sentinel-animated.gif" alt="Chaski — The Network Sentinel with burning forge flames" width="640" />

```text
███ █ █ ███ ███ █ █ ●
█   █ █ █ █ █   █ █ █
█   ███ ███ ███ ██  █
█   █ █ █ █   █ █ █ █
███ █ █ █ █ ███ █ █ █
```

# CHASKI — THE NETWORK SENTINEL

**See what leaves your machine. Understand what comes back. Measure how fast it moves.**

*A privacy-first Linux network performance, live traffic visibility, and packet-inspection suite built in Rust.*
*Named for the swift relay couriers of the Inca road.*

<br/>

[![License: MIT](https://img.shields.io/badge/license-MIT-c99a44?style=for-the-badge)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-d75f00?style=for-the-badge&logo=rust&logoColor=white)](https://rustup.rs)
[![Platform](https://img.shields.io/badge/platform-Linux-5faf5f?style=for-the-badge&logo=linux&logoColor=white)](#installation)
[![Unsafe Code](https://img.shields.io/badge/unsafe_code-forbidden-8b1e24?style=for-the-badge)](#privacy--security-model)
[![Promiscuous](https://img.shields.io/badge/promiscuous_mode-disabled-3b4252?style=for-the-badge)](#local-machine-only--no-promiscuous-mode)

<br/>

[Capabilities](#two-pillars-one-sentinel) · [Installation](#installation) · [Quick Start](#quick-start) · [TUI Guide](#interactive-tui-7-views) · [CLI Reference](#cli-reference) · [Security & Privacy](#privacy--security-model) · [Configuration](#configuration)

</div>

---

> [!IMPORTANT]
> **Local-machine visibility only.** Chaski observes traffic visible to the Linux machine running it — **promiscuous mode is permanently disabled** with no flag, config option, or fallback. It is built for understanding *your own host*, never for intercepting other devices on a LAN.

---

## ⚔ Two Pillars, One Sentinel

Chaski unifies **network performance diagnostics** (preserved from the original Chaski/blip speed tester) with **live local-host security visibility** in a single fast, zero-telemetry Rust binary.

```text
CHASKI — THE NETWORK SENTINEL
├── Network Visibility & Security
│   ├── [1] Watchtower   Live rates, packet totals, protocol mix, DNS, indicators
│   ├── [2] Couriers     Active TCP/UDP sockets & PID/process attribution (/proc)
│   ├── [3] The Scroll   Live non-promiscuous packets & plain-language inspector
│   ├── [4] The Realm    Local interfaces, addresses, counters & capture scope
│   └── [5] Watchmen     Explainable local-traffic indicators (no fake verdicts)
│
├── Network Performance (original Chaski)
│   └── [6] Performance  Ping, jitter, loss, bufferbloat, download/upload & history
│
└── Preferences
    └── [7] Settings     Themes, Privacy Mode, refresh interval & safety status
```

---

## ✨ Key Features

<table>
<tr>
<td width="50%" valign="top">

### 🛡 Security & Visibility
- **Non-promiscuous `libpcap` capture** with explicit `.promisc(false)` and rejection of pseudo-devices (`any`, `nflog`, `usbmon*`).
- **Human-readable packet inspection** across Ethernet (802.1Q VLAN), ARP, Linux SLL/SLL2, Raw IP, Loopback, IPv4, IPv6, TCP, UDP, ICMP, and ICMPv6.
- **Safe L7 metadata decoding** for DNS (with compression-loop protection), cleartext HTTP/1.x (secrets redacted), and TLS handshakes (version, SNI, ALPN — never decrypted).
- **Accurate direction labels** — `OUT`, `IN`, `LOCAL`, and `UNKNOWN` (never guessing when ambiguous).
- **Pure-Linux connection monitor** reading `/proc/net/*` and `/proc/<pid>/fd` with zero shell commands.
- **Explainable indicators** flagging repeated SYNs, resets, DNS bursts, uncommon ports, traffic spikes, and new listening sockets — always paired with benign explanations and next steps.

</td>
<td width="50%" valign="top">

### ⚡ Performance & Craft
- **Full speed-test engine preserved** — idle latency, jitter, ICMP/HTTP packet loss, loaded latency (bufferbloat), download, and upload.
- **Multiple test servers** — Cloudflare Anycast by default, plus LibreSpeed and custom HTTP endpoints selectable by ID, country, or URL.
- **Local SQLite history** stored at `~/.chaski/history.db` with automatic schema migrations.
- **Scriptable CLI** with clean, banner-free `--json`, `--csv`, and `--simple` output modes.
- **11 terminal themes** anchored by medieval antique gold & crimson (`default`), `dragonfire`, `elven-forest`, and `dungeon`, plus classic palettes.
- **Hardened terminal rendering** — strips malicious ANSI/CSI/OSC/bidi control sequences from untrusted packet bytes, DNS labels, and process names.
- **`#![forbid(unsafe_code)]`** enforced across Chaski's own source code.

</td>
</tr>
</table>

---

## 📦 Installation

Chaski is distributed as source — no `curl | bash` installer, so you can read what you build.

### 1. Prerequisites

On **Debian / Ubuntu**:

```bash
sudo apt update && sudo apt install -y build-essential pkg-config libpcap-dev curl git
```

Install Rust (`1.85` or newer) if you don't already have it:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
rustc --version
```

> On other Linux distributions, install your distro's `libpcap` development headers and `pkg-config` alongside Rust from [rustup.rs](https://rustup.rs).

### 2. Build & Install

```bash
git clone https://github.com/c4realm/chaski.git
cd chaski
cargo install --path . --locked
```

Or build a standalone release binary without installing:

```bash
cargo build --release --locked
./target/release/chaski
```

### 3. Enable Packet Capture Without Root *(Optional)*

> [!TIP]
> **Do not run Chaski with `sudo`.** Non-promiscuous `AF_PACKET` capture on Linux requires **only `CAP_NET_RAW`** — `CAP_NET_ADMIN` is **not** needed because Chaski never enables promiscuous mode or modifies network interfaces.

```bash
sudo setcap cap_net_raw+eip "$(which chaski)"
```

To further restrict execution to a trusted group:

```bash
sudo chgrp pcap "$(which chaski)" && sudo chmod 750 "$(which chaski)"
```

**What works without `CAP_NET_RAW`?**
| Capability | Unprivileged | With `CAP_NET_RAW` |
|---|:---:|:---:|
| Speed tests, latency, history & diagnostics | ✅ | ✅ |
| Interface discovery & `/sys/class/net` RX/TX rates | ✅ | ✅ |
| `/proc/net` connections & your own process names | ✅ | ✅ |
| New listening-socket indicators | ✅ | ✅ |
| Live packet capture & Packet Detail Inspector | — | ✅ |
| Plaintext DNS wire visibility & packet indicators | — | ✅ |

> Processes owned by other users may show `Unavailable` when `/proc/<pid>/fd` access is restricted.

### Upgrading & Uninstalling

Chaski never phones home for updates. Pull the latest source and rebuild:

```bash
git pull && cargo install --path . --locked --force
```

To uninstall: `cargo uninstall chaski` (local history and config live in `~/.chaski`).

---

## 🚀 Quick Start

```bash
chaski                                     # Launch the interactive Sentinel TUI
chaski doctor --offline                    # Verify interfaces, /proc/net, capture perms, DB
chaski interfaces                          # List local network interfaces
chaski connections --listening             # Show local listening sockets & owning PIDs
chaski monitor --interface wlo1            # Live non-promiscuous packet stream
chaski monitor --protocol dns --host 1.1.1.1
chaski monitor --duration 10 --max-packets 50 --json
chaski --cli --no-save                     # One-shot speed test (original Chaski)
```

### Sample Packet Explanation *(illustrative format)*

```text
Packet #1042  •  Confirmed
Direction   : OUT
Protocol    : TCP
Source      : 192.168.1.20:52144
Destination : 142.250.x.x:443
Length      : 1460 bytes
TCP Flags   : ACK, PSH

Explanation:
Your machine sent a TCP packet with flags [ACK, PSH] (1406 payload bytes).
Port 443 is commonly associated with HTTPS / TLS.

Payload:
Encrypted or opaque; payload bytes redacted by default.
```

---

## 🖥 Interactive TUI (7 Views)

Requires a terminal of at least `80×24` (with automatic ASCII fallback when `TERM=dumb` or `--no-unicode` is passed).

| Key | View | Purpose |
|---|---|---|
| `1` | **Watchtower** | Live interface, inbound/outbound rate sparklines, packet totals, protocol breakdown, recent DNS, connections & indicators |
| `2` | **Couriers** | Active TCP/UDP sockets (IPv4/IPv6) with PID/process attribution, filter & listen-only mode |
| `3` | **The Scroll** | Live packet feed + interactive Packet Detail Inspector & redacted hex/ASCII view |
| `4` | **The Realm** | Local interfaces, addresses, byte counters, default-route status & interface selector |
| `5` | **Watchmen** | Explainable security indicators with observation, benign context & investigation steps |
| `6` | **Performance** | Original Chaski speed-test dashboard, sparklines, server picker & SQLite history |
| `7` | **Settings** | Theme, Privacy Mode, refresh rate, live redaction toggle & hard-enforced privacy status |

### Controls

| Key | Action |
|---|---|
| `1`–`7` / `Tab` / `Shift+Tab` | Switch views |
| `M` | Start or stop live non-promiscuous capture |
| `Space` | Pause or resume live packet and DNS display |
| `/` or `F` | Filter packets (**Scroll**) or connections (**Couriers**) |
| `Enter` | Inspect packet (**Scroll**), select interface (**Realm**), or view run details (**Performance**) |
| `V` | Temporarily reveal in-memory hex preview bytes for **15s** (never persisted; decoded secrets stay redacted) |
| `L` | Toggle listening sockets only (**Couriers**) |
| `X` | Clear packet buffer or active filter |
| `C` | Cycle color theme |
| `P` | Toggle Privacy Mode (masks IP/MAC/ISP details) |
| `Q` | Quit cleanly and stop background capture thread |

> On **Performance (`6`)**, all original speed-test shortcuts remain active: `R` Run · `S` Payload size · `T` Speed/Latency trends · `G` Server picker · `D` Delete run · `Enter` Run details · `Esc` Cancel.

---

## ⌨ CLI Reference

### Sentinel Subcommands

| Command | Flags | Description |
|---|---|---|
| `chaski interfaces` | `--json` | List local network interfaces, types, states, addresses & counters |
| `chaski connections` | `--protocol`, `--host`, `--state`, `--listening`, `--json` | Show active TCP/UDP sockets & best-effort process attribution |
| `chaski monitor` | `-i/--interface`, `--protocol`, `--host`, `--duration`, `--max-packets`, `--json` | Stream or capture local-machine traffic (`tcp`, `udp`, `icmp`, `icmp6`, `dns`, `http`, `tls`, `arp`) |
| `chaski doctor` | `--offline`, `--json` | Audit runtime, terminal, TLS, DNS, DB, config, `/proc/net`, interfaces & capture permissions |

Global flags (`--privacy`, `--no-privacy`, `--db`, `--theme`, `--no-color`, `--color`, `--unicode`, `--no-unicode`) work across all subcommands. In `--json` mode, Chaski emits strictly valid JSON with no decorative banners and exits non-zero (`1`) on errors.

### Speed-Test & Legacy Flags

```bash
chaski --cli --size 100              # 25, 50 (default), or 100 MB payload
chaski --simple --no-save            # Compact Ping / Download / Upload output
chaski --json                        # Machine-readable speed-test result
chaski --csv                         # CSV row for spreadsheets & cron logs
chaski --history 10                  # Last 10 saved runs (0 for all)
chaski --list-servers --country DE   # Browse available servers in Germany
chaski --server <ID_OR_URL>          # Test against a specific server
chaski --expect-edge FRA --json      # Warn if Anycast edge drifts from FRA
chaski --privacy                     # Redact PII across CLI, TUI & JSON
chaski --theme dragonfire            # Pick a palette
chaski --man                         # Print roff manual page
```

---

## 🔬 Protocol Support & Confidence Labels

Every decoded packet carries an explicit confidence tag so inferred metadata is never presented as confirmed fact:

`Confirmed` · `Partial` · `Inferred` · `Unsupported`

| Layer | Protocols & Visible Metadata |
|---|---|
| **L2** | Ethernet (incl. 802.1Q VLAN), ARP, Linux SLL/SLL2, Raw IP, Loopback |
| **L3** | IPv4 (TTL, proto, total len), IPv6 (hop limit, next header, payload len) |
| **L4** | TCP (ports, flags, seq/ack/window), UDP (ports, length), ICMP, ICMPv6 |
| **L7 metadata** | **DNS** (queries/answers, loop-safe compression), **HTTP/1.x** (cleartext metadata only; sensitive headers/query keys redacted), **TLS** (record type, version, SNI, ALPN — *never decrypted*) |

### Visibility Limitations
- **HTTPS/TLS & QUIC/HTTP3** encrypt application payloads — Chaski shows only visible handshake/transport metadata.
- **DoH, DoT & DNS caches** prevent any passive local monitor from seeing every domain resolved by the host.

---

## 🛡 Privacy & Security Model

### Local-machine only — no promiscuous mode
- Capture is strictly opened with `.promisc(false)` and rejects libpcap pseudo-devices (`any`, `nflog`, `nfqueue`, `dbus-*`, `bluetooth*`, `usbmon*`).
- There is **no** promiscuous-mode CLI flag, config key, toggle, or hidden fallback.

### Built-in Safeguards
- **Zero payload persistence:** packet payloads are never written to disk; no `.pcap` / `.pcapng` files are created automatically.
- **Redacted by default:** `Authorization`, `Cookie`, `Set-Cookie`, API keys, bearer tokens, sensitive URL query parameters, and hex-dump payload bytes are masked automatically.
- **Bounded memory:** fixed `sync_channel(1024)` queue with dropped-packet counters, 2048 B snaplen, 256 B max hex preview, and capped ring buffers (`max_events`, DNS events, indicators).
- **Terminal-injection defense:** strips ANSI/CSI/OSC/DCS escape sequences, C0/C1 controls, and Unicode bidi overrides from packet data, DNS labels, and process names.
- **Strict BPF validation:** filter expressions accept only allowlisted protocol keywords and validated IPv4/IPv6 addresses.
- **Zero telemetry, zero update checks, zero external threat intel:** indicators rely solely on local observations and never call an IP address malicious.
- **Opt-in IP lookup only:** `ipinfo.io` fallback runs only if `CHASKI_LOOKUP_IP=1`.
- **Memory safety:** `#![forbid(unsafe_code)]` enforced on Chaski's own code.

**External connections (speed testing only):**

| Service | Purpose |
|---|---|
| Cloudflare speed servers (`speed.cloudflare.com`) | Default ping, download & upload tests |
| LibreSpeed directory & selected servers | Only when explicitly chosen |
| `postman-echo.com` | Upload sink for certain static HTTP servers |

---

## ⚙ Configuration

Optional JSON defaults live at `~/.chaski/config.json` (override with `CHASKI_CONFIG`).
Precedence: **CLI flags > environment variables > config file > auto-detect > defaults**.

```json
{
  "size": 50,
  "theme": "default",
  "privacy": false,
  "monitor_interface": "auto",
  "refresh_interval_ms": 1000,
  "max_events": 1000,
  "redact_sensitive": true,
  "persist_packet_payloads": false
}
```

> Setting `"persist_packet_payloads": true` is rejected with a warning — Chaski never persists packet payloads.

### Environment Variables

| Variable | Effect |
|---|---|
| `CHASKI_CONFIG` | Path to an alternate `config.json` |
| `CHASKI_THEME` | Default color theme |
| `CHASKI_NO_UNICODE=1` | Force ASCII-only drawing |
| `CHASKI_LOOKUP_IP=1` | Opt in to `ipinfo.io` fallback lookup |
| `NO_COLOR` | Disable ANSI colors |

---

## 🎨 Themes

| Theme | Palette |
|---|---|
| `default` | Antique gold, crimson & warm parchment *(The Network Sentinel)* |
| `dragonfire` | Ember orange & crimson |
| `elven-forest` | Deep greens & moss |
| `dungeon` | Cold stone greys |
| `catppuccin` · `dracula` · `tokyo-night` · `nord` · `gruvbox` · `solarized-dark` · `solarized-light` | Classic terminal favorites |

Cycle themes anytime in the TUI with **`C`**, or pass `--theme <name>`.

---

## 🧪 Development & Verification

```bash
cargo fmt --check
cargo check --offline
cargo test --offline
cargo clippy --offline --all-targets --all-features -- -D warnings
cargo build --release --locked
cargo install cargo-audit && cargo audit   # run online to check advisories
```

### Project Status

| Area | Status |
|---|---|
| Unit & CLI integration suite | Passing (44 unit + 2 integration tests) |
| Clippy (`--all-targets --all-features -D warnings`) | Passing |
| Formatting (`cargo fmt --check`) | Passing |
| Linux (Debian/Ubuntu) | Primary platform |
| Live packet capture | Requires `CAP_NET_RAW` on the host binary |
| macOS / Windows | Speed-test legacy code inherited; Sentinel monitoring targets Linux |

Bug reports and pull requests are welcome! Include `chaski --version` and `chaski doctor --offline` (add `--privacy` before sharing publicly).

---

## 📜 Credits & License

<p align="center">
  <img src="assets/chaski-logo.png" alt="Chaski Sentinel Emblem" width="260" />
</p>

Chaski is a fork of [**blip**](https://github.com/picogeeks/blip) by Soumitri Pattnaik ([picogeeks](https://picogeeks.com)), whose speed-test engine forms the Performance pillar of this project. Thank you for releasing it under the MIT License.

Released under the [MIT License](LICENSE) — original copyright notices preserved.
