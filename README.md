<div align="center">

```text
███ █ █ ███ ███ █ █ ●
█   █ █ █ █ █   █ █ █
█   ███ ███ ███ ██  █
█   █ █ █ █   █ █ █ █
███ █ █ █ █ ███ █ █ █
```

# Chaski — The Network Sentinel

**Local-machine network performance, live traffic visibility, and security inspection for Linux terminals.**
Interactive TUI and scriptable CLI written in Rust. Named for the swift relay runners of the Inca road.

[![License: MIT](https://img.shields.io/badge/license-MIT-d7af5f)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-d75f00?logo=rust&logoColor=white)](https://rustup.rs)
[![Platform](https://img.shields.io/badge/platform-Linux-5faf5f)](#install)
[![Status](https://img.shields.io/badge/status-testing-af5faf)](#project-status)

[Screenshots](#screenshots) · [Install](#install) · [Usage](#usage) · [Themes](#themes) · [Privacy](#privacy-and-network-behavior) · [Status](#project-status)

</div>

---

## Screenshots

<!-- Add your screenshots to docs/screenshots/ using these file names. -->

<div align="center">

![Chaski running a test](docs/screenshots/tui-running.png)
*The courier is on the road: live ping, download and upload cards.*

![Chaski finished result](docs/screenshots/tui-result.png)
*The courier returns, with the final results.*

![Chaski themes](docs/screenshots/themes.png)
*Cycle palettes with `C`: `default`, `dragonfire`, `elven-forest` and more.*

![Chaski CLI output](docs/screenshots/cli.png)
*One-shot mode for scripts and quick checks.*

</div>

## Features

Chaski combines two complementary capabilities in one cohesive tool:

### Network Performance (preserved original Chaski)
- **Latency, jitter, packet loss, download and upload** against Cloudflare's speed servers by default.
- **Custom and LibreSpeed servers:** pick servers by ID, URL or country.
- **Loaded latency** (bufferbloat) during download and upload.
- **One-shot CLI** with pretty, simple, JSON and CSV output.
- **Local history** stored in SQLite (`~/.chaski/history.db`).

### Network Security & Visibility (The Network Sentinel)
- **Watchtower (`1`):** live inbound/outbound throughput rates, packet totals, protocol distribution, recent DNS activity, recent connections, and security indicators.
- **Couriers (`2`):** active TCP/UDP IPv4/IPv6 connections from `/proc/net/*` with best-effort PID/process attribution (no shell commands).
- **The Scroll (`3`):** live non-promiscuous packet stream and interactive Packet Detail Inspector (plain-language explanations, L2/L3/L4/L7 metadata, confidence labels, and redacted hex/ASCII preview).
- **The Realm (`4`):** local interface discovery, addresses, byte counters, default-route detection, and capture scope guidance.
- **Watchmen (`5`):** explainable local-machine security indicators (repeated SYNs, resets, DNS bursts, uncommon ports, volume spikes, new listening sockets) with benign explanations and next steps — never claiming proof of malice.
- **Settings (`7`):** theme, privacy mode, refresh rate, and transparent privacy guarantees.
- **Eleven themes** including medieval gold/crimson `default`, `dragonfire`, `elven-forest`, `dungeon`, Catppuccin, Dracula, Tokyo Night, Nord, Gruvbox, and Solarized.
- **Terminal-safe decoding:** strips malicious ANSI/CSI/OSC/bidi control sequences from untrusted packet and process strings.
- **`#![forbid(unsafe_code)]`** enforced across Chaski's own source code.

## Project status

Chaski is in a **testing phase** and is **not yet production-ready**.

| Area | State |
|---|---|
| Build and automated test suite | Working |
| Measurement engine (ping, download, upload) | Inherited unchanged from blip, still being validated against it |
| Linux (Debian-based) | Primary platform |
| macOS | Expected to work, not yet verified |
| Windows | Not verified |
| Stability of options, file paths and output formats | May change between versions |

Please don't rely on it for critical monitoring or billing disputes while it is in this phase. Bug reports and test results from your own machine are very welcome.

## Install

Chaski is distributed as source. There is no `curl | bash` installer, so you can read what you build.

### 1. Install build prerequisites and Rust

On Debian/Ubuntu:

```bash
sudo apt update && sudo apt install -y build-essential pkg-config libpcap-dev curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
rustc --version   # 1.85 or newer
```

On other systems, install `libpcap` development headers and follow [rustup.rs](https://rustup.rs).

### 2. Build and install

```bash
git clone https://github.com/YOUR-USERNAME/chaski.git
cd chaski
cargo install --path . --locked
```

This puts `chaski` in `~/.cargo/bin`. Or, to build without installing:

```bash
cargo build --release --locked
./target/release/chaski
```

Or install straight from GitHub:

```bash
cargo install --git https://github.com/YOUR-USERNAME/chaski --locked
```

### Upgrading and uninstalling

Chaski never checks for updates over the network. To upgrade, pull the latest source and run `cargo install --path . --locked --force`. To remove it, run `cargo uninstall chaski`. Your history and config live in `~/.chaski`, and you can delete that folder if you want them gone.

## Usage

```bash
chaski                       # interactive Sentinel TUI (starts on Watchtower)
chaski --cli                 # one-shot speed test, printed to stdout
chaski interfaces            # list local network interfaces
chaski interfaces --json     # machine-readable interface list
chaski connections           # active connections & process attribution
chaski connections --listening --json
chaski monitor               # live local-machine packet monitoring
chaski monitor --interface eth0 --protocol tcp
chaski monitor --host 192.168.1.1 --protocol dns
chaski monitor --duration 10 --max-packets 50 --json
chaski doctor                # check permissions, libpcap, interfaces, TLS, DB
chaski doctor --offline --json
```

### TUI navigation

| Key | Action |
|---|---|
| `1`–`7` / `Tab` / `Shift+Tab` | Switch views: Watchtower, Couriers, Scroll, Realm, Watchmen, Performance, Settings |
| `M` | Start or stop non-promiscuous packet capture |
| `Space` | Pause or resume live packet/connection display |
| `/` or `F` | Filter packets (Scroll) or connections (Couriers) |
| `Enter` | Inspect selected packet (Scroll), pick interface (Realm), or view run details (Performance) |
| `V` | Temporarily reveal redacted payload bytes for 15 seconds (never persisted) |
| `L` | Toggle listening-only view (Couriers) |
| `X` | Clear packet buffer or filter |
| `C` | Cycle color theme |
| `P` | Toggle Privacy Mode (masks IP/MAC/network details) |
| `Q` | Quit |

On the **Performance (`6`)** view, all original speed-test keys remain available (`R` Run, `S` Size, `T` Trends, `G` Server, `D` Delete, `Enter` Details, `Esc` Cancel).

### Linux permissions (no root required)

Chaski should **not** be run as root. Non-promiscuous `AF_PACKET` capture on Linux requires **only `CAP_NET_RAW`** (not `CAP_NET_ADMIN`, because Chaski never enables promiscuous mode or modifies interfaces):

```bash
sudo setcap cap_net_raw+eip "$(which chaski)"
```

To further limit who can invoke the capability-enabled binary, you can restrict execution to a dedicated group (for example `chgrp pcap "$(which chaski)" && chmod 750 "$(which chaski)"`).

Without capture capabilities, Chaski degrades gracefully:
- **Still works unprivileged:** Speed testing, history, diagnostics, interface discovery, `/sys/class/net` inbound/outbound traffic rates, `/proc/net` connection monitoring, process attribution for your own processes, and listener-based indicators.
- **Requires capabilities:** Live `libpcap` packet capture, decoded packet inspection, DNS wire visibility, and packet-based indicators.
- **Process attribution limit:** Reading `/proc/<pid>/fd` for sockets owned by other users may show `Unavailable`.

### Common commands

```bash
chaski --cli --size 100            # larger download payload (25, 50 or 100 MB)
chaski --simple --no-save          # compact output, don't store it
chaski --json                      # machine-readable output
chaski --csv                       # CSV output
chaski --history 10                # show your last 10 saved runs
chaski --privacy                   # redact network details
chaski --theme dragonfire          # pick a theme
chaski --list-servers --country DE # list servers in Germany
chaski --server <ID_OR_URL>        # test against a specific server
chaski --doctor                    # diagnose terminal, TLS, DNS, config
```

### All options

| Option | Description |
|---|---|
| `--cli` | Run in non-TUI mode and print to stdout |
| `--simple`, `--csv`, `--json` | Choose a CLI output format (each implies `--cli`) |
| `--format <FMT>` | `pretty`, `simple`, `json` or `csv` |
| `-s, --size <MB>` | Download payload: `25`, `50` (default) or `100` |
| `--server <ID_OR_URL>` | Server ID, name or HTTPS URL (default: Cloudflare) |
| `--country <COUNTRY>` | Pick a server by country code or name |
| `--list-servers` | List available servers (supports `--json`) |
| `--expect-edge <IATA>` | Warn if the edge node differs, for example `BOM` |
| `-p, --privacy` / `--no-privacy` | Turn Privacy Mode on or off |
| `--no-save` | Don't save the CLI result to history |
| `--history [N]` | Print saved runs (default 20, `0` for all) |
| `--db <PATH>` | Use a different SQLite history file |
| `--theme <THEME>` | Choose a color theme |
| `--no-color` / `--color` | Disable or force ANSI colors |
| `--unicode` / `--no-unicode` | Force Unicode or ASCII-only drawing |
| `--doctor` | Run diagnostics and exit (`--offline` skips network checks) |
| `--install-desktop` / `--uninstall-desktop` | Add or remove a Linux menu entry |
| `--man` | Print the manual page |
| `-v, --version` | Print the version |

## Themes

| Theme | Mood |
|---|---|
| `default` | Royal gold and parchment |
| `dragonfire` | Ember orange and crimson |
| `elven-forest` | Deep greens and moss |
| `dungeon` | Cold stone greys |
| `catppuccin`, `dracula`, `tokyo-night`, `nord`, `gruvbox`, `solarized-dark`, `solarized-light` | Classic terminal palettes |

Set one with `--theme`, press `C` in the TUI, or use the `CHASKI_THEME` environment variable.

## Privacy, capture scope, and limitations

### Local-machine only — no promiscuous mode
Chaski monitors **only traffic visible to the Linux machine running it**.
- Promiscuous mode is **permanently disabled** (`.promisc(false)`).
- There is **no** promiscuous-mode toggle, CLI flag, config field, or fallback.
- Chaski does **not** monitor other devices on your Wi-Fi or Ethernet LAN.

### Supported protocols & confidence labels
- **Layer 2:** Ethernet (including 802.1Q VLAN), ARP, Linux SLL/SLL2, Raw IP, Loopback.
- **Layer 3:** IPv4, IPv6.
- **Layer 4:** TCP (ports, flags, seq/ack/window), UDP, ICMP, ICMPv6.
- **Layer 7 metadata:** DNS (queries, answers, compression loop protection), cleartext HTTP/1.x metadata (sensitive headers/query keys redacted), TLS handshake metadata (version, SNI, ALPN — never decrypted).
- Every packet is tagged as `Confirmed`, `Partial`, `Inferred`, or `Unsupported`.

### Encryption & visibility limitations
- HTTPS/TLS and QUIC/HTTP3 encrypt application payloads — Chaski cannot inspect encrypted content.
- DNS-over-HTTPS (DoH), DNS-over-TLS (DoT), and OS/browser DNS caches prevent Chaski from seeing every domain your machine visits.

### Privacy guarantees
- **No automatic payload persistence:** packet payloads are never written to disk.
- **No automatic PCAP generation:** Chaski does not record packet capture files.
- **Redacted by default:** sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, API keys, tokens), sensitive query parameters, and payload bytes are redacted by default. A temporary 15-second in-memory hex preview reveal (`V`) is available inside The Scroll; decoded headers/query parameters remain redacted and nothing is written to disk.
- **Bounded memory:** capture uses a fixed `sync_channel(1024)` and ring buffers with dropped-packet counters.
- **No update checks & no telemetry:** speed-test history is stored locally in `~/.chaski/history.db`.
- **No third-party IP lookup by default:** the `ipinfo.io` fallback runs only if `CHASKI_LOOKUP_IP=1`.
- **No external threat-intelligence lookups:** security indicators rely strictly on local observations and never label an IP address malicious.
- **Privacy Mode** (`--privacy` or `P`) masks IPs, MACs, and ISP details across TUI, CLI, and JSON output.
- **`#![forbid(unsafe_code)]`** is enforced for Chaski's own code.

**What it does connect to:**

| Service | Why |
|---|---|
| Cloudflare speed servers (default) | Ping, download and upload tests |
| LibreSpeed server list and servers | Only if you pick them |
| postman-echo.com | Upload sink used for some LibreSpeed servers |

## Files and environment variables

| Path | Contents |
|---|---|
| `~/.chaski/history.db` | Saved test results (SQLite) |
| `~/.chaski/config.json` | Optional defaults |

| Variable | Effect |
|---|---|
| `CHASKI_CONFIG` | Use a different config file |
| `CHASKI_THEME` | Set the color theme |
| `CHASKI_NO_UNICODE=1` | Force ASCII output |
| `CHASKI_LOOKUP_IP=1` | Allow the ipinfo.io lookup |
| `NO_COLOR` | Disable colors |

## Development

```bash
cargo build --release --locked
cargo test --release
cargo install cargo-audit && cargo audit   # check dependencies for advisories
```

Issues and pull requests are welcome. When reporting a bug, include the output of `chaski --version` and `chaski --doctor`, with `--privacy` on if you paste it publicly.

## Credits and license

Chaski is a fork of [**blip**](https://github.com/picogeeks/blip) by Soumitri Pattnaik ([picogeeks](https://picogeeks.com)). The speed-test engine is his work, and this project adds the medieval theme and a stricter privacy posture on top of it. Thank you for releasing it openly.

Released under the [MIT License](LICENSE). The original copyright notice is preserved.
