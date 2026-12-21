<div align="center">

```text
███ █ █ ███ ███ █ █ ●
█   █ █ █ █ █   █ █ █
█   ███ ███ ███ ██  █
█   █ █ █ █   █ █ █ █
███ █ █ █ █ ███ █ █ █
```

# Chaski

**A medieval-themed internet speed test for your terminal.**
Fast TUI and scriptable CLI, written in Rust. Named for the swift relay runners of the Inca road.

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

- **Interactive TUI** with live speed cards, sparklines and a saved run history.
- **One-shot CLI** with pretty, simple, JSON and CSV output, ideal for scripts and cron.
- **Latency, jitter, download and upload** measured against Cloudflare's speed servers by default.
- **Other servers:** pick LibreSpeed servers by ID, URL or country.
- **Medieval look:** royal gold and parchment default, plus `dragonfire`, `elven-forest` and `dungeon` palettes.
- **Eleven themes** in total, including Catppuccin, Dracula, Tokyo Night, Nord, Gruvbox and Solarized.
- **Privacy Mode** to redact network details from output.
- **Local history** stored in SQLite on your own machine.
- **Built-in diagnostics** with `--doctor`.
- **ASCII fallback** for terminals without Unicode support.
- **Single small binary,** no runtime to install.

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

### 1. Install Rust

```bash
sudo apt update && sudo apt install -y build-essential curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
rustc --version   # 1.85 or newer
```

On other systems, follow the instructions at [rustup.rs](https://rustup.rs).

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
chaski                 # interactive TUI
chaski --cli           # one-shot test, printed to the terminal
```

### TUI keys

| Key | Action |
|---|---|
| `R` | Run a speed test |
| `C` | Cycle the color theme |
| `G` | Choose a test server |
| `Q` | Quit |

The footer bar shows extra keys in the history view.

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

## Privacy and network behavior

Chaski is built to say as little as possible about you.

- **No update checks.** It never contacts GitHub to look for new versions.
- **No third-party IP lookup by default.** The ipinfo.io fallback runs only if you set `CHASKI_LOOKUP_IP=1`.
- **No telemetry.** Results are stored only in a local SQLite file.
- **Privacy Mode** (`--privacy`) redacts network details in output, which is handy before sharing a screenshot.
- **`#![forbid(unsafe_code)]`** is set for Chaski's own code.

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
# chaski
# chaski
# chaski
# chaski
