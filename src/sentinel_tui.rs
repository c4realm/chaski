use std::time::{Duration, Instant};

use crossterm::event::KeyCode;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Padding, Paragraph, Wrap};
use ratatui::Frame;

use crate::constants::{render_sparkline_live, to_ascii, VERSION};
use crate::monitoring::connections::filter_connections;
use crate::monitoring::packets::{
    AppLayerInfo, NetworkInfo, PacketDirection, ParsedPacket, TransportInfo,
};
use crate::monitoring::{format_bytes, format_rate, MonitorEngine};
use crate::security::privacy::{format_hex_ascii, mask_ip, mask_mac, sanitize_for_terminal};
use crate::theme::TuiColors;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentinelTab {
    Watchtower,
    Couriers,
    Scroll,
    Realm,
    Watchmen,
    Performance,
    Settings,
}

impl SentinelTab {
    pub const ALL: [SentinelTab; 7] = [
        SentinelTab::Watchtower,
        SentinelTab::Couriers,
        SentinelTab::Scroll,
        SentinelTab::Realm,
        SentinelTab::Watchmen,
        SentinelTab::Performance,
        SentinelTab::Settings,
    ];

    pub fn number(self) -> &'static str {
        match self {
            SentinelTab::Watchtower => "1",
            SentinelTab::Couriers => "2",
            SentinelTab::Scroll => "3",
            SentinelTab::Realm => "4",
            SentinelTab::Watchmen => "5",
            SentinelTab::Performance => "6",
            SentinelTab::Settings => "7",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SentinelTab::Watchtower => "Watchtower",
            SentinelTab::Couriers => "Couriers",
            SentinelTab::Scroll => "Scroll",
            SentinelTab::Realm => "Realm",
            SentinelTab::Watchmen => "Watchmen",
            SentinelTab::Performance => "Perf",
            SentinelTab::Settings => "Settings",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

pub struct SentinelState {
    pub active_tab: SentinelTab,
    pub engine: MonitorEngine,
    pub packet_selected: usize,
    pub packet_scroll: usize,
    pub packet_detail_open: bool,
    pub packet_filter: String,
    pub editing_filter: bool,
    pub reveal_payload_until: Option<Instant>,
    pub conn_selected: usize,
    pub conn_scroll: usize,
    pub conn_listening_only: bool,
    pub conn_filter: String,
    pub iface_selected: usize,
    pub indicator_selected: usize,
    pub refresh_interval_ms: u64,
    pub status_banner: Option<(String, Instant)>,
}

impl SentinelState {
    pub fn new(
        default_iface: &str,
        max_events: usize,
        refresh_interval_ms: u64,
        redact_sensitive: bool,
    ) -> Self {
        let mut engine = MonitorEngine::new(Some(default_iface), max_events, redact_sensitive);
        // Attempt non-promiscuous capture automatically; degrade gracefully if unprivileged.
        let status_banner = match engine.start_capture(None, None) {
            Ok(()) => Some((
                format!(
                    "Monitoring {} (local-machine only, non-promiscuous)",
                    engine.selected_interface()
                ),
                Instant::now(),
            )),
            Err(e) => Some((e, Instant::now())),
        };
        Self {
            active_tab: SentinelTab::Watchtower,
            engine,
            packet_selected: 0,
            packet_scroll: 0,
            packet_detail_open: false,
            packet_filter: String::new(),
            editing_filter: false,
            reveal_payload_until: None,
            conn_selected: 0,
            conn_scroll: 0,
            conn_listening_only: false,
            conn_filter: String::new(),
            iface_selected: 0,
            indicator_selected: 0,
            refresh_interval_ms,
            status_banner,
        }
    }

    pub fn is_reveal_active(&self) -> bool {
        self.reveal_payload_until
            .is_some_and(|until| Instant::now() < until)
    }

    pub fn set_notice(&mut self, msg: impl Into<String>) {
        self.status_banner = Some((msg.into(), Instant::now()));
    }

    pub fn tick(&mut self) {
        self.engine
            .tick(Duration::from_millis(self.refresh_interval_ms));
        if let Some(until) = self.reveal_payload_until {
            if Instant::now() >= until {
                self.reveal_payload_until = None;
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.engine.stop_capture();
    }

    pub fn filtered_packet_indices(&self) -> Vec<usize> {
        let q = self.packet_filter.trim().to_ascii_lowercase();
        let packets = self.engine.packets();
        if q.is_empty() {
            return (0..packets.len()).collect();
        }
        packets
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.protocol.to_ascii_lowercase().contains(&q)
                    || p.src_addr.to_ascii_lowercase().contains(&q)
                    || p.dst_addr.to_ascii_lowercase().contains(&q)
                    || p.direction.as_str().to_ascii_lowercase().contains(&q)
                    || p.summary.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns true if the user requested to quit.
    pub fn handle_key(&mut self, code: KeyCode) -> bool {
        // Inline filter editing mode for Scroll / Couriers
        if self.editing_filter {
            match code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.editing_filter = false;
                }
                KeyCode::Backspace => match self.active_tab {
                    SentinelTab::Scroll => {
                        self.packet_filter.pop();
                        self.packet_selected = 0;
                        self.packet_scroll = 0;
                    }
                    SentinelTab::Couriers => {
                        self.conn_filter.pop();
                        self.conn_selected = 0;
                        self.conn_scroll = 0;
                    }
                    _ => {}
                },
                KeyCode::Char(c) if !c.is_control() => match self.active_tab {
                    SentinelTab::Scroll => {
                        self.packet_filter.push(c);
                        self.packet_selected = 0;
                        self.packet_scroll = 0;
                    }
                    SentinelTab::Couriers => {
                        self.conn_filter.push(c);
                        self.conn_selected = 0;
                        self.conn_scroll = 0;
                    }
                    _ => {}
                },
                _ => {}
            }
            return false;
        }

        // Packet detail modal
        if self.packet_detail_open {
            match code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | 'Q') => {
                    self.packet_detail_open = false;
                }
                KeyCode::Char('v' | 'V') => {
                    if self.is_reveal_active() {
                        self.reveal_payload_until = None;
                        self.set_notice("Sensitive payload redaction restored.");
                    } else {
                        self.reveal_payload_until = Some(Instant::now() + Duration::from_secs(15));
                        self.set_notice("Temporary hex reveal active for 15s (never persisted; decoded secrets stay redacted).");
                    }
                }
                KeyCode::Up => {
                    if self.packet_selected > 0 {
                        self.packet_selected -= 1;
                    }
                }
                KeyCode::Down => {
                    let len = self.filtered_packet_indices().len();
                    if self.packet_selected + 1 < len {
                        self.packet_selected += 1;
                    }
                }
                _ => {}
            }
            return false;
        }

        // Global Sentinel navigation
        match code {
            KeyCode::Char('q' | 'Q') => return true,
            KeyCode::Char('1') => {
                self.active_tab = SentinelTab::Watchtower;
                return false;
            }
            KeyCode::Char('2') => {
                self.active_tab = SentinelTab::Couriers;
                return false;
            }
            KeyCode::Char('3') => {
                self.active_tab = SentinelTab::Scroll;
                return false;
            }
            KeyCode::Char('4') => {
                self.active_tab = SentinelTab::Realm;
                self.engine.refresh_interfaces();
                return false;
            }
            KeyCode::Char('5') => {
                self.active_tab = SentinelTab::Watchmen;
                return false;
            }
            KeyCode::Char('6') => {
                self.active_tab = SentinelTab::Performance;
                return false;
            }
            KeyCode::Char('7') => {
                self.active_tab = SentinelTab::Settings;
                return false;
            }
            KeyCode::Tab => {
                self.active_tab = self.active_tab.next();
                return false;
            }
            KeyCode::BackTab => {
                self.active_tab = self.active_tab.prev();
                return false;
            }
            _ => {}
        }

        // Tab-specific controls
        match self.active_tab {
            SentinelTab::Watchtower => match code {
                KeyCode::Char('m' | 'M') => self.toggle_capture(),
                KeyCode::Char(' ') => self.toggle_pause(),
                KeyCode::Char('x' | 'X') => {
                    self.engine.clear_packets();
                    self.packet_selected = 0;
                    self.packet_scroll = 0;
                    self.set_notice("Cleared in-memory packet buffer.");
                }
                _ => {}
            },
            SentinelTab::Couriers => match code {
                KeyCode::Up => {
                    if self.conn_selected > 0 {
                        self.conn_selected -= 1;
                    }
                }
                KeyCode::Down => {
                    let len = filter_connections(
                        self.engine.connections(),
                        None,
                        Some(&self.conn_filter),
                        None,
                        self.conn_listening_only,
                    )
                    .len();
                    if self.conn_selected + 1 < len {
                        self.conn_selected += 1;
                    }
                }
                KeyCode::Char('l' | 'L') => {
                    self.conn_listening_only = !self.conn_listening_only;
                    self.conn_selected = 0;
                    self.conn_scroll = 0;
                }
                KeyCode::Char('/' | 'f' | 'F') => {
                    self.editing_filter = true;
                }
                KeyCode::Char('x' | 'X') => {
                    self.conn_filter.clear();
                    self.conn_selected = 0;
                    self.conn_scroll = 0;
                }
                _ => {}
            },
            SentinelTab::Scroll => match code {
                KeyCode::Up => {
                    if self.packet_selected > 0 {
                        self.packet_selected -= 1;
                    }
                }
                KeyCode::Down => {
                    let len = self.filtered_packet_indices().len();
                    if self.packet_selected + 1 < len {
                        self.packet_selected += 1;
                    }
                }
                KeyCode::Enter => {
                    if !self.filtered_packet_indices().is_empty() {
                        self.packet_detail_open = true;
                    }
                }
                KeyCode::Char(' ') => self.toggle_pause(),
                KeyCode::Char('m' | 'M') => self.toggle_capture(),
                KeyCode::Char('/' | 'f' | 'F') => {
                    self.editing_filter = true;
                }
                KeyCode::Char('x' | 'X') => {
                    self.engine.clear_packets();
                    self.packet_selected = 0;
                    self.packet_scroll = 0;
                    self.set_notice("Cleared in-memory packet buffer.");
                }
                KeyCode::Char('v' | 'V') => {
                    if self.is_reveal_active() {
                        self.reveal_payload_until = None;
                        self.set_notice("Sensitive payload redaction restored.");
                    } else {
                        self.reveal_payload_until = Some(Instant::now() + Duration::from_secs(15));
                        self.set_notice("Temporary hex reveal active for 15s (never persisted; decoded secrets stay redacted).");
                    }
                }
                _ => {}
            },
            SentinelTab::Realm => match code {
                KeyCode::Up => {
                    if self.iface_selected > 0 {
                        self.iface_selected -= 1;
                    }
                }
                KeyCode::Down => {
                    let len = self.engine.interfaces().len();
                    if self.iface_selected + 1 < len {
                        self.iface_selected += 1;
                    }
                }
                KeyCode::Enter => {
                    if let Some(iface) = self.engine.interfaces().get(self.iface_selected) {
                        let name = iface.name.clone();
                        self.engine.select_interface(&name);
                        self.set_notice(format!("Selected interface: {name}"));
                    }
                }
                KeyCode::Char('r' | 'R') => {
                    self.engine.refresh_interfaces();
                    let len = self.engine.interfaces().len();
                    if len == 0 {
                        self.iface_selected = 0;
                    } else if self.iface_selected >= len {
                        self.iface_selected = len - 1;
                    }
                    self.set_notice("Refreshed local network interfaces.");
                }
                KeyCode::Char('m' | 'M') => self.toggle_capture(),
                _ => {}
            },
            SentinelTab::Watchmen => match code {
                KeyCode::Up => {
                    if self.indicator_selected > 0 {
                        self.indicator_selected -= 1;
                    }
                }
                KeyCode::Down => {
                    let len = self.engine.indicators().len();
                    if self.indicator_selected + 1 < len {
                        self.indicator_selected += 1;
                    }
                }
                _ => {}
            },
            SentinelTab::Settings => match code {
                KeyCode::Char('r' | 'R') => {
                    let cur = self.engine.redact_sensitive();
                    self.engine.set_redact_sensitive(!cur);
                    self.set_notice(if !cur {
                        "Default sensitive-data redaction ENABLED."
                    } else {
                        "Default sensitive-data redaction DISABLED (session only)."
                    });
                }
                KeyCode::Char('+' | '=') => {
                    self.refresh_interval_ms = (self.refresh_interval_ms + 250).min(5000);
                }
                KeyCode::Char('-' | '_') => {
                    self.refresh_interval_ms =
                        self.refresh_interval_ms.saturating_sub(250).max(250);
                }
                _ => {}
            },
            SentinelTab::Performance => {}
        }

        false
    }

    fn toggle_capture(&mut self) {
        if self.engine.is_capturing() {
            self.engine.stop_capture();
            self.set_notice(format!(
                "Capture stopped on {}",
                self.engine.selected_interface()
            ));
        } else {
            match self.engine.start_capture(None, None) {
                Ok(()) => self.set_notice(format!(
                    "Capturing on {} (non-promiscuous, local only)",
                    self.engine.selected_interface()
                )),
                Err(e) => self.set_notice(e),
            }
        }
    }

    fn toggle_pause(&mut self) {
        let p = !self.engine.is_paused();
        self.engine.set_paused(p);
        self.set_notice(if p {
            "Display paused (bounded capture continues in background)."
        } else {
            "Display resumed."
        });
    }

    pub fn render_tab_bar(&self, f: &mut Frame, area: Rect, colors: &TuiColors, privacy: bool) {
        let mut spans = vec![
            Span::styled(
                to_ascii(" ◆ CHASKI "),
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(to_ascii("│ "), Style::default().fg(colors.muted)),
        ];
        for tab in SentinelTab::ALL {
            let active = tab == self.active_tab;
            let text = format!(" {} {} ", tab.number(), tab.label());
            let style = if active {
                Style::default()
                    .fg(colors.select_fg)
                    .bg(colors.select_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(colors.muted)
            };
            spans.push(Span::styled(text, style));
            spans.push(Span::raw(" "));
        }
        if privacy && area.width > 95 {
            spans.push(Span::styled(
                " PRIVACY ",
                Style::default()
                    .fg(colors.select_fg)
                    .bg(colors.warn)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        let line = Line::from(spans);
        let block = Paragraph::new(line);
        f.render_widget(block, area);
    }

    pub fn render_active_tab(
        &mut self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
        privacy: bool,
        theme_name: &str,
    ) {
        if area.height < 6 || area.width < 40 {
            f.render_widget(
                Paragraph::new("Terminal too small — resize to at least 80x24")
                    .style(Style::default().fg(colors.warn))
                    .alignment(Alignment::Center),
                area,
            );
            return;
        }

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(5), Constraint::Length(1)])
            .split(area);

        match self.active_tab {
            SentinelTab::Watchtower => {
                self.render_watchtower(f, chunks[0], colors, border_type, privacy)
            }
            SentinelTab::Couriers => {
                self.render_couriers(f, chunks[0], colors, border_type, privacy)
            }
            SentinelTab::Scroll => self.render_scroll(f, chunks[0], colors, border_type, privacy),
            SentinelTab::Realm => self.render_realm(f, chunks[0], colors, border_type, privacy),
            SentinelTab::Watchmen => self.render_watchmen(f, chunks[0], colors, border_type),
            SentinelTab::Settings => {
                self.render_settings(f, chunks[0], colors, border_type, privacy, theme_name)
            }
            SentinelTab::Performance => {}
        }

        self.render_footer(f, chunks[1], colors);

        if self.packet_detail_open {
            self.render_packet_detail_modal(f, area, colors, border_type, privacy);
        }
    }

    fn render_watchtower(
        &self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
        privacy: bool,
    ) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(5),
                Constraint::Length(7),
                Constraint::Min(6),
            ])
            .split(area);

        // Row 1: Traffic Summary Cards
        let cards = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(25),
                Constraint::Percentage(25),
                Constraint::Percentage(25),
                Constraint::Percentage(25),
            ])
            .split(rows[0]);

        let stats = self.engine.capture_stats();
        let (in_b, out_b, local_p, unk_p) = self.engine.direction_totals();
        let cap_label = if stats.running {
            "ACTIVE"
        } else if stats.permission_denied {
            "NO PERM"
        } else {
            "STOPPED"
        };
        let cap_col = if stats.running {
            colors.down
        } else if stats.permission_denied {
            colors.warn
        } else {
            colors.muted
        };

        let make_card = |title: &str, main: String, sub: String, col: ratatui::style::Color| {
            let block = Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(Style::default().fg(colors.muted))
                .title(Span::styled(
                    format!(" {title} "),
                    Style::default()
                        .fg(colors.accent)
                        .add_modifier(Modifier::BOLD),
                ));
            Paragraph::new(vec![
                Line::from(Span::styled(
                    main,
                    Style::default().fg(col).add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(sub, Style::default().fg(colors.muted))),
            ])
            .alignment(Alignment::Center)
            .block(block)
        };

        f.render_widget(
            make_card(
                "INTERFACE",
                self.engine.selected_interface().to_string(),
                format!("Capture: {cap_label} (local)"),
                cap_col,
            ),
            cards[0],
        );
        f.render_widget(
            make_card(
                "INBOUND",
                format_rate(self.engine.rx_rate_bps()),
                format!("Cap: {}", format_bytes(in_b)),
                colors.down,
            ),
            cards[1],
        );
        f.render_widget(
            make_card(
                "OUTBOUND",
                format_rate(self.engine.tx_rate_bps()),
                format!("Cap: {}", format_bytes(out_b)),
                colors.up,
            ),
            cards[2],
        );
        f.render_widget(
            make_card(
                "PACKETS",
                stats.packets_received.to_string(),
                format!(
                    "L:{local_p} U:{unk_p} D:{}",
                    stats.packets_os_dropped + stats.packets_queue_dropped
                ),
                colors.white,
            ),
            cards[3],
        );

        // Row 2: Live Rate Sparklines + Protocol Distribution
        let mid = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(rows[1]);

        let rate_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                " WATCHTOWER — LIVE THROUGHPUT & STATUS ",
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let rx_hist = self.engine.rx_rate_history();
        let tx_hist = self.engine.tx_rate_history();
        let rx_peak = rx_hist.iter().copied().fold(1.0_f64, f64::max);
        let tx_peak = tx_hist.iter().copied().fold(1.0_f64, f64::max);
        let rx_spark = if rx_hist.is_empty() {
            "collecting...".to_string()
        } else {
            render_sparkline_live(&rx_hist, Some(rx_peak), 0.0)
        };
        let tx_spark = if tx_hist.is_empty() {
            "collecting...".to_string()
        } else {
            render_sparkline_live(&tx_hist, Some(tx_peak), 0.0)
        };
        let status_msg = sanitize_for_terminal(&stats.status_message);
        let paused_tag = if self.engine.is_paused() {
            " [PAUSED]"
        } else {
            ""
        };
        let rate_lines = vec![
            Line::from(vec![
                Span::styled(
                    to_ascii("IN  ↓ "),
                    Style::default()
                        .fg(colors.down)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(rx_spark, Style::default().fg(colors.down)),
            ]),
            Line::from(vec![
                Span::styled(
                    to_ascii("OUT ↑ "),
                    Style::default().fg(colors.up).add_modifier(Modifier::BOLD),
                ),
                Span::styled(tx_spark, Style::default().fg(colors.up)),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                format!("{status_msg}{paused_tag}"),
                Style::default().fg(if stats.permission_denied {
                    colors.warn
                } else {
                    colors.muted
                }),
            )),
        ];
        f.render_widget(
            Paragraph::new(rate_lines)
                .block(rate_block)
                .wrap(Wrap { trim: true }),
            mid[0],
        );

        let proto_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                " PROTOCOL DISTRIBUTION ",
                Style::default()
                    .fg(colors.white)
                    .add_modifier(Modifier::BOLD),
            ));
        let mut proto_vec: Vec<(&String, &u64)> = self.engine.protocol_counts().iter().collect();
        proto_vec.sort_by(|a, b| b.1.cmp(a.1));
        let total_p: u64 = proto_vec.iter().map(|(_, c)| **c).sum();
        let proto_lines: Vec<Line> = if proto_vec.is_empty() {
            vec![Line::from(Span::styled(
                if stats.permission_denied {
                    "Packet capture unavailable — /proc/net active."
                } else {
                    "Waiting for packets on selected interface..."
                },
                Style::default().fg(colors.muted),
            ))]
        } else {
            proto_vec
                .into_iter()
                .take(4)
                .map(|(name, count)| {
                    let pct = if total_p > 0 {
                        (*count as f64 / total_p as f64) * 100.0
                    } else {
                        0.0
                    };
                    Line::from(vec![
                        Span::styled(
                            format!("{:<8}", name),
                            Style::default()
                                .fg(colors.accent)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("{:>6}  ({pct:>5.1}%)", count),
                            Style::default().fg(colors.white),
                        ),
                    ])
                })
                .collect()
        };
        f.render_widget(Paragraph::new(proto_lines).block(proto_block), mid[1]);

        // Row 3: Recent Connections | Recent DNS | Indicators
        let bot = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(38),
                Constraint::Percentage(32),
                Constraint::Percentage(30),
            ])
            .split(rows[2]);

        let conn_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                format!(" COURIERS ({}) ", self.engine.connections().len()),
                Style::default()
                    .fg(colors.white)
                    .add_modifier(Modifier::BOLD),
            ));
        let conn_lines: Vec<Line> = self
            .engine
            .connections()
            .iter()
            .take(bot[0].height.saturating_sub(2) as usize)
            .map(|c| {
                let target = if c.state == "LISTEN" {
                    format!("*:{}", c.local_port)
                } else {
                    format!("{}:{}", mask_ip(&c.remote_addr, privacy), c.remote_port)
                };
                Line::from(vec![
                    Span::styled(
                        format!("{:<4} ", c.protocol),
                        Style::default().fg(colors.accent),
                    ),
                    Span::styled(
                        format!("{:<11} ", c.process.chars().take(11).collect::<String>()),
                        Style::default().fg(colors.white),
                    ),
                    Span::styled(target, Style::default().fg(colors.muted)),
                ])
            })
            .collect();
        f.render_widget(Paragraph::new(conn_lines).block(conn_block), bot[0]);

        let dns_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                " RECENT DNS ",
                Style::default()
                    .fg(colors.white)
                    .add_modifier(Modifier::BOLD),
            ));
        let dns_lines: Vec<Line> = if self.engine.dns_events().is_empty() {
            vec![
                Line::from(Span::styled(
                    "No plaintext DNS seen yet.",
                    Style::default().fg(colors.muted),
                )),
                Line::from(Span::styled(
                    "(DoH/DoT/cache hide queries)",
                    Style::default().fg(colors.muted),
                )),
            ]
        } else {
            self.engine
                .dns_events()
                .iter()
                .take(bot[1].height.saturating_sub(2) as usize)
                .map(|d| {
                    let dir = if d.is_response { "←" } else { "→" };
                    Line::from(vec![
                        Span::styled(
                            to_ascii(&format!("{dir} {} ", d.query_type)),
                            Style::default().fg(colors.accent),
                        ),
                        Span::styled(d.query_name.clone(), Style::default().fg(colors.white)),
                    ])
                })
                .collect()
        };
        f.render_widget(Paragraph::new(dns_lines).block(dns_block), bot[1]);

        let ind_list = self.engine.indicators();
        let ind_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(if ind_list.is_empty() {
                colors.muted
            } else {
                colors.warn
            }))
            .title(Span::styled(
                format!(" WATCHMEN ({}) ", ind_list.len()),
                Style::default()
                    .fg(if ind_list.is_empty() {
                        colors.white
                    } else {
                        colors.warn
                    })
                    .add_modifier(Modifier::BOLD),
            ));
        let ind_lines: Vec<Line> = if ind_list.is_empty() {
            vec![Line::from(Span::styled(
                "No unusual indicators observed.",
                Style::default().fg(colors.muted),
            ))]
        } else {
            ind_list
                .iter()
                .take(bot[2].height.saturating_sub(2) as usize)
                .map(|ind| {
                    Line::from(vec![
                        Span::styled(
                            format!("[{}] ", ind.severity.label()),
                            Style::default()
                                .fg(colors.warn)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(ind.title.clone(), Style::default().fg(colors.white)),
                    ])
                })
                .collect()
        };
        f.render_widget(Paragraph::new(ind_lines).block(ind_block), bot[2]);
    }

    fn render_couriers(
        &mut self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
        privacy: bool,
    ) {
        let filtered = filter_connections(
            self.engine.connections(),
            None,
            Some(&self.conn_filter),
            None,
            self.conn_listening_only,
        );
        if self.conn_selected >= filtered.len() && !filtered.is_empty() {
            self.conn_selected = filtered.len() - 1;
        }
        let filter_tag = if self.editing_filter {
            format!(" | Filter: {}_ ", self.conn_filter)
        } else if !self.conn_filter.is_empty() {
            format!(" | Filter: {} ", self.conn_filter)
        } else {
            String::new()
        };
        let listen_tag = if self.conn_listening_only {
            " [LISTEN ONLY]"
        } else {
            ""
        };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                format!(
                    " COURIERS — ACTIVE CONNECTIONS ({}){listen_tag}{filter_tag} ",
                    filtered.len()
                ),
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(area);
        f.render_widget(block, area);

        if inner.height < 2 {
            return;
        }
        let hdr = format!(
            "  {:<5} {:<21} {:<21} {:<12} {:<6} {}",
            "PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS"
        );
        f.render_widget(
            Paragraph::new(Span::styled(
                hdr,
                Style::default()
                    .fg(colors.muted)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )),
            Rect::new(inner.x, inner.y, inner.width, 1),
        );

        let list_h = inner.height.saturating_sub(2) as usize;
        if self.conn_selected < self.conn_scroll {
            self.conn_scroll = self.conn_selected;
        } else if list_h > 0 && self.conn_selected >= self.conn_scroll + list_h {
            self.conn_scroll = self.conn_selected + 1 - list_h;
        }

        if filtered.is_empty() {
            f.render_widget(
                Paragraph::new(Span::styled(
                    "No matching active connections found.",
                    Style::default().fg(colors.muted),
                ))
                .alignment(Alignment::Center),
                Rect::new(inner.x, inner.y + 2, inner.width, 1),
            );
        }

        for (i, c) in filtered
            .iter()
            .skip(self.conn_scroll)
            .take(list_h)
            .enumerate()
        {
            let actual = self.conn_scroll + i;
            let sel = actual == self.conn_selected;
            let local = format!("{}:{}", mask_ip(&c.local_addr, privacy), c.local_port);
            let remote = format!("{}:{}", mask_ip(&c.remote_addr, privacy), c.remote_port);
            let pid = c
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string());
            let row_style = if sel {
                Style::default()
                    .fg(colors.select_fg)
                    .bg(colors.select_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(colors.white)
            };
            let prefix = if sel {
                to_ascii("▸ ")
            } else {
                "  ".to_string()
            };
            let text = format!(
                "{prefix}{:<5} {:<21} {:<21} {:<12} {:<6} {}",
                c.protocol,
                local.chars().take(21).collect::<String>(),
                remote.chars().take(21).collect::<String>(),
                c.state,
                pid,
                c.process
            );
            f.render_widget(
                Paragraph::new(Span::styled(text, row_style)),
                Rect::new(inner.x, inner.y + 1 + i as u16, inner.width, 1),
            );
        }

        f.render_widget(
            Paragraph::new(Span::styled(
                "Note: Process attribution reads /proc/<pid>/fd without root; restricted sockets show 'Unavailable'.",
                Style::default().fg(colors.muted),
            )),
            Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1),
        );
    }

    fn render_scroll(
        &mut self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
        privacy: bool,
    ) {
        let indices = self.filtered_packet_indices();
        if self.packet_selected >= indices.len() && !indices.is_empty() {
            self.packet_selected = indices.len() - 1;
        }
        let filter_tag = if self.editing_filter {
            format!(" | Filter: {}_ ", self.packet_filter)
        } else if !self.packet_filter.is_empty() {
            format!(" | Filter: {} ", self.packet_filter)
        } else {
            String::new()
        };
        let paused_tag = if self.engine.is_paused() {
            " [PAUSED]"
        } else {
            ""
        };

        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                format!(
                    " THE SCROLL — PACKETS ({}){paused_tag}{filter_tag} ",
                    indices.len()
                ),
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(area);
        f.render_widget(block, area);

        if inner.height < 3 {
            return;
        }

        let hdr = format!(
            "  {:<5} {:<12} {:<7} {:<6} {:>5}  {:<21} {:<21} {}",
            "ID", "TIME", "DIR", "PROTO", "LEN", "SOURCE", "DEST", "SUMMARY"
        );
        f.render_widget(
            Paragraph::new(Span::styled(
                hdr,
                Style::default()
                    .fg(colors.muted)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )),
            Rect::new(inner.x, inner.y, inner.width, 1),
        );

        let list_h = inner.height.saturating_sub(2) as usize;
        if self.packet_selected < self.packet_scroll {
            self.packet_scroll = self.packet_selected;
        } else if list_h > 0 && self.packet_selected >= self.packet_scroll + list_h {
            self.packet_scroll = self.packet_selected + 1 - list_h;
        }

        let packets = self.engine.packets();
        if indices.is_empty() {
            let msg = if self.engine.capture_stats().permission_denied {
                "Packet capture permission denied. Grant CAP_NET_RAW: sudo setcap cap_net_raw+eip \"$(which chaski)\"."
            } else {
                "No packets captured yet — press [M] to start capture or clear filter."
            };
            f.render_widget(
                Paragraph::new(Span::styled(msg, Style::default().fg(colors.warn)))
                    .alignment(Alignment::Center),
                Rect::new(inner.x, inner.y + 2, inner.width, 1),
            );
        } else {
            for (vis, &pkt_idx) in indices
                .iter()
                .skip(self.packet_scroll)
                .take(list_h)
                .enumerate()
            {
                let Some(p) = packets.get(pkt_idx) else {
                    continue;
                };
                let actual = self.packet_scroll + vis;
                let sel = actual == self.packet_selected;
                let dir_col = match p.direction {
                    PacketDirection::Out => colors.up,
                    PacketDirection::In => colors.down,
                    PacketDirection::Local => colors.accent,
                    PacketDirection::Unknown => colors.muted,
                };
                let src = match p.src_port {
                    Some(port) => format!("{}:{port}", mask_ip(&p.src_addr, privacy)),
                    None => mask_ip(&p.src_addr, privacy),
                };
                let dst = match p.dst_port {
                    Some(port) => format!("{}:{port}", mask_ip(&p.dst_addr, privacy)),
                    None => mask_ip(&p.dst_addr, privacy),
                };
                let bg = if sel {
                    colors.select_bg
                } else {
                    ratatui::style::Color::Reset
                };
                let base_fg = if sel { colors.select_fg } else { colors.white };
                let spans = vec![
                    Span::styled(
                        if sel {
                            to_ascii("▸ ")
                        } else {
                            "  ".to_string()
                        },
                        Style::default().fg(colors.accent).bg(bg),
                    ),
                    Span::styled(
                        format!("{:<5} ", p.id),
                        Style::default().fg(colors.muted).bg(bg),
                    ),
                    Span::styled(
                        format!("{:<12} ", p.timestamp_str),
                        Style::default().fg(colors.muted).bg(bg),
                    ),
                    Span::styled(
                        format!("{:<7} ", p.direction.as_str()),
                        Style::default()
                            .fg(dir_col)
                            .bg(bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{:<6} ", p.protocol),
                        Style::default()
                            .fg(colors.accent)
                            .bg(bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{:>5}  ", p.length),
                        Style::default().fg(base_fg).bg(bg),
                    ),
                    Span::styled(
                        format!("{:<21} ", src.chars().take(21).collect::<String>()),
                        Style::default().fg(base_fg).bg(bg),
                    ),
                    Span::styled(
                        format!("{:<21} ", dst.chars().take(21).collect::<String>()),
                        Style::default().fg(base_fg).bg(bg),
                    ),
                    Span::styled(
                        p.summary.clone(),
                        Style::default()
                            .fg(if sel { colors.select_fg } else { colors.muted })
                            .bg(bg),
                    ),
                ];
                f.render_widget(
                    Paragraph::new(Line::from(spans)),
                    Rect::new(inner.x, inner.y + 1 + vis as u16, inner.width, 1),
                );
            }
        }

        let reveal_note = if self.is_reveal_active() {
            "PAYLOAD REVEAL: TEMPORARY (15s) — never persisted"
        } else {
            "Payloads redacted by default & never written to disk · [Enter] Inspect · [V] Temp Reveal"
        };
        f.render_widget(
            Paragraph::new(Span::styled(
                reveal_note,
                Style::default().fg(if self.is_reveal_active() {
                    colors.warn
                } else {
                    colors.muted
                }),
            )),
            Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1),
        );
    }

    fn render_packet_detail_modal(
        &self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
        privacy: bool,
    ) {
        let indices = self.filtered_packet_indices();
        let Some(&pkt_idx) = indices.get(self.packet_selected) else {
            return;
        };
        let Some(p) = self.engine.packets().get(pkt_idx) else {
            return;
        };

        let w = area.width.saturating_sub(6).min(92);
        let h = area.height.saturating_sub(4).min(30);
        let rect = Rect::new((area.width - w) / 2, (area.height - h) / 2, w, h);
        f.render_widget(Clear, rect);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::new(2, 2, 1, 1))
            .border_style(Style::default().fg(colors.accent))
            .title(Span::styled(
                format!(
                    " PACKET #{} — {} ({}) ",
                    p.id,
                    p.protocol,
                    p.confidence.label()
                ),
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));

        let lines = self.build_packet_detail_lines(p, colors, privacy);
        f.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            rect,
        );
    }

    fn build_packet_detail_lines(
        &self,
        p: &ParsedPacket,
        colors: &TuiColors,
        privacy: bool,
    ) -> Vec<Line<'static>> {
        let kv = |k: &'static str, v: String, col: ratatui::style::Color| {
            Line::from(vec![
                Span::styled(format!("{k:<15}: "), Style::default().fg(colors.muted)),
                Span::styled(v, Style::default().fg(col)),
            ])
        };

        let src_disp = match p.src_port {
            Some(port) => format!("{}:{port}", mask_ip(&p.src_addr, privacy)),
            None => mask_ip(&p.src_addr, privacy),
        };
        let dst_disp = match p.dst_port {
            Some(port) => format!("{}:{port}", mask_ip(&p.dst_addr, privacy)),
            None => mask_ip(&p.dst_addr, privacy),
        };

        let mut lines = vec![
            kv("Timestamp", p.timestamp_str.clone(), colors.white),
            kv("Direction", p.direction.as_str().to_string(), colors.accent),
            kv("Interface", p.interface.clone(), colors.white),
            kv(
                "Protocol",
                format!("{} ({})", p.protocol, p.confidence.label()),
                colors.accent,
            ),
            kv("Source", src_disp, colors.white),
            kv("Destination", dst_disp, colors.white),
            kv(
                "Packet Length",
                format!("{} bytes (captured {} B)", p.length, p.captured_length),
                colors.white,
            ),
        ];

        if let Some(ref l2) = p.l2 {
            let mac_info = match (&l2.src_mac, &l2.dst_mac) {
                (Some(s), Some(d)) => {
                    format!("{} -> {}", mask_mac(s, privacy), mask_mac(d, privacy))
                }
                _ => l2.link_type.clone(),
            };
            lines.push(kv("Link Layer", mac_info, colors.muted));
        }

        match &p.network {
            Some(NetworkInfo::Ipv4 { ttl, protocol, .. }) => {
                lines.push(kv(
                    "IPv4 Details",
                    format!("TTL={ttl}, proto={protocol}"),
                    colors.muted,
                ));
            }
            Some(NetworkInfo::Ipv6 {
                hop_limit,
                next_header,
                ..
            }) => {
                lines.push(kv(
                    "IPv6 Details",
                    format!("hop_limit={hop_limit}, next_header={next_header}"),
                    colors.muted,
                ));
            }
            _ => {}
        }

        match &p.transport {
            Some(TransportInfo::Tcp {
                flags,
                seq,
                ack,
                window,
                ..
            }) => {
                lines.push(kv(
                    "TCP Flags",
                    format!("{} (seq={seq}, ack={ack}, win={window})", flags.summary()),
                    colors.warn,
                ));
            }
            Some(TransportInfo::Udp { length, .. }) => {
                lines.push(kv("UDP Length", format!("{length} bytes"), colors.muted));
            }
            Some(TransportInfo::Icmp {
                icmp_type,
                code,
                description,
            }) => {
                lines.push(kv(
                    "ICMP",
                    format!("type={icmp_type} code={code} ({description})"),
                    colors.muted,
                ));
            }
            Some(TransportInfo::Icmpv6 {
                icmp_type,
                code,
                description,
            }) => {
                lines.push(kv(
                    "ICMPv6",
                    format!("type={icmp_type} code={code} ({description})"),
                    colors.muted,
                ));
            }
            None => {}
        }

        match &p.app {
            AppLayerInfo::Dns(dns) => {
                for q in dns.questions.iter().take(2) {
                    lines.push(kv(
                        "DNS Query",
                        format!("{} ({})", q.name, q.qtype_name),
                        colors.down,
                    ));
                }
                for a in dns.answers.iter().take(3) {
                    lines.push(kv(
                        "DNS Answer",
                        format!("{} {} (TTL {}s)", a.rtype_name, a.data, a.ttl),
                        colors.down,
                    ));
                }
            }
            AppLayerInfo::Tls(tls) => {
                let sni = tls.sni.as_deref().unwrap_or("(not visible)");
                lines.push(kv(
                    "TLS Metadata",
                    format!("{} · {} · SNI={sni}", tls.record_type, tls.tls_version),
                    colors.accent,
                ));
            }
            AppLayerInfo::Http(http) => {
                for (hk, hv) in http.headers.iter().take(4) {
                    lines.push(kv("HTTP Header", format!("{hk}: {hv}"), colors.white));
                }
            }
            _ => {}
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Explanation:",
            Style::default()
                .fg(colors.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            p.explanation.clone(),
            Style::default().fg(colors.white),
        )));
        lines.push(kv("Payload", p.payload_status.clone(), colors.muted));

        for note in &p.notes {
            lines.push(Line::from(Span::styled(
                format!("Note: {note}"),
                Style::default().fg(colors.warn),
            )));
        }

        lines.push(Line::from(""));
        let reveal = self.is_reveal_active();
        let redact = self.engine.redact_sensitive();
        lines.push(Line::from(Span::styled(
            if reveal {
                "Hex / ASCII Preview (TEMPORARY REVEAL ACTIVE):"
            } else {
                "Hex / ASCII Preview (payload redacted by default):"
            },
            Style::default()
                .fg(colors.muted)
                .add_modifier(Modifier::BOLD),
        )));
        for hline in format_hex_ascii(&p.hex_preview, p.header_len, redact, reveal, 128) {
            lines.push(Line::from(Span::styled(
                hline,
                Style::default().fg(colors.muted),
            )));
        }

        lines
    }

    fn render_realm(
        &self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
        privacy: bool,
    ) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(8)])
            .split(area);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                " THE REALM — LOCAL NETWORK INTERFACES ",
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = block.inner(rows[0]);
        f.render_widget(block, rows[0]);

        let hdr = format!(
            "  {:<12} {:<10} {:<8} {:<5} {:<20} {:>10} {:>10}",
            "NAME", "TYPE", "STATE", "DEF", "ADDRESS", "RX", "TX"
        );
        f.render_widget(
            Paragraph::new(Span::styled(
                hdr,
                Style::default()
                    .fg(colors.muted)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )),
            Rect::new(inner.x, inner.y, inner.width, 1),
        );

        for (i, iface) in self.engine.interfaces().iter().enumerate() {
            if i + 1 >= inner.height as usize {
                break;
            }
            let sel = i == self.iface_selected;
            let active = iface.name == self.engine.selected_interface();
            let addr = iface
                .ipv4_addrs
                .first()
                .or_else(|| iface.ipv6_addrs.first())
                .map(|ip| mask_ip(ip, privacy))
                .unwrap_or_else(|| "-".to_string());
            let prefix = if sel {
                to_ascii("▸ ")
            } else if active {
                to_ascii("● ")
            } else {
                "  ".to_string()
            };
            let style = if sel {
                Style::default()
                    .fg(colors.select_fg)
                    .bg(colors.select_bg)
                    .add_modifier(Modifier::BOLD)
            } else if active {
                Style::default().fg(colors.accent)
            } else {
                Style::default().fg(colors.white)
            };
            let line = format!(
                "{prefix}{:<12} {:<10} {:<8} {:<5} {:<20} {:>10} {:>10}",
                iface.name,
                iface.kind,
                iface.state,
                if iface.is_default_route { "yes" } else { "-" },
                addr.chars().take(20).collect::<String>(),
                format_bytes(iface.rx_bytes),
                format_bytes(iface.tx_bytes),
            );
            f.render_widget(
                Paragraph::new(Span::styled(line, style)),
                Rect::new(inner.x, inner.y + 1 + i as u16, inner.width, 1),
            );
        }

        let info_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                " LOCAL-ONLY CAPTURE & LIMITATIONS ",
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let info_lines = vec![
            Line::from(Span::styled(
                "Scope: Monitors ONLY traffic visible to this Linux machine. Promiscuous mode is permanently disabled.",
                Style::default().fg(colors.white),
            )),
            Line::from(Span::styled(
                "Permissions: Prefer granting capabilities instead of running as root:",
                Style::default().fg(colors.muted),
            )),
            Line::from(Span::styled(
                "  sudo setcap cap_net_raw+eip \"$(which chaski)\"",
                Style::default().fg(colors.accent),
            )),
            Line::from(Span::styled(
                "Visibility limits: HTTPS/TLS, QUIC, DoH/DoT, and cached DNS prevent inspecting encrypted payloads or all domains.",
                Style::default().fg(colors.muted),
            )),
            Line::from(Span::styled(
                "Privacy: Packet payloads are never persisted to disk and no PCAP files are created automatically.",
                Style::default().fg(colors.muted),
            )),
        ];
        f.render_widget(
            Paragraph::new(info_lines)
                .block(info_block)
                .wrap(Wrap { trim: true }),
            rows[1],
        );
    }

    fn render_watchmen(
        &self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
    ) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(area);

        let list = self.engine.indicators();
        let list_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::horizontal(1))
            .border_style(Style::default().fg(colors.muted))
            .title(Span::styled(
                format!(" WATCHMEN — INDICATORS ({}) ", list.len()),
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));
        let list_inner = list_block.inner(cols[0]);
        f.render_widget(list_block, cols[0]);

        if list.is_empty() {
            f.render_widget(
                Paragraph::new(vec![
                    Line::from(Span::styled("No unusual indicators detected yet.", Style::default().fg(colors.white))),
                    Line::from(""),
                    Line::from(Span::styled(
                        "Chaski observes local traffic patterns such as repeated SYN attempts, resets, DNS bursts, uncommon ports, and new listening sockets.",
                        Style::default().fg(colors.muted),
                    )),
                ])
                .wrap(Wrap { trim: true }),
                list_inner,
            );
        } else {
            for (i, ind) in list.iter().enumerate() {
                if i >= list_inner.height as usize {
                    break;
                }
                let sel = i == self.indicator_selected;
                let style = if sel {
                    Style::default()
                        .fg(colors.select_fg)
                        .bg(colors.select_bg)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(colors.white)
                };
                let line = format!(
                    "{} [{}] {} ({})",
                    if sel {
                        to_ascii("▸")
                    } else {
                        " ".to_string()
                    },
                    ind.severity.label(),
                    ind.title,
                    ind.timestamp_str
                );
                f.render_widget(
                    Paragraph::new(Span::styled(line, style)),
                    Rect::new(list_inner.x, list_inner.y + i as u16, list_inner.width, 1),
                );
            }
        }

        let detail_block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::new(2, 2, 1, 1))
            .border_style(Style::default().fg(colors.accent))
            .title(Span::styled(
                " INDICATOR EXPLANATION ",
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));

        if let Some(ind) = list.get(self.indicator_selected) {
            let lines = vec![
                Line::from(Span::styled(
                    format!("{} — {}", ind.severity.label(), ind.title),
                    Style::default()
                        .fg(colors.warn)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Observation:",
                    Style::default()
                        .fg(colors.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    ind.observation.clone(),
                    Style::default().fg(colors.white),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Why this matters:",
                    Style::default()
                        .fg(colors.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    ind.why_it_matters.clone(),
                    Style::default().fg(colors.white),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Why it may be benign:",
                    Style::default()
                        .fg(colors.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    ind.why_not_malicious.clone(),
                    Style::default().fg(colors.muted),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Recommended investigation:",
                    Style::default()
                        .fg(colors.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    ind.next_steps.clone(),
                    Style::default().fg(colors.white),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    ind.assessment.clone(),
                    Style::default().fg(colors.warn),
                )),
            ];
            f.render_widget(
                Paragraph::new(lines)
                    .block(detail_block)
                    .wrap(Wrap { trim: true }),
                cols[1],
            );
        } else {
            f.render_widget(
                Paragraph::new(Span::styled(
                    "Select an indicator to read its observation, benign explanations, and next steps.",
                    Style::default().fg(colors.muted),
                ))
                .block(detail_block)
                .wrap(Wrap { trim: true }),
                cols[1],
            );
        }
    }

    fn render_settings(
        &self,
        f: &mut Frame,
        area: Rect,
        colors: &TuiColors,
        border_type: BorderType,
        privacy: bool,
        theme_name: &str,
    ) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .padding(Padding::new(2, 2, 1, 1))
            .border_style(Style::default().fg(colors.accent))
            .title(Span::styled(
                format!(" SETTINGS — CHASKI v{VERSION} (THE NETWORK SENTINEL) "),
                Style::default()
                    .fg(colors.accent)
                    .add_modifier(Modifier::BOLD),
            ));

        let kv = |k: &'static str, v: String, col: ratatui::style::Color| {
            Line::from(vec![
                Span::styled(format!("{k:<28}: "), Style::default().fg(colors.muted)),
                Span::styled(v, Style::default().fg(col).add_modifier(Modifier::BOLD)),
            ])
        };

        let lines = vec![
            kv("Active Theme [C]", theme_name.to_string(), colors.accent),
            kv(
                "Privacy Mode [P]",
                if privacy {
                    "ON (redacted)".to_string()
                } else {
                    "OFF".to_string()
                },
                if privacy { colors.warn } else { colors.white },
            ),
            kv(
                "Selected Interface",
                self.engine.selected_interface().to_string(),
                colors.white,
            ),
            kv(
                "Refresh Interval [-/+]",
                format!("{} ms", self.refresh_interval_ms),
                colors.white,
            ),
            kv(
                "Redact Sensitive Data [R]",
                if self.engine.redact_sensitive() {
                    "ON (recommended)".to_string()
                } else {
                    "OFF (session only)".to_string()
                },
                if self.engine.redact_sensitive() {
                    colors.down
                } else {
                    colors.warn
                },
            ),
            kv(
                "Promiscuous Mode",
                "DISABLED (hard-enforced, local machine only)".to_string(),
                colors.down,
            ),
            kv(
                "Persist Packet Payloads",
                "DISABLED (hard-enforced, never stored)".to_string(),
                colors.down,
            ),
            kv(
                "Automatic PCAP Recording",
                "DISABLED (never created automatically)".to_string(),
                colors.down,
            ),
            Line::from(""),
            Line::from(Span::styled(
                "Configuration file: ~/.chaski/config.json (override with CHASKI_CONFIG)",
                Style::default().fg(colors.muted),
            )),
            Line::from(Span::styled(
                "Performance history: ~/.chaski/history.db (speed-test results only)",
                Style::default().fg(colors.muted),
            )),
            Line::from(Span::styled(
                "No telemetry, no external threat-intel reporting, no automatic update checks.",
                Style::default().fg(colors.muted),
            )),
        ];
        f.render_widget(
            Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
            area,
        );
    }

    fn render_footer(&self, f: &mut Frame, area: Rect, colors: &TuiColors) {
        let hints = match self.active_tab {
            SentinelTab::Watchtower => "[1-7/Tab] Views  [M] Start/Stop Cap  [Space] Pause  [X] Clear  [P] Privacy  [C] Theme  [Q] Quit",
            SentinelTab::Couriers => "[↑/↓] Select  [L] Listen Only  [/] Filter  [X] Clear Filter  [P] Privacy  [Q] Quit",
            SentinelTab::Scroll => "[↑/↓] Select  [Enter] Inspect  [/] Filter  [V] Reveal 15s  [Space] Pause  [M] Cap  [X] Clear  [Q] Quit",
            SentinelTab::Realm => "[↑/↓] Select  [Enter] Use Interface  [R] Refresh  [M] Start/Stop Cap  [Q] Quit",
            SentinelTab::Watchmen => "[↑/↓] Select Indicator  [2] Couriers  [3] Scroll  [Q] Quit",
            SentinelTab::Settings => "[C] Cycle Theme  [P] Privacy  [R] Toggle Redaction  [-/+] Refresh Rate  [Q] Quit",
            SentinelTab::Performance => "",
        };

        let text = if let Some((ref msg, at)) = self.status_banner {
            if at.elapsed() < Duration::from_secs(6) && self.active_tab == SentinelTab::Watchtower {
                format!("{hints}   |   {}", sanitize_for_terminal(msg))
            } else {
                hints.to_string()
            }
        } else {
            hints.to_string()
        };

        f.render_widget(
            Paragraph::new(Span::styled(
                to_ascii(&text),
                Style::default().fg(colors.muted),
            )),
            area,
        );
    }
}
