#![forbid(unsafe_code)]
mod cli;
mod config;
mod constants;
mod doctor;
mod engine;
mod history;
mod monitoring;
mod security;
mod sentinel_cli;
mod sentinel_tui;
mod servers;
mod theme;
mod tui;
mod update;

use clap::Parser;

use crate::cli::{
    render_man_page, resolve_cli_format, run_cli_check_update, run_cli_history,
    run_cli_list_servers, run_cli_test, run_install_desktop, run_uninstall_desktop, CliArgs,
    OutputFormat, SentinelCommand,
};
use crate::config::{load_config, resolve_settings, CliOverrides, THEME_ENV};
use crate::constants::{set_unicode, size_preset_for_mb};
use crate::doctor::run_doctor;
use crate::sentinel_cli::{run_cli_connections, run_cli_interfaces, run_cli_monitor};
use crate::servers::{
    default_servers_cache_path, load_server_catalog_with_custom, resolve_server, ServerSpec,
};
use crate::theme::THEME_ORDER;
use crate::tui::{run_tui, ExplicitPrefs};
use crate::update::UPDATE_INTERVAL_ENV;

#[cfg(test)]
mod tests;

fn main() {
    let args = CliArgs::parse();

    if args.man {
        print!("{}", render_man_page());
        std::process::exit(0);
    }

    if args.install_desktop {
        std::process::exit(run_install_desktop());
    }

    if args.uninstall_desktop {
        std::process::exit(run_uninstall_desktop());
    }

    let (config, config_issues) = load_config(None);
    for issue in &config_issues {
        eprintln!("chaski: config: {issue}");
    }
    if let Some(ref interval) = config.update_interval {
        if std::env::var_os(UPDATE_INTERVAL_ENV).is_none() {
            std::env::set_var(UPDATE_INTERVAL_ENV, interval);
        }
    }

    let overrides = CliOverrides {
        size: args.size,
        db: args.db.clone(),
        privacy: if args.privacy {
            Some(true)
        } else if args.no_privacy {
            Some(false)
        } else {
            None
        },
        no_color: if args.no_color {
            Some(true)
        } else if args.color {
            Some(false)
        } else {
            None
        },
        unicode: if args.unicode {
            Some(true)
        } else if args.no_unicode {
            Some(false)
        } else {
            None
        },
        theme: args.theme.clone(),
        server: args.server.clone(),
        country: args.country.clone(),
    };

    let settings = resolve_settings(&overrides, &config);
    set_unicode(settings.unicode);

    let preset_idx = size_preset_for_mb(settings.size);

    let as_json = args.json || args.format == Some(OutputFormat::Json);

    if let Some(cmd) = args.command {
        let code = match cmd {
            SentinelCommand::Interfaces { json } => run_cli_interfaces(
                json || as_json,
                settings.privacy,
                settings.no_color,
                &settings.theme,
            ),
            SentinelCommand::Monitor {
                interface,
                protocol,
                host,
                duration,
                max_packets,
                json,
            } => run_cli_monitor(
                interface.as_deref().or(Some(&settings.monitor_interface)),
                protocol.as_deref(),
                host.as_deref(),
                duration,
                max_packets,
                settings.privacy,
                settings.redact_sensitive,
                json || as_json,
                settings.no_color,
                &settings.theme,
            ),
            SentinelCommand::Connections {
                protocol,
                host,
                state,
                listening,
                json,
            } => run_cli_connections(
                protocol.as_deref(),
                host.as_deref(),
                state.as_deref(),
                listening,
                settings.privacy,
                json || as_json,
                settings.no_color,
                &settings.theme,
            ),
            SentinelCommand::Doctor { offline, json } => run_doctor(
                &settings.db,
                &config,
                &config_issues,
                offline || args.offline,
                json || as_json,
                settings.no_color,
            ),
        };
        std::process::exit(code);
    }

    if args.doctor {
        let code = run_doctor(
            &settings.db,
            &config,
            &config_issues,
            args.offline,
            as_json,
            settings.no_color,
        );
        std::process::exit(code);
    }

    if args.check_update || args.copy {
        let code = run_cli_check_update(as_json, settings.no_color, &settings.theme, args.copy);
        std::process::exit(code);
    }

    if let Some(limit) = args.history {
        let code = run_cli_history(
            limit,
            settings.privacy,
            &settings.db,
            as_json,
            settings.no_color,
            &settings.theme,
            args.server.as_deref(),
        );
        std::process::exit(code);
    }

    if args.list_servers {
        let catalog = load_server_catalog_with_custom(
            &default_servers_cache_path(),
            !args.offline,
            &config.servers,
        );
        let code = run_cli_list_servers(
            &catalog,
            settings.country.as_deref(),
            as_json,
            settings.no_color,
            &settings.theme,
        );
        std::process::exit(code);
    }

    let resolve_selected_server = || -> ServerSpec {
        if settings.server.is_none() && settings.country.is_none() {
            return ServerSpec::cloudflare();
        }
        let cache = default_servers_cache_path();
        let catalog = load_server_catalog_with_custom(&cache, false, &config.servers);
        match resolve_server(
            settings.server.as_deref(),
            settings.country.as_deref(),
            &catalog,
        ) {
            Ok(s) => s,
            Err(_) => {
                let refreshed = load_server_catalog_with_custom(&cache, true, &config.servers);
                match resolve_server(
                    settings.server.as_deref(),
                    settings.country.as_deref(),
                    &refreshed,
                ) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("chaski: {err}");
                        std::process::exit(1);
                    }
                }
            }
        }
    };

    if args.cli || args.simple || args.csv || args.json || args.format.is_some() {
        let selected_server = resolve_selected_server();
        let format = resolve_cli_format(&args);
        let code = run_cli_test(
            preset_idx,
            settings.privacy,
            !args.no_save,
            &settings.db,
            format,
            settings.no_color,
            &settings.theme,
            !args.no_update_check,
            &selected_server,
            args.expect_edge.as_deref(),
        );
        std::process::exit(code);
    }

    let selected_server = resolve_selected_server();
    let env_theme = std::env::var(THEME_ENV)
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let explicit = ExplicitPrefs {
        size: overrides.size.is_some() || config.size.is_some(),
        privacy: overrides.privacy.is_some() || config.privacy.is_some(),
        theme: overrides.theme.is_some()
            || THEME_ORDER.contains(&env_theme.as_str())
            || config.theme.is_some(),
        server: overrides.server.is_some()
            || overrides.country.is_some()
            || config.server.is_some()
            || config.country.is_some(),
    };

    match run_tui(
        settings.db,
        preset_idx,
        settings.privacy,
        settings.no_color,
        settings.theme,
        !args.no_update_check,
        explicit,
        selected_server,
        config.servers,
        settings.monitor_interface,
        settings.refresh_interval_ms,
        settings.max_events,
        settings.redact_sensitive,
    ) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("chaski: TUI error: {e}");
            std::process::exit(1);
        }
    }
}
