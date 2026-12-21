use std::process::ExitCode;

use clap::Parser;
use db2worm_core::Locale;
use db2worm_daemon::Theme;
use db2worm_lab::{LabOptions, ScenarioId, run_until_shutdown};
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "db2worm-lab",
    version,
    about = "Interactive local DB2WORM developer & QA laboratory (not bundled in releases)"
)]
struct Cli {
    /// Initial scenario preset (fresh-install, healthy-backup, broken-chain-alert, hotspare-standby, disaster-recovery, remote-auth-login, multi-server-enterprise, windows-prod-safe-onboarding, pg-physical-pitr).
    #[arg(long, default_value = "healthy-backup")]
    scenario: String,
    /// Loopback port serving the REAL DB2WORM embedded Web UI.
    #[arg(long, default_value_t = 8743)]
    ui_port: u16,
    /// Loopback port serving the Lab Control Panel & live Notification Sink.
    #[arg(long, default_value_t = 8744)]
    lab_port: u16,
    /// Initial UI language (`en` or `de`).
    #[arg(long, default_value = "en")]
    lang: String,
    /// Initial UI theme (`light` or `dark`).
    #[arg(long, default_value = "light")]
    theme: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let scenario = match ScenarioId::parse(&cli.scenario) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let opts = LabOptions {
        scenario,
        ui_port: cli.ui_port,
        lab_port: cli.lab_port,
        locale: Locale::parse_or_default(&cli.lang),
        theme: Theme::parse_or_default(&cli.theme),
    };

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(true);
    });

    match run_until_shutdown(opts, rx).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("DB2WORM Lab error: {err}");
            ExitCode::FAILURE
        }
    }
}
