pub mod scenarios;
pub mod server;

use std::net::SocketAddr;
use std::sync::Arc;

use db2worm_core::Locale;
use db2worm_daemon::Theme;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::info;

pub use scenarios::{
    LAB_DEMO_ADMIN_TOKEN, LAB_DEMO_ARCHIVE_PASSWORD, LabSandbox, ScenarioId, ScenarioMeta,
};
pub use server::{
    CapturedSinkEvent, LabController, LabStateSnapshot, build_lab_control_router,
    build_ui_proxy_router,
};

/// Startup parameters for the local interactive DB2WORM Lab harness.
#[derive(Debug, Clone)]
pub struct LabOptions {
    pub scenario: ScenarioId,
    pub ui_port: u16,
    pub lab_port: u16,
    pub locale: Locale,
    pub theme: Theme,
}

impl Default for LabOptions {
    fn default() -> Self {
        Self {
            scenario: ScenarioId::HealthyBackup,
            ui_port: 8743,
            lab_port: 8744,
            locale: Locale::En,
            theme: Theme::Light,
        }
    }
}

/// Running loopback servers (`db2wormd` real Web UI + Lab Control Panel & Sink).
pub struct RunningLab {
    pub ui_addr: SocketAddr,
    pub lab_addr: SocketAddr,
    pub controller: Arc<LabController>,
    shutdown_tx: watch::Sender<bool>,
    ui_task: JoinHandle<()>,
    lab_task: JoinHandle<()>,
}

impl RunningLab {
    /// Gracefully shuts down both loopback servers, drains running sandbox jobs, and cleans up temp data.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.ui_task.await;
        let _ = self.lab_task.await;
        self.controller
            .drain_all_sandboxes(std::time::Duration::from_secs(5))
            .await;
    }
}

/// Starts both the REAL `db2wormd` Web UI router and the Lab Control Panel / Sink on `127.0.0.1`.
pub async fn start_lab_servers(opts: LabOptions) -> Result<RunningLab, String> {
    let ui_listener = TcpListener::bind(("127.0.0.1", opts.ui_port))
        .await
        .map_err(|e| format!("bind UI port 127.0.0.1:{}: {e}", opts.ui_port))?;
    let lab_listener = TcpListener::bind(("127.0.0.1", opts.lab_port))
        .await
        .map_err(|e| format!("bind Lab port 127.0.0.1:{}: {e}", opts.lab_port))?;

    let ui_addr = ui_listener
        .local_addr()
        .map_err(|e| format!("inspect UI addr: {e}"))?;
    let lab_addr = lab_listener
        .local_addr()
        .map_err(|e| format!("inspect Lab addr: {e}"))?;

    let ui_base_url = format!("http://{ui_addr}");
    let lab_base_url = format!("http://{lab_addr}");
    let controller = Arc::new(LabController::new(
        opts.scenario,
        lab_base_url.clone(),
        ui_base_url.clone(),
        ui_addr.to_string(),
        opts.locale,
        opts.theme,
    )?);

    let (shutdown_tx, mut ui_rx) = watch::channel(false);
    let mut lab_rx = shutdown_tx.subscribe();

    let ui_router = build_ui_proxy_router(controller.clone());
    let lab_router = build_lab_control_router(controller.clone());

    let ui_task = tokio::spawn(async move {
        let _ = axum::serve(ui_listener, ui_router)
            .with_graceful_shutdown(async move {
                let _ = ui_rx.wait_for(|v| *v).await;
            })
            .await;
    });

    let lab_task = tokio::spawn(async move {
        let _ = axum::serve(lab_listener, lab_router)
            .with_graceful_shutdown(async move {
                let _ = lab_rx.wait_for(|v| *v).await;
            })
            .await;
    });

    info!(
        scenario = opts.scenario.as_str(),
        ui = %ui_base_url,
        lab = %lab_base_url,
        "DB2WORM Lab started on loopback"
    );

    Ok(RunningLab {
        ui_addr,
        lab_addr,
        controller,
        shutdown_tx,
        ui_task,
        lab_task,
    })
}

/// Runs the lab until `shutdown_rx` signals `true` (used by both `main.rs` and tests).
pub async fn run_until_shutdown(
    opts: LabOptions,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let lab = start_lab_servers(opts).await?;
    println!("DB2WORM Interactive Lab is running (loopback-only):");
    println!("  Lab Control Panel : http://{}/", lab.lab_addr);
    println!("  Real DB2WORM UI   : http://{}/", lab.ui_addr);
    println!(
        "  Active Scenario   : {}",
        lab.controller.snapshot().scenario.as_str()
    );
    println!("Press Ctrl+C to stop and remove temporary sandbox data.");
    let _ = shutdown_rx.wait_for(|v| *v).await;
    lab.shutdown().await;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn scenario_id_parsing_and_metadata_cover_all_presets() {
        for &id in ScenarioId::ALL {
            assert_eq!(ScenarioId::parse(id.as_str()).unwrap(), id);
            let meta = id.meta();
            assert_eq!(meta.id, id);
            assert!(!meta.title_en.is_empty());
            assert!(!meta.title_de.is_empty());
            assert!(!meta.summary_en.is_empty());
            assert!(!meta.summary_de.is_empty());
            assert!(meta.recommended_path.starts_with('/'));
        }
        assert_eq!(
            ScenarioId::parse("fresh").unwrap(),
            ScenarioId::FreshInstall
        );
        assert_eq!(
            ScenarioId::parse("healthy").unwrap(),
            ScenarioId::HealthyBackup
        );
        assert_eq!(
            ScenarioId::parse("broken").unwrap(),
            ScenarioId::BrokenChainAlert
        );
        assert_eq!(
            ScenarioId::parse("hotspare").unwrap(),
            ScenarioId::HotspareStandby
        );
        assert_eq!(
            ScenarioId::parse("disaster").unwrap(),
            ScenarioId::DisasterRecovery
        );
        assert_eq!(
            ScenarioId::parse("auth").unwrap(),
            ScenarioId::RemoteAuthLogin
        );
        assert_eq!(
            ScenarioId::parse("enterprise").unwrap(),
            ScenarioId::MultiServerEnterprise
        );
        assert_eq!(
            ScenarioId::parse("win-prod").unwrap(),
            ScenarioId::WindowsProdSafeOnboarding
        );
        assert_eq!(
            ScenarioId::parse("windows-prod").unwrap(),
            ScenarioId::WindowsProdSafeOnboarding
        );
        assert_eq!(
            ScenarioId::parse("pg-pitr").unwrap(),
            ScenarioId::PgPhysicalPitr
        );
        assert_eq!(
            ScenarioId::parse("pitr").unwrap(),
            ScenarioId::PgPhysicalPitr
        );
        assert!(ScenarioId::parse("does-not-exist").is_err());

        let defaults = LabOptions::default();
        assert_eq!(defaults.scenario, ScenarioId::HealthyBackup);
        assert_eq!(defaults.ui_port, 8743);
        assert_eq!(defaults.lab_port, 8744);
    }

    #[tokio::test]
    async fn lab_servers_exercise_all_scenarios_injectors_sink_and_real_ui_routes() {
        let lab = start_lab_servers(LabOptions {
            scenario: ScenarioId::HealthyBackup,
            ui_port: 0,
            lab_port: 0,
            locale: Locale::En,
            theme: Theme::Light,
        })
        .await
        .unwrap();
        let ui = format!("http://{}", lab.ui_addr);
        let ctl = format!("http://{}", lab.lab_addr);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1) Control Panel renders in EN/Light & DE/Dark with security headers & demo archive key hint.
        let panel_en = client.get(format!("{ctl}/")).send().await.unwrap();
        assert_eq!(panel_en.status(), reqwest::StatusCode::OK);
        assert_eq!(panel_en.headers().get("x-frame-options").unwrap(), "DENY");
        let panel_en_html = panel_en.text().await.unwrap();
        assert!(panel_en_html.contains("DB2WORM Lab"));
        assert!(panel_en_html.contains("healthy-backup"));
        assert!(panel_en_html.contains("pg-physical-pitr"));
        assert!(panel_en_html.contains(LAB_DEMO_ARCHIVE_PASSWORD));

        let panel_de_dark = client
            .get(format!("{ctl}/?lang=de&theme=dark"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(panel_de_dark.contains("Szenario-Presets"));
        assert!(panel_de_dark.contains("#0f172a"));

        // 2) Live CLI status preview works in EN and DE.
        let cli_en = client
            .get(format!("{ctl}/api/lab/status-cli?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cli_en.contains("DB2WORM Status"));
        assert!(cli_en.contains("eazybusiness"));

        let cli_de = client
            .get(format!("{ctl}/api/lab/status-cli?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cli_de.contains("Konfiguration:"));

        // 3) Real DB2WORM Web UI pages render cleanly in healthy-backup (incl. Config History, Watcher & WORM Chains)!
        for path in [
            "/",
            "/setup",
            "/backup-jobs",
            "/restore",
            "/servers",
            "/history",
            "/settings",
        ] {
            let r = client.get(format!("{ui}{path}")).send().await.unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::OK, "UI path {path} failed");
        }
        let healthy_settings = client
            .get(format!("{ui}/settings?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(healthy_settings.contains("lab-initial-baseline"));
        let healthy_dash = client
            .get(format!("{ui}/?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(healthy_dash.contains("NAS watcher"));
        let healthy_restore = client
            .get(format!("{ui}/restore?db=eazybusiness&lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            healthy_restore.contains("~"),
            "legacy eazybusiness FULL without worm_lock_until_utc must render ~ estimate alongside exact lock"
        );

        // 4) Cross-origin mutation guard blocks foreign Origin & Sec-Fetch-Site.
        let cross_site = client
            .post(format!("{ctl}/api/lab/scenario"))
            .header("sec-fetch-site", "cross-site")
            .json(&serde_json::json!({ "scenario": "fresh-install" }))
            .send()
            .await
            .unwrap();
        assert_eq!(cross_site.status(), reqwest::StatusCode::FORBIDDEN);

        let cross_origin = client
            .post(format!("{ctl}/api/lab/scenario"))
            .header("origin", "https://evil.example")
            .json(&serde_json::json!({ "scenario": "fresh-install" }))
            .send()
            .await
            .unwrap();
        assert_eq!(cross_origin.status(), reqwest::StatusCode::FORBIDDEN);

        // 5) Exercise all live event injectors (including invalid inputs + PostgreSQL + MS SQL).
        let inj_full = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .json(&serde_json::json!({ "database": "eazybusiness", "kind": "FULL" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_full.status(), reqwest::StatusCode::OK);

        let inj_diff = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .json(&serde_json::json!({ "database": "eazybusiness", "kind": "DIFF" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_diff.status(), reqwest::StatusCode::OK);

        let inj_log = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .json(&serde_json::json!({ "database": "eazybusiness", "kind": "LOG" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_log.status(), reqwest::StatusCode::OK);

        // Second consecutive LOG must continue monotonically from the first injected LOG (newest-first!).
        let inj_log_2 = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .json(&serde_json::json!({ "database": "eazybusiness", "kind": "LOG" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_log_2.status(), reqwest::StatusCode::OK);
        {
            let sb = lab.controller.active_sandbox();
            let rows = sb
                .app_state
                .catalog
                .lock()
                .unwrap()
                .list_backups(Some("eazybusiness"), 10)
                .unwrap();
            let newest = rows[0].manifest.mssql_lsn.as_ref().unwrap();
            let prev = rows[1].manifest.mssql_lsn.as_ref().unwrap();
            assert_eq!(
                newest.first_lsn, prev.last_lsn,
                "consecutive injected LOG must link directly to the newest backup's last_lsn"
            );
            assert!(
                newest.last_lsn.parse::<u128>().unwrap() > 20_000_000_000_040_001,
                "injected LOG chain must advance beyond seeded backups"
            );
        }

        let inj_pg = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .json(&serde_json::json!({ "database": "shop_pg", "kind": "FULL" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_pg.status(), reqwest::StatusCode::OK);

        // Brand-new DB without prior catalog rows exercises default LSN/fork bootstrap.
        let inj_fresh_db = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .header("sec-fetch-site", "same-origin")
            .header("origin", &ctl)
            .json(&serde_json::json!({ "database": "BrandNewDb", "kind": "FULL" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_fresh_db.status(), reqwest::StatusCode::OK);

        let inj_gap_new = client
            .post(format!("{ctl}/api/lab/inject/lsn-gap"))
            .json(&serde_json::json!({ "database": "FreshGapDb" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_gap_new.status(), reqwest::StatusCode::OK);

        for tier in ["FULL", "DIFF"] {
            let r = client
                .post(format!("{ctl}/api/lab/inject/worm-part"))
                .json(&serde_json::json!({ "database": "BrandNewDb", "tier": tier }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::OK);
        }
        assert_eq!(
            client
                .post(format!("{ctl}/api/lab/inject/lsn-gap"))
                .json(&serde_json::json!({ "database": "../bad" }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );
        assert_eq!(
            client
                .post(format!("{ctl}/api/lab/inject/restore-test"))
                .json(&serde_json::json!({ "database": "../bad", "passed": true }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );
        assert_eq!(
            client
                .post(format!("{ctl}/api/lab/inject/standby"))
                .json(&serde_json::json!({ "database": "../bad", "healthy": true }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );

        // Ring-buffer cap (64 events max) never grows unbounded.
        for _ in 0..66 {
            lab.controller
                .record_sink_event("dms", "GET", "/sink/dms", "ping");
        }
        assert_eq!(lab.controller.snapshot().sink_events.len(), 64);

        let inj_bad_kind = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .json(&serde_json::json!({ "database": "eazybusiness", "kind": "BOGUS" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_bad_kind.status(), reqwest::StatusCode::BAD_REQUEST);

        let inj_bad_db = client
            .post(format!("{ctl}/api/lab/inject/backup"))
            .json(&serde_json::json!({ "database": "../escape", "kind": "LOG" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_bad_db.status(), reqwest::StatusCode::BAD_REQUEST);

        let inj_gap = client
            .post(format!("{ctl}/api/lab/inject/lsn-gap"))
            .json(&serde_json::json!({ "database": "eazybusiness" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_gap.status(), reqwest::StatusCode::OK);

        let inj_part = client
            .post(format!("{ctl}/api/lab/inject/worm-part"))
            .json(&serde_json::json!({ "database": "eazybusiness", "tier": "LOG" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_part.status(), reqwest::StatusCode::OK);

        let inj_bad_tier = client
            .post(format!("{ctl}/api/lab/inject/worm-part"))
            .json(&serde_json::json!({ "database": "eazybusiness", "tier": "INVALID" }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_bad_tier.status(), reqwest::StatusCode::BAD_REQUEST);

        let inj_rt_ok = client
            .post(format!("{ctl}/api/lab/inject/restore-test"))
            .json(&serde_json::json!({ "database": "eazybusiness", "passed": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_rt_ok.status(), reqwest::StatusCode::OK);

        let inj_rt_fail = client
            .post(format!("{ctl}/api/lab/inject/restore-test"))
            .json(&serde_json::json!({ "database": "eazybusiness", "passed": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_rt_fail.status(), reqwest::StatusCode::OK);

        let inj_sb_ok = client
            .post(format!("{ctl}/api/lab/inject/standby"))
            .json(&serde_json::json!({ "database": "eazybusiness", "healthy": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_sb_ok.status(), reqwest::StatusCode::OK);

        let inj_sb_bad = client
            .post(format!("{ctl}/api/lab/inject/standby"))
            .json(&serde_json::json!({ "database": "eazybusiness", "healthy": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(inj_sb_bad.status(), reqwest::StatusCode::OK);

        // 5b) Verify seeded upload benchmark history + live active-transfer/DERP/stalled injector + cancellation.
        let bench_hist: serde_json::Value = client
            .get(format!("{ui}/api/storage/benchmark-upload/history"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bench_hist["ok"], true);
        assert!(
            bench_hist["history"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "healthy-backup scenario must seed upload benchmark history: {bench_hist}"
        );

        let bad_tr = client
            .post(format!("{ctl}/api/lab/inject/transfer"))
            .json(&serde_json::json!({ "database": "eazybusiness", "mode": "bogus" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_tr.status(), reqwest::StatusCode::BAD_REQUEST);

        let stall_tr: serde_json::Value = client
            .post(format!("{ctl}/api/lab/inject/transfer"))
            .json(&serde_json::json!({ "database": "eazybusiness", "mode": "stalled", "duration_secs": 20 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stall_tr["ok"], true);
        let stall_op_id = stall_tr["operation_id"].as_str().unwrap().to_string();
        // Wait briefly for the spawned task to enter running state and emit telemetry.
        let mut saw_stalled = false;
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let jobs_resp: serde_json::Value = client
                .get(format!("{ui}/api/jobs"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if let Some(job) = jobs_resp["jobs"]
                .as_array()
                .and_then(|arr| arr.iter().find(|j| j["operation_id"] == stall_op_id))
                && job["state"] == "running"
                && job["transfer"]["stalled"] == true
            {
                assert_eq!(job["network_relayed"], true);
                assert!(
                    job["transport_detail"]
                        .as_str()
                        .is_some_and(|s| s.contains("SMB3"))
                );
                saw_stalled = true;
                break;
            }
        }
        assert!(
            saw_stalled,
            "simulated stalled transfer must expose stalled=true and transport_detail on /api/jobs"
        );

        // Cancel the simulated transfer cleanly through the real daemon cancel endpoint.
        let sb_csrf = lab.controller.active_sandbox().app_state.csrf_token.clone();
        let cancel_resp: serde_json::Value = client
            .post(format!("{ui}/api/jobs/{stall_op_id}/cancel"))
            .header("x-db2worm-csrf", &sb_csrf)
            .json(&serde_json::json!({ "csrf_token": sb_csrf }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            cancel_resp["ok"], true,
            "cancel simulated transfer: {cancel_resp}"
        );

        // 6) Real db2worm-notify alert + DMS + Telegram mock sink capture!
        let alert_res: serde_json::Value = client
            .post(format!("{ctl}/api/lab/inject/alert"))
            .json(&serde_json::json!({
                "severity": "CRITICAL",
                "title": "Lab Test Alert",
                "body": "Verifying real Notifier -> Lab Sink capture",
                "ping_dms": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alert_res["ok"], true);
        assert!(
            alert_res["delivered"].as_u64().unwrap_or(0) >= 2,
            "expected both webhook and Telegram sink deliveries, got {alert_res}"
        );
        assert_eq!(alert_res["dms_pinged"], true);

        let long_msg = format!(
            r#"{{"chat_id":"123","text":"hello <script>'\"& {}"}}"#,
            "ä".repeat(700)
        );
        let tg_res: serde_json::Value = client
            .post(format!("{ctl}/sink/telegram/secret-bot-tok/sendMessage"))
            .body(long_msg)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tg_res["ok"], true);

        // Verify sink events are captured, redacted, and XSS-escaped in HTML.
        let state_after: serde_json::Value = client
            .get(format!("{ctl}/api/lab/state"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(state_after["sink_events"].as_array().unwrap().len() >= 3);
        let state_str = state_after.to_string();
        assert!(!state_str.contains("secret-bot-tok"));

        let html_with_sink = client
            .get(format!("{ctl}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html_with_sink.contains("&lt;script&gt;"));
        assert!(!html_with_sink.contains("<script>\"}"));

        // Clear sink works cleanly.
        let clr = client
            .post(format!("{ctl}/api/lab/sink/clear"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(clr.status(), reqwest::StatusCode::OK);

        // 7) Switch dynamically across ALL remaining scenarios & verify live UI reacts immediately!
        for sc in [
            "fresh-install",
            "broken-chain-alert",
            "hotspare-standby",
            "disaster-recovery",
            "remote-auth-login",
            "multi-server-enterprise",
            "pg-physical-pitr",
        ] {
            let sw = client
                .post(format!("{ctl}/api/lab/scenario"))
                .json(&serde_json::json!({ "scenario": sc }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                sw.status(),
                reqwest::StatusCode::OK,
                "switch to {sc} failed"
            );
            let snap: serde_json::Value = sw.json().await.unwrap();
            assert_eq!(snap["scenario"], sc);

            if sc == "broken-chain-alert" {
                let sb = lab.controller.active_sandbox();
                assert_eq!(
                    db2worm_daemon::list_pending_uploads(&sb.data_dir, None).len(),
                    1,
                    "broken-chain-alert must seed a real deserializable PendingUploadRecord"
                );
            }
            if sc == "hotspare-standby" {
                let inj_hs = client
                    .post(format!("{ctl}/api/lab/inject/standby"))
                    .json(&serde_json::json!({ "database": "ERP_Finance", "healthy": true }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(inj_hs.status(), reqwest::StatusCode::OK);
                let sb = lab.controller.active_sandbox();
                let st = db2worm_daemon::StandbyStateStore::load(&sb.data_dir);
                let entries = st.entries_for_task("nightly-hotspare");
                let erp = entries
                    .iter()
                    .find(|e| e.source_database == "ERP_Finance")
                    .expect("nightly-hotspare ERP_Finance entry");
                assert_eq!(erp.last_checkdb_passed, Some(true));
                assert!(erp.last_error.is_none());
            }
            if sc == "multi-server-enterprise" {
                // Hold a lease across a switch so retired sandbox retention & pruning are exercised!
                let lease = lab.controller.active_sandbox();
                let cfg_text = std::fs::read_to_string(&lease.cfg_path).unwrap();
                assert!(cfg_text.contains("203.0.113.21"));
                assert!(!cfg_text.contains("10.0.10."));
                let _ = lab
                    .controller
                    .switch_scenario(ScenarioId::HealthyBackup)
                    .unwrap();
                assert!(
                    lease.cfg_path.is_file(),
                    "leased sandbox TempDir must remain intact until lease drops"
                );
                drop(lease);
                lab.controller.prune_idle_retired_sandboxes();
            }
            if sc == "pg-physical-pitr" {
                let pitr_restore = client
                    .get(format!(
                        "{ui}/restore?db=pg_cluster&engine=postgresql&lang=en"
                    ))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                let expected_script = if cfg!(windows) {
                    "restore-pitr.ps1"
                } else {
                    "restore-pitr.sh"
                };
                assert!(pitr_restore.contains(expected_script));
                assert!(pitr_restore.contains("db2worm-restore"));
                assert!(pitr_restore.contains("stop_at_custom"));
                assert!(!pitr_restore.contains("000000010000000000000002.00000028.backup"));

                let pitr_jobs = client
                    .get(format!("{ui}/backup-jobs?edit=pg-cluster-pitr&lang=en"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                assert!(pitr_jobs.contains("archive-wal"));

                let pitr_sheet = client
                    .get(format!("{ui}/export/recovery-sheet.md?lang=en"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                assert!(pitr_sheet.contains("Physical PITR"));
                assert!(pitr_sheet.contains("restore-pitr"));

                let pitr_metrics = client
                    .get(format!("{ui}/metrics"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                assert!(
                    pitr_metrics.contains("db2worm_database_worm_lock_until_timestamp_seconds")
                );
                assert!(pitr_metrics.contains("db2worm_watcher_worm_immutable_archives 5"));
            }
            if sc == "remote-auth-login" {
                // Auth scenario protects /export/config.toml with 401 and renders demo token banner in panel!
                let unauth = client
                    .get(format!("{ui}/export/config.toml"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);
                let authed = client
                    .get(format!("{ui}/export/config.toml"))
                    .header(
                        reqwest::header::AUTHORIZATION,
                        format!("Bearer {LAB_DEMO_ADMIN_TOKEN}"),
                    )
                    .send()
                    .await
                    .unwrap();
                assert_eq!(authed.status(), reqwest::StatusCode::OK);
                let panel_auth = client
                    .get(format!("{ctl}/"))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                assert!(panel_auth.contains(LAB_DEMO_ADMIN_TOKEN));
            } else {
                let dash = client.get(format!("{ui}/")).send().await.unwrap();
                assert_eq!(
                    dash.status(),
                    reqwest::StatusCode::OK,
                    "UI / failed in {sc}"
                );
            }
        }

        // Unknown scenario rejected with 400.
        let bad_sc = client
            .post(format!("{ctl}/api/lab/scenario"))
            .json(&serde_json::json!({ "scenario": "invalid-scenario" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sc.status(), reqwest::StatusCode::BAD_REQUEST);

        lab.shutdown().await;

        // 8) Verify `run_until_shutdown` cleanly exits on signal.
        let (tx, rx) = watch::channel(false);
        let h = tokio::spawn(run_until_shutdown(
            LabOptions {
                scenario: ScenarioId::FreshInstall,
                ui_port: 0,
                lab_port: 0,
                locale: Locale::En,
                theme: Theme::Light,
            },
            rx,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(true);
        h.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn lab_windows_prod_safe_onboarding_wizards_and_security_barriers() {
        use db2worm_daemon::{OperatingMode, ScheduledAction, validate_action_for_mode};

        let lab = start_lab_servers(LabOptions {
            scenario: ScenarioId::WindowsProdSafeOnboarding,
            ui_port: 0,
            lab_port: 0,
            locale: Locale::De,
            theme: Theme::Light,
        })
        .await
        .unwrap();
        let ui = format!("http://{}", lab.ui_addr);
        let ctl = format!("http://{}", lab.lab_addr);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1) Verify security headers & rendered EN/DE wizard playbooks (no "sa / postgres" placeholder).
        for path in [
            "/",
            "/setup",
            "/backup-jobs",
            "/restore",
            "/servers",
            "/history",
            "/settings",
        ] {
            let resp = client.get(format!("{ui}{path}")).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK, "GET {path} failed");
            let h = resp.headers();
            assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(h.get("cache-control").unwrap(), "no-store");
            assert!(h.get("content-security-policy").is_some());
        }

        let setup_de = client
            .get(format!("{ui}/setup?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let setup_en = client
            .get(format!("{ui}/setup?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        for (label, html) in [("de", &setup_de), ("en", &setup_en)] {
            for needle in [
                "SQL Server Management Studio",
                "db_backupoperator",
                "pg_read_all_data",
                "ALTER SERVER ROLE [sysadmin] ADD MEMBER [db2worm_standby];",
                "ALTER SERVER ROLE [sysadmin] ADD MEMBER [db2worm_restore];",
                "CREATEDB",
                "sqlcmd",
                "psql",
                "WriteOnce",
                "db2worm_restore",
                "selectGuideOs",
            ] {
                assert!(
                    html.contains(needle),
                    "setup ({label}) missing playbook term '{needle}'"
                );
            }
            assert!(
                !html.contains("placeholder=\"sa / postgres\""),
                "setup ({label}) must not suggest sa / postgres placeholder"
            );
        }

        // 2) Non-intrusive production safety: TEST mode blocks DIFF/LOG and archives are COPY_ONLY + read-only.
        assert!(
            validate_action_for_mode(OperatingMode::Test, ScheduledAction::FullCopyOnly).is_ok()
        );
        assert!(validate_action_for_mode(OperatingMode::Test, ScheduledAction::Diff).is_err());
        assert!(validate_action_for_mode(OperatingMode::Test, ScheduledAction::Log).is_err());
        let (csrf, worm_dir) = {
            let sb = lab.controller.active_sandbox();
            let rows = sb
                .app_state
                .catalog
                .lock()
                .unwrap()
                .list_backups(None, 20)
                .unwrap();
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|r| r.manifest.is_copy_only));
            (sb.app_state.csrf_token.clone(), sb.worm_dir.clone())
        };
        let mut found_readonly_archive = 0usize;
        for db in ["ERP_Prod", "CRM_Prod"] {
            let full_dir = worm_dir.join("DB2WORM").join(db).join("FULL");
            for entry in std::fs::read_dir(&full_dir).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().and_then(|s| s.to_str()) == Some("7z") {
                    assert!(
                        std::fs::metadata(&path).unwrap().permissions().readonly(),
                        "seeded WORM archive must be read-only: {}",
                        path.display()
                    );
                    found_readonly_archive += 1;
                }
            }
        }
        assert_eq!(found_readonly_archive, 2);

        // 3) CSRF, Origin & Cutover safeguards block unauthorized or accidental production switch.
        let no_csrf = client
            .post(format!("{ui}/api/wizard/backup/apply"))
            .json(&serde_json::json!({
                "engine": "mssql",
                "host": "127.0.0.1",
                "mode": "production"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        let cross_site = client
            .post(format!("{ui}/api/wizard/backup/apply"))
            .header("x-db2worm-csrf", &csrf)
            .header("sec-fetch-site", "cross-site")
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "127.0.0.1",
                "mode": "production"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(cross_site.status(), reqwest::StatusCode::FORBIDDEN);

        let bad_origin = client
            .post(format!("{ui}/api/wizard/backup/apply"))
            .header("x-db2worm-csrf", &csrf)
            .header("origin", "https://evil.example")
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "127.0.0.1",
                "mode": "production"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

        let direct_prod_resp = client
            .post(format!("{ui}/api/wizard/backup/apply"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "WIN-SQL-PROD01",
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1433",
                "username": "db2worm_backup",
                "password_env": "DB2WORM_DB_PASSWORD",
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "encrypt_archives": true,
                "recovery_key_confirmed": true,
                "mode": "production",
                "confirm_no_competing_backup_tool": false,
                "start_first_backup": false
            }))
            .send()
            .await
            .unwrap();
        let direct_prod_json: serde_json::Value = direct_prod_resp.json().await.unwrap();
        assert_eq!(
            direct_prod_json["ok"], false,
            "existing TEST server must reject direct wizard switch to PRODUCTION: {direct_prod_json}"
        );
        assert!(
            direct_prod_json["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Vom Testbetrieb zum Produktivbetrieb"),
            "expected Cutover safeguard message, got: {direct_prod_json}"
        );

        // 4) Vault isolation (reject DB2WORM_ADMIN_TOKEN) & zero secret leakage across all routes.
        let admin_tok_write = client
            .post(format!("{ui}/api/secrets/save"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_ADMIN_TOKEN",
                "value": "AttackerOverrideToken123456!"
            }))
            .send()
            .await
            .unwrap();
        let admin_tok_status = admin_tok_write.status();
        let admin_tok_body = admin_tok_write.text().await.unwrap();
        assert!(
            !admin_tok_status.is_success() || admin_tok_body.contains("\"ok\":false"),
            "Web UI Vault API must reject DB2WORM_ADMIN_TOKEN: {admin_tok_status} {admin_tok_body}"
        );

        let canary = "SuperSecretLabValue!999";
        let save_canary: serde_json::Value = client
            .post(format!("{ui}/api/secrets/save"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_LAB_CANARY",
                "value": canary
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(save_canary["ok"], true);
        for url in [
            format!("{ui}/"),
            format!("{ui}/setup"),
            format!("{ui}/backup-jobs"),
            format!("{ui}/restore"),
            format!("{ui}/history"),
            format!("{ui}/settings"),
            format!("{ctl}/api/lab/state"),
            format!("{ctl}/api/lab/status-cli?lang=en"),
        ] {
            let body = client.get(&url).send().await.unwrap().text().await.unwrap();
            assert!(!body.contains(canary), "secret leaked in {url}");
        }

        // 5) Zero-catalog WORM reconstruct & safe Disaster Recovery defaults (no accidental overwrite).
        let recon: serde_json::Value = client
            .post(format!("{ui}/api/wizard/reconstruct"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf, "subdir": "DB2WORM" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(recon["ok"], true, "reconstruct failed: {recon}");
        let recon_str = recon.to_string();
        assert!(recon_str.contains("ERP_Prod") && recon_str.contains("CRM_Prod"));

        let plan: serde_json::Value = client
            .post(format!("{ui}/api/wizard/disaster/plan"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "ERP_Prod",
                "engine": "mssql",
                "source_worm_subdir": "DB2WORM",
                "target_database": "ERP_Prod_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(plan["ok"], true, "DR plan failed: {plan}");
        assert!(
            !plan["restore_script"]
                .as_str()
                .unwrap_or("")
                .contains("WITH REPLACE"),
            "safe default DR restore script must not contain WITH REPLACE"
        );

        let unsafe_exec: serde_json::Value = client
            .post(format!("{ui}/api/wizard/disaster/execute"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": "mssql-win-prod",
                "source_database": "ERP_Prod",
                "source_worm_subdir": "DB2WORM",
                "target_database": "ERP_Prod",
                "allow_overwrite": true,
                "confirm_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            unsafe_exec["ok"], false,
            "overwrite without confirm_overwrite must fail closed"
        );

        // 5b) Compression Benchmark card, persistent 7-Zip version history & CSRF-protected APIs.
        let jobs_html = client
            .get(format!("{ui}/backup-jobs?edit=job-win-prod-safe&lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        for needle in [
            "compression-benchmark-card",
            "24.09",
            "26.06",
            r"NT SERVICE\MSSQLSERVER",
        ] {
            assert!(
                jobs_html.contains(needle),
                "/backup-jobs missing benchmark/staging marker '{needle}'"
            );
        }
        let hist_json: serde_json::Value = client
            .get(format!("{ui}/api/benchmark/compression/history"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hist_json["ok"], true);
        let hist_arr = hist_json["records"].as_array().unwrap();
        assert_eq!(hist_arr.len(), 3);
        let first_bench_id = hist_arr[0]["id"].as_str().unwrap().to_string();

        // The full run is recalculated for any database size and upload speed.
        let matrix_id = hist_arr
            .iter()
            .find(|r| r["matrix"].is_object())
            .and_then(|r| r["id"].as_str())
            .unwrap();
        let mut total_minutes = Vec::new();
        for (id, query, is_ok) in [
            (matrix_id, "&db_gb=147&upload_mbit_s=300", true),
            (matrix_id, "&db_gb=147&upload_mbit_s=30", true),
            (matrix_id, "&db_gb=0", false),
            (matrix_id, "&upload_mbit_s=-1", false),
            (matrix_id, "&upload_mbit_s=NaN", false),
            ("unknown", "", false),
        ] {
            let answer: serde_json::Value = client
                .get(format!(
                    "{ui}/api/benchmark/compression/matrix?id={id}{query}"
                ))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(answer["ok"], is_ok, "{id}{query}: {answer}");
            if !is_ok {
                let error = answer["error"].as_str().unwrap();
                assert!(error.contains("Next step: "), "{error}");
                assert!(error.contains(answer["operation_id"].as_str().unwrap()));
            }
            if is_ok {
                let sweet_spot = &answer["view"]["picks"]["sweet_spot"];
                total_minutes.extend(
                    answer["view"]["rows"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .flat_map(|row| row["cells"].as_array().unwrap())
                        .filter(|cell| !cell.is_null() && cell["result"] == *sweet_spot)
                        .filter_map(|cell| cell["total_minutes"].as_f64()),
                );
            }
        }
        assert!(total_minutes[1] > 5.0 * total_minutes[0]);

        let bench_no_csrf = client
            .post(format!("{ui}/api/benchmark/compression/run"))
            .json(&serde_json::json!({ "sample_mib": 16, "projected_db_gb": 120 }))
            .send()
            .await
            .unwrap();
        assert_eq!(bench_no_csrf.status(), reqwest::StatusCode::FORBIDDEN);
        for wrong in [
            serde_json::json!({ "csrf_token": csrf, "full": true, "upload_mbit_s": 0 }),
            serde_json::json!({ "csrf_token": csrf, "sample_mib": 100_000 }),
            serde_json::json!({ "csrf_token": csrf, "priority": "fast" }),
        ] {
            let rejected: serde_json::Value = client
                .post(format!("{ui}/api/benchmark/compression/run"))
                .header("x-db2worm-csrf", &csrf)
                .json(&wrong)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(rejected["ok"], false, "{wrong}");
            let error = rejected["error"].as_str().unwrap();
            assert!(error.contains("Next step: "), "{error}");
            assert!(error.contains(rejected["operation_id"].as_str().unwrap()));
        }

        let choose_json: serde_json::Value = client
            .post(format!("{ui}/api/benchmark/compression/choose"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "benchmark_id": first_bench_id,
                "format": "zip",
                "level": 1,
                "job_id": "job-win-prod-safe"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(choose_json["ok"], true, "choose failed: {choose_json}");
        let hist_after: serde_json::Value = client
            .get(format!("{ui}/api/benchmark/compression/history"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hist_after["records"][0]["chosen"]["format"], "zip");
        assert_eq!(hist_after["records"][0]["chosen"]["level"], 1);

        // 6) Live alert sink delivers Webhook + Telegram + DMS with redacted token path.
        let alert_res: serde_json::Value = client
            .post(format!("{ctl}/api/lab/inject/alert"))
            .json(&serde_json::json!({
                "severity": "WARNING",
                "title": "WinProd Safe Onboarding Test Alert",
                "body": "Verifying webhook + Telegram + DMS",
                "ping_dms": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alert_res["ok"], true);
        assert!(alert_res["delivered"].as_u64().unwrap_or(0) >= 2);
        assert_eq!(alert_res["dms_pinged"], true);
        let state_str = client
            .get(format!("{ctl}/api/lab/state"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!state_str.contains("lab-demo-token"));

        lab.shutdown().await;
    }
}
