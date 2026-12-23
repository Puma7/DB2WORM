//! The SFTP target (beta) through the web UI, against the OpenSSH server of the machine.

use db2worm_storage::openssh_test_server::OpenSshServer;
use db2worm_storage::{NasVendorProfile, upload_backup_atomic};
use serde_json::{Value, json};

use super::sftp::SftpInput;
use super::tests::{spawn_test_web, stored_backup_manifest};
use super::*;
use crate::config::{SFTP_PASSWORD_KEY, SFTP_PRIVATE_KEY_KEY, StorageTargetConfig};

struct Page {
    base: String,
    state: Arc<AppState>,
    client: reqwest::Client,
}

impl Page {
    async fn post(&self, path: &str, mut body: Value) -> Value {
        body["csrf_token"] = json!(self.state.csrf_token);
        let url = format!("{}{path}", self.base);
        let response = self.client.post(url).json(&body).send().await.unwrap();
        let text = response.text().await.unwrap();
        serde_json::from_str(&text).unwrap_or_else(|err| panic!("{path}: {err}: {text}"))
    }

    async fn get(&self, path: &str) -> String {
        let url = format!("{}{path}", self.base);
        let response = self.client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        response.text().await.unwrap()
    }

    async fn save(&self, fields: &[(&str, &str)]) -> String {
        let mut form = vec![
            ("csrf_token", self.state.csrf_token.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("quota_gb", "4096"),
            ("retention_days", "35"),
            ("network_profile", "offline_lan"),
            ("subdir", "DB2WORM"),
        ];
        form.extend_from_slice(fields);
        let url = format!("{}/settings/save", self.base);
        let response = self.client.post(url).form(&form).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.text().await.unwrap()
    }
}

#[tokio::test]
async fn sftp_target_from_first_contact_to_restore_plan() {
    let Some(server) = OpenSshServer::start() else {
        return;
    };
    let (base, state, handle, dir) = spawn_test_web(None).await;
    let page = Page {
        base,
        state: Arc::clone(&state),
        client: reqwest::Client::new(),
    };
    let port = server.port.to_string();
    let folder = server.data_dir().display().to_string();
    let target = json!({
        "storage_type": "sftp",
        "network_profile": "offline_lan",
        "sftp_host": "127.0.0.1",
        "sftp_port": port,
        "sftp_username": server.username,
        "sftp_path": folder,
        "subdir": "DB2WORM",
    });
    let with = |extra: Value| {
        let mut body = target.clone();
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    };

    // First contact: the test names the key of the server and sends no login.
    let first = page
        .post(
            "/api/storage/test",
            with(json!({ "sftp_private_key_once": server.private_key })),
        )
        .await;
    assert_eq!(first["ok"], false, "{first}");
    assert_eq!(first["sftp_host_key"], server.host_key.as_str());
    let key_body = server.private_key.lines().nth(1).unwrap();
    assert!(!first.to_string().contains(key_body));

    // With the confirmed key and a login typed in once, an unsaved server can be tested.
    let host_key = json!({ "sftp_host_key": server.host_key });
    let once = page
        .post(
            "/api/storage/test",
            with(json!({
                "sftp_host_key": server.host_key,
                "sftp_private_key_once": server.private_key,
            })),
        )
        .await;
    assert_eq!(once["ok"], true, "{once}");

    // Stored secrets never go to a server that is not saved (#92).
    crate::secrets::save_secret(
        &state.config_snapshot().data_dir,
        SFTP_PRIVATE_KEY_KEY,
        &server.private_key,
    )
    .unwrap();
    let unsaved = page.post("/api/storage/test", with(host_key.clone())).await;
    assert_eq!(unsaved["ok"], false);
    assert!(unsaved.to_string().contains("#92"), "{unsaved}");
    let unsaved = page
        .post("/api/wizard/reconstruct", with(host_key.clone()))
        .await;
    assert_eq!(unsaved["ok"], false);
    assert!(unsaved.to_string().contains("#92"), "{unsaved}");

    // Saving needs the confirmed key.
    let mut fields = vec![
        ("storage_type", "sftp"),
        ("vendor_profile", "synology_write_once"),
        ("worm_lock_days", "30"),
        ("sftp_host", "127.0.0.1"),
        ("sftp_port", port.as_str()),
        ("sftp_username", server.username.as_str()),
        ("sftp_path", folder.as_str()),
    ];
    let html = page.save(&fields).await;
    assert!(html.contains("server key is not confirmed"));
    assert_eq!(state.config_snapshot().storage.sftp_host, None);

    fields.push(("sftp_host_key", server.host_key.as_str()));
    page.save(&fields).await;
    let saved = state.config_snapshot().storage;
    assert_eq!(saved.kind(), StorageKind::Sftp);
    assert_eq!(saved.vendor_profile, NasVendorProfile::Sftp);
    assert_eq!(saved.worm_lock_days, 0);

    // Now the stored key is used, but only for exactly this server.
    let stored = page.post("/api/storage/test", with(host_key.clone())).await;
    assert_eq!(stored["ok"], true, "{stored}");
    let other_port = page
        .post(
            "/api/storage/test",
            with(json!({ "sftp_host_key": server.host_key, "sftp_port": "2" })),
        )
        .await;
    assert!(other_port.to_string().contains("#92"), "{other_port}");
    let other_key = format!("SHA256:{}", "A".repeat(43));
    let changed = page
        .post(
            "/api/storage/test",
            with(json!({
                "sftp_host_key": other_key,
                "sftp_private_key_once": server.private_key,
            })),
        )
        .await;
    assert_eq!(changed["ok"], false);
    assert!(
        changed.to_string().contains("shows a different key"),
        "{changed}"
    );

    // Restore plan from a backup that lies only on the SFTP server.
    let archive = dir.path().join("shop_FULL.7z");
    std::fs::write(&archive, b"archive").unwrap();
    let (sha, size) = db2worm_core::sha256_file(&archive).unwrap();
    let mut manifest = stored_backup_manifest();
    manifest.archive_file_name = "shop_FULL.7z".to_string();
    manifest.archive_sha256 = sha;
    manifest.archive_size_bytes = size;
    let backend = crate::pipeline::open_configured_storage(&state.config_snapshot(), None)
        .await
        .unwrap();
    upload_backup_atomic(backend.as_ref(), "DB2WORM", &archive, &manifest)
        .await
        .unwrap();
    let found = page
        .post("/api/wizard/reconstruct", with(host_key.clone()))
        .await;
    assert_eq!(found["ok"], true, "{found}");
    assert_eq!(found["reconstructed_count"], 1);
    let mut plan = with(host_key);
    plan["database"] = json!(manifest.database_name);
    plan["target_database"] = json!("restored");
    let plan = page.post("/api/wizard/disaster/plan", plan).await;
    let command = plan["cli_command"].as_str().unwrap_or_default();
    assert!(command.contains("--sftp-host '127.0.0.1'"), "{plan}");
    assert!(command.contains(&server.host_key), "{plan}");

    // Every page says that nothing protects these backups against deletion.
    let settings = page.get("/settings").await;
    assert!(settings.contains("not protected against deletion"));
    assert!(!settings.contains(key_body));
    // The manifest claims a lock, as one copied from a NAS would.
    assert_eq!(manifest.worm_level_at_upload, WormProtectionLevel::Verified);
    assert!(page.get("/").await.contains("Not protected"));
    let restore = format!("/restore?db={}&engine=PostgreSql", manifest.database_name);
    assert!(page.get(&restore).await.contains("Mutable (Standard)"));
    page.get("/setup").await;
    let report = crate::doctor::run_doctor(&state.config_snapshot(), Locale::En).await;
    let check = report
        .checks
        .iter()
        .find(|c| c.name == "deletion_protection")
        .unwrap();
    assert_eq!(check.status, crate::doctor::CheckStatus::Warn);

    // Changing to a share removes every trace of the SFTP target.
    page.save(&[
        ("storage_type", "smb"),
        ("smb_unc", r"\\192.0.2.10\backup"),
        ("smb_username", "backup"),
        ("vendor_profile", "synology_write_once"),
        ("worm_lock_days", "30"),
    ])
    .await;
    let saved = state.config_snapshot().storage;
    assert_eq!(saved.kind(), StorageKind::Smb);
    assert_eq!((saved.sftp_host, saved.sftp_host_key), (None, None));
    assert_eq!(saved.vendor_profile, NasVendorProfile::SynologyWriteOnce);
    assert_eq!(saved.worm_lock_days, 30);
    handle.abort();
}

fn sftp_storage() -> StorageTargetConfig {
    let mut storage = StorageTargetConfig {
        sftp_host: Some("sftp.example.com".to_string()),
        sftp_username: Some("backup".to_string()),
        sftp_path: Some("db".to_string()),
        sftp_host_key: Some(format!("SHA256:{}", "A".repeat(43))),
        ..Default::default()
    };
    storage.align_profile_with_kind();
    storage
}

type Change = fn(&mut StorageTargetConfig);

#[test]
fn wrong_fields_are_explained_and_refused_by_the_config() {
    let config = |storage: StorageTargetConfig| {
        let cfg = DaemonConfig {
            storage,
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.validate().map_err(|err| err.to_string())
    };
    let good = sftp_storage();
    assert_eq!(good.sftp_address(), "backup@sftp.example.com:22/db");
    config(good.clone()).unwrap();
    for locale in [Locale::De, Locale::En] {
        sftp::check_before_save(&good, locale).unwrap();
        let mut without_key = good.clone();
        without_key.sftp_host_key = None;
        assert!(sftp::check_before_save(&without_key, locale).is_err());
        // Other targets are none of its business.
        sftp::check_before_save(&StorageTargetConfig::default(), locale).unwrap();
    }

    let mistakes: [(Change, &str); 6] = [
        (
            |s| s.sftp_host = Some("sftp://host".into()),
            "without sftp://",
        ),
        (|s| s.sftp_host = Some("my host".into()), "without sftp://"),
        (|s| s.sftp_port = Some(0), "1 to 65535"),
        (|s| s.sftp_username = None, "user name"),
        (|s| s.sftp_path = Some("../x".into()), "folder"),
        (|s| s.sftp_host_key = Some("MD5:1".into()), "server key"),
    ];
    for (change, words) in mistakes {
        let mut bad = good.clone();
        change(&mut bad);
        let problem = sftp::check_before_save(&bad, Locale::En).unwrap_err();
        assert!(problem.contains(words), "{problem}");
        assert!(config(bad).is_err(), "{words}");
    }

    // Hand-written files cannot claim a lock on SFTP, nor the SFTP profile elsewhere.
    let mut locked = good.clone();
    locked.worm_lock_days = 30;
    assert!(config(locked).unwrap_err().contains("cannot lock files"));
    let mut elsewhere = StorageTargetConfig {
        vendor_profile: NasVendorProfile::Sftp,
        ..Default::default()
    };
    assert!(config(elsewhere.clone()).is_err());
    let targets: [(Change, NasVendorProfile); 3] = [
        (
            |s| s.local_path = Some("/backup".into()),
            NasVendorProfile::LocalUsbOffline,
        ),
        (
            |s| s.s3_endpoint = Some("https://s3.example.com".into()),
            NasVendorProfile::S3ObjectLock,
        ),
        (|_| {}, NasVendorProfile::GenericSmb),
    ];
    for (change, profile) in targets {
        let mut storage = elsewhere.clone();
        change(&mut storage);
        storage.align_profile_with_kind();
        assert_eq!(storage.vendor_profile, profile);
    }
    elsewhere.sftp_host = Some("::1".to_string());
    assert_eq!(elsewhere.sftp_address(), "-@[::1]:22");
}

#[test]
fn a_refused_login_choice_keeps_the_stored_secrets_back() {
    let saved = sftp_storage();
    let mut same = saved.clone();
    same.sftp_host = Some("SFTP.example.com ".to_string());
    sftp::choose_login(&mut same, &saved, None, Locale::En).unwrap();
    assert!(same.sftp_login_once.is_none());

    let changes: [Change; 5] = [
        |s| s.sftp_host = Some("other.example.com".into()),
        |s| s.sftp_port = Some(2222),
        |s| s.sftp_username = Some("other".into()),
        |s| s.sftp_host_key = Some(format!("SHA256:{}", "E".repeat(43))),
        |s| s.sftp_host_key = Some("not a key".into()),
    ];
    for change in changes {
        let mut other = saved.clone();
        change(&mut other);
        assert!(sftp::choose_login(&mut other, &saved, None, Locale::De).is_err());
        assert!(other.sftp_login_once.unwrap().is_empty());
    }

    let input = SftpInput {
        sftp_password_once: Some("pass-1".to_string()),
        sftp_private_key_once: Some(" ".to_string()),
        ..Default::default()
    };
    assert!(!format!("{input:?}").contains("pass-1"));
    let login = input.login_once().unwrap();
    assert!(login.private_key.is_none());
    let redacted = sftp::redact_login("bad pass-1", Some(&login));
    assert!(!redacted.contains("pass-1"));
}

#[test]
fn recovery_sheet_names_the_server_key_and_only_used_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = DaemonConfig {
        data_dir: dir.path().to_path_buf(),
        storage: sftp_storage(),
        ..Default::default()
    };
    crate::secrets::save_secret(dir.path(), SFTP_PASSWORD_KEY, "pass-1").unwrap();
    let sheet = crate::recovery_sheet::generate_recovery_sheet_with_env(
        &cfg,
        &dir.path().join("db2worm.toml"),
        None,
        Utc::now(),
        Locale::En,
        |_| None,
    );
    let text = serde_json::to_string(&sheet).unwrap();
    assert!(text.contains(&"A".repeat(43)));
    assert!(text.contains(SFTP_PASSWORD_KEY));
    assert!(!text.contains(SFTP_PRIVATE_KEY_KEY));
    assert!(!text.contains("pass-1"));
}
