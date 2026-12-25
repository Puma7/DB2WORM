//! Finds databases on the configured servers that no enabled backup job covers.
//!
//! The service lists the databases of every server once a day into `known_databases.json`. The
//! overview, `status` and `doctor` compare that list with the current jobs, so they never have to
//! connect to a database server and notice a changed job at once.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{
    DatabaseEngine, OperationId, atomic_replace_file, db_names_match, is_system_database,
    source_id_key,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::config::{DaemonConfig, DatabaseTargetConfig, PostgreSqlBackupMode};
use crate::jobs::{DatabaseSelectionMode, DbmsConnectionConfig, JobOptionsConfig, ServerRole};
use crate::producers::{
    MsSqlBackupProducer, PostgresBackupProducer, ProducerExecutionOptions, build_source_id,
};
use crate::standby::StandbyStateStore;
use crate::web::AppState;

pub const KNOWN_DATABASES_FILE: &str = "known_databases.json";

const LIST_EVERY_HOURS: i64 = 24;
/// A server that did not answer is asked again after this time.
const RETRY_AFTER_MINUTES: i64 = 60;
const LIST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Temporary databases of restore tests and integrity checks.
const TEMPORARY_SUFFIXES: [&str; 2] = ["_RestoreTest", "_DB2WORM_Check"];

/// The databases that were online on each server, by [`server_key`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownDatabases {
    #[serde(default)]
    pub servers: BTreeMap<String, KnownServer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownServer {
    pub checked_at_utc: DateTime<Utc>,
    pub databases: Vec<String>,
}

impl KnownDatabases {
    /// An absent or unreadable file only means that nothing is known yet.
    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        std::fs::read_to_string(data_dir.join(KNOWN_DATABASES_FILE))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let tmp = data_dir.join(format!(
            ".{KNOWN_DATABASES_FILE}.{}.tmp",
            OperationId::new()
        ));
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        atomic_replace_file(&tmp, &data_dir.join(KNOWN_DATABASES_FILE))
            .map_err(std::io::Error::other)
    }
}

/// A database on a configured server that no enabled job backs up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsavedDatabase {
    /// Entry for `ignored_databases`.
    pub key: String,
    pub server_name: String,
    pub name: String,
    /// `master` or `msdb` of SQL Server.
    pub is_system: bool,
    /// The operator decided against a backup.
    pub is_ignored: bool,
}

/// Two connections to the same server share one key.
#[must_use]
pub fn server_key(conn: &DbmsConnectionConfig) -> String {
    target_key(&conn.to_database_target("", &JobOptionsConfig::default()))
}

fn target_key(target: &DatabaseTargetConfig) -> String {
    source_id_key(target.engine, &build_source_id(target, ""))
}

/// The servers whose databases should have a backup. A pure mirror target is not one of them.
#[must_use]
pub fn watched_connections(cfg: &DaemonConfig) -> Vec<&DbmsConnectionConfig> {
    let has_backups = cfg.jobs.iter().any(|j| j.enabled) || cfg.databases.iter().any(|d| d.enabled);
    if cfg.server.role == ServerRole::Hotspare || !has_backups {
        return Vec::new();
    }
    let mut seen = Vec::new();
    cfg.connections
        .iter()
        .filter(|conn| {
            let is_mirror_target = cfg
                .restore_tasks
                .iter()
                .any(|t| t.target_connection_id.eq_ignore_ascii_case(&conn.id));
            let is_source = cfg
                .jobs
                .iter()
                .any(|j| j.enabled && j.connection_id.eq_ignore_ascii_case(&conn.id));
            conn.enabled && (is_source || !is_mirror_target)
        })
        .filter(|conn| {
            let key = server_key(conn);
            let is_new = !seen.contains(&key);
            seen.push(key);
            is_new
        })
        .collect()
}

/// Compares the known databases with the enabled jobs.
#[must_use]
pub fn unsaved_databases(
    cfg: &DaemonConfig,
    known: &KnownDatabases,
    standby: &StandbyStateStore,
) -> Vec<UnsavedDatabase> {
    let mut out = Vec::new();
    for conn in watched_connections(cfg) {
        let key = server_key(conn);
        let Some(server) = known.servers.get(&key) else {
            continue;
        };
        for name in &server.databases {
            let is_system = is_system_database(conn.engine, name);
            // `model` and `postgres` hold nothing that a new server would miss.
            let is_needed = !is_system || is_server_state(conn.engine, name);
            if !is_needed
                || is_covered(cfg, conn.engine, &key, name)
                || is_mirror(cfg, standby, conn.engine, &key, name)
            {
                continue;
            }
            out.push(UnsavedDatabase {
                key: format!("{}/{name}", conn.id),
                server_name: conn.name.clone(),
                name: name.clone(),
                is_system,
                is_ignored: is_ignored(cfg, conn, name),
            });
        }
    }
    out
}

/// Whether SQL Server keeps logins, server settings or Agent jobs in this database.
fn is_server_state(engine: DatabaseEngine, name: &str) -> bool {
    engine == DatabaseEngine::MsSql
        && ["master", "msdb"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
}

/// Entries read `connection-id/database`, or just the name for every server.
fn is_ignored(cfg: &DaemonConfig, conn: &DbmsConnectionConfig, name: &str) -> bool {
    cfg.ignored_databases
        .iter()
        .any(|entry| matches_entry(entry, conn, name))
}

fn matches_entry(entry: &str, conn: &DbmsConnectionConfig, name: &str) -> bool {
    let entry = entry.trim();
    db_names_match(conn.engine, entry, name)
        || entry.split_once('/').is_some_and(|(id, db)| {
            id.eq_ignore_ascii_case(&conn.id) && db_names_match(conn.engine, db, name)
        })
}

/// The new `ignored_databases` after the operator ticked `ignored` out of the `shown` databases.
/// Entries for databases that were not on the page stay.
#[must_use]
pub fn updated_ignore_list(
    cfg: &DaemonConfig,
    shown: &[String],
    ignored: &[String],
) -> Vec<String> {
    let is_entry_for = |entry: &str, key: &str| {
        key.split_once('/').is_some_and(|(id, name)| {
            cfg.connections
                .iter()
                .any(|c| c.id == id && matches_entry(entry, c, name))
        })
    };
    let mut list: Vec<String> = cfg
        .ignored_databases
        .iter()
        .filter(|entry| {
            !shown
                .iter()
                .any(|key| !ignored.contains(key) && is_entry_for(entry, key))
        })
        .cloned()
        .collect();
    for key in ignored.iter().filter(|key| shown.contains(key)) {
        let is_known_server = is_entry_for(key, key);
        if is_known_server && !list.iter().any(|entry| is_entry_for(entry, key)) {
            list.push(key.clone());
        }
    }
    list
}

/// Whether the operator decided against backups of the database behind this source ID.
pub(crate) fn is_source_ignored(cfg: &DaemonConfig, source_id: Option<&str>, name: &str) -> bool {
    cfg.connections.iter().any(|conn| {
        let target = conn.to_database_target(name, &JobOptionsConfig::default());
        source_id.is_none_or(|id| {
            source_id_key(conn.engine, id)
                == source_id_key(conn.engine, &build_source_id(&target, name))
        }) && is_ignored(cfg, conn, name)
    })
}

/// Whether an enabled job backs up database `name` of `target`'s server.
#[must_use]
pub fn is_backed_up(cfg: &DaemonConfig, target: &DatabaseTargetConfig, name: &str) -> bool {
    is_covered(cfg, target.engine, &target_key(target), name)
}

fn is_covered(cfg: &DaemonConfig, engine: DatabaseEngine, server: &str, name: &str) -> bool {
    let is_whole_cluster = |mode: PostgreSqlBackupMode| {
        engine == DatabaseEngine::PostgreSql && mode == PostgreSqlBackupMode::PhysicalBaseAndWal
    };
    let by_job = cfg.jobs.iter().filter(|j| j.enabled).any(|job| {
        let is_same_server = cfg.connections.iter().any(|c| {
            c.enabled && c.id.eq_ignore_ascii_case(&job.connection_id) && server_key(c) == server
        });
        is_same_server
            && (is_whole_cluster(job.options.pg_backup_mode)
                || match job.selection_mode {
                    DatabaseSelectionMode::AllNonSystem => !is_system_database(engine, name),
                    DatabaseSelectionMode::Selected => job
                        .selected_databases
                        .iter()
                        .any(|selected| db_names_match(engine, selected.trim(), name)),
                })
    });
    by_job
        || cfg.databases.iter().filter(|d| d.enabled).any(|target| {
            target_key(target) == server
                && (is_whole_cluster(target.pg_backup_mode)
                    || db_names_match(engine, target.name.trim(), name))
        })
}

/// A mirror is a copy. After a failover it is the original and needs a backup.
fn is_mirror(
    cfg: &DaemonConfig,
    standby: &StandbyStateStore,
    engine: DatabaseEngine,
    server: &str,
    name: &str,
) -> bool {
    cfg.restore_tasks.iter().any(|task| {
        cfg.connections.iter().any(|c| {
            c.id.eq_ignore_ascii_case(&task.target_connection_id) && server_key(c) == server
        }) && standby.entries_for_task(&task.id).iter().any(|e| {
            e.promoted_at_utc.is_none() && db_names_match(engine, &e.target_database, name)
        })
    })
}

pub(crate) struct ServerDatabase {
    pub name: String,
    pub is_online: bool,
}

/// Lists all databases of a server, including the system ones.
pub(crate) async fn list_server_databases(
    conn: &DbmsConnectionConfig,
    data_dir: &Path,
) -> Result<Vec<ServerDatabase>, String> {
    let target = conn.to_database_target("master", &JobOptionsConfig::default());
    let options = ProducerExecutionOptions {
        encrypt_connection: conn.encrypt_connection,
        secrets_data_dir: Some(data_dir.to_path_buf()),
        ..ProducerExecutionOptions::from_legacy_target(&target)
    };
    match conn.engine {
        DatabaseEngine::MsSql => {
            let ms_cfg = MsSqlBackupProducer::with_options(target, options)
                .build_client_config()
                .map_err(|e| e.to_string())?;
            let mut client = db2worm_db_mssql::MsSqlClient::connect(&ms_cfg)
                .await
                .map_err(|e| format!("MS SQL connect failed during discovery: {e}"))?;
            let found = client
                .discover_databases()
                .await
                .map_err(|e| format!("MS SQL database discovery failed: {e}"))?;
            Ok(found
                .into_iter()
                .map(|d| ServerDatabase {
                    is_online: d.state.eq_ignore_ascii_case("ONLINE"),
                    name: d.name,
                })
                .collect())
        }
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            let pg_cfg = PostgresBackupProducer::with_options(target, options)
                .build_pg_config()
                .map_err(|e| e.to_string())?;
            let found = db2worm_db_postgres::discover_postgres_databases(&pg_cfg)
                .await
                .map_err(|e| format!("PostgreSQL database discovery failed: {e}"))?;
            Ok(found
                .into_iter()
                .map(|d| ServerDatabase {
                    name: d.name,
                    is_online: d.accepts_connections,
                })
                .collect())
        }
    }
}

/// Keeps `known_databases.json` up to date until the service stops.
pub(crate) async fn watch_server_databases(
    state: Arc<AppState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut last_attempt: HashMap<String, DateTime<Utc>> = HashMap::new();
    loop {
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
            _ = shutdown.changed() => return,
        }
        let cfg = state.config_snapshot();
        tokio::select! {
            () = refresh_known_databases(&cfg, &mut last_attempt, Utc::now()) => {}
            _ = shutdown.changed() => return,
        }
    }
}

/// Asks the servers whose list is older than a day.
async fn refresh_known_databases(
    cfg: &DaemonConfig,
    last_attempt: &mut HashMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
) {
    let watched = watched_connections(cfg);
    if watched.is_empty() {
        return;
    }
    let mut known = KnownDatabases::load(&cfg.data_dir);
    let is_younger = |at: DateTime<Utc>, age: Duration| (now - at).abs() < age;
    let mut has_changed = false;
    for conn in watched {
        let key = server_key(conn);
        let is_fresh = known
            .servers
            .get(&key)
            .is_some_and(|s| is_younger(s.checked_at_utc, Duration::hours(LIST_EVERY_HOURS)));
        let was_just_asked = last_attempt
            .get(&key)
            .is_some_and(|at| is_younger(*at, Duration::minutes(RETRY_AFTER_MINUTES)));
        if is_fresh || was_just_asked {
            continue;
        }
        last_attempt.insert(key.clone(), now);
        let listed =
            tokio::time::timeout(LIST_TIMEOUT, list_server_databases(conn, &cfg.data_dir)).await;
        match listed {
            Ok(Ok(found)) => {
                let databases = found
                    .into_iter()
                    .filter(|d| {
                        d.is_online && !TEMPORARY_SUFFIXES.iter().any(|s| d.name.ends_with(s))
                    })
                    .map(|d| d.name)
                    .collect();
                known.servers.insert(
                    key,
                    KnownServer {
                        checked_at_utc: now,
                        databases,
                    },
                );
                has_changed = true;
            }
            // Backups of an unreachable server fail and alert on their own.
            Ok(Err(err)) => debug!(connection = %conn.id, error = %err, "Could not list databases"),
            Err(_) => debug!(connection = %conn.id, "Listing the databases took too long"),
        }
    }
    if has_changed {
        let configured: Vec<String> = cfg.connections.iter().map(server_key).collect();
        known.servers.retain(|key, _| configured.contains(key));
        if let Err(err) = known.save(&cfg.data_dir) {
            warn!(error = %err, "Could not save the list of known databases");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::jobs::{BackupJobConfig, RestoreMirrorTaskConfig};
    use crate::standby::StandbyDbState;

    fn connection(id: &str, host: &str, engine: DatabaseEngine) -> DbmsConnectionConfig {
        serde_json::from_value(serde_json::json!({
            "id": id, "name": format!("Server {id}"), "engine": engine, "host": host,
        }))
        .unwrap()
    }

    fn job(conn: &str, databases: &[&str]) -> BackupJobConfig {
        BackupJobConfig {
            id: format!("job-{conn}"),
            connection_id: conn.to_string(),
            selection_mode: if databases.is_empty() {
                DatabaseSelectionMode::AllNonSystem
            } else {
                DatabaseSelectionMode::Selected
            },
            selected_databases: databases.iter().map(|d| (*d).to_string()).collect(),
            ..Default::default()
        }
    }

    fn known(cfg: &DaemonConfig, databases: &[&str]) -> KnownDatabases {
        let server = KnownServer {
            checked_at_utc: Utc::now(),
            databases: databases.iter().map(|d| (*d).to_string()).collect(),
        };
        KnownDatabases {
            servers: cfg
                .connections
                .iter()
                .map(|c| (server_key(c), server.clone()))
                .collect(),
        }
    }

    fn names(cfg: &DaemonConfig, known: &KnownDatabases) -> Vec<String> {
        unsaved_databases(cfg, known, &StandbyStateStore::default())
            .into_iter()
            .filter(|d| !d.is_ignored)
            .map(|d| d.key)
            .collect()
    }

    const ALL: [&str; 5] = ["master", "model", "msdb", "shop", "erp"];

    #[test]
    fn every_way_to_cover_a_database_counts() {
        let mssql = DatabaseEngine::MsSql;
        let mut cfg = DaemonConfig {
            connections: vec![connection("a", "db1", mssql)],
            ..Default::default()
        };
        let list = known(&cfg, &ALL);
        // Without any job the missing backup plan is reported as a whole.
        assert!(names(&cfg, &list).is_empty());

        cfg.jobs = vec![job("a", &["SHOP"])];
        assert_eq!(names(&cfg, &list), ["a/master", "a/msdb", "a/erp"]);
        cfg.jobs.push(job("a", &[]));
        assert_eq!(names(&cfg, &list), ["a/master", "a/msdb"]);
        cfg.jobs.push(job("a", &["master", "msdb"]));
        assert!(names(&cfg, &list).is_empty());

        let server = cfg.connections[0].to_database_target("", &JobOptionsConfig::default());
        assert!(is_backed_up(&cfg, &server, "Erp"));
        let other =
            connection("x", "db9", mssql).to_database_target("", &JobOptionsConfig::default());
        assert!(!is_backed_up(&cfg, &other, "erp"));

        // A second connection to the same server is neither listed twice nor uncovered.
        cfg.connections.push(connection("b", "DB1", mssql));
        assert!(names(&cfg, &list).is_empty());
        for j in &mut cfg.jobs[1..] {
            j.enabled = false;
        }
        assert_eq!(names(&cfg, &list), ["a/master", "a/msdb", "a/erp"]);

        // The plain schedule counts too.
        let legacy = cfg.connections[0].to_database_target("erp", &JobOptionsConfig::default());
        cfg.databases = vec![legacy];
        assert_eq!(names(&cfg, &list), ["a/master", "a/msdb"]);

        cfg.server.role = ServerRole::Hotspare;
        assert!(names(&cfg, &list).is_empty());
    }

    #[test]
    fn deliberate_gaps_are_acknowledged_per_server_or_everywhere() {
        let mssql = DatabaseEngine::MsSql;
        let mut cfg = DaemonConfig {
            connections: vec![connection("a", "db1", mssql), connection("b", "db2", mssql)],
            jobs: vec![job("a", &["shop"]), job("b", &["shop"])],
            ignored_databases: vec!["A/ERP".to_string(), "msdb".to_string()],
            ..Default::default()
        };
        let list = known(&cfg, &ALL);
        assert_eq!(names(&cfg, &list), ["a/master", "b/master", "b/erp"]);
        assert!(is_source_ignored(
            &cfg,
            Some("mssql:db1:default:-:erp"),
            "erp"
        ));
        assert!(!is_source_ignored(
            &cfg,
            Some("mssql:db2:default:-:erp"),
            "erp"
        ));

        // Unticking one server ends an entry for all servers; the other ticks stay.
        let keys = |list: &[&str]| -> Vec<String> { list.iter().map(|k| k.to_string()).collect() };
        let shown = keys(&["a/master", "a/msdb", "a/erp", "b/master", "b/msdb", "b/erp"]);
        assert_eq!(
            updated_ignore_list(&cfg, &shown, &keys(&["a/erp", "b/msdb", "b/erp", "x/y"])),
            ["A/ERP", "b/msdb", "b/erp"]
        );
        assert_eq!(updated_ignore_list(&cfg, &[], &[]), cfg.ignored_databases);

        // PostgreSQL tells `App` from `app`, and a cluster backup covers everything.
        cfg.connections = vec![connection("pg", "db3", DatabaseEngine::PostgreSql)];
        cfg.jobs = vec![job("pg", &["app"])];
        cfg.ignored_databases = vec!["pg/Old".to_string()];
        let list = known(&cfg, &["postgres", "app", "App", "old", "Old"]);
        assert_eq!(names(&cfg, &list), ["pg/App", "pg/old"]);
        cfg.jobs[0].options.pg_backup_mode = PostgreSqlBackupMode::PhysicalBaseAndWal;
        assert!(names(&cfg, &list).is_empty());
    }

    #[test]
    fn mirrors_need_a_backup_only_after_the_failover() {
        let mssql = DatabaseEngine::MsSql;
        let mut cfg = DaemonConfig {
            connections: vec![
                connection("a", "db1", mssql),
                connection("spare", "db2", mssql),
            ],
            jobs: vec![job("a", &["shop"])],
            restore_tasks: vec![RestoreMirrorTaskConfig {
                id: "mirror".to_string(),
                target_connection_id: "spare".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let list = known(&cfg, &["shop", "shop_mirror"]);
        assert_eq!(names(&cfg, &list), ["a/shop_mirror"]);

        cfg.jobs.push(job("spare", &["shop"]));
        let mut standby = StandbyStateStore::default();
        let mut entry = StandbyDbState::empty("mirror", "s", "shop", "shop_mirror", mssql);
        let on_spare = |standby: &StandbyStateStore| {
            unsaved_databases(&cfg, &list, standby)
                .iter()
                .any(|d| d.key == "spare/shop_mirror")
        };
        standby.upsert(entry.clone());
        assert!(!on_spare(&standby));
        entry.promoted_at_utc = Some(Utc::now());
        standby.upsert(entry);
        assert!(on_spare(&standby));
    }

    #[tokio::test]
    async fn the_list_survives_an_unreachable_server_and_is_not_asked_too_often() {
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut conn = connection("a", "127.0.0.1", DatabaseEngine::MsSql);
        conn.port = Some(port);
        conn.username = Some("sa".to_string());
        let cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            connections: vec![conn],
            jobs: vec![job("a", &["shop"])],
            ..Default::default()
        };
        assert_eq!(KnownDatabases::load(dir.path()), KnownDatabases::default());
        let list = known(&cfg, &ALL);
        list.save(dir.path()).unwrap();

        let mut attempts = HashMap::new();
        let now = Utc::now();
        refresh_known_databases(&cfg, &mut attempts, now).await;
        assert!(attempts.is_empty(), "the list is fresh");
        let later = now + Duration::hours(25);
        refresh_known_databases(&cfg, &mut attempts, later).await;
        assert_eq!(attempts[&server_key(&cfg.connections[0])], later);
        refresh_known_databases(&cfg, &mut attempts, later + Duration::minutes(5)).await;
        assert_eq!(attempts[&server_key(&cfg.connections[0])], later);
        assert_eq!(KnownDatabases::load(dir.path()), list);
    }
}
