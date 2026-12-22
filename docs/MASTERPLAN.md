# Masterplan: `DB2WORM` — Source-Available Rust Backup Client for MS SQL & PostgreSQL on WORM Storage

> **Project:** `DB2WORM` (`db2wormd`, `db2worm-watch`, `db2worm-restore`)
> **Repository:** <https://github.com/Puma7/DB2WORM>
> **License:** **Source Available** — [PolyForm Noncommercial License 1.0.0](../LICENSE) (free for private use & testing) + Commercial License (**€9/month per company**, see [COMMERCIAL-LICENSE.md](../COMMERCIAL-LICENSE.md)); external contributions via GitHub Issues only — see [CONTRIBUTING.md](../CONTRIBUTING.md)
> **Language:** English (`en`) primary, German (`de`) secondary/fallback
> **Core Promise:** *"Always know — with automated proof — the exact point in time your databases can actually be restored to, stored immutably on your own hardware without cloud lock-in."*

---

## 1. Core Principles (KISS, Security, Robustness, Data Sovereignty)

1. **No custom backup engine, no homegrown crypto:**
   * Native database engines handle backup & verification (MS SQL: `BACKUP DATABASE/LOG`, `CHECKSUM`, `RESTORE VERIFYONLY`, `DBCC CHECKDB`; PostgreSQL: default per-database logical `pg_dump` + `pg_dumpall --globals-only`, plus opt-in cluster-wide physical `pg_basebackup --format=tar --wal-method=stream` + `db2wormd archive-wal` continuous WAL PITR).
   * Official **`7zz`/`7z.exe`** (build-time SHA-256 verified in release packages; optional runtime SHA-256 pinning via `SevenZipConfig`) handles LZMA2 compression and AES-256 encryption including encrypted headers (`-mhe=on`).
2. **Single binary, dead-simple operation:**
   * Background service (`Windows Service` / `systemd`) with a tiny embedded local Web UI (`Askama + vanilla JS`, zero Node.js build pipeline) for a handful of clear settings, live status, and guided restore. No bloated API/MCP framework required (optional read-only health/status hooks only if genuinely needed later).
3. **Open, tool-independent recovery format (Data Sovereignty):**
   * Standard `.7z` archives containing untouched native `.bak`/`.trn` (or PostgreSQL dumps) alongside human-readable `.manifest.json` files. Emergency restore works with any standard 7-Zip + SQL Server / PostgreSQL even if `DB2WORM` is gone.
4. **SQLite is never a Single Point of Failure:**
   * The local SQLite (WAL) catalog can be reconstructed completely from `.manifest.json` files on the NAS after total server loss.
5. **Single Source of Truth & Backward Compatibility:**
   * All domain models, validations, and rules live once in `db2worm-core`. Manifest schemas (`schema_version`) and SQLite migrations are versioned and tested for backward compatibility.

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph SRV["Database Server (Windows Service / Linux systemd)"]
        UI["Embedded Local Web UI (Askama + vanilla JS, en/de, Light default + Dark)"]
        DAEMON["db2wormd (Rust Core, Scheduler, Disk-Guard, Forecast, OperationId)"]
        CAT["Local Catalog (SQLite WAL - reconstructible from NAS)"]
        DBMOD["Database Adapters (V1: MS SQL / V2: PostgreSQL)"]
        STAGE["Local Staging (.bak/.trn + Verify)"]
        SEVENZ["Hash-Verified 7-Zip (AES-256 -mhe=on, CPU Limit)"]
        SMB["Pure-Rust SMB3 Client (Zero OS Mount)"]
        RESTORE["Restore Engine & Automated Test Restores"]
    end

    subgraph NET["Network Profile"]
        TS["Tailscale / Headscale (Pre-Flight Gate) OR Air-Gapped Offline LAN"]
    end

    subgraph NAS_BOX["NAS (V1: Synology DSM WriteOnce / V2: S3 Object Lock / V3: UniFi ENAS)"]
        WORM["WORM Folder (.7z + .manifest.json)"]
        WATCH["db2worm-watch (Independent Watcher Container)"]
    end

    subgraph ALERT_CH["Independent Alerting"]
        NOTIFY["SMTP / Webhooks / Healthchecks.io / Uptime Kuma"]
    end

    UI <--> DAEMON
    DAEMON <--> CAT
    DAEMON --> DBMOD
    DBMOD --> STAGE
    STAGE --> SEVENZ
    SEVENZ --> SMB
    SMB --> TS
    TS --> WORM
    WORM <--> WATCH
    WATCH --> NOTIFY
    DAEMON --> NOTIFY
    WORM --> RESTORE
```

### Three Focused Binaries from One Workspace
1. **`db2wormd`** (Primary Service): Background service, tiny embedded local Web UI, scheduler, backup/verify/7z/SMB3, and automated restore tests — install once and run forever.
2. **`db2worm-watch`** (Independent NAS Watcher): Tiny Rust binary / Docker container running directly on the NAS. Independently verifies manifests, LSN continuity, actual WORM lock status, and freshness — alerting even if the database server is completely dead (works 100% offline).
3. **`db2worm-restore`** (Portable Disaster Recovery): Standalone zero-install executable. Launch on a fresh machine -> connect to NAS -> enter decryption key -> reconstruct catalog from manifests -> restore to exact point in time.

---

## 3. Six Security & Reliability Barriers ("Defense in Depth")

1. **Tailscale Pre-Flight Gate (or Explicit Offline-LAN Profile):**
   * Checks tailnet IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), backend state `Running`, peer online status, Windows Unattended Mode, and Key Expiry (`< 30 days` warning).
   * `OfflineLan` profile operates 100% without internet using enforced SMB3 transport encryption and signing.
2. **Zero-OS-Mount Pure-Rust SMB3 (`smb`) & Multi-Minute Outage Resilience:**
   * Eliminates `net use`, `mount.cifs`, exposed Explorer shares, Windows error `1219`, and cross-job `SYSTEM` session drops between `FULL` and `LOG`.
   * Adaptive Large-MTU (`256 KiB–1 MiB`), `1..=4` parallel streams, true zero double-encryption inside Tailscale (`auto_in_tailscale` with `EncryptionMode::Disabled` + automatic `Allowed` fallback), `FileAllocationInformation` extent pre-allocation, `spawn_blocking` prefetch readers, and progress-resetting multi-minute outage resilience (`storage.upload_outage_tolerance_secs`, default `600 s`) with byte-verified `.part` / HTTP `Range` resume across SMB3, S3, and daemon startup.
3. **Honest 4-Level WORM Model & Atomic Upload Protocol:**
   * **`Verified`**: Per-file immutability confirmed via S3 Compliance Object Lock `HeadObject` inside `db2wormd` (while `db2worm-watch` audits Synology WriteOnce independently into `watcher_status.json`).
   * **`Configured`**: Active WORM probe passed (write -> auto-lock wait -> overwrite & delete rejected with `AccessDenied`).
   * **`SnapshotProtected`**: NAS snapshots without file-level WORM (e.g., non-ENAS UniFi UNAS, TrueNAS).
   * **`Standard`**: Mutable storage with visible risk banner.
   * **Atomic Protocol:** Unique `ULID` filenames, pack only after `VERIFY`, upload `.7z.part`, verify remote size, atomic rename to `.7z`, write `.manifest.json` last. **Circuit breaker** halts `FULL`/`DIFF` uploads when `>= 3` WORM-locked `.part` files with `>= 10 GiB` accumulate.
4. **7-Zip AES-256 (`-mhe=on`) & Credential Hardening:**
   * Official `7zz`/`7z.exe` (build-time SHA-256 verified in release bundles; optional runtime pin), `-mmt` thread cap, low process priority, mandatory Recovery Key confirmation before activating jobs, encrypted local Secret Vault (`zeroize`).
5. **Database, Disk & Retention Guards:**
   * Dynamic `DiskGuard` for `FULL`, `DIFF`, and `LOG`.
   * Completeness check against `sys.databases`, `FULL` recovery model guard, pseudo-simple detection for new DBs, foreign backup detection (`DIFF` & `LOG`), 3-step guided cutover with rollback, weekly-slice `msdb` history cleanup, dual-check local cleanup, dependency-aware NAS retention, and storage exhaustion forecasting.
6. **Observability, Automated Restore Tests & Smart Alerting:**
   * End-to-end **`operation_id` (`ULID`)** across logs, watcher checks, and every actionable error message (problem + next step + `operation_id`), strictly redacting secrets.
   * Scheduled automated restore tests on an isolated target (`DBCC CHECKDB (DATA_PURITY)` on MS SQL / `pg_restore` validation on PostgreSQL, SHA-256 & decrypt verification, and measured duration).
   * Smart alerting with night-window awareness, deduplication, automatic recovery ("ALL CLEAR") notifications, and external Dead-Man's-Switch (`PING_URL`).

---

## 4. UX & UI Requirements (Phase 1+)

* **Languages:** English (`en`, default) + German (`de`).
* **Themes:** Light mode (default) + Dark mode.
* **Simplicity First:** Only the settings that actually matter (database connection, schedule, NAS target & WORM probe, 7-Zip encryption key, retention, alerts).
* **History & Audit Views:** Searchable, outcome-filterable, and column-sortable audit history with CSV export of the active filtered/sorted view (`/export/events.csv`) alongside backup inventory CSV, restore-test JSON, and redacted TOML config exports.
* **Core Dashboard:** "Recoverable up to HH:MM", database status matrix, last verified restore test + measured duration, WORM protection level, warm-standby / `CHECKDB` health, optional `db2worm-watch` status strip (when `watcher_status.json` is present), and storage capacity forecast.
* **Point-in-Time Restore Wizard:** Choose DB + timestamp (`STOPAT`) -> automatic chain & integrity verification -> safe default "Restore as new test DB", script export, or double-confirmed production restore.

---

## 5. Testing & Quality Gates (Mandatory)

* **>= 95 % overall line/region coverage** (`cargo-llvm-cov`) enforced in CI.
* **100 % coverage in critical modules** (manifest validation, SHA-256, disk guard, WORM upload protocol & circuit breaker, MS SQL LSN chain & SQL quoting, Tailscale pre-flight evaluator).
* **Mutation testing (`cargo-mutants`)** enforced in CI on critical crates to eliminate weak assertions.
* **Multi-system E2E & chaos suite (Docker):** Real MS SQL Server versions, Samba/WORM simulation, PostgreSQL (V2), mid-upload disconnects, server crash, full disk, corrupt `.7z`, missing `.trn` gap, UTC/DST transitions, and total server loss reconstruction.
* **Performance measurements** for large LSN chains and catalog queries under realistic data volumes.

---

## 6. Phased Roadmap

* **Phase 0 (Done — `0.1.0-poc`):** 6-crate Rust workspace (`core`, `archiver`, `tailscale`, `storage`, `db-mssql`, `cli`), PoC CLI, CI with coverage & mutation gates.
* **Phase 1 (Done — `1.0.0-rc.1`):** `db2wormd` (Windows Service SCM + Linux `systemd`), SQLite WAL catalog + NAS manifest reconstruction (`db2worm-catalog`), compact embedded Web UI (Askama + vanilla JS, `en`/`de`, Light default + Dark mode, Overview, Restore, searchable History, Settings with DB/Storage/Network/Alerting forms, CSV/JSON/TOML exports).
* **Phase 2 (Done — `1.0.0-rc.1`):** MS SQL (SQL Login + Windows Auth + `SqlBrowser`) `FULL`/`DIFF`/`LOG` + `VERIFYONLY` + readiness guard + weekly-slice `msdb` cleanup + hash-verified 7-Zip + Pure-Rust SMB3 + active WORM probe + Tailscale gate + deterministic UTC scheduler & 3-step `CutoverStateMachine` with automatic rollback + `db2wormd doctor` 6-barrier CLI.
* **Phase 3 (Done — `1.0.0-rc.1`):** Independent NAS container `db2worm-watch` (`Dockerfile`, one-shot or continuous `--interval-secs`, `watcher_status.json`, SMTP/Webhook/Dead-Man's-Switch alerts), `(path, size, mtime)`-validated SHA-256 & LSN gap auditing, storage capacity forecast, WORM- & chain-aware retention, smart alerting (`db2worm-notify`) with dedup, recovery & Dead-Man's-Switch.
* **Phase 4 (Done — `1.0.0-rc.1`):** Graphical restore assistant (`STOPAT` PITR for MS SQL; timestamped snapshot restore for PostgreSQL), portable zero-SQLite `db2worm-restore` (Local, SMB3 & S3 Object Lock), automated restore tests (`execute_automated_restore_test` for MS SQL `DBCC CHECKDB (DATA_PURITY)` & PostgreSQL `pg_restore` + JSON report export), offline E2E & chaos test suite (`e2e_chaos.rs`), multi-system Docker test harness (`docker/docker-compose.test.yml`), and automated cross-platform Windows WiX v4 MSI + Linux `.tar.gz` release pipeline bundling SHA-256-verified official 7-Zip (upgraded to `26.06`).
* **Phase 5 (Done — `1.0.0-rc.1`):** Hardened Linux `systemd` installer (`packaging/linux/install.sh`), PostgreSQL adapter (`db2worm-db-postgres`: end-to-end `pg_dump`/`pg_dumpall --globals-only` bundled in `.7z`, plus `pg_basebackup`/WAL wraparound & gap-detecting PITR primitives later wired end-to-end into `db2wormd`, `db2worm-restore`, `db2worm-watch`, and Web UI in Phase 11), and Pure-Rust AWS SigV4 `S3ObjectLockBackend` (Compliance Mode, paginated `ListObjectsV2`, `HeadObject` lock verification).
* **Phase 6 (Done — `1.0.0-rc.1`):** Honest multi-vendor `NasVendorProfile` presets covering Synology WriteOnce, Ubiquiti UniFi Drive (ENAS WORM vs. UNAS honestly clamped to `SnapshotProtected`), TrueNAS, S3 Object Lock, Generic SMB, and Local/USB offline targets.
* **Phase 7 (Done — `1.0.0-rc.7`):** Multi-server `[[connections]]` & named `[[jobs]]`, autonomous Warm-Standby (`WITH STANDBY`/`NORECOVERY`) + nightly isolated `*_DB2WORM_Check` `DBCC CHECKDB (DATA_PURITY)` + confirmation-gated Emergency Failover (`WITH RECOVERY`), local AES-256-GCM Secret Vault (`secrets.enc.json`), SHA-256-verified manual Software Updater (`Stable` / `Release Candidate`), native Telegram push alerts, and 3 guided setup wizards (`/setup`).
* **Phase 8 (Done — `1.0.0-rc.9`):** Lightweight footprint optimization (bounded Tokio threads, SQLite WAL v4 auto-vacuum/pruning, `O(L)` MS SQL chain planner, `database_summaries()` cache, zero-copy `Arc<DaemonConfig>`, shared `reqwest::Client`, `opt-level = "s"` + fat LTO), headless Linux `db2wormd status [--json]` & CLI-only `db2wormd auth set/status/clear`, Tailscale-only Bind Guard + `doctor` `web_ui_bind_guard`, throttled `CRITICAL` brute-force login alerts, standalone dev-only `db2worm-lab`, and OS-PID + wire-protocol-verified local database server auto-discovery across all 3 wizards & Settings.
* **Phase 9 (Done — `1.0.0-rc.12` – `1.0.0-rc.14`):** Detached Ed25519 release signing & pre-download updater signature verification (`SHA256SUMS.txt.sig` + pinned `release-signing.pub.pem`), OS × Engine click-by-click setup playbooks across all 3 `/setup` wizards + `windows-prod-safe-onboarding` lab scenario, interactive 7-Zip vs. ZIP compression benchmark with persistent history (`db2wormd benchmark-compression`), pre-upload WORM locked-space estimator & `>=50 %` confirmation guard (`db2worm-catalog::forecast`), opt-in restore-test safety barriers (explicit opt-in, no silent production fallback, local & SQL Server volume free-space checks, foreign `<db>_RestoreTest` ownership guard), expanded 4-job `Native Integration Gate` (PostgreSQL 17, MS SQL 2019 & 2022 over encrypted Samba SMB3, and `windows-latest` WiX v4 MSI + `DB2WORM` service + SQL Server 2019), Windows 8 MiB stack-overflow hardening, streamlined CI/Release pipelines (`make_latest` pre-release guard), filterable/sortable `/history` with filtered CSV view export (`/export/events.csv`), and realistic 10,000-row SQLite catalog performance verification.
* **Phase 10 (Done — `1.0.0-rc.15` – `1.0.0-rc.21`):** Zero-mismatch automated release pipeline (`prepare-release.yml` + `bump_version.py` + `workflow_call` integration gate); live background-job monitor with phase/staging progress and race-free Point-of-No-Return pre-commit cancellation; 3-layer disk-full protection, startup orphan cleanup, cross-OS automatic staging ACLs, and ultra-least-privilege MS SQL `msdb` metadata reads; high-throughput adaptive Large-MTU (`64 KiB` → `256 KiB–1 MiB`), multi-core, multi-stream (`1..=4`), resumable SMB3 streaming + resilient S3 multipart streaming + live `<progress>` transfer telemetry & Tailscale Direct/DERP detection; sanitized JSON Support & Diagnostics Bundle (`support-bundle`); optional external LZLab `0.7.2` (CLI 3) Beta repair parity (`.lzf`) & Zstd 2 / Zstd Fast 1 / LZ4 container (`.lzl + .lzr`) integration with offline `assess`/`repair`, Catalog Schema v5 sidecar accounting, and memory/audit ceilings; deep storage/DR/standby resilience hardening (`SessionSlot` reconnects, S3 retryable status matrix, pre-PONR SQL Server volume-space + `WITH REPLACE` credit + `STOPAT` Online guards, DR `WITH MOVE` relocation, explicit `--override-stuck-part-breaker`, retention LSN boundary protection); persistent A/B upload benchmark history + deterministic bottleneck diagnosis + `db2wormd benchmark-upload` CLI; optional `db2worm-watch` status integration + configurable thresholds; Web UI UX/accessibility polish (PRG `303` redirects with one-time flash store, Sign Out button, `?next=` deep-link preservation, HTTP-safe clipboard helper, native `<dialog>` confirmations, WAI-ARIA tabs, WCAG AA dark contrast); and hardened Linux `install.sh` automatic rollback / IPv6 health probing plus `db2worm-lab` live-transfer/DERP/stall simulation.
* **Phase 11 (In Progress — `1.0.0-rc.22` → `1.0.0` GA):** Web daemon modularization (`web.rs`, `standby.rs`, `pipeline.rs` monoliths split into focused submodules), Offline Disaster Recovery Sheet (`db2wormd recovery-sheet`, `/export/recovery-sheet.{md,html}` with zero plaintext secrets, custom `storage.s3_ca_cert_path` notes & 12-hex key-check fingerprints), optional read-only Prometheus/OpenMetrics `/metrics` endpoint, visual Backup Chain & WORM Lock Expiry timeline on `/restore`, real Native S3 Object Lock (Compliance WORM) CI integration gate & independent `db2worm-watch` S3 auditing (incl. matured `COMPLIANCE` lock expiry & PG PITR WAL auditing), `db2worm.toml` config history & 1-click rollback, LZLab `0.9.0` bundled in every package without a beta switch, proven by an SQL Server -> `.lzl` on SMB3 -> hotspare `CHECKDB` integration gate, LZLab `0.7.2–0.7.5` and `0.9.0` adapter (`adaptive` & `hybrid` modes, `--audit-threads 1..=6`, `--decode-threads 1..=8`, `pack-stream`, `recommend --tune-resources` via `db2wormd recommend-lzlab` & `/api/lzlab/recommend`, capability-aware benchmarks, and `db2worm-restore --lzlab-decode-threads`) + 7-Zip `-mmt` test/extract parity, multi-minute WAN outage resilience & high-throughput SMB3/S3 streaming (`OutageBudget`, Synology auto-encryption elimination, `.part` pre-allocation, `spawn_blocking` prefetch, HTTP `Range` resume), beginner-proof Tailscale Direct-UDP guard (`tailscale ping --until-direct` active hole-punching, opt-in `tailscale_require_direct`, `netcheck` Firewall Fix Assistant, DERP alerts & banners, split upload vs. verify timings, smarter compression recommendations, 1-click upload benchmark apply, proactive WORM-Probe notice, and OS-aware Vault permission hints), expanded `db2worm-lab` (9 presets incl. `pg-physical-pitr`, seeded config history, S3 watcher & key-verifier hint), and end-to-end UI/daemon/watcher/restore parity for opt-in PostgreSQL physical `pg_basebackup` + WAL PITR (`archive-wal`, `STOPAT` planning, kit verification in `RestoreTest`, and `db2worm-restore prepare` -> `restore-pitr.{sh,ps1}` bare-metal PGDATA recovery).
