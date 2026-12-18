<p align="center">
  <img src="docs/assets/hero-banner.jpg" alt="DB2WORM — Immutable Database Backups on Your Own Hardware" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Puma7/DB2WORM/actions/workflows/ci.yml">
    <img src="https://github.com/Puma7/DB2WORM/actions/workflows/ci.yml/badge.svg" alt="CI Status" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-f59e0b.svg" alt="PolyForm Noncommercial 1.0.0 (Source Available)" />
  </a>
  <img src="https://img.shields.io/badge/rust-100%25%20safe%20(%23!%5Bforbid(unsafe__code)%5D)-ea580c.svg" alt="100% Safe Rust" />
  <img src="https://img.shields.io/badge/coverage-%E2%89%A595%25%20core%20%26%20logic-059669.svg" alt="Coverage >= 95%" />
  <img src="https://img.shields.io/badge/mutation%20tests-7%20crates%20%C2%B7%200%20missed-0284c7.svg" alt="Mutation Testing" />
  <img src="https://img.shields.io/badge/databases-MS%20SQL%202019%2B%20%26%20PostgreSQL%2014%2B-2563eb.svg" alt="MS SQL 2019+ & PostgreSQL 14+" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%26%20Linux-475569.svg" alt="Windows & Linux" />
</p>

<p align="center">
  <strong>English</strong> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="docs/MASTERPLAN.md">Masterplan</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

> ### Core Promise
> **Always know — with automated proof — the exact point in time your databases can actually be restored to, stored immutably on your own hardware without cloud lock-in.**

**DB2WORM** is a lightweight, hardened, **source-available** backup client written in **100 % safe Rust** for **Microsoft SQL Server (2019+)** and **PostgreSQL (14+)** *(older versions may work as standard SQL / `pg_dump` interfaces are used, while official verification starts from SQL Server 2019+ and PostgreSQL 14+)*, designed to archive verified database backups onto **WORM-capable NAS and S3 storage** (Synology WriteOnce, S3 Object Lock, Ubiquiti UniFi ENAS, TrueNAS, Generic SMB3, or Local/USB) over **Tailscale** or an air-gapped **Offline LAN**.

No cloud lock-in. No exposed OS network drive mounts. No proprietary backup container format. Just a small, fast background service you install once and trust in an emergency.

---

## Why DB2WORM?

| Traditional Backup Scripts / Cloud Tools | **DB2WORM** |
|---|---|
| Mapped Windows drives (`net use`) / `mount.cifs` exposed to ransomware | **Zero OS Mounts** — Pure-Rust SMB3 (`smb`) & AWS SigV4 S3 Object Lock clients |
| Silent LSN gaps, half-written files locked by WORM, or broken chains | **Atomic `.7z.part` protocol**, stuck-`.part` circuit breaker (`>= 3`), & $O(N \log N)$ LSN/WAL chain validation |
| Proprietary formats requiring the vendor's server to recover | **Open Recovery Format** — untouched native `.bak`/`.trn`/`.dump` inside AES-256 `.7z` (`-mhe=on`) + `.manifest.json` |
| Self-monitoring on the same machine that dies during an outage | **Independent NAS Watcher (`db2worm-watch`)** + Dead-Man's-Switch (`PING_URL`) + **Telegram Push**, Webhooks & optional SMTP |
| Local database lost = backups become unreadable | **SQLite is never a SPOF** — rebuild the full catalog directly from NAS/S3 manifests (`db2worm-restore`) |
| Unverified backups until disaster strikes | **Automated Warm-Standby Mirror & Nightly `DBCC CHECKDB` (`DATA_PURITY`)** — incremental `FULL`/`DIFF`/`LOG` hotspare + isolated `*_DB2WORM_Check` corruption detection, measured RTO & 1-click Emergency Failover (`WITH RECOVERY`) |

---

## Defense-in-Depth Architecture

<p align="center">
  <img src="docs/assets/architecture-overview.jpg" alt="DB2WORM Defense-in-Depth Architecture" width="100%" />
</p>

<details>
<summary>View text-based Mermaid architecture diagram</summary>

```mermaid
flowchart LR
    subgraph SRV["Database Server (Windows Service / Linux systemd)"]
        UI["Embedded Local Web UI\n(Askama + HTMX · en/de · Light/Dark)"]
        DAEMON["db2wormd\n(Scheduler, DiskGuard, Forecast, ULID)"]
        DB["MS SQL Server / PostgreSQL\n(Native BACKUP / pg_dump + globals)"]
        SEVENZ["Hash-Verified 7-Zip\n(AES-256 -mhe=on, CPU Cap)"]
        CAT["SQLite WAL Catalog\n(Reconstructible from NAS/S3)"]
        UI <--> DAEMON
        DAEMON --> DB --> SEVENZ
        DAEMON <--> CAT
    end

    subgraph NET["Network Gate"]
        GATE["Tailscale Pre-Flight Gate\nOR Air-Gapped Offline LAN\n(Pure-Rust SMB3 / S3 SigV4)"]
    end

    subgraph STORAGE["Immutable WORM Storage (Your Hardware)"]
        WORM["WORM Folder / Bucket\n(.7z + .manifest.json)"]
        WATCH["db2worm-watch\n(Independent NAS Auditor)"]
        RESTORE["db2worm-restore\n(Portable Zero-SQLite Recovery)"]
        WORM <--> WATCH
        WORM --> RESTORE
    end

    SEVENZ --> GATE --> WORM
```

</details>

---

## Embedded Local Web UI

`db2wormd` embeds a tiny, zero-Node.js local Web UI (`Askama + HTMX`, bound to `127.0.0.1:8742`) supporting **English** (`en`, default) and **German** (`de`), **Light Mode** (default) and **Dark Mode**:

<p align="center">
  <img src="docs/assets/webui-preview.jpg" alt="DB2WORM Embedded Local Web UI Preview" width="100%" />
</p>

- **Overview Dashboard (Role-Aware):** Adapts automatically to `server.role` (`backup`, `hotspare`, or `combined`) — showing *"Recoverable Until"*, protected database matrix, honest WORM protection badges, and storage forecast on Backup Servers, or **Hotspare Sync Freshness**, nightly **`DBCC CHECKDB (DATA_PURITY)`**, and 1-click Emergency Failover on dedicated Hotspare Servers (with zero false *"0 backup databases"* warnings). Fresh installations display a 1-click **First-Run Wizard Banner**.
- **Guided 3-Wizard Setup Hub (`/setup`):** Three focused step-by-step wizards reusing the same `db2worm.toml`, Secret Vault, and live test APIs:
  1. **Backup Server Wizard (5 steps):** Auto-detects Windows/Linux, offers copy-paste Least-Privilege SQL, live-tests DB login & discovers databases, live-tests WORM NAS/S3 + Tailscale IP auto-sync, sets encryption/schedule/Telegram alerts, runs 6-barrier `doctor`, and launches the first backup.
  2. **Permanent Hotspare Server Wizard (5 steps):** Connects with Read-Only WORM credentials (zero SQLite from Server A), scans NAS manifests, live-tests the target hotspare instance, configures `WITH STANDBY`/`NORECOVERY` + nightly `DBCC CHECKDB` + corruption alerts, sets `server.role = "hotspare"` (pausing backup schedules & switching `doctor` to Read-Only storage checks), and launches the initial sync.
  3. **One-Time Disaster Recovery Wizard (4 steps):** Scans WORM manifests directly without an old catalog, verifies the `FULL`/`DIFF`/`LOG` LSN timeline (`STOPAT`), and offers **both** a guided **Live Restore (+ `DBCC CHECKDB` & measured RTO)** with safe `<db>_Recovered` defaults & double-confirmed overwrite guard **and** verified copy-paste T-SQL / PostgreSQL scripts + `db2worm-restore` CLI commands.
- **Point-in-Time Restore, Automated Warm-Standby & Nightly `DBCC CHECKDB` (`/restore`):** Select any MS SQL or PostgreSQL database + UTC `STOPAT` timestamp to verify chains, OR run an autonomous **Warm-Standby Hotspare** (`NORECOVERY`/`STANDBY` from Read-Only WORM storage with zero SQLite from Server A) plus automatic isolated `*_DB2WORM_Check` + `DBCC CHECKDB (DATA_PURITY)` verification, immediate corruption alerting, and confirmation-gated **Emergency Failover (`WITH RECOVERY`)**. Also available via CLI: `db2wormd run-standby --config db2worm.toml --task <id> [--verify-now]`.
- **Searchable Audit History & Data Sovereignty Exports (`/history`):** Filter by `operation_id` (`ULID`), action, or detail, plus 1-click export of backups (`CSV`), restore test proofs (`JSON`), and sanitized config (`TOML`).
- **Focused Settings & Guided Cutover (`/settings`):** Configure databases (with built-in **Least-Privilege SQL templates**), network profile (with automatic **Tailscale IP sync** from SMB UNC / S3 Endpoint), NAS/S3 targets, schedules with **live computed clock-time preview**, optional AES-256 archive encryption with password generator, **native Telegram push alerts**, Webhooks, Dead-Man's-Switch, optional SMTP, WORM probe, catalog reconstruction, and the 3-step `Test -> Production` cutover guard — never storing plaintext passwords in TOML.

---

## Six Security & Reliability Barriers

1. **Tailscale Pre-Flight Gate (or Explicit Offline LAN):** Verifies tailnet CGNAT/ULA IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), backend state `Running`, target peer online status, Windows Unattended Mode, and key expiry (`< 30 days` warning). `OfflineLan` runs 100 % air-gapped.
2. **Zero-OS-Mount Storage Clients:** Pure-Rust SMB3 (`smb`) and AWS SigV4 S3 Object Lock (`ListObjectsV2`, `PUT` Compliance/Governance headers, `HEAD` lock confirmation) with zero mapped drives.
3. **Atomic WORM Upload & Circuit Breaker:** Unique `ULID` filenames -> compress only after native verification -> upload `.7z.part` -> verify remote byte count -> atomic rename to `.7z` -> write `.manifest.json` last. Halts automatically if `>= 3` WORM-locked `.part` files accumulate.
4. **Hash-Verified 7-Zip AES-256 (`-mhe=on`) & Credential Hygiene:** Verifies the SHA-256 digest of the official `7z.exe`/`7zz` binary before execution, caps CPU threads (`-mmt=1..=16` or `off`, default `2`) and dictionary RAM (`-md<=64m`), runs at low priority, keeps secrets strictly in environment variables or the AES-256-GCM Secret Vault (`zeroize`), and blocks encrypted Production mode until `recovery_key_confirmed = true`.
5. **Database, Disk & Retention Guards:** Dynamic per-tier `DiskGuard`, MS SQL readiness checks (`ONLINE`, `SIMPLE` on `LOG`, pseudo-simple before `DIFF`/`LOG`), foreign backup detection, weekly-slice `msdb` history cleanup, dual-check local staging cleanup, dependency- & WORM-aware retention, and storage exhaustion forecasting.
6. **Independent Auditing & Smart Alerting:** `db2worm-watch` validates archive SHA-256 with `(path, size, mtime)`-keyed bit-rot detection, counts WORM read-only locks, audits MS SQL LSN gaps directly on the NAS, and dispatches deduplicated alerts, reminders, automatic `ALL CLEAR` recovery, and Dead-Man's-Switch pings (`PING_URL`).

---

## Honest 4-Level WORM Protection & Supported Hardware

DB2WORM never exaggerates immutability. Every storage target is clamped to the highest protection level its hardware can genuinely guarantee:

| Badge | Level | Meaning |
|---|---|---|
| 🟢 | **Verified WORM** | Per-file immutability confirmed via `db2worm-watch` (Synology) or S3 `HeadObject` Object Lock retention |
| 🟡 | **Configured WORM** | Active WORM probe passed (overwrite & delete both rejected with `AccessDenied`) |
| 🟠 | **Snapshot Protected** | NAS snapshots only — no file-level WORM lock (admin could potentially unlock) |
| ⚪ | **Standard Storage** | Mutable storage — visible risk guidance shown in UI & `doctor` |

| Storage Hardware / Profile | Max Honest Level | Protocol | Notes |
|---|---|---|---|
| **Synology DSM WriteOnce** | 🟢 `Verified` | Pure-Rust SMB3 + `db2worm-watch` | Compliance Mode (`>= 30d`), Auto-Lock `>= 10 min` for atomic `.part` rename |
| **S3 Object Lock (AWS / B2 / MinIO / Garage)** | 🟢 `Verified` | Pure-Rust AWS SigV4 | Compliance / Governance headers + `HEAD` lock verification + `ListObjectsV2` |
| **Ubiquiti UniFi ENAS (Drive 4.6+)** | 🟡 `Configured` | Pure-Rust SMB3 | Hardware WORM Compliance Mode + Auto-Lock grace window |
| **Ubiquiti UniFi UNAS (non-ENAS)** | 🟠 `SnapshotProtected` | Pure-Rust SMB3 | Explicitly clamped — admin-unlockable snapshots are never misrepresented as WORM |
| **TrueNAS SCALE / CORE** | 🟠 `SnapshotProtected` | Pure-Rust SMB3 | ZFS immutable snapshots |
| **Generic SMB3 NAS** | ⚪ `Standard` | Pure-Rust SMB3 | Standard encrypted SMB3 file share |
| **Local / Offline USB Drive** | ⚪ `Standard` | Local filesystem | Air-gapped offline copy target |

---

## Three Focused Binaries & 11-Crate Workspace

| Binary | Crate | Purpose |
|---|---|---|
| **`db2wormd`** | `db2worm-daemon` | Background backup daemon (`Windows Service` SCM & Linux `systemd`), UTC scheduler, live MS SQL & PostgreSQL producers, automated restore tests, 6-barrier `doctor`, `test-storage` WORM upload test, and embedded local Web UI |
| **`db2worm-watch`** | `db2worm-watch` | Independent NAS auditor & Synology Docker container (one-shot or continuous `--interval-secs`): SHA-256 bit-rot cache, LSN gap audit, WORM lock counter, `watcher_status.json`, SMTP/Webhook/Dead-Man's-Switch alerts |
| **`db2worm-restore`** | `db2worm-restore` | Portable zero-install disaster recovery (Local, SMB3, or S3 Object Lock): reconstructs timelines without SQLite, verifies SHA-256, decrypts `.7z` archives, emits safe MS SQL (`STOPAT` + `DBCC CHECKDB`) or PostgreSQL (`pg_restore` + `globals.sql`) scripts |

<details>
<summary>Inspect all 8 supporting library crates</summary>

| Crate | Responsibility |
|---|---|
| `db2worm-core` | Single source of truth: `BackupManifest` (`schema_version = 1`), `WormProtectionLevel`, `SecretString` (`zeroize`), `OperationId` (`ULID`), `ActionableError`, `AuditEvent`, `en`/`de` i18n catalog, streaming SHA-256, dynamic `DiskGuard` |
| `db2worm-archiver` | Hash-verified official 7-Zip wrapper (`compress_file` & `compress_files`, AES-256 `-mhe=on`, CPU thread cap, low priority) |
| `db2worm-tailscale` | Tailscale pre-flight gate (`tailscale status --json`, `100.64/10` + ULA, peer online, key-expiry, Windows Unattended Mode) + `OfflineLan` |
| `db2worm-storage` | `StorageBackend`, Pure-Rust SMB3, Pure-Rust AWS SigV4 `S3ObjectLockBackend` (`ListObjectsV2` + Object Lock), 7 `NasVendorProfile` presets, atomic upload, circuit breaker, WORM probe |
| `db2worm-db-mssql` | `tiberius-ng` (SQL Login, Windows Integrated Auth & `SqlBrowser`), `BACKUP` + `VERIFYONLY` + column-name `HEADERONLY`, readiness guard, weekly-slice `msdb` cleanup, $O(N \log N)$ LSN chain resolver |
| `db2worm-db-postgres` | `pg_dump -Fc -Z 0`, `pg_dumpall --globals-only`, `pg_restore --list`, `pg_basebackup` + `pg_verifybackup` (env-only `PGPASSWORD`), WAL wraparound (`0xFF -> 0x00`) & gap-detecting PITR chain resolver |
| `db2worm-catalog` | SQLite WAL catalog (`schema_migrations`), total-server-loss NAS/S3 reconstruction, storage exhaustion forecast, WORM- & chain-aware retention |
| `db2worm-notify` | SMTP/TLS (`lettre`), Webhooks, Dead-Man's-Switch (`PING_URL`), number-normalizing SHA-256 alert dedup, reminders, automatic `ALL CLEAR` recovery, night-window tolerance |

</details>

---

## Quickstart

### 0. 60-Second Download & WORM Test (Any PC — No Database Server Needed)

1. Download **`db2worm-*-windows-x64.zip`** (or the Linux `.tar.gz`) from [GitHub Releases](https://github.com/Puma7/DB2WORM/releases).
2. Extract and double-click **`Start-DB2WORM.cmd`** (on Linux: run `./db2wormd init-config --output ./db2worm.toml && ./db2wormd serve --config ./db2worm.toml`).
3. Once `/health` is ready, your browser opens **`http://127.0.0.1:8742/settings`**. Configure:
   - **Network Profile:** Select **`Air-Gapped Offline LAN`** if testing without Tailscale, **or** keep **`Tailscale Strict`** — whenever your SMB UNC (`\\100.x.y.z\...`) or S3 Endpoint contains a Tailscale IP, **Tailscale Target IP** syncs automatically.
   - **Storage Target & Secret Vault:** Enter your SMB UNC (`\\<nas-ip>\<share>`), SMB username, and backup subdir — or S3 Object Lock endpoint/bucket — then click **Save to Vault** to store your SMB/S3/7-Zip/Telegram/DB/SMTP secrets encrypted with AES-256-GCM inside `<data_dir>/secrets.enc.json` (never plaintext in `db2worm.toml`; environment variables still take precedence), and click **Save Settings**.
4. In the **Quick Storage & WORM Test** box, click **Send WORM Test File** to atomically upload a SHA-256-verified probe file into `<subdir>/_worm_probes/`, and then click **Run WORM Probe** to confirm immutability (or pass an optional one-time in-memory password without saving it).
5. **Production Mode & Manual Updates:** Click the **`TEST`** badge in the top bar (or open **Section 6** in Settings) to switch to **`PRODUCTION`** via either **Fresh Server Direct Activation** or the **Guided 3-Step Migration Cutover**. In **Section 8 (Software Updates)**, choose the **`Stable`** or **`Release Candidate`** channel and manually check, SHA-256-verify (`SHA256SUMS.txt`), and install new releases.

---

## Operational Concepts & Best Practices

### Supported Database Versions & Least-Privilege Accounts

DB2WORM is **officially verified on Microsoft SQL Server 2019+ and PostgreSQL 14+** *(older versions may work, as standard native `BACKUP`/`RESTORE` and `pg_dump`/`pg_restore` interfaces are used, but official testing starts at 2019+ / 14+)*.

Always create a **dedicated least-privilege login** for DB2WORM instead of `sa` / `sysadmin` / `postgres`:

- **Microsoft SQL Server 2019+ (Backup Source — Server A):** A read-only `db_datareader` user **cannot** execute `BACKUP DATABASE`/`BACKUP LOG`, yet `sysadmin` is unnecessary. Grant **`db_backupoperator`** per database (zero `SELECT`/`INSERT`/`UPDATE`/`DELETE` rights on user tables), `CREATE DATABASE` in `master` (explicitly required by SQL Server to run `RESTORE VERIFYONLY`, `RESTORE HEADERONLY`, and `RESTORE FILELISTONLY`), and `SELECT` on `msdb` backup history tables:

  ```sql
  CREATE LOGIN [db2worm_backup] WITH PASSWORD = 'CHANGE_ME_STRONG_PASSWORD';
  GRANT VIEW SERVER STATE TO [db2worm_backup];
  GRANT VIEW ANY DATABASE TO [db2worm_backup];

  -- Required by SQL Server for RESTORE VERIFYONLY / HEADERONLY / FILELISTONLY:
  USE [master];
  CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
  GRANT CREATE DATABASE TO [db2worm_backup];

  -- Foreign backup detection (works even if guest is disabled in msdb):
  USE [msdb];
  CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
  GRANT SELECT ON dbo.backupset TO [db2worm_backup];
  GRANT SELECT ON dbo.backupmediafamily TO [db2worm_backup];

  -- Repeat for each database to back up (zero SELECT/INSERT/UPDATE/DELETE on user tables):
  USE [YourDatabase];
  CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
  ALTER ROLE [db_backupoperator] ADD MEMBER [db2worm_backup];
  ```

- **PostgreSQL 14+ (Read-Only Backup Role):**

  ```sql
  CREATE ROLE db2worm_backup LOGIN PASSWORD 'CHANGE_ME_STRONG_PASSWORD';
  GRANT pg_read_all_data TO db2worm_backup;
  ```

### Schedule, Offset & DIFF Minute Explained

All schedules run in **UTC** (the Web UI shows a live preview of the exact clock times as you edit):

- **Daily `FULL` (`full_hour_utc = 1`, `full_minute_utc = 5`):** Runs daily at **`01:05 UTC`**.
- **Transaction `LOG` (`log_interval_minutes = 10`, `log_offset_minute = 5`):** Runs every 10 minutes shifted by `+5` minutes → **`:05, :15, :25, :35, :45, :55`** of every hour. The offset avoids `:00` top-of-the-hour load spikes and cleanly staggers away from other cron/SQL jobs.
- **Differential `DIFF` (`diff_start_hour_utc = 5`, `diff_end_hour_utc = 21`, `diff_interval_hours = 4`, `diff_minute_utc = 5`):** Runs every 4 hours between 05:00 and 21:00 at minute `:05` → **`05:05, 09:05, 13:05, 17:05, 21:05 UTC`**.

### WORM Lock (NAS) vs. Retention Days vs. NAS Quota

- **`worm_lock_days` (Informational mirror of your NAS/S3 policy):** Your **NAS (e.g., Synology WriteOnce) or S3 Object Lock** physically enforces immutability — DB2WORM can never shorten or delete a locked file early. Setting `worm_lock_days` to match your NAS policy stops DB2WORM from attempting premature deletes and feeds accurate WORM checks.
- **`retention_days` (`>= worm_lock_days`):** Defines when DB2WORM cleans up **unlocked, expired** backup chains after the WORM lock expires (and **only** once a newer complete chain exists).
- **`quota_gb`:** Purely a local monitoring budget used to calculate the **days-remaining storage exhaustion forecast** and send early capacity alerts.

### Restore Test Safety Guarantee (*Never Overwrites Production DBs*)

- **Scheduled / Manual `Run Restore Test`:** Downloads real archives from WORM storage into an isolated temporary directory, verifies SHA-256 hashes, decrypts `.7z`/`.zip`, validates headers, and then performs an **isolated live restore + integrity check** (`DBCC CHECKDB (DATA_PURITY)` on MS SQL / `pg_restore` + `pg_class` on PostgreSQL) into a dedicated temporary **`<db>_RestoreTest`** database followed by an immediate `DROP DATABASE` and temp-dir cleanup. **Your production database itself is never overwritten or modified.**
- **Standby Offload vs. Same-Server `_RestoreTest` Fallback:**
  - When a dedicated Warm-Standby / Test server is configured under **Restore & Mirror**, live restore verification runs **offloaded on that separate server** (zero load on production; scheduled Warm-Standby verification also uses isolated `*_DB2WORM_Check` databases).
  - **When no dedicated standby target is configured**, `Run Restore Test` / scheduled `RestoreTest` **falls back to restoring side-by-side into `<db>_RestoreTest` on the source database instance itself** — ensure temporary free disk space and schedule the weekly test during a low-traffic window to account for `CHECKDB` I/O/CPU load.

### Optional Archive Encryption & Push Alerts (Telegram, Webhooks, SMTP)

- **Archive Encryption (`encrypt_archives = true` by default, optional):** Encrypts 7-Zip (`-mhe=on`) and ZIP (`-mem=AES256`) archives using your self-chosen password (`DB2WORM_7Z_PASSWORD`, stored encrypted in the Secret Vault or env var — generate & copy a 32-char key directly in Settings). There is no separate recovery key file: **the archive password itself is your recovery key** — keep an off-server copy (e.g., password manager) for disaster recovery. Uncheck `encrypt_archives` if you explicitly prefer unencrypted archives.
- **Native Telegram Push Alerts:** Configure `[notify.telegram]` (`chat_id`) in Settings and store your BotFather token encrypted in the Secret Vault under **`DB2WORM_TELEGRAM_BOT_TOKEN`** (never written to `db2worm.toml` or logs). Verify delivery immediately with **Test Telegram** and **Test Webhooks** alongside Dead-Man's-Switch (`PING_URL`) and optional SMTP email.

### Headless Linux CLI & Secure Remote Web UI Access

On headless Linux servers (without a local desktop browser), use the synchronous terminal overview or connect securely over Tailscale / SSH:

```bash
# Compact terminal dashboard (zero-runtime; add --lang de or --json for scripting)
db2wormd status --config /etc/db2worm/db2worm.toml

# 1. Configure CLI-only encrypted Vault admin token (min. 16 chars; never passed via argv)
db2wormd auth set --config /etc/db2worm/db2worm.toml --generate
# Or pipe a custom token via stdin:
printf '%s\n' "$TOKEN" | db2wormd auth set --config /etc/db2worm/db2worm.toml --stdin
db2wormd auth status --config /etc/db2worm/db2worm.toml   # shows source (env / vault / none)
db2wormd auth clear  --config /etc/db2worm/db2worm.toml   # removes Vault token

# Restart db2wormd after changing/clearing the token so the daemon loads the new credential:
sudo systemctl restart db2wormd
```

- **Precedence & Fail-Closed Guarantee:** `DB2WORM_ADMIN_TOKEN` (environment variable) takes precedence over the encrypted Vault token. When an admin token is configured, Web UI login is enforced **even on `127.0.0.1:8742`** (required for `tailscale serve`), and if an existing Secret Vault cannot be read or decrypted, `db2wormd` refuses to start rather than silently disabling login. The Web UI `/api/secrets/*` endpoints can never read, modify, or clear `DB2WORM_ADMIN_TOKEN`.
- **Strict Tailscale Bind Guard:** Under `network_profile = "tailscale_strict"` (default), `db2wormd` refuses wildcard (`0.0.0.0`, `[::]`) and non-Tailscale LAN/public `bind_addr` values at startup — allowing only loopback (`127.0.0.1` / `[::1]`) or literal Tailscale IPs (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`).
- **Recommended Remote Access Options:**
  1. **SSH Port Forwarding (zero exposed ports):** `ssh -L 8742:127.0.0.1:8742 user@db-server` → open `http://127.0.0.1:8742`.
  2. **Tailscale Serve (automatic Tailnet HTTPS + Vault login):** keep `bind_addr = "127.0.0.1:8742"`, set a Vault admin token via `db2wormd auth set --generate` + restart, then run `tailscale serve --bg 8742` (session cookies automatically receive `; Secure` via `X-Forwarded-Proto: https`).
  3. **Direct Tailscale IP Bind:** set `bind_addr = "100.x.y.z:8742"` together with `db2wormd auth set` (non-loopback binds refuse startup without an admin token).

Or test a small non-sensitive file from the terminal *(note: `--file` uploads unencrypted plaintext, max 16 MiB, subject to WORM lock retention)*:

```bash
DB2WORM_SMB_PASSWORD="..." db2wormd test-storage --config ./db2worm.toml --file ./sample.txt
```

### 1. Build, Verify & Explore in the Interactive Dev Lab

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Launch the standalone interactive Dev & QA Laboratory (dev-only; excluded from production releases)
# Serves the Lab Control Panel + Notification Sink on http://127.0.0.1:8744
# and the live DB2WORM embedded Web UI on http://127.0.0.1:8743
cargo run -p db2worm-lab -- --scenario healthy-backup
```

### 2. Configure, Audit & Run `db2wormd`

```bash
# Generate starter configuration (Test mode by default — safe COPY_ONLY FULL backups)
cargo run -p db2worm-daemon -- init-config --output ./db2worm.toml

# Run non-destructive 6-barrier pre-flight check (never logs or prints secrets)
cargo run -p db2worm-daemon -- doctor --config ./db2worm.toml --lang en

# Start background scheduler + embedded Web UI on http://127.0.0.1:8742
cargo run -p db2worm-daemon -- serve --config ./db2worm.toml

# Or trigger an immediate single backup / automated restore test (JSON output)
cargo run -p db2worm-daemon -- run-once --config ./db2worm.toml --action full
cargo run -p db2worm-daemon -- run-once --config ./db2worm.toml --action restore-test
```

### 3. Run the Independent NAS Watcher (`db2worm-watch`)

```bash
# Continuous Synology / Linux container audit every 5 minutes with SMTP + Dead-Man's-Switch
db2worm-watch \
  --backup-root /backups/DB2WORM \
  --state-dir /state \
  --required-dbs eazybusiness,shopdb \
  --interval-secs 300 \
  --smtp-host mail.example.com --smtp-from alerts@example.com --smtp-to ops@example.com \
  --ping-url https://hc-ping.com/your-uuid
```

### 4. Portable Zero-SQLite Disaster Recovery (`db2worm-restore`)

```bash
# Scan backups directly on a local mount, SMB3 share, or S3 Object Lock bucket (no SQLite needed!)
db2worm-restore --local-dir /mnt/worm-nas scan
db2worm-restore --s3-endpoint https://s3.eu-central-1.amazonaws.com --s3-bucket db2worm-immutable scan

# Verify SHA-256, decrypt .7z chain, and generate a safe _RestoreTest script
db2worm-restore --local-dir /mnt/worm-nas prepare \
  --database eazybusiness \
  --stop-at 2026-12-16T13:42:00Z \
  --output-dir ./restore-kit
```

---

## Packaging, Docker & Quality Gates

- **Automated Releases (`.github/workflows/release.yml`):** Push a version tag (`v1.0.0-rc.x` -> automatic **Pre-release**; `v1.0.0` -> automatic **Latest** stable release) to publish:
  - **Windows Server & Desktop (`x64`):** WiX v4 MSI installer (`installer/wix/db2worm.wxs`, registering & starting the `DB2WORM` service with `DelayedAutoStart`, in-place upgrades preserving custom service accounts & `db2worm.toml`, Start Menu shortcuts for Web UI & `db2worm-service.log`, and an opt-out Finish checkbox opening `http://127.0.0.1:8742` on interactive installs while staying completely silent under `/qn`) & portable `.zip` (including `Start-DB2WORM.cmd`) bundling SHA-256-verified official **7-Zip `26.06`**
  - **Linux (`x64`):** `.tar.gz` with `db2wormd`, `db2worm-watch`, `db2worm-restore`, SHA-256-verified **`7zz` `26.06`**, and hardened `systemd` installer (`packaging/linux/install.sh`)
  - **`SHA256SUMS.txt`** covering every artifact
- **Multi-System Docker Test Environment:** Run real local **MS SQL Server 2022**, **PostgreSQL 17**, **Samba SMB3**, and **`db2worm-watch`** via [docker/docker-compose.test.yml](docker/docker-compose.test.yml) (see [docker/README.md](docker/README.md)).
- **10-Job CI Quality Matrix (`.github/workflows/ci.yml`):**
  - Cross-platform builds, strict Clippy (`-D warnings`, `#![forbid(unsafe_code)]`), unit/integration/E2E chaos tests & binary smoke checks on **`windows-latest`** and **`ubuntu-latest`**
  - **`>= 95 %` line coverage gate** (`cargo-llvm-cov`) on core, chain, storage, catalog, notify, watch, restore & scheduler modules
  - **7-crate parallel mutation testing** (`cargo-mutants`) with **0 surviving mutants**

---

## Roadmap Status (`1.0.0-rc.7`)

All 7 roadmap phases from [docs/MASTERPLAN.md](docs/MASTERPLAN.md) are fully implemented and CI-verified:

- [x] **Phase 0:** Safe Rust workspace foundation, coverage & mutation CI gates
- [x] **Phase 1:** `db2wormd` (Windows SCM & Linux `systemd`), SQLite WAL catalog + NAS reconstruction, embedded `en`/`de` Light/Dark Web UI
- [x] **Phase 2:** MS SQL `FULL`/`DIFF`/`LOG` + `VERIFYONLY` + readiness guard + weekly `msdb` cleanup + 7-Zip + Pure-Rust SMB3 + Tailscale gate + guided cutover + `doctor` CLI
- [x] **Phase 3:** Independent `db2worm-watch` daemon/container, bit-rot cache, LSN gap audit, capacity forecast, chain/WORM retention & smart `db2worm-notify` alerting
- [x] **Phase 4:** Graphical PITR assistant, portable zero-SQLite `db2worm-restore`, automated restore tests + JSON reports, offline E2E chaos suite, Docker harness & MSI/Linux release pipeline
- [x] **Phase 5:** Hardened Linux `systemd` installer, PostgreSQL `pg_dump` + `globals.sql` + `pg_basebackup` + WAL PITR, and Pure-Rust AWS SigV4 `S3ObjectLockBackend` (`ListObjectsV2` + Object Lock)
- [x] **Phase 6:** Honest 7-vendor `NasVendorProfile` matrix (Synology, UniFi ENAS vs. UNAS, TrueNAS, S3 Object Lock, Generic SMB3, Local/USB)

---

## License & Contributing

- **Source-Available License (Free for Private & Testing):** [PolyForm Noncommercial License 1.0.0](LICENSE) (`Copyright (c) 2026 Puma7`) — free for personal/private use, noncommercial testing, education, research, and qualifying noncommercial organizations.
- **Commercial License (€5/month per company):** Commercial / business use requires a paid commercial license — see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
- **Contributing:** External contributions are accepted **exclusively via GitHub Issues** (bug reports, feature requests, and architecture proposals) — see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Security:** Please report vulnerabilities privately via GitHub Security Advisories — see [SECURITY.md](SECURITY.md).
