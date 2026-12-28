<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="DB2WORM — Immutable Database Backups on Your Own Hardware" width="100%" />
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
  <img src="https://img.shields.io/badge/mutation%20tests-11%20suites%20%C2%B7%200%20missed-0284c7.svg" alt="Mutation Testing" />
  <img src="https://img.shields.io/badge/databases-MS%20SQL%202019%2B%20%26%20PostgreSQL%2014%2B-2563eb.svg" alt="MS SQL 2019+ & PostgreSQL 14+" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%26%20Linux-475569.svg" alt="Windows & Linux" />
</p>

<p align="center">
  <strong>English</strong> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="COMMERCIAL-LICENSE.md">Commercial License</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

> ### Core Promise
> **Always know — with automated proof — the exact point in time your databases can actually be restored to, stored immutably on your own hardware without cloud lock-in.**

**DB2WORM** is a lightweight, hardened, **source-available** backup and continuous-verification service written in **100 % safe Rust** (`#![forbid(unsafe_code)]`) for **Microsoft SQL Server (2019+)** and **PostgreSQL (14+)** *(older versions may work since standard native `BACKUP`/`RESTORE` and `pg_dump`/`pg_restore` interfaces are used; official verification starts at SQL Server 2019+ and PostgreSQL 14+)*.

It runs as a tiny Windows Service or Linux `systemd` daemon with an embedded bilingual Web UI (`en`/`de`, Light/Dark), pushes SHA-256-verified backups directly onto **WORM-capable NAS or S3 storage** (Synology WriteOnce, S3 Object Lock, Ubiquiti UniFi ENAS, TrueNAS, Generic SMB3, or Local/USB) over **Tailscale** or an air-gapped **Offline LAN**, and can continuously replay those backups onto a **Warm-Standby Hotspare server** with isolated nightly **`DBCC CHECKDB (DATA_PURITY)`** integrity checks.

---

## Why DB2WORM?

| Traditional Scripts / Cloud Backup SaaS | **DB2WORM** |
|---|---|
| Mapped OS drives (`net use` / `mount.cifs`) visible to ransomware | **Zero OS Mounts** — Pure-Rust SMB3 (`smb`) & AWS SigV4 S3 Object Lock clients |
| Silent LSN gaps, half-written files locked by WORM, or lost `.trn` logs | **Atomic `.7z.part` protocol**, stuck-`.part` circuit breaker, durable pending-LOG replay, & linear-memory LSN/WAL chain planner |
| Proprietary backup formats tied to vendor servers | **Open Native Recovery Format** — untouched `.bak`/`.trn`/`.dump` inside optional AES-256 `.7z` (`-mhe=on`) or `.zip` + `.manifest.json` |
| Backups never tested until ransomware hits | **Closed-Loop Verification** — Autonomous Warm-Standby (`WITH STANDBY`/`NORECOVERY` from Read-Only WORM) + nightly isolated `*_DB2WORM_Check` `DBCC CHECKDB (DATA_PURITY)` + 1-click Emergency Failover (`WITH RECOVERY`) |
| Lost primary server = lost backup catalog | **Zero-SPOF SQLite** — Reconstruct the complete catalog directly from NAS/S3 manifests (`db2wormd` or portable `db2worm-restore`) |
| Heavy agents or cloud subscriptions | **Ultra-Lightweight Rust Footprint** — Single-purpose binaries, bounded Tokio worker threads, streaming I/O, and zero cloud dependency |

---

## Product Tour (Real Web UI Screenshots)

All screenshots below were captured directly from the live embedded `db2wormd` Web UI (`Askama + vanilla JS`, zero Node.js runtime, full English & German, Light & Dark modes).

### 1. Guided Setup (`/setup`)

Choose what a server should do and verify every credential, WORM share, and push alert live step by step — all three wizards write to the exact same `db2worm.toml` and AES-256-GCM Secret Vault:

- **Backup Server Wizard (5 steps):** Auto-detects Windows/Linux **and locally running database servers** using loopback wire-protocol handshakes (MS-TDS `PRELOGIN` / PostgreSQL `SSLRequest`) plus OS-PID socket ownership verification (`sc.exe queryex` + `netstat` on Windows; `systemctl show` + `ss` on Linux; honest `Port Only · Unverified` badge for non-OS-service listeners and informational detection for MySQL/MariaDB, Oracle & MongoDB), lets you click *"Use this server →"* on OS-verified servers, sign in with a least-privilege account to auto-discover databases as checkboxes, live-test NAS/S3 + Tailscale IP auto-sync, configure schedules/encryption/Telegram push alerts, run the pre-flight `doctor`, and launch the first backup (full manual/remote input always available).
- **Permanent Hotspare Server Wizard (5 steps):** Connects with Read-Only WORM credentials (zero SQLite from Server A), scans NAS manifests, auto-detects OS-verified local Hotspare database servers (or accepts manual/remote targets), enables `server.role = "hotspare"` (pausing backup schedules and switching `doctor` to Read-Only probes), and starts continuous `WITH STANDBY`/`NORECOVERY` sync + nightly `DBCC CHECKDB` (with inline live progress & pre-commit cancel up to the Point of No Return).
- **One-Time Disaster Recovery Wizard (4 steps):** Scans WORM manifests without any old catalog, verifies the exact `FULL`/`DIFF`/`LOG` `STOPAT` chain, auto-detects matching OS-verified local recovery servers with 1-click inline sign-in & target saving (TLS certificate verification enabled by default), and offers **both** guided **Live Restore (+ `DBCC CHECKDB` & measured RTO)** with safe `<db>_Recovered` defaults and inline pre-commit cancellation **and** copy-paste T-SQL / PostgreSQL scripts + `db2worm-restore` CLI commands.

<p align="center">
  <img src="docs/assets/ui-setup-wizards.png" alt="DB2WORM Guided Setup" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/ui-auto-discovery.png" alt="DB2WORM Automatic Local Database Server Discovery inside Backup Wizard" width="100%" />
</p>

### 2. Overview With One Clear Answer (`/`)

The status light on top answers one question: *is everything backed up, and until when?* Green shows the time up to which every database can be restored and when the next backup runs. Yellow and red name the most important problem and offer one button that leads to its solution. Below it are the databases, the running jobs, the storage forecast and the verified WORM status. The page adapts to `server.role` (`backup`, `hotspare`, or `combined`).

Once a day DB2WORM also lists the databases on your servers and points out those that no enabled job backs up, including `master` and `msdb`, where SQL Server keeps logins and Agent jobs. Add them to a job, or mark them as left out on purpose under *Settings → Databases without backup* (`ignored_databases`).

<p align="center">
  <img src="docs/assets/ui-dashboard-overview.png" alt="DB2WORM Overview Dashboard with Protected Databases and Verified WORM Badges" width="100%" />
</p>

### 3. Multi-Server DBMS Connections & Named Backup Jobs (`/backup-jobs`)

Manage multiple MS SQL Server (2019/2022/2025) and PostgreSQL (14+) instances and independent named `[[jobs]]` — each with database checklists (`All Non-System` or `Selected`), custom schedules, 7-Zip/ZIP/Uncompressed profiles, optional pre/post hooks, 1-by-1 execution, `CHECKSUM`, and `RESTORE VERIFYONLY`.

Running and recent runs come first, 10 per page. **Newer** and **Older** turn the pages, **Active only** hides finished runs, and older runs are in the history. The jobs follow below. **+ New Backup Job** and **Edit** open the form at the end of the page, **Close** folds it away without saving.

**Run Now** makes a full backup of the whole job. **Choose…** next to it backs up only a part: pick `FULL`, `DIFF` or `LOG` and the databases, for example after you added a database or when DB2WORM reports a gap.

- Databases that need a backup are already ticked, and the last backups of each one are shown.
- `DIFF` needs a regular full backup by DB2WORM, `LOG` needs a full backup and must be switched on in the job. In test mode, for PostgreSQL and for system databases there is only `FULL`. If a kind is not available, the reason is shown.
- The server is set by the job. For a job with all databases, the page shows the list that DB2WORM reads from the server once a day, so a brand-new database can be missing until the next day. **Run Now** already includes it.
- Such a run does not replace a scheduled run. It settles only the alerts of its own databases and does not ping the dead-man's-switch.

<p align="center">
  <img src="docs/assets/ui-backup-jobs.png" alt="DB2WORM Multi-Server Backup Jobs Overview" width="100%" />
</p>

### 4. Point-in-Time Restore (`/restore`)

Click any real recovery point (`FULL`, `DIFF`, `LOG`, or exact-second `STOPAT`) to verify the complete chain, then start the guided restore into a new database. The finished script for running it yourself is one click away.

<p align="center">
  <img src="docs/assets/ui-restore-pitr.png" alt="DB2WORM Restore Page With the Newest State and the Verified Chain" width="100%" />
</p>

### 5. Standby Server With Automatic `DBCC CHECKDB` (`/standby`)

In an emergency, **Emergency: stop now** halts the mirror. You then take over with the newest state, or pick a point on the timeline (for example yesterday at noon). DB2WORM rebuilds the copy to that point, checks it and only then makes this server the main server. Per mirror you choose whether a failed check stops it or whether it keeps applying backups.

Set it up on the second server (**Setup Wizards -> Set Up a Standby Server**), not on the main server. It looks into the storage by itself (every 10 minutes by default), fetches new backups with a read-only account, restores them and checks every new full backup. The two servers never connect to each other. If the main server stops delivering backups, the standby server raises an alert. The **Restore** page is for bringing back one state, once.

Shows for every mirror how current it is and whether the last check passed. If the main server fails, the takeover (**Emergency Failover, `WITH RECOVERY`**) is behind a deliberate second step with a confirmation.

<p align="center">
  <img src="docs/assets/ui-standby-checkdb.png" alt="DB2WORM Standby Server With Nightly DBCC CHECKDB" width="100%" />
</p>

### 6. Settings in Four Areas (`/settings`)

**Databases**, **Storage**, **Alerts** and **System**. Rarely needed options are folded away under *Advanced*, and links from alerts open the right area directly. All times in the web interface, for display and for input, are in the time zone of the server (**System -> Time zone**).

---

## Defense-in-Depth Architecture

<p align="center">
  <img src="docs/assets/architecture-overview.jpg" alt="DB2WORM Defense-in-Depth Architecture" width="100%" />
</p>

<details>
<summary>View full closed-loop architecture (Server A -> WORM -> Watcher &amp; Server B Hotspare)</summary>

```mermaid
flowchart LR
    subgraph SRVA["Server A — Production Database Server (role = backup)"]
        UI["Embedded Web UI\n(Askama + vanilla JS · en/de · Light/Dark)"]
        DAEMON["db2wormd\n(Scheduler, Vault, DiskGuard, ULID)"]
        DB["MS SQL 2019+ / PostgreSQL 14+\n(Native BACKUP / pg_dump + globals)"]
        SEVENZ["Hash-Verified 7-Zip 26.06\n(AES-256 -mhe=on, -md<=64m, -mmt<=16)"]
        UI <--> DAEMON
        DAEMON --> DB --> SEVENZ
    end

    subgraph NET["Network Gate"]
        GATE["Tailscale Pre-Flight Gate\nOR Air-Gapped Offline LAN\n(Pure-Rust SMB3 / S3 SigV4)"]
    end

    subgraph STORAGE["Immutable WORM Storage (Your Hardware)"]
        WORM["WORM Folder / S3 Object Lock\n(.7z + .manifest.json)"]
        WATCH["db2worm-watch\n(Independent NAS Auditor & Bit-Rot Cache)"]
        WORM <--> WATCH
    end

    subgraph SRVB["Server B — Dedicated Hotspare / Recovery (role = hotspare)"]
        SB["db2wormd (Read-Only WORM)\nIncremental WITH STANDBY / NORECOVERY\n+ Nightly *_DB2WORM_Check DBCC CHECKDB"]
        RESTORE["db2worm-restore\n(Portable Zero-SQLite Emergency CLI)"]
    end

    SEVENZ --> GATE --> WORM
    WORM -->|"Read-Only Pull"| SB
    WORM -->|"Zero-Catalog DR"| RESTORE
```

</details>

### Six Security & Reliability Barriers

1. **Tailscale Pre-Flight Gate, Active Direct-UDP Guard & Strict Bind Guard:** Verifies tailnet IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), backend state `Running`, peer online status, Windows Unattended Mode, and key expiry (`< 30d` warning), actively triggers UDP hole-punching (`tailscale ping --until-direct=true`) when a peer is `Idle` or on a DERP relay, and optionally hard-blocks throttled DERP fallbacks via **`tailscale_require_direct = true`** (with a built-in Web UI **Direct Link & Firewall Diagnostic Assistant** covering Windows/Linux firewalls, Hetzner Robot / cloud firewalls, and NAS routers). Under `network_profile = "tailscale_strict"`, `db2wormd` also hard-refuses wildcard (`0.0.0.0`, `[::]`) and non-Tailscale LAN/public Web UI binds at startup. `offline_lan` runs 100 % air-gapped.
2. **Zero-OS-Mount Storage Clients:** Pure-Rust SMB3 (`smb`) and AWS SigV4 S3 Object Lock (`ListObjectsV2`, Compliance/Governance headers, `HEAD` lock check, optional custom self-hosted PKI CA bundle via `storage.s3_ca_cert_path` / `--s3-ca-cert`) — zero mapped drives or `mount.cifs`.
3. **Atomic WORM Upload, Circuit Breaker & Pending-LOG Replay:** Unique `ULID` filenames -> native verify -> compress -> upload `.7z.part` -> verify remote size -> atomic rename to `.7z` -> write `.manifest.json` last. Interrupted regular MS SQL `LOG` segments are preserved in a durable pending journal and replayed before the next `LOG` so no LSN gap occurs.
4. **Bundled Official 7-Zip & AES-256-GCM Secret Vault:** Release packages bundle build-time SHA-256 verified official 7-Zip `26.06` (`7z.exe`/`7zz`); runtime SHA-256 pinning is supported via `SevenZipConfig::with_expected_sha256` (unpinned by default so system packages remain usable — `doctor` prints the computed digest and pin status). Enforces safe resource caps (`-md<=64m`, `-mmt=1..=16|off`, including inline `-m0=` parameters), stores secrets encrypted in `<data_dir>/secrets.enc.json` (`zeroize`, env vars always take precedence), and gates encrypted Production mode on `recovery_key_confirmed = true`.
5. **Database, Disk & Retention Guards:** Dynamic per-tier `DiskGuard`, MS SQL readiness checks (`ONLINE`, `SIMPLE` on `LOG`, pseudo-simple detection), foreign backup detection, weekly-slice `msdb` cleanup, dual-check local staging cleanup, dependency- & WORM-aware retention, and storage exhaustion forecasting.
6. **Optional Independent Auditing & Push Alerting:** `db2wormd` runs fully standalone with **native Telegram Bot push**, **Webhooks**, **Dead-Man's-Switch (`PING_URL`)**, and optional **SMTP**. If you want extra out-of-band protection against a dead or compromised backup server, you can **optionally** run `db2worm-watch` on your NAS (local mount) or any second host against an **HTTPS S3 Object Lock bucket** (`--s3-endpoint`, `--s3-bucket`, `--s3-ca-cert`, `--s3-skip-scrub`) to validate archive SHA-256 hashes (bit-rot cache), verify live hardware/S3 Compliance WORM locks (`--require-worm-locked`, or `--min-worm-lock-days 30` / `DB2WORM_MIN_WORM_LOCK_DAYS` to also report S3 locks shorter than a minimum that the backup server cannot change; legitimately matured S3 `COMPLIANCE` locks matching `worm_lock_until_utc <= now` no longer trigger false alarms and no longer count as actively immutable archives), audit MS SQL LSN chains and active PostgreSQL physical WAL-PITR chains (plus raw `.wal`/`.history`/`.backup` orphans), and send deduplicated alerts + `ALL CLEAR` recovery via **Webhooks**, **Dead-Man's-Switch**, and optional **SMTP**. Every archive and recovery sidecar is read again and compared with its checksum once a day on a NAS and once a week on S3, where reading can cost egress fees (`--scrub-ttl-hours` / `DB2WORM_SCRUB_TTL_HOURS`). If a check falls behind by more than two days, the watcher raises an alarm; set your own limit with `--scrub-max-age-hours` / `DB2WORM_SCRUB_MAX_AGE_HOURS` (0 = no alarm). The status file and the overview show the age of the oldest check. With `--s3-skip-scrub` they say that contents are not checked. Databases that were decommissioned while their locked backups remain on the target are listed in `--retired-dbs` / `DB2WORM_RETIRED_DBS`: their archives stay verified, but no new backups are expected.

### Lightweight Resource Footprint

Designed to run 24/7 on busy production database servers without competing with SQL Server or PostgreSQL:

- **Bounded Concurrency:** `db2wormd` caps its Tokio runtime to `2..=4` worker threads; `db2worm-watch` and `db2worm-restore` use `current_thread`; synchronous CLI commands (`status`, `auth`, `config`, `recovery-sheet`, `init-config`, `print-systemd`, `print-windows-service`) start **no Tokio runtime at all**.
- **High-Throughput Adaptive Large-MTU, Multi-Stream SMB3 & Multi-Minute Outage-Resilient S3/SMB3 Streaming:** Pure-Rust SMB3 avoids redundant double-encryption on Synology/Samba "Auto" shares when `smb_transport_encryption = "auto_in_tailscale"` (`EncryptionMode::Disabled` with automatic `Allowed` fallback on shares that enforce encryption), pre-allocates `.part` extents via `FileAllocationInformation`, streams from a single-buffer `spawn_blocking` prefetch reader into `256 KiB–1 MiB` Large-MTU blocks (`<= 16 MiB` bounded window, automatic `64 KiB` fallback) across `1..=4` parallel TCP streams with one final `flush()`, detects dead sockets in `45 s`, and rides out multi-minute ISP/Tailscale outages (configurable `storage.upload_outage_tolerance_secs`, default `600 s` = 10 min, progress-resetting backoff) across startup pre-flight, storage connect, chunked uploads/downloads/SHA-256 readbacks, and SMB3 control ops with byte-exact 64 KiB tail resume. S3 Multipart Uploads offload disk reads + double SHA-256 to a bounded `spawn_blocking` producer, stream up to `6` parts concurrently (`pool_max_idle_per_host = 12`, `tcp_nodelay` + TCP keepalives), auto-scale to `16 MiB` parts for archives `>= 10 GiB`, retry every request with fresh SigV4 timestamps across the full outage window, and resume downloads/SHA-256 readbacks via HTTP `Range`. Release binaries keep `opt-level = "s"` + fat LTO globally while compiling crypto & SMB3 framing crates (`ring`, `sha2`, `aes`, `aes-gcm`, `ccm`, `cmac`, `ctr`, `ghash`, `polyval`, `smb`, `smb-transport`) at `opt-level = 3`.
- **Linear-Memory Planners, Zero-Copy Reads & Bounded HTTP:** `O(L)` MS SQL chain evaluation, `O(N)` retention planning, zero-copy `Arc<DaemonConfig>` Web UI config reads, `256 KiB` buffered local/S3 streaming downloads, head/tail `4 KiB` PostgreSQL manifest checks, and `64 KiB` global HTTP request body limits (`4 KiB` on `/login`/`/logout`).
- **Compact SQLite WAL v5:** `journal_size_limit = 8 MiB`, `cache_size = -2000`, `auto_vacuum = INCREMENTAL`, sidecar accounting (`sidecar_size_bytes`), covering indexes, compact JSON manifests, and daily pruning + `incremental_vacuum` + `wal_checkpoint(TRUNCATE)`.
- **Bounded Archiver:** 7-Zip dictionary RAM capped at `<= 64 MiB` and threads capped at `1..=16` (`off` supported).

---

## Quick Start

### Option A — Windows Server / Desktop (MSI Installer or 60-Second Portable Test)

1. Download **`db2worm-*-windows-x64.msi`** (production Windows Service) or **`db2worm-*-windows-x64.zip`** (portable quick test) from [GitHub Releases](https://github.com/Puma7/DB2WORM/releases).
   - The **MSI** installs and starts the `DB2WORM` Windows Service (`DelayedAutoStart`), bundles build-time SHA-256 verified official 7-Zip `26.06`, creates Start Menu shortcuts, and opens `http://127.0.0.1:8742` at the end of interactive installs (silent `/qn` skips launching a browser).
   - The **Portable ZIP** requires no database to test your WORM NAS: extract and double-click **`Start-DB2WORM.cmd`**.
2. Open **`http://127.0.0.1:8742/setup`** to follow one of the 3 guided wizards — or jump straight to **`/settings`** to store your NAS credentials in the encrypted Secret Vault and click **Check Protection Now**.
3. Switch from `TEST` (`COPY_ONLY FULL`) to `PRODUCTION` (`FULL`/`DIFF`/`LOG`) via the top-bar badge or the setup page, optionally opt in to scheduled weekly restore verification (recommended on a dedicated standby server), and check for SHA-256-verified updates anytime in **Settings -> Software Updates** (`Stable` or `Release Candidate` channel).

### Option B — Headless Linux Server (`systemd`, Terminal `status` & Secure Remote Access)

Download **`db2worm-*-linux-x64.tar.gz`** from [GitHub Releases](https://github.com/Puma7/DB2WORM/releases), extract it, run `sudo ./install.sh` from the extracted directory, and manage everything cleanly from SSH:

The release binaries need glibc 2.31 or newer (Debian 11+, Ubuntu 20.04+, RHEL 9+).

- **Directories outside the data directory:** The systemd unit may only write to the data and configuration directories and to the directories in your configuration (local storage path, `temp_staging_dir`, `local_backup_copy_dir`). Run `install.sh` again after you add such a directory, or add it to `ReadWritePaths` with `systemctl edit db2worm`.
- **Large databases:** A single backup, restore, `CHECKDB` or 7-Zip command may run for 4 hours. Set `DB2WORM_LONG_COMMAND_TIMEOUT_HOURS` (1–168) in `/etc/db2worm/db2worm.env` to raise this limit. On Windows, set it as a system environment variable. Restart the service afterwards.
- **Secrets file:** `/etc/db2worm/db2worm.env` follows the rules of systemd: put a value with spaces, quotes or a backslash in single quotes, for example `DB2WORM_7Z_PASSWORD='a\b "c"'`.
- **PostgreSQL WAL archiving on the same server:** PostgreSQL runs `archive_command` as the user `postgres`, who may not read the files of DB2WORM. Run `sudo db2worm wal-setup` once. It allows `postgres` to hand over WAL files, and nothing else, and prints the lines for `postgresql.conf`. `sudo db2worm check` reports when archiving fails.

```bash
sudo db2worm              # Menu for everything below
sudo db2worm status       # Is everything backed up? (--json for scripts)
sudo db2worm check        # System check: storage, databases, encryption
sudo db2worm web          # How to open the web interface on your computer
sudo db2worm password     # New password for the web interface, then a restart
sudo db2worm support      # Save a support bundle without passwords
sudo db2worm sheet        # Save the printable emergency sheet
sudo db2worm logs         # Latest messages of the service
sudo db2worm restart      # Restart the service
```

The command speaks English or German, following the system language and the setting in the web interface; `--lang de` right after `db2worm` picks one. Every call runs as the service user `db2worm` with `/etc/db2worm/db2worm.toml` and the secrets from `/etc/db2worm/db2worm.env`.

<details>
<summary>Advanced commands</summary>

These commands accept all options of `db2wormd`; `db2worm` adds `--config` itself.

```bash
# Compression benchmark (7-Zip vs ZIP) with a projection for your database size
sudo db2worm benchmark-compression --projected-db-gb 120
# Full benchmark: all methods up to level 5, best thread count, total time with a 300 Mbit/s upload
sudo db2worm benchmark-compression --full --projected-db-gb 120 --upload-mbit 300
# To measure with your own data, use the web UI: Backup Jobs -> Advanced: measure compression

# Upload benchmark (64 KiB × 1 vs. Adaptive Large-MTU × N streams)
# It picks the test size itself (up to 2 GiB on SMB3); --mib sets a fixed one
sudo db2worm benchmark-upload --streams 4

# Set your own admin token via stdin (min. 16 characters), show its source, remove it
printf '%s\n' "$TOKEN" | sudo db2worm auth set --stdin
sudo db2worm auth status
sudo db2worm auth clear
sudo db2worm restart

# List earlier configurations and restore the latest one
sudo db2worm config history
sudo db2worm config rollback
```

</details>

> **Do not run `db2wormd` directly as `root`:** `root` creates vault files the service cannot read, and the service then refuses to start. `sudo db2worm …` switches to the service user by itself.

**Uninstall:** First save the emergency sheet (`sudo db2worm sheet`) and check that you have the archive password. Without it, nobody can open the backups that already exist. Then remove the service and the programs:

```bash
sudo systemctl disable --now db2worm
sudo rm -rf /etc/systemd/system/db2worm.service /etc/systemd/system/db2worm.service.d
sudo systemctl daemon-reload
sudo rm -f /usr/bin/db2worm /usr/local/bin/{db2worm,db2wormd,db2worm-restore,db2worm-watch,7zz}
sudo rm -rf /usr/local/lib/db2worm /etc/sudoers.d/db2worm-wal
```

Configuration, stored passwords and the backup catalog stay, so a new installation continues where the old one stopped. Delete them only if you no longer need them: `sudo rm -rf /etc/db2worm /var/lib/db2worm && sudo userdel db2worm`. The backups on your NAS or S3 storage remain in any case. If PostgreSQL archives WAL through DB2WORM, first remove `archive_command` from `postgresql.conf`; otherwise WAL files pile up in `pg_wal`.

**Three Safe Ways to Open the Linux Web UI Remotely:**

1. **SSH Port Forwarding (zero exposed ports):** `ssh -L 8742:127.0.0.1:8742 user@db-server` -> open `http://127.0.0.1:8742`.
2. **Tailscale Serve (automatic Tailnet HTTPS + Vault login):** keep `bind_addr = "127.0.0.1:8742"`, set a Vault admin token via `sudo db2worm password`, then run `tailscale serve --bg 8742` (`db2wormd` enforces login even on loopback when a token is configured and automatically adds `; Secure` to session cookies via `X-Forwarded-Proto: https`).
3. **Direct Tailscale IP Bind:** set `bind_addr = "100.x.y.z:8742"` together with `sudo db2worm password` (non-loopback binds refuse startup without an admin token, and `tailscale_strict` blocks `0.0.0.0` / LAN binds).

> **Fail-Closed Auth & Brute-Force Protection:** `DB2WORM_ADMIN_TOKEN` (env var) takes precedence over the encrypted Vault. If an existing `secrets.enc.json` vault is unreadable or corrupt, `db2wormd` refuses to start instead of silently disabling login. `/api/secrets/*` can never read, edit, or delete `DB2WORM_ADMIN_TOKEN`. Both `/login` and API `Authorization: Bearer` headers enforce sliding-window brute-force rate limiting (`429`), audit logging, and throttled `CRITICAL` security alerts (Webhook / Telegram / SMTP). `db2wormd doctor` also verifies the Web UI bind guard (`web_ui_bind_guard`) and remote admin token readiness.

---

## Operational Concepts & Best Practices

### Least-Privilege Database Accounts (SQL Server 2019+ & PostgreSQL 14+)

Never run backups as `sa` / `sysadmin` / `postgres`. Use dedicated least-privilege logins (also copy-pasteable directly inside the Web UI wizards and Settings):

<details>
<summary>Copy-paste SQL templates for MS SQL Server 2019+ and PostgreSQL 14+</summary>

**Microsoft SQL Server 2019+ (Backup Source — zero table `SELECT`/`INSERT`/`UPDATE`/`DELETE`, zero `CREATE DATABASE`, zero `VIEW SERVER STATE`, zero `dbcreator`):**

> **SSMS tip:** Keep **Server Roles** on `public` only — `db_backupoperator` is a **database role** under **User Mapping** per target database. DB2WORM reads LSN chains and logical filelists directly from `msdb` (while keeping `WITH CHECKSUM` + 7-Zip + SHA-256 verification active) and automatically grants staging-only folder ACLs (`<data_dir>/staging`) on Windows & Linux without exposing the Secret Vault.

```sql
CREATE LOGIN [db2worm_backup] WITH PASSWORD = 'CHANGE_ME_STRONG_PASSWORD';

-- Read-only backup metadata (LSN chains, logical filelist & foreign-tool detection — zero CREATE DATABASE):
USE [msdb];
CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
GRANT SELECT ON dbo.backupset TO [db2worm_backup];
GRANT SELECT ON dbo.backupmediafamily TO [db2worm_backup];
GRANT SELECT ON dbo.backupfile TO [db2worm_backup];

-- Repeat for each protected database (SSMS: User Mapping -> db_backupoperator):
USE [YourDatabase];
CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
ALTER ROLE [db_backupoperator] ADD MEMBER [db2worm_backup];

-- Optional ONLY if you explicitly opt in to RESTORE VERIFYONLY (`verify_after_backup = true`):
-- USE [master]; CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup]; GRANT CREATE DATABASE TO [db2worm_backup];
```

**PostgreSQL 14+ (Least-Privilege Backup Roles):**

```sql
-- Default mode (`pg_backup_mode = "logical_dump"`): per-database logical pg_dump
CREATE ROLE db2worm_backup LOGIN PASSWORD 'CHANGE_ME_STRONG_PASSWORD';
GRANT pg_read_all_data TO db2worm_backup;

-- Opt-in cluster-wide physical PITR (`pg_backup_mode = "physical_base_and_wal"`):
-- pg_basebackup streaming replication + read-only catalog/stats inspection (no SUPERUSER):
ALTER ROLE db2worm_backup WITH REPLICATION;
GRANT pg_read_all_stats TO db2worm_backup;
```

</details>

### Key Operational Semantics

- **Schedules, Offsets & Time Zone:** Defaults run daily `FULL` at `01:05`, `LOG` every `10` min shifted `+5` min (`:05, :15, :25, :35, :45, :55`, avoiding `:00` spikes), and `DIFF` every `4h` between `05:00–21:00` at `:05`. New installations plan in the time zone of the server (`schedule_time_basis = "local"`), so a nightly backup stays at the same local time across daylight saving changes. Existing installations keep their UTC schedules (`"utc"`) until you press **Switch to local time** on the **Backup Jobs** page; the switch keeps today's run times. Fields ending in `_utc` in `db2worm.toml` follow `schedule_time_basis`. Logs and file names always use UTC.
- **LOG Backups Beside Long Jobs:** Large jobs (`FULL`, `DIFF`, restore tests) run one at a time. `LOG` backups and emergency restores have their own lanes and no longer wait for them. The `LOG` backups of a SQL Server database also go on while its own `FULL` or `DIFF` is running, so its recovery point keeps moving. Only during the very first `FULL` they wait, because there is no log chain yet.
- **Multi-Week Schedule Anchoring (`full_interval_hours > 168`):** When `days_of_month` is empty and `first_full_start_utc` is unset on a multi-week multiple of 7 days (e.g., `336h` biweekly) with a strict subset of `run_weekdays` (e.g., `[Tue]`), DB2WORM anchors the phase to the **first allowed weekday** relative to epoch week `1970-01-05` (Monday = day 4, Tuesday = day 5, etc.) instead of Monday — so `336h` + `[Tue]` fires every other Tuesday instead of silently never matching. Set **`first_full_start_utc`** explicitly whenever you want to choose a specific calendar week / alternating-week phase (e.g., odd vs. even weeks).
- **WORM Lock vs. Retention vs. Quota (Start with a 7-Day Trial Folder!):** Your **NAS (Synology WriteOnce) or S3 Object Lock** physically enforces immutability (`worm_lock_days` mirrors that policy so DB2WORM never attempts premature deletes). `retention_days` (`>= worm_lock_days`) cleans up **unlocked, expired** chains only after a newer intact chain exists. `quota_gb` drives storage-exhaustion forecasting and capacity alerts. Because every uploaded archive stays undeletable until its WORM lock expires (for example, `60 GiB` compressed × `30` days = `~1.8 TiB`), **start your initial onboarding in a dedicated trial folder with a short lock period (e.g., 7 days)** before switching to your final 30-day target. DB2WORM estimates locked WORM storage before saving Backup Jobs, tightening lock/quota settings, or switching modes (and surfaces the estimate on the Dashboard and in `db2wormd doctor`), requiring explicit confirmation whenever projected locked space reaches `>= 50%` of free NAS quota.
- **S3: Remove Interrupted Uploads:** Large archives are uploaded in parts. If the server loses power during an upload, the parts stay in the bucket: invisible in the file list, but charged. Add a lifecycle rule to the bucket that aborts incomplete multipart uploads after 7 days (AWS S3: `AbortIncompleteMultipartUpload` with `DaysAfterInitiation: 7`; Backblaze B2: `daysFromStartingToCancelingUnfinishedLargeFiles`). Such a rule does not touch finished backups or their lock.
- **Opt-In Restore Tests That Protect Production Disks & Foreign Databases:** Weekly scheduled restore tests are **off by default (`restore_test_enabled = false`)** so fresh installations never trigger unannounced `RESTORE` + `DBCC CHECKDB` I/O on a live database server. Without a dedicated off-host standby server configured under *Standby Server* (and without explicitly opting in via `allow_restore_test_on_source_server = true` in Backup Jobs / Settings), restore tests perform **archive/SHA-256 & decryption verification only** — never silently falling back onto the production SQL Server. Before downloading archives and before executing `RESTORE`, DB2WORM verifies both local staging peak free space and SQL Server target data/log volume space (`RESTORE FILELISTONLY` `Size` + `sys.dm_os_volume_stats` + configured reserve), restores into a temporary **`<db>_RestoreTest`** (or **`*_DB2WORM_Check`** on Warm-Standby), verifies ownership (`owned_restore_test_dbs.json` + `DB2WORM_MANAGED_RESTORE_TEST` extended property / PostgreSQL database comment) so foreign `<db>_RestoreTest` databases are never dropped, and drops the temporary DB immediately after verification.
- **Optional Encryption & Push Alerts:** `encrypt_archives = true` by default (optional; supports 7-Zip AES-256 `-mhe=on` and ZIP AES-256). **Your `DB2WORM_7Z_PASSWORD` itself is your recovery key** — keep an off-server copy in your password manager. Configure native **Telegram Bot push alerts** (`[notify.telegram]` + `DB2WORM_TELEGRAM_BOT_TOKEN` in Vault), **Webhooks**, **Dead-Man's-Switch (`PING_URL`)**, and optional **SMTP** with live test buttons in Settings. When you change the password, the previous one stays in the vault as `<KEY>_PREVIOUS_<n>` for existing backups; keep a copy of both outside the server.
- **Preserved-LOG Staging Recovery (`ATTENTION_REQUIRED_LOG_COMMITTED.txt`):** If `RESTORE VERIFYONLY`, header/filelist reads, or staging metadata checks fail **after** a non-copy-only MS SQL `BACKUP LOG` completes (or times out post-dispatch), SQL Server has already marked that log range reusable. DB2WORM intentionally preserves `<data_dir>/staging/<op>_<db>_<id>/` (with `ATTENTION_REQUIRED_LOG_COMMITTED.txt` and audit event `backup.log_preserved_after_post_backup_failure`) and **does not** auto-queue it into `pending_uploads` (verification or LSN metadata is incomplete). **Recovery:** (1) inspect the audit log / `ATTENTION_REQUIRED_LOG_COMMITTED.txt` for the `.trn` path and error, (2) run `RESTORE HEADERONLY` / `RESTORE VERIFYONLY` manually on that `.trn` — if valid, archive/copy it off-host alongside your backup chain or keep it until a fresh `FULL` backup succeeds (deleting a valid un-uploaded `.trn` creates an LSN gap), (3) only remove the staging directory once the `.trn` is safely copied off-host or superseded by a verified `FULL` backup.
- **Stuck WORM `.part` Circuit Breaker Recovery (`--override-stuck-part-breaker`):** To prevent a misconfigured NAS WORM grace period or disk-full loop from filling immutable storage with un-renamable `.part` files, DB2WORM halts `FULL` and `DIFF` uploads to a tier once `>= 3` leftover `.part` files with at least `10 GiB` in total exist in the target folder (`CircuitBreakerTripped`); `LOG` uploads are never blocked, so the log chain stays complete. If those `.part` files are physically WORM-locked until expiry and you have already fixed the root cause (enough free NAS quota, healthy link, WORM grace period verified), you can explicitly resume once from the CLI via `db2wormd run-once --config db2worm.toml --action <full|diff|log> --override-stuck-part-breaker` (propagates to both `pending_uploads` replays and the new upload). Never use this flag blindly before verifying free NAS capacity.
- **Warm-Standby Fail-Closed Safety (`standby_state.json` & `ONLINE` Refusal):** In `no_recovery` / `standby` mode, DB2WORM refuses automatic `WITH REPLACE` re-seeds against **any** `ONLINE` target database (even when no prior state cursor exists) and fails closed without modifying `standby_state.json` or databases whenever `standby_state.json` exists but cannot be read or parsed (e.g., transient lock, ACL error, or corrupt JSON). **Recovery:** fix permissions or restore/repair `<data_dir>/standby_state.json` (verifying `promoted_at_utc` for any promoted databases) before retrying sync or promote.
- **Live Job Cancellation & Point-of-No-Return Protection:** Active or queued backup, restore test, warm-standby, and one-time disaster-recovery jobs can be cancelled safely from **Backup Jobs -> Live Activity** (`/backup-jobs`), directly inside the `/setup` wizard live progress panel, or via `POST /api/jobs/{operation_id}/cancel`. Cancellation succeeds cleanly — stopping active `7z` child processes and automatically deleting all temporary download/staging directories without polluting failure logs or `standby_state.json` — during **queued**, **WORM timeline scan (`reconstructing`)**, **download (`downloading`)**, **SHA-256 verification (`verifying`)**, **7-Zip extraction (`extracting`)**, and pre-commit `COPY_ONLY`/`DIFF`/PostgreSQL backup stages. Once an atomic **Point of No Return** begins — active regular MS SQL `BACKUP LOG` (`active_log`), a committed regular MS SQL `FULL` (`committed_regular_full`), WORM upload (`uploading`), or database commit execution (`restore_committing`: session disconnect, `RESTORE DATABASE`, `pg_restore`, or `DBCC CHECKDB` + temporary DB cleanup) — the cancel button switches to a **Point of No Return** badge and `POST /api/jobs/{operation_id}/cancel` returns `409 Conflict` (`[E_CANCEL_POINT_OF_NO_RETURN]`) so backup chains and target databases are never left broken or half-restored. On Warm-Standby tasks, protection is released again right after **Spur 1** standby synchronization commits, so operators can still cancel **Spur 2** (`DBCC CHECKDB`) staging before its isolated verification restore starts (and cancel wildcard `*` tasks between databases) without rolling back or corrupting the committed standby cursor.
- **Sequential Per-Database Staging, Immediate Native Cleanup, High-Speed Multi-Stream SMB3, Resumable Uploads & Live A/B Benchmark:** Multi-database backup jobs always execute **one database completely at a time** (Backup → 7-Zip/ZIP/LZLab → integrity check + SHA-256 → WORM upload → remote verification → cleanup → next DB). As soon as archive creation, integrity verification, SHA-256 hashing, and (for protected commits) durable `pending_uploads` journal persistence succeed, DB2WORM **immediately deletes the raw native backup file (`.bak`/`.trn`/`.dump` + sidecars) before starting the WORM upload**, keeping peak local staging disk usage minimal during slow network uploads. SMB3 uploads use **Adaptive Large-MTU (`64 KiB` warmup → 5s timeout-guarded probe → `256 KiB–1 MiB`, `<= 16 MiB` in-flight window, `credits_backlog = 256`, `120s` per-op timeout)**, **multi-core spawned write workers**, **Multi-Stream SMB3 (`storage.smb_parallel_streams = 1..=4`, default `2` for files `>= 8 MiB`)**, leaf-first `ensure_dir`, and **resumable `.part` auto-reconnect** (`3×` backoff with exact 64 KiB remote tail verification). While an upload or remote readback is running (including `pending_uploads` replays), **Dashboard** and **Backup Jobs -> Live Activity** show a live accessible `<progress>` bar with transferred bytes, percentage, rolling throughput (`MB/s` + `Mbit/s`), ETA, **Tailscale `Direct` vs `DERP Relay`** link detection (also surfaced in `db2wormd doctor`), and an automatic **Stalled (`>= 30s`)** indicator. Under **Settings -> Storage Target & Network**, operators can tune `storage.smb_parallel_streams`, `storage.smb_adaptive_large_mtu`, `storage.smb_transport_encryption` (`auto_in_tailscale` strictly gated on `tailscale_strict` + literal Tailscale IP), and `storage.remote_verify_mode` (`size_and_manifest_only` recommended with NAS `db2worm-watch`; S3 always verifies SHA-256 server-side), and run a built-in **A/B Upload Speed Benchmark** (`16 / 32 / 64 MiB` incompressible `.part` payloads deleted immediately after each run so nothing is WORM-locked) comparing `64 KiB × 1` vs `Large-MTU × N` streams live on the saved target.
- **Second Copy in a Folder of the Server:** A job can also write every backup into a folder, for example on a USB drive or in the OneDrive folder. The copy is made during the upload and also when the NAS is unreachable, and its SHA-256 is checked. A failed copy raises an alert. **Keep extra copies (days)** (`local_copy_retention_days`) removes older copies after a full or DIFF backup, but never one that a newer backup still needs; without a value nothing is removed. This folder has no deletion protection, so it does not replace the WORM storage. Use encryption for a cloud folder.
  - **More settings:** keep DIFF and LOG copies for a shorter time, limit the space (GB), copy only some kinds of backups, read every copy again after writing it, or use the folder only when the upload fails. The button **Test folder and preview the cleanup** shows what would be deleted.
- **Space Needed Before the Backup:** The job form shows how much working space a full backup needs on the server and how much the extra copies will take. The overview and `doctor` warn before a full backup that would be refused for lack of space.
- **Reminder of Missing Restore Tests:** The overview names databases that were never restored as a test, or not in the last 35 days, and shows how long the last test took. If you test on another server, tick **These backups are tested on another server** in the job.
- **Sanitized Support & Diagnostics Bundle (Web UI & CLI):** Download a plain, inspectable JSON diagnostic snapshot (`1–30` days, default `7` days) via **Settings -> Diagnostics & Sanitized Support Bundle**, the **History** toolbar (`GET /api/diagnostics/support-bundle?days=7`), or headless via `sudo db2worm support` (Linux) or `db2wormd support-bundle --config db2worm.toml --days 7 --output db2worm-support.json`. Includes system info, redacted config, secret presence inventory (never values), live `doctor` checks, daemon status, recent backups/restore tests/standby/benchmarks, audit events, and rotating service/ring logs — automatically stripping passwords, Vault secrets, bot tokens, auth headers, and webhook URLs while deterministically pseudonymizing real IPs (`IP_1`, `TS_IP_1`), hostnames (`HOST_1`), UNC shares (`SHARE_1`), usernames (`USER_1`), emails (`EMAIL_1`), and database names (`DB_1`).
- **Steps and Server Load per Run:** **History** lists how long each step of a backup, a restore, a hotspare run, a failover, a restore test or a benchmark took. A click on a run shows its steps above CPU, memory, disk and network load over time, also while the run is active. During a restore or `DBCC CHECKDB` it also shows what SQL Server is doing, how far it is and the time left; the login needs `VIEW SERVER STATE` for that. PostgreSQL does not report how far a restore is. The deletion protection check, the test upload, the LZLab self-test and the switch to production are recorded as well, and so are the commands `run-once` and `run-standby`; `archive-wal` only from 10 seconds, also when it fails. Not recorded: changed settings and quick connection tests, the commands `benchmark-compression`, `benchmark-upload`, `test-storage` and `recommend-lzlab`, and the programs `db2worm-restore` and `db2worm-watch`. It measures the server that DB2WORM runs on; the load of a remote database server is not included.
- **Offline Disaster Recovery Sheet, Recovery-Key Verifier, Prometheus `/metrics` & Backup Chain / WORM Lock Timeline:** Export a standalone printable HTML5 or Markdown bare-metal recovery sheet with zero plaintext secrets, 12-hex SHA-256 key-check fingerprints, per-database exact WORM lock deadlines, custom S3 CA bundle notes, PostgreSQL physical PITR (`restore-pitr.{sh,ps1}`) guidance, and copy-ready `db2worm-restore prepare` commands via `db2wormd recovery-sheet --config db2worm.toml --format html --output dr-sheet.html` or the `/restore` & `/history` export buttons (`/export/recovery-sheet.{html,md}`). Verify your externally stored `DB2WORM_7Z_PASSWORD` copy in constant time directly inside **Settings** or **Setup Wizard 1** (`POST /api/secrets/verify-fingerprint`, strictly in memory, never logged). Scrape zero-dependency OpenMetrics gauges (`db2worm_up`, storage quota/usage, active backups, RPO lag, per-DB `db2worm_database_worm_lock_until_timestamp_seconds`, restore tests, standby CHECKDB, and optional NAS/S3 watcher health, problem count & immutable archive count) at `GET /metrics` (protected by the existing loopback / `DB2WORM_ADMIN_TOKEN` guard). Inspect FULL-anchored backup generations, storage share bars, MS SQL LSN continuity, and exact per-object WORM lock expiry countdowns directly on `/restore`.
- **Automatic `db2worm.toml` Config History & 1-Click Rollback:** Before every Web UI save, DB2WORM rotates up to 10 validated `db2worm.toml` snapshots in `<data_dir>/config_history/` (restricted file permissions, zero plaintext secrets) with redacted diff previews and reversible 1-click rollback under **Settings -> Configuration History**, plus headless emergency rescue commands (`db2wormd config history`, `db2wormd config rollback [--id <id>]`) that work even if `db2worm.toml` has syntax errors.
- **PostgreSQL Atomic Hotspare Swap (`amcheck`) & Opt-In Physical `pg_basebackup` + WAL-PITR:** PostgreSQL Hotspare Mirror tasks restore and verify logical `pg_dump` backups into an isolated `<target>_db2worm_stage` database first (`pg_restore --exit-on-error` + `pg_class` + optional `amcheck` `bt_index_check`) and only swap into place via atomic `ALTER DATABASE RENAME` after verification succeeds — keeping the live Hotspare online if a restore fails. Operators needing continuous second-accurate cluster-level Point-in-Time Recovery (beside default `pg_backup_mode = "logical_dump"`) can select **Physical PITR (`pg_backup_mode = "physical_base_and_wal"`)** directly in **Backup Jobs** (`/backup-jobs`) or **Setup Wizard 1** (`/setup`): After a failover, press **Emergency Failover** for the task: no further sync touches the database. A sync also refuses to replace a mirror that was written to, or a database that DB2WORM did not create.
  - **Requirements & Fail-Fast Rules:** Runs `pg_basebackup --format=tar --wal-method=stream --manifest-checksums=SHA256` using a `LOGIN REPLICATION` + `pg_read_all_stats` role (no `SUPERUSER`). Because physical backups snapshot the entire PostgreSQL cluster under one timeline label, DB2WORM validates fail-fast that the job uses `selection_mode = "selected"` with **exactly 1 cluster label** (e.g. `pg_cluster`) and a multi-file archive format (`7-Zip` or `ZIP`; single-file `None`/`LZLab` and MS SQL targets are rejected).
  - **Continuous WAL Archiving (`archive-wal`):** Copy the live `postgresql.conf` snippet (`wal_level = replica`, `archive_mode = on`, `archive_command = 'db2wormd archive-wal --config ... --wal-path "%p" --wal-file "%f" --database pg_cluster'`) from `/backup-jobs` or `/setup`. `archive-wal` auto-discovers single physical PostgreSQL clusters from `[[jobs]]` (failing closed if multiple physical jobs exist without `--database`), inherits job-level `subfolder_per_database` and LZLab `.lzf` `recovery_parity_k`, honors `DB2WORM_PG_BIN_DIR`, and automatically falls back across installed Debian/RHEL versioned `pg_waldump` binaries for commit-timestamp metadata.
  - **Two-Step Bare-Metal Recovery (`restore-pitr.{sh,ps1}`):** `/restore` and Wizard 3 support exact-second `STOPAT` selection over WAL commit boundaries and output a two-step recovery runbook: Step 1 runs `db2worm-restore ... prepare --engine postgres --database pg_cluster [--stop-at <UTC>] --output-dir ./restore-kit` to download, decrypt, verify SHA-256, resolve canonical absolute `wal_archive` paths, and auto-discover all user-defined `<oid>.tar` tablespaces; Step 2 explicitly sets `PGDATA` (`$env:PGDATA` on Windows) to a **nonexistent** destination directory (letting the script create it — existing directories are rejected) and executes the generated `./restore-kit/restore-pitr.sh` (or `.\restore-kit\restore-pitr.ps1` on Windows).
  - **Restored Copies Do Not Archive:** The PITR kit sets `archive_mode = 'off'` so a restored cluster never writes into the WAL archive of the original. Before you use it as the new production cluster, register it as its own DB2WORM source, set `archive_mode = 'on'`, restart PostgreSQL and run a new `pg_basebackup` FULL. On Debian/Ubuntu, copy `postgresql.conf` and `pg_hba.conf` from `/etc/postgresql` into the restored `PGDATA` first.
  - **Explicit Restore-Test & Warm-Standby Scope:** Automated `RestoreTest` for physical PITR downloads, decrypts, SHA-256-verifies, and validates the complete recovery kit (`base.tar`, WAL segments, timeline history, `recovery.signal`, `postgresql.auto.conf.pitr`, tablespaces) without starting a live PostgreSQL cluster automatically (reported transparently as kit verification only, `checkdb_passed = false`). Per-database Warm-Standby mirroring and in-place single-DB disaster execution apply only to logical `pg_dump` backups; for physical PITR targets they refuse cleanly with actionable instructions to run `db2worm-restore prepare` + `restore-pitr.{sh,ps1}`.
- **Bundled LZLab 0.9.7 (`.lzl` Archives & Repair Data):** Every package contains LZLab, so nothing has to be installed or switched on: a backup job picks the archive format `LZLab (.lzl)` or adds repair data. The MSI and the ZIP hold `lzlab.exe` next to the other programs, `install.sh` places it in `/usr/local/lib/db2worm`. The hotspare server needs only the same DB2WORM package. It fetches the `.lzl` archives from the WORM storage, repairs damage, unpacks, restores and runs `DBCC CHECKDB`. DB2WORM checks the version contract of the program and its `self-test` before use. An own copy (`0.7.2`–`0.7.5`, `0.9.0`, `0.9.3`, `0.9.4`, `0.9.6` or `0.9.7`) can be set under **Settings -> LZLab** with an optional SHA-256 pin. Optional `[lzlab]` limits: `max_memory_mib`, `audit_threads` (`1..=6`, unset = automatic from the CPU cores) and `decode_threads` (`1..=8`).
  - **Permanent Reliability Checks:** LZLab decodes every new archive completely and compares it with the backup. DB2WORM then opens the archive again in a new process, with the archive password, and compares the content with the backup file: completely up to 64 MiB, above that in eight parts of 8 MiB. Only then is the native backup deleted and the archive uploaded. Once a day, and after every change of the program, the service packs, damages, repairs and unpacks test data with the settings of your jobs and unpacks archives of every LZLab version shipped since `1.0.0-rc.26`. A failed check, a damaged archive and a repaired archive raise an alert and show on the overview. Archives that nobody reads are only re-read by `db2worm-watch` with checksum checks.
  1. **`.lzf` Detached Repair Parity on Encrypted Archives:** Adds an `LZRF01` parity sidecar (`K ∈ {8, 16, 32, 64}`, default `32` ≈ `~6.4%` overhead) alongside existing AES-256-encrypted `.7z`/`.zip` (or raw) backups without modifying the archive or passing any password to `lzlab`. Intact `.7z` archives remain 100% restorable with 7-Zip alone; if a downloaded or tail-truncated archive fails verification during Restore Test, Warm-Standby, Disaster Recovery, or `db2worm-restore prepare`, DB2WORM automatically repairs it via `lzlab repair-file` (passing the trusted archive SHA-256 after `--`) and independently re-verifies SHA-256 in Rust. For offline incident triage and recovery, run `db2worm-restore assess --archive <file> [--manifest <file>.manifest.json] [--json]` (read-only damage verdict via `assess`/`assess-file`) or `db2worm-restore repair --archive <file> --output <repaired> [--manifest <file>.manifest.json]` (auto-reads `archive_sha256` and the recovery sidecar filename from `--manifest` or a sibling `<archive>.manifest.json` when `--expected-sha256`/`--sidecar` are omitted).
  2. **`.lzl + .lzr` Zstd 2 / Adaptive / Hybrid / Zstd Fast 1 / LZ4 Container + Parity & Calibration:** Compresses backups using **Zstandard** (default `Level 2`, best total time on WAN `< 320 Mbit/s` and smallest WORM footprint), **Zstd Fast 1** (fastest end-to-end on fast LAN/1-Gbit links with smaller archives than LZ4), or **LZ4** (lowest CPU / fastest raw pack speed when storage/WAN bandwidth is abundant), with `compact` / `lean` / `adaptive` (`0.7.3+`, Zstd 2 `HashLog(17)` for structured SQL cores) / `hybrid` (`0.7.5+`, per-block Zstd 2 + LZ4 adaptive mode; requires Zstd level `2` and LZ4 decode methods) / `ratio` (`Zstd` only) / `plain` and `utf16` (`0.9.0+`, often smaller for SQL Server; restoring them needs LZLab 0.9.0 too) profiles, fail-fast `plan` preflight sizing, paired parity (`LZLR01`, encrypted `LZLR02`) (`pack-verified` / `pack-stream` for known-length streams / `audit --source-sha256 ... --` / `assess` incl. `blocks_ok` / `unpack-verified --decode-threads` / `repair --archive-sha256 ... --`), opt-in host calibration (`db2wormd recommend-lzlab` or **Settings -> Run LZLab Calibration (`recommend --tune-resources`)**), and capability-aware comparison against 7-Zip & ZIP inside **Compression Benchmark & History**. With `encrypt = true` the archive is encrypted (`LZLAB02`): AES-256-GCM per 4 MiB block (XChaCha20-Poly1305 on processors without AES instructions, chosen automatically), a random key per archive, and Argon2id for the password from `password_env`. The recovery key is the same as for 7-Zip. Checking and repairing need no password. This needs LZLab 0.9.0 or newer, and **hotspare, restore and watcher machines need this DB2WORM version before the first encrypted `.lzl` backup is made**: older versions reject the manifest. The LZLab format has not had an external cryptographic review yet. If you depend on one, stay with 7-Zip plus `.lzf` repair data.
  3. **Atomic WORM Publishing, Watcher Audit & Retention:** Sidecars upload atomically *before* `.manifest.json` (Schema V2, fully backwards-compatible with V1), are counted in SQLite catalog totals and WORM storage forecasts, are audited by `db2worm-watch` (including WORM lock verification when `--require-worm-locked` is active, repairability hints on corrupt archives, and tunable `--min-server-free-gb` / `--scrub-ttl-hours` / `--scrub-max-age-hours` / `--worm-lock-grace-minutes` / `--diff-daytime-start-hour` / `--diff-daytime-end-hour` flags & `DB2WORM_*` env vars), and are pruned alongside expired archives by retention.

### Beta Features

A feature marked **Beta** in the interface is built in and tested automatically, but not fully supported yet. It has little or no use on real systems so far, and its settings may still change. Test it before you rely on it, and keep your proven setup until then. Please report problems as a GitHub issue. Currently in beta:

- **All Servers (`/servers`):** main server, standby server and watcher on one page, with an alert when one stops reporting. Open the page on the standby server. The servers still never connect to each other: the main server is recognised by its backups in the storage, the watcher by its report file (`watcher_status_path`). The alert follows when an expected backup is missing, or after three days without a watcher report. Only an external ping service notices when the standby server itself fails: enter its URL on the standby server under **Settings -> Alerts**. It is called after every sync without an open alert.
- **Alerts to Microsoft Teams, Slack and Discord:** Enter the webhook link of the channel under *Settings → Alerts to Your Phone or Chat* or in the setup wizard. DB2WORM recognizes the service by the link and sends the format it needs; `db2worm-watch` does the same with `DB2WORM_WEBHOOK_URL`. Teams needs a link from the *Workflows* app (template "Send webhook alerts to a channel"), because Microsoft switched off links with `webhook.office.com` in May 2026. Teams only confirms that it received a message, so check once in the channel that the test message arrived. A workflow belongs to the person who created it; add a second owner so that alerts do not stop when that person leaves. Tested against the documented formats, not yet with real channels.
- **Files and Folders:** Back up images, receipts or configuration folders of the server to the same storage as the databases, with the same encryption, checks and retention. Open *Backup Jobs → Files and Folders*, enter the folders and a time. After a full backup only new and changed files are added; every 30 days (adjustable) a new full backup is made. *Restore files* on the same page puts all files, or one file or folder, into a new folder and never changes existing files. Without the old server: `db2worm-restore --local-dir /mnt/worm-nas files` lists the backups, and `files --job <name> --output-dir <new folder>` restores them; add `--only <path>` for a part and `--until <UTC>` for an earlier state. **Before the first file backup, update `db2worm-watch` and `db2worm-restore` on your other machines**, because older versions report its manifest as invalid.
  - **Rights on Linux:** The service runs as the user `db2worm` and needs read access: `sudo setfacl -R -m u:db2worm:rX,d:u:db2worm:rX <folder>` (the second part covers files that are created later). If something cannot be read, the rest is still stored and you get an alert with the path. Restored files go to `<data_dir>/restored-files`; for another target, allow the folder with `ReadWritePaths=` in the systemd service. Folders below `/tmp` are not visible to the service.
  - **Open files on Windows:** DB2WORM reads the files from a snapshot of the drive (Volume Shadow Copy Service), so files that another program locks are included, all in the state of the same moment. The snapshot is removed right after reading. SQL Server is not involved, so its backup chain stays as it is. Network drives and drives with FAT or exFAT have no snapshots; there a locked file is skipped with an alert.
  - **SQLite databases** can be in the folders, also while a program uses them. On Windows they come from the snapshot, with their journal files (`-wal`, `-journal`). On Linux and on network drives SQLite itself makes the copy, and the journal is already part of it. If SQLite cannot copy a database, it is stored as it is and you get an alert.
  - **Data of SQL Server FILESTREAM** needs no folder job: it is part of every normal backup of the database.
  - **Second copy:** *More options* takes a folder, for example on a USB drive or in OneDrive, and the days to keep the copies. A new folder also gets the full backup that the next changes build on. Use encryption for a cloud folder. If the storage fails, restore from it with `db2worm-restore --local-dir <folder> --subdir "" files`. There is no copy when the storage is already unreachable at the start of the backup.
  - **Limits:** Do not use it for the files of SQL Server or PostgreSQL. On Windows a file that a program has open for writing is stored again in every backup, because Windows updates its date only later. Changes are detected by size and date, on Linux also by the access rights (`chmod`). Owner and access rights (ACLs) are not restored, on Windows neither are links. The server needs free space for the files and the archive during a backup. File backups do not run at the same time as a full or differential backup of a database and do not count in the storage forecast. `db2worm-watch` checks their archives, but their age only if you list the job as required. Tested on Linux and, automatically, on Windows Server.
- **SFTP as Storage Target:** Backups can go to any server that offers SFTP, for example rented storage. **Files there are not protected against deletion:** whoever knows the login, including an attacker on the backup server, can delete them. A WORM NAS or S3 Object Lock is the better choice. If you use SFTP, let your provider take regular snapshots that this login cannot delete. The overview therefore shows such backups as "Not protected".
  - **Set up:** Under **Settings** or in a wizard, choose **SFTP (Beta)**, enter server, user and folder, and read the server key. Compare it with the fingerprint that your provider publishes and accept it. Until then, and whenever the server shows a different key, no login is sent.
  - **Login:** Password, or a private key of the type Ed25519 or ECDSA (`ssh-keygen -t ed25519`). RSA keys are not supported. The secrets are in the vault as `DB2WORM_SFTP_PASSWORD` (also the passphrase of a protected key) and `DB2WORM_SFTP_PRIVATE_KEY`.
  - **Upload:** Interrupted uploads continue where they stopped. After every upload the archive is read back and compared with its SHA-256 checksum.
  - **Restore:** The restore page, the emergency wizard, the standby server and the portable program all read from SFTP: `db2worm-restore --sftp-host sftp.example.com --sftp-user backup --sftp-path /backups --sftp-host-key SHA256:... --sftp-key-file id_ed25519 scan`.
  - **Not included yet:** `db2worm-watch` cannot check an SFTP target. Run it on the SFTP server itself if you have access to its files.

---

## Interactive Dev & QA Laboratory (`db2worm-lab`)

Want to explore every Web UI view, simulate an LSN log gap, trigger `DBCC CHECKDB` corruption badges, inspect outgoing Webhook / Dead-Man's-Switch payloads, or test Vault login locally — **without installing SQL Server, PostgreSQL, or a WORM NAS**?

Run the standalone dev-only laboratory crate (**strictly excluded from production MSI/ZIP/TAR.GZ releases** so production binaries remain lean):

```bash
cargo run -p db2worm-lab -- --scenario healthy-backup
# Lab Control Panel & Notification Sink : http://127.0.0.1:8744/
# Real DB2WORM Embedded Web UI          : http://127.0.0.1:8743/
```

<p align="center">
  <img src="docs/assets/ui-dev-lab.png" alt="DB2WORM Interactive Dev and QA Lab Control Panel with Live Notification Sink" width="100%" />
</p>

- **Browser Tests:** `tests/ui/test_web_ui.py` starts these scenarios and checks the status light, wizards, settings and login in Chrome, in both languages and at phone width. CI runs it on every change.
- **9 One-Click Scenario Presets:** `fresh-install`, `healthy-backup` (with pre-seeded `config_history/`, S3/NAS `watcher_status.json`, exact + legacy `~` WORM lock chains, and demo archive-key hint for the Recovery-Key Verifier), `broken-chain-alert`, `hotspare-standby`, `disaster-recovery`, `remote-auth-login`, `multi-server-enterprise`, `windows-prod-safe-onboarding` (safe `TEST`-mode `COPY_ONLY FULL` Windows SQL Server onboarding -> read-only WORM), and `pg-physical-pitr` (cluster-wide PostgreSQL 17 `pg_basebackup` + contiguous WAL segments + `.backup` history for live `STOPAT`, `archive_command`, DR Sheet, and `/metrics` testing; all swapped live in ephemeral temp sandboxes with zero restart).
- **Live Event Injectors & Sink:** Inject contiguous `FULL`/`DIFF`/`LOG` archives, discontinuous LSN jumps, read-only WORM `.7z.part` files, `CHECKDB` PASS/FAIL results, Warm-Standby state transitions, live simulated transfers (`direct` / `derp` / `stalled` / `download` with real progress bars, transport badges, and cancellation), and real `db2worm-notify` alerts into a live Webhook/Telegram/DMS inspector alongside live `db2wormd status` CLI output (`en`/`de`) and pre-seeded upload benchmark history.

---

## Architecture of the Workspace (`12` Crates, `3` Production Binaries)

| Binary / Crate | Role | Bundled in Releases? |
|---|---|---|
| **`db2wormd`** (`crates/db2worm-daemon`) | Background backup & warm-standby daemon, embedded Web UI (`Askama + vanilla JS`), encrypted Secret Vault, manual Ed25519+SHA-256 updater, `doctor`, `status`, `auth`, `config`, `archive-wal`, `test-storage`, `benchmark-compression`, `benchmark-upload`, `support-bundle`, `recovery-sheet`, `run-once`, `run-standby` | **Yes** |
| **`db2worm-watch`** (`crates/db2worm-watch`) | Independent NAS & HTTPS S3 Object Lock auditor (SHA-256 bit-rot cache, live hardware/S3 Compliance WORM lock verification, MS SQL LSN gap audit, deduplicated alerts & Dead-Man's-Switch) | **Yes** |
| **`db2worm-restore`** (`crates/db2worm-restore`) | Zero-SQLite portable disaster-recovery CLI (`scan`, `prepare`, `repair`, `assess`) working directly against Local/USB, SMB3, or S3 Object Lock | **Yes** |
| **`db2worm-lab`** (`crates/db2worm-lab`) | Interactive local Dev & QA Laboratory (9 presets incl. `pg-physical-pitr`, live transfer/event injectors, notification sink) | No (dev-only) |
| **8 Core Libraries** | `db2worm-core`, `db2worm-archiver`, `db2worm-tailscale`, `db2worm-storage`, `db2worm-db-mssql`, `db2worm-db-postgres`, `db2worm-catalog`, `db2worm-notify` | Linked into production binaries |

### Build, Test & Docker Integration Stack

```bash
# 1. Verify formatting, strict clippy (-D warnings, #![forbid(unsafe_code)]), and all tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Portable zero-SQLite disaster recovery CLI
db2worm-restore --local-dir /mnt/worm-nas scan
db2worm-restore --local-dir /mnt/worm-nas prepare --database eazybusiness --output-dir /srv/restore-kit
# Changed the archive password at some point? Pass the current and the earlier one, each in its own file
db2worm-restore --local-dir /mnt/worm-nas prepare --database eazybusiness --output-dir /srv/restore-kit \
  --archive-password-file current.txt --archive-password-file earlier.txt

# 3. Full multi-system Docker integration environment (MS SQL 2022 + PostgreSQL 17 + Samba SMB3 + db2worm-watch)
# See docker/README.md and docker/docker-compose.test.yml
```

- **Automated CI Quality Matrix (`.github/workflows/ci.yml`):** Smart path/crate change detection, cross-platform builds & tests (`ubuntu-latest` + `windows-latest`), standalone per-crate `cargo check --locked`, **`>= 95 %` line coverage gate** (`cargo-llvm-cov`), and **parallel sharded `cargo-mutants` suites** across all critical logic crates with **0 surviving mutants**. **CodeQL** security analysis runs via GitHub default setup.
- **Automated Releases (`.github/workflows/prepare-release.yml` -> `.github/workflows/release.yml`):** Trigger `prepare-release.yml` (`bump=rc|patch|minor|major`), merge the generated version-bump PR, and `release.yml` runs automatically and publishes only if the full CI run of that commit is green (building Windows MSI + Portable ZIP, Linux TAR.GZ with build-time SHA-256 verified 7-Zip `26.06`, 5 live Docker/native integration gates including real TLS S3 Object Lock Compliance WORM, `SHA256SUMS.txt`, and a detached Ed25519 signature `SHA256SUMS.txt.sig` verified fail-closed by the updater).
- **Optional `db2worm-watch` Visibility (`watcher_status_path`):** If you run the optional `db2worm-watch` auditor and write its `watcher_status.json` into `<data_dir>/watcher_status.json` (or configure `watcher_status_path = "/path/to/watcher_status.json"` in `db2worm.toml`), `db2wormd` automatically surfaces a compact Watcher status badge on the Web Dashboard, `db2wormd status`, and sanitized `support-bundle` exports (staying completely hidden when not used).

---

## License & Contributions

- **Source-Available (Free for Private & Testing Use):** Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE) (`Copyright (c) 2026 Puma7`) — free for personal use, non-commercial testing, education, research, and qualifying non-profits.
- **Commercial License (€9/month per company):** Commercial / business use requires a paid commercial license (€9/month per company) — see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
- **Contributions:** External contributions are accepted **exclusively via GitHub Issues** (bug reports, feature requests, and design proposals) — see [CONTRIBUTING.md](CONTRIBUTING.md).
