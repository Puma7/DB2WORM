<p align="center">
  <img src="docs/assets/hero-banner.jpg" alt="DB2WORM — Unveränderliche Datenbank-Backups auf eigener Hardware" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Puma7/DB2WORM/actions/workflows/ci.yml">
    <img src="https://github.com/Puma7/DB2WORM/actions/workflows/ci.yml/badge.svg" alt="CI Status" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/lizenz-PolyForm%20Noncommercial%201.0.0-f59e0b.svg" alt="PolyForm Noncommercial 1.0.0 (Source Available)" />
  </a>
  <img src="https://img.shields.io/badge/rust-100%25%20safe%20(%23!%5Bforbid(unsafe__code)%5D)-ea580c.svg" alt="100% Safe Rust" />
  <img src="https://img.shields.io/badge/coverage-%E2%89%A595%25%20Kernlogik-059669.svg" alt="Testabdeckung >= 95%" />
  <img src="https://img.shields.io/badge/mutationstests-7%20Crates%20%C2%B7%200%20%C3%BCberlebend-0284c7.svg" alt="Mutationstests" />
  <img src="https://img.shields.io/badge/datenbanken-MS%20SQL%202019%2B%20%26%20PostgreSQL%2014%2B-2563eb.svg" alt="MS SQL 2019+ & PostgreSQL 14+" />
  <img src="https://img.shields.io/badge/plattformen-Windows%20%26%20Linux-475569.svg" alt="Windows & Linux" />
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <strong>Deutsch</strong> ·
  <a href="docs/MASTERPLAN.md">Masterplan</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Sicherheit</a> ·
  <a href="CONTRIBUTING.md">Beiträge</a>
</p>

---

> ### Kernversprechen
> **Jederzeit — mit automatisiertem Nachweis — genau wissen, bis zu welchem Zeitpunkt sich die eigenen Datenbanken tatsächlich wiederherstellen lassen, unveränderlich gespeichert auf eigener Hardware ohne Cloud-Zwang.**

**DB2WORM** ist ein kompakter, gehärteter **Source-Available**-Backup-Client in **100 % sicherem Rust** für **Microsoft SQL Server (2019+)** und **PostgreSQL (14+)** *(ältere Versionen können funktionieren, da Standard-SQL-/pg_dump-Schnittstellen genutzt werden; offiziell getestet und nachgewiesen wird ab SQL Server 2019+ und PostgreSQL 14+)*, entwickelt für **WORM-fähige NAS- und S3-Speicher** (Synology WriteOnce, S3 Object Lock, Ubiquiti UniFi ENAS, TrueNAS, generisches SMB3 oder lokale/USB-Laufwerke) über **Tailscale** oder ein abgeschottetes **Offline-LAN**.

Kein Cloud-Zwang. Keine permanent gemounteten Netzlaufwerke. Kein proprietäres Containerformat. Einfach ein kleiner, robuster Hintergrunddienst, den man einmal einrichtet und dem man im Notfall vertrauen kann.

---

## Warum DB2WORM?

| Klassische Skripte / Cloud-Backup-Tools | **DB2WORM** |
|---|---|
| Gemountete Windows-Laufwerke (`net use`) / `mount.cifs`, sichtbar für Ransomware | **Null OS-Mounts** — Pure-Rust-SMB3 (`smb`) & AWS-SigV4-S3-Object-Lock-Clients |
| Stille LSN-Lücken, halb hochgeladene WORM-Dateien oder kaputte Ketten | **Atomares `.7z.part`-Protokoll**, Circuit Breaker (`>= 3` gesperrte `.part`) & $O(N \log N)$-LSN-/WAL-Kettenprüfung |
| Proprietäre Formate, die im Notfall den Original-Server erfordern | **Offenes Notfallformat** — unveränderte native `.bak`/`.trn`/`.dump`-Dateien in AES-256-`.7z` (`-mhe=on`) + `.manifest.json` |
| Selbstüberwachung auf demselben Server, der beim Ausfall tot ist | **Unabhängiger NAS-Wächter (`db2worm-watch`)** + Dead-Man's-Switch (`PING_URL`) + **Telegram-Push**, Webhooks & optionales SMTP |
| Lokale Katalog-DB verloren = Backups nicht mehr zuordenbar | **SQLite ist nie ein Single Point of Failure** — kompletter Katalog wird direkt aus NAS-/S3-Manifesten rekonstruiert (`db2worm-restore`) |
| Ungeprüfte Backups bis zum Ernstfall | **Automatisierter Warm-Standby-Mirror & nächtliche `DBCC CHECKDB`-Prüfung (`DATA_PURITY`)** — inkrementeller `FULL`/`DIFF`/`LOG`-Hotspare + isolierte `*_DB2WORM_Check`-Korruptionsprüfung, gemessene RTO & Notfall-Failover (`WITH RECOVERY`) |

---

## Defense-in-Depth-Architektur

<p align="center">
  <img src="docs/assets/architecture-overview.jpg" alt="DB2WORM Defense-in-Depth-Architektur" width="100%" />
</p>

---

## Eingebettete lokale Weboberfläche

`db2wormd` bringt eine winzige, direkt eingebettete lokale Weboberfläche (`Askama + HTMX`, standardmäßig `127.0.0.1:8742`, ohne Node.js) mit — auf **Englisch** (`en`, Standard) und **Deutsch** (`de`), im **Hellmodus** (Standard) und **Dunkelmodus**:

<p align="center">
  <img src="docs/assets/webui-preview.jpg" alt="Vorschau der eingebetteten DB2WORM-Weboberfläche" width="100%" />
</p>

- **Übersicht (Dashboard, rollenabhängig):** Passt sich automatisch an `server.role` (`backup`, `hotspare` oder `combined`) an — zeigt auf Backup-Servern *„Wiederherstellbar bis“*, WORM-Schutzstufen und Speicherprognose und auf reinen Hotspare-Servern **Hotspare-Sync-Stand**, nächtliches **`DBCC CHECKDB (DATA_PURITY)`** und Notfall-Failover (ohne falsche *„0 Backup-Datenbanken“*-Warnungen). Bei leerer Erstinstallation führt ein Willkommens-Banner direkt in die Assistenten.
- **Geführte 3-Assistenten-Einrichtung (`/setup`):** Drei fokussierte Schritt-für-Schritt-Wizards auf Basis derselben `db2worm.toml`, desselben Secret Vaults und derselben Live-Test-APIs:
  1. **Backup-Server-Assistent (5 Schritte):** Erkennt Windows/Linux automatisch, zeigt kopierbereites Least-Privilege-SQL, testet DB-Login & lädt Datenbanken live, prüft WORM-NAS/S3 inkl. Tailscale-IP-Auto-Sync, richtet Verschlüsselung/Zeitplan/Telegram-Alarme ein, führt den 6-Barrieren-`doctor` aus und startet das erste Backup.
  2. **Permanenter Hotspare-Server-Assistent (5 Schritte):** Verbindet sich mit Read-Only-WORM-Zugang (kein SQLite von Server A nötig), scannt NAS-Manifeste, testet die Ziel-Hotspare-Instanz, konfiguriert `WITH STANDBY`/`NORECOVERY` + nächtliches `DBCC CHECKDB` + Korruptions-Alarme, setzt `server.role = "hotspare"` (pausiert Backup-Zeitpläne & prüft Speicher im `doctor` Read-Only) und startet den ersten Sync.
  3. **Einmaliger Disaster-Recovery-Assistent (4 Schritte):** Scannt WORM-Manifeste direkt ohne Alt-Katalog, prüft die `FULL`/`DIFF`/`LOG`-LSN-Zeitleiste (`STOPAT`) und bietet **sowohl** einen geführten **Live-Restore (+ `DBCC CHECKDB` & gemessene RTO)** mit sicherem `<db>_Recovered`-Standard & doppelter Überschreibungs-Bestätigung **als auch** geprüfte T-SQL-/PostgreSQL-Skripte + `db2worm-restore`-CLI-Befehle.
- **Zeitpunkt-Wiederherstellung, Warm-Standby & nächtliche `DBCC CHECKDB`-Prüfung (`/restore`):** Datenbank und UTC-Zeitpunkt (`STOPAT`) wählen oder einen autonomen **Warm-Standby-Hotspare-Server** betreiben (liest mit Read-Only-Zugang direkt vom WORM-Speicher ohne SQLite von Server A), inklusive isolierter `*_DB2WORM_Check`-Wiederherstellung + `DBCC CHECKDB (DATA_PURITY)`, sofortiger Alarmierung bei Korruption/LSN-Lücken und abgesichertem **Notfall-Failover (`WITH RECOVERY`)**. Auch per CLI: `db2wormd run-standby --config db2worm.toml --task <id> [--verify-now]`.
- **Durchsuchbarer Verlauf & Datenhoheit (`/history`):** Suche nach `operation_id` (`ULID`), Aktion oder Detail sowie 1-Klick-Export von Backups (`CSV`), Restore-Testberichten (`JSON`) und bereinigter Konfiguration (`TOML`).
- **Fokussierte Einstellungen & geführter Cutover (`/settings`):** Verwaltung von Datenbankzielen (mit fertigen **Least-Privilege-SQL-Vorlagen**), Netzwerkprofil (mit automatischer **Tailscale-IP-Übernahme** aus SMB-UNC / S3-Endpoint), NAS-/S3-Speicher, Zeitplänen mit **Live-Uhrzeitvorschau**, optionaler AES-256-Archivverschlüsselung inkl. Passwort-Generator, **nativen Telegram-Push-Alarmen**, Webhooks, Dead-Man's-Switch, optionalem SMTP, WORM-Probe, NAS-Katalogrekonstruktion und 3-stufiger `Test -> Produktion`-Umstellung — Passwörter landen niemals im Klartext in der TOML-Datei.

---

## Sechs Sicherheits- & Zuverlässigkeitsbarrieren

1. **Tailscale Pre-Flight Gate (oder explizites Offline-LAN):** Prüft Tailnet-IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), Zustand `Running`, Peer-Erreichbarkeit, Windows-Unattended-Mode und Schlüsselablauf (`< 30 Tage` Warnung). `OfflineLan` läuft komplett ohne Internet.
2. **Speicherzugriff ohne OS-Mounts:** Pure-Rust-SMB3 (`smb`) und AWS-SigV4-S3-Object-Lock (`ListObjectsV2`, Compliance/Governance-Header, `HEAD`-Sperrprüfung) ohne offene Netzlaufwerke.
3. **Atomarer WORM-Upload & Circuit Breaker:** Eindeutige `ULID`-Dateinamen -> Packen erst nach nativer Verifikation -> Upload als `.7z.part` -> Remote-Größenprüfung -> atomares Rename zu `.7z` -> `.manifest.json` zuletzt. Stoppt automatisch ab `>= 3` gesperrten `.part`-Dateien.
4. **Hash-verifiziertes 7-Zip AES-256 (`-mhe=on`) & Geheimnisschutz:** Prüft den SHA-256-Hash des offiziellen `7z.exe`/`7zz`-Binaries vor jedem Lauf, begrenzt CPU-Threads (`-mmt=1..=16` oder `off`, Standard `2`) und Wörterbuch-RAM (`-md<=64m`), läuft mit niedriger Priorität, hält Geheimnisse ausschließlich in Umgebungsvariablen oder im AES-256-GCM-Tresor (`zeroize`) und sperrt verschlüsselten Produktionsbetrieb bis `recovery_key_confirmed = true`.
5. **Datenbank-, Festplatten- & Aufbewahrungswächter:** Dynamischer `DiskGuard`, MS-SQL-Readiness-Prüfung (`ONLINE`, `SIMPLE`-Schutz bei `LOG`, Pseudo-Simple-Erkennung vor `DIFF`/`LOG`), Fremdbackup-Erkennung, wochenweise `msdb`-Bereinigung, doppelte Remote-Prüfung vor lokalem Staging-Aufräumen, ketten- & WORM-bewusste Retention und Kapazitätsprognose.
6. **Unabhängige Prüfung & intelligente Alarmierung:** `db2worm-watch` prüft SHA-256-Prüfsummen mit `(Pfad, Größe, mtime)`-Cache (erkennt nachträglichen Bit-Rot), zählt WORM-Schreibschutzsperren, auditiert MS-SQL-LSN-Lücken direkt auf dem NAS und sendet deduplizierte Alarme, Erinnerungen, automatische `ALL CLEAR`-Entwarnungen sowie Dead-Man's-Switch-Pings (`PING_URL`).

---

## Ehrliches 4-Stufen-WORM-Modell & unterstützte Hardware

DB2WORM verspricht niemals mehr Unveränderlichkeit, als die zugrundeliegende Hardware tatsächlich garantiert:

| Symbol | Stufe | Bedeutung |
|---|---|---|
| 🟢 | **Unveränderlichkeit bestätigt (`Verified`)** | Sperrstatus pro Datei nachgewiesen über `db2worm-watch` (Synology) oder S3-`HeadObject` |
| 🟡 | **Unveränderlichkeit konfiguriert (`Configured`)** | Aktive WORM-Probe bestanden (Überschreiben & Löschen mit `AccessDenied` blockiert) |
| 🟠 | **Snapshot-geschützt (`SnapshotProtected`)** | Schutz nur über NAS-Snapshots — keine dateibasierte WORM-Sperre |
| ⚪ | **Standardspeicher (`Standard`)** | Veränderbarer Speicher — klarer Risikohinweis in UI & `doctor` |

| Speicher-Hardware / Profil | Max. ehrliche Stufe | Protokoll | Hinweis |
|---|---|---|---|
| **Synology DSM WriteOnce** | 🟢 `Verified` | Pure-Rust SMB3 + `db2worm-watch` | Compliance-Modus (`>= 30 Tage`), Auto-Lock `>= 10 Min.` für atomares `.part`-Rename |
| **S3 Object Lock (AWS / B2 / MinIO / Garage)** | 🟢 `Verified` | Pure-Rust AWS SigV4 | Compliance-/Governance-Header + `HEAD`-Prüfung + `ListObjectsV2` |
| **Ubiquiti UniFi ENAS (Drive 4.6+)** | 🟡 `Configured` | Pure-Rust SMB3 | Hardware-WORM im Compliance-Modus + Auto-Lock-Karenzzeit |
| **Ubiquiti UniFi UNAS (ohne ENAS)** | 🟠 `SnapshotProtected` | Pure-Rust SMB3 | Bewusst begrenzt — Admin-entsperrbare Snapshots werden niemals als echtes WORM ausgegeben |
| **TrueNAS SCALE / CORE** | 🟠 `SnapshotProtected` | Pure-Rust SMB3 | Unveränderliche ZFS-Snapshots |
| **Generisches SMB3-NAS** | ⚪ `Standard` | Pure-Rust SMB3 | Standard-SMB3-Freigabe |
| **Lokale / Offline-USB-Festplatte** | ⚪ `Standard` | Lokales Dateisystem | Air-Gapped Offline-Kopie |

---

## Drei fokussierte Binaries & 11-Crate-Workspace

| Binary | Crate | Aufgabe |
|---|---|---|
| **`db2wormd`** | `db2worm-daemon` | Hintergrunddienst (`Windows Service` SCM & Linux `systemd`), UTC-Zeitplan, Live-MS-SQL- & PostgreSQL-Producer, automatische Restore-Tests, 6-Barrieren-`doctor`, `test-storage`-WORM-Test und eingebettete lokale Web-UI |
| **`db2worm-watch`** | `db2worm-watch` | Unabhängiger NAS-Wächter & Synology-Docker-Container (Einzellauf oder Dauerbetrieb `--interval-secs`): Bit-Rot-Prüfung, LSN-Lücken-Audit, WORM-Zähler, `watcher_status.json`, SMTP-/Webhook-/Dead-Man's-Switch-Alarme |
| **`db2worm-restore`** | `db2worm-restore` | Portables Notfall-Wiederherstellungswerkzeug ohne Installation (Lokal, SMB3 oder S3 Object Lock): rekonstruiert Zeitleisten ohne SQLite, prüft SHA-256, entschlüsselt `.7z` und erzeugt sichere MS-SQL- (`STOPAT` + `DBCC CHECKDB`) oder PostgreSQL-Skripte (`pg_restore` + `globals.sql`) |

---

## Schnellstart

### In 60 Sekunden testen (auf jedem PC — ohne Datenbankserver)

1. **`db2worm-*-windows-x64.zip`** (oder Linux `.tar.gz`) aus den [GitHub Releases](https://github.com/Puma7/DB2WORM/releases) herunterladen.
2. Entpacken und **`Start-DB2WORM.cmd`** doppelklicken (unter Linux: `./db2wormd init-config --output ./db2worm.toml && ./db2wormd serve --config ./db2worm.toml`).
3. Sobald `/health` bereit ist, öffnet der Browser **`http://127.0.0.1:8742/settings`**. Dort einstellen:
   - **Netzwerkprofil:** Ohne Tailscale **`Air-Gapped Offline LAN`** wählen — **oder** **`Tailscale Strict`** belassen; sobald dein SMB-UNC (`\\100.x.y.z\...`) oder S3-Endpoint eine Tailscale-IP enthält, wird die **Tailscale Ziel-IP** automatisch übernommen.
   - **Speicherziel & Passwort-Tresor:** SMB-UNC (`\\<nas-ip>\<share>`), SMB-Benutzer und Unterordner eintragen (oder S3 Object Lock), die SMB-/S3-/7-Zip-/Telegram-/DB-/SMTP-Geheimnisse per **Sicher speichern** AES-256-GCM verschlüsselt im lokalen Tresor (`<data_dir>/secrets.enc.json`, niemals im Klartext in `db2worm.toml`; Umgebungsvariablen haben weiterhin Vorrang) ablegen und **Einstellungen speichern**.
4. Im Abschnitt **Schnelltest** auf **WORM-Testdatei senden** klicken (lädt atomar eine SHA-256-geprüfte Testdatei in `<subdir>/_worm_probes/` hoch) und direkt daneben per **WORM-Probe ausführen** die Unveränderlichkeit prüfen (alternativ über das optionale Einmal-Passwort im RAM).
5. **Produktivbetrieb & manuelle Updates:** Klick auf das **`TEST`**-Badge oben links (oder Abschnitt 6) führt zur Umstellung auf **`PRODUCTION`** (entweder **Direkt-Aktivierung für neue Server** oder **geführte 3-Schritt-Migration**). In Abschnitt **8. Software-Updates** wählst du zwischen **Stable** und **Release Candidate** und kannst Updates manuell prüfen, gegen `SHA256SUMS.txt` verifizieren und installieren.

*(CLI-Hinweis: `db2wormd test-storage --file ...` lädt maximal 16 MiB unverschlüsselt im Klartext in `_worm_probes/` hoch — auf einem WORM-Ziel gilt die konfigurierte Sperrfrist.)*

---

## Betriebskonzepte & Best Practices

### Unterstützte Datenbankversionen & Minimal-Berechtigungen (Least Privilege)

DB2WORM ist **offiziell getestet und verifiziert ab Microsoft SQL Server 2019+ und PostgreSQL 14+** *(ältere Versionen können grundsätzlich ebenfalls funktionieren, da Standard-`BACKUP`/`RESTORE`- bzw. `pg_dump`/`pg_restore`-Befehle genutzt werden — offiziell nachweisen können wir den Betrieb ab 2019+ / 14+)*.

Lege für DB2WORM immer einen **eigenen, minimal berechtigten Backup-Benutzer** statt `sa` / `sysadmin` / `postgres` an:

- **Microsoft SQL Server 2019+ (Backup-Quelle — Server A):** Ein rein lesender Benutzer (`db_datareader`) darf **kein** `BACKUP DATABASE`/`BACKUP LOG` ausführen — `sysadmin` ist aber genauso unnötig! Die Rolle **`db_backupoperator`** erlaubt Sicherungen bei **keinerlei `SELECT`/`INSERT`/`UPDATE`/`DELETE`-Rechten auf Benutzertabellen**; zusätzlich verlangt SQL Server für `RESTORE VERIFYONLY`, `RESTORE HEADERONLY` und `RESTORE FILELISTONLY` das Recht `CREATE DATABASE` in `master` sowie `SELECT` auf die `msdb`-Backuphistorie:

  ```sql
  CREATE LOGIN [db2worm_backup] WITH PASSWORD = 'CHANGE_ME_STRONG_PASSWORD';
  GRANT VIEW SERVER STATE TO [db2worm_backup];
  GRANT VIEW ANY DATABASE TO [db2worm_backup];

  -- Von SQL Server zwingend für RESTORE VERIFYONLY / HEADERONLY / FILELISTONLY verlangt:
  USE [master];
  CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
  GRANT CREATE DATABASE TO [db2worm_backup];

  -- Fremdbackup-Erkennung (funktioniert auch wenn guest in msdb deaktiviert ist):
  USE [msdb];
  CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
  GRANT SELECT ON dbo.backupset TO [db2worm_backup];
  GRANT SELECT ON dbo.backupmediafamily TO [db2worm_backup];

  -- Für jede zu sichernde Datenbank wiederholen (keinerlei SELECT/INSERT/UPDATE/DELETE auf Benutzertabellen):
  USE [YourDatabase];
  CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
  ALTER ROLE [db_backupoperator] ADD MEMBER [db2worm_backup];
  ```

- **PostgreSQL 14+ (streng lesende Backup-Rolle):**

  ```sql
  CREATE ROLE db2worm_backup LOGIN PASSWORD 'CHANGE_ME_STRONG_PASSWORD';
  GRANT pg_read_all_data TO db2worm_backup;
  ```

### Zeitplan, Offset & DIFF-Minute einfach erklärt

Alle Zeitpläne laufen in **UTC** (die Weboberfläche zeigt dir beim Tippen live die exakten resultierenden Uhrzeiten an):

- **Tägliches `FULL` (`full_hour_utc = 1`, `full_minute_utc = 5`):** Läuft täglich um **`01:05 UTC`**.
- **Transaktionsprotokoll `LOG` (`log_interval_minutes = 10`, `log_offset_minute = 5`):** Läuft alle 10 Minuten, um `+5` Minuten versetzt → **`:05, :15, :25, :35, :45, :55`** jeder Stunde. Der Versatz vermeidet Lastspitzen zur vollen Stunde (`:00`) und Kollisionen mit anderen Jobs.
- **Differentielles `DIFF` (`diff_start_hour_utc = 5`, `diff_end_hour_utc = 21`, `diff_interval_hours = 4`, `diff_minute_utc = 5`):** Läuft alle 4 Stunden zwischen 05:00 und 21:00 jeweils zur Minute `:05` → **`05:05, 09:05, 13:05, 17:05, 21:05 UTC`**.

### WORM-Sperre (NAS) vs. Aufbewahrungsdauer vs. NAS-Kontingent

- **`worm_lock_days` (Einstellungsspiegel deines NAS/S3):** Dein **NAS (z. B. Synology WriteOnce) bzw. S3 Object Lock** setzt die Unveränderlichkeit physisch durch — DB2WORM kann gesperrte Dateien niemals vorzeitig löschen oder verkürzen. Der Wert teilt DB2WORM die echte Sperrfrist mit, damit keine verfrühten Löschversuche stattfinden.
- **`retention_days` (`>= worm_lock_days`):** Legt fest, wann DB2WORM **entsperrte, abgelaufene** Sicherungsketten aufräumt — und das **erst**, nachdem bereits eine neuere vollständige Kette sicher vorliegt.
- **`quota_gb`:** Reines lokales Überwachungsbudget für die **Resttage-Speicherprognose** und rechtzeitige Kapazitätswarnungen.

### Restore-Test-Sicherheitsgarantie (*Überschreibt niemals Produktivdatenbanken*)

- **Geplanter / manueller `Restore-Test starten`:** Lädt echte Archive vom WORM-Speicher in einen isolierten temporären Ordner, prüft SHA-256-Prüfsummen, entschlüsselt `.7z`/`.zip`, validiert Backup-Header und führt anschließend eine **isolierte Live-Wiederherstellung + Konsistenzprüfung** (`DBCC CHECKDB (DATA_PURITY)` bei MS SQL / `pg_restore` + `pg_class` bei PostgreSQL) in eine temporäre Datenbank **`<db>_RestoreTest`** mit sofortigem `DROP DATABASE` und Temp-Ordner-Bereinigung aus. **Deine Produktivdatenbank selbst wird dabei niemals überschrieben oder verändert.**
- **Auslagerung auf Standby-Server vs. Same-Server-`_RestoreTest`-Fallback:**
  - Ist ein separater Warm-Standby-/Test-Server unter **Wiederherstellung & Mirror** eingerichtet, läuft der Live-Restore-Test **komplett ausgelagert auf diesem zweiten Server** (keine Last auf der Produktion; Warm-Standby-Prüfungen nutzen dort zudem isolierte `*_DB2WORM_Check`-Datenbanken).
  - **Ohne eingerichtetes Standby-Ziel** nutzt der geplante/manuelle `RestoreTest` als Fallback eine isolierte Side-by-Side-Wiederherstellung in **`<db>_RestoreTest` auf derselben Datenbank-Instanz** — plane dafür temporär freien Plattenplatz und ein lastarmes Zeitfenster (für `CHECKDB`-CPU/I/O) ein.

### Optionale Archiv-Verschlüsselung & Push-Alarme (Telegram, Webhooks, SMTP)

- **Archiv-Verschlüsselung (`encrypt_archives = true` als Standard, optional abwählbar):** Verschlüsselt 7-Zip- (`-mhe=on`) und ZIP-Archive (`-mem=AES256`) mit deinem selbst gewählten Passwort (`DB2WORM_7Z_PASSWORD`, verschlüsselt im Tresor oder als Env-Variable — inkl. 32-Zeichen-Generator + Zwischenablage in den Einstellungen). Es gibt keinen separaten Recovery-Key: **Dein Archiv-Passwort selbst ist der Schlüssel** — sichere unbedingt eine Kopie außerhalb dieses Servers (z. B. Passwortmanager). Wer unverschlüsselte Archive wünscht, kann `encrypt_archives` einfach abwählen.
- **Native Telegram-Push-Alarme:** Trage `[notify.telegram]` (`chat_id`) in den Einstellungen ein und hinterlege deinen BotFather-Token verschlüsselt im Tresor unter **`DB2WORM_TELEGRAM_BOT_TOKEN`** (niemals im Klartext in `db2worm.toml` oder Logs). Mit **Telegram testen** und **Webhooks testen** prüfst du die Zustellung direkt live — ergänzt durch Dead-Man's-Switch (`PING_URL`) und optionales SMTP.

### Headless-Linux-Konsole & sicherer Fernzugriff auf die Web-UI

Auf Headless-Linux-Servern (ohne lokalen Desktop-Browser) liefert die Konsole direkt eine Statusübersicht und ermöglicht gehärteten Fernzugriff über SSH oder Tailscale:

```bash
# Kompakte Terminal-Übersicht (ohne Runtime-Overhead; --lang de oder --json)
db2wormd status --config /etc/db2worm/db2worm.toml --lang de

# 1. Admin-Token nur per CLI im verschlüsselten Tresor setzen (mind. 16 Zeichen, nie als CLI-Argument)
db2wormd auth set --config /etc/db2worm/db2worm.toml --generate
# Oder eigenes Token über stdin übergeben:
printf '%s\n' "$TOKEN" | db2wormd auth set --config /etc/db2worm/db2worm.toml --stdin
db2wormd auth status --config /etc/db2worm/db2worm.toml   # zeigt Quelle (env / vault / none)
db2wormd auth clear  --config /etc/db2worm/db2worm.toml   # entfernt Tresor-Token

# Dienst nach jeder Änderung neu starten, damit das neue Token aktiv wird:
sudo systemctl restart db2wormd
```

- **Vorrang & Fail-Closed-Schutz:** Die Umgebungsvariable `DB2WORM_ADMIN_TOKEN` hat Vorrang vor dem verschlüsselten Tresor. Ist ein Admin-Token gesetzt, wird die Anmeldung **auch auf `127.0.0.1:8742`** erzwungen (ideal für `tailscale serve`). Ist ein vorhandener Tresor unlesbar oder beschädigt, verweigert `db2wormd` den Start, statt die Anmeldung stillschweigend abzuschalten. Die Web-UI (`/api/secrets/*`) kann `DB2WORM_ADMIN_TOKEN` niemals lesen, ändern oder löschen.
- **Strikter Tailscale-Bind-Schutz:** Im Standardprofil `network_profile = "tailscale_strict"` lehnt `db2wormd` Wildcard- (`0.0.0.0`, `[::]`) und LAN-/öffentliche `bind_addr`-Adressen beim Start ab — erlaubt sind ausschließlich Loopback (`127.0.0.1` / `[::1]`) oder echte Tailscale-IPs (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`).
- **Empfohlene Fernzugriffs-Wege:**
  1. **SSH-Portweiterleitung (null offene Ports):** `ssh -L 8742:127.0.0.1:8742 user@db-server` → `http://127.0.0.1:8742` lokal öffnen.
  2. **Tailscale Serve (automatisches Tailnet-HTTPS + Tresor-Login):** `bind_addr = "127.0.0.1:8742"` belassen, Admin-Token per `db2wormd auth set --generate` setzen + neu starten, dann `tailscale serve --bg 8742` ausführen (Session-Cookies erhalten über `X-Forwarded-Proto: https` automatisch `; Secure`).
  3. **Direkte Tailscale-IP:** `bind_addr = "100.x.y.z:8742"` zusammen mit `db2wormd auth set` (ohne Admin-Token verweigert jeder Nicht-Loopback-Bind den Start).

### Aus dem Quellcode bauen & prüfen

```bash
# 1. Formatierung, striktes Clippy (-D warnings, #![forbid(unsafe_code)]) & alle Tests ausführen
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Startkonfiguration erzeugen (startet sicher im Test-Modus mit COPY_ONLY FULL)
cargo run -p db2worm-daemon -- init-config --output ./db2worm.toml

# 3. Nicht-destruktive 6-Barrieren-Vorprüfung ausführen (gibt niemals Geheimnisse aus)
cargo run -p db2worm-daemon -- doctor --config ./db2worm.toml --lang de

# 4. Dienst + lokale Weboberfläche starten (http://127.0.0.1:8742/?lang=de)
cargo run -p db2worm-daemon -- serve --config ./db2worm.toml

# 5. Portables Notfall-Restore ohne SQLite (Lokal, SMB3 oder S3 Object Lock)
db2worm-restore --local-dir /mnt/worm-nas scan
db2worm-restore --local-dir /mnt/worm-nas prepare --database eazybusiness --output-dir ./restore-kit

# 6. Interaktives lokales Dev- & QA-Labor starten (nicht in Produktions-Releases enthalten)
# Startet Lab-Steuerpult + Benachrichtigungs-Sink auf http://127.0.0.1:8744 & echte Web-UI auf http://127.0.0.1:8743
cargo run -p db2worm-lab -- --scenario healthy-backup --lang de
```

---

## Paketierung, Docker & Qualitäts-Gates

- **Automatisierte Releases (`.github/workflows/release.yml`):** Ein gepushtes Tag (`v1.0.0-rc.x` -> automatisch **Pre-release**; `v1.0.0` -> automatisch **Latest**) baut und veröffentlicht:
  - **Windows Server & Desktop (`x64`):** WiX-v4-MSI-Installer (`installer/wix/db2worm.wxs`, registriert & startet `DB2WORM` mit `DelayedAutoStart`, In-Place-Upgrades unter Erhalt benutzerdefinierter Dienstkonten & `db2worm.toml`, Startmenü-Verknüpfungen für Web-UI & `db2worm-service.log` sowie standardmäßig aktivierter Finish-Checkbox zum direkten Öffnen von `http://127.0.0.1:8742` bei interaktiven Installationen — voll still bei `/qn`) & portables `.zip` (inkl. `Start-DB2WORM.cmd`) mit SHA-256-verifiziertem offiziellem **7-Zip `26.06`**
  - **Linux (`x64`):** `.tar.gz` mit `db2wormd`, `db2worm-watch`, `db2worm-restore`, SHA-256-verifiziertem **`7zz` `26.06`** und gehärtetem `systemd`-Installer (`packaging/linux/install.sh`)
  - **`SHA256SUMS.txt`** für alle veröffentlichten Dateien
- **Multi-System-Docker-Testumgebung:** Echtes **MS SQL Server 2022**, **PostgreSQL 17**, **Samba SMB3** und **`db2worm-watch`** via [docker/docker-compose.test.yml](docker/docker-compose.test.yml) (Anleitung in [docker/README.md](docker/README.md)).
- **10-Job-CI-Qualitätsmatrix (`.github/workflows/ci.yml`):**
  - Cross-Platform-Builds, Clippy (`-D warnings`), Unit-, Integrations- & E2E-Chaos-Tests auf **`windows-latest`** und **`ubuntu-latest`**
  - **`>= 95 %` Zeilen-Testabdeckung** (`cargo-llvm-cov`) auf der gesamten Kern-, Ketten-, Speicher-, Katalog-, Alarm-, Watcher- & Restore-Logik
  - **Parallele Mutationstests über 7 kritische Crates** (`cargo-mutants`) mit **0 überlebenden Mutanten**

---

## Masterplan-Status (`1.0.0-rc.7`)

Alle 7 Phasen aus [docs/MASTERPLAN.md](docs/MASTERPLAN.md) sind vollständig umgesetzt und durch CI verifiziert:

- [x] **Phase 0:** Sicheres Rust-Fundament, Coverage- & Mutations-CI
- [x] **Phase 1:** `db2wormd` (Windows SCM & Linux `systemd`), SQLite-WAL-Katalog + NAS-Rekonstruktion, eingebettete Web-UI (`en`/`de`, Hell/Dunkel)
- [x] **Phase 2:** MS SQL `FULL`/`DIFF`/`LOG` + `VERIFYONLY` + Readiness-Guard + wochenweise `msdb`-Bereinigung + 7-Zip + Pure-Rust-SMB3 + Tailscale-Gate + geführter Cutover + `doctor`-CLI
- [x] **Phase 3:** Unabhängiger `db2worm-watch`-Daemon/Container, Bit-Rot-Cache, LSN-Lücken-Audit, Speicherprognose, Ketten-/WORM-Retention & `db2worm-notify`
- [x] **Phase 4:** Grafischer PITR-Assistent, portables `db2worm-restore`, automatische Restore-Tests + JSON-Export, Offline-E2E-Chaos-Suite, Docker-Stack & MSI-/Linux-Release-Pipeline
- [x] **Phase 5:** Gehärteter Linux-`systemd`-Installer, PostgreSQL (`pg_dump` + `globals.sql` + `pg_basebackup` + WAL-PITR) & Pure-Rust-AWS-SigV4-`S3ObjectLockBackend` (`ListObjectsV2` + Object Lock)
- [x] **Phase 6:** Ehrliche 7-Hersteller-`NasVendorProfile`-Matrix (Synology, UniFi ENAS vs. UNAS, TrueNAS, S3 Object Lock, generisches SMB3, Lokal/USB)

---

## Lizenz & Beiträge

- **Source-Available-Lizenz (kostenlos privat & zum Testen):** [PolyForm Noncommercial License 1.0.0](LICENSE) (`Copyright (c) 2026 Puma7`) — kostenlos für private Nutzung, nicht-kommerzielle Tests, Forschung, Bildung und gemeinnützige Organisationen.
- **Kommerzielle Lizenz (5 €/Monat pro Firma):** Für gewerbliche / geschäftliche Nutzung in Unternehmen ist eine kommerzielle Lizenz erforderlich — siehe [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
- **Beiträge:** Externe Beiträge werden **ausschließlich als GitHub Issues** angenommen (Fehlerberichte, Funktionswünsche und Architekturvorschläge) — siehe [CONTRIBUTING.md](CONTRIBUTING.md).
- **Sicherheit:** Sicherheitslücken bitte vertraulich über GitHub Security Advisories melden — siehe [SECURITY.md](SECURITY.md).
