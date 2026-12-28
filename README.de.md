<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="DB2WORM — Unveränderliche Datenbanksicherungen auf eigener Hardware" width="100%" />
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
  <a href="README.md">English</a> ·
  <strong>Deutsch</strong> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Sicherheit</a> ·
  <a href="COMMERCIAL-LICENSE.md">Kommerzielle Lizenz</a> ·
  <a href="CONTRIBUTING.md">Beiträge</a>
</p>

---

> ### Kernversprechen
> **Jederzeit — mit automatischem Nachweis — genau wissen, bis zu welchem Zeitpunkt sich deine Datenbanken tatsächlich wiederherstellen lassen, unveränderlich gespeichert auf eigener Hardware ohne Cloud-Abhängigkeit.**

**DB2WORM** ist ein schlanker, gehärteter **Source-Available**-Backup- und Verifikationsdienst in **100 % sicherem Rust** (`#![forbid(unsafe_code)]`) für **Microsoft SQL Server (2019+)** und **PostgreSQL (14+)** *(ältere Versionen können über Standard-`BACKUP`/`RESTORE`- bzw. `pg_dump`/`pg_restore`-Schnittstellen funktionieren; offiziell getestet und verifiziert ab SQL Server 2019+ und PostgreSQL 14+)*.

Er läuft als leichtgewichtiger Windows-Dienst oder Linux-`systemd`-Service mit eingebetteter zweisprachiger Weboberfläche (`en`/`de`, Hell-/Dunkelmodus), schreibt SHA-256-verifizierte Backups direkt auf **WORM-fähige NAS- oder S3-Speicher** (Synology WriteOnce, S3 Object Lock, Ubiquiti UniFi ENAS, TrueNAS, generisches SMB3 oder Lokal/USB) über **Tailscale** oder ein abgeschottetes **Offline-LAN** — und kann diese Backups auf einem **Warm-Standby-Hotspare-Server** samt isoliertem nächtlichem **`DBCC CHECKDB (DATA_PURITY)`** permanent gegenprüfen.

---

## Warum DB2WORM?

| Klassische Skripte / Cloud-Backup-Dienste | **DB2WORM** |
|---|---|
| Eingehängte Netzlaufwerke (`net use` / `mount.cifs`), sichtbar für Ransomware | **Keine OS-Netzlaufwerke** — Pure-Rust-SMB3- (`smb`) & AWS-SigV4-S3-Object-Lock-Clients |
| Stille LSN-Lücken, halb geschriebene WORM-gesperrte Dateien oder verlorene `.trn`-Logs | **Atomares `.7z.part`-Protokoll**, `.part`-Circuit-Breaker, persistentes Pending-LOG-Replay & linearer LSN-/WAL-Kettenplaner |
| Proprietäre Formate mit Herstellerbindung im Notfall | **Offenes natives Format** — unveränderte `.bak`/`.trn`/`.dump`-Dateien in optional AES-256-verschlüsseltem `.7z` (`-mhe=on`) oder `.zip` + `.manifest.json` |
| Backups bleiben ungetestet bis zum Ernstfall | **Geschlossener Prüf-Kreislauf** — Autonomer Warm-Standby (`WITH STANDBY`/`NORECOVERY` vom Read-Only-WORM) + nächtliches isoliertes `*_DB2WORM_Check` `DBCC CHECKDB (DATA_PURITY)` + 1-Klick-Notfall-Failover (`WITH RECOVERY`) |
| Primärserver weg = Backup-Katalog verloren | **Kein SQLite-SPOF** — Katalog lässt sich jederzeit direkt aus den NAS-/S3-Manifesten rekonstruieren (`db2wormd` oder portables `db2worm-restore`) |
| Ressourcenhungrige Agenten oder Cloud-Abos | **Minimaler Rust-Footprint** — kompakte Binaries, begrenzte Tokio-Threads, Streaming-I/O, null Cloud-Zwang |

---

## Produkt-Rundgang (Echte Web-UI-Screenshots)

Alle folgenden Screenshots stammen direkt aus der echten, eingebetteten `db2wormd`-Weboberfläche (`Askama + vanilla JS`, ohne Node.js-Runtime, Englisch & Deutsch, Hell- & Dunkelmodus).

### 1. Geführte Einrichtung (`/setup`)

Wähle die Aufgabe des Servers und teste Zugangsdaten, WORM-Speicher und Push-Alarme Schritt für Schritt live — alle drei Assistenten nutzen exakt dieselbe `db2worm.toml` und denselben AES-256-GCM-Geheimnistresor:

- **Backup-Server-Assistent (5 Schritte):** Erkennt Windows/Linux **sowie lokal laufende Datenbankserver automatisch** über Loopback-Protokollprüfungen (MS-TDS `PRELOGIN` / PostgreSQL `SSLRequest`) plus OS-PID-Socket-Verifikation (`sc.exe queryex` + `netstat` unter Windows; `systemctl show` + `ss` unter Linux; ehrlicher `Nur Port · Ungeprüft`-Hinweis für nicht-OS-Dienst-Prozesse sowie informative Erkennung für MySQL/MariaDB, Oracle & MongoDB), übernimmt OS-verifizierte Server per Klick (*„Diesen Server nutzen →“*), lädt nach Login automatisch alle Datenbanken als Checkliste, testet NAS/S3 + Tailscale-IP live, richtet Zeitplan/Verschlüsselung/Telegram-Push ein, führt den `doctor` aus und startet das erste Backup (manuelle/Remote-Eingabe bleibt jederzeit offen).
- **Permanenter Hotspare-Server-Assistent (5 Schritte):** Verbindet sich mit Read-Only-WORM-Zugang (kein SQLite von Server A nötig), scannt NAS-Manifeste, erkennt OS-verifizierte lokale Hotspare-Datenbankserver automatisch (oder akzeptiert manuelle/Remote-Ziele), setzt `server.role = "hotspare"` (pausiert Quell-Backup-Zeitpläne & schaltet `doctor` auf Read-Only-Prüfungen) und startet den laufenden `WITH STANDBY`/`NORECOVERY`-Sync + nächtliches `DBCC CHECKDB` (inkl. Live-Fortschritt & sicherem Abbruch bis zum Point of No Return).
- **Einmaliger Disaster-Recovery-Assistent (4 Schritte):** Scannt WORM-Manifeste ohne alten Katalog, verifiziert die exakte `FULL`/`DIFF`/`LOG`-`STOPAT`-Kette, erkennt passende OS-verifizierte lokale Ziel-Server samt direkter Inline-Anmeldung & Speicherung (TLS-Zertifikatsprüfung standardmäßig aktiv) und bietet **sowohl** eine geführte **Live-Wiederherstellung (+ `DBCC CHECKDB` & gemessene RTO)** mit sicherem `<db>_Recovered`-Standard und direktem Vorab-Abbruch **als auch** fertige T-SQL-/PostgreSQL-Skripte + `db2worm-restore`-Befehle.

<p align="center">
  <img src="docs/assets/ui-setup-wizards.png" alt="DB2WORM Geführte Einrichtung" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/ui-auto-discovery.png" alt="DB2WORM Automatische lokale Datenbankserver-Erkennung im Backup-Assistenten" width="100%" />
</p>

### 2. Übersicht mit einer klaren Antwort (`/`)

Die Ampel ganz oben beantwortet eine Frage: *Ist alles gesichert, und bis wann?* Grün nennt den Zeitpunkt, bis zu dem sich jede Datenbank wiederherstellen lässt, und die nächste Sicherung. Gelb und Rot nennen das wichtigste Problem und bieten eine Schaltfläche, die zur Lösung führt. Darunter stehen die Datenbanken, laufende Jobs, die Speicherprognose und der geprüfte WORM-Status. Die Seite passt sich an `server.role` an (`backup`, `hotspare` oder `combined`).

Einmal am Tag listet DB2WORM außerdem die Datenbanken auf deinen Servern auf und zeigt, welche kein aktiver Job sichert, auch `master` und `msdb`, in denen der SQL Server Anmeldungen und Agent-Jobs speichert. Nimm sie in einen Job auf, oder hake unter *Einstellungen → Datenbanken ohne Sicherung* an, was bewusst ohne Sicherung bleibt (`ignored_databases`).

<p align="center">
  <img src="docs/assets/ui-dashboard-overview.png" alt="DB2WORM Übersichts-Dashboard mit geschützten Datenbanken und verifizierten WORM-Badges" width="100%" />
</p>

### 3. Multi-Server-DBMS-Verbindungen & benannte Backup-Jobs (`/backup-jobs`)

Verwalte mehrere MS SQL Server (2019/2022/2025) und PostgreSQL (14+)-Instanzen sowie eigenständige `[[jobs]]` — jeweils mit Datenbank-Checkliste (`Alle Nicht-System-DBs` oder `Ausgewählte`), eigenen Zeitplänen, 7-Zip-/ZIP-/Unkomprimiert-Profilen, optionalen Pre-/Post-Skripten, 1-nach-1-Verarbeitung, `CHECKSUM` und `RESTORE VERIFYONLY`.

Laufende und letzte Jobs stehen oben, 10 pro Seite. Mit **Neuere** und **Ältere** blätterst du, **Nur aktive Jobs** blendet beendete Läufe aus, und ältere Läufe stehen im Verlauf. Darunter folgen die Backup-Jobs. **+ Neuer Backup-Job** und **Bearbeiten** öffnen das Formular am Ende der Seite, **Schließen** klappt es ohne Speichern zu.

**Starten** macht eine Vollsicherung des ganzen Jobs. **Auswählen…** daneben sichert nur einen Teil: Wähle `FULL`, `DIFF` oder `LOG` und die Datenbanken, zum Beispiel wenn du eine Datenbank neu aufgenommen hast oder DB2WORM eine Lücke meldet.

- Datenbanken, die eine Sicherung brauchen, sind schon angehakt, und bei jeder stehen ihre letzten Sicherungen.
- `DIFF` braucht eine reguläre Vollsicherung von DB2WORM, `LOG` braucht eine Vollsicherung und muss im Job eingeschaltet sein. Im Testbetrieb, bei PostgreSQL und bei Systemdatenbanken gibt es nur `FULL`. Geht eine Art nicht, steht der Grund daneben.
- Den Server legt der Job fest. Bei einem Job mit allen Datenbanken zeigt die Seite die Liste, die DB2WORM einmal am Tag vom Server liest. Eine ganz neue Datenbank kann deshalb bis zum nächsten Tag fehlen. **Starten** nimmt sie schon mit.
- Ein solcher Lauf ersetzt keinen geplanten Lauf. Er erledigt nur die Warnungen seiner eigenen Datenbanken und löst kein Signal an den Dead-Man's-Switch aus.

<p align="center">
  <img src="docs/assets/ui-backup-jobs.png" alt="DB2WORM Multi-Server Backup-Jobs Übersicht" width="100%" />
</p>

### 4. Wiederherstellung auf einen Zeitpunkt (`/restore`)

Klicke einen echten Sicherungspunkt an (`FULL`, `DIFF`, `LOG` oder sekundengenau per `STOPAT`), DB2WORM prüft die vollständige Kette, und du startest die geführte Wiederherstellung in eine neue Datenbank. Das fertige Skript zum Selbstausführen ist einen Klick entfernt.

<p align="center">
  <img src="docs/assets/ui-restore-pitr.png" alt="DB2WORM Wiederherstellen mit neuestem Stand und geprüfter Kette" width="100%" />
</p>

### 5. Ersatzserver mit automatischem `DBCC CHECKDB` (`/standby`)

Im Notfall hält **Notfall: sofort anhalten** die Spiegelung an. Danach übernimmst du mit dem neuesten Stand oder wählst auf dem Zeitstrahl einen Zeitpunkt, zum Beispiel gestern Mittag um 12 Uhr. DB2WORM baut die Kopie bis dorthin neu auf, prüft sie und macht diesen Server erst dann zum Hauptserver. Je Spiegelung legst du fest, ob ein Prüffehler sie anhält oder ob sie weiter einspielt.

Eingerichtet wird er auf dem zweiten Server (**Assistenten -> Ersatzserver einrichten**), nicht auf dem Hauptserver. Er sieht selbst im Speicher nach (standardmäßig alle 10 Minuten), holt neue Sicherungen mit einem reinen Lesezugang, spielt sie ein und prüft jede neue Vollsicherung. Die beiden Server verbinden sich nie direkt. Liefert der Hauptserver keine Sicherungen mehr, schlägt der Ersatzserver Alarm. Die Seite **Wiederherstellen** ist dafür da, einen Stand einmalig zurückzuholen.

Zeigt für jede Spiegelung, wie aktuell sie ist und ob die letzte Prüfung bestanden wurde. Fällt der Hauptserver aus, liegt die Übernahme (**Notfall-Failover, `WITH RECOVERY`**) hinter einem bewussten zweiten Schritt mit Bestätigung.

<p align="center">
  <img src="docs/assets/ui-standby-checkdb.png" alt="DB2WORM Ersatzserver mit nächtlichem DBCC CHECKDB" width="100%" />
</p>

### 6. Einstellungen in vier Bereichen (`/settings`)

**Datenbanken**, **Speicherziel**, **Benachrichtigungen** und **System**. Selten Gebrauchtes ist unter *Erweitert* eingeklappt, und Links aus Alarmen öffnen direkt den richtigen Bereich. Alle Uhrzeiten in der Weboberfläche, Anzeige wie Eingabe, gelten in der Zeitzone des Servers (**System -> Zeitzone**).

---

## Defense-in-Depth-Architektur

<p align="center">
  <img src="docs/assets/architecture-overview.jpg" alt="DB2WORM Defense-in-Depth-Architektur" width="100%" />
</p>

<details>
<summary>Vollständigen Prüf-Kreislauf anzeigen (Server A -> WORM -> Watcher &amp; Server B Hotspare)</summary>

```mermaid
flowchart LR
    subgraph SRVA["Server A — Produktiver Datenbankserver (role = backup)"]
        UI["Eingebettete Web-UI\n(Askama + vanilla JS · en/de · Hell/Dunkel)"]
        DAEMON["db2wormd\n(Scheduler, Tresor, DiskGuard, ULID)"]
        DB["MS SQL 2019+ / PostgreSQL 14+\n(Natives BACKUP / pg_dump + globals)"]
        SEVENZ["Hash-verifiziertes 7-Zip 26.06\n(AES-256 -mhe=on, -md<=64m, -mmt<=16)"]
        UI <--> DAEMON
        DAEMON --> DB --> SEVENZ
    end

    subgraph NET["Netzwerk-Gate"]
        GATE["Tailscale-Pre-Flight-Gate\nODER Air-Gapped Offline-LAN\n(Pure-Rust SMB3 / S3 SigV4)"]
    end

    subgraph STORAGE["Unveränderlicher WORM-Speicher (Eigene Hardware)"]
        WORM["WORM-Ordner / S3 Object Lock\n(.7z + .manifest.json)"]
        WATCH["db2worm-watch\n(Unabhängiger NAS-Wächter & Bit-Rot-Cache)"]
        WORM <--> WATCH
    end

    subgraph SRVB["Server B — Dedizierter Hotspare / Recovery (role = hotspare)"]
        SB["db2wormd (Read-Only WORM)\nInkrementell WITH STANDBY / NORECOVERY\n+ Nächtliches *_DB2WORM_Check DBCC CHECKDB"]
        RESTORE["db2worm-restore\n(Portables Zero-SQLite-Notfall-CLI)"]
    end

    SEVENZ --> GATE --> WORM
    WORM -->|"Read-Only Pull"| SB
    WORM -->|"Notfall ohne Katalog"| RESTORE
```

</details>

### Sechs Sicherheits- & Zuverlässigkeitsbarrieren

1. **Tailscale-Pre-Flight-Gate, aktiver Direct-UDP-Schutz & strikter Bind-Schutz:** Prüft Tailscale-IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), Dienststatus `Running`, Online-Status des Ziel-Peers, Windows Unattended Mode und Key-Ablauf (`< 30 Tage` Warnung), stößt bei `Idle`/DERP automatisch aktives UDP Hole-Punching (`tailscale ping --until-direct=true`) an und blockiert per Opt-in **`tailscale_require_direct = true`** gedrosselte DERP-Ersatzserver hart (inkl. integriertem Web-UI-**Direktverbindungs- & Firewall-Diagnose-Assistenten** für Windows-/Linux-Firewalls, Hoster-Firewalls wie Hetzner Robot und NAS-Router). Unter `network_profile = "tailscale_strict"` lehnt `db2wormd` zudem Wildcard- (`0.0.0.0`, `[::]`) und LAN-/öffentliche Web-UI-Binds beim Start ab. `offline_lan` läuft 100 % Air-Gapped.
2. **Keine OS-Netzlaufwerke:** Pure-Rust-SMB3 (`smb`) und AWS-SigV4-S3-Object-Lock (`ListObjectsV2`, Compliance/Governance-Header, `HEAD`-Lock-Prüfung, optionales Self-Hosted-PKI-CA-Bundle per `storage.s3_ca_cert_path` / `--s3-ca-cert`) — null dauerhaft gemountete Shares.
3. **Atomarer WORM-Upload, Circuit-Breaker & Pending-LOG-Replay:** Eindeutige `ULID`-Dateinamen -> native Prüfung -> Kompression -> `.7z.part`-Upload -> Remote-Größenabgleich -> atomares Umbenennen zu `.7z` -> `.manifest.json` zuletzt. Fehlgeschlagene reguläre MS-SQL-`LOG`-Segmente bleiben dauerhaft vorgemerkt und werden vor dem nächsten `LOG` erneut hochgeladen, damit niemals eine LSN-Lücke entsteht.
4. **Offizielles 7-Zip & AES-256-GCM-Geheimnistresor:** Release-Pakete liefern beim Build SHA-256-verifiziertes offizielles 7-Zip `26.06` (`7z.exe`/`7zz`) mit; Laufzeit-Pinning per SHA-256 wird über `SevenZipConfig::with_expected_sha256` unterstützt (standardmäßig nicht gepinnt, damit Systempakete nutzbar bleiben — `doctor` zeigt Digest und Pin-Status). Erzwingt sichere Ressourcen-Obergrenzen (`-md<=64m`, `-mmt=1..=16|off`, inkl. Inline-`-m0=`-Parametern), speichert Passwörter verschlüsselt in `<data_dir>/secrets.enc.json` (`zeroize`, Env-Variablen haben stets Vorrang) und sperrt den verschlüsselten Produktivbetrieb bis `recovery_key_confirmed = true`.
5. **Datenbank-, Speicher- & Aufbewahrungs-Schutz:** Dynamischer `DiskGuard` pro Stufe, MS-SQL-Readiness-Prüfungen (`ONLINE`, `SIMPLE` bei `LOG`, Pseudo-Simple-Erkennung), Fremdbackup-Erkennung, wochenweise `msdb`-Bereinigung, doppelte Staging-Bereinigung, Ketten-/WORM-konforme Retention und Speicherprognose.
6. **Optionales unabhängiges Auditing & Push-Alarme:** `db2wormd` läuft komplett eigenständig inkl. **nativem Telegram-Bot-Push**, **Webhooks**, **Dead-Man's-Switch (`PING_URL`)** und optionalem **SMTP**. Wer zusätzlich eine unabhängige Überwachung auf dem NAS (lokales Verzeichnis) oder auf einem Zweitgerät gegen einen **HTTPS-S3-Object-Lock-Bucket** (`--s3-endpoint`, `--s3-bucket`, `--s3-ca-cert`, `--s3-skip-scrub`) wünscht, kann **optional** `db2worm-watch` installieren (Archiv-SHA-256 mit Bit-Rot-Cache, Live-Hardware-/S3-Compliance-WORM-Sperrprüfung via `--require-worm-locked` oder `--min-worm-lock-days 30` / `DB2WORM_MIN_WORM_LOCK_DAYS`, das zusätzlich S3-Sperren unter einer Mindestdauer meldet, die der Backup-Server nicht ändern kann — regulär abgelaufene S3-`COMPLIANCE`-Sperren gemäß `worm_lock_until_utc <= now` lösen keinen Fehlalarm mehr aus und zählen nicht länger als aktiv unveränderlich —, MS-SQL-LSN- und aktive PostgreSQL-WAL-PITR-Kettenprüfung inkl. `.wal`/`.history`/`.backup`-Orphans sowie deduplizierte Alarme inkl. `ALL CLEAR` via **Webhooks**, **Dead-Man's-Switch** und optionales **SMTP**). Jedes Archiv und jede Reparaturdatei wird auf einem NAS einmal am Tag neu gelesen und mit der Prüfsumme verglichen, auf S3 einmal pro Woche, weil Lesen dort Geld kosten kann (`--scrub-ttl-hours` / `DB2WORM_SCRUB_TTL_HOURS`). Ist eine Prüfung mehr als zwei Tage überfällig, schlägt der Wächter Alarm; eine eigene Grenze setzt `--scrub-max-age-hours` / `DB2WORM_SCRUB_MAX_AGE_HOURS` (0 = kein Alarm). Die Statusdatei und die Übersicht zeigen das Alter der ältesten Prüfung. Mit `--s3-skip-scrub` steht dort, dass Inhalte nicht geprüft werden. Stillgelegte Datenbanken, deren gesperrte Backups noch auf dem Ziel liegen, gehören in `--retired-dbs` / `DB2WORM_RETIRED_DBS`: Ihre Archive werden weiter geprüft, neue Backups aber nicht mehr erwartet.

### Schlanker Ressourcen-Footprint

Ausgelegt für den 24/7-Dauerbetrieb auf produktiven Datenbankservern ohne merklichen Overhead:

- **Begrenzte Nebenläufigkeit:** `db2wormd` begrenzt seine Tokio-Runtime auf `2..=4` Worker-Threads; `db2worm-watch` und `db2worm-restore` laufen als `current_thread`; synchrone CLI-Befehle (`status`, `auth`, `config`, `recovery-sheet`, `init-config`, `print-systemd`, `print-windows-service`) starten **gar keine Tokio-Runtime**.
- **Hochdurchsatz-SMB3 & mehrminütige Ausfallsicherheit über WAN/Tailscale (SMB3 & S3):** Pure-Rust-SMB3 vermeidet unter `smb_transport_encryption = "auto_in_tailscale"` echte Doppelverschlüsselung auf Synology-/Samba-„Auto“-Freigaben (`EncryptionMode::Disabled` mit automatischem `Allowed`-Fallback bei erzwingenden Freigaben), reserviert `.part`-Extents per `FileAllocationInformation`, liest lokal über einen Single-Buffer-`spawn_blocking`-Prefetcher in `256 KiB–1 MiB` Large-MTU-Blöcke (`<= 16 MiB` In-Flight-Fenster, automatischer `64 KiB`-Fallback) über `1..=4` parallele TCP-Verbindungen mit nur einem abschließenden `flush()`, erkennt tote Sockets in `45 s` und übersteht mehrminütige Internet-/Router-/Tailscale-Abbrüche (konfigurierbar über `storage.upload_outage_tolerance_secs`, Standard `600 s` = 10 Min., Fortschritts-Reset bei jedem übertragenen Block) über Startup-Pre-Flight, Verbindungsaufbau, Uploads/Downloads/SHA-256-Rücklesen und SMB3-Steuerbefehle hinweg inkl. byte-exaktem 64-KiB-Tail-Resume. S3-Multipart-Uploads lagern Platten-I/O + Doppel-SHA-256 in einen begrenzten `spawn_blocking`-Producer aus, übertragen bis zu `6` Teile parallel (`pool_max_idle_per_host = 12`, `tcp_nodelay` + TCP-Keepalive), skalieren ab `10 GiB` automatisch auf `16 MiB`-Teile, wiederholen alle Requests mit frischen SigV4-Zeitstempeln über das gesamte Ausfallfenster und setzen Downloads/SHA-256-Prüfungen per HTTP `Range` fort. Release-Binaries bleiben global auf `opt-level = "s"` + Fat-LTO, kompilieren Krypto- & SMB3-Crates (`ring`, `sha2`, `aes`, `aes-gcm`, `ccm`, `cmac`, `ctr`, `ghash`, `polyval`, `smb`, `smb-transport`) jedoch gezielt mit `opt-level = 3`.
- **Lineare Planer, Zero-Copy-Reads & begrenztes HTTP:** `O(L)`-MS-SQL-Kettenauflösung, `O(N)`-Retention-Planer, Zero-Copy `Arc<DaemonConfig>` auf Web-UI-Lese-Pfaden, `256 KiB` gepufferte Lokal-/S3-Downloads, `4 KiB` Head/Tail-PostgreSQL-Manifestprüfung und `64 KiB` HTTP-Body-Limit (`4 KiB` auf `/login`/`/logout`).
- **Kompaktes SQLite WAL v5:** `journal_size_limit = 8 MiB`, `cache_size = -2000`, `auto_vacuum = INCREMENTAL`, Sidecar-Buchhaltung (`sidecar_size_bytes`), Covering-Indizes, kompakte JSON-Manifeste sowie tägliche Wartung (`incremental_vacuum` + `wal_checkpoint(TRUNCATE)`).
- **Begrenzter Archiver:** 7-Zip-Wörterbuch auf `<= 64 MiB` und Threads auf `1..=16` (`off` erlaubt) begrenzt.

---

## Schnellstart

### Option A — Windows Server / Desktop (MSI-Installer oder 60-Sekunden-Portable-Test)

1. Lade **`db2worm-*-windows-x64.msi`** (produktiver Windows-Dienst) oder **`db2worm-*-windows-x64.zip`** (portabler Schnelltest) von [GitHub Releases](https://github.com/Puma7/DB2WORM/releases).
   - Das **MSI** installiert & startet den Dienst `DB2WORM` (`DelayedAutoStart`), bringt beim Build SHA-256-verifiziertes offizielles 7-Zip `26.06` mit, legt Startmenü-Einträge an und öffnet bei interaktiver Installation direkt `http://127.0.0.1:8742` (bei `/qn` komplett still).
   - Das **Portable ZIP** funktioniert ohne Datenbank zum sofortigen WORM-NAS-Test: entpacken und **`Start-DB2WORM.cmd`** doppelklicken.
2. Öffne **`http://127.0.0.1:8742/setup?lang=de`** für die 3 geführten Assistenten — oder speichere unter **`/settings`** deine NAS-Zugangsdaten verschlüsselt im Tresor und klicke auf **Schutz jetzt prüfen**.
3. Wechsle über den `TEST`-Badge in der Kopfzeile oder die Seite „Assistenten“ in den `PRODUCTION`-Modus (`FULL`/`DIFF`/`LOG`), aktiviere bei Bedarf wöchentliche Restore-Tests gezielt per Opt-in (empfohlen auf einem separaten Standby-Server) und prüfe unter **Einstellungen -> Software-Updates** jederzeit auf SHA-256-verifizierte Updates (`Stable` oder `Release Candidate`).

### Option B — Headless-Linux-Server (`systemd`, Terminal-`status` & sicherer Fernzugriff)

Lade **`db2worm-*-linux-x64.tar.gz`** von [GitHub Releases](https://github.com/Puma7/DB2WORM/releases), entpacke das Archiv, führe im entpackten Ordner `sudo ./install.sh` aus und steuere alles sauber per SSH:

Die Release-Dateien brauchen glibc 2.31 oder neuer (Debian 11+, Ubuntu 20.04+, RHEL 9+).

- **Verzeichnisse außerhalb des Datenverzeichnisses:** Die systemd-Unit darf nur in das Daten- und das Konfigurationsverzeichnis schreiben sowie in die Verzeichnisse aus deiner Konfiguration (lokaler Speicherpfad, `temp_staging_dir`, `local_backup_copy_dir`). Führe `install.sh` erneut aus, nachdem du ein solches Verzeichnis eingetragen hast, oder ergänze es mit `systemctl edit db2worm` unter `ReadWritePaths`.
- **Große Datenbanken:** Ein einzelner Backup-, Restore-, `CHECKDB`- oder 7-Zip-Befehl darf 4 Stunden laufen. Mit `DB2WORM_LONG_COMMAND_TIMEOUT_HOURS` (1–168) in `/etc/db2worm/db2worm.env` hebst du die Grenze an. Unter Windows setzt du sie als Systemumgebungsvariable. Starte danach den Dienst neu.
- **Datei mit Geheimnissen:** Für `/etc/db2worm/db2worm.env` gelten die Regeln von systemd: Setze einen Wert mit Leerzeichen, Anführungszeichen oder Backslash in einfache Anführungszeichen, zum Beispiel `DB2WORM_7Z_PASSWORD='a\b "c"'`.
- **PostgreSQL-WAL-Archivierung auf demselben Server:** PostgreSQL führt `archive_command` als Benutzer `postgres` aus, der die Dateien von DB2WORM nicht lesen darf. Rufe einmal `sudo db2worm wal-setup` auf. Damit darf `postgres` WAL-Dateien übergeben und sonst nichts, und du bekommst die Zeilen für die `postgresql.conf`. `sudo db2worm check` meldet, wenn die Archivierung fehlschlägt.

```bash
sudo db2worm              # Menü für alles Folgende
sudo db2worm status       # Ist alles gesichert? (--json für Skripte)
sudo db2worm check        # Systemprüfung: Speicher, Datenbanken, Verschlüsselung
sudo db2worm web          # So öffnest du die Weboberfläche auf deinem Computer
sudo db2worm password     # Neues Passwort für die Weboberfläche, danach Neustart
sudo db2worm support      # Support-Paket ohne Passwörter speichern
sudo db2worm sheet        # Notfallblatt zum Ausdrucken speichern
sudo db2worm logs         # Letzte Meldungen des Dienstes
sudo db2worm restart      # Dienst neu starten
```

Der Befehl spricht Deutsch oder Englisch je nach Systemsprache und Einstellung in der Weboberfläche; `--lang en` direkt nach `db2worm` wählt die Sprache fest. Alle Aufrufe laufen als Dienstbenutzer `db2worm` mit `/etc/db2worm/db2worm.toml` und den Geheimnissen aus `/etc/db2worm/db2worm.env`.

<details>
<summary>Befehle für Fortgeschrittene</summary>

Diese Befehle nehmen alle Optionen von `db2wormd` an; `--config` ergänzt `db2worm` selbst.

```bash
# Kompressions-Benchmark (7-Zip vs ZIP) mit Ziel-DB-Prognose
sudo db2worm benchmark-compression --projected-db-gb 120
# Voller Benchmark: alle Verfahren bis Level 5, beste Thread-Zahl, Gesamtzeit mit 300 Mbit/s Upload
sudo db2worm benchmark-compression --full --projected-db-gb 120 --upload-mbit 300
# Mit eigenen Daten messen: in der Web-UI unter Backup-Jobs -> Erweitert: Kompression messen

# Upload-Benchmark (64 KiB × 1 vs. Adaptive Large-MTU × N Streams)
# Die Testgröße wählt er selbst (bei SMB3 bis 2 GiB); --mib legt sie fest
sudo db2worm benchmark-upload --streams 4

# Eigenes Admin-Token über stdin setzen (mind. 16 Zeichen), Quelle anzeigen, entfernen
printf '%s\n' "$TOKEN" | sudo db2worm auth set --stdin
sudo db2worm auth status
sudo db2worm auth clear
sudo db2worm restart

# Frühere Konfigurationen anzeigen und die letzte zurückholen
sudo db2worm config history
sudo db2worm config rollback
```

</details>

> **`db2wormd` nicht direkt als `root` ausführen:** `root` legt Tresordateien an, die der Dienst nicht lesen kann, und der Dienst startet dann nicht mehr. `sudo db2worm …` wechselt selbst zum Dienstbenutzer.

**Deinstallieren:** Speichere zuerst das Notfallblatt (`sudo db2worm sheet`) und prüfe, ob du das Archivpasswort hast. Ohne dieses Passwort kann niemand die vorhandenen Sicherungen öffnen. Entferne danach den Dienst und die Programme:

```bash
sudo systemctl disable --now db2worm
sudo rm -rf /etc/systemd/system/db2worm.service /etc/systemd/system/db2worm.service.d
sudo systemctl daemon-reload
sudo rm -f /usr/bin/db2worm /usr/local/bin/{db2worm,db2wormd,db2worm-restore,db2worm-watch,7zz}
sudo rm -rf /usr/local/lib/db2worm /etc/sudoers.d/db2worm-wal
```

Konfiguration, gespeicherte Passwörter und Backup-Katalog bleiben erhalten, eine neue Installation macht also dort weiter. Lösche sie nur, wenn du sie nicht mehr brauchst: `sudo rm -rf /etc/db2worm /var/lib/db2worm && sudo userdel db2worm`. Die Sicherungen auf deinem NAS oder S3-Speicher bleiben in jedem Fall. Archiviert PostgreSQL seine WAL-Dateien über DB2WORM, entferne vorher `archive_command` aus der `postgresql.conf`, sonst sammeln sich die WAL-Dateien in `pg_wal`.

**Drei sichere Wege zur Linux-Web-UI aus der Ferne:**

1. **SSH-Portweiterleitung (null offene Ports):** `ssh -L 8742:127.0.0.1:8742 user@db-server` -> lokal `http://127.0.0.1:8742` öffnen.
2. **Tailscale Serve (automatisches Tailnet-HTTPS + Tresor-Login):** `bind_addr = "127.0.0.1:8742"` belassen, per `sudo db2worm password` schützen, dann `tailscale serve --bg 8742` ausführen (`db2wormd` erzwingt das Login auch auf Loopback sobald ein Token aktiv ist und setzt bei `X-Forwarded-Proto: https` automatisch `; Secure` auf Session-Cookies).
3. **Direkte Tailscale-IP:** `bind_addr = "100.x.y.z:8742"` zusammen mit `sudo db2worm password` (jeder Nicht-Loopback-Bind verweigert den Start ohne Admin-Token, und `tailscale_strict` blockiert `0.0.0.0`/LAN-Binds).

> **Fail-Closed-Auth & Brute-Force-Alarmierung:** `DB2WORM_ADMIN_TOKEN` (Env-Variable) hat Vorrang vor dem Tresor. Ist eine vorhandene `secrets.enc.json` unlesbar oder korrupt, verweigert `db2wormd` den Start statt die Anmeldung stillschweigend abzuschalten. `/api/secrets/*` kann `DB2WORM_ADMIN_TOKEN` niemals lesen, ändern oder löschen. Sowohl `/login` als auch API-`Authorization: Bearer`-Header erzwingen Brute-Force-Rate-Limiting (`429`), Audit-Logging und gethrottelte `CRITICAL`-Sicherheitsalarme (Webhook / Telegram / SMTP). `db2wormd doctor` prüft zusätzlich den Web-UI-Bind-Schutz (`web_ui_bind_guard`) und die Remote-Auth-Bereitschaft.

---

## Betriebskonzepte & Best Practices

### Datenbank-Accounts nach Minimalprinzip (SQL Server 2019+ & PostgreSQL 14+)

Verwende für Backups niemals `sa` / `sysadmin` / `postgres`, sondern eigene Accounts mit minimalen Rechten (auch direkt als Copy/Paste-Vorlage in den Assistenten und Einstellungen enthalten):

<details>
<summary>Copy/Paste-SQL-Vorlagen für MS SQL Server 2019+ und PostgreSQL 14+</summary>

**Microsoft SQL Server 2019+ (Backup-Quelle — keine Tabellenrechte, kein `CREATE DATABASE`, kein `VIEW SERVER STATE`, kein `dbcreator`):**

> **SSMS-Hinweis:** **Serverrollen** unbedingt auf `public` belassen — `db_backupoperator` ist eine **Datenbankrolle** unter **Benutzerzuordnung** je Zieldatenbank. DB2WORM liest LSN-Ketten und logische Dateilisten direkt aus `msdb` (bei aktivem `WITH CHECKSUM` + 7-Zip + SHA-256) und setzt lokale Staging-Ordnerrechte (`<data_dir>/staging`) unter Windows & Linux automatisch, während der Secret-Vault-Ordner gesperrt bleibt.

```sql
CREATE LOGIN [db2worm_backup] WITH PASSWORD = 'CHANGE_ME_STRONG_PASSWORD';

-- Lesende Backup-Metadaten (LSN-Ketten, Dateilisten & Fremdbackup-Erkennung — kein CREATE DATABASE):
USE [msdb];
CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
GRANT SELECT ON dbo.backupset TO [db2worm_backup];
GRANT SELECT ON dbo.backupmediafamily TO [db2worm_backup];
GRANT SELECT ON dbo.backupfile TO [db2worm_backup];

-- Für jede zu sichernde Datenbank wiederholen (SSMS: Benutzerzuordnung -> db_backupoperator):
USE [YourDatabase];
CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup];
ALTER ROLE [db_backupoperator] ADD MEMBER [db2worm_backup];

-- Optional NUR wenn du ausdrücklich RESTORE VERIFYONLY (`verify_after_backup = true`) aktivierst:
-- USE [master]; CREATE USER [db2worm_backup] FOR LOGIN [db2worm_backup]; GRANT CREATE DATABASE TO [db2worm_backup];
```

**PostgreSQL 14+ (Least-Privilege Backup-Rollen):**

```sql
-- Standardmodus (`pg_backup_mode = "logical_dump"`): logisches pg_dump pro Datenbank
CREATE ROLE db2worm_backup LOGIN PASSWORD 'CHANGE_ME_STRONG_PASSWORD';
GRANT pg_read_all_data TO db2worm_backup;

-- Optionales clusterweites physisches PITR (`pg_backup_mode = "physical_base_and_wal"`):
-- pg_basebackup-Replikation + lesende Katalog-/Statistik-Sicht (kein SUPERUSER):
ALTER ROLE db2worm_backup WITH REPLICATION;
GRANT pg_read_all_stats TO db2worm_backup;
```

</details>

### Wichtige Betriebsregeln kompakt erklärt

- **Zeitpläne, Versatz & Zeitzone:** Standardmäßig laufen tägliche `FULL`-Backups um `01:05`, `LOG`-Backups alle `10` Min. um `+5` Min. versetzt (`:05, :15, :25, :35, :45, :55`, vermeidet `:00`-Lastspitzen) und `DIFF`-Backups alle `4` Std. zwischen `05:00–21:00` zur Minute `:05`. Neue Installationen planen in der Zeitzone des Servers (`schedule_time_basis = "local"`), sodass eine nächtliche Sicherung auch nach der Zeitumstellung zur gleichen Ortszeit läuft. Bestehende Installationen behalten ihre UTC-Zeitpläne (`"utc"`), bis du auf der Seite **Backup-Jobs** auf **Auf Ortszeit umstellen** klickst; die heutigen Laufzeiten bleiben dabei gleich. Felder mit der Endung `_utc` in `db2worm.toml` richten sich nach `schedule_time_basis`. Logs und Dateinamen nutzen immer UTC.
- **LOG-Sicherungen neben langen Jobs:** Große Jobs (`FULL`, `DIFF`, Restore-Tests) laufen nacheinander. `LOG`-Sicherungen und Notfall-Wiederherstellungen haben eigene Spuren und warten nicht mehr darauf. Auch die `LOG`-Sicherungen einer SQL-Server-Datenbank laufen weiter, während ihr eigenes `FULL` oder `DIFF` läuft, der Wiederherstellungspunkt rückt also weiter vor. Nur beim allerersten `FULL` warten sie, weil es noch keine Log-Kette gibt.
- **Verankerung mehrwöchiger Zeitpläne (`full_interval_hours > 168`):** Wenn `days_of_month` leer und `first_full_start_utc` nicht gesetzt ist, verankert DB2WORM mehrwöchige Vielfache von 7 Tagen (z. B. `336h` alle 2 Wochen) mit eingeschränkten `run_weekdays` (z. B. `[Di]`) automatisch am **ersten erlaubten Wochentag** der Epochenwoche `1970-01-05` (Montag = Tag 4, Dienstag = Tag 5 usw.) statt pauschal am Montag — so läuft `336h` + `[Di]` zuverlässig jeden zweiten Dienstag. Setze **`first_full_start_utc`** explizit, um eine bestimmte Startwoche bzw. Gerade/Ungerade-Wochenphase festzulegen.
- **WORM-Sperre vs. Aufbewahrung vs. Kontingent (mit 7-Tage-Testordner starten!):** Dein **NAS (Synology WriteOnce) bzw. S3 Object Lock** setzt die Unveränderlichkeit physisch durch (`worm_lock_days` spiegelt diese Frist). `retention_days` (`>= worm_lock_days`) bereinigt **entsperrte, abgelaufene** Ketten erst nach einer neueren intakten Kette. `quota_gb` steuert Resttage-Prognose und Kapazitätswarnungen. Da jedes hochgeladene Archiv bis zum Ablauf der WORM-Sperre unlöschbar bleibt (z. B. `60 GiB` komprimiert × `30` Tage = `~1,8 TiB`), **starte den Ersttest unbedingt in einem separaten Test-Ordner mit kurzer Sperrfrist (z. B. 7 Tage)**, bevor du auf den finalen 30-Tage-Ordner wechselst. DB2WORM berechnet den voraussichtlich gesperrten WORM-Speicher bereits vor dem Speichern von Backup-Jobs, beim Verschärfen von Sperrfrist/Kontingent und beim Moduswechsel (sowie im Dashboard und in `db2wormd doctor`) und verlangt ab `>= 50 %` des freien Kontingents eine ausdrückliche Bestätigung.
- **S3: Abgebrochene Uploads entfernen:** Große Archive werden in Teilen hochgeladen. Fällt während eines Uploads der Strom aus, bleiben die Teile im Bucket: in der Dateiliste unsichtbar, aber kostenpflichtig. Lege für den Bucket eine Lifecycle-Regel an, die unvollständige Multipart-Uploads nach 7 Tagen abbricht (AWS S3: `AbortIncompleteMultipartUpload` mit `DaysAfterInitiation: 7`; Backblaze B2: `daysFromStartingToCancelingUnfinishedLargeFiles`). Fertige Sicherungen und ihre Sperre berührt eine solche Regel nicht.
- **Opt-in-Restore-Tests schützen Produktivserver, Plattenplatz & Fremd-DBs:** Wöchentliche Restore-Tests sind standardmäßig **deaktiviert (`restore_test_enabled = false`)**, damit Neuinstallationen niemals unangekündigt `RESTORE` + `DBCC CHECKDB`-Last auf dem Produktivserver auslösen. Ohne dedizierten Standby-Server unter *Ersatzserver* (und ohne ausdrückliches Opt-in über `allow_restore_test_on_source_server = true` unter *Backup-Jobs* / *Einstellungen*) erfolgt ausschließlich eine **Archiv-/SHA-256- und Entschlüsselungsprüfung** — es gibt keinen stillen Fallback auf den Produktivserver. Vor jedem Download und vor `RESTORE` prüft DB2WORM sowohl den benötigten lokalen Staging-Platz als auch die freien SQL-Server-Daten-/Log-Volumes (`RESTORE FILELISTONLY` `Size` + `sys.dm_os_volume_stats` + konfigurierte Reserve), spielt isoliert als **`<db>_RestoreTest`** (bzw. **`*_DB2WORM_Check`** auf dem Warm-Standby) ein, löscht bestehende `<db>_RestoreTest`-DBs nur bei nachgewiesener DB2WORM-Eigentümerschaft (`owned_restore_test_dbs.json` + `DB2WORM_MANAGED_RESTORE_TEST`-Marker) und räumt die temporäre Test-DB direkt danach wieder auf.
- **Optionale Verschlüsselung & Push-Alarme:** `encrypt_archives = true` als Standard (optional abwählbar; 7-Zip AES-256 `-mhe=on` oder ZIP AES-256). **Dein `DB2WORM_7Z_PASSWORD` selbst ist dein Wiederherstellungsschlüssel** — unbedingt außerhalb des Servers sichern. Unterstützt natives **Telegram-Bot-Push** (`[notify.telegram]` + `DB2WORM_TELEGRAM_BOT_TOKEN` im Tresor), **Webhooks**, **Dead-Man's-Switch (`PING_URL`)** und optionales **SMTP** inkl. Live-Test-Buttons. Wenn du das Passwort änderst, bleibt das bisherige als `<KEY>_PREVIOUS_<n>` für vorhandene Backups im Tresor; bewahre beide auch außerhalb des Servers auf.
- **Wiederherstellung erhaltener LOG-Staging-Ordner (`ATTENTION_REQUIRED_LOG_COMMITTED.txt`):** Schlägt `RESTORE VERIFYONLY`, das Lesen von Header/Dateiliste oder `fs::metadata` **nach** einem regulären MS-SQL-`BACKUP LOG` (oder einem Timeout nach Versand) fehl, hat SQL Server den Protokollbereich bereits zur Wiederverwendung freigegeben. DB2WORM bewahrt `<data_dir>/staging/<op>_<db>_<id>/` samt `ATTENTION_REQUIRED_LOG_COMMITTED.txt` und Audit-Ereignis `backup.log_preserved_after_post_backup_failure` bewusst auf und reiht ihn **nicht** automatisch in `pending_uploads` ein (Prüf- oder LSN-Metadaten fehlen). **Vorgehen:** (1) `ATTENTION_REQUIRED_LOG_COMMITTED.txt` und Audit-Log auf Pfad und Fehlerursache prüfen, (2) die `.trn`-Datei manuell mit `RESTORE HEADERONLY` / `RESTORE VERIFYONLY` testen — ist sie intakt, extern sichern oder behalten, bis ein neues `FULL`-Backup erfolgreich ist (Löschen erzeugt sonst eine LSN-Lücke), (3) den Staging-Ordner erst löschen, wenn die `.trn`-Datei extern gesichert oder durch ein verifiziertes `FULL`-Backup abgelöst wurde.
- **Wiederherstellung nach blockiertem `.part`-Schutzschalter (`--override-stuck-part-breaker`):** Um zu verhindern, dass eine zu kurze NAS-WORM-Karenzzeit oder eine Fehlerschleife den unveränderlichen Speicher mit nicht umbenennbaren `.part`-Dateien füllt, stoppt DB2WORM `FULL`- und `DIFF`-Uploads in einen Zielordner ab `>= 3` verbliebenen `.part`-Dateien mit zusammen mindestens `10 GiB` (`CircuitBreakerTripped`); `LOG`-Uploads werden nie blockiert, damit die Log-Kette vollständig bleibt. Sind diese `.part`-Dateien bis zum Ablauf der Sperrfrist physisch WORM-gesperrt und die Ursache wurde behoben (ausreichend freies NAS-Kontingent, stabile Verbindung, WORM-Karenzzeit geprüft), lässt sich ein manueller Lauf gezielt per CLI freigeben: `db2wormd run-once --config db2worm.toml --action <full|diff|log> --override-stuck-part-breaker` (gilt sowohl für `pending_uploads`-Replays als auch für das neue Backup). Vorab immer den freien NAS-Speicher prüfen.
- **Fail-Closed-Schutz beim Warm-Standby (`standby_state.json` & `ONLINE`-Sperre):** Im Modus `no_recovery` / `standby` verweigert DB2WORM automatische `WITH REPLACE`-Neuaufbauten auf **jeder** `ONLINE`-Zieldatenbank (auch ohne gespeicherten Zustand) und bricht ohne Änderung an Datenbank oder Datei ab, sobald `standby_state.json` existiert, aber nicht lesbar oder ungültig ist (z. B. Sperre, fehlende Rechte oder defektes JSON). **Vorgehen:** Rechte prüfen bzw. `<data_dir>/standby_state.json` reparieren/wiederherstellen (inkl. `promoted_at_utc`-Markierungen hochgestufter Datenbanken), erst danach Sync oder Promote erneut starten.
- **Sicherer Live-Job-Abbruch & Point-of-No-Return-Schutz:** Wartende oder laufende Backup-, Restore-Test-, Warm-Standby- und Disaster-Recovery-Jobs lassen sich unter **Backup-Jobs -> Live-Aktivität** (`/backup-jobs`), direkt in der Live-Statusbox der `/setup`-Assistenten oder per `POST /api/jobs/{operation_id}/cancel` sauber abbrechen. Während **Warteschlange (`queued`)**, **WORM-Scan (`reconstructing`)**, **Download (`downloading`)**, **SHA-256-Prüfung (`verifying`)**, **7-Zip-Entpacken (`extracting`)** sowie vorab abbrechbaren `COPY_ONLY`/`DIFF`/PostgreSQL-Backup-Phasen beendet DB2WORM laufende `7z`-Kindprozesse sofort und räumt alle temporären Download-/Staging-Ordner rückstandsfrei auf, ohne Fehlalarme oder `standby_state.json` zu verfälschen. Sobald ein atomarer **Point of No Return** beginnt — reguläres MS-SQL-`BACKUP LOG` (`active_log`), abgeschlossenes reguläres MS-SQL-`FULL` (`committed_regular_full`), WORM-Upload (`uploading`) oder Datenbank-Commit (`restore_committing`: Session-Trennung, `RESTORE DATABASE`, `pg_restore` bzw. `DBCC CHECKDB` + Test-DB-Bereinigung) — wechselt die Oberfläche auf das **Point of No Return**-Badge und `POST /api/jobs/{operation_id}/cancel` antwortet mit `409 Conflict` (`[E_CANCEL_POINT_OF_NO_RETURN]`), damit weder LSN-Ketten noch Zieldatenbanken in einem inkonsistenten Zustand (`RESTORING`) zurückbleiben. Bei Warm-Standby-Tasks wird die Sperre direkt nach dem Commit von **Spur 1** (Standby-Synchronisation) wieder aufgehoben, sodass sich das Staging von **Spur 2** (`DBCC CHECKDB`) vor dem Start der isolierten Prüf-Wiederherstellung (sowie Wildcard-`*`-Tasks zwischen zwei Datenbanken) weiterhin sicher abbrechen lässt, ohne den bereits gespeicherten Standby-Cursor zu beschädigen.
- **Sequenzielle Abarbeitung, sofortige Freigabe der Original-Backup-Datei, Multi-Stream-SMB3, Resume & Live-A/B-Benchmark:** Mehrdatenbank-Jobs sichern immer **eine Datenbank vollständig nach der anderen** (Backup → 7-Zip/ZIP/LZLab → Integritätsprüfung + SHA-256 → WORM-Upload → Remote-Prüfung → Aufräumen → nächste DB). Sobald Archivierung, Integritätsprüfung, SHA-256-Hashing und (bei geschützten Commits) das `pending_uploads`-Journal gesichert sind, **löscht DB2WORM die rohe Originaldatei (`.bak`/`.trn`/`.dump` + Sidecars) sofort noch vor dem WORM-Upload**, sodass während langsamer Netzwerk-Uploads nur das kompakte Archiv lokalen Plattenplatz belegt. SMB3-Uploads nutzen **Adaptives Large-MTU (`64 KiB`-Warmup → 5-s-Credit-Probe → `256 KiB–1 MiB`, `<= 16 MiB`-Fenster, `credits_backlog = 256`, `120 s` Timeout)**, **Multi-Core-Write-Worker**, **Multi-Stream-SMB3 (`storage.smb_parallel_streams = 1..=4`, Standard `2` ab `8 MiB`)**, Leaf-First-`ensure_dir` sowie **automatisches `.part`-Resume** (`3×` Reconnect mit byte-exakter 64-KiB-Tail-Prüfung). Während Uploads oder Remote-Prüfungen laufen (inklusive `pending_uploads`-Replays), zeigen **Dashboard** und **Backup-Jobs -> Live-Aktivität** eine barrierefreie `<progress>`-Leiste mit übertragenen Bytes, Prozentwert, rollendem Durchsatz (`MB/s` + `Mbit/s`), ETA, **Tailscale `Direct`- vs. `DERP-Relay`-Erkennung** (auch in `db2wormd doctor`) sowie einem automatischen **Stockend (`>= 30 s`)**-Hinweis. Unter **Einstellungen -> Zielspeicher & Netzwerk** lassen sich `storage.smb_parallel_streams`, `storage.smb_adaptive_large_mtu`, `storage.smb_transport_encryption = "auto_in_tailscale"` (abgesichert durch `tailscale_strict` + direkte Tailscale-IP) und `storage.remote_verify_mode = "size_and_manifest_only"` (empfohlen mit lokalem NAS-`db2worm-watch`; S3 prüft SHA-256 stets serverseitig) konfigurieren sowie ein integrierter **A/B-Upload-Speed-Benchmark** (`16 / 32 / 64 MiB` nicht-komprimierbare `.part`-Testdateien mit sofortiger Löschung ohne WORM-Lock) starten, der `64 KiB × 1` direkt gegen `Large-MTU × N` Streams auf dem gespeicherten Ziel vergleicht.
- **Zweite Kopie in einem Ordner des Servers:** Ein Job kann jede Sicherung zusätzlich in einen Ordner schreiben, zum Beispiel auf eine USB-Platte oder in den OneDrive-Ordner. Die Kopie entsteht während des Hochladens und auch dann, wenn das NAS nicht erreichbar ist; ihre SHA-256-Summe wird geprüft. Schlägt die Kopie fehl, gibt es eine Benachrichtigung. **Zusätzliche Kopien aufbewahren (Tage)** (`local_copy_retention_days`) löscht ältere Kopien nach einer Voll- oder DIFF-Sicherung, aber nie eine, die eine neuere Sicherung noch braucht; ohne Angabe wird nichts gelöscht. Dieser Ordner hat keinen Löschschutz und ersetzt den WORM-Speicher deshalb nicht. Für einen Cloud-Ordner sollte die Verschlüsselung eingeschaltet sein.
  - **Weitere Einstellungen:** DIFF- und LOG-Kopien kürzer aufbewahren, den Platz begrenzen (GB), nur bestimmte Sicherungsarten kopieren, jede Kopie nach dem Schreiben noch einmal prüfen oder den Ordner nur nutzen, wenn das Hochladen scheitert. **Ordner testen und Löschvorschau zeigen** zeigt vorher, was gelöscht würde.
- **Platzbedarf vor der Sicherung:** Das Job-Formular zeigt, wie viel Arbeitsplatz eine Vollsicherung auf dem Server braucht und wie viel die zusätzlichen Kopien belegen werden. Übersicht und `doctor` warnen vor einer Vollsicherung, die wegen Platzmangels abgebrochen würde.
- **Erinnerung an fehlende Restore-Tests:** Die Übersicht nennt Datenbanken, die noch nie oder seit mehr als 35 Tagen nicht zur Probe wiederhergestellt wurden, und zeigt, wie lange der letzte Test gedauert hat. Wer auf einem anderen Server testet, setzt im Job den Haken **Diese Sicherungen werden auf einem anderen Server getestet**.
- **Bereinigtes Support- & Diagnose-Paket (Web-UI & CLI):** Lade eine lesbare JSON-Diagnosedatei (`1–30` Tage, Standard `7` Tage) unter **Einstellungen -> Diagnose- & Support-Paket**, über die Toolbar im **Verlauf** (`GET /api/diagnostics/support-bundle?days=7`) oder per Konsole mit `sudo db2worm support` (Linux) oder `db2wormd support-bundle --config db2worm.toml --days 7 --output db2worm-support.json` herunter. Enthält Systeminfos, bereinigte Konfiguration, Secret-Präsenzliste (niemals Werte), Live-`doctor`-Prüfungen, Daemon-Status, Backup-/Restore-/Standby-/Benchmark-Historie, Audit-Events und Service-/Ringbuffer-Logs — Passwörter, Tresor-Werte, Bot-Tokens, Auth-Header und Webhook-URLs werden entfernt, echte IPs (`IP_1`, `TS_IP_1`), Hostnamen (`HOST_1`), UNC-Freigaben (`SHARE_1`), Benutzer (`USER_1`), E-Mails (`EMAIL_1`) und Datenbanknamen (`DB_1`) konsistent pseudonymisiert.
- **Schritte und Serverlast je Lauf:** Der **Verlauf** zeigt, wie lange jeder Schritt einer Sicherung, einer Wiederherstellung, eines Hotspare-Laufs, einer Übernahme, eines Restore-Tests oder eines Benchmarks gedauert hat. Ein Klick auf einen Lauf zeigt seine Schritte über dem Verlauf von CPU, RAM, Festplatte und Netzwerk, auch während der Lauf noch aktiv ist. Beim Wiederherstellen und bei `DBCC CHECKDB` steht dort auch, was der SQL Server gerade tut, wie weit er ist und wie lange es noch dauert; die Anmeldung braucht dafür `VIEW SERVER STATE`. PostgreSQL meldet nicht, wie weit eine Wiederherstellung ist. Auch die Löschschutz-Prüfung, der Test-Upload, der LZLab-Selbsttest und der Wechsel zum Produktivbetrieb werden aufgezeichnet, ebenso die Befehle `run-once` und `run-standby`; `archive-wal` erst ab 10 Sekunden, auch wenn es fehlschlägt. Nicht aufgezeichnet werden geänderte Einstellungen und kurze Verbindungstests, die Befehle `benchmark-compression`, `benchmark-upload`, `test-storage` und `recommend-lzlab` sowie die Programme `db2worm-restore` und `db2worm-watch`. Gemessen wird der Server, auf dem DB2WORM läuft; die Last eines entfernten Datenbankservers ist nicht enthalten.
- **Offline-Notfallblatt, Recovery-Key-Verifier, Prometheus `/metrics` & Backup-Ketten-/WORM-Sperrfrist-Übersicht:** Exportiere ein druckbares HTML5- oder Markdown-Notfallblatt ohne Klartext-Passwörter (mit 12-stelligen SHA-256-Key-Check-Fingerprints, exakten WORM-Sperrfristen je Datenbank, S3-CA-Zertifikats-Hinweisen, PostgreSQL-PITR-Anleitung für `restore-pitr.{sh,ps1}` und fertigen `db2worm-restore prepare`-Befehlen) per `db2wormd recovery-sheet --config db2worm.toml --lang de --format html --output notfallblatt.html` oder direkt auf `/restore` & `/history` (`/export/recovery-sheet.{html,md}`). Prüfe dein extern im Passwortmanager gesichertes Archiv-Passwort (`DB2WORM_7Z_PASSWORD`) direkt in **Einstellungen** oder **Assistent 1** rein im Arbeitsspeicher gegen den aktiven Tresorschlüssel (`POST /api/secrets/verify-fingerprint`, ohne Logging/Persistenz). Über `GET /metrics` (geschützt durch den bestehenden Loopback-/`DB2WORM_ADMIN_TOKEN`-Schutz) liefert `db2wormd` schreibgeschützte Prometheus-/OpenMetrics-Metriken (`db2worm_up`, Speicherbelegung/Quota, RPO-Lag, `db2worm_database_worm_lock_until_timestamp_seconds`, Restore-Tests, Standby-CHECKDB sowie optionalen NAS-/S3-Watcher-Status inkl. Problem- und WORM-Archiv-Zähler). Auf `/restore` zeigt die Ketten-Übersicht alle FULL-Generationen mit DIFF/LOG-Anzahl, Speicheranteil, LSN-Lückenprüfung und exaktem objektbezogenem Ablaufdatum der WORM-Sperrfrist.
- **Automatischer `db2worm.toml`-Konfigurationsverlauf & 1-Klick-Rollback:** Vor jeder Speicherung über die Weboberfläche sichert DB2WORM automatisch bis zu 10 validierte Stände von `db2worm.toml` unter `<data_dir>/config_history/` (restriktive Dateirechte, ohne Klartext-Passwörter) mit bereinigter Diff-Vorschau und umkehrbarem 1-Klick-Rollback unter **Einstellungen -> Konfigurationsverlauf** sowie Notfall-CLI-Befehlen (`db2wormd config history`, `db2wormd config rollback [--id <id>]`), die selbst bei einer manuell beschädigten `db2worm.toml` funktionieren.
- **PostgreSQL Atomarer Hotspare-Swap (`amcheck`) & Opt-in Physisches `pg_basebackup` + WAL-PITR:** PostgreSQL-Hotspare-Aufgaben spielen logische `pg_dump`-Backups zuerst in eine isolierte Staging-DB (`<target>_db2worm_stage`) ein, prüfen Integrität (`pg_restore --exit-on-error` + `pg_class` + optionales `amcheck` `bt_index_check`) und schalten erst danach per atomarem `ALTER DATABASE RENAME` um — schlägt ein Restore fehl, bleibt der aktive Hotspare unterbrechungsfrei online. Wer kontinuierliche, sekundengenaue Cluster-Wiederherstellung benötigt (neben dem Standard `pg_backup_mode = "logical_dump"`), wählt direkt in **Backup-Jobs** (`/backup-jobs`) oder **Setup-Assistent 1** (`/setup`) **Physisches PITR (`pg_backup_mode = "physical_base_and_wal"`)**: Nach einem Failover beim Task **Notfall-Failover** drücken: Danach fasst keine Synchronisation die Datenbank mehr an. Eine Synchronisation weigert sich außerdem, einen beschriebenen Mirror oder eine nicht von DB2WORM angelegte Datenbank zu ersetzen.
  - **Voraussetzungen & Fail-Fast-Prüfung:** Führt `pg_basebackup --format=tar --wal-method=stream --manifest-checksums=SHA256` mit einer `LOGIN REPLICATION` + `pg_read_all_stats`-Rolle aus (kein `SUPERUSER`). Da physische Backups den gesamten Cluster unter einem Zeitachsen-Label sichern, prüft DB2WORM Fail-Fast auf `selection_mode = "selected"` mit **genau 1 Cluster-Namen** (z. B. `pg_cluster`) sowie einem Multi-File-Archivformat (`7-Zip` oder `ZIP`; Einzeldatei-`None`/`LZLab` sowie MS-SQL-Ziele werden abgelehnt).
  - **Kontinuierliche WAL-Archivierung (`archive-wal`):** Kopiere das live generierte `postgresql.conf`-Snippet (`wal_level = replica`, `archive_mode = on`, `archive_command = 'db2wormd archive-wal --config ... --wal-path "%p" --wal-file "%f" --database pg_cluster'`) aus `/backup-jobs` oder `/setup`. `archive-wal` erkennt einzelne physische PostgreSQL-Cluster automatisch aus `[[jobs]]` (bricht bei mehreren physischen Jobs ohne `--database` Fail-Closed ab), übernimmt `subfolder_per_database` und LZLab-`.lzf`-`recovery_parity_k` des Jobs, respektiert `DB2WORM_PG_BIN_DIR` und nutzt bei Versionsabweichungen automatisch installierte Debian/RHEL-`pg_waldump`-Binaries für Commit-Zeitstempel.
  - **Zweistufige Bare-Metal-Wiederherstellung (`restore-pitr.{sh,ps1}`):** `/restore` und Assistent 3 unterstützen sekundengenaue `STOPAT`-Auswahl über WAL-Commit-Grenzen hinweg und erzeugen ein zweistufiges Runbook: Schritt 1 lädt, entschlüsselt und prüft das Paket über `db2worm-restore ... prepare --engine postgres --database pg_cluster [--stop-at <UTC>] --output-dir ./restore-kit`, löst kanonische absolute `wal_archive`-Pfade auf und erkennt alle benutzerdefinierten `<oid>.tar`-Tablespaces automatisch; Schritt 2 setzt `PGDATA` (unter Windows `$env:PGDATA`) explizit auf einen **noch nicht existierenden** Zielpfad (das Skript legt ihn selbst an und lehnt bestehende Ordner ab) und führt `./restore-kit/restore-pitr.sh` (bzw. `.\restore-kit\restore-pitr.ps1` unter Windows) aus.
  - **Wiederhergestellte Kopien archivieren nicht:** Das PITR-Kit setzt `archive_mode = 'off'`, damit ein wiederhergestellter Cluster nie in das WAL-Archiv des Originals schreibt. Bevor er produktiv wird: als eigene DB2WORM-Quelle anlegen, `archive_mode = 'on'` setzen, PostgreSQL neu starten und ein neues `pg_basebackup`-FULL ausführen. Unter Debian/Ubuntu vorher `postgresql.conf` und `pg_hba.conf` aus `/etc/postgresql` in das wiederhergestellte `PGDATA` kopieren.
  - **Klare Grenzen bei Restore-Tests & Warm-Standby:** Automatisierte `RestoreTest`-Läufe für physisches PITR laden, entschlüsseln und verifizieren das gesamte Recovery-Kit (`base.tar`, WAL-Segmente, History-Dateien, `recovery.signal`, `postgresql.auto.conf.pitr`, Tablespaces), starten jedoch keinen eigenen PostgreSQL-Cluster automatisch (transparent als reine Kit-Verifizierung ohne `checkdb_passed` ausgewiesen). Einzeldatenbank-Warm-Standby und In-Place-Einzel-DB-Restore gelten ausschließlich für logische `pg_dump`-Backups; bei physischen PITR-Zielen melden sie klar den zweistufigen `db2worm-restore prepare` + `restore-pitr.{sh,ps1}`-Weg.
- **Mitgeliefertes LZLab 0.9.7 (`.lzl`-Archive & Reparaturdaten):** Jedes Paket enthält LZLab. Es muss nichts installiert oder freigeschaltet werden: Ein Backup-Job wählt das Archivformat `LZLab (.lzl)` oder zusätzliche Reparaturdaten. MSI und ZIP enthalten `lzlab.exe` neben den anderen Programmen, `install.sh` legt es unter `/usr/local/lib/db2worm` ab. Der Hotspare-Server braucht nur dasselbe DB2WORM-Paket. Er holt die `.lzl`-Archive vom WORM-Speicher, repariert Schäden, entpackt, stellt wieder her und führt `DBCC CHECKDB` aus. Vor der Nutzung prüft DB2WORM den Versionsvertrag des Programms und dessen `self-test`. Eine eigene Kopie (`0.7.2`–`0.7.5`, `0.9.0`, `0.9.3`, `0.9.4`, `0.9.6` oder `0.9.7`) lässt sich unter **Einstellungen -> LZLab** mit optionalem SHA-256-Pin eintragen. Optionale `[lzlab]`-Grenzen: `max_memory_mib`, `audit_threads` (`1..=6`, leer = automatisch nach CPU-Kernen) und `decode_threads` (`1..=8`).
  - **Dauerhafte Prüfung der Zuverlässigkeit:** LZLab entpackt jedes neue Archiv zur Probe vollständig und vergleicht es mit dem Backup. Danach öffnet DB2WORM das Archiv in einem neuen Prozess mit dem Archiv-Passwort noch einmal und vergleicht den Inhalt mit der Backup-Datei: bis 64 MiB vollständig, darüber an acht Stellen zu je 8 MiB. Erst dann wird die Original-Datei gelöscht und das Archiv hochgeladen. Einmal am Tag und nach jedem Wechsel des Programms packt, beschädigt, repariert und entpackt der Dienst Testdaten mit den Einstellungen deiner Jobs und entpackt Archive aller LZLab-Versionen, die seit `1.0.0-rc.26` mitgeliefert wurden. Eine fehlgeschlagene Prüfung, ein beschädigtes und ein repariertes Archiv lösen einen Alarm aus und stehen in der Übersicht. Archive, die niemand liest, liest nur `db2worm-watch` mit Prüfsummen-Kontrolle erneut.
  1. **`.lzf`-Reparaturparität für verschlüsselte Archive :** Erzeugt ein `LZRF01`-Paritäts-Sidecar (`K ∈ {8, 16, 32, 64}`, Standard `32` ≈ `~6,4 %` Overhead) neben bestehenden AES-256-verschlüsselten `.7z`/`.zip`- (oder nativen) Backups, ohne das Archiv zu verändern oder ein Passwort an `lzlab` zu übergeben. Intakte `.7z`-Dateien bleiben 100 % eigenständig mit 7-Zip wiederherstellbar; schlägt beim Restore-Test, Warm-Standby, Disaster Recovery oder `db2worm-restore prepare` die Prüfung eines beschädigten oder abgeschnittenen Archivs fehl, repariert DB2WORM es automatisch per `lzlab repair-file` (mit vertrauenswürdigem Archiv-SHA-256 hinter `--`) und verifiziert den SHA-256 erneut unabhängig in Rust. Für Offline-Triage und Reparatur stehen `db2worm-restore assess --archive <datei> [--manifest <datei>.manifest.json] [--json]` (nur lesende Schadensbewertung per `assess`/`assess-file`) und `db2worm-restore repair --archive <datei> --output <repariert> [--manifest <datei>.manifest.json]` bereit (liest `archive_sha256` und den Sidecar-Dateinamen automatisch aus `--manifest` bzw. einer benachbarten `<archiv>.manifest.json`, wenn `--expected-sha256`/`--sidecar` weggelassen werden).
  2. **`.lzl + .lzr` Zstd 2 / Adaptive / Hybrid / Zstd Fast 1 / LZ4-Container + Parität & Kalibrierung:** Packt Backups wahlweise mit **Zstandard** (Standard `Stufe 2`, optimal auf WAN-Strecken `< 320 Mbit/s` mit kleinstem WORM-Speicherbedarf), **Zstd Fast 1** (schnellste Ende-zu-Ende-Laufzeit im schnellen LAN/1-Gbit bei kleinerem Archiv als LZ4) oder **LZ4** (minimale CPU-Last / schnellstes reines Packen bei hoher Bandbreite) samt Profilen `compact` / `lean` / `adaptive` (`0.7.3+`, Zstd 2 mit `HashLog(17)` für große SQL-Daten) / `hybrid` (`0.7.5+`, adaptiver Zstd-2-+LZ4-Blockmodus; erfordert Zstd Stufe `2` und LZ4-Decodiermethoden) / `ratio` (`Zstd` only) / `plain` und `utf16` (`0.9.0+`, bei SQL Server oft kleiner; auch die Wiederherstellung braucht LZLab 0.9.0), Fail-Fast-`plan`-Vorabprüfung, gekoppelter Parität (`LZLR01`, verschlüsselt `LZLR02`) (`pack-verified` / `pack-stream` für Streams bekannter Länge / `audit --source-sha256 ... --` / `assess` inkl. `blocks_ok` / `unpack-verified --decode-threads` / `repair --archive-sha256 ... --`), optionaler Host-Kalibrierung (`db2wormd recommend-lzlab` bzw. **Einstellungen -> LZLab Kalibrierung (`recommend --tune-resources`)**) und fähigkeitsabhängigem Vergleich gegen 7-Zip & ZIP im **Kompressions-Benchmark & Historie**. Mit `encrypt = true` ist das Archiv verschlüsselt (`LZLAB02`): AES-256-GCM je 4-MiB-Block (auf Prozessoren ohne AES-Befehle automatisch XChaCha20-Poly1305), ein zufälliger Schlüssel je Archiv, Argon2id für das Passwort aus `password_env`. Es gilt derselbe Wiederherstellungsschlüssel wie für 7-Zip. Prüfen und Reparieren gehen ohne Passwort. Nötig ist LZLab ab 0.9.0, und **Hotspare-, Restore- und Watcher-Rechner brauchen diese DB2WORM-Version, bevor das erste verschlüsselte `.lzl`-Backup entsteht**: Ältere Versionen lehnen das Manifest ab. Das LZLab-Format hat noch keine externe Krypto-Prüfung. Wer darauf angewiesen ist, bleibt bei 7-Zip mit `.lzf`-Reparaturdaten.
  3. **Atomarer WORM-Upload, Watcher-Audit & Retention:** Sidecars werden atomar *vor* `.manifest.json` (Schema V2, 100 % abwärtskompatibel zu V1) hochgeladen, in den SQLite-Katalog-Summen sowie der WORM-Sperrspeicher-Prognose mitgezählt, von `db2worm-watch` geprüft (inkl. WORM-Sperrprüfung bei `--require-worm-locked`, Reparaturhinweis bei korrupten Archiven sowie konfigurierbaren Schwellenwerten `--min-server-free-gb`, `--scrub-ttl-hours`, `--scrub-max-age-hours`, `--worm-lock-grace-minutes`, `--diff-daytime-start-hour`, `--diff-daytime-end-hour` bzw. `DB2WORM_*`-Umgebungsvariablen) und von der Retention zusammen mit abgelaufenen Archiven bereinigt.

### Beta-Funktionen

Eine Funktion mit der Kennzeichnung **Beta** ist eingebaut und automatisch getestet, aber noch nicht voll unterstützt. Sie lief bisher kaum oder gar nicht auf echten Systemen, und ihre Einstellungen können sich noch ändern. Prüfe sie mit einem Test, bevor du dich auf sie verlässt, und behalte bis dahin deine bewährte Einrichtung. Melde Probleme bitte als GitHub-Issue. Derzeit in der Beta:

- **Alle Server (`/servers`):** Hauptserver, Ersatzserver und Wächter auf einer Seite, mit Alarm, wenn sich einer nicht mehr meldet. Öffne die Seite auf dem Ersatzserver. Die Server verbinden sich weiterhin nie miteinander: Der Hauptserver wird an seinen Sicherungen im Speicher erkannt, der Wächter an seiner Berichtsdatei (`watcher_status_path`). Der Alarm kommt, wenn eine erwartete Sicherung ausbleibt oder drei Tage lang kein Bericht des Wächters eintrifft. Fällt der Ersatzserver selbst aus, merkt das nur ein externer Ping-Dienst: Trage dessen Adresse auf dem Ersatzserver unter **Einstellungen -> Benachrichtigungen** ein. Sie wird nach jeder Übertragung ohne offenen Alarm aufgerufen.
- **Alarme an Microsoft Teams, Slack und Discord:** Trage den Webhook-Link des Kanals unter *Einstellungen → Alarme aufs Handy oder in den Chat* oder im Einrichtungsassistenten ein. DB2WORM erkennt den Dienst am Link und schickt das passende Format; `db2worm-watch` macht das mit `DB2WORM_WEBHOOK_URL` genauso. Teams braucht einen Link aus der App *Workflows* (Vorlage „Senden von Webhookwarnungen an einen Kanal“), weil Microsoft Links mit `webhook.office.com` im Mai 2026 abgeschaltet hat. Teams bestätigt nur den Empfang, sieh deshalb einmal im Kanal nach, ob die Testnachricht angekommen ist. Ein Workflow gehört der Person, die ihn angelegt hat; trage einen zweiten Besitzer ein, damit die Alarme nicht enden, wenn sie das Unternehmen verlässt. Geprüft gegen die dokumentierten Formate, noch nicht mit echten Kanälen.
- **Dateien und Ordner:** Sichere Bilder, Belege oder Ordner mit Einstellungen des Servers in denselben Speicher wie die Datenbanken, mit derselben Verschlüsselung, Prüfung und Aufbewahrung. Öffne *Backup-Jobs → Dateien und Ordner* und trage die Ordner und eine Uhrzeit ein. Nach einer Vollsicherung kommen nur noch neue und geänderte Dateien dazu; alle 30 Tage (einstellbar) entsteht eine neue Vollsicherung. *Dateien zurückholen* auf derselben Seite legt alle Dateien oder nur eine Datei oder einen Ordner in einen neuen Ordner und ändert nie vorhandene Dateien. Ohne den alten Server: `db2worm-restore --local-dir /mnt/worm-nas files` listet die Sicherungen auf, `files --job <name> --output-dir <neuer Ordner>` holt sie zurück; mit `--only <pfad>` nur einen Teil und mit `--until <UTC>` einen früheren Stand. **Aktualisiere vor der ersten Dateisicherung `db2worm-watch` und `db2worm-restore` auf deinen anderen Rechnern**, denn ältere Versionen melden deren Manifest als ungültig.
  - **Rechte unter Linux:** Der Dienst läuft als Benutzer `db2worm` und braucht Leserechte: `sudo setfacl -R -m u:db2worm:rX,d:u:db2worm:rX <ordner>` (der zweite Teil gilt für Dateien, die später entstehen). Lässt sich etwas nicht lesen, wird der Rest trotzdem gesichert und du bekommst einen Alarm mit dem Pfad. Zurückgeholte Dateien liegen unter `<data_dir>/restored-files`; ein anderes Ziel gibst du mit `ReadWritePaths=` im systemd-Dienst frei. Ordner unter `/tmp` sieht der Dienst nicht.
  - **Geöffnete Dateien unter Windows:** DB2WORM liest die Dateien aus einem Schnappschuss des Laufwerks (Volumenschattenkopie). So sind auch Dateien dabei, die ein anderes Programm sperrt, alle im Stand desselben Augenblicks. Der Schnappschuss wird gleich nach dem Lesen entfernt. SQL Server ist daran nicht beteiligt, seine Backup-Kette bleibt also, wie sie ist. Netzlaufwerke und Laufwerke mit FAT oder exFAT haben keine Schnappschüsse; dort wird eine gesperrte Datei mit einem Alarm übersprungen.
  - **SQLite-Datenbanken** dürfen in den Ordnern liegen, auch während ein Programm sie benutzt. Unter Windows kommen sie aus dem Schnappschuss, zusammen mit ihren Journal-Dateien (`-wal`, `-journal`). Unter Linux und auf Netzlaufwerken macht SQLite selbst die Kopie, das Journal ist darin schon enthalten. Kann SQLite eine Datenbank nicht kopieren, wird sie so gesichert, wie sie ist, und du bekommst einen Alarm.
  - **FILESTREAM-Daten von SQL Server** brauchen keinen Ordner-Job: Sie sind in jedem normalen Backup der Datenbank enthalten.
  - **Zweite Kopie:** Unter *Weitere Optionen* trägst du einen Ordner ein, zum Beispiel auf einem USB-Laufwerk oder in OneDrive, und wie viele Tage die Kopien bleiben. Ein neuer Ordner bekommt auch die Vollsicherung, auf der die nächsten Änderungen aufbauen. In der Cloud nur verschlüsselt ablegen. Fällt der Speicher aus, holst du die Dateien von dort zurück: `db2worm-restore --local-dir <ordner> --subdir "" files`. Ist der Speicher schon beim Start der Sicherung nicht erreichbar, entsteht keine Kopie.
  - **Grenzen:** Nicht für die Dateien von SQL Server oder PostgreSQL verwenden. Unter Windows wird eine Datei, die ein Programm gerade zum Schreiben geöffnet hat, bei jeder Sicherung erneut gespeichert, weil Windows ihr Datum erst später ändert. Änderungen werden an Größe und Datum erkannt, unter Linux auch an den Zugriffsrechten (`chmod`). Besitzer und Zugriffsrechte (ACLs) werden nicht wiederhergestellt, unter Windows auch keine Verknüpfungen des Dateisystems (Links). Während der Sicherung braucht der Server freien Platz für die Dateien und das Archiv. Dateisicherungen laufen nicht gleichzeitig mit einer Voll- oder Differenzsicherung einer Datenbank und zählen nicht in der Speicherprognose. `db2worm-watch` prüft ihre Archive, ihr Alter aber nur, wenn du den Job als erforderlich einträgst. Getestet unter Linux und automatisch auf Windows Server.
- **SFTP als Speicherziel:** Backups können auf jeden Server gehen, der SFTP anbietet, zum Beispiel auf gemieteten Speicher. **Dateien dort sind nicht gegen Löschen geschützt:** Wer die Zugangsdaten kennt, auch ein Angreifer auf dem Backup-Server, kann sie löschen. Besser ist ein WORM-NAS oder S3 Object Lock. Wenn du SFTP nutzt, lass deinen Anbieter regelmäßig Snapshots anlegen, die dieser Zugang nicht löschen kann. Die Übersicht zeigt solche Backups deshalb als „Nicht geschützt“.
  - **Einrichten:** Wähle unter **Einstellungen** oder in einem Assistenten **SFTP (Beta)**, trage Server, Benutzer und Ordner ein und lies den Serverschlüssel. Vergleiche ihn mit dem Fingerabdruck, den dein Anbieter veröffentlicht, und übernimm ihn. Bis dahin werden keine Zugangsdaten gesendet, und auch dann nicht, wenn der Server einen anderen Schlüssel zeigt.
  - **Anmeldung:** Passwort oder privater Schlüssel vom Typ Ed25519 oder ECDSA (`ssh-keygen -t ed25519`). RSA-Schlüssel werden nicht unterstützt. Die Geheimnisse liegen im Tresor als `DB2WORM_SFTP_PASSWORD` (auch das Passwort eines geschützten Schlüssels) und `DB2WORM_SFTP_PRIVATE_KEY`.
  - **Hochladen:** Unterbrochene Uploads gehen dort weiter, wo sie aufgehört haben. Nach jedem Upload wird das Archiv zurückgelesen und mit seiner SHA-256-Prüfsumme verglichen.
  - **Wiederherstellen:** Die Seite zum Wiederherstellen, der Notfall-Assistent, der Standby-Server und das portable Programm lesen von SFTP: `db2worm-restore --sftp-host sftp.example.com --sftp-user backup --sftp-path /backups --sftp-host-key SHA256:... --sftp-key-file id_ed25519 scan`.
  - **Noch nicht enthalten:** `db2worm-watch` kann ein SFTP-Ziel nicht prüfen. Starte es auf dem SFTP-Server selbst, wenn du dort an die Dateien kommst.

---

## Interaktives Dev- & QA-Labor (`db2worm-lab`)

Du möchtest jede Ansicht der echten Weboberfläche durchtesten, LSN-Lücken simulieren, `DBCC CHECKDB`-Korruptionsalarme auslösen, ausgehende Webhook-/Dead-Man's-Switch-Payloads live prüfen oder den Tresor-Login testen — **ohne SQL Server, PostgreSQL oder ein WORM-NAS aufzusetzen**?

Starte das eigenständige Entwickler-Labor (**bewusst nicht in Produktions-MSI/ZIP/TAR.GZ-Releases enthalten**, damit Produktiv-Binaries maximal schlank bleiben):

```bash
cargo run -p db2worm-lab -- --scenario healthy-backup --lang de
# Lab-Steuerpult & Benachrichtigungs-Sink : http://127.0.0.1:8744/
# Echte DB2WORM-Weboberfläche             : http://127.0.0.1:8743/
```

<p align="center">
  <img src="docs/assets/ui-dev-lab.png" alt="DB2WORM Interaktives Dev- und QA-Labor Steuerpult mit Live-Notification-Sink" width="100%" />
</p>

- **Browsertests:** `tests/ui/test_web_ui.py` startet diese Szenarien und prüft Ampel, Assistenten, Einstellungen und Anmeldung in Chrome, in beiden Sprachen und in Handybreite. Die CI führt sie bei jeder Änderung aus.
- **9 Ein-Klick-Szenario-Presets:** `fresh-install`, `healthy-backup` (inkl. vorbereiteter `config_history/`, S3-/NAS-`watcher_status.json`, exakter + Legacy-`~`-WORM-Sperrketten sowie Demo-Archivpasswort-Hinweis für den Recovery-Key-Verifier), `broken-chain-alert`, `hotspare-standby`, `disaster-recovery`, `remote-auth-login`, `multi-server-enterprise`, `windows-prod-safe-onboarding` (sicherer `TEST`-Modus mit `COPY_ONLY FULL` für einen produktiven Windows SQL Server auf schreibgeschütztem WORM-Speicher) und `pg-physical-pitr` (clusterweites PostgreSQL-17-`pg_basebackup` + lückenlose WAL-Segmente + `.backup`-History zum Live-Testen von `STOPAT`, `archive_command`, Notfallblatt & `/metrics`; live in isolierten Temp-Sandboxen ohne Neustart umschaltbar).
- **Live-Event-Simulatoren & Sink:** Injiziert konsistente `FULL`/`DIFF`/`LOG`-Archive, LSN-Sprünge, schreibgeschützte WORM-`.7z.part`-Dateien, `CHECKDB`-PASS/FAIL-Tests, Warm-Standby-Zustände, simulierte Live-Übertragungen (`direct` / `derp` / `stalled` / `download` mit echtem Fortschrittsbalken, Transport-Badges & Abbruch) und echte `db2worm-notify`-Alarme in einen Live-Webhook-/Telegram-/DMS-Inspektor samt live gerenderter `db2wormd status`-Ausgabe (`en`/`de`) und vorbelegter Upload-Benchmark-Historie.

---

## Workspace-Aufbau (`12` Crates, `3` Produktions-Binaries)

| Binary / Crate | Aufgabe | Im Release enthalten? |
|---|---|---|
| **`db2wormd`** (`crates/db2worm-daemon`) | Hintergrunddienst für Backups & Warm-Standby, eingebettete Web-UI (`Askama + vanilla JS`), verschlüsselter Geheimnistresor, manueller Ed25519+SHA-256-Updater, `doctor`, `status`, `auth`, `config`, `archive-wal`, `test-storage`, `benchmark-compression`, `benchmark-upload`, `support-bundle`, `recovery-sheet`, `run-once`, `run-standby` | **Ja** |
| **`db2worm-watch`** (`crates/db2worm-watch`) | Unabhängiger NAS- & HTTPS-S3-Object-Lock-Wächter (SHA-256-Bit-Rot-Cache, Live-Hardware-/S3-Compliance-WORM-Sperrprüfung, MS-SQL-LSN-Audit, deduplizierte Alarme & Dead-Man's-Switch) | **Ja** |
| **`db2worm-restore`** (`crates/db2worm-restore`) | Portables Zero-SQLite-Notfall-CLI (`scan`, `prepare`, `repair`, `assess`) direkt gegen Lokal/USB, SMB3 oder S3 Object Lock | **Ja** |
| **`db2worm-lab`** (`crates/db2worm-lab`) | Interaktives lokales Dev- & QA-Labor (9 Presets inkl. `pg-physical-pitr`, Live-Transfer-/Event-Injektoren, Notification-Sink) | Nein (nur Dev/QA) |
| **8 Kern-Bibliotheken** | `db2worm-core`, `db2worm-archiver`, `db2worm-tailscale`, `db2worm-storage`, `db2worm-db-mssql`, `db2worm-db-postgres`, `db2worm-catalog`, `db2worm-notify` | In Produktions-Binaries gelinkt |

### Aus dem Quellcode bauen & testen

```bash
# 1. Formatierung, striktes Clippy (-D warnings, #![forbid(unsafe_code)]) & alle Tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Portables Zero-SQLite-Notfall-Restore
db2worm-restore --local-dir /mnt/worm-nas scan
db2worm-restore --local-dir /mnt/worm-nas prepare --database eazybusiness --output-dir /srv/restore-kit
# Archiv-Passwort irgendwann geändert? Das aktuelle und das frühere übergeben, jedes in einer eigenen Datei
db2worm-restore --local-dir /mnt/worm-nas prepare --database eazybusiness --output-dir /srv/restore-kit \
  --archive-password-file aktuell.txt --archive-password-file frueher.txt

# 3. Multi-System-Docker-Integrationsstack (MS SQL 2022 + PostgreSQL 17 + Samba SMB3 + db2worm-watch)
# Siehe docker/README.md und docker/docker-compose.test.yml
```

- **Automatisierte CI-Qualitätsmatrix (`.github/workflows/ci.yml`):** Pfad-/Crate-Erkennung, Cross-Platform-Builds & Tests (`ubuntu-latest` + `windows-latest`), isolierte Crate-Checks (`cargo check --locked`), **`>= 95 %` Zeilen-Testabdeckung** (`cargo-llvm-cov`) und **parallele geshardete `cargo-mutants`-Suites** über alle kritischen Crates mit **0 überlebenden Mutanten**. Die **CodeQL**-Sicherheitsanalyse läuft über das GitHub-Standard-Setup.
- **Automatisierte Releases (`.github/workflows/prepare-release.yml` → `.github/workflows/release.yml`):** `prepare-release.yml` (`bump=rc|patch|minor|major`) erstellt den Versions-PR; nach dem Merge baut `release.yml` automatisch und veröffentlicht nur, wenn auch der volle CI-Lauf dieses Commits grün ist: Windows-MSI + Portable-ZIP, Linux-TAR.GZ (jeweils mit beim Build SHA-256-verifiziertem 7-Zip `26.06`), 5 Live-Integrations-Gates inkl. echtem TLS-S3-Object-Lock-Compliance-WORM, `SHA256SUMS.txt` sowie die detached Ed25519-Signatur (`SHA256SUMS.txt.sig`), die der Updater Fail-Closed prüft.
- **Optionale `db2worm-watch`-Anzeige (`watcher_status_path`):** Wenn du den optionalen `db2worm-watch`-Wächter einsetzt und `watcher_status.json` in `<data_dir>/watcher_status.json` ablegst (oder `watcher_status_path = "/pfad/zu/watcher_status.json"` in `db2worm.toml` setzt), zeigt `db2wormd` automatisch eine kompakte Wächter-Statusanzeige im Dashboard, in `db2wormd status` und im anonymisierten `support-bundle` an (ohne `db2worm-watch` bleibt sie komplett ausgeblendet).

---

## Lizenz & Beiträge

- **Source-Available-Lizenz (kostenlos privat & zum Testen):** [PolyForm Noncommercial License 1.0.0](LICENSE) (`Copyright (c) 2026 Puma7`) — kostenlos für private Nutzung, nicht-kommerzielle Tests, Forschung, Bildung und gemeinnützige Organisationen.
- **Kommerzielle Lizenz (9 €/Monat pro Firma):** Für gewerbliche / geschäftliche Nutzung in Unternehmen ist eine kommerzielle Lizenz erforderlich — siehe [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
- **Beiträge:** Externe Beiträge werden **ausschließlich als GitHub Issues** angenommen (Fehlerberichte, Funktionswünsche und Architekturvorschläge) — siehe [CONTRIBUTING.md](CONTRIBUTING.md).
