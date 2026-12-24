# Security Policy

> **Language:** English (`en`) primary · [Deutsch](#sicherheitsrichtlinie-deutsch)

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` / `1.0.0-rc.x` | Yes |
| `< 1.0.0` (`0.1.0-poc`) | No |

## Security Design Guarantees

DB2WORM is engineered with **Defense in Depth** for ransomware-resilient database backups:

1. **Memory & Language Safety:** `#![forbid(unsafe_code)]` across the entire 12-crate Rust workspace.
2. **Zero Plaintext Secrets in Configuration:** Passwords and API keys are never written to `db2worm.toml` or logs; they are resolved from environment variables (taking precedence) or the local AES-256-GCM encrypted Secret Vault (`<data_dir>/secrets.enc.json` with restrictive ACLs/mode `0600`) and wrapped in `zeroize`-backed `SecretString`.
3. **No Homegrown Ciphers:** `.7z` and `.zip` encryption is delegated to official 7-Zip `26.06` (`7z.exe` / `7zz`, build-time SHA-256 verified in release bundles; optional runtime SHA-256 pin enforcement via `SevenZipConfig::with_expected_sha256` / `with_expected_dll_sha256`, unpinned by default so system packages remain usable) using AES-256 with full header encryption (`-mhe=on`, dictionary/memory capped at `<= 64 MiB`, threads `1..=16`, including inline `-m0=` parameters), preventing even filename inspection without the recovery key. Encrypted `.lzl` archives are written by the bundled LZLab (`LZLAB02`): AES-256-GCM per 4 MiB block (XChaCha20-Poly1305 where the processor has no AES instructions) with a random 256-bit key per archive, wrapped by a key from Argon2id (64 MiB, 3 passes). Ciphers and key derivation come from the RustCrypto libraries, but the container format is LZLab's own and **has not had an external cryptographic review**. The password reaches `lzlab` through standard input, never through arguments or the environment.
4. **Zero OS Mounts:** Pure-Rust SMB3 (`smb`) and AWS SigV4 S3 Object Lock clients eliminate persistent Windows/Linux network drive mounts that ransomware could enumerate.
5. **Honest WORM Protection Levels:** DB2WORM never overstates immutability — storage without verifiable file-level WORM (e.g., standard SMB shares or non-ENAS UniFi UNAS) is explicitly downgraded and labeled.
6. **Mandatory Recovery Key Gate:** Production mode with encryption refuses to activate until `recovery_key_confirmed = true` is explicitly confirmed by the operator.
7. **Safe-by-Default Restores:** Generated MS SQL and PostgreSQL restore scripts default to a non-destructive renamed target database (`<db>_RestoreTest`, or any other non-system renamed target database without `WITH REPLACE` / `dropdb`) and require explicit `--allow-overwrite` (or Wizard 3's typed confirmation) before overwriting the source database name.
8. **Hardened Headless & Remote Web UI Access:** Under `network_profile = "tailscale_strict"`, `db2wormd` refuses wildcard (`0.0.0.0`, `[::]`) and non-Tailscale LAN/public `bind_addr` values at startup (also audited by `db2wormd doctor` via `web_ui_bind_guard`). Remote access is designed for loopback (`127.0.0.1:8742`) via SSH port forwarding or `tailscale serve --bg 8742`, or a direct Tailscale CGNAT/ULA IP (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) with mandatory Web UI authentication (`DB2WORM_ADMIN_TOKEN` env var, taking precedence over a CLI-only encrypted Vault token managed via `db2wormd auth set --generate|--stdin`; restart `db2worm` after changes). If an existing Vault file is unreadable or corrupt, startup fails closed so authentication is never silently disabled. Both `/login` and API Bearer/header authentication enforce sliding-window brute-force rate limiting (`429`), throttled `CRITICAL` external security alerts (`Webhook`/`Telegram`/`SMTP` + `auth.brute_force_alert` audit event without secrets), and `; Secure` session cookies behind HTTPS reverse proxies (`X-Forwarded-Proto: https`). Embedded UI JavaScript enforces strict allowlist-backed same-origin relative URL construction (`SAFE_UI_PATHS`).
9. **Verified Local Discovery & Default-On Database TLS Verification:** Local DB server auto-discovery scans strictly `127.0.0.1`, verifies wire protocols (MS-TDS `PRELOGIN` / PostgreSQL `SSLRequest`) and OS-PID socket ownership (`sc.exe queryex` + `netstat` / `systemctl show` + `ss`), queries UDP `1434` only when the privileged `SQLBrowser` service is active, and withholds 1-click credential setup from unverified port-only listeners. Inline recovery target connections default `trust_server_certificate = false` and enforce endpoint collision checks across `(engine, host, port, instance_name)`.
10. **Signed Updates, Repo Binding & Staging ACLs:** Official GitHub releases sign `SHA256SUMS.txt` with a detached **Ed25519** signature (`SHA256SUMS.txt.sig`) verified fail-closed against the pinned public key at `crates/db2worm-daemon/keys/release-signing.pub.pem` (and optionally overridden via `DB2WORM_UPDATE_PUBLIC_KEY` for custom builds — never disabled) *before* creating staging directories or downloading installers. Downloaded releases also enforce HTTPS, GitHub host allowlist, exact `owner/repo` URL binding on `github.com`/`api.github.com`, release-tag filename binding, `SHA256SUMS.txt` verification, and owner-only permissions (`0700`/`0600` on Unix, restricted NTFS ACLs on Windows) on `<data_dir>/updates/<tag>`. Manual offline verification: `openssl pkeyutl -verify -pubin -inkey crates/db2worm-daemon/keys/release-signing.pub.pem -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig`.
11. **SMB3 Transport Encryption Dual-Guard, Bundled LZLab Verification & Web Redirect Hygiene:** `storage.smb_transport_encryption` defaults to `"required"` (enforcing SMB3 AES-GCM/CCM); `"auto_in_tailscale"` is permitted *only* when BOTH `network_profile = "tailscale_strict"` AND a literal Tailscale IPv4 (`100.64.0.0/10`) is present in `smb_unc` (enforced identically by config validation, live storage tests, upload benchmarks, and runtime connections). LZLab `0.9.6` ships in every package from `vendor/lzlab`; release builds stop when a file differs from `vendor/lzlab/SHA256SUMS`, and the signed release checksums cover the packages. An operator's own copy can be pinned by SHA-256 (`lzlab.expected_sha256`). Every program must pass strict `--capabilities` contract validation and a cached `self-test`. With `encrypt = true` a `.lzl` job fails unless the program reports `LZLAB02` with AES-256-GCM and the finished archive is encrypted with AES-256-GCM or XChaCha20-Poly1305. Web UI login `?next=` deep links strictly sanitize against open redirects/header injection, and manual trigger PRG redirects (`303 See Other`) store flash messages server-side (bounded, one-time consumed) rather than reflecting untrusted URL query text.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, use **GitHub Private Vulnerability Reporting** on this repository (`Security` -> `Advisories` -> `Report a vulnerability`) at <https://github.com/Puma7/DB2WORM/security/advisories/new>.

Please include:
- Affected binary/crate and version (`db2wormd`, `db2worm-watch`, `db2worm-restore`, or library crate)
- Clear reproduction steps or proof-of-concept
- Potential impact (e.g., WORM bypass, credential leakage, SQL/command injection, chain corruption)

We aim to acknowledge reports within **72 hours** and provide a coordinated fix and release advisory.

---

## Sicherheitsrichtlinie (Deutsch)

Bitte melde Sicherheitslücken **nicht** über öffentliche GitHub-Issues, sondern vertraulich über **GitHub Private Vulnerability Reporting**: <https://github.com/Puma7/DB2WORM/security/advisories/new>.

Bitte gib betroffene Version/Komponente, reproduzierbare Schritte und die mögliche Auswirkung an. Wir bestätigen Meldungen in der Regel innerhalb von **72 Stunden** und veröffentlichen nach der Behebung ein koordiniertes Sicherheits-Update.
