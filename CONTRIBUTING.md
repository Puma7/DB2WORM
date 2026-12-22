# Contributing to DB2WORM

Thank you for your interest in **DB2WORM**!

## External Contributions: Issues Only

External contributions are accepted **exclusively as GitHub Issues** (bug reports, feature requests, security hardening ideas, or architectural proposals).

* **Pull Requests are created only by the internal team and its agents.**
* Accepted community proposals are implemented internally and linked directly to the originating GitHub Issue.
* External Pull Requests may be closed with a link to an Issue so the idea can be tracked and implemented cleanly.

## License

DB2WORM is **source-available** software under the **PolyForm Noncommercial License 1.0.0** (see [LICENSE](LICENSE)): free for personal/private use and noncommercial testing. Commercial / business use requires a paid commercial license (**€9/month per company**, see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)).

## Quality Bar (Internal Team & Agents)

Every change must satisfy the standards in [AGENTS.md](AGENTS.md):

1. Dedicated branch per task (`feature/*`, `fix/*`, `chore/*`) — never push directly to `main`.
2. Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
3. **English** primary language for all code, messages, and docs (with German `de` i18n fallback).
4. **Green Build + Quality Gates:**
   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo llvm-cov nextest --workspace --ignore-filename-regex '(smb3\.rs|s3\.rs|db2worm-tailscale[/\\]src[/\\]cli\.rs|db2worm-db-mssql[/\\]src[/\\]client\.rs|db2worm-db-postgres[/\\]src[/\\]client\.rs|db2worm-notify[/\\]src[/\\]channels\.rs|db2worm-watch[/\\]src[/\\]main\.rs|db2worm-restore[/\\]src[/\\]main\.rs|db2worm-daemon[/\\]src[/\\]main\.rs|db2worm-lab[/\\]src[/\\]main\.rs|db2worm-daemon[/\\]src[/\\]service\.rs|db2worm-daemon[/\\]src[/\\]lib\.rs|db2worm-daemon[/\\]src[/\\]web\.rs|db2worm-daemon[/\\]src[/\\]pipeline\.rs|db2worm-daemon[/\\]src[/\\]producers\.rs|db2worm-daemon[/\\]src[/\\]executor\.rs|db2worm-daemon[/\\]src[/\\]doctor\.rs)$' --fail-under-lines 95 --summary-only
   # Run the 8 scoped mutation targets defined in .github/workflows/ci.yml (example):
   cargo mutants -p db2worm-core --file crates/db2worm-core/src/manifest.rs --file crates/db2worm-core/src/hash.rs --file crates/db2worm-core/src/i18n.rs --file crates/db2worm-core/src/observability.rs --test-tool nextest
   ```
5. Never commit secrets, real IPs, credentials, or backup files.

## Cutting a Release (Zero-Mismatch Automated Pipeline)

Do **not** create releases manually via GitHub's *Draft a new release* UI (that creates an empty 0-asset release and fails if `Cargo.toml` does not match the tag).

1. Go to **Actions → `Prepare Release` → Run workflow**, choose the bump (`rc`, `stable`, `patch`, `minor`, `major`, or `custom`), and run it.
2. The workflow runs `.github/scripts/bump_version.py`, updates `Cargo.toml`, `Cargo.lock`, and `CHANGELOG.md` atomically, and opens a **Draft PR** (`chore/release-v<version>`).
3. Review the diff and click **Ready for review** (triggers a short version-bump check and Codex review; the code itself was tested on `main` before).
4. Click **Squash and merge** once green — merging to `main` automatically triggers **Release**, runs Windows MSI/ZIP + Linux TAR.GZ packaging **and** the **Native Integration Gate** and full CI in parallel, signs `SHA256SUMS.txt.sig` with Ed25519, and, only if all of them are green, publishes the tag and GitHub Release atomically (`Pre-release` with `make_latest: false` for `-rc.x`; `Latest` only for stable `vX.Y.Z`).

---

### Kurzfassung (Deutsch / Fallback)

Externe Beiträge zu **DB2WORM** werden ausschließlich als **GitHub Issues** angenommen. Pull Requests werden nur vom internen Team und dessen Agenten erstellt und mit dem jeweiligen Issue verknüpft. Das Projekt ist **Source-Available** unter der **PolyForm Noncommercial License 1.0.0** ([LICENSE](LICENSE) — kostenlos privat & zum Testen; gewerbliche Nutzung 9 €/Monat pro Firma gemäß [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)); alle verbindlichen Entwicklungs- und Teststandards stehen in [AGENTS.md](AGENTS.md).
