# LZLab 0.9.0

These programs ship inside the DB2WORM packages (MSI, Windows ZIP, Linux tarball). DB2WORM uses them
for `.lzl` archives and for repair data (`.lzr`, `.lzf`). The LZLab rights holder permits this use;
`LICENSE.md` applies to any other use.

| File | Origin |
|---|---|
| `linux-x64/lzlab` | `lzlab-static` from the LZLab 0.9.0 Linux release. Static, so it runs on every glibc version. |
| `windows-x64/lzlab.exe` | `lzlab.exe` from the LZLab 0.9.0 Windows release |
| `LICENSE.md`, `LICENSE.de.md` | License of LZLab. DB2WORM has its own terms, see `LICENSE` and `COMMERCIAL-LICENSE.md`. |
| `THIRD-PARTY-NOTICES.txt` | Notices for the libraries inside LZLab |

Built from LZLab commit `1b2617e1807c7f60c4ebd0d830e8be5e09db187e`.

## Update to a new LZLab version

1. Verify the checksums of the LZLab release and replace the files above.
2. Run `sha256sum LICENSE.md LICENSE.de.md THIRD-PARTY-NOTICES.txt linux-x64/lzlab windows-x64/lzlab.exe > SHA256SUMS` in this directory.
3. Add the new version to `LZLAB_SUPPORTED_CONTRACTS` in `crates/db2worm-archiver/src/lzlab.rs`. Keep the old entries: older backups must stay restorable with a pinned older program.
4. `pack-verified` must print `verified_pair`, `archive_sha256`, `archive_bytes`, `sidecar_sha256` and `sidecar_bytes`. DB2WORM relies on them instead of a second audit.
5. Run `cargo test -p db2worm-archiver --test bundled_lzlab`. It packs, damages, repairs and unpacks with the real program.
