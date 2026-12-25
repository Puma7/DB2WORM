# LZLab 0.9.7

These programs ship inside the DB2WORM packages (MSI, Windows ZIP, Linux tarball). DB2WORM uses them
for `.lzl` archives and for repair data (`.lzr`, `.lzf`). The LZLab rights holder permits this use;
`LICENSE.md` applies to any other use.

| File | Origin |
|---|---|
| `linux-x64/lzlab` | `lzlab-static` from the LZLab 0.9.7 Linux release. Static, so it runs on every glibc version. |
| `windows-x64/lzlab.exe` | `lzlab.exe` from the LZLab 0.9.7 Windows release |
| `LICENSE.md`, `LICENSE.de.md` | License of LZLab. DB2WORM has its own terms, see `LICENSE` and `COMMERCIAL-LICENSE.md`. |
| `THIRD-PARTY-NOTICES.txt` | Notices for the libraries inside LZLab |

Built from LZLab commit `bb8316cf068a4457d3bbe4413a63299df778805a`.

## Update to a new LZLab version

1. Verify the checksums of the LZLab release and replace the files above.
2. Run `sha256sum LICENSE.md LICENSE.de.md THIRD-PARTY-NOTICES.txt linux-x64/lzlab windows-x64/lzlab.exe > SHA256SUMS` in this directory.
3. Add the new version to `LZLAB_SUPPORTED_CONTRACTS` in `crates/db2worm-archiver/src/lzlab.rs`. Keep the old entries: older backups must stay restorable with a pinned older program.
4. `pack-verified` and `pack-protected` must print `archive_sha256`, `archive_bytes`, `sidecar_sha256` and `sidecar_bytes`, `pack-verified` also `verified_pair=true`. `audit --source-sha256` must print `external_hash=true` and `archive_sha256`, for encrypted archives also `authenticated=true`. DB2WORM compares these values with its own hashes of the files.
5. Record the reference archives of the new version on x64 Linux and add the version to `REFERENCE_ARCHIVES` in `crates/db2worm-archiver/src/lzlab_reference.rs`. Never change or remove those of older versions: they prove that backups made with them can still be unpacked.

   ```sh
   cargo run -p db2worm-archiver --example reference_backup -- /tmp/reference_backup
   .github/scripts/record_lzlab_reference.sh vendor/lzlab/linux-x64/lzlab <version> /tmp/reference_backup
   ```
6. Run `cargo test -p db2worm-archiver --test bundled_lzlab --test lzlab_reliability`. It packs, damages, repairs and unpacks with the real program, and unpacks the archives of all shipped versions.
7. Run the soak test for ten minutes: `LZLAB_SOAK_SECONDS=600 cargo test --release -p db2worm-archiver --test lzlab_reliability -- --ignored --nocapture`.
