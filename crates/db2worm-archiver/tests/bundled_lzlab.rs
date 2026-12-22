//! Runs the adapter against the real LZLab programs that ship with DB2WORM (`vendor/lzlab`).
#![cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use db2worm_archiver::{
    ArchiveProgressHooks, LZLAB_LATEST_REVIEWED_VERSION, LzLabArchiver, LzLabConfig,
    LzLabRecommendOptions,
};
#[cfg(unix)]
use db2worm_archiver::{LzLabError, recommended_auto_threads};
use db2worm_core::{LzLabCodec, LzLabProfile, sha256_file};

fn vendor_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/lzlab")
}

fn bundled() -> LzLabArchiver {
    let program = if cfg!(windows) {
        "windows-x64/lzlab.exe"
    } else {
        "linux-x64/lzlab"
    };
    let config = LzLabConfig::new(vendor_dir().join(program)).with_decode_threads(2);
    LzLabArchiver::new(config).unwrap()
}

/// Two 4 MiB blocks: text that compresses, noise that does not, and a short tail.
fn sample_backup(dir: &Path) -> (PathBuf, u64, String) {
    let mut bytes = Vec::new();
    for row in 0..90_000_u32 {
        bytes.extend_from_slice(format!("{row:08};Order;Leipzig;open;{}\n", row % 97).as_bytes());
    }
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    while bytes.len() < 9 * 512 * 1024 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    let path = dir.join("erp_FULL.bak");
    std::fs::write(&path, &bytes).unwrap();
    let (sha256, size) = sha256_file(&path).unwrap();
    (path, size, sha256)
}

fn flip_byte(path: &Path, offset: usize) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[offset] ^= 0xFF;
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn vendored_files_match_their_checksums() {
    let sums = std::fs::read_to_string(vendor_dir().join("SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 5);
    for line in sums.lines() {
        let (expected, file) = line.split_once("  ").unwrap();
        let (actual, _) = sha256_file(&vendor_dir().join(file)).unwrap();
        assert_eq!(actual, expected, "{file}");
    }
}

#[tokio::test]
async fn bundled_program_passes_the_contract_and_its_self_test() {
    let report = bundled().run_self_test().await.unwrap();
    let caps = report.capabilities;
    assert_eq!(caps.version, LZLAB_LATEST_REVIEWED_VERSION);
    assert_eq!((caps.cli, caps.exit_codes), (4, 2));
    assert!(caps.supports_adaptive() && caps.supports_hybrid() && caps.supports_pack_stream());
    assert!(caps.supports_plain() && caps.supports_utf16() && caps.reports_pack_receipt());
}

#[tokio::test]
async fn lzl_archives_are_packed_repaired_and_unpacked() {
    let dir = tempfile::tempdir().unwrap();
    let hooks = ArchiveProgressHooks::default();
    let lzlab = bundled();
    let (source, size, sha256) = sample_backup(dir.path());

    for (name, profile, codec) in [
        ("compact", LzLabProfile::Compact, LzLabCodec::Zstd),
        ("lean", LzLabProfile::Lean, LzLabCodec::Zstd),
        ("ratio", LzLabProfile::Ratio, LzLabCodec::Zstd),
        ("adaptive", LzLabProfile::Adaptive, LzLabCodec::Zstd),
        ("hybrid", LzLabProfile::Hybrid, LzLabCodec::Zstd),
        ("plain", LzLabProfile::Plain, LzLabCodec::Zstd),
        ("utf16", LzLabProfile::Utf16, LzLabCodec::Zstd),
        ("utf16-fast1", LzLabProfile::Utf16, LzLabCodec::ZstdFast1),
        ("fast1", LzLabProfile::Compact, LzLabCodec::ZstdFast1),
        ("lz4", LzLabProfile::Compact, LzLabCodec::Lz4),
    ] {
        let archive = dir.path().join(format!("{name}.lzl"));
        let parity = dir.path().join(format!("{name}.lzr"));
        let packed = lzlab
            .pack_verified_with_codec(&source, &archive, &parity, profile, codec, 2, 32, &hooks)
            .await
            .unwrap();
        assert_eq!(packed.original_sha256, sha256, "{name}");
        assert!(packed.archive_size_bytes < size, "{name}");
        // DB2WORM never asks for encryption, so the stable, unencrypted format is written.
        assert!(std::fs::read(&archive).unwrap().starts_with(b"LZLAB01"));
        lzlab
            .audit_archive(&archive, &parity, &sha256, &hooks)
            .await
            .unwrap();

        flip_byte(
            &archive,
            usize::try_from(packed.archive_size_bytes / 2).unwrap(),
        );
        let report = lzlab
            .assess_archive(&archive, &parity, &packed.archive_sha256, &hooks)
            .await
            .unwrap();
        assert!(!report.file_sha256_ok, "{name}");
        assert_eq!(report.repairable, Some(true), "{name}");
        let out = dir.path().join(format!("{name}.bak"));
        assert!(
            lzlab
                .unpack_verified(&archive, &out, size, &sha256, &hooks)
                .await
                .is_err(),
            "{name}: a damaged archive must not unpack"
        );
        assert!(!out.exists(), "{name}");

        let fixed = dir.path().join(format!("{name}-fixed.lzl"));
        let repaired = lzlab
            .repair_archive(&archive, &parity, &fixed, &packed.archive_sha256, &hooks)
            .await
            .unwrap();
        assert_eq!(repaired.repaired_sha256, packed.archive_sha256, "{name}");
        let unpacked = lzlab
            .unpack_verified(&fixed, &out, size, &sha256, &hooks)
            .await
            .unwrap();
        assert_eq!(unpacked.output_sha256, sha256, "{name}");
    }
}

#[tokio::test]
async fn repair_data_restores_a_damaged_encrypted_archive() {
    let dir = tempfile::tempdir().unwrap();
    let hooks = ArchiveProgressHooks::default();
    let lzlab = bundled();
    let (sealed, size, sha256) = sample_backup(dir.path());
    let parity = dir.path().join("erp.lzf");
    lzlab
        .protect_file(&sealed, &parity, 32, &sha256, &hooks)
        .await
        .unwrap();
    lzlab
        .audit_file(&sealed, &parity, &sha256, &hooks)
        .await
        .unwrap();

    flip_byte(&sealed, usize::try_from(size / 2).unwrap());
    assert!(
        lzlab
            .audit_file(&sealed, &parity, &sha256, &hooks)
            .await
            .is_err()
    );
    let fixed = dir.path().join("fixed.7z");
    let repaired = lzlab
        .repair_file(&sealed, &parity, &fixed, &sha256, &hooks)
        .await
        .unwrap();
    assert_eq!(repaired.repaired_sha256, sha256);
}

#[tokio::test]
async fn streaming_and_calibration_work() {
    let dir = tempfile::tempdir().unwrap();
    let hooks = ArchiveProgressHooks::default();
    let lzlab = bundled();
    let (source, size, sha256) = sample_backup(dir.path());

    let archive = dir.path().join("stream.lzl");
    let parity = dir.path().join("stream.lzr");
    let packed = lzlab
        .pack_stream_verified(
            tokio::fs::File::open(&source).await.unwrap(),
            size,
            Some(&sha256),
            &archive,
            Some((&parity, 32)),
            LzLabProfile::Compact,
            LzLabCodec::Zstd,
            2,
            &hooks,
        )
        .await
        .unwrap();
    assert_eq!(packed.original_sha256, sha256);

    let options = LzLabRecommendOptions {
        threads: Some(2),
        parity_k: 32,
        upload_mbps: 100,
        sample_blocks: 2,
        include_lz4: true,
        tune_resources: true,
    };
    let report = lzlab
        .recommend(&source, dir.path(), &options, &hooks)
        .await
        .unwrap();
    assert_eq!(report.source_bytes, size);
    assert!(!report.candidates.is_empty());
}

/// Runs the real program and records each call. `after_pack` is shell code that runs after a
/// successful `pack-verified`, with the new files in `$lzl` and `$lzr`.
#[cfg(unix)]
fn recording(dir: &Path, after_pack: &str) -> (LzLabConfig, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let log = dir.join("calls.log");
    let script = dir.join("lzlab-recording");
    let real = vendor_dir().join("linux-x64/lzlab").canonicalize().unwrap();
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/sh
echo "$*" >> '{log}'
for arg in "$@"; do
  case "$arg" in *.lzl*) lzl=$arg ;; *.lzr*) lzr=$arg ;; esac
done
if [ "$1" != pack-verified ]; then exec '{real}' "$@"; fi
out=$('{real}' "$@") || exit $?
{after_pack}
echo "$out"
"#,
            log = log.display(),
            real = real.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    (LzLabConfig::new(script), log)
}

/// The recorded calls of `command`, without the options that are file names.
#[cfg(unix)]
fn calls(log: &Path, command: &str) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter(|line| line.split(' ').next() == Some(command))
        .map(str::to_string)
        .collect()
}

#[cfg(unix)]
async fn pack(
    config: LzLabConfig,
    source: &Path,
    dir: &Path,
) -> Result<db2worm_archiver::LzLabPackOutcome, LzLabError> {
    LzLabArchiver::new(config)
        .unwrap()
        .pack_verified(
            source,
            &dir.join("erp.lzl"),
            &dir.join("erp.lzr"),
            LzLabProfile::Compact,
            2,
            32,
            &ArchiveProgressHooks::default(),
        )
        .await
}

#[cfg(unix)]
#[tokio::test]
async fn a_pair_is_verified_once_with_the_automatic_thread_count() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _, _) = sample_backup(dir.path());
    let (config, log) = recording(dir.path(), "");
    let auto = recommended_auto_threads();

    let packed = pack(config.clone(), &source, dir.path()).await.unwrap();
    assert_eq!(
        sha256_file(&packed.archive_path).unwrap(),
        (packed.archive_sha256.clone(), packed.archive_size_bytes)
    );
    let packs = calls(&log, "pack-verified");
    assert_eq!(packs.len(), 1);
    assert!(
        packs[0].starts_with(&format!(
            "pack-verified --audit-threads {auto} -- compact 2 {auto} "
        )),
        "{}",
        packs[0]
    );
    assert!(calls(&log, "audit").is_empty());
    assert!(calls(&log, "plan").is_empty());

    // A chosen pack count also applies to the verification.
    std::fs::remove_file(&log).unwrap();
    pack(config.clone().with_max_threads(6), &source, dir.path())
        .await
        .unwrap();
    assert!(
        calls(&log, "pack-verified")[0]
            .starts_with("pack-verified --audit-threads 6 -- compact 2 6 ")
    );

    // Configured counts are passed on unchanged and do not alter the archive.
    std::fs::remove_file(&log).unwrap();
    let explicit = config.with_max_threads(1).with_audit_threads(3);
    let again = pack(explicit, &source, dir.path()).await.unwrap();
    assert!(
        calls(&log, "pack-verified")[0]
            .starts_with("pack-verified --audit-threads 3 -- compact 2 1 ")
    );
    assert_eq!(again.archive_sha256, packed.archive_sha256);
    assert_eq!(again.sidecar_sha256, packed.sidecar_sha256);
}

#[cfg(unix)]
#[tokio::test]
async fn files_that_change_after_the_verification_fail_the_job() {
    for (after_pack, expected) in [
        (
            r#"printf X | dd of="$lzl" bs=1 seek=100 conv=notrunc 2>/dev/null"#,
            "changed after",
        ),
        (
            r#"printf X | dd of="$lzr" bs=1 seek=100 conv=notrunc 2>/dev/null"#,
            "changed after",
        ),
        (r#"printf X >> "$lzl""#, "changed after"),
        (r#"out="${out% sidecar_bytes=*}""#, "sidecar_bytes"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (source, _, _) = sample_backup(dir.path());
        let (config, _) = recording(dir.path(), after_pack);
        let err = pack(config, &source, dir.path()).await.unwrap_err();
        assert!(matches!(err, LzLabError::VerificationFailed(_)), "{err}");
        assert!(err.to_string().contains(expected), "{err}");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.contains(".lzl") || name.contains(".lzr"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn automatic_threads_shrink_until_the_memory_limit_fits() {
    let dir = tempfile::tempdir().unwrap();
    let (source, size, _) = sample_backup(dir.path());
    let (config, log) = recording(dir.path(), "");
    let plan = |config: LzLabConfig| async move {
        LzLabArchiver::new(config)
            .unwrap()
            .plan_pack(LzLabProfile::Compact, LzLabCodec::Zstd, 2, size, 32)
            .await
    };

    let smallest = plan(config.clone().with_max_threads(1).with_audit_threads(1))
        .await
        .unwrap();
    let limited = config.clone().with_max_memory_mib(smallest.estimated_mib);
    let fitted = plan(limited.clone()).await.unwrap();
    assert!(fitted.estimated_mib <= smallest.estimated_mib);
    pack(limited.clone(), &source, dir.path()).await.unwrap();

    // Configured counts are not lowered, and a limit that nothing fits is an error.
    std::fs::remove_file(&log).unwrap();
    let too_many = limited.with_max_threads(16).with_audit_threads(6);
    assert!(matches!(
        plan(too_many).await,
        Err(LzLabError::CommandFailed { code: Some(2), .. })
    ));
    assert_eq!(calls(&log, "plan").len(), 1);
    assert!(matches!(
        plan(config.with_max_memory_mib(1)).await,
        Err(LzLabError::CommandFailed { code: Some(2), .. })
    ));
}
