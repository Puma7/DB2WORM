//! Runs the adapter against the real LZLab programs that ship with DB2WORM (`vendor/lzlab`).
#![cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

#[cfg(unix)]
use db2worm_archiver::recommended_auto_threads;
use db2worm_archiver::{
    ArchiveProgressHooks, LZLAB_LATEST_REVIEWED_VERSION, LzLabArchiver, LzLabConfig, LzLabError,
    LzLabRecommendOptions,
};
use db2worm_core::{LzLabCodec, LzLabProfile, SecretString, sha256_file};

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
    assert!(caps.supports_encryption());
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
            .pack_verified_with_codec(
                &source, &archive, &parity, profile, codec, 2, 32, None, &hooks,
            )
            .await
            .unwrap();
        assert_eq!(packed.original_sha256, sha256, "{name}");
        assert!(packed.archive_size_bytes < size, "{name}");
        // Without a password the unencrypted format is written.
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
async fn encrypted_lzl_archives_need_the_password_only_to_unpack() {
    let dir = tempfile::tempdir().unwrap();
    let hooks = ArchiveProgressHooks::default();
    let lzlab = bundled();
    let (source, size, sha256) = sample_backup(dir.path());
    let password = SecretString::new("Löwe 7 -- Archiv Größe!");
    let wrong = SecretString::new("Löwe 7 -- Archiv Größe?");
    let archive = dir.path().join("erp.lzl");
    let parity = dir.path().join("erp.lzr");
    let mut first = Vec::new();

    for (profile, codec) in [
        (LzLabProfile::Compact, LzLabCodec::Zstd),
        (LzLabProfile::Utf16, LzLabCodec::Zstd),
        (LzLabProfile::Hybrid, LzLabCodec::Zstd),
        (LzLabProfile::Compact, LzLabCodec::Lz4),
    ] {
        let packed = lzlab
            .pack_verified_with_codec(
                &source,
                &archive,
                &parity,
                profile,
                codec,
                2,
                32,
                Some(&password),
                &hooks,
            )
            .await
            .unwrap();
        assert!(packed.encrypted);
        assert_eq!(packed.original_sha256, sha256);
        let bytes = std::fs::read(&archive).unwrap();
        assert!(bytes.starts_with(b"LZLAB02"));
        assert!(!bytes.windows(7).any(|w| w == b"Leipzig"));
        // A new random key for every archive.
        assert_ne!(bytes, first);
        first = bytes;

        // Checking and repairing work without the password.
        let half = usize::try_from(packed.archive_size_bytes / 2).unwrap();
        flip_byte(&archive, half);
        let report = lzlab
            .assess_archive(&archive, &parity, &packed.archive_sha256, &hooks)
            .await
            .unwrap();
        assert_eq!(report.repairable, Some(true));
        let out = dir.path().join("out.bak");
        assert!(matches!(
            lzlab
                .unpack_verified_for_variant(
                    &archive,
                    &out,
                    size,
                    &sha256,
                    None,
                    Some(&password),
                    &hooks
                )
                .await,
            Err(LzLabError::DecryptionFailed)
        ));
        assert!(!out.exists());
        let fixed = dir.path().join("fixed.lzl");
        let repaired = lzlab
            .repair_archive(&archive, &parity, &fixed, &packed.archive_sha256, &hooks)
            .await
            .unwrap();
        assert_eq!(repaired.repaired_sha256, packed.archive_sha256);

        for (candidate, opens) in [
            (Some(&wrong), false),
            (None, false),
            (Some(&password), true),
        ] {
            let res = lzlab
                .unpack_verified_for_variant(&fixed, &out, size, &sha256, None, candidate, &hooks)
                .await;
            assert_eq!(res.is_ok(), opens, "{res:?}");
            assert_eq!(out.exists(), opens);
            if candidate.is_some() && !opens {
                assert!(matches!(res, Err(LzLabError::DecryptionFailed)));
            }
        }
        for file in [&archive, &parity, &fixed, &out] {
            std::fs::remove_file(file).unwrap();
        }
    }
}

#[tokio::test]
async fn passwords_that_lzlab_would_read_differently_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _, _) = sample_backup(dir.path());
    for bad in ["", "two\nlines", "ends with return\r"] {
        let res = bundled()
            .pack_verified_with_codec(
                &source,
                &dir.path().join("a.lzl"),
                &dir.path().join("a.lzr"),
                LzLabProfile::Compact,
                LzLabCodec::Zstd,
                2,
                32,
                Some(&SecretString::new(bad)),
                &ArchiveProgressHooks::default(),
            )
            .await;
        assert!(
            matches!(res, Err(LzLabError::InvalidPassword)),
            "{bad:?}: {res:?}"
        );
        assert!(!dir.path().join("a.lzl").exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn the_password_is_not_on_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let (source, size, sha256) = sample_backup(dir.path());
    let (config, log) = recording(dir.path(), "none", "");
    let lzlab = LzLabArchiver::new(config).unwrap();
    let password = SecretString::new("Visible-In-Ps-4711");
    let hooks = ArchiveProgressHooks::default();
    let archive = dir.path().join("erp.lzl");
    lzlab
        .pack_verified_with_codec(
            &source,
            &archive,
            &dir.path().join("erp.lzr"),
            LzLabProfile::Compact,
            LzLabCodec::Zstd,
            2,
            32,
            Some(&password),
            &hooks,
        )
        .await
        .unwrap();
    lzlab
        .unpack_verified_for_variant(
            &archive,
            &dir.path().join("out.bak"),
            size,
            &sha256,
            None,
            Some(&password),
            &hooks,
        )
        .await
        .unwrap();
    let log = std::fs::read_to_string(log).unwrap();
    // Packing, the audit, opening the new archive again, and unpacking.
    assert_eq!(log.matches("--passphrase-stdin").count(), 4, "{log}");
    assert!(!log.contains("4711"), "{log}");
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

/// Runs the real program and records each call. `after` is shell code that runs after a successful
/// `command`, with the new files in `$lzl` and `$lzr` and the output in `$out`.
#[cfg(unix)]
fn recording(dir: &Path, command: &str, after: &str) -> (LzLabConfig, PathBuf) {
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
if [ "$1" != {command} ]; then exec '{real}' "$@"; fi
out=$('{real}' "$@") || exit $?
{after}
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
async fn a_pair_is_verified_once_with_the_chosen_thread_count() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _, sha256) = sample_backup(dir.path());
    let (config, log) = recording(dir.path(), "none", "");
    let auto = recommended_auto_threads();
    let several = config.clone().with_max_threads(6);

    // Several threads: the backup is hashed while it is packed, then the pair is audited.
    let packed = pack(several, &source, dir.path()).await.unwrap();
    assert_eq!(packed.original_sha256, sha256);
    assert_eq!(
        sha256_file(&packed.archive_path).unwrap(),
        (packed.archive_sha256.clone(), packed.archive_size_bytes)
    );
    let packs = calls(&log, "pack-protected");
    assert_eq!(packs.len(), 1);
    assert!(
        packs[0].starts_with("pack-protected --audit-threads 6 -- compact 2 6 "),
        "{}",
        packs[0]
    );
    let audits = calls(&log, "audit");
    assert_eq!(audits.len(), 1);
    assert!(
        audits[0].starts_with(&format!(
            "audit --audit-threads 6 --source-sha256 {sha256} -- "
        )),
        "{}",
        audits[0]
    );
    assert!(calls(&log, "pack-verified").is_empty());
    assert!(calls(&log, "plan").is_empty());

    // The automatic count applies to packing and verification.
    std::fs::remove_file(&log).unwrap();
    pack(config.clone(), &source, dir.path()).await.unwrap();
    let command = if auto > 1 {
        "pack-protected"
    } else {
        "pack-verified"
    };
    assert!(calls(&log, command)[0].starts_with(&format!(
        "{command} --audit-threads {auto} -- compact 2 {auto} "
    )));

    // One thread: one step after the other. Configured counts are passed on unchanged and do not
    // alter the archive.
    std::fs::remove_file(&log).unwrap();
    let explicit = config.with_max_threads(1).with_audit_threads(3);
    let again = pack(explicit, &source, dir.path()).await.unwrap();
    let packs = calls(&log, "pack-verified");
    assert_eq!(packs.len(), 1);
    assert!(packs[0].starts_with("pack-verified --audit-threads 3 -- compact 2 1 "));
    assert!(calls(&log, "audit").is_empty());
    assert_eq!(again.original_sha256, sha256);
    assert_eq!(again.archive_sha256, packed.archive_sha256);
    assert_eq!(again.sidecar_sha256, packed.sidecar_sha256);
}

/// Writes one wrong byte into a new file.
#[cfg(unix)]
fn overwrite(file: &str) -> String {
    format!(r#"printf X | dd of="${file}" bs=1 seek=100 conv=notrunc 2>/dev/null"#)
}

#[cfg(unix)]
#[tokio::test]
async fn files_that_change_after_a_step_fail_the_job() {
    let longer = r#"printf X >> "$lzl""#.to_string();
    let cases = [
        // After the last check by LZLab, with one thread and with several.
        (1, "pack-verified", overwrite("lzl"), "changed after"),
        (1, "pack-verified", overwrite("lzr"), "changed after"),
        (1, "pack-verified", longer.clone(), "changed after"),
        (4, "audit", overwrite("lzl"), "changed after"),
        (4, "audit", overwrite("lzr"), "changed after"),
        (4, "audit", longer.clone(), "changed after"),
        // Between packing and the audit.
        (4, "pack-protected", overwrite("lzl"), "`audit` exited"),
        (4, "pack-protected", overwrite("lzr"), "`audit` exited"),
        (4, "pack-protected", longer, "`audit` exited"),
        // Missing or wrong reports.
        (
            1,
            "pack-verified",
            r#"out="${out% sidecar_bytes=*}""#.to_string(),
            "sidecar_bytes",
        ),
        (
            4,
            "pack-protected",
            r#"out="${out% sidecar_bytes=*}""#.to_string(),
            "sidecar_bytes",
        ),
        (4, "audit", "out=".to_string(), "external_hash"),
        (
            4,
            "audit",
            r#"out="external_hash=false ${out#*external_hash=true }""#.to_string(),
            "did not compare",
        ),
        (
            4,
            "audit",
            format!("out='external_hash=true archive_sha256={}'", "a".repeat(64)),
            "changed after",
        ),
    ];
    for (threads, command, after, expected) in cases {
        let label = format!("{threads} threads, {command}, {after}");
        let dir = tempfile::tempdir().unwrap();
        let (source, _, _) = sample_backup(dir.path());
        let (config, _) = recording(dir.path(), command, &after);
        let err = pack(config.with_max_threads(threads), &source, dir.path())
            .await
            .unwrap_err();
        assert!(err.is_damage(), "{label}: {err}");
        assert!(err.to_string().contains(expected), "{label}: {err}");
        assert_eq!(new_files(dir.path()), Vec::<String>::new(), "{label}");
    }
}

/// Archives, repair data and parts of them in `dir`.
#[cfg(unix)]
fn new_files(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains(".lzl") || name.contains(".lzr") || name.contains(".part"))
        .collect()
}

/// The backup is read twice at the same time. Both reads must have seen the same content.
#[cfg(unix)]
#[tokio::test]
async fn a_backup_that_changes_while_it_is_packed_fails_the_job() {
    let dir = tempfile::tempdir().unwrap();
    let (source, size, _) = sample_backup(dir.path());
    let other = dir.path().join("other.bak");
    let mut bytes = std::fs::read(&source).unwrap();
    bytes[usize::try_from(size / 2).unwrap()] ^= 1;
    std::fs::write(&other, bytes).unwrap();
    // The program packs another file than the one that was hashed.
    let script = dir.path().join("lzlab-swapped");
    let real = vendor_dir().join("linux-x64/lzlab").canonicalize().unwrap();
    let text = format!(
        "#!/bin/sh\n[ \"$1\" = pack-protected ] || exec '{real}' \"$@\"\n\
         exec '{real}' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" \"$6\" \"$7\" '{other}' \"$9\" \"${{10}}\" \"${{11}}\"\n",
        real = real.display(),
        other = other.display(),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let config = LzLabConfig::new(script).with_max_threads(4);
    let err = pack(config, &source, dir.path()).await.unwrap_err();
    assert!(err.is_damage(), "{err}");
    assert!(err.to_string().contains("source SHA-256 mismatch"), "{err}");
    assert_eq!(new_files(dir.path()), Vec::<String>::new());
}

/// LZLab leaves its temporary file behind if it is killed, so a failed hash waits for it.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_hash_of_the_backup_leaves_no_files() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _, _) = sample_backup(dir.path());
    let script = dir.path().join("lzlab-slow");
    let real = vendor_dir().join("linux-x64/lzlab").canonicalize().unwrap();
    // The backup grows after its size was read, so the hash fails while LZLab is still packing.
    let text = format!(
        "#!/bin/sh\n[ \"$1\" = pack-protected ] || {{ printf X >> '{source}'; exec '{real}' \"$@\"; }}\n\
         touch '{part}'\nsleep 1\nrm '{part}'\nexec '{real}' \"$@\"\n",
        source = source.display(),
        real = real.display(),
        part = dir.path().join("private.part").display(),
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let config = LzLabConfig::new(script).with_max_threads(4);
    let err = pack(config, &source, dir.path()).await.unwrap_err();
    assert!(
        err.to_string().contains("changed while it was packed"),
        "{err}"
    );
    assert_eq!(new_files(dir.path()), Vec::<String>::new());
}

/// A failed or cancelled pack must not leave the hash of a large backup running.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_pack_stops_the_hash_of_the_backup() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("large.bak");
    // Sparse: takes no space, but hashing it takes many seconds.
    std::fs::File::create(&source)
        .unwrap()
        .set_len(64 << 30)
        .unwrap();
    let script = dir.path().join("lzlab-failing");
    let real = vendor_dir().join("linux-x64/lzlab").canonicalize().unwrap();
    let text = format!(
        "#!/bin/sh\n[ \"$1\" = pack-protected ] || exec '{}' \"$@\"\necho broken >&2\nexit 3\n",
        real.display()
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let config = LzLabConfig::new(script).with_max_threads(4);
    let err = pack(config, &source, dir.path()).await.unwrap_err();
    assert!(
        matches!(&err, LzLabError::CommandFailed { command, code: Some(3), .. } if command == "pack-protected"),
        "{err}"
    );
    // The file is closed as soon as the hash stops.
    let is_open = || {
        std::fs::read_dir("/proc/self/fd")
            .into_iter()
            .flatten()
            .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
            .any(|target| target == source)
    };
    for _ in 0..100 {
        if !is_open() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the backup is still being read");
}

#[cfg(unix)]
#[tokio::test]
async fn automatic_threads_shrink_until_the_memory_limit_fits() {
    let dir = tempfile::tempdir().unwrap();
    let (source, size, _) = sample_backup(dir.path());
    let (config, log) = recording(dir.path(), "none", "");
    let plan = |config: LzLabConfig| async move {
        LzLabArchiver::new(config)
            .unwrap()
            .plan_pack(LzLabProfile::Compact, LzLabCodec::Zstd, 2, size, 32, false)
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
