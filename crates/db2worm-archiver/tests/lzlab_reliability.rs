//! What is packed must always come out again: every kind of data, archives of every shipped LZLab
//! version, and no wrong data from a damaged archive. Runs the bundled program.
#![cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use db2worm_archiver::lzlab_reference::{
    REFERENCE_ARCHIVES, REFERENCE_PASSWORD, REFERENCE_SHA256, noise, reference_backup,
};
use db2worm_archiver::{
    ArchiveProgressHooks, LZLAB_LATEST_REVIEWED_VERSION, LzLabArchiver, LzLabConfig, LzLabEvent,
    LzLabObserver, LzLabStep,
};
use db2worm_core::{LzLabCodec, LzLabProfile, SecretString, sha256_file};

const MIB: usize = 1024 * 1024;
const VARIANTS: [(LzLabProfile, LzLabCodec); 10] = [
    (LzLabProfile::Compact, LzLabCodec::Zstd),
    (LzLabProfile::Lean, LzLabCodec::Zstd),
    (LzLabProfile::Ratio, LzLabCodec::Zstd),
    (LzLabProfile::Adaptive, LzLabCodec::Zstd),
    (LzLabProfile::Hybrid, LzLabCodec::Zstd),
    (LzLabProfile::Plain, LzLabCodec::Zstd),
    (LzLabProfile::Utf16, LzLabCodec::Zstd),
    (LzLabProfile::Utf16, LzLabCodec::ZstdFast1),
    (LzLabProfile::Compact, LzLabCodec::ZstdFast1),
    (LzLabProfile::Compact, LzLabCodec::Lz4),
];

fn program() -> PathBuf {
    let name = if cfg!(windows) {
        "windows-x64/lzlab.exe"
    } else {
        "linux-x64/lzlab"
    };
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor/lzlab")
        .join(name)
}

fn bundled() -> LzLabArchiver {
    LzLabArchiver::new(LzLabConfig::new(program()).with_decode_threads(2)).unwrap()
}

/// Data as it occurs in database backups. `kind` picks the shape, `seed` the content.
fn sample(kind: usize, size: usize, seed: u64) -> Vec<u8> {
    let random = || noise(seed | 1);
    match kind % 6 {
        0 => vec![0; size],
        1 => random().take(size).collect(),
        // Table rows.
        2 => random()
            .step_by(3)
            .flat_map(|b| format!("{b:05};Leipzig;offen;{}\n", b % 7).into_bytes())
            .take(size)
            .collect(),
        // NVARCHAR text.
        3 => random()
            .flat_map(|b| [b % 90 + 32, u8::from(b > 250)])
            .take(size)
            .collect(),
        // 8 KiB pages, some empty, some full of binary columns.
        4 => (0_u32..)
            .flat_map(|page| {
                let filled = usize::from(page % 5 != 0) * 6000;
                noise(seed ^ u64::from(page) | 1)
                    .map(|b| b & 0x1F)
                    .take(filled)
                    .chain(std::iter::repeat_n(0, 8192 - filled))
            })
            .take(size)
            .collect(),
        // Fixed-width numbers.
        _ => (0_u64..)
            .flat_map(|row| (seed.wrapping_add(row * 1000)).to_le_bytes())
            .take(size)
            .collect(),
    }
}

/// Packs and unpacks `data` and compares every byte.
async fn round_trip(data: &[u8], variant: usize, password: Option<&SecretString>, label: &str) {
    let dir = tempfile::tempdir().unwrap();
    let hooks = ArchiveProgressHooks::default();
    let [source, archive, parity, out] =
        ["db.bak", "db.lzl", "db.lzr", "out.bak"].map(|name| dir.path().join(name));
    std::fs::write(&source, data).unwrap();
    let (sha256, size) = sha256_file(&source).unwrap();
    let (profile, codec) = VARIANTS[variant % VARIANTS.len()];
    let lzlab = bundled();
    let label = format!(
        "{label}, {profile:?} {codec:?}, encrypted {}",
        password.is_some()
    );
    lzlab
        .pack_verified_with_codec(
            &source, &archive, &parity, profile, codec, 2, 32, password, &hooks,
        )
        .await
        .unwrap_or_else(|err| panic!("{label}: {err}"));
    lzlab
        .unpack_verified_for_variant(&archive, &out, size, &sha256, None, password, &hooks)
        .await
        .unwrap_or_else(|err| panic!("{label}: {err}"));
    assert!(std::fs::read(&out).unwrap() == data, "{label}");
}

#[tokio::test]
async fn archives_of_every_shipped_version_still_unpack() {
    let dir = tempfile::tempdir().unwrap();
    let backup = reference_backup();
    let path = dir.path().join("reference.bak");
    std::fs::write(&path, &backup).unwrap();
    assert_eq!(sha256_file(&path).unwrap().0, REFERENCE_SHA256);

    let password = SecretString::new(REFERENCE_PASSWORD);
    for reference in REFERENCE_ARCHIVES {
        let label = format!("{} {}", reference.version, reference.name);
        let magic: &[u8] = if reference.is_encrypted {
            b"LZLAB02"
        } else {
            b"LZLAB01"
        };
        assert!(reference.bytes.starts_with(magic), "{label}");
        let archive = dir.path().join("reference.lzl");
        std::fs::write(&archive, reference.bytes).unwrap();
        let out = dir.path().join("out.bak");
        bundled()
            .unpack_verified_for_variant(
                &archive,
                &out,
                backup.len() as u64,
                REFERENCE_SHA256,
                None,
                reference.is_encrypted.then_some(&password),
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap_or_else(|err| panic!("{label}: {err}"));
        assert!(std::fs::read(&out).unwrap() == backup, "{label}");
    }
}

/// Fails after an update of LZLab until its reference archives are recorded.
#[test]
fn the_bundled_version_has_reference_archives() {
    let names = |version: &str| -> Vec<&str> {
        REFERENCE_ARCHIVES
            .iter()
            .filter(|r| r.version == version)
            .map(|r| r.name)
            .collect()
    };
    assert_eq!(names(LZLAB_LATEST_REVIEWED_VERSION), names("0.9.0"));
    assert_eq!(names("0.9.0").len(), 7);
}

#[tokio::test]
async fn every_kind_and_size_of_data_survives() {
    // Around the 4 MiB blocks and the 64 KiB sectors of the repair data.
    let sizes = [
        1,
        511,
        65_535,
        65_537,
        4 * MIB - 1,
        4 * MIB,
        4 * MIB + 1,
        5 * MIB + 12_345,
    ];
    let mut running = tokio::task::JoinSet::new();
    for variant in 0..sizes.len() * 6 {
        if running.len() >= 4 {
            running.join_next().await.unwrap().unwrap();
        }
        running.spawn(async move {
            let password = SecretString::new("Zuverlässig 2026");
            let (size, kind) = (sizes[variant / 6], variant % 6);
            let data = sample(kind, size, variant as u64 + 1);
            let label = format!("kind {kind}, {size} bytes");
            let password = (variant / 6 + kind).is_multiple_of(2).then_some(&password);
            round_trip(&data, variant, password, &label).await;
        });
    }
    while let Some(done) = running.join_next().await {
        done.unwrap();
    }
}

/// Large archives are opened in several places, small ones completely.
#[cfg(unix)]
#[tokio::test]
async fn large_archives_are_compared_in_parts() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let [script, log, source] =
        ["lzlab-recording", "calls.log", "db.bak"].map(|name| dir.path().join(name));
    let real = program().canonicalize().unwrap();
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            real.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Mostly a hole in the file, so that the test stays quick.
    std::fs::write(&source, sample(4, MIB, 5)).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&source)
        .unwrap();
    let size = 70 * MIB as u64 + 3;
    file.set_len(size).unwrap();

    let mut config = LzLabConfig::new(script);
    config.max_memory_mib = Some(3000);
    config.decode_threads = Some(2);
    LzLabArchiver::new(config)
        .unwrap()
        .pack_verified(
            &source,
            &dir.path().join("db.lzl"),
            &dir.path().join("db.lzr"),
            LzLabProfile::Compact,
            2,
            32,
            &ArchiveProgressHooks::default(),
        )
        .await
        .unwrap();
    let calls = std::fs::read_to_string(&log).unwrap();
    let ranges: Vec<(u64, u64)> = calls
        .lines()
        .filter(|line| line.starts_with("unpack-range "))
        .map(|line| {
            assert!(line.contains("--max-memory 3000 "), "{line}");
            assert!(line.contains("--decode-threads 2 "), "{line}");
            let mut words = line.rsplit(' ').map(|w| w.parse().unwrap());
            let length = words.next().unwrap();
            (words.next().unwrap(), length)
        })
        .collect();
    let part = 8 * MIB as u64;
    assert_eq!(ranges.len(), 8);
    assert_eq!(ranges[0], (0, part));
    assert_eq!(ranges[7], (size - part, part));
    assert!(ranges.windows(2).all(|w| w[0].0 <= w[1].0));
    assert!(
        ranges
            .iter()
            .all(|(offset, length)| offset + length <= size)
    );
}

/// A damaged archive may fail, but must never return data.
#[tokio::test]
async fn damage_anywhere_is_noticed_and_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let hooks = ArchiveProgressHooks::default();
    let password = SecretString::new("Zuverlässig 2026");
    let events: Arc<Mutex<Vec<LzLabEvent>>> = Arc::default();
    let sink = Arc::clone(&events);
    let lzlab = bundled().with_observer(LzLabObserver::new(move |event| {
        sink.lock().unwrap().push(event);
    }));
    let [source, archive, parity, bad, fixed, out] = [
        "db.bak",
        "db.lzl",
        "db.lzr",
        "bad.lzl",
        "fixed.lzl",
        "out.bak",
    ]
    .map(|name| dir.path().join(name));
    std::fs::write(&source, sample(4, 5 * MIB, 7)).unwrap();
    let (sha256, size) = sha256_file(&source).unwrap();

    for password in [None, Some(&password)] {
        let packed = lzlab
            .pack_verified_with_codec(
                &source,
                &archive,
                &parity,
                LzLabProfile::Compact,
                LzLabCodec::Zstd,
                2,
                32,
                password,
                &hooks,
            )
            .await
            .unwrap();
        let good = std::fs::read(&archive).unwrap();
        let last = good.len() - 1;
        let mut damaged: Vec<(String, Vec<u8>)> =
            [0, 9, 20, 64, last / 3, last / 2, last - 9, last]
                .into_iter()
                .map(|at| {
                    let mut bytes = good.clone();
                    bytes[at] ^= 0x01;
                    (format!("bit flip at {at}"), bytes)
                })
                .collect();
        damaged.push(("cut off".into(), good[..good.len() - 1000].to_vec()));
        damaged.push(("longer".into(), [good.as_slice(), b"x"].concat()));
        for (label, bytes) in damaged {
            std::fs::write(&bad, bytes).unwrap();
            lzlab
                .unpack_verified_for_variant(&bad, &out, size, &sha256, None, password, &hooks)
                .await
                .unwrap_err();
            assert!(!out.exists(), "{label}");
            if label == "longer" {
                continue;
            }
            lzlab
                .repair_archive(&bad, &parity, &fixed, &packed.archive_sha256, &hooks)
                .await
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert!(std::fs::read(&fixed).unwrap() == good, "{label}");
            std::fs::remove_file(&fixed).unwrap();
        }
        std::fs::remove_file(&archive).unwrap();
        std::fs::remove_file(&parity).unwrap();
    }

    let events = events.lock().unwrap();
    let count = |step, is_ok| {
        events
            .iter()
            .filter(|e| e.step == step && e.outcome.is_ok() == is_ok)
            .count()
    };
    assert_eq!(count(LzLabStep::Pack, true), 2);
    assert_eq!(count(LzLabStep::Repair, true), 18);
    // With encryption the program cannot tell damage from a wrong password.
    assert!(count(LzLabStep::Unpack, false) >= 10);
    assert!(events.iter().all(|e| e.file_name.ends_with(".lzl")));
}

/// A program that verifies its own work but cannot open the archive afterwards.
#[cfg(unix)]
#[tokio::test]
async fn an_archive_that_does_not_open_again_fails_the_backup() {
    use std::os::unix::fs::PermissionsExt;
    let real = program().canonicalize().unwrap();
    for (broken, expected) in [
        (
            "echo 'block 3: checksum mismatch' >&2; exit 4",
            "cannot be opened again",
        ),
        // Right size, one wrong byte.
        (
            r#"'REAL' "$@" || exit $?; printf X | dd of="$out" bs=1 seek=70000 conv=notrunc 2>/dev/null"#,
            "returns other data",
        ),
        // Too short.
        (r#": > "$out""#, "returns other data"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("lzlab-broken");
        let body = format!(
            "#!/bin/sh\nif [ \"$1\" != unpack-range ]; then exec 'REAL' \"$@\"; fi\n\
             out=$(while [ \"$1\" != -- ]; do shift; done; printf %s \"$3\")\n{broken}\n"
        );
        std::fs::write(&script, body.replace("REAL", real.to_str().unwrap())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let source = dir.path().join("db.bak");
        std::fs::write(&source, sample(4, MIB, 3)).unwrap();

        let events: Arc<Mutex<Vec<LzLabEvent>>> = Arc::default();
        let sink = Arc::clone(&events);
        let err = LzLabArchiver::new(LzLabConfig::new(script))
            .unwrap()
            .with_observer(LzLabObserver::new(move |e| sink.lock().unwrap().push(e)))
            .pack_verified(
                &source,
                &dir.path().join("db.lzl"),
                &dir.path().join("db.lzr"),
                LzLabProfile::Compact,
                2,
                32,
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap_err();
        assert!(
            err.is_damage() && err.to_string().contains(expected),
            "{err}"
        );
        let event = events.lock().unwrap().pop().unwrap();
        assert_eq!(
            (event.step, event.file_name.as_str()),
            (LzLabStep::Pack, "db.lzl")
        );
        assert!(event.outcome.is_err());
        // Nothing is left that could be uploaded.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}

/// One part of a large backup fails while the others are still being unpacked.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_part_leaves_no_files_of_the_other_parts() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("lzlab-broken");
    let real = program().canonicalize().unwrap();
    // The last two arguments are the offset and the length.
    let body = format!(
        "#!/bin/sh\nif [ \"$1\" = unpack-range ]; then\n\
         case \"$*\" in *' 0 8388608') echo broken >&2; exit 4 ;; esac\n\
         '{real}' \"$@\" || exit $?\nsleep 0.3\nexit 0\nfi\nexec '{real}' \"$@\"\n",
        real = real.display()
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let source = dir.path().join("db.bak");
    std::fs::File::create(&source)
        .unwrap()
        .set_len(70 * MIB as u64)
        .unwrap();
    let err = LzLabArchiver::new(LzLabConfig::new(script).with_max_threads(4))
        .unwrap()
        .pack_verified(
            &source,
            &dir.path().join("db.lzl"),
            &dir.path().join("db.lzr"),
            LzLabProfile::Compact,
            2,
            32,
            &ArchiveProgressHooks::default(),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("cannot be opened again"), "{err}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

/// Long run with random data. `LZLAB_SOAK_SECONDS` sets the time, `LZLAB_SOAK_SEED` repeats a run.
#[tokio::test]
#[ignore = "long; runs in the integration workflow"]
async fn soak_with_random_data() {
    let from_env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
    let seconds = from_env("LZLAB_SOAK_SECONDS").unwrap_or(60);
    let seed = from_env("LZLAB_SOAK_SEED").unwrap_or_else(|| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        now.unwrap().as_secs()
    });
    println!("LZLAB_SOAK_SEED={seed}");
    let password = SecretString::new("Zuverlässig 2026");
    let mut random = noise(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut next = move || {
        let bytes: Vec<u8> = random.by_ref().take(8).collect();
        u64::from_le_bytes(bytes.try_into().unwrap())
    };
    let started = Instant::now();
    let (mut runs, mut packed_mib) = (0, 0);
    while started.elapsed() < Duration::from_secs(seconds) {
        // Every fifth backup is larger than what is compared completely after packing.
        let largest = if runs % 5 == 4 { 90 * MIB } else { 20 * MIB };
        let size = usize::try_from(next()).unwrap() % largest + 1;
        let mut data = Vec::with_capacity(size);
        while data.len() < size {
            let part = usize::try_from(next()).unwrap() % (6 * MIB) + 1;
            let kind = usize::try_from(next() % 6).unwrap();
            data.extend(sample(kind, part.min(size - data.len()), next()));
        }
        let variant = usize::try_from(next() % 100).unwrap();
        let encrypted = next() % 2 == 0;
        let label = format!("seed {seed}, run {runs}, {size} bytes");
        round_trip(&data, variant, encrypted.then_some(&password), &label).await;
        runs += 1;
        packed_mib += size / MIB;
    }
    println!("{runs} backups, {packed_mib} MiB packed, unpacked and compared");
    assert!(runs > 0);
}
