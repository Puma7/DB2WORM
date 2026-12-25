//! Small `.lzl` archives from every LZLab version that DB2WORM shipped since 1.0.0-rc.26.
//!
//! Backups are kept for months, so a newer program must read what an older one wrote. The tests and
//! the daily check of the service unpack all of them. They must never be replaced or removed; a new
//! LZLab version adds its own (see `vendor/lzlab/README.md`).

/// Password of the encrypted reference archives. It protects nothing.
pub const REFERENCE_PASSWORD: &str = "DB2WORM Referenz 2026 äöü";
/// SHA-256 of [`reference_backup`].
pub const REFERENCE_SHA256: &str =
    "feac73a586f46822d10cf37eacd2922c88aef3f6727aa5f60d75a06ab69d6825";

/// A stored archive that holds [`reference_backup`].
#[derive(Debug, Clone, Copy)]
pub struct ReferenceArchive {
    /// LZLab version that wrote it.
    pub version: &'static str,
    pub name: &'static str,
    pub bytes: &'static [u8],
    pub is_encrypted: bool,
}

macro_rules! reference_archives {
    ($($version:literal { $($name:literal: $is_encrypted:literal),+ $(,)? })+) => {
        &[$($(ReferenceArchive {
            version: $version,
            name: $name,
            bytes: include_bytes!(concat!("../reference/", $version, "/", $name, ".lzl")),
            is_encrypted: $is_encrypted,
        }),+),+]
    };
}

pub const REFERENCE_ARCHIVES: &[ReferenceArchive] = reference_archives! {
    "0.9.0" {
        "compact": false, "plain": false, "hybrid": false, "utf16": false, "lz4": false,
        "encrypted": true, "xchacha20": true,
    }
    "0.9.3" {
        "compact": false, "plain": false, "hybrid": false, "utf16": false, "lz4": false,
        "encrypted": true, "xchacha20": true,
    }
    "0.9.4" {
        "compact": false, "plain": false, "hybrid": false, "utf16": false, "lz4": false,
        "encrypted": true, "xchacha20": true,
    }
    "0.9.6" {
        "compact": false, "plain": false, "hybrid": false, "utf16": false, "lz4": false,
        "encrypted": true, "xchacha20": true,
    }
    "0.9.7" {
        "compact": false, "plain": false, "hybrid": false, "utf16": false, "lz4": false,
        "encrypted": true, "xchacha20": true,
    }
};

/// The backup inside every reference archive: table rows, UTF-16 text, noise and almost
/// empty pages, a little more than one 4 MiB block. Must never change.
#[must_use]
pub fn reference_backup() -> Vec<u8> {
    let mut out = Vec::new();
    for row in 0..1_500_u32 {
        out.extend_from_slice(
            format!("{row:08};Auftrag;Leipzig;offen;{}\n", row * 7919 % 9973).as_bytes(),
        );
    }
    for row in 0..700_u32 {
        let text = format!("Kunde {row} Größe {}\0", row * 31 % 211);
        out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    }
    out.extend(noise(0x9e37_79b9_7f4a_7c15).take(4096));
    for page in 0_u32.. {
        if out.len() > 4 * 1024 * 1024 + 100_000 {
            break;
        }
        out.extend_from_slice(&page.to_le_bytes());
        out.resize(out.len() + 8188, 0);
    }
    out
}

/// Reproducible bytes that do not compress. `seed` must not be 0.
pub fn noise(seed: u64) -> impl Iterator<Item = u8> {
    let mut state = seed;
    std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()
    })
    .flatten()
}

/// New data for the daily check: the reference backup followed by text, noise and UTF-16 that depend
/// on `seed`. The same seed gives the same data, so a failed check can be repeated.
#[must_use]
pub fn daily_backup(seed: u64) -> Vec<u8> {
    const PART: usize = 4 * 1024 * 1024;
    let mut random = noise(seed | 1);
    let mut out = reference_backup();
    out.extend(random.by_ref().take(PART));
    let rows = random
        .by_ref()
        .flat_map(|b| format!("{b:05};Leipzig;offen;{}\n", b % 7).into_bytes());
    out.extend(rows.take(PART));
    out.extend(random.flat_map(|b| [b % 90 + 32, 0]).take(PART));
    out
}
