//! Format of the backups of files and folders (Beta): the index inside each backup and the rules for
//! the paths in it.
//!
//! The packing in `db2worm-daemon` and the restore in `db2worm-restore` both use it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{BackupId, BackupKind, BackupManifest, DatabaseEngine};

/// Name of the index inside the tar file.
pub const INDEX_ENTRY: &str = ".db2worm/index.json";

pub const INDEX_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Folder,
    Link,
}

/// One file, folder or symbolic link. The short field names keep the index small.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// Path inside the archive, see [`archive_path`].
    #[serde(rename = "p")]
    pub path: String,
    #[serde(rename = "k")]
    pub kind: EntryKind,
    #[serde(rename = "s")]
    pub size: u64,
    #[serde(rename = "m")]
    pub mtime_ns: i64,
    /// Access rights (`rwxrwxrwx`), only on Unix. A change of them alone also makes a file new.
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Unchanged since the FULL, so its content is only there.
    #[serde(rename = "b", default, skip_serializing_if = "std::ops::Not::not")]
    pub is_in_base: bool,
    /// SHA-256 of a copied SQLite database, whose size and date do not show every change.
    #[serde(rename = "h", default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// All files that existed when the backup ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndex {
    pub version: u32,
    pub job_name: String,
    pub created_at_utc: DateTime<Utc>,
    /// The FULL that a DIFF builds on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_backup_id: Option<BackupId>,
    pub folders: Vec<String>,
    pub entries: Vec<IndexEntry>,
}

/// Text for a file name that keeps every byte, because a name on Unix need not be valid text: a byte
/// that is not is written as U+FFFD and two hex digits, and so are the bytes of a real U+FFFD. Two
/// different names therefore never get the same text. Reversed by [`archive_name_bytes`].
#[must_use]
pub fn archive_name(raw: &[u8]) -> String {
    let mut text = String::with_capacity(raw.len());
    let escape = |text: &mut String, bytes: &[u8]| {
        for byte in bytes {
            text.push(char::REPLACEMENT_CHARACTER);
            text.push_str(&hex::encode_upper([*byte]));
        }
    };
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == char::REPLACEMENT_CHARACTER {
                escape(&mut text, c.encode_utf8(&mut [0; 4]).as_bytes());
            } else {
                text.push(c);
            }
        }
        escape(&mut text, chunk.invalid());
    }
    text
}

/// The bytes of a name from [`archive_name`].
#[must_use]
pub fn archive_name_bytes(text: &str) -> Vec<u8> {
    let mut parts = text.split(char::REPLACEMENT_CHARACTER);
    let mut raw = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        match part.get(..2).and_then(|digits| hex::decode(digits).ok()) {
            Some(byte) => {
                raw.extend(byte);
                raw.extend_from_slice(&part.as_bytes()[2..]);
            }
            None => {
                raw.extend_from_slice("\u{FFFD}".as_bytes());
                raw.extend_from_slice(part.as_bytes());
            }
        }
    }
    raw
}

/// Path inside the archive for an absolute path of a server: `/srv/a` becomes `srv/a`, `D:\a`
/// becomes `D/a`, `\\nas\share\a` becomes `UNC/nas/share/a`. Works on every system, so that a
/// Windows backup can be restored on Linux. Names are written as in [`archive_name`]. `None` for a relative path or one with `..`.
#[must_use]
pub fn archive_path(original: &str) -> Option<String> {
    let raw = original.trim();
    // `fs::canonicalize` writes `\\?\D:\a` and `\\?\UNC\nas\share`.
    let raw = raw.strip_prefix(r"\\?\").map_or_else(
        || raw.to_string(),
        |rest| {
            rest.strip_prefix(r"UNC\")
                .map_or_else(|| rest.to_string(), |share| format!(r"\\{share}"))
        },
    );
    let bytes = raw.as_bytes();
    let has_drive =
        bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':');
    let (prefix, rest) = if has_drive {
        let rest = raw[2..].replace('\\', "/");
        if !rest.is_empty() && !rest.starts_with('/') {
            return None;
        }
        (raw[..1].to_ascii_uppercase(), rest)
    } else if let Some(share) = raw.strip_prefix(r"\\") {
        ("UNC".to_string(), share.replace('\\', "/"))
    } else if raw.starts_with('/') {
        (String::new(), raw)
    } else {
        return None;
    };
    let mut parts: Vec<&str> = vec![prefix.as_str()];
    parts.extend(rest.split('/'));
    parts.retain(|part| !part.is_empty() && *part != ".");
    (!parts.contains(&"..")).then(|| archive_name(parts.join("/").as_bytes()))
}

/// Paths from Windows ignore upper and lower case.
fn is_windows_archive_path(path: &str) -> bool {
    let first = path.split('/').next().unwrap_or_default();
    first == "UNC" || (first.len() == 1 && first.as_bytes()[0].is_ascii_uppercase())
}

/// Whether an entry is `folder` itself or lies in it.
#[must_use]
pub fn is_at_or_below(path: &str, folder: &str) -> bool {
    if folder.is_empty() {
        return true;
    }
    let ignores_case = is_windows_archive_path(folder);
    let mut parts = path.split('/');
    folder.split('/').all(|expected| {
        parts.next().is_some_and(|part| {
            // Whole names: upper and lower case of a letter can differ in length.
            part == expected || (ignores_case && part.to_lowercase() == expected.to_lowercase())
        })
    })
}

/// Name of the tar file inside the archive. For a DIFF it names the FULL that it builds on, so that
/// the manifests alone show whether that FULL is still there.
#[must_use]
pub fn tar_file_name(job_id: &str, base: Option<BackupId>) -> String {
    match base {
        Some(base) => format!("{job_id}{DIFF_MARK}{base}{TAR_SUFFIX}"),
        None => format!("{job_id}_FULL{TAR_SUFFIX}"),
    }
}

const DIFF_MARK: &str = "_DIFF_";
const TAR_SUFFIX: &str = ".tar";

/// The id of the FULL that the DIFF `of` was made from, as [`tar_file_name`] wrote it.
#[must_use]
pub fn base_id_of_diff(of: &BackupManifest) -> Option<&str> {
    of.original_file_name
        .strip_suffix(TAR_SUFFIX)
        .and_then(|name| name.rsplit_once(DIFF_MARK))
        .map(|(_, id)| id)
}

/// The FULL that is needed to restore the file backup `of`: itself, or the one that a DIFF builds on.
/// `None` when it is missing.
#[must_use]
pub fn full_for<'a>(
    of: &BackupManifest,
    manifests: &'a [BackupManifest],
) -> Option<&'a BackupManifest> {
    let mut fulls = manifests
        .iter()
        .filter(|m| m.engine == DatabaseEngine::Files && m.backup_kind == BackupKind::Full);
    if of.backup_kind == BackupKind::Full {
        return fulls.find(|m| m.backup_id == of.backup_id);
    }
    match base_id_of_diff(of) {
        Some(id) => fulls.find(|m| m.backup_id.to_string() == id),
        None => fulls
            .filter(|m| m.created_at_utc < of.created_at_utc)
            .max_by_key(|m| m.created_at_utc),
    }
}

/// File backups that can be restored, newest first: every FULL, and each DIFF whose FULL is there.
#[must_use]
pub fn restorable_file_backups(manifests: &[BackupManifest]) -> Vec<&BackupManifest> {
    let mut usable: Vec<&BackupManifest> = manifests
        .iter()
        .filter(|m| m.engine == DatabaseEngine::Files && full_for(m, manifests).is_some())
        .collect();
    usable.sort_by_key(|m| std::cmp::Reverse(m.created_at_utc));
    usable
}

/// Reverse of [`mtime_ns`].
#[must_use]
pub fn system_time(ns: i64) -> SystemTime {
    let offset = Duration::from_nanos(ns.unsigned_abs());
    let time = if ns >= 0 {
        UNIX_EPOCH.checked_add(offset)
    } else {
        UNIX_EPOCH.checked_sub(offset)
    };
    time.unwrap_or(UNIX_EPOCH)
}

/// Nanoseconds since 1970, as stored in [`IndexEntry::mtime_ns`].
#[must_use]
pub fn mtime_ns(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_nanos()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_nanos()).map_or(i64::MIN, |ns| -ns),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn archive_paths_of_all_systems() {
        for (original, expected) in [
            ("/srv/images/", Some("srv/images")),
            ("/srv/./a//b", Some("srv/a/b")),
            ("/", Some("")),
            (r"d:\Images\2026", Some("D/Images/2026")),
            (r"D:\", Some("D")),
            ("D:/a", Some("D/a")),
            (r"\\nas\share\a", Some("UNC/nas/share/a")),
            (r"\\?\D:\a", Some("D/a")),
            (r"\\?\UNC\nas\share", Some("UNC/nas/share")),
            ("D:a", None),
            ("images", None),
            ("ab/c", None),
            ("/srv/../etc", None),
            ("", None),
        ] {
            assert_eq!(archive_path(original).as_deref(), expected, "{original}");
        }
        assert!(is_at_or_below("srv/a", "srv/a"));
        assert!(is_at_or_below("srv/a/b", "srv/a"));
        assert!(!is_at_or_below("srv/ab", "srv/a"));
        assert!(is_at_or_below("D/Images/x", "D/images"));
        assert!(is_at_or_below("UNC/nas/A", "UNC/NAS/a"));
        // `ẞ` has three bytes, `ß` two.
        assert!(is_at_or_below("D/Straße/x", "D/STRAẞE"));
        assert!(is_at_or_below("D/STRAẞE/x", "D/straße"));
        assert!(!is_at_or_below("D", "D/a"));
        for (path, folder) in [("srv/A", "srv/a"), ("Srv/A", "Srv/a"), ("s/A", "s/a")] {
            assert!(!is_at_or_below(path, folder), "{path}");
        }
    }

    #[test]
    fn names_that_are_no_valid_text_stay_different() {
        for raw in [
            &b"plain/\xC3\xA4.txt"[..],
            b"a\xFF",
            b"a\xFE",
            b"\xC3",
            b"\xFFFF",
            "\u{FFFD}".as_bytes(),
            "\u{FFFD}FF".as_bytes(),
        ] {
            assert_eq!(archive_name_bytes(&archive_name(raw)), raw);
        }
        assert_eq!(archive_name("srv/ä".as_bytes()), "srv/ä");
        assert_ne!(archive_name(b"a\xFF"), archive_name(b"a\xFE"));
        assert_ne!(archive_name(b"\xFF"), archive_name("\u{FFFD}FF".as_bytes()));
        assert_eq!(archive_name_bytes("a\u{FFFD}"), "a\u{FFFD}".as_bytes());
    }

    #[test]
    fn times_before_1970_survive() {
        // Windows counts in steps of 100 ns.
        for ns in [0, 500, -500, 1_800_000_000_123_456_700] {
            assert_eq!(mtime_ns(system_time(ns)), ns);
        }
    }

    fn manifest(
        engine: DatabaseEngine,
        kind: BackupKind,
        minute: i64,
        original: &str,
    ) -> BackupManifest {
        let created_at_utc = DateTime::from_timestamp(minute * 60, 0).unwrap();
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "backup_id": BackupId::new(),
            "engine": engine,
            "database_name": "images",
            "backup_kind": kind,
            "is_copy_only": false,
            "created_at_utc": created_at_utc,
            "created_at_epoch": created_at_utc.timestamp(),
            "archive_file_name": "a.7z",
            "archive_size_bytes": 1,
            "archive_sha256": "",
            "original_file_name": original,
            "original_size_bytes": 1,
            "encrypted": true,
            "header_encrypted": true,
            "compression_level": 1,
            "server_free_bytes": 0,
            "worm_level_at_upload": crate::WormProtectionLevel::Configured,
            "mssql_lsn": null,
            "tool_version": "1",
        }))
        .unwrap()
    }

    #[test]
    fn a_diff_needs_exactly_the_full_it_was_made_from() {
        use {BackupKind::Diff, BackupKind::Full, DatabaseEngine::Files};
        assert_eq!(tar_file_name("images", None), "images_FULL.tar");
        let old = manifest(Files, Full, 1, "images_FULL.tar");
        let new = manifest(Files, Full, 3, "images_FULL.tar");
        let of = |base: &BackupManifest, minute| {
            let name = tar_file_name("images", Some(base.backup_id));
            manifest(Files, Diff, minute, &name)
        };
        let old_diff = of(&old, 2);
        let new_diff = of(&new, 4);
        let ids = |list: &[&BackupManifest]| {
            let list: Vec<BackupManifest> = list.iter().map(|m| (*m).clone()).collect();
            restorable_file_backups(&list)
                .iter()
                .map(|m| m.backup_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(&[&old, &old_diff, &new, &new_diff]),
            [&new_diff, &new, &old_diff, &old].map(|m| m.backup_id)
        );
        // An older FULL is no replacement.
        assert_eq!(
            ids(&[&old, &old_diff, &new_diff]),
            [&old_diff, &old].map(|m| m.backup_id)
        );

        // Without the name of its base, a DIFF belongs to the newest FULL before it.
        let unnamed = manifest(Files, Diff, 3, "x.tar");
        let all = [old.clone(), new.clone(), unnamed.clone()];
        assert_eq!(full_for(&unnamed, &all), Some(&old));
        assert_eq!(full_for(&new, &all), Some(&new));
        assert_eq!(full_for(&new, &all[..1]), None);
        let database = manifest(DatabaseEngine::MsSql, Full, 1, "x");
        assert!(ids(&[&database, &unnamed]).is_empty());
    }
}
