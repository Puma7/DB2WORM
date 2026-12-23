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
    /// Unchanged since the FULL, so its content is only there.
    #[serde(rename = "b", default, skip_serializing_if = "std::ops::Not::not")]
    pub is_in_base: bool,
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
    let Some(head) = path.get(..folder.len()) else {
        return false;
    };
    let is_same = if is_windows_archive_path(folder) {
        head.to_lowercase() == folder.to_lowercase()
    } else {
        head == folder
    };
    is_same && matches!(path.as_bytes().get(folder.len()), None | Some(b'/'))
}

/// File backups that can be restored, newest first: every FULL, and each DIFF with a FULL before it.
#[must_use]
pub fn restorable_file_backups(manifests: &[BackupManifest]) -> Vec<&BackupManifest> {
    let first_full = manifests
        .iter()
        .filter(|m| m.engine == DatabaseEngine::Files && m.backup_kind == BackupKind::Full)
        .map(|m| m.created_at_utc)
        .min();
    let mut usable: Vec<&BackupManifest> = manifests
        .iter()
        .filter(|m| {
            m.engine == DatabaseEngine::Files
                && (m.backup_kind == BackupKind::Full
                    || first_full.is_some_and(|full| full < m.created_at_utc))
        })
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
            ("/srv/../etc", None),
            ("", None),
        ] {
            assert_eq!(archive_path(original).as_deref(), expected, "{original}");
        }
        assert!(is_at_or_below("srv/a", "srv/a"));
        assert!(is_at_or_below("srv/a/b", "srv/a"));
        assert!(!is_at_or_below("srv/ab", "srv/a"));
        assert!(is_at_or_below("D/Images/x", "D/images"));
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
        for ns in [0, 5, -5, 1_800_000_000_123_456_789] {
            assert_eq!(mtime_ns(system_time(ns)), ns);
        }
    }
}
