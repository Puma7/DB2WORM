//! Finds the files of a job.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use db2worm_core::file_index::{EntryKind, IndexEntry, archive_name, archive_path, mtime_ns};

use super::BaseState;
use super::frozen::{SourceView, may_hide_changes};
use super::sqlite;
use crate::file_jobs::FileJobConfig;

/// One file, folder or link that belongs into the backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FoundEntry {
    pub(super) source: PathBuf,
    pub(super) entry: IndexEntry,
    /// A journal of SQLite lies next to the file, so its size and date do not show every change.
    pub(super) has_journal: bool,
}

/// Path and reason of something that could not be read.
pub(super) type Problem = (String, String);

#[derive(Debug, Default)]
pub(super) struct Scan {
    pub(super) found: Vec<FoundEntry>,
    pub(super) problems: Vec<Problem>,
    /// Archive paths of folders that could not be read. What the base has below them still counts.
    pub(super) unreadable: Vec<String>,
    /// Where the files are read.
    pub(super) view: SourceView,
}

impl Scan {
    fn add_unreadable(&mut self, source: &Path, archive_path: &str, reason: String) {
        self.problems.push((source.display().to_string(), reason));
        self.unreadable.push(archive_path.to_string());
    }

    /// Marks what is unchanged since the FULL, and keeps the last known state of folders that
    /// cannot be read right now.
    pub(super) fn compare_with(&mut self, base: &BaseState) {
        let known: HashMap<&str, &IndexEntry> =
            base.entries.iter().map(|e| (e.path.as_str(), e)).collect();
        for item in &mut self.found {
            item.entry.is_in_base = known.get(item.entry.path.as_str()).is_some_and(|old| {
                let new = &item.entry;
                (old.kind, old.size, old.mtime_ns, old.mode)
                    == (new.kind, new.size, new.mtime_ns, new.mode)
            }) && !(item.entry.kind == EntryKind::File
                && may_hide_changes(&item.source, item.entry.size, item.entry.mtime_ns));
        }
    }

    /// Entries of the base below folders that cannot be read right now.
    pub(super) fn kept_from<'a>(
        &'a self,
        base: &'a BaseState,
    ) -> impl Iterator<Item = &'a IndexEntry> {
        base.entries
            .iter()
            .filter(|e| self.unreadable.iter().any(|dir| is_below(&e.path, dir)))
    }

    /// Bytes that this backup has to read.
    pub(super) fn bytes_to_read(&self) -> u64 {
        self.found
            .iter()
            .filter(|f| !f.entry.is_in_base || f.has_journal)
            .map(|f| f.entry.size)
            .sum()
    }
}

fn is_below(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || folder.is_empty())
}

/// Lists everything below the folders of `job`. Links are stored as links and never followed.
/// `own_folders` hold the data of DB2WORM (among it the keys) and are left out. `None` when
/// cancelled.
pub(super) fn scan(
    job: &FileJobConfig,
    own_folders: &[PathBuf],
    view: SourceView,
    base: Option<&BaseState>,
    cancel: &AtomicBool,
) -> Option<Scan> {
    let own: Vec<PathBuf> = own_folders
        .iter()
        .map(|dir| std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone()))
        .collect();
    let rules: Vec<Rule> = job.exclude.iter().filter_map(|p| Rule::new(p)).collect();
    let mut result = Scan {
        view,
        ..Scan::default()
    };
    for folder in &job.folders {
        let Some(in_archive) = archive_path(&folder.to_string_lossy()) else {
            continue; // refused by `validate_file_jobs`
        };
        if is_excluded(&rules, &in_archive) {
            continue;
        }
        // The real path, so that a link given as the folder itself works.
        let root = match std::fs::canonicalize(folder) {
            Ok(root) => root,
            Err(err) => {
                result.add_unreadable(folder, &in_archive, reason(&err));
                continue;
            }
        };
        if own.iter().any(|dir| root.starts_with(dir)) {
            result.add_unreadable(
                folder,
                &in_archive,
                "this folder belongs to DB2WORM and is not backed up".to_string(),
            );
            continue;
        }
        // Nothing at all, so not only because of the exclusions.
        let is_empty = std::fs::read_dir(result.view.path(&root))
            .is_ok_and(|mut entries| entries.next().is_none());
        let known = result.found.len();
        walk(root, in_archive.clone(), &own, &rules, &mut result, cancel)?;
        let had_files = base.is_some_and(|b| {
            b.entries
                .iter()
                .any(|e| e.kind == EntryKind::File && is_below(&e.path, &in_archive))
        });
        if is_empty && had_files {
            // Typical for a drive that is not connected: only its empty mount point is left. The
            // folder itself comes from the base then, like all below it.
            result.found.truncate(known);
            result.add_unreadable(
                folder,
                &in_archive,
                "the folder is empty, but had files before; is the drive connected?".to_string(),
            );
        }
    }
    Some(result)
}

fn walk(
    root: PathBuf,
    root_in_archive: String,
    own: &[PathBuf],
    rules: &[Rule],
    result: &mut Scan,
    cancel: &AtomicBool,
) -> Option<()> {
    let mut open = vec![(root, root_in_archive, false)];
    while let Some((source, in_archive, has_journal)) = open.pop() {
        if cancel.load(Ordering::Acquire) {
            return None;
        }
        let meta = match std::fs::symlink_metadata(result.view.path(&source)) {
            Ok(meta) => meta,
            // Deleted since its folder was listed.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                result.add_unreadable(&source, &in_archive, reason(&err));
                continue;
            }
        };
        let kind = if meta.is_symlink() {
            if cfg!(windows) {
                continue; // cannot be restored there
            }
            EntryKind::Link
        } else if meta.is_dir() {
            EntryKind::Folder
        } else if meta.is_file() {
            EntryKind::File
        } else {
            continue; // sockets, pipes and devices have no content
        };
        if kind == EntryKind::Folder {
            let listed = std::fs::read_dir(result.view.path(&source))
                .and_then(|entries| entries.collect::<Result<Vec<_>, _>>());
            match listed {
                Ok(mut children) => {
                    children.sort_by_key(|c| std::cmp::Reverse(c.file_name()));
                    let is_frozen = result.view.is_frozen(&source);
                    let with_journal: HashSet<OsString> = children
                        .iter()
                        .filter(|_| !is_frozen)
                        .filter_map(|c| sqlite::database_of_journal(&c.file_name()))
                        .collect();
                    for child in children {
                        let file_name = child.file_name();
                        let name = archive_name(file_name.as_encoded_bytes());
                        let path = if in_archive.is_empty() {
                            name
                        } else {
                            format!("{in_archive}/{name}")
                        };
                        let child = source.join(&file_name);
                        if !own.contains(&child) && !is_excluded(rules, &path) {
                            open.push((child, path, with_journal.contains(&file_name)));
                        }
                    }
                }
                Err(err) => {
                    result.add_unreadable(&source, &in_archive, reason(&err));
                    continue;
                }
            }
        }
        if in_archive.is_empty() {
            continue; // the root folder `/` itself
        }
        result.found.push(FoundEntry {
            source,
            entry: IndexEntry {
                path: in_archive,
                kind,
                size: if kind == EntryKind::File {
                    meta.len()
                } else {
                    0
                },
                mtime_ns: meta.modified().map_or(0, mtime_ns),
                mode: mode(&meta),
                is_in_base: false,
                sha256: None,
            },
            has_journal: has_journal && kind == EntryKind::File,
        });
    }
    Some(())
}

/// See [`IndexEntry::mode`].
pub(super) fn mode(meta: &std::fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

pub(super) fn reason(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::NotFound => "not found".to_string(),
        std::io::ErrorKind::PermissionDenied => "DB2WORM has no permission to read it".to_string(),
        _ => err.to_string(),
    }
}

/// One line of the exclusions.
#[derive(Debug)]
pub(super) struct Rule {
    pattern: Vec<char>,
    /// Compared with the whole path instead of the name.
    is_path: bool,
}

impl Rule {
    pub(super) fn new(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (pattern, is_path) = match archive_path(raw) {
            Some(path) => (path, true),
            None => (raw.trim_matches(['/', '\\']).to_string(), false),
        };
        (!pattern.is_empty()).then(|| Self {
            pattern: fold_case(&pattern),
            is_path,
        })
    }

    pub(super) fn matches(&self, name: &str, path: &str) -> bool {
        matches_wildcard(
            &self.pattern,
            &fold_case(if self.is_path { path } else { name }),
        )
    }
}

fn is_excluded(rules: &[Rule], path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    rules.iter().any(|r| r.matches(name, path))
}

/// Windows ignores upper and lower case in names.
fn fold_case(text: &str) -> Vec<char> {
    if cfg!(windows) {
        text.to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    }
}

/// `*` stands for any text, `?` for one character.
fn matches_wildcard(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut last_star: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&'*') {
            last_star = Some((p, t));
            p += 1;
        } else if pattern.get(p).is_some_and(|c| *c == '?' || *c == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((star, from)) = last_star {
            // Let the last star take one more character.
            last_star = Some((star, from + 1));
            p = star + 1;
            t = from + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}
