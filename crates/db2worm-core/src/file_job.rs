//! Settings of the backup jobs for files and folders (Beta), and the rules that they must follow.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::file_index::{archive_path, is_at_or_below};

/// Prefix of the alert scope and of the coordinator key of a file backup job.
pub const FILE_JOB_SCOPE: &str = "files:";

pub const MAX_FULL_EVERY_DAYS: u32 = 366;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    /// Official external 7-Zip `.7z` (LZMA2 + AES-256 + `-mhe=on` header encryption; LGPL/BSD-3-Clause CLI).
    #[default]
    SevenZip,
    /// Standard `.zip` archive via 7-Zip (`-tzip`, AES-256 when encrypted).
    Zip,
    /// Store native database backup uncompressed without wrapping in an archive.
    None,
    /// LZLab container + paired parity (`.lzl` + `.lzr`, AES-256-GCM or XChaCha20-Poly1305 when encrypted; Zstd / Zstd Fast 1 / LZ4).
    LzLab,
}

/// Converts a free-form display name into a clean lowercase URL/config identifier.
#[must_use]
pub fn slugify_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-').to_string();
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed
    }
}

/// One `[[file_jobs]]` entry. Its files go to the same storage as the databases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileJobConfig {
    /// Also the folder name on the storage, so it never changes.
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub folders: Vec<PathBuf>,
    /// Names like `*.tmp`, or paths like `/srv/images/cache`. `*` and `?` are wildcards.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Start time in `server.timezone`, whatever `schedule_time_basis` says.
    pub start_hour: u32,
    pub start_minute: u32,
    /// ISO weekdays, 1 = Monday to 7 = Sunday.
    pub weekdays: Vec<u32>,
    /// The runs in between store only new and changed files.
    pub full_every_days: u32,
    /// `seven_zip` or `lz_lab`.
    pub format: ArchiveFormat,
    pub encrypt: bool,
    /// Folder for a second copy of every backup, for example on a USB drive or in OneDrive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_copy_dir: Option<PathBuf>,
    /// Days to keep the second copies. `None` never deletes any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_copy_retention_days: Option<u32>,
}

impl Default for FileJobConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            folders: Vec::new(),
            exclude: Vec::new(),
            start_hour: 20,
            start_minute: 0,
            weekdays: (1..=7).collect(),
            full_every_days: 30,
            format: ArchiveFormat::SevenZip,
            encrypt: true,
            local_copy_dir: None,
            local_copy_retention_days: None,
        }
    }
}

impl FileJobConfig {
    #[must_use]
    pub fn alert_scope(&self) -> String {
        format!("{FILE_JOB_SCOPE}{}", self.id)
    }
}

/// Checks all `[[file_jobs]]`. The messages say what to change.
pub fn validate_file_jobs(jobs: &[FileJobConfig]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for job in jobs {
        let name = job.name.trim();
        if name.is_empty() {
            return Err("a file backup job needs a name".to_string());
        }
        if job.id.is_empty() || slugify_id(&job.id) != job.id {
            return Err(format!(
                "file backup job '{name}': the id '{}' may only contain a-z, 0-9 and single dashes",
                job.id
            ));
        }
        if !seen.insert(job.id.as_str()) {
            return Err(format!(
                "file backup job '{name}': another job already uses the id '{}'; choose another name",
                job.id
            ));
        }
        if job.start_hour > 23 || job.start_minute > 59 {
            return Err(format!(
                "file backup job '{name}': the start time is invalid"
            ));
        }
        if job.weekdays.is_empty() || job.weekdays.iter().any(|day| !(1..=7).contains(day)) {
            return Err(format!(
                "file backup job '{name}': choose at least one weekday (1 = Monday to 7 = Sunday)"
            ));
        }
        if !(1..=MAX_FULL_EVERY_DAYS).contains(&job.full_every_days) {
            return Err(format!(
                "file backup job '{name}': full_every_days must be within 1..={MAX_FULL_EVERY_DAYS}"
            ));
        }
        if !matches!(job.format, ArchiveFormat::SevenZip | ArchiveFormat::LzLab) {
            return Err(format!(
                "file backup job '{name}': format must be seven_zip or lz_lab"
            ));
        }
        validate_folders(name, &job.folders)?;
        if let Some(dir) = job.local_copy_dir.as_ref().filter(|dir| !dir.is_absolute()) {
            return Err(format!(
                "file backup job '{name}': the folder for the second copy '{}' is not a complete path",
                dir.display()
            ));
        }
    }
    Ok(())
}

fn validate_folders(job: &str, folders: &[PathBuf]) -> Result<(), String> {
    if folders.is_empty() {
        return Err(format!(
            "file backup job '{job}': enter at least one folder"
        ));
    }
    let mut known: Vec<(String, String)> = Vec::new();
    for folder in folders {
        let shown = folder.display().to_string();
        let path = Some(folder)
            .filter(|f| f.is_absolute())
            .and_then(|_| archive_path(&shown))
            .ok_or_else(|| {
                format!(
                    "file backup job '{job}': '{shown}' is not a complete path, for example /srv/images or D:\\Images"
                )
            })?;
        for (other, other_shown) in &known {
            if is_at_or_below(&path, other) || is_at_or_below(other, &path) {
                return Err(format!(
                    "file backup job '{job}': '{shown}' and '{other_shown}' overlap; keep only the outer folder"
                ));
            }
        }
        known.push((path, shown));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn job() -> FileJobConfig {
        let folder = if cfg!(windows) {
            r"D:\Images"
        } else {
            "/srv/images"
        };
        FileJobConfig {
            id: "images".to_string(),
            name: "Images".to_string(),
            folders: vec![folder.into()],
            ..FileJobConfig::default()
        }
    }

    #[test]
    fn names_become_ids() {
        assert_eq!(
            slugify_id(" Images & Receipts (2026) "),
            "images-receipts-2026"
        );
        assert_eq!(slugify_id("--a"), "a");
        assert_eq!(slugify_id(" !!! "), "item");
        assert_eq!(job().alert_scope(), "files:images");
    }

    #[test]
    fn invalid_jobs_are_refused_with_a_hint() {
        let check = |change: fn(&mut FileJobConfig)| {
            let mut changed = job();
            change(&mut changed);
            validate_file_jobs(&[changed]).unwrap_err()
        };
        assert_eq!(validate_file_jobs(&[job()]), Ok(()));
        let mut latest = job();
        (latest.start_hour, latest.start_minute) = (23, 59);
        assert_eq!(validate_file_jobs(&[latest]), Ok(()));
        assert!(check(|j| j.folders.push(j.folders[0].clone())).contains("overlap"));
        #[cfg(windows)]
        assert!(check(|j| j.folders.push(r"d:\images".into())).contains("overlap"));
        #[cfg(unix)]
        assert!(check(|j| j.folders.push("/".into())).contains("overlap"));
        assert!(check(|j| j.name = " ".to_string()).contains("needs a name"));
        assert!(check(|j| j.id = "../x".to_string()).contains("may only contain"));
        assert!(check(|j| j.start_hour = 24).contains("start time"));
        assert!(check(|j| j.start_minute = 60).contains("start time"));
        assert!(check(|j| j.weekdays.clear()).contains("weekday"));
        assert!(check(|j| j.weekdays = vec![8]).contains("weekday"));
        assert!(check(|j| j.full_every_days = 0).contains("full_every_days"));
        assert!(check(|j| j.full_every_days = 367).contains("full_every_days"));
        assert!(check(|j| j.format = ArchiveFormat::None).contains("format"));
        assert!(check(|j| j.folders.clear()).contains("at least one folder"));
        assert!(check(|j| j.folders = vec!["images".into()]).contains("complete path"));
        assert!(check(|j| j.local_copy_dir = Some("copies".into())).contains("second copy"));
        assert!(check(|j| j.folders.push(j.folders[0].join("cache"))).contains("overlap"));
        assert!(check(|j| j.folders.insert(0, j.folders[0].join("cache"))).contains("overlap"));
        assert!(
            validate_file_jobs(&[job(), job()])
                .unwrap_err()
                .contains("already uses the id")
        );
        let mut neighbour = job();
        neighbour.folders.push(if cfg!(windows) {
            r"D:\Images2".into()
        } else {
            "/srv/images2".into()
        });
        assert_eq!(validate_file_jobs(&[neighbour]), Ok(()));
    }
}
