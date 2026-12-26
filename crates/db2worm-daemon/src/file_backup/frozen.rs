//! Reads files on Windows from a snapshot of their drive (Volume Shadow Copy Service, VSS), so that
//! files which other programs keep open are backed up too, all in the state of the same moment.
//!
//! The snapshots are made without the "writers" of VSS. SQL Server is one of them and would count
//! such a snapshot as a full backup of its databases, which breaks the chain of the DIFF backups.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

/// Where the files of the folders are read: on the drive itself, or in a snapshot of it that is
/// removed when this value is dropped.
#[derive(Debug, Default)]
pub(super) struct SourceView {
    frozen: Vec<FrozenFolder>,
    /// File with the ids of the snapshots.
    #[cfg(windows)]
    snapshot_list: Option<PathBuf>,
    /// Why some folders are read on the drive itself, although a snapshot was tried.
    failure: Option<String>,
}

/// Both paths of a folder, without links in them.
#[derive(Debug, PartialEq, Eq)]
struct FrozenFolder {
    live: PathBuf,
    snapshot: PathBuf,
}

impl SourceView {
    /// Makes snapshots of the local drives of `folders`. A folder without one is read as it is.
    #[cfg(not(windows))]
    pub(super) fn freeze(_folders: &[PathBuf], _snapshot_list: PathBuf) -> Self {
        Self::default()
    }

    #[cfg(windows)]
    pub(super) fn freeze(folders: &[PathBuf], snapshot_list: PathBuf) -> Self {
        vss::freeze(folders, snapshot_list)
    }

    fn find(&self, live: &Path) -> Option<PathBuf> {
        self.frozen.iter().find_map(|folder| {
            let rest = live.strip_prefix(&folder.live).ok()?;
            Some(if rest.as_os_str().is_empty() {
                folder.snapshot.clone()
            } else {
                folder.snapshot.join(rest)
            })
        })
    }

    /// Where to read the file or folder `live`.
    pub(super) fn path<'a>(&self, live: &'a Path) -> Cow<'a, Path> {
        self.find(live).map_or(Cow::Borrowed(live), Cow::Owned)
    }

    /// Whether nothing changes at `live` while it is read.
    pub(super) fn is_frozen(&self, live: &Path) -> bool {
        self.find(live).is_some()
    }

    pub(super) fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }
}

#[cfg(windows)]
impl Drop for SourceView {
    fn drop(&mut self) {
        if let Some(list) = self.snapshot_list.take() {
            vss::remove_snapshots(&list);
        }
    }
}

/// Whether the size and date of `live` may hide a change: Windows only writes the date of a file when
/// the program that changed it closes it. `size` and `mtime_ns` are what the scan saw.
#[cfg(windows)]
pub(super) fn may_hide_changes(live: &Path, size: u64, mtime: i64) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_DELETE: u32 = 4;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    // Without the right for others to write, this fails while a program has the file open for
    // writing. The file is closed again at once.
    let opened = std::fs::File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(live);
    match opened {
        // The program may have closed the file since the snapshot, and the date is there now.
        Ok(file) => file.metadata().is_ok_and(|meta| {
            let now = meta
                .modified()
                .map_or(0, db2worm_core::file_index::mtime_ns);
            (meta.len(), now) != (size, mtime)
        }),
        Err(err) => err.raw_os_error() == Some(ERROR_SHARING_VIOLATION),
    }
}

/// On other systems the date is always up to date.
#[cfg(not(windows))]
pub(super) fn may_hide_changes(_live: &Path, _size: u64, _mtime: i64) -> bool {
    false
}

/// What the script that makes the snapshots said about one folder.
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// Device of the snapshot, and how many parts of the path name the drive: one for `D:\`, more
    /// for a drive that is mounted in a folder.
    Snapshot {
        folder: usize,
        depth: usize,
        device: String,
    },
    Failed {
        folder: usize,
        reason: String,
    },
}

/// Reads the lines `ok <folder> <depth> <device>` and `failed <folder> <reason as Base64>`. The
/// script only writes ASCII, because its output depends on the code page of the system.
#[cfg(any(windows, test))]
fn parse_answers(output: &str) -> Vec<Answer> {
    use base64::Engine as _;
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let state = parts.next()?;
            let folder = parts.next()?.parse().ok()?;
            match state {
                "ok" => Some(Answer::Snapshot {
                    folder,
                    depth: parts.next()?.parse().ok()?,
                    device: parts
                        .next()
                        .filter(|d| d.starts_with(r"\\?\GLOBALROOT\Device\"))?
                        .to_string(),
                }),
                "failed" => Some(Answer::Failed {
                    folder,
                    reason: base64::engine::general_purpose::STANDARD
                        .decode(parts.next()?)
                        .ok()
                        .map(|raw| String::from_utf8_lossy(&raw).trim().to_string())?,
                }),
                _ => None,
            }
        })
        .collect()
}

/// `D:\Data\x` of a local drive, from the `\\?\D:\Data\x` that `fs::canonicalize` returns. `None`
/// for network drives, which have no snapshots here.
#[cfg(any(windows, test))]
fn local_path(canonical: &str) -> Option<&str> {
    let path = canonical.strip_prefix(r"\\?\")?;
    let bytes = path.as_bytes();
    (bytes.first()?.is_ascii_alphabetic() && bytes.get(1..3)? == br":\").then_some(path)
}

/// The folder inside the snapshot.
#[cfg(any(windows, test))]
fn snapshot_path(device: &str, depth: usize, local: &str) -> PathBuf {
    let rest: Vec<&str> = local
        .split('\\')
        .filter(|part| !part.is_empty())
        .skip(depth)
        .collect();
    // The root of the snapshot needs the backslash at its end.
    PathBuf::from(format!(r"{device}\{}", rest.join(r"\")))
}

#[cfg(windows)]
mod vss {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use tracing::{info, warn};

    use super::*;

    /// Windows itself gives up after a minute, but the script may have to wait for another backup.
    const TIME_LIMIT: Duration = Duration::from_secs(300);

    /// `ClientAccessible` is the kind of snapshot that is made without writers. The id is noted
    /// first, so that no snapshot is left behind for good.
    const CREATE: &str = r"
$ErrorActionPreference = 'Stop'
function Text($value) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$value)) }
$folders = @($env:DB2WORM_FOLDERS -split [string][char]10)
$volumes = @(Get-CimInstance Win32_Volume | Where-Object { $_.Name })
$made = @{}
for ($i = 0; $i -lt $folders.Count; $i++) {
  try {
    $path = $folders[$i].TrimEnd('\') + '\'
    $volume = $volumes | Where-Object { $path.StartsWith($_.Name, [StringComparison]::OrdinalIgnoreCase) } |
      Sort-Object { $_.Name.Length } -Descending | Select-Object -First 1
    if (-not $volume) { throw 'the drive was not found' }
    $name = $volume.Name
    if (-not $made.ContainsKey($name)) {
      $made[$name] = $null
      for ($try = 1; ; $try++) {
        $result = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $name; Context = 'ClientAccessible' }
        # 9: another snapshot is just being made.
        if ($result.ReturnValue -ne 9 -or $try -ge 40) { break }
        Start-Sleep -Seconds 3
      }
      if ($result.ReturnValue -ne 0) {
        $reasons = @{ 1 = 'access denied'; 4 = 'the file system of the drive has no snapshots'; 6 = 'not enough space for the snapshot'; 8 = 'the drive has too many snapshots'; 9 = 'another program is making a snapshot' }
        $reason = $reasons[[int]$result.ReturnValue]
        if (-not $reason) { $reason = 'see the Windows event log' }
        throw ('Win32_ShadowCopy.Create returned ' + $result.ReturnValue + ', ' + $reason)
      }
      Add-Content -LiteralPath $env:DB2WORM_SNAPSHOT_LIST -Value $result.ShadowID -Encoding ASCII
      $made[$name] = (Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $result.ShadowID }).DeviceObject
    }
    if (-not $made[$name]) { throw 'the snapshot of the drive failed' }
    $depth = @($name.Split('\') | Where-Object { $_ }).Count
    'ok ' + $i + ' ' + $depth + ' ' + $made[$name]
  } catch {
    'failed ' + $i + ' ' + (Text $_.Exception.Message)
  }
}";

    const REMOVE: &str = r"
$ErrorActionPreference = 'Stop'
$ids = @(Get-Content -LiteralPath $env:DB2WORM_SNAPSHOT_LIST | Where-Object { $_ -match '^\{[0-9A-Fa-f-]{36}\}$' })
Get-CimInstance Win32_ShadowCopy | Where-Object { $ids -contains $_.ID } | Remove-CimInstance
Remove-Item -LiteralPath $env:DB2WORM_SNAPSHOT_LIST";

    pub(super) fn freeze(folders: &[PathBuf], snapshot_list: PathBuf) -> SourceView {
        remove_snapshots(&snapshot_list);
        // Missing folders are reported by the scan.
        let live: Vec<PathBuf> = folders
            .iter()
            .filter_map(|folder| std::fs::canonicalize(folder).ok())
            .filter(|folder| folder.to_str().and_then(local_path).is_some())
            .collect();
        if live.is_empty() {
            return SourceView::default();
        }
        let local = |index: usize| live.get(index)?.to_str().and_then(local_path);
        let joined = (0..live.len())
            .filter_map(local)
            .collect::<Vec<_>>()
            .join("\n");
        let mut view = SourceView::default();
        view.snapshot_list = Some(snapshot_list.clone());
        let answers = snapshot_list
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .map_err(|err| err.to_string())
            .and_then(|()| run(CREATE, &snapshot_list, &joined));
        let mut failures = Vec::new();
        match answers {
            Ok(output) => {
                for answer in parse_answers(&output) {
                    match answer {
                        Answer::Snapshot {
                            folder,
                            depth,
                            device,
                        } => {
                            let Some(path) = local(folder) else { continue };
                            let snapshot = snapshot_path(&device, depth, path);
                            if is_same_kind(&live[folder], &snapshot) {
                                view.frozen.push(FrozenFolder {
                                    live: live[folder].clone(),
                                    snapshot,
                                });
                            } else {
                                failures.push(format!("{path}: not found in the snapshot"));
                            }
                        }
                        Answer::Failed { folder, reason } => {
                            let path = local(folder).unwrap_or_default();
                            failures.push(format!("{path}: {reason}"));
                        }
                    }
                }
                if view.frozen.is_empty() && failures.is_empty() {
                    failures.push("Windows gave no answer".to_string());
                }
            }
            Err(err) => failures.push(err),
        }
        if failures.is_empty() {
            info!(
                folders = view.frozen.len(),
                "Reading the files from a snapshot of the drive"
            );
        } else {
            let failure = failures.join("; ");
            warn!(error = %failure, "No snapshot of the drive; files that other programs lock are skipped");
            view.failure = Some(failure);
        }
        view
    }

    /// `false` for example when another drive is mounted at this place.
    fn is_same_kind(live: &Path, snapshot: &Path) -> bool {
        let kind = |path: &Path| std::fs::symlink_metadata(path).map(|meta| meta.file_type());
        matches!((kind(live), kind(snapshot)), (Ok(a), Ok(b)) if a == b)
    }

    /// Removes only the snapshots in the list. Those of other programs stay.
    pub(super) fn remove_snapshots(list: &Path) {
        if !list.exists() {
            return;
        }
        if let Err(err) = run(REMOVE, list, "") {
            warn!(error = %err, "A snapshot of the drive could not be removed; the next file backup tries again");
        }
    }

    fn run(script: &str, snapshot_list: &Path, folders: &str) -> Result<String, String> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let powershell = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let mut child = Command::new(powershell)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("DB2WORM_FOLDERS", folders)
            .env("DB2WORM_SNAPSHOT_LIST", snapshot_list)
            // PowerShell 7 leaves modules in it that this version cannot load.
            .env_remove("PSModulePath")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("PowerShell did not start: {err}"))?;
        // Both outputs are far smaller than the buffer of a pipe.
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < TIME_LIMIT => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Windows did not answer in time".to_string());
                }
            }
        };
        let read = |pipe: Option<&mut dyn Read>| {
            let mut raw = Vec::new();
            if let Some(pipe) = pipe {
                let _ = pipe.read_to_end(&mut raw);
            }
            String::from_utf8_lossy(&raw).trim().to_string()
        };
        let output = read(child.stdout.as_mut().map(|p| p as &mut dyn Read));
        if status.success() {
            Ok(output)
        } else {
            Err(read(child.stderr.as_mut().map(|p| p as &mut dyn Read)))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn answers_of_the_script_are_read() {
        let output = "ok 0 1 \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy7\r\n\
                      failed 1 a2VpbiBQbGF0eg==\r\nok 2 1 C:\\\r\nnoise\r\nok x\r\n";
        assert_eq!(
            parse_answers(output),
            [
                Answer::Snapshot {
                    folder: 0,
                    depth: 1,
                    device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7".to_string(),
                },
                Answer::Failed {
                    folder: 1,
                    reason: "kein Platz".to_string(),
                },
            ]
        );
    }

    #[test]
    fn only_local_drives_have_snapshots() {
        assert_eq!(local_path(r"\\?\D:\Bilder"), Some(r"D:\Bilder"));
        for other in [
            r"\\?\UNC\nas\share",
            r"\\?\Volume{x}\a",
            "/srv",
            "",
            r"\\?\D",
        ] {
            assert_eq!(local_path(other), None, "{other}");
        }
    }

    #[test]
    fn a_folder_is_found_in_the_snapshot_of_its_drive() {
        let device = r"\\?\GLOBALROOT\Device\X1";
        for (depth, local, expected) in [
            (
                1,
                r"D:\Bilder\2026",
                r"\\?\GLOBALROOT\Device\X1\Bilder\2026",
            ),
            (1, r"D:\", r"\\?\GLOBALROOT\Device\X1\"),
            (2, r"C:\mnt\Daten", r"\\?\GLOBALROOT\Device\X1\Daten"),
        ] {
            assert_eq!(snapshot_path(device, depth, local), PathBuf::from(expected));
        }
    }

    #[test]
    fn files_are_read_in_the_snapshot_but_keep_their_path() {
        let mut view = SourceView::default();
        view.frozen.push(FrozenFolder {
            live: PathBuf::from("/srv/a"),
            snapshot: PathBuf::from("/snap/a"),
        });
        assert_eq!(view.path(Path::new("/srv/a/b")), Path::new("/snap/a/b"));
        assert_eq!(view.path(Path::new("/srv/a")), Path::new("/snap/a"));
        assert_eq!(view.path(Path::new("/srv/ab")), Path::new("/srv/ab"));
        assert!(view.is_frozen(Path::new("/srv/a/b")) && !view.is_frozen(Path::new("/srv")));
        assert_eq!(view.failure(), None);
    }
}
