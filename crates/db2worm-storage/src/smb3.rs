use std::future::Future;
use std::io::ErrorKind;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::DateTime;
use db2worm_core::SecretString;
use futures_util::StreamExt;
use futures_util::stream::{FuturesOrdered, FuturesUnordered};
use sha2::{Digest, Sha256};
use smb::connection::EncryptionMode;
use smb::{
    Client, ClientConfig, ConnectionConfig, CreateDisposition, CreateOptions, Dialect,
    DirAccessMask, Directory, FileAccessMask, FileAttributes, FileCreateArgs,
    FileDirectoryInformation, FileRenameInformation, GetLen, Resource, ShareAccessFlags, Status,
    UncPath,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info};

use crate::backend::{
    RemoteEntry, StorageBackend, TransferDirection, TransferProgressCallback, normalize_rel_path,
    temp_download_path,
};
use crate::error::StorageError;
use crate::progress::ProgressThrottle;

/// SMB3 streaming block size (64 KiB = 1 SMB2 credit).
/// `smb 0.13`'s `File::write_block` / `read_block` do not slice requests to the server's
/// negotiated `max_read_size`/`max_write_size`, and `ConnectionMessageHandler` blocks on
/// `acquire_many(cost)` if a server caps credits below a multi-credit block (#120).
/// Keeping every request at 1 credit (64 KiB) is mathematically credit-deadlock-free across
/// all Samba/Synology/Windows servers, while pipelining [`SMB_PIPELINE_DEPTH`] concurrent blocks
/// saturates 500 Mbit/s–1 Gbit/s WAN/Tailscale links.
const SMB_IO_CHUNK_BYTES: usize = 64 * 1024;
/// Number of concurrent 64 KiB SMB3 I/O requests kept in flight (`64 × 64 KiB = 4 MiB` window).
/// Saturates 100 MB/s (800 Mbit/s) even at 40 ms WAN RTT while keeping RAM <= 4 MiB.
const SMB_PIPELINE_DEPTH: usize = 64;
/// Local file read/write buffer size (1 MiB) to minimize OS disk syscalls during SMB streaming.
const SMB_LOCAL_IO_BUFFER_BYTES: usize = 1024 * 1024;
/// SMB2 credit backlog requested from the NAS (`256 × 64 KiB = 16 MiB` ceiling, ample headroom for 64 in-flight).
const SMB_CREDITS_BACKLOG: u16 = 256;
/// Per-request SMB3 timeout (120 s) so WAN jitter or NAS Btrfs flush stalls never abort a multi-GB
/// upload mid-flight and strand a `.part` file for WORM Auto-Lock.
const DEFAULT_SMB_TIMEOUT_SECS: u64 = 120;
/// MS-ERREF `STATUS_NO_SUCH_FILE` (0xC000000F) — returned by Windows/Samba when an initial
/// `QUERY_DIRECTORY` wildcard scan (e.g. `*.part`) matches zero files in an existing directory (#15).
const NTSTATUS_NO_SUCH_FILE: u32 = 0xC000_000F;
/// MS-ERREF `STATUS_CANNOT_DELETE` (0xC0000121) — frequently returned by WORM / immutable shares.
const NTSTATUS_CANNOT_DELETE: u32 = 0xC000_0121;
/// MS-ERREF `STATUS_MEDIA_WRITE_PROTECTED` (0xC00000A2) — returned by write-protected / WORM volumes.
const NTSTATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;

#[derive(Debug, Clone)]
pub struct Smb3Config {
    /// UNC path of the share root (optional subpath supported), e.g. `\\100.64.0.10\sqlbackup\worm`.
    pub unc_share: String,
    pub username: String,
    pub password: SecretString,
    /// Require SMB3 transport encryption (enabled by default for defense-in-depth, required on OfflineLan).
    pub require_encryption: bool,
    /// Enforce at least SMB 3.0 dialect and prefer SMB 3.1.1 (disables legacy SMB1/SMB2).
    pub require_smb3: bool,
    pub timeout_secs: u64,
}

impl Smb3Config {
    #[must_use]
    pub fn new(
        unc_share: impl Into<String>,
        username: impl Into<String>,
        password: SecretString,
    ) -> Self {
        Self {
            unc_share: unc_share.into(),
            username: username.into(),
            password,
            require_encryption: true,
            require_smb3: true,
            timeout_secs: DEFAULT_SMB_TIMEOUT_SECS,
        }
    }
}

/// Splits a configured UNC share path into the share root (`\\host\share`) and an optional
/// normalized Windows relative subpath (e.g. `worm_sub\tier`), preventing `with_path` from
/// silently escaping configured subpaths (#50).
pub fn split_unc_share_and_subpath(raw_unc: &str) -> Result<(UncPath, String), StorageError> {
    let parsed = UncPath::from_str(raw_unc)
        .map_err(|err| StorageError::InvalidPath(format!("{raw_unc}: {err}")))?;
    let base_subpath = match parsed.path() {
        Some(sub) if !sub.trim().is_empty() => normalize_rel_path(sub)?.replace('/', "\\"),
        _ => String::new(),
    };
    let share_root = parsed.with_no_path();
    Ok((share_root, base_subpath))
}

#[must_use]
pub fn join_win_subpath(base_subpath: &str, win_rel: &str) -> String {
    match (base_subpath.is_empty(), win_rel.is_empty()) {
        (true, _) => win_rel.to_string(),
        (false, true) => base_subpath.to_string(),
        (false, false) => format!("{base_subpath}\\{win_rel}"),
    }
}

/// Pure-Rust SMB3 client with zero OS-level drive mounts (works identically on Windows & Linux).
pub struct Smb3StorageBackend {
    client: Client,
    share_root: UncPath,
    base_subpath: String,
}

impl Smb3StorageBackend {
    pub async fn connect(config: &Smb3Config) -> Result<Self, StorageError> {
        let (share_root, base_subpath) = split_unc_share_and_subpath(&config.unc_share)?;

        let mut conn_cfg = ConnectionConfig {
            timeout: Some(Duration::from_secs(config.timeout_secs)),
            encryption_mode: if config.require_encryption {
                EncryptionMode::Required
            } else {
                EncryptionMode::Allowed
            },
            allow_unsigned_guest_access: false,
            credits_backlog: Some(SMB_CREDITS_BACKLOG),
            ..Default::default()
        };
        if config.require_smb3 {
            conn_cfg.min_dialect = Some(Dialect::Smb030);
            conn_cfg.max_dialect = Some(Dialect::Smb0311);
        }

        let client = Client::new(ClientConfig {
            connection: conn_cfg,
            ..Default::default()
        });

        debug!(
            share = %share_root,
            base_subpath = %base_subpath,
            user = %config.username,
            require_encryption = config.require_encryption,
            require_smb3 = config.require_smb3,
            "Connecting to SMB3 share without OS mount"
        );

        client
            .share_connect(
                &share_root,
                &config.username,
                config.password.expose().to_string(),
            )
            .await
            .map_err(|err| map_smb_error(&config.unc_share, err))?;

        if let Ok(conn) = client.get_connection(share_root.server()).await
            && let Some(info) = conn.conn_info()
        {
            info!(
                share = %share_root,
                large_mtu = info.negotiation.caps.large_mtu(),
                max_write_size = info.negotiation.max_write_size,
                max_read_size = info.negotiation.max_read_size,
                pipeline_depth = SMB_PIPELINE_DEPTH,
                credits_backlog = SMB_CREDITS_BACKLOG,
                timeout_secs = config.timeout_secs,
                "SMB3 share negotiated"
            );
        }

        Ok(Self {
            client,
            share_root,
            base_subpath,
        })
    }

    pub async fn close(&self) -> Result<(), StorageError> {
        self.client
            .close()
            .await
            .map_err(|err| StorageError::Smb(err.to_string()))
    }

    fn unc_for(&self, rel_path: &str) -> Result<(String, UncPath), StorageError> {
        let norm = normalize_rel_path(rel_path)?;
        let win_rel = join_win_subpath(&self.base_subpath, &norm.replace('/', "\\"));
        let unc = if win_rel.is_empty() {
            self.share_root.clone()
        } else {
            self.share_root.clone().with_path(&win_rel)
        };
        Ok((win_rel, unc))
    }

    async fn list_dir_with_pattern(
        &self,
        rel_dir: &str,
        pattern: &str,
    ) -> Result<Vec<RemoteEntry>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_dir)?;
        let args = FileCreateArgs::make_list_dir();
        let resource = match self.client.create_file(&target, &args).await {
            Ok(res) => res,
            Err(err) if is_not_found(&err) => return Ok(Vec::new()),
            Err(err) => return Err(map_smb_error(&win_rel, err)),
        };

        let dir = match resource {
            Resource::Directory(d) => Arc::new(d),
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a directory"
                )));
            }
        };

        let mut entries = Vec::new();
        let query_res: Result<(), StorageError> = async {
            let mut stream = match Directory::query::<FileDirectoryInformation>(&dir, pattern).await
            {
                Ok(s) => s,
                Err(err) if is_empty_dir_query_status(&err, false) => return Ok(()),
                Err(err) => return Err(map_smb_error(&win_rel, err)),
            };

            while let Some(item) = stream.next().await {
                let info = match item {
                    Ok(info) => info,
                    Err(err) if is_empty_dir_query_status(&err, !entries.is_empty()) => break,
                    Err(err) => return Err(map_smb_error(&win_rel, err)),
                };
                let name = info.file_name.to_string();
                if name == "." || name == ".." {
                    continue;
                }
                let modified_at_utc = if info.last_write_time.is_zero() {
                    None
                } else {
                    const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
                    let since_1601 = info.last_write_time.since_epoch();
                    since_1601
                        .as_secs()
                        .checked_sub(WINDOWS_TO_UNIX_EPOCH_SECS)
                        .and_then(|s| DateTime::from_timestamp(s as i64, since_1601.subsec_nanos()))
                };
                entries.push(RemoteEntry {
                    name,
                    is_dir: info.file_attributes.directory(),
                    size_bytes: info.end_of_file,
                    modified_at_utc,
                });
            }
            Ok(())
        }
        .await;

        let _ = dir.close().await;
        query_res?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }
}

#[async_trait]
impl StorageBackend for Smb3StorageBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
        let norm = normalize_rel_path(rel_dir)?;
        let full_win = join_win_subpath(&self.base_subpath, &norm.replace('/', "\\"));
        if full_win.is_empty() {
            return Ok(());
        }
        let mut current = String::new();
        for segment in full_win.split('\\') {
            if segment.is_empty() {
                continue;
            }
            if !current.is_empty() {
                current.push('\\');
            }
            current.push_str(segment);
            let target = self.share_root.clone().with_path(&current);
            // Open existing ancestors with read-only permissions first so read-only intermediate
            // directories succeed; only request create/add_subdirectory when missing (#120).
            let open_existing = FileCreateArgs::default()
                .with_disposition(CreateDisposition::Open)
                .with_attributes(FileAttributes::new().with_directory(true))
                .with_options(CreateOptions::new().with_directory_file(true))
                .with_desired_access(
                    DirAccessMask::new()
                        .with_list_directory(true)
                        .with_synchronize(true)
                        .into(),
                );
            let resource = match self.client.create_file(&target, &open_existing).await {
                Ok(res) => res,
                Err(err) if is_not_found(&err) => {
                    let create_args = FileCreateArgs::default()
                        .with_disposition(CreateDisposition::OpenIf)
                        .with_attributes(FileAttributes::new().with_directory(true))
                        .with_options(CreateOptions::new().with_directory_file(true))
                        .with_desired_access(
                            DirAccessMask::new()
                                .with_list_directory(true)
                                .with_add_subdirectory(true)
                                .with_add_file(true)
                                .with_synchronize(true)
                                .into(),
                        );
                    self.client
                        .create_file(&target, &create_args)
                        .await
                        .map_err(|e| map_smb_error(&current, e))?
                }
                Err(err) => return Err(map_smb_error(&current, err)),
            };
            close_resource(resource).await;
        }
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        self.list_dir_with_pattern(rel_dir, "*").await
    }

    async fn list_part_files(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let entries = self.list_dir_with_pattern(rel_dir, "*.part").await?;
        Ok(entries
            .into_iter()
            .filter(|e| !e.is_dir && e.name.ends_with(".part"))
            .collect())
    }

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError> {
        self.write_file_from_local_with_progress(local_path, rel_dest, None, None)
            .await
    }

    async fn write_file_from_local_with_progress(
        &self,
        local_path: &Path,
        rel_dest: &str,
        _expected_sha256: Option<&str>,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError> {
        // Open local file BEFORE creating remote `.part` so missing sources never leave empty locked files (#50).
        let raw_reader = tokio::fs::File::open(local_path).await?;
        let total_expected = raw_reader.metadata().await.map(|m| m.len()).unwrap_or(0);
        let mut reader = tokio::io::BufReader::with_capacity(SMB_LOCAL_IO_BUFFER_BYTES, raw_reader);
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let args = make_create_new_write_only();
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => Arc::new(f),
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let mut throttle =
            ProgressThrottle::new(on_progress, TransferDirection::Upload, total_expected);
        let write_res: Result<u64, StorageError> = async {
            let win_rel_ref = win_rel.as_str();
            let file_ref = &file;
            let total_written = run_pipelined_writes_with_progress(
                &mut reader,
                SMB_IO_CHUNK_BYTES,
                SMB_PIPELINE_DEPTH,
                |chunk, offset| {
                    let f = Arc::clone(file_ref);
                    async move { write_full_chunk_smb(f, chunk, offset, win_rel_ref).await }
                },
                |settled| throttle.on_bytes(settled),
            )
            .await?;

            file.flush()
                .await
                .map_err(|err| map_io_error(&win_rel, err))?;
            throttle.finish(total_written);
            Ok(total_written)
        }
        .await;

        let close_res = file
            .close()
            .await
            .map_err(|err| map_smb_error(&win_rel, err));
        match write_res {
            Ok(offset) => {
                close_res?;
                Ok(offset)
            }
            Err(err) => Err(err),
        }
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let args = make_create_new_write_only();
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;
        write_all_and_close(resource, &win_rel, data).await
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let read_res: Result<Vec<u8>, StorageError> = async {
            let mut out = Vec::new();
            let mut buf = vec![0u8; SMB_IO_CHUNK_BYTES];
            let mut offset: u64 = 0;
            loop {
                let n = file
                    .read_block(&mut buf, offset, None, false)
                    .await
                    .map_err(|err| map_io_error(&win_rel, err))?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                offset = offset.saturating_add(n as u64);
            }
            Ok(out)
        }
        .await;
        let _ = file.close().await;
        read_res
    }

    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let read_res: Result<Vec<u8>, StorageError> = async {
            if let Ok(len) = file.get_len().await
                && len > max_bytes as u64
            {
                return Err(StorageError::RemoteManifestInvalid {
                    path: win_rel.clone(),
                    detail: format!(
                        "remote file size ({len} B) exceeds {max_bytes} byte safety limit"
                    ),
                });
            }
            let mut out = Vec::new();
            let mut buf = vec![0u8; SMB_IO_CHUNK_BYTES];
            let mut offset: u64 = 0;
            loop {
                let n = file
                    .read_block(&mut buf, offset, None, false)
                    .await
                    .map_err(|err| map_io_error(&win_rel, err))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > max_bytes {
                    return Err(StorageError::RemoteManifestInvalid {
                        path: win_rel.clone(),
                        detail: format!("remote file exceeded {max_bytes} byte safety limit"),
                    });
                }
                out.extend_from_slice(&buf[..n]);
                offset = offset.saturating_add(n as u64);
            }
            Ok(out)
        }
        .await;
        let _ = file.close().await;
        read_res
    }

    async fn read_file_to_local(
        &self,
        rel_path: &str,
        local_dest: &Path,
    ) -> Result<u64, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => Arc::new(f),
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let tmp_dest = temp_download_path(local_dest);
        let stream_res: Result<u64, StorageError> = async {
            if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
                tokio::fs::create_dir_all(parent).await?;
            }
            let raw_writer = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            let mut writer =
                tokio::io::BufWriter::with_capacity(SMB_LOCAL_IO_BUFFER_BYTES, raw_writer);
            let known_len = file.get_len().await.ok();
            let win_rel_ref = win_rel.as_str();
            let file_ref = &file;
            let total_bytes = run_pipelined_ordered_reads(
                known_len,
                SMB_IO_CHUNK_BYTES,
                SMB_PIPELINE_DEPTH,
                |offset, len| {
                    let f = Arc::clone(file_ref);
                    async move { read_full_chunk_smb(f, offset, len, win_rel_ref).await }
                },
                &mut AsyncWriteSink(&mut writer),
            )
            .await?;
            writer.flush().await?;
            let raw_writer = writer.into_inner();
            raw_writer.sync_all().await?;
            drop(raw_writer);
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            Ok(total_bytes)
        }
        .await;
        let _ = file.close().await;
        if stream_res.is_err() {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
        }
        stream_res
    }

    async fn compute_remote_sha256(&self, rel_path: &str) -> Result<(String, u64), StorageError> {
        self.compute_remote_sha256_with_progress(rel_path, None)
            .await
    }

    async fn compute_remote_sha256_with_progress(
        &self,
        rel_path: &str,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<(String, u64), StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => Arc::new(f),
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let hash_res: Result<(String, u64), StorageError> = async {
            let mut hasher = Sha256::new();
            let known_len = file.get_len().await.ok();
            let throttle = ProgressThrottle::new(
                on_progress,
                TransferDirection::VerifyRead,
                known_len.unwrap_or(0),
            );
            let mut sink = Sha256ProgressSink {
                hasher: &mut hasher,
                throttle,
                hashed_bytes: 0,
            };
            let win_rel_ref = win_rel.as_str();
            let file_ref = &file;
            let total_bytes = run_pipelined_ordered_reads(
                known_len,
                SMB_IO_CHUNK_BYTES,
                SMB_PIPELINE_DEPTH,
                |offset, len| {
                    let f = Arc::clone(file_ref);
                    async move { read_full_chunk_smb(f, offset, len, win_rel_ref).await }
                },
                &mut sink,
            )
            .await?;
            sink.throttle.finish(total_bytes);
            Ok((hex::encode(hasher.finalize()), total_bytes))
        }
        .await;
        let _ = file.close().await;
        hash_res
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = match self.client.create_file(&target, &args).await {
            Ok(res) => res,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err) => return Err(map_smb_error(&win_rel, err)),
        };

        let size = match resource {
            Resource::File(file) => {
                let len = file
                    .get_len()
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err));
                let _ = file.close().await;
                Some(len?)
            }
            other => {
                close_resource(other).await;
                None
            }
        };
        Ok(size)
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        let (from_win, from_unc) = self.unc_for(from_rel)?;
        let (to_win, _) = self.unc_for(to_rel)?;

        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_delete(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&from_unc, &args)
            .await
            .map_err(|err| map_smb_error(&from_win, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{from_win}' is not a file"
                )));
            }
        };

        let rename_info = FileRenameInformation {
            replace_if_exists: false.into(),
            root_directory: 0,
            file_name: to_win.as_str().into(),
        };

        let res = file.set_info(rename_info).await.map_err(|err| {
            let err_path = if extract_status(&err) == Some(Status::ObjectNameCollision as u32) {
                &to_win
            } else {
                &from_win
            };
            map_smb_error(err_path, err)
        });
        let _ = file.close().await;
        res
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        // Use `CreateDisposition::Overwrite` (never `OverwriteIf`) so missing files fail with NotFound (#50).
        let args = FileCreateArgs::default()
            .with_disposition(CreateDisposition::Overwrite)
            .with_attributes(FileAttributes::new().with_archive(true))
            .with_options(CreateOptions::new().with_non_directory_file(true))
            .with_desired_access(
                FileAccessMask::new()
                    .with_file_write_data(true)
                    .with_file_write_attributes(true)
                    .with_synchronize(true),
            );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;
        write_all_and_close(resource, &win_rel, data).await
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_delete(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        match resource {
            Resource::File(file) => {
                let mark_res = file
                    .mark_for_deletion()
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err));
                let close_res = file
                    .close()
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err));
                // Propagate close() errors too because WORM enforcement can reject deletion on close (#105).
                mark_res.and(close_res)
            }
            other => {
                close_resource(other).await;
                Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )))
            }
        }
    }

    async fn close(&self) -> Result<(), StorageError> {
        Smb3StorageBackend::close(self).await
    }
}

/// Writes an entire 64 KiB chunk via zero-copy `write_block_zc`, cleanly looping on any short write.
async fn write_full_chunk_smb(
    file: Arc<smb::File>,
    chunk: Vec<u8>,
    mut offset: u64,
    win_rel: &str,
) -> Result<usize, StorageError> {
    let total = chunk.len();
    let arc_chunk: Arc<[u8]> = Arc::from(chunk);
    let mut written = file
        .write_block_zc(Arc::clone(&arc_chunk), offset, None)
        .await
        .map_err(|err| map_io_error(win_rel, err))?;
    if written == 0 {
        return Err(StorageError::Smb(format!(
            "zero-byte SMB write at offset {offset} for '{win_rel}'"
        )));
    }
    offset = offset.saturating_add(written as u64);
    while written < total {
        let n = file
            .write_block(&arc_chunk[written..], offset, None)
            .await
            .map_err(|err| map_io_error(win_rel, err))?;
        if n == 0 {
            return Err(StorageError::Smb(format!(
                "zero-byte SMB write at offset {offset} for '{win_rel}'"
            )));
        }
        written += n;
        offset = offset.saturating_add(n as u64);
    }
    Ok(total)
}

/// Reads up to `expected_len` bytes starting at `offset`, looping on short reads until filled or EOF.
async fn read_full_chunk_smb(
    file: Arc<smb::File>,
    offset: u64,
    expected_len: usize,
    win_rel: &str,
) -> Result<Vec<u8>, StorageError> {
    let mut buf = vec![0u8; expected_len];
    let mut filled = 0usize;
    while filled < expected_len {
        let n = file
            .read_block(
                &mut buf[filled..],
                offset.saturating_add(filled as u64),
                None,
                false,
            )
            .await
            .map_err(|err| map_io_error(win_rel, err))?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Streams `reader` into full `chunk_bytes` blocks and keeps up to `max_in_flight` concurrent
/// offset-addressed write futures in flight simultaneously (eliminating Stop-and-Wait latency stalls).
#[cfg(test)]
async fn run_pipelined_writes<R, F, Fut>(
    reader: &mut R,
    chunk_bytes: usize,
    max_in_flight: usize,
    write_chunk: F,
) -> Result<u64, StorageError>
where
    R: AsyncRead + Unpin,
    F: Fn(Vec<u8>, u64) -> Fut,
    Fut: Future<Output = Result<usize, StorageError>>,
{
    run_pipelined_writes_with_progress(reader, chunk_bytes, max_in_flight, write_chunk, |_| {})
        .await
}

/// Pipelined writer reporting exact ACK'd (`settled_bytes`) progress as each concurrent chunk completes.
async fn run_pipelined_writes_with_progress<R, F, Fut, P>(
    reader: &mut R,
    chunk_bytes: usize,
    max_in_flight: usize,
    write_chunk: F,
    mut on_settled: P,
) -> Result<u64, StorageError>
where
    R: AsyncRead + Unpin,
    F: Fn(Vec<u8>, u64) -> Fut,
    Fut: Future<Output = Result<usize, StorageError>>,
    P: FnMut(u64),
{
    let step = chunk_bytes.max(1);
    let depth = max_in_flight.max(1);
    let mut in_flight: FuturesUnordered<Fut> = FuturesUnordered::new();
    let mut offset: u64 = 0;
    let mut settled_bytes: u64 = 0;

    loop {
        let mut buf = vec![0u8; step];
        let mut filled = 0usize;
        while filled < step {
            let n = reader.read(&mut buf[filled..]).await?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        buf.truncate(filled);
        let chunk_offset = offset;
        offset = offset.saturating_add(filled as u64);
        in_flight.push(write_chunk(buf, chunk_offset));
        if in_flight.len() >= depth
            && let Some(res) = in_flight.next().await
        {
            let written = res?;
            settled_bytes = settled_bytes.saturating_add(written as u64);
            on_settled(settled_bytes);
        }
    }

    while let Some(res) = in_flight.next().await {
        let written = res?;
        settled_bytes = settled_bytes.saturating_add(written as u64);
        on_settled(settled_bytes);
    }
    Ok(offset)
}

trait OrderedChunkSink {
    fn write_chunk(&mut self, chunk: &[u8]) -> impl Future<Output = Result<(), StorageError>>;
}

struct AsyncWriteSink<'a, W>(&'a mut W);

impl<W: tokio::io::AsyncWrite + Unpin> OrderedChunkSink for AsyncWriteSink<'_, W> {
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), StorageError> {
        self.0.write_all(chunk).await?;
        Ok(())
    }
}

#[cfg(test)]
struct Sha256Sink<'a>(&'a mut Sha256);

#[cfg(test)]
impl OrderedChunkSink for Sha256Sink<'_> {
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), StorageError> {
        self.0.update(chunk);
        Ok(())
    }
}

struct Sha256ProgressSink<'a> {
    hasher: &'a mut Sha256,
    throttle: ProgressThrottle,
    hashed_bytes: u64,
}

impl OrderedChunkSink for Sha256ProgressSink<'_> {
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), StorageError> {
        self.hasher.update(chunk);
        self.hashed_bytes = self.hashed_bytes.saturating_add(chunk.len() as u64);
        self.throttle.on_bytes(self.hashed_bytes);
        Ok(())
    }
}

/// Pipelined reader that keeps up to `max_in_flight` offset-addressed read futures in flight
/// while delivering completed chunks to `sink` in **exact sequential offset order**
/// (required for streaming SHA-256 hashing and sequential local file downloads).
async fn run_pipelined_ordered_reads<F, Fut, S>(
    total_known_len: Option<u64>,
    chunk_bytes: usize,
    max_in_flight: usize,
    read_chunk: F,
    sink: &mut S,
) -> Result<u64, StorageError>
where
    F: Fn(u64, usize) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, StorageError>>,
    S: OrderedChunkSink,
{
    let step = chunk_bytes.max(1);
    let depth = max_in_flight.max(1);
    let mut total_read: u64 = 0;
    let mut hit_early_eof = false;

    if let Some(known_len) = total_known_len {
        let mut scheduled_offset: u64 = 0;
        let mut queue: FuturesOrdered<Fut> = FuturesOrdered::new();

        while scheduled_offset < known_len && queue.len() < depth {
            let rem = known_len - scheduled_offset;
            let want = usize::try_from(rem.min(step as u64)).unwrap_or(step);
            queue.push_back(read_chunk(scheduled_offset, want));
            scheduled_offset = scheduled_offset.saturating_add(want as u64);
        }

        while let Some(res) = queue.next().await {
            let expected = usize::try_from(known_len.saturating_sub(total_read).min(step as u64))
                .unwrap_or(step);
            let data = res?;
            if !data.is_empty() {
                sink.write_chunk(&data).await?;
                total_read = total_read.saturating_add(data.len() as u64);
            }
            if data.len() < expected {
                hit_early_eof = true;
                break;
            }
            while scheduled_offset < known_len && queue.len() < depth {
                let rem = known_len - scheduled_offset;
                let next_want = usize::try_from(rem.min(step as u64)).unwrap_or(step);
                queue.push_back(read_chunk(scheduled_offset, next_want));
                scheduled_offset = scheduled_offset.saturating_add(next_want as u64);
            }
        }
    }

    // Sequential tail probe if `get_len()` was unavailable or if a remote file grew after open.
    if !hit_early_eof {
        loop {
            let data = read_chunk(total_read, step).await?;
            if data.is_empty() {
                break;
            }
            sink.write_chunk(&data).await?;
            total_read = total_read.saturating_add(data.len() as u64);
            if data.len() < step {
                break;
            }
        }
    }

    Ok(total_read)
}

/// Minimal write-only `CreateDisposition::Create` args (avoiding `GENERIC_ALL`, which strict
/// WORM/append-only SMB shares can reject, #120) and denying concurrent `SHARE_WRITE`/`SHARE_DELETE`
/// so another host cannot corrupt or delete an active `.part` upload (#32).
fn make_create_new_write_only() -> FileCreateArgs {
    FileCreateArgs::default()
        .with_disposition(CreateDisposition::Create)
        .with_attributes(FileAttributes::new().with_archive(true))
        .with_options(CreateOptions::new().with_non_directory_file(true))
        .with_desired_access(
            FileAccessMask::new()
                .with_file_write_data(true)
                .with_file_write_attributes(true)
                .with_synchronize(true),
        )
        .with_share_access(ShareAccessFlags::new().with_read(true))
}

async fn write_all_and_close(
    resource: Resource,
    win_rel: &str,
    data: &[u8],
) -> Result<(), StorageError> {
    let file = match resource {
        Resource::File(f) => f,
        other => {
            close_resource(other).await;
            return Err(StorageError::InvalidPath(format!(
                "'{win_rel}' is not a file"
            )));
        }
    };

    let write_res: Result<(), StorageError> = async {
        let mut offset: u64 = 0;
        for chunk in data.chunks(SMB_IO_CHUNK_BYTES) {
            let mut pos = 0;
            while pos < chunk.len() {
                let written = file
                    .write_block(&chunk[pos..], offset, None)
                    .await
                    .map_err(|err| map_io_error(win_rel, err))?;
                if written == 0 {
                    return Err(StorageError::Smb(format!(
                        "zero-byte SMB write at offset {offset} for '{win_rel}'"
                    )));
                }
                pos += written;
                offset = offset.saturating_add(written as u64);
            }
        }

        file.flush()
            .await
            .map_err(|err| map_io_error(win_rel, err))?;
        Ok(())
    }
    .await;

    let close_res = file
        .close()
        .await
        .map_err(|err| map_smb_error(win_rel, err));
    match write_res {
        Ok(()) => close_res,
        Err(err) => Err(err),
    }
}

async fn close_resource(resource: Resource) {
    match resource {
        Resource::File(f) => {
            let _ = f.close().await;
        }
        Resource::Directory(d) => {
            let _ = d.close().await;
        }
        Resource::Pipe(p) => {
            let _ = p.close().await;
        }
    }
}

fn extract_status(err: &smb::Error) -> Option<u32> {
    match err {
        smb::Error::ReceivedErrorMessage(status, _)
        | smb::Error::UnexpectedMessageStatus(status) => Some(*status),
        _ => None,
    }
}

fn is_empty_dir_query_status(err: &smb::Error, saw_entries: bool) -> bool {
    match extract_status(err) {
        Some(code) if code == Status::NoMoreFiles as u32 => true,
        Some(NTSTATUS_NO_SUCH_FILE) if !saw_entries => true,
        _ => false,
    }
}

fn is_not_found(err: &smb::Error) -> bool {
    matches!(
        extract_status(err),
        Some(s) if s == Status::ObjectNameNotFound as u32 || s == Status::ObjectPathNotFound as u32
    )
}

fn map_smb_error(path: &str, err: smb::Error) -> StorageError {
    if let Some(code) = extract_status(&err) {
        if code == Status::AccessDenied as u32
            || code == NTSTATUS_CANNOT_DELETE
            || code == NTSTATUS_MEDIA_WRITE_PROTECTED
        {
            return StorageError::AccessDenied {
                path: path.to_string(),
                detail: err.to_string(),
            };
        }
        if code == Status::SharingViolation as u32 {
            return StorageError::InUse {
                path: path.to_string(),
                detail: err.to_string(),
            };
        }
        if code == Status::FileIsADirectory as u32 {
            return StorageError::InvalidPath(format!("'{path}' is a directory"));
        }
        if code == Status::ObjectNameCollision as u32 {
            return StorageError::AlreadyExists(path.to_string());
        }
        if code == Status::ObjectNameNotFound as u32 || code == Status::ObjectPathNotFound as u32 {
            return StorageError::NotFound(path.to_string());
        }
    }
    if matches!(err, smb::Error::MissingPermissions(_)) {
        return StorageError::AccessDenied {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    StorageError::Smb(format!("{path}: {err}"))
}

fn map_io_error(path: &str, err: std::io::Error) -> StorageError {
    if matches!(
        err.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    ) {
        return StorageError::AccessDenied {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    // `smb` wraps NTSTATUS write/flush errors inside `io::ErrorKind::Other`; classify both typed
    // downcasts and stringified NTSTATUS errors (`smb 0.13` converts `smb::Error` via `.to_string()`, #120).
    if let Some(inner) = err.get_ref().and_then(|e| e.downcast_ref::<smb::Error>()) {
        if let Some(code) = extract_status(inner) {
            if code == Status::AccessDenied as u32
                || code == NTSTATUS_CANNOT_DELETE
                || code == NTSTATUS_MEDIA_WRITE_PROTECTED
            {
                return StorageError::AccessDenied {
                    path: path.to_string(),
                    detail: inner.to_string(),
                };
            }
            if code == Status::SharingViolation as u32 {
                return StorageError::InUse {
                    path: path.to_string(),
                    detail: inner.to_string(),
                };
            }
            if code == Status::ObjectNameCollision as u32 {
                return StorageError::AlreadyExists(path.to_string());
            }
            if code == Status::ObjectNameNotFound as u32
                || code == Status::ObjectPathNotFound as u32
            {
                return StorageError::NotFound(path.to_string());
            }
        }
        if matches!(inner, smb::Error::MissingPermissions(_)) {
            return StorageError::AccessDenied {
                path: path.to_string(),
                detail: inner.to_string(),
            };
        }
    }
    if err.raw_os_error() == Some(32) {
        return StorageError::InUse {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    let lower = err.to_string().to_ascii_lowercase();
    if [
        "sharingviolation",
        "sharing_violation",
        "sharing violation",
        "0xc0000043",
        "c0000043",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return StorageError::InUse {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    if [
        "accessdenied",
        "access_denied",
        "access denied",
        "0xc0000022",
        "c0000022",
        "cannot_delete",
        "cannotdelete",
        "0xc0000121",
        "c0000121",
        "media_write_protected",
        "mediawriteprotected",
        "0xc00000a2",
        "c00000a2",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return StorageError::AccessDenied {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    if lower.contains("objectnamecollision")
        || lower.contains("object_name_collision")
        || lower.contains("object name collision")
        || lower.contains("0xc0000035")
        || lower.contains("c0000035")
    {
        return StorageError::AlreadyExists(path.to_string());
    }
    if lower.contains("objectnamenotfound")
        || lower.contains("object_name_not_found")
        || lower.contains("object name not found")
        || lower.contains("objectpathnotfound")
        || lower.contains("object_path_not_found")
        || lower.contains("object path not found")
        || lower.contains("0xc0000034")
        || lower.contains("c0000034")
        || lower.contains("0xc000003a")
        || lower.contains("c000003a")
    {
        return StorageError::NotFound(path.to_string());
    }
    StorageError::Io(err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod smb3_tests {
    use super::*;

    #[test]
    fn map_io_error_classifies_stringified_ntstatus_worm_errors() {
        assert_eq!(SMB_IO_CHUNK_BYTES, 64 * 1024);
        for msg in [
            "ReceivedErrorMessage(AccessDenied, ...)",
            "UnexpectedMessageStatus(0xC0000022)",
            "STATUS_CANNOT_DELETE (0xC0000121)",
            "STATUS_MEDIA_WRITE_PROTECTED (0xc00000a2)",
        ] {
            let err = std::io::Error::other(msg);
            assert!(
                matches!(
                    map_io_error("DB2WORM\\a.7z", err),
                    StorageError::AccessDenied { .. }
                ),
                "message '{msg}' must map to AccessDenied"
            );
        }
        assert!(matches!(
            map_io_error(
                "DB2WORM\\a.7z",
                std::io::Error::other("ObjectNameCollision")
            ),
            StorageError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_io_error(
                "DB2WORM\\a.7z.part",
                std::io::Error::other("STATUS_SHARING_VIOLATION (0xC0000043)")
            ),
            StorageError::InUse { .. }
        ));
        assert!(matches!(
            map_io_error("DB2WORM\\a.7z.part", std::io::Error::from_raw_os_error(32)),
            StorageError::InUse { .. }
        ));
        assert!(matches!(
            map_io_error(
                "DB2WORM\\a.7z",
                std::io::Error::other("Object Name Collision")
            ),
            StorageError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_io_error("DB2WORM\\a.7z", std::io::Error::other("0xC0000034")),
            StorageError::NotFound(_)
        ));
        assert!(matches!(
            map_io_error(
                "DB2WORM\\a.7z",
                std::io::Error::other("Object Name Not Found")
            ),
            StorageError::NotFound(_)
        ));
        assert!(matches!(
            map_io_error(
                "DB2WORM\\a.7z",
                std::io::Error::other("Object Path Not Found")
            ),
            StorageError::NotFound(_)
        ));
        let create_args = make_create_new_write_only();
        assert!(create_args.share_access().read());
        assert!(!create_args.share_access().write());
        assert!(!create_args.share_access().delete());
        assert!(matches!(
            map_io_error("DB2WORM\\a.7z", std::io::Error::other("network reset")),
            StorageError::Io(_)
        ));
    }

    #[test]
    fn empty_dir_query_status_handles_no_such_file_and_no_more_files() {
        let no_such_unexpected = smb::Error::UnexpectedMessageStatus(NTSTATUS_NO_SUCH_FILE);
        assert!(is_empty_dir_query_status(&no_such_unexpected, false));
        assert!(!is_empty_dir_query_status(&no_such_unexpected, true));

        let no_such_received = smb::Error::ReceivedErrorMessage(
            NTSTATUS_NO_SUCH_FILE,
            smb::ErrorResponse { error_data: vec![] },
        );
        assert!(is_empty_dir_query_status(&no_such_received, false));
        assert!(!is_empty_dir_query_status(&no_such_received, true));

        let no_more_unexpected = smb::Error::UnexpectedMessageStatus(Status::NoMoreFiles as u32);
        assert!(is_empty_dir_query_status(&no_more_unexpected, false));
        assert!(is_empty_dir_query_status(&no_more_unexpected, true));

        let no_more_received = smb::Error::ReceivedErrorMessage(
            Status::NoMoreFiles as u32,
            smb::ErrorResponse { error_data: vec![] },
        );
        assert!(is_empty_dir_query_status(&no_more_received, false));
        assert!(is_empty_dir_query_status(&no_more_received, true));

        let denied = smb::Error::UnexpectedMessageStatus(Status::AccessDenied as u32);
        assert!(!is_empty_dir_query_status(&denied, false));
        let obj_not_found = smb::Error::UnexpectedMessageStatus(Status::ObjectNameNotFound as u32);
        assert!(!is_empty_dir_query_status(&obj_not_found, false));
    }

    #[tokio::test]
    async fn pipelined_writes_stream_multi_chunk_payload_and_propagate_errors() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(SMB_PIPELINE_DEPTH, 64);
        assert_eq!(SMB_LOCAL_IO_BUFFER_BYTES, 1024 * 1024);
        assert_eq!(SMB_CREDITS_BACKLOG, 256);
        assert_eq!(DEFAULT_SMB_TIMEOUT_SECS, 120);

        // 1. Multi-chunk payload exceeding pipeline depth (10 chunks with depth 4) with out-of-order delays.
        let payload: Vec<u8> = (0..1037u32).map(|i| ((i * 31) % 251) as u8).collect();
        let written_buf = Arc::new(Mutex::new(vec![0u8; payload.len()]));
        let in_flight_now = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        let mut cursor = std::io::Cursor::new(payload.clone());
        let written_ref = Arc::clone(&written_buf);
        let cur_ref = Arc::clone(&in_flight_now);
        let max_ref = Arc::clone(&max_seen);
        let total = run_pipelined_writes(&mut cursor, 100, 4, move |chunk, offset| {
            let dst = Arc::clone(&written_ref);
            let cur = Arc::clone(&cur_ref);
            let max_c = Arc::clone(&max_ref);
            async move {
                let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                max_c.fetch_max(active, Ordering::SeqCst);
                // Invert completion timing so later chunks finish ahead of earlier ones.
                let delay_ms = if (offset / 100).is_multiple_of(2) {
                    12
                } else {
                    1
                };
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let off = offset as usize;
                let len = chunk.len();
                dst.lock().unwrap()[off..off + len].copy_from_slice(&chunk);
                cur.fetch_sub(1, Ordering::SeqCst);
                Ok(len)
            }
        })
        .await
        .unwrap();

        assert_eq!(total, payload.len() as u64);
        assert_eq!(*written_buf.lock().unwrap(), payload);
        assert!(max_seen.load(Ordering::SeqCst) <= 4);

        // 2. Empty reader writes zero bytes cleanly.
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        let zero = run_pipelined_writes(&mut empty, 64, 4, |_chunk, _off| async { Ok(0) })
            .await
            .unwrap();
        assert_eq!(zero, 0);

        // 3. Mid-stream write error propagates immediately.
        let mut failing_reader = std::io::Cursor::new(vec![7u8; 500]);
        let err = run_pipelined_writes(&mut failing_reader, 100, 3, |_chunk, offset| async move {
            if offset == 200 {
                Err(StorageError::Smb(
                    "simulated chunk write failure".to_string(),
                ))
            } else {
                Ok(100)
            }
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, StorageError::Smb(msg) if msg.contains("simulated chunk write failure"))
        );
    }

    #[tokio::test]
    async fn pipelined_ordered_reads_preserve_exact_order_and_handle_eof_and_growth() {
        let payload: Vec<u8> = (0..1053u32).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        let expected_sha = hex::encode(Sha256::digest(&payload));

        // 1. Out-of-order delayed chunk completions MUST still feed sinks in exact offset order!
        let src = Arc::new(payload.clone());
        let mut out_bytes = Vec::new();
        let mut hasher = Sha256::new();
        let total = run_pipelined_ordered_reads(
            Some(payload.len() as u64),
            100,
            4,
            |offset, len| {
                let data = Arc::clone(&src);
                async move {
                    let delay_ms = if (offset / 100).is_multiple_of(2) {
                        12
                    } else {
                        1
                    };
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let start = (offset as usize).min(data.len());
                    let end = start.saturating_add(len).min(data.len());
                    Ok(data[start..end].to_vec())
                }
            },
            &mut AsyncWriteSink(&mut out_bytes),
        )
        .await
        .unwrap();
        assert_eq!(total, payload.len() as u64);
        assert_eq!(out_bytes, payload);

        let hashed_len = run_pipelined_ordered_reads(
            Some(payload.len() as u64),
            100,
            4,
            |offset, len| {
                let data = Arc::clone(&src);
                async move {
                    let start = (offset as usize).min(data.len());
                    let end = start.saturating_add(len).min(data.len());
                    Ok(data[start..end].to_vec())
                }
            },
            &mut Sha256Sink(&mut hasher),
        )
        .await
        .unwrap();
        assert_eq!(hashed_len, payload.len() as u64);
        assert_eq!(hex::encode(hasher.finalize()), expected_sha);

        // 2. Early EOF (actual file shorter than `known_len`) stops cleanly without panicking.
        let mut short_out = Vec::new();
        let short_len = run_pipelined_ordered_reads(
            Some((payload.len() + 500) as u64),
            100,
            4,
            |offset, len| {
                let data = Arc::clone(&src);
                async move {
                    let start = (offset as usize).min(data.len());
                    let end = start.saturating_add(len).min(data.len());
                    Ok(data[start..end].to_vec())
                }
            },
            &mut AsyncWriteSink(&mut short_out),
        )
        .await
        .unwrap();
        assert_eq!(short_len, payload.len() as u64);
        assert_eq!(short_out, payload);

        // 3. Unknown length (`None`) AND file-growth beyond initial `known_len` both stream to full EOF.
        let mut unknown_out = Vec::new();
        let unknown_len = run_pipelined_ordered_reads(
            None,
            100,
            4,
            |offset, len| {
                let data = Arc::clone(&src);
                async move {
                    let start = (offset as usize).min(data.len());
                    let end = start.saturating_add(len).min(data.len());
                    Ok(data[start..end].to_vec())
                }
            },
            &mut AsyncWriteSink(&mut unknown_out),
        )
        .await
        .unwrap();
        assert_eq!(unknown_len, payload.len() as u64);
        assert_eq!(unknown_out, payload);

        let mut grown_out = Vec::new();
        let grown_len = run_pipelined_ordered_reads(
            Some(300),
            100,
            4,
            |offset, len| {
                let data = Arc::clone(&src);
                async move {
                    let start = (offset as usize).min(data.len());
                    let end = start.saturating_add(len).min(data.len());
                    Ok(data[start..end].to_vec())
                }
            },
            &mut AsyncWriteSink(&mut grown_out),
        )
        .await
        .unwrap();
        assert_eq!(grown_len, payload.len() as u64);
        assert_eq!(grown_out, payload);
    }
}
