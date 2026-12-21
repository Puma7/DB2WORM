use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::{ErrorKind, SeekFrom};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::DateTime;
use db2worm_core::SecretString;
use futures_util::stream::{FuturesOrdered, FuturesUnordered};
use futures_util::{FutureExt, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smb::connection::EncryptionMode;
use smb::{
    Client, ClientConfig, ConnectionConfig, CreateDisposition, CreateOptions, Dialect,
    DirAccessMask, Directory, FileAccessMask, FileAttributes, FileCreateArgs,
    FileDirectoryInformation, FileRenameInformation, GetLen, Resource, ShareAccessFlags, Status,
    UncPath,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::backend::{
    RemoteEntry, StorageBackend, StorageTransferTelemetry, TransferDirection,
    TransferProgressCallback, normalize_rel_path, temp_download_path,
};
use crate::error::StorageError;
use crate::progress::ProgressThrottle;

/// Baseline SMB3 streaming block size (64 KiB = 1 SMB2 credit).
/// Always used for small files, initial warmup writes, and as automatic credit-deadlock-free
/// fallback if a server caps SMB2 credits below a multi-credit probe (#120).
const SMB_IO_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum adaptive Large-MTU block size (`1 MiB = 16` SMB2 credits) used when negotiated
/// `large_mtu = true` and `max_write_size`/`max_read_size` allow it and the warmup probe passes.
const SMB_LARGE_MTU_MAX_CHUNK_BYTES: usize = 1024 * 1024;
/// Minimum negotiated size required to promote from `64 KiB` to multi-credit Large-MTU transfers.
const SMB_LARGE_MTU_MIN_CHUNK_BYTES: usize = 256 * 1024;
/// Bounded timeout for the single Large-MTU probe write/read so a low-credit NAS never deadlocks
/// while giving high-latency WAN / DERP links (e.g. 5–10 Mbit/s) enough headroom to transmit 1 MiB.
const SMB_LARGE_MTU_PROBE_TIMEOUT_SECS: u64 = 15;
/// Number of concurrent 64 KiB SMB3 I/O requests kept in flight (`64 × 64 KiB = 4 MiB` window).
const SMB_PIPELINE_DEPTH: usize = 64;
/// Target aggregate in-flight window (`16 MiB`) for Large-MTU transfers so 1 Gbit/s WAN links
/// with 50–120 ms RTT remain saturated without unbounded memory growth.
const SMB_LARGE_MTU_TARGET_WINDOW_BYTES: usize = 16 * 1024 * 1024;
/// Default number of parallel SMB3 TCP connections for large archive uploads (`2` streams).
pub const SMB_DEFAULT_PARALLEL_STREAMS: u8 = 2;
/// Maximum allowed parallel SMB3 TCP connections (`4` streams).
pub const SMB_MAX_PARALLEL_STREAMS: u8 = 4;
/// Minimum file size (`8 MiB`) before opening auxiliary SMB3 TCP connections for multi-stream striping.
const SMB_MULTISTREAM_MIN_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum inline reconnect + `.part` resume retries on transient network resets during an upload.
const SMB_UPLOAD_MAX_RETRIES: usize = 3;
/// Exponential backoff schedule (seconds) between SMB3 upload reconnect attempts.
const SMB_UPLOAD_RETRY_BACKOFF_SECS: [u64; SMB_UPLOAD_MAX_RETRIES] = [2, 5, 10];
/// Byte-exact tail verification window (`64 KiB`) checked before resuming an interrupted `.part` file.
const SMB_RESUME_TAIL_VERIFY_BYTES: usize = 64 * 1024;
/// Local file read/write buffer size (1 MiB) to minimize OS disk syscalls during SMB streaming.
const SMB_LOCAL_IO_BUFFER_BYTES: usize = 1024 * 1024;
/// SMB2 credit backlog requested from the NAS (`256 × 64 KiB = 16 MiB` ceiling, ample headroom for 16 × 1 MiB).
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
    /// Automatically promote from `64 KiB` to `256 KiB–1 MiB` Large-MTU writes/reads after a
    /// deadlock-free warmup probe (falls back to `64 KiB` automatically on low-credit servers).
    pub adaptive_large_mtu: bool,
    /// Number of parallel SMB3 TCP streams (`1..=4`, default `2`) used for uploads `>= 8 MiB`.
    pub parallel_streams: u8,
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
            adaptive_large_mtu: true,
            parallel_streams: SMB_DEFAULT_PARALLEL_STREAMS,
        }
    }
}

/// Negotiated SMB3 wire parameters captured during connection setup (for logs & A/B benchmarks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smb3NegotiatedInfo {
    pub dialect: String,
    pub encryption_cipher: Option<String>,
    pub large_mtu: bool,
    pub max_write_size: u32,
    pub max_read_size: u32,
}

/// Observed execution telemetry from the most recent `write_file_from_local_with_progress` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smb3UploadTelemetry {
    pub effective_chunk_bytes: usize,
    pub active_streams: u8,
    pub resumes_used: u32,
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

/// Generation-tagged primary session slot that serializes reconnects so concurrent tasks
/// observing the same stale session reuse a single replacement connection instead of closing
/// each other's healthy replacements.
struct SessionSlot<T> {
    state: RwLock<(Arc<T>, u64)>,
    reconnect_lock: tokio::sync::Mutex<()>,
}

impl<T> SessionSlot<T> {
    fn new(initial: T) -> Self {
        Self {
            state: RwLock::new((Arc::new(initial), 0)),
            reconnect_lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn get_with_gen(&self) -> (Arc<T>, u64) {
        let guard = self.state.read().await;
        (Arc::clone(&guard.0), guard.1)
    }

    async fn get(&self) -> Arc<T> {
        self.get_with_gen().await.0
    }

    async fn reconnect_if_stale<C, CFut, Cl, ClFut, E>(
        &self,
        stale_gen: u64,
        connect: C,
        close_old: Cl,
    ) -> Result<(Arc<T>, u64), E>
    where
        C: FnOnce() -> CFut,
        CFut: Future<Output = Result<T, E>>,
        Cl: FnOnce(Arc<T>) -> ClFut,
        ClFut: Future<Output = ()>,
    {
        let (fresh, next_gen, old) = {
            let _reconnect_guard = self.reconnect_lock.lock().await;
            let (cur, cur_gen) = self.get_with_gen().await;
            if cur_gen != stale_gen {
                return Ok((cur, cur_gen));
            }
            let fresh = Arc::new(connect().await?);
            let next_gen = stale_gen.wrapping_add(1);
            let old = {
                let mut guard = self.state.write().await;
                let (prev, _) = std::mem::replace(&mut *guard, (Arc::clone(&fresh), next_gen));
                prev
            };
            (fresh, next_gen, old)
        };
        close_old(old).await;
        Ok((fresh, next_gen))
    }
}

/// Pure-Rust SMB3 client with zero OS-level drive mounts (works identically on Windows & Linux).
/// Supports adaptive Large-MTU (`64 KiB`–`1 MiB`), multi-stream TCP striping (`1..=4`),
/// multi-core parallel SMB3 encryption workers, and resumable `.part` auto-reconnect.
pub struct Smb3StorageBackend {
    config: Smb3Config,
    client: SessionSlot<Client>,
    share_root: UncPath,
    base_subpath: String,
    negotiated: RwLock<Option<Smb3NegotiatedInfo>>,
    last_chunk_bytes: AtomicUsize,
    last_active_streams: AtomicU8,
    last_resumes_used: AtomicU32,
}

impl Smb3StorageBackend {
    async fn connect_raw_client(
        config: &Smb3Config,
        share_root: &UncPath,
    ) -> Result<(Client, Option<Smb3NegotiatedInfo>), StorageError> {
        let mut conn_cfg = ConnectionConfig {
            timeout: Some(Duration::from_secs(config.timeout_secs.max(1))),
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

        client
            .share_connect(
                share_root,
                &config.username,
                config.password.expose().to_string(),
            )
            .await
            .map_err(|err| map_smb_error(&config.unc_share, err))?;

        let negotiated = if let Ok(conn) = client.get_connection(share_root.server()).await
            && let Some(info) = conn.conn_info()
        {
            Some(Smb3NegotiatedInfo {
                dialect: format!("{:?}", info.negotiation.dialect_rev),
                encryption_cipher: info.negotiation.encryption_cipher.map(|c| format!("{c:?}")),
                large_mtu: info.negotiation.caps.large_mtu(),
                max_write_size: info.negotiation.max_write_size,
                max_read_size: info.negotiation.max_read_size,
            })
        } else {
            None
        };

        Ok((client, negotiated))
    }

    pub async fn connect(config: &Smb3Config) -> Result<Self, StorageError> {
        let (share_root, base_subpath) = split_unc_share_and_subpath(&config.unc_share)?;

        debug!(
            share = %share_root,
            base_subpath = %base_subpath,
            user = %config.username,
            require_encryption = config.require_encryption,
            require_smb3 = config.require_smb3,
            adaptive_large_mtu = config.adaptive_large_mtu,
            parallel_streams = config.parallel_streams.clamp(1, SMB_MAX_PARALLEL_STREAMS),
            "Connecting to SMB3 share without OS mount"
        );

        let (client, negotiated) = Self::connect_raw_client(config, &share_root).await?;

        if let Some(ref neg) = negotiated {
            info!(
                share = %share_root,
                dialect = %neg.dialect,
                cipher = neg.encryption_cipher.as_deref().unwrap_or("none"),
                large_mtu = neg.large_mtu,
                max_write_size = neg.max_write_size,
                max_read_size = neg.max_read_size,
                adaptive_large_mtu = config.adaptive_large_mtu,
                parallel_streams = config.parallel_streams.clamp(1, SMB_MAX_PARALLEL_STREAMS),
                credits_backlog = SMB_CREDITS_BACKLOG,
                timeout_secs = config.timeout_secs,
                "SMB3 share negotiated"
            );
        }

        Ok(Self {
            config: config.clone(),
            client: SessionSlot::new(client),
            share_root,
            base_subpath,
            negotiated: RwLock::new(negotiated),
            last_chunk_bytes: AtomicUsize::new(SMB_IO_CHUNK_BYTES),
            last_active_streams: AtomicU8::new(1),
            last_resumes_used: AtomicU32::new(0),
        })
    }

    async fn active_client_with_gen(&self) -> (Arc<Client>, u64) {
        self.client.get_with_gen().await
    }

    async fn active_client(&self) -> Arc<Client> {
        self.client.get().await
    }

    async fn reconnect_primary_client_if_stale(
        &self,
        stale_gen: u64,
    ) -> Result<(Arc<Client>, u64), StorageError> {
        self.client
            .reconnect_if_stale(
                stale_gen,
                || async {
                    let (fresh_client, fresh_neg) =
                        Self::connect_raw_client(&self.config, &self.share_root).await?;
                    *self.negotiated.write().await = fresh_neg;
                    Ok(fresh_client)
                },
                |old_client| async move {
                    // Close stale primary client without letting it block recovery.
                    let _ = tokio::time::timeout(Duration::from_secs(3), old_client.close()).await;
                },
            )
            .await
    }

    /// Opens an SMB3 resource on the active primary connection, transparently reconnecting once
    /// if a long-idle session was closed by a NAS idle timer or Tailscale NAT reset, returning
    /// the resource together with the session generation that opened it.
    async fn open_with_stale_reconnect_gen(
        &self,
        win_rel: &str,
        target: &UncPath,
        args: &FileCreateArgs,
    ) -> Result<(Resource, u64), StorageError> {
        let (client, client_gen) = self.active_client_with_gen().await;
        match client.create_file(target, args).await {
            Ok(res) => Ok((res, client_gen)),
            Err(err) => {
                let mapped = map_smb_error(win_rel, err);
                if !is_retryable_smb_upload_error(&mapped, false) {
                    return Err(mapped);
                }
                warn!(
                    path = %win_rel,
                    error = %mapped,
                    "Stale SMB3 session detected during open; reconnecting primary connection once"
                );
                let (fresh, fresh_gen) = self.reconnect_primary_client_if_stale(client_gen).await?;
                let res = fresh
                    .create_file(target, args)
                    .await
                    .map_err(|e| map_smb_error(win_rel, e))?;
                Ok((res, fresh_gen))
            }
        }
    }

    async fn open_with_stale_reconnect(
        &self,
        win_rel: &str,
        target: &UncPath,
        args: &FileCreateArgs,
    ) -> Result<Resource, StorageError> {
        self.open_with_stale_reconnect_gen(win_rel, target, args)
            .await
            .map(|(res, _)| res)
    }

    /// Returns the negotiated SMB3 dialect, cipher, and MTU capabilities from the active connection.
    pub async fn negotiated_info(&self) -> Option<Smb3NegotiatedInfo> {
        self.negotiated.read().await.clone()
    }

    /// Returns telemetry (effective chunk size, active streams, resume count) from the last upload.
    #[must_use]
    pub fn last_upload_telemetry(&self) -> Smb3UploadTelemetry {
        Smb3UploadTelemetry {
            effective_chunk_bytes: self.last_chunk_bytes.load(Ordering::Relaxed),
            active_streams: self.last_active_streams.load(Ordering::Relaxed),
            resumes_used: self.last_resumes_used.load(Ordering::Relaxed),
        }
    }

    pub async fn close(&self) -> Result<(), StorageError> {
        let client = self.active_client().await;
        client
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
        let resource = match self
            .open_with_stale_reconnect(&win_rel, &target, &args)
            .await
        {
            Ok(res) => res,
            Err(StorageError::NotFound(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err),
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
        // Leaf-first fast path: if the full target directory already exists (99%+ of backups),
        // confirm it in a single WAN round-trip instead of walking every ancestor segment.
        if full_win.contains('\\') {
            let leaf_target = self.share_root.clone().with_path(&full_win);
            match self
                .open_with_stale_reconnect(&full_win, &leaf_target, &open_existing)
                .await
            {
                Ok(res) => {
                    close_resource(res).await;
                    return Ok(());
                }
                Err(StorageError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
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
            let resource = match self
                .open_with_stale_reconnect(&current, &target, &open_existing)
                .await
            {
                Ok(res) => res,
                Err(StorageError::NotFound(_)) => {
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
                    self.open_with_stale_reconnect(&current, &target, &create_args)
                        .await?
                }
                Err(err) => return Err(err),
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
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let win_rel_arc: Arc<str> = Arc::from(win_rel.as_str());

        let desired_streams = self
            .config
            .parallel_streams
            .clamp(1, SMB_MAX_PARALLEL_STREAMS);
        let want_multistream = desired_streams > 1 && total_expected >= SMB_MULTISTREAM_MIN_BYTES;

        let mut throttle =
            ProgressThrottle::new(on_progress, TransferDirection::Upload, total_expected);
        let mut max_reported_bytes: u64 = 0;
        let mut tracker = ContiguousProgressTracker::new(0);
        let mut remote_created = false;
        let mut resumes_used: u32 = 0;
        let mut force_baseline_mtu = false;

        let mut raw_file = raw_reader;
        let mut active_gen = self.active_client_with_gen().await.1;

        for attempt in 0..=SMB_UPLOAD_MAX_RETRIES {
            let client = if attempt == 0 {
                let (c, g) = self.active_client_with_gen().await;
                active_gen = g;
                c
            } else {
                let backoff_secs = SMB_UPLOAD_RETRY_BACKOFF_SECS
                    .get(attempt - 1)
                    .copied()
                    .unwrap_or(10);
                warn!(
                    path = %win_rel,
                    attempt,
                    max_retries = SMB_UPLOAD_MAX_RETRIES,
                    resume_offset = tracker.contiguous_end(),
                    backoff_secs,
                    "Reconnecting SMB3 session to resume interrupted upload"
                );
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                match self.reconnect_primary_client_if_stale(active_gen).await {
                    Ok((fresh_arc, fresh_gen)) => {
                        active_gen = fresh_gen;
                        fresh_arc
                    }
                    Err(err) => {
                        if attempt < SMB_UPLOAD_MAX_RETRIES
                            && is_retryable_smb_upload_error(&err, true)
                        {
                            continue;
                        }
                        return Err(err);
                    }
                }
            };

            let primary_file = if !remote_created {
                let create_args = if want_multistream {
                    make_create_new_write_shared()
                } else {
                    make_create_new_write_only()
                };
                let resource = if attempt == 0 {
                    let (res, opened_gen) = self
                        .open_with_stale_reconnect_gen(&win_rel, &target, &create_args)
                        .await?;
                    active_gen = opened_gen;
                    res
                } else {
                    client
                        .create_file(&target, &create_args)
                        .await
                        .map_err(|err| map_smb_error(&win_rel, err))?
                };
                remote_created = true;
                match resource {
                    Resource::File(f) => Arc::new(f),
                    other => {
                        close_resource(other).await;
                        return Err(StorageError::InvalidPath(format!(
                            "'{win_rel}' is not a file"
                        )));
                    }
                }
            } else {
                let resume_args = make_open_resume_rw(want_multistream);
                let resource = match client.create_file(&target, &resume_args).await {
                    Ok(res) => res,
                    Err(err) => {
                        let mapped = map_smb_error(&win_rel, err);
                        if attempt < SMB_UPLOAD_MAX_RETRIES
                            && is_retryable_smb_upload_error(&mapped, true)
                        {
                            continue;
                        }
                        return Err(mapped);
                    }
                };
                match resource {
                    Resource::File(f) => Arc::new(f),
                    other => {
                        close_resource(other).await;
                        return Err(StorageError::InvalidPath(format!(
                            "'{win_rel}' is not a file"
                        )));
                    }
                }
            };

            // On resume attempts, verify remote file length and byte-exact 64 KiB tail before writing.
            let mut start_offset = tracker.contiguous_end();
            if attempt > 0 {
                let remote_len = match primary_file.get_len().await {
                    Ok(len) => len,
                    Err(err) => {
                        let mapped = map_smb_error(&win_rel, err);
                        let _ = primary_file.close().await;
                        if attempt < SMB_UPLOAD_MAX_RETRIES
                            && is_retryable_smb_upload_error(&mapped, true)
                        {
                            continue;
                        }
                        return Err(mapped);
                    }
                };
                let verified_offset = start_offset.min(remote_len);
                let tail_res = verify_remote_tail(
                    &mut raw_file,
                    verified_offset,
                    |off, len| {
                        let f = Arc::clone(&primary_file);
                        let rel = Arc::clone(&win_rel_arc);
                        async move { read_full_chunk_smb(f, off, len, &rel).await }
                    },
                    &win_rel,
                )
                .await;
                if let Err(err) = tail_res {
                    let _ = primary_file.close().await;
                    if attempt < SMB_UPLOAD_MAX_RETRIES && is_retryable_smb_upload_error(&err, true)
                    {
                        continue;
                    }
                    return Err(err);
                }
                start_offset = verified_offset;
                tracker.reset_to(start_offset);
                resumes_used = resumes_used.saturating_add(1);
                info!(
                    path = %win_rel,
                    verified_offset,
                    remote_len,
                    resumes_used,
                    "Verified SMB3 .part tail and resuming upload"
                );
            }

            raw_file.seek(SeekFrom::Start(start_offset)).await?;
            let mut reader =
                tokio::io::BufReader::with_capacity(SMB_LOCAL_IO_BUFFER_BYTES, &mut raw_file);

            let negotiated = self.negotiated.read().await.clone();
            let candidate_chunk = if force_baseline_mtu {
                SMB_IO_CHUNK_BYTES
            } else {
                select_adaptive_chunk_bytes(
                    self.config.adaptive_large_mtu,
                    negotiated.as_ref(),
                    false,
                )
            };

            let mut effective_chunk = SMB_IO_CHUNK_BYTES;
            let mut current_offset = start_offset;
            let mut attempt_err: Option<StorageError> = None;

            // Step 1: Warmup + timeout-guarded Large-MTU probe on the primary handle.
            if candidate_chunk > SMB_IO_CHUNK_BYTES
                && total_expected.saturating_sub(current_offset) > SMB_IO_CHUNK_BYTES as u64
            {
                match read_up_to(&mut reader, SMB_IO_CHUNK_BYTES).await {
                    Ok(warmup_buf) if !warmup_buf.is_empty() => {
                        let warmup_len = warmup_buf.len();
                        let warmup_arc: Arc<[u8]> = Arc::from(warmup_buf);
                        match write_full_arc_chunk_smb(
                            Arc::clone(&primary_file),
                            warmup_arc,
                            current_offset,
                            &win_rel,
                        )
                        .await
                        {
                            Ok(written) => {
                                tracker.record(current_offset, written as u64);
                                current_offset = current_offset.saturating_add(written as u64);
                                if current_offset > max_reported_bytes {
                                    max_reported_bytes = current_offset;
                                    throttle.on_bytes(max_reported_bytes);
                                }
                                debug_assert_eq!(written, warmup_len);
                            }
                            Err(err) => attempt_err = Some(err),
                        }
                    }
                    Ok(_) => {}
                    Err(err) => attempt_err = Some(StorageError::Io(err)),
                }

                if attempt_err.is_none() {
                    match read_up_to(&mut reader, candidate_chunk).await {
                        Ok(probe_buf) if probe_buf.len() > SMB_IO_CHUNK_BYTES => {
                            let probe_off = current_offset;
                            let probe_arc: Arc<[u8]> = Arc::from(probe_buf);
                            let pf = Arc::clone(&primary_file);
                            let rel = Arc::clone(&win_rel_arc);
                            match probe_large_mtu_write(
                                probe_arc,
                                probe_off,
                                Duration::from_secs(SMB_LARGE_MTU_PROBE_TIMEOUT_SECS),
                                |chunk, off| {
                                    let f = Arc::clone(&pf);
                                    let r = Arc::clone(&rel);
                                    async move { write_full_arc_chunk_smb(f, chunk, off, &r).await }
                                },
                            )
                            .await
                            {
                                Ok((written, promoted)) => {
                                    tracker.record(probe_off, written as u64);
                                    current_offset = current_offset.saturating_add(written as u64);
                                    if current_offset > max_reported_bytes {
                                        max_reported_bytes = current_offset;
                                        throttle.on_bytes(max_reported_bytes);
                                    }
                                    if promoted {
                                        effective_chunk = candidate_chunk;
                                        debug!(
                                            path = %win_rel,
                                            effective_chunk_bytes = effective_chunk,
                                            "SMB3 Large-MTU probe succeeded"
                                        );
                                    } else {
                                        force_baseline_mtu = true;
                                        warn!(
                                            path = %win_rel,
                                            candidate_chunk,
                                            fallback_chunk = SMB_IO_CHUNK_BYTES,
                                            "SMB3 Large-MTU probe timed out or rejected; continuing with 64 KiB baseline"
                                        );
                                    }
                                }
                                Err(err) => attempt_err = Some(err),
                            }
                        }
                        Ok(tail_buf) if !tail_buf.is_empty() => {
                            let tail_off = current_offset;
                            let tail_arc: Arc<[u8]> = Arc::from(tail_buf);
                            match write_full_arc_chunk_smb(
                                Arc::clone(&primary_file),
                                tail_arc,
                                tail_off,
                                &win_rel,
                            )
                            .await
                            {
                                Ok(written) => {
                                    tracker.record(tail_off, written as u64);
                                    current_offset = current_offset.saturating_add(written as u64);
                                    if current_offset > max_reported_bytes {
                                        max_reported_bytes = current_offset;
                                        throttle.on_bytes(max_reported_bytes);
                                    }
                                }
                                Err(err) => attempt_err = Some(err),
                            }
                        }
                        Ok(_) => {}
                        Err(err) => attempt_err = Some(StorageError::Io(err)),
                    }
                }
            }

            // Step 2: Open auxiliary parallel SMB3 TCP connections when multi-stream is active.
            let mut aux_clients: Vec<Client> = Vec::new();
            let mut stream_files: Vec<Arc<smb::File>> = vec![Arc::clone(&primary_file)];
            if attempt_err.is_none()
                && want_multistream
                && total_expected.saturating_sub(current_offset) >= (effective_chunk as u64) * 2
            {
                let aux_needed = usize::from(desired_streams.saturating_sub(1));
                let mut opens = FuturesUnordered::new();
                for _ in 0..aux_needed {
                    let cfg = self.config.clone();
                    let root = self.share_root.clone();
                    let tgt = target.clone();
                    let rel = win_rel.clone();
                    opens.push(async move {
                        let (aux_client, _) = Self::connect_raw_client(&cfg, &root).await?;
                        let aux_args = make_open_aux_write();
                        match aux_client.create_file(&tgt, &aux_args).await {
                            Ok(Resource::File(f)) => Ok((aux_client, Arc::new(f))),
                            Ok(other) => {
                                close_resource(other).await;
                                let _ = aux_client.close().await;
                                Err(StorageError::InvalidPath(format!("'{rel}' is not a file")))
                            }
                            Err(err) => {
                                let mapped = map_smb_error(&rel, err);
                                let _ = aux_client.close().await;
                                Err(mapped)
                            }
                        }
                    });
                }
                while let Some(res) = opens.next().await {
                    match res {
                        Ok((aux_client, aux_file)) => {
                            aux_clients.push(aux_client);
                            stream_files.push(aux_file);
                        }
                        Err(err) => {
                            warn!(
                                path = %win_rel,
                                error = %err,
                                active_streams = stream_files.len(),
                                "Auxiliary SMB3 stream unavailable; continuing with active streams"
                            );
                        }
                    }
                }
            }

            let active_streams = u8::try_from(stream_files.len()).unwrap_or(1);
            let per_stream_depth = per_stream_pipeline_depth(effective_chunk, active_streams);

            if attempt_err.is_none() {
                debug!(
                    path = %win_rel,
                    effective_chunk_bytes = effective_chunk,
                    active_streams,
                    per_stream_depth,
                    start_offset = current_offset,
                    "Streaming SMB3 upload across worker pool"
                );
                let rel_for_workers = Arc::clone(&win_rel_arc);
                match run_multistream_pipelined_writes(
                    &mut reader,
                    current_offset,
                    effective_chunk,
                    &stream_files,
                    per_stream_depth,
                    &mut tracker,
                    |file_handle, chunk, off| {
                        let rel = Arc::clone(&rel_for_workers);
                        async move { write_full_arc_chunk_smb(file_handle, chunk, off, &rel).await }
                    },
                    |acked| {
                        if acked > max_reported_bytes {
                            max_reported_bytes = acked;
                            throttle.on_bytes(max_reported_bytes);
                        }
                    },
                )
                .await
                {
                    Ok(final_offset) => {
                        current_offset = final_offset;
                    }
                    Err(err) => {
                        attempt_err = Some(err);
                    }
                }
            }

            // Step 3: Flush & close all auxiliary handles/clients first, then primary handle.
            let mut flush_close_err: Option<StorageError> = None;
            for aux_file in stream_files.into_iter().skip(1) {
                if attempt_err.is_none()
                    && flush_close_err.is_none()
                    && let Err(err) = aux_file
                        .flush()
                        .await
                        .map_err(|e| map_io_error(&win_rel, e))
                {
                    flush_close_err = Some(err);
                }
                let close_res = tokio::time::timeout(Duration::from_secs(5), aux_file.close())
                    .await
                    .map_err(|_| {
                        StorageError::Smb(format!(
                            "timed out closing auxiliary SMB3 handle for '{win_rel}'"
                        ))
                    })
                    .and_then(|r| r.map_err(|e| map_smb_error(&win_rel, e)));
                if attempt_err.is_none()
                    && flush_close_err.is_none()
                    && let Err(err) = close_res
                {
                    flush_close_err = Some(err);
                }
            }
            for aux_client in aux_clients {
                let _ = tokio::time::timeout(Duration::from_secs(5), aux_client.close()).await;
            }

            if attempt_err.is_none()
                && flush_close_err.is_none()
                && let Err(err) = primary_file
                    .flush()
                    .await
                    .map_err(|e| map_io_error(&win_rel, e))
            {
                flush_close_err = Some(err);
            }
            let primary_close = tokio::time::timeout(Duration::from_secs(10), primary_file.close())
                .await
                .map_err(|_| {
                    StorageError::Smb(format!(
                        "timed out closing primary SMB3 handle for '{win_rel}'"
                    ))
                })
                .and_then(|r| r.map_err(|e| map_smb_error(&win_rel, e)));
            if attempt_err.is_none()
                && flush_close_err.is_none()
                && let Err(err) = primary_close
            {
                flush_close_err = Some(err);
            }

            match attempt_err.or(flush_close_err) {
                None => {
                    self.last_chunk_bytes
                        .store(effective_chunk, Ordering::Relaxed);
                    self.last_active_streams
                        .store(active_streams, Ordering::Relaxed);
                    self.last_resumes_used
                        .store(resumes_used, Ordering::Relaxed);
                    throttle.finish(current_offset);
                    return Ok(current_offset);
                }
                Some(err) => {
                    if remote_created
                        && attempt < SMB_UPLOAD_MAX_RETRIES
                        && is_retryable_smb_upload_error(&err, false)
                    {
                        warn!(
                            path = %win_rel,
                            attempt = attempt + 1,
                            contiguous_offset = tracker.contiguous_end(),
                            error = %err,
                            "Transient SMB3 upload failure; scheduling reconnect and .part resume"
                        );
                        continue;
                    }
                    self.last_chunk_bytes
                        .store(effective_chunk, Ordering::Relaxed);
                    self.last_active_streams
                        .store(active_streams, Ordering::Relaxed);
                    self.last_resumes_used
                        .store(resumes_used, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }

        Err(StorageError::Smb(format!(
            "SMB3 upload exhausted retries for '{win_rel}'"
        )))
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let args = make_create_new_write_only();
        let resource = self
            .open_with_stale_reconnect(&win_rel, &target, &args)
            .await?;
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
            .open_with_stale_reconnect(&win_rel, &target, &args)
            .await?;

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
            .open_with_stale_reconnect(&win_rel, &target, &args)
            .await?;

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
            let known_len = file.get_len().await.ok();
            if let Some(len) = known_len
                && len > max_bytes as u64
            {
                return Err(StorageError::RemoteManifestInvalid {
                    path: win_rel.clone(),
                    detail: format!(
                        "remote file size ({len} B) exceeds {max_bytes} byte safety limit"
                    ),
                });
            }
            if known_len == Some(0) {
                return Ok(Vec::new());
            }
            let cap = known_len
                .and_then(|l| usize::try_from(l).ok())
                .map(|l| l.min(max_bytes))
                .unwrap_or(0);
            let mut out = Vec::with_capacity(cap);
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
                if known_len.is_some_and(|len| offset >= len) {
                    break;
                }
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
        self.read_file_to_local_with_progress(rel_path, local_dest, None)
            .await
    }

    async fn read_file_to_local_with_progress(
        &self,
        rel_path: &str,
        local_dest: &Path,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );

        let tmp_dest = temp_download_path(local_dest);
        if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }

        let stream_res: Result<u64, StorageError> = async {
            let mut raw_writer = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            let mut written_offset: u64 = 0;
            let mut known_len: Option<u64> = None;
            let mut throttle: Option<ProgressThrottle> = None;
            let mut on_progress_slot = on_progress;
            let mut active_gen = self.active_client_with_gen().await.1;

            for attempt in 0..=SMB_UPLOAD_MAX_RETRIES {
                let reconnected_client = if attempt > 0 {
                    let backoff_secs = SMB_UPLOAD_RETRY_BACKOFF_SECS
                        .get(attempt - 1)
                        .copied()
                        .unwrap_or(10);
                    warn!(
                        path = %win_rel,
                        attempt,
                        max_retries = SMB_UPLOAD_MAX_RETRIES,
                        resume_offset = written_offset,
                        backoff_secs,
                        "Reconnecting SMB3 session to resume interrupted download"
                    );
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    match self.reconnect_primary_client_if_stale(active_gen).await {
                        Ok((fresh_arc, fresh_gen)) => {
                            active_gen = fresh_gen;
                            Some(fresh_arc)
                        }
                        Err(err) => {
                            if attempt < SMB_UPLOAD_MAX_RETRIES
                                && is_retryable_smb_upload_error(&err, false)
                            {
                                continue;
                            }
                            return Err(err);
                        }
                    }
                } else {
                    None
                };

                let resource = match if let Some(fresh_client) = reconnected_client {
                    fresh_client
                        .create_file(&target, &args)
                        .await
                        .map_err(|err| map_smb_error(&win_rel, err))
                } else {
                    self.open_with_stale_reconnect_gen(&win_rel, &target, &args)
                        .await
                        .map(|(res, opened_gen)| {
                            active_gen = opened_gen;
                            res
                        })
                } {
                    Ok(res) => res,
                    Err(err) => {
                        if attempt < SMB_UPLOAD_MAX_RETRIES
                            && is_retryable_smb_upload_error(&err, false)
                        {
                            continue;
                        }
                        return Err(err);
                    }
                };

                let file = match resource {
                    Resource::File(f) => Arc::new(f),
                    other => {
                        close_resource(other).await;
                        return Err(StorageError::InvalidPath(format!(
                            "'{win_rel}' is not a file"
                        )));
                    }
                };

                if known_len.is_none() {
                    known_len = file.get_len().await.ok();
                }
                if throttle.is_none() {
                    throttle = Some(ProgressThrottle::new(
                        on_progress_slot.take(),
                        TransferDirection::Download,
                        known_len.unwrap_or(0),
                    ));
                }

                raw_writer.set_len(written_offset).await?;
                raw_writer.seek(SeekFrom::Start(written_offset)).await?;
                let negotiated = self.negotiated.read().await.clone();
                let mut writer = tokio::io::BufWriter::with_capacity(
                    SMB_LOCAL_IO_BUFFER_BYTES,
                    &mut raw_writer,
                );
                let mut local_write_failed = false;
                let start_offset = written_offset;
                let attempt_res = {
                    let mut sink = AsyncWriteProgressSink {
                        writer: &mut writer,
                        written_bytes: &mut written_offset,
                        throttle: throttle.as_mut(),
                        local_write_failed: &mut local_write_failed,
                    };
                    stream_smb_file_adaptive_reads_from(
                        &file,
                        start_offset,
                        known_len,
                        self.config.adaptive_large_mtu,
                        negotiated.as_ref(),
                        &win_rel,
                        &mut sink,
                    )
                    .await
                };
                let flush_res = writer.flush().await;
                drop(writer);
                let _ = tokio::time::timeout(Duration::from_secs(5), file.close()).await;

                match attempt_res {
                    Ok(total_bytes) => {
                        flush_res?;
                        raw_writer.sync_all().await?;
                        drop(raw_writer);
                        tokio::fs::rename(&tmp_dest, local_dest).await?;
                        if let Some(ref mut t) = throttle {
                            t.finish(total_bytes);
                        }
                        return Ok(total_bytes);
                    }
                    Err(err) => {
                        if !local_write_failed
                            && flush_res.is_ok()
                            && attempt < SMB_UPLOAD_MAX_RETRIES
                            && is_retryable_smb_upload_error(&err, false)
                        {
                            warn!(
                                path = %win_rel,
                                attempt = attempt + 1,
                                resume_offset = written_offset,
                                error = %err,
                                "Transient SMB3 download failure; scheduling reconnect and offset resume"
                            );
                            continue;
                        }
                        return Err(err);
                    }
                }
            }

            Err(StorageError::Smb(format!(
                "SMB3 download exhausted retries for '{win_rel}'"
            )))
        }
        .await;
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

        let mut hasher = Sha256::new();
        let mut hashed_bytes: u64 = 0;
        let mut known_len: Option<u64> = None;
        let mut throttle: Option<ProgressThrottle> = None;
        let mut on_progress_slot = on_progress;
        let mut active_gen = self.active_client_with_gen().await.1;

        for attempt in 0..=SMB_UPLOAD_MAX_RETRIES {
            let reconnected_client = if attempt > 0 {
                let backoff_secs = SMB_UPLOAD_RETRY_BACKOFF_SECS
                    .get(attempt - 1)
                    .copied()
                    .unwrap_or(10);
                warn!(
                    path = %win_rel,
                    attempt,
                    max_retries = SMB_UPLOAD_MAX_RETRIES,
                    resume_offset = hashed_bytes,
                    backoff_secs,
                    "Reconnecting SMB3 session to resume interrupted remote SHA-256 verification"
                );
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                match self.reconnect_primary_client_if_stale(active_gen).await {
                    Ok((fresh_arc, fresh_gen)) => {
                        active_gen = fresh_gen;
                        Some(fresh_arc)
                    }
                    Err(err) => {
                        if attempt < SMB_UPLOAD_MAX_RETRIES
                            && is_retryable_smb_upload_error(&err, false)
                        {
                            continue;
                        }
                        return Err(err);
                    }
                }
            } else {
                None
            };

            let resource = match if let Some(fresh_client) = reconnected_client {
                fresh_client
                    .create_file(&target, &args)
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err))
            } else {
                self.open_with_stale_reconnect_gen(&win_rel, &target, &args)
                    .await
                    .map(|(res, opened_gen)| {
                        active_gen = opened_gen;
                        res
                    })
            } {
                Ok(res) => res,
                Err(err) => {
                    if attempt < SMB_UPLOAD_MAX_RETRIES
                        && is_retryable_smb_upload_error(&err, false)
                    {
                        continue;
                    }
                    return Err(err);
                }
            };

            let file = match resource {
                Resource::File(f) => Arc::new(f),
                other => {
                    close_resource(other).await;
                    return Err(StorageError::InvalidPath(format!(
                        "'{win_rel}' is not a file"
                    )));
                }
            };

            if known_len.is_none() {
                known_len = file.get_len().await.ok();
            }
            if throttle.is_none() {
                throttle = Some(ProgressThrottle::new(
                    on_progress_slot.take(),
                    TransferDirection::VerifyRead,
                    known_len.unwrap_or(0),
                ));
            }
            let negotiated = self.negotiated.read().await.clone();
            let start_offset = hashed_bytes;
            let attempt_res = {
                let mut sink = Sha256ProgressSink {
                    hasher: &mut hasher,
                    hashed_bytes: &mut hashed_bytes,
                    throttle: throttle.as_mut(),
                };
                stream_smb_file_adaptive_reads_from(
                    &file,
                    start_offset,
                    known_len,
                    self.config.adaptive_large_mtu,
                    negotiated.as_ref(),
                    &win_rel,
                    &mut sink,
                )
                .await
            };
            let _ = tokio::time::timeout(Duration::from_secs(5), file.close()).await;

            match attempt_res {
                Ok(total_bytes) => {
                    if let Some(ref mut t) = throttle {
                        t.finish(total_bytes);
                    }
                    return Ok((hex::encode(hasher.finalize()), total_bytes));
                }
                Err(err) => {
                    if attempt < SMB_UPLOAD_MAX_RETRIES
                        && is_retryable_smb_upload_error(&err, false)
                    {
                        warn!(
                            path = %win_rel,
                            attempt = attempt + 1,
                            resume_offset = hashed_bytes,
                            error = %err,
                            "Transient SMB3 remote SHA-256 read failure; scheduling reconnect and offset resume"
                        );
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(StorageError::Smb(format!(
            "SMB3 remote SHA-256 verification exhausted retries for '{win_rel}'"
        )))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = match self
            .open_with_stale_reconnect(&win_rel, &target, &args)
            .await
        {
            Ok(res) => res,
            Err(StorageError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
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
            .open_with_stale_reconnect(&from_win, &from_unc, &args)
            .await?;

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
            .open_with_stale_reconnect(&win_rel, &target, &args)
            .await?;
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
            .open_with_stale_reconnect(&win_rel, &target, &args)
            .await?;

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

    async fn transport_telemetry(&self) -> Option<StorageTransferTelemetry> {
        let neg = self.negotiated.read().await.clone();
        let last = self.last_upload_telemetry();
        Some(StorageTransferTelemetry {
            protocol: "smb3".to_string(),
            dialect: neg.as_ref().map(|n| n.dialect.clone()),
            encryption_cipher: neg.as_ref().and_then(|n| n.encryption_cipher.clone()),
            large_mtu: neg.as_ref().map(|n| n.large_mtu),
            effective_chunk_bytes: last.effective_chunk_bytes,
            active_streams: last.active_streams,
            resumes_used: last.resumes_used,
        })
    }

    async fn close(&self) -> Result<(), StorageError> {
        Smb3StorageBackend::close(self).await
    }
}

/// Selects the adaptive SMB3 Large-MTU block size (`64 KiB` to `1 MiB`, aligned to `64 KiB` SMB2
/// credit multiples) based on negotiated server capabilities. Always returns `64 KiB` when disabled,
/// unnegotiated, `large_mtu = false`, or below `256 KiB`.
#[must_use]
fn select_adaptive_chunk_bytes(
    adaptive_enabled: bool,
    negotiated: Option<&Smb3NegotiatedInfo>,
    is_read: bool,
) -> usize {
    if !adaptive_enabled {
        return SMB_IO_CHUNK_BYTES;
    }
    let Some(neg) = negotiated else {
        return SMB_IO_CHUNK_BYTES;
    };
    if !neg.large_mtu {
        return SMB_IO_CHUNK_BYTES;
    }
    let server_max = if is_read {
        neg.max_read_size as usize
    } else {
        neg.max_write_size as usize
    };
    if server_max < SMB_LARGE_MTU_MIN_CHUNK_BYTES {
        return SMB_IO_CHUNK_BYTES;
    }
    let capped = server_max.min(SMB_LARGE_MTU_MAX_CHUNK_BYTES);
    let aligned = (capped / SMB_IO_CHUNK_BYTES) * SMB_IO_CHUNK_BYTES;
    aligned.max(SMB_IO_CHUNK_BYTES)
}

/// Computes bounded per-stream in-flight request depth so aggregate memory across all parallel
/// streams stays within `<= 16 MiB` and per-connection SMB2 credit usage stays within
/// `SMB_CREDITS_BACKLOG` (`256` credits).
#[must_use]
fn per_stream_pipeline_depth(chunk_bytes: usize, active_streams: u8) -> usize {
    let streams = usize::from(active_streams.max(1));
    if chunk_bytes <= SMB_IO_CHUNK_BYTES {
        return (SMB_PIPELINE_DEPTH / streams).clamp(8, SMB_PIPELINE_DEPTH);
    }
    let credits_per_chunk = (chunk_bytes / SMB_IO_CHUNK_BYTES).max(1);
    let credit_cap = (usize::from(SMB_CREDITS_BACKLOG) / credits_per_chunk).max(2);
    let target_per_stream =
        SMB_LARGE_MTU_TARGET_WINDOW_BYTES / chunk_bytes.saturating_mul(streams).max(1);
    target_per_stream.clamp(2, credit_cap)
}

/// Tracks out-of-order ACK'd byte ranges `[offset, offset + len)` and maintains the exact
/// gap-free contiguous prefix `contiguous_end` so mid-transfer reconnects resume with zero holes.
#[derive(Debug, Default)]
struct ContiguousProgressTracker {
    contiguous_end: u64,
    pending: BTreeMap<u64, u64>,
}

impl ContiguousProgressTracker {
    fn new(start_offset: u64) -> Self {
        Self {
            contiguous_end: start_offset,
            pending: BTreeMap::new(),
        }
    }

    fn contiguous_end(&self) -> u64 {
        self.contiguous_end
    }

    fn reset_to(&mut self, offset: u64) {
        self.contiguous_end = offset;
        self.pending.clear();
    }

    fn record(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end = offset.saturating_add(len);
        if end <= self.contiguous_end {
            return;
        }
        if offset <= self.contiguous_end {
            self.contiguous_end = end;
            while let Some((&next_start, &next_end)) = self.pending.first_key_value() {
                if next_start <= self.contiguous_end {
                    self.pending.pop_first();
                    if next_end > self.contiguous_end {
                        self.contiguous_end = next_end;
                    }
                } else {
                    break;
                }
            }
        } else {
            let mut merged_start = offset;
            let mut merged_end = end;
            if let Some((&prev_start, &prev_end)) = self.pending.range(..=offset).next_back()
                && prev_end >= merged_start
            {
                self.pending.remove(&prev_start);
                merged_start = prev_start;
                if prev_end > merged_end {
                    merged_end = prev_end;
                }
            }
            while let Some((&next_start, &next_end)) = self.pending.range(merged_start..).next() {
                if next_start <= merged_end {
                    self.pending.remove(&next_start);
                    if next_end > merged_end {
                        merged_end = next_end;
                    }
                } else {
                    break;
                }
            }
            self.pending.insert(merged_start, merged_end);
        }
    }
}

/// Classifies whether an SMB3 upload/resume error is a transient transport or session drop that
/// should trigger reconnect + tail-verified `.part` resume (never retrying WORM locks, disk full,
/// authentication failures, or tail mismatches).
fn is_retryable_smb_upload_error(err: &StorageError, during_resume_open: bool) -> bool {
    match err {
        StorageError::AccessDenied { .. }
        | StorageError::AlreadyExists(_)
        | StorageError::InvalidPath(_)
        | StorageError::NotFound(_)
        | StorageError::RemoteSizeMismatch { .. }
        | StorageError::RemoteChecksumMismatch { .. }
        | StorageError::RemoteManifestInvalid { .. }
        | StorageError::CircuitBreakerTripped { .. }
        | StorageError::Core(_)
        | StorageError::S3(_) => false,
        StorageError::InUse { .. } => during_resume_open,
        StorageError::Io(io_err) => {
            if matches!(
                io_err.kind(),
                ErrorKind::PermissionDenied
                    | ErrorKind::NotFound
                    | ErrorKind::ReadOnlyFilesystem
                    | ErrorKind::InvalidInput
                    | ErrorKind::OutOfMemory
                    | ErrorKind::StorageFull
            ) {
                return false;
            }
            let lower = io_err.to_string().to_ascii_lowercase();
            if [
                "no space",
                "disk full",
                "disk_full",
                "0xc000007f",
                "c000007f",
            ]
            .iter()
            .any(|n| lower.contains(n))
            {
                return false;
            }
            matches!(
                io_err.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::TimedOut
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::Interrupted
                    | ErrorKind::NotConnected
                    | ErrorKind::WouldBlock
                    | ErrorKind::Other
            )
        }
        StorageError::Smb(msg) => {
            let lower = msg.to_ascii_lowercase();
            if [
                "disk full",
                "disk_full",
                "0xc000007f",
                "c000007f",
                "access denied",
                "access_denied",
                "logon_failure",
                "logon failure",
                "0xc000006d",
                "bad_network_name",
                "0xc00000cc",
                "invalid_parameter",
                "tail verification mismatch",
                "not a file",
            ]
            .iter()
            .any(|n| lower.contains(n))
            {
                return false;
            }
            [
                "timed out",
                "timeout",
                "connection",
                "broken pipe",
                "reset",
                "eof",
                "closed",
                "disconnect",
                "io error",
                "channel",
                "transport",
                "network",
                "zero-byte",
            ]
            .iter()
            .any(|n| lower.contains(n))
        }
    }
}

async fn read_up_to<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut buf = vec![0u8; max_len];
    let mut filled = 0usize;
    while filled < max_len {
        let n = reader.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Verifies that the final `min(verified_offset, 64 KiB)` bytes of the remote `.part` file match
/// the local archive byte-for-byte before resuming an interrupted SMB3 upload (fail-closed).
async fn verify_remote_tail<R, F, Fut>(
    local_file: &mut R,
    verified_offset: u64,
    read_remote: F,
    win_rel: &str,
) -> Result<(), StorageError>
where
    R: AsyncRead + AsyncSeek + Unpin,
    F: Fn(u64, usize) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, StorageError>>,
{
    if verified_offset == 0 {
        return Ok(());
    }
    let tail_len = usize::try_from(verified_offset.min(SMB_RESUME_TAIL_VERIFY_BYTES as u64))
        .unwrap_or(SMB_RESUME_TAIL_VERIFY_BYTES);
    let tail_start = verified_offset - tail_len as u64;
    local_file.seek(SeekFrom::Start(tail_start)).await?;
    let local_tail = read_up_to(local_file, tail_len).await?;
    if local_tail.len() != tail_len {
        return Err(StorageError::Smb(format!(
            "SMB3 resume tail verification mismatch for '{win_rel}': local file truncated (expected {tail_len} B, got {} B)",
            local_tail.len()
        )));
    }
    let remote_tail = read_remote(tail_start, tail_len).await?;
    if remote_tail != local_tail {
        return Err(StorageError::Smb(format!(
            "SMB3 resume tail verification mismatch at {tail_start}..{verified_offset} for '{win_rel}'"
        )));
    }
    Ok(())
}

fn is_probe_fatal_error(err: &StorageError) -> bool {
    match err {
        StorageError::AccessDenied { .. }
        | StorageError::AlreadyExists(_)
        | StorageError::InvalidPath(_)
        | StorageError::NotFound(_)
        | StorageError::InUse { .. }
        | StorageError::RemoteSizeMismatch { .. }
        | StorageError::RemoteChecksumMismatch { .. }
        | StorageError::RemoteManifestInvalid { .. }
        | StorageError::CircuitBreakerTripped { .. }
        | StorageError::Core(_)
        | StorageError::S3(_) => true,
        StorageError::Io(io_err) => {
            if matches!(
                io_err.kind(),
                ErrorKind::StorageFull
                    | ErrorKind::PermissionDenied
                    | ErrorKind::ReadOnlyFilesystem
                    | ErrorKind::OutOfMemory
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::NotConnected
                    | ErrorKind::UnexpectedEof
            ) {
                return true;
            }
            let lower = io_err.to_string().to_ascii_lowercase();
            [
                "no space",
                "disk full",
                "disk_full",
                "0xc000007f",
                "c000007f",
            ]
            .iter()
            .any(|n| lower.contains(n))
        }
        StorageError::Smb(msg) => {
            let lower = msg.to_ascii_lowercase();
            [
                "disk full",
                "disk_full",
                "no space",
                "0xc000007f",
                "c000007f",
                "access denied",
                "access_denied",
                "broken pipe",
                "connection reset",
                "connection aborted",
                "disconnect",
                "channel closed",
            ]
            .iter()
            .any(|n| lower.contains(n))
        }
    }
}

/// Runs a single bounded-timeout Large-MTU probe write. If the server does not grant sufficient
/// SMB2 credits within `probe_timeout` (or rejects multi-credit writes), cleanly falls back to
/// writing the exact same `probe_chunk` in `64 KiB` baseline blocks so zero data is lost.
async fn probe_large_mtu_write<F, Fut>(
    probe_chunk: Arc<[u8]>,
    offset: u64,
    probe_timeout: Duration,
    write_chunk: F,
) -> Result<(usize, bool), StorageError>
where
    F: Fn(Arc<[u8]>, u64) -> Fut,
    Fut: Future<Output = Result<usize, StorageError>>,
{
    match tokio::time::timeout(probe_timeout, write_chunk(Arc::clone(&probe_chunk), offset)).await {
        Ok(Ok(written)) => Ok((written, true)),
        Ok(Err(err)) if is_probe_fatal_error(&err) => Err(err),
        Ok(Err(_)) | Err(_) => {
            let mut cur_offset = offset;
            let mut total_written = 0usize;
            for slice in probe_chunk.chunks(SMB_IO_CHUNK_BYTES) {
                let sub: Arc<[u8]> = Arc::from(slice);
                let n = write_chunk(sub, cur_offset).await?;
                cur_offset = cur_offset.saturating_add(n as u64);
                total_written = total_written.saturating_add(n);
            }
            Ok((total_written, false))
        }
    }
}

/// Writes an entire chunk via zero-copy `write_block_zc`, cleanly looping on any short write.
async fn write_full_arc_chunk_smb(
    file: Arc<smb::File>,
    arc_chunk: Arc<[u8]>,
    mut offset: u64,
    win_rel: &str,
) -> Result<usize, StorageError> {
    let total = arc_chunk.len();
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

/// Streams `reader` across `1..=4` parallel SMB3 file handles by spawning each chunk write onto
/// Tokio's multi-threaded worker pool (parallelizing synchronous SMB3 AES-GCM/CCM encryption +
/// packet consolidation across CPU cores while dynamically balancing across TCP streams).
#[allow(clippy::too_many_arguments)]
async fn run_multistream_pipelined_writes<R, S, F, Fut, P>(
    reader: &mut R,
    start_offset: u64,
    chunk_bytes: usize,
    streams: &[S],
    per_stream_depth: usize,
    tracker: &mut ContiguousProgressTracker,
    write_chunk: F,
    mut on_progress: P,
) -> Result<u64, StorageError>
where
    R: AsyncRead + Unpin,
    S: Clone + Send + Sync + 'static,
    F: Fn(S, Arc<[u8]>, u64) -> Fut,
    Fut: Future<Output = Result<usize, StorageError>> + Send + 'static,
    P: FnMut(u64),
{
    if streams.is_empty() {
        return Err(StorageError::Smb(
            "no SMB3 upload streams available".to_string(),
        ));
    }
    let step = chunk_bytes.max(1);
    let stream_count = streams.len();
    let depth = per_stream_depth.max(1);
    let max_skew_bytes = stream_count
        .saturating_mul(depth)
        .saturating_mul(step)
        .saturating_mul(4) as u64;
    let mut in_flight_per_stream = vec![0usize; stream_count];
    type SmbWriteTaskOutcome = (usize, u64, Result<usize, StorageError>);
    let mut in_flight: FuturesUnordered<tokio::task::JoinHandle<SmbWriteTaskOutcome>> =
        FuturesUnordered::new();
    let mut abort_handles: HashMap<u64, tokio::task::AbortHandle> = HashMap::new();
    let mut offset = start_offset;
    let mut first_err: Option<StorageError> = None;

    let settle = |done: Result<SmbWriteTaskOutcome, tokio::task::JoinError>,
                  in_flight_per_stream: &mut [usize],
                  abort_handles: &mut HashMap<u64, tokio::task::AbortHandle>,
                  tracker: &mut ContiguousProgressTracker,
                  first_err: &mut Option<StorageError>,
                  on_progress: &mut P| {
        match done {
            Ok((sid, chunk_off, Ok(written))) => {
                abort_handles.remove(&chunk_off);
                if let Some(slot) = in_flight_per_stream.get_mut(sid) {
                    *slot = slot.saturating_sub(1);
                }
                tracker.record(chunk_off, written as u64);
                on_progress(tracker.contiguous_end());
            }
            Ok((sid, chunk_off, Err(err))) => {
                abort_handles.remove(&chunk_off);
                if let Some(slot) = in_flight_per_stream.get_mut(sid) {
                    *slot = slot.saturating_sub(1);
                }
                if first_err.is_none() {
                    *first_err = Some(err);
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    *first_err = Some(StorageError::Smb(format!(
                        "SMB3 write worker failed: {join_err}"
                    )));
                }
            }
        }
    };

    loop {
        while let Some(Some(done)) = in_flight.next().now_or_never() {
            settle(
                done,
                &mut in_flight_per_stream,
                &mut abort_handles,
                tracker,
                &mut first_err,
                &mut on_progress,
            );
            if first_err.is_some() {
                break;
            }
        }
        if first_err.is_some() {
            break;
        }

        let mut best_stream = in_flight_per_stream
            .iter()
            .enumerate()
            .min_by_key(|&(_, count)| count)
            .map(|(idx, _)| idx)
            .unwrap_or(0);

        while in_flight_per_stream[best_stream] >= depth
            || (!in_flight.is_empty()
                && offset.saturating_sub(tracker.contiguous_end()) >= max_skew_bytes)
        {
            let Some(done) = in_flight.next().await else {
                break;
            };
            settle(
                done,
                &mut in_flight_per_stream,
                &mut abort_handles,
                tracker,
                &mut first_err,
                &mut on_progress,
            );
            if first_err.is_some() {
                break;
            }
            best_stream = in_flight_per_stream
                .iter()
                .enumerate()
                .min_by_key(|&(_, count)| count)
                .map(|(idx, _)| idx)
                .unwrap_or(0);
        }
        if first_err.is_some() {
            break;
        }

        let buf = match read_up_to(reader, step).await {
            Ok(b) => b,
            Err(err) => {
                first_err = Some(StorageError::Io(err));
                break;
            }
        };
        if buf.is_empty() {
            break;
        }
        let chunk_off = offset;
        offset = offset.saturating_add(buf.len() as u64);
        let arc_chunk: Arc<[u8]> = Arc::from(buf);
        let handle = streams[best_stream].clone();
        let fut = write_chunk(handle, arc_chunk, chunk_off);
        in_flight_per_stream[best_stream] += 1;
        let jh = tokio::spawn(async move { (best_stream, chunk_off, fut.await) });
        abort_handles.insert(chunk_off, jh.abort_handle());
        in_flight.push(jh);
    }

    if first_err.is_none() {
        while let Some(done) = in_flight.next().await {
            settle(
                done,
                &mut in_flight_per_stream,
                &mut abort_handles,
                tracker,
                &mut first_err,
                &mut on_progress,
            );
            if first_err.is_some() {
                break;
            }
        }
    }

    if let Some(err) = first_err {
        for handle in abort_handles.values() {
            handle.abort();
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(done) = in_flight.next().await {
                if let Ok((_, chunk_off, Ok(written))) = done {
                    tracker.record(chunk_off, written as u64);
                }
            }
        })
        .await;
        return Err(err);
    }

    Ok(offset)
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

/// Adaptive Large-MTU ordered reader (used by both `read_file_to_local_with_progress` and
/// `compute_remote_sha256_with_progress`): performs a 1-credit `64 KiB` warmup read + bounded
/// timeout-guarded Large-MTU probe starting at `initial_offset`, then pipelines ordered reads
/// across an up-to-16 MiB window with automatic fallback to `64 KiB`.
async fn stream_smb_file_adaptive_reads_from<S: OrderedChunkSink>(
    file: &Arc<smb::File>,
    initial_offset: u64,
    known_len: Option<u64>,
    adaptive_large_mtu: bool,
    negotiated: Option<&Smb3NegotiatedInfo>,
    win_rel: &str,
    sink: &mut S,
) -> Result<u64, StorageError> {
    let candidate_chunk = select_adaptive_chunk_bytes(adaptive_large_mtu, negotiated, true);
    let mut effective_chunk = SMB_IO_CHUNK_BYTES;
    let mut start_offset: u64 = initial_offset;

    if candidate_chunk > SMB_IO_CHUNK_BYTES
        && known_len.is_none_or(|l| l.saturating_sub(start_offset) > SMB_IO_CHUNK_BYTES as u64)
    {
        let first =
            read_full_chunk_smb(Arc::clone(file), start_offset, SMB_IO_CHUNK_BYTES, win_rel)
                .await?;
        if first.is_empty() {
            return Ok(start_offset);
        }
        sink.write_chunk(&first).await?;
        start_offset = start_offset.saturating_add(first.len() as u64);
        if first.len() < SMB_IO_CHUNK_BYTES {
            return Ok(start_offset);
        }

        if known_len.is_none_or(|l| start_offset < l) {
            let probe_want = known_len
                .map(|l| {
                    usize::try_from(l.saturating_sub(start_offset).min(candidate_chunk as u64))
                        .unwrap_or(candidate_chunk)
                })
                .unwrap_or(candidate_chunk);
            if probe_want > SMB_IO_CHUNK_BYTES {
                match tokio::time::timeout(
                    Duration::from_secs(SMB_LARGE_MTU_PROBE_TIMEOUT_SECS),
                    read_full_chunk_smb(Arc::clone(file), start_offset, probe_want, win_rel),
                )
                .await
                {
                    Ok(Ok(data)) => {
                        if !data.is_empty() {
                            sink.write_chunk(&data).await?;
                            start_offset = start_offset.saturating_add(data.len() as u64);
                        }
                        if data.len() < probe_want {
                            return Ok(start_offset);
                        }
                        effective_chunk = candidate_chunk;
                    }
                    Ok(Err(err)) if is_probe_fatal_error(&err) => {
                        return Err(err);
                    }
                    Ok(Err(err)) => {
                        warn!(
                            path = %win_rel,
                            candidate_chunk,
                            error = %err,
                            "SMB3 Large-MTU read probe failed; falling back to 64 KiB baseline"
                        );
                    }
                    Err(_) => {
                        warn!(
                            path = %win_rel,
                            candidate_chunk,
                            "SMB3 Large-MTU read probe timed out; falling back to 64 KiB baseline"
                        );
                    }
                }
            }
        }
    }

    let effective_depth = per_stream_pipeline_depth(effective_chunk, 1);
    let file_ref = file;
    run_pipelined_ordered_reads_from(
        start_offset,
        known_len,
        effective_chunk,
        effective_depth,
        |offset, len| {
            let f = Arc::clone(file_ref);
            async move { read_full_chunk_smb(f, offset, len, win_rel).await }
        },
        sink,
    )
    .await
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
#[cfg(test)]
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

#[cfg(test)]
struct AsyncWriteSink<'a, W>(&'a mut W);

#[cfg(test)]
impl<W: tokio::io::AsyncWrite + Unpin> OrderedChunkSink for AsyncWriteSink<'_, W> {
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), StorageError> {
        self.0.write_all(chunk).await?;
        Ok(())
    }
}

struct AsyncWriteProgressSink<'a, W> {
    writer: &'a mut W,
    written_bytes: &'a mut u64,
    throttle: Option<&'a mut ProgressThrottle>,
    local_write_failed: &'a mut bool,
}

impl<W: tokio::io::AsyncWrite + Unpin> OrderedChunkSink for AsyncWriteProgressSink<'_, W> {
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), StorageError> {
        if let Err(err) = self.writer.write_all(chunk).await {
            *self.local_write_failed = true;
            return Err(StorageError::Io(err));
        }
        *self.written_bytes = self.written_bytes.saturating_add(chunk.len() as u64);
        if let Some(ref mut t) = self.throttle {
            t.on_bytes(*self.written_bytes);
        }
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
    hashed_bytes: &'a mut u64,
    throttle: Option<&'a mut ProgressThrottle>,
}

impl OrderedChunkSink for Sha256ProgressSink<'_> {
    async fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), StorageError> {
        self.hasher.update(chunk);
        *self.hashed_bytes = self.hashed_bytes.saturating_add(chunk.len() as u64);
        if let Some(ref mut t) = self.throttle {
            t.on_bytes(*self.hashed_bytes);
        }
        Ok(())
    }
}

/// Pipelined reader that keeps up to `max_in_flight` offset-addressed read futures in flight
/// while delivering completed chunks to `sink` in **exact sequential offset order**
/// (required for streaming SHA-256 hashing and sequential local file downloads).
#[cfg(test)]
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
    run_pipelined_ordered_reads_from(
        0,
        total_known_len,
        chunk_bytes,
        max_in_flight,
        read_chunk,
        sink,
    )
    .await
}

async fn run_pipelined_ordered_reads_from<F, Fut, S>(
    start_offset: u64,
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
    let mut total_read: u64 = start_offset;
    let mut hit_early_eof = false;

    if let Some(known_len) = total_known_len {
        let mut scheduled_offset: u64 = start_offset;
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

/// Exclusive create (`CreateDisposition::Create`) permitting co-located auxiliary SMB3 streams
/// (`SHARE_READ | SHARE_WRITE`) while still denying `SHARE_DELETE` so no external host can delete
/// an active nonce-named `.part` upload.
fn make_create_new_write_shared() -> FileCreateArgs {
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
        .with_share_access(ShareAccessFlags::new().with_read(true).with_write(true))
}

/// Opens an already-created `.part` file from an auxiliary parallel SMB3 connection for striping.
fn make_open_aux_write() -> FileCreateArgs {
    FileCreateArgs::default()
        .with_disposition(CreateDisposition::Open)
        .with_attributes(FileAttributes::new().with_archive(true))
        .with_options(CreateOptions::new().with_non_directory_file(true))
        .with_desired_access(
            FileAccessMask::new()
                .with_file_write_data(true)
                .with_synchronize(true),
        )
        .with_share_access(ShareAccessFlags::new().with_read(true).with_write(true))
}

/// Reopens an interrupted `.part` file after a transient network reset with read+write access so
/// we can verify the final 64 KiB tail byte-for-byte before resuming writes.
fn make_open_resume_rw(allow_shared_write: bool) -> FileCreateArgs {
    let share = if allow_shared_write {
        ShareAccessFlags::new().with_read(true).with_write(true)
    } else {
        ShareAccessFlags::new().with_read(true)
    };
    FileCreateArgs::default()
        .with_disposition(CreateDisposition::Open)
        .with_attributes(FileAttributes::new().with_archive(true))
        .with_options(CreateOptions::new().with_non_directory_file(true))
        .with_desired_access(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_file_write_data(true)
                .with_file_write_attributes(true)
                .with_synchronize(true),
        )
        .with_share_access(share)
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

    #[test]
    fn adaptive_large_mtu_selection_and_pipeline_depth_enforce_bounds() {
        let neg_1m = Smb3NegotiatedInfo {
            dialect: "Smb0311".to_string(),
            encryption_cipher: Some("Aes128Gcm".to_string()),
            large_mtu: true,
            max_write_size: 8 * 1024 * 1024,
            max_read_size: 512 * 1024,
        };
        assert_eq!(
            select_adaptive_chunk_bytes(false, Some(&neg_1m), false),
            SMB_IO_CHUNK_BYTES
        );
        assert_eq!(
            select_adaptive_chunk_bytes(true, None, false),
            SMB_IO_CHUNK_BYTES
        );
        assert_eq!(
            select_adaptive_chunk_bytes(true, Some(&neg_1m), false),
            SMB_LARGE_MTU_MAX_CHUNK_BYTES
        );
        assert_eq!(
            select_adaptive_chunk_bytes(true, Some(&neg_1m), true),
            512 * 1024
        );

        let neg_unaligned = Smb3NegotiatedInfo {
            dialect: "Smb0302".to_string(),
            encryption_cipher: None,
            large_mtu: true,
            max_write_size: 300 * 1024,
            max_read_size: 200 * 1024,
        };
        assert_eq!(
            select_adaptive_chunk_bytes(true, Some(&neg_unaligned), false),
            256 * 1024
        );
        assert_eq!(
            select_adaptive_chunk_bytes(true, Some(&neg_unaligned), true),
            SMB_IO_CHUNK_BYTES
        );

        let neg_no_mtu = Smb3NegotiatedInfo {
            large_mtu: false,
            ..neg_1m
        };
        assert_eq!(
            select_adaptive_chunk_bytes(true, Some(&neg_no_mtu), false),
            SMB_IO_CHUNK_BYTES
        );

        assert_eq!(per_stream_pipeline_depth(SMB_IO_CHUNK_BYTES, 1), 64);
        assert_eq!(per_stream_pipeline_depth(SMB_IO_CHUNK_BYTES, 2), 32);
        assert_eq!(per_stream_pipeline_depth(SMB_IO_CHUNK_BYTES, 4), 16);
        assert_eq!(per_stream_pipeline_depth(1024 * 1024, 1), 16);
        assert_eq!(per_stream_pipeline_depth(1024 * 1024, 2), 8);
        assert_eq!(per_stream_pipeline_depth(1024 * 1024, 4), 4);
        assert_eq!(per_stream_pipeline_depth(512 * 1024, 1), 32);
        assert_eq!(per_stream_pipeline_depth(512 * 1024, 2), 16);

        let shared_create = make_create_new_write_shared();
        assert!(shared_create.share_access().read());
        assert!(shared_create.share_access().write());
        assert!(!shared_create.share_access().delete());

        let aux_open = make_open_aux_write();
        assert!(aux_open.share_access().read());
        assert!(aux_open.share_access().write());
        assert!(!aux_open.share_access().delete());

        let resume_single = make_open_resume_rw(false);
        assert!(resume_single.share_access().read());
        assert!(!resume_single.share_access().write());
        assert!(!resume_single.share_access().delete());

        let resume_multi = make_open_resume_rw(true);
        assert!(resume_multi.share_access().read());
        assert!(resume_multi.share_access().write());
        assert!(!resume_multi.share_access().delete());
    }

    #[test]
    fn contiguous_progress_tracker_and_retry_classification_handle_gaps_and_fatal_errors() {
        let mut tracker = ContiguousProgressTracker::new(0);
        tracker.record(0, 100);
        assert_eq!(tracker.contiguous_end(), 100);
        // Out-of-order chunks leave a gap at [100..200) and coalesce adjacent ranges into 1 entry.
        tracker.record(200, 100);
        tracker.record(300, 100);
        tracker.record(500, 100);
        tracker.record(400, 100);
        assert_eq!(tracker.contiguous_end(), 100);
        assert_eq!(tracker.pending.len(), 1);
        assert_eq!(tracker.pending.get(&200), Some(&600));
        // Duplicate / zero-length chunks are harmless.
        tracker.record(0, 50);
        tracker.record(100, 0);
        assert_eq!(tracker.contiguous_end(), 100);
        // Filling the gap merges all pending contiguous segments at once.
        tracker.record(100, 100);
        assert_eq!(tracker.contiguous_end(), 600);
        assert!(tracker.pending.is_empty());
        tracker.reset_to(150);
        assert_eq!(tracker.contiguous_end(), 150);

        // Retry classification: fatal WORM/auth/disk-full/tail errors MUST NOT retry.
        assert!(!is_retryable_smb_upload_error(
            &StorageError::AccessDenied {
                path: "a.part".to_string(),
                detail: "WORM locked".to_string(),
            },
            false
        ));
        assert!(!is_retryable_smb_upload_error(
            &StorageError::AlreadyExists("a.part".to_string()),
            false
        ));
        assert!(!is_retryable_smb_upload_error(
            &StorageError::Smb("STATUS_DISK_FULL (0xC000007F)".to_string()),
            false
        ));
        assert!(!is_retryable_smb_upload_error(
            &StorageError::Smb("SMB3 resume tail verification mismatch".to_string()),
            true
        ));
        assert!(!is_retryable_smb_upload_error(
            &StorageError::InUse {
                path: "a.part".to_string(),
                detail: "sharing violation".to_string(),
            },
            false
        ));
        assert!(is_retryable_smb_upload_error(
            &StorageError::InUse {
                path: "a.part".to_string(),
                detail: "stale handle during reconnect".to_string(),
            },
            true
        ));
        assert!(is_retryable_smb_upload_error(
            &StorageError::Io(std::io::Error::new(
                ErrorKind::ConnectionReset,
                "connection reset by peer"
            )),
            false
        ));
        assert!(is_retryable_smb_upload_error(
            &StorageError::Smb("transport channel closed unexpectedly".to_string()),
            false
        ));
    }

    #[tokio::test]
    async fn large_mtu_probe_fallback_and_tail_verification_and_multistream_striping_work() {
        use std::sync::Mutex;

        // 1. Timeout-guarded probe falls back to 64 KiB blocks without losing any bytes.
        let probe_payload: Vec<u8> = (0..(SMB_IO_CHUNK_BYTES * 2 + 17))
            .map(|i| ((i * 13) % 251) as u8)
            .collect();
        let captured = Arc::new(Mutex::new(vec![0u8; probe_payload.len()]));
        let cap_ref = Arc::clone(&captured);
        let (written, promoted) = probe_large_mtu_write(
            Arc::from(probe_payload.clone()),
            0,
            Duration::from_millis(25),
            move |chunk, off| {
                let dst = Arc::clone(&cap_ref);
                async move {
                    if chunk.len() > SMB_IO_CHUNK_BYTES {
                        // Simulate low-credit NAS stalling on a multi-credit write.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    let start = off as usize;
                    dst.lock().unwrap()[start..start + chunk.len()].copy_from_slice(&chunk);
                    Ok(chunk.len())
                }
            },
        )
        .await
        .unwrap();
        assert!(!promoted);
        assert_eq!(written, probe_payload.len());
        assert_eq!(*captured.lock().unwrap(), probe_payload);

        // 2. Fast probe promotes cleanly.
        let (ok_written, ok_promoted) = probe_large_mtu_write(
            Arc::from(vec![42u8; SMB_IO_CHUNK_BYTES * 2]),
            0,
            Duration::from_secs(2),
            |chunk, _off| async move { Ok(chunk.len()) },
        )
        .await
        .unwrap();
        assert!(ok_promoted);
        assert_eq!(ok_written, SMB_IO_CHUNK_BYTES * 2);

        // 3. Tail verification accepts matching tails and fails closed on corruption.
        let data: Vec<u8> = (0..200_000u32).map(|i| ((i * 29) % 251) as u8).collect();
        let mut cursor = std::io::Cursor::new(data.clone());
        verify_remote_tail(
            &mut cursor,
            150_000,
            |off, len| {
                let slice = data[off as usize..off as usize + len].to_vec();
                async move { Ok(slice) }
            },
            "test.part",
        )
        .await
        .unwrap();
        let mut bad_remote = data.clone();
        bad_remote[149_999] ^= 0xFF;
        let mismatch = verify_remote_tail(
            &mut cursor,
            150_000,
            |off, len| {
                let slice = bad_remote[off as usize..off as usize + len].to_vec();
                async move { Ok(slice) }
            },
            "test.part",
        )
        .await
        .unwrap_err();
        assert!(mismatch.to_string().contains("tail verification mismatch"));

        // 4. Multi-stream spawned writes distribute across 3 streams and track gap-free resume offset.
        let multi_payload: Vec<u8> = (0..1234u32).map(|i| ((i * 19 + 5) % 251) as u8).collect();
        let multi_dst = Arc::new(Mutex::new(vec![0u8; multi_payload.len()]));
        let stream_hits = Arc::new([
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ]);
        let mut reader = std::io::Cursor::new(multi_payload.clone());
        let mut tracker = ContiguousProgressTracker::new(0);
        let dst_ref = Arc::clone(&multi_dst);
        let hits_ref = Arc::clone(&stream_hits);
        let total = run_multistream_pipelined_writes(
            &mut reader,
            0,
            100,
            &[0usize, 1usize, 2usize],
            2,
            &mut tracker,
            move |sid, chunk, off| {
                let dst = Arc::clone(&dst_ref);
                let hits = Arc::clone(&hits_ref);
                async move {
                    hits[sid].fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis((sid as u64 + 1) * 3)).await;
                    let start = off as usize;
                    dst.lock().unwrap()[start..start + chunk.len()].copy_from_slice(&chunk);
                    Ok(chunk.len())
                }
            },
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(total, multi_payload.len() as u64);
        assert_eq!(tracker.contiguous_end(), multi_payload.len() as u64);
        assert_eq!(*multi_dst.lock().unwrap(), multi_payload);
        assert!(stream_hits.iter().all(|c| c.load(Ordering::Relaxed) > 0));

        // 5. Mid-transfer failure preserves exact gap-free contiguous offset for lossless resume.
        let mut failing_reader = std::io::Cursor::new(multi_payload.clone());
        let mut fail_tracker = ContiguousProgressTracker::new(0);
        let err = run_multistream_pipelined_writes(
            &mut failing_reader,
            0,
            100,
            &[0usize, 1usize],
            2,
            &mut fail_tracker,
            |_sid, chunk, off| async move {
                if off == 300 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Err(StorageError::Io(std::io::Error::new(
                        ErrorKind::ConnectionReset,
                        "simulated TCP reset",
                    )))
                } else {
                    Ok(chunk.len())
                }
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(is_retryable_smb_upload_error(&err, false));
        assert!(fail_tracker.contiguous_end() <= 300);

        // 6. Probe fails fast on DiskFull and broken transport without wasting 64 KiB fallback writes.
        let disk_full_calls = Arc::new(AtomicUsize::new(0));
        let df_ref = Arc::clone(&disk_full_calls);
        let df_err = probe_large_mtu_write(
            Arc::from(vec![1u8; SMB_IO_CHUNK_BYTES * 2]),
            0,
            Duration::from_secs(2),
            move |_chunk, _off| {
                let c = Arc::clone(&df_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Err(StorageError::Smb(
                        "STATUS_DISK_FULL (0xC000007F)".to_string(),
                    ))
                }
            },
        )
        .await
        .unwrap_err();
        assert!(df_err.to_string().contains("DISK_FULL"));
        assert_eq!(disk_full_calls.load(Ordering::SeqCst), 1);

        let reset_calls = Arc::new(AtomicUsize::new(0));
        let rc_ref = Arc::clone(&reset_calls);
        let reset_err = probe_large_mtu_write(
            Arc::from(vec![1u8; SMB_IO_CHUNK_BYTES * 2]),
            0,
            Duration::from_secs(2),
            move |_chunk, _off| {
                let c = Arc::clone(&rc_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Err(StorageError::Io(std::io::Error::new(
                        ErrorKind::ConnectionReset,
                        "connection reset",
                    )))
                }
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(reset_err, StorageError::Io(_)));
        assert_eq!(reset_calls.load(Ordering::SeqCst), 1);

        // 7. Multi-stream skew bounding pauses runaway dispatch when one stream lags behind.
        let skew_payload = vec![0xABu8; 4000];
        let max_seen_skew = Arc::new(AtomicUsize::new(0));
        let completed_zero = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let skew_ref = Arc::clone(&max_seen_skew);
        let c0_ref = Arc::clone(&completed_zero);
        let mut skew_reader = std::io::Cursor::new(skew_payload.clone());
        let mut skew_tracker = ContiguousProgressTracker::new(0);
        let mut monotonic_progress = Vec::new();
        let total_skew = run_multistream_pipelined_writes(
            &mut skew_reader,
            0,
            100,
            &[0usize, 1usize],
            2,
            &mut skew_tracker,
            move |_sid, chunk, off| {
                let skew_max = Arc::clone(&skew_ref);
                let c0 = Arc::clone(&c0_ref);
                async move {
                    if !c0.load(Ordering::SeqCst) {
                        skew_max.fetch_max(off as usize, Ordering::SeqCst);
                    }
                    if off == 0 {
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        c0.store(true, Ordering::SeqCst);
                    }
                    Ok(chunk.len())
                }
            },
            |contiguous| monotonic_progress.push(contiguous),
        )
        .await
        .unwrap();
        assert_eq!(total_skew, skew_payload.len() as u64);
        // max_skew_bytes = 2 streams * 2 depth * 100 step * 4 = 1600 B; offset 0 blocks further dispatch past 1600 B!
        assert!(
            max_seen_skew.load(Ordering::SeqCst) <= 1600,
            "expected bounded skew <= 1600, got {}",
            max_seen_skew.load(Ordering::SeqCst)
        );
        assert!(monotonic_progress.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(
            monotonic_progress.last().copied(),
            Some(skew_payload.len() as u64)
        );

        // 8. Concurrent stale-session reconnect coordination performs a single reconnect and never closes healthy replacements.
        let slot = Arc::new(SessionSlot::new(100usize));
        let connect_calls = Arc::new(AtomicUsize::new(0));
        let closed_ids = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
        let (_, gen0) = slot.get_with_gen().await;
        assert_eq!(gen0, 0);

        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let s = Arc::clone(&slot);
            let cc = Arc::clone(&connect_calls);
            let cl = Arc::clone(&closed_ids);
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                s.reconnect_if_stale(
                    gen0,
                    || {
                        let cc = Arc::clone(&cc);
                        async move {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            let id = 200 + cc.fetch_add(1, Ordering::SeqCst);
                            Ok::<usize, StorageError>(id)
                        }
                    },
                    |old| {
                        let cl = Arc::clone(&cl);
                        async move {
                            cl.lock().expect("lock").push(*old);
                        }
                    },
                )
                .await
            }));
        }
        let r1 = handles.remove(0).await.unwrap().unwrap();
        let r2 = handles.remove(0).await.unwrap().unwrap();
        assert_eq!(connect_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*r1.0, 200);
        assert_eq!(*r2.0, 200);
        assert_eq!(r1.1, 1);
        assert_eq!(r2.1, 1);
        assert_eq!(*closed_ids.lock().unwrap(), vec![100]);

        // A later failure observing generation 1 DOES reconnect and closes 200 (not 201).
        let (r3_val, r3_gen) = slot
            .reconnect_if_stale(
                r1.1,
                || async {
                    let id = 200 + connect_calls.fetch_add(1, Ordering::SeqCst);
                    Ok::<usize, StorageError>(id)
                },
                |old| {
                    let cl = Arc::clone(&closed_ids);
                    async move {
                        cl.lock().expect("lock").push(*old);
                    }
                },
            )
            .await
            .unwrap();
        assert_eq!(connect_calls.load(Ordering::SeqCst), 2);
        assert_eq!(*r3_val, 201);
        assert_eq!(r3_gen, 2);
        assert_eq!(*slot.get().await, 201);
        assert_eq!(*closed_ids.lock().unwrap(), vec![100, 200]);
    }
}
