//! SFTP storage target (SSH file transfer) with a pinned server host key.
//!
//! SFTP has no lock against deletion: whoever has the login can delete every backup. The backend
//! therefore always reports `WormProtectionLevel::Standard`.

use std::io::SeekFrom;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use db2worm_core::{SecretString, WormProtectionLevel};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{MethodKind, MethodSet};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::fs::{File as RemoteFile, Metadata};
use russh_sftp::protocol::{OpenFlags, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::backend::{
    ArtifactWormStatus, RemoteEntry, StorageBackend, StorageTransferTelemetry, TransferDirection,
    TransferProgressCallback, normalize_rel_path, temp_download_path,
};
use crate::error::StorageError;
use crate::progress::ProgressThrottle;
use crate::retry::{OutageBudget, OutageRetryPolicy};

/// Standard SSH port.
pub const DEFAULT_SFTP_PORT: u16 = 22;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Also covers the server writing a large file to disk (`fsync`).
const REQUEST_TIMEOUT_SECS: u64 = 120;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const PARALLEL_WRITES: usize = 64;
const STREAM_CHUNK_BYTES: usize = 256 * 1024;
/// An interrupted upload resumes at the last checkpoint: bytes the server has confirmed.
const CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);
/// Password prompts answered before a login counts as refused.
const MAX_LOGIN_PROMPT_ROUNDS: usize = 4;

/// Connection settings of an SFTP target.
#[derive(Debug, Clone)]
pub struct SftpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Folder on the server; empty means the home folder of the login.
    pub base_path: String,
    /// Password of the login, or the passphrase of an encrypted `private_key`.
    pub password: Option<SecretString>,
    /// Private key in OpenSSH, PKCS#8 or PuTTY format (Ed25519 or ECDSA).
    pub private_key: Option<SecretString>,
    /// Confirmed host key (`SHA256:...`). Without it no login is attempted.
    pub host_key: Option<String>,
    /// Consecutive seconds a transfer may ride out an outage (`0` fails at once).
    pub outage_tolerance_secs: u64,
}

/// Validates and normalizes a host key fingerprint as printed by `ssh-keygen -lf` (`SHA256:...`).
pub fn parse_sftp_host_key(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim().trim_end_matches('=');
    let digest = trimmed.strip_prefix("SHA256:").unwrap_or(trimmed);
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, digest);
    if decoded.is_ok_and(|bytes| bytes.len() == 32) {
        Ok(format!("SHA256:{digest}"))
    } else {
        Err(StorageError::Sftp(format!(
            "'{trimmed}' is not a host key fingerprint; expected 'SHA256:' followed by 43 characters"
        )))
    }
}

/// Validates the folder on the server and drops a trailing slash.
pub fn normalize_sftp_base_path(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim();
    let absolute = trimmed.starts_with('/');
    let rel = normalize_rel_path(trimmed.trim_start_matches('/'))
        .map_err(|_| StorageError::InvalidPath(raw.to_string()))?;
    Ok(if absolute { format!("/{rel}") } else { rel })
}

/// Why a single attempt failed.
enum OpError {
    /// The connection is gone; a new one may continue the work.
    Lost(StorageError),
    /// Another attempt would fail the same way.
    Fatal(StorageError),
}

impl From<StorageError> for OpError {
    fn from(err: StorageError) -> Self {
        Self::Fatal(err)
    }
}

type OpResult<T> = Result<T, OpError>;

fn lost(detail: impl std::fmt::Display) -> OpError {
    OpError::Lost(StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        format!("SFTP connection lost: {detail}"),
    )))
}

fn map_sftp_error(path: &str, err: SftpError) -> OpError {
    match err {
        SftpError::Status(status) => match status.status_code {
            StatusCode::NoSuchFile => StorageError::NotFound(path.to_string()).into(),
            StatusCode::PermissionDenied => StorageError::AccessDenied {
                path: path.to_string(),
                detail: status.error_message,
            }
            .into(),
            StatusCode::NoConnection | StatusCode::ConnectionLost => lost(status.error_message),
            code => refused(path, &format!("{code}: {}", status.error_message)),
        },
        SftpError::Limited(detail) => refused(path, &detail),
        SftpError::UnexpectedPacket => refused(path, "unexpected reply"),
        other @ (SftpError::Timeout | SftpError::IO(_) | SftpError::UnexpectedBehavior(_)) => {
            lost(other)
        }
    }
}

/// SFTP has one generic failure code for a full disk, an exceeded quota and most other problems.
fn refused(path: &str, detail: &str) -> OpError {
    StorageError::Sftp(format!(
        "the server refused the operation on '{path}' ({detail}); check free space, quota and permissions"
    ))
    .into()
}

fn map_stream_error(path: &str, err: std::io::Error) -> OpError {
    match err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<SftpError>())
    {
        Some(sftp) => map_sftp_error(path, sftp.clone()),
        None => refused(path, &err.to_string()),
    }
}

/// Accepts exactly the confirmed host key and remembers the one the server showed.
struct HostKeyCheck {
    expected: Option<String>,
    presented: Arc<StdMutex<Option<String>>>,
}

impl client::Handler for HostKeyCheck {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return Ok(false);
        };
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let accepted = self.expected.as_deref() == Some(fingerprint.as_str());
        *self.presented.lock().unwrap_or_else(|p| p.into_inner()) = Some(fingerprint);
        Ok(accepted)
    }
}

struct Connection {
    ssh: client::Handle<HostKeyCheck>,
    sftp: SftpSession,
}

/// SFTP storage backend. Reconnects on its own and resumes interrupted transfers.
pub struct SftpStorageBackend {
    cfg: SftpConfig,
    base_path: String,
    connection: Mutex<Option<Arc<Connection>>>,
    resumes: AtomicU32,
}

impl std::fmt::Debug for SftpStorageBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpStorageBackend")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// Where the bytes of a remote file go.
enum Sink {
    File(tokio::fs::File),
    Hash(Sha256),
    Memory { bytes: Vec<u8>, max: usize },
}

impl Sink {
    async fn put(&mut self, path: &str, chunk: &[u8]) -> Result<(), StorageError> {
        match self {
            Self::File(file) => file.write_all(chunk).await?,
            Self::Hash(hasher) => hasher.update(chunk),
            Self::Memory { bytes, max } => {
                if bytes.len().saturating_add(chunk.len()) > *max {
                    return Err(StorageError::RemoteManifestInvalid {
                        path: path.to_string(),
                        detail: format!("remote file exceeds {max} byte safety limit"),
                    });
                }
                bytes.extend_from_slice(chunk);
            }
        }
        Ok(())
    }
}

/// State of an upload that survives a reconnect.
#[derive(Default)]
struct UploadState {
    /// The remote file belongs to this upload.
    created: bool,
    /// The connection broke while the file was being created, so it may exist already.
    maybe_created: bool,
    /// Bytes the server has confirmed.
    confirmed: u64,
}

impl SftpStorageBackend {
    /// Connects and logs in. Fails with [`StorageError::SftpHostKeyUnconfirmed`] before any login
    /// when `cfg.host_key` is not set.
    pub async fn connect(cfg: &SftpConfig) -> Result<Self, StorageError> {
        let mut cfg = cfg.clone();
        cfg.host_key = cfg
            .host_key
            .as_deref()
            .filter(|key| !key.trim().is_empty())
            .map(parse_sftp_host_key)
            .transpose()?;
        let backend = Self {
            base_path: normalize_sftp_base_path(&cfg.base_path)?,
            cfg,
            connection: Mutex::new(None),
            resumes: AtomicU32::new(0),
        };
        backend
            .with_reconnect(|_, _| async { Ok::<(), OpError>(()) })
            .await?;
        Ok(backend)
    }

    fn full_path(&self, norm: &str) -> String {
        match (self.base_path.as_str(), norm) {
            ("", "") => ".".to_string(),
            ("", rel) => rel.to_string(),
            (base, "") => base.to_string(),
            ("/", rel) => format!("/{rel}"),
            (base, rel) => format!("{base}/{rel}"),
        }
    }

    fn new_budget(&self) -> OutageBudget {
        OutageBudget::new(OutageRetryPolicy::from_tolerance_secs(
            self.cfg.outage_tolerance_secs,
        ))
    }

    async fn connection(&self) -> OpResult<Arc<Connection>> {
        let mut guard = self.connection.lock().await;
        if let Some(conn) = guard.as_ref()
            && !conn.ssh.is_closed()
        {
            return Ok(Arc::clone(conn));
        }
        let conn = Arc::new(open_connection(&self.cfg).await?);
        *guard = Some(Arc::clone(&conn));
        Ok(conn)
    }

    /// Drops a broken connection unless another task has replaced it already.
    async fn forget(&self, broken: &Arc<Connection>) {
        let mut guard = self.connection.lock().await;
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, broken))
        {
            *guard = None;
        }
    }

    /// Waits before the next attempt, or returns the error once the outage lasted too long.
    async fn pause(
        &self,
        budget: &mut OutageBudget,
        err: StorageError,
    ) -> Result<(), StorageError> {
        let Some(delay) = budget.next_delay() else {
            return Err(err);
        };
        warn!(error = %err, delay_ms = delay.as_millis() as u64, "SFTP connection interrupted, retrying");
        self.resumes.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(delay).await;
        Ok(())
    }

    /// Runs a short operation and repeats it on a new connection after an outage. The flag tells the
    /// operation that an earlier attempt may have taken effect although its reply got lost.
    async fn with_reconnect<T, F, Fut>(&self, op: F) -> Result<T, StorageError>
    where
        F: Fn(Arc<Connection>, bool) -> Fut + Send + Sync,
        Fut: Future<Output = OpResult<T>> + Send,
        T: Send,
    {
        let mut budget = self.new_budget();
        let mut maybe_done = false;
        loop {
            let err = match self.connection().await {
                Ok(conn) => match op(Arc::clone(&conn), maybe_done).await {
                    Ok(value) => return Ok(value),
                    Err(OpError::Fatal(err)) => return Err(err),
                    Err(OpError::Lost(err)) => {
                        maybe_done = true;
                        self.forget(&conn).await;
                        err
                    }
                },
                Err(OpError::Fatal(err)) => return Err(err),
                Err(OpError::Lost(err)) => err,
            };
            self.pause(&mut budget, err).await?;
        }
    }

    async fn metadata(&self, norm: &str) -> Result<Option<Metadata>, StorageError> {
        let full = self.full_path(norm);
        self.with_reconnect(|conn, _| {
            let full = full.clone();
            async move { stat(&conn, &full).await }
        })
        .await
    }

    async fn ensure_full_dir(&self, full: &str) -> Result<(), StorageError> {
        self.with_reconnect(|conn, _| {
            let full = full.to_string();
            async move {
                if is_dir(&conn, &full).await? {
                    return Ok(());
                }
                let mut prefix = String::new();
                for segment in full.split('/') {
                    if !prefix.is_empty() || full.starts_with('/') {
                        prefix.push('/');
                    }
                    prefix = prefix.replace("//", "/");
                    prefix.push_str(segment);
                    if segment.is_empty() || is_dir(&conn, &prefix).await.unwrap_or(false) {
                        continue;
                    }
                    // Another job may have created the folder in the meantime.
                    if let Err(err) = conn.sftp.create_dir(prefix.clone()).await
                        && !is_dir(&conn, &prefix).await.unwrap_or(false)
                    {
                        return Err(map_sftp_error(&prefix, err));
                    }
                }
                Ok(())
            }
        })
        .await
    }

    async fn ensure_parent(&self, full: &str) -> Result<(), StorageError> {
        match full.rsplit_once('/') {
            None | Some(("", _)) => Ok(()),
            Some((parent, _)) => self.ensure_full_dir(parent).await,
        }
    }

    async fn upload<R>(
        &self,
        reader: &mut R,
        total_expected: u64,
        rel_dest: &str,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError>
    where
        R: AsyncRead + AsyncSeek + Unpin + Send,
    {
        let norm = normalize_file_path(rel_dest)?;
        let full = self.full_path(&norm);
        self.ensure_parent(&full).await?;
        let mut throttle =
            ProgressThrottle::new(on_progress, TransferDirection::Upload, total_expected);
        let mut state = UploadState::default();
        let mut budget = self.new_budget();
        loop {
            let err = match self.connection().await {
                Ok(conn) => {
                    let attempt = upload_attempt(
                        &conn,
                        reader,
                        &norm,
                        &full,
                        &mut state,
                        &mut throttle,
                        &mut budget,
                    )
                    .await;
                    match attempt {
                        Ok(total) => {
                            throttle.finish(total);
                            return Ok(total);
                        }
                        Err(OpError::Fatal(err)) => {
                            if state.created {
                                let _ = conn.sftp.remove_file(full.clone()).await;
                            }
                            return Err(err);
                        }
                        Err(OpError::Lost(err)) => {
                            self.forget(&conn).await;
                            err
                        }
                    }
                }
                Err(OpError::Fatal(err)) => return Err(err),
                Err(OpError::Lost(err)) => err,
            };
            self.pause(&mut budget, err).await?;
        }
    }

    /// Streams a remote file into `sink` and returns the number of bytes.
    async fn download(
        &self,
        rel_path: &str,
        sink: &mut Sink,
        direction: TransferDirection,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError> {
        let norm = normalize_file_path(rel_path)?;
        let size = match self.metadata(&norm).await? {
            Some(meta) if is_regular_file(&meta) => meta.len(),
            _ => return Err(StorageError::NotFound(norm)),
        };
        let full = self.full_path(&norm);
        let mut throttle = ProgressThrottle::new(on_progress, direction, size);
        let mut budget = self.new_budget();
        let mut done = 0;
        loop {
            let err = match self.connection().await {
                Ok(conn) => {
                    let attempt = download_attempt(
                        &conn,
                        sink,
                        &norm,
                        &full,
                        &mut done,
                        &mut throttle,
                        &mut budget,
                    )
                    .await;
                    match attempt {
                        Ok(()) if done == size => {
                            throttle.finish(done);
                            return Ok(done);
                        }
                        Ok(()) => {
                            return Err(StorageError::RemoteSizeMismatch {
                                path: norm,
                                expected: size,
                                actual: done,
                            });
                        }
                        Err(OpError::Fatal(err)) => return Err(err),
                        Err(OpError::Lost(err)) => {
                            self.forget(&conn).await;
                            err
                        }
                    }
                }
                Err(OpError::Fatal(err)) => return Err(err),
                Err(OpError::Lost(err)) => err,
            };
            self.pause(&mut budget, err).await?;
        }
    }

    async fn read_into_memory(&self, rel_path: &str, max: usize) -> Result<Vec<u8>, StorageError> {
        let mut sink = Sink::Memory {
            bytes: Vec::new(),
            max,
        };
        self.download(rel_path, &mut sink, TransferDirection::Download, None)
            .await?;
        match sink {
            Sink::Memory { bytes, .. } => Ok(bytes),
            Sink::File(_) | Sink::Hash(_) => Ok(Vec::new()),
        }
    }
}

/// Like [`normalize_rel_path`], but the path must name something below the base folder.
fn normalize_file_path(rel_path: &str) -> Result<String, StorageError> {
    let norm = normalize_rel_path(rel_path)?;
    if norm.is_empty() {
        return Err(StorageError::InvalidPath(rel_path.to_string()));
    }
    Ok(norm)
}

/// Some servers send no file type for plain files, so everything counts that is no folder or link.
fn is_regular_file(meta: &Metadata) -> bool {
    let kind = meta.file_type();
    !kind.is_dir() && !kind.is_symlink()
}

/// Looks at `full` itself, not at the target of a symbolic link.
async fn stat(conn: &Connection, full: &str) -> OpResult<Option<Metadata>> {
    match conn.sftp.symlink_metadata(full.to_string()).await {
        Ok(meta) => Ok(Some(meta)),
        Err(err) => match map_sftp_error(full, err) {
            OpError::Fatal(StorageError::NotFound(_)) => Ok(None),
            other => Err(other),
        },
    }
}

/// Follows symbolic links, because hosters like to link the storage folder.
async fn is_dir(conn: &Connection, full: &str) -> OpResult<bool> {
    match conn.sftp.metadata(full.to_string()).await {
        Ok(meta) => Ok(meta.file_type().is_dir()),
        Err(err) => match map_sftp_error(full, err) {
            OpError::Fatal(_) => Ok(false),
            lost => Err(lost),
        },
    }
}

async fn open_for_upload(
    conn: &Connection,
    norm: &str,
    full: &str,
    state: &mut UploadState,
) -> OpResult<RemoteFile> {
    if !state.created {
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        match conn.sftp.open_with_flags(full.to_string(), flags).await {
            Ok(file) => {
                state.created = true;
                return Ok(file);
            }
            Err(err) => match map_sftp_error(norm, err) {
                lost @ OpError::Lost(_) => {
                    state.maybe_created = true;
                    return Err(lost);
                }
                OpError::Fatal(err) => match stat(conn, full).await? {
                    Some(meta) if state.maybe_created && meta.is_empty() => state.created = true,
                    Some(_) => return Err(StorageError::AlreadyExists(norm.to_string()).into()),
                    None => return Err(err.into()),
                },
            },
        }
    }
    let file = conn
        .sftp
        .open_with_flags(full.to_string(), OpenFlags::WRITE)
        .await
        .map_err(|err| map_sftp_error(norm, err))?;
    let size = file
        .metadata()
        .await
        .map_err(|err| map_sftp_error(norm, err))?
        .len();
    // A server that crashed may have lost bytes it had confirmed.
    state.confirmed = state.confirmed.min(size);
    Ok(file)
}

async fn upload_attempt<R>(
    conn: &Connection,
    reader: &mut R,
    norm: &str,
    full: &str,
    state: &mut UploadState,
    throttle: &mut ProgressThrottle,
    budget: &mut OutageBudget,
) -> OpResult<u64>
where
    R: AsyncRead + AsyncSeek + Unpin + Send,
{
    let mut file = open_for_upload(conn, norm, full, state).await?;
    let stream_error = |err| map_stream_error(norm, err);
    reader
        .seek(SeekFrom::Start(state.confirmed))
        .await
        .map_err(StorageError::Io)?;
    file.seek(SeekFrom::Start(state.confirmed))
        .await
        .map_err(stream_error)?;
    let mut sent = state.confirmed;
    let mut checkpoint_at = Instant::now();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut buf).await.map_err(StorageError::Io)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n]).await.map_err(stream_error)?;
        sent = sent.saturating_add(n as u64);
        throttle.on_bytes(sent);
        if sent - state.confirmed >= CHECKPOINT_BYTES
            || checkpoint_at.elapsed() >= CHECKPOINT_INTERVAL
        {
            file.flush().await.map_err(stream_error)?;
            state.confirmed = sent;
            checkpoint_at = Instant::now();
            budget.record_progress();
        }
    }
    file.flush().await.map_err(stream_error)?;
    state.confirmed = sent;
    file.close().await.map_err(stream_error)?;
    Ok(sent)
}

async fn download_attempt(
    conn: &Connection,
    sink: &mut Sink,
    norm: &str,
    full: &str,
    done: &mut u64,
    throttle: &mut ProgressThrottle,
    budget: &mut OutageBudget,
) -> OpResult<()> {
    let mut file = conn
        .sftp
        .open(full.to_string())
        .await
        .map_err(|err| map_sftp_error(norm, err))?;
    file.seek(SeekFrom::Start(*done))
        .await
        .map_err(|err| map_stream_error(norm, err))?;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|err| map_stream_error(norm, err))?;
        if n == 0 {
            return Ok(());
        }
        sink.put(norm, &buf[..n]).await?;
        *done = done.saturating_add(n as u64);
        throttle.on_bytes(*done);
        budget.record_progress();
    }
}

async fn open_connection(cfg: &SftpConfig) -> OpResult<Connection> {
    let host = cfg.host.trim().trim_matches(['[', ']']);
    let target = format!("{host}:{}", cfg.port);
    let network_error = |kind, detail: String| {
        OpError::Lost(StorageError::Io(std::io::Error::new(
            kind,
            format!("cannot reach the SFTP server {target}: {detail}"),
        )))
    };
    let tcp = tokio::net::TcpStream::connect((host, cfg.port));
    let stream = match tokio::time::timeout(CONNECT_TIMEOUT, tcp).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => return Err(network_error(err.kind(), err.to_string())),
        Err(_) => {
            return Err(network_error(
                std::io::ErrorKind::TimedOut,
                "no answer".to_string(),
            ));
        }
    };
    let _ = stream.set_nodelay(true);

    let login = async {
        let presented = Arc::new(StdMutex::new(None));
        let mut ssh_config = client::Config::default();
        ssh_config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
        let handler = HostKeyCheck {
            expected: cfg.host_key.clone(),
            presented: Arc::clone(&presented),
        };
        let mut ssh = client::connect_stream(Arc::new(ssh_config), stream, handler)
            .await
            .map_err(|err| {
                let shown = presented.lock().unwrap_or_else(|p| p.into_inner()).take();
                map_handshake_error(&target, cfg.host_key.as_deref(), shown, err)
            })?;
        log_in(cfg, &target, &mut ssh).await?;
        let channel = ssh.channel_open_session().await.map_err(lost)?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(lost)?;
        let sftp_config = russh_sftp::client::Config {
            max_concurrent_writes: PARALLEL_WRITES,
            request_timeout_secs: REQUEST_TIMEOUT_SECS,
            ..russh_sftp::client::Config::default()
        };
        let sftp = SftpSession::new_with_config(channel.into_stream(), sftp_config)
            .await
            .map_err(|err| {
                OpError::Fatal(StorageError::Sftp(format!(
                    "{target} accepts the login but offers no SFTP ({err})"
                )))
            })?;
        Ok(Connection { ssh, sftp })
    };
    match tokio::time::timeout(LOGIN_TIMEOUT, login).await {
        Ok(result) => result,
        Err(_) => Err(network_error(
            std::io::ErrorKind::TimedOut,
            "the login took too long".to_string(),
        )),
    }
}

fn map_handshake_error(
    target: &str,
    expected: Option<&str>,
    presented: Option<String>,
    err: russh::Error,
) -> OpError {
    let fatal = match (presented, expected, err) {
        (Some(presented), None, _) => StorageError::SftpHostKeyUnconfirmed {
            server: target.to_string(),
            presented,
        },
        (Some(presented), Some(expected), _) if presented != expected => {
            StorageError::SftpHostKeyChanged {
                server: target.to_string(),
                expected: expected.to_string(),
                presented,
            }
        }
        (_, _, russh::Error::NoCommonAlgo { kind, theirs, .. }) => StorageError::Sftp(format!(
            "{target} and DB2WORM share no {kind:?} algorithm (server offers: {theirs:?}); DB2WORM needs an Ed25519 or ECDSA host key and a current SSH server"
        )),
        (_, _, err @ russh::Error::Version) => {
            StorageError::Sftp(format!("{target} is not an SSH server ({err})"))
        }
        (_, _, err) => return lost(err),
    };
    fatal.into()
}

async fn log_in(
    cfg: &SftpConfig,
    target: &str,
    ssh: &mut client::Handle<HostKeyCheck>,
) -> OpResult<()> {
    let mut password = cfg.password.as_ref().filter(|p| !p.expose().is_empty());
    let mut refusal = "no password and no private key is stored";
    if let Some(raw_key) = cfg.private_key.as_ref() {
        let (key, used_passphrase) = decode_private_key(raw_key, password)?;
        if used_passphrase {
            password = None;
        }
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
        let result = ssh
            .authenticate_publickey(cfg.username.clone(), key)
            .await
            .map_err(lost)?;
        if result.success() {
            return Ok(());
        }
        refusal = "the server does not accept the private key; is its public key registered there?";
    }
    if let Some(password) = password {
        let result = ssh
            .authenticate_password(cfg.username.clone(), password.expose())
            .await
            .map_err(lost)?;
        match result {
            AuthResult::Success => return Ok(()),
            AuthResult::Failure {
                remaining_methods, ..
            } => {
                if allows_prompts(&remaining_methods)
                    && answer_password_prompts(ssh, &cfg.username, password).await?
                {
                    return Ok(());
                }
            }
        }
        refusal = "wrong user name or password";
    }
    if ssh.is_closed() {
        return Err(lost("the server closed the connection during the login"));
    }
    Err(StorageError::Sftp(format!(
        "login as '{}' on {target} refused: {refusal}",
        cfg.username
    ))
    .into())
}

fn allows_prompts(methods: &MethodSet) -> bool {
    methods.contains(&MethodKind::KeyboardInteractive)
}

/// Some servers ask for the password in a dialog instead of taking it directly.
async fn answer_password_prompts(
    ssh: &mut client::Handle<HostKeyCheck>,
    username: &str,
    password: &SecretString,
) -> OpResult<bool> {
    let mut reply = ssh
        .authenticate_keyboard_interactive_start(username.to_string(), None)
        .await
        .map_err(lost)?;
    for _ in 0..MAX_LOGIN_PROMPT_ROUNDS {
        match reply {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                // A prompt with visible input asks for something else than a password.
                if prompts.iter().any(|prompt| prompt.echo) {
                    return Ok(false);
                }
                let answers = prompts
                    .iter()
                    .map(|_| password.expose().to_string())
                    .collect();
                reply = ssh
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(lost)?;
            }
        }
    }
    Ok(matches!(reply, KeyboardInteractiveAuthResponse::Success))
}

/// Returns the key and whether the password was needed to unlock it.
fn decode_private_key(
    raw: &SecretString,
    password: Option<&SecretString>,
) -> Result<(PrivateKey, bool), StorageError> {
    let text = Zeroizing::new(format!("{}\n", raw.expose().trim()));
    match russh::keys::decode_secret_key(&text, None) {
        Ok(key) => return Ok((key, false)),
        Err(_) if text.contains("BEGIN RSA ") => return Err(rsa_key_error()),
        Err(_) => {}
    }
    let Some(password) = password else {
        return Err(StorageError::Sftp(
            "the private key cannot be read: it is incomplete, an RSA key, or protected by a passphrase that is not stored as the SFTP password".to_string(),
        ));
    };
    russh::keys::decode_secret_key(&text, Some(password.expose()))
        .map(|key| (key, true))
        .map_err(|_| {
            StorageError::Sftp(
                "the private key cannot be read: wrong passphrase, incomplete, or an RSA key (use Ed25519 or ECDSA)"
                    .to_string(),
            )
        })
}

fn rsa_key_error() -> StorageError {
    StorageError::Sftp(
        "RSA keys are not supported; create an Ed25519 key (ssh-keygen -t ed25519) or use a password"
            .to_string(),
    )
}

fn modified_at(meta: &Metadata) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(i64::from(meta.mtime?), 0)
}

#[async_trait]
impl StorageBackend for SftpStorageBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
        let full = self.full_path(&normalize_rel_path(rel_dir)?);
        self.ensure_full_dir(&full).await
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let norm = normalize_rel_path(rel_dir)?;
        let full = self.full_path(&norm);
        let listing = self
            .with_reconnect(|conn, _| {
                let (full, norm) = (full.clone(), norm.clone());
                async move {
                    conn.sftp
                        .read_dir(full)
                        .await
                        .map_err(|err| map_sftp_error(&norm, err))
                }
            })
            .await;
        let listing = match listing {
            Ok(listing) => listing,
            Err(StorageError::NotFound(_)) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut entries: Vec<RemoteEntry> = listing
            .filter_map(|entry| {
                let meta = entry.metadata();
                let name = entry.file_name().into_string().ok()?;
                // Never follow links out of the folder, and never trust a name with a path in it.
                if meta.file_type().is_symlink() || name.contains('/') {
                    return None;
                }
                let is_dir = meta.file_type().is_dir();
                Some(RemoteEntry {
                    name,
                    is_dir,
                    size_bytes: if is_dir { 0 } else { meta.len() },
                    modified_at_utc: modified_at(&meta),
                })
            })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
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
        // Open the source first so a missing local file never creates an empty remote one.
        let mut reader = tokio::fs::File::open(local_path).await?;
        let total = reader.metadata().await?.len();
        self.upload(&mut reader, total, rel_dest, on_progress).await
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        let mut reader = std::io::Cursor::new(data);
        self.upload(&mut reader, data.len() as u64, rel_dest, None)
            .await?;
        Ok(())
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        self.read_into_memory(rel_path, usize::MAX).await
    }

    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        self.read_into_memory(rel_path, max_bytes).await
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
        if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_dest = temp_download_path(local_dest);
        let result = async {
            let file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            let mut sink = Sink::File(file);
            let total = self
                .download(
                    rel_path,
                    &mut sink,
                    TransferDirection::Download,
                    on_progress,
                )
                .await?;
            if let Sink::File(mut file) = sink {
                file.flush().await?;
                file.sync_all().await?;
            }
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            Ok(total)
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
        }
        result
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
        let mut sink = Sink::Hash(Sha256::new());
        let total = self
            .download(
                rel_path,
                &mut sink,
                TransferDirection::VerifyRead,
                on_progress,
            )
            .await?;
        let digest = match sink {
            Sink::Hash(hasher) => hex::encode(hasher.finalize()),
            Sink::File(_) | Sink::Memory { .. } => String::new(),
        };
        Ok((digest, total))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let norm = normalize_rel_path(rel_path)?;
        Ok(self
            .metadata(&norm)
            .await?
            .filter(is_regular_file)
            .map(|meta| meta.len()))
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        let from_norm = normalize_file_path(from_rel)?;
        let to_norm = normalize_file_path(to_rel)?;
        let (from, to) = (self.full_path(&from_norm), self.full_path(&to_norm));
        self.ensure_parent(&to).await?;
        self.with_reconnect(|conn, maybe_done| {
            let (from, to) = (from.clone(), to.clone());
            let (from_norm, to_norm) = (from_norm.clone(), to_norm.clone());
            async move {
                // Some servers replace an existing target on rename, so look first.
                if stat(&conn, &to).await?.is_some() {
                    if maybe_done && stat(&conn, &from).await?.is_none() {
                        return Ok(());
                    }
                    return Err(StorageError::AlreadyExists(to_norm).into());
                }
                conn.sftp
                    .rename(from, to)
                    .await
                    .map_err(|err| map_sftp_error(&from_norm, err))
            }
        })
        .await
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        let norm = normalize_file_path(rel_path)?;
        let full = self.full_path(&norm);
        self.with_reconnect(|conn, _| {
            let (full, norm, data) = (full.clone(), norm.clone(), data.to_vec());
            async move {
                let flags = OpenFlags::WRITE | OpenFlags::TRUNCATE;
                let mut file = conn
                    .sftp
                    .open_with_flags(full, flags)
                    .await
                    .map_err(|err| map_sftp_error(&norm, err))?;
                file.write_all(&data)
                    .await
                    .map_err(|err| map_stream_error(&norm, err))?;
                file.close()
                    .await
                    .map_err(|err| map_stream_error(&norm, err))
            }
        })
        .await
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let norm = normalize_file_path(rel_path)?;
        let full = self.full_path(&norm);
        self.with_reconnect(|conn, maybe_done| {
            let (full, norm) = (full.clone(), norm.clone());
            async move {
                match conn.sftp.remove_file(full).await {
                    Ok(()) => Ok(()),
                    Err(err) => match map_sftp_error(&norm, err) {
                        OpError::Fatal(StorageError::NotFound(_)) if maybe_done => Ok(()),
                        other => Err(other),
                    },
                }
            }
        })
        .await
    }

    /// SFTP cannot lock files, whatever a probe may have seen.
    async fn verify_artifact_protection(
        &self,
        _rel_path: &str,
    ) -> Result<Option<WormProtectionLevel>, StorageError> {
        Ok(Some(WormProtectionLevel::Standard))
    }

    async fn verify_artifact_lock_status(
        &self,
        _rel_path: &str,
    ) -> Result<Option<ArtifactWormStatus>, StorageError> {
        Ok(Some(ArtifactWormStatus {
            level: WormProtectionLevel::Standard,
            retain_until_utc: None,
            compliance_mode: false,
        }))
    }

    async fn transport_telemetry(&self) -> Option<StorageTransferTelemetry> {
        Some(StorageTransferTelemetry {
            protocol: "sftp".to_string(),
            dialect: Some("SFTP".to_string()),
            encryption_cipher: None,
            large_mtu: None,
            effective_chunk_bytes: 0,
            active_streams: 1,
            resumes_used: self.resumes.load(Ordering::Relaxed),
        })
    }

    async fn close(&self) -> Result<(), StorageError> {
        if let Some(conn) = self.connection.lock().await.take() {
            let _ = conn.sftp.close().await;
            let _ = conn
                .ssh
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            info!("SFTP session closed");
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "sftp_tests.rs"]
mod tests;
