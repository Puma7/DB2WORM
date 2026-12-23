use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Invalid relative storage path '{0}'")]
    InvalidPath(String),

    #[error("Access denied / WORM-protected resource at '{path}': {detail}")]
    AccessDenied { path: String, detail: String },

    #[error("Resource is currently in use at '{path}': {detail}")]
    InUse { path: String, detail: String },

    #[error("Resource not found at '{0}'")]
    NotFound(String),

    #[error("Target file already exists at '{0}' (refusing to overwrite)")]
    AlreadyExists(String),

    #[error(
        "Remote file size mismatch for '{path}': expected {expected} bytes, got {actual} bytes"
    )]
    RemoteSizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },

    #[error(
        "Remote checksum verification failed for '{path}': expected SHA-256 {expected}, got {actual}"
    )]
    RemoteChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("Remote manifest verification failed for '{path}': {detail}")]
    RemoteManifestInvalid { path: String, detail: String },

    #[error(
        "Circuit breaker tripped in '{dir}': {stuck_count} locked '.part' files ({stuck_bytes} B) found (max allowed: {max_allowed})"
    )]
    CircuitBreakerTripped {
        dir: String,
        stuck_count: usize,
        stuck_bytes: u64,
        max_allowed: usize,
    },

    #[error("SMB3 protocol error: {0}")]
    Smb(String),

    #[error("S3 protocol error: {0}")]
    S3(String),

    #[error("SFTP error: {0}")]
    Sftp(String),

    #[error(
        "The host key of the SFTP server {server} is not confirmed yet. It shows {presented}. Compare it with the fingerprint your provider publishes, then confirm it in the storage settings"
    )]
    SftpHostKeyUnconfirmed { server: String, presented: String },

    #[error(
        "The SFTP server {server} shows a different host key than the confirmed one: expected {expected}, got {presented}. No login was attempted. Confirm the new key only if your provider announced the change"
    )]
    SftpHostKeyChanged {
        server: String,
        expected: String,
        presented: String,
    },

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
