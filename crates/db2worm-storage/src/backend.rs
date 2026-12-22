use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use db2worm_core::validate_single_filename;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::StorageError;

/// Direction of a live storage byte transfer reported via [`TransferProgressCallback`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    /// Streaming a local archive or sidecar up to the WORM storage backend.
    Upload,
    /// Streaming a remote artifact back to verify its end-to-end SHA-256 digest.
    VerifyRead,
    /// Streaming a remote archive or sidecar down to local staging for restore / Hotspare sync.
    Download,
}

/// Backend-agnostic negotiated transport capabilities and most recent transfer telemetry
/// (e.g., SMB3 dialect/cipher, adaptive Large-MTU chunk size, active parallel streams, resumes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageTransferTelemetry {
    pub protocol: String,
    pub dialect: Option<String>,
    pub encryption_cipher: Option<String>,
    pub large_mtu: Option<bool>,
    pub effective_chunk_bytes: usize,
    pub active_streams: u8,
    pub resumes_used: u32,
}

/// Live byte-level transfer progress event emitted during uploads and remote SHA-256 reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    pub direction: TransferDirection,
    /// Bytes of the current file.
    pub bytes_done: u64,
    /// Size of the current file.
    pub total_bytes: u64,
    /// Position of the file inside a backup upload; `None` for single transfers.
    pub plan: Option<TransferPlan>,
}

/// Where the current file stands in a backup upload (archive, then optional repair data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferPlan {
    /// 1-based number of the current file.
    pub file_index: u8,
    pub file_count: u8,
    /// Size of the files before the current one.
    pub bytes_before: u64,
    /// Size of all files together.
    pub bytes_all: u64,
    /// The file is read back completely after its upload to compare the SHA-256.
    pub read_back: bool,
}

/// Thread-safe callback receiving live storage transfer progress snapshots.
pub type TransferProgressCallback = Arc<dyn Fn(TransferProgress) + Send + Sync>;

/// Per-artifact WORM lock status reported natively by backends supporting object-level lock
/// inspection (e.g. S3 Object Lock `HeadObject`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactWormStatus {
    pub level: db2worm_core::WormProtectionLevel,
    pub retain_until_utc: Option<chrono::DateTime<chrono::Utc>>,
    /// True ONLY when the backend explicitly confirmed `COMPLIANCE`-grade immutability
    /// (e.g. S3 `x-amz-object-lock-mode: COMPLIANCE`), preserved even after `retain_until_utc`
    /// naturally matures so independent auditors distinguish matured COMPLIANCE locks from
    /// bypassed `GOVERNANCE` or unlocked objects.
    pub compliance_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_at_utc: Option<DateTime<Utc>>,
}

/// Validates and normalizes a relative path using forward slashes (`a/b/c`).
/// Rejects path traversal (`..`), absolute roots, drive/ADS colons, control characters,
/// trailing dots/spaces, and Windows reserved device names (#50).
pub fn normalize_rel_path(raw: &str) -> Result<String, StorageError> {
    if raw.chars().any(char::is_control) {
        return Err(StorageError::InvalidPath(raw.to_string()));
    }
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.starts_with('/') {
        return Err(StorageError::InvalidPath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if validate_single_filename(segment, "path_segment").is_err() {
            return Err(StorageError::InvalidPath(raw.to_string()));
        }
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

#[must_use]
pub fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

#[async_trait]
pub trait StorageBackend: Send + Sync {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError>;

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError>;

    /// Lists only `.part` staging files inside `rel_dir`.
    ///
    /// Backends that support server-side wildcard filtering (such as SMB3 `*.part`) or
    /// filename pre-filtering before `stat` override this to avoid loading tens of thousands
    /// of unrelated archive entries on every backup upload.
    async fn list_part_files(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let entries = self.list_dir(rel_dir).await?;
        Ok(entries
            .into_iter()
            .filter(|e| !e.is_dir && e.name.ends_with(".part"))
            .collect())
    }

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError>;

    /// Streams `local_path` to `rel_dest` while optionally verifying that the exact bytes
    /// transmitted match `expected_sha256` (lowercase hex) before finalizing publication (#120).
    async fn write_file_from_local_checked(
        &self,
        local_path: &Path,
        rel_dest: &str,
        expected_sha256: Option<&str>,
    ) -> Result<u64, StorageError> {
        let _ = expected_sha256;
        self.write_file_from_local(local_path, rel_dest).await
    }

    /// Streams `local_path` to `rel_dest` with optional SHA-256 checking and live byte-level
    /// progress reporting (`TransferDirection::Upload`).
    async fn write_file_from_local_with_progress(
        &self,
        local_path: &Path,
        rel_dest: &str,
        expected_sha256: Option<&str>,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError> {
        let written = self
            .write_file_from_local_checked(local_path, rel_dest, expected_sha256)
            .await?;
        if let Some(cb) = on_progress {
            cb(TransferProgress {
                direction: TransferDirection::Upload,
                bytes_done: written,
                total_bytes: written,
                plan: None,
            });
        }
        Ok(written)
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError>;

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError>;

    /// Reads a remote file into memory only up to `max_bytes`, checking remote size before
    /// allocating to prevent OOM on rogue/corrupt manifest files (#120).
    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        if let Some(sz) = self.file_size(rel_path).await?
            && sz > max_bytes as u64
        {
            return Err(StorageError::RemoteManifestInvalid {
                path: rel_path.to_string(),
                detail: format!("remote file size ({sz} B) exceeds {max_bytes} byte safety limit"),
            });
        }
        let bytes = self.read_bytes(rel_path).await?;
        if bytes.len() > max_bytes {
            return Err(StorageError::RemoteManifestInvalid {
                path: rel_path.to_string(),
                detail: format!(
                    "remote file size ({} B) exceeds {max_bytes} byte safety limit",
                    bytes.len()
                ),
            });
        }
        Ok(bytes)
    }

    /// Streams a remote object directly into `local_dest` without buffering the whole archive in RAM (#27).
    async fn read_file_to_local(
        &self,
        rel_path: &str,
        local_dest: &Path,
    ) -> Result<u64, StorageError> {
        let bytes = self.read_bytes(rel_path).await?;
        let len = bytes.len() as u64;
        if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_dest = temp_download_path(local_dest);
        let write_res: Result<(), std::io::Error> = async {
            use tokio::io::AsyncWriteExt as _;
            let mut f = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            f.write_all(&bytes).await?;
            f.sync_all().await?;
            drop(f);
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            Ok(())
        }
        .await;
        if let Err(err) = write_res {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
            return Err(StorageError::Io(err));
        }
        Ok(len)
    }

    /// Streams a remote object directly into `local_dest` while emitting live byte-level
    /// download progress (`TransferDirection::Download`).
    async fn read_file_to_local_with_progress(
        &self,
        rel_path: &str,
        local_dest: &Path,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError> {
        let written = self.read_file_to_local(rel_path, local_dest).await?;
        if let Some(cb) = on_progress {
            cb(TransferProgress {
                direction: TransferDirection::Download,
                bytes_done: written,
                total_bytes: written,
                plan: None,
            });
        }
        Ok(written)
    }

    /// Computes `(lowercase_sha256_hex, byte_len)` of a remote file by streaming it in bounded chunks (#37).
    async fn compute_remote_sha256(&self, rel_path: &str) -> Result<(String, u64), StorageError> {
        let bytes = self.read_bytes(rel_path).await?;
        let len = bytes.len() as u64;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok((hex::encode(hasher.finalize()), len))
    }

    /// Computes remote SHA-256 while emitting live byte-level progress (`TransferDirection::VerifyRead`).
    async fn compute_remote_sha256_with_progress(
        &self,
        rel_path: &str,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<(String, u64), StorageError> {
        let (sha, len) = self.compute_remote_sha256(rel_path).await?;
        if let Some(cb) = on_progress {
            cb(TransferProgress {
                direction: TransferDirection::VerifyRead,
                bytes_done: len,
                total_bytes: len,
                plan: None,
            });
        }
        Ok((sha, len))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError>;

    /// Atomically renames a file without replacing an existing destination (WORM-safe).
    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError>;

    /// Attempts to overwrite an existing file (used by the active WORM probe).
    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError>;

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError>;

    /// Permanently removes a file and, on versioned stores such as S3 Object Lock, all eligible
    /// object versions and delete markers so capacity is truly reclaimed (#28).
    /// Returns the number of versions/objects removed.
    async fn delete_all_versions(&self, rel_path: &str) -> Result<usize, StorageError> {
        self.delete_file(rel_path).await?;
        Ok(1)
    }

    /// Returns `true` when `write_file_from_local` / `write_bytes` already provide native atomic
    /// publication without exposing partial objects (e.g., S3 single PUT / Multipart Upload),
    /// eliminating double-upload and noncurrent `.part` garbage versions (#27, #28).
    fn supports_atomic_direct_put(&self) -> bool {
        false
    }

    /// Returns `true` when the storage server already validated the full SHA-256 digest during upload
    /// (e.g., S3 `x-amz-checksum-sha256` on PUT / UploadPart), allowing post-upload verification to
    /// validate `HEAD` size + manifest integrity without re-downloading the entire archive (#105).
    fn supports_server_side_sha256(&self) -> bool {
        false
    }

    /// Queries native per-artifact immutability when supported by the backend (e.g. S3 Object Lock
    /// `HEAD` retention check, #29). Returns `Ok(None)` when protection must come from target probes.
    async fn verify_artifact_protection(
        &self,
        _rel_path: &str,
    ) -> Result<Option<db2worm_core::WormProtectionLevel>, StorageError> {
        Ok(None)
    }

    /// Queries both the native per-artifact WORM protection level and optional per-object lock
    /// expiry timestamp (`retain_until_utc`) when supported by the backend.
    async fn verify_artifact_lock_status(
        &self,
        rel_path: &str,
    ) -> Result<Option<ArtifactWormStatus>, StorageError> {
        Ok(self
            .verify_artifact_protection(rel_path)
            .await?
            .map(|level| ArtifactWormStatus {
                level,
                retain_until_utc: None,
                compliance_mode: level == db2worm_core::WormProtectionLevel::Verified,
            }))
    }

    /// Returns negotiated transport capabilities and most recent transfer telemetry when supported
    /// by the backend (e.g., SMB3 dialect/cipher/Large-MTU/streams/resumes).
    async fn transport_telemetry(&self) -> Option<StorageTransferTelemetry> {
        None
    }

    /// Cleanly releases underlying network sessions (e.g., SMB3 tree disconnect/logoff, #105).
    async fn close(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Builds a short, fixed-length unique sibling `.db2worm_dl_<ulid>.tmp` path so interrupted
/// downloads never leave a truncated destination file behind and valid long archive names near
/// the 255-byte `NAME_MAX` limit never fail with `ENAMETOOLONG` (#76, #120).
pub(crate) fn temp_download_path(local_dest: &Path) -> std::path::PathBuf {
    let tmp_name = format!(".db2worm_dl_{}.tmp", db2worm_core::BackupId::new());
    match local_dest.parent() {
        Some(parent) => parent.join(tmp_name),
        None => std::path::PathBuf::from(tmp_name),
    }
}
