use std::fs::File;
use std::io::{BufReader, Read};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Streaming read buffer size for SHA-256 hashing (256 KiB = 262,144 bytes, #105).
pub const HASH_BUFFER_SIZE_BYTES: usize = 262_144;

/// Computes lowercase hex SHA-256 and exact byte length of a file in a single streaming pass.
pub fn sha256_file(path: &Path) -> Result<(String, u64), CoreError> {
    match sha256_file_with_cancel(path, None)? {
        Some(res) => Ok(res),
        None => unreachable!("sha256_file_with_cancel cannot return None without a cancel flag"),
    }
}

/// Computes lowercase hex SHA-256 and byte length while checking an optional cooperative
/// cancellation flag between 256 KiB reads so long scrubs abort promptly on `SIGTERM` (#33).
/// Returns `Ok(None)` when cancelled.
pub fn sha256_file_with_cancel(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<Option<(String, u64)>, CoreError> {
    let file = File::open(path).map_err(|source| CoreError::Io {
        path: path.display().to_string(),
        source,
    })?;

    let mut reader = BufReader::with_capacity(HASH_BUFFER_SIZE_BYTES, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUFFER_SIZE_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Ok(None);
        }
        let read = reader.read(&mut buf).map_err(|source| CoreError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let Some(chunk_len) = NonZeroUsize::new(read) else {
            break;
        };
        let n = chunk_len.get();
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }

    let digest = hex::encode(hasher.finalize());
    Ok(Some((digest, total_bytes)))
}

/// Verifies that a file matches an expected SHA-256 hex digest (case-insensitive).
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<bool, CoreError> {
    let (actual, _) = sha256_file(path)?;
    Ok(actual.eq_ignore_ascii_case(expected_hex.trim()))
}
