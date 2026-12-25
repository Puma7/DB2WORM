use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use db2worm_core::{
    CoreError, LZLAB_BLOCK_BYTES, LZLAB_DEFAULT_PARITY_K, LZLAB_DEFAULT_ZSTD_LEVEL,
    LZLAB_MAX_AUDIT_THREADS, LZLAB_MAX_DECODE_THREADS, LZLAB_MAX_RECOMMEND_BLOCKS,
    LZLAB_MAX_ZSTD_LEVEL, LZLAB_MIN_RECOMMEND_BLOCKS, LZLAB_MIN_ZSTD_LEVEL, LzLabArchiveVariant,
    LzLabCodec, LzLabProfile, OperationId, SecretString, Sha256StreamHasher, atomic_replace_file,
    available_space_bytes, is_valid_lzlab_parity_k, is_valid_sha256_hex, sha256_file,
    sha256_file_until,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tracing::{debug, info};

use crate::{
    ArchiveProgressHooks, DISK_FLOOR_CHECK_INTERVAL, read_stream_capped, recommended_auto_threads,
    remove_file_with_retry,
};

#[cfg(windows)]
use crate::BELOW_NORMAL_PRIORITY_CLASS;

/// Minimum reviewed LZLab release version (retained for backward-compatible callers/constants).
pub const LZLAB_EXPECTED_VERSION: &str = "0.7.2";
/// Latest reviewed LZLab release version supported by DB2WORM.
///
/// This release also ships inside the DB2WORM packages (`vendor/lzlab`).
pub const LZLAB_LATEST_REVIEWED_VERSION: &str = "0.9.7";
/// Exit-code schema version for LZLab `0.7.2` (`exit_codes = 1`, codes `0` and `2..=8`).
pub const LZLAB_EXPECTED_EXIT_CODES: u32 = 1;
/// Reviewed `(version, cli, exit_codes)` contract allowlist accepted by DB2WORM:
/// - `0.7.2`: CLI 3, Exit Schema 1 (`0`, `2..=8`)
/// - `0.7.3`: CLI 3, Exit Schema 2 (`0`, `2..=9`; separates internal failures `9` from data validation `4`, `adaptive`, `recommend`)
/// - `0.7.4`: CLI 3, Exit Schema 2 (`0`, `2..=9`, `pack_checked`, `max_audit_threads=6`, late publication failure `3`)
/// - `0.7.5`: CLI 3, Exit Schema 2 (`0`, `2..=9`, `hybrid`, `pack_stream`, `max_decode_threads=8`, `tune_resources`)
/// - `0.9.0`: CLI 4, Exit Schema 2 (`recovery` is a list, `LZLAB02` encryption for jobs with `encrypt = true`)
/// - `0.9.3`: CLI 4, Exit Schema 2 (`cipher_auto`: takes the faster cipher on this machine)
/// - `0.9.4`: CLI 4, Exit Schema 2 (new options for BLAKE3 repair data and `pack-delta` stay unused, older programs cannot read their files)
/// - `0.9.6`: CLI 4, Exit Schema 2 (repairs scattered 4 KiB damage; `max_audit_threads=16`, DB2WORM keeps its limit of 6)
/// - `0.9.7`: CLI 4, Exit Schema 2 (fixes for repair and reading, `unpack-range` compares encrypted blocks with the repair data)
///
/// Unreviewed versions or mismatched `(version, exit_codes)` pairs are rejected fail-closed.
pub const LZLAB_SUPPORTED_CONTRACTS: [(&str, u32, u32); 9] = [
    ("0.7.2", 3, 1),
    ("0.7.3", 3, 2),
    ("0.7.4", 3, 2),
    ("0.7.5", 3, 2),
    ("0.9.0", 4, 2),
    ("0.9.3", 4, 2),
    ("0.9.4", 4, 2),
    ("0.9.6", 4, 2),
    ("0.9.7", 4, 2),
];
/// Archive block methods required for LZ4 support in LZLab 0.7+.
pub const LZLAB_LZ4_REQUIRED_METHODS: [u8; 4] = [0, 6, 7, 8];
/// Archive block method that `utf16` archives use. LZLab 0.8.0 and older cannot read it.
pub const LZLAB_UTF16_METHOD: u8 = 10;
/// Expected archive container wire format reported by `lzlab --capabilities`.
pub const LZLAB_EXPECTED_ARCHIVE_FORMAT: &str = "LZLAB01";
/// Expected paired archive recovery wire format reported by `lzlab --capabilities`.
pub const LZLAB_EXPECTED_RECOVERY_FORMAT: &str = "LZLR01";
/// Encrypted archive container that needs a password to read.
pub const LZLAB_ENCRYPTED_ARCHIVE_FORMAT: &str = "LZLAB02";
/// Recovery format of encrypted archives. Checking and repairing work without the password.
pub const LZLAB_ENCRYPTED_RECOVERY_FORMAT: &str = "LZLR02";
/// Cipher that is named for programs without an automatic choice (LZLab 0.9.0).
pub const LZLAB_CIPHER: &str = "aes-256-gcm";
/// Lets LZLab take the faster cipher on this machine: AES-256-GCM with AES instructions,
/// XChaCha20-Poly1305 without. Only programs that report `cipher_auto` know this value.
pub const LZLAB_CIPHER_AUTO: &str = "auto";
/// Ciphers that an encrypted archive may use. LZLab reads both since 0.9.0.
pub const LZLAB_ACCEPTED_CIPHERS: [&str; 2] = [LZLAB_CIPHER, "xchacha20-poly1305"];
/// Turns the archive password into the key that protects the random data key of each archive.
pub const LZLAB_KDF: &str = "argon2id";
/// Longest password in bytes that LZLab reads.
const MAX_LZLAB_PASSWORD_BYTES: usize = 4096;
/// Expected detached external-file recovery wire format reported by `lzlab --capabilities`.
pub const LZLAB_EXPECTED_FILE_RECOVERY_FORMAT: &str = "LZRF01";
/// Default wall-clock timeout for `lzlab --capabilities`, `plan`, and `self-test` (2 min).
pub const DEFAULT_LZLAB_SELF_TEST_TIMEOUT_SECS: u64 = 120;
/// Upper bound on captured `lzlab` stdout (64 KiB for standard commands).
const MAX_LZLAB_STDOUT_BYTES: usize = 64 * 1024;
/// Upper bound on captured `lzlab assess` / `assess-file` JSON stdout (8 MiB for large multi-group reports).
const MAX_LZLAB_ASSESS_STDOUT_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on captured `lzlab` stderr (1 MiB).
const MAX_LZLAB_STDERR_BYTES: usize = 1024 * 1024;

/// Classifies LZLab 0.7.2–0.7.4 CLI 3 exit codes (`exit_codes = 1` and `exit_codes = 2`)
/// into actionable operational categories:
/// - `0`: success
/// - `2`: usage, configuration, target-exists, or `--max-memory` limit exceeded
/// - `3`: I/O, disk-space, or late publication error (Exit Schema 2)
/// - `4`: archive data, checksum, or hash validation failure
/// - `5`: recovery sidecar corrupt or inconsistent
/// - `6`: partial salvage with missing blocks
/// - `7`: damage exceeds recovery capacity
/// - `8`: damaged but repairable dry-run (`assess` / `assess-file`)
/// - `9`: internal failure (Exit Schema 2, distinct from data validation `4`)
#[must_use]
pub const fn classify_lzlab_exit_code(code: Option<i32>) -> &'static str {
    match code {
        Some(0) => "ok",
        Some(2) => "config_or_memory_limit",
        Some(3) => "io_or_disk_space_error",
        Some(4) => "data_or_hash_verification_failed",
        Some(5) => "sidecar_corrupt_or_inconsistent",
        Some(6) => "partial_salvage_with_gaps",
        Some(7) => "damage_exceeds_recovery_capacity",
        Some(8) => "damaged_but_repairable_dry_run",
        Some(9) => "internal_error",
        _ => "unexpected_exit",
    }
}

#[derive(Debug, Error)]
pub enum LzLabError {
    #[error("LZLab binary not found at '{0}'")]
    BinaryNotFound(String),

    #[error("LZLab binary SHA-256 mismatch at '{path}': expected {expected}, got {actual}")]
    BinaryHashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("Invalid LZLab configuration: {0}")]
    InvalidConfig(String),

    #[error("Incompatible LZLab CLI contract: {0}")]
    ContractMismatch(String),

    #[error("Failed to parse `lzlab --capabilities` JSON: {0}")]
    CapabilitiesParse(String),

    #[error("Input file '{0}' does not exist")]
    InputNotFound(String),

    #[error("Output path '{0}' already exists (LZLab never overwrites existing outputs)")]
    OutputAlreadyExists(String),

    #[error("Independent LZLab post-verification failed: {0}")]
    VerificationFailed(String),

    #[error(
        "The archive password must have 1 to {MAX_LZLAB_PASSWORD_BYTES} bytes and must not be blank or contain line breaks or NUL"
    )]
    InvalidPassword,

    #[error(
        "The LZLab archive could not be decrypted: the password is wrong or the archive was changed"
    )]
    DecryptionFailed,

    #[error("LZLab timed out after {0}s{hint}", hint = db2worm_core::long_command_timeout_hint(*.0))]
    Timeout(u64),

    #[error("LZLab operation cancelled by operator")]
    Cancelled,

    #[error(
        "LZLab aborted to prevent disk full on '{mount}': available {available_bytes} B < emergency floor {floor_bytes} B"
    )]
    DiskFloorBreached {
        mount: String,
        available_bytes: u64,
        floor_bytes: u64,
    },

    #[error("LZLab `{command}` exited with status {code:?} ({class}): {stderr}", class = classify_lzlab_exit_code(*.code))]
    CommandFailed {
        command: String,
        code: Option<i32>,
        stderr: String,
    },

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Failed to execute LZLab process: {0}")]
    ProcessIo(#[from] std::io::Error),
}

impl LzLabError {
    /// Whether the data itself is wrong. A full disk, a wrong password, a cancelled run or a missing
    /// program say nothing about an archive.
    #[must_use]
    pub const fn is_damage(&self) -> bool {
        matches!(
            self,
            Self::VerificationFailed(_)
                | Self::CommandFailed {
                    code: Some(4 | 5 | 7 | 9),
                    ..
                }
        )
    }
}

/// What the program did with an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzLabStep {
    Pack,
    Unpack,
    Repair,
}

/// Result of one pack, unpack or repair, for the record of how reliable the archives are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabEvent {
    pub step: LzLabStep,
    /// Name of the archive without its folder.
    pub file_name: String,
    /// `Err` holds the reason why the data is wrong. Other errors are not reported.
    pub outcome: Result<(), String>,
}

/// Receives every [`LzLabEvent`] of an archiver.
#[derive(Clone)]
pub struct LzLabObserver(Arc<dyn Fn(LzLabEvent) + Send + Sync>);

impl LzLabObserver {
    pub fn new(observe: impl Fn(LzLabEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(observe))
    }
}

impl std::fmt::Debug for LzLabObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LzLabObserver")
    }
}

/// Configuration for invoking the bundled `lzlab` program or a copy that the operator configured.
#[derive(Debug, Clone)]
pub struct LzLabConfig {
    pub binary_path: PathBuf,
    /// Optional expected 64-char hex SHA-256 digest of the `lzlab` binary.
    pub expected_sha256: Option<String>,
    pub low_priority: bool,
    /// Bounded compression/parity worker thread cap (`1..=16`) so DB servers stay responsive.
    /// `None` picks [`recommended_auto_threads`], lowered if needed to fit `max_memory_mib`.
    pub max_threads: Option<u8>,
    /// Optional `--max-memory <MiB>` preflight ceiling enforced by LZLab.
    pub max_memory_mib: Option<u64>,
    /// Optional `--audit-threads <1..=6>` concurrency cap for LZLab verification passes (`1..=2` on `0.7.2`–`0.7.3`, `1..=6` since `0.7.4`).
    /// `None` picks [`recommended_auto_threads`] within the limits of the program and `max_memory_mib`.
    pub audit_threads: Option<u8>,
    /// Optional `--decode-threads <1..=8>` parallel decode worker cap for `unpack-verified` (`0.7.5+`).
    pub decode_threads: Option<u8>,
    pub command_timeout: Duration,
    pub self_test_timeout: Duration,
}

impl LzLabConfig {
    #[must_use]
    pub fn new(binary_path: PathBuf) -> Self {
        Self {
            binary_path,
            expected_sha256: None,
            low_priority: true,
            max_threads: None,
            max_memory_mib: None,
            audit_threads: None,
            decode_threads: None,
            command_timeout: Duration::from_secs(db2worm_core::long_command_timeout_secs()),
            self_test_timeout: Duration::from_secs(DEFAULT_LZLAB_SELF_TEST_TIMEOUT_SECS),
        }
    }

    #[must_use]
    pub fn with_expected_sha256(mut self, sha256_hex: impl Into<String>) -> Self {
        self.expected_sha256 = Some(sha256_hex.into());
        self
    }

    #[must_use]
    pub fn with_max_threads(mut self, threads: u8) -> Self {
        self.max_threads = Some(threads);
        self
    }

    #[must_use]
    pub fn with_max_memory_mib(mut self, mib: u64) -> Self {
        self.max_memory_mib = Some(mib);
        self
    }

    #[must_use]
    pub fn with_audit_threads(mut self, threads: u8) -> Self {
        self.audit_threads = Some(threads);
        self
    }

    #[must_use]
    pub fn with_decode_threads(mut self, threads: u8) -> Self {
        self.decode_threads = Some(threads);
        self
    }

    pub fn validate(&self) -> Result<(), LzLabError> {
        let _ = resolve_executable_path(&self.binary_path)?;
        if let Some(pin) = self.expected_sha256.as_deref()
            && !is_valid_sha256_hex(pin.trim())
        {
            return Err(LzLabError::InvalidConfig(
                "lzlab.expected_sha256 must be a 64-character hexadecimal SHA-256 digest"
                    .to_string(),
            ));
        }
        if self.max_threads.is_some_and(|t| !(1..=16).contains(&t)) {
            return Err(LzLabError::InvalidConfig(format!(
                "lzlab max_threads ({:?}) must be within 1..=16",
                self.max_threads
            )));
        }
        if self.max_memory_mib == Some(0) {
            return Err(LzLabError::InvalidConfig(
                "lzlab max_memory_mib must be > 0 when set".to_string(),
            ));
        }
        if self
            .audit_threads
            .is_some_and(|t| !(1..=LZLAB_MAX_AUDIT_THREADS).contains(&t))
        {
            return Err(LzLabError::InvalidConfig(format!(
                "lzlab audit_threads ({:?}) must be within 1..={LZLAB_MAX_AUDIT_THREADS}",
                self.audit_threads
            )));
        }
        if self
            .decode_threads
            .is_some_and(|t| !(1..=LZLAB_MAX_DECODE_THREADS).contains(&t))
        {
            return Err(LzLabError::InvalidConfig(format!(
                "lzlab decode_threads ({:?}) must be within 1..={LZLAB_MAX_DECODE_THREADS}",
                self.decode_threads
            )));
        }
        Ok(())
    }
}

fn string_or_list<'de, D: serde::Deserializer<'de>>(raw: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrList {
        One(String),
        Many(Vec<String>),
    }
    Ok(match StringOrList::deserialize(raw)? {
        StringOrList::One(one) => vec![one],
        StringOrList::Many(many) => many,
    })
}

/// Capabilities JSON returned by `lzlab --capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzLabCapabilities {
    pub cli: u32,
    #[serde(default)]
    pub exit_codes: u32,
    #[serde(default)]
    pub repair_requires_identity_or_opt_out: bool,
    #[serde(default)]
    pub best_effort_scan: bool,
    #[serde(default)]
    pub scan_source_bytes: bool,
    pub version: String,
    pub archive: String,
    /// All archive containers the program reads and writes (CLI 4).
    #[serde(default)]
    pub archives: Vec<String>,
    /// Ciphers for encrypted archives (CLI 4).
    #[serde(default)]
    pub ciphers: Vec<String>,
    /// Cipher that `--cipher auto` takes on this machine. Missing in programs without that choice.
    #[serde(default)]
    pub cipher_auto: Option<String>,
    /// Key derivations for encrypted archives (CLI 4).
    #[serde(default)]
    pub kdf: Vec<String>,
    #[serde(default)]
    pub adaptive: bool,
    #[serde(default)]
    pub hybrid: bool,
    #[serde(default)]
    pub utf16: bool,
    #[serde(default)]
    pub default_codec: String,
    #[serde(default)]
    pub default_level: u8,
    #[serde(default)]
    pub codecs: Vec<String>,
    #[serde(default)]
    pub methods: Vec<u8>,
    /// Paired recovery formats: one string up to CLI 3, a list since CLI 4.
    #[serde(deserialize_with = "string_or_list")]
    pub recovery: Vec<String>,
    #[serde(default)]
    pub pack_protected: bool,
    #[serde(default)]
    pub pack_checked: bool,
    #[serde(default)]
    pub pack_stream: bool,
    #[serde(default)]
    pub checked_stdio: bool,
    #[serde(default)]
    pub pack_stdout: bool,
    #[serde(default)]
    pub verify_stdin: bool,
    #[serde(default)]
    pub restore_group_read: bool,
    pub pack_verified: bool,
    pub unpack_verified: bool,
    pub file_recovery: String,
    pub encryption: bool,
    pub authentication: bool,
    pub block_bytes: u64,
    #[serde(default)]
    pub extra_parity_threads: u32,
    #[serde(default)]
    pub zstd: String,
    #[serde(default)]
    pub classifier: String,
    #[serde(default)]
    pub parity: String,
    #[serde(default)]
    pub fallback: bool,
    #[serde(default)]
    pub audit_threads: u32,
    #[serde(default)]
    pub max_audit_threads: Option<u32>,
    #[serde(default)]
    pub max_decode_threads: Option<u32>,
    #[serde(default)]
    pub plan: bool,
    #[serde(default)]
    pub recommend: u32,
    #[serde(default)]
    pub tune_resources: bool,
    #[serde(default)]
    pub assess: bool,
    #[serde(default)]
    pub salvage_scan: bool,
    #[serde(default)]
    pub rebuild: bool,
    #[serde(default)]
    pub tail: bool,
}

impl LzLabCapabilities {
    /// Strictly validates the reviewed contracts in [`LZLAB_SUPPORTED_CONTRACTS`];
    /// unknown versions, mismatched exit-code schemas, missing identity binding, or changed
    /// encryption semantics are rejected fail-closed.
    pub fn validate_contract(&self) -> Result<(), LzLabError> {
        let contract_allowed = LZLAB_SUPPORTED_CONTRACTS
            .iter()
            .any(|&(ver, cli, exit_codes)| {
                self.version == ver && self.cli == cli && self.exit_codes == exit_codes
            });
        if !contract_allowed {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported LZLab (version='{}', cli={}, exit_codes={}) — supported: 0.7.2 to 0.7.5 (CLI 3) and 0.9.0, 0.9.3, 0.9.4, 0.9.6, 0.9.7 (CLI 4)",
                self.version, self.cli, self.exit_codes
            )));
        }
        if !self.repair_requires_identity_or_opt_out {
            return Err(LzLabError::ContractMismatch(
                "LZLab binary must advertise repair_requires_identity_or_opt_out=true".to_string(),
            ));
        }
        if self.archive != LZLAB_EXPECTED_ARCHIVE_FORMAT {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported archive format '{}' (expected '{LZLAB_EXPECTED_ARCHIVE_FORMAT}')",
                self.archive
            )));
        }
        if !self
            .recovery
            .iter()
            .any(|f| f == LZLAB_EXPECTED_RECOVERY_FORMAT)
        {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported recovery formats '{}' (expected '{LZLAB_EXPECTED_RECOVERY_FORMAT}')",
                self.recovery.join(", ")
            )));
        }
        if self.file_recovery != LZLAB_EXPECTED_FILE_RECOVERY_FORMAT {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported file_recovery format '{}' (expected '{LZLAB_EXPECTED_FILE_RECOVERY_FORMAT}')",
                self.file_recovery
            )));
        }
        if !self.pack_verified || !self.unpack_verified {
            return Err(LzLabError::ContractMismatch(
                "LZLab binary must advertise both pack_verified=true and unpack_verified=true"
                    .to_string(),
            ));
        }
        // CLI 4 can also write encrypted LZLAB02 archives. Without a password option it keeps writing
        // LZLAB01, like every older version.
        let can_encrypt = self.cli >= 4;
        if self.encryption != can_encrypt || self.authentication != can_encrypt {
            return Err(LzLabError::ContractMismatch(format!(
                "LZLab CLI {} must report encryption={can_encrypt} and authentication={can_encrypt}",
                self.cli
            )));
        }
        if self.block_bytes != LZLAB_BLOCK_BYTES {
            return Err(LzLabError::ContractMismatch(format!(
                "unexpected block_bytes {} (expected {LZLAB_BLOCK_BYTES})",
                self.block_bytes
            )));
        }
        Ok(())
    }

    /// Returns `true` iff this LZLab binary writes, repairs and reads password-protected archives.
    #[must_use]
    pub fn supports_encryption(&self) -> bool {
        let has = |list: &[String], name: &str| list.iter().any(|entry| entry == name);
        self.encryption
            && self.authentication
            && has(&self.archives, LZLAB_ENCRYPTED_ARCHIVE_FORMAT)
            && has(&self.recovery, LZLAB_ENCRYPTED_RECOVERY_FORMAT)
            && has(&self.ciphers, LZLAB_CIPHER)
            && has(&self.kdf, LZLAB_KDF)
    }

    /// Value for `--cipher` when an archive is encrypted.
    #[must_use]
    pub fn archive_cipher(&self) -> &'static str {
        match self.cipher_auto.as_deref() {
            Some(cipher) if LZLAB_ACCEPTED_CIPHERS.contains(&cipher) => LZLAB_CIPHER_AUTO,
            _ => LZLAB_CIPHER,
        }
    }

    /// Returns `true` iff this LZLab binary supports LZ4 packing and decoding (`codecs` includes
    /// `"lz4"` AND `methods` includes all of `0, 6, 7, 8`).
    #[must_use]
    pub fn supports_lz4(&self) -> bool {
        self.codecs.iter().any(|c| c.eq_ignore_ascii_case("lz4"))
            && LZLAB_LZ4_REQUIRED_METHODS
                .iter()
                .all(|req| self.methods.contains(req))
    }

    /// Returns `true` iff this LZLab binary advertises the `fast1` Zstandard codec preset.
    #[must_use]
    pub fn supports_fast1(&self) -> bool {
        self.codecs
            .iter()
            .any(|c| c.eq_ignore_ascii_case("fast1") || c.eq_ignore_ascii_case("zstd-fast1"))
    }

    /// Returns `true` iff this LZLab binary supports the `adaptive` profile (`0.7.3+`).
    #[must_use]
    pub const fn supports_adaptive(&self) -> bool {
        self.adaptive
    }

    /// Returns `true` iff this LZLab binary supports the `hybrid` Zstd2+LZ4 profile (`0.7.5+`).
    #[must_use]
    pub fn supports_hybrid(&self) -> bool {
        self.hybrid && self.supports_lz4()
    }

    /// Returns `true` iff this LZLab binary has the reviewed `plain` profile (CLI 4, `0.9.0+`).
    #[must_use]
    pub const fn supports_plain(&self) -> bool {
        self.cli >= 4
    }

    /// Returns `true` iff this LZLab binary can write and read `utf16` archives (`0.9.0+`).
    #[must_use]
    pub fn supports_utf16(&self) -> bool {
        self.utf16 && self.methods.contains(&LZLAB_UTF16_METHOD)
    }

    /// Returns `true` iff `pack-verified` prints the sizes and SHA-256 of the pair it verified (CLI 4).
    #[must_use]
    pub const fn reports_pack_receipt(&self) -> bool {
        self.cli >= 4
    }

    /// Returns `true` iff this LZLab binary supports known-length `pack-stream` (`0.7.5+`).
    #[must_use]
    pub const fn supports_pack_stream(&self) -> bool {
        self.pack_stream
    }

    /// Returns `true` iff this LZLab binary supports `lzlab recommend` calibration (`0.7.3+`).
    #[must_use]
    pub const fn supports_recommend(&self) -> bool {
        self.recommend >= 1
    }

    /// Returns `true` iff this LZLab binary supports `lzlab recommend --tune-resources` (`0.7.5+`).
    #[must_use]
    pub const fn supports_tune_resources(&self) -> bool {
        self.recommend >= 1 && self.tune_resources
    }

    /// Returns the maximum supported `--audit-threads` value advertised by this binary
    /// (`2` when `max_audit_threads` is omitted as in LZLab 0.7.2).
    #[must_use]
    pub fn effective_max_audit_threads(&self) -> u8 {
        self.max_audit_threads
            .map_or(2, |n| u8::try_from(n.clamp(1, 16)).unwrap_or(16))
    }

    /// Returns the maximum supported `--decode-threads` value advertised by this binary
    /// (`1` when `max_decode_threads` is omitted as in LZLab 0.7.2–0.7.4).
    #[must_use]
    pub fn effective_max_decode_threads(&self) -> u8 {
        self.max_decode_threads
            .map_or(1, |n| u8::try_from(n.clamp(1, 16)).unwrap_or(16))
    }

    #[must_use]
    pub fn codecs_summary(&self) -> String {
        if self.codecs.is_empty() {
            "zstd".to_string()
        } else {
            self.codecs.join(", ")
        }
    }

    #[must_use]
    pub fn simd_summary(&self) -> String {
        let base = match (self.classifier.trim(), self.parity.trim()) {
            ("", "") => "portable".to_string(),
            (c, "") => format!("classifier={c}"),
            ("", p) => format!("parity={p}"),
            (c, p) => format!("classifier={c}, parity={p}"),
        };
        if self.fallback {
            format!("{base} (fallback)")
        } else {
            base
        }
    }

    /// Concise human-readable feature summary of `0.7.3`–`0.7.5` capabilities for UI & doctor output.
    #[must_use]
    pub fn features_summary(&self) -> String {
        let mut items = Vec::new();
        if self.supports_adaptive() {
            items.push("adaptive".to_string());
        }
        if self.supports_hybrid() {
            items.push("hybrid".to_string());
        }
        if self.supports_plain() {
            items.push("plain".to_string());
        }
        if self.supports_utf16() {
            items.push("utf16".to_string());
        }
        if self.supports_pack_stream() {
            items.push("pack-stream".to_string());
        }
        if self.supports_tune_resources() {
            items.push("recommend+tune".to_string());
        } else if self.supports_recommend() {
            items.push("recommend".to_string());
        }
        items.push(format!("audit<={}", self.effective_max_audit_threads()));
        items.push(format!("decode<={}", self.effective_max_decode_threads()));
        items.join(", ")
    }
}

/// Options for opt-in `lzlab recommend` calibration (`0.7.3+`, resource tuning `0.7.5+`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabRecommendOptions {
    /// Worker ceiling (`1..=16`; `None` uses `LzLabConfig::max_threads` or the automatic count).
    pub threads: Option<u8>,
    /// Parity group size `K` (`8`, `16`, `32`, or `64`).
    pub parity_k: u8,
    /// Effective upload speed in Mbit/s (`0` optimizes local pack+verify time only).
    pub upload_mbps: u64,
    /// Number of 4 MiB sample blocks to measure (`2..=64`, default `16`).
    pub sample_blocks: u8,
    /// Include LZ4 and (with `tune_resources`) `hybrid` candidates when binary supports LZ4.
    pub include_lz4: bool,
    /// Pass `--tune-resources` (LZLab `0.7.5+`, JSON schema 2) to also compare lower worker/audit/RAM budgets.
    pub tune_resources: bool,
}

impl Default for LzLabRecommendOptions {
    fn default() -> Self {
        Self {
            threads: None,
            parity_k: LZLAB_DEFAULT_PARITY_K,
            upload_mbps: 0,
            sample_blocks: 16,
            include_lz4: true,
            tune_resources: true,
        }
    }
}

/// One measured candidate row emitted by `lzlab recommend` (schema 1 and schema 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LzLabRecommendCandidate {
    pub mode: String,
    pub codec: String,
    pub estimated_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_threads: Option<u32>,
    #[serde(default)]
    pub sample_seconds: Vec<f64>,
    pub sample_archive_bytes: u64,
    pub sample_sidecar_bytes: u64,
    pub estimated_pair_bytes: u64,
    pub estimated_local_seconds: f64,
    pub estimated_transfer_seconds: f64,
    pub estimated_total_seconds: f64,
}

/// Winner identity recorded per calibration round in `lzlab recommend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzLabRecommendRoundWinner {
    pub mode: String,
    pub codec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_threads: Option<u32>,
}

/// Typed calibration report emitted by `lzlab recommend` (CLI 3, schema 1 on `0.7.3+`, schema 2 with `--tune-resources` on `0.7.5+`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LzLabRecommendReport {
    pub schema: u32,
    pub source_bytes: u64,
    pub sample_bytes: u64,
    pub workers: u32,
    pub audit_threads: u32,
    pub k: u8,
    pub upload_mbps: u64,
    #[serde(default)]
    pub slack_percent: u32,
    pub winning_rounds: usize,
    pub confirm_full_run: bool,
    #[serde(default)]
    pub round_winners: Vec<LzLabRecommendRoundWinner>,
    pub recommendation: LzLabRecommendCandidate,
    #[serde(default)]
    pub candidates: Vec<LzLabRecommendCandidate>,
}

/// Result of `lzlab pack-stream` (`0.7.5+`) known-length streaming pack with independent Rust SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabStreamPackOutcome {
    pub archive_path: PathBuf,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub sidecar_path: Option<PathBuf>,
    pub sidecar_size_bytes: Option<u64>,
    pub sidecar_sha256: Option<String>,
    pub original_size_bytes: u64,
    pub original_sha256: String,
    pub profile: LzLabProfile,
    pub codec: LzLabCodec,
    pub zstd_level: u8,
    pub parity_k: Option<u8>,
    pub tool_version: String,
    pub tool_sha256: String,
    pub duration_ms: u64,
}

/// Preflight resource plan returned by `lzlab plan MODE CODEC THREADS SOURCE_BYTES K` (CLI 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzLabPlanReport {
    pub codec: String,
    pub archive_max_bytes: u64,
    pub sidecar_max_bytes: u64,
    pub extra_disk_bytes: u64,
    pub estimated_mib: u64,
    pub workers: u32,
    pub audit_threads: u32,
}

/// Read-only diagnostic output from `lzlab assess` or `lzlab assess-file` (CLI 3 / v0.7.2).
/// IMPORTANT: Exit code `8` (`repairable == Some(true)`) is a dry-run simulation only — NEVER a completed restore!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzLabAssessReport {
    pub exit_code: Option<i32>,
    pub exit_class: String,
    pub schema: u32,
    /// SHA-256 of the inspected input file, or `None` when unreadable sectors prevented hashing
    /// (`"file_sha256": null` in LZLab 0.7.2; repair via sidecar may still be possible with Exit 8).
    #[serde(default)]
    pub file_sha256: Option<String>,
    pub file_sha256_ok: bool,
    /// Decoded block verification against the `.lzr` block index (`assess` on `.lzl` in LZLab 0.7.2).
    #[serde(default)]
    pub blocks_ok: Option<bool>,
    pub repairable: Option<bool>,
    #[serde(default)]
    pub sidecar_length_ok: Option<bool>,
    #[serde(default)]
    pub archive_length_ok: Option<bool>,
    #[serde(default)]
    pub archive_groups_bad: Vec<u64>,
    #[serde(default)]
    pub sidecar_groups_bad: Vec<u64>,
    #[serde(default)]
    pub data_read_errors_count: usize,
    #[serde(default)]
    pub parity_read_errors_count: usize,
}

impl LzLabAssessReport {
    pub fn to_pretty_json(&self) -> Result<String, LzLabError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| LzLabError::VerificationFailed(format!("serialize assess report: {e}")))
    }
}

/// Output of a verified `lzlab --capabilities` + `lzlab self-test` handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzLabSelfTestReport {
    pub binary_sha256: String,
    pub capabilities: LzLabCapabilities,
    pub duration_ms: u64,
    pub stdout_summary: String,
}

/// Result of creating and auditing a detached `.lzf` (`LZRF01`) repair sidecar for an external archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabSidecarOutcome {
    pub sidecar_path: PathBuf,
    pub sidecar_size_bytes: u64,
    pub sidecar_sha256: String,
    pub parity_k: u8,
    pub tool_version: String,
    pub tool_sha256: String,
    pub protect_duration_ms: u64,
    pub audit_duration_ms: u64,
}

/// The value of `key` in the `key=value` output of LZLab. A missing or repeated key is an error.
fn output_field<'a>(stdout: &'a str, key: &str) -> Result<&'a str, LzLabError> {
    let mut values = stdout
        .split_whitespace()
        .filter_map(|token| token.split_once('='))
        .filter_map(|(k, value)| (k == key).then_some(value));
    match (values.next(), values.next()) {
        (Some(value), None) => Ok(value),
        _ => Err(LzLabError::VerificationFailed(format!(
            "LZLab did not report exactly one '{key}': {}",
            stdout.trim()
        ))),
    }
}

fn output_sha256(stdout: &str, key: &str) -> Result<String, LzLabError> {
    let value = output_field(stdout, key)?;
    if !is_valid_sha256_hex(value) {
        return Err(LzLabError::VerificationFailed(format!(
            "LZLab reported an invalid {key} '{value}'"
        )));
    }
    Ok(value.to_ascii_lowercase())
}

/// Sizes and SHA-256 of a `.lzl` + `.lzr` pair, as printed by `lzlab pack-protected` after it wrote
/// the pair and by `lzlab pack-verified` after it also verified the pair on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LzLabPackReceipt {
    archive_sha256: String,
    archive_bytes: u64,
    sidecar_sha256: String,
    sidecar_bytes: u64,
    encrypted: bool,
}

impl LzLabPackReceipt {
    /// Parses the output of `pack-verified`, which must confirm the verification.
    fn parse_verified(stdout: &str) -> Result<Self, LzLabError> {
        if output_field(stdout, "verified_pair")? != "true" {
            return Err(LzLabError::VerificationFailed(
                "LZLab did not confirm the .lzl/.lzr pair".to_string(),
            ));
        }
        Self::parse(stdout)
    }

    /// Parses the `key=value` output. A missing, repeated or malformed field is an error.
    fn parse(stdout: &str) -> Result<Self, LzLabError> {
        let bytes = |key: &str| {
            let value = output_field(stdout, key)?;
            value.parse::<u64>().map_err(|_| {
                LzLabError::VerificationFailed(format!("LZLab reported an invalid {key} '{value}'"))
            })
        };
        // Both fields are printed only for encrypted archives. A single one is never valid.
        let encrypted = stdout.contains("encryption=") || stdout.contains("kdf=");
        if encrypted
            && (!LZLAB_ACCEPTED_CIPHERS.contains(&output_field(stdout, "encryption")?)
                || output_field(stdout, "kdf")? != LZLAB_KDF)
        {
            return Err(LzLabError::VerificationFailed(format!(
                "LZLab used an unexpected encryption: {}",
                stdout.trim()
            )));
        }
        Ok(Self {
            encrypted,
            archive_sha256: output_sha256(stdout, "archive_sha256")?,
            archive_bytes: bytes("archive_bytes")?,
            sidecar_sha256: output_sha256(stdout, "sidecar_sha256")?,
            sidecar_bytes: bytes("sidecar_bytes")?,
        })
    }
}

/// Input, target files and settings of one pack run.
struct PackJob<'a> {
    source: &'a Path,
    source_bytes: u64,
    lzl: &'a Path,
    lzr: &'a Path,
    profile: LzLabProfile,
    codec_token: &'a str,
    parity_k: u8,
    password: Option<&'a SecretString>,
    threads: u8,
    audit_threads: u8,
}

/// A `.lzl` + `.lzr` pair that passed every check but does not have its final name yet.
struct CheckedPair {
    original_sha256: String,
    on_disk: LzLabPackReceipt,
    pack_duration_ms: u64,
    audit_duration_ms: u64,
    reopen_duration_ms: u64,
}

/// Tells a hash on a blocking thread to stop once nobody waits for it any more.
#[derive(Default)]
struct StopOnDrop(Arc<AtomicBool>);

impl StopOnDrop {
    fn stop(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether a blocking thread has to end: after `stop` or when the user cancelled.
    fn condition(&self, hooks: &ArchiveProgressHooks<'_>) -> impl Fn() -> bool + Send + 'static {
        let (cancel, stop) = (hooks.cancel_flag.clone(), Arc::clone(&self.0));
        move || {
            stop.load(Ordering::Acquire)
                || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
        }
    }
}

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.stop();
    }
}

fn elapsed_ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Result of packing and verifying a `.lzl` + `.lzr` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabPackOutcome {
    pub archive_path: PathBuf,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub sidecar_path: PathBuf,
    pub sidecar_size_bytes: u64,
    pub sidecar_sha256: String,
    pub original_size_bytes: u64,
    pub original_sha256: String,
    pub profile: LzLabProfile,
    pub codec: LzLabCodec,
    pub zstd_level: u8,
    pub parity_k: u8,
    /// `true` for an LZLAB02 archive with LZLR02 repair data.
    pub encrypted: bool,
    pub tool_version: String,
    pub tool_sha256: String,
    pub pack_duration_ms: u64,
    /// Time after the command that wrote the pair: the separate audit where there is one, hashing
    /// the pair and opening the archive again.
    pub audit_duration_ms: u64,
    /// Part of `audit_duration_ms` that only waited for the archive to be opened again. Large backups
    /// are opened in a fixed number of parts, so this time does not grow with them.
    pub reopen_duration_ms: u64,
}

/// Result of repairing a damaged archive via `repair-file` (`.lzf`) or `repair` (`.lzr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabRepairOutcome {
    pub repaired_path: PathBuf,
    pub repaired_size_bytes: u64,
    pub repaired_sha256: String,
    pub duration_ms: u64,
}

/// Result of unpacking a `.lzl` archive via `unpack-verified` plus independent Rust verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabUnpackOutcome {
    pub output_path: PathBuf,
    pub output_size_bytes: u64,
    pub output_sha256: String,
    pub duration_ms: u64,
}

/// Result of manual forensic `salvage` (never used to release an automatic database restore).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzLabSalvageReport {
    pub output_dir: PathBuf,
    pub exit_code: Option<i32>,
    pub complete: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Strict, zero-shell, SHA-256-verifiable adapter around the `lzlab` program.
/// Receives the archive password only to pack or unpack an encrypted archive, and only through a
/// pipe. Repairing and checking work without it. Never receives a database credential.
#[derive(Debug, Clone)]
pub struct LzLabArchiver {
    config: LzLabConfig,
    observer: Option<LzLabObserver>,
}

impl LzLabArchiver {
    pub fn new(mut config: LzLabConfig) -> Result<Self, LzLabError> {
        // Resolve relative or bare executable names to one canonical absolute path so `verify_binary`
        // and `Command::new` are guaranteed to hash and execute the exact same file.
        config.binary_path = resolve_executable_path(&config.binary_path)?;
        config.validate()?;
        Ok(Self {
            config,
            observer: None,
        })
    }

    /// Reports the outcome of every pack, unpack and repair to `observer`.
    #[must_use]
    pub fn with_observer(mut self, observer: LzLabObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    #[must_use]
    pub fn config(&self) -> &LzLabConfig {
        &self.config
    }

    fn observe<T>(&self, step: LzLabStep, archive: &Path, result: &Result<T, LzLabError>) {
        let outcome = match result {
            Ok(_) => Ok(()),
            Err(err) if err.is_damage() => Err(err.to_string()),
            Err(_) => return,
        };
        if let Some(LzLabObserver(observe)) = &self.observer {
            observe(LzLabEvent {
                step,
                file_name: archive
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                outcome,
            });
        }
    }

    /// Computes and verifies the SHA-256 digest of the configured `lzlab` binary.
    pub fn verify_binary(&self) -> Result<String, LzLabError> {
        self.config.validate()?;
        let (actual_hash, _) = sha256_file(&self.config.binary_path)?;
        if let Some(expected) = &self.config.expected_sha256
            && !actual_hash.eq_ignore_ascii_case(expected.trim())
        {
            return Err(LzLabError::BinaryHashMismatch {
                path: self.config.binary_path.display().to_string(),
                expected: expected.trim().to_string(),
                actual: actual_hash,
            });
        }
        Ok(actual_hash)
    }

    async fn verify_binary_async(&self) -> Result<String, LzLabError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.verify_binary())
            .await
            .map_err(|e| LzLabError::ProcessIo(std::io::Error::other(e.to_string())))?
    }

    /// Verifies the binary hash, invokes `lzlab --capabilities`, and enforces the reviewed contract.
    pub async fn probe_capabilities(&self) -> Result<(String, LzLabCapabilities), LzLabError> {
        let binary_sha256 = self.verify_binary_async().await?;
        let mut cmd = self.build_base_command();
        cmd.arg("--capabilities");
        let output = self
            .run_command(
                cmd,
                self.config.self_test_timeout,
                &ArchiveProgressHooks::default(),
                false,
            )
            .await?;
        if !output.status.success() {
            return Err(LzLabError::CommandFailed {
                command: "--capabilities".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let caps: LzLabCapabilities = serde_json::from_str(stdout.trim())
            .map_err(|e| LzLabError::CapabilitiesParse(e.to_string()))?;
        caps.validate_contract()?;
        Ok((binary_sha256, caps))
    }

    /// Runs `lzlab --capabilities` contract verification followed by `lzlab self-test`.
    pub async fn run_self_test(&self) -> Result<LzLabSelfTestReport, LzLabError> {
        let started = Instant::now();
        let (binary_sha256, capabilities) = self.probe_capabilities().await?;
        let mut cmd = self.build_base_command();
        cmd.arg("self-test");
        let output = self
            .run_command(
                cmd,
                self.config.self_test_timeout,
                &ArchiveProgressHooks::default(),
                false,
            )
            .await?;
        if !output.status.success() {
            return Err(LzLabError::CommandFailed {
                command: "self-test".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let stdout_summary = String::from_utf8_lossy(&output.stdout)
            .lines()
            .take(4)
            .collect::<Vec<_>>()
            .join(" | ");
        info!(
            version = %capabilities.version,
            simd = %capabilities.simd_summary(),
            duration_ms,
            "LZLab CLI capabilities and self-test verified"
        );
        Ok(LzLabSelfTestReport {
            binary_sha256,
            capabilities,
            duration_ms,
            stdout_summary,
        })
    }

    /// Generates and audits a detached `.lzf` (`LZRF01`) parity sidecar for an existing sealed
    /// archive (such as an AES-256 encrypted `.7z` file) without altering or decrypting it.
    pub async fn protect_file(
        &self,
        sealed_archive: &Path,
        output_lzf: &Path,
        parity_k: u8,
        archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabSidecarOutcome, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        validate_parity_k(parity_k)?;
        let expected_sha = normalize_sha256_arg(archive_sha256, "archive_sha256")?;
        ensure_regular_input(sealed_archive).await?;
        let (binary_sha256, caps) = self.probe_capabilities().await?;
        let audit_threads = self.audit_threads_for_caps(&caps)?;

        let tmp_lzf = build_temp_lzlab_path(output_lzf, "lzf");
        let _ = tokio::fs::remove_file(&tmp_lzf).await;

        let protect_started = Instant::now();
        hooks.report_phase("protecting");
        let mut cmd = self.build_base_command();
        cmd.arg("protect-file");
        self.push_global_options(&mut cmd, audit_threads);
        cmd.arg(sealed_archive)
            .arg(&tmp_lzf)
            .arg(parity_k.to_string())
            .arg(&expected_sha);
        let output = match self
            .run_command(cmd, self.config.command_timeout, hooks, true)
            .await
        {
            Ok(out) => out,
            Err(err) => {
                remove_file_with_retry(&tmp_lzf).await;
                return Err(err);
            }
        };
        if !output.status.success() {
            remove_file_with_retry(&tmp_lzf).await;
            return Err(LzLabError::CommandFailed {
                command: "protect-file".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let protect_duration_ms =
            u64::try_from(protect_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if hooks.is_cancelled() {
            remove_file_with_retry(&tmp_lzf).await;
            return Err(LzLabError::Cancelled);
        }

        // Immediately audit the newly created sidecar against the sealed archive and SHA-256.
        let audit_started = Instant::now();
        hooks.report_phase("auditing_parity");
        if let Err(err) = self
            .audit_file_verified(
                sealed_archive,
                &tmp_lzf,
                &expected_sha,
                audit_threads,
                hooks,
            )
            .await
        {
            remove_file_with_retry(&tmp_lzf).await;
            return Err(err);
        }
        let audit_duration_ms =
            u64::try_from(audit_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let (sidecar_sha256, sidecar_size_bytes) =
            match hash_file_with_cancel(&tmp_lzf, hooks).await {
                Ok(pair) => pair,
                Err(err) => {
                    remove_file_with_retry(&tmp_lzf).await;
                    return Err(err);
                }
            };
        if sidecar_size_bytes == 0 {
            remove_file_with_retry(&tmp_lzf).await;
            return Err(LzLabError::VerificationFailed(
                "LZLab protect-file produced an empty .lzf sidecar".to_string(),
            ));
        }

        if let Err(err) = atomic_replace_file(&tmp_lzf, output_lzf) {
            remove_file_with_retry(&tmp_lzf).await;
            return Err(err.into());
        }

        debug!(
            archive = %sealed_archive.display(),
            sidecar = %output_lzf.display(),
            parity_k,
            sidecar_size_bytes,
            protect_duration_ms,
            audit_duration_ms,
            "LZLab .lzf parity sidecar created and audited"
        );

        Ok(LzLabSidecarOutcome {
            sidecar_path: output_lzf.to_path_buf(),
            sidecar_size_bytes,
            sidecar_sha256,
            parity_k,
            tool_version: caps.version,
            tool_sha256: binary_sha256,
            protect_duration_ms,
            audit_duration_ms,
        })
    }

    /// Audits an existing sealed archive against its `.lzf` (`LZRF01`) sidecar and expected SHA-256.
    pub async fn audit_file(
        &self,
        sealed_archive: &Path,
        lzf_sidecar: &Path,
        archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), LzLabError> {
        let expected_sha = normalize_sha256_arg(archive_sha256, "archive_sha256")?;
        ensure_regular_input(sealed_archive).await?;
        ensure_regular_input(lzf_sidecar).await?;
        let (_, caps) = self.probe_capabilities().await?;
        let audit_threads = self.audit_threads_for_caps(&caps)?;
        self.audit_file_verified(
            sealed_archive,
            lzf_sidecar,
            &expected_sha,
            audit_threads,
            hooks,
        )
        .await
    }

    async fn audit_file_verified(
        &self,
        sealed_archive: &Path,
        lzf_sidecar: &Path,
        expected_archive_sha256: &str,
        audit_threads: u8,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), LzLabError> {
        let mut cmd = self.build_base_command();
        cmd.arg("audit-file");
        self.push_global_options(&mut cmd, audit_threads);
        cmd.arg(sealed_archive)
            .arg(lzf_sidecar)
            .arg(expected_archive_sha256);
        let output = self
            .run_command_with_stdout_cap(
                cmd,
                self.config.command_timeout,
                hooks,
                false,
                MAX_LZLAB_ASSESS_STDOUT_BYTES,
            )
            .await?;
        if !output.status.success() {
            return Err(LzLabError::CommandFailed {
                command: "audit-file".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Repairs a damaged external archive copy using its `.lzf` (`LZRF01`) sidecar and verifies
    /// the repaired output's SHA-256 independently in Rust before moving it to `output_repaired`.
    pub async fn repair_file(
        &self,
        damaged_archive: &Path,
        lzf_sidecar: &Path,
        output_repaired: &Path,
        expected_archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabRepairOutcome, LzLabError> {
        self.repair_common(
            "repair-file",
            damaged_archive,
            lzf_sidecar,
            output_repaired,
            expected_archive_sha256,
            hooks,
        )
        .await
    }

    /// Runs `lzlab plan` preflight to inspect exact worst-case RAM (`estimated_mib`) and disk
    /// (`extra_disk_bytes`) budgets before packing a `.lzl` + `.lzr` backup.
    pub async fn plan_pack(
        &self,
        profile: LzLabProfile,
        codec: LzLabCodec,
        zstd_level: u8,
        source_bytes: u64,
        parity_k: u8,
        encrypted: bool,
    ) -> Result<LzLabPlanReport, LzLabError> {
        validate_lzlab_codec_and_profile(profile, codec, zstd_level)?;
        validate_parity_k(parity_k)?;
        let (_, caps) = self.probe_capabilities().await?;
        check_pack_capabilities(profile, codec, &caps)?;
        check_encryption(encrypted, &caps)?;
        self.fit_pack_threads(
            &caps,
            profile,
            &codec.cli_token(zstd_level),
            source_bytes,
            parity_k,
            encrypted,
        )
        .await
        .map(|(report, _, _)| report)
    }

    /// Runs read-only `lzlab assess-file` on an external archive + `.lzf` sidecar.
    pub async fn assess_file(
        &self,
        archive: &Path,
        lzf_sidecar: &Path,
        archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabAssessReport, LzLabError> {
        self.assess_common("assess-file", archive, lzf_sidecar, archive_sha256, hooks)
            .await
    }

    /// Runs read-only `lzlab assess` on a `.lzl` archive + `.lzr` sidecar.
    pub async fn assess_archive(
        &self,
        archive_lzl: &Path,
        sidecar_lzr: &Path,
        archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabAssessReport, LzLabError> {
        self.assess_common("assess", archive_lzl, sidecar_lzr, archive_sha256, hooks)
            .await
    }

    async fn assess_common(
        &self,
        subcommand: &str,
        archive: &Path,
        sidecar: &Path,
        archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabAssessReport, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        let expected_sha = normalize_sha256_arg(archive_sha256, "archive_sha256")?;
        ensure_regular_input(archive).await?;
        ensure_regular_input(sidecar).await?;
        let (_, caps) = self.probe_capabilities().await?;
        let audit_threads = self.audit_threads_for_caps(&caps)?;

        let mut cmd = self.build_base_command();
        cmd.arg(subcommand);
        self.push_global_options(&mut cmd, audit_threads);
        cmd.arg(archive).arg(sidecar).arg(&expected_sha);
        let output = self
            .run_command_with_stdout_cap(
                cmd,
                self.config.command_timeout,
                hooks,
                false,
                MAX_LZLAB_ASSESS_STDOUT_BYTES,
            )
            .await?;
        let code = output.status.code();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return Err(LzLabError::CommandFailed {
                command: subcommand.to_string(),
                code,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let raw_val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| LzLabError::CapabilitiesParse(format!("{subcommand} JSON: {e}")))?;
        let mut data_read_errors_count = 0usize;
        let mut parity_read_errors_count = 0usize;
        if let Some(details) = raw_val.get("group_details").and_then(|v| v.as_array()) {
            for item in details {
                if let Some(arr) = item.get("data_read_errors").and_then(|v| v.as_array()) {
                    data_read_errors_count = data_read_errors_count.saturating_add(arr.len());
                }
                if let Some(arr) = item.get("parity_read_errors").and_then(|v| v.as_array()) {
                    parity_read_errors_count = parity_read_errors_count.saturating_add(arr.len());
                }
            }
        }
        Ok(LzLabAssessReport {
            exit_code: code,
            exit_class: classify_lzlab_exit_code(code).to_string(),
            schema: raw_val
                .get("schema")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u32,
            file_sha256: raw_val
                .get("file_sha256")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string),
            file_sha256_ok: raw_val
                .get("file_sha256_ok")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            blocks_ok: raw_val
                .get("blocks_ok")
                .and_then(serde_json::Value::as_bool),
            repairable: raw_val
                .get("repairable")
                .and_then(serde_json::Value::as_bool),
            sidecar_length_ok: raw_val
                .get("sidecar_length_ok")
                .and_then(serde_json::Value::as_bool),
            archive_length_ok: raw_val
                .get("archive_length_ok")
                .and_then(serde_json::Value::as_bool),
            archive_groups_bad: parse_u64_json_array(raw_val.get("archive_groups_bad")),
            sidecar_groups_bad: parse_u64_json_array(raw_val.get("sidecar_groups_bad")),
            data_read_errors_count,
            parity_read_errors_count,
        })
    }

    /// Compresses a single input file into `.lzl` (`LZLAB01`) + paired `.lzr` (`LZLR01`) using
    /// Zstandard `pack-verified` (compatibility wrapper around `pack_verified_with_codec`).
    #[allow(clippy::too_many_arguments)]
    pub async fn pack_verified(
        &self,
        input_file: &Path,
        output_lzl: &Path,
        output_lzr: &Path,
        profile: LzLabProfile,
        zstd_level: u8,
        parity_k: u8,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabPackOutcome, LzLabError> {
        self.pack_verified_with_codec(
            input_file,
            output_lzl,
            output_lzr,
            profile,
            LzLabCodec::Zstd,
            zstd_level,
            parity_k,
            None,
            hooks,
        )
        .await
    }

    /// Compresses a single input file into `.lzl` + paired `.lzr` and verifies the pair
    /// (supporting `Zstd`, `ZstdFast1`, and `Lz4`). With a `password` the archive is encrypted
    /// (`LZLAB02` + `LZLR02`), otherwise it is not (`LZLAB01` + `LZLR01`).
    ///
    /// With more than one thread the backup is hashed here while `pack-protected` packs it, and
    /// `audit` then compares the decoded archive with that hash. With one thread `pack-verified` does
    /// both after the hash is known. Before publishing, the files are hashed independently in Rust and
    /// compared with the hashes LZLab reported (CLI 4), and the archive is opened again.
    #[allow(clippy::too_many_arguments)]
    pub async fn pack_verified_with_codec(
        &self,
        input_file: &Path,
        output_lzl: &Path,
        output_lzr: &Path,
        profile: LzLabProfile,
        codec: LzLabCodec,
        zstd_level: u8,
        parity_k: u8,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabPackOutcome, LzLabError> {
        let packed = self
            .pack_pair(
                input_file, output_lzl, output_lzr, profile, codec, zstd_level, parity_k, password,
                hooks,
            )
            .await;
        self.observe(LzLabStep::Pack, output_lzl, &packed);
        packed
    }

    #[allow(clippy::too_many_arguments)]
    async fn pack_pair(
        &self,
        input_file: &Path,
        output_lzl: &Path,
        output_lzr: &Path,
        profile: LzLabProfile,
        codec: LzLabCodec,
        zstd_level: u8,
        parity_k: u8,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabPackOutcome, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        validate_lzlab_codec_and_profile(profile, codec, zstd_level)?;
        validate_parity_k(parity_k)?;
        let original_size_bytes = ensure_regular_input(input_file).await?;
        let (binary_sha256, caps) = self.probe_capabilities().await?;
        check_pack_capabilities(profile, codec, &caps)?;
        check_password(password, &caps)?;
        self.audit_threads_for_caps(&caps)?;
        if original_size_bytes == 0 {
            return Err(LzLabError::InvalidConfig(
                "LZLab needs a non-empty backup file".to_string(),
            ));
        }

        let tmp_lzl = build_temp_lzlab_path(output_lzl, "lzl");
        let tmp_lzr = build_temp_lzlab_path(output_lzr, "lzr");
        let _ = tokio::fs::remove_file(&tmp_lzl).await;
        let _ = tokio::fs::remove_file(&tmp_lzr).await;

        let codec_token = codec.cli_token(zstd_level);
        let (threads, audit_threads) = self
            .threads_for_pack(
                &caps,
                profile,
                &codec_token,
                original_size_bytes,
                parity_k,
                password.is_some(),
            )
            .await?;
        let job = PackJob {
            source: input_file,
            source_bytes: original_size_bytes,
            lzl: &tmp_lzl,
            lzr: &tmp_lzr,
            profile,
            codec_token: &codec_token,
            parity_k,
            password,
            threads,
            audit_threads,
        };
        let checked = match self.write_checked_pair(&job, &caps, hooks).await {
            Ok(checked) => checked,
            Err(err) => {
                remove_file_with_retry(&tmp_lzl).await;
                remove_file_with_retry(&tmp_lzr).await;
                return Err(err);
            }
        };
        let CheckedPair {
            original_sha256,
            on_disk:
                LzLabPackReceipt {
                    archive_sha256,
                    archive_bytes: archive_size_bytes,
                    sidecar_sha256,
                    sidecar_bytes: sidecar_size_bytes,
                    encrypted,
                },
            pack_duration_ms,
            audit_duration_ms,
            reopen_duration_ms,
        } = checked;

        if let Err(err) = atomic_replace_file(&tmp_lzl, output_lzl) {
            remove_file_with_retry(&tmp_lzl).await;
            remove_file_with_retry(&tmp_lzr).await;
            return Err(err.into());
        }
        if let Err(err) = atomic_replace_file(&tmp_lzr, output_lzr) {
            remove_file_with_retry(&tmp_lzr).await;
            remove_file_with_retry(output_lzl).await;
            return Err(err.into());
        }

        info!(
            archive = %output_lzl.display(),
            sidecar = %output_lzr.display(),
            profile = profile.as_str(),
            codec = codec.as_str(),
            zstd_level,
            parity_k,
            original_size_bytes,
            archive_size_bytes,
            sidecar_size_bytes,
            pack_duration_ms,
            audit_duration_ms,
            reopen_duration_ms,
            "LZLab .lzl + .lzr pair packed and verified"
        );

        Ok(LzLabPackOutcome {
            archive_path: output_lzl.to_path_buf(),
            archive_size_bytes,
            archive_sha256,
            sidecar_path: output_lzr.to_path_buf(),
            sidecar_size_bytes,
            sidecar_sha256,
            original_size_bytes,
            original_sha256,
            profile,
            codec,
            zstd_level,
            parity_k,
            encrypted,
            tool_version: caps.version,
            tool_sha256: binary_sha256,
            pack_duration_ms,
            audit_duration_ms,
            reopen_duration_ms,
        })
    }

    /// Writes the pair of `job` and checks it. The caller removes the files after an error.
    async fn write_checked_pair(
        &self,
        job: &PackJob<'_>,
        caps: &LzLabCapabilities,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<CheckedPair, LzLabError> {
        let has_receipt = caps.reports_pack_receipt();
        // With one thread the server is meant to stay free, so nothing runs side by side.
        let side_by_side = job.threads > 1;
        let (original_sha256, receipt, pack_duration_ms, audit_started);
        if has_receipt && side_by_side {
            hooks.report_phase("compressing");
            let pack_started = Instant::now();
            let stop = StopOnDrop::default();
            let write = async {
                let written = self
                    .write_pair(job, caps, "pack-protected", None, hooks)
                    .await;
                if written.is_err() {
                    stop.stop();
                }
                written
            };
            // A failed hash does not end LZLab early, because it leaves a temporary file behind if
            // it is killed.
            let (sha256, written) = tokio::join!(hash_source(job, hooks, &stop), write);
            // The error of LZLab comes first: it is the reason why the hash was stopped.
            let written = LzLabPackReceipt::parse(&written?)?;
            let sha256 = sha256?;
            pack_duration_ms = elapsed_ms(pack_started);

            // `audit` reads the pair back, checks every sector and all repair data, decodes every
            // block and compares the content with the hash that was taken here.
            audit_started = Instant::now();
            hooks.report_phase("verifying");
            let report = self
                .audit_archive_verified(
                    job.lzl,
                    job.lzr,
                    &sha256,
                    job.audit_threads,
                    job.password,
                    hooks,
                )
                .await?;
            check_audit_report(&report, &written)?;
            (original_sha256, receipt) = (sha256, Some(written));
        } else {
            hooks.report_phase("hashing_source");
            let sha256 = hash_source(job, hooks, &StopOnDrop::default()).await?;
            hooks.report_phase("compressing_and_verifying");
            let pack_started = Instant::now();
            // `pack-verified` does the same checks as `audit` before it publishes the files.
            let written = self
                .write_pair(job, caps, "pack-verified", Some(&sha256), hooks)
                .await?;
            pack_duration_ms = elapsed_ms(pack_started);

            audit_started = Instant::now();
            hooks.report_phase("verifying");
            // CLI 4 prints the hashes of the pair it verified. Older programs do not have to report
            // them, so they run a separate audit.
            receipt = if has_receipt {
                Some(LzLabPackReceipt::parse_verified(&written)?)
            } else {
                self.audit_archive_verified(
                    job.lzl,
                    job.lzr,
                    &sha256,
                    job.audit_threads,
                    None,
                    hooks,
                )
                .await?;
                None
            };
            original_sha256 = sha256;
        }

        // Comparing the reported hashes with our own binds the result of LZLab to these files.
        let hash_pair = async {
            let stop = StopOnDrop::default();
            let hash = async |path: &Path| {
                let result = hash_file_until(path, hooks, &stop).await;
                if result.is_err() {
                    stop.stop();
                }
                result
            };
            let (archive, sidecar) = (hash(job.lzl), hash(job.lzr));
            let ((archive_sha256, archive_bytes), (sidecar_sha256, sidecar_bytes)) = if side_by_side
            {
                // Waits for both, so that no thread still reads a file that is removed next.
                match tokio::join!(archive, sidecar) {
                    // The second error may only say that this one was stopped.
                    (Err(LzLabError::Cancelled), Err(err)) => return Err(err),
                    (archive, sidecar) => (archive?, sidecar?),
                }
            } else {
                (archive.await?, sidecar.await?)
            };
            let on_disk = LzLabPackReceipt {
                archive_sha256,
                archive_bytes,
                sidecar_sha256,
                sidecar_bytes,
                encrypted: job.password.is_some(),
            };
            check_pair_on_disk(&on_disk, receipt.as_ref())?;
            Ok::<_, LzLabError>((on_disk, Instant::now()))
        };
        // The checks above come from the run that wrote the pair, or need its repair data. A restore
        // starts from nothing but the file and the password, so the archive is opened once more in
        // the same way.
        let reopen = async {
            match &receipt {
                Some(packed) => self.compare_with_source(job, caps, packed, hooks).await,
                None => Ok(()),
            }
        };
        let (on_disk, hashed_at) = if side_by_side {
            // Both run to their end, because LZLab leaves a temporary file behind if it is killed.
            let (hashed, reopened) = tokio::join!(hash_pair, reopen);
            let hashed = hashed?;
            reopened?;
            hashed
        } else {
            let hashed = hash_pair.await?;
            reopen.await?;
            hashed
        };
        Ok(CheckedPair {
            original_sha256,
            on_disk,
            pack_duration_ms,
            audit_duration_ms: elapsed_ms(audit_started),
            reopen_duration_ms: elapsed_ms(hashed_at),
        })
    }

    /// Runs `pack-protected`, or `pack-verified` with the hash of the source, and returns its output.
    async fn write_pair(
        &self,
        job: &PackJob<'_>,
        caps: &LzLabCapabilities,
        command: &str,
        source_sha256: Option<&str>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<String, LzLabError> {
        let mut cmd = self.build_base_command();
        cmd.arg(command);
        if job.password.is_some() {
            cmd.arg("--passphrase-stdin")
                .arg("--cipher")
                .arg(caps.archive_cipher());
        }
        self.push_global_options(&mut cmd, job.audit_threads);
        cmd.arg(job.profile.as_str())
            .arg(job.codec_token)
            .arg(job.threads.to_string())
            .arg(job.source)
            .arg(job.lzl)
            .arg(job.lzr)
            .arg(job.parity_k.to_string())
            .args(source_sha256);
        let output = self
            .run_command_with_password(
                cmd,
                job.password,
                self.config.command_timeout,
                hooks,
                true,
                MAX_LZLAB_STDOUT_BYTES,
            )
            .await?;
        if !output.status.success() {
            return Err(LzLabError::CommandFailed {
                command: command.to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Opens a new archive in processes of their own and compares what comes out with the original
    /// file: small backups completely, large ones in parts spread over the whole file.
    async fn compare_with_source(
        &self,
        job: &PackJob<'_>,
        caps: &LzLabCapabilities,
        packed: &LzLabPackReceipt,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), LzLabError> {
        // Each part is a process with its own working set, so a memory limit allows only one.
        let at_once = if self.config.max_memory_mib.is_some() {
            1
        } else {
            usize::from(job.threads)
        };
        let has_failed = &AtomicBool::new(false);
        futures_util::stream::iter(reopened_ranges(job.source_bytes, &packed.archive_sha256))
            .map(|(offset, length)| async move {
                // One error decides already, for example a full disk: start no further part.
                if has_failed.load(Ordering::Acquire) {
                    return Ok(());
                }
                let part = build_temp_lzlab_path(job.lzl, "part");
                let result = self
                    .compare_range(
                        caps,
                        job.lzl,
                        job.source,
                        &part,
                        offset,
                        length,
                        job.password,
                        hooks,
                    )
                    .await;
                remove_file_with_retry(&part).await;
                if result.is_err() {
                    has_failed.store(true, Ordering::Release);
                }
                result
            })
            .buffered(at_once)
            // An error does not stop the parts that run already, because a killed LZLab leaves a
            // temporary file behind.
            .fold(Ok(()), |first, result| async { first.and(result) })
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn compare_range(
        &self,
        caps: &LzLabCapabilities,
        archive_lzl: &Path,
        source: &Path,
        part: &Path,
        offset: u64,
        length: u64,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), LzLabError> {
        let audit_threads = self.audit_threads_for_caps(caps)?;
        let decode_threads = self.check_decode_threads_for_caps(caps)?;
        let mut cmd = self.build_base_command();
        cmd.arg("unpack-range");
        if password.is_some() {
            cmd.arg("--passphrase-stdin");
        }
        self.push_global_options_before_separator(&mut cmd, audit_threads);
        if let Some(threads) = decode_threads {
            cmd.arg("--decode-threads").arg(threads.to_string());
        }
        cmd.arg("--")
            .arg(archive_lzl)
            .arg(part)
            .arg(offset.to_string())
            .arg(length.to_string());
        let output = self
            .run_command_with_password(
                cmd,
                password,
                self.config.command_timeout,
                hooks,
                true,
                MAX_LZLAB_STDOUT_BYTES,
            )
            .await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            // The password is the one that just encrypted the archive, so any refusal of the data
            // means that a restore would fail too.
            if output.status.code() == Some(4) {
                return Err(LzLabError::VerificationFailed(format!(
                    "the new archive cannot be opened again: {stderr}; check memory and staging disk and run the backup again"
                )));
            }
            return Err(LzLabError::CommandFailed {
                command: "unpack-range".to_string(),
                code: output.status.code(),
                stderr,
            });
        }
        let (source, part) = (source.to_path_buf(), part.to_path_buf());
        let is_same =
            tokio::task::spawn_blocking(move || is_same_range(&source, offset, &part, length))
                .await
                .map_err(|e| LzLabError::ProcessIo(std::io::Error::other(e.to_string())))??;
        if is_same {
            Ok(())
        } else {
            Err(LzLabError::VerificationFailed(format!(
                "the new archive returns other data than the backup file in bytes {offset} to {}; check memory and staging disk and run the backup again",
                offset + length
            )))
        }
    }

    /// Audits an `.lzl` archive together with its paired `.lzr` recovery file against `source_sha256`.
    pub async fn audit_archive(
        &self,
        archive_lzl: &Path,
        sidecar_lzr: &Path,
        source_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), LzLabError> {
        let expected_sha = normalize_sha256_arg(source_sha256, "source_sha256")?;
        ensure_regular_input(archive_lzl).await?;
        ensure_regular_input(sidecar_lzr).await?;
        let (_, caps) = self.probe_capabilities().await?;
        let audit_threads = self.audit_threads_for_caps(&caps)?;
        self.audit_archive_verified(
            archive_lzl,
            sidecar_lzr,
            &expected_sha,
            audit_threads,
            None,
            hooks,
        )
        .await
        .map(|_| ())
    }

    /// Streams a known-length payload directly into `lzlab pack-stream` (`0.7.5+`) without
    /// spooling an intermediate plaintext copy on disk, verifies exact byte length and SHA-256
    /// independently in Rust, and atomically publishes `output_lzl` (plus optional `.lzr` parity).
    /// Note: Keep single-file SQL backups on `pack_verified_with_codec`; use `pack_stream_verified`
    /// for known-length archive/tar streams.
    #[allow(clippy::too_many_arguments)]
    pub async fn pack_stream_verified<R>(
        &self,
        reader: R,
        source_bytes: u64,
        expected_source_sha256: Option<&str>,
        output_lzl: &Path,
        output_lzr: Option<(&Path, u8)>,
        profile: LzLabProfile,
        codec: LzLabCodec,
        zstd_level: u8,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabStreamPackOutcome, LzLabError>
    where
        R: AsyncRead + Unpin,
    {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        if source_bytes == 0 {
            return Err(LzLabError::InvalidConfig(
                "LZLab pack-stream requires source_bytes > 0".to_string(),
            ));
        }
        validate_lzlab_codec_and_profile(profile, codec, zstd_level)?;
        if let Some((_, k)) = output_lzr {
            validate_parity_k(k)?;
        }
        let expected_sha = expected_source_sha256
            .map(|raw| normalize_sha256_arg(raw, "expected_source_sha256"))
            .transpose()?;
        let (binary_sha256, caps) = self.probe_capabilities().await?;
        if !caps.supports_pack_stream() {
            return Err(LzLabError::ContractMismatch(format!(
                "LZLab v{} does not advertise pack_stream=true (requires LZLab 0.7.5+)",
                caps.version
            )));
        }
        check_pack_capabilities(profile, codec, &caps)?;
        self.audit_threads_for_caps(&caps)?;

        if let Some(parent) = output_lzl.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        if let Some((lzr_path, _)) = output_lzr
            && let Some(parent) = lzr_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let tmp_lzl = build_temp_lzlab_path(output_lzl, "lzl");
        let _ = tokio::fs::remove_file(&tmp_lzl).await;
        let tmp_lzr = output_lzr.map(|(p, _)| build_temp_lzlab_path(p, "lzr"));
        if let Some(ref p) = tmp_lzr {
            let _ = tokio::fs::remove_file(p).await;
        }

        let codec_token = codec.cli_token(zstd_level);
        // Without repair data less memory is needed, so the default K is a safe upper bound.
        let plan_k = output_lzr.map_or(LZLAB_DEFAULT_PARITY_K, |(_, k)| k);
        let (threads, audit_threads) = self
            .threads_for_pack(&caps, profile, &codec_token, source_bytes, plan_k, false)
            .await?;
        let started = Instant::now();
        hooks.report_phase("compressing");
        let mut cmd = self.build_base_command();
        cmd.stdin(Stdio::piped());
        cmd.arg("pack-stream");
        self.push_global_options_before_separator(&mut cmd, audit_threads);
        if let Some(ref hash) = expected_sha {
            cmd.arg("--source-sha256").arg(hash);
        }
        cmd.arg("--")
            .arg(profile.as_str())
            .arg(&codec_token)
            .arg(threads.to_string())
            .arg(&tmp_lzl)
            .arg(source_bytes.to_string());
        if let (Some(tmp_sidecar), Some((_, k))) = (tmp_lzr.as_ref(), output_lzr) {
            cmd.arg(tmp_sidecar).arg(k.to_string());
        }

        let stream_res = self
            .run_streaming_command(
                cmd,
                reader,
                source_bytes,
                self.config.command_timeout,
                hooks,
                true,
            )
            .await;
        let (output, actual_source_sha256, streamed_bytes) = match stream_res {
            Ok(triple) => triple,
            Err(err) => {
                remove_file_with_retry(&tmp_lzl).await;
                if let Some(ref p) = tmp_lzr {
                    remove_file_with_retry(p).await;
                }
                return Err(err);
            }
        };

        if !output.status.success() {
            remove_file_with_retry(&tmp_lzl).await;
            if let Some(ref p) = tmp_lzr {
                remove_file_with_retry(p).await;
            }
            return Err(LzLabError::CommandFailed {
                command: "pack-stream".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        if streamed_bytes != source_bytes {
            remove_file_with_retry(&tmp_lzl).await;
            if let Some(ref p) = tmp_lzr {
                remove_file_with_retry(p).await;
            }
            return Err(LzLabError::VerificationFailed(format!(
                "pack-stream source length mismatch: declared {source_bytes} B, streamed {streamed_bytes} B"
            )));
        }
        if let Some(ref exp) = expected_sha
            && !actual_source_sha256.eq_ignore_ascii_case(exp)
        {
            remove_file_with_retry(&tmp_lzl).await;
            if let Some(ref p) = tmp_lzr {
                remove_file_with_retry(p).await;
            }
            return Err(LzLabError::VerificationFailed(format!(
                "pack-stream source SHA-256 mismatch: expected {exp}, streamed {actual_source_sha256}"
            )));
        }

        let stdout_txt = String::from_utf8_lossy(&output.stdout);
        let expected_sha_token = format!("source_sha256={actual_source_sha256}");
        let has_verified_marker = stdout_txt.contains("verified_archive=true")
            && stdout_txt.contains(&expected_sha_token)
            && (output_lzr.is_none() || stdout_txt.contains("verified_pair=true"));
        if !has_verified_marker {
            remove_file_with_retry(&tmp_lzl).await;
            if let Some(ref p) = tmp_lzr {
                remove_file_with_retry(p).await;
            }
            return Err(LzLabError::VerificationFailed(format!(
                "LZLab pack-stream did not report verified archive/source hash confirmation: {}",
                stdout_txt.trim()
            )));
        }

        let (archive_sha256, archive_size_bytes) =
            match hash_file_with_cancel(&tmp_lzl, hooks).await {
                Ok(pair) => pair,
                Err(err) => {
                    remove_file_with_retry(&tmp_lzl).await;
                    if let Some(ref p) = tmp_lzr {
                        remove_file_with_retry(p).await;
                    }
                    return Err(err);
                }
            };
        if archive_size_bytes == 0 {
            remove_file_with_retry(&tmp_lzl).await;
            if let Some(ref p) = tmp_lzr {
                remove_file_with_retry(p).await;
            }
            return Err(LzLabError::VerificationFailed(
                "LZLab pack-stream produced an empty .lzl archive".to_string(),
            ));
        }

        let mut sidecar_hash_and_size = None;
        if let Some(ref p) = tmp_lzr {
            let (sc_sha, sc_size) = match hash_file_with_cancel(p, hooks).await {
                Ok(pair) => pair,
                Err(err) => {
                    remove_file_with_retry(&tmp_lzl).await;
                    remove_file_with_retry(p).await;
                    return Err(err);
                }
            };
            if sc_size == 0 {
                remove_file_with_retry(&tmp_lzl).await;
                remove_file_with_retry(p).await;
                return Err(LzLabError::VerificationFailed(
                    "LZLab pack-stream produced an empty .lzr sidecar".to_string(),
                ));
            }
            sidecar_hash_and_size = Some((sc_sha, sc_size));
        }

        if let (Some(tmp_p), Some((dst_p, _))) = (tmp_lzr.as_ref(), output_lzr)
            && let Err(err) = atomic_replace_file(tmp_p, dst_p)
        {
            remove_file_with_retry(&tmp_lzl).await;
            remove_file_with_retry(tmp_p).await;
            return Err(err.into());
        }
        if let Err(err) = atomic_replace_file(&tmp_lzl, output_lzl) {
            remove_file_with_retry(&tmp_lzl).await;
            if let Some((dst_p, _)) = output_lzr {
                remove_file_with_retry(dst_p).await;
            }
            return Err(err.into());
        }
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(LzLabStreamPackOutcome {
            archive_path: output_lzl.to_path_buf(),
            archive_size_bytes,
            archive_sha256,
            sidecar_path: output_lzr.map(|(p, _)| p.to_path_buf()),
            sidecar_size_bytes: sidecar_hash_and_size.as_ref().map(|(_, s)| *s),
            sidecar_sha256: sidecar_hash_and_size.map(|(h, _)| h),
            original_size_bytes: source_bytes,
            original_sha256: actual_source_sha256,
            profile,
            codec,
            zstd_level,
            parity_k: output_lzr.map(|(_, k)| k),
            tool_version: caps.version,
            tool_sha256: binary_sha256,
            duration_ms,
        })
    }

    /// Runs opt-in `lzlab recommend` calibration (`0.7.3+`, resource tuning `--tune-resources` on `0.7.5+`)
    /// using an automatically cleaned private `0o700` scratch directory inside `scratch_parent`.
    /// IMPORTANT: `recommend` measures a bounded sample only — never mutates backup defaults or publishes samples.
    pub async fn recommend(
        &self,
        input_file: &Path,
        scratch_parent: &Path,
        opts: &LzLabRecommendOptions,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabRecommendReport, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        let source_bytes = ensure_regular_input(input_file).await?;
        if source_bytes == 0 {
            return Err(LzLabError::InvalidConfig(
                "LZLab recommend requires a non-empty input file".to_string(),
            ));
        }
        validate_parity_k(opts.parity_k)?;
        if !(LZLAB_MIN_RECOMMEND_BLOCKS..=LZLAB_MAX_RECOMMEND_BLOCKS).contains(&opts.sample_blocks)
        {
            return Err(LzLabError::InvalidConfig(format!(
                "LZLab recommend sample_blocks ({}) must be within {LZLAB_MIN_RECOMMEND_BLOCKS}..={LZLAB_MAX_RECOMMEND_BLOCKS}",
                opts.sample_blocks
            )));
        }
        let threads = opts.threads.unwrap_or_else(|| self.pack_threads());
        if !(1..=16).contains(&threads) {
            return Err(LzLabError::InvalidConfig(format!(
                "LZLab recommend threads ({threads}) must be within 1..=16"
            )));
        }
        let (_, caps) = self.probe_capabilities().await?;
        if !caps.supports_recommend() {
            return Err(LzLabError::ContractMismatch(format!(
                "LZLab v{} does not advertise recommend support (requires LZLab 0.7.3+)",
                caps.version
            )));
        }
        if opts.include_lz4 && !caps.supports_lz4() {
            return Err(LzLabError::ContractMismatch(
                "LZLab recommend --include-lz4 requires LZ4 methods [0, 6, 7, 8]".to_string(),
            ));
        }
        if opts.tune_resources && !caps.supports_tune_resources() {
            return Err(LzLabError::ContractMismatch(format!(
                "LZLab v{} does not advertise tune_resources=true (requires LZLab 0.7.5+)",
                caps.version
            )));
        }
        let audit_threads = self.audit_threads_for_caps(&caps)?;

        let scratch_guard = create_private_scratch_dir(scratch_parent)?;
        let mut cmd = self.build_base_command();
        cmd.arg("recommend");
        self.push_global_options_before_separator(&mut cmd, audit_threads);
        if opts.include_lz4 {
            cmd.arg("--include-lz4");
        }
        if opts.tune_resources {
            cmd.arg("--tune-resources");
        }
        cmd.arg("--")
            .arg(input_file)
            .arg(&scratch_guard.0)
            .arg(threads.to_string())
            .arg(opts.parity_k.to_string())
            .arg(opts.upload_mbps.to_string())
            .arg(opts.sample_blocks.to_string());

        let output = self
            .run_command_with_stdout_cap(
                cmd,
                self.config.command_timeout,
                hooks,
                true,
                MAX_LZLAB_ASSESS_STDOUT_BYTES,
            )
            .await?;
        drop(scratch_guard);
        if !output.status.success() {
            return Err(LzLabError::CommandFailed {
                command: "recommend".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str::<LzLabRecommendReport>(stdout.trim())
            .map_err(|e| LzLabError::CapabilitiesParse(format!("recommend JSON: {e}")))
    }

    async fn audit_archive_verified(
        &self,
        archive_lzl: &Path,
        sidecar_lzr: &Path,
        expected_source_sha256: &str,
        audit_threads: u8,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<String, LzLabError> {
        let mut cmd = self.build_base_command();
        cmd.arg("audit");
        if password.is_some() {
            cmd.arg("--passphrase-stdin");
        }
        self.push_global_options_before_separator(&mut cmd, audit_threads);
        // LZLab 0.7.2 (CLI 3) parses all options before `--` and treats everything after `--` as positional.
        cmd.arg("--source-sha256")
            .arg(expected_source_sha256)
            .arg("--")
            .arg(archive_lzl)
            .arg(sidecar_lzr);
        let output = self
            .run_command_with_password(
                cmd,
                password,
                self.config.command_timeout,
                hooks,
                false,
                MAX_LZLAB_ASSESS_STDOUT_BYTES,
            )
            .await?;
        if !output.status.success() {
            return Err(LzLabError::CommandFailed {
                command: "audit".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Unpacks an `.lzl` (`LZLAB01`) archive via `unpack-verified` and independently verifies
    /// exact byte length and SHA-256 in Rust before atomically publishing `output_file`.
    pub async fn unpack_verified(
        &self,
        archive_lzl: &Path,
        output_file: &Path,
        expected_source_bytes: u64,
        expected_source_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabUnpackOutcome, LzLabError> {
        self.unpack_verified_for_codec(
            archive_lzl,
            output_file,
            expected_source_bytes,
            expected_source_sha256,
            None,
            hooks,
        )
        .await
    }

    /// Codec-aware `unpack-verified`: compatibility wrapper around `unpack_verified_for_variant`.
    pub async fn unpack_verified_for_codec(
        &self,
        archive_lzl: &Path,
        output_file: &Path,
        expected_source_bytes: u64,
        expected_source_sha256: &str,
        expected_codec: Option<LzLabCodec>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabUnpackOutcome, LzLabError> {
        let variant = expected_codec.map(|codec| LzLabArchiveVariant {
            profile: LzLabProfile::Compact,
            codec,
        });
        self.unpack_verified_for_variant(
            archive_lzl,
            output_file,
            expected_source_bytes,
            expected_source_sha256,
            variant,
            None,
            hooks,
        )
        .await
    }

    /// Variant-aware `unpack-verified` (`0.7.2`–`0.7.5`): validates LZ4 block decode methods for
    /// both explicit `Lz4` AND `0.7.5+` `Hybrid` archives, and passes `--decode-threads <n>` when
    /// configured on `0.7.5+` binaries. An encrypted archive needs its `password`; an unencrypted one
    /// is rejected when a `password` is given, so a swapped archive cannot pass for the real one.
    #[allow(clippy::too_many_arguments)]
    pub async fn unpack_verified_for_variant(
        &self,
        archive_lzl: &Path,
        output_file: &Path,
        expected_source_bytes: u64,
        expected_source_sha256: &str,
        expected_variant: Option<LzLabArchiveVariant>,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabUnpackOutcome, LzLabError> {
        let unpacked = self
            .unpack_checked(
                archive_lzl,
                output_file,
                expected_source_bytes,
                expected_source_sha256,
                expected_variant,
                password,
                hooks,
            )
            .await;
        self.observe(LzLabStep::Unpack, archive_lzl, &unpacked);
        unpacked
    }

    #[allow(clippy::too_many_arguments)]
    async fn unpack_checked(
        &self,
        archive_lzl: &Path,
        output_file: &Path,
        expected_source_bytes: u64,
        expected_source_sha256: &str,
        expected_variant: Option<LzLabArchiveVariant>,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabUnpackOutcome, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        if expected_source_bytes == 0 {
            return Err(LzLabError::InvalidConfig(
                "expected_source_bytes must be > 0".to_string(),
            ));
        }
        let expected_sha = normalize_sha256_arg(expected_source_sha256, "expected_source_sha256")?;
        ensure_regular_input(archive_lzl).await?;
        let (_, caps) = self.probe_capabilities().await?;
        if expected_variant.is_some_and(LzLabArchiveVariant::requires_lz4_methods)
            && !caps.supports_lz4()
        {
            return Err(LzLabError::ContractMismatch(
                "Backup uses LZ4 or Hybrid (.lzl) blocks; LZLab binary lacks required LZ4 methods [0, 6, 7, 8]"
                    .to_string(),
            ));
        }
        if expected_variant.is_some_and(|v| v.profile == LzLabProfile::Utf16)
            && !caps.supports_utf16()
        {
            return Err(LzLabError::ContractMismatch(format!(
                "this backup uses the 'utf16' profile and needs LZLab 0.9.0+ to unpack (found v{}); use the LZLab program that ships with DB2WORM",
                caps.version
            )));
        }
        check_password(password, &caps)?;
        let audit_threads = self.audit_threads_for_caps(&caps)?;
        let decode_threads = self.check_decode_threads_for_caps(&caps)?;

        create_parent_dir(output_file).await?;
        let tmp_out = build_temp_lzlab_path(output_file, "unpacked");
        let _ = tokio::fs::remove_file(&tmp_out).await;

        let started = Instant::now();
        hooks.report_phase("extracting");
        let mut cmd = self.build_base_command();
        cmd.arg("unpack-verified");
        if password.is_some() {
            cmd.arg("--passphrase-stdin");
        }
        self.push_global_options_before_separator(&mut cmd, audit_threads);
        if let Some(dt) = decode_threads {
            cmd.arg("--decode-threads").arg(dt.to_string());
        }
        cmd.arg("--")
            .arg(archive_lzl)
            .arg(&tmp_out)
            .arg(expected_source_bytes.to_string())
            .arg(&expected_sha);
        let output = match self
            .run_command_with_password(
                cmd,
                password,
                self.config.command_timeout,
                hooks,
                true,
                MAX_LZLAB_STDOUT_BYTES,
            )
            .await
        {
            Ok(out) => out,
            Err(err) => {
                remove_file_with_retry(&tmp_out).await;
                return Err(err);
            }
        };
        if !output.status.success() {
            remove_file_with_retry(&tmp_out).await;
            if password.is_some()
                && output.status.code() == Some(4)
                && String::from_utf8_lossy(&output.stderr)
                    .contains("authentication or decryption failed")
            {
                return Err(LzLabError::DecryptionFailed);
            }
            return Err(LzLabError::CommandFailed {
                command: "unpack-verified".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let (actual_sha256, actual_size_bytes) = match hash_file_with_cancel(&tmp_out, hooks).await
        {
            Ok(pair) => pair,
            Err(err) => {
                remove_file_with_retry(&tmp_out).await;
                return Err(err);
            }
        };
        if actual_size_bytes != expected_source_bytes
            || !actual_sha256.eq_ignore_ascii_case(&expected_sha)
        {
            remove_file_with_retry(&tmp_out).await;
            return Err(LzLabError::VerificationFailed(format!(
                "unpacked output mismatch: expected {expected_source_bytes} B / {expected_sha}, got {actual_size_bytes} B / {actual_sha256}"
            )));
        }

        if let Err(err) = atomic_replace_file(&tmp_out, output_file) {
            remove_file_with_retry(&tmp_out).await;
            return Err(err.into());
        }
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(LzLabUnpackOutcome {
            output_path: output_file.to_path_buf(),
            output_size_bytes: actual_size_bytes,
            output_sha256: actual_sha256,
            duration_ms,
        })
    }

    /// Repairs a damaged `.lzl` archive using its paired `.lzr` (`LZLR01`) recovery file and
    /// verifies the repaired archive's SHA-256 independently in Rust.
    /// Note: LZLab `repair` takes **ARCHIVE_SHA256** (the SHA-256 of the `.lzl` container).
    pub async fn repair_archive(
        &self,
        damaged_lzl: &Path,
        sidecar_lzr: &Path,
        output_fixed_lzl: &Path,
        expected_archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabRepairOutcome, LzLabError> {
        self.repair_common(
            "repair",
            damaged_lzl,
            sidecar_lzr,
            output_fixed_lzl,
            expected_archive_sha256,
            hooks,
        )
        .await
    }

    /// Manual forensic salvage of intact blocks from a damaged `.lzl` + `.lzr` pair.
    /// IMPORTANT: A partial salvage (`complete == false`) MUST NEVER be released as a database restore.
    pub async fn salvage_archive(
        &self,
        damaged_lzl: &Path,
        sidecar_lzr: &Path,
        new_output_dir: &Path,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabSalvageReport, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        ensure_regular_input(damaged_lzl).await?;
        ensure_regular_input(sidecar_lzr).await?;
        if tokio::fs::try_exists(new_output_dir).await? {
            return Err(LzLabError::OutputAlreadyExists(
                new_output_dir.display().to_string(),
            ));
        }
        let (_, caps) = self.probe_capabilities().await?;
        let audit_threads = self.audit_threads_for_caps(&caps)?;

        let mut cmd = self.build_base_command();
        cmd.arg("salvage");
        self.push_global_options(&mut cmd, audit_threads);
        cmd.arg(damaged_lzl).arg(sidecar_lzr).arg(new_output_dir);
        let output = self
            .run_command(cmd, self.config.command_timeout, hooks, true)
            .await?;
        Ok(LzLabSalvageReport {
            output_dir: new_output_dir.to_path_buf(),
            exit_code: output.status.code(),
            complete: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }

    async fn repair_common(
        &self,
        subcommand: &str,
        damaged_archive: &Path,
        sidecar: &Path,
        output_repaired: &Path,
        expected_archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabRepairOutcome, LzLabError> {
        let repaired = self
            .repair_checked(
                subcommand,
                damaged_archive,
                sidecar,
                output_repaired,
                expected_archive_sha256,
                hooks,
            )
            .await;
        self.observe(LzLabStep::Repair, damaged_archive, &repaired);
        repaired
    }

    async fn repair_checked(
        &self,
        subcommand: &str,
        damaged_archive: &Path,
        sidecar: &Path,
        output_repaired: &Path,
        expected_archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabRepairOutcome, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        let expected_sha =
            normalize_sha256_arg(expected_archive_sha256, "expected_archive_sha256")?;
        ensure_regular_input(damaged_archive).await?;
        ensure_regular_input(sidecar).await?;
        let (_, caps) = self.probe_capabilities().await?;
        let audit_threads = self.audit_threads_for_caps(&caps)?;

        create_parent_dir(output_repaired).await?;
        let tmp_repaired = build_temp_lzlab_path(output_repaired, "repaired");
        let _ = tokio::fs::remove_file(&tmp_repaired).await;

        let started = Instant::now();
        hooks.report_phase("repairing");
        let mut cmd = self.build_base_command();
        cmd.arg(subcommand);
        self.push_global_options_before_separator(&mut cmd, audit_threads);
        if subcommand == "repair" {
            // CLI 3 (0.7.2) requires explicit `--archive-sha256 HASH` BEFORE `--` (never `--allow-unbound`),
            // with all paths strictly positional after `--`.
            cmd.arg("--archive-sha256")
                .arg(&expected_sha)
                .arg("--")
                .arg(damaged_archive)
                .arg(sidecar)
                .arg(&tmp_repaired);
        } else {
            cmd.arg("--")
                .arg(damaged_archive)
                .arg(sidecar)
                .arg(&tmp_repaired)
                .arg(&expected_sha);
        }
        let output = match self
            .run_command(cmd, self.config.command_timeout, hooks, true)
            .await
        {
            Ok(out) => out,
            Err(err) => {
                remove_file_with_retry(&tmp_repaired).await;
                return Err(err);
            }
        };
        if !output.status.success() {
            remove_file_with_retry(&tmp_repaired).await;
            return Err(LzLabError::CommandFailed {
                command: subcommand.to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let (actual_sha256, repaired_size_bytes) =
            match hash_file_with_cancel(&tmp_repaired, hooks).await {
                Ok(pair) => pair,
                Err(err) => {
                    remove_file_with_retry(&tmp_repaired).await;
                    return Err(err);
                }
            };
        if !actual_sha256.eq_ignore_ascii_case(&expected_sha) {
            remove_file_with_retry(&tmp_repaired).await;
            return Err(LzLabError::VerificationFailed(format!(
                "repaired file SHA-256 mismatch: expected {expected_sha}, got {actual_sha256}"
            )));
        }

        if let Err(err) = atomic_replace_file(&tmp_repaired, output_repaired) {
            remove_file_with_retry(&tmp_repaired).await;
            return Err(err.into());
        }
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(LzLabRepairOutcome {
            repaired_path: output_repaired.to_path_buf(),
            repaired_size_bytes,
            repaired_sha256: actual_sha256,
            duration_ms,
        })
    }

    /// Compression threads: the configured count or the automatic one.
    fn pack_threads(&self) -> u8 {
        self.config
            .max_threads
            .unwrap_or_else(recommended_auto_threads)
    }

    /// Automatic verification threads: as many as for packing, up to the limit of the program and of
    /// the setting. LZLab 0.9.6 takes up to 16, but more than 6 only cost memory and CPU time.
    fn auto_audit_threads(&self, caps: &LzLabCapabilities) -> u8 {
        self.pack_threads()
            .min(caps.effective_max_audit_threads())
            .min(LZLAB_MAX_AUDIT_THREADS)
    }

    /// Verification threads for this program: the configured count (rejected if the program cannot
    /// use it) or as many as for packing. With a memory limit the automatic count is 1, the smallest
    /// working set; [`Self::fit_pack_threads`] raises it where `lzlab plan` can prove that more fits.
    fn audit_threads_for_caps(&self, caps: &LzLabCapabilities) -> Result<u8, LzLabError> {
        let max = caps.effective_max_audit_threads();
        match self.config.audit_threads {
            Some(t) if t > max => Err(LzLabError::ContractMismatch(format!(
                "Configured lzlab.audit_threads={t} exceeds binary max_audit_threads={max} (LZLab v{}; upgrade to 0.7.4+ or lower audit_threads)",
                caps.version
            ))),
            Some(t) => Ok(t),
            None if self.config.max_memory_mib.is_some() => Ok(1),
            None => Ok(self.auto_audit_threads(caps)),
        }
    }

    /// Runs `lzlab plan` and returns the report with the `(pack, audit)` thread counts it is valid for.
    ///
    /// With a memory limit, automatic counts are lowered one at a time until the plan fits.
    /// Configured counts are never changed.
    async fn fit_pack_threads(
        &self,
        caps: &LzLabCapabilities,
        profile: LzLabProfile,
        codec_token: &str,
        source_bytes: u64,
        parity_k: u8,
        encrypted: bool,
    ) -> Result<(LzLabPlanReport, u8, u8), LzLabError> {
        let mut pack = self.pack_threads();
        let mut audit = self.audit_threads_for_caps(caps)?;
        if self.config.audit_threads.is_none() {
            audit = self.auto_audit_threads(caps);
        }
        loop {
            let mut cmd = self.build_base_command();
            cmd.arg("plan");
            if encrypted {
                cmd.arg("--encrypted");
            }
            self.push_global_options(&mut cmd, audit);
            cmd.arg(profile.as_str())
                .arg(codec_token)
                .arg(pack.to_string())
                .arg(source_bytes.to_string())
                .arg(parity_k.to_string());
            let output = self
                .run_command(
                    cmd,
                    self.config.self_test_timeout,
                    &ArchiveProgressHooks::default(),
                    false,
                )
                .await?;
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let report = serde_json::from_str::<LzLabPlanReport>(stdout.trim())
                    .map_err(|e| LzLabError::CapabilitiesParse(format!("plan JSON: {e}")))?;
                return Ok((report, pack, audit));
            }
            let code = output.status.code();
            let lower_audit = self.config.audit_threads.is_none() && audit > 1;
            let lower_pack = self.config.max_threads.is_none() && pack > 1;
            if code != Some(2)
                || self.config.max_memory_mib.is_none()
                || !(lower_audit || lower_pack)
            {
                return Err(LzLabError::CommandFailed {
                    command: "plan".to_string(),
                    code,
                    stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
                });
            }
            if lower_audit && (audit >= pack || !lower_pack) {
                audit -= 1;
            } else {
                pack -= 1;
            }
        }
    }

    /// Thread counts for a pack command. Asks `lzlab plan` only when a memory limit is set.
    async fn threads_for_pack(
        &self,
        caps: &LzLabCapabilities,
        profile: LzLabProfile,
        codec_token: &str,
        source_bytes: u64,
        parity_k: u8,
        encrypted: bool,
    ) -> Result<(u8, u8), LzLabError> {
        let audit = self.audit_threads_for_caps(caps)?;
        if self.config.max_memory_mib.is_none() {
            return Ok((self.pack_threads(), audit));
        }
        self.fit_pack_threads(
            caps,
            profile,
            codec_token,
            source_bytes,
            parity_k,
            encrypted,
        )
        .await
        .map(|(_, pack, audit)| (pack, audit))
    }

    fn check_decode_threads_for_caps(
        &self,
        caps: &LzLabCapabilities,
    ) -> Result<Option<u8>, LzLabError> {
        let Some(t) = self.config.decode_threads else {
            return Ok(None);
        };
        if t > caps.effective_max_decode_threads() {
            return Err(LzLabError::ContractMismatch(format!(
                "Configured lzlab.decode_threads={t} exceeds binary max_decode_threads={} (LZLab v{}; upgrade to 0.7.5+ or lower decode_threads)",
                caps.effective_max_decode_threads(),
                caps.version
            )));
        }
        // Only emit `--decode-threads` when the binary advertises `max_decode_threads` (0.7.5+)
        // so `decode_threads = Some(1)` remains 100% compatible with 0.7.2–0.7.4 binaries.
        Ok(caps.max_decode_threads.is_some().then_some(t))
    }

    fn build_base_command(&self) -> Command {
        let mut cmd = Command::new(&self.config.binary_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        if self.config.low_priority {
            cmd.creation_flags(BELOW_NORMAL_PRIORITY_CLASS);
        }
        cmd
    }

    /// Appends LZLab 0.7.2 (CLI 3) global options (`--max-memory`, `--audit-threads`) without
    /// emitting `--`, for commands that still need subcommand-specific options before `--`.
    fn push_global_options_before_separator(&self, cmd: &mut Command, audit_threads: u8) {
        if let Some(mib) = self.config.max_memory_mib {
            cmd.arg("--max-memory").arg(mib.to_string());
        }
        cmd.arg("--audit-threads").arg(audit_threads.to_string());
    }

    /// Appends LZLab 0.7.2 (CLI 3) global options (`--max-memory`, `--audit-threads`) after the
    /// subcommand and terminates option scanning with `--` so option-like file paths stay safe.
    fn push_global_options(&self, cmd: &mut Command, audit_threads: u8) {
        self.push_global_options_before_separator(cmd, audit_threads);
        cmd.arg("--");
    }

    async fn run_command(
        &self,
        cmd: Command,
        timeout: Duration,
        hooks: &ArchiveProgressHooks<'_>,
        enforce_disk_floor: bool,
    ) -> Result<std::process::Output, LzLabError> {
        self.run_command_with_stdout_cap(
            cmd,
            timeout,
            hooks,
            enforce_disk_floor,
            MAX_LZLAB_STDOUT_BYTES,
        )
        .await
    }

    async fn run_command_with_stdout_cap(
        &self,
        cmd: Command,
        timeout: Duration,
        hooks: &ArchiveProgressHooks<'_>,
        enforce_disk_floor: bool,
        max_stdout_bytes: usize,
    ) -> Result<std::process::Output, LzLabError> {
        self.run_command_with_password(
            cmd,
            None,
            timeout,
            hooks,
            enforce_disk_floor,
            max_stdout_bytes,
        )
        .await
    }

    /// Runs `cmd` and, if given, hands over the archive password through a pipe. The caller adds
    /// `--passphrase-stdin`.
    async fn run_command_with_password(
        &self,
        mut cmd: Command,
        password: Option<&SecretString>,
        timeout: Duration,
        hooks: &ArchiveProgressHooks<'_>,
        enforce_disk_floor: bool,
        max_stdout_bytes: usize,
    ) -> Result<std::process::Output, LzLabError> {
        if password.is_some() {
            cmd.stdin(Stdio::piped());
        }
        Box::pin(async move {
            if hooks.is_cancelled() {
                return Err(LzLabError::Cancelled);
            }
            let mut child = cmd.spawn()?;
            hooks.report_pid(child.id());
            struct PidResetGuard<'a> {
                on_pid: Option<&'a (dyn Fn(Option<u32>) + Send + Sync)>,
            }
            impl Drop for PidResetGuard<'_> {
                fn drop(&mut self) {
                    if let Some(cb) = self.on_pid {
                        cb(None);
                    }
                }
            }
            let _pid_guard = PidResetGuard {
                on_pid: hooks.on_pid,
            };

            let timeout_secs = timeout.as_secs();
            let stdin_pipe = child.stdin.take();
            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();

            let cancel_wait = async {
                if let (Some(flag), Some(notify)) = (&hooks.cancel_flag, &hooks.cancel_notify) {
                    loop {
                        let notified = notify.notified();
                        if flag.load(std::sync::atomic::Ordering::Acquire) {
                            return;
                        }
                        notified.await;
                        if flag.load(std::sync::atomic::Ordering::Acquire) {
                            return;
                        }
                    }
                } else if let Some(flag) = &hooks.cancel_flag {
                    loop {
                        if flag.load(std::sync::atomic::Ordering::Acquire) {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } else {
                    std::future::pending::<()>().await;
                }
            };

            let disk_floor_opt = if enforce_disk_floor {
                hooks.disk_floor.filter(|(_, floor)| *floor > 0)
            } else {
                None
            };
            let disk_watch = async {
                if let Some((dir, floor_bytes)) = disk_floor_opt {
                    let dir_buf = dir.to_path_buf();
                    loop {
                        tokio::time::sleep(DISK_FLOOR_CHECK_INTERVAL).await;
                        let check_dir = dir_buf.clone();
                        let avail =
                            tokio::task::spawn_blocking(move || available_space_bytes(&check_dir))
                                .await
                                .ok()
                                .and_then(Result::ok);
                        if let Some(available_bytes) = avail
                            && available_bytes < floor_bytes
                        {
                            return (dir_buf.display().to_string(), available_bytes, floor_bytes);
                        }
                    }
                } else {
                    std::future::pending::<(String, u64, u64)>().await
                }
            };

            enum SelectOutcome {
                Completed(Result<std::process::Output, std::io::Error>),
                TimedOut,
                Cancelled,
                DiskBreached {
                    mount: String,
                    available_bytes: u64,
                    floor_bytes: u64,
                },
            }

            let outcome = {
                let fut = async {
                    if let (Some(mut stdin), Some(secret)) = (stdin_pipe, password) {
                        // A program that stopped early reports the reason itself, so a broken pipe
                        // is not an error here.
                        let _ = stdin.write_all(secret.expose().as_bytes()).await;
                        let _ = stdin.shutdown().await;
                    }
                    let read_stdout =
                        read_stream_capped(stdout_pipe, max_stdout_bytes, "LZLab");
                    let read_stderr =
                        read_stream_capped(stderr_pipe, MAX_LZLAB_STDERR_BYTES, "LZLab");
                    let (status, stdout, stderr) =
                        tokio::try_join!(child.wait(), read_stdout, read_stderr)?;
                    Ok::<std::process::Output, std::io::Error>(std::process::Output {
                        status,
                        stdout,
                        stderr,
                    })
                };

                tokio::select! {
                    res = tokio::time::timeout(timeout, fut) => match res {
                        Ok(inner) => SelectOutcome::Completed(inner),
                        Err(_) => SelectOutcome::TimedOut,
                    },
                    () = cancel_wait => SelectOutcome::Cancelled,
                    (mount, available_bytes, floor_bytes) = disk_watch => SelectOutcome::DiskBreached {
                        mount,
                        available_bytes,
                        floor_bytes,
                    },
                }
            };

            match outcome {
                SelectOutcome::Completed(Ok(output)) => Ok(output),
                SelectOutcome::Completed(Err(err)) => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                    Err(LzLabError::ProcessIo(err))
                }
                SelectOutcome::TimedOut => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                    Err(LzLabError::Timeout(timeout_secs))
                }
                SelectOutcome::Cancelled => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                    Err(LzLabError::Cancelled)
                }
                SelectOutcome::DiskBreached {
                    mount,
                    available_bytes,
                    floor_bytes,
                } => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                    Err(LzLabError::DiskFloorBreached {
                        mount,
                        available_bytes,
                        floor_bytes,
                    })
                }
            }
        })
        .await
    }

    async fn run_streaming_command<R>(
        &self,
        mut cmd: Command,
        mut reader: R,
        source_bytes: u64,
        timeout: Duration,
        hooks: &ArchiveProgressHooks<'_>,
        enforce_disk_floor: bool,
    ) -> Result<(std::process::Output, String, u64), LzLabError>
    where
        R: AsyncRead + Unpin,
    {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        let mut child = cmd.spawn()?;
        hooks.report_pid(child.id());
        struct PidResetGuard<'a> {
            on_pid: Option<&'a (dyn Fn(Option<u32>) + Send + Sync)>,
        }
        impl Drop for PidResetGuard<'_> {
            fn drop(&mut self) {
                if let Some(cb) = self.on_pid {
                    cb(None);
                }
            }
        }
        let _pid_guard = PidResetGuard {
            on_pid: hooks.on_pid,
        };

        let timeout_secs = timeout.as_secs();
        let mut stdin_pipe = child
            .stdin
            .take()
            .ok_or_else(|| LzLabError::ProcessIo(std::io::Error::other("missing stdin pipe")))?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let cancel_wait = async {
            if let (Some(flag), Some(notify)) = (&hooks.cancel_flag, &hooks.cancel_notify) {
                loop {
                    let notified = notify.notified();
                    if flag.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    notified.await;
                    if flag.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                }
            } else if let Some(flag) = &hooks.cancel_flag {
                loop {
                    if flag.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            } else {
                std::future::pending::<()>().await;
            }
        };

        let disk_floor_opt = if enforce_disk_floor {
            hooks.disk_floor.filter(|(_, floor)| *floor > 0)
        } else {
            None
        };
        let disk_watch = async {
            if let Some((dir, floor_bytes)) = disk_floor_opt {
                let dir_buf = dir.to_path_buf();
                loop {
                    tokio::time::sleep(DISK_FLOOR_CHECK_INTERVAL).await;
                    let check_dir = dir_buf.clone();
                    let avail =
                        tokio::task::spawn_blocking(move || available_space_bytes(&check_dir))
                            .await
                            .ok()
                            .and_then(Result::ok);
                    if let Some(available_bytes) = avail
                        && available_bytes < floor_bytes
                    {
                        return (dir_buf.display().to_string(), available_bytes, floor_bytes);
                    }
                }
            } else {
                std::future::pending::<(String, u64, u64)>().await
            }
        };

        enum StreamSelectOutcome {
            Completed(Result<(std::process::Output, String, u64), LzLabError>),
            TimedOut,
            Cancelled,
            DiskBreached {
                mount: String,
                available_bytes: u64,
                floor_bytes: u64,
            },
        }

        let outcome = {
            let fut = async {
                let feed_stdin = async {
                    let mut hasher = Sha256StreamHasher::new();
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut broken_pipe = false;
                    loop {
                        let n = reader.read(&mut buf).await.map_err(LzLabError::ProcessIo)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        if hasher.bytes_hashed() > source_bytes {
                            return Err(LzLabError::VerificationFailed(format!(
                                "pack-stream input exceeded declared source_bytes ({source_bytes})"
                            )));
                        }
                        if let Err(err) = stdin_pipe.write_all(&buf[..n]).await {
                            if err.kind() == std::io::ErrorKind::BrokenPipe {
                                broken_pipe = true;
                                break;
                            }
                            return Err(LzLabError::ProcessIo(err));
                        }
                    }
                    if !broken_pipe
                        && let Err(err) = stdin_pipe.shutdown().await
                        && err.kind() != std::io::ErrorKind::BrokenPipe
                    {
                        return Err(LzLabError::ProcessIo(err));
                    }
                    drop(stdin_pipe);
                    Ok::<(String, u64), LzLabError>(hasher.finalize_hex())
                };
                let wait_child = async { child.wait().await.map_err(LzLabError::ProcessIo) };
                let read_stdout = async {
                    read_stream_capped(stdout_pipe, MAX_LZLAB_STDOUT_BYTES, "LZLab")
                        .await
                        .map_err(LzLabError::ProcessIo)
                };
                let read_stderr = async {
                    read_stream_capped(stderr_pipe, MAX_LZLAB_STDERR_BYTES, "LZLab")
                        .await
                        .map_err(LzLabError::ProcessIo)
                };
                let ((sha, streamed), status, stdout, stderr) =
                    tokio::try_join!(feed_stdin, wait_child, read_stdout, read_stderr)?;
                Ok((
                    std::process::Output {
                        status,
                        stdout,
                        stderr,
                    },
                    sha,
                    streamed,
                ))
            };

            tokio::select! {
                res = tokio::time::timeout(timeout, fut) => match res {
                    Ok(inner) => StreamSelectOutcome::Completed(inner),
                    Err(_) => StreamSelectOutcome::TimedOut,
                },
                () = cancel_wait => StreamSelectOutcome::Cancelled,
                (mount, available_bytes, floor_bytes) = disk_watch => StreamSelectOutcome::DiskBreached {
                    mount,
                    available_bytes,
                    floor_bytes,
                },
            }
        };

        match outcome {
            StreamSelectOutcome::Completed(Ok(res)) => Ok(res),
            StreamSelectOutcome::Completed(Err(err)) => {
                let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                Err(err)
            }
            StreamSelectOutcome::TimedOut => {
                let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                Err(LzLabError::Timeout(timeout_secs))
            }
            StreamSelectOutcome::Cancelled => {
                let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                Err(LzLabError::Cancelled)
            }
            StreamSelectOutcome::DiskBreached {
                mount,
                available_bytes,
                floor_bytes,
            } => {
                let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                Err(LzLabError::DiskFloorBreached {
                    mount,
                    available_bytes,
                    floor_bytes,
                })
            }
        }
    }
}

struct ScratchDirGuard(PathBuf);

impl Drop for ScratchDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_private_scratch_dir(parent: &Path) -> Result<ScratchDirGuard, LzLabError> {
    std::fs::create_dir_all(parent)?;
    let path = parent.join(format!(".db2worm_lzlab_rec_{}", OperationId::new()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(&path)?;
    }
    Ok(ScratchDirGuard(path))
}

/// Rejects passwords that LZLab would read differently and programs that cannot encrypt.
fn check_password(
    password: Option<&SecretString>,
    caps: &LzLabCapabilities,
) -> Result<(), LzLabError> {
    let Some(raw) = password.map(SecretString::expose) else {
        return Ok(());
    };
    if raw.trim().is_empty()
        || raw.len() > MAX_LZLAB_PASSWORD_BYTES
        || raw.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
    {
        return Err(LzLabError::InvalidPassword);
    }
    check_encryption(true, caps)
}

fn check_encryption(encrypted: bool, caps: &LzLabCapabilities) -> Result<(), LzLabError> {
    if encrypted && !caps.supports_encryption() {
        return Err(LzLabError::ContractMismatch(format!(
            "encrypted .lzl archives need LZLab 0.9.0+ (found v{}); use the LZLab program that ships with DB2WORM",
            caps.version
        )));
    }
    Ok(())
}

fn check_pack_capabilities(
    profile: LzLabProfile,
    codec: LzLabCodec,
    caps: &LzLabCapabilities,
) -> Result<(), LzLabError> {
    if codec.requires_lz4_methods() && !caps.supports_lz4() {
        return Err(LzLabError::ContractMismatch(
            "LZLab binary does not advertise LZ4 codec with required methods [0, 6, 7, 8]"
                .to_string(),
        ));
    }
    if codec == LzLabCodec::ZstdFast1 && !caps.supports_fast1() {
        return Err(LzLabError::ContractMismatch(
            "LZLab binary does not advertise fast1 Zstandard codec".to_string(),
        ));
    }
    if profile == LzLabProfile::Adaptive && !caps.supports_adaptive() {
        return Err(LzLabError::ContractMismatch(format!(
            "LZLab v{} does not advertise adaptive=true (requires LZLab 0.7.3+)",
            caps.version
        )));
    }
    if profile == LzLabProfile::Hybrid && !caps.supports_hybrid() {
        return Err(LzLabError::ContractMismatch(format!(
            "LZLab v{} does not advertise hybrid=true with LZ4 methods [0, 6, 7, 8] (requires LZLab 0.7.5+)",
            caps.version
        )));
    }
    if profile == LzLabProfile::Plain && !caps.supports_plain() {
        return Err(LzLabError::ContractMismatch(format!(
            "the 'plain' profile requires LZLab 0.9.0+ (found v{}); use the bundled LZLab or choose 'compact'",
            caps.version
        )));
    }
    if profile == LzLabProfile::Utf16 && !caps.supports_utf16() {
        return Err(LzLabError::ContractMismatch(format!(
            "the 'utf16' profile requires LZLab 0.9.0+ (found v{}); use the bundled LZLab or choose 'compact'",
            caps.version
        )));
    }
    Ok(())
}

/// Resolves a configured or discovered executable path to a single canonical absolute path so
/// SHA-256 verification and `Command::new` never resolve different files across CWD vs `PATH`.
fn resolve_executable_path(raw: &Path) -> Result<PathBuf, LzLabError> {
    if raw.as_os_str().is_empty() {
        return Err(LzLabError::BinaryNotFound(String::new()));
    }
    let is_bare_name = !raw.is_absolute() && raw.components().count() == 1;
    let candidate = if is_bare_name {
        let mut found = None;
        if let Some(path_var) = std::env::var_os("PATH") {
            'outer: for dir in std::env::split_paths(&path_var).filter(|d| d.is_absolute()) {
                let direct = dir.join(raw);
                if direct.is_file() {
                    found = Some(direct);
                    break 'outer;
                }
                #[cfg(windows)]
                if raw.extension().is_none() {
                    let mut with_exe = raw.as_os_str().to_os_string();
                    with_exe.push(".exe");
                    let cand = dir.join(with_exe);
                    if cand.is_file() {
                        found = Some(cand);
                        break 'outer;
                    }
                }
            }
        }
        found.ok_or_else(|| LzLabError::BinaryNotFound(raw.display().to_string()))?
    } else if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| LzLabError::BinaryNotFound(raw.display().to_string()))?
            .join(raw)
    };
    if !candidate.is_file() {
        return Err(LzLabError::BinaryNotFound(raw.display().to_string()));
    }
    let canonical = std::fs::canonicalize(&candidate).unwrap_or(candidate);
    if !canonical.is_file() {
        return Err(LzLabError::BinaryNotFound(raw.display().to_string()));
    }
    Ok(canonical)
}

/// Finds the `lzlab` program for restores, repairs and new backups.
///
/// The copy that ships with DB2WORM wins: next to the executable (Windows, portable packages) or
/// in `../lib/db2worm` (`install.sh`). An `lzlab` on `PATH` is only the fallback.
#[must_use]
pub fn find_lzlab_binary() -> Option<PathBuf> {
    lzlab_candidates().into_iter().next()
}

/// Like [`find_lzlab_binary`], but prefers the program whose SHA-256 matches `pinned_sha256`.
///
/// Installations from before LZLab was bundled may pin their own copy on `PATH`; the bundled copy
/// must not take its place. Without a match the first candidate is returned, and the pin check
/// then rejects it.
#[must_use]
pub fn find_pinned_lzlab_binary(pinned_sha256: Option<&str>) -> Option<PathBuf> {
    pick_pinned(lzlab_candidates(), pinned_sha256)
}

fn pick_pinned(candidates: Vec<PathBuf>, pinned_sha256: Option<&str>) -> Option<PathBuf> {
    if let Some(pin) = pinned_sha256.map(str::trim).filter(|p| !p.is_empty()) {
        let matching = candidates.iter().find(|path| {
            sha256_file(path).is_ok_and(|(actual, _)| actual.eq_ignore_ascii_case(pin))
        });
        if let Some(path) = matching {
            return Some(path.clone());
        }
    }
    candidates.into_iter().next()
}

/// `true` when `path` is the copy that ships with DB2WORM. Its origin is covered by the signed
/// release checksums, so it needs no separate SHA-256 pin.
#[must_use]
pub fn is_bundled_lzlab(path: &Path) -> bool {
    current_exe_dir().is_some_and(|dir| is_bundled_lzlab_for(&dir, path))
}

fn is_bundled_lzlab_for(exe_dir: &Path, path: &Path) -> bool {
    std::fs::canonicalize(path).is_ok_and(|path| bundled_lzlab_in(exe_dir).contains(&path))
}

const LZLAB_EXE_NAME: &str = if cfg!(windows) { "lzlab.exe" } else { "lzlab" };

fn current_exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
}

fn bundled_lzlab_in(exe_dir: &Path) -> Vec<PathBuf> {
    existing_lzlab_files([
        exe_dir.to_path_buf(),
        exe_dir.join("tools"),
        exe_dir.join("..").join("lib").join("db2worm"),
    ])
}

/// `true` when `path` lies in a folder that DB2WORM itself searches: next to the program or in
/// `PATH`. Only an administrator can put a program there.
#[must_use]
pub fn is_in_trusted_lzlab_dir(path: &Path) -> bool {
    let Some(parent) = path
        .parent()
        .and_then(|dir| std::fs::canonicalize(dir).ok())
    else {
        return false;
    };
    let own = current_exe_dir().map(|dir| {
        [
            dir.join("tools"),
            dir.join("..").join("lib").join("db2worm"),
            dir,
        ]
    });
    let search_path = std::env::var_os("PATH").unwrap_or_default();
    own.into_iter()
        .flatten()
        .chain(std::env::split_paths(&search_path).filter(|dir| dir.is_absolute()))
        .any(|dir| std::fs::canonicalize(dir).is_ok_and(|dir| dir == parent))
}

fn lzlab_candidates() -> Vec<PathBuf> {
    let mut found = current_exe_dir().map_or_else(Vec::new, |dir| bundled_lzlab_in(&dir));
    if let Some(path_var) = std::env::var_os("PATH") {
        found.extend(existing_lzlab_files(
            std::env::split_paths(&path_var).filter(|d| d.is_absolute()),
        ));
    }
    found
}

fn existing_lzlab_files(dirs: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    dirs.into_iter()
        .map(|dir| dir.join(LZLAB_EXE_NAME))
        .filter(|path| path.is_file())
        .map(|path| std::fs::canonicalize(&path).unwrap_or(path))
        .collect()
}

fn validate_parity_k(parity_k: u8) -> Result<(), LzLabError> {
    if !is_valid_lzlab_parity_k(parity_k) {
        return Err(LzLabError::InvalidConfig(format!(
            "LZLab parity K must be 8, 16, 32, or 64 (got {parity_k})"
        )));
    }
    Ok(())
}

fn validate_lzlab_codec_and_profile(
    profile: LzLabProfile,
    codec: LzLabCodec,
    zstd_level: u8,
) -> Result<(), LzLabError> {
    if codec == LzLabCodec::Zstd
        && !(LZLAB_MIN_ZSTD_LEVEL..=LZLAB_MAX_ZSTD_LEVEL).contains(&zstd_level)
    {
        return Err(LzLabError::InvalidConfig(format!(
            "LZLab Zstandard level must be {LZLAB_MIN_ZSTD_LEVEL}..={LZLAB_MAX_ZSTD_LEVEL} (got {zstd_level})"
        )));
    }
    if let Some(conflict) = profile.codec_conflict(codec) {
        return Err(LzLabError::InvalidConfig(conflict.to_string()));
    }
    if profile == LzLabProfile::Hybrid
        && (codec != LzLabCodec::Zstd || zstd_level != LZLAB_DEFAULT_ZSTD_LEVEL)
    {
        return Err(LzLabError::InvalidConfig(format!(
            "LZLab 0.7.5 'hybrid' profile requires Zstandard level {LZLAB_DEFAULT_ZSTD_LEVEL} (default)"
        )));
    }
    Ok(())
}

fn parse_u64_json_array(val: Option<&serde_json::Value>) -> Vec<u64> {
    val.and_then(serde_json::Value::as_array)
        .map(|arr| arr.iter().filter_map(serde_json::Value::as_u64).collect())
        .unwrap_or_default()
}

fn normalize_sha256_arg(raw: &str, label: &str) -> Result<String, LzLabError> {
    let trimmed = raw.trim();
    if !is_valid_sha256_hex(trimmed) {
        return Err(LzLabError::InvalidConfig(format!(
            "{label} must be a 64-character hexadecimal SHA-256 digest"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

async fn ensure_regular_input(path: &Path) -> Result<u64, LzLabError> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|_| LzLabError::InputNotFound(path.display().to_string()))?;
    if !meta.is_file() {
        return Err(LzLabError::InputNotFound(path.display().to_string()));
    }
    Ok(meta.len())
}

/// SHA-256 of the backup file. Stops early when the job is cancelled or `stop` is dropped.
async fn hash_source(
    job: &PackJob<'_>,
    hooks: &ArchiveProgressHooks<'_>,
    stop: &StopOnDrop,
) -> Result<String, LzLabError> {
    let path = job.source.to_path_buf();
    let is_stopped = stop.condition(hooks);
    let (sha256, bytes) = tokio::task::spawn_blocking(move || sha256_file_until(&path, is_stopped))
        .await
        .map_err(|e| LzLabError::ProcessIo(std::io::Error::other(e.to_string())))??
        .ok_or(LzLabError::Cancelled)?;
    if bytes != job.source_bytes {
        return Err(LzLabError::VerificationFailed(format!(
            "the backup file changed while it was packed: {} bytes at the start, {bytes} bytes read",
            job.source_bytes
        )));
    }
    Ok(sha256)
}

/// Whether `audit` compared the decoded content with the source and read the archive that was written.
fn check_audit_report(report: &str, written: &LzLabPackReceipt) -> Result<(), LzLabError> {
    let compared = output_field(report, "external_hash")? == "true"
        && (!written.encrypted || output_field(report, "authenticated")? == "true");
    if !compared {
        return Err(LzLabError::VerificationFailed(format!(
            "LZLab did not compare the archive with the backup file: {}",
            report.trim()
        )));
    }
    let audited = output_sha256(report, "archive_sha256")?;
    if audited != written.archive_sha256 {
        return Err(LzLabError::VerificationFailed(format!(
            "the .lzl file changed after LZLab wrote it: written {}, read back {audited}; check the staging disk and run the backup again",
            written.archive_sha256
        )));
    }
    Ok(())
}

/// Compares the files with what LZLab reported about them.
fn check_pair_on_disk(
    on_disk: &LzLabPackReceipt,
    reported: Option<&LzLabPackReceipt>,
) -> Result<(), LzLabError> {
    if on_disk.archive_bytes == 0 || on_disk.sidecar_bytes == 0 {
        return Err(LzLabError::VerificationFailed(
            "LZLab produced an empty .lzl or .lzr file".to_string(),
        ));
    }
    match reported {
        Some(verified) if verified != on_disk => Err(LzLabError::VerificationFailed(format!(
            "the .lzl/.lzr files changed after LZLab verified them: verified {verified:?}, on disk {on_disk:?}; check the staging disk and run the backup again"
        ))),
        _ => Ok(()),
    }
}

/// A plain file name such as `repaired.7z` has the empty path as parent, which cannot be created.
async fn create_parent_dir(file: &Path) -> std::io::Result<()> {
    match file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        Some(dir) => tokio::fs::create_dir_all(dir).await,
        None => Ok(()),
    }
}

async fn hash_file_with_cancel(
    path: &Path,
    hooks: &ArchiveProgressHooks<'_>,
) -> Result<(String, u64), LzLabError> {
    hash_file_until(path, hooks, &StopOnDrop::default()).await
}

/// Also ends when `stop` is dropped, so that no thread keeps the file open after an error.
async fn hash_file_until(
    path: &Path,
    hooks: &ArchiveProgressHooks<'_>,
    stop: &StopOnDrop,
) -> Result<(String, u64), LzLabError> {
    let p = path.to_path_buf();
    let is_stopped = stop.condition(hooks);
    match tokio::task::spawn_blocking(move || sha256_file_until(&p, is_stopped))
        .await
        .map_err(|e| LzLabError::ProcessIo(std::io::Error::other(e.to_string())))?
    {
        Ok(Some(pair)) => Ok(pair),
        Ok(None) => Err(LzLabError::Cancelled),
        Err(err) => Err(err.into()),
    }
}

/// Up to this size a new archive is unpacked completely for the comparison with the original.
const REOPEN_FULLY_BYTES: u64 = 64 * 1024 * 1024;
const REOPENED_PART_BYTES: u64 = 8 * 1024 * 1024;
/// Parts between the start and the end of a large backup.
const REOPENED_MIDDLE_PARTS: u64 = 6;

/// The `(offset, length)` parts of a backup that are read back from its new archive. `seed` moves the
/// middle parts, so every backup is checked in other places.
fn reopened_ranges(source_bytes: u64, seed: &str) -> Vec<(u64, u64)> {
    if source_bytes <= REOPEN_FULLY_BYTES {
        return vec![(0, source_bytes)];
    }
    let end = source_bytes - REOPENED_PART_BYTES;
    let slot = end / REOPENED_MIDDLE_PARTS;
    let shift = seed
        .get(..15)
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .unwrap_or_default()
        % slot;
    std::iter::once(0)
        .chain((0..REOPENED_MIDDLE_PARTS).map(|i| i * slot + shift))
        .chain([end])
        .map(|offset| (offset, REOPENED_PART_BYTES))
        .collect()
}

/// Whether `part` holds exactly the `length` bytes of `source` from `offset` on.
fn is_same_range(source: &Path, offset: u64, part: &Path, length: u64) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut part = std::fs::File::open(part)?;
    if part.metadata()?.len() != length {
        return Ok(false);
    }
    let mut source = std::fs::File::open(source)?;
    source.seek(SeekFrom::Start(offset))?;
    let mut left = length;
    let (mut expected, mut actual) = (vec![0; 1 << 20], vec![0; 1 << 20]);
    while left > 0 {
        let n = usize::try_from(left.min(1 << 20)).unwrap_or(1 << 20);
        source.read_exact(&mut expected[..n])?;
        part.read_exact(&mut actual[..n])?;
        if expected[..n] != actual[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

fn build_temp_lzlab_path(target: &Path, ext: &str) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".db2worm_lzlab_{}.{ext}", OperationId::new()))
}

/// Cross-platform native `rustc`-compiled mock `lzlab` 0.7.2–0.7.5 (CLI 3) helper for CI & unit tests
/// (compiles once per test process, implements real FIPS-180-4 SHA-256 verification, strict CLI 3
/// option-before-`--` parsing, `plan`, `recommend`, `pack-stream`, `assess`/`assess-file`,
/// `adaptive`/`hybrid`, `--audit-threads 1..=6`, `--decode-threads 1..=8`, `Zstd`/`ZstdFast1`/`LZ4`,
/// and byte-exact `.lzf`/`.lzr` repair without any private LZLab dependency).
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod mock_lzlab {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::OnceLock;

    static MOCK_BIN: OnceLock<PathBuf> = OnceLock::new();
    static MOCK_BIN_075: OnceLock<PathBuf> = OnceLock::new();

    const MOCK_SRC: &str = r##"
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process;

const DEFAULT_VER: &str = "__DEFAULT_VER__";

const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a,b,c,d,e,f,g,hh]) { *slot = slot.wrapping_add(delta); }
    }
    let mut out = String::with_capacity(64);
    for word in h { out.push_str(&format!("{word:08x}")); }
    out
}

fn die_code(code: i32, msg: &str) -> ! {
    eprintln!("{msg}");
    process::exit(code);
}

fn die(msg: &str) -> ! {
    die_code(4, msg)
}

fn valid_k(raw: &str) -> u8 {
    match raw.parse::<u8>() {
        Ok(k @ (8 | 16 | 32 | 64)) => k,
        _ => die_code(2, "invalid K"),
    }
}

struct ParsedOpts {
    args: Vec<String>,
    max_mem: Option<u64>,
    audit_threads: u32,
    decode_threads: Option<u32>,
    bound_hash: Option<String>,
    include_lz4: bool,
    tune_resources: bool,
}

fn parse_args(raw: Vec<String>, ver: &str) -> ParsedOpts {
    let mut it = raw.into_iter();
    let mut args = vec![it.next().unwrap_or_default()];
    let mut max_mem: Option<u64> = None;
    let mut audit_threads: u32 = 1;
    let mut decode_threads: Option<u32> = None;
    let mut bound_hash: Option<String> = None;
    let mut include_lz4 = false;
    let mut tune_resources = false;
    let max_audit: u32 = if matches!(ver, "0.7.4" | "0.7.5") { 6 } else { 2 };
    while let Some(arg) = it.next() {
        let cmd = args.get(1).map(String::as_str);
        match arg.as_str() {
            "--" if cmd.is_some() => {
                // CLI 3: everything after `--` is strictly positional!
                args.extend(it);
                break;
            }
            "--no-space-check" => {}
            "--max-memory" => {
                let val = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                if val == 0 { die_code(2, "invalid --max-memory"); }
                max_mem = Some(val);
            }
            "--audit-threads" => {
                let val = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                if !(1..=max_audit).contains(&val) { die_code(2, "invalid --audit-threads"); }
                audit_threads = val;
            }
            "--decode-threads" if matches!(cmd, Some("unpack" | "unpack-verified")) && ver == "0.7.5" => {
                let val = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                if decode_threads.is_some() || !(1..=8).contains(&val) {
                    die_code(2, "invalid --decode-threads");
                }
                decode_threads = Some(val);
            }
            "--include-lz4" if cmd == Some("recommend") && matches!(ver, "0.7.3" | "0.7.4" | "0.7.5") => {
                include_lz4 = true;
            }
            "--tune-resources" if cmd == Some("recommend") && ver == "0.7.5" => {
                tune_resources = true;
            }
            flag @ ("--source-sha256" | "--archive-sha256" | "--sidecar-sha256") => {
                let allowed = matches!(
                    (cmd, flag),
                    (Some("audit" | "pack-stdin" | "pack-stream"), "--source-sha256")
                        | (Some("salvage"), "--sidecar-sha256")
                        | (Some("protect" | "protect-file" | "repair" | "repair-file" | "audit-file"), "--archive-sha256")
                );
                if !allowed || bound_hash.is_some() {
                    die_code(2, "unexpected or conflicting hash option");
                }
                let hash = it.next().unwrap_or_else(|| die_code(2, "option needs a value"));
                if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    die_code(2, "invalid SHA-256 hash option");
                }
                bound_hash = Some(hash);
            }
            s if cmd.is_some() && s.starts_with("--") => {
                die_code(2, "unknown option; use -- before literal paths");
            }
            _ => args.push(arg),
        }
    }
    ParsedOpts {
        args,
        max_mem,
        audit_threads,
        decode_threads,
        bound_hash,
        include_lz4,
        tune_resources,
    }
}

fn parse_profile_byte(profile: &str, ver: &str) -> u8 {
    match profile {
        "compact" => 1,
        "lean" => 2,
        "ratio" => 3,
        "adaptive" if matches!(ver, "0.7.3" | "0.7.4" | "0.7.5") => 4,
        "hybrid" if ver == "0.7.5" => 5,
        _ => die_code(2, "bad profile"),
    }
}

fn parse_codec_token(profile: &str, token: &str) -> (u8, String) {
    if profile == "hybrid" {
        return match token {
            "default" | "zstd" | "2" => (2, "zstd:2".to_string()),
            _ => die_code(2, "hybrid requires default zstd level 2"),
        };
    }
    match token {
        "fast1" | "zstd-fast1" => {
            if profile == "ratio" { die_code(2, "ratio requires numeric Zstd level"); }
            (250, "fast1".to_string())
        }
        "lz4" => {
            if profile == "ratio" { die_code(2, "ratio requires numeric Zstd level"); }
            (251, "lz4".to_string())
        }
        "default" | "zstd" => (2, "zstd:2".to_string()),
        other => match other.parse::<u8>() {
            Ok(lvl @ 1..=19) => (lvl, format!("zstd:{lvl}")),
            _ => die_code(2, "bad codec/level"),
        },
    }
}

fn resolve_bound_hash<'a>(tail: &'a [String], opt_hash: Option<&'a str>) -> Option<&'a str> {
    if let Some(h) = opt_hash {
        if !tail.is_empty() {
            die_code(2, "unexpected trailing positional arguments after hash option");
        }
        return Some(h);
    }
    match tail {
        [] => None,
        [h] if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => Some(h.as_str()),
        _ => die_code(2, "unexpected trailing positional arguments (options must appear before --)"),
    }
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.len() < 2 { die_code(2, "missing command"); }
    let ver = env::var("MOCK_LZLAB_VERSION").unwrap_or_else(|_| DEFAULT_VER.to_string());
    let opts = parse_args(raw_args, &ver);
    let args = opts.args;
    let max_mem = opts.max_mem;
    let audit_threads = opts.audit_threads;
    let _decode_threads = opts.decode_threads;
    let bound_hash = opts.bound_hash;
    match args[1].as_str() {
        "--capabilities" => {
            if args.len() != 2 { die_code(2, "unexpected args for --capabilities"); }
            if env::var("MOCK_LZLAB_BAD_VERSION").is_ok() {
                println!(r#"{{"cli":3,"exit_codes":2,"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"version":"0.8.0","archive":"LZLAB01","default_codec":"zstd","default_level":2,"codecs":["zstd","fast1","lz4"],"methods":[0,1,3,5,6,7,8],"recovery":"LZLR01","pack_protected":true,"pack_checked":true,"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"mock","parity":"mock","fallback":false,"audit_threads":1,"plan":true,"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}}"#);
            } else {
                let (exit_codes, pack_checked, adaptive, hybrid, pack_stream, checked_stdio, tune_resources, recommend, max_audit_json, max_decode_json) = match ver.as_str() {
                    "0.7.5" => (2, true, true, true, true, true, true, 1, r#","max_audit_threads":6"#, r#","max_decode_threads":8"#),
                    "0.7.4" => (2, true, true, false, false, true, false, 1, r#","max_audit_threads":6"#, ""),
                    "0.7.3" => (2, false, true, false, false, true, false, 1, "", ""),
                    _ => (1, false, false, false, false, false, false, 0, "", ""),
                };
                println!(r#"{{"cli":3,"exit_codes":{exit_codes},"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"scan_source_bytes":{checked_stdio},"version":"{ver}","archive":"LZLAB01","adaptive":{adaptive},"hybrid":{hybrid},"default_codec":"zstd","default_level":2,"codecs":["zstd","fast1","lz4"],"methods":[0,1,3,5,6,7,8],"recovery":"LZLR01","pack_protected":true,"pack_checked":{pack_checked},"pack_stream":{pack_stream},"checked_stdio":{checked_stdio},"pack_stdout":{checked_stdio},"verify_stdin":{checked_stdio},"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"avx2","parity":"avx2","fallback":false,"audit_threads":1{max_audit_json}{max_decode_json},"plan":true,"recommend":{recommend},"tune_resources":{tune_resources},"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}}"#);
            }
        }
        "self-test" => {
            if args.len() != 2 { die_code(2, "unexpected args for self-test"); }
            if env::var("MOCK_LZLAB_FAIL_SELFTEST").is_ok() {
                die_code(4, "mock self-test failure");
            }
            println!("self_test=ok classifier=avx2 parity=avx2 recovered_bytes=4718645");
        }
        "plan" => {
            if args.len() != 7 { die_code(2, "usage: plan <profile> <codec> <threads> <source_bytes> <K>"); }
            let profile = args[2].as_str();
            let _ = parse_profile_byte(profile, &ver);
            let (_code, codec_name) = parse_codec_token(profile, &args[3]);
            let threads: u64 = args[4].parse().unwrap_or(0);
            if !(1..=256).contains(&threads) { die_code(2, "bad threads"); }
            let source_bytes: u64 = args[5].parse().unwrap_or_else(|_| die_code(2, "bad source_bytes"));
            let k = u64::from(valid_k(&args[6]));
            let blocks = source_bytes.div_ceil(4 * 1024 * 1024).max(1);
            let workers = blocks.min(threads);
            let archive_max = source_bytes.saturating_add(20 + 17 * blocks);
            let sidecar_max = (archive_max / k.max(1)).saturating_mul(2).saturating_add(16384);
            let extra_disk = archive_max.saturating_add(2 * sidecar_max);
            let estimated_mib = 32 + workers * 24;
            println!(
                r#"{{"codec":"{codec_name}","archive_max_bytes":{archive_max},"sidecar_max_bytes":{sidecar_max},"extra_disk_bytes":{extra_disk},"estimated_mib":{estimated_mib},"workers":{workers},"audit_threads":{audit_threads}}}"#
            );
            if let Some(limit) = max_mem {
                if estimated_mib > limit {
                    die_code(2, "estimated working set exceeds --max-memory");
                }
            }
        }
        "recommend" => {
            if !matches!(ver.as_str(), "0.7.3" | "0.7.4" | "0.7.5") {
                die_code(2, "recommend requires 0.7.3+");
            }
            if !(6..=8).contains(&args.len()) { die_code(2, "usage: recommend <input> <scratch> <threads> <K> [mbps [blocks]]"); }
            let src_meta = fs::metadata(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            if !src_meta.is_file() || src_meta.len() == 0 { die_code(2, "recommend requires non-empty regular file"); }
            let scratch = Path::new(&args[3]);
            if !scratch.is_dir() { die_code(2, "expected a private scratch directory"); }
            let workers: u64 = args[4].parse().unwrap_or(0);
            if !(1..=256).contains(&workers) { die_code(2, "bad workers"); }
            let k = valid_k(&args[5]);
            let mbps: u64 = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(0);
            let blocks: u64 = args.get(7).and_then(|s| s.parse().ok()).unwrap_or(16);
            if !(2..=64).contains(&blocks) { die_code(2, "SAMPLE_BLOCKS must be 2..64"); }
            let orig = src_meta.len();
            let sample_bytes = orig.min(blocks * 4 * 1024 * 1024);
            let est_mib = 32 + workers * 24;
            if let Some(limit) = max_mem {
                if est_mib > limit { die_code(2, "no full-size candidate fits --max-memory"); }
            }
            let schema = if opts.tune_resources { 2 } else { 1 };
            let extra_fields = if opts.tune_resources {
                format!(r#","workers":{workers},"audit_threads":{audit_threads}"#)
            } else {
                String::new()
            };
            let pair_bytes = (orig / 2).max(1024);
            let transfer_s = if mbps == 0 { 0.0 } else { (pair_bytes as f64) * 8.0 / ((mbps as f64) * 1e6) };
            let local_s = 0.12_f64;
            let total_s = local_s + transfer_s;
            let rec_mode = if opts.tune_resources && opts.include_lz4 { "hybrid" } else { "adaptive" };
            let rec_row = format!(
                r#"{{"mode":"{rec_mode}","codec":"2","estimated_mib":{est_mib}{extra_fields},"sample_seconds":[0.11,0.12,0.13],"sample_archive_bytes":{sample_bytes},"sample_sidecar_bytes":65536,"estimated_pair_bytes":{pair_bytes},"estimated_local_seconds":{local_s},"estimated_transfer_seconds":{transfer_s},"estimated_total_seconds":{total_s}}}"#
            );
            let compact_row = format!(
                r#"{{"mode":"compact","codec":"2","estimated_mib":{est_mib}{extra_fields},"sample_seconds":[0.14,0.15,0.16],"sample_archive_bytes":{sample_bytes},"sample_sidecar_bytes":65536,"estimated_pair_bytes":{pair_bytes},"estimated_local_seconds":0.15,"estimated_transfer_seconds":{transfer_s},"estimated_total_seconds":{}}}"#,
                0.15 + transfer_s
            );
            let winner_id = format!(r#"{{"mode":"{rec_mode}","codec":"2"{extra_fields}}}"#);
            println!(
                r#"{{"schema":{schema},"source_bytes":{orig},"sample_bytes":{sample_bytes},"workers":{workers},"audit_threads":{audit_threads},"k":{k},"upload_mbps":{mbps},"slack_percent":3,"winning_rounds":3,"confirm_full_run":true,"round_winners":[{winner_id},{winner_id},{winner_id}],"recommendation":{rec_row},"candidates":[{compact_row},{rec_row}]}}"#
            );
        }
        "pack-stream" => {
            if ver != "0.7.5" { die_code(2, "pack-stream requires 0.7.5+"); }
            if !matches!(args.len(), 7 | 9) { die_code(2, "usage: pack-stream <profile> <codec> <threads> <lzl> <bytes> [<lzr> <K>]"); }
            let p_byte = parse_profile_byte(&args[2], &ver);
            let (codec_byte, _) = parse_codec_token(&args[2], &args[3]);
            let thr: u16 = args[4].parse().unwrap_or(0);
            if !(1..=256).contains(&thr) { die_code(2, "bad threads"); }
            let lzl_p = Path::new(&args[5]);
            if lzl_p.exists() { die_code(2, "output exists"); }
            let expected_size: u64 = args[6].parse().unwrap_or_else(|_| die_code(2, "bad source_bytes"));
            let side = args.get(7).map(Path::new);
            let k = args.get(8).map(|s| valid_k(s));
            if let Some(p) = side {
                if p.exists() { die_code(2, "sidecar output exists"); }
            }
            let mut src = Vec::new();
            io::stdin().read_to_end(&mut src).unwrap_or_else(|e| die_code(3, &e.to_string()));
            if src.len() as u64 != expected_size { die("stream source size mismatch"); }
            let src_sha = sha256_hex(&src);
            if let Some(ref exp) = bound_hash {
                if !src_sha.eq_ignore_ascii_case(exp) { die("piped source SHA-256 mismatch"); }
            }
            let mut lzl = Vec::with_capacity(82 + src.len());
            lzl.extend_from_slice(b"LZLAB01\0");
            lzl.push(p_byte);
            lzl.push(codec_byte);
            lzl.extend_from_slice(&(src.len() as u64).to_le_bytes());
            lzl.extend_from_slice(src_sha.as_bytes());
            lzl.extend_from_slice(&src);
            let lzl_sha = sha256_hex(&lzl);
            fs::write(lzl_p, &lzl).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let ext_flag = bound_hash.is_some();
            if let (Some(lzr_p), Some(k_val)) = (side, k) {
                let mut lzr = Vec::with_capacity(72 + lzl.len());
                lzr.extend_from_slice(b"LZLR01\0");
                lzr.push(k_val);
                lzr.extend_from_slice(lzl_sha.as_bytes());
                lzr.extend_from_slice(&lzl);
                fs::write(lzr_p, &lzr).unwrap_or_else(|e| die_code(3, &e.to_string()));
                println!("verified_archive=true external_source_hash={ext_flag} source_bytes={expected_size} source_sha256={src_sha} verified_pair=true archive_sha256={lzl_sha} archive_bytes={}", lzl.len());
            } else {
                println!("verified_archive=true external_source_hash={ext_flag} source_bytes={expected_size} source_sha256={src_sha} archive_sha256={lzl_sha} archive_bytes={}", lzl.len());
            }
        }
        "protect-file" => {
            if args.len() != 6 { die_code(2, "usage: protect-file <in> <out.lzf> <K> <sha>"); }
            let out_p = Path::new(&args[3]);
            if out_p.exists() { die_code(2, "output exists"); }
            let k = valid_k(&args[4]);
            let data = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let sha = sha256_hex(&data);
            if !sha.eq_ignore_ascii_case(&args[5]) { die("archive sha mismatch"); }
            let mut lzf = Vec::with_capacity(72 + data.len());
            lzf.extend_from_slice(b"LZRF01\0");
            lzf.push(k);
            lzf.extend_from_slice(sha.as_bytes());
            lzf.extend_from_slice(&data);
            fs::write(out_p, &lzf).unwrap_or_else(|e| die_code(3, &e.to_string()));
        }
        "audit-file" => {
            if args.len() != 5 { die_code(2, "usage: audit-file <in> <lzf> <sha>"); }
            let data = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let lzf = fs::read(&args[3]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            if lzf.len() < 72 || &lzf[..7] != b"LZRF01\0" { die_code(5, "bad lzf magic"); }
            let stored_sha = std::str::from_utf8(&lzf[8..72]).unwrap_or("");
            let stored_data = &lzf[72..];
            let actual_sha = sha256_hex(&data);
            if !actual_sha.eq_ignore_ascii_case(&args[4]) || !stored_sha.eq_ignore_ascii_case(&args[4]) || stored_data != data.as_slice() {
                die("audit-file mismatch");
            }
        }
        "repair-file" => {
            if args.len() != 6 { die_code(2, "usage: repair-file <damaged> <lzf> <new_out> <sha>"); }
            let out_p = Path::new(&args[4]);
            if out_p.exists() { die_code(2, "output exists"); }
            let _ = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let lzf = fs::read(&args[3]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            if lzf.len() < 72 || &lzf[..7] != b"LZRF01\0" { die_code(5, "bad lzf magic"); }
            let payload = &lzf[72..];
            let sha = sha256_hex(payload);
            if !sha.eq_ignore_ascii_case(&args[5]) { die("repaired sha mismatch"); }
            fs::write(out_p, payload).unwrap_or_else(|e| die_code(3, &e.to_string()));
        }
        "assess" | "assess-file" => {
            if args.len() != 5 { die_code(2, "usage: assess|assess-file <file> <sidecar> <sha>"); }
            let raw = args[1] == "assess-file";
            let data = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let side = fs::read(&args[3]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let expected = &args[4];
            let actual_sha = sha256_hex(&data);
            let file_ok = actual_sha.eq_ignore_ascii_case(expected);
            let magic_ok = side.len() >= 72 && if raw { &side[..7] == b"LZRF01\0" } else { &side[..7] == b"LZLR01\0" };
            if !magic_ok {
                println!(r#"{{"schema":1,"file_sha256":"{actual_sha}","file_sha256_ok":{file_ok},"repairable":null,"index_copies_ok":[false,false]}}"#);
                die_code(5, "corrupt sidecar");
            }
            let payload = &side[72..];
            let repairable = sha256_hex(payload).eq_ignore_ascii_case(expected);
            let bad_groups = if file_ok { "[]" } else { "[0]" };
            let arch_len_ok = data.len() == payload.len();
            let blocks_field = if raw { "" } else { r#","blocks_ok":true"# };
            println!(
                r#"{{"schema":1,"file_sha256":"{actual_sha}","file_sha256_ok":{file_ok}{blocks_field},"repairable":{repairable},"sidecar_length_ok":true,"archive_length_ok":{arch_len_ok},"archive_groups_bad":{bad_groups},"sidecar_groups_bad":[],"group_details":[]}}"#
            );
            if file_ok && repairable {
                return;
            }
            if repairable {
                die_code(8, "dry-run repair matches the trusted archive hash");
            }
            die_code(4, "expected archive SHA-256 does not match reconstructed bytes");
        }
        "pack-verified" => {
            if args.len() != 10 { die_code(2, "usage: pack-verified <profile> <codec> <threads> <in> <lzl> <lzr> <K> <sha>"); }
            let p_byte = parse_profile_byte(&args[2], &ver);
            let (codec_byte, _codec_name) = parse_codec_token(&args[2], &args[3]);
            let thr: u16 = args[4].parse().unwrap_or(0);
            if !(1..=256).contains(&thr) { die_code(2, "bad threads"); }
            let lzl_p = Path::new(&args[6]);
            let lzr_p = Path::new(&args[7]);
            if lzl_p.exists() || lzr_p.exists() { die_code(2, "output exists"); }
            let k = valid_k(&args[8]);
            let src = fs::read(&args[5]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let src_sha = sha256_hex(&src);
            if !src_sha.eq_ignore_ascii_case(&args[9]) { die("source sha mismatch"); }
            let mut lzl = Vec::with_capacity(82 + src.len());
            lzl.extend_from_slice(b"LZLAB01\0");
            lzl.push(p_byte);
            lzl.push(codec_byte);
            lzl.extend_from_slice(&(src.len() as u64).to_le_bytes());
            lzl.extend_from_slice(src_sha.as_bytes());
            lzl.extend_from_slice(&src);
            let lzl_sha = sha256_hex(&lzl);
            let mut lzr = Vec::with_capacity(72 + lzl.len());
            lzr.extend_from_slice(b"LZLR01\0");
            lzr.push(k);
            lzr.extend_from_slice(lzl_sha.as_bytes());
            lzr.extend_from_slice(&lzl);
            fs::write(lzr_p, &lzr).unwrap_or_else(|e| die_code(3, &e.to_string()));
            fs::write(lzl_p, &lzl).unwrap_or_else(|e| die_code(3, &e.to_string()));
        }
        "audit" => {
            if args.len() < 4 { die_code(2, "usage: audit [--source-sha256 <src_sha>] -- <lzl> <lzr>"); }
            let expected = resolve_bound_hash(&args[4..], bound_hash.as_deref());
            let lzl = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let lzr = fs::read(&args[3]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            if lzl.len() < 82 || &lzl[..8] != b"LZLAB01\0" { die("bad lzl magic"); }
            if lzr.len() < 72 || &lzr[..7] != b"LZLR01\0" { die_code(5, "bad lzr magic"); }
            let lzl_sha = sha256_hex(&lzl);
            let stored_lzl_sha = std::str::from_utf8(&lzr[8..72]).unwrap_or("");
            if !lzl_sha.eq_ignore_ascii_case(stored_lzl_sha) || &lzr[72..] != lzl.as_slice() {
                die("audit lzl/lzr mismatch");
            }
            if let Some(exp) = expected {
                let src = &lzl[82..];
                let src_sha = sha256_hex(src);
                if !src_sha.eq_ignore_ascii_case(exp) { die("audit src sha mismatch"); }
            }
        }
        "unpack-verified" => {
            if args.len() != 6 { die_code(2, "usage: unpack-verified <lzl> <new_out> <bytes> <src_sha>"); }
            let out_p = Path::new(&args[3]);
            if out_p.exists() { die_code(2, "output exists"); }
            let expected_len: u64 = args[4].parse().unwrap_or(0);
            let lzl = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            if lzl.len() < 82 || &lzl[..8] != b"LZLAB01\0" { die("bad lzl magic"); }
            let payload = &lzl[82..];
            if payload.len() as u64 != expected_len { die("source len mismatch"); }
            let sha = sha256_hex(payload);
            if !sha.eq_ignore_ascii_case(&args[5]) { die("source sha mismatch"); }
            fs::write(out_p, payload).unwrap_or_else(|e| die_code(3, &e.to_string()));
        }
        "repair" => {
            if args.len() != 5 { die_code(2, "usage: repair --archive-sha256 <archive_sha> -- <damaged_lzl> <lzr> <new_fixed>"); }
            let expected = bound_hash
                .as_deref()
                .unwrap_or_else(|| die_code(2, "repair requires --archive-sha256 HASH before --"));
            let out_p = Path::new(&args[4]);
            if out_p.exists() { die_code(2, "output exists"); }
            let _ = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let lzr = fs::read(&args[3]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            if lzr.len() < 72 || &lzr[..7] != b"LZLR01\0" { die_code(5, "bad lzr magic"); }
            let fixed = &lzr[72..];
            let sha = sha256_hex(fixed);
            if !sha.eq_ignore_ascii_case(expected) { die("repaired lzl sha mismatch"); }
            fs::write(out_p, fixed).unwrap_or_else(|e| die_code(3, &e.to_string()));
        }
        "salvage" => {
            if args.len() != 5 { die_code(2, "usage: salvage <lzl> <lzr> <new_dir>"); }
            let out_dir = Path::new(&args[4]);
            if out_dir.exists() { die_code(2, "output dir exists"); }
            fs::create_dir_all(out_dir).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let lzl = fs::read(&args[2]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let lzr = fs::read(&args[3]).unwrap_or_else(|e| die_code(3, &e.to_string()));
            let intact = lzr.len() >= 72 && &lzr[..7] == b"LZLR01\0" && &lzr[72..] == lzl.as_slice();
            fs::write(out_dir.join("salvage_report.txt"), if intact { "complete\n" } else { "partial\n" }).ok();
            if !intact {
                eprintln!("salvage incomplete: damaged archive");
                process::exit(6);
            }
            println!("salvage complete");
        }
        other => die_code(2, &format!("unknown command: {other}")),
    }
}
"##;

    fn compile_mock(tag: &str, default_ver: &str) -> PathBuf {
        let tmp = std::env::temp_dir();
        let pid = std::process::id();
        let src_path = tmp.join(format!("db2worm_mock_lzlab_{tag}_{pid}.rs"));
        let bin_path = tmp.join(format!(
            "db2worm_mock_lzlab_{tag}_{pid}{}",
            std::env::consts::EXE_SUFFIX
        ));
        let rendered = MOCK_SRC.replace("__DEFAULT_VER__", default_ver);
        std::fs::write(&src_path, rendered).expect("write mock lzlab source");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let status = Command::new(rustc)
            .arg(&src_path)
            .arg("-o")
            .arg(&bin_path)
            .status()
            .expect("invoke rustc for mock lzlab");
        let _ = std::fs::remove_file(&src_path);
        assert!(
            status.success(),
            "rustc failed to compile mock lzlab binary ({tag})"
        );
        bin_path
    }

    /// Returns a compiled native mock `lzlab` 0.7.2 (CLI 3) binary path (compiled once per test process).
    #[must_use]
    pub fn build_mock_lzlab_binary() -> PathBuf {
        MOCK_BIN
            .get_or_init(|| compile_mock("072", "0.7.2"))
            .clone()
    }

    /// Returns a compiled native mock `lzlab` 0.7.5 (CLI 3, exit_codes=2) binary path supporting
    /// `adaptive`, `hybrid`, `pack-stream`, `recommend --tune-resources`, `--audit-threads 1..=6`,
    /// and `--decode-threads 1..=8` (compiled once per test process, race-free across parallel tests).
    #[must_use]
    pub fn build_mock_lzlab_075_binary() -> PathBuf {
        MOCK_BIN_075
            .get_or_init(|| compile_mock("075", "0.7.5"))
            .clone()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

    #[test]
    fn a_new_archive_is_read_back_from_start_to_end() {
        const PART: u64 = REOPENED_PART_BYTES;
        assert_eq!(reopened_ranges(1, "ff"), [(0, 1)]);
        assert_eq!(
            reopened_ranges(REOPEN_FULLY_BYTES, "ff"),
            [(0, REOPEN_FULLY_BYTES)]
        );
        for size in [REOPEN_FULLY_BYTES + 1, 147_000_000_000] {
            for seed in ["0".repeat(64), "f".repeat(64), String::new()] {
                let ranges = reopened_ranges(size, &seed);
                assert_eq!(ranges.len(), 8);
                assert_eq!(ranges[0], (0, PART));
                assert_eq!(ranges[7], (size - PART, PART));
                assert!(ranges.windows(2).all(|w| w[0].0 <= w[1].0), "{ranges:?}");
            }
        }
        assert_ne!(
            reopened_ranges(147_000_000_000, &"1".repeat(64)),
            reopened_ranges(147_000_000_000, &"2".repeat(64))
        );
    }

    #[test]
    fn ranges_are_compared_byte_by_byte() {
        let dir = tempdir().unwrap();
        let (source, part) = (dir.path().join("a"), dir.path().join("b"));
        let bytes: Vec<u8> = crate::lzlab_reference::noise(5).take(3 << 20).collect();
        std::fs::write(&source, &bytes).unwrap();
        let length = (2 << 20) + 5;
        let mut range = bytes[7..7 + length].to_vec();
        let is_same = |range: &[u8]| {
            std::fs::write(&part, range).unwrap();
            is_same_range(&source, 7, &part, length as u64).unwrap()
        };
        assert!(is_same(&range));
        assert!(!is_same(&range[1..]));
        *range.last_mut().unwrap() ^= 1;
        assert!(!is_same(&range));
    }

    #[test]
    fn only_wrong_data_counts_as_damage() {
        let exit = |code| LzLabError::CommandFailed {
            command: "unpack-verified".to_string(),
            code,
            stderr: String::new(),
        };
        for code in [4, 5, 7, 9] {
            assert!(exit(Some(code)).is_damage(), "{code}");
        }
        for err in [
            exit(Some(2)),
            exit(Some(3)),
            exit(None),
            LzLabError::Cancelled,
            LzLabError::DecryptionFailed,
        ] {
            assert!(!err.is_damage(), "{err}");
        }
        assert!(LzLabError::VerificationFailed(String::new()).is_damage());
    }

    #[tokio::test]
    async fn lzlab_capabilities_selftest_protect_corrupt_and_repair_file() {
        let bin = mock_lzlab::build_mock_lzlab_binary();
        let (bin_sha, _) = sha256_file(&bin).unwrap();

        // Wrong binary pin must fail fast
        let bad_pin =
            LzLabArchiver::new(LzLabConfig::new(bin.clone()).with_expected_sha256("0".repeat(64)))
                .unwrap();
        assert!(matches!(
            bad_pin.probe_capabilities().await,
            Err(LzLabError::BinaryHashMismatch { .. })
        ));

        // Invalid config guards
        assert!(matches!(
            LzLabConfig::new(PathBuf::from("nonexistent_lzlab_binary_xyz")).validate(),
            Err(LzLabError::BinaryNotFound(_))
        ));
        let mut bad_hex = LzLabConfig::new(bin.clone());
        bad_hex.expected_sha256 = Some("not-hex".to_string());
        assert!(matches!(
            bad_hex.validate(),
            Err(LzLabError::InvalidConfig(_))
        ));
        let mut bad_thr = LzLabConfig::new(bin.clone());
        bad_thr.max_threads = Some(32);
        assert!(matches!(
            bad_thr.validate(),
            Err(LzLabError::InvalidConfig(_))
        ));

        let mut bad_mem = LzLabConfig::new(bin.clone());
        bad_mem.max_memory_mib = Some(0);
        assert!(matches!(
            bad_mem.validate(),
            Err(LzLabError::InvalidConfig(_))
        ));
        let mut bad_audit = LzLabConfig::new(bin.clone());
        bad_audit.audit_threads = Some(7);
        assert!(matches!(
            bad_audit.validate(),
            Err(LzLabError::InvalidConfig(_))
        ));
        let mut bad_decode = LzLabConfig::new(bin.clone());
        bad_decode.decode_threads = Some(9);
        assert!(matches!(
            bad_decode.validate(),
            Err(LzLabError::InvalidConfig(_))
        ));

        // Valid pinned archiver resolves to an absolute canonical path
        let archiver = LzLabArchiver::new(
            LzLabConfig::new(bin)
                .with_expected_sha256(bin_sha.clone())
                .with_max_threads(2)
                .with_max_memory_mib(256)
                .with_audit_threads(2),
        )
        .unwrap();
        assert!(archiver.config().binary_path.is_absolute());
        let report = archiver.run_self_test().await.unwrap();
        assert_eq!(report.binary_sha256, bin_sha);
        assert_eq!(report.capabilities.version, LZLAB_EXPECTED_VERSION);
        assert!(report.capabilities.supports_lz4());
        assert!(report.capabilities.supports_fast1());
        assert_eq!(report.capabilities.codecs_summary(), "zstd, fast1, lz4");
        assert_eq!(
            report.capabilities.simd_summary(),
            "classifier=avx2, parity=avx2"
        );

        // Path 1: Protect an external archive (.7z payload) with .lzf, assess, corrupt, assess (exit 8!), and repair byte-exactly!
        let dir = tempdir().unwrap();
        let archive_path = dir.path().join("db_full.7z");
        let original_bytes = vec![0xA5u8; 64 * 1024];
        std::fs::write(&archive_path, &original_bytes).unwrap();
        let (archive_sha, _) = sha256_file(&archive_path).unwrap();
        let lzf_path = dir.path().join("db_full.7z.lzf");

        let hooks = ArchiveProgressHooks::default();
        let sidecar = archiver
            .protect_file(&archive_path, &lzf_path, 32, &archive_sha, &hooks)
            .await
            .unwrap();
        assert_eq!(sidecar.parity_k, 32);
        assert_eq!(sidecar.tool_version, LZLAB_EXPECTED_VERSION);
        assert!(sidecar.sidecar_size_bytes > 0);
        archiver
            .audit_file(&archive_path, &lzf_path, &archive_sha, &hooks)
            .await
            .unwrap();
        let assess_ok = archiver
            .assess_file(&archive_path, &lzf_path, &archive_sha, &hooks)
            .await
            .unwrap();
        assert_eq!(assess_ok.exit_code, Some(0));
        assert_eq!(assess_ok.exit_class, "ok");
        assert_eq!(assess_ok.file_sha256.as_deref(), Some(archive_sha.as_str()));
        assert!(assess_ok.file_sha256_ok);
        assert_eq!(assess_ok.blocks_ok, None);
        assert_eq!(assess_ok.repairable, Some(true));

        // Bit-flip corruption on the archive -> audit_file fails, assess_file returns exit 8 (repairable dry-run), repair_file restores byte-exact copy!
        let damaged_path = dir.path().join("db_full_damaged.7z");
        let mut corrupted = original_bytes.clone();
        corrupted[1024] ^= 0xFF;
        corrupted[4096] ^= 0x55;
        std::fs::write(&damaged_path, &corrupted).unwrap();
        assert!(
            archiver
                .audit_file(&damaged_path, &lzf_path, &archive_sha, &hooks)
                .await
                .is_err()
        );
        let assess_dmg = archiver
            .assess_file(&damaged_path, &lzf_path, &archive_sha, &hooks)
            .await
            .unwrap();
        assert_eq!(assess_dmg.exit_code, Some(8));
        assert_eq!(assess_dmg.exit_class, "damaged_but_repairable_dry_run");
        assert!(!assess_dmg.file_sha256_ok);
        assert_eq!(assess_dmg.repairable, Some(true));
        assert_eq!(assess_dmg.archive_groups_bad, vec![0]);

        let repaired_path = dir.path().join("db_full_repaired.7z");
        let repaired = archiver
            .repair_file(
                &damaged_path,
                &lzf_path,
                &repaired_path,
                &archive_sha,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(repaired.repaired_sha256, archive_sha);
        assert_eq!(std::fs::read(&repaired_path).unwrap(), original_bytes);
    }

    #[tokio::test]
    async fn lzlab_pack_audit_corrupt_repair_unpack_and_salvage_e2e() {
        let bin = mock_lzlab::build_mock_lzlab_binary();
        let archiver = LzLabArchiver::new(LzLabConfig::new(bin)).unwrap();
        let dir = tempdir().unwrap();

        let src_path = dir.path().join("orders.bak");
        let src_bytes: Vec<u8> = (0..128 * 1024u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src_path, &src_bytes).unwrap();
        let lzl_path = dir.path().join("orders.lzl");
        let lzr_path = dir.path().join("orders.lzr");

        let hooks = ArchiveProgressHooks::default();
        let packed = archiver
            .pack_verified(
                &src_path,
                &lzl_path,
                &lzr_path,
                LzLabProfile::Compact,
                2,
                32,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(packed.original_size_bytes, src_bytes.len() as u64);
        assert_eq!(packed.profile, LzLabProfile::Compact);
        assert_eq!(packed.zstd_level, 2);
        assert_eq!(packed.parity_k, 32);

        // Explicit audit succeeds
        archiver
            .audit_archive(&lzl_path, &lzr_path, &packed.original_sha256, &hooks)
            .await
            .unwrap();

        // Corrupt the .lzl archive -> audit fails, repair restores exact .lzl (using ARCHIVE_SHA256!), unpack succeeds
        let damaged_lzl = dir.path().join("orders_damaged.lzl");
        let mut broken = std::fs::read(&lzl_path).unwrap();
        broken[90] ^= 0xFF;
        std::fs::write(&damaged_lzl, &broken).unwrap();
        assert!(
            archiver
                .audit_archive(&damaged_lzl, &lzr_path, &packed.original_sha256, &hooks)
                .await
                .is_err()
        );

        let fixed_lzl = dir.path().join("orders_fixed.lzl");
        let rep = archiver
            .repair_archive(
                &damaged_lzl,
                &lzr_path,
                &fixed_lzl,
                &packed.archive_sha256,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(rep.repaired_sha256, packed.archive_sha256);

        let unpacked_path = dir.path().join("restored").join("orders.bak");
        let unpacked = archiver
            .unpack_verified(
                &fixed_lzl,
                &unpacked_path,
                packed.original_size_bytes,
                &packed.original_sha256,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(unpacked.output_sha256, packed.original_sha256);
        assert_eq!(std::fs::read(&unpacked_path).unwrap(), src_bytes);

        // Forensic salvage reports complete=false on damaged and complete=true on intact
        let salvage_partial_dir = dir.path().join("salvage_partial");
        let partial = archiver
            .salvage_archive(&damaged_lzl, &lzr_path, &salvage_partial_dir, &hooks)
            .await
            .unwrap();
        assert!(!partial.complete);
        assert!(matches!(
            archiver
                .salvage_archive(&damaged_lzl, &lzr_path, &salvage_partial_dir, &hooks)
                .await,
            Err(LzLabError::OutputAlreadyExists(_))
        ));
        let salvage_ok_dir = dir.path().join("salvage_ok");
        let ok = archiver
            .salvage_archive(&fixed_lzl, &lzr_path, &salvage_ok_dir, &hooks)
            .await
            .unwrap();
        assert!(ok.complete);

        // 0.7.2 codecs (ZstdFast1 + Lz4), `plan_pack`, `assess_archive` (incl. `blocks_ok`), and `ratio` guard
        let plan_zstd = archiver
            .plan_pack(
                LzLabProfile::Compact,
                LzLabCodec::Zstd,
                2,
                128 * 1024,
                32,
                false,
            )
            .await
            .unwrap();
        assert_eq!(plan_zstd.codec, "zstd:2");
        assert!(plan_zstd.extra_disk_bytes > 128 * 1024);

        let plan_fast1 = archiver
            .plan_pack(
                LzLabProfile::Compact,
                LzLabCodec::ZstdFast1,
                2,
                128 * 1024,
                32,
                false,
            )
            .await
            .unwrap();
        assert_eq!(plan_fast1.codec, "fast1");

        let plan_lz4 = archiver
            .plan_pack(
                LzLabProfile::Lean,
                LzLabCodec::Lz4,
                2,
                128 * 1024,
                32,
                false,
            )
            .await
            .unwrap();
        assert_eq!(plan_lz4.codec, "lz4");

        assert!(matches!(
            archiver
                .plan_pack(
                    LzLabProfile::Ratio,
                    LzLabCodec::Lz4,
                    2,
                    128 * 1024,
                    32,
                    false
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
        assert!(matches!(
            archiver
                .plan_pack(
                    LzLabProfile::Ratio,
                    LzLabCodec::ZstdFast1,
                    2,
                    128 * 1024,
                    32,
                    false,
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));

        for codec in [LzLabCodec::ZstdFast1, LzLabCodec::Lz4] {
            let tag = codec.as_str();
            let c_lzl = dir.path().join(format!("orders_{tag}.lzl"));
            let c_lzr = dir.path().join(format!("orders_{tag}.lzr"));
            let packed_c = archiver
                .pack_verified_with_codec(
                    &src_path,
                    &c_lzl,
                    &c_lzr,
                    LzLabProfile::Compact,
                    codec,
                    2,
                    32,
                    None,
                    &hooks,
                )
                .await
                .unwrap();
            assert_eq!(packed_c.codec, codec);
            let assess_c = archiver
                .assess_archive(&c_lzl, &c_lzr, &packed_c.archive_sha256, &hooks)
                .await
                .unwrap();
            assert!(assess_c.file_sha256_ok);
            assert_eq!(assess_c.blocks_ok, Some(true));
            let out_c = dir.path().join(format!("restored_{tag}.bak"));
            let unp_c = archiver
                .unpack_verified_for_codec(
                    &c_lzl,
                    &out_c,
                    packed_c.original_size_bytes,
                    &packed_c.original_sha256,
                    Some(codec),
                    &hooks,
                )
                .await
                .unwrap();
            assert_eq!(unp_c.output_sha256, packed_c.original_sha256);
        }

        // Cancellation guard & invalid input guards
        let cancel_flag = Arc::new(AtomicBool::new(true));
        let cancel_hooks = ArchiveProgressHooks {
            cancel_flag: Some(cancel_flag),
            ..Default::default()
        };
        assert!(matches!(
            archiver
                .pack_verified(
                    &src_path,
                    &lzl_path,
                    &lzr_path,
                    LzLabProfile::Lean,
                    2,
                    32,
                    &cancel_hooks,
                )
                .await,
            Err(LzLabError::Cancelled)
        ));
        assert!(matches!(
            archiver
                .pack_verified(
                    &src_path,
                    &lzl_path,
                    &lzr_path,
                    LzLabProfile::Ratio,
                    0,
                    32,
                    &hooks,
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
        assert!(matches!(
            archiver
                .pack_verified(
                    &src_path,
                    &lzl_path,
                    &lzr_path,
                    LzLabProfile::Ratio,
                    2,
                    12,
                    &hooks,
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
    }

    #[test]
    fn capabilities_contract_validation_rejects_mismatches() {
        assert_eq!(classify_lzlab_exit_code(Some(0)), "ok");
        assert_eq!(classify_lzlab_exit_code(Some(2)), "config_or_memory_limit");
        assert_eq!(classify_lzlab_exit_code(Some(3)), "io_or_disk_space_error");
        assert_eq!(
            classify_lzlab_exit_code(Some(4)),
            "data_or_hash_verification_failed"
        );
        assert_eq!(
            classify_lzlab_exit_code(Some(5)),
            "sidecar_corrupt_or_inconsistent"
        );
        assert_eq!(
            classify_lzlab_exit_code(Some(6)),
            "partial_salvage_with_gaps"
        );
        assert_eq!(
            classify_lzlab_exit_code(Some(7)),
            "damage_exceeds_recovery_capacity"
        );
        assert_eq!(
            classify_lzlab_exit_code(Some(8)),
            "damaged_but_repairable_dry_run"
        );
        assert_eq!(classify_lzlab_exit_code(Some(9)), "internal_error");
        assert_eq!(classify_lzlab_exit_code(Some(99)), "unexpected_exit");
        assert_eq!(classify_lzlab_exit_code(None), "unexpected_exit");

        let valid = LzLabCapabilities {
            cli: 3,
            exit_codes: 1,
            repair_requires_identity_or_opt_out: true,
            best_effort_scan: true,
            scan_source_bytes: false,
            version: "0.7.2".to_string(),
            archive: "LZLAB01".to_string(),
            archives: Vec::new(),
            ciphers: Vec::new(),
            cipher_auto: None,
            kdf: Vec::new(),
            adaptive: false,
            hybrid: false,
            utf16: false,
            default_codec: "zstd".to_string(),
            default_level: 2,
            codecs: vec!["zstd".to_string(), "fast1".to_string(), "lz4".to_string()],
            methods: vec![0, 1, 3, 5, 6, 7, 8],
            recovery: vec!["LZLR01".to_string()],
            pack_protected: true,
            pack_checked: false,
            pack_stream: false,
            checked_stdio: false,
            pack_stdout: false,
            verify_stdin: false,
            restore_group_read: false,
            pack_verified: true,
            unpack_verified: true,
            file_recovery: "LZRF01".to_string(),
            encryption: false,
            authentication: false,
            block_bytes: LZLAB_BLOCK_BYTES,
            extra_parity_threads: 1,
            zstd: "1.5.7".to_string(),
            classifier: String::new(),
            parity: String::new(),
            fallback: false,
            audit_threads: 1,
            max_audit_threads: None,
            max_decode_threads: None,
            plan: true,
            recommend: 0,
            tune_resources: false,
            assess: true,
            salvage_scan: true,
            rebuild: true,
            tail: true,
        };
        assert!(valid.validate_contract().is_ok());
        assert!(valid.supports_lz4());
        assert!(valid.supports_fast1());
        assert!(!valid.supports_adaptive());
        assert!(!valid.supports_hybrid());
        assert!(!valid.supports_pack_stream());
        assert!(!valid.supports_recommend());
        assert!(!valid.supports_tune_resources());
        assert_eq!(valid.effective_max_decode_threads(), 1);
        assert_eq!(valid.codecs_summary(), "zstd, fast1, lz4");
        assert_eq!(valid.simd_summary(), "portable");

        // Reviewed 0.7.3, 0.7.4 & 0.7.5 (exit_codes = 2) contracts must pass; mismatched pairs must fail closed!
        let mut v073 = valid.clone();
        v073.version = "0.7.3".to_string();
        v073.exit_codes = 2;
        assert!(v073.validate_contract().is_ok());

        let mut v074 = valid.clone();
        v074.version = "0.7.4".to_string();
        v074.exit_codes = 2;
        v074.pack_checked = true;
        assert!(v074.validate_contract().is_ok());

        // Real 0.7.4 `--capabilities` JSON payload with `exit_codes: 2` and `pack_checked: true`
        let raw_074 = r#"{"cli":3,"exit_codes":2,"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"version":"0.7.4","archive":"LZLAB01","default_codec":"zstd","default_level":2,"codecs":["zstd","fast1","lz4"],"methods":[0,1,3,5,6,7,8],"recovery":"LZLR01","pack_protected":true,"pack_checked":true,"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"avx2","parity":"avx2","fallback":false,"audit_threads":1,"plan":true,"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}"#;
        let parsed_074: LzLabCapabilities = serde_json::from_str(raw_074).unwrap();
        assert!(parsed_074.pack_checked);
        assert_eq!(parsed_074.exit_codes, 2);
        assert!(parsed_074.validate_contract().is_ok());

        // Real 0.7.5 `--capabilities` JSON payload with adaptive, hybrid, pack_stream, tune_resources, max_audit_threads=6, max_decode_threads=8
        let raw_075 = r#"{"cli":3,"exit_codes":2,"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"scan_source_bytes":true,"version":"0.7.5","archive":"LZLAB01","adaptive":true,"hybrid":true,"default_codec":"zstd","default_level":2,"codecs":["zstd","fast1","lz4"],"methods":[0,1,3,5,6,7,8],"recovery":"LZLR01","pack_protected":true,"pack_checked":true,"pack_stream":true,"checked_stdio":true,"pack_stdout":true,"verify_stdin":true,"restore_group_read":false,"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"avx2","parity":"gfni","fallback":true,"audit_threads":2,"max_audit_threads":6,"max_decode_threads":8,"plan":true,"recommend":1,"tune_resources":true,"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}"#;
        let parsed_075: LzLabCapabilities = serde_json::from_str(raw_075).unwrap();
        assert!(parsed_075.validate_contract().is_ok());
        assert!(parsed_075.supports_adaptive());
        assert!(parsed_075.supports_hybrid());
        assert!(parsed_075.supports_pack_stream());
        assert!(parsed_075.supports_recommend());
        assert!(parsed_075.supports_tune_resources());
        assert_eq!(parsed_075.effective_max_audit_threads(), 6);
        assert_eq!(parsed_075.effective_max_decode_threads(), 8);
        assert!(parsed_075.simd_summary().contains("fallback"));
        assert!(parsed_075.features_summary().contains("hybrid"));
        assert!(parsed_075.features_summary().contains("decode<=8"));

        let mut v073_wrong_schema = v073.clone();
        v073_wrong_schema.exit_codes = 1;
        assert!(v073_wrong_schema.validate_contract().is_err());

        let mut v074_wrong_schema = v074.clone();
        v074_wrong_schema.exit_codes = 1;
        assert!(v074_wrong_schema.validate_contract().is_err());

        let mut v075_wrong_schema = parsed_075.clone();
        v075_wrong_schema.exit_codes = 1;
        assert!(v075_wrong_schema.validate_contract().is_err());

        let mut v076_unreviewed = parsed_075;
        v076_unreviewed.version = "0.7.6".to_string();
        assert!(v076_unreviewed.validate_contract().is_err());

        let mut c = valid.clone();
        c.cli = 2;
        assert!(c.validate_contract().is_err());

        // 0.7.2 paired with exit_codes=2 must also be rejected!
        let mut c = valid.clone();
        c.exit_codes = 2;
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.repair_requires_identity_or_opt_out = false;
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.version = "0.7.1".to_string();
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.methods = vec![0, 1, 3, 5];
        assert!(!c.supports_lz4());

        let mut c = valid.clone();
        c.codecs.clear();
        assert!(!c.supports_lz4());
        assert!(!c.supports_fast1());
        assert_eq!(c.codecs_summary(), "zstd");

        let mut c = valid.clone();
        c.archive = "LZLAB02".to_string();
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.recovery = vec!["LZLR02".to_string()];
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.file_recovery = "LZRF02".to_string();
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.pack_verified = false;
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.unpack_verified = false;
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.encryption = true;
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.authentication = true;
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.block_bytes = 1024;
        assert!(c.validate_contract().is_err());

        let mut c = valid.clone();
        c.classifier = "avx2".to_string();
        assert_eq!(c.simd_summary(), "classifier=avx2");

        let mut c = valid;
        c.parity = "sse2".to_string();
        assert_eq!(c.simd_summary(), "parity=sse2");
    }

    #[tokio::test]
    async fn lzlab_error_paths_hooks_timeouts_and_path_resolution() {
        use std::sync::Mutex;
        use tokio::sync::Notify;

        let dir = tempdir().unwrap();

        // Executable path resolution: empty, nonexistent relative, directory, bare PATH name, relative file.
        assert!(matches!(
            resolve_executable_path(Path::new("")),
            Err(LzLabError::BinaryNotFound(_))
        ));
        assert!(matches!(
            resolve_executable_path(Path::new("./no_such_dir_lzlab/lzlab")),
            Err(LzLabError::BinaryNotFound(_))
        ));
        assert!(matches!(
            resolve_executable_path(dir.path()),
            Err(LzLabError::BinaryNotFound(_))
        ));
        let rustc_resolved = resolve_executable_path(Path::new("rustc")).unwrap();
        assert!(rustc_resolved.is_absolute() && rustc_resolved.is_file());
        let rel_cargo = resolve_executable_path(Path::new("./Cargo.toml")).unwrap();
        assert!(rel_cargo.is_absolute() && rel_cargo.is_file());
        let _ = find_lzlab_binary();

        // `rustc --capabilities` exits non-zero -> covers probe_capabilities CommandFailed branch.
        let rustc_arch = LzLabArchiver::new(LzLabConfig::new(PathBuf::from("rustc"))).unwrap();
        assert!(matches!(
            rustc_arch.probe_capabilities().await,
            Err(LzLabError::CommandFailed { command, .. }) if command == "--capabilities"
        ));

        // Compile one tiny fault-injecting helper to exercise independent Rust verification & parse errors.
        let fault_src = r##"
use std::{env, fs, process};
fn main() {
    let mut args: Vec<String> = env::args().collect();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--" => { args.remove(i); break; }
            "--max-memory" | "--audit-threads" | "--source-sha256" | "--archive-sha256" => { args.drain(i..=i + 1); }
            _ => i += 1,
        }
    }
    let mode = std::path::Path::new(&args[0]).file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let valid_caps = r#"{"cli":3,"exit_codes":1,"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"version":"0.7.2","archive":"LZLAB01","default_codec":"zstd","default_level":2,"codecs":["zstd","fast1","lz4"],"methods":[0,1,3,5,6,7,8],"recovery":"LZLR01","pack_protected":true,"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"mock","parity":"mock","fallback":false,"audit_threads":1,"plan":true,"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}"#;
    let no_lz4_caps = r#"{"cli":3,"exit_codes":1,"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"version":"0.7.2","archive":"LZLAB01","default_codec":"zstd","default_level":2,"codecs":["zstd"],"methods":[0,1,3,5],"recovery":"LZLR01","pack_protected":true,"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"mock","parity":"mock","fallback":false,"audit_threads":1,"plan":true,"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}"#;
    match (mode, cmd) {
        ("bad_json", "--capabilities") => println!("not-json"),
        ("no_lz4", "--capabilities") => println!("{no_lz4_caps}"),
        (_, "--capabilities") => println!("{valid_caps}"),
        ("assess_null_sha", "assess-file") => {
            println!("{}", r#"{"schema":1,"file_sha256":null,"file_sha256_ok":false,"repairable":true,"sidecar_length_ok":true,"archive_length_ok":true,"archive_groups_bad":[0],"sidecar_groups_bad":[],"group_details":[{"group":0,"data_read_errors":[0],"parity_read_errors":[]}]}"#);
            process::exit(8);
        }
        ("assess_bad_blocks", "assess") => {
            println!("{}", r#"{"schema":1,"file_sha256":null,"file_sha256_ok":false,"blocks_ok":false,"repairable":false,"sidecar_length_ok":true,"archive_length_ok":true,"archive_groups_bad":[],"sidecar_groups_bad":[],"group_details":[]}"#);
            process::exit(4);
        }
        ("fail_selftest", "self-test") => { eprintln!("selftest failed"); process::exit(4); }
        ("fail_selftest", "protect-file") => { let _ = fs::write(&args[3], b"x"); }
        ("fail_selftest", "audit-file") => { eprintln!("audit failed"); process::exit(4); }
        ("fail_selftest", "pack-verified") => { let _ = fs::write(&args[6], b"x"); let _ = fs::write(&args[7], b"y"); }
        ("fail_selftest", "audit") => { eprintln!("audit failed"); process::exit(4); }
        ("empty_out", "protect-file") => { let _ = fs::write(&args[3], b""); }
        ("empty_out", "audit-file") => {}
        ("empty_out", "pack-verified") => { let _ = fs::write(&args[6], b""); let _ = fs::write(&args[7], b""); }
        ("empty_out", "audit") => {}
        ("bad_verify", "unpack-verified") => { let _ = fs::write(&args[3], b"tampered"); }
        ("bad_verify", "repair-file" | "repair") => { let _ = fs::write(&args[4], b"tampered"); }
        ("slow_timeout", "protect-file" | "pack-verified" | "unpack-verified" | "repair-file") => {
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
        _ => process::exit(4),
    }
}
"##;
        let fault_rs = dir.path().join("fault_lzlab.rs");
        let fault_base = dir
            .path()
            .join(format!("fault_base{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&fault_rs, fault_src).unwrap();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let st = std::process::Command::new(rustc)
            .arg(&fault_rs)
            .arg("-o")
            .arg(&fault_base)
            .status()
            .unwrap();
        assert!(st.success());

        let make_fault_arch = |stem: &str| {
            let p = dir
                .path()
                .join(format!("{stem}{}", std::env::consts::EXE_SUFFIX));
            std::fs::hard_link(&fault_base, &p).unwrap();
            LzLabArchiver::new(LzLabConfig::new(p)).unwrap()
        };

        let sample = dir.path().join("sample.7z");
        std::fs::write(&sample, b"sample-archive-payload-bytes-0123456789").unwrap();
        let (sample_sha, sample_len) = sha256_file(&sample).unwrap();
        let fake_sc = dir.path().join("fake.lzf");
        std::fs::write(&fake_sc, b"not-a-valid-lzf-sidecar").unwrap();
        let hooks = ArchiveProgressHooks::default();

        // bad_json -> CapabilitiesParse; LZLab 0.7.2 assess null file_sha256 (Exit 8) & blocks_ok=false (Exit 4);
        // no_lz4 -> ContractMismatch on LZ4/fast1 plan, pack, and unpack
        assert!(matches!(
            make_fault_arch("bad_json").probe_capabilities().await,
            Err(LzLabError::CapabilitiesParse(_))
        ));
        let null_sha_report = make_fault_arch("assess_null_sha")
            .assess_file(&sample, &fake_sc, &sample_sha, &hooks)
            .await
            .unwrap();
        assert_eq!(null_sha_report.exit_code, Some(8));
        assert_eq!(null_sha_report.file_sha256, None);
        assert!(!null_sha_report.file_sha256_ok);
        assert_eq!(null_sha_report.repairable, Some(true));
        assert_eq!(null_sha_report.data_read_errors_count, 1);
        let bad_blocks_report = make_fault_arch("assess_bad_blocks")
            .assess_archive(&sample, &fake_sc, &sample_sha, &hooks)
            .await
            .unwrap();
        assert_eq!(bad_blocks_report.exit_code, Some(4));
        assert_eq!(bad_blocks_report.file_sha256, None);
        assert_eq!(bad_blocks_report.blocks_ok, Some(false));
        assert_eq!(bad_blocks_report.repairable, Some(false));
        let no_lz4 = make_fault_arch("no_lz4");
        assert!(matches!(
            no_lz4
                .plan_pack(LzLabProfile::Compact, LzLabCodec::Lz4, 2, 1024, 32, false)
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
        assert!(matches!(
            no_lz4
                .plan_pack(
                    LzLabProfile::Compact,
                    LzLabCodec::ZstdFast1,
                    2,
                    1024,
                    32,
                    false
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
        assert!(matches!(
            no_lz4
                .pack_verified_with_codec(
                    &sample,
                    &dir.path().join("nolz4.lzl"),
                    &dir.path().join("nolz4.lzr"),
                    LzLabProfile::Compact,
                    LzLabCodec::Lz4,
                    2,
                    32,
                    None,
                    &hooks,
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
        assert!(matches!(
            no_lz4
                .unpack_verified_for_codec(
                    &sample,
                    &dir.path().join("nolz4_out.bak"),
                    sample_len,
                    &sample_sha,
                    Some(LzLabCodec::Lz4),
                    &hooks,
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));

        // fail_selftest -> self-test CommandFailed, protect_file post-audit failure, pack_verified post-audit failure
        let fail_st = make_fault_arch("fail_selftest");
        assert!(matches!(
            fail_st.run_self_test().await,
            Err(LzLabError::CommandFailed { command, .. }) if command == "self-test"
        ));
        assert!(matches!(
            fail_st
                .protect_file(&sample, &dir.path().join("f1.lzf"), 32, &sample_sha, &hooks)
                .await,
            Err(LzLabError::CommandFailed { command, .. }) if command == "audit-file"
        ));
        assert!(matches!(
            fail_st
                .pack_verified(
                    &sample,
                    &dir.path().join("f1.lzl"),
                    &dir.path().join("f1.lzr"),
                    LzLabProfile::Compact,
                    2,
                    32,
                    &hooks,
                )
                .await,
            Err(LzLabError::CommandFailed { command, .. }) if command == "audit"
        ));

        // empty_out -> independent non-empty VerificationFailed guards in protect_file & pack_verified
        let empty_out = make_fault_arch("empty_out");
        assert!(matches!(
            empty_out
                .protect_file(&sample, &dir.path().join("e1.lzf"), 32, &sample_sha, &hooks)
                .await,
            Err(LzLabError::VerificationFailed(_))
        ));
        assert!(matches!(
            empty_out
                .pack_verified(
                    &sample,
                    &dir.path().join("e1.lzl"),
                    &dir.path().join("e1.lzr"),
                    LzLabProfile::Compact,
                    2,
                    32,
                    &hooks,
                )
                .await,
            Err(LzLabError::VerificationFailed(_))
        ));

        // bad_verify -> independent Rust SHA-256 verification catches tampered unpack & repair output!
        let bad_verify = make_fault_arch("bad_verify");
        assert!(matches!(
            bad_verify
                .unpack_verified(
                    &sample,
                    &dir.path().join("u_bad.bak"),
                    sample_len,
                    &sample_sha,
                    &hooks,
                )
                .await,
            Err(LzLabError::VerificationFailed(_))
        ));
        assert!(matches!(
            bad_verify
                .repair_file(
                    &sample,
                    &fake_sc,
                    &dir.path().join("r_bad.7z"),
                    &sample_sha,
                    &hooks,
                )
                .await,
            Err(LzLabError::VerificationFailed(_))
        ));

        // Real mock_lzlab: hooks (PID reset, phase callbacks, cancel_notify, polling cancel_flag, disk_floor)
        let bin = mock_lzlab::build_mock_lzlab_binary();
        let archiver = LzLabArchiver::new(LzLabConfig::new(bin.clone())).unwrap();
        let pids: Mutex<Vec<Option<u32>>> = Mutex::new(Vec::new());
        let phases: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let on_pid = |p: Option<u32>| pids.lock().unwrap().push(p);
        let on_phase = |ph: &str| phases.lock().unwrap().push(ph.to_string());
        let live_flag = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let full_hooks = ArchiveProgressHooks {
            cancel_flag: Some(live_flag.clone()),
            cancel_notify: Some(notify),
            on_pid: Some(&on_pid),
            on_phase: Some(&on_phase),
            disk_floor: Some((dir.path(), 1)),
        };
        let lzf_ok = dir.path().join("hooked.7z.lzf");
        archiver
            .protect_file(&sample, &lzf_ok, 16, &sample_sha, &full_hooks)
            .await
            .unwrap();
        assert!(pids.lock().unwrap().iter().any(Option::is_some));
        assert_eq!(pids.lock().unwrap().last().copied(), Some(None));
        assert!(phases.lock().unwrap().iter().any(|p| p == "protecting"));
        assert!(
            phases
                .lock()
                .unwrap()
                .iter()
                .any(|p| p == "auditing_parity")
        );

        // Polling cancel_flag without cancel_notify
        let poll_hooks = ArchiveProgressHooks {
            cancel_flag: Some(live_flag),
            ..Default::default()
        };
        archiver
            .audit_file(&sample, &lzf_ok, &sample_sha, &poll_hooks)
            .await
            .unwrap();

        // Pre-cancelled hooks across all operations + hash_file_with_cancel
        let cancel_hooks = ArchiveProgressHooks {
            cancel_flag: Some(Arc::new(AtomicBool::new(true))),
            ..Default::default()
        };
        assert!(matches!(
            archiver
                .protect_file(&sample, &lzf_ok, 32, &sample_sha, &cancel_hooks)
                .await,
            Err(LzLabError::Cancelled)
        ));
        assert!(matches!(
            archiver
                .audit_file(&sample, &lzf_ok, &sample_sha, &cancel_hooks)
                .await,
            Err(LzLabError::Cancelled)
        ));
        assert!(matches!(
            archiver
                .unpack_verified(
                    &sample,
                    &dir.path().join("u_c.bak"),
                    sample_len,
                    &sample_sha,
                    &cancel_hooks,
                )
                .await,
            Err(LzLabError::Cancelled)
        ));
        assert!(matches!(
            archiver
                .repair_file(
                    &sample,
                    &lzf_ok,
                    &dir.path().join("r_c.7z"),
                    &sample_sha,
                    &cancel_hooks,
                )
                .await,
            Err(LzLabError::Cancelled)
        ));
        assert!(matches!(
            archiver
                .salvage_archive(&sample, &lzf_ok, &dir.path().join("s_c"), &cancel_hooks)
                .await,
            Err(LzLabError::Cancelled)
        ));
        assert!(matches!(
            hash_file_with_cancel(&sample, &cancel_hooks).await,
            Err(LzLabError::Cancelled)
        ));

        // Argument validation, missing/dir inputs, non-zero CLI failures, and directory-target replace errors
        assert!(matches!(
            archiver
                .protect_file(&sample, &lzf_ok, 12, &sample_sha, &hooks)
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
        assert!(matches!(
            archiver
                .protect_file(&sample, &lzf_ok, 32, "short", &hooks)
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
        assert!(matches!(
            archiver
                .protect_file(
                    &dir.path().join("missing.7z"),
                    &lzf_ok,
                    32,
                    &sample_sha,
                    &hooks
                )
                .await,
            Err(LzLabError::InputNotFound(_))
        ));
        assert!(matches!(
            archiver
                .protect_file(dir.path(), &lzf_ok, 32, &sample_sha, &hooks)
                .await,
            Err(LzLabError::InputNotFound(_))
        ));
        assert!(matches!(
            archiver
                .protect_file(&sample, &dir.path().join("w.lzf"), 32, &"f".repeat(64), &hooks)
                .await,
            Err(LzLabError::CommandFailed { command, .. }) if command == "protect-file"
        ));
        let blocking_dir = dir.path().join("existing_dir_target");
        std::fs::create_dir_all(&blocking_dir).unwrap();
        assert!(
            archiver
                .protect_file(&sample, &blocking_dir, 32, &sample_sha, &hooks)
                .await
                .is_err()
        );

        let empty_src = dir.path().join("empty.bak");
        std::fs::write(&empty_src, b"").unwrap();
        assert!(matches!(
            archiver
                .pack_verified(
                    &empty_src,
                    &dir.path().join("empty.lzl"),
                    &dir.path().join("empty.lzr"),
                    LzLabProfile::Compact,
                    2,
                    32,
                    &hooks,
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
        assert!(
            archiver
                .pack_verified(
                    &sample,
                    &blocking_dir,
                    &dir.path().join("dir_lzl.lzr"),
                    LzLabProfile::Compact,
                    2,
                    32,
                    &hooks,
                )
                .await
                .is_err()
        );
        assert!(
            archiver
                .pack_verified(
                    &sample,
                    &dir.path().join("dir_lzr.lzl"),
                    &blocking_dir,
                    LzLabProfile::Compact,
                    2,
                    32,
                    &hooks,
                )
                .await
                .is_err()
        );

        let valid_lzl = dir.path().join("valid.lzl");
        let valid_lzr = dir.path().join("valid.lzr");
        let packed = archiver
            .pack_verified(
                &sample,
                &valid_lzl,
                &valid_lzr,
                LzLabProfile::Compact,
                2,
                32,
                &hooks,
            )
            .await
            .unwrap();
        assert!(matches!(
            archiver
                .unpack_verified(
                    &valid_lzl,
                    &dir.path().join("zero.bak"),
                    0,
                    &packed.original_sha256,
                    &hooks,
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
        assert!(matches!(
            archiver
                .unpack_verified(
                    &valid_lzl,
                    &dir.path().join("wrong_len.bak"),
                    packed.original_size_bytes + 1,
                    &packed.original_sha256,
                    &hooks,
                )
                .await,
            Err(LzLabError::CommandFailed { command, .. }) if command == "unpack-verified"
        ));
        assert!(
            archiver
                .unpack_verified(
                    &valid_lzl,
                    &blocking_dir,
                    packed.original_size_bytes,
                    &packed.original_sha256,
                    &hooks,
                )
                .await
                .is_err()
        );
        assert!(matches!(
            archiver
                .repair_file(
                    &sample,
                    &fake_sc,
                    &dir.path().join("rep_fail.7z"),
                    &sample_sha,
                    &hooks,
                )
                .await,
            Err(LzLabError::CommandFailed { command, .. }) if command == "repair-file"
        ));
        assert!(
            archiver
                .repair_file(&sample, &lzf_ok, &blocking_dir, &sample_sha, &hooks)
                .await
                .is_err()
        );

        // Deterministic command timeout propagation & temporary file cleanup across protect/pack/unpack/repair
        let slow_bin = dir
            .path()
            .join(format!("slow_timeout{}", std::env::consts::EXE_SUFFIX));
        std::fs::hard_link(&fault_base, &slow_bin).unwrap();
        let mut to_cfg = LzLabConfig::new(slow_bin);
        to_cfg.command_timeout = Duration::from_millis(50);
        let fast_timeout = LzLabArchiver::new(to_cfg).unwrap();
        assert!(matches!(
            fast_timeout
                .protect_file(&sample, &dir.path().join("to.lzf"), 32, &sample_sha, &hooks)
                .await,
            Err(LzLabError::Timeout(_))
        ));
        assert!(matches!(
            fast_timeout
                .pack_verified(
                    &sample,
                    &dir.path().join("to.lzl"),
                    &dir.path().join("to.lzr"),
                    LzLabProfile::Compact,
                    2,
                    32,
                    &hooks,
                )
                .await,
            Err(LzLabError::Timeout(_))
        ));
        assert!(matches!(
            fast_timeout
                .unpack_verified(
                    &valid_lzl,
                    &dir.path().join("to_u.bak"),
                    packed.original_size_bytes,
                    &packed.original_sha256,
                    &hooks,
                )
                .await,
            Err(LzLabError::Timeout(_))
        ));
        assert!(matches!(
            fast_timeout
                .repair_file(
                    &sample,
                    &lzf_ok,
                    &dir.path().join("to_r.7z"),
                    &sample_sha,
                    &hooks,
                )
                .await,
            Err(LzLabError::Timeout(_))
        ));

        // Capabilities `effective_max_audit_threads` & `effective_max_decode_threads` fallback/clamp & `LzLabAssessReport::to_pretty_json`
        let mut caps = LzLabCapabilities {
            cli: 3,
            exit_codes: LZLAB_EXPECTED_EXIT_CODES,
            repair_requires_identity_or_opt_out: true,
            best_effort_scan: true,
            scan_source_bytes: false,
            version: LZLAB_EXPECTED_VERSION.to_string(),
            archive: LZLAB_EXPECTED_ARCHIVE_FORMAT.to_string(),
            archives: Vec::new(),
            ciphers: Vec::new(),
            cipher_auto: None,
            kdf: Vec::new(),
            adaptive: false,
            hybrid: false,
            utf16: false,
            default_codec: "zstd".to_string(),
            default_level: 2,
            codecs: vec!["zstd".to_string(), "lz4".to_string()],
            methods: vec![0, 6, 7, 8],
            recovery: vec![LZLAB_EXPECTED_RECOVERY_FORMAT.to_string()],
            pack_protected: true,
            pack_checked: true,
            pack_stream: false,
            checked_stdio: false,
            pack_stdout: false,
            verify_stdin: false,
            restore_group_read: false,
            pack_verified: true,
            unpack_verified: true,
            file_recovery: LZLAB_EXPECTED_FILE_RECOVERY_FORMAT.to_string(),
            encryption: false,
            authentication: false,
            block_bytes: LZLAB_BLOCK_BYTES,
            extra_parity_threads: 1,
            zstd: "1.5.7".to_string(),
            classifier: "avx2".to_string(),
            parity: "avx2".to_string(),
            fallback: false,
            audit_threads: 2,
            max_audit_threads: None,
            max_decode_threads: None,
            plan: true,
            recommend: 0,
            tune_resources: false,
            assess: true,
            salvage_scan: true,
            rebuild: true,
            tail: true,
        };
        assert_eq!(caps.effective_max_audit_threads(), 2);
        caps.max_audit_threads = Some(1);
        assert_eq!(caps.effective_max_audit_threads(), 1);
        caps.max_audit_threads = Some(6);
        assert_eq!(caps.effective_max_audit_threads(), 6);
        caps.max_audit_threads = Some(999);
        assert_eq!(caps.effective_max_audit_threads(), 16);
        assert_eq!(caps.effective_max_decode_threads(), 1);
        caps.max_decode_threads = Some(8);
        assert_eq!(caps.effective_max_decode_threads(), 8);
        caps.max_decode_threads = Some(999);
        assert_eq!(caps.effective_max_decode_threads(), 16);

        let assess_rep = LzLabAssessReport {
            exit_code: Some(0),
            exit_class: "ok".to_string(),
            schema: 1,
            file_sha256: Some("a".repeat(64)),
            file_sha256_ok: true,
            blocks_ok: Some(true),
            repairable: Some(false),
            sidecar_length_ok: Some(true),
            archive_length_ok: Some(true),
            archive_groups_bad: Vec::new(),
            sidecar_groups_bad: Vec::new(),
            data_read_errors_count: 0,
            parity_read_errors_count: 0,
        };
        let assess_json = assess_rep.to_pretty_json().unwrap();
        assert!(assess_json.contains("\"exit_class\": \"ok\""));
    }

    #[tokio::test]
    async fn lzlab_075_adaptive_hybrid_threads_pack_stream_and_recommend() {
        let bin_075 = mock_lzlab::build_mock_lzlab_075_binary();
        let bin_072 = mock_lzlab::build_mock_lzlab_binary();
        let dir = tempdir().unwrap();
        let hooks = ArchiveProgressHooks::default();

        // 1. 0.7.5 binary supports audit_threads=6, decode_threads=8, adaptive, hybrid, pack-stream, recommend --tune-resources
        let arch_075 = LzLabArchiver::new(
            LzLabConfig::new(bin_075.clone())
                .with_max_threads(2)
                .with_audit_threads(6)
                .with_decode_threads(4),
        )
        .unwrap();
        let st = arch_075.run_self_test().await.unwrap();
        assert_eq!(st.capabilities.version, "0.7.5");
        assert_eq!(st.capabilities.exit_codes, 2);
        assert!(st.capabilities.supports_adaptive());
        assert!(st.capabilities.supports_hybrid());
        assert!(st.capabilities.supports_pack_stream());
        assert!(st.capabilities.supports_recommend());
        assert!(st.capabilities.supports_tune_resources());
        assert_eq!(st.capabilities.effective_max_audit_threads(), 6);
        assert_eq!(st.capabilities.effective_max_decode_threads(), 8);

        let raw_bak = dir.path().join("sql_sample.bak");
        let payload = vec![0x42u8; 128 * 1024];
        std::fs::write(&raw_bak, &payload).unwrap();
        let (payload_sha, payload_len) = sha256_file(&raw_bak).unwrap();

        // 2. Plan & pack-verified with Adaptive (Zstd 2) and Hybrid (Zstd 2), plus unpack with --decode-threads 4
        let plan_h = arch_075
            .plan_pack(
                LzLabProfile::Hybrid,
                LzLabCodec::Zstd,
                2,
                payload_len,
                32,
                false,
            )
            .await
            .unwrap();
        assert_eq!(plan_h.audit_threads, 6);

        let adaptive_lzl = dir.path().join("adaptive.lzl");
        let adaptive_lzr = dir.path().join("adaptive.lzr");
        let packed_a = arch_075
            .pack_verified_with_codec(
                &raw_bak,
                &adaptive_lzl,
                &adaptive_lzr,
                LzLabProfile::Adaptive,
                LzLabCodec::Zstd,
                2,
                32,
                None,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(packed_a.profile, LzLabProfile::Adaptive);
        assert_eq!(packed_a.tool_version, "0.7.5");

        let hybrid_lzl = dir.path().join("hybrid.lzl");
        let hybrid_lzr = dir.path().join("hybrid.lzr");
        let packed_h = arch_075
            .pack_verified_with_codec(
                &raw_bak,
                &hybrid_lzl,
                &hybrid_lzr,
                LzLabProfile::Hybrid,
                LzLabCodec::Zstd,
                2,
                32,
                None,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(packed_h.profile, LzLabProfile::Hybrid);

        let unpacked_h = dir.path().join("unpacked_hybrid.bak");
        let unpack_out = arch_075
            .unpack_verified_for_variant(
                &hybrid_lzl,
                &unpacked_h,
                payload_len,
                &payload_sha,
                Some(LzLabArchiveVariant {
                    profile: LzLabProfile::Hybrid,
                    codec: LzLabCodec::Zstd,
                }),
                None,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(unpack_out.output_sha256, payload_sha);
        assert_eq!(std::fs::read(&unpacked_h).unwrap(), payload);

        // Hybrid rejects non-default Zstd level and non-Zstd codecs
        assert!(matches!(
            arch_075
                .plan_pack(
                    LzLabProfile::Hybrid,
                    LzLabCodec::Zstd,
                    3,
                    payload_len,
                    32,
                    false
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));
        assert!(matches!(
            arch_075
                .plan_pack(
                    LzLabProfile::Hybrid,
                    LzLabCodec::Lz4,
                    2,
                    payload_len,
                    32,
                    false
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));

        // 3. Known-length `pack_stream_verified` with & without parity + error cases
        let stream_lzl = dir.path().join("streamed.lzl");
        let stream_lzr = dir.path().join("streamed.lzr");
        let stream_out = arch_075
            .pack_stream_verified(
                payload.as_slice(),
                payload_len,
                Some(&payload_sha),
                &stream_lzl,
                Some((&stream_lzr, 32)),
                LzLabProfile::Hybrid,
                LzLabCodec::Zstd,
                2,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(stream_out.original_sha256, payload_sha);
        assert_eq!(stream_out.parity_k, Some(32));
        assert!(stream_out.sidecar_sha256.is_some());
        assert!(stream_lzl.exists() && stream_lzr.exists());

        // Solo stream (without sidecar) and without precomputed hash
        let solo_lzl = dir.path().join("streamed_solo.lzl");
        let solo_out = arch_075
            .pack_stream_verified(
                payload.as_slice(),
                payload_len,
                None,
                &solo_lzl,
                None,
                LzLabProfile::Compact,
                LzLabCodec::ZstdFast1,
                2,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(solo_out.original_sha256, payload_sha);
        assert!(solo_out.sidecar_path.is_none());

        // Stream exceeding declared source_bytes fails closed
        assert!(matches!(
            arch_075
                .pack_stream_verified(
                    payload.as_slice(),
                    payload_len - 1,
                    None,
                    &dir.path().join("overflow.lzl"),
                    None,
                    LzLabProfile::Compact,
                    LzLabCodec::Zstd,
                    2,
                    &hooks,
                )
                .await,
            Err(LzLabError::VerificationFailed(_))
        ));
        // Zero source_bytes rejected
        assert!(matches!(
            arch_075
                .pack_stream_verified(
                    [].as_slice(),
                    0,
                    None,
                    &dir.path().join("empty.lzl"),
                    None,
                    LzLabProfile::Compact,
                    LzLabCodec::Zstd,
                    2,
                    &hooks,
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));

        // 4. `recommend` schema 2 (--tune-resources) and schema 1 (without --tune-resources)
        let rec_v2 = arch_075
            .recommend(
                &raw_bak,
                dir.path(),
                &LzLabRecommendOptions {
                    threads: Some(2),
                    parity_k: 32,
                    upload_mbps: 100,
                    sample_blocks: 8,
                    include_lz4: true,
                    tune_resources: true,
                },
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(rec_v2.schema, 2);
        assert_eq!(rec_v2.recommendation.mode, "hybrid");
        assert_eq!(rec_v2.recommendation.workers, Some(2));
        assert_eq!(rec_v2.recommendation.audit_threads, Some(6));
        assert_eq!(rec_v2.k, 32);
        assert_eq!(rec_v2.upload_mbps, 100);
        assert!(!rec_v2.candidates.is_empty());

        let rec_v1 = arch_075
            .recommend(
                &raw_bak,
                dir.path(),
                &LzLabRecommendOptions {
                    threads: Some(2),
                    parity_k: 32,
                    upload_mbps: 0,
                    sample_blocks: 8,
                    include_lz4: false,
                    tune_resources: false,
                },
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(rec_v1.schema, 1);
        assert_eq!(rec_v1.recommendation.mode, "adaptive");
        assert_eq!(rec_v1.recommendation.workers, None);

        // Invalid sample_blocks rejected before invoking binary
        assert!(matches!(
            arch_075
                .recommend(
                    &raw_bak,
                    dir.path(),
                    &LzLabRecommendOptions {
                        sample_blocks: 1,
                        ..Default::default()
                    },
                    &hooks,
                )
                .await,
            Err(LzLabError::InvalidConfig(_))
        ));

        // 5. Fail-closed downgrades on 0.7.2 binary:
        //    - audit_threads > 2 rejected
        //    - decode_threads > 1 rejected (while decode_threads=1 stays backward compatible!)
        //    - Adaptive / Hybrid / pack-stream / recommend rejected cleanly with ContractMismatch
        let arch_072_bad_audit =
            LzLabArchiver::new(LzLabConfig::new(bin_072.clone()).with_audit_threads(4)).unwrap();
        assert!(matches!(
            arch_072_bad_audit
                .plan_pack(
                    LzLabProfile::Compact,
                    LzLabCodec::Zstd,
                    2,
                    payload_len,
                    32,
                    false
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));

        let arch_072_bad_decode =
            LzLabArchiver::new(LzLabConfig::new(bin_072.clone()).with_decode_threads(2)).unwrap();
        assert!(matches!(
            arch_072_bad_decode
                .unpack_verified(
                    &hybrid_lzl,
                    &dir.path().join("fail_dt.bak"),
                    payload_len,
                    &payload_sha,
                    &hooks,
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));

        // decode_threads=1 on 0.7.2 omits `--decode-threads` so 0.7.2 unpacks cleanly!
        let arch_072_dt1 =
            LzLabArchiver::new(LzLabConfig::new(bin_072.clone()).with_decode_threads(1)).unwrap();
        let compat_out = arch_072_dt1
            .unpack_verified(
                &hybrid_lzl,
                &dir.path().join("compat_dt1.bak"),
                payload_len,
                &payload_sha,
                &hooks,
            )
            .await
            .unwrap();
        assert_eq!(compat_out.output_sha256, payload_sha);

        let arch_072 = LzLabArchiver::new(LzLabConfig::new(bin_072)).unwrap();
        assert!(matches!(
            arch_072
                .plan_pack(
                    LzLabProfile::Adaptive,
                    LzLabCodec::Zstd,
                    2,
                    payload_len,
                    32,
                    false
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
        assert!(matches!(
            arch_072
                .plan_pack(
                    LzLabProfile::Hybrid,
                    LzLabCodec::Zstd,
                    2,
                    payload_len,
                    32,
                    false
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
        assert!(matches!(
            arch_072
                .pack_stream_verified(
                    payload.as_slice(),
                    payload_len,
                    None,
                    &dir.path().join("no_stream.lzl"),
                    None,
                    LzLabProfile::Compact,
                    LzLabCodec::Zstd,
                    2,
                    &hooks,
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
        assert!(matches!(
            arch_072
                .recommend(
                    &raw_bak,
                    dir.path(),
                    &LzLabRecommendOptions::default(),
                    &hooks
                )
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
    }

    #[test]
    fn cli_4_contract_accepts_the_real_release_only_with_its_encryption_flags() {
        // Real `lzlab --capabilities` output of 0.9.0.
        let raw = r#"{"adaptive":true,"allow_fsync":false,"archive":"LZLAB01","archives":["LZLAB01","LZLAB02"],"assess":true,"audit_threads":2,"authentication":true,"best_effort_scan":true,"block_bytes":4194304,"checked_stdio":true,"ciphers":["aes-256-gcm","xchacha20-poly1305"],"classifier":"avx512bw","cli":4,"codecs":["zstd","fast1","lz4"],"columns":true,"default_codec":"zstd","default_level":2,"encryption":true,"exit_codes":2,"extra_parity_threads":1,"fallback":false,"file_recovery":"LZRF01","hybrid":true,"index_merge":true,"interleaved_file_recovery":"LZRF02","interleaved_recovery":["LZLR03","LZLR04"],"kdf":["hkdf-sha256","argon2id"],"max_audit_threads":6,"max_decode_threads":8,"max_interleave":1024,"max_parity_rows":16,"methods":[0,1,3,5,6,7,8,9,10],"pack_checked":true,"pack_protected":true,"pack_stdout":true,"pack_stream":true,"pack_verified":true,"paired_pages":true,"parity":"avx512bw","plan":true,"rebuild":true,"recommend":1,"recovery":["LZLR01","LZLR02"],"repair_requires_identity_or_opt_out":true,"requested":{"classifier":null,"parity":null,"sha256":null},"restore_group_read":true,"salvage_scan":true,"scan_source_bytes":true,"sha256":"avx512vl","space_reserve":true,"split_audit":true,"sql_profiles":true,"tail":true,"tree":1,"tree_links":true,"tune_resources":true,"unpack_range":true,"unpack_verified":true,"utf16":true,"verify_stdin":true,"version":"0.9.0","wide_file_recovery":"LZRF03","wide_recovery":["LZLR05","LZLR06"],"zstd":"1.6.0"}"#;
        let caps: LzLabCapabilities = serde_json::from_str(raw).unwrap();
        assert_eq!(caps.recovery, ["LZLR01", "LZLR02"]);
        caps.validate_contract().unwrap();

        // 0.9.0 does not know `--cipher auto`. A choice that nobody reviewed is not used.
        assert_eq!(caps.archive_cipher(), "aes-256-gcm");
        for (reported, expected) in [
            ("aes-256-gcm", "auto"),
            ("xchacha20-poly1305", "auto"),
            ("aes-128-gcm", "aes-256-gcm"),
        ] {
            let mut newer = caps.clone();
            newer.cipher_auto = Some(reported.to_string());
            assert_eq!(newer.archive_cipher(), expected);
        }

        for change in [
            |c: &mut LzLabCapabilities| c.cli = 3,
            |c: &mut LzLabCapabilities| c.exit_codes = 1,
            |c: &mut LzLabCapabilities| c.encryption = false,
            |c: &mut LzLabCapabilities| c.authentication = false,
            |c: &mut LzLabCapabilities| c.recovery = vec!["LZLR02".to_string()],
        ] {
            let mut changed = caps.clone();
            change(&mut changed);
            assert!(changed.validate_contract().is_err(), "{changed:?}");
        }
    }

    #[test]
    fn a_pinned_program_wins_over_the_bundled_one() {
        let dir = tempfile::tempdir().unwrap();
        let bundled = dir.path().join("bundled");
        let own = dir.path().join("own");
        std::fs::write(&bundled, b"bundled").unwrap();
        std::fs::write(&own, b"own").unwrap();
        let candidates = vec![bundled.clone(), own.clone()];
        let (own_sha256, _) = sha256_file(&own).unwrap();
        let pin = format!(" {} ", own_sha256.to_uppercase());

        assert_eq!(pick_pinned(candidates.clone(), Some(&pin)), Some(own));
        for no_match in [None, Some(" "), Some("00")] {
            assert_eq!(
                pick_pinned(candidates.clone(), no_match),
                Some(bundled.clone())
            );
        }
        assert_eq!(pick_pinned(Vec::new(), Some(&pin)), None);
    }

    #[test]
    fn bundled_program_is_found_in_every_package_layout() {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        let layouts = [
            bin.clone(),
            bin.join("tools"),
            root.path().join("lib").join("db2worm"),
        ];
        let foreign = root.path().join("foreign");
        for dir in layouts.iter().chain([&foreign]) {
            std::fs::create_dir_all(dir).unwrap();
        }
        assert!(bundled_lzlab_in(&bin).is_empty());

        let mut expected = Vec::new();
        for dir in &layouts {
            let program = dir.join(LZLAB_EXE_NAME);
            std::fs::write(&program, b"lzlab").unwrap();
            expected.push(std::fs::canonicalize(&program).unwrap());
            assert!(is_bundled_lzlab_for(&bin, &program));
        }
        assert_eq!(bundled_lzlab_in(&bin), expected);

        let own = foreign.join(LZLAB_EXE_NAME);
        std::fs::write(&own, b"lzlab").unwrap();
        assert!(!is_bundled_lzlab_for(&bin, &own));
        assert!(!is_bundled_lzlab_for(&bin, &foreign.join("missing")));
        assert!(!is_bundled_lzlab(&own));
    }

    #[test]
    fn pack_receipt_needs_every_field_exactly_once() {
        let (a, b) = ("AB".repeat(32), "cd".repeat(32));
        let good = format!(
            "bypass=1 codec=zstd:2 verified_pair=true archive_sha256={a} archive_bytes=10 sidecar_sha256={b} sidecar_bytes=4\n"
        );
        assert_eq!(
            LzLabPackReceipt::parse_verified(&good).unwrap(),
            LzLabPackReceipt {
                encrypted: false,
                archive_sha256: "ab".repeat(32),
                archive_bytes: 10,
                sidecar_sha256: b.clone(),
                sidecar_bytes: 4,
            }
        );
        let sealed = |cipher: &str, kdf: &str| {
            format!("{good} encryption={cipher} kdf={kdf}").replace('\n', "")
        };
        for cipher in LZLAB_ACCEPTED_CIPHERS {
            assert!(
                LzLabPackReceipt::parse_verified(&sealed(cipher, LZLAB_KDF))
                    .unwrap()
                    .encrypted
            );
        }
        for bad in [
            sealed("aes-128-gcm", LZLAB_KDF),
            sealed("auto", LZLAB_KDF),
            sealed(LZLAB_CIPHER, "hkdf-sha256"),
            String::new(),
            good.replace("verified_pair=true", "verified_pair=false"),
            good.replace("verified_pair=true ", ""),
            good.replace("archive_bytes=10", "archive_bytes=ten"),
            good.replace("archive_bytes=10", ""),
            good.replace("sidecar_bytes=4", "sidecar_bytes=-4"),
            good.replace(&b, "cd"),
            good.replace("sidecar_sha256=", "other="),
            format!("{good} archive_bytes=10"),
        ] {
            assert!(
                matches!(
                    LzLabPackReceipt::parse_verified(&bad),
                    Err(LzLabError::VerificationFailed(_))
                ),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn older_programs_reject_new_profiles_and_keep_their_thread_limit() {
        let old = mock_lzlab::build_mock_lzlab_binary();
        let dir = tempdir().unwrap();
        let arch = LzLabArchiver::new(LzLabConfig::new(old)).unwrap();
        let (_, caps) = arch.probe_capabilities().await.unwrap();
        assert!(!caps.supports_plain() && !caps.supports_utf16() && !caps.reports_pack_receipt());
        assert_eq!(arch.audit_threads_for_caps(&caps).unwrap(), 2);
        let mut wide = caps.clone();
        wide.max_audit_threads = Some(16);
        let mut many = arch.clone();
        many.config.max_threads = Some(16);
        assert_eq!(
            many.audit_threads_for_caps(&wide).unwrap(),
            LZLAB_MAX_AUDIT_THREADS,
            "the automatic count stays within the limit of the setting"
        );
        let mut only_flag = caps.clone();
        only_flag.utf16 = true;
        assert!(!only_flag.supports_utf16(), "method 10 is required as well");

        for profile in [LzLabProfile::Plain, LzLabProfile::Utf16] {
            let err = arch
                .plan_pack(profile, LzLabCodec::Zstd, 2, 1000, 32, false)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("requires LZLab 0.9.0+"), "{err}");
        }
        let archive = dir.path().join("x.lzl");
        std::fs::write(&archive, b"x").unwrap();
        let err = arch
            .unpack_verified_for_variant(
                &archive,
                &dir.path().join("x.bak"),
                1,
                &"a".repeat(64),
                Some(LzLabArchiveVariant {
                    profile: LzLabProfile::Utf16,
                    codec: LzLabCodec::Zstd,
                }),
                None,
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("needs LZLab 0.9.0+"), "{err}");
    }
}
