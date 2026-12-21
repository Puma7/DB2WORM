use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use db2worm_core::{
    CoreError, LZLAB_BLOCK_BYTES, LZLAB_MAX_ZSTD_LEVEL, LZLAB_MIN_ZSTD_LEVEL, LzLabCodec,
    LzLabProfile, OperationId, atomic_replace_file, available_space_bytes, is_valid_lzlab_parity_k,
    is_valid_sha256_hex, sha256_file, sha256_file_with_cancel,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command;
use tracing::{debug, info};

use crate::{
    ArchiveProgressHooks, DEFAULT_MAX_THREADS, DISK_FLOOR_CHECK_INTERVAL, read_stream_capped,
    remove_file_with_retry,
};

#[cfg(windows)]
use crate::BELOW_NORMAL_PRIORITY_CLASS;

/// Expected LZLab CLI protocol generation (CLI 3: mandatory identity on `repair`, versioned exit codes).
pub const LZLAB_EXPECTED_CLI: u32 = 3;
/// Minimum reviewed LZLab release version (retained for backward-compatible callers/constants).
pub const LZLAB_EXPECTED_VERSION: &str = "0.7.2";
/// Exit-code schema version for LZLab `0.7.2` (`exit_codes = 1`, codes `0` and `2..=8`).
pub const LZLAB_EXPECTED_EXIT_CODES: u32 = 1;
/// Reviewed `(version, cli, exit_codes)` contract allowlist accepted by DB2WORM:
/// - `0.7.2`: CLI 3, Exit Schema 1 (`0`, `2..=8`)
/// - `0.7.3`: CLI 3, Exit Schema 2 (`0`, `2..=9`; separates internal failures `9` from data validation `4`)
/// - `0.7.4`: CLI 3, Exit Schema 2 (`0`, `2..=9`, `pack_checked` capability, late publication failure `3`)
///
/// Unreviewed versions or mismatched `(version, exit_codes)` pairs are rejected fail-closed.
pub const LZLAB_SUPPORTED_CONTRACTS: [(&str, u32, u32); 3] =
    [("0.7.2", 3, 1), ("0.7.3", 3, 2), ("0.7.4", 3, 2)];
/// Archive block methods required for LZ4 support in LZLab 0.7+.
pub const LZLAB_LZ4_REQUIRED_METHODS: [u8; 4] = [0, 6, 7, 8];
/// Expected archive container wire format reported by `lzlab --capabilities`.
pub const LZLAB_EXPECTED_ARCHIVE_FORMAT: &str = "LZLAB01";
/// Expected paired archive recovery wire format reported by `lzlab --capabilities`.
pub const LZLAB_EXPECTED_RECOVERY_FORMAT: &str = "LZLR01";
/// Expected detached external-file recovery wire format reported by `lzlab --capabilities`.
pub const LZLAB_EXPECTED_FILE_RECOVERY_FORMAT: &str = "LZRF01";
/// Default wall-clock timeout for a single LZLab pack/protect/audit/repair/unpack invocation (4h).
pub const DEFAULT_LZLAB_TIMEOUT_SECS: u64 = 4 * 3600;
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

    #[error("LZLab timed out after {0}s")]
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

/// Configuration for invoking an external, user-supplied `lzlab` 0.7.2 (CLI 3) binary.
#[derive(Debug, Clone)]
pub struct LzLabConfig {
    pub binary_path: PathBuf,
    /// Optional expected 64-char hex SHA-256 digest of the external `lzlab` binary.
    pub expected_sha256: Option<String>,
    pub low_priority: bool,
    /// Bounded compression/parity worker thread cap (`1..=16`) so DB servers stay responsive.
    pub max_threads: Option<u8>,
    /// Optional `--max-memory <MiB>` preflight ceiling enforced by LZLab 0.7.2.
    pub max_memory_mib: Option<u64>,
    /// Optional `--audit-threads <1|2>` concurrency cap for LZLab verification passes.
    pub audit_threads: Option<u8>,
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
            max_threads: Some(DEFAULT_MAX_THREADS),
            max_memory_mib: None,
            audit_threads: Some(1),
            command_timeout: Duration::from_secs(DEFAULT_LZLAB_TIMEOUT_SECS),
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
        if self.audit_threads.is_some_and(|t| !matches!(t, 1 | 2)) {
            return Err(LzLabError::InvalidConfig(format!(
                "lzlab audit_threads ({:?}) must be 1 or 2",
                self.audit_threads
            )));
        }
        Ok(())
    }
}

/// Capabilities JSON returned by `lzlab --capabilities` (CLI 3 / v0.7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzLabCapabilities {
    pub cli: u32,
    #[serde(default)]
    pub exit_codes: u32,
    #[serde(default)]
    pub repair_requires_identity_or_opt_out: bool,
    #[serde(default)]
    pub best_effort_scan: bool,
    pub version: String,
    pub archive: String,
    #[serde(default)]
    pub default_codec: String,
    #[serde(default)]
    pub default_level: u8,
    #[serde(default)]
    pub codecs: Vec<String>,
    #[serde(default)]
    pub methods: Vec<u8>,
    pub recovery: String,
    #[serde(default)]
    pub pack_protected: bool,
    #[serde(default)]
    pub pack_checked: bool,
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
    pub plan: bool,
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
    /// Strictly validates the reviewed LZLab 0.7.2–0.7.4 (CLI 3, exit_codes 1/2) contract;
    /// unknown versions, mismatched exit-code schemas, missing identity binding, or changed
    /// encryption semantics are rejected fail-closed.
    pub fn validate_contract(&self) -> Result<(), LzLabError> {
        if self.cli != LZLAB_EXPECTED_CLI {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported CLI protocol {} (expected {LZLAB_EXPECTED_CLI})",
                self.cli
            )));
        }
        let contract_allowed = LZLAB_SUPPORTED_CONTRACTS
            .iter()
            .any(|&(ver, cli, exit_codes)| {
                self.version == ver && self.cli == cli && self.exit_codes == exit_codes
            });
        if !contract_allowed {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported LZLab (version='{}', cli={}, exit_codes={}) — reviewed allowlist: 0.7.2 (exit_codes=1), 0.7.3 (exit_codes=2), 0.7.4 (exit_codes=2)",
                self.version, self.cli, self.exit_codes
            )));
        }
        if !self.repair_requires_identity_or_opt_out {
            return Err(LzLabError::ContractMismatch(
                "LZLab CLI 3 binary must advertise repair_requires_identity_or_opt_out=true"
                    .to_string(),
            ));
        }
        if self.archive != LZLAB_EXPECTED_ARCHIVE_FORMAT {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported archive format '{}' (expected '{LZLAB_EXPECTED_ARCHIVE_FORMAT}')",
                self.archive
            )));
        }
        if self.recovery != LZLAB_EXPECTED_RECOVERY_FORMAT {
            return Err(LzLabError::ContractMismatch(format!(
                "unsupported recovery format '{}' (expected '{LZLAB_EXPECTED_RECOVERY_FORMAT}')",
                self.recovery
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
        if self.encryption || self.authentication {
            return Err(LzLabError::ContractMismatch(
                "LZLab 0.7.2–0.7.4 contract requires encryption=false and authentication=false"
                    .to_string(),
            ));
        }
        if self.block_bytes != LZLAB_BLOCK_BYTES {
            return Err(LzLabError::ContractMismatch(format!(
                "unexpected block_bytes {} (expected {LZLAB_BLOCK_BYTES})",
                self.block_bytes
            )));
        }
        Ok(())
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

    /// Returns the maximum supported `--audit-threads` value advertised by this binary
    /// (`2` when `max_audit_threads` is omitted as in LZLab 0.7.2).
    #[must_use]
    pub fn effective_max_audit_threads(&self) -> u8 {
        self.max_audit_threads
            .map_or(2, |n| u8::try_from(n.clamp(1, 16)).unwrap_or(16))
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
        match (self.classifier.trim(), self.parity.trim()) {
            ("", "") => "portable".to_string(),
            (c, "") => format!("classifier={c}"),
            ("", p) => format!("parity={p}"),
            (c, p) => format!("classifier={c}, parity={p}"),
        }
    }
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

/// Result of `pack-verified` + independent `audit` + Rust SHA-256 verification of `.lzl` + `.lzr`.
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
    pub tool_version: String,
    pub tool_sha256: String,
    pub pack_duration_ms: u64,
    pub audit_duration_ms: u64,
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

/// Strict, zero-shell, SHA-256-verifiable adapter around an external `lzlab` 0.7.2 (CLI 3) binary.
/// Never receives any encryption password or database credential.
#[derive(Debug, Clone)]
pub struct LzLabArchiver {
    config: LzLabConfig,
}

impl LzLabArchiver {
    pub fn new(mut config: LzLabConfig) -> Result<Self, LzLabError> {
        // Resolve relative or bare executable names to one canonical absolute path so `verify_binary`
        // and `Command::new` are guaranteed to hash and execute the exact same file.
        config.binary_path = resolve_executable_path(&config.binary_path)?;
        config.validate()?;
        Ok(Self { config })
    }

    #[must_use]
    pub fn config(&self) -> &LzLabConfig {
        &self.config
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

    /// Verifies the binary hash, invokes `lzlab --capabilities`, and enforces the exact 0.7.2 (CLI 3) contract.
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

        let tmp_lzf = build_temp_lzlab_path(output_lzf, "lzf");
        let _ = tokio::fs::remove_file(&tmp_lzf).await;

        let protect_started = Instant::now();
        hooks.report_phase("protecting");
        let mut cmd = self.build_base_command();
        cmd.arg("protect-file");
        self.push_global_options(&mut cmd);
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
            .audit_file_verified(sealed_archive, &tmp_lzf, &expected_sha, hooks)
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
        let _ = self.probe_capabilities().await?;
        self.audit_file_verified(sealed_archive, lzf_sidecar, &expected_sha, hooks)
            .await
    }

    async fn audit_file_verified(
        &self,
        sealed_archive: &Path,
        lzf_sidecar: &Path,
        expected_archive_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), LzLabError> {
        let mut cmd = self.build_base_command();
        cmd.arg("audit-file");
        self.push_global_options(&mut cmd);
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
    ) -> Result<LzLabPlanReport, LzLabError> {
        validate_lzlab_codec_and_profile(profile, codec, zstd_level)?;
        validate_parity_k(parity_k)?;
        let (_, caps) = self.probe_capabilities().await?;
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
        let threads = self.config.max_threads.unwrap_or(DEFAULT_MAX_THREADS);
        let mut cmd = self.build_base_command();
        cmd.arg("plan");
        self.push_global_options(&mut cmd);
        cmd.arg(profile.as_str())
            .arg(codec.cli_token(zstd_level))
            .arg(threads.to_string())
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
        if !output.status.success() {
            return Err(LzLabError::CommandFailed {
                command: "plan".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str::<LzLabPlanReport>(stdout.trim())
            .map_err(|e| LzLabError::CapabilitiesParse(format!("plan JSON: {e}")))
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
        let _ = self.probe_capabilities().await?;

        let mut cmd = self.build_base_command();
        cmd.arg(subcommand);
        self.push_global_options(&mut cmd);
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
            hooks,
        )
        .await
    }

    /// Compresses a single input file into `.lzl` (`LZLAB01`) + paired `.lzr` (`LZLR01`) using
    /// LZLab 0.7.2 `pack-verified` (supporting `Zstd`, `ZstdFast1`, and `Lz4`), then runs CLI 3
    /// `audit --source-sha256` and independent Rust SHA-256 checks before publishing.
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
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<LzLabPackOutcome, LzLabError> {
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        validate_lzlab_codec_and_profile(profile, codec, zstd_level)?;
        validate_parity_k(parity_k)?;
        ensure_regular_input(input_file).await?;
        let (binary_sha256, caps) = self.probe_capabilities().await?;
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

        hooks.report_phase("hashing_source");
        let (original_sha256, original_size_bytes) =
            hash_file_with_cancel(input_file, hooks).await?;
        if original_size_bytes == 0 {
            return Err(LzLabError::InvalidConfig(
                "LZLab pack-verified requires a non-empty backup file".to_string(),
            ));
        }

        let tmp_lzl = build_temp_lzlab_path(output_lzl, "lzl");
        let tmp_lzr = build_temp_lzlab_path(output_lzr, "lzr");
        let _ = tokio::fs::remove_file(&tmp_lzl).await;
        let _ = tokio::fs::remove_file(&tmp_lzr).await;

        let threads = self.config.max_threads.unwrap_or(DEFAULT_MAX_THREADS);
        let codec_token = codec.cli_token(zstd_level);
        let pack_started = Instant::now();
        hooks.report_phase("compressing");
        let mut cmd = self.build_base_command();
        cmd.arg("pack-verified");
        self.push_global_options(&mut cmd);
        cmd.arg(profile.as_str())
            .arg(&codec_token)
            .arg(threads.to_string())
            .arg(input_file)
            .arg(&tmp_lzl)
            .arg(&tmp_lzr)
            .arg(parity_k.to_string())
            .arg(&original_sha256);

        let output = match self
            .run_command(cmd, self.config.command_timeout, hooks, true)
            .await
        {
            Ok(out) => out,
            Err(err) => {
                remove_file_with_retry(&tmp_lzl).await;
                remove_file_with_retry(&tmp_lzr).await;
                return Err(err);
            }
        };
        if !output.status.success() {
            remove_file_with_retry(&tmp_lzl).await;
            remove_file_with_retry(&tmp_lzr).await;
            return Err(LzLabError::CommandFailed {
                command: "pack-verified".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let pack_duration_ms =
            u64::try_from(pack_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if hooks.is_cancelled() {
            remove_file_with_retry(&tmp_lzl).await;
            remove_file_with_retry(&tmp_lzr).await;
            return Err(LzLabError::Cancelled);
        }

        // Explicitly audit the archive + recovery pair against the independently computed source SHA-256.
        let audit_started = Instant::now();
        hooks.report_phase("verifying");
        if let Err(err) = self
            .audit_archive_verified(&tmp_lzl, &tmp_lzr, &original_sha256, hooks)
            .await
        {
            remove_file_with_retry(&tmp_lzl).await;
            remove_file_with_retry(&tmp_lzr).await;
            return Err(err);
        }
        let audit_duration_ms =
            u64::try_from(audit_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let (archive_sha256, archive_size_bytes) =
            match hash_file_with_cancel(&tmp_lzl, hooks).await {
                Ok(pair) => pair,
                Err(err) => {
                    remove_file_with_retry(&tmp_lzl).await;
                    remove_file_with_retry(&tmp_lzr).await;
                    return Err(err);
                }
            };
        let (sidecar_sha256, sidecar_size_bytes) =
            match hash_file_with_cancel(&tmp_lzr, hooks).await {
                Ok(pair) => pair,
                Err(err) => {
                    remove_file_with_retry(&tmp_lzl).await;
                    remove_file_with_retry(&tmp_lzr).await;
                    return Err(err);
                }
            };
        if archive_size_bytes == 0 || sidecar_size_bytes == 0 {
            remove_file_with_retry(&tmp_lzl).await;
            remove_file_with_retry(&tmp_lzr).await;
            return Err(LzLabError::VerificationFailed(
                "LZLab pack-verified produced an empty .lzl or .lzr file".to_string(),
            ));
        }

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
            tool_version: caps.version,
            tool_sha256: binary_sha256,
            pack_duration_ms,
            audit_duration_ms,
        })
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
        let _ = self.probe_capabilities().await?;
        self.audit_archive_verified(archive_lzl, sidecar_lzr, &expected_sha, hooks)
            .await
    }

    async fn audit_archive_verified(
        &self,
        archive_lzl: &Path,
        sidecar_lzr: &Path,
        expected_source_sha256: &str,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), LzLabError> {
        let mut cmd = self.build_base_command();
        cmd.arg("audit");
        self.push_global_options_before_separator(&mut cmd);
        // LZLab 0.7.2 (CLI 3) parses all options before `--` and treats everything after `--` as positional.
        cmd.arg("--source-sha256")
            .arg(expected_source_sha256)
            .arg("--")
            .arg(archive_lzl)
            .arg(sidecar_lzr);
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
                command: "audit".to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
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

    /// Codec-aware `unpack-verified`: when `expected_codec` is `Some(LzLabCodec::Lz4)`, validates
    /// that the external binary advertises LZ4 codec + decode methods `[0, 6, 7, 8]` upfront.
    pub async fn unpack_verified_for_codec(
        &self,
        archive_lzl: &Path,
        output_file: &Path,
        expected_source_bytes: u64,
        expected_source_sha256: &str,
        expected_codec: Option<LzLabCodec>,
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
        if expected_codec.is_some_and(LzLabCodec::requires_lz4_methods) && !caps.supports_lz4() {
            return Err(LzLabError::ContractMismatch(
                "Backup uses LZ4 (.lzl) codec; LZLab binary lacks required LZ4 methods [0, 6, 7, 8]"
                    .to_string(),
            ));
        }

        if let Some(parent) = output_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_out = build_temp_lzlab_path(output_file, "unpacked");
        let _ = tokio::fs::remove_file(&tmp_out).await;

        let started = Instant::now();
        hooks.report_phase("extracting");
        let mut cmd = self.build_base_command();
        cmd.arg("unpack-verified");
        self.push_global_options(&mut cmd);
        cmd.arg(archive_lzl)
            .arg(&tmp_out)
            .arg(expected_source_bytes.to_string())
            .arg(&expected_sha);
        let output = match self
            .run_command(cmd, self.config.command_timeout, hooks, true)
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
        let _ = self.probe_capabilities().await?;

        let mut cmd = self.build_base_command();
        cmd.arg("salvage");
        self.push_global_options(&mut cmd);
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
        if hooks.is_cancelled() {
            return Err(LzLabError::Cancelled);
        }
        let expected_sha =
            normalize_sha256_arg(expected_archive_sha256, "expected_archive_sha256")?;
        ensure_regular_input(damaged_archive).await?;
        ensure_regular_input(sidecar).await?;
        let _ = self.probe_capabilities().await?;

        if let Some(parent) = output_repaired.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_repaired = build_temp_lzlab_path(output_repaired, "repaired");
        let _ = tokio::fs::remove_file(&tmp_repaired).await;

        let started = Instant::now();
        hooks.report_phase("repairing");
        let mut cmd = self.build_base_command();
        cmd.arg(subcommand);
        self.push_global_options_before_separator(&mut cmd);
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
    fn push_global_options_before_separator(&self, cmd: &mut Command) {
        if let Some(mib) = self.config.max_memory_mib {
            cmd.arg("--max-memory").arg(mib.to_string());
        }
        if let Some(t) = self.config.audit_threads {
            cmd.arg("--audit-threads").arg(t.to_string());
        }
    }

    /// Appends LZLab 0.7.2 (CLI 3) global options (`--max-memory`, `--audit-threads`) after the
    /// subcommand and terminates option scanning with `--` so option-like file paths stay safe.
    fn push_global_options(&self, cmd: &mut Command) {
        self.push_global_options_before_separator(cmd);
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
        mut cmd: Command,
        timeout: Duration,
        hooks: &ArchiveProgressHooks<'_>,
        enforce_disk_floor: bool,
        max_stdout_bytes: usize,
    ) -> Result<std::process::Output, LzLabError> {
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

/// Optional convenience discovery of a user-installed external `lzlab` CLI binary next to the
/// current executable or on `PATH`. Never activates LZLab unless explicitly enabled in config.
#[must_use]
pub fn find_lzlab_binary() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) { "lzlab.exe" } else { "lzlab" };
    if let Ok(cur_exe) = std::env::current_exe()
        && let Some(dir) = cur_exe.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            return Some(std::fs::canonicalize(&sibling).unwrap_or(sibling));
        }
        let bundled = dir.join("tools").join(exe_name);
        if bundled.is_file() {
            return Some(std::fs::canonicalize(&bundled).unwrap_or(bundled));
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var).filter(|d| d.is_absolute()) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }
    None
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
    if profile == LzLabProfile::Ratio && codec != LzLabCodec::Zstd {
        return Err(LzLabError::InvalidConfig(
            "LZLab 0.7.2 'ratio' profile accepts only numeric Zstandard levels (1..=19)"
                .to_string(),
        ));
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

async fn hash_file_with_cancel(
    path: &Path,
    hooks: &ArchiveProgressHooks<'_>,
) -> Result<(String, u64), LzLabError> {
    let p = path.to_path_buf();
    let cancel = hooks.cancel_flag.clone();
    match tokio::task::spawn_blocking(move || sha256_file_with_cancel(&p, cancel.as_deref()))
        .await
        .map_err(|e| LzLabError::ProcessIo(std::io::Error::other(e.to_string())))?
    {
        Ok(Some(pair)) => Ok(pair),
        Ok(None) => Err(LzLabError::Cancelled),
        Err(err) => Err(err.into()),
    }
}

fn build_temp_lzlab_path(target: &Path, ext: &str) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".db2worm_lzlab_{}.{ext}", OperationId::new()))
}

/// Cross-platform native `rustc`-compiled mock `lzlab` 0.7.2 (CLI 3) helper for CI & unit tests
/// (compiles once per test process, implements real FIPS-180-4 SHA-256 verification, strict 0.7.2
/// option-before-`--` parsing, `plan`, `assess`/`assess-file`, `Zstd`/`ZstdFast1`/`LZ4`, and
/// byte-exact `.lzf`/`.lzr` repair without any private LZLab dependency).
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod mock_lzlab {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::OnceLock;

    static MOCK_BIN: OnceLock<PathBuf> = OnceLock::new();

    const MOCK_SRC: &str = r##"
use std::env;
use std::fs;
use std::path::Path;
use std::process;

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

fn parse_args_v072(raw: Vec<String>) -> (Vec<String>, Option<u64>, u32, Option<String>) {
    let mut it = raw.into_iter();
    let mut args = vec![it.next().unwrap_or_default()];
    let mut max_mem: Option<u64> = None;
    let mut audit_threads: u32 = 1;
    let mut bound_hash: Option<String> = None;
    while let Some(arg) = it.next() {
        let cmd = args.get(1).map(String::as_str);
        match arg.as_str() {
            "--" if cmd.is_some() => {
                // LZLab 0.7.2: everything after `--` is strictly positional!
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
                if !matches!(val, 1 | 2) { die_code(2, "invalid --audit-threads"); }
                audit_threads = val;
            }
            flag @ ("--source-sha256" | "--archive-sha256" | "--sidecar-sha256") => {
                let allowed = matches!(
                    (cmd, flag),
                    (Some("audit"), "--source-sha256")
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
    (args, max_mem, audit_threads, bound_hash)
}

fn parse_codec_token(profile: &str, token: &str) -> (u8, String) {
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
    let (args, max_mem, audit_threads, bound_hash) = parse_args_v072(raw_args);
    match args[1].as_str() {
        "--capabilities" => {
            if args.len() != 2 { die_code(2, "unexpected args for --capabilities"); }
            if env::var("MOCK_LZLAB_BAD_VERSION").is_ok() {
                println!(r#"{{"cli":3,"exit_codes":2,"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"version":"0.8.0","archive":"LZLAB01","default_codec":"zstd","default_level":2,"codecs":["zstd","fast1","lz4"],"methods":[0,1,3,5,6,7,8],"recovery":"LZLR01","pack_protected":true,"pack_checked":true,"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"mock","parity":"mock","fallback":false,"audit_threads":1,"plan":true,"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}}"#);
            } else {
                let ver = env::var("MOCK_LZLAB_VERSION").unwrap_or_else(|_| "0.7.2".to_string());
                let (exit_codes, pack_checked) = match ver.as_str() {
                    "0.7.4" => (2, true),
                    "0.7.3" => (2, false),
                    _ => (1, false),
                };
                println!(r#"{{"cli":3,"exit_codes":{exit_codes},"repair_requires_identity_or_opt_out":true,"best_effort_scan":true,"version":"{ver}","archive":"LZLAB01","default_codec":"zstd","default_level":2,"codecs":["zstd","fast1","lz4"],"methods":[0,1,3,5,6,7,8],"recovery":"LZLR01","pack_protected":true,"pack_checked":{pack_checked},"pack_verified":true,"unpack_verified":true,"file_recovery":"LZRF01","encryption":false,"authentication":false,"block_bytes":4194304,"extra_parity_threads":1,"zstd":"1.5.7","classifier":"avx2","parity":"avx2","fallback":false,"audit_threads":1,"plan":true,"assess":true,"salvage_scan":true,"rebuild":true,"tail":true}}"#);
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
            if !matches!(profile, "compact" | "lean" | "ratio") { die_code(2, "bad profile"); }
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
            let p_byte: u8 = match args[2].as_str() { "compact" => 1, "lean" => 2, "ratio" => 3, _ => die_code(2, "bad profile") };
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

    /// Returns a compiled native mock `lzlab` 0.7.2 (CLI 3) binary path (compiled once per test process).
    #[must_use]
    pub fn build_mock_lzlab_binary() -> PathBuf {
        MOCK_BIN
            .get_or_init(|| {
                let tmp = std::env::temp_dir();
                let pid = std::process::id();
                let src_path = tmp.join(format!("db2worm_mock_lzlab_{pid}.rs"));
                let bin_path = tmp.join(format!(
                    "db2worm_mock_lzlab_{pid}{}",
                    std::env::consts::EXE_SUFFIX
                ));
                std::fs::write(&src_path, MOCK_SRC).expect("write mock lzlab source");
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
                    "rustc failed to compile mock lzlab binary"
                );
                bin_path
            })
            .clone()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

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
        bad_audit.audit_threads = Some(3);
        assert!(matches!(
            bad_audit.validate(),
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
            .plan_pack(LzLabProfile::Compact, LzLabCodec::Zstd, 2, 128 * 1024, 32)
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
            )
            .await
            .unwrap();
        assert_eq!(plan_fast1.codec, "fast1");

        let plan_lz4 = archiver
            .plan_pack(LzLabProfile::Lean, LzLabCodec::Lz4, 2, 128 * 1024, 32)
            .await
            .unwrap();
        assert_eq!(plan_lz4.codec, "lz4");

        assert!(matches!(
            archiver
                .plan_pack(LzLabProfile::Ratio, LzLabCodec::Lz4, 2, 128 * 1024, 32)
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
                    32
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
            version: "0.7.2".to_string(),
            archive: "LZLAB01".to_string(),
            default_codec: "zstd".to_string(),
            default_level: 2,
            codecs: vec!["zstd".to_string(), "fast1".to_string(), "lz4".to_string()],
            methods: vec![0, 1, 3, 5, 6, 7, 8],
            recovery: "LZLR01".to_string(),
            pack_protected: true,
            pack_checked: false,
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
            plan: true,
            assess: true,
            salvage_scan: true,
            rebuild: true,
            tail: true,
        };
        assert!(valid.validate_contract().is_ok());
        assert!(valid.supports_lz4());
        assert!(valid.supports_fast1());
        assert_eq!(valid.codecs_summary(), "zstd, fast1, lz4");
        assert_eq!(valid.simd_summary(), "portable");

        // Reviewed 0.7.3 & 0.7.4 (exit_codes = 2) contracts must pass; mismatched pairs must fail closed!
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

        let mut v073_wrong_schema = v073.clone();
        v073_wrong_schema.exit_codes = 1;
        assert!(v073_wrong_schema.validate_contract().is_err());

        let mut v074_wrong_schema = v074.clone();
        v074_wrong_schema.exit_codes = 1;
        assert!(v074_wrong_schema.validate_contract().is_err());

        let mut v075_unreviewed = v074.clone();
        v075_unreviewed.version = "0.7.5".to_string();
        assert!(v075_unreviewed.validate_contract().is_err());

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
        c.recovery = "LZLR02".to_string();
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
            std::fs::copy(&fault_base, &p).unwrap();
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
                .plan_pack(LzLabProfile::Compact, LzLabCodec::Lz4, 2, 1024, 32)
                .await,
            Err(LzLabError::ContractMismatch(_))
        ));
        assert!(matches!(
            no_lz4
                .plan_pack(LzLabProfile::Compact, LzLabCodec::ZstdFast1, 2, 1024, 32)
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
        std::fs::copy(&fault_base, &slow_bin).unwrap();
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

        // Capabilities `effective_max_audit_threads` fallback/clamp & `LzLabAssessReport::to_pretty_json`
        let mut caps = LzLabCapabilities {
            cli: LZLAB_EXPECTED_CLI,
            exit_codes: LZLAB_EXPECTED_EXIT_CODES,
            repair_requires_identity_or_opt_out: true,
            best_effort_scan: true,
            version: LZLAB_EXPECTED_VERSION.to_string(),
            archive: LZLAB_EXPECTED_ARCHIVE_FORMAT.to_string(),
            default_codec: "zstd".to_string(),
            default_level: 2,
            codecs: vec!["zstd".to_string(), "lz4".to_string()],
            methods: vec![0, 6, 7, 8],
            recovery: LZLAB_EXPECTED_RECOVERY_FORMAT.to_string(),
            pack_protected: true,
            pack_checked: true,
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
            plan: true,
            assess: true,
            salvage_scan: true,
            rebuild: true,
            tail: true,
        };
        assert_eq!(caps.effective_max_audit_threads(), 2);
        caps.max_audit_threads = Some(1);
        assert_eq!(caps.effective_max_audit_threads(), 1);
        caps.max_audit_threads = Some(4);
        assert_eq!(caps.effective_max_audit_threads(), 4);
        caps.max_audit_threads = Some(999);
        assert_eq!(caps.effective_max_audit_threads(), 16);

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
}
