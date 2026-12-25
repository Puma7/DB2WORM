pub mod lzlab;
pub mod lzlab_reference;

#[cfg(any(test, feature = "test-utils"))]
pub use lzlab::mock_lzlab;
pub use lzlab::{
    DEFAULT_LZLAB_SELF_TEST_TIMEOUT_SECS, LZLAB_EXPECTED_ARCHIVE_FORMAT, LZLAB_EXPECTED_EXIT_CODES,
    LZLAB_EXPECTED_FILE_RECOVERY_FORMAT, LZLAB_EXPECTED_RECOVERY_FORMAT, LZLAB_EXPECTED_VERSION,
    LZLAB_LATEST_REVIEWED_VERSION, LZLAB_LZ4_REQUIRED_METHODS, LZLAB_SUPPORTED_CONTRACTS,
    LzLabArchiver, LzLabAssessReport, LzLabCapabilities, LzLabConfig, LzLabError, LzLabEvent,
    LzLabObserver, LzLabPackOutcome, LzLabPlanReport, LzLabRecommendCandidate,
    LzLabRecommendOptions, LzLabRecommendReport, LzLabRecommendRoundWinner, LzLabRepairOutcome,
    LzLabSalvageReport, LzLabSelfTestReport, LzLabSidecarOutcome, LzLabStep,
    LzLabStreamPackOutcome, LzLabUnpackOutcome, classify_lzlab_exit_code, find_lzlab_binary,
    find_pinned_lzlab_binary, is_bundled_lzlab, is_in_trusted_lzlab_dir,
};

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use db2worm_core::{
    CoreError, OperationId, SecretString, atomic_replace_file, available_space_bytes, sha256_file,
    sha256_file_with_cancel, validate_single_filename,
};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Notify;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

/// Upper bound on captured `7z` stdout (16 MiB) to prevent OOM on rogue/corrupt `-slt` listings (#34).
const MAX_SEVEN_ZIP_STDOUT_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on captured `7z` stderr (1 MiB).
const MAX_SEVEN_ZIP_STDERR_BYTES: usize = 1024 * 1024;

/// Fast LZMA2 default compression level: 3–5× faster than level 3 on 100+ GiB databases while
/// retaining strong space savings and minimal CPU pressure.
pub const DEFAULT_COMPRESSION_LEVEL: u8 = 1;
/// Default thread cap so 7-Zip does not starve a live SQL Server instance.
pub const DEFAULT_MAX_THREADS: u8 = 2;
/// Upper bound for automatic host-aware thread sizing (`Auto` = `clamp(cores / 2, 2, 4)`).
pub const DEFAULT_AUTO_MAX_THREADS: u8 = 4;
/// Maximum valid 7-Zip compression level.
pub const MAX_COMPRESSION_LEVEL: u8 = 9;
/// Poll interval for the live emergency disk-floor watchdog during `7z a` / `lzlab`.
pub(crate) const DISK_FLOOR_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Minimum 7-Zip version free of CVE-2025-11001, CVE-2025-11002, and CVE-2025-55188.
pub const MIN_SAFE_SEVEN_ZIP_VERSION: (u16, u16) = (25, 1);

/// Computes a safe automatic `-mmt` thread count for this host (`cores / 2`, clamped to `2..=4`)
/// so multi-core database servers compress quickly without starving SQL Server / PostgreSQL.
#[must_use]
pub fn recommended_auto_threads() -> u8 {
    let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    (cores / 2).clamp(2, usize::from(DEFAULT_AUTO_MAX_THREADS)) as u8
}

#[cfg(windows)]
pub(crate) const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;

#[derive(Debug, Error)]
pub enum ArchiverError {
    #[error("7-Zip binary not found (searched bundled dir, standard locations, and PATH)")]
    BinaryNotFound,

    #[error("Required sibling 7-Zip DLL not found at '{0}'")]
    DllNotFound(String),

    #[error("7-Zip binary SHA-256 mismatch at '{path}': expected {expected}, got {actual}")]
    BinaryHashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("Invalid compression level {0} (must be 0..=9)")]
    InvalidCompressionLevel(u8),

    #[error("Unsupported archiver configuration: {0}")]
    UnsupportedConfig(String),

    #[error("Archive password was supplied but is empty or whitespace-only")]
    EmptyPassword,

    #[error("Archive password must not contain CR, LF, or NUL control characters")]
    InvalidPassword,

    #[error("Input file '{0}' does not exist")]
    InputNotFound(String),

    #[error("Unsafe archive member rejected before extraction: {0}")]
    UnsafeArchiveMember(String),

    #[error("Archive uncompressed size ({actual_bytes} B) exceeds safety cap ({max_bytes} B)")]
    ArchiveTooLarge { actual_bytes: u64, max_bytes: u64 },

    #[error("7-Zip timed out after {0}s{hint}", hint = db2worm_core::long_command_timeout_hint(*.0))]
    Timeout(u64),

    #[error("7-Zip operation cancelled by operator")]
    Cancelled,

    #[error(
        "7-Zip aborted to prevent disk full on '{mount}': available {available_bytes} B < emergency floor {floor_bytes} B"
    )]
    DiskFloorBreached {
        mount: String,
        available_bytes: u64,
        floor_bytes: u64,
    },

    #[error("7-Zip exited with status {code:?}: {stderr}")]
    CommandFailed { code: Option<i32>, stderr: String },

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Failed to execute 7-Zip process: {0}")]
    ProcessIo(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ArchiveFormatKind {
    #[default]
    SevenZip,
    Zip,
}

#[derive(Debug, Clone)]
pub struct SevenZipConfig {
    pub binary_path: PathBuf,
    /// Optional expected lowercase SHA-256 hex digest of the official `7z.exe`/`7zz` binary.
    pub expected_sha256: Option<String>,
    /// Optional expected lowercase SHA-256 hex digest of sibling `7z.dll` (checked when binary is `7z.exe`).
    pub expected_dll_sha256: Option<String>,
    pub format: ArchiveFormatKind,
    pub compression_level: u8,
    pub max_threads: Option<u8>,
    pub encrypt_headers: bool,
    pub low_priority: bool,
    /// Optional split volume size in MiB (e.g. `4096` -> `-v4096m`).
    pub split_volume_mb: Option<u64>,
    /// Pre-validated extra compression switches (e.g. `-m0=lzma2`, `-mmt=6`).
    pub extra_switches: Vec<String>,
    /// Optional upper bound on total uncompressed bytes extracted from a single archive (zip-bomb defense).
    pub max_extract_bytes: Option<u64>,
    /// Hard wall-clock timeout for a single 7-Zip child process (`kill_on_drop` enforced).
    pub command_timeout: Duration,
}

impl SevenZipConfig {
    /// Discovers an installed official 7-Zip binary across bundled, Windows & Linux default paths.
    pub fn discover() -> Result<Self, ArchiverError> {
        let binary_path = find_seven_zip_binary().ok_or(ArchiverError::BinaryNotFound)?;
        Ok(Self {
            binary_path,
            expected_sha256: None,
            expected_dll_sha256: None,
            format: ArchiveFormatKind::SevenZip,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: Some(DEFAULT_MAX_THREADS),
            encrypt_headers: true,
            low_priority: true,
            split_volume_mb: None,
            extra_switches: Vec::new(),
            max_extract_bytes: None,
            command_timeout: Duration::from_secs(db2worm_core::long_command_timeout_secs()),
        })
    }

    pub fn with_expected_sha256(mut self, sha256_hex: impl Into<String>) -> Self {
        self.expected_sha256 = Some(sha256_hex.into());
        self
    }

    pub fn with_expected_dll_sha256(mut self, sha256_hex: impl Into<String>) -> Self {
        self.expected_dll_sha256 = Some(sha256_hex.into());
        self
    }

    pub fn with_max_extract_bytes(mut self, max_bytes: u64) -> Self {
        self.max_extract_bytes = Some(max_bytes);
        self
    }

    /// Resolves the effective `-mmt=...` thread cap switch for `7z t` / `7z e`: honors any
    /// explicit `-mmt=...` switch configured in `extra_switches` (matching `compress_files`),
    /// falling back to `max_threads` when set.
    #[must_use]
    pub fn effective_mmt_switch(&self) -> Option<String> {
        if let Some(explicit) = self
            .extra_switches
            .iter()
            .rev()
            .find(|sw| sw.to_ascii_lowercase().starts_with("-mmt="))
        {
            return Some(explicit.clone());
        }
        self.max_threads.map(|threads| format!("-mmt={threads}"))
    }

    pub fn validate(&self) -> Result<(), ArchiverError> {
        if self.compression_level > MAX_COMPRESSION_LEVEL {
            return Err(ArchiverError::InvalidCompressionLevel(
                self.compression_level,
            ));
        }
        if self.max_threads.is_some_and(|t| !(1..=16).contains(&t)) {
            return Err(ArchiverError::UnsupportedConfig(format!(
                "max_threads ({:?}) must be within 1..=16",
                self.max_threads
            )));
        }
        if self.split_volume_mb.is_some() {
            return Err(ArchiverError::UnsupportedConfig(
                "Multi-volume split archives (split_volume_mb) are disabled until multi-volume WORM manifests exist; SMB3 streaming and S3 Multipart already support arbitrarily large single archives (#90)."
                    .to_string(),
            ));
        }
        for sw in &self.extra_switches {
            validate_extra_7z_switch(sw)?;
        }
        if !self.binary_path.is_file() {
            return Err(ArchiverError::BinaryNotFound);
        }
        Ok(())
    }
}

/// Validates a single extra 7-Zip compression tuning switch directly at the archiver library boundary (#116).
pub fn validate_extra_7z_switch(raw: &str) -> Result<(), ArchiverError> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ArchiverError::UnsupportedConfig(format!(
            "Invalid 7-Zip switch '{raw}': must be a single non-empty token without whitespace"
        )));
    }
    const ALLOWED_PREFIXES: &[&str] = &[
        "-m0=", "-m1=", "-m2=", "-mfb=", "-md=", "-ms=", "-mmt=", "-myx=", "-mhc=", "-mem=",
        "-mqs=", "-mf=", "-mtc=", "-mta=", "-mtm=",
    ];
    if raw.eq_ignore_ascii_case("-mhe=on") {
        return Ok(());
    }
    let lower_raw = raw.to_ascii_lowercase();
    let Some(matched_prefix) = ALLOWED_PREFIXES.iter().find(|p| lower_raw.starts_with(*p)) else {
        return Err(ArchiverError::UnsupportedConfig(format!(
            "7-Zip switch '{raw}' is not allowed (only safe compression tuning switches like -m0=lzma2, -mmt=4, -md=64m, -ms=off, -mfb=, -mqs=, -mf= are permitted)"
        )));
    };
    let val = &raw[matched_prefix.len()..];
    if val.is_empty()
        || !val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | ':' | '.' | '_' | '-'))
    {
        return Err(ArchiverError::UnsupportedConfig(format!(
            "7-Zip switch '{raw}' has an empty or invalid parameter value"
        )));
    }
    if *matched_prefix == "-md=" && !is_bounded_7z_dict_size(val) {
        return Err(ArchiverError::UnsupportedConfig(format!(
            "7-Zip dictionary switch '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
        )));
    }
    if *matched_prefix == "-mmt=" && !is_bounded_7z_thread_spec(val) {
        return Err(ArchiverError::UnsupportedConfig(format!(
            "7-Zip thread switch '{raw}' must be 'off' or a bounded thread count 1..=16 (avoid unbounded CPU/RAM saturation)"
        )));
    }
    if *matched_prefix == "-mem=" && !val.eq_ignore_ascii_case("aes256") {
        return Err(ArchiverError::UnsupportedConfig(format!(
            "7-Zip encryption method switch '{raw}' must be AES256 (weak ZipCrypto is disallowed)"
        )));
    }
    if matches!(*matched_prefix, "-m0=" | "-m1=" | "-m2=") {
        validate_7z_method_params(raw, val)?;
    }
    Ok(())
}

/// Validates inline `:`-separated parameters inside `-m0=` / `-m1=` / `-m2=` switches so RAM/CPU
/// caps cannot be bypassed via `-m0=lzma2:d=1g`, `:d1024m`, `:1g`, `:30`, `:c=2g`, `:mem=2g`,
/// `:mt=32`, or bare `:mt` (#18, #68).
pub fn validate_7z_method_params(raw: &str, val: &str) -> Result<(), ArchiverError> {
    let mut parts = val.split(':');
    let codec = parts.next().unwrap_or_default();
    if codec.is_empty() {
        return Err(ArchiverError::UnsupportedConfig(format!(
            "7-Zip method switch '{raw}' is missing a codec name"
        )));
    }
    for param in parts {
        let lower = param.to_ascii_lowercase();
        if lower.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            if !is_bounded_7z_dict_size(&lower) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip positional dictionary '{param}' in '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
                )));
            }
        } else if let Some(size) = lower.strip_prefix("d=") {
            if !is_bounded_7z_dict_size(size) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip inline dictionary '{param}' in '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
                )));
            }
        } else if let Some(size) = lower.strip_prefix('d')
            && size.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            if !is_bounded_7z_dict_size(size) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip inline dictionary '{param}' in '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
                )));
            }
        } else if let Some(size) = lower.strip_prefix("c=") {
            if !is_bounded_7z_dict_size(size) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip inline chunk size '{param}' in '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
                )));
            }
        } else if let Some(size) = lower.strip_prefix('c')
            && size.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            if !is_bounded_7z_dict_size(size) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip inline chunk size '{param}' in '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
                )));
            }
        } else if let Some(size) = lower.strip_prefix("mem=") {
            if !is_bounded_7z_dict_size(size) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip inline memory '{param}' in '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
                )));
            }
        } else if let Some(size) = lower.strip_prefix("mem")
            && size.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            if !is_bounded_7z_dict_size(size) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip inline memory '{param}' in '{raw}' exceeds safe RAM cap (max 64m / 65536k)"
                )));
            }
        } else if lower == "mt" {
            return Err(ArchiverError::UnsupportedConfig(format!(
                "7-Zip inline thread spec '{param}' in '{raw}' must be 'off' or 1..=16"
            )));
        } else if let Some(spec) = lower.strip_prefix("mt=") {
            if !is_bounded_7z_thread_spec(spec) {
                return Err(ArchiverError::UnsupportedConfig(format!(
                    "7-Zip inline thread spec '{param}' in '{raw}' must be 'off' or 1..=16"
                )));
            }
        } else if let Some(spec) = lower.strip_prefix("mt")
            && (spec.as_bytes().first().is_some_and(u8::is_ascii_digit) || spec == "on")
            && !is_bounded_7z_thread_spec(spec)
        {
            return Err(ArchiverError::UnsupportedConfig(format!(
                "7-Zip inline thread spec '{param}' in '{raw}' must be 'off' or 1..=16"
            )));
        }
    }
    Ok(())
}

fn is_bounded_7z_dict_size(val: &str) -> bool {
    const MAX_DICT_BYTES: u64 = 64 * 1024 * 1024;
    let lower = val.to_ascii_lowercase();
    let (digits, mult): (&str, u64) = if let Some(d) = lower.strip_suffix('k') {
        (d, 1024)
    } else if let Some(d) = lower.strip_suffix('m') {
        (d, 1024 * 1024)
    } else if let Some(d) = lower.strip_suffix('g') {
        (d, 1024 * 1024 * 1024)
    } else if let Some(d) = lower.strip_suffix('b') {
        (d, 1)
    } else if let Ok(pow) = lower.parse::<u32>() {
        // Bare integer `N` means 2^N bytes in 7-Zip (`-md=26` = 64 MiB).
        return (12..=26).contains(&pow);
    } else {
        return false;
    };
    let Ok(n) = digits.parse::<u64>() else {
        return false;
    };
    n > 0 && n.checked_mul(mult).is_some_and(|b| b <= MAX_DICT_BYTES)
}

fn is_bounded_7z_thread_spec(val: &str) -> bool {
    if val.eq_ignore_ascii_case("off") {
        return true;
    }
    val.parse::<u16>().is_ok_and(|n| (1..=16).contains(&n))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveResult {
    pub archive_path: PathBuf,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub original_size_bytes: u64,
    pub encrypted: bool,
    pub header_encrypted: bool,
    pub compression_level: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMemberInfo {
    pub path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Optional live observability, cancellation, and disk-floor hooks for `7z` compression/verification.
#[derive(Default)]
pub struct ArchiveProgressHooks<'a> {
    pub cancel_flag: Option<Arc<AtomicBool>>,
    pub cancel_notify: Option<Arc<Notify>>,
    pub on_pid: Option<&'a (dyn Fn(Option<u32>) + Send + Sync)>,
    pub on_phase: Option<&'a (dyn Fn(&str) + Send + Sync)>,
    /// Optional `(staging_dir, emergency_floor_bytes)` monitored every 5s during `7z a`.
    /// When `floor_bytes > 0` and available disk space drops below `floor_bytes`, `7z` is killed
    /// immediately and the temporary archive is deleted before the host volume can hit 0 bytes.
    pub disk_floor: Option<(&'a Path, u64)>,
}

impl ArchiveProgressHooks<'_> {
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    fn report_pid(&self, pid: Option<u32>) {
        if let Some(cb) = self.on_pid {
            cb(pid);
        }
    }

    fn report_phase(&self, phase: &str) {
        if let Some(cb) = self.on_phase {
            cb(phase);
        }
    }
}

/// Hash-verified wrapper around the official 7-Zip CLI (`7z.exe` / `7zz`).
/// Passwords are supplied strictly over piped stdin (never exposed on process `argv`).
#[derive(Debug, Clone)]
pub struct SevenZipArchiver {
    config: SevenZipConfig,
}

impl SevenZipArchiver {
    pub fn new(mut config: SevenZipConfig) -> Result<Self, ArchiverError> {
        config.validate()?;
        config.binary_path =
            std::fs::canonicalize(&config.binary_path).unwrap_or(config.binary_path);
        Ok(Self { config })
    }

    #[must_use]
    pub fn config(&self) -> &SevenZipConfig {
        &self.config
    }

    /// Computes and verifies the SHA-256 digest of the configured 7-Zip binary (and sibling `7z.dll`
    /// when invoking Windows `7z.exe`) before execution.
    pub fn verify_binary(&self) -> Result<String, ArchiverError> {
        self.config.validate()?;
        let (actual_hash, _) = sha256_file(&self.config.binary_path)?;
        if let Some(expected) = &self.config.expected_sha256
            && !actual_hash.eq_ignore_ascii_case(expected.trim())
        {
            return Err(ArchiverError::BinaryHashMismatch {
                path: self.config.binary_path.display().to_string(),
                expected: expected.clone(),
                actual: actual_hash,
            });
        }

        // On Windows `7z.exe` dynamically loads sibling `7z.dll` from its directory; verify it too!
        let is_7z_exe = self
            .config
            .binary_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("7z.exe"));
        if is_7z_exe && let Some(parent) = self.config.binary_path.parent() {
            let dll_path = parent.join("7z.dll");
            if !dll_path.is_file() {
                return Err(ArchiverError::DllNotFound(dll_path.display().to_string()));
            }
            if self.config.expected_sha256.is_some() && self.config.expected_dll_sha256.is_none() {
                return Err(ArchiverError::UnsupportedConfig(
                    "Pinning Windows 7z.exe via expected_sha256 also requires pinning sibling 7z.dll via expected_dll_sha256 (#116)"
                        .to_string(),
                ));
            }
            if let Some(expected_dll) = &self.config.expected_dll_sha256 {
                let (actual_dll, _) = sha256_file(&dll_path)?;
                if !actual_dll.eq_ignore_ascii_case(expected_dll.trim()) {
                    return Err(ArchiverError::BinaryHashMismatch {
                        path: dll_path.display().to_string(),
                        expected: expected_dll.clone(),
                        actual: actual_dll,
                    });
                }
            }
        }

        Ok(actual_hash)
    }

    async fn verify_binary_async(&self) -> Result<(), ArchiverError> {
        self.config.validate()?;
        // Skip hashing the entire 7z binary on every invocation when no SHA-256 pin is configured.
        if self.config.expected_sha256.is_none() && self.config.expected_dll_sha256.is_none() {
            let is_7z_exe = self
                .config
                .binary_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("7z.exe"));
            if is_7z_exe && let Some(parent) = self.config.binary_path.parent() {
                let dll_path = parent.join("7z.dll");
                if !dll_path.is_file() {
                    return Err(ArchiverError::DllNotFound(dll_path.display().to_string()));
                }
            }
            return Ok(());
        }
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.verify_binary().map(|_| ()))
            .await
            .map_err(|e| ArchiverError::ProcessIo(std::io::Error::other(e.to_string())))?
    }

    /// Queries the 7-Zip banner and parses `(major, minor)` version (e.g. `(26, 6)`).
    pub async fn detect_version(&self) -> Result<Option<(u16, u16)>, ArchiverError> {
        self.verify_binary_async().await?;
        let mut cmd = self.build_base_command();
        cmd.arg("i");
        let output = self.run_command_with_stdin(cmd, None, false).await?;
        let banner = String::from_utf8_lossy(&output.stdout);
        Ok(parse_seven_zip_version(&banner))
    }

    /// Compresses and optionally AES-256 encrypts (with `-mhe=on`) a single backup file into `.7z`.
    pub async fn compress_file(
        &self,
        input_file: &Path,
        output_archive: &Path,
        password: Option<&SecretString>,
    ) -> Result<ArchiveResult, ArchiverError> {
        self.compress_files(input_file, &[], output_archive, password)
            .await
    }

    /// Compresses a primary backup file plus optional sidecar files (e.g., PostgreSQL `globals.sql`)
    /// into a single verified AES-256 (`-mhe=on`) `.7z` archive.
    /// The encryption password is sent strictly via piped stdin — never on `argv`.
    pub async fn compress_files(
        &self,
        input_file: &Path,
        extra_files: &[PathBuf],
        output_archive: &Path,
        password: Option<&SecretString>,
    ) -> Result<ArchiveResult, ArchiverError> {
        self.compress_files_with_hooks(
            input_file,
            extra_files,
            output_archive,
            password,
            &ArchiveProgressHooks::default(),
        )
        .await
    }

    /// Same as [`Self::compress_files`] with live phase/PID callbacks, cooperative operator
    /// cancellation (`kill_on_drop`), and a live emergency disk-floor watchdog during `7z a`.
    pub async fn compress_files_with_hooks(
        &self,
        input_file: &Path,
        extra_files: &[PathBuf],
        output_archive: &Path,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<ArchiveResult, ArchiverError> {
        if hooks.is_cancelled() {
            return Err(ArchiverError::Cancelled);
        }
        let valid_password = validate_optional_password(password)?;
        self.verify_binary_async().await?;

        let meta = tokio::fs::metadata(input_file)
            .await
            .map_err(|_| ArchiverError::InputNotFound(input_file.display().to_string()))?;
        if !meta.is_file() {
            return Err(ArchiverError::InputNotFound(
                input_file.display().to_string(),
            ));
        }
        let mut original_size_bytes = meta.len();
        for extra in extra_files {
            let em = tokio::fs::metadata(extra)
                .await
                .map_err(|_| ArchiverError::InputNotFound(extra.display().to_string()))?;
            if !em.is_file() {
                return Err(ArchiverError::InputNotFound(extra.display().to_string()));
            }
            original_size_bytes = original_size_bytes.saturating_add(em.len());
        }

        // Write to a short, unique sibling temp archive so long output stems near the 255-byte
        // component limit never fail and failed runs never delete an existing live archive (#34).
        let ext = match self.config.format {
            ArchiveFormatKind::SevenZip => "7z",
            ArchiveFormatKind::Zip => "zip",
        };
        let tmp_archive = build_temp_archive_path(output_archive, ext);
        let _ = tokio::fs::remove_file(&tmp_archive).await;

        let mut cmd = self.build_base_command();
        let format_flag = match self.config.format {
            ArchiveFormatKind::SevenZip => "-t7z",
            ArchiveFormatKind::Zip => "-tzip",
        };
        cmd.arg("a")
            .arg(format_flag)
            .arg("-sccUTF-8")
            .arg("-bd")
            .arg("-y")
            .arg(format!("-mx={}", self.config.compression_level));

        let has_explicit_mmt = self
            .config
            .extra_switches
            .iter()
            .any(|sw| sw.to_ascii_lowercase().starts_with("-mmt="));
        if !has_explicit_mmt && let Some(threads) = self.config.max_threads {
            cmd.arg(format!("-mmt={threads}"));
        }
        if let Some(vol_mb) = self.config.split_volume_mb
            && vol_mb > 0
        {
            cmd.arg(format!("-v{vol_mb}m"));
        }
        for sw in &self.config.extra_switches {
            cmd.arg(sw);
        }

        let encrypted = valid_password.is_some();
        let header_encrypted = encrypted
            && self.config.format == ArchiveFormatKind::SevenZip
            && self.config.encrypt_headers;
        if let Some(pw) = valid_password {
            if self.config.format == ArchiveFormatKind::Zip {
                if !pw.expose().is_ascii() {
                    return Err(ArchiverError::UnsupportedConfig(
                        "Standard ZIP AES-256 encryption only supports ASCII passphrases; use 7z format for Unicode passphrases".to_string(),
                    ));
                }
                cmd.arg("-mem=AES256");
            } else if self.config.encrypt_headers {
                cmd.arg("-mhe=on");
            }
            // Bare `-p` instructs 7-Zip to read the passphrase from stdin without exposing it in argv.
            cmd.arg("-p");
        }

        cmd.arg("--").arg(&tmp_archive).arg(input_file);
        for extra in extra_files {
            cmd.arg(extra);
        }

        debug!(
            input = %input_file.display(),
            output = %output_archive.display(),
            level = self.config.compression_level,
            encrypted,
            header_encrypted,
            "Running 7-Zip compression"
        );

        hooks.report_phase("compressing");
        let output = match self
            .run_command_with_hooks(cmd, valid_password, true, hooks, true)
            .await
        {
            Ok(out) => out,
            Err(err) => {
                remove_file_with_retry(&tmp_archive).await;
                return Err(err);
            }
        };
        if !output.status.success() {
            remove_file_with_retry(&tmp_archive).await;
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        if !tokio::fs::try_exists(&tmp_archive).await? {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: format!(
                    "Expected archive '{}' was not created by 7-Zip",
                    output_archive.display()
                ),
            });
        }
        if hooks.is_cancelled() {
            remove_file_with_retry(&tmp_archive).await;
            return Err(ArchiverError::Cancelled);
        }
        // Verify & hash the temporary archive BEFORE replacing any live `output_archive` (#76).
        hooks.report_phase("verifying");
        if let Err(err) = self
            .test_archive_verified_with_hooks(&tmp_archive, valid_password, hooks)
            .await
        {
            remove_file_with_retry(&tmp_archive).await;
            return Err(err);
        }
        let hash_path = tmp_archive.clone();
        let cancel_for_hash = hooks.cancel_flag.clone();
        let (archive_sha256, archive_size_bytes) = match tokio::task::spawn_blocking(move || {
            sha256_file_with_cancel(&hash_path, cancel_for_hash.as_deref())
        })
        .await
        .map_err(|e| ArchiverError::ProcessIo(std::io::Error::other(e.to_string())))
        {
            Ok(Ok(Some(pair))) => pair,
            Ok(Ok(None)) => {
                remove_file_with_retry(&tmp_archive).await;
                return Err(ArchiverError::Cancelled);
            }
            Ok(Err(err)) => {
                remove_file_with_retry(&tmp_archive).await;
                return Err(err.into());
            }
            Err(err) => {
                remove_file_with_retry(&tmp_archive).await;
                return Err(err);
            }
        };
        if let Err(err) = atomic_replace_file(&tmp_archive, output_archive) {
            remove_file_with_retry(&tmp_archive).await;
            return Err(err.into());
        }
        let primary_path = output_archive.to_path_buf();

        info!(
            archive = %primary_path.display(),
            original_size_bytes,
            archive_size_bytes,
            "7-Zip archive created and verified"
        );

        Ok(ArchiveResult {
            archive_path: primary_path,
            archive_size_bytes,
            archive_sha256,
            original_size_bytes,
            encrypted,
            header_encrypted,
            compression_level: self.config.compression_level,
        })
    }

    /// Runs `7z t` to verify archive integrity and password correctness (passphrase via stdin only).
    pub async fn test_archive(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<(), ArchiverError> {
        let valid_password = validate_optional_password(password)?;
        self.verify_binary_async().await?;
        self.test_archive_verified(archive_path, valid_password)
            .await
    }

    async fn test_archive_verified(
        &self,
        archive_path: &Path,
        valid_password: Option<&SecretString>,
    ) -> Result<(), ArchiverError> {
        self.test_archive_verified_with_hooks(
            archive_path,
            valid_password,
            &ArchiveProgressHooks::default(),
        )
        .await
    }

    async fn test_archive_verified_with_hooks(
        &self,
        archive_path: &Path,
        valid_password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<(), ArchiverError> {
        let mut cmd = self.build_base_command();
        cmd.arg("t").arg("-sccUTF-8").arg("-bd").arg("-y");
        if let Some(mmt) = self.config.effective_mmt_switch() {
            cmd.arg(mmt);
        }
        cmd.arg("--").arg(archive_path);

        let output = self
            .run_command_with_hooks(cmd, valid_password, false, hooks, false)
            .await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Audits archive members (`7z l -slt`) strictly against Zip-Slip, hard/symlinks, NTFS ADS,
    /// special files, and zip-bombs, extracts flat regular files into an isolated staging subdir
    /// via `7z e`, verifies 1:1 file correspondence and exact sizes, then moves into `destination_dir`.
    pub async fn extract_archive(
        &self,
        archive_path: &Path,
        destination_dir: &Path,
        password: Option<&SecretString>,
    ) -> Result<Vec<ArchiveMemberInfo>, ArchiverError> {
        self.extract_archive_with_hooks(
            archive_path,
            destination_dir,
            password,
            &ArchiveProgressHooks::default(),
        )
        .await
    }

    /// Same as [`Self::extract_archive`], with cooperative cancellation, live child PID, and
    /// phase callbacks so long-running restore extractions abort immediately with `kill_on_drop`
    /// and clean up temporary extraction files before any database commit starts.
    pub async fn extract_archive_with_hooks(
        &self,
        archive_path: &Path,
        destination_dir: &Path,
        password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<Vec<ArchiveMemberInfo>, ArchiverError> {
        if hooks.is_cancelled() {
            return Err(ArchiverError::Cancelled);
        }
        let valid_password = validate_optional_password(password)?;
        // Hash-verify the 7-Zip binary once per operation instead of re-hashing on list + extract (#105).
        self.verify_binary_async().await?;
        if hooks.is_cancelled() {
            return Err(ArchiverError::Cancelled);
        }
        let listing = self
            .list_archive_verified_with_hooks(archive_path, valid_password, hooks)
            .await?;
        let members = parse_slt_members_strict(&listing)?;
        validate_archive_members(&members, self.config.max_extract_bytes)?;
        if hooks.is_cancelled() {
            return Err(ArchiverError::Cancelled);
        }

        tokio::fs::create_dir_all(destination_dir).await?;
        let tmp_stage =
            destination_dir.join(format!(".extract_{}", db2worm_core::OperationId::new()));
        tokio::fs::create_dir_all(&tmp_stage).await?;
        struct TempExtractGuard(PathBuf);
        impl Drop for TempExtractGuard {
            fn drop(&mut self) {
                if std::fs::remove_dir_all(&self.0).is_err() {
                    #[cfg(windows)]
                    for _ in 0..4 {
                        std::thread::sleep(Duration::from_millis(150));
                        if std::fs::remove_dir_all(&self.0).is_ok() {
                            break;
                        }
                    }
                }
            }
        }
        let _stage_guard = TempExtractGuard(tmp_stage.clone());

        let mut out_arg = OsString::from("-o");
        out_arg.push(tmp_stage.as_os_str());

        let mut cmd = self.build_base_command();
        cmd.arg("e").arg("-sccUTF-8").arg("-bd").arg("-y");
        if let Some(mmt) = self.config.effective_mmt_switch() {
            cmd.arg(mmt);
        }
        cmd.arg(out_arg).arg("--").arg(archive_path);

        hooks.report_phase("extracting");
        let output = self
            .run_command_with_hooks(cmd, valid_password, false, hooks, true)
            .await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        if hooks.is_cancelled() {
            return Err(ArchiverError::Cancelled);
        }

        // Enumerate EVERY extracted entry inside tmp_stage to enforce exact 1:1 regular-file correspondence & sizes (#116).
        let expected_by_name: std::collections::HashMap<&str, u64> = members
            .iter()
            .map(|m| (m.path.as_str(), m.size_bytes))
            .collect();
        let mut seen = std::collections::HashSet::with_capacity(members.len());
        let mut actual_total_bytes: u64 = 0;
        let mut rd = tokio::fs::read_dir(&tmp_stage).await?;
        while let Some(entry) = rd.next_entry().await? {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                return Err(ArchiverError::UnsafeArchiveMember(
                    "extracted entry has non-UTF-8 filename".to_string(),
                ));
            };
            let Some(&expected_size) = expected_by_name.get(name) else {
                return Err(ArchiverError::UnsafeArchiveMember(format!(
                    "unexpected extra entry '{name}' extracted from archive"
                )));
            };
            let meta = tokio::fs::symlink_metadata(entry.path()).await?;
            if !meta.file_type().is_file() {
                return Err(ArchiverError::UnsafeArchiveMember(format!(
                    "extracted entry '{name}' is not a regular file"
                )));
            }
            if meta.len() != expected_size {
                return Err(ArchiverError::UnsafeArchiveMember(format!(
                    "extracted file '{name}' size {} B differs from audited header {} B",
                    meta.len(),
                    expected_size
                )));
            }
            actual_total_bytes = actual_total_bytes.saturating_add(meta.len());
            if let Some(cap) = self.config.max_extract_bytes
                && actual_total_bytes > cap
            {
                return Err(ArchiverError::ArchiveTooLarge {
                    actual_bytes: actual_total_bytes,
                    max_bytes: cap,
                });
            }
            seen.insert(name.to_string());
        }

        for member in &members {
            if !seen.contains(&member.path) {
                return Err(ArchiverError::UnsafeArchiveMember(format!(
                    "expected extracted file '{}' missing after 7-Zip extraction",
                    member.path
                )));
            }
        }
        if hooks.is_cancelled() {
            return Err(ArchiverError::Cancelled);
        }

        // Move verified regular files from private staging subdir into destination_dir atomically (#34).
        for member in &members {
            let src = tmp_stage.join(&member.path);
            let dest = destination_dir.join(&member.path);
            atomic_replace_file(&src, &dest)?;
        }

        Ok(members)
    }

    /// Lists archive contents (`7z l -slt`). Fails if header encryption (`-mhe=on`) is active and no/wrong password is given.
    pub async fn list_archive(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<String, ArchiverError> {
        let valid_password = validate_optional_password(password)?;
        self.verify_binary_async().await?;
        self.list_archive_verified(archive_path, valid_password)
            .await
    }

    async fn list_archive_verified(
        &self,
        archive_path: &Path,
        valid_password: Option<&SecretString>,
    ) -> Result<String, ArchiverError> {
        self.list_archive_verified_with_hooks(
            archive_path,
            valid_password,
            &ArchiveProgressHooks::default(),
        )
        .await
    }

    async fn list_archive_verified_with_hooks(
        &self,
        archive_path: &Path,
        valid_password: Option<&SecretString>,
        hooks: &ArchiveProgressHooks<'_>,
    ) -> Result<String, ArchiverError> {
        let mut cmd = self.build_base_command();
        cmd.arg("l")
            .arg("-slt")
            .arg("-sccUTF-8")
            .arg("-bd")
            .arg("-y")
            .arg("--")
            .arg(archive_path);

        let output = self
            .run_command_with_hooks(cmd, valid_password, false, hooks, false)
            .await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn build_base_command(&self) -> Command {
        // Always spawn the verified binary directly (never unverified `$PATH` wrappers like `nice`).
        // On Linux, process niceness is configured cleanly via systemd `Nice=10`.
        let mut cmd = Command::new(&self.config.binary_path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        if self.config.low_priority {
            cmd.creation_flags(BELOW_NORMAL_PRIORITY_CLASS);
        }

        cmd
    }

    async fn run_command_with_stdin(
        &self,
        cmd: Command,
        password: Option<&SecretString>,
        repeat_for_confirmation: bool,
    ) -> Result<std::process::Output, ArchiverError> {
        self.run_command_with_hooks(
            cmd,
            password,
            repeat_for_confirmation,
            &ArchiveProgressHooks::default(),
            false,
        )
        .await
    }

    async fn run_command_with_hooks(
        &self,
        mut cmd: Command,
        password: Option<&SecretString>,
        repeat_for_confirmation: bool,
        hooks: &ArchiveProgressHooks<'_>,
        enforce_disk_floor: bool,
    ) -> Result<std::process::Output, ArchiverError> {
        // Heap-allocate the multi-branch `tokio::select!` state machine so deep async callers
        // (standby sync, pipeline, Windows service threads) stay well within Windows' 1 MiB stack.
        Box::pin(async move {
            if hooks.is_cancelled() {
                return Err(ArchiverError::Cancelled);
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

            let timeout_secs = self.config.command_timeout.as_secs();
            let stdin_pipe = child.stdin.take();
            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();

            let cancel_wait = async {
                if let (Some(flag), Some(notify)) = (&hooks.cancel_flag, &hooks.cancel_notify) {
                    loop {
                        let notified = notify.notified();
                        if flag.load(Ordering::Acquire) {
                            return;
                        }
                        notified.await;
                        if flag.load(Ordering::Acquire) {
                            return;
                        }
                    }
                } else if let Some(flag) = &hooks.cancel_flag {
                    loop {
                        if flag.load(Ordering::Acquire) {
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
                    if let Some(mut stdin) = stdin_pipe {
                        if let Some(secret) = password {
                            let mut payload =
                                Zeroizing::new(Vec::with_capacity(secret.expose().len() * 2 + 2));
                            payload.extend_from_slice(secret.expose().as_bytes());
                            payload.push(b'\n');
                            if repeat_for_confirmation {
                                // Some 7-Zip builds prompt twice (Enter + Reenter) when `-p` reads from stdin.
                                payload.extend_from_slice(secret.expose().as_bytes());
                                payload.push(b'\n');
                            }
                            // Ignore BrokenPipe if 7-Zip already rejected or didn't need a second confirmation prompt.
                            let _ = stdin.write_all(&payload).await;
                            let _ = stdin.flush().await;
                        }
                        // Close stdin immediately so 7-Zip never blocks waiting for interactive input.
                        drop(stdin);
                    }
                    let read_stdout =
                        read_stream_capped(stdout_pipe, MAX_SEVEN_ZIP_STDOUT_BYTES, "7-Zip");
                    let read_stderr =
                        read_stream_capped(stderr_pipe, MAX_SEVEN_ZIP_STDERR_BYTES, "7-Zip");
                    let (status, stdout, stderr) =
                        tokio::try_join!(child.wait(), read_stdout, read_stderr)?;
                    Ok::<std::process::Output, std::io::Error>(std::process::Output {
                        status,
                        stdout,
                        stderr,
                    })
                };

                tokio::select! {
                    res = tokio::time::timeout(self.config.command_timeout, fut) => match res {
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
                    Err(ArchiverError::ProcessIo(err))
                }
                SelectOutcome::TimedOut => {
                    // Explicitly kill AND await process exit so Windows releases file handles before temp cleanup.
                    let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                    Err(ArchiverError::Timeout(timeout_secs))
                }
                SelectOutcome::Cancelled => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                    Err(ArchiverError::Cancelled)
                }
                SelectOutcome::DiskBreached {
                    mount,
                    available_bytes,
                    floor_bytes,
                } => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), child.kill()).await;
                    Err(ArchiverError::DiskFloorBreached {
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

/// Removes a temporary archive/sidecar file with bounded Windows sharing-violation retries after
/// killing a subprocess, logging a warning if the file still cannot be unlinked.
pub(crate) async fn remove_file_with_retry(path: &Path) {
    for attempt in 0..4usize {
        match tokio::fs::remove_file(path).await {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) if attempt < 3 => {
                debug!(
                    path = %path.display(),
                    attempt = attempt + 1,
                    error = %err,
                    "Retrying temporary archive cleanup after short delay"
                );
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Err(err) => {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "Failed to remove temporary archive file after retries"
                );
            }
        }
    }
}

fn build_temp_archive_path(output_archive: &Path, ext: &str) -> PathBuf {
    let parent = output_archive.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".db2worm_tmp_{}.{ext}", OperationId::new()))
}

/// Deletes the temporary files that a killed 7-Zip or LZLab leaves in `dir`. Call it only for a
/// directory that belongs to a single backup, while nothing is packing there.
pub fn remove_pack_temp_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            [".lzlab-", ".db2worm_lzlab_", ".db2worm_tmp_"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
                && e.file_type().is_ok_and(|t| t.is_file())
                && std::fs::remove_file(e.path()).is_ok()
        })
        .count()
}

/// Reads a subprocess output pipe up to `max_bytes`, failing with `InvalidData` instead of
/// buffering unbounded metadata into RAM (#34).
pub(crate) async fn read_stream_capped<R>(
    pipe: Option<R>,
    max_bytes: usize,
    tool_label: &str,
) -> Result<Vec<u8>, std::io::Error>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(mut reader) = pipe else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{tool_label} output exceeded {max_bytes}-byte safety cap"),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn validate_optional_password(
    password: Option<&SecretString>,
) -> Result<Option<&SecretString>, ArchiverError> {
    let Some(secret) = password else {
        return Ok(None);
    };
    let raw = secret.expose();
    if raw.trim().is_empty() {
        return Err(ArchiverError::EmptyPassword);
    }
    if raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(ArchiverError::InvalidPassword);
    }
    Ok(Some(secret))
}

/// Strictly parses `7z l -slt` member sections into structured entries, failing closed on
/// newline injection, duplicate keys, hard links, NTFS alternate streams, anti-items, Unix special
/// files, and missing/unparseable sizes (#116).
pub fn parse_slt_members_strict(listing: &str) -> Result<Vec<ArchiveMemberInfo>, ArchiverError> {
    let mut lines = listing.lines();
    let mut found_sep = false;
    for raw in lines.by_ref() {
        if raw.trim_end_matches('\r') == "----------" {
            found_sep = true;
            break;
        }
    }
    if !found_sep {
        return Ok(Vec::new());
    }

    let mut members = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();
    let mut cur_path: Option<String> = None;
    let mut cur_size: Option<u64> = None;
    let mut cur_dir = false;
    let mut cur_symlink = false;

    let flush = |members: &mut Vec<ArchiveMemberInfo>,
                 seen_paths: &mut std::collections::HashSet<String>,
                 path: &mut Option<String>,
                 size: &mut Option<u64>,
                 is_dir: &mut bool,
                 is_symlink: &mut bool|
     -> Result<(), ArchiverError> {
        if let Some(p) = path.take() {
            if !seen_paths.insert(p.clone()) {
                return Err(ArchiverError::UnsafeArchiveMember(format!(
                    "duplicate archive member path '{p}' across -slt blocks"
                )));
            }
            let final_size = match (*is_dir, *is_symlink, size.take()) {
                (_, _, Some(sz)) => sz,
                (true, _, None) | (_, true, None) => 0,
                (false, false, None) => {
                    return Err(ArchiverError::UnsafeArchiveMember(format!(
                        "archive member '{p}' is missing a valid numeric Size header"
                    )));
                }
            };
            members.push(ArchiveMemberInfo {
                path: p,
                size_bytes: final_size,
                is_dir: *is_dir,
                is_symlink: *is_symlink,
            });
        } else {
            *size = None;
        }
        *is_dir = false;
        *is_symlink = false;
        Ok(())
    };

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            flush(
                &mut members,
                &mut seen_paths,
                &mut cur_path,
                &mut cur_size,
                &mut cur_dir,
                &mut cur_symlink,
            )?;
            continue;
        }
        let Some((key, val)) = line.split_once(" = ") else {
            return Err(ArchiverError::UnsafeArchiveMember(format!(
                "malformed non-key-value line in 7-Zip -slt listing: '{line}'"
            )));
        };
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-' | '/'))
        {
            return Err(ArchiverError::UnsafeArchiveMember(format!(
                "unexpected header key '{key}' in 7-Zip -slt listing"
            )));
        }

        match key {
            "Path" => {
                if cur_path.is_some() {
                    return Err(ArchiverError::UnsafeArchiveMember(
                        "duplicate 'Path =' line inside single 7-Zip member block".to_string(),
                    ));
                }
                cur_path = Some(val.to_string());
            }
            "Size" => {
                if cur_size.is_some() {
                    return Err(ArchiverError::UnsafeArchiveMember(
                        "duplicate 'Size =' line inside single 7-Zip member block".to_string(),
                    ));
                }
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    let parsed = trimmed.parse::<u64>().map_err(|_| {
                        ArchiverError::UnsafeArchiveMember(format!(
                            "unparseable 'Size = {val}' in 7-Zip listing"
                        ))
                    })?;
                    cur_size = Some(parsed);
                }
            }
            "Folder" => {
                cur_dir = val.trim() == "+";
            }
            "Symbolic Link" => {
                if !val.trim().is_empty() {
                    cur_symlink = true;
                }
            }
            "Hard Link" => {
                if !val.trim().is_empty() {
                    return Err(ArchiverError::UnsafeArchiveMember(format!(
                        "hard-link archive member pointing to '{val}' is forbidden"
                    )));
                }
            }
            "Alternate Stream" => {
                if val.trim() == "+" {
                    return Err(ArchiverError::UnsafeArchiveMember(
                        "NTFS alternate data stream member is forbidden".to_string(),
                    ));
                }
            }
            "Anti" => {
                if val.trim() == "+" {
                    return Err(ArchiverError::UnsafeArchiveMember(
                        "7-Zip anti-item member is forbidden".to_string(),
                    ));
                }
            }
            "Attributes" => {
                let attr = val.trim();
                for tok in attr.split_whitespace() {
                    // Unix permission string (10 chars, e.g. `drwxr-xr-x`, `prw-r--r--`, `lrwxrwxrwx`).
                    if tok.len() == 10 {
                        match tok.as_bytes()[0] {
                            b'd' => cur_dir = true,
                            b'l' => cur_symlink = true,
                            b'p' | b's' | b'b' | b'c' => {
                                return Err(ArchiverError::UnsafeArchiveMember(format!(
                                    "Unix special file attributes '{attr}' are forbidden"
                                )));
                            }
                            _ => {}
                        }
                    } else {
                        let norm_tok = tok.strip_suffix('_').unwrap_or(tok);
                        if !norm_tok.is_empty() && norm_tok.chars().all(|c| c.is_ascii_uppercase())
                        {
                            // Windows/mixed combined attribute tokens (e.g. `D`, `RD`, `HD`, `RL`, `D_`, `AL_`, #76).
                            if norm_tok.contains('D') {
                                cur_dir = true;
                            }
                            if norm_tok.contains('L') {
                                cur_symlink = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    flush(
        &mut members,
        &mut seen_paths,
        &mut cur_path,
        &mut cur_size,
        &mut cur_dir,
        &mut cur_symlink,
    )?;
    Ok(members)
}

/// Parses `7z l -slt` member sections into structured entries for pre-extraction security checks.
#[must_use]
pub fn parse_slt_members(listing: &str) -> Vec<ArchiveMemberInfo> {
    parse_slt_members_strict(listing).unwrap_or_default()
}

/// Validates every parsed archive member against Zip-Slip traversal, symlinks, directories, and zip-bombs.
pub fn validate_archive_members(
    members: &[ArchiveMemberInfo],
    max_extract_bytes: Option<u64>,
) -> Result<(), ArchiverError> {
    if members.is_empty() {
        return Err(ArchiverError::UnsafeArchiveMember(
            "archive contains zero extractable members".to_string(),
        ));
    }
    let mut total_bytes: u64 = 0;
    for member in members {
        if member.is_symlink {
            return Err(ArchiverError::UnsafeArchiveMember(format!(
                "symlink member '{}' is forbidden",
                member.path
            )));
        }
        if member.is_dir {
            return Err(ArchiverError::UnsafeArchiveMember(format!(
                "directory member '{}' is forbidden (archives must contain flat files only)",
                member.path
            )));
        }
        validate_single_filename(&member.path, "archive_member")
            .map_err(|e| ArchiverError::UnsafeArchiveMember(e.to_string()))?;
        total_bytes = total_bytes.saturating_add(member.size_bytes);
    }
    if let Some(cap) = max_extract_bytes
        && total_bytes > cap
    {
        return Err(ArchiverError::ArchiveTooLarge {
            actual_bytes: total_bytes,
            max_bytes: cap,
        });
    }
    Ok(())
}

/// Parses `"7-Zip 26.06 ..."` or `"7-Zip (z) 24.09 ..."` banners into `(major, minor)`.
#[must_use]
pub fn parse_seven_zip_version(banner: &str) -> Option<(u16, u16)> {
    for line in banner.lines() {
        if !line.contains("7-Zip") {
            continue;
        }
        for tok in line.split_whitespace() {
            if let Some((maj, min)) = tok.split_once('.')
                && let (Ok(m), Ok(n)) = (maj.parse::<u16>(), min.parse::<u16>())
            {
                return Some((m, n));
            }
        }
    }
    None
}

/// Returns `true` if a detected 7-Zip version is older than `25.01` (affected by CVE-2025-11001/11002/55188).
#[must_use]
pub const fn is_known_vulnerable_version(version: (u16, u16)) -> bool {
    version.0 < MIN_SAFE_SEVEN_ZIP_VERSION.0
        || (version.0 == MIN_SAFE_SEVEN_ZIP_VERSION.0 && version.1 < MIN_SAFE_SEVEN_ZIP_VERSION.1)
}

#[must_use]
pub fn find_seven_zip_binary() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["7z.exe", "7zz.exe"]
    } else {
        &["7zz", "7z"]
    };

    // Prefer a bundled official 7-Zip binary placed alongside the DB2WORM executable (MSI / tarball).
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        for name in names {
            let bundled = exe_dir.join(name);
            if bundled.is_file() {
                return Some(bundled);
            }
        }
    }

    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\7-Zip\7z.exe",
        ]
    } else {
        &["/usr/bin/7zz", "/usr/local/bin/7zz", "/usr/bin/7z"]
    };

    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var).filter(|d| d.is_absolute()) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn only_temporary_pack_files_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str| std::fs::write(dir.path().join(name), b"x").unwrap();
        for name in [
            ".lzlab-17-0.tmp",
            ".db2worm_lzlab_1.lzl",
            ".db2worm_tmp_1.7z",
            ".db2worm_staging.json",
            "shop_LOG.trn",
            "shop.lzl",
        ] {
            write(name);
        }
        std::fs::create_dir(dir.path().join(".lzlab-dir")).unwrap();
        assert_eq!(super::remove_pack_temp_files(dir.path()), 3);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
        assert_eq!(super::remove_pack_temp_files(&dir.path().join("gone")), 0);
    }

    use db2worm_core::verify_file_sha256;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn slt_parser_member_validation_and_version_checks_enforce_safety() {
        assert_eq!(
            parse_seven_zip_version("7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov"),
            Some((26, 6))
        );
        assert_eq!(
            parse_seven_zip_version("7-Zip (z) 24.09 (x64) : Linux"),
            Some((24, 9))
        );
        assert_eq!(parse_seven_zip_version("unrelated banner"), None);
        assert_eq!(parse_seven_zip_version("7-Zip without-numeric-ver"), None);
        assert!(is_known_vulnerable_version((24, 9)));
        assert!(is_known_vulnerable_version((25, 0)));
        assert!(!is_known_vulnerable_version((25, 1)));
        assert!(!is_known_vulnerable_version((26, 6)));

        assert!(parse_slt_members("no separator here").is_empty());

        let slt = "\
----------
Path = orders.bak
Size = 4096
Attributes = A

Path = ../evil.sh
Size = 10
Attributes = A

Path = link_out
Size = 0
Attributes = L -rw-r--r--
Symbolic Link = /etc/passwd

Path = unix_link
Size = 0
Attributes = _ lrwxrwxrwx

Path = folder_a
Size = 0
Folder = +
Attributes = D
";
        let members = parse_slt_members(slt);
        assert_eq!(members.len(), 5);
        assert!(members[3].is_symlink);
        assert!(members[4].is_dir);
        assert!(validate_archive_members(&members[0..1], Some(4096)).is_ok());
        assert!(matches!(
            validate_archive_members(&members[0..1], Some(4095)),
            Err(ArchiverError::ArchiveTooLarge {
                actual_bytes: 4096,
                max_bytes: 4095
            })
        ));
        assert!(matches!(
            validate_archive_members(&members[1..2], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&members[2..3], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&members[3..4], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&members[4..5], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&[], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));

        // Cross-platform verification of Windows sibling `7z.dll` presence & SHA-256 pinning
        let fake_dir = tempdir().unwrap();
        let fake_exe = fake_dir.path().join("7z.exe");
        std::fs::write(&fake_exe, b"fake-7z-exe").unwrap();
        let (exe_sha, _) = sha256_file(&fake_exe).unwrap();
        let fake_cfg = SevenZipConfig {
            binary_path: fake_exe.clone(),
            expected_sha256: Some(exe_sha),
            expected_dll_sha256: None,
            format: ArchiveFormatKind::SevenZip,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: Some(DEFAULT_MAX_THREADS),
            encrypt_headers: true,
            low_priority: true,
            split_volume_mb: None,
            extra_switches: Vec::new(),
            max_extract_bytes: None,
            command_timeout: Duration::from_secs(db2worm_core::long_command_timeout_secs()),
        };
        let no_dll_archiver = SevenZipArchiver::new(fake_cfg.clone()).unwrap();
        assert!(matches!(
            no_dll_archiver.verify_binary(),
            Err(ArchiverError::DllNotFound(_))
        ));
        let fake_dll = fake_dir.path().join("7z.dll");
        std::fs::write(&fake_dll, b"fake-7z-dll").unwrap();
        let (dll_sha, _) = sha256_file(&fake_dll).unwrap();
        // Pinning 7z.exe without pinning sibling 7z.dll must fail closed (#116)
        assert!(matches!(
            no_dll_archiver.verify_binary(),
            Err(ArchiverError::UnsupportedConfig(_))
        ));
        let good_dll_archiver =
            SevenZipArchiver::new(fake_cfg.clone().with_expected_dll_sha256(dll_sha)).unwrap();
        assert!(good_dll_archiver.verify_binary().is_ok());
        let bad_dll_archiver =
            SevenZipArchiver::new(fake_cfg.with_expected_dll_sha256("0".repeat(64))).unwrap();
        assert!(matches!(
            bad_dll_archiver.verify_binary(),
            Err(ArchiverError::BinaryHashMismatch { .. })
        ));

        // Strict -slt parser hardening checks (#116)
        assert!(
            parse_slt_members_strict("----------\nPath = a.bak\nPath = b.bak\nSize = 1\n").is_err()
        );
        assert!(
            parse_slt_members_strict("----------\nPath = a.bak\nSize = 1\nSize = 2\n").is_err()
        );
        assert!(
            parse_slt_members_strict(
                "----------\nPath = a.bak\nSize = 1\nHard Link = /etc/passwd\n"
            )
            .is_err()
        );
        assert!(
            parse_slt_members_strict("----------\nPath = a.bak\nSize = 1\nAlternate Stream = +\n")
                .is_err()
        );
        assert!(
            parse_slt_members_strict("----------\nPath = a.bak\nSize = 1\nAnti = +\n").is_err()
        );
        assert!(
            parse_slt_members_strict(
                "----------\nPath = a.bak\nSize = 1\nAttributes = _ prw-r--r--\n"
            )
            .is_err()
        );
        assert!(
            parse_slt_members_strict("----------\nPath = a.bak\ninjected line\nSize = 1\n")
                .is_err()
        );
        assert!(parse_slt_members_strict("----------\nPath = a.bak\nAttributes = A\n").is_err());
        // Trailing space preserved so validate_archive_members rejects it
        let trailing =
            parse_slt_members_strict("----------\nPath = evil.bak \nSize = 4\n").unwrap();
        assert!(validate_archive_members(&trailing, None).is_err());

        // Extra switch allowlist directly at archiver boundary (#116)
        assert!(validate_extra_7z_switch("-m0=lzma2").is_ok());
        assert!(validate_extra_7z_switch("-mhe=on").is_ok());
        assert!(validate_extra_7z_switch("-mhe=off").is_err());
        assert!(validate_extra_7z_switch("-mem=AES256").is_ok());
        assert!(validate_extra_7z_switch("-mem=aes256").is_ok());
        assert!(validate_extra_7z_switch("-mem=ZipCrypto").is_err());
        assert!(validate_extra_7z_switch("-v10m").is_err());
        assert!(validate_extra_7z_switch("-sdel").is_err());
        assert!(validate_extra_7z_switch("-psecret").is_err());
        assert!(validate_extra_7z_switch("@listfile").is_err());
        assert!(validate_extra_7z_switch("-m0=").is_err());

        // Empty / whitespace / newline passwords must be rejected cleanly
        let empty = SecretString::new("   ");
        assert!(matches!(
            validate_optional_password(Some(&empty)),
            Err(ArchiverError::EmptyPassword)
        ));
        let newline = SecretString::new("abc\ndef");
        assert!(matches!(
            validate_optional_password(Some(&newline)),
            Err(ArchiverError::InvalidPassword)
        ));
    }

    #[tokio::test]
    async fn real_seven_zip_encrypts_via_stdin_without_argv_secret_and_roundtrips() {
        let Ok(mut cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };

        let archiver_unpinned = SevenZipArchiver::new(cfg.clone()).unwrap();
        let bin_hash = archiver_unpinned.verify_binary().unwrap();
        assert_eq!(bin_hash.len(), 64);

        let detected_ver = archiver_unpinned.detect_version().await.unwrap();
        assert!(detected_ver.is_some());

        // Tampered hash must fail closed.
        let bad_cfg = cfg.clone().with_expected_sha256("0".repeat(64));
        let bad_archiver = SevenZipArchiver::new(bad_cfg).unwrap();
        assert!(matches!(
            bad_archiver.verify_binary(),
            Err(ArchiverError::BinaryHashMismatch { .. })
        ));

        // On Windows `7z.exe`, tampered `expected_dll_sha256` must ALSO fail closed!
        if cfg!(windows)
            && cfg
                .binary_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("7z.exe"))
        {
            let bad_dll_cfg = cfg.clone().with_expected_dll_sha256("0".repeat(64));
            let bad_dll_archiver = SevenZipArchiver::new(bad_dll_cfg).unwrap();
            assert!(matches!(
                bad_dll_archiver.verify_binary(),
                Err(ArchiverError::BinaryHashMismatch { .. })
            ));
        }

        // Pinned valid hash succeeds (including sibling 7z.dll on Windows, #116).
        cfg = cfg.with_expected_sha256(bin_hash);
        if cfg!(windows)
            && cfg
                .binary_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("7z.exe"))
            && let Some(parent) = cfg.binary_path.parent()
        {
            let (dll_hash, _) = sha256_file(&parent.join("7z.dll")).unwrap();
            cfg = cfg.with_expected_dll_sha256(dll_hash);
        }
        let archiver = SevenZipArchiver::new(cfg).unwrap();

        let dir = tempdir().unwrap();
        let input = dir.path().join("eazybusiness_FULL.bak");
        let payload = b"Simulated SQL Server backup payload ".repeat(1000);
        std::fs::write(&input, &payload).unwrap();
        let (orig_hash, _) = sha256_file(&input).unwrap();

        let archive = dir.path().join("eazybusiness_FULL.7z");
        // Verify cross-platform UTF-8 passphrase (`-sccUTF-8`) with German umlauts & Euro sign (#116)!
        let password = SecretString::new("Db2Worm-Passwort-äöüß-€-2026!");

        // Empty password must NEVER downgrade silently to unencrypted archive!
        let blank_pw = SecretString::new("   ");
        assert!(matches!(
            archiver
                .compress_file(&input, &archive, Some(&blank_pw))
                .await,
            Err(ArchiverError::EmptyPassword)
        ));

        let res = archiver
            .compress_file(&input, &archive, Some(&password))
            .await
            .unwrap();
        assert!(res.encrypted);
        assert!(res.header_encrypted);
        assert!(res.archive_size_bytes < res.original_size_bytes);
        assert!(verify_file_sha256(&archive, &res.archive_sha256).unwrap());

        // Without password, `-mhe=on` must prevent listing even filenames (and never hang)!
        assert!(archiver.list_archive(&archive, None).await.is_err());
        let wrong = SecretString::new("wrong-password");
        assert!(archiver.list_archive(&archive, Some(&wrong)).await.is_err());

        // With correct password via stdin, listing & extraction match byte-for-byte.
        let listing = archiver
            .list_archive(&archive, Some(&password))
            .await
            .unwrap();
        assert!(listing.contains("eazybusiness_FULL.bak"));

        let out_dir = dir.path().join("restored");
        let members = archiver
            .extract_archive(&archive, &out_dir, Some(&password))
            .await
            .unwrap();
        assert_eq!(members.len(), 1);
        let restored = out_dir.join("eazybusiness_FULL.bak");
        assert!(verify_file_sha256(&restored, &orig_hash).unwrap());

        // Zip-bomb cap rejects archives whose uncompressed size exceeds max_extract_bytes
        let capped =
            SevenZipArchiver::new(archiver.config().clone().with_max_extract_bytes(10)).unwrap();
        assert!(matches!(
            capped
                .extract_archive(&archive, &dir.path().join("capped_out"), Some(&password))
                .await,
            Err(ArchiverError::ArchiveTooLarge { .. })
        ));

        // Multi-file archive (e.g., PostgreSQL dump + globals.sql sidecar)
        let sidecar = dir.path().join("shop_globals.sql");
        std::fs::write(&sidecar, b"CREATE ROLE app_user;\n").unwrap();
        let multi_archive = dir.path().join("shop_with_globals.7z");
        let multi_res = archiver
            .compress_files(
                &input,
                std::slice::from_ref(&sidecar),
                &multi_archive,
                Some(&password),
            )
            .await
            .unwrap();
        assert_eq!(
            multi_res.original_size_bytes,
            res.original_size_bytes + std::fs::metadata(&sidecar).unwrap().len()
        );
        let multi_list = archiver
            .list_archive(&multi_archive, Some(&password))
            .await
            .unwrap();
        assert!(multi_list.contains("shop_globals.sql"));
        assert!(matches!(
            archiver
                .compress_files(
                    &input,
                    &[dir.path().join("missing_globals.sql")],
                    &multi_archive,
                    None
                )
                .await,
            Err(ArchiverError::InputNotFound(_))
        ));

        // Corrupt archive error paths & overwriting existing archive
        let corrupt = dir.path().join("corrupt.7z");
        std::fs::write(&corrupt, b"not-a-valid-7z-archive").unwrap();
        assert!(matches!(
            archiver.test_archive(&corrupt, None).await,
            Err(ArchiverError::CommandFailed { .. })
        ));
        assert!(matches!(
            archiver.extract_archive(&corrupt, &out_dir, None).await,
            Err(ArchiverError::CommandFailed { .. })
        ));
        archiver
            .compress_file(&input, &archive, None)
            .await
            .unwrap();

        // Long backup filename stem near the 255-byte component limit produces a short temp name
        // independent of stem length (never exceeding OS filename limits, #34).
        let long_archive = dir.path().join(format!("{}.7z", "a".repeat(236)));
        let short_tmp = build_temp_archive_path(&long_archive, "7z");
        assert_eq!(short_tmp.parent(), long_archive.parent());
        assert!(short_tmp.file_name().unwrap().len() <= 48);

        // Standard ZIP + AES-256 + extra switches roundtrip:
        // WinZip AES-256 only accepts ASCII passphrases, so non-ASCII fails clearly while ASCII roundtrips cleanly.
        let mut zip_cfg = archiver.config().clone();
        zip_cfg.format = ArchiveFormatKind::Zip;
        zip_cfg.extra_switches = vec!["-mmt=2".to_string()];
        let zip_archiver = SevenZipArchiver::new(zip_cfg).unwrap();
        let zip_out = dir.path().join("sample.zip");
        assert!(matches!(
            zip_archiver
                .compress_file(&input, &zip_out, Some(&password))
                .await,
            Err(ArchiverError::UnsupportedConfig(_))
        ));
        let ascii_pw = SecretString::new("Db2Worm-Ascii-Zip-2026!");
        let zip_res = zip_archiver
            .compress_file(&input, &zip_out, Some(&ascii_pw))
            .await
            .unwrap();
        assert!(zip_res.encrypted);
        assert!(!zip_res.header_encrypted);
        let zip_extract_dir = dir.path().join("zip_restored");
        zip_archiver
            .extract_archive(&zip_out, &zip_extract_dir, Some(&ascii_pw))
            .await
            .unwrap();
        assert!(
            verify_file_sha256(&zip_extract_dir.join("eazybusiness_FULL.bak"), &orig_hash).unwrap()
        );

        // Multi-volume split_volume_mb MUST be rejected cleanly so multi-part archives never truncate silently (#90)
        let mut split_cfg = archiver.config().clone();
        split_cfg.split_volume_mb = Some(1);
        assert!(matches!(
            SevenZipArchiver::new(split_cfg),
            Err(ArchiverError::UnsupportedConfig(_))
        ));

        // Validation guards
        let mut bad_level = archiver.config().clone();
        bad_level.compression_level = 10;
        assert!(matches!(
            SevenZipArchiver::new(bad_level),
            Err(ArchiverError::InvalidCompressionLevel(10))
        ));
        assert!(matches!(
            archiver
                .compress_file(&dir.path().join("missing.bak"), &archive, None)
                .await,
            Err(ArchiverError::InputNotFound(_))
        ));
        assert!(matches!(
            archiver.compress_file(dir.path(), &archive, None).await,
            Err(ArchiverError::InputNotFound(_))
        ));
        assert!(matches!(
            archiver
                .compress_files(&input, &[dir.path().to_path_buf()], &archive, None)
                .await,
            Err(ArchiverError::InputNotFound(_))
        ));
        let mut missing_bin = archiver.config().clone();
        missing_bin.binary_path = dir.path().join("nonexistent-7z");
        assert!(matches!(
            SevenZipArchiver::new(missing_bin),
            Err(ArchiverError::BinaryNotFound)
        ));

        // Password validation & binary SHA-256 verification error paths
        let empty_pw = SecretString::new("   ");
        assert!(matches!(
            archiver
                .compress_file(&input, &archive, Some(&empty_pw))
                .await,
            Err(ArchiverError::EmptyPassword)
        ));
        let ctrl_pw = SecretString::new("bad\npass");
        assert!(matches!(
            archiver
                .compress_file(&input, &archive, Some(&ctrl_pw))
                .await,
            Err(ArchiverError::InvalidPassword)
        ));
        let mut bad_sw_cfg = archiver.config().clone();
        bad_sw_cfg.extra_switches = vec!["-mx=5".to_string()];
        assert!(matches!(
            SevenZipArchiver::new(bad_sw_cfg),
            Err(ArchiverError::UnsupportedConfig(_))
        ));
        let mut bad_sha_cfg = archiver
            .config()
            .clone()
            .with_expected_sha256("0".repeat(64))
            .with_expected_dll_sha256("0".repeat(64));
        bad_sha_cfg.extra_switches = vec!["-m0=lzma2".to_string()];
        let bad_sha_archiver = SevenZipArchiver::new(bad_sha_cfg).unwrap();
        assert!(matches!(
            bad_sha_archiver.compress_file(&input, &archive, None).await,
            Err(ArchiverError::BinaryHashMismatch { .. })
        ));
        // Valid matching binary hash succeeds
        let (real_bin_sha, _) = sha256_file(&archiver.config().binary_path).unwrap();
        let ok_sha_cfg = archiver.config().clone().with_expected_sha256(real_bin_sha);
        let ok_sha_archiver = SevenZipArchiver::new(ok_sha_cfg).unwrap();
        assert!(ok_sha_archiver.detect_version().await.is_ok());
    }

    #[test]
    fn extra_7z_switch_caps_dictionary_ram_and_thread_count() {
        assert!(validate_extra_7z_switch("-md=16m").is_ok());
        assert!(validate_extra_7z_switch("-md=64m").is_ok());
        assert!(validate_extra_7z_switch("-md=65536k").is_ok());
        assert!(validate_extra_7z_switch("-md=65536b").is_ok());
        assert!(validate_extra_7z_switch("-md=26").is_ok());
        assert!(validate_extra_7z_switch("-md=128m").is_err());
        assert!(validate_extra_7z_switch("-md=1024m").is_err());
        assert!(validate_extra_7z_switch("-md=1g").is_err());
        assert!(validate_extra_7z_switch("-md=27").is_err());
        assert!(validate_extra_7z_switch("-md=0m").is_err());
        assert!(validate_extra_7z_switch("-md=abcm").is_err());
        assert!(validate_extra_7z_switch("-md=16x").is_err());

        assert!(validate_extra_7z_switch("-mmt=1").is_ok());
        assert!(validate_extra_7z_switch("-mmt=4").is_ok());
        assert!(validate_extra_7z_switch("-mmt=16").is_ok());
        assert!(validate_extra_7z_switch("-mmt=off").is_ok());
        assert!(validate_extra_7z_switch("-mmt=on").is_err());
        assert!(validate_extra_7z_switch("-mmt=0").is_err());
        assert!(validate_extra_7z_switch("-mmt=32").is_err());

        // Inline `-m0=` parameter caps (#18)
        assert!(validate_extra_7z_switch("-m0=lzma2").is_ok());
        assert!(validate_extra_7z_switch("-m0=lzma2:d=64m:mt=4").is_ok());
        assert!(validate_extra_7z_switch("-m0=lzma2:d64m:mt4").is_ok());
        assert!(validate_extra_7z_switch("-m0=ppmd:mem=32m").is_ok());
        assert!(validate_extra_7z_switch("-m0=ppmd:mem32m").is_ok());
        assert!(validate_extra_7z_switch("-m0=lzma2:d=1g").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:d1024m").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma:d=27").is_err());
        assert!(validate_extra_7z_switch("-m0=ppmd:mem=2g").is_err());
        assert!(validate_extra_7z_switch("-m0=ppmd:mem2g").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:mt=32").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:mt=on").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:mt32").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:mton").is_err());
        assert!(validate_extra_7z_switch("-m0=:d=16m").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:mt=off").is_ok());
        // Single-source-of-truth & shorthand RAM/CPU bypass regressions (#68).
        assert!(validate_extra_7z_switch("-m1=bcj").is_ok());
        assert!(validate_extra_7z_switch("-m2=lzma2:d=16m").is_ok());
        assert!(validate_extra_7z_switch("-M0=lzma2").is_ok());
        assert!(validate_extra_7z_switch("-mqs=on").is_ok());
        assert!(validate_extra_7z_switch("-mf=on").is_ok());
        assert!(validate_extra_7z_switch("-mx=5").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:16m").is_ok());
        assert!(validate_extra_7z_switch("-m0=lzma2:1g").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:30").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:c=32m").is_ok());
        assert!(validate_extra_7z_switch("-m0=lzma2:c=2g").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:c2048m").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2:mt").is_err());
        assert!(validate_extra_7z_switch("-m1=lzma2:1g").is_err());

        // `SevenZipConfig::validate()` enforces `max_threads` 1..=16 (#18).
        let mut cfg = SevenZipConfig::discover().unwrap_or_else(|_| SevenZipConfig {
            binary_path: PathBuf::from(file!()),
            expected_sha256: None,
            expected_dll_sha256: None,
            format: ArchiveFormatKind::SevenZip,
            compression_level: 3,
            max_threads: Some(2),
            encrypt_headers: true,
            low_priority: true,
            split_volume_mb: None,
            extra_switches: Vec::new(),
            max_extract_bytes: None,
            command_timeout: Duration::from_secs(60),
        });
        cfg.max_threads = Some(0);
        assert!(matches!(
            cfg.validate(),
            Err(ArchiverError::UnsupportedConfig(_))
        ));
        cfg.max_threads = Some(255);
        assert!(matches!(
            cfg.validate(),
            Err(ArchiverError::UnsupportedConfig(_))
        ));

        // Duplicate cross-block Path & single-token Unix special-file / Windows RD attrs (#34).
        let dup_listing = "----------\nPath = dup.bak\nSize = 10\nAttributes = A\n\nPath = dup.bak\nSize = 20\nAttributes = A\n";
        assert!(matches!(
            parse_slt_members_strict(dup_listing),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        let fifo_listing = "----------\nPath = pipe.bak\nSize = 0\nAttributes = prw-r--r--\n";
        assert!(matches!(
            parse_slt_members_strict(fifo_listing),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        let win_dir_listing = "----------\nPath = subdir\nSize = 0\nAttributes = RD\n";
        let win_members = parse_slt_members_strict(win_dir_listing).unwrap();
        assert!(win_members[0].is_dir);
        for special_attr in ["srwxrwxrwx", "brw-------", "crw-------"] {
            let listing =
                format!("----------\nPath = dev.bak\nSize = 0\nAttributes = {special_attr}\n");
            assert!(matches!(
                parse_slt_members_strict(&listing),
                Err(ArchiverError::UnsafeArchiveMember(_))
            ));
        }
        let unix_dir = parse_slt_members_strict(
            "----------\nPath = udir\nSize = 0\nAttributes = drwxr-xr-x\n",
        )
        .unwrap();
        assert!(unix_dir[0].is_dir);
        let unix_link = parse_slt_members_strict(
            "----------\nPath = ulink\nSize = 0\nAttributes = lrwxrwxrwx\n",
        )
        .unwrap();
        assert!(unix_link[0].is_symlink);
        let win_link =
            parse_slt_members_strict("----------\nPath = wlink\nSize = 0\nAttributes = RL\n")
                .unwrap();
        assert!(win_link[0].is_symlink);
        let mixed_dir =
            parse_slt_members_strict("----------\nPath = mdir\nSize = 0\nAttributes = D_\n")
                .unwrap();
        assert!(mixed_dir[0].is_dir);
        assert!(!mixed_dir[0].is_symlink);
        let mixed_link =
            parse_slt_members_strict("----------\nPath = mlink\nSize = 0\nAttributes = L_\n")
                .unwrap();
        assert!(mixed_link[0].is_symlink);
        let mixed_al_link =
            parse_slt_members_strict("----------\nPath = mal\nSize = 0\nAttributes = AL_\n")
                .unwrap();
        assert!(mixed_al_link[0].is_symlink);
        let bare_under =
            parse_slt_members_strict("----------\nPath = plain\nSize = 1\nAttributes = _\n")
                .unwrap();
        assert!(!bare_under[0].is_dir);
        assert!(!bare_under[0].is_symlink);
    }

    #[tokio::test]
    async fn read_stream_capped_rejects_oversized_output() {
        let big = [b'a'; 128];
        let err = read_stream_capped(Some(&big[..]), 64, "7-Zip")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("7-Zip"));
        let ok = read_stream_capped(Some(&big[..64]), 64, "7-Zip")
            .await
            .unwrap();
        assert_eq!(ok.len(), 64);
        assert!(
            read_stream_capped::<&[u8]>(None, 64, "7-Zip")
                .await
                .unwrap()
                .is_empty()
        );

        // Additional branch coverage for switch/parser/config error paths
        assert!(validate_extra_7z_switch(" -md=16m").is_err());
        assert!(validate_extra_7z_switch("-m0=lzma2/evil").is_err());
        assert!(parse_slt_members_strict("----------\nBad!Key = 1\n").is_err());
        assert!(parse_slt_members_strict("----------\nPath = a.bak\nSize = abc\n").is_err());
        assert!(
            parse_slt_members_strict("Path = a.bak\nSize = 1\n")
                .unwrap()
                .is_empty()
        );
        assert!(parse_slt_members_strict("----------\nPath = a.bak\nSize = \n").is_err());
        let dir_symlink = parse_slt_members_strict(
            "----------\nPath = d\nFolder = +\n\nPath = s\nSymbolic Link = /etc/passwd\n",
        )
        .unwrap();
        assert!(dir_symlink[0].is_dir);
        assert!(dir_symlink[1].is_symlink);

        let dir = tempdir().unwrap();
        let fake_bin = dir.path().join("fake7z");
        std::fs::write(&fake_bin, b"bin").unwrap();
        let mut cfg = SevenZipConfig {
            binary_path: fake_bin,
            expected_sha256: None,
            expected_dll_sha256: None,
            format: ArchiveFormatKind::SevenZip,
            compression_level: 10,
            max_threads: Some(2),
            encrypt_headers: true,
            low_priority: false,
            split_volume_mb: None,
            extra_switches: Vec::new(),
            max_extract_bytes: None,
            command_timeout: Duration::from_secs(60),
        };
        assert!(matches!(
            cfg.validate(),
            Err(ArchiverError::InvalidCompressionLevel(10))
        ));
        cfg.compression_level = 3;
        cfg.split_volume_mb = Some(100);
        assert!(matches!(
            cfg.validate(),
            Err(ArchiverError::UnsupportedConfig(_))
        ));
        cfg.split_volume_mb = None;
        cfg.binary_path = dir.path().join("missing_7z");
        assert!(matches!(cfg.validate(), Err(ArchiverError::BinaryNotFound)));

        // Auto thread recommendation stays safely bounded in 2..=DEFAULT_AUTO_MAX_THREADS
        let auto_t = recommended_auto_threads();
        assert!((2..=DEFAULT_AUTO_MAX_THREADS).contains(&auto_t));

        // `effective_mmt_switch` honors explicit `-mmt=...` in `extra_switches` across t/e parity
        let mut mmt_cfg = cfg;
        mmt_cfg.max_threads = Some(2);
        mmt_cfg.extra_switches = Vec::new();
        assert_eq!(mmt_cfg.effective_mmt_switch().as_deref(), Some("-mmt=2"));
        mmt_cfg.extra_switches = vec!["-m0=lzma2".to_string(), "-MMT=4".to_string()];
        assert_eq!(mmt_cfg.effective_mmt_switch().as_deref(), Some("-MMT=4"));
        mmt_cfg.max_threads = None;
        assert_eq!(mmt_cfg.effective_mmt_switch().as_deref(), Some("-MMT=4"));
        mmt_cfg.extra_switches = vec!["-m0=lzma2".to_string()];
        assert_eq!(mmt_cfg.effective_mmt_switch(), None);

        // Pre-cancelled ArchiveProgressHooks aborts immediately before running 7-Zip
        let cancel_flag = Arc::new(AtomicBool::new(true));
        let cancel_notify = Arc::new(Notify::new());
        let hooks = ArchiveProgressHooks {
            cancel_flag: Some(cancel_flag),
            cancel_notify: Some(cancel_notify),
            on_pid: None,
            on_phase: None,
            disk_floor: None,
        };
        assert!(hooks.is_cancelled());
        if let Ok(mut discovered) = SevenZipConfig::discover() {
            discovered.compression_level = 1;
            let arch = SevenZipArchiver::new(discovered).unwrap();
            let src = dir.path().join("cancel_src.bak");
            std::fs::write(&src, b"payload").unwrap();
            let dst = dir.path().join("cancel_out.7z");
            let err = arch
                .compress_files_with_hooks(&src, &[], &dst, None, &hooks)
                .await
                .unwrap_err();
            assert!(matches!(err, ArchiverError::Cancelled));
            assert!(!dst.exists());
        }
    }
}
