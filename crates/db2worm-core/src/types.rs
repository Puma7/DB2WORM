use std::fmt;

use serde::{Deserialize, Serialize};
use ulid::Ulid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Supported database engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseEngine {
    MsSql,
    PostgreSql,
    /// Files and folders of a server, packed into a tar file (Beta). Stored below
    /// [`crate::FILE_BACKUP_DIR`] and never part of a database timeline.
    Files,
}

/// Backup tier in the recovery chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BackupKind {
    Full,
    Diff,
    Log,
}

impl BackupKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Diff => "DIFF",
            Self::Log => "LOG",
        }
    }

    #[must_use]
    pub const fn native_mssql_extension(self) -> &'static str {
        match self {
            Self::Full | Self::Diff => "bak",
            Self::Log => "trn",
        }
    }
}

/// Transparent 4-level WORM protection classification (see Masterplan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WormProtectionLevel {
    /// Lock status of the specific backup artifact was actively confirmed (e.g. via watcher / S3 HeadObject).
    Verified,
    /// WORM folder is active and passed the write+auto-lock+delete-denied probe, but per-file lock not yet API-confirmed.
    Configured,
    /// Protected via NAS snapshots only (e.g. UniFi UNAS / TrueNAS) without file-level WORM lock.
    SnapshotProtected,
    /// Standard mutable storage without verified immutability.
    Standard,
}

impl WormProtectionLevel {
    #[must_use]
    pub const fn label(self, locale: crate::i18n::Locale) -> &'static str {
        let key = match self {
            Self::Verified => crate::i18n::MessageKey::WormLevelVerified,
            Self::Configured => crate::i18n::MessageKey::WormLevelConfigured,
            Self::SnapshotProtected => crate::i18n::MessageKey::WormLevelSnapshotProtected,
            Self::Standard => crate::i18n::MessageKey::WormLevelStandard,
        };
        crate::i18n::translate(locale, key)
    }
}

impl fmt::Display for WormProtectionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label(crate::i18n::Locale::En))
    }
}

/// Network transport policy chosen by the administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    /// Enforce Tailscale/Headscale tailnet IP (`100.64.0.0/10`), peer reachability, Unattended Mode, and Key-Expiry checks.
    TailscaleStrict,
    /// Air-gapped / local LAN without internet or Tailscale dependency (requires SMB3 encryption/signing).
    OfflineLan,
}

/// SMB3 transport encryption policy for NAS shares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmbTransportEncryption {
    /// Enforce SMB3 AES-GCM transport encryption on every share (safe default, required on OfflineLan).
    #[default]
    Required,
    /// Negotiate SMB3 encryption automatically (`EncryptionMode::Allowed`) strictly inside a
    /// verified `tailscale_strict` WireGuard tunnel targeting a literal Tailscale IP so shares
    /// set to "Auto" avoid redundant triple encryption while shares set to "Force" still encrypt.
    AutoInTailscale,
}

impl SmbTransportEncryption {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("auto_in_tailscale") {
            Self::AutoInTailscale
        } else {
            Self::Required
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::AutoInTailscale => "auto_in_tailscale",
        }
    }
}

/// Post-upload remote integrity verification mode for SMB3/local WORM targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteVerifyMode {
    /// Re-read the full remote archive over SMB/local storage and verify SHA-256 before publishing
    /// `.manifest.json` (maximum integrity, default). S3 always verifies SHA-256 server-side.
    #[default]
    FullSha256,
    /// Verify remote `.part` size, post-rename final archive size, and `.manifest.json` readability
    /// without downloading the full archive back over WAN (recommended with local NAS `db2worm-watch`).
    /// S3 still verifies SHA-256 server-side on every PUT/UploadPart.
    SizeAndManifestOnly,
}

impl RemoteVerifyMode {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("size_and_manifest_only") {
            Self::SizeAndManifestOnly
        } else {
            Self::FullSha256
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullSha256 => "full_sha256",
            Self::SizeAndManifestOnly => "size_and_manifest_only",
        }
    }
}

/// Explicit backup archive container codec recorded in V2 manifests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveCodec {
    #[default]
    SevenZip,
    Zip,
    None,
    /// LZLab Zstandard/LZ4 container (`.lzl`; `LZLAB01`, or `LZLAB02` when encrypted).
    LzLabV1,
}

impl ArchiveCodec {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SevenZip => "seven_zip",
            Self::Zip => "zip",
            Self::None => "none",
            Self::LzLabV1 => "lzlab_v1",
        }
    }

    #[must_use]
    pub const fn file_extension(self) -> Option<&'static str> {
        match self {
            Self::SevenZip => Some("7z"),
            Self::Zip => Some("zip"),
            Self::None => None,
            Self::LzLabV1 => Some("lzl"),
        }
    }
}

/// LZLab compression profile (`compact` recommended for regular operation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LzLabProfile {
    #[default]
    Compact,
    Lean,
    Ratio,
    /// Zstandard level 2 with extra `HashLog(17)` matching for structured SQL cores (`0.7.3+`).
    Adaptive,
    /// Per-block adaptive Zstandard level 2 + LZ4 hybrid mode (`0.7.5+`; emits optional LZ4 blocks).
    Hybrid,
    /// Zstandard without column transforms (`0.9.0+`).
    Plain,
    /// Stores UTF-16 strings with one byte per character (`0.9.0+`; archives need block method 10).
    Utf16,
}

impl LzLabProfile {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "compact" => Some(Self::Compact),
            "lean" => Some(Self::Lean),
            "ratio" => Some(Self::Ratio),
            "adaptive" => Some(Self::Adaptive),
            "hybrid" => Some(Self::Hybrid),
            "plain" => Some(Self::Plain),
            "utf16" => Some(Self::Utf16),
            _ => None,
        }
    }

    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        Self::parse(raw).unwrap_or(Self::Compact)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Lean => "lean",
            Self::Ratio => "ratio",
            Self::Adaptive => "adaptive",
            Self::Hybrid => "hybrid",
            Self::Plain => "plain",
            Self::Utf16 => "utf16",
        }
    }

    /// Why this profile cannot be combined with `codec`, or `None` when it can.
    #[must_use]
    pub const fn codec_conflict(self, codec: LzLabCodec) -> Option<&'static str> {
        match (self, codec) {
            (Self::Ratio, LzLabCodec::ZstdFast1 | LzLabCodec::Lz4) => Some(
                "LZLab 'ratio' profile accepts only numeric Zstandard levels (1..=19); choose 'compact' for Zstd Fast 1 and LZ4",
            ),
            (Self::Utf16, LzLabCodec::Lz4) => {
                Some("LZLab 'utf16' profile requires a Zstandard codec; choose 'compact' for LZ4")
            }
            _ => None,
        }
    }
}

/// LZLab compression codec variant for `.lzl` (`LZLAB01`) archives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LzLabCodec {
    /// Balanced Zstandard (`default` / levels `1..=19`, recommended default `2`).
    #[default]
    Zstd,
    /// Fast Zstandard negative level (`fast1` / Zstd `-1`) for tight backup windows.
    ZstdFast1,
    /// Maximum pack speed (`lz4`; requires LZLab 0.7+ with methods `0, 6, 7, 8`).
    Lz4,
}

impl LzLabCodec {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zstd" | "default" => Some(Self::Zstd),
            "zstd_fast1" | "zstd-fast1" | "fast1" | "-1" => Some(Self::ZstdFast1),
            "lz4" => Some(Self::Lz4),
            _ => None,
        }
    }

    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        Self::parse(raw).unwrap_or(Self::Zstd)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::ZstdFast1 => "zstd_fast1",
            Self::Lz4 => "lz4",
        }
    }

    /// Returns the exact CLI 3 codec token passed to `lzlab pack-verified` / `lzlab plan`.
    #[must_use]
    pub fn cli_token(self, zstd_level: u8) -> String {
        match self {
            Self::Zstd => zstd_level.to_string(),
            Self::ZstdFast1 => "fast1".to_string(),
            Self::Lz4 => "lz4".to_string(),
        }
    }

    #[must_use]
    pub const fn requires_lz4_methods(self) -> bool {
        matches!(self, Self::Lz4)
    }
}

/// Recorded LZLab `.lzl` profile and codec variant in V2 manifests (omitted in V1 and pre-0.7.1 V2 manifests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LzLabArchiveVariant {
    pub profile: LzLabProfile,
    pub codec: LzLabCodec,
}

impl LzLabArchiveVariant {
    /// Returns `true` iff decoding this `.lzl` variant requires LZ4 block methods (`[0, 6, 7, 8]`) —
    /// both explicit `Lz4` archives and `0.7.5+` `Hybrid` archives can emit LZ4-compressed blocks.
    #[must_use]
    pub const fn requires_lz4_methods(self) -> bool {
        self.codec.requires_lz4_methods() || matches!(self.profile, LzLabProfile::Hybrid)
    }
}

/// Wire format of a detached LZLab parity recovery sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecoverySidecarFormat {
    /// Detached parity file (`.lzf`) protecting an external encrypted `.7z`/`.zip`/raw file.
    Lzrf01,
    /// Paired parity file (`.lzr`) protecting an unencrypted LZLab `.lzl` archive.
    Lzlr01,
    /// Paired parity file (`.lzr`) protecting an encrypted LZLab `.lzl` archive. It covers the
    /// encrypted bytes only, so checking and repairing need no password.
    Lzlr02,
}

impl RecoverySidecarFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lzrf01 => "LZRF01",
            Self::Lzlr01 => "LZLR01",
            Self::Lzlr02 => "LZLR02",
        }
    }

    #[must_use]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Lzrf01 => "lzf",
            Self::Lzlr01 | Self::Lzlr02 => "lzr",
        }
    }
}

/// Lifecycle state of detached parity repair protection on a backup artifact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryProtectionStatus {
    #[default]
    Verified,
    Degraded,
    Pending,
    Missing,
}

impl RecoveryProtectionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Degraded => "degraded",
            Self::Pending => "pending",
            Self::Missing => "missing",
        }
    }
}

/// Lexicographically sortable, collision-free backup identifier (`ULID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BackupId(Ulid);

impl BackupId {
    #[must_use]
    pub fn new() -> Self {
        Self(Ulid::new())
    }

    #[must_use]
    pub fn as_ulid(self) -> Ulid {
        self.0
    }
}

impl Default for BackupId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for BackupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Memory-zeroized secret wrapper that never leaks its value in `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}
