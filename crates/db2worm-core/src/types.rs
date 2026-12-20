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
