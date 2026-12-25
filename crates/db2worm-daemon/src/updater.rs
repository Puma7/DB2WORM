use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use db2worm_core::{OperationId, atomic_replace_file, sanitize_identifier};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::AsyncWriteExt;

use crate::config::{DaemonConfig, UpdateChannel, UpdateConfig};

pub const GITHUB_API_BASE_URL: &str = "https://api.github.com";
pub const MAX_UPDATE_ASSET_BYTES: u64 = 200 * 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 1024 * 1024;
const MAX_SIG_BYTES: u64 = 1024;
const MAX_RELEASES_JSON_BYTES: u64 = 4 * 1024 * 1024;
/// Official DB2WORM Ed25519 release-signing public key pinned at compile time (#17).
pub const OFFICIAL_RELEASE_PUBLIC_KEY_PEM: &str = include_str!("../keys/release-signing.pub.pem");
const ED25519_SPKI_DER_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const MAX_REDIRECTS: usize = 5;
const MAX_RELEASE_NOTES_CHARS: usize = 4_000;
const HTTP_TIMEOUT_SECS: u64 = 30;
const DOWNLOAD_TIMEOUT_SECS: u64 = 300;

const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("Invalid GitHub repository identifier: {0}")]
    InvalidRepo(String),

    #[error("Refusing untrusted update URL: {0}")]
    UntrustedUrl(String),

    #[error("Cannot apply update while {0} backup/restore job(s) are running")]
    BackupInProgress(usize),

    #[error("No matching release found for channel '{0}'")]
    NoMatchingRelease(String),

    #[error("Release '{tag}' does not match requested tag '{expected}'")]
    TagMismatch { expected: String, tag: String },

    #[error("Release '{target}' is not newer than running version '{current}'")]
    NotNewer { current: String, target: String },

    #[error("Release '{0}' is missing a compatible platform installer or SHA256SUMS.txt")]
    MissingAsset(String),

    #[error(
        "Release '{0}' is missing detached signature asset SHA256SUMS.txt.sig. Do not install this release manually; wait for a signed release or report the missing signature to the release maintainer."
    )]
    MissingSignature(String),

    #[error(
        "Ed25519 signature verification failed for SHA256SUMS.txt: {0}. Refuse this download and verify the release URL or, for custom builds, check DB2WORM_UPDATE_PUBLIC_KEY (never bypass signature verification)."
    )]
    SignatureInvalid(String),

    #[error("Update asset exceeds maximum allowed size ({0} bytes)")]
    AssetTooLarge(u64),

    #[error("SHA-256 verification failed for '{asset}': {detail}")]
    ChecksumMismatch { asset: String, detail: String },

    #[error("HTTP request failed: {0}")]
    Http(String),

    #[error("Update I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreId {
    Numeric(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PreId>,
}

impl SemVer {
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parses standard SemVer 2.0.0 tags with optional leading `v`/`V` (e.g., `v1.0.0-rc.7` or `1.0.0`).
#[must_use]
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let no_build = stripped.split('+').next().unwrap_or(stripped);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let prerelease = match pre {
        Some(p) if !p.is_empty() => {
            if p.split('.').any(str::is_empty) {
                return None;
            }
            p.split('.')
                .map(|seg| match seg.parse::<u64>() {
                    Ok(n) => PreId::Numeric(n),
                    Err(_) => PreId::Alpha(seg.to_ascii_lowercase()),
                })
                .collect()
        }
        Some(_) => return None,
        None => Vec::new(),
    };
    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPlatform {
    WindowsMsi,
    WindowsPortable,
    LinuxTarGz,
}

impl TargetPlatform {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsMsi => "windows_msi",
            Self::WindowsPortable => "windows_portable",
            Self::LinuxTarGz => "linux_tarball",
        }
    }
}

/// Detects whether this daemon runs as a Windows MSI install, Windows portable ZIP, or Linux tarball.
#[must_use]
pub fn detect_platform_install_mode(config_path: &Path) -> TargetPlatform {
    #[cfg(windows)]
    {
        let exe_in_prog_files = std::env::current_exe().ok().is_some_and(|p| {
            let s = p.to_string_lossy().to_ascii_lowercase();
            s.contains("\\program files\\db2worm\\")
                || s.contains("\\program files (x86)\\db2worm\\")
                || s.ends_with("\\program files\\db2worm")
        });
        let cfg_in_prog_data = config_path.to_string_lossy().to_ascii_lowercase();
        let cfg_is_msi = cfg_in_prog_data.contains("\\programdata\\db2worm\\")
            || cfg_in_prog_data.ends_with("\\programdata\\db2worm");
        if exe_in_prog_files || cfg_is_msi {
            TargetPlatform::WindowsMsi
        } else {
            TargetPlatform::WindowsPortable
        }
    }
    #[cfg(not(windows))]
    {
        let _ = config_path;
        TargetPlatform::LinuxTarGz
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GitHubAsset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone)]
pub struct SelectedRelease {
    pub release: GitHubRelease,
    pub version: SemVer,
    pub asset: Option<GitHubAsset>,
    pub sha256sums_asset: Option<GitHubAsset>,
    pub sha256sums_sig_asset: Option<GitHubAsset>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub channel: UpdateChannel,
    pub repo: String,
    pub update_available: bool,
    pub latest_tag: Option<String>,
    pub latest_name: Option<String>,
    pub is_prerelease: bool,
    pub published_at: Option<String>,
    pub release_url: Option<String>,
    pub release_notes: String,
    pub asset_name: Option<String>,
    pub asset_size_bytes: Option<u64>,
    pub sha256sums_available: bool,
    pub signature_available: bool,
    pub can_auto_install: bool,
    pub install_mode: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateApplyResult {
    pub tag: String,
    pub asset_name: String,
    pub sha256: String,
    pub verified: bool,
    pub downloaded_path: String,
    pub installer_launched: bool,
    pub next_step: String,
}

/// Validates a GitHub `owner/repo` string against path traversal or URL injection.
pub fn validate_github_repo(raw: &str) -> Result<String, UpdateError> {
    let trimmed = raw.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(UpdateError::InvalidRepo(
            "expected 'owner/repo' format".to_string(),
        ));
    };
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_seg(owner) || !valid_seg(name) || name.contains('/') {
        return Err(UpdateError::InvalidRepo(format!(
            "'{trimmed}' contains invalid repository characters"
        )));
    }
    Ok(format!("{owner}/{name}"))
}

/// Enforces HTTPS, strict GitHub host allowlist, and (when `expected_repo` is supplied) exact
/// owner/repo path binding on `github.com` / `api.github.com` release URLs (#17).
pub fn validate_download_url_for_repo(
    url: &str,
    expected_repo: Option<&str>,
    allow_loopback_http: bool,
) -> Result<(), UpdateError> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| UpdateError::UntrustedUrl(format!("malformed URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UpdateError::UntrustedUrl(
            "URL credentials are not allowed".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| UpdateError::UntrustedUrl("missing host".to_string()))?;
    if allow_loopback_http
        && parsed.scheme() == "http"
        && (host == "127.0.0.1" || host == "localhost")
    {
        return Ok(());
    }
    if parsed.scheme() != "https" {
        return Err(UpdateError::UntrustedUrl(format!(
            "HTTPS is required (got '{}')",
            parsed.scheme()
        )));
    }
    if !ALLOWED_DOWNLOAD_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
    {
        return Err(UpdateError::UntrustedUrl(format!(
            "host '{host}' is not in the GitHub release allowlist"
        )));
    }
    if let Some(repo) = expected_repo {
        let path_lower = parsed.path().to_ascii_lowercase();
        let repo_lower = repo.trim().trim_matches('/').to_ascii_lowercase();
        if host.eq_ignore_ascii_case("github.com") {
            let prefix = format!("/{repo_lower}/releases/download/");
            if !path_lower.starts_with(&prefix) {
                return Err(UpdateError::UntrustedUrl(format!(
                    "download URL path '{}' does not belong to configured repository '{repo}'",
                    parsed.path()
                )));
            }
        } else if host.eq_ignore_ascii_case("api.github.com") {
            let prefix = format!("/repos/{repo_lower}/");
            if !path_lower.starts_with(&prefix) {
                return Err(UpdateError::UntrustedUrl(format!(
                    "API URL path '{}' does not belong to configured repository '{repo}'",
                    parsed.path()
                )));
            }
        }
    }
    Ok(())
}

/// Enforces HTTPS and strict GitHub host allowlist on release/asset URLs.
pub fn validate_download_url(url: &str, allow_loopback_http: bool) -> Result<(), UpdateError> {
    validate_download_url_for_repo(url, None, allow_loopback_http)
}

/// Selects the highest-version non-draft release matching `channel` and picks platform assets.
#[must_use]
pub fn select_latest_release(
    releases: &[GitHubRelease],
    channel: UpdateChannel,
    platform: TargetPlatform,
) -> Option<SelectedRelease> {
    let mut best: Option<(&GitHubRelease, SemVer)> = None;
    for rel in releases {
        if rel.draft {
            continue;
        }
        let Some(ver) = parse_semver(&rel.tag_name) else {
            continue;
        };
        let is_pre = rel.prerelease || ver.is_prerelease();
        if channel == UpdateChannel::Stable && is_pre {
            continue;
        }
        if best.as_ref().is_none_or(|(_, cur)| ver > *cur) {
            best = Some((rel, ver));
        }
    }
    let (rel, ver) = best?;
    let asset = pick_platform_asset(&rel.assets, platform).cloned();
    let sha256sums_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .cloned();
    let sha256sums_sig_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt.sig"))
        .cloned();
    Some(SelectedRelease {
        release: rel.clone(),
        version: ver,
        asset,
        sha256sums_asset,
        sha256sums_sig_asset,
    })
}

fn current_release_arch_for(rust_arch: &str) -> Option<&'static str> {
    match rust_arch {
        "x86_64" => Some("x64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

fn pick_platform_asset(assets: &[GitHubAsset], platform: TargetPlatform) -> Option<&GitHubAsset> {
    let arch = current_release_arch_for(std::env::consts::ARCH)?;
    pick_platform_asset_for_arch(assets, platform, arch)
}

fn pick_platform_asset_for_arch<'a>(
    assets: &'a [GitHubAsset],
    platform: TargetPlatform,
    arch: &str,
) -> Option<&'a GitHubAsset> {
    let by_suffix = |suffix: &str| {
        assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(suffix))
    };
    match platform {
        TargetPlatform::WindowsMsi => by_suffix(&format!("-windows-{arch}.msi"))
            .or_else(|| {
                (arch == "x64")
                    .then(|| by_suffix("-windows-x64.msi"))
                    .flatten()
            })
            .or_else(|| by_suffix(&format!("-windows-{arch}.zip")))
            .or_else(|| {
                (arch == "x64")
                    .then(|| by_suffix("-windows-x64.zip"))
                    .flatten()
            }),
        TargetPlatform::WindowsPortable => by_suffix(&format!("-windows-{arch}.zip"))
            .or_else(|| {
                (arch == "x64")
                    .then(|| by_suffix("-windows-x64.zip"))
                    .flatten()
            })
            .or_else(|| by_suffix(&format!("-windows-{arch}.msi")))
            .or_else(|| {
                (arch == "x64")
                    .then(|| by_suffix("-windows-x64.msi"))
                    .flatten()
            }),
        // Never fall back to a different CPU architecture on Linux (avoids Exec format error, #60).
        TargetPlatform::LinuxTarGz => by_suffix(&format!("-linux-{arch}.tar.gz")),
    }
}

/// Parses an Ed25519 verifying key from either standard SPKI PEM (`-----BEGIN PUBLIC KEY-----`)
/// or raw 32-byte Base64 (#17). Fails closed on any unexpected format or length.
pub fn parse_ed25519_public_key(raw: &str) -> Result<[u8; 32], UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UpdateError::SignatureInvalid(
            "public key is empty".to_string(),
        ));
    }
    let decoded = if trimmed.contains("-----BEGIN PUBLIC KEY-----") {
        let Some(after_begin) = trimmed.split("-----BEGIN PUBLIC KEY-----").nth(1) else {
            return Err(UpdateError::SignatureInvalid(
                "malformed PEM public key header".to_string(),
            ));
        };
        let Some((pem_body, _)) = after_begin.split_once("-----END PUBLIC KEY-----") else {
            return Err(UpdateError::SignatureInvalid(
                "missing PEM public key footer".to_string(),
            ));
        };
        let compact: String = pem_body
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| {
                UpdateError::SignatureInvalid(format!("invalid PEM Base64 encoding: {e}"))
            })?;
        if der.len() != 44 || der[..12] != ED25519_SPKI_DER_PREFIX {
            return Err(UpdateError::SignatureInvalid(
                "PEM public key is not a valid Ed25519 SubjectPublicKeyInfo".to_string(),
            ));
        }
        der[12..44].to_vec()
    } else {
        let compact: String = trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| UpdateError::SignatureInvalid(format!("invalid Base64 public key: {e}")))?
    };
    decoded.try_into().map_err(|v: Vec<u8>| {
        UpdateError::SignatureInvalid(format!(
            "expected 32-byte raw Ed25519 public key, got {} bytes",
            v.len()
        ))
    })
}

fn resolve_release_public_key(override_key: Option<&[u8; 32]>) -> Result<[u8; 32], UpdateError> {
    if let Some(key) = override_key {
        return Ok(*key);
    }
    if let Ok(env_key) = std::env::var("DB2WORM_UPDATE_PUBLIC_KEY")
        && !env_key.trim().is_empty()
    {
        return parse_ed25519_public_key(&env_key);
    }
    parse_ed25519_public_key(OFFICIAL_RELEASE_PUBLIC_KEY_PEM)
}

/// Verifies a detached Ed25519 signature (`SHA256SUMS.txt.sig`) over raw `SHA256SUMS.txt` bytes (#17).
/// Accepts raw 64-byte binary signatures (OpenSSL `-rawin`) or Base64-encoded 64-byte signatures.
pub fn verify_sha256sums_signature(
    sums_bytes: &[u8],
    sig_bytes: &[u8],
    public_key_raw: &[u8; 32],
) -> Result<(), UpdateError> {
    let raw_sig: [u8; 64] = if sig_bytes.len() == 64 {
        sig_bytes.try_into().map_err(|_| {
            UpdateError::SignatureInvalid("invalid 64-byte signature slice".to_string())
        })?
    } else {
        let text = std::str::from_utf8(sig_bytes).map_err(|_| {
            UpdateError::SignatureInvalid(format!(
                "expected 64-byte raw or Base64 Ed25519 signature, got {} binary bytes",
                sig_bytes.len()
            ))
        })?;
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|e| {
                UpdateError::SignatureInvalid(format!("invalid Base64 signature encoding: {e}"))
            })?;
        decoded.try_into().map_err(|v: Vec<u8>| {
            UpdateError::SignatureInvalid(format!(
                "expected 64-byte Ed25519 signature, got {} bytes",
                v.len()
            ))
        })?
    };
    UnparsedPublicKey::new(&ED25519, public_key_raw)
        .verify(sums_bytes, &raw_sig)
        .map_err(|_| {
            UpdateError::SignatureInvalid(
                "detached Ed25519 signature does not match SHA256SUMS.txt and pinned key"
                    .to_string(),
            )
        })
}

/// Verifies `actual_sha256_hex` against a standard `sha256sum` manifest (`SHA256SUMS.txt`).
pub fn verify_sha256sums_entry(
    sums_txt: &str,
    asset_name: &str,
    actual_sha256_hex: &str,
) -> Result<(), UpdateError> {
    let expected =
        find_sha256_in_sums(sums_txt, asset_name).ok_or_else(|| UpdateError::ChecksumMismatch {
            asset: asset_name.to_string(),
            detail: "asset entry missing from SHA256SUMS.txt".to_string(),
        })?;
    let actual_norm = actual_sha256_hex.trim().to_ascii_lowercase();
    if expected != actual_norm {
        return Err(UpdateError::ChecksumMismatch {
            asset: asset_name.to_string(),
            detail: format!("expected {expected}, got {actual_norm}"),
        });
    }
    Ok(())
}

/// `true` when the file belongs to exactly this release.
///
/// The platform has to follow the tag at once: "db2worm-v1.0.0-rc.1-windows-x64.msi" also starts
/// with "db2worm-v1.0.0-", but belongs to an older prerelease.
fn is_asset_of_release(asset_name: &str, tag: &str) -> bool {
    asset_name
        .to_ascii_lowercase()
        .strip_prefix(&format!("db2worm-{}-", tag.trim().to_ascii_lowercase()))
        .is_some_and(|rest| rest.starts_with("windows-") || rest.starts_with("linux-"))
}

fn validate_asset_name(raw: &str) -> Result<&str, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(UpdateError::MissingAsset(raw.to_string()));
    }
    Ok(trimmed)
}

fn sanitize_release_url(raw: Option<&str>, repo: &str) -> Option<String> {
    let url = raw?.trim();
    let parsed = reqwest::Url::parse(url).ok()?;
    if parsed.scheme() != "https"
        || !parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
    {
        return None;
    }
    let expected_prefix = format!("/{}/", repo.to_ascii_lowercase());
    if !parsed
        .path()
        .to_ascii_lowercase()
        .starts_with(&expected_prefix)
    {
        return None;
    }
    Some(parsed.to_string())
}

fn find_sha256_in_sums(sums_txt: &str, asset_name: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next().map(str::trim) else {
            continue;
        };
        let Some(rest) = parts.next().map(str::trim) else {
            continue;
        };
        let file = rest.trim_start_matches('*').trim_start_matches("./");
        let base = file.rsplit(['/', '\\']).next().unwrap_or(file);
        if hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
            && base.eq_ignore_ascii_case(asset_name)
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Checks GitHub Releases manually for newer versions on the requested channel.
pub async fn check_for_updates(
    cfg: &UpdateConfig,
    current_version: &str,
    channel_override: Option<UpdateChannel>,
    platform: TargetPlatform,
) -> Result<UpdateCheckResult, UpdateError> {
    check_for_updates_with_base_url(
        cfg,
        current_version,
        channel_override,
        platform,
        GITHUB_API_BASE_URL,
        false,
    )
    .await
}

async fn check_for_updates_with_base_url(
    cfg: &UpdateConfig,
    current_version: &str,
    channel_override: Option<UpdateChannel>,
    platform: TargetPlatform,
    api_base: &str,
    allow_loopback_http: bool,
) -> Result<UpdateCheckResult, UpdateError> {
    let channel = channel_override.unwrap_or(cfg.channel);
    let repo = validate_github_repo(&cfg.repo)?;
    let selected =
        fetch_and_select_release(api_base, &repo, channel, platform, allow_loopback_http).await?;
    let current_ver = parse_semver(current_version);

    let Some(sel) = selected else {
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            channel,
            repo,
            update_available: false,
            latest_tag: None,
            latest_name: None,
            is_prerelease: false,
            published_at: None,
            release_url: None,
            release_notes: String::new(),
            asset_name: None,
            asset_size_bytes: None,
            sha256sums_available: false,
            signature_available: false,
            can_auto_install: false,
            install_mode: platform.as_str().to_string(),
            summary: format!("No published {} release found yet.", channel.as_str()),
        });
    };

    let update_available = current_ver.as_ref().is_none_or(|cur| sel.version > *cur);
    let is_pre = sel.release.prerelease || sel.version.is_prerelease();
    let notes = truncate_notes(sel.release.body.as_deref().unwrap_or(""));
    let sha_ok = sel.sha256sums_asset.is_some();
    let sig_ok = sel.sha256sums_sig_asset.is_some();
    let asset_ok = sel.asset.is_some();
    let can_auto_install = update_available && sha_ok && sig_ok && asset_ok;
    let summary = if update_available {
        format!(
            "Update available: {} (current: v{})",
            sel.release.tag_name,
            current_version.trim_start_matches('v')
        )
    } else {
        format!(
            "Up to date (v{}, latest on {} channel: {})",
            current_version.trim_start_matches('v'),
            channel.as_str(),
            sel.release.tag_name
        )
    };

    let release_url = sanitize_release_url(sel.release.html_url.as_deref(), &repo);
    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        channel,
        repo,
        update_available,
        latest_tag: Some(sel.release.tag_name),
        latest_name: sel.release.name,
        is_prerelease: is_pre,
        published_at: sel.release.published_at,
        release_url,
        release_notes: notes,
        asset_name: sel.asset.as_ref().map(|a| a.name.clone()),
        asset_size_bytes: sel.asset.as_ref().map(|a| a.size),
        sha256sums_available: sha_ok,
        signature_available: sig_ok,
        can_auto_install,
        install_mode: platform.as_str().to_string(),
        summary,
    })
}

/// Downloads, Ed25519-signature-verifies `SHA256SUMS.txt`, SHA-256 verifies the installer,
/// and stages/applies an update (#17).
pub async fn apply_verified_update(
    cfg: &DaemonConfig,
    config_path: &Path,
    channel_override: Option<UpdateChannel>,
    expected_tag: Option<&str>,
    running_jobs: usize,
) -> Result<UpdateApplyResult, UpdateError> {
    let platform = detect_platform_install_mode(config_path);
    apply_verified_update_with_options(
        cfg,
        env!("CARGO_PKG_VERSION"),
        channel_override,
        expected_tag,
        running_jobs,
        platform,
        GITHUB_API_BASE_URL,
        false,
        MAX_UPDATE_ASSET_BYTES,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply_verified_update_with_options(
    cfg: &DaemonConfig,
    current_version: &str,
    channel_override: Option<UpdateChannel>,
    expected_tag: Option<&str>,
    running_jobs: usize,
    platform: TargetPlatform,
    api_base: &str,
    allow_loopback_http: bool,
    max_asset_bytes: u64,
    verifying_key_override: Option<&[u8; 32]>,
) -> Result<UpdateApplyResult, UpdateError> {
    if running_jobs > 0 {
        return Err(UpdateError::BackupInProgress(running_jobs));
    }
    let verifying_key = resolve_release_public_key(verifying_key_override)?;
    let channel = channel_override.unwrap_or(cfg.updates.channel);
    let repo = validate_github_repo(&cfg.updates.repo)?;
    let sel = fetch_and_select_release(api_base, &repo, channel, platform, allow_loopback_http)
        .await?
        .ok_or_else(|| UpdateError::NoMatchingRelease(channel.as_str().to_string()))?;

    if let Some(cur) = parse_semver(current_version)
        && sel.version <= cur
    {
        return Err(UpdateError::NotNewer {
            current: current_version.to_string(),
            target: sel.release.tag_name,
        });
    }

    if let Some(exp) = expected_tag.map(str::trim).filter(|s| !s.is_empty())
        && !sel.release.tag_name.eq_ignore_ascii_case(exp)
    {
        return Err(UpdateError::TagMismatch {
            expected: exp.to_string(),
            tag: sel.release.tag_name,
        });
    }

    let asset = sel
        .asset
        .ok_or_else(|| UpdateError::MissingAsset(sel.release.tag_name.clone()))?;
    let sums_asset = sel
        .sha256sums_asset
        .ok_or_else(|| UpdateError::MissingAsset(sel.release.tag_name.clone()))?;
    let sig_asset = sel
        .sha256sums_sig_asset
        .ok_or_else(|| UpdateError::MissingSignature(sel.release.tag_name.clone()))?;

    if asset.size > max_asset_bytes {
        return Err(UpdateError::AssetTooLarge(asset.size));
    }

    let safe_asset_name = validate_asset_name(&asset.name)?;
    // Bind asset filename to the selected release tag so a signed SHA256SUMS.txt from an older
    // release cannot be replayed against a newer release tag (#17).
    if !is_asset_of_release(&safe_asset_name, &sel.release.tag_name) {
        return Err(UpdateError::SignatureInvalid(format!(
            "asset filename '{safe_asset_name}' does not match release tag '{}'",
            sel.release.tag_name
        )));
    }

    validate_download_url_for_repo(
        &sums_asset.browser_download_url,
        Some(&repo),
        allow_loopback_http,
    )?;
    validate_download_url_for_repo(
        &sig_asset.browser_download_url,
        Some(&repo),
        allow_loopback_http,
    )?;
    validate_download_url_for_repo(
        &asset.browser_download_url,
        Some(&repo),
        allow_loopback_http,
    )?;

    let safe_tag = sanitize_identifier(&sel.release.tag_name);

    let client = build_http_client(DOWNLOAD_TIMEOUT_SECS, allow_loopback_http)?;
    let sums_resp = client
        .get(&sums_asset.browser_download_url)
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("downloading SHA256SUMS.txt failed: {e}")))?;
    if !sums_resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "SHA256SUMS.txt HTTP {}",
            sums_resp.status()
        )));
    }
    let sums_bytes =
        read_response_bytes_capped(sums_resp, MAX_SUMS_BYTES, "SHA256SUMS.txt").await?;

    let sig_resp = client
        .get(&sig_asset.browser_download_url)
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("downloading SHA256SUMS.txt.sig failed: {e}")))?;
    if !sig_resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "SHA256SUMS.txt.sig HTTP {}",
            sig_resp.status()
        )));
    }
    let sig_bytes =
        read_response_bytes_capped(sig_resp, MAX_SIG_BYTES, "SHA256SUMS.txt.sig").await?;

    // Verify detached Ed25519 signature BEFORE creating staging dirs or downloading the installer!
    verify_sha256sums_signature(&sums_bytes, &sig_bytes, &verifying_key)?;

    let sums_txt = String::from_utf8(sums_bytes)
        .map_err(|e| UpdateError::Http(format!("SHA256SUMS.txt is not valid UTF-8: {e}")))?;

    let update_dir = cfg.data_dir.join("updates").join(&safe_tag);
    let update_dir_bg = update_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<(), UpdateError> {
        std::fs::create_dir_all(&update_dir_bg)?;
        restrict_update_path_permissions(&update_dir_bg, true)?;
        Ok(())
    })
    .await
    .map_err(|e| {
        UpdateError::Io(std::io::Error::other(format!(
            "updater staging task panicked: {e}"
        )))
    })??;
    let dest_path = update_dir.join(safe_asset_name);
    let tmp_path = update_dir.join(format!(".{safe_asset_name}.{}.part", OperationId::new()));
    let mut tmp_guard = TempPathGuard::new(tmp_path.clone());

    let asset_resp = client
        .get(&asset.browser_download_url)
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("downloading '{}' failed: {e}", asset.name)))?;
    if !asset_resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "asset download HTTP {}",
            asset_resp.status()
        )));
    }

    let actual_sha256 =
        download_asset_streaming(asset_resp, &tmp_path, max_asset_bytes, safe_asset_name).await?;
    verify_sha256sums_entry(&sums_txt, safe_asset_name, &actual_sha256)?;
    let tmp_for_swap = tmp_path.clone();
    let dest_for_swap = dest_path.clone();
    let dir_for_launch = update_dir.clone();
    let (installer_launched, next_step) =
        tokio::task::spawn_blocking(move || -> Result<(bool, String), UpdateError> {
            atomic_replace_file(&tmp_for_swap, &dest_for_swap)?;
            restrict_update_path_permissions(&dest_for_swap, false)?;
            launch_or_describe_install(
                platform,
                &dest_for_swap,
                &dir_for_launch,
                !allow_loopback_http,
            )
        })
        .await
        .map_err(|e| {
            UpdateError::Io(std::io::Error::other(format!(
                "updater finalize task panicked: {e}"
            )))
        })??;
    tmp_guard.disarm();

    Ok(UpdateApplyResult {
        tag: sel.release.tag_name,
        asset_name: safe_asset_name.to_string(),
        sha256: actual_sha256,
        verified: true,
        downloaded_path: dest_path.display().to_string(),
        installer_launched,
        next_step,
    })
}

fn restrict_update_path_permissions(path: &Path, is_dir: bool) -> Result<(), UpdateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::secrets::restrict_windows_acl(path, is_dir).map_err(|err| {
            UpdateError::Io(std::io::Error::other(format!(
                "failed hardening Windows ACL on updater path '{}': {err}",
                path.display()
            )))
        })
    }
}

struct TempPathGuard(Option<PathBuf>);

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn read_response_bytes_capped(
    mut resp: reqwest::Response,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, UpdateError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes
    {
        return Err(UpdateError::AssetTooLarge(len));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| UpdateError::Http(format!("reading '{label}' failed: {e}")))?
    {
        let next_len = (out.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > max_bytes {
            return Err(UpdateError::AssetTooLarge(next_len));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn download_asset_streaming(
    mut resp: reqwest::Response,
    tmp_path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, UpdateError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes
    {
        return Err(UpdateError::AssetTooLarge(len));
    }
    #[cfg(unix)]
    let mut file = {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        opts.open(tmp_path).await?
    };
    #[cfg(not(unix))]
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .await?;
    // Harden ACL on the staging file BEFORE writing or hashing downloaded bytes (closes TOCTOU, #60).
    let acl_path = tmp_path.to_path_buf();
    tokio::task::spawn_blocking(move || restrict_update_path_permissions(&acl_path, false))
        .await
        .map_err(|e| {
            UpdateError::Io(std::io::Error::other(format!(
                "updater ACL task panicked: {e}"
            )))
        })??;

    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| UpdateError::Http(format!("reading '{label}' failed: {e}")))?
    {
        written = written.saturating_add(chunk.len() as u64);
        if written > max_bytes {
            return Err(UpdateError::AssetTooLarge(written));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    Ok(hex::encode(hasher.finalize()))
}

fn posix_shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

#[cfg(any(windows, test))]
fn strip_verbatim_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(any(windows, test))]
fn resolve_windows_msiexec() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(root).join("System32").join("msiexec.exe")
}

fn launch_or_describe_install(
    platform: TargetPlatform,
    asset_path: &Path,
    update_dir: &Path,
    allow_spawn_installer: bool,
) -> Result<(bool, String), UpdateError> {
    let ext_is_msi = asset_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("msi"));
    match platform {
        TargetPlatform::WindowsMsi => {
            #[cfg(windows)]
            if allow_spawn_installer && ext_is_msi {
                let abs_asset = std::fs::canonicalize(asset_path)
                    .map(|p| strip_verbatim_path(&p))
                    .unwrap_or_else(|_| strip_verbatim_path(asset_path));
                let abs_log = std::fs::canonicalize(update_dir)
                    .map(|p| strip_verbatim_path(&p).join("msi-update.log"))
                    .unwrap_or_else(|_| strip_verbatim_path(&update_dir.join("msi-update.log")));
                std::process::Command::new(resolve_windows_msiexec())
                    .arg("/i")
                    .arg(&abs_asset)
                    .arg("/qn")
                    .arg("/norestart")
                    .arg("/l*v")
                    .arg(&abs_log)
                    .spawn()?;
                return Ok((
                    true,
                    format!(
                        "Windows MSI upgrade launched in background (log: {}). The DB2WORM service will restart automatically in ~15 seconds — reload this page shortly.",
                        abs_log.display()
                    ),
                ));
            }
            let _ = (update_dir, allow_spawn_installer);
            let msg = if ext_is_msi {
                format!(
                    "Verified MSI package saved at '{}'. Run it as Administrator to complete the upgrade.",
                    asset_path.display()
                )
            } else {
                format!(
                    "Verified portable ZIP saved at '{}'. Stop DB2WORM, extract the updated binaries over your portable folder, and start Start-DB2WORM.cmd.",
                    asset_path.display()
                )
            };
            Ok((false, msg))
        }
        TargetPlatform::WindowsPortable => {
            let msg = if ext_is_msi {
                format!(
                    "Verified MSI package saved at '{}'. Run it as Administrator to complete the upgrade.",
                    asset_path.display()
                )
            } else {
                format!(
                    "Verified portable ZIP saved at '{}'. Stop DB2WORM, extract the updated binaries over your portable folder, and start Start-DB2WORM.cmd.",
                    asset_path.display()
                )
            };
            Ok((false, msg))
        }
        TargetPlatform::LinuxTarGz => {
            let quoted = posix_shell_single_quote(&asset_path.display().to_string());
            Ok((
                false,
                format!(
                    "Verified Linux archive saved at '{}'. Apply as root: d=$(mktemp -d) && sudo tar --no-same-owner -xzf {quoted} -C \"$d\" && sudo bash \"$d/install.sh\"; sudo rm -rf \"$d\"",
                    asset_path.display()
                ),
            ))
        }
    }
}

async fn fetch_and_select_release(
    api_base: &str,
    repo: &str,
    channel: UpdateChannel,
    platform: TargetPlatform,
    allow_loopback_http: bool,
) -> Result<Option<SelectedRelease>, UpdateError> {
    let releases = fetch_github_releases(api_base, repo, allow_loopback_http).await?;
    if let Some(sel) = select_latest_release(&releases, channel, platform) {
        return Ok(Some(sel));
    }
    if channel == UpdateChannel::Stable
        && let Some(latest) =
            fetch_github_latest_release(api_base, repo, allow_loopback_http).await?
    {
        return Ok(select_latest_release(&[latest], channel, platform));
    }
    Ok(None)
}

async fn fetch_github_releases(
    api_base: &str,
    repo: &str,
    allow_loopback_http: bool,
) -> Result<Vec<GitHubRelease>, UpdateError> {
    let url = format!(
        "{}/repos/{repo}/releases?per_page=100",
        api_base.trim_end_matches('/')
    );
    validate_download_url(&url, allow_loopback_http)?;
    let client = build_http_client(HTTP_TIMEOUT_SECS, allow_loopback_http)?;
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("GitHub Releases API unreachable: {e}")))?;
    if !resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "GitHub Releases API returned HTTP {}",
            resp.status()
        )));
    }
    let body = read_response_bytes_capped(resp, MAX_RELEASES_JSON_BYTES, "releases.json").await?;
    serde_json::from_slice::<Vec<GitHubRelease>>(&body)
        .map_err(|e| UpdateError::Http(format!("invalid GitHub Releases JSON: {e}")))
}

async fn fetch_github_latest_release(
    api_base: &str,
    repo: &str,
    allow_loopback_http: bool,
) -> Result<Option<GitHubRelease>, UpdateError> {
    let url = format!(
        "{}/repos/{repo}/releases/latest",
        api_base.trim_end_matches('/')
    );
    validate_download_url(&url, allow_loopback_http)?;
    let client = build_http_client(HTTP_TIMEOUT_SECS, allow_loopback_http)?;
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("GitHub latest release API unreachable: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "GitHub latest release API returned HTTP {}",
            resp.status()
        )));
    }
    let body =
        read_response_bytes_capped(resp, MAX_RELEASES_JSON_BYTES, "latest-release.json").await?;
    let rel = serde_json::from_slice::<GitHubRelease>(&body)
        .map_err(|e| UpdateError::Http(format!("invalid GitHub latest release JSON: {e}")))?;
    Ok(Some(rel))
}

/// Removes stale downloaded update folders under `<data_dir>/updates/` that belong to versions
/// older than or equal to the currently running binary, freeing up to hundreds of MiB after upgrades.
pub fn cleanup_stale_update_downloads(data_dir: &Path) {
    let updates_dir = data_dir.join("updates");
    let Ok(entries) = std::fs::read_dir(&updates_dir) else {
        return;
    };
    let current = parse_semver(env!("CARGO_PKG_VERSION"));
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // `download_release_asset` names directories via `sanitize_identifier(&tag)` (dots -> `_`),
        // e.g. `v1.0.0-rc.7` -> `v1_0_0-rc_7`. Support both raw and sanitized directory names.
        let parsed = parse_semver(&name_str).or_else(|| parse_semver(&name_str.replace('_', ".")));
        let should_remove = match (&current, parsed) {
            (Some(cur), Some(tag_ver)) => tag_ver <= *cur,
            _ => false,
        };
        if should_remove {
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

fn build_http_client(
    timeout_secs: u64,
    allow_loopback_http: bool,
) -> Result<reqwest::Client, UpdateError> {
    type CachedClientEntry = ((u64, bool), reqwest::Client);
    static CLIENT_CACHE: OnceLock<Mutex<Vec<CachedClientEntry>>> = OnceLock::new();
    let cache = CLIENT_CACHE.get_or_init(|| Mutex::new(Vec::new()));
    let key = (timeout_secs, allow_loopback_http);
    if let Ok(guard) = cache.lock()
        && let Some((_, existing)) = guard.iter().find(|(k, _)| *k == key)
    {
        return Ok(existing.clone());
    }

    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many HTTP redirects");
        }
        if let Err(err) = validate_download_url(attempt.url().as_str(), allow_loopback_http) {
            return attempt.error(err);
        }
        attempt.follow()
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .pool_max_idle_per_host(2)
        .pool_idle_timeout(Duration::from_secs(60))
        .redirect(policy)
        .user_agent(format!("DB2WORM/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| UpdateError::Http(format!("HTTP client init failed: {e}")))?;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 4 {
            guard.remove(0);
        }
        guard.push((key, client.clone()));
    }
    Ok(client)
}

fn truncate_notes(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_RELEASE_NOTES_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_RELEASE_NOTES_CHARS).collect();
    out.push_str("\n…");
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::response::Redirect;
    use axum::routing::get;

    #[test]
    fn an_asset_of_a_prerelease_does_not_belong_to_the_final_release() {
        let is_of = is_asset_of_release;
        assert!(is_of("db2worm-v1.0.0-windows-x64.msi", "v1.0.0"));
        assert!(is_of("db2worm-v1.0.0-rc.1-linux-x64.tar.gz", "v1.0.0-rc.1"));
        assert!(!is_of("db2worm-v1.0.0-rc.1-windows-x64.msi", "v1.0.0"));
        assert!(!is_of(
            "db2worm-v1.0.0-rc.10-windows-x64.msi",
            "v1.0.0-rc.1"
        ));
    }

    #[test]
    fn semver_parsing_and_ordering_matches_semver_2() {
        let rc2 = parse_semver("v1.0.0-rc.2").expect("rc2");
        let rc10 = parse_semver("1.0.0-rc.10").expect("rc10");
        let stable = parse_semver("V1.0.0").expect("stable");
        let beta = parse_semver("v1.0.0-beta.1").expect("beta");
        let alpha_num = parse_semver("v1.0.0-1").expect("num pre");
        let next_rc = parse_semver("v1.0.1-rc.1+build.5").expect("next rc");

        assert!(beta < rc2);
        assert!(alpha_num < beta);
        assert!(beta > alpha_num);
        assert_eq!(
            PreId::Alpha("rc".to_string()).partial_cmp(&PreId::Numeric(1)),
            Some(Ordering::Greater)
        );
        assert!(rc2 < rc10);
        assert!(rc10 < stable);
        assert!(stable > rc10);
        assert!(stable < next_rc);
        assert!(rc2.is_prerelease());
        assert!(!stable.is_prerelease());
        assert_eq!(
            stable.cmp(&parse_semver("1.0.0").expect("eq")),
            Ordering::Equal
        );
        assert_eq!(rc2.partial_cmp(&rc10), Some(Ordering::Less));
        assert!(parse_semver("1.0").is_none());
        assert!(parse_semver("1.0.0.1").is_none());
        assert!(parse_semver("v1.0.0-").is_none());
        assert!(parse_semver("v1.0.0-rc..1").is_none());
        assert!(parse_semver("v1.0.0-.1").is_none());
    }

    #[test]
    fn repo_url_and_sha256sums_validation_enforce_security_barriers() {
        assert_eq!(
            validate_github_repo(" Puma7/DB2WORM ").expect("valid repo"),
            "Puma7/DB2WORM"
        );
        assert!(validate_github_repo("noslash").is_err());
        assert!(validate_github_repo("a/b/c").is_err());
        assert!(validate_github_repo("../evil/repo").is_err());

        assert!(
            validate_download_url("https://api.github.com/repos/Puma7/DB2WORM/releases", false)
                .is_ok()
        );
        assert!(
            validate_download_url_for_repo(
                "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/file.msi",
                Some("Puma7/DB2WORM"),
                false
            )
            .is_ok()
        );
        assert!(
            validate_download_url_for_repo(
                "https://github.com/evil/other/releases/download/v1.0.0/file.msi",
                Some("Puma7/DB2WORM"),
                false
            )
            .is_err()
        );
        assert!(
            validate_download_url_for_repo(
                "https://api.github.com/repos/evil/other/releases",
                Some("Puma7/DB2WORM"),
                false
            )
            .is_err()
        );
        assert!(
            validate_download_url("https://objects.githubusercontent.com/file.msi", false).is_ok()
        );
        assert!(validate_download_url("http://github.com/file.msi", false).is_err());
        assert!(validate_download_url("https://evil.example.com/file.msi", false).is_err());
        assert!(validate_download_url("https://user:pass@github.com/file.msi", false).is_err());
        assert!(validate_download_url("data:text/plain,hello", false).is_err());
        assert!(validate_download_url("not-a-url", false).is_err());
        assert!(validate_download_url("http://127.0.0.1:9999/test", true).is_ok());

        assert_eq!(
            validate_asset_name("db2worm-v1.0.0-linux-x64.tar.gz").expect("valid asset"),
            "db2worm-v1.0.0-linux-x64.tar.gz"
        );
        assert!(validate_asset_name("").is_err());
        assert!(validate_asset_name(".hidden.msi").is_err());
        assert!(validate_asset_name("a..b.msi").is_err());
        assert!(validate_asset_name("bad'name.tar.gz").is_err());
        assert!(validate_asset_name("bad name.tar.gz").is_err());

        assert_eq!(
            sanitize_release_url(
                Some("https://github.com/Puma7/DB2WORM/releases/tag/v1.0.0"),
                "Puma7/DB2WORM"
            )
            .as_deref(),
            Some("https://github.com/Puma7/DB2WORM/releases/tag/v1.0.0")
        );
        assert!(sanitize_release_url(Some("javascript:alert(1)"), "Puma7/DB2WORM").is_none());
        assert!(
            sanitize_release_url(
                Some("https://github.com/Other/Repo/releases/tag/v1.0.0"),
                "Puma7/DB2WORM"
            )
            .is_none()
        );
        assert!(
            sanitize_release_url(Some("https://evil.example/Puma7/DB2WORM"), "Puma7/DB2WORM")
                .is_none()
        );

        let hash = "a".repeat(64);
        // Single-token header line must be skipped, not abort scanning.
        let sums = format!("# comment\nSHA256SUMS\n{hash}  ./db2worm-v1.0.0-linux-x64.tar.gz\n");
        assert!(
            verify_sha256sums_entry(
                &sums,
                "db2worm-v1.0.0-linux-x64.tar.gz",
                &hash.to_uppercase()
            )
            .is_ok()
        );
        assert!(
            verify_sha256sums_entry(&sums, "db2worm-v1.0.0-linux-x64.tar.gz", &"b".repeat(64))
                .is_err()
        );
        assert!(verify_sha256sums_entry(&sums, "other.msi", &hash).is_err());

        assert_eq!(
            strip_verbatim_path(Path::new(r"\\?\C:\ProgramData\DB2WORM\up.msi")),
            PathBuf::from(r"C:\ProgramData\DB2WORM\up.msi")
        );
        assert_eq!(
            strip_verbatim_path(Path::new(r"\\?\UNC\nas\share\up.msi")),
            PathBuf::from(r"\\nas\share\up.msi")
        );
        assert!(
            resolve_windows_msiexec()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("msiexec.exe")
        );
        assert_eq!(posix_shell_single_quote("a'b"), "'a'\"'\"'b'");

        let long = "x".repeat(MAX_RELEASE_NOTES_CHARS + 50);
        let trunc = truncate_notes(&long);
        assert!(trunc.ends_with('…'));
        assert!(trunc.chars().count() <= MAX_RELEASE_NOTES_CHARS + 2);
    }

    #[test]
    fn channel_selection_and_platform_matching() {
        let mk_rel = |tag: &str, pre: bool, draft: bool| GitHubRelease {
            tag_name: tag.to_string(),
            name: Some(tag.to_string()),
            prerelease: pre,
            draft,
            published_at: Some("2026-12-17T12:00:00Z".to_string()),
            html_url: Some(format!(
                "https://github.com/Puma7/DB2WORM/releases/tag/{tag}"
            )),
            body: Some("Notes".to_string()),
            assets: vec![
                GitHubAsset {
                    name: format!("db2worm-{tag}-windows-x64.msi"),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/db2worm-{tag}-windows-x64.msi"
                    ),
                    size: 1024,
                },
                GitHubAsset {
                    name: format!("db2worm-{tag}-windows-x64.zip"),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/db2worm-{tag}-windows-x64.zip"
                    ),
                    size: 1024,
                },
                GitHubAsset {
                    name: format!("db2worm-{tag}-linux-x64.tar.gz"),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/db2worm-{tag}-linux-x64.tar.gz"
                    ),
                    size: 1024,
                },
                GitHubAsset {
                    name: "SHA256SUMS.txt".to_string(),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/SHA256SUMS.txt"
                    ),
                    size: 128,
                },
            ],
        };
        let list = vec![
            mk_rel("v1.0.0-rc.8", true, false),
            mk_rel("v2.0.0", false, true), // draft ignored
            mk_rel("not-semver", false, false),
            mk_rel("v0.9.5", false, false),
        ];
        let stable =
            select_latest_release(&list, UpdateChannel::Stable, TargetPlatform::WindowsMsi)
                .expect("stable");
        assert_eq!(stable.release.tag_name, "v0.9.5");
        assert!(stable.asset.expect("msi").name.ends_with(".msi"));

        let rc = select_latest_release(
            &list,
            UpdateChannel::Prerelease,
            TargetPlatform::WindowsPortable,
        )
        .expect("rc");
        assert_eq!(rc.release.tag_name, "v1.0.0-rc.8");
        assert!(rc.asset.expect("zip").name.ends_with(".zip"));

        let linux =
            select_latest_release(&list, UpdateChannel::Prerelease, TargetPlatform::LinuxTarGz)
                .expect("linux");
        assert!(linux.asset.expect("tar").name.ends_with(".tar.gz"));

        // Fallback asset matching when preferred suffix is absent.
        let zip_only = vec![GitHubRelease {
            tag_name: "v1.0.0".to_string(),
            name: None,
            prerelease: false,
            draft: false,
            published_at: None,
            html_url: None,
            body: None,
            assets: vec![GitHubAsset {
                name: "db2worm-v1.0.0-windows-x64.zip".to_string(),
                browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/db2worm-v1.0.0-windows-x64.zip".to_string(),
                size: 512,
            }],
        }];
        let msi_fb =
            select_latest_release(&zip_only, UpdateChannel::Stable, TargetPlatform::WindowsMsi)
                .expect("msi fallback to zip");
        assert!(msi_fb.asset.expect("zip").name.ends_with(".zip"));

        let msi_only = vec![GitHubRelease {
            tag_name: "v1.0.0".to_string(),
            name: None,
            prerelease: false,
            draft: false,
            published_at: None,
            html_url: None,
            body: None,
            assets: vec![
                GitHubAsset {
                    name: "custom.msi".to_string(),
                    browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/custom.msi".to_string(),
                    size: 512,
                },
                GitHubAsset {
                    name: "db2worm-v1.0.0-windows-x64.msi".to_string(),
                    browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/db2worm-v1.0.0-windows-x64.msi".to_string(),
                    size: 512,
                },
                GitHubAsset {
                    name: "alt.tar.gz".to_string(),
                    browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/alt.tar.gz".to_string(),
                    size: 512,
                },
            ],
        }];
        assert!(
            select_latest_release(
                &msi_only,
                UpdateChannel::Stable,
                TargetPlatform::WindowsPortable
            )
            .expect("portable fallback")
            .asset
            .expect("msi")
            .name
            .ends_with(".msi")
        );
        assert!(
            select_latest_release(&msi_only, UpdateChannel::Stable, TargetPlatform::LinuxTarGz)
                .expect("linux release present")
                .asset
                .is_none(),
            "Linux must never fall back to a generic/cross-arch .tar.gz asset (#60)"
        );

        assert_eq!(TargetPlatform::WindowsMsi.as_str(), "windows_msi");
        assert_eq!(TargetPlatform::WindowsPortable.as_str(), "windows_portable");
        assert_eq!(TargetPlatform::LinuxTarGz.as_str(), "linux_tarball");
        let _ = detect_platform_install_mode(Path::new("/etc/db2worm/db2worm.toml"));
    }

    #[tokio::test]
    async fn mock_github_check_and_verified_download_enforce_sha256_and_job_lock() {
        let payload = b"db2worm-verified-update-payload-v1.0.0-rc.9";
        let good_sha = hex::encode(Sha256::digest(payload));
        let bad_sha = "0".repeat(64);
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("kp");
        let test_pub_key: [u8; 32] = ring::signature::KeyPair::public_key(&kp)
            .as_ref()
            .try_into()
            .expect("32-byte pubkey");
        let wrong_pkcs8 =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("wrong keygen");
        let wrong_kp =
            ring::signature::Ed25519KeyPair::from_pkcs8(wrong_pkcs8.as_ref()).expect("wrong kp");
        let wrong_pub_key: [u8; 32] = ring::signature::KeyPair::public_key(&wrong_kp)
            .as_ref()
            .try_into()
            .expect("32-byte wrong pubkey");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base = format!("http://{addr}");

        let rel_json = serde_json::json!([
            {
                "tag_name": "v1.0.0-rc.9",
                "name": "DB2WORM v1.0.0-rc.9",
                "prerelease": true,
                "draft": false,
                "published_at": "2026-12-17T20:00:00Z",
                "html_url": "https://github.com/Puma7/DB2WORM/releases/tag/v1.0.0-rc.9",
                "body": "Includes Secret Vault & Manual Updater",
                "assets": [
                    {
                        "name": "db2worm-v1.0.0-rc.9-linux-x64.tar.gz",
                        "browser_download_url": format!("{base}/dl/linux.tar.gz"),
                        "size": payload.len()
                    },
                    {
                        "name": "db2worm-v1.0.0-rc.9-windows-x64.msi",
                        "browser_download_url": format!("{base}/dl/win.msi"),
                        "size": payload.len()
                    },
                    {
                        "name": "db2worm-v1.0.0-rc.9-windows-x64.zip",
                        "browser_download_url": format!("{base}/dl/win.zip"),
                        "size": payload.len()
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS.txt"),
                        "size": 200
                    },
                    {
                        "name": "SHA256SUMS.txt.sig",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS.txt.sig"),
                        "size": 64
                    }
                ]
            }
        ])
        .to_string();
        let bad_rel_json = rel_json
            .replace("/dl/SHA256SUMS.txt.sig", "/dl/SHA256SUMS_BAD.txt.sig")
            .replace("/dl/SHA256SUMS.txt\"", "/dl/SHA256SUMS_BAD.txt\"");

        let good_sums = format!(
            "{good_sha}  db2worm-v1.0.0-rc.9-linux-x64.tar.gz\n{good_sha}  db2worm-v1.0.0-rc.9-windows-x64.msi\n{good_sha}  db2worm-v1.0.0-rc.9-windows-x64.zip\n"
        );
        let good_sig = kp.sign(good_sums.as_bytes()).as_ref().to_vec();
        let bad_sums = format!("{bad_sha}  db2worm-v1.0.0-rc.9-linux-x64.tar.gz\n");
        let bad_sig = kp.sign(bad_sums.as_bytes()).as_ref().to_vec();
        let mut tampered_sums = good_sums.clone();
        tampered_sums.push('#');
        let tampered_sig = good_sig.clone();
        let wrong_sig = wrong_kp.sign(good_sums.as_bytes()).as_ref().to_vec();

        let app = Router::new()
            .route(
                "/repos/Puma7/DB2WORM/releases",
                get({
                    let body = rel_json.clone();
                    move || async move { body.clone() }
                }),
            )
            .route(
                "/repos/Puma7/BADSHA/releases",
                get({
                    let body = bad_rel_json.clone();
                    move || async move { body.clone() }
                }),
            )
            .route("/repos/Puma7/EMPTY/releases", get(|| async { "[]" }))
            .route(
                "/repos/Puma7/ERR500/releases",
                get(|| async { (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
            )
            .route(
                "/repos/Puma7/BADJSON/releases",
                get(|| async { "not-json" }),
            )
            .route(
                "/repos/Puma7/NOASSET/releases",
                get(|| async {
                    serde_json::json!([{
                        "tag_name": "v2.0.0",
                        "prerelease": false,
                        "draft": false,
                        "assets": []
                    }])
                    .to_string()
                }),
            )
            .route(
                "/repos/Puma7/NOSUMS/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [{
                                    "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                    "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                    "size": 100
                                }]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/TOOBIG/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": MAX_UPDATE_ASSET_BYTES + 1
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt.sig",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt.sig"),
                                        "size": 64
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/SUMS404/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/missing-sums"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt.sig",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt.sig"),
                                        "size": 64
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/DL500/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/broken-asset"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt.sig",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt.sig"),
                                        "size": 64
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/dl/broken-asset",
                get(|| async { (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "dl fail") }),
            )
            .route(
                "/dl/linux.tar.gz",
                get(move || async move { payload.as_slice() }),
            )
            .route(
                "/dl/win.msi",
                get(move || async move { payload.as_slice() }),
            )
            .route(
                "/dl/win.zip",
                get(move || async move { payload.as_slice() }),
            )
            .route(
                "/dl/SHA256SUMS.txt",
                get(move || async move { good_sums.clone() }),
            )
            .route(
                "/dl/SHA256SUMS.txt.sig",
                get(move || async move { good_sig.clone() }),
            )
            .route(
                "/dl/SHA256SUMS_BAD.txt",
                get(move || async move { bad_sums.clone() }),
            )
            .route(
                "/dl/SHA256SUMS_BAD.txt.sig",
                get(move || async move { bad_sig.clone() }),
            )
            .route(
                "/dl/SHA256SUMS_TAMPERED.txt",
                get(move || async move { tampered_sums.clone() }),
            )
            .route(
                "/dl/SHA256SUMS_TAMPERED.txt.sig",
                get(move || async move { tampered_sig.clone() }),
            )
            .route(
                "/dl/SHA256SUMS_WRONG.txt.sig",
                get(move || async move { wrong_sig.clone() }),
            )
            .route(
                "/repos/Puma7/NOSIG/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/TAMPERED_SUMS/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS_TAMPERED.txt"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt.sig",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS_TAMPERED.txt.sig"),
                                        "size": 64
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/TAG_MISMATCH/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v1.0.0-rc.9-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt.sig",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt.sig"),
                                        "size": 64
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/LATEST_FALLBACK/releases",
                get({
                    let body = rel_json.clone();
                    move || async move { body.clone() }
                }),
            )
            .route(
                "/repos/Puma7/LATEST_FALLBACK/releases/latest",
                get(|| async {
                    serde_json::json!({
                        "tag_name": "v0.9.9",
                        "name": "DB2WORM v0.9.9",
                        "prerelease": false,
                        "draft": false,
                        "html_url": "https://github.com/Puma7/LATEST_FALLBACK/releases/tag/v0.9.9",
                        "assets": []
                    })
                    .to_string()
                }),
            )
            .route(
                "/repos/Puma7/REDIR_EVIL/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/evil-redirect"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt.sig",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt.sig"),
                                        "size": 64
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/dl/evil-redirect",
                get(|| async { Redirect::temporary("https://evil.example.com/payload.tar.gz") }),
            )
            .route(
                "/repos/Puma7/STREAM_OVERFLOW/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": 5
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt.sig",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt.sig"),
                                        "size": 64
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            );

        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ucfg = UpdateConfig::default();

        // 1. Stable channel sees no stable release yet (only rc.9 exists, /releases/latest 404s).
        let stable_res = check_for_updates_with_base_url(
            &ucfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Stable),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("stable check");
        assert!(!stable_res.update_available);
        assert!(stable_res.latest_tag.is_none());

        // 1b. Stable channel falls back to /releases/latest when /releases only holds prereleases.
        let latest_fb_cfg = UpdateConfig {
            channel: UpdateChannel::Stable,
            repo: "Puma7/LATEST_FALLBACK".to_string(),
        };
        let fb_res = check_for_updates_with_base_url(
            &latest_fb_cfg,
            "0.9.0",
            Some(UpdateChannel::Stable),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("stable latest fallback");
        assert!(fb_res.update_available);
        assert_eq!(fb_res.latest_tag.as_deref(), Some("v0.9.9"));

        // 2. Prerelease channel detects v1.0.0-rc.9 > 1.0.0-rc.7.
        let rc_res = check_for_updates_with_base_url(
            &ucfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Prerelease),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("rc check");
        assert!(rc_res.update_available);
        assert!(rc_res.signature_available);
        assert!(rc_res.can_auto_install);
        assert_eq!(rc_res.latest_tag.as_deref(), Some("v1.0.0-rc.9"));

        // 3. Already at v1.0.0-rc.9 reports up-to-date.
        let same_res = check_for_updates_with_base_url(
            &ucfg,
            "1.0.0-rc.9",
            Some(UpdateChannel::Prerelease),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("same check");
        assert!(!same_res.update_available);

        // 4. Applying while jobs are running is blocked.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.updates.channel = UpdateChannel::Prerelease;
        let busy = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            None,
            Some("v1.0.0-rc.9"),
            1,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
            Some(&test_pub_key),
        )
        .await;
        assert!(matches!(busy, Err(UpdateError::BackupInProgress(1))));

        // 4b. Downgrade / same-version apply is rejected.
        let downgrade = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.9",
            Some(UpdateChannel::Prerelease),
            Some("v1.0.0-rc.9"),
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
            Some(&test_pub_key),
        )
        .await;
        assert!(matches!(downgrade, Err(UpdateError::NotNewer { .. })));

        // 5. Tag mismatch rejected.
        let mismatch = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            None,
            Some("v9.9.9"),
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
            Some(&test_pub_key),
        )
        .await;
        assert!(matches!(mismatch, Err(UpdateError::TagMismatch { .. })));

        // 6. Verified download succeeds across Linux, Windows MSI & Windows Portable modes.
        for platform in [
            TargetPlatform::LinuxTarGz,
            TargetPlatform::WindowsMsi,
            TargetPlatform::WindowsPortable,
        ] {
            let applied = apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Prerelease),
                Some("v1.0.0-rc.9"),
                0,
                platform,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
                Some(&test_pub_key),
            )
            .await
            .expect("verified apply");
            assert!(applied.verified);
            assert_eq!(applied.sha256, good_sha);
            assert!(Path::new(&applied.downloaded_path).exists());
            if platform == TargetPlatform::LinuxTarGz {
                assert!(applied.next_step.contains("mktemp -d"));
                assert!(applied.next_step.contains("sudo tar --no-same-owner -xzf"));
                assert!(applied.next_step.contains("sudo rm -rf \"$d\""));
                assert!(!applied.next_step.contains("/tmp/db2worm-upd"));
            }
        }

        // 6b. Streaming size cap rejects oversized payload mid-stream and cleans temp file.
        cfg.updates.repo = "Puma7/STREAM_OVERFLOW".to_string();
        let too_large_stream = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Stable),
            Some("v2.0.0"),
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            16,
            Some(&test_pub_key),
        )
        .await;
        assert!(matches!(
            too_large_stream,
            Err(UpdateError::AssetTooLarge(_))
        ));
        cfg.updates.repo = "Puma7/DB2WORM".to_string();

        // 6c. HTTP redirect to an untrusted host is blocked by the custom redirect policy.
        cfg.updates.repo = "Puma7/REDIR_EVIL".to_string();
        let redir = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Stable),
            None,
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
            Some(&test_pub_key),
        )
        .await;
        assert!(matches!(redir, Err(UpdateError::Http(_))));

        // 6d. Detached Ed25519 signature checks fail closed (#17):
        // missing sig, tampered SHA256SUMS.txt, wrong signing key, and cross-tag replay.
        let nosig_check = check_for_updates_with_base_url(
            &UpdateConfig {
                channel: UpdateChannel::Stable,
                repo: "Puma7/NOSIG".to_string(),
            },
            "1.0.0-rc.7",
            Some(UpdateChannel::Stable),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("nosig check");
        assert!(!nosig_check.signature_available);
        assert!(!nosig_check.can_auto_install);

        cfg.updates.repo = "Puma7/NOSIG".to_string();
        assert!(matches!(
            apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Stable),
                None,
                0,
                TargetPlatform::LinuxTarGz,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
                Some(&test_pub_key),
            )
            .await,
            Err(UpdateError::MissingSignature(_))
        ));

        let tampered_dir = cfg.data_dir.join("updates").join("v2.0.0");
        cfg.updates.repo = "Puma7/TAMPERED_SUMS".to_string();
        assert!(matches!(
            apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Stable),
                None,
                0,
                TargetPlatform::LinuxTarGz,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
                Some(&test_pub_key),
            )
            .await,
            Err(UpdateError::SignatureInvalid(_))
        ));
        assert!(
            !tampered_dir.exists(),
            "staging dir must NOT be created when Ed25519 signature verification fails (#17)"
        );

        cfg.updates.repo = "Puma7/DB2WORM".to_string();
        assert!(matches!(
            apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Prerelease),
                None,
                0,
                TargetPlatform::LinuxTarGz,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
                Some(&wrong_pub_key),
            )
            .await,
            Err(UpdateError::SignatureInvalid(_))
        ));

        cfg.updates.repo = "Puma7/TAG_MISMATCH".to_string();
        assert!(matches!(
            apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Stable),
                None,
                0,
                TargetPlatform::LinuxTarGz,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
                Some(&test_pub_key),
            )
            .await,
            Err(UpdateError::SignatureInvalid(_))
        ));

        // 7. Bad SHA-256 deletes temporary file and fails cleanly (with validly signed bad_sums).
        cfg.updates.repo = "Puma7/BADSHA".to_string();
        let bad = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Prerelease),
            None,
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
            Some(&test_pub_key),
        )
        .await;
        assert!(matches!(bad, Err(UpdateError::ChecksumMismatch { .. })));

        // 8. Empty releases returns NoMatchingRelease on apply.
        cfg.updates.repo = "Puma7/EMPTY".to_string();
        let none = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Prerelease),
            None,
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
            Some(&test_pub_key),
        )
        .await;
        assert!(matches!(none, Err(UpdateError::NoMatchingRelease(_))));

        // 9. Error branches: HTTP 500, invalid JSON, missing asset, missing SHA256SUMS, oversized asset, 404 sums, 500 download.
        let mut err_ucfg = UpdateConfig {
            channel: UpdateChannel::Stable,
            repo: "Puma7/ERR500".to_string(),
        };
        assert!(matches!(
            check_for_updates_with_base_url(
                &err_ucfg,
                "1.0.0",
                None,
                TargetPlatform::LinuxTarGz,
                &base,
                true
            )
            .await,
            Err(UpdateError::Http(_))
        ));
        err_ucfg.repo = "Puma7/BADJSON".to_string();
        assert!(matches!(
            check_for_updates_with_base_url(
                &err_ucfg,
                "1.0.0",
                None,
                TargetPlatform::LinuxTarGz,
                &base,
                true
            )
            .await,
            Err(UpdateError::Http(_))
        ));

        for (repo, expect_kind) in [
            ("Puma7/NOASSET", "missing"),
            ("Puma7/NOSUMS", "missing"),
            ("Puma7/TOOBIG", "toobig"),
            ("Puma7/SUMS404", "http"),
            ("Puma7/DL500", "http"),
        ] {
            cfg.updates.repo = repo.to_string();
            let res = apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Stable),
                None,
                0,
                TargetPlatform::LinuxTarGz,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
                Some(&test_pub_key),
            )
            .await;
            match expect_kind {
                "missing" => assert!(matches!(res, Err(UpdateError::MissingAsset(_))), "{repo}"),
                "toobig" => assert!(matches!(res, Err(UpdateError::AssetTooLarge(_))), "{repo}"),
                _ => assert!(matches!(res, Err(UpdateError::Http(_))), "{repo}"),
            }
        }

        // 10. Public wrappers reject invalid repo / active jobs before any network call.
        let bad_repo_cfg = UpdateConfig {
            channel: UpdateChannel::Stable,
            repo: "invalid-no-slash".to_string(),
        };
        assert!(matches!(
            check_for_updates(&bad_repo_cfg, "1.0.0", None, TargetPlatform::LinuxTarGz).await,
            Err(UpdateError::InvalidRepo(_))
        ));
        assert!(matches!(
            apply_verified_update(&cfg, Path::new("/etc/db2worm/db2worm.toml"), None, None, 2)
                .await,
            Err(UpdateError::BackupInProgress(2))
        ));

        // 11. Stale downloaded update directories <= current version (including `sanitize_identifier`
        //     underscore names produced by `download_release_asset`) are removed on startup sweep.
        let updates_root = cfg.data_dir.join("updates");
        let old_sanitized = updates_root.join(sanitize_identifier("v0.1.0-rc.1"));
        let cur_sanitized = updates_root.join(sanitize_identifier(env!("CARGO_PKG_VERSION")));
        let future_sanitized = updates_root.join(sanitize_identifier("v99.0.0"));
        let old_file = updates_root.join("v0.0.1");
        let non_ver_file = updates_root.join("notes.txt");
        std::fs::create_dir_all(&old_sanitized).unwrap();
        std::fs::create_dir_all(&cur_sanitized).unwrap();
        std::fs::create_dir_all(&future_sanitized).unwrap();
        std::fs::write(old_sanitized.join("db2worm.msi"), b"old").unwrap();
        std::fs::write(cur_sanitized.join("db2worm.msi"), b"cur").unwrap();
        std::fs::write(future_sanitized.join("db2worm.msi"), b"new").unwrap();
        std::fs::write(&old_file, b"old-file").unwrap();
        std::fs::write(&non_ver_file, b"keep").unwrap();
        cleanup_stale_update_downloads(&cfg.data_dir);
        assert!(
            !old_sanitized.exists(),
            "stale sanitized older update tag must be removed"
        );
        assert!(
            !cur_sanitized.exists(),
            "current-version update artifact must be removed"
        );
        assert!(
            !old_file.exists(),
            "stale top-level semver file must be removed"
        );
        assert!(
            future_sanitized.exists(),
            "newer sanitized update tag must be preserved"
        );
        assert!(non_ver_file.exists(), "non-semver file must not be touched");

        srv.abort();
    }

    #[test]
    fn block5_updater_arch_selection_acl_and_extension_wording() {
        // Exact arch mapping (no cross-arch x64 fallback on Linux/other arches, #60).
        assert_eq!(current_release_arch_for("x86_64"), Some("x64"));
        assert_eq!(current_release_arch_for("aarch64"), Some("arm64"));
        assert_eq!(current_release_arch_for("riscv64"), None);

        let assets = vec![
            GitHubAsset {
                name: "db2worm-1.0.0-linux-x64.tar.gz".to_string(),
                browser_download_url: "https://example.invalid/linux-x64.tar.gz".to_string(),
                size: 100,
            },
            GitHubAsset {
                name: "db2worm-1.0.0-windows-x64.zip".to_string(),
                browser_download_url: "https://example.invalid/win-x64.zip".to_string(),
                size: 100,
            },
            GitHubAsset {
                name: "db2worm-1.0.0-windows-x64.msi".to_string(),
                browser_download_url: "https://example.invalid/win-x64.msi".to_string(),
                size: 100,
            },
        ];
        assert!(
            pick_platform_asset_for_arch(&assets, TargetPlatform::LinuxTarGz, "arm64").is_none(),
            "arm64 Linux must never select an x64 tarball (#60)"
        );
        assert_eq!(
            pick_platform_asset_for_arch(&assets, TargetPlatform::LinuxTarGz, "x64")
                .map(|a| a.name.as_str()),
            Some("db2worm-1.0.0-linux-x64.tar.gz")
        );

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("upd");
        std::fs::create_dir_all(&sub).unwrap();
        assert!(restrict_update_path_permissions(&sub, true).is_ok());

        let zip_path = sub.join("pkg.zip");
        std::fs::write(&zip_path, b"zip").unwrap();
        assert!(restrict_update_path_permissions(&zip_path, false).is_ok());
        let (_, zip_msg) =
            launch_or_describe_install(TargetPlatform::WindowsMsi, &zip_path, &sub, false).unwrap();
        assert!(
            zip_msg.contains("portable ZIP") && !zip_msg.contains("MSI package"),
            "fallback ZIP must describe ZIP instructions: {zip_msg}"
        );

        let msi_path = sub.join("pkg.msi");
        std::fs::write(&msi_path, b"msi").unwrap();
        let (_, msi_msg) =
            launch_or_describe_install(TargetPlatform::WindowsPortable, &msi_path, &sub, false)
                .unwrap();
        assert!(
            msi_msg.contains("MSI package") && !msi_msg.contains("portable ZIP"),
            "fallback MSI must describe MSI instructions: {msi_msg}"
        );
    }

    #[test]
    fn ed25519_public_key_and_signature_helpers_cover_pem_b64_and_raw_modes() {
        // Pinned official release public key MUST parse cleanly to 32 raw bytes (#17).
        let official = parse_ed25519_public_key(OFFICIAL_RELEASE_PUBLIC_KEY_PEM)
            .expect("pinned release public key must be valid Ed25519 SPKI PEM");
        let b64_key = base64::engine::general_purpose::STANDARD.encode(official);
        assert_eq!(parse_ed25519_public_key(&b64_key).unwrap(), official);

        assert!(parse_ed25519_public_key("").is_err());
        assert!(parse_ed25519_public_key("not-base64!!!").is_err());
        assert!(parse_ed25519_public_key("-----BEGIN PUBLIC KEY-----\nAAAA").is_err());
        assert!(
            parse_ed25519_public_key(
                "-----BEGIN PUBLIC KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PUBLIC KEY-----"
            )
            .is_err()
        );
        assert!(
            parse_ed25519_public_key(&base64::engine::general_purpose::STANDARD.encode([0u8; 16]))
                .is_err()
        );

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("kp");
        let pub_raw: [u8; 32] = ring::signature::KeyPair::public_key(&kp)
            .as_ref()
            .try_into()
            .unwrap();
        let payload = b"abc123  db2worm-v1.0.0-linux-x64.tar.gz\n";
        let raw_sig = kp.sign(payload);
        assert!(verify_sha256sums_signature(payload, raw_sig.as_ref(), &pub_raw).is_ok());

        let b64_sig = format!(
            "{}\n",
            base64::engine::general_purpose::STANDARD.encode(raw_sig.as_ref())
        );
        assert!(verify_sha256sums_signature(payload, b64_sig.as_bytes(), &pub_raw).is_ok());
        assert!(verify_sha256sums_signature(payload, b"short", &pub_raw).is_err());
        assert!(verify_sha256sums_signature(payload, &[0xff; 3], &pub_raw).is_err());
        assert!(verify_sha256sums_signature(b"tampered", raw_sig.as_ref(), &pub_raw).is_err());
        assert!(
            verify_sha256sums_signature(
                payload,
                base64::engine::general_purpose::STANDARD
                    .encode([0u8; 32])
                    .as_bytes(),
                &pub_raw
            )
            .is_err()
        );
    }
}
