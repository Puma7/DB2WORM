use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use db2worm_core::{SecretString, WormProtectionLevel};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use hmac::{Hmac, Mac};
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::Url;
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(test)]
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::backend::{
    ArtifactWormStatus, RemoteEntry, StorageBackend, TransferDirection, TransferProgressCallback,
    join_rel, normalize_rel_path, temp_download_path,
};
use crate::error::StorageError;
use crate::progress::ProgressThrottle;
#[cfg(test)]
use crate::retry::DEFAULT_OUTAGE_TOLERANCE_SECS;
use crate::retry::{OutageBudget, OutageRetryPolicy};

type HmacSha256 = Hmac<Sha256>;

/// Connect timeout for establishing an S3 TLS/TCP session.
const DEFAULT_S3_CONNECT_TIMEOUT_SECS: u64 = 30;
/// Idle read timeout per HTTP chunk/response except uploads (bounded to 90 s so silent blackholes fail over and
/// retry cleanly instead of hanging for 5 minutes while still tolerating slow WAN parts).
const DEFAULT_S3_READ_TIMEOUT_SECS: u64 = 90;
/// Default S3 multipart part size (8 MiB: above AWS's 5 MiB minimum and bounded RAM, #27).
pub const DEFAULT_S3_MULTIPART_PART_BYTES: usize = 8 * 1024 * 1024;
/// Adaptive S3 multipart part size (`16 MiB`) automatically selected for archives `>= 10 GiB`
/// when no explicit custom part size was configured (halves HTTP requests on 10–160 GiB backups).
const S3_LARGE_ARCHIVE_PART_BYTES: usize = 16 * 1024 * 1024;
/// File size threshold (`10 GiB`) above which default S3 multipart uploads promote from 8 MiB to 16 MiB parts.
const S3_LARGE_ARCHIVE_ADAPTIVE_THRESHOLD_BYTES: u64 = 10 * db2worm_core::GIB;
/// Number of concurrent S3 Multipart `UploadPart` requests (`6 × 8 MiB = 48 MiB` or `6 × 16 MiB = 96 MiB` ceiling).
const S3_MULTIPART_CONCURRENCY: usize = 6;
/// Bounded prefetch channel depth for the blocking S3 part reader + SHA-256 producer (`<= 32 MiB`).
const S3_PART_PREFETCH_CHANNEL_CAPACITY: usize = 2;
/// Upper clamp for configured multipart part size so a misconfigured value cannot buffer hundreds of MiB.
const MAX_CONFIGURED_S3_PART_BYTES: usize = 64 * 1024 * 1024;
const MAX_S3_MULTIPART_PARTS: u64 = 10_000;

/// Slowest upload rate per request that is still accepted (16 KiB/s, about 0.8 Mbit/s for all
/// [`S3_MULTIPART_CONCURRENCY`] parts together). Slower requests are retried, then fail.
const MIN_S3_UPLOAD_BYTES_PER_SEC: u64 = 16 * 1024;

static SHARED_S3_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static SHARED_S3_UPLOAD_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum S3ClientKind {
    /// Metadata requests and downloads: idle read timeout.
    General,
    /// Requests with a large body. The read timeout of `reqwest` also runs while the body is being
    /// sent, so it would cap the whole upload; [`s3_upload_timeout`] limits each request instead.
    Upload,
}

/// Time limit for one upload request with a body of `body_bytes`.
fn s3_upload_timeout(body_bytes: u64) -> Duration {
    Duration::from_secs(
        DEFAULT_S3_CONNECT_TIMEOUT_SECS
            + DEFAULT_S3_READ_TIMEOUT_SECS
            + body_bytes / MIN_S3_UPLOAD_BYTES_PER_SEC,
    )
}

fn s3_http_client_builder(kind: S3ClientKind) -> reqwest::ClientBuilder {
    // Disable redirects (prevents credential/SSRF leakage, #43), enable TCP keepalive + TCP_NODELAY
    // for rapid blackhole detection and high WAN throughput, and cap idle sockets for low RAM.
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(DEFAULT_S3_CONNECT_TIMEOUT_SECS))
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(15))
        .tcp_keepalive_interval(Duration::from_secs(5))
        .tcp_keepalive_retries(3)
        .pool_max_idle_per_host(12)
        .pool_idle_timeout(Duration::from_secs(90));
    match kind {
        S3ClientKind::General => {
            builder.read_timeout(Duration::from_secs(DEFAULT_S3_READ_TIMEOUT_SECS))
        }
        // Keepalive probes stop while sent data is unacknowledged. Without this limit Linux would
        // notice a dead connection in the middle of a part only after about 15 minutes.
        #[cfg(target_os = "linux")]
        S3ClientKind::Upload => {
            builder.tcp_user_timeout(Duration::from_secs(DEFAULT_S3_READ_TIMEOUT_SECS))
        }
        #[cfg(not(target_os = "linux"))]
        S3ClientKind::Upload => builder,
    }
}

fn shared_s3_http_client(kind: S3ClientKind) -> Result<reqwest::Client, StorageError> {
    let shared = match kind {
        S3ClientKind::General => &SHARED_S3_HTTP_CLIENT,
        S3ClientKind::Upload => &SHARED_S3_UPLOAD_CLIENT,
    };
    if let Some(client) = shared.get() {
        return Ok(client.clone());
    }
    let built = s3_http_client_builder(kind)
        .build()
        .map_err(|e| StorageError::S3(format!("S3 HTTP client init failed: {e}")))?;
    Ok(shared.get_or_init(|| built).clone())
}

fn build_s3_http_client(
    ca_cert_path: Option<&Path>,
    kind: S3ClientKind,
) -> Result<reqwest::Client, StorageError> {
    let Some(path) = ca_cert_path else {
        return shared_s3_http_client(kind);
    };
    const MAX_CA_PEM_BYTES: u64 = 1024 * 1024;
    let meta = std::fs::metadata(path).map_err(|e| {
        StorageError::S3(format!(
            "Failed to access S3 CA certificate '{}': {e}",
            path.display()
        ))
    })?;
    if meta.len() == 0 || meta.len() > MAX_CA_PEM_BYTES {
        return Err(StorageError::S3(format!(
            "S3 CA certificate '{}' size ({} B) is outside allowed 1..={MAX_CA_PEM_BYTES} byte range",
            path.display(),
            meta.len()
        )));
    }
    let pem = std::fs::read(path).map_err(|e| {
        StorageError::S3(format!(
            "Failed to read S3 CA certificate '{}': {e}",
            path.display()
        ))
    })?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
        StorageError::S3(format!(
            "Invalid PEM CA certificate bundle '{}': {e}",
            path.display()
        ))
    })?;
    if certs.is_empty() {
        return Err(StorageError::S3(format!(
            "S3 CA certificate '{}' contained no PEM certificates",
            path.display()
        )));
    }
    let mut builder = s3_http_client_builder(kind);
    for cert in certs {
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|e| StorageError::S3(format!("S3 HTTP client init failed: {e}")))
}
const MAX_S3_PART_BYTES: u64 = 5 * db2worm_core::GIB;
const MAX_S3_OBJECT_BYTES: u64 = 5 * 1024 * db2worm_core::GIB;
const MAX_S3_COPY_OBJECT_BYTES: u64 = 5 * db2worm_core::GIB;
const MAX_S3_RETENTION_DAYS: u32 = 365_000;
const MAX_LIST_PAGES: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum S3ObjectLockMode {
    Compliance,
    Governance,
}

impl S3ObjectLockMode {
    #[must_use]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Compliance => "COMPLIANCE",
            Self::Governance => "GOVERNANCE",
        }
    }
}

#[derive(Debug, Clone)]
pub struct S3Config {
    /// Base endpoint URL, e.g. `https://s3.eu-central-003.backblazeb2.com` or `https://nas.local/s3`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub object_lock_mode: Option<S3ObjectLockMode>,
    pub retention_days: u32,
    /// Must be explicitly `true` to permit plaintext `http://` endpoints (e.g. local Tailscale/test mocks, #43).
    pub allow_insecure_http: bool,
    /// Part size in bytes for streaming S3 Multipart Uploads (`0` = automatic adaptive default:
    /// `8 MiB` below `10 GiB`, `16 MiB` for archives `>= 10 GiB`, #27).
    pub multipart_part_size_bytes: usize,
    /// Optional custom PEM CA certificate bundle for corporate PKI / self-hosted HTTPS S3 targets
    /// (added on top of bundled WebPKI trust roots without weakening `allow_insecure_http = false`).
    pub ca_cert_path: Option<PathBuf>,
    /// Wall-clock outage tolerance (seconds, default `600` = 10 minutes, `0` = fail-fast) for
    /// riding out transient Internet/Tailscale disconnects during multipart uploads, downloads,
    /// and metadata requests without aborting or restarting from byte 0.
    pub outage_tolerance_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectLockStatus {
    pub mode: Option<S3ObjectLockMode>,
    pub retain_until_utc: Option<DateTime<Utc>>,
    pub level: WormProtectionLevel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub origin: String,
    pub host_header: String,
    /// Leading slash + trimmed path segments (empty string when endpoint has no base path).
    pub base_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectVersionEntry {
    pub key: String,
    pub version_id: String,
    pub is_delete_marker: bool,
}

/// Parses and validates an S3 endpoint via `reqwest::Url`, preserving base paths and enforcing HTTPS
/// unless `allow_insecure_http` is explicitly enabled (#43).
pub fn parse_s3_endpoint(
    endpoint: &str,
    allow_insecure_http: bool,
) -> Result<ParsedEndpoint, StorageError> {
    if endpoint.chars().any(char::is_control) {
        return Err(StorageError::InvalidPath(format!(
            "S3 endpoint '{endpoint}' must not contain control characters"
        )));
    }
    let url = Url::parse(endpoint.trim())
        .map_err(|e| StorageError::InvalidPath(format!("invalid S3 endpoint '{endpoint}': {e}")))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(StorageError::InvalidPath(format!(
                "insecure http:// S3 endpoint '{endpoint}' rejected (use https:// or set allow_insecure_http)"
            )));
        }
        other => {
            return Err(StorageError::InvalidPath(format!(
                "unsupported S3 scheme '{other}' in '{endpoint}'"
            )));
        }
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(StorageError::InvalidPath(format!(
            "S3 endpoint '{endpoint}' must not contain query or fragment components"
        )));
    }
    let Some(host) = url.host_str() else {
        return Err(StorageError::InvalidPath(endpoint.to_string()));
    };
    let host_header = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let origin = format!("{}://{host_header}", url.scheme());
    // `Url::path()` is already percent-encoded and dot-normalized; avoid double-encoding `%20` -> `%2520` (#120).
    let raw_path = url.path().trim_end_matches('/');
    let base_path = if raw_path.is_empty() {
        String::new()
    } else {
        let mut rebuilt = String::new();
        for seg in raw_path.split('/').filter(|s| !s.is_empty()) {
            rebuilt.push('/');
            rebuilt.push_str(seg);
        }
        rebuilt
    };
    Ok(ParsedEndpoint {
        origin,
        host_header,
        base_path,
    })
}

/// Backwards-compatible host extractor (enforces `https://` or explicit local/test URLs via `parse_s3_endpoint`).
pub fn extract_host_from_endpoint(endpoint: &str) -> Result<String, StorageError> {
    Ok(parse_s3_endpoint(endpoint, true)?.host_header)
}

/// Lightweight Pure-Rust S3-compatible client with AWS SigV4 signing, Multipart Uploads,
/// Object Lock checksums, version-aware deletion, and namespace-aware XML parsing.
pub struct S3ObjectLockBackend {
    config: S3Config,
    http: reqwest::Client,
    http_upload: reqwest::Client,
    endpoint: ParsedEndpoint,
    encoded_bucket: String,
    part_size: usize,
    using_default_part_size: bool,
}

impl S3ObjectLockBackend {
    pub fn new(config: S3Config) -> Result<Self, StorageError> {
        let endpoint = parse_s3_endpoint(&config.endpoint, config.allow_insecure_http)?;
        let bucket = config.bucket.trim();
        if bucket.is_empty()
            || bucket == "."
            || bucket == ".."
            || bucket.contains('/')
            || bucket.contains('\\')
            || bucket.chars().any(char::is_control)
        {
            return Err(StorageError::InvalidPath(format!(
                "invalid S3 bucket '{}'",
                config.bucket
            )));
        }
        let encoded_bucket = rfc3986_percent_encode(bucket);
        let using_default_part_size = config.multipart_part_size_bytes == 0;
        let part_size = if using_default_part_size {
            DEFAULT_S3_MULTIPART_PART_BYTES
        } else {
            config
                .multipart_part_size_bytes
                .min(MAX_CONFIGURED_S3_PART_BYTES)
        };
        let ca_cert = config.ca_cert_path.as_deref();
        let http = build_s3_http_client(ca_cert, S3ClientKind::General)?;
        let http_upload = build_s3_http_client(ca_cert, S3ClientKind::Upload)?;
        Ok(Self {
            config,
            http,
            http_upload,
            endpoint,
            encoded_bucket,
            part_size,
            using_default_part_size,
        })
    }

    fn object_key(&self, rel_path: &str) -> Result<String, StorageError> {
        let norm_prefix = normalize_rel_path(&self.config.prefix)?;
        let norm_rel = normalize_rel_path(rel_path)?;
        Ok(join_rel(&norm_prefix, &norm_rel))
    }

    fn non_empty_object_key(&self, rel_path: &str) -> Result<String, StorageError> {
        let norm_rel = normalize_rel_path(rel_path)?;
        if norm_rel.is_empty() {
            return Err(StorageError::InvalidPath(
                "S3 object path must not be empty".to_string(),
            ));
        }
        let norm_prefix = normalize_rel_path(&self.config.prefix)?;
        Ok(join_rel(&norm_prefix, &norm_rel))
    }

    fn canonical_bucket_uri(&self) -> String {
        format!("{}/{}", self.endpoint.base_path, self.encoded_bucket)
    }

    fn canonical_object_uri(&self, key: &str) -> String {
        let encoded_key = rfc3986_percent_encode_path(key);
        if encoded_key.is_empty() {
            self.canonical_bucket_uri()
        } else {
            format!(
                "{}/{}/{}",
                self.endpoint.base_path, self.encoded_bucket, encoded_key
            )
        }
    }

    fn full_url(&self, canonical_uri: &str, canonical_query: &str) -> String {
        if canonical_query.is_empty() {
            format!("{}{canonical_uri}", self.endpoint.origin)
        } else {
            format!("{}{canonical_uri}?{canonical_query}", self.endpoint.origin)
        }
    }

    fn object_lock_headers(&self, rel_dest: &str, now: DateTime<Utc>) -> Vec<(String, String)> {
        let mut extra = Vec::new();
        if let Some(mode) = self.config.object_lock_mode
            && self.config.retention_days > 0
            && !rel_dest.ends_with(db2worm_core::PART_FILE_SUFFIX)
        {
            let clamped_days = i64::from(self.config.retention_days.min(MAX_S3_RETENTION_DAYS));
            if let Some(delta) = chrono::Duration::try_days(clamped_days)
                && let Some(until) = now.checked_add_signed(delta)
            {
                extra.push((
                    "x-amz-object-lock-mode".to_string(),
                    mode.as_header_value().to_string(),
                ));
                extra.push((
                    "x-amz-object-lock-retain-until-date".to_string(),
                    until.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                ));
            }
        }
        extra
    }

    fn outage_policy(&self) -> OutageRetryPolicy {
        OutageRetryPolicy::from_tolerance_secs(self.config.outage_tolerance_secs)
    }

    fn outage_budget(&self) -> OutageBudget {
        OutageBudget::new(self.outage_policy())
    }

    /// Cryptographically confirms whether `rel_dest` already holds the exact `expected_bytes` and
    /// full SHA-256 digest of this upload (never trusting size alone, so a pre-existing foreign
    /// object of identical length can never be misattributed to a lost response).
    async fn is_upload_already_committed(
        &self,
        rel_dest: &str,
        expected_bytes: u64,
        expected_sha256: &str,
    ) -> Result<bool, StorageError> {
        if expected_sha256.is_empty() {
            return Ok(false);
        }
        if self.file_size(rel_dest).await? != Some(expected_bytes) {
            return Ok(false);
        }
        let (remote_sha, remote_len) = self
            .compute_remote_sha256_with_progress(rel_dest, None)
            .await?;
        Ok(remote_len == expected_bytes && remote_sha.eq_ignore_ascii_case(expected_sha256))
    }

    /// Executes a signed S3 HTTP request with full wall-clock outage retries on transient transport
    /// errors and HTTP `408/429/5xx` statuses, failing fast on permanent TLS/PKI errors and
    /// re-signing SigV4 timestamps on every retry so multi-minute outages never expire signatures.
    /// Like [`Self::send_s3_with_outage_retry`], and also repeats a request whose answer broke off.
    /// Only for requests that change nothing.
    async fn send_s3_and_read_text<F>(
        &self,
        op_name: &str,
        rel_path: &str,
        mut build_req: F,
    ) -> Result<(reqwest::StatusCode, String), StorageError>
    where
        F: FnMut() -> Result<reqwest::RequestBuilder, StorageError>,
    {
        let mut budget = self.outage_budget();
        loop {
            let resp = self
                .send_s3_with_outage_retry(op_name, rel_path, &mut build_req)
                .await?;
            let status = resp.status();
            match resp.text().await {
                Ok(text) => return Ok((status, text)),
                Err(err) => {
                    let Some(backoff) = budget.next_delay() else {
                        return Err(StorageError::S3(format!(
                            "{op_name} body read failed: {err}"
                        )));
                    };
                    warn!(op = op_name, path = %rel_path, error = %err, "S3 answer broke off; retrying");
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }

    async fn send_s3_with_outage_retry<F>(
        &self,
        op_name: &str,
        rel_path: &str,
        mut build_req: F,
    ) -> Result<reqwest::Response, StorageError>
    where
        F: FnMut() -> Result<reqwest::RequestBuilder, StorageError>,
    {
        let mut budget = self.outage_budget();
        loop {
            let req = build_req()?;
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if is_retryable_s3_part_status(status)
                        && let Some(backoff) = budget.next_delay()
                    {
                        warn!(
                            op = op_name,
                            path = %rel_path,
                            status = %status,
                            attempt = budget.consecutive_attempts(),
                            backoff_ms = backoff.as_millis() as u64,
                            elapsed_outage_secs = budget.elapsed_in_stall(Instant::now()).as_secs(),
                            max_outage_secs = budget.max_outage().as_secs(),
                            "Transient S3 HTTP status; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if is_retryable_s3_transport_error(&err)
                        && let Some(backoff) = budget.next_delay()
                    {
                        warn!(
                            op = op_name,
                            path = %rel_path,
                            error = %err,
                            attempt = budget.consecutive_attempts(),
                            backoff_ms = backoff.as_millis() as u64,
                            elapsed_outage_secs = budget.elapsed_in_stall(Instant::now()).as_secs(),
                            max_outage_secs = budget.max_outage().as_secs(),
                            "Transient S3 transport error; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    return Err(StorageError::S3(format!(
                        "{op_name} failed after {} attempts: {err}",
                        budget.consecutive_attempts() + 1
                    )));
                }
            }
        }
    }

    /// Queries per-object lock headers via `HEAD` to cryptographically confirm WORM protection.
    /// Only `COMPLIANCE` mode with future retention qualifies for `WormProtectionLevel::Verified` (#28/#43).
    pub async fn verify_object_lock(
        &self,
        rel_path: &str,
    ) -> Result<ObjectLockStatus, StorageError> {
        let key = self.non_empty_object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        let resp = self
            .send_s3_with_outage_retry("S3 HEAD", rel_path, || {
                let headers = build_sigv4_headers(
                    "HEAD",
                    &uri,
                    "",
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &empty_hash,
                    &[],
                    Utc::now(),
                )?;
                Ok(self.http.head(&url).headers(headers))
            })
            .await?;

        check_s3_head_status(rel_path, resp.status())?;

        let mode = resp
            .headers()
            .get("x-amz-object-lock-mode")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| match s {
                "COMPLIANCE" => Some(S3ObjectLockMode::Compliance),
                "GOVERNANCE" => Some(S3ObjectLockMode::Governance),
                _ => None,
            });
        let retain_until_utc = resp
            .headers()
            .get("x-amz-object-lock-retain-until-date")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc));

        let active = retain_until_utc.is_some_and(|t| t > Utc::now());
        let level = match (mode, active) {
            (Some(S3ObjectLockMode::Compliance), true) => WormProtectionLevel::Verified,
            // GOVERNANCE can be bypassed by privileged IAM roles, so never claim Verified!
            (Some(S3ObjectLockMode::Governance), true) => WormProtectionLevel::Configured,
            _ => WormProtectionLevel::Standard,
        };

        Ok(ObjectLockStatus {
            mode,
            retain_until_utc,
            level,
        })
    }

    async fn head_version_id(&self, key: &str) -> Result<Option<String>, StorageError> {
        let uri = self.canonical_object_uri(key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        let resp = self
            .send_s3_with_outage_retry("S3 HEAD", key, || {
                let headers = build_sigv4_headers(
                    "HEAD",
                    &uri,
                    "",
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &empty_hash,
                    &[],
                    Utc::now(),
                )?;
                Ok(self.http.head(&url).headers(headers))
            })
            .await?;
        check_s3_head_status(key, resp.status())?;
        Ok(resp
            .headers()
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty() && *s != "null")
            .map(ToString::to_string))
    }

    /// Lists all object versions and delete markers for the exact key on versioned S3 buckets (#28),
    /// paginating cleanly across `KeyMarker` / `VersionIdMarker` (preserving `"null"` markers, #31).
    pub async fn list_object_versions(
        &self,
        rel_path: &str,
    ) -> Result<Vec<ObjectVersionEntry>, StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_bucket_uri();
        let empty_hash = sha256_hex(b"");
        let mut all_versions = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut version_id_marker: Option<String> = None;
        let mut exhausted = true;

        for _ in 0..MAX_LIST_PAGES {
            let mut params: Vec<(&str, String)> = Vec::with_capacity(4);
            if let Some(ref km) = key_marker {
                params.push(("key-marker", km.clone()));
            }
            params.push(("prefix", key.clone()));
            if let Some(ref vm) = version_id_marker {
                params.push(("version-id-marker", vm.clone()));
            }
            params.push(("versions", String::new()));
            params.sort_by(|a, b| a.0.cmp(b.0));

            let canonical_query = params
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        rfc3986_percent_encode(k),
                        rfc3986_percent_encode(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");

            let url = self.full_url(&uri, &canonical_query);
            let (status, xml) = self
                .send_s3_and_read_text("S3 ListObjectVersions", rel_path, || {
                    let headers = build_sigv4_headers(
                        "GET",
                        &uri,
                        &canonical_query,
                        &self.endpoint.host_header,
                        &self.config.region,
                        &self.config.access_key_id,
                        self.config.secret_access_key.expose(),
                        &empty_hash,
                        &[],
                        Utc::now(),
                    )?;
                    Ok(self.http.get(&url).headers(headers))
                })
                .await?;
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(Vec::new());
            }
            check_s3_status("S3 ListObjectVersions", rel_path, status)?;
            let page = parse_list_object_versions_page_xml(&xml, &key)?;
            all_versions.extend(page.versions);
            if let Some(next_km) = page.next_key_marker {
                key_marker = Some(next_km);
                version_id_marker = page.next_version_id_marker;
            } else {
                exhausted = false;
                break;
            }
        }
        if exhausted {
            return Err(StorageError::S3(format!(
                "S3 ListObjectVersions remained truncated after {MAX_LIST_PAGES} pages"
            )));
        }
        Ok(all_versions)
    }

    async fn delete_key_version(
        &self,
        rel_path: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<(), StorageError> {
        let uri = self.canonical_object_uri(key);
        let canonical_query = match version_id {
            Some(vid) => format!("versionId={}", rfc3986_percent_encode(vid)),
            None => String::new(),
        };
        let url = self.full_url(&uri, &canonical_query);
        let empty_hash = sha256_hex(b"");
        let resp = self
            .send_s3_with_outage_retry("S3 DELETE", rel_path, || {
                let headers = build_sigv4_headers(
                    "DELETE",
                    &uri,
                    &canonical_query,
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &empty_hash,
                    &[],
                    Utc::now(),
                )?;
                Ok(self.http.delete(&url).headers(headers))
            })
            .await?;
        map_s3_status_response("S3 DELETE", rel_path, resp, false).await?;
        Ok(())
    }

    async fn put_object_with_mode(
        &self,
        rel_dest: &str,
        data: Vec<u8>,
        no_replace: bool,
        expected_sha256: Option<&str>,
    ) -> Result<(), StorageError> {
        let key = self.non_empty_object_key(rel_dest)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let (payload_hash, checksum_b64) = sha256_hex_and_base64(&data);
        if let Some(exp) = expected_sha256
            && !payload_hash.eq_ignore_ascii_case(exp)
        {
            return Err(StorageError::RemoteChecksumMismatch {
                path: rel_dest.to_string(),
                expected: exp.to_string(),
                actual: payload_hash,
            });
        }
        // Convert Vec<u8> into a Bytes-backed RequestBuilder once so retries clone in O(1).
        let expected_bytes = data.len() as u64;
        let base_req = self
            .http_upload
            .put(&url)
            .timeout(s3_upload_timeout(expected_bytes))
            .body(data);
        let mut use_if_none_match = no_replace;
        let mut fallback_used = false;
        let mut budget = self.outage_budget();
        let mut sent_once = false;

        loop {
            let now = Utc::now();
            // Always send `x-amz-checksum-sha256` so AWS S3 Object Lock PUTs satisfy mandatory checksum rules (#26).
            let mut extra = vec![
                (
                    "x-amz-sdk-checksum-algorithm".to_string(),
                    "SHA256".to_string(),
                ),
                ("x-amz-checksum-sha256".to_string(), checksum_b64.clone()),
            ];
            if use_if_none_match {
                extra.push(("if-none-match".to_string(), "*".to_string()));
            }
            extra.extend(self.object_lock_headers(rel_dest, now));

            let headers = build_sigv4_headers(
                "PUT",
                &uri,
                "",
                &self.endpoint.host_header,
                &self.config.region,
                &self.config.access_key_id,
                self.config.secret_access_key.expose(),
                &payload_hash,
                &extra,
                now,
            )?;

            let attempt_req = base_req
                .try_clone()
                .ok_or_else(|| {
                    StorageError::S3(format!("S3 PUT request clone failed for '{rel_dest}'"))
                })?
                .headers(headers);

            let is_retry = sent_once;
            sent_once = true;
            match attempt_req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    // The response to an earlier attempt was lost although S3 stored the object.
                    if is_retry
                        && status == reqwest::StatusCode::PRECONDITION_FAILED
                        && self
                            .is_upload_already_committed(rel_dest, expected_bytes, &payload_hash)
                            .await?
                    {
                        info!(path = %rel_dest, "Confirmed that an earlier S3 PUT attempt already stored this object");
                        return Ok(());
                    }
                    if (is_retryable_s3_part_status(status)
                        || status == reqwest::StatusCode::CONFLICT)
                        && let Some(backoff) = budget.next_delay()
                    {
                        warn!(
                            path = %rel_dest,
                            status = %status,
                            attempt = budget.consecutive_attempts(),
                            backoff_ms = backoff.as_millis() as u64,
                            elapsed_outage_secs = budget.elapsed_in_stall(Instant::now()).as_secs(),
                            max_outage_secs = budget.max_outage().as_secs(),
                            "Transient S3 PUT status; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    if use_if_none_match
                        && !fallback_used
                        && matches!(
                            status,
                            reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::NOT_IMPLEMENTED
                        )
                    {
                        let err_body = resp.text().await.map_err(|e| {
                            StorageError::S3(format!("S3 PUT error body read failed: {e}"))
                        })?;
                        let err_code = extract_s3_xml_error_code(&err_body);
                        let conditional_unsupported = status
                            == reqwest::StatusCode::NOT_IMPLEMENTED
                            || matches!(
                                err_code.as_deref(),
                                Some(
                                    "NotImplemented"
                                        | "XNotImplemented"
                                        | "InvalidArgument"
                                        | "InvalidRequest"
                                )
                            );
                        if !conditional_unsupported {
                            check_s3_xml_error("S3 PUT", rel_dest, &err_body)?;
                            map_put_status(rel_dest, status)?;
                            return Err(StorageError::S3(format!("S3 PUT returned HTTP {status}")));
                        }
                        if self.file_size(rel_dest).await?.is_some() {
                            return Err(StorageError::AlreadyExists(rel_dest.to_string()));
                        }
                        use_if_none_match = false;
                        fallback_used = true;
                        continue;
                    }
                    return map_s3_status_response("S3 PUT", rel_dest, resp, true)
                        .await
                        .map(|_| ());
                }
                Err(err) => {
                    if is_retryable_s3_transport_error(&err)
                        && let Some(backoff) = budget.next_delay()
                    {
                        warn!(
                            path = %rel_dest,
                            error = %err,
                            attempt = budget.consecutive_attempts(),
                            backoff_ms = backoff.as_millis() as u64,
                            elapsed_outage_secs = budget.elapsed_in_stall(Instant::now()).as_secs(),
                            max_outage_secs = budget.max_outage().as_secs(),
                            "Transient S3 PUT transport error; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    return Err(StorageError::S3(format!(
                        "S3 PUT failed after {} attempts: {err}",
                        budget.consecutive_attempts() + 1
                    )));
                }
            }
        }
    }

    /// Aborts an incomplete multipart upload so that its parts do not keep costing storage (#27/#28).
    async fn abort_multipart_upload(&self, rel_dest: &str, uri: &str, upload_id: &str) {
        let query = format!("uploadId={}", rfc3986_percent_encode(upload_id));
        let url = self.full_url(uri, &query);
        let empty_hash = sha256_hex(b"");
        let mut last_error = String::new();
        for delay_secs in [0, 1, 5] {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            let headers = match build_sigv4_headers(
                "DELETE",
                uri,
                &query,
                &self.endpoint.host_header,
                &self.config.region,
                &self.config.access_key_id,
                self.config.secret_access_key.expose(),
                &empty_hash,
                &[],
                Utc::now(),
            ) {
                Ok(headers) => headers,
                Err(err) => {
                    last_error = err.to_string();
                    break;
                }
            };
            match self.http.delete(&url).headers(headers).send().await {
                // 404: the upload is already gone.
                Ok(resp)
                    if resp.status().is_success()
                        || resp.status() == reqwest::StatusCode::NOT_FOUND =>
                {
                    return;
                }
                Ok(resp) => last_error = format!("HTTP {}", resp.status()),
                Err(err) => last_error = err.to_string(),
            }
        }
        warn!(
            path = %rel_dest,
            upload_id = %upload_id,
            error = %last_error,
            "Could not abort the incomplete S3 multipart upload; its parts keep using storage. Next step: abort it in the S3 console or add a lifecycle rule for incomplete multipart uploads"
        );
    }

    async fn upload_file_multipart(
        &self,
        local_path: &Path,
        rel_dest: &str,
        file_len: u64,
        expected_sha256: Option<&str>,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError> {
        let effective_part_size =
            choose_adaptive_s3_part_size(file_len, self.part_size, self.using_default_part_size)?;
        let key = self.non_empty_object_key(rel_dest)?;
        let uri = self.canonical_object_uri(&key);
        let outage_policy = self.outage_policy();

        // Step 1: InitiateMultipartUpload (`POST ?uploads=`) with full wall-clock outage retry.
        let init_query = "uploads=";
        let init_url = self.full_url(&uri, init_query);
        let init_empty_hash = sha256_hex(b"");
        let init_resp = self
            .send_s3_with_outage_retry("S3 InitiateMultipartUpload", rel_dest, || {
                let now = Utc::now();
                let mut init_extra =
                    vec![("x-amz-checksum-algorithm".to_string(), "SHA256".to_string())];
                init_extra.extend(self.object_lock_headers(rel_dest, now));
                let init_headers = build_sigv4_headers(
                    "POST",
                    &uri,
                    init_query,
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &init_empty_hash,
                    &init_extra,
                    now,
                )?;
                Ok(self.http.post(&init_url).headers(init_headers))
            })
            .await?;
        check_s3_status("S3 InitiateMultipartUpload", rel_dest, init_resp.status())?;
        let init_xml = init_resp.text().await.map_err(|e| {
            StorageError::S3(format!("S3 InitiateMultipartUpload body read failed: {e}"))
        })?;
        check_s3_xml_error("S3 InitiateMultipartUpload", rel_dest, &init_xml)?;
        let upload_id = parse_single_xml_text(&init_xml, "UploadId")?.ok_or_else(|| {
            StorageError::S3("S3 InitiateMultipartUpload response missing <UploadId>".to_string())
        })?;

        // Step 2: Offload disk reads + per-part SHA-256 + full-stream SHA-256 onto a dedicated
        // blocking producer thread feeding a bounded channel so Tokio's async workers spend 0 ms
        // hashing multi-MiB buffers and keep all 6 HTTPS streams saturated continuously.
        let mut throttle = ProgressThrottle::new(on_progress, TransferDirection::Upload, file_len);
        let mut settled_bytes: u64 = 0;
        let upload_res: Result<u64, StorageError> = async {
            let mut part_rx = spawn_blocking_s3_part_producer(
                local_path.to_path_buf(),
                effective_part_size,
                rel_dest.to_string(),
            );
            let mut total_bytes: u64 = 0;
            let mut actual_full_sha: Option<String> = None;
            let mut completed_parts: Vec<(usize, String, String)> = Vec::new();
            let mut in_flight = FuturesUnordered::new();
            let mut first_err: Option<StorageError> = None;

            while let Some(msg) = part_rx.recv().await {
                match msg {
                    Err(err) => {
                        first_err = Some(err);
                        break;
                    }
                    Ok(PreparedS3PartMsg::Done {
                        total_bytes: produced_total,
                        full_sha256,
                    }) => {
                        total_bytes = produced_total;
                        actual_full_sha = Some(full_sha256);
                        break;
                    }
                    Ok(PreparedS3PartMsg::Part {
                        part_number,
                        bytes,
                        part_hex,
                        part_b64,
                    }) => {
                        let part_len = bytes.len() as u64;
                        let part_query = format!(
                            "partNumber={part_number}&uploadId={}",
                            rfc3986_percent_encode(&upload_id)
                        );
                        let part_url = self.full_url(&uri, &part_query);
                        let part_extra = vec![
                            (
                                "x-amz-sdk-checksum-algorithm".to_string(),
                                "SHA256".to_string(),
                            ),
                            ("x-amz-checksum-sha256".to_string(), part_b64.clone()),
                        ];
                        let http = self.http_upload.clone();
                        let uri_ref = uri.clone();
                        let host_header = self.endpoint.host_header.clone();
                        let region = self.config.region.clone();
                        let access_key_id = self.config.access_key_id.clone();
                        let secret_key = self.config.secret_access_key.clone();
                        let this_part_num = part_number;
                        // Convert `Vec<u8>` into a reusable `Bytes`-backed RequestBuilder once so
                        // outage retries clone in O(1) while re-signing fresh SigV4 timestamps.
                        let base_req = http
                            .put(&part_url)
                            .timeout(s3_upload_timeout(part_len))
                            .body(bytes);
                        in_flight.push(async move {
                            let mut part_budget = OutageBudget::new(outage_policy);
                            loop {
                                let part_headers = build_sigv4_headers(
                                    "PUT",
                                    &uri_ref,
                                    &part_query,
                                    &host_header,
                                    &region,
                                    &access_key_id,
                                    secret_key.expose(),
                                    &part_hex,
                                    &part_extra,
                                    Utc::now(),
                                )?;
                                let attempt_req = base_req
                                    .try_clone()
                                    .ok_or_else(|| {
                                        StorageError::S3(format!(
                                            "S3 UploadPart {this_part_num} request clone failed"
                                        ))
                                    })?
                                    .headers(part_headers);
                                match attempt_req.send().await {
                                    Ok(part_resp) => {
                                        let status = part_resp.status();
                                        if is_retryable_s3_part_status(status)
                                            && let Some(backoff) = part_budget.next_delay()
                                        {
                                            warn!(
                                                path = %rel_dest,
                                                part = this_part_num,
                                                status = %status,
                                                attempt = part_budget.consecutive_attempts(),
                                                backoff_ms = backoff.as_millis() as u64,
                                                elapsed_outage_secs = part_budget
                                                    .elapsed_in_stall(Instant::now())
                                                    .as_secs(),
                                                max_outage_secs =
                                                    part_budget.max_outage().as_secs(),
                                                "Transient S3 UploadPart status; retrying part"
                                            );
                                            tokio::time::sleep(backoff).await;
                                            continue;
                                        }
                                        let part_resp = map_s3_status_response(
                                            "S3 UploadPart",
                                            rel_dest,
                                            part_resp,
                                            true,
                                        )
                                        .await?;
                                        let etag = part_resp
                                            .headers()
                                            .get("etag")
                                            .and_then(|v| v.to_str().ok())
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                            .ok_or_else(|| {
                                                StorageError::S3(format!(
                                                    "S3 UploadPart {this_part_num} returned missing or empty ETag for '{rel_dest}'"
                                                ))
                                            })?
                                            .to_string();
                                        return Ok::<(usize, String, String, u64), StorageError>((
                                            this_part_num,
                                            etag,
                                            part_b64,
                                            part_len,
                                        ));
                                    }
                                    Err(err) => {
                                        if is_retryable_s3_transport_error(&err)
                                            && let Some(backoff) = part_budget.next_delay()
                                        {
                                            warn!(
                                                path = %rel_dest,
                                                part = this_part_num,
                                                error = %err,
                                                attempt = part_budget.consecutive_attempts(),
                                                backoff_ms = backoff.as_millis() as u64,
                                                elapsed_outage_secs = part_budget
                                                    .elapsed_in_stall(Instant::now())
                                                    .as_secs(),
                                                max_outage_secs =
                                                    part_budget.max_outage().as_secs(),
                                                "Transient S3 UploadPart transport error; retrying part"
                                            );
                                            tokio::time::sleep(backoff).await;
                                            continue;
                                        }
                                        return Err(StorageError::S3(format!(
                                            "S3 UploadPart {this_part_num} failed after {} attempts: {err}",
                                            part_budget.consecutive_attempts() + 1
                                        )));
                                    }
                                }
                            }
                        });
                        if in_flight.len() >= S3_MULTIPART_CONCURRENCY
                            && let Some(done) = in_flight.next().await
                        {
                            match done {
                                Ok((num, etag, b64, len)) => {
                                    completed_parts.push((num, etag, b64));
                                    settled_bytes = settled_bytes.saturating_add(len);
                                    throttle.on_bytes(settled_bytes);
                                }
                                Err(err) => {
                                    first_err = Some(err);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            drop(part_rx);

            let mut drain_timed_out = false;
            if first_err.is_some() {
                drain_timed_out = tokio::time::timeout(Duration::from_secs(30), async {
                    while in_flight.next().await.is_some() {}
                })
                .await
                .is_err();
            } else {
                while let Some(done) = in_flight.next().await {
                    match done {
                        Ok((num, etag, b64, len)) => {
                            completed_parts.push((num, etag, b64));
                            settled_bytes = settled_bytes.saturating_add(len);
                            throttle.on_bytes(settled_bytes);
                        }
                        Err(err) => {
                            first_err = Some(err);
                            drain_timed_out =
                                tokio::time::timeout(Duration::from_secs(30), async {
                                    while in_flight.next().await.is_some() {}
                                })
                                .await
                                .is_err();
                            break;
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                if drain_timed_out {
                    warn!(
                        path = %rel_dest,
                        upload_id = %upload_id,
                        "Timed out waiting for concurrent S3 UploadPart requests to settle before abort"
                    );
                }
                return Err(err);
            }
            // S3 requires `<Part>` entries in CompleteMultipartUpload to be sorted by ascending PartNumber.
            completed_parts.sort_by_key(|(num, _, _)| *num);

            let uploaded_full_sha = actual_full_sha.unwrap_or_default();
            if let Some(exp) = expected_sha256
                && !uploaded_full_sha.eq_ignore_ascii_case(exp)
            {
                return Err(StorageError::RemoteChecksumMismatch {
                    path: rel_dest.to_string(),
                    expected: exp.to_string(),
                    actual: uploaded_full_sha,
                });
            }

            // Step 3: CompleteMultipartUpload (`POST ?uploadId=...`) with full wall-clock outage
            // retries, legacy `If-None-Match: *` fallback (#31, #105, #120), AND post-drop `HEAD`
            // idempotency verification so an already-committed COMPLIANCE object is never aborted!
            let mut body_xml = String::from("<CompleteMultipartUpload>");
            for (num, etag, checksum) in &completed_parts {
                let clean_etag = xml_escape_text(etag);
                body_xml.push_str(&format!(
                    "<Part><PartNumber>{num}</PartNumber><ETag>{clean_etag}</ETag><ChecksumSHA256>{checksum}</ChecksumSHA256></Part>"
                ));
            }
            body_xml.push_str("</CompleteMultipartUpload>");
            let body_bytes = body_xml.into_bytes();
            let body_hash = sha256_hex(&body_bytes);

            let complete_query = format!("uploadId={}", rfc3986_percent_encode(&upload_id));
            let complete_url = self.full_url(&uri, &complete_query);
            let complete_base = self.http.post(&complete_url).body(body_bytes);
            let mut use_if_none_match = true;
            let mut fallback_used = false;
            let mut complete_budget = OutageBudget::new(outage_policy);
            let mut sent_complete_once = false;

            loop {
                let complete_extra: Vec<(String, String)> = if use_if_none_match {
                    vec![("if-none-match".to_string(), "*".to_string())]
                } else {
                    Vec::new()
                };
                let complete_headers = build_sigv4_headers(
                    "POST",
                    &uri,
                    &complete_query,
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &body_hash,
                    &complete_extra,
                    Utc::now(),
                )?;
                let req = complete_base
                    .try_clone()
                    .ok_or_else(|| {
                        StorageError::S3(format!(
                            "S3 CompleteMultipartUpload request clone failed for '{rel_dest}'"
                        ))
                    })?
                    .headers(complete_headers);
                let prev_sent = sent_complete_once;
                sent_complete_once = true;
                match req.send().await {
                    Ok(complete_resp) => {
                        let status = complete_resp.status();
                        if is_retryable_s3_part_status(status)
                            && let Some(backoff) = complete_budget.next_delay()
                        {
                            warn!(
                                path = %rel_dest,
                                status = %status,
                                attempt = complete_budget.consecutive_attempts(),
                                backoff_ms = backoff.as_millis() as u64,
                                elapsed_outage_secs =
                                    complete_budget.elapsed_in_stall(Instant::now()).as_secs(),
                                max_outage_secs = complete_budget.max_outage().as_secs(),
                                "Transient S3 CompleteMultipartUpload status; retrying"
                            );
                            tokio::time::sleep(backoff).await;
                            continue;
                        }
                        // If a prior completion actually succeeded on S3 before a dropped response,
                        // retry returns 404 NoSuchUpload or 412 (`If-None-Match`); cryptographically verify size + SHA-256
                        // against this upload's bytes before accepting (never trusting size alone).
                        if prev_sent
                            && matches!(
                                status,
                                reqwest::StatusCode::NOT_FOUND
                                    | reqwest::StatusCode::PRECONDITION_FAILED
                            )
                            && self
                                .is_upload_already_committed(
                                    rel_dest,
                                    total_bytes,
                                    &uploaded_full_sha,
                                )
                                .await?
                        {
                            info!(
                                path = %rel_dest,
                                total_bytes,
                                "Confirmed S3 CompleteMultipartUpload already committed matching SHA-256 object before previous response drop"
                            );
                            throttle.finish(total_bytes);
                            return Ok(total_bytes);
                        }
                        if use_if_none_match
                            && !fallback_used
                            && matches!(
                                status,
                                reqwest::StatusCode::BAD_REQUEST
                                    | reqwest::StatusCode::NOT_IMPLEMENTED
                            )
                        {
                            let err_body = complete_resp.text().await.map_err(|e| {
                                StorageError::S3(format!(
                                    "S3 CompleteMultipartUpload error body read failed: {e}"
                                ))
                            })?;
                            let err_code = extract_s3_xml_error_code(&err_body);
                            let conditional_unsupported = status
                                == reqwest::StatusCode::NOT_IMPLEMENTED
                                || matches!(
                                    err_code.as_deref(),
                                    Some(
                                        "NotImplemented"
                                            | "XNotImplemented"
                                            | "InvalidArgument"
                                            | "InvalidRequest"
                                    )
                                );
                            if !conditional_unsupported {
                                check_s3_xml_error("S3 CompleteMultipartUpload", rel_dest, &err_body)?;
                                check_s3_status("S3 CompleteMultipartUpload", rel_dest, status)?;
                                return Err(StorageError::S3(format!(
                                    "S3 CompleteMultipartUpload returned HTTP {status}"
                                )));
                            }
                            if self.file_size(rel_dest).await?.is_some() {
                                return Err(StorageError::AlreadyExists(rel_dest.to_string()));
                            }
                            use_if_none_match = false;
                            fallback_used = true;
                            continue;
                        }
                        let final_resp = map_s3_status_response(
                            "S3 CompleteMultipartUpload",
                            rel_dest,
                            complete_resp,
                            true,
                        )
                        .await?;
                        // S3 may return HTTP 200 OK with an XML `<Error>` payload on CompleteMultipartUpload (#120)!
                        let complete_xml = match final_resp.text().await {
                            Ok(xml) => xml,
                            // S3 answers 200 before it is done and may already have stored the
                            // object. Asking again tells: 404/412 leads to the check above.
                            Err(err) => {
                                if let Some(backoff) = complete_budget.next_delay() {
                                    warn!(
                                        path = %rel_dest,
                                        error = %err,
                                        attempt = complete_budget.consecutive_attempts(),
                                        backoff_ms = backoff.as_millis() as u64,
                                        "S3 CompleteMultipartUpload answer was cut off; retrying"
                                    );
                                    tokio::time::sleep(backoff).await;
                                    continue;
                                }
                                if self
                                    .is_upload_already_committed(
                                        rel_dest,
                                        total_bytes,
                                        &uploaded_full_sha,
                                    )
                                    .await
                                    .unwrap_or(false)
                                {
                                    info!(
                                        path = %rel_dest,
                                        total_bytes,
                                        "Confirmed S3 object already committed with matching SHA-256 after a cut-off CompleteMultipartUpload answer"
                                    );
                                    throttle.finish(total_bytes);
                                    return Ok(total_bytes);
                                }
                                return Err(StorageError::S3(format!(
                                    "S3 CompleteMultipartUpload body read failed: {err}"
                                )));
                            }
                        };
                        if matches!(
                            extract_s3_xml_error_code(&complete_xml).as_deref(),
                            Some("InternalError" | "SlowDown" | "ServiceUnavailable")
                        ) && let Some(backoff) = complete_budget.next_delay()
                        {
                            warn!(
                                path = %rel_dest,
                                attempt = complete_budget.consecutive_attempts(),
                                backoff_ms = backoff.as_millis() as u64,
                                "Transient S3 HTTP 200 XML error on CompleteMultipartUpload; retrying"
                            );
                            tokio::time::sleep(backoff).await;
                            continue;
                        }
                        verify_s3_success_result(
                            "S3 CompleteMultipartUpload",
                            rel_dest,
                            &complete_xml,
                            "CompleteMultipartUploadResult",
                        )?;
                        throttle.finish(total_bytes);
                        return Ok(total_bytes);
                    }
                    Err(err) => {
                        let retryable = is_retryable_s3_transport_error(&err);
                        if retryable
                            && let Some(backoff) = complete_budget.next_delay()
                        {
                            warn!(
                                path = %rel_dest,
                                error = %err,
                                attempt = complete_budget.consecutive_attempts(),
                                backoff_ms = backoff.as_millis() as u64,
                                elapsed_outage_secs =
                                    complete_budget.elapsed_in_stall(Instant::now()).as_secs(),
                                max_outage_secs = complete_budget.max_outage().as_secs(),
                                "Transient S3 CompleteMultipartUpload transport error; retrying"
                            );
                            tokio::time::sleep(backoff).await;
                            continue;
                        }
                        // Before returning failure or aborting on a retryable transport drop,
                        // cryptographically verify whether an earlier Complete attempt already
                        // committed this exact upload's bytes (matching size + full SHA-256).
                        if retryable
                            && self
                                .is_upload_already_committed(
                                    rel_dest,
                                    total_bytes,
                                    &uploaded_full_sha,
                                )
                                .await
                                .unwrap_or(false)
                        {
                            info!(
                                path = %rel_dest,
                                total_bytes,
                                "Confirmed S3 object already committed with matching SHA-256 after CompleteMultipartUpload transport error"
                            );
                            throttle.finish(total_bytes);
                            return Ok(total_bytes);
                        }
                        return Err(StorageError::S3(format!(
                            "S3 CompleteMultipartUpload failed after {} attempts: {err}",
                            complete_budget.consecutive_attempts() + 1
                        )));
                    }
                }
            }
        }
        .await;

        if let Err(err) = upload_res {
            self.abort_multipart_upload(rel_dest, &uri, &upload_id)
                .await;
            return Err(err);
        }

        upload_res
    }
}

enum PreparedS3PartMsg {
    Part {
        part_number: usize,
        bytes: Vec<u8>,
        part_hex: String,
        part_b64: String,
    },
    Done {
        total_bytes: u64,
        full_sha256: String,
    },
}

/// Dedicated blocking producer reading the archive sequentially in `effective_part_size` blocks,
/// computing both per-part SHA-256 and full-stream SHA-256 off Tokio's async worker pool.
fn spawn_blocking_s3_part_producer(
    local_path: PathBuf,
    effective_part_size: usize,
    rel_dest: String,
) -> tokio::sync::mpsc::Receiver<Result<PreparedS3PartMsg, StorageError>> {
    let (tx, rx) = tokio::sync::mpsc::channel(S3_PART_PREFETCH_CHANNEL_CAPACITY);
    tokio::task::spawn_blocking(move || {
        let mut file = match std::fs::File::open(&local_path) {
            Ok(f) => f,
            Err(err) => {
                let _ = tx.blocking_send(Err(StorageError::Io(err)));
                return;
            }
        };
        let mut full_hasher = Sha256::new();
        let mut part_number: usize = 0;
        let mut total_bytes: u64 = 0;
        loop {
            let mut part_bytes = vec![0u8; effective_part_size];
            let mut filled = 0usize;
            while filled < part_bytes.len() {
                match file.read(&mut part_bytes[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        let _ = tx.blocking_send(Err(StorageError::Io(err)));
                        return;
                    }
                }
            }
            if filled == 0 {
                break;
            }
            part_bytes.truncate(filled);
            part_number += 1;
            if (part_number as u64) > MAX_S3_MULTIPART_PARTS {
                let _ = tx.blocking_send(Err(StorageError::S3(format!(
                    "S3 multipart upload exceeded {MAX_S3_MULTIPART_PARTS} parts for '{rel_dest}'"
                ))));
                return;
            }
            total_bytes = total_bytes.saturating_add(filled as u64);
            full_hasher.update(&part_bytes);
            let (part_hex, part_b64) = sha256_hex_and_base64(&part_bytes);
            if tx
                .blocking_send(Ok(PreparedS3PartMsg::Part {
                    part_number,
                    bytes: part_bytes,
                    part_hex,
                    part_b64,
                }))
                .is_err()
            {
                return;
            }
        }
        let _ = tx.blocking_send(Ok(PreparedS3PartMsg::Done {
            total_bytes,
            full_sha256: hex::encode(full_hasher.finalize()),
        }));
    });
    rx
}

fn check_s3_head_status(path: &str, status: reqwest::StatusCode) -> Result<(), StorageError> {
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(StorageError::NotFound(path.to_string()));
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        // S3 Object Lock never blocks HEAD; a 403 on HEAD indicates IAM/credential/clock failure
        // and must NOT be classified as `AccessDenied` (which active WORM probes treat as locked, #61).
        return Err(StorageError::S3(
            "S3 HEAD returned 403 Forbidden (IAM policy, credentials, or clock skew)".to_string(),
        ));
    }
    if !status.is_success() {
        return Err(StorageError::S3(format!("S3 HEAD returned HTTP {status}")));
    }
    Ok(())
}

fn classify_s3_403_body(op: &str, path: &str, xml_body: &str) -> StorageError {
    match extract_s3_xml_error_code(xml_body).as_deref() {
        None | Some("AccessDenied") => StorageError::AccessDenied {
            path: path.to_string(),
            detail: format!("{op} returned 403 Forbidden (Object Lock / IAM policy)"),
        },
        Some(other) => StorageError::S3(format!("{op} returned 403 {other}")),
    }
}

async fn map_s3_status_response(
    op: &str,
    path: &str,
    resp: reqwest::Response,
    is_put: bool,
) -> Result<reqwest::Response, StorageError> {
    let status = resp.status();
    if status == reqwest::StatusCode::FORBIDDEN {
        let body = resp.text().await.unwrap_or_default();
        return Err(classify_s3_403_body(op, path, &body));
    }
    if is_put {
        map_put_status(path, status)?;
    } else {
        check_s3_status(op, path, status)?;
    }
    Ok(resp)
}

fn check_s3_status(op: &str, path: &str, status: reqwest::StatusCode) -> Result<(), StorageError> {
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(StorageError::AccessDenied {
            path: path.to_string(),
            detail: format!("{op} returned 403 Forbidden (Object Lock / IAM policy)"),
        });
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(StorageError::NotFound(path.to_string()));
    }
    if !status.is_success() {
        return Err(StorageError::S3(format!("{op} returned HTTP {status}")));
    }
    Ok(())
}

/// Returns `true` when an error message along a `reqwest::Error` source chain indicates a
/// permanent TLS/PKI configuration failure (untrusted CA, expired certificate, hostname mismatch)
/// that must fail fast instead of consuming the multi-minute outage retry budget.
pub(crate) fn is_permanent_s3_tls_error_text(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("unknown issuer")
        || lower.contains("notvalidforname")
        || lower.contains("invalid peer")
        || lower.contains("self signed")
        || lower.contains("self-signed")
        || lower.contains("badsignature")
        || lower.contains("bad signature")
        || lower.contains("untrusted")
        || lower.contains("ca cert")
        || lower.contains("invalid dns name")
}

/// Returns `true` when a `reqwest::Error` represents a transient transport/network failure
/// eligible for outage retries (excludes permanent builder, redirect, and TLS certificate errors).
fn is_retryable_s3_transport_error(err: &reqwest::Error) -> bool {
    if err.is_builder() || err.is_redirect() {
        return false;
    }
    if is_permanent_s3_tls_error_text(&err.to_string()) {
        return false;
    }
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        if is_permanent_s3_tls_error_text(&cause.to_string()) {
            return false;
        }
        source = cause.source();
    }
    true
}

fn is_retryable_s3_part_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::GATEWAY_TIMEOUT
            | reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::REQUEST_TIMEOUT
    )
}

fn choose_adaptive_s3_part_size(
    file_len: u64,
    configured_part_size: usize,
    using_default_part_size: bool,
) -> Result<usize, StorageError> {
    let base = if using_default_part_size && file_len >= S3_LARGE_ARCHIVE_ADAPTIVE_THRESHOLD_BYTES {
        configured_part_size.max(S3_LARGE_ARCHIVE_PART_BYTES)
    } else {
        configured_part_size
    };
    compute_effective_part_size(file_len, base)
}

/// Scales the multipart part size dynamically for archives above `10_000 * configured_part_size`
/// (up to S3's 5 GiB part / 5 TiB object limits, #120).
pub fn compute_effective_part_size(
    file_len: u64,
    configured_part_size: usize,
) -> Result<usize, StorageError> {
    if file_len > MAX_S3_OBJECT_BYTES {
        return Err(StorageError::S3(format!(
            "file size ({file_len} B) exceeds S3 5 TiB object limit"
        )));
    }
    let base = configured_part_size.max(1) as u64;
    let min_for_limit = file_len.div_ceil(MAX_S3_MULTIPART_PARTS);
    let chosen = base.max(min_for_limit);
    if chosen > MAX_S3_PART_BYTES {
        return Err(StorageError::S3(format!(
            "required S3 part size ({chosen} B) exceeds 5 GiB S3 part limit"
        )));
    }
    usize::try_from(chosen).map_err(|_| {
        StorageError::S3(format!(
            "required S3 part size ({chosen} B) exceeds addressable memory"
        ))
    })
}

fn map_put_status(rel_dest: &str, status: reqwest::StatusCode) -> Result<(), StorageError> {
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(StorageError::AccessDenied {
            path: rel_dest.to_string(),
            detail: "S3 returned 403 Forbidden (Object Lock / IAM policy)".to_string(),
        });
    }
    if status == reqwest::StatusCode::PRECONDITION_FAILED {
        return Err(StorageError::AlreadyExists(rel_dest.to_string()));
    }
    // Two uploads at the same moment. Whether either was stored is open.
    if status == reqwest::StatusCode::CONFLICT {
        return Err(StorageError::S3(format!(
            "S3 PUT of '{rel_dest}' collided with another request (HTTP {status}). Next step: Run the backup or upload again"
        )));
    }
    if !status.is_success() {
        return Err(StorageError::S3(format!("S3 PUT returned HTTP {status}")));
    }
    Ok(())
}

#[async_trait]
impl StorageBackend for S3ObjectLockBackend {
    async fn ensure_dir(&self, _rel_dir: &str) -> Result<(), StorageError> {
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let base = self.object_key(rel_dir)?;
        let prefix = if base.is_empty() {
            String::new()
        } else {
            format!("{base}/")
        };
        let uri = self.canonical_bucket_uri();
        let empty_hash = sha256_hex(b"");

        let mut all_entries = Vec::new();
        let mut continuation: Option<String> = None;
        let mut exhausted_without_completion = true;

        for _ in 0..MAX_LIST_PAGES {
            let mut params: Vec<(&str, &str)> = Vec::with_capacity(4);
            if let Some(ref tok) = continuation {
                params.push(("continuation-token", tok.as_str()));
            }
            params.push(("delimiter", "/"));
            params.push(("list-type", "2"));
            if !prefix.is_empty() {
                params.push(("prefix", prefix.as_str()));
            }
            params.sort_by(|a, b| a.0.cmp(b.0));

            let canonical_query = params
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        rfc3986_percent_encode(k),
                        rfc3986_percent_encode(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");

            let url = self.full_url(&uri, &canonical_query);
            let (status, xml) = self
                .send_s3_and_read_text("S3 ListObjectsV2", rel_dir, || {
                    let headers = build_sigv4_headers(
                        "GET",
                        &uri,
                        &canonical_query,
                        &self.endpoint.host_header,
                        &self.config.region,
                        &self.config.access_key_id,
                        self.config.secret_access_key.expose(),
                        &empty_hash,
                        &[],
                        Utc::now(),
                    )?;
                    Ok(self.http.get(&url).headers(headers))
                })
                .await?;

            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(StorageError::NotFound(format!(
                    "S3 bucket or prefix not found: '{}'",
                    self.config.bucket
                )));
            }
            check_s3_status("S3 ListObjectsV2", rel_dir, status)?;
            let page = parse_list_objects_v2_xml(&xml, &prefix)?;
            all_entries.extend(page.entries);

            match page.next_continuation_token {
                Some(next) if !next.is_empty() => continuation = Some(next),
                _ => {
                    exhausted_without_completion = false;
                    break;
                }
            }
        }

        if exhausted_without_completion {
            return Err(StorageError::S3(format!(
                "S3 ListObjectsV2 response remained truncated after {MAX_LIST_PAGES} pages"
            )));
        }

        all_entries.sort_by(|a, b| a.name.cmp(&b.name));
        all_entries.dedup_by(|a, b| a.name == b.name && a.is_dir == b.is_dir);
        Ok(all_entries)
    }

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError> {
        self.write_file_from_local_checked(local_path, rel_dest, None)
            .await
    }

    async fn write_file_from_local_checked(
        &self,
        local_path: &Path,
        rel_dest: &str,
        expected_sha256: Option<&str>,
    ) -> Result<u64, StorageError> {
        self.write_file_from_local_with_progress(local_path, rel_dest, expected_sha256, None)
            .await
    }

    async fn write_file_from_local_with_progress(
        &self,
        local_path: &Path,
        rel_dest: &str,
        expected_sha256: Option<&str>,
        on_progress: Option<TransferProgressCallback>,
    ) -> Result<u64, StorageError> {
        let meta = tokio::fs::metadata(local_path).await?;
        let file_len = meta.len();
        if file_len > self.part_size as u64 {
            return self
                .upload_file_multipart(local_path, rel_dest, file_len, expected_sha256, on_progress)
                .await;
        }
        let mut throttle = ProgressThrottle::new(on_progress, TransferDirection::Upload, file_len);
        let data = tokio::fs::read(local_path).await?;
        let len = data.len() as u64;
        self.put_object_with_mode(rel_dest, data, true, expected_sha256)
            .await?;
        throttle.finish(len);
        Ok(len)
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        self.put_object_with_mode(rel_dest, data.to_vec(), true, None)
            .await
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        let key = self.non_empty_object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        let mut budget = self.outage_budget();
        loop {
            let resp = self
                .send_s3_with_outage_retry("S3 GET", rel_path, || {
                    let headers = build_sigv4_headers(
                        "GET",
                        &uri,
                        "",
                        &self.endpoint.host_header,
                        &self.config.region,
                        &self.config.access_key_id,
                        self.config.secret_access_key.expose(),
                        &empty_hash,
                        &[],
                        Utc::now(),
                    )?;
                    Ok(self.http.get(&url).headers(headers))
                })
                .await?;
            check_s3_status("S3 GET", rel_path, resp.status())?;
            match resp.bytes().await {
                Ok(b) => return Ok(Vec::from(b)),
                Err(err) => {
                    if let Some(backoff) = budget.next_delay() {
                        warn!(
                            path = %rel_path,
                            error = %err,
                            backoff_ms = backoff.as_millis() as u64,
                            "Transient S3 GET body read error; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    return Err(StorageError::S3(format!("S3 body read failed: {err}")));
                }
            }
        }
    }

    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let key = self.non_empty_object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        let mut budget = self.outage_budget();
        loop {
            let mut resp = self
                .send_s3_with_outage_retry("S3 GET", rel_path, || {
                    let headers = build_sigv4_headers(
                        "GET",
                        &uri,
                        "",
                        &self.endpoint.host_header,
                        &self.config.region,
                        &self.config.access_key_id,
                        self.config.secret_access_key.expose(),
                        &empty_hash,
                        &[],
                        Utc::now(),
                    )?;
                    Ok(self.http.get(&url).headers(headers))
                })
                .await?;
            check_s3_status("S3 GET", rel_path, resp.status())?;
            if let Some(cl) = resp
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                && cl > max_bytes as u64
            {
                return Err(StorageError::RemoteManifestInvalid {
                    path: rel_path.to_string(),
                    detail: format!(
                        "remote object size ({cl} B) exceeds {max_bytes} byte safety limit"
                    ),
                });
            }
            let mut out = Vec::new();
            let mut stream_err: Option<reqwest::Error> = None;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if out.len().saturating_add(chunk.len()) > max_bytes {
                            return Err(StorageError::RemoteManifestInvalid {
                                path: rel_path.to_string(),
                                detail: format!(
                                    "remote object exceeded {max_bytes} byte safety limit"
                                ),
                            });
                        }
                        out.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(err) => {
                        stream_err = Some(err);
                        break;
                    }
                }
            }
            match stream_err {
                None => return Ok(out),
                Some(err) => {
                    if let Some(backoff) = budget.next_delay() {
                        warn!(
                            path = %rel_path,
                            error = %err,
                            backoff_ms = backoff.as_millis() as u64,
                            "Transient S3 capped GET stream error; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    return Err(StorageError::S3(format!("S3 stream read failed: {err}")));
                }
            }
        }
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
        let key = self.non_empty_object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_dest = temp_download_path(local_dest);
        let dl_res: Result<u64, StorageError> = async {
            let raw_writer = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            let mut writer = tokio::io::BufWriter::with_capacity(256 * 1024, raw_writer);
            let mut total: u64 = 0;
            let mut expected_total: Option<u64> = None;
            let mut throttle: Option<ProgressThrottle> = None;
            let mut on_progress_slot = on_progress;
            let mut budget = self.outage_budget();

            loop {
                let resume_offset = total;
                let extra: Vec<(String, String)> = if resume_offset > 0 {
                    vec![("range".to_string(), format!("bytes={resume_offset}-"))]
                } else {
                    Vec::new()
                };
                let mut resp = self
                    .send_s3_with_outage_retry("S3 GET", rel_path, || {
                        let headers = build_sigv4_headers(
                            "GET",
                            &uri,
                            "",
                            &self.endpoint.host_header,
                            &self.config.region,
                            &self.config.access_key_id,
                            self.config.secret_access_key.expose(),
                            &empty_hash,
                            &extra,
                            Utc::now(),
                        )?;
                        Ok(self.http.get(&url).headers(headers))
                    })
                    .await?;
                let status = resp.status();
                if resume_offset > 0
                    && status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
                    && expected_total.is_some_and(|exp| resume_offset >= exp)
                {
                    break;
                }
                check_s3_status("S3 GET", rel_path, status)?;
                if expected_total.is_none() {
                    let cl = resp
                        .headers()
                        .get(CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());
                    expected_total = cl.map(|n| n.saturating_add(resume_offset));
                }
                if throttle.is_none() {
                    throttle = Some(ProgressThrottle::new(
                        on_progress_slot.take(),
                        TransferDirection::Download,
                        expected_total.unwrap_or(0),
                    ));
                }
                // If a legacy server ignored `Range` and returned `200 OK`, skip already-written bytes.
                let mut skip_bytes = if resume_offset > 0 && status == reqwest::StatusCode::OK {
                    resume_offset
                } else {
                    0
                };
                let before_attempt = total;
                let mut stream_err: Option<String> = None;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            let slice = if skip_bytes > 0 {
                                let drop_n = usize::try_from(skip_bytes.min(chunk.len() as u64))
                                    .unwrap_or(chunk.len());
                                skip_bytes -= drop_n as u64;
                                &chunk[drop_n..]
                            } else {
                                &chunk[..]
                            };
                            if !slice.is_empty() {
                                writer.write_all(slice).await?;
                                total = total.saturating_add(slice.len() as u64);
                                if let Some(ref mut t) = throttle {
                                    t.on_bytes(total);
                                }
                            }
                        }
                        Ok(None) => {
                            if let Some(exp) = expected_total
                                && total < exp
                            {
                                stream_err = Some(format!(
                                    "premature S3 download EOF at {total}/{exp} bytes"
                                ));
                            }
                            break;
                        }
                        Err(err) => {
                            stream_err = Some(format!("S3 stream read failed: {err}"));
                            break;
                        }
                    }
                }
                if total > before_attempt {
                    budget.record_progress();
                }
                match stream_err {
                    None => break,
                    Some(msg) => {
                        if let Some(backoff) = budget.next_delay() {
                            warn!(
                                path = %rel_path,
                                resume_offset = total,
                                backoff_ms = backoff.as_millis() as u64,
                                error = %msg,
                                "Transient S3 download interruption; resuming via HTTP Range"
                            );
                            tokio::time::sleep(backoff).await;
                            continue;
                        }
                        return Err(StorageError::S3(msg));
                    }
                }
            }
            writer.flush().await?;
            let raw_writer = writer.into_inner();
            raw_writer.sync_all().await?;
            drop(raw_writer);
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            if let Some(ref mut t) = throttle {
                t.finish(total);
            }
            Ok(total)
        }
        .await;
        if dl_res.is_err() {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
        }
        dl_res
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
        let key = self.non_empty_object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut expected_total: Option<u64> = None;
        let mut throttle: Option<ProgressThrottle> = None;
        let mut on_progress_slot = on_progress;
        let mut budget = self.outage_budget();

        loop {
            let resume_offset = total;
            let extra: Vec<(String, String)> = if resume_offset > 0 {
                vec![("range".to_string(), format!("bytes={resume_offset}-"))]
            } else {
                Vec::new()
            };
            let mut resp = self
                .send_s3_with_outage_retry("S3 GET", rel_path, || {
                    let headers = build_sigv4_headers(
                        "GET",
                        &uri,
                        "",
                        &self.endpoint.host_header,
                        &self.config.region,
                        &self.config.access_key_id,
                        self.config.secret_access_key.expose(),
                        &empty_hash,
                        &extra,
                        Utc::now(),
                    )?;
                    Ok(self.http.get(&url).headers(headers))
                })
                .await?;
            let status = resp.status();
            if resume_offset > 0
                && status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
                && expected_total.is_some_and(|exp| resume_offset >= exp)
            {
                break;
            }
            check_s3_status("S3 GET", rel_path, status)?;
            if expected_total.is_none() {
                let cl = resp
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok());
                expected_total = cl.map(|n| n.saturating_add(resume_offset));
            }
            if throttle.is_none() {
                throttle = Some(ProgressThrottle::new(
                    on_progress_slot.take(),
                    TransferDirection::VerifyRead,
                    expected_total.unwrap_or(0),
                ));
            }
            let mut skip_bytes = if resume_offset > 0 && status == reqwest::StatusCode::OK {
                resume_offset
            } else {
                0
            };
            let before_attempt = total;
            let mut stream_err: Option<String> = None;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        let slice = if skip_bytes > 0 {
                            let drop_n = usize::try_from(skip_bytes.min(chunk.len() as u64))
                                .unwrap_or(chunk.len());
                            skip_bytes -= drop_n as u64;
                            &chunk[drop_n..]
                        } else {
                            &chunk[..]
                        };
                        if !slice.is_empty() {
                            hasher.update(slice);
                            total = total.saturating_add(slice.len() as u64);
                            if let Some(ref mut t) = throttle {
                                t.on_bytes(total);
                            }
                        }
                    }
                    Ok(None) => {
                        if let Some(exp) = expected_total
                            && total < exp
                        {
                            stream_err =
                                Some(format!("premature S3 verify EOF at {total}/{exp} bytes"));
                        }
                        break;
                    }
                    Err(err) => {
                        stream_err = Some(format!("S3 stream read failed: {err}"));
                        break;
                    }
                }
            }
            if total > before_attempt {
                budget.record_progress();
            }
            match stream_err {
                None => break,
                Some(msg) => {
                    if let Some(backoff) = budget.next_delay() {
                        warn!(
                            path = %rel_path,
                            resume_offset = total,
                            backoff_ms = backoff.as_millis() as u64,
                            error = %msg,
                            "Transient S3 verify-read interruption; resuming via HTTP Range"
                        );
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    return Err(StorageError::S3(msg));
                }
            }
        }
        if let Some(ref mut t) = throttle {
            t.finish(total);
        }
        Ok((hex::encode(hasher.finalize()), total))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let norm_rel = normalize_rel_path(rel_path)?;
        if norm_rel.is_empty() {
            return Ok(None);
        }
        let norm_prefix = normalize_rel_path(&self.config.prefix)?;
        let key = join_rel(&norm_prefix, &norm_rel);
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        let resp = self
            .send_s3_with_outage_retry("S3 HEAD", rel_path, || {
                let headers = build_sigv4_headers(
                    "HEAD",
                    &uri,
                    "",
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &empty_hash,
                    &[],
                    Utc::now(),
                )?;
                Ok(self.http.head(&url).headers(headers))
            })
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        check_s3_head_status(rel_path, resp.status())?;
        let size = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                StorageError::S3(format!(
                    "S3 HEAD returned 200 OK without valid Content-Length header for '{rel_path}'"
                ))
            })?;
        Ok(Some(size))
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        let from_key = self.non_empty_object_key(from_rel)?;
        let to_key = self.non_empty_object_key(to_rel)?;
        // Server-side CopyObject avoids downloading multi-GB objects into client RAM (#27),
        // but S3 CopyObject is capped at 5 GiB and can signal errors inside HTTP 200 XML (#120).
        let Some(src_size) = self.file_size(from_rel).await? else {
            return Err(StorageError::NotFound(from_rel.to_string()));
        };
        if src_size > MAX_S3_COPY_OBJECT_BYTES {
            return Err(StorageError::S3(format!(
                "S3 CopyObject source '{from_rel}' ({src_size} B) exceeds 5 GiB single-copy limit"
            )));
        }
        if self.file_size(to_rel).await?.is_some() {
            return Err(StorageError::AlreadyExists(to_rel.to_string()));
        }
        let to_uri = self.canonical_object_uri(&to_key);
        let url = self.full_url(&to_uri, "");
        let copy_source = format!(
            "/{}/{}",
            self.encoded_bucket,
            rfc3986_percent_encode_path(&from_key)
        );
        let now = Utc::now();
        let mut extra = vec![
            ("x-amz-copy-source".to_string(), copy_source),
            ("if-none-match".to_string(), "*".to_string()),
        ];
        extra.extend(self.object_lock_headers(to_rel, now));
        let headers = build_sigv4_headers(
            "PUT",
            &to_uri,
            "",
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &extra,
            now,
        )?;
        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::S3(format!("S3 CopyObject failed: {e}")))?;
        let resp = map_s3_status_response("S3 CopyObject", to_rel, resp, true).await?;
        // MUST verify HTTP 200 XML contains `<CopyObjectResult><ETag>...</ETag>` and NO `<Error>`
        // BEFORE deleting source versions (#120)!
        let copy_xml = resp
            .text()
            .await
            .map_err(|e| StorageError::S3(format!("S3 CopyObject body read failed: {e}")))?;
        verify_s3_success_result("S3 CopyObject", to_rel, &copy_xml, "CopyObjectResult")?;
        if let Err(err) = self.delete_all_versions(from_rel).await {
            warn!(path = %from_rel, error = %err, "Failed to purge source versions after S3 copy");
        }
        Ok(())
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        // Propagate NotFound and transport errors so active WORM probes never silently create new
        // WORM-locked objects when testing missing paths (#120). Refuse BOTH COMPLIANCE and active
        // GOVERNANCE locks so probing GOVERNANCE never creates a second locked version v2 (#31).
        let lock = self.verify_object_lock(rel_path).await?;
        if lock.level != WormProtectionLevel::Standard {
            let mode_label = match lock.mode {
                Some(S3ObjectLockMode::Compliance) => "COMPLIANCE",
                Some(S3ObjectLockMode::Governance) => "GOVERNANCE",
                None => "Object Lock",
            };
            return Err(StorageError::AccessDenied {
                path: rel_path.to_string(),
                detail: format!(
                    "S3 Object Lock {mode_label} protects existing version from overwrite"
                ),
            });
        }
        self.put_object_with_mode(rel_path, data.to_vec(), false, None)
            .await
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let key = self.non_empty_object_key(rel_path)?;
        // On versioned buckets, include exact `versionId` so Object Lock returns 403 instead of adding a 204 delete marker (#28).
        let version_id = self.head_version_id(&key).await?;
        self.delete_key_version(rel_path, &key, version_id.as_deref())
            .await
    }

    async fn delete_all_versions(&self, rel_path: &str) -> Result<usize, StorageError> {
        let key = self.non_empty_object_key(rel_path)?;
        match self.list_object_versions(rel_path).await {
            Ok(versions) if !versions.is_empty() => {
                let mut removed = 0;
                // Delete oldest-first (`ListObjectVersions` returns newest-first) so a WORM-locked
                // older version returns 403 before any newer unlocked version is deleted (#31).
                for v in versions.into_iter().rev() {
                    self.delete_key_version(rel_path, &key, Some(&v.version_id))
                        .await?;
                    removed += 1;
                }
                Ok(removed)
            }
            Ok(_) | Err(StorageError::NotFound(_)) => {
                self.delete_file(rel_path).await?;
                Ok(1)
            }
            Err(err) => Err(err),
        }
    }

    fn supports_atomic_direct_put(&self) -> bool {
        true
    }

    fn supports_server_side_sha256(&self) -> bool {
        true
    }

    async fn verify_artifact_protection(
        &self,
        rel_path: &str,
    ) -> Result<Option<WormProtectionLevel>, StorageError> {
        let status = self.verify_object_lock(rel_path).await?;
        Ok(Some(status.level))
    }

    async fn verify_artifact_lock_status(
        &self,
        rel_path: &str,
    ) -> Result<Option<ArtifactWormStatus>, StorageError> {
        let status = self.verify_object_lock(rel_path).await?;
        Ok(Some(ArtifactWormStatus {
            level: status.level,
            retain_until_utc: status.retain_until_utc,
            compliance_mode: status.mode == Some(S3ObjectLockMode::Compliance),
        }))
    }
}

#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[must_use]
pub fn sha256_hex_and_base64(data: &[u8]) -> (String, String) {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    (hex::encode(digest), BASE64_STANDARD.encode(digest))
}

/// Pure, deterministic AWS Signature Version 4 header signer for S3-compatible Object Lock APIs.
#[allow(clippy::too_many_arguments)]
pub fn build_sigv4_headers(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    payload_sha256_hex: &str,
    extra_headers: &[(String, String)],
    now_utc: DateTime<Utc>,
) -> Result<HeaderMap, StorageError> {
    let amz_date = now_utc.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now_utc.format("%Y%m%d").to_string();

    // BTreeMap deduplicates and lexicographically sorts header keys so `signed_headers` & `HeaderMap` never desync (#43).
    let mut all: BTreeMap<String, String> = BTreeMap::new();
    all.insert("host".to_string(), host.to_string());
    all.insert(
        "x-amz-content-sha256".to_string(),
        payload_sha256_hex.to_string(),
    );
    all.insert("x-amz-date".to_string(), amz_date.clone());
    for (k, v) in extra_headers {
        all.insert(k.to_ascii_lowercase(), v.trim().to_string());
    }

    let canonical_headers: String = all.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = all.keys().map(String::as_str).collect::<Vec<_>>().join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let mut aws4_secret = Zeroizing::new(Vec::with_capacity(4 + secret_access_key.len()));
    aws4_secret.extend_from_slice(b"AWS4");
    aws4_secret.extend_from_slice(secret_access_key.as_bytes());

    let k_date = Zeroizing::new(hmac_sha256(&aws4_secret, date_stamp.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256(&k_date, region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256(&k_region, b"s3")?);
    let k_signing = Zeroizing::new(hmac_sha256(&k_service, b"aws4_request")?);
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let auth_value = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut map = HeaderMap::new();
    map.insert(
        HOST,
        HeaderValue::from_str(host).map_err(|e| StorageError::InvalidPath(e.to_string()))?,
    );
    map.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auth_value).map_err(|e| StorageError::InvalidPath(e.to_string()))?,
    );
    for (k, v) in &all {
        if k == "host" {
            continue;
        }
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| StorageError::InvalidPath(e.to_string()))?;
        let val = HeaderValue::from_str(v).map_err(|e| StorageError::InvalidPath(e.to_string()))?;
        map.insert(name, val);
    }

    Ok(map)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, StorageError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| StorageError::S3(format!("HMAC error: {e}")))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Parsed page from an S3 `ListObjectsV2` XML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsPage {
    pub entries: Vec<RemoteEntry>,
    pub next_continuation_token: Option<String>,
}

/// RFC 3986 percent-encoding required by AWS Signature Version 4 query parameters & segments.
#[must_use]
pub fn rfc3986_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Percent-encodes each `/` segment of an S3 object key while preserving `/` separators (#43).
#[must_use]
pub fn rfc3986_percent_encode_path(path: &str) -> String {
    path.split('/')
        .map(rfc3986_percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn xml_escape_text(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn extract_s3_xml_error_code(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut saw_root = false;
    let mut in_error = false;
    let mut in_code = false;
    let mut text_buf = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                if !saw_root {
                    saw_root = true;
                    in_error = local.as_ref() == b"Error";
                    if !in_error {
                        return None;
                    }
                } else if in_error && local.as_ref() == b"Code" {
                    in_code = true;
                    text_buf.clear();
                }
            }
            Ok(Event::Text(e)) if in_code => {
                text_buf.push_str(&e.unescape().ok()?);
            }
            Ok(Event::End(e)) if in_code && e.local_name().as_ref() == b"Code" => {
                let code = text_buf.trim().to_string();
                return (!code.is_empty()).then_some(code);
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// Checks whether an S3 XML payload is an `<Error>` response (which S3 can emit even on HTTP 200 OK
/// during `CompleteMultipartUpload` or `CopyObject`, #120).
pub fn check_s3_xml_error(op: &str, path: &str, xml: &str) -> Result<(), StorageError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut saw_root = false;
    let mut is_error_root = false;
    let mut current_tag: Option<String> = None;
    let mut text_buf = String::new();
    let mut code = String::new();
    let mut message = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if !saw_root {
                    saw_root = true;
                    is_error_root = local == "Error";
                    if !is_error_root {
                        return Ok(());
                    }
                } else {
                    current_tag = Some(local);
                    text_buf.clear();
                }
            }
            Ok(Event::Text(e)) if is_error_root && current_tag.is_some() => {
                let decoded = e
                    .unescape()
                    .map_err(|err| StorageError::S3(format!("{op} XML unescape failed: {err}")))?;
                text_buf.push_str(&decoded);
            }
            Ok(Event::End(e)) if is_error_root => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "Code" => code = text_buf.trim().to_string(),
                    "Message" => message = text_buf.trim().to_string(),
                    _ => {}
                }
                current_tag = None;
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::S3(format!(
                    "{op} returned malformed XML: {err}"
                )));
            }
            _ => {}
        }
    }

    if is_error_root {
        let detail = if message.is_empty() {
            format!("{op} returned S3 XML error '{code}'")
        } else {
            format!("{op} returned S3 XML error '{code}': {message}")
        };
        return match code.as_str() {
            "AccessDenied" => Err(StorageError::AccessDenied {
                path: path.to_string(),
                detail,
            }),
            "PreconditionFailed" => Err(StorageError::AlreadyExists(path.to_string())),
            "NoSuchKey" | "NoSuchBucket" => Err(StorageError::NotFound(path.to_string())),
            _ => Err(StorageError::S3(detail)),
        };
    }
    Ok(())
}

/// Validates that an S3 HTTP 200 `CompleteMultipartUpload` or `CopyObject` XML response is NOT an
/// `<Error>` and actually contains `<expected_root>` with a non-empty `<ETag>` (#120).
fn verify_s3_success_result(
    op: &str,
    path: &str,
    xml: &str,
    expected_root: &str,
) -> Result<(), StorageError> {
    check_s3_xml_error(op, path, xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut root_matched = false;
    let mut saw_root = false;
    let mut in_etag = false;
    let mut etag = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if !saw_root {
                    saw_root = true;
                    root_matched = local == expected_root;
                } else if local == "ETag" {
                    in_etag = true;
                    etag.clear();
                }
            }
            Ok(Event::Text(e)) if in_etag => {
                let decoded = e
                    .unescape()
                    .map_err(|err| StorageError::S3(format!("{op} XML unescape failed: {err}")))?;
                etag.push_str(&decoded);
            }
            Ok(Event::End(e)) => {
                if e.local_name().as_ref() == b"ETag" {
                    in_etag = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::S3(format!(
                    "{op} returned malformed XML: {err}"
                )));
            }
            _ => {}
        }
    }
    if !root_matched || etag.trim().is_empty() {
        return Err(StorageError::S3(format!(
            "{op} response for '{path}' missing expected <{expected_root}> with <ETag>"
        )));
    }
    Ok(())
}

/// Parses an S3 `ListObjectsV2` XML response using namespace-aware `quick-xml` (#43, #120):
/// matches local tag names, propagates XML/unescape errors, rejects `<Error>` payloads and
/// truncated responses without `<NextContinuationToken>`, and filters by `expected_prefix`.
pub fn parse_list_objects_v2_xml(
    xml: &str,
    expected_prefix: &str,
) -> Result<ListObjectsPage, StorageError> {
    check_s3_xml_error("S3 ListObjectsV2", expected_prefix, xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut entries = Vec::new();
    let mut is_truncated = false;
    let mut next_token: Option<String> = None;
    let mut saw_root = false;
    let mut root_matched = false;
    let mut open_depth: usize = 0;

    let mut in_common_prefixes = false;
    let mut in_contents = false;
    let mut text_buf = String::new();

    let mut cur_key: Option<String> = None;
    let mut cur_size: u64 = 0;
    let mut cur_modified: Option<DateTime<Utc>> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if !saw_root {
                    saw_root = true;
                    root_matched = e.local_name().as_ref() == b"ListBucketResult";
                }
                open_depth = open_depth.saturating_add(1);
                text_buf.clear();
                match e.local_name().as_ref() {
                    b"CommonPrefixes" => in_common_prefixes = true,
                    b"Contents" => {
                        in_contents = true;
                        cur_key = None;
                        cur_size = 0;
                        cur_modified = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                if !saw_root {
                    saw_root = true;
                    root_matched = e.local_name().as_ref() == b"ListBucketResult";
                }
            }
            Ok(Event::Text(e)) => {
                let decoded = e.unescape().map_err(|err| {
                    StorageError::S3(format!("S3 ListObjectsV2 XML unescape failed: {err}"))
                })?;
                text_buf.push_str(&decoded);
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::End(e)) => {
                open_depth = open_depth.saturating_sub(1);
                let local = e.local_name();
                let local_bytes = local.as_ref();
                if in_common_prefixes && local_bytes == b"Prefix" {
                    if let Some(stripped) = text_buf.strip_prefix(expected_prefix) {
                        let rel = stripped.trim_end_matches('/');
                        if !rel.is_empty() && !rel.contains('/') {
                            entries.push(RemoteEntry {
                                name: rel.to_string(),
                                is_dir: true,
                                size_bytes: 0,
                                modified_at_utc: None,
                            });
                        }
                    }
                } else if in_contents {
                    match local_bytes {
                        b"Key" => cur_key = Some(std::mem::take(&mut text_buf)),
                        b"Size" => cur_size = text_buf.trim().parse::<u64>().unwrap_or(0),
                        b"LastModified" => {
                            cur_modified = DateTime::parse_from_rfc3339(text_buf.trim())
                                .ok()
                                .map(|d| d.with_timezone(&Utc));
                        }
                        b"Contents" => {
                            if let Some(raw_key) = cur_key.take()
                                && let Some(rel) = raw_key.strip_prefix(expected_prefix)
                                && !rel.is_empty()
                                && !rel.ends_with('/')
                                && !rel.contains('/')
                            {
                                entries.push(RemoteEntry {
                                    name: rel.to_string(),
                                    is_dir: false,
                                    size_bytes: cur_size,
                                    modified_at_utc: cur_modified,
                                });
                            }
                            in_contents = false;
                        }
                        _ => {}
                    }
                } else {
                    match local_bytes {
                        b"CommonPrefixes" => in_common_prefixes = false,
                        b"IsTruncated" => {
                            is_truncated = text_buf.trim().eq_ignore_ascii_case("true")
                        }
                        b"NextContinuationToken" if !text_buf.is_empty() => {
                            next_token = Some(std::mem::take(&mut text_buf));
                        }
                        _ => {}
                    }
                }
                if local_bytes == b"CommonPrefixes" {
                    in_common_prefixes = false;
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::S3(format!(
                    "S3 ListObjectsV2 XML parse failed: {err}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root || !root_matched || open_depth != 0 {
        return Err(StorageError::S3(
            "S3 ListObjectsV2 returned incomplete or unexpected XML root (expected ListBucketResult)"
                .to_string(),
        ));
    }

    if is_truncated && next_token.is_none() {
        return Err(StorageError::S3(
            "S3 ListObjectsV2 returned IsTruncated=true without NextContinuationToken".to_string(),
        ));
    }

    Ok(ListObjectsPage {
        entries,
        next_continuation_token: if is_truncated { next_token } else { None },
    })
}

pub(crate) struct ObjectVersionsPage {
    pub(crate) versions: Vec<ObjectVersionEntry>,
    pub(crate) next_key_marker: Option<String>,
    pub(crate) next_version_id_marker: Option<String>,
}

pub(crate) fn parse_list_object_versions_page_xml(
    xml: &str,
    expected_key: &str,
) -> Result<ObjectVersionsPage, StorageError> {
    check_s3_xml_error("S3 ListObjectVersions", expected_key, xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut out = Vec::new();
    let mut saw_root = false;
    let mut root_matched = false;
    let mut open_depth: usize = 0;
    let mut in_block: Option<bool> = None; // Some(false) = Version, Some(true) = DeleteMarker
    let mut text_buf = String::new();
    let mut cur_key: Option<String> = None;
    let mut cur_vid: Option<String> = None;
    let mut is_truncated = false;
    let mut next_key_marker: Option<String> = None;
    let mut next_version_id_marker: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if !saw_root {
                    saw_root = true;
                    root_matched = e.local_name().as_ref() == b"ListVersionsResult";
                }
                open_depth = open_depth.saturating_add(1);
                text_buf.clear();
                match e.local_name().as_ref() {
                    b"Version" => {
                        in_block = Some(false);
                        cur_key = None;
                        cur_vid = None;
                    }
                    b"DeleteMarker" => {
                        in_block = Some(true);
                        cur_key = None;
                        cur_vid = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                if !saw_root {
                    saw_root = true;
                    root_matched = e.local_name().as_ref() == b"ListVersionsResult";
                }
            }
            Ok(Event::Text(e)) => {
                let decoded = e.unescape().map_err(|err| {
                    StorageError::S3(format!("S3 ListObjectVersions XML unescape failed: {err}"))
                })?;
                text_buf.push_str(&decoded);
            }
            Ok(Event::End(e)) => {
                open_depth = open_depth.saturating_sub(1);
                let local = e.local_name();
                let local_bytes = local.as_ref();
                if let Some(is_dm) = in_block {
                    match local_bytes {
                        b"Key" => cur_key = Some(std::mem::take(&mut text_buf)),
                        b"VersionId" => cur_vid = Some(text_buf.trim().to_string()),
                        b"Version" | b"DeleteMarker" => {
                            if let (Some(k), Some(vid)) = (cur_key.take(), cur_vid.take())
                                && k == expected_key
                                // `null` is a version as well: from before versioning was switched on.
                                && !vid.is_empty()
                            {
                                out.push(ObjectVersionEntry {
                                    key: k,
                                    version_id: vid,
                                    is_delete_marker: is_dm,
                                });
                            }
                            in_block = None;
                        }
                        _ => {}
                    }
                } else {
                    match local_bytes {
                        b"IsTruncated" => {
                            is_truncated = text_buf.trim().eq_ignore_ascii_case("true");
                        }
                        b"NextKeyMarker" if !text_buf.is_empty() => {
                            next_key_marker = Some(std::mem::take(&mut text_buf));
                        }
                        b"NextVersionIdMarker" if !text_buf.trim().is_empty() => {
                            // Preserve `"null"` verbatim so suspended/pre-versioning pagination advances (#31).
                            next_version_id_marker = Some(text_buf.trim().to_string());
                        }
                        _ => {}
                    }
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::S3(format!(
                    "S3 ListObjectVersions XML parse failed: {err}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root || !root_matched || open_depth != 0 {
        return Err(StorageError::S3(
            "S3 ListObjectVersions returned incomplete or unexpected XML root (expected ListVersionsResult)"
                .to_string(),
        ));
    }

    if is_truncated && next_key_marker.is_none() {
        return Err(StorageError::S3(
            "S3 ListObjectVersions returned IsTruncated=true without NextKeyMarker".to_string(),
        ));
    }

    Ok(ObjectVersionsPage {
        versions: out,
        next_key_marker: if is_truncated { next_key_marker } else { None },
        next_version_id_marker: if is_truncated {
            next_version_id_marker
        } else {
            None
        },
    })
}

/// Parses an S3 `ListObjectVersions` XML response using namespace-aware `quick-xml`,
/// filtering strictly to the exact `expected_key` (#28, #43, #120).
pub fn parse_list_object_versions_xml(
    xml: &str,
    expected_key: &str,
) -> Result<Vec<ObjectVersionEntry>, StorageError> {
    Ok(parse_list_object_versions_page_xml(xml, expected_key)?.versions)
}

fn parse_single_xml_text(xml: &str, target_local: &str) -> Result<Option<String>, StorageError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut capturing = false;
    let mut buf = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if e.local_name().as_ref() == target_local.as_bytes() {
                    capturing = true;
                    buf.clear();
                }
            }
            Ok(Event::Text(e)) if capturing => {
                let decoded = e.unescape().map_err(|err| {
                    StorageError::S3(format!(
                        "S3 XML unescape failed for <{target_local}>: {err}"
                    ))
                })?;
                buf.push_str(&decoded);
            }
            Ok(Event::End(e))
                if capturing && e.local_name().as_ref() == target_local.as_bytes() =>
            {
                return Ok(Some(buf));
            }
            Ok(Event::Eof) => return Ok(None),
            Err(err) => {
                return Err(StorageError::S3(format!(
                    "S3 XML parse failed for <{target_local}>: {err}"
                )));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn head_403_and_xml_403_codes_do_not_spoof_worm_access_denied() {
        assert!(matches!(
            check_s3_head_status("obj", reqwest::StatusCode::FORBIDDEN),
            Err(StorageError::S3(_))
        ));
        assert!(matches!(
            check_s3_head_status("obj", reqwest::StatusCode::NOT_FOUND),
            Err(StorageError::NotFound(_))
        ));
        assert!(check_s3_head_status("obj", reqwest::StatusCode::OK).is_ok());

        let sig_err = classify_s3_403_body(
            "S3 DELETE",
            "obj",
            "<Error><Code>SignatureDoesNotMatch</Code></Error>",
        );
        assert!(matches!(sig_err, StorageError::S3(_)));

        let denied = classify_s3_403_body(
            "S3 DELETE",
            "obj",
            "<Error><Code>AccessDenied</Code></Error>",
        );
        assert!(matches!(denied, StorageError::AccessDenied { .. }));
    }

    #[tokio::test]
    async fn empty_rel_path_and_non_s3_xml_root_are_rejected() {
        let cfg = S3Config {
            endpoint: "https://s3.example.com".to_string(),
            region: "eu-central-1".to_string(),
            bucket: "backups".to_string(),
            prefix: String::new(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 30,
            multipart_part_size_bytes: 0,
            allow_insecure_http: false,
            ca_cert_path: None,
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        };
        let backend = S3ObjectLockBackend::new(cfg).expect("s3 config");
        assert!(matches!(backend.file_size("").await, Ok(None)));
        assert!(matches!(
            backend.read_bytes("").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            backend.write_bytes("", b"x").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            backend.delete_file("").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            parse_list_objects_v2_xml("<html><body/></html>", ""),
            Err(StorageError::S3(_))
        ));
        assert!(matches!(
            parse_list_object_versions_page_xml("<html><body/></html>", "k"),
            Err(StorageError::S3(_))
        ));

        let prefixed_cfg = S3Config {
            endpoint: "https://s3.example.com".to_string(),
            region: "eu-central-1".to_string(),
            bucket: "backups".to_string(),
            prefix: "DB2WORM".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 30,
            multipart_part_size_bytes: 0,
            allow_insecure_http: false,
            ca_cert_path: None,
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        };
        let prefixed = S3ObjectLockBackend::new(prefixed_cfg).expect("prefixed s3 config");
        assert!(matches!(prefixed.file_size("").await, Ok(None)));
        assert!(matches!(
            prefixed.read_bytes("").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            prefixed.write_bytes("", b"x").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            prefixed.delete_file("").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            prefixed.rename_no_replace("a", "").await,
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            prefixed.rename_no_replace("", "b").await,
            Err(StorageError::InvalidPath(_))
        ));
    }

    #[test]
    fn adaptive_part_size_and_retryable_status_classification_work() {
        assert_eq!(S3_MULTIPART_CONCURRENCY, 6);
        assert_eq!(
            choose_adaptive_s3_part_size(
                5 * db2worm_core::GIB,
                DEFAULT_S3_MULTIPART_PART_BYTES,
                true
            )
            .expect("5 GiB"),
            DEFAULT_S3_MULTIPART_PART_BYTES
        );
        assert_eq!(
            choose_adaptive_s3_part_size(
                10 * db2worm_core::GIB,
                DEFAULT_S3_MULTIPART_PART_BYTES,
                true
            )
            .expect("10 GiB default"),
            S3_LARGE_ARCHIVE_PART_BYTES
        );
        // Explicit custom part size stays honored unless S3's 10,000-part limit requires scaling.
        assert_eq!(
            choose_adaptive_s3_part_size(
                20 * db2worm_core::GIB,
                DEFAULT_S3_MULTIPART_PART_BYTES,
                false
            )
            .expect("20 GiB explicit"),
            DEFAULT_S3_MULTIPART_PART_BYTES
        );

        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::REQUEST_TIMEOUT
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::BAD_GATEWAY
        ));
        assert!(!is_retryable_s3_part_status(reqwest::StatusCode::FORBIDDEN));
        assert!(!is_retryable_s3_part_status(
            reqwest::StatusCode::BAD_REQUEST
        ));
        assert!(!is_retryable_s3_part_status(
            reqwest::StatusCode::PRECONDITION_FAILED
        ));
    }

    #[tokio::test]
    async fn s3_multipart_retries_transient_503_part_without_aborting_upload() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock s3");
        let addr = listener.local_addr().expect("addr");
        let part2_attempts = Arc::new(AtomicUsize::new(0));
        let abort_hits = Arc::new(AtomicUsize::new(0));
        let p2_srv = Arc::clone(&part2_attempts);
        let abort_srv = Arc::clone(&abort_hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let p2 = Arc::clone(&p2_srv);
                let aborts = Arc::clone(&abort_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
                    let first_line = head_str.lines().next().unwrap_or_default().to_string();
                    let content_len: usize = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    }

                    let resp = if first_line.starts_with("POST ") && first_line.contains("uploads=")
                    {
                        let xml = "<InitiateMultipartUploadResult><UploadId>up-retry-1</UploadId></InitiateMultipartUploadResult>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        )
                    } else if first_line.starts_with("PUT ") && first_line.contains("partNumber=2")
                    {
                        let attempt = p2.fetch_add(1, Ordering::SeqCst);
                        if attempt < 2 {
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else {
                            "HTTP/1.1 200 OK\r\nETag: \"etag-part-2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        }
                    } else if first_line.starts_with("PUT ") && first_line.contains("partNumber=") {
                        "HTTP/1.1 200 OK\r\nETag: \"etag-part-ok\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else if first_line.starts_with("POST ")
                        && first_line.contains("uploadId=up-retry-1")
                    {
                        let xml = "<CompleteMultipartUploadResult><ETag>\"final-etag\"</ETag></CompleteMultipartUploadResult>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        )
                    } else if first_line.starts_with("DELETE ") {
                        aborts.fetch_add(1, Ordering::SeqCst);
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("retry_test.7z");
        let payload = vec![0x5Au8; 2500];
        let expected_sha = sha256_hex(&payload);
        std::fs::write(&file_path, &payload).expect("write test file");

        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "eu-central-1".to_string(),
            bucket: "worm".to_string(),
            prefix: "db2worm".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1000,
            ca_cert_path: None,
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        })
        .expect("backend");

        let uploaded = backend
            .write_file_from_local_with_progress(
                &file_path,
                "db/test.7z",
                Some(&expected_sha),
                None,
            )
            .await
            .expect("multipart upload should succeed after part-2 503 retries");
        assert_eq!(uploaded, payload.len() as u64);
        assert_eq!(part2_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(abort_hits.load(Ordering::SeqCst), 0);

        server.abort();
    }

    #[tokio::test]
    async fn s3_rides_out_multi_drop_outage_on_upload_complete_head_and_range_resume() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock s3");
        let addr = listener.local_addr().expect("addr");
        let part2_attempts = Arc::new(AtomicUsize::new(0));
        let complete_attempts = Arc::new(AtomicUsize::new(0));
        let head_attempts = Arc::new(AtomicUsize::new(0));
        let get_attempts = Arc::new(AtomicUsize::new(0));
        let abort_hits = Arc::new(AtomicUsize::new(0));

        let payload: Vec<u8> = (0..3200u32).map(|i| ((i * 17 + 11) % 251) as u8).collect();
        let srv_payload = Arc::new(payload.clone());

        let p2_srv = Arc::clone(&part2_attempts);
        let comp_srv = Arc::clone(&complete_attempts);
        let head_srv = Arc::clone(&head_attempts);
        let get_srv = Arc::clone(&get_attempts);
        let abort_srv = Arc::clone(&abort_hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let p2 = Arc::clone(&p2_srv);
                let comp = Arc::clone(&comp_srv);
                let head = Arc::clone(&head_srv);
                let get = Arc::clone(&get_srv);
                let aborts = Arc::clone(&abort_srv);
                let body_ref = Arc::clone(&srv_payload);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
                    let first_line = head_str.lines().next().unwrap_or_default().to_string();
                    let content_len: usize = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let range_start: Option<usize> = head_str.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if !k.eq_ignore_ascii_case("range") {
                            return None;
                        }
                        let rest = v.trim().strip_prefix("bytes=")?;
                        rest.split('-').next()?.parse::<usize>().ok()
                    });
                    while raw.len() < header_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    }

                    if first_line.starts_with("POST ") && first_line.contains("uploads=") {
                        let xml = "<InitiateMultipartUploadResult><UploadId>up-outage-6</UploadId></InitiateMultipartUploadResult>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("PUT ") && first_line.contains("partNumber=2")
                    {
                        // Simulate 6 consecutive outage failures (4 abrupt TCP drops + 2x 503)
                        // — far exceeding the old 3-attempt / 7 s ceiling — before recovering on #7!
                        let n = p2.fetch_add(1, Ordering::SeqCst);
                        if n < 4 {
                            // Abrupt TCP drop without any HTTP response
                            return;
                        } else if n < 6 {
                            let _ = sock
                                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nETag: \"etag-p2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else if first_line.starts_with("PUT ") && first_line.contains("partNumber=") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nETag: \"etag-ok\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("POST ")
                        && first_line.contains("uploadId=up-outage-6")
                    {
                        // Attempt 0 drops socket after server committed; Attempt 1 returns 404 NoSuchUpload.
                        let n = comp.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            return;
                        }
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("HEAD ") {
                        // First HEAD drops with 503; retry succeeds with full object length.
                        let n = head.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            let _ = sock
                                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body_ref.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    } else if first_line.starts_with("GET ") {
                        let n = get.fetch_add(1, Ordering::SeqCst);
                        if let Some(start) = range_start {
                            let tail = &body_ref[start.min(body_ref.len())..];
                            let mut out = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                tail.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(tail);
                            let _ = sock.write_all(&out).await;
                        } else if n.is_multiple_of(2) {
                            // Truncate mid-stream after 1200 bytes to force Range resume!
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body_ref.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&body_ref[..1200]);
                            let _ = sock.write_all(&out).await;
                        } else {
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body_ref.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&body_ref);
                            let _ = sock.write_all(&out).await;
                        }
                    } else if first_line.starts_with("DELETE ") {
                        aborts.fetch_add(1, Ordering::SeqCst);
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("outage_test.7z");
        let expected_sha = sha256_hex(&payload);
        std::fs::write(&file_path, &payload).expect("write");

        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "eu-central-1".to_string(),
            bucket: "worm".to_string(),
            prefix: "db2worm".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1000,
            ca_cert_path: None,
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        })
        .expect("backend");

        let uploaded = backend
            .write_file_from_local_with_progress(
                &file_path,
                "db/outage.7z",
                Some(&expected_sha),
                None,
            )
            .await
            .expect("multipart upload must ride out 6 consecutive drops + Complete drop");
        assert_eq!(uploaded, payload.len() as u64);
        assert_eq!(part2_attempts.load(Ordering::SeqCst), 7);
        assert_eq!(complete_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(head_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(abort_hits.load(Ordering::SeqCst), 0);

        // Mid-stream truncated GET must resume via HTTP Range (206) for BOTH download and SHA-256!
        let dl_path = dir.path().join("resumed_dl.7z");
        let dl_len = backend
            .read_file_to_local("db/outage.7z", &dl_path)
            .await
            .expect("resumed download");
        assert_eq!(dl_len, payload.len() as u64);
        assert_eq!(std::fs::read(&dl_path).expect("read dl"), payload);

        let (sha, sha_len) = backend
            .compute_remote_sha256("db/outage.7z")
            .await
            .expect("resumed sha256");
        assert_eq!(sha_len, payload.len() as u64);
        assert_eq!(sha, expected_sha);

        server.abort();
    }

    #[tokio::test]
    async fn s3_put_and_complete_multipart_retry_503_and_handle_legacy_if_none_match() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock s3");
        let addr = listener.local_addr().expect("addr");
        let put_hits = Arc::new(AtomicUsize::new(0));
        let init_hits = Arc::new(AtomicUsize::new(0));
        let complete_hits = Arc::new(AtomicUsize::new(0));
        let abort_hits = Arc::new(AtomicUsize::new(0));
        let p_srv = Arc::clone(&put_hits);
        let i_srv = Arc::clone(&init_hits);
        let c_srv = Arc::clone(&complete_hits);
        let a_srv = Arc::clone(&abort_hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let put_c = Arc::clone(&p_srv);
                let init_c = Arc::clone(&i_srv);
                let comp_c = Arc::clone(&c_srv);
                let ab_c = Arc::clone(&a_srv);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
                    let first_line = head_str.lines().next().unwrap_or_default().to_string();
                    let has_inm = head_str
                        .lines()
                        .any(|l| l.to_ascii_lowercase().starts_with("if-none-match:"));
                    let content_len: usize = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    }

                    let resp = if first_line.starts_with("PUT ")
                        && first_line.contains("legacy.manifest.json")
                    {
                        let n = put_c.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else if has_inm {
                            let xml = "<Error><Code>NotImplemented</Code><Message>If-None-Match unsupported</Message></Error>";
                            format!(
                                "HTTP/1.1 501 Not Implemented\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        }
                    } else if first_line.starts_with("HEAD ")
                        && first_line.contains("legacy.manifest.json")
                    {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else if first_line.starts_with("POST ") && first_line.contains("uploads=") {
                        let n = init_c.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else {
                            let xml = "<InitiateMultipartUploadResult><UploadId>up-complete-retry</UploadId></InitiateMultipartUploadResult>";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                        }
                    } else if first_line.starts_with("PUT ") && first_line.contains("partNumber=") {
                        "HTTP/1.1 200 OK\r\nETag: \"etag-ok\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else if first_line.starts_with("POST ")
                        && first_line.contains("uploadId=up-complete-retry")
                    {
                        let n = comp_c.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        } else {
                            // Simulate server having completed on attempt 0 before returning 503 -> retry sees 404.
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string()
                        }
                    } else if first_line.starts_with("HEAD ") && first_line.contains("mp.7z") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2400\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else if first_line.starts_with("GET ") && first_line.contains("mp.7z") {
                        let body = vec![0x33u8; 2400];
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&body);
                        let _ = sock.write_all(&out).await;
                        let _ = sock.shutdown().await;
                        return;
                    } else if first_line.starts_with("DELETE ") {
                        ab_c.fetch_add(1, Ordering::SeqCst);
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "eu-central-1".to_string(),
            bucket: "worm".to_string(),
            prefix: "db2worm".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1000,
            ca_cert_path: None,
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        })
        .expect("backend");

        // 0. Retryable HTTP status classifier retries transient 5xx/429/408 only (never 501/4xx).
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::BAD_GATEWAY
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::GATEWAY_TIMEOUT
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS
        ));
        assert!(is_retryable_s3_part_status(
            reqwest::StatusCode::REQUEST_TIMEOUT
        ));
        assert!(!is_retryable_s3_part_status(
            reqwest::StatusCode::NOT_IMPLEMENTED
        ));
        assert!(!is_retryable_s3_part_status(
            reqwest::StatusCode::BAD_REQUEST
        ));

        // 1. Single PUT recovers from 503 AND 501 If-None-Match fallback.
        backend
            .write_bytes("db/legacy.manifest.json", b"{\"ok\":true}")
            .await
            .expect("PUT should succeed after 503 retry + 501 fallback");
        assert_eq!(put_hits.load(Ordering::SeqCst), 3);

        // 2. Multipart recovers from 503 on Initiate + 503-then-404 on Complete (via HEAD size check) without aborting!
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("mp.7z");
        let payload = vec![0x33u8; 2400];
        std::fs::write(&file_path, &payload).expect("write");
        let uploaded = backend
            .write_file_from_local(&file_path, "db/mp.7z")
            .await
            .expect(
                "multipart upload should recover after Complete 503 -> 404 + HEAD verification",
            );
        assert_eq!(uploaded, 2400);
        assert_eq!(init_hits.load(Ordering::SeqCst), 2);
        assert_eq!(complete_hits.load(Ordering::SeqCst), 2);
        assert_eq!(abort_hits.load(Ordering::SeqCst), 0);

        // 3. Download & VerifyRead progress callbacks fire on S3 streaming reads.
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let cb: TransferProgressCallback = Arc::new(move |ev| sink.lock().expect("lock").push(ev));
        let dl_out = dir.path().join("dl_mp.7z");
        assert_eq!(
            backend
                .read_file_to_local_with_progress("db/mp.7z", &dl_out, Some(Arc::clone(&cb)))
                .await
                .expect("s3 download"),
            2400
        );
        let (sha, len) = backend
            .compute_remote_sha256_with_progress("db/mp.7z", Some(cb))
            .await
            .expect("s3 verify");
        assert_eq!(len, 2400);
        assert_eq!(sha, sha256_hex(&payload));
        let captured = events.lock().expect("lock");
        assert!(captured.iter().any(|e| {
            e.direction == TransferDirection::Download
                && e.bytes_done == 2400
                && e.total_bytes == 2400
        }));
        assert!(captured.iter().any(|e| {
            e.direction == TransferDirection::VerifyRead
                && e.bytes_done == 2400
                && e.total_bytes == 2400
        }));

        server.abort();
    }

    #[test]
    fn custom_ca_cert_bundle_loading_and_validation() {
        const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBijCCAS+gAwIBAgIUMY172invay1rrrjNq5gTFUpurmcwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPREIyV09STSBUZXN0IENBMB4XDTI2MTIyMTA4MDYyN1oXDTM2
MTIxODA4MDYyN1owGjEYMBYGA1UEAwwPREIyV09STSBUZXN0IENBMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEa/hoxKUYNy3muvhBJhfwWQrn6xsQLuAIrlLziWNm
wMDrftSBSYALVeR+av7uEMg9MtQE30/kbLuQphW8n4Pdp6NTMFEwHQYDVR0OBBYE
FLg/pNTxgqvQ6Xu6zZ0oAoSoy0IzMB8GA1UdIwQYMBaAFLg/pNTxgqvQ6Xu6zZ0o
AoSoy0IzMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAOvQ9Iz5
OWe1sXyotX5k+KpFtVwX4A3RKWDS5i9/F8W+AiEAtWW+/SHx0ETb88QiErAptepL
M2TZpbrIIBaQrhurZGM=
-----END CERTIFICATE-----
";
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing-ca.pem");
        assert!(matches!(
            build_s3_http_client(Some(&missing), S3ClientKind::General),
            Err(StorageError::S3(_))
        ));

        let empty = dir.path().join("empty-ca.pem");
        std::fs::write(&empty, b"").expect("write empty");
        assert!(matches!(
            build_s3_http_client(Some(&empty), S3ClientKind::General),
            Err(StorageError::S3(_))
        ));

        let invalid = dir.path().join("invalid-ca.pem");
        std::fs::write(&invalid, b"not a pem certificate").expect("write invalid");
        assert!(matches!(
            build_s3_http_client(Some(&invalid), S3ClientKind::General),
            Err(StorageError::S3(_))
        ));

        let valid = dir.path().join("valid-ca.pem");
        std::fs::write(&valid, TEST_CA_PEM).expect("write valid ca");
        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: "https://127.0.0.1:9000".to_string(),
            region: "us-east-1".to_string(),
            bucket: "worm".to_string(),
            prefix: String::new(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: Some(S3ObjectLockMode::Compliance),
            retention_days: 7,
            allow_insecure_http: false,
            multipart_part_size_bytes: 0,
            ca_cert_path: Some(valid),
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        });
        assert!(backend.is_ok(), "valid PEM CA bundle should build client");
    }

    #[test]
    fn mutation_hardening_covers_endpoint_lock_part_boundaries_and_xml_escape() {
        // 1. Endpoint control-char rejection before WHATWG URL stripping & root-path handling.
        assert!(matches!(
            parse_s3_endpoint("https://s3.example.com/a\nb", false),
            Err(StorageError::InvalidPath(_))
        ));
        let root_ep = parse_s3_endpoint("https://s3.example.com/", false).expect("root ep");
        assert!(root_ep.base_path.is_empty());

        // 2. `object_lock_headers` MUST NOT emit lock headers when `retention_days == 0`.
        let zero_ret_backend = S3ObjectLockBackend::new(S3Config {
            endpoint: "https://s3.example.com".to_string(),
            region: "us-east-1".to_string(),
            bucket: "worm".to_string(),
            prefix: String::new(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: Some(S3ObjectLockMode::Compliance),
            retention_days: 0,
            allow_insecure_http: false,
            multipart_part_size_bytes: 0,
            ca_cert_path: None,
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        })
        .expect("backend");
        assert!(
            zero_ret_backend
                .object_lock_headers("DB2WORM/db/FULL/a.7z", Utc::now())
                .is_empty()
        );

        // 3. Exact 5 TiB object limit and 5 GiB part-size limit boundaries.
        assert!(
            compute_effective_part_size(MAX_S3_OBJECT_BYTES, DEFAULT_S3_MULTIPART_PART_BYTES)
                .is_ok()
        );
        assert!(
            compute_effective_part_size(MAX_S3_OBJECT_BYTES + 1, DEFAULT_S3_MULTIPART_PART_BYTES)
                .is_err()
        );
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(
                compute_effective_part_size(1024, MAX_S3_PART_BYTES as usize).expect("exact 5 GiB"),
                MAX_S3_PART_BYTES as usize
            );
            assert!(compute_effective_part_size(1024, (MAX_S3_PART_BYTES + 1) as usize).is_err());
            assert!(
                compute_effective_part_size(1024, (MAX_S3_PART_BYTES + 1024) as usize).is_err()
            );
        }

        // 4. `xml_escape_text` escapes all XML special characters accurately.
        assert_eq!(xml_escape_text(r#"a&b<c>d"e"#), "a&amp;b&lt;c&gt;d&quot;e");

        // 5. Permanent TLS/PKI error classifier excludes cert failures while keeping transient I/O retryable.
        assert!(is_permanent_s3_tls_error_text(
            "invalid peer certificate: UnknownIssuer"
        ));
        assert!(is_permanent_s3_tls_error_text(
            "invalid peer certificate: NotValidForName"
        ));
        assert!(is_permanent_s3_tls_error_text(
            "self-signed certificate in certificate chain"
        ));
        assert!(is_permanent_s3_tls_error_text(
            "certificate has expired or is not yet valid"
        ));
        assert!(!is_permanent_s3_tls_error_text("connection reset by peer"));
        assert!(!is_permanent_s3_tls_error_text("operation timed out"));
        assert!(!is_permanent_s3_tls_error_text(
            "unexpected EOF during handshake"
        ));
    }

    #[tokio::test]
    async fn s3_rejects_foreign_same_size_object_on_ambiguous_complete_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let abort_hits = Arc::new(AtomicUsize::new(0));
        let ab_s = Arc::clone(&abort_hits);

        // Server already holds a DIFFERENT object of the EXACT same length (2400 bytes of 0x99)
        // at the target key while `CompleteMultipartUpload` fails with 503 then 404.
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let ab_c = Arc::clone(&ab_s);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let content_len: usize = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let first_line = head_str.lines().next().unwrap_or("");
                    if first_line.starts_with("POST ") && first_line.contains("uploads=") {
                        let xml = "<InitiateMultipartUploadResult><UploadId>up-foreign</UploadId></InitiateMultipartUploadResult>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                            xml.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("PUT ") && first_line.contains("partNumber=") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nETag: \"e\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("POST ") && first_line.contains("uploadId=") {
                        // Drop connection immediately to trigger ambiguous completion fallback!
                        return;
                    } else if first_line.starts_with("HEAD ") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2400\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("GET ") {
                        // Different content of IDENTICAL length (2400 B of 0x99 vs uploaded 0x33)!
                        let foreign = vec![0x99u8; 2400];
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            foreign.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&foreign);
                        let _ = sock.write_all(&out).await;
                    } else if first_line.starts_with("DELETE ") {
                        ab_c.fetch_add(1, Ordering::SeqCst);
                        let _ = sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "eu-central-1".to_string(),
            bucket: "worm".to_string(),
            prefix: "db2worm".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1000,
            ca_cert_path: None,
            outage_tolerance_secs: 0,
        })
        .expect("backend");

        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("ours.7z");
        std::fs::write(&file_path, vec![0x33u8; 2400]).expect("write");

        let err = backend
            .write_file_from_local(&file_path, "db/collision.7z")
            .await
            .expect_err("must reject foreign same-size object on dropped CompleteMultipartUpload");
        assert!(matches!(err, StorageError::S3(_)), "got: {err:?}");
        assert_eq!(
            abort_hits.load(Ordering::SeqCst),
            1,
            "uncommitted multipart upload must be aborted"
        );
        server.abort();
    }

    /// Mock S3 that needs `part_delay` for every `UploadPart`, stores the finished object and cuts
    /// off the answer to every `CompleteMultipartUpload` that it accepted (later ones get 404).
    async fn slow_cut_off_backend(
        stored: Vec<u8>,
        part_delay: Duration,
        outage_tolerance_secs: u64,
    ) -> (
        S3ObjectLockBackend,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let completes = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&completes);
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hits = Arc::clone(&hits);
                let stored = stored.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut needed = usize::MAX;
                    while raw.len() < needed {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if needed == usize::MAX
                            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                            let body: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.strip_prefix("content-length:")?.trim().parse().ok()
                                })
                                .unwrap_or(0);
                            needed = pos + 4 + body;
                        }
                    }
                    let head = String::from_utf8_lossy(&raw).to_string();
                    let line = head.lines().next().unwrap_or_default();
                    let ok = |len: usize| {
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: \"e\"\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                        )
                        .into_bytes()
                    };
                    let resp = if line.starts_with("POST ") && line.contains("uploads=") {
                        let xml = b"<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>";
                        [ok(xml.len()), xml.to_vec()].concat()
                    } else if line.starts_with("PUT ") {
                        tokio::time::sleep(part_delay).await;
                        ok(0)
                    } else if line.starts_with("POST ") && hits.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        // Promises 500 bytes, sends a few and closes the connection.
                        [ok(500), b"<CompleteMulti".to_vec()].concat()
                    } else if line.starts_with("HEAD ") {
                        ok(stored.len())
                    } else if line.starts_with("GET ") {
                        [ok(stored.len()), stored].concat()
                    } else {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    };
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "eu-central-1".to_string(),
            bucket: "worm".to_string(),
            prefix: "db2worm".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1000,
            ca_cert_path: None,
            outage_tolerance_secs,
        })
        .expect("backend");
        (backend, completes, server)
    }

    #[tokio::test]
    async fn s3_cut_off_complete_answer_counts_as_stored_only_with_matching_content() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("a.7z");
        let ours = vec![0x33u8; 2400];
        std::fs::write(&file, &ours).expect("write");
        // Without and with an outage budget (the retry then gets 404 NoSuchUpload).
        for (tolerance, expected_calls) in [(0, 1), (DEFAULT_OUTAGE_TOLERANCE_SECS, 2)] {
            let (backend, completes, server) =
                slow_cut_off_backend(ours.clone(), Duration::ZERO, tolerance).await;
            let written = backend
                .write_file_from_local(&file, "db/a.7z")
                .await
                .expect("the stored object matches");
            assert_eq!(written, 2400);
            assert_eq!(completes.load(Ordering::SeqCst), expected_calls);
            server.abort();
        }

        let (backend, _, server) =
            slow_cut_off_backend(vec![0x99u8; 2400], Duration::ZERO, 0).await;
        backend
            .write_file_from_local(&file, "db/a.7z")
            .await
            .expect_err("a foreign object must not count as stored");
        server.abort();
    }

    #[tokio::test]
    async fn s3_slow_upload_is_not_cut_by_the_read_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("a.7z");
        let ours = vec![0x33u8; 2400];
        std::fs::write(&file, &ours).expect("write");
        let (mut backend, _, server) =
            slow_cut_off_backend(ours, Duration::from_millis(900), 0).await;
        backend.http = s3_http_client_builder(S3ClientKind::General)
            .read_timeout(Duration::from_millis(300))
            .build()
            .expect("client");
        backend
            .write_file_from_local(&file, "db/a.7z")
            .await
            .expect("a slow part may take longer than the read timeout");
        backend
            .write_bytes("db/b.json", b"{}")
            .await
            .expect("a slow PUT may take longer than the read timeout");
        server.abort();

        // 16 MiB parts pass at 16 KiB/s each, small objects still fail quickly.
        assert_eq!(s3_upload_timeout(0), Duration::from_secs(120));
        assert_eq!(
            s3_upload_timeout(16 * 1024 * 1024),
            Duration::from_secs(120 + 1024)
        );
    }

    /// Mock S3 that stores the object on the first conditional write but answers 503, so that the
    /// retry gets `412`. The first abort fails as well.
    async fn lost_response_backend(
        stored: Vec<u8>,
    ) -> (
        S3ObjectLockBackend,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let aborts = Arc::new(AtomicUsize::new(0));
        let abort_hits = Arc::clone(&aborts);
        let server = tokio::spawn(async move {
            let mut writes = 0;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break 0;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
                let body_len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len() < header_end + body_len {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let request = head.lines().next().unwrap_or_default();
                let ok = "200 OK";
                let (status, body) = if request.starts_with("get ") || request.starts_with("head ")
                {
                    (ok, stored.clone())
                } else if request.starts_with("delete ") {
                    match abort_hits.fetch_add(1, Ordering::SeqCst) {
                        0 => ("503 Service Unavailable", Vec::new()),
                        _ => ("204 No Content", Vec::new()),
                    }
                } else if request.contains("uploads=") {
                    let xml = "<InitiateMultipartUploadResult><UploadId>up</UploadId></InitiateMultipartUploadResult>";
                    (ok, xml.as_bytes().to_vec())
                } else if request.contains("partnumber=") {
                    (ok, Vec::new())
                } else {
                    writes += 1;
                    match writes {
                        1 => ("503 Service Unavailable", Vec::new()),
                        _ => ("412 Precondition Failed", Vec::new()),
                    }
                };
                let mut resp = format!(
                    "HTTP/1.1 {status}\r\nETag: \"e\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                if !request.starts_with("head ") {
                    resp.extend_from_slice(&body);
                }
                let _ = sock.write_all(&resp).await;
                let _ = sock.shutdown().await;
            }
        });
        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "eu-central-1".to_string(),
            bucket: "worm".to_string(),
            prefix: "db2worm".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1000,
            ca_cert_path: None,
            outage_tolerance_secs: DEFAULT_OUTAGE_TOLERANCE_SECS,
        })
        .expect("backend");
        (backend, aborts, server)
    }

    #[tokio::test]
    async fn s3_accepts_412_on_retry_only_for_the_own_object() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("a.7z");
        let ours = vec![0x33u8; 2400];
        std::fs::write(&file, &ours).expect("write");

        for (stored, is_ours) in [(ours.clone(), true), (vec![0x99u8; 2400], false)] {
            let (backend, _, server) = lost_response_backend(stored.clone()).await;
            let put = backend.write_bytes("db/a.manifest.json", &ours).await;
            server.abort();
            let (backend, aborts, server) = lost_response_backend(stored).await;
            let multipart = backend.write_file_from_local(&file, "db/a.7z").await;
            server.abort();
            if is_ours {
                put.expect("lost PUT response");
                assert_eq!(multipart.expect("lost Complete response"), 2400);
                assert_eq!(aborts.load(Ordering::SeqCst), 0);
            } else {
                assert!(matches!(put, Err(StorageError::AlreadyExists(_))));
                assert!(matches!(multipart, Err(StorageError::AlreadyExists(_))));
                assert_eq!(
                    aborts.load(Ordering::SeqCst),
                    2,
                    "a failed abort is retried"
                );
            }
        }
    }
}
