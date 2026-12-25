use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{
    BackupManifest, MANIFEST_FILE_SUFFIX, OperationId, PART_FILE_SUFFIX, SecretString,
    WormProtectionLevel, is_internal_storage_dir,
};
use db2worm_storage::{
    ArtifactWormStatus, DEFAULT_S3_MULTIPART_PART_BYTES, RemoteEntry, S3Config,
    S3ObjectLockBackend, StorageBackend, StorageError, join_rel, normalize_rel_path,
    parse_s3_endpoint,
};
use serde::{Deserialize, Serialize};

use crate::PlannedWatchAudit;
use crate::audit::{
    AuditCounters, AuditedBucket, MAX_MANIFEST_BYTES, MAX_SCAN_DEPTH, SKIPPED_NAS_DIRS,
    ScrubBudget, WatchAuditReport, WatchConfig, WatchError, build_active_checks,
    evaluate_inventory_and_plan, is_backup_archive_filename, is_past_worm_grace,
    manifest_bucket_key, write_file_atomic,
};
use crate::check_ages::{CheckAges, CheckableFile};

/// Read-only S3 Object Lock target parameters for independent remote auditing in `db2worm-watch`.
#[derive(Debug, Clone)]
pub struct WatchS3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Subdirectory/prefix inside the bucket where DB2WORM writes backups (e.g. `"DB2WORM"` or `""`).
    pub subdir: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    /// Optional custom PEM CA certificate bundle for corporate/private-CA HTTPS S3 endpoints.
    pub ca_cert_path: Option<PathBuf>,
    /// Permits plaintext `http://` only for local mock tests; CLI always enforces `false`.
    pub allow_insecure_http: bool,
    /// Skip streaming remote `GET` SHA-256 scrubbing to avoid cloud egress charges while still
    /// verifying manifests, remote sizes, LSN chains, freshness, sidecars, and live S3 Object Lock `HEAD`.
    pub skip_sha256_scrub: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedRemoteDigest {
    archive_file_name: String,
    size_bytes: u64,
    #[serde(default)]
    modified_epoch_ms: Option<i64>,
    computed_sha256: String,
    verified_at_epoch: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VerifiedRemoteCache {
    /// Canonical remote target identity (`s3|<endpoint>|<region>|<bucket>`) so reusing a state
    /// directory against a different bucket or endpoint invalidates cached digests immediately.
    #[serde(default)]
    target_scope: String,
    #[serde(default)]
    entries: HashMap<String, CachedRemoteDigest>,
    #[serde(default)]
    check_ages: CheckAges,
}

fn s3_cache_target_scope(s3: &WatchS3Config) -> Result<String, StorageError> {
    // Reuse `parse_s3_endpoint` (Single Source of Truth) so scheme/host are normalized while
    // case-sensitive gateway base paths (`/StoreA` vs `/storea`) stay strictly distinct.
    let parsed = parse_s3_endpoint(&s3.endpoint, s3.allow_insecure_http)?;
    Ok(format!(
        "s3|{}{}|{}|{}",
        parsed.origin,
        parsed.base_path,
        s3.region.trim().to_ascii_lowercase(),
        s3.bucket.trim()
    ))
}

fn lock_deadline_shortened_msg(
    subject: &str,
    expected_until: Option<DateTime<Utc>>,
    live_until: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
) -> Option<String> {
    let (Some(expected), Some(actual)) = (expected_until, live_until) else {
        return None;
    };
    if expected > now_utc && actual + Duration::seconds(60) < expected {
        Some(format!(
            "{subject} S3 Object Lock retain-until ({}) is earlier than manifest expectation ({})",
            actual.to_rfc3339(),
            expected.to_rfc3339()
        ))
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum S3LockOutcome {
    /// Actively locked under S3 `COMPLIANCE` mode beyond `now_utc`.
    ActiveCompliance { retain_until: DateTime<Utc> },
    /// Lock naturally matured (`COMPLIANCE` mode + live `retain_until <= now_utc` matching the
    /// manifest's own matured `worm_lock_until_utc <= now_utc` within 60s skew), avoiding permanent
    /// Day-30 false alarms when `worm_lock_days < retention_days`.
    MaturedCompliance,
    /// Violated, unlocked, `GOVERNANCE`-only, shortened, or missing backend lock metadata.
    Unprotected { detail: String },
}

fn eval_s3_lock_outcome(
    status: Option<ArtifactWormStatus>,
    expected_until: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
) -> S3LockOutcome {
    let Some(s) = status else {
        return S3LockOutcome::Unprotected {
            detail: "backend does not report native S3 Object Lock".to_string(),
        };
    };
    if s.level == WormProtectionLevel::Verified
        && let Some(until) = s.retain_until_utc
        && until > now_utc
    {
        return S3LockOutcome::ActiveCompliance {
            retain_until: until,
        };
    }
    if s.compliance_mode
        && let (Some(actual), Some(expected)) = (s.retain_until_utc, expected_until)
        && expected <= now_utc
        && actual + Duration::seconds(60) >= expected
    {
        return S3LockOutcome::MaturedCompliance;
    }
    let until_str = s
        .retain_until_utc
        .map_or_else(|| "none".to_string(), |u| u.to_rfc3339());
    S3LockOutcome::Unprotected {
        detail: format!("level={:?}, retain_until={until_str}", s.level),
    }
}

/// Clock difference tolerated between the backup server, which computes the end of the lock, and the
/// storage, whose upload time the minimum is measured from.
const MIN_LOCK_CLOCK_SKEW_MINUTES: i64 = 60;

/// Upload facts of one object that its S3 Object Lock is judged by.
struct LockExpectation<'a> {
    cfg: &'a WatchConfig,
    /// End of the lock according to the manifest. The backup server writes it, so it cannot reveal
    /// a lock that this server made too short.
    manifest_until: Option<DateTime<Utc>>,
    created_at_utc: DateTime<Utc>,
    now_utc: DateTime<Utc>,
}

impl LockExpectation<'_> {
    /// Returns whether the object is locked now, and the problem with its lock if there is one.
    /// `uploaded_at` is the time the storage recorded, which the backup server cannot backdate.
    fn check(
        &self,
        subject: &str,
        status: Option<ArtifactWormStatus>,
        uploaded_at: Option<DateTime<Utc>>,
    ) -> (bool, Option<String>) {
        let live_until = status.as_ref().and_then(|s| s.retain_until_utc);
        let outcome = eval_s3_lock_outcome(status, self.manifest_until, self.now_utc);
        let locked = matches!(outcome, S3LockOutcome::ActiveCompliance { .. });
        if let S3LockOutcome::Unprotected { detail } = outcome {
            let past_grace = is_past_worm_grace(
                self.now_utc,
                uploaded_at.map_or(self.created_at_utc, |at| at.min(self.created_at_utc)),
                self.cfg.worm_lock_grace_minutes,
            );
            let problem = past_grace.then(|| {
                format!(
                    "{subject} is NOT S3 Object Lock COMPLIANCE-protected ({detail}) after {} min grace period",
                    self.cfg.worm_lock_grace_minutes
                )
            });
            return (false, problem);
        }
        let problem = self
            .below_minimum_msg(subject, live_until, uploaded_at)
            .or_else(|| {
                lock_deadline_shortened_msg(subject, self.manifest_until, live_until, self.now_utc)
            });
        (locked, problem)
    }

    /// Reports a lock shorter than the watcher's own minimum until that minimum is over.
    fn below_minimum_msg(
        &self,
        subject: &str,
        live_until: Option<DateTime<Utc>>,
        uploaded_at: Option<DateTime<Utc>>,
    ) -> Option<String> {
        let min_until = self
            .cfg
            .min_worm_lock_until(uploaded_at.unwrap_or(self.created_at_utc))?;
        let live_until = live_until?;
        (self.now_utc < min_until
            && live_until + Duration::minutes(MIN_LOCK_CLOCK_SKEW_MINUTES) < min_until)
            .then(|| {
                format!(
                    "{subject} S3 Object Lock ends too early ({}): this watcher requires at least {} days, until {}. If nobody shortened the lock on purpose, check the backup server for unauthorized access",
                    live_until.to_rfc3339(),
                    self.cfg.min_worm_lock_days,
                    min_until.to_rfc3339()
                )
            })
    }
}

fn persist_cache_if_dirty(
    cache_path: &std::path::Path,
    cache: &VerifiedRemoteCache,
    cache_dirty: bool,
) {
    if cache_dirty && let Ok(json) = serde_json::to_string(cache) {
        let _ = write_file_atomic(cache_path, &json);
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// Races an async storage operation against the cooperative shutdown flag so SIGTERM/SIGINT
/// promptly aborts even multi-GB streaming S3 scrubs instead of waiting for transfer completion.
async fn await_cancellable<T, F>(cancel: Option<&AtomicBool>, fut: F) -> Result<T, WatchError>
where
    F: std::future::Future<Output = T>,
{
    let Some(flag) = cancel else {
        return Ok(fut.await);
    };
    if flag.load(Ordering::Relaxed) {
        return Err(WatchError::Cancelled);
    }
    tokio::select! {
        biased;
        res = fut => Ok(res),
        () = async {
            while !flag.load(Ordering::Relaxed) {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        } => Err(WatchError::Cancelled),
    }
}

async fn collect_remote_files(
    backend: &dyn StorageBackend,
    root_prefix: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<(String, RemoteEntry)>, WatchError> {
    let mut out = Vec::new();
    let mut stack = vec![(root_prefix.to_string(), 0usize)];

    while let Some((dir, depth)) = stack.pop() {
        if is_cancelled(cancel) {
            return Err(WatchError::Cancelled);
        }
        if depth > MAX_SCAN_DEPTH {
            continue;
        }
        let entries = await_cancellable(cancel, backend.list_dir(&dir)).await??;
        for entry in entries {
            if entry.is_dir {
                if is_internal_storage_dir(&entry.name)
                    || SKIPPED_NAS_DIRS
                        .iter()
                        .any(|skip| skip.eq_ignore_ascii_case(&entry.name))
                {
                    continue;
                }
                stack.push((join_rel(&dir, &entry.name), depth + 1));
            } else {
                let rel = join_rel(&dir, &entry.name);
                out.push((rel, entry));
            }
        }
    }

    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Independent S3 Object Lock audit returning the report plus pending `AlertState` without
/// committing alert state before notification dispatch.
pub async fn run_s3_audit_planned(
    cfg: &WatchConfig,
    s3: &WatchS3Config,
    now_utc: DateTime<Utc>,
) -> Result<PlannedWatchAudit, WatchError> {
    run_s3_audit_planned_with_cancel(cfg, s3, now_utc, None).await
}

/// Independent S3 Object Lock audit with cooperative shutdown cancellation.
/// Connects strictly read-only (`object_lock_mode: None, retention_days: 0`), verifying manifests,
/// archive sizes, optional streaming SHA-256 scrubs, LZLab parity sidecars, MS SQL LSN chains,
/// and live `HeadObject` Compliance lock headers when `cfg.checks_worm_locks()` is enabled.
pub async fn run_s3_audit_planned_with_cancel(
    cfg: &WatchConfig,
    s3: &WatchS3Config,
    now_utc: DateTime<Utc>,
    cancel: Option<&AtomicBool>,
) -> Result<PlannedWatchAudit, WatchError> {
    let backend = S3ObjectLockBackend::new(S3Config {
        endpoint: s3.endpoint.clone(),
        region: s3.region.clone(),
        bucket: s3.bucket.clone(),
        prefix: String::new(),
        access_key_id: s3.access_key_id.clone(),
        secret_access_key: s3.secret_access_key.clone(),
        object_lock_mode: None,
        retention_days: 0,
        allow_insecure_http: s3.allow_insecure_http,
        multipart_part_size_bytes: DEFAULT_S3_MULTIPART_PART_BYTES,
        ca_cert_path: s3.ca_cert_path.clone(),
        outage_tolerance_secs: 30,
    })?;
    let target_scope = s3_cache_target_scope(s3)?;
    run_remote_audit_planned_with_cancel(
        cfg,
        &backend,
        &target_scope,
        &s3.subdir,
        s3.skip_sha256_scrub,
        now_utc,
        cancel,
    )
    .await
}

/// Convenience wrapper that runs the S3 audit and persists `alert_state.json` immediately.
pub async fn run_s3_audit(
    cfg: &WatchConfig,
    s3: &WatchS3Config,
    now_utc: DateTime<Utc>,
) -> Result<WatchAuditReport, WatchError> {
    let planned = run_s3_audit_planned(cfg, s3, now_utc).await?;
    planned.next_alert_state.save(&planned.alert_state_path)?;
    Ok(planned.report)
}

/// Backend-generic remote WORM audit used by [`run_s3_audit_planned_with_cancel`] and deterministic
/// unit tests with mock [`StorageBackend`] implementations.
pub async fn run_remote_audit_planned_with_cancel(
    cfg: &WatchConfig,
    backend: &dyn StorageBackend,
    target_scope: &str,
    subdir: &str,
    skip_sha256_scrub: bool,
    now_utc: DateTime<Utc>,
    cancel: Option<&AtomicBool>,
) -> Result<PlannedWatchAudit, WatchError> {
    let op_id = OperationId::new();
    let root_prefix = normalize_rel_path(subdir)?;
    std::fs::create_dir_all(&cfg.state_dir)?;

    let cache_path = cfg.state_dir.join("verified_cache_s3.json");
    let mut cache_dirty = false;
    let mut cache: VerifiedRemoteCache = if cache_path.is_file() {
        let loaded: VerifiedRemoteCache =
            serde_json::from_str(&std::fs::read_to_string(&cache_path)?).unwrap_or_default();
        if !target_scope.is_empty() && loaded.target_scope == target_scope {
            loaded
        } else {
            // Invalidate all cached archive & sidecar digests when the target endpoint/region/bucket
            // changes (or when loading an un-scoped cache) so a different bucket is always scrubbed.
            cache_dirty = true;
            VerifiedRemoteCache {
                target_scope: target_scope.to_string(),
                ..VerifiedRemoteCache::default()
            }
        }
    } else {
        VerifiedRemoteCache {
            target_scope: target_scope.to_string(),
            ..VerifiedRemoteCache::default()
        }
    };

    let mut active_checks = build_active_checks(cfg, !skip_sha256_scrub);
    active_checks.push("target=s3_object_lock".to_string());
    if skip_sha256_scrub {
        active_checks.push("s3_skip_sha256_scrub".to_string());
    }

    let mut files = collect_remote_files(backend, &root_prefix, cancel).await?;
    // Never checked first, then the oldest check, so that a time limit reaches every archive.
    files.sort_by_cached_key(|(rel, _)| {
        cache
            .entries
            .get(rel)
            .filter(|_| !cache.check_ages.is_waiting(&format!("{rel}::sidecar")))
            .map(|e| e.verified_at_epoch)
    });
    let file_index: HashMap<&str, &RemoteEntry> = files
        .iter()
        .map(|(rel, entry)| (rel.as_str(), entry))
        .collect();

    let mut problems = Vec::new();
    let mut counters = AuditCounters::default();
    let mut seen_manifest_keys = HashSet::new();
    let mut manifest_referenced_archives: HashSet<String> = HashSet::new();
    let mut discovered_archives: Vec<(String, DateTime<Utc>)> = Vec::new();
    let mut by_db: BTreeMap<String, AuditedBucket> = BTreeMap::new();
    let mut checkable_files: Vec<CheckableFile> = Vec::new();
    let mut scrub_budget = ScrubBudget::new(cfg);

    let scrub_ttl_secs = cfg.verify_scrub_ttl_hours.saturating_mul(3600);
    let now_epoch = now_utc.timestamp();

    for (rel_key, entry) in &files {
        if is_cancelled(cancel) {
            persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
            return Err(WatchError::Cancelled);
        }
        counters.total_used_bytes = counters.total_used_bytes.saturating_add(entry.size_bytes);

        let name = entry.name.as_str();
        if name.ends_with(PART_FILE_SUFFIX) {
            if let Some(mod_utc) = entry.modified_at_utc
                && now_utc - mod_utc > Duration::hours(cfg.max_stuck_part_age_hours)
            {
                problems.push(format!(
                    "Stuck partial upload found on S3 (> {}h old): '{}'",
                    cfg.max_stuck_part_age_hours, rel_key
                ));
            }
            continue;
        }

        if is_backup_archive_filename(name) {
            let mod_utc = entry.modified_at_utc.unwrap_or(now_utc);
            discovered_archives.push((rel_key.clone(), mod_utc));
            continue;
        }

        if !name.ends_with(MANIFEST_FILE_SUFFIX) {
            continue;
        }

        counters.manifests_total += 1;
        seen_manifest_keys.insert(rel_key.clone());

        if entry.size_bytes > MAX_MANIFEST_BYTES {
            problems.push(format!(
                "Manifest '{rel_key}' exceeds {} MiB safety limit ({} B)",
                MAX_MANIFEST_BYTES / (1024 * 1024),
                entry.size_bytes
            ));
            continue;
        }

        let raw_bytes = match await_cancellable(
            cancel,
            backend.read_bytes_capped(rel_key, MAX_MANIFEST_BYTES as usize),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(StorageError::NotFound(_))) => {
                counters.manifests_total = counters.manifests_total.saturating_sub(1);
                seen_manifest_keys.remove(rel_key);
                continue;
            }
            Ok(Err(StorageError::RemoteManifestInvalid { detail, .. })) => {
                problems.push(format!("Manifest '{rel_key}' rejected: {detail}"));
                continue;
            }
            Ok(Err(err)) => {
                persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                return Err(WatchError::Storage(err));
            }
            Err(err) => {
                persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                return Err(err);
            }
        };
        let raw_json = match String::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(err) => {
                problems.push(format!("Invalid UTF-8 manifest '{rel_key}': {err}"));
                continue;
            }
        };
        let manifest = match BackupManifest::from_json(&raw_json) {
            Ok(m) => m,
            Err(err) => {
                problems.push(format!("Invalid manifest '{rel_key}': {err}"));
                continue;
            }
        };
        if manifest.manifest_file_name() != name {
            problems.push(format!(
                "Manifest filename mismatch for '{rel_key}': expected '{}'",
                manifest.manifest_file_name()
            ));
            continue;
        }

        let parent_dir = rel_key.rsplit_once('/').map_or("", |(p, _)| p);
        let archive_rel = join_rel(parent_dir, &manifest.archive_file_name);
        manifest_referenced_archives.insert(archive_rel.clone());
        if let Some(sc) = manifest.recovery_sidecar.as_ref() {
            manifest_referenced_archives.insert(join_rel(parent_dir, &sc.file_name));
        }

        let lock_expectation = LockExpectation {
            cfg,
            manifest_until: manifest.worm_lock_until_utc,
            created_at_utc: manifest.created_at_utc,
            now_utc,
        };

        if cfg.checks_worm_locks() {
            match await_cancellable(cancel, backend.verify_artifact_lock_status(rel_key)).await {
                Ok(Ok(status)) => {
                    let (_, problem) = lock_expectation.check(
                        &format!("Manifest '{rel_key}'"),
                        status,
                        entry.modified_at_utc,
                    );
                    problems.extend(problem);
                }
                Ok(Err(StorageError::NotFound(_))) => {
                    problems.push(format!(
                        "Manifest '{rel_key}' disappeared during S3 Object Lock check"
                    ));
                    continue;
                }
                Ok(Err(err)) => {
                    persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                    return Err(WatchError::Storage(err));
                }
                Err(err) => {
                    persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                    return Err(err);
                }
            }
        }

        let Some(arch_entry) = file_index.get(archive_rel.as_str()).copied() else {
            problems.push(format!(
                "Missing backup archive on S3 for manifest '{rel_key}': '{}'",
                manifest.archive_file_name
            ));
            if cache.entries.remove(rel_key).is_some() {
                cache_dirty = true;
            }
            continue;
        };

        // Live S3 Object Lock verification on the archive object (never stale-cached).
        if cfg.checks_worm_locks() {
            match await_cancellable(cancel, backend.verify_artifact_lock_status(&archive_rel)).await
            {
                Ok(Ok(status)) => {
                    let (locked, problem) = lock_expectation.check(
                        &format!("Archive '{}'", manifest.archive_file_name),
                        status,
                        arch_entry.modified_at_utc,
                    );
                    if locked {
                        counters.worm_immutable_archives += 1;
                    }
                    problems.extend(problem);
                }
                Ok(Err(StorageError::NotFound(_))) => {
                    problems.push(format!(
                        "Missing backup archive on S3 for manifest '{rel_key}': '{}'",
                        manifest.archive_file_name
                    ));
                    if cache.entries.remove(rel_key).is_some() {
                        cache_dirty = true;
                    }
                    continue;
                }
                Ok(Err(err)) => {
                    persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                    return Err(WatchError::Storage(err));
                }
                Err(err) => {
                    persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                    return Err(err);
                }
            }
        }

        let arch_mod_ms = arch_entry.modified_at_utc.map(|t| t.timestamp_millis());
        let is_fresh = |c: &CachedRemoteDigest| {
            scrub_ttl_secs > 0
                && now_epoch >= c.verified_at_epoch
                && (now_epoch - c.verified_at_epoch) < scrub_ttl_secs
        };
        let scrub_allowed = scrub_budget.allows_next();
        // Extract owned cached digest BEFORE any mutable cache invalidation below so borrows stay disjoint.
        let cached_digest = if arch_entry.size_bytes == manifest.archive_size_bytes {
            cache
                .entries
                .get(rel_key)
                .filter(|c| {
                    c.archive_file_name == manifest.archive_file_name
                        && c.size_bytes == arch_entry.size_bytes
                        && c.modified_epoch_ms == arch_mod_ms
                        && (!scrub_allowed || is_fresh(c))
                })
                .map(|c| (c.computed_sha256.clone(), is_fresh(c)))
        } else {
            None
        };

        let mut archive_corrupt_reason: Option<String> = None;
        if arch_entry.size_bytes != manifest.archive_size_bytes {
            archive_corrupt_reason = Some(format!(
                "Archive size mismatch (SHA-256 checksum MISMATCH) on S3 for '{}' (expected {} B, got {} B)",
                manifest.archive_file_name, manifest.archive_size_bytes, arch_entry.size_bytes
            ));
            if cache.entries.remove(rel_key).is_some() {
                cache_dirty = true;
            }
        }

        let actual_sha = if archive_corrupt_reason.is_some() || skip_sha256_scrub {
            None
        } else if let Some((sha, fresh)) = cached_digest {
            counters.scrub_pending += usize::from(!fresh);
            Some(sha)
        } else if !scrub_allowed {
            // New or changed: without a cache entry it comes first in the next audit.
            counters.scrub_pending += 1;
            if let Some(old) = cache.entries.remove(rel_key) {
                cache.check_ages.invalidated(rel_key, old.verified_at_epoch);
                cache_dirty = true;
            }
            None
        } else {
            let started = std::time::Instant::now();
            match await_cancellable(cancel, backend.compute_remote_sha256(&archive_rel)).await {
                Ok(Ok((sha, streamed_len))) => {
                    if streamed_len != manifest.archive_size_bytes {
                        archive_corrupt_reason = Some(format!(
                            "Archive size mismatch during S3 scrub for '{}' (expected {} B, got {} B)",
                            manifest.archive_file_name, manifest.archive_size_bytes, streamed_len
                        ));
                        None
                    } else {
                        counters.manifests_verified_now += 1;
                        cache.entries.insert(
                            rel_key.clone(),
                            CachedRemoteDigest {
                                archive_file_name: manifest.archive_file_name.clone(),
                                size_bytes: arch_entry.size_bytes,
                                modified_epoch_ms: arch_mod_ms,
                                computed_sha256: sha.clone(),
                                verified_at_epoch: now_epoch,
                            },
                        );
                        cache_dirty = true;
                        if scrub_budget.hashed(started) {
                            persist_cache_if_dirty(&cache_path, &cache, true);
                        }
                        Some(sha)
                    }
                }
                Ok(Err(StorageError::NotFound(_))) => {
                    problems.push(format!(
                        "Missing backup archive on S3 for manifest '{rel_key}': '{}'",
                        manifest.archive_file_name
                    ));
                    continue;
                }
                Ok(Err(err)) => {
                    problems.push(format!(
                        "Failed to read '{}' from S3 for checksum verification: {err}",
                        manifest.archive_file_name
                    ));
                    continue;
                }
                Err(err) => {
                    persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                    return Err(err);
                }
            }
        };

        if archive_corrupt_reason.is_none() {
            checkable_files.push(CheckableFile {
                key: rel_key.clone(),
                file_name: manifest.archive_file_name.clone(),
            });
        }
        if let Some(ref actual_sha) = actual_sha
            && !actual_sha.eq_ignore_ascii_case(&manifest.archive_sha256)
        {
            archive_corrupt_reason = Some(format!(
                "SHA-256 checksum MISMATCH on S3 for '{}'",
                manifest.archive_file_name
            ));
        }

        // Verify optional LZLab parity sidecar (`.lzf` / `.lzr`) including Object Lock & checksum.
        // Deduplicate `counters.degraded_sidecars` so each manifest increments it at most once.
        let mut intact_sidecar_hint: Option<String> = None;
        if let Some(sc) = manifest.recovery_sidecar.as_ref() {
            let sidecar_rel = join_rel(parent_dir, &sc.file_name);
            let sidecar_cache_key = format!("{rel_key}::sidecar");
            seen_manifest_keys.insert(sidecar_cache_key.clone());
            let mut sidecar_degraded = false;

            match file_index.get(sidecar_rel.as_str()).copied() {
                Some(sc_entry) => {
                    let mut sidecar_missing = false;
                    if cfg.checks_worm_locks() {
                        match await_cancellable(
                            cancel,
                            backend.verify_artifact_lock_status(&sidecar_rel),
                        )
                        .await
                        {
                            Ok(Ok(status)) => {
                                let (_, problem) = lock_expectation.check(
                                    &format!(
                                        "Degraded parity protection for '{}': recovery sidecar '{}'",
                                        manifest.archive_file_name, sc.file_name
                                    ),
                                    status,
                                    sc_entry.modified_at_utc,
                                );
                                if let Some(msg) = problem {
                                    sidecar_degraded = true;
                                    problems.push(msg);
                                }
                            }
                            Ok(Err(StorageError::NotFound(_))) => {
                                sidecar_degraded = true;
                                sidecar_missing = true;
                                problems.push(format!(
                                    "Degraded parity protection for '{}': recovery sidecar '{}' disappeared on S3",
                                    manifest.archive_file_name, sc.file_name
                                ));
                                if cache.entries.remove(&sidecar_cache_key).is_some() {
                                    cache_dirty = true;
                                }
                            }
                            Ok(Err(err)) => {
                                persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                                return Err(WatchError::Storage(err));
                            }
                            Err(err) => {
                                persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                                return Err(err);
                            }
                        }
                    }

                    if sidecar_missing {
                        // Sidecar vanished during lock HEAD check; do not re-fetch or double-report.
                    } else if sc_entry.size_bytes != sc.size_bytes {
                        sidecar_degraded = true;
                        problems.push(format!(
                            "Degraded parity protection for '{}': recovery sidecar '{}' size mismatch (expected {} B, got {} B)",
                            manifest.archive_file_name,
                            sc.file_name,
                            sc.size_bytes,
                            sc_entry.size_bytes
                        ));
                        if cache.entries.remove(&sidecar_cache_key).is_some() {
                            cache_dirty = true;
                        }
                    } else if !skip_sha256_scrub {
                        checkable_files.push(CheckableFile {
                            key: sidecar_cache_key.clone(),
                            file_name: sc.file_name.clone(),
                        });
                        let sc_mod_ms = sc_entry.modified_at_utc.map(|t| t.timestamp_millis());
                        let sc_cached_digest = cache
                            .entries
                            .get(&sidecar_cache_key)
                            .filter(|c| {
                                c.archive_file_name == sc.file_name
                                    && c.size_bytes == sc_entry.size_bytes
                                    && c.modified_epoch_ms == sc_mod_ms
                                    && (!scrub_allowed || is_fresh(c))
                            })
                            .map(|c| (c.computed_sha256.clone(), is_fresh(c)));
                        // Checked together with its archive, so that it cannot fall behind.
                        let sc_sha_opt = if let Some((sha, fresh)) = sc_cached_digest {
                            counters.scrub_pending += usize::from(!fresh);
                            Some(sha)
                        } else if !scrub_allowed {
                            counters.scrub_pending += 1;
                            if let Some(old) = cache.entries.remove(&sidecar_cache_key) {
                                cache
                                    .check_ages
                                    .invalidated(&sidecar_cache_key, old.verified_at_epoch);
                                cache_dirty = true;
                            }
                            None
                        } else {
                            let started = std::time::Instant::now();
                            match await_cancellable(
                                cancel,
                                backend.compute_remote_sha256(&sidecar_rel),
                            )
                            .await
                            {
                                Ok(Ok((sha, _))) => {
                                    cache.entries.insert(
                                        sidecar_cache_key,
                                        CachedRemoteDigest {
                                            archive_file_name: sc.file_name.clone(),
                                            size_bytes: sc_entry.size_bytes,
                                            modified_epoch_ms: sc_mod_ms,
                                            computed_sha256: sha.clone(),
                                            verified_at_epoch: now_epoch,
                                        },
                                    );
                                    cache_dirty = true;
                                    if scrub_budget.hashed(started) {
                                        persist_cache_if_dirty(&cache_path, &cache, true);
                                    }
                                    Some(sha)
                                }
                                Ok(Err(err)) => {
                                    sidecar_degraded = true;
                                    problems.push(format!(
                                        "Degraded parity protection for '{}': failed to read recovery sidecar '{}' from S3: {err}",
                                        manifest.archive_file_name, sc.file_name
                                    ));
                                    None
                                }
                                Err(err) => {
                                    persist_cache_if_dirty(&cache_path, &cache, cache_dirty);
                                    return Err(err);
                                }
                            }
                        };
                        if let Some(actual_sc_sha) = sc_sha_opt {
                            if !actual_sc_sha.eq_ignore_ascii_case(&sc.sha256) {
                                sidecar_degraded = true;
                                problems.push(format!(
                                    "Degraded parity protection for '{}': recovery sidecar '{}' SHA-256 mismatch",
                                    manifest.archive_file_name, sc.file_name
                                ));
                            } else {
                                intact_sidecar_hint = Some(format!(
                                    "intact LZLab recovery sidecar '{}' (K={}) available for `db2worm-restore repair`",
                                    sc.file_name, sc.parity_k
                                ));
                            }
                        }
                    }
                }
                None => {
                    sidecar_degraded = true;
                    problems.push(format!(
                        "Degraded parity protection for '{}': recovery sidecar '{}' is missing on S3",
                        manifest.archive_file_name, sc.file_name
                    ));
                    if cache.entries.remove(&sidecar_cache_key).is_some() {
                        cache_dirty = true;
                    }
                }
            }
            if sidecar_degraded {
                counters.degraded_sidecars += 1;
            }
        }

        if let Some(corrupt_msg) = archive_corrupt_reason {
            if let Some(hint) = intact_sidecar_hint {
                problems.push(format!("{corrupt_msg} — {hint}"));
            } else {
                problems.push(corrupt_msg);
            }
            continue;
        }

        let (bucket_key, display_name) = manifest_bucket_key(&manifest);
        let engine = manifest.engine;
        by_db
            .entry(bucket_key)
            .or_insert_with(|| AuditedBucket {
                display_name,
                database_name: manifest.database_name.clone(),
                engine,
                source_id: manifest.source_id.clone(),
                manifests: Vec::new(),
            })
            .manifests
            .push(manifest);
    }

    for (arch_rel, mod_utc) in &discovered_archives {
        if !manifest_referenced_archives.contains(arch_rel)
            && now_utc - *mod_utc > Duration::minutes(cfg.orphan_archive_grace_minutes)
        {
            counters.orphaned_archives += 1;
            problems.push(format!(
                "Orphaned archive without manifest on S3 (> {} min old): '{}'",
                cfg.orphan_archive_grace_minutes, arch_rel
            ));
        }
    }

    let before_retain = cache.entries.len();
    cache.entries.retain(|k, _| seen_manifest_keys.contains(k));
    if cache.entries.len() != before_retain {
        cache_dirty = true;
    }
    let mut check_ages = cache.check_ages.clone();
    if skip_sha256_scrub {
        check_ages.suspend();
        counters.contents_not_checked = true;
    } else {
        let ages = check_ages.summarize(
            cfg,
            op_id,
            now_epoch,
            &checkable_files,
            &seen_manifest_keys,
            |key| cache.entries.get(key).map(|e| e.verified_at_epoch),
        );
        counters.scrub_overdue = ages.overdue;
        counters.oldest_check_at_utc = ages.oldest_check_at_utc;
        problems.extend(ages.problem);
    }
    if check_ages != cache.check_ages {
        cache.check_ages = check_ages;
        cache_dirty = true;
    }
    if cache_dirty {
        write_file_atomic(&cache_path, &serde_json::to_string(&cache)?)?;
    }

    evaluate_inventory_and_plan(
        cfg,
        op_id,
        now_utc,
        "S3",
        "No backup manifests found under S3 prefix (empty bucket or wrong subdirectory)",
        counters,
        active_checks,
        problems,
        &by_db,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use db2worm_core::{
        BackupId, BackupKind, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MANIFEST_SCHEMA_VERSION_V2, RecoveryProtectionStatus, RecoverySidecarFormat,
        RecoverySidecarMetadata,
    };
    use db2worm_storage::sha256_hex;
    use tempfile::tempdir;

    use super::*;

    #[derive(Clone)]
    struct MockObj {
        bytes: Vec<u8>,
        modified_at_utc: Option<DateTime<Utc>>,
        lock_status: Option<ArtifactWormStatus>,
        /// Optional override to simulate an object disappearing between LIST and GET/HEAD.
        fail_read_not_found: bool,
        fail_read_err: bool,
        fail_lock_not_found: bool,
        fail_lock_err: bool,
    }

    const TEST_SCOPE: &str = "s3|https://s3.example.test|us-east-1|worm-a";

    #[derive(Default)]
    struct MockS3Backend {
        objects: Mutex<BTreeMap<String, MockObj>>,
        sha_calls: Mutex<usize>,
        sha_delay_ms: Mutex<u64>,
    }

    impl MockS3Backend {
        fn put(
            &self,
            rel: &str,
            bytes: Vec<u8>,
            modified: DateTime<Utc>,
            lock: Option<ArtifactWormStatus>,
        ) {
            self.objects.lock().unwrap().insert(
                rel.to_string(),
                MockObj {
                    bytes,
                    modified_at_utc: Some(modified),
                    lock_status: lock,
                    fail_read_not_found: false,
                    fail_read_err: false,
                    fail_lock_not_found: false,
                    fail_lock_err: false,
                },
            );
        }

        fn sha_call_count(&self) -> usize {
            *self.sha_calls.lock().unwrap()
        }
    }

    #[async_trait]
    impl StorageBackend for MockS3Backend {
        async fn ensure_dir(&self, _rel_dir: &str) -> Result<(), StorageError> {
            Ok(())
        }

        async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
            let norm = normalize_rel_path(rel_dir)?;
            let prefix = if norm.is_empty() {
                String::new()
            } else {
                format!("{norm}/")
            };
            let guard = self.objects.lock().unwrap();
            let mut dirs = HashSet::new();
            let mut out = Vec::new();
            for (k, obj) in guard.iter() {
                let Some(rest) = k.strip_prefix(&prefix) else {
                    continue;
                };
                if let Some((dir_name, _)) = rest.split_once('/') {
                    if dirs.insert(dir_name.to_string()) {
                        out.push(RemoteEntry {
                            name: dir_name.to_string(),
                            is_dir: true,
                            size_bytes: 0,
                            modified_at_utc: None,
                        });
                    }
                } else {
                    out.push(RemoteEntry {
                        name: rest.to_string(),
                        is_dir: false,
                        size_bytes: obj.bytes.len() as u64,
                        modified_at_utc: obj.modified_at_utc,
                    });
                }
            }
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        }

        async fn write_file_from_local(
            &self,
            _local_path: &Path,
            _rel_dest: &str,
        ) -> Result<u64, StorageError> {
            unreachable!("watcher is strictly read-only")
        }

        async fn write_bytes(&self, _rel_dest: &str, _data: &[u8]) -> Result<(), StorageError> {
            unreachable!("watcher is strictly read-only")
        }

        async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
            let guard = self.objects.lock().unwrap();
            let obj = guard
                .get(rel_path)
                .ok_or_else(|| StorageError::NotFound(rel_path.to_string()))?;
            if obj.fail_read_not_found {
                return Err(StorageError::NotFound(rel_path.to_string()));
            }
            if obj.fail_read_err {
                return Err(StorageError::S3("simulated S3 read error".to_string()));
            }
            Ok(obj.bytes.clone())
        }

        async fn compute_remote_sha256(
            &self,
            rel_path: &str,
        ) -> Result<(String, u64), StorageError> {
            *self.sha_calls.lock().unwrap() += 1;
            let delay_ms = *self.sha_delay_ms.lock().unwrap();
            if delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            let data = self.read_bytes(rel_path).await?;
            Ok((sha256_hex(&data), data.len() as u64))
        }

        async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
            let guard = self.objects.lock().unwrap();
            Ok(guard.get(rel_path).map(|o| o.bytes.len() as u64))
        }

        async fn rename_no_replace(
            &self,
            _from_rel: &str,
            _to_rel: &str,
        ) -> Result<(), StorageError> {
            unreachable!("watcher is strictly read-only")
        }

        async fn overwrite_existing(
            &self,
            _rel_path: &str,
            _data: &[u8],
        ) -> Result<(), StorageError> {
            unreachable!("watcher is strictly read-only")
        }

        async fn delete_file(&self, _rel_path: &str) -> Result<(), StorageError> {
            unreachable!("watcher is strictly read-only")
        }

        async fn verify_artifact_lock_status(
            &self,
            rel_path: &str,
        ) -> Result<Option<ArtifactWormStatus>, StorageError> {
            let guard = self.objects.lock().unwrap();
            let obj = guard
                .get(rel_path)
                .ok_or_else(|| StorageError::NotFound(rel_path.to_string()))?;
            if obj.fail_lock_not_found {
                return Err(StorageError::NotFound(rel_path.to_string()));
            }
            if obj.fail_lock_err {
                return Err(StorageError::S3("simulated S3 HEAD error".to_string()));
            }
            Ok(obj.lock_status)
        }
    }

    fn make_sidecar(file_name: &str, bytes: &[u8]) -> RecoverySidecarMetadata {
        RecoverySidecarMetadata {
            file_name: file_name.to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            format: RecoverySidecarFormat::Lzrf01,
            parity_k: 16,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: RecoveryProtectionStatus::Verified,
        }
    }

    fn make_manifest(
        db: &str,
        archive_name: &str,
        archive_bytes: &[u8],
        created: DateTime<Utc>,
        lock_until: Option<DateTime<Utc>>,
        sidecar: Option<RecoverySidecarMetadata>,
    ) -> BackupManifest {
        let schema_version = if sidecar.is_some() {
            MANIFEST_SCHEMA_VERSION_V2
        } else {
            MANIFEST_SCHEMA_VERSION
        };
        BackupManifest {
            schema_version,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: db.to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: archive_name.to_string(),
            archive_size_bytes: archive_bytes.len() as u64,
            archive_sha256: sha256_hex(archive_bytes),
            original_file_name: format!("{db}.dump"),
            original_size_bytes: archive_bytes.len() as u64,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.22".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: sidecar,
            lzlab_variant: None,
            worm_lock_until_utc: lock_until,
            pg_pitr: None,
        }
    }

    fn compliance_lock(until: DateTime<Utc>) -> Option<ArtifactWormStatus> {
        Some(ArtifactWormStatus {
            level: WormProtectionLevel::Verified,
            retain_until_utc: Some(until),
            compliance_mode: true,
        })
    }

    #[tokio::test]
    async fn s3_audit_verifies_compliance_locks_scrub_cache_and_sidecar() {
        let dir = tempdir().unwrap();
        let now = Utc::now();
        let lock_until = now + Duration::days(30);
        let backend = MockS3Backend::default();

        let arch_bytes = b"encrypted-pg-backup-bytes".to_vec();
        let sc_bytes = b"LZRF01-parity-sidecar".to_vec();
        let sc = make_sidecar("pg_full.7z.lzf", &sc_bytes);
        let manifest = make_manifest(
            "appdb",
            "pg_full.7z",
            &arch_bytes,
            now - Duration::minutes(10),
            Some(lock_until),
            Some(sc),
        );
        let manifest_bytes = manifest.to_pretty_json().unwrap().into_bytes();

        backend.put(
            "DB2WORM/appdb/FULL/pg_full.7z",
            arch_bytes,
            now - Duration::minutes(10),
            compliance_lock(lock_until),
        );
        backend.put(
            "DB2WORM/appdb/FULL/pg_full.7z.lzf",
            sc_bytes,
            now - Duration::minutes(10),
            compliance_lock(lock_until),
        );
        backend.put(
            "DB2WORM/appdb/FULL/pg_full.7z.manifest.json",
            manifest_bytes,
            now - Duration::minutes(10),
            compliance_lock(lock_until),
        );
        // Ignored internal dirs must never be scanned.
        backend.put(
            "DB2WORM/_worm_probes/probe.txt",
            b"probe".to_vec(),
            now - Duration::hours(5),
            None,
        );
        backend.put(
            "DB2WORM/@eaDir/meta.7z",
            b"meta".to_vec(),
            now - Duration::hours(5),
            None,
        );

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            required_databases: vec!["appdb:postgresql:full".to_string()],
            require_worm_locked: true,
            worm_lock_grace_minutes: 0,
            verify_scrub_ttl_hours: 24,
            ..WatchConfig::default()
        };

        // First audit streams SHA-256 of archive + sidecar.
        let planned = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap();
        assert!(
            planned.report.healthy,
            "problems: {:?}",
            planned.report.problems
        );
        assert_eq!(planned.report.manifests_total, 1);
        assert_eq!(planned.report.manifests_verified_now, 1);
        assert_eq!(planned.report.worm_immutable_archives, 1);
        assert_eq!(planned.report.orphaned_archives, 0);
        assert_eq!(planned.report.degraded_sidecars, 0);
        assert_eq!(backend.sha_call_count(), 2);

        // Second audit within scrub TTL reuses cached SHA-256 while still verifying live HEAD locks.
        let planned2 = run_remote_audit_planned_with_cancel(
            &cfg,
            &backend,
            TEST_SCOPE,
            "DB2WORM",
            false,
            now + Duration::minutes(5),
            None,
        )
        .await
        .unwrap();
        assert!(planned2.report.healthy);
        assert_eq!(planned2.report.manifests_verified_now, 0);
        assert_eq!(planned2.report.worm_immutable_archives, 1);
        assert_eq!(backend.sha_call_count(), 2);

        // Skipping SHA-256 scrub adds active_checks marker and does zero extra GETs.
        let mut cfg_zero_ttl = cfg.clone();
        cfg_zero_ttl.verify_scrub_ttl_hours = 0;
        let planned3 = run_remote_audit_planned_with_cancel(
            &cfg_zero_ttl,
            &backend,
            TEST_SCOPE,
            "DB2WORM",
            true,
            now + Duration::minutes(10),
            None,
        )
        .await
        .unwrap();
        assert!(planned3.report.healthy);
        assert!(
            planned3
                .report
                .active_checks
                .contains(&"s3_skip_sha256_scrub".to_string())
        );
        assert_eq!(backend.sha_call_count(), 2);
    }

    #[tokio::test]
    async fn s3_scrub_limit_leaves_the_rest_for_the_next_audit() {
        let dir = tempdir().unwrap();
        let now = Utc::now();
        let backend = MockS3Backend::default();
        for db in ["a", "b"] {
            let archive = format!("payload-{db}").into_bytes();
            let sidecar = b"sidecar".to_vec();
            let created = now - Duration::minutes(5);
            let manifest = make_manifest(
                db,
                "x.7z",
                &archive,
                created,
                None,
                Some(make_sidecar("x.7z.lzf", &sidecar)),
            );
            let json = manifest.to_pretty_json().unwrap().into_bytes();
            backend.put(&format!("{db}/FULL/x.7z"), archive, created, None);
            backend.put(&format!("{db}/FULL/x.7z.lzf"), sidecar, created, None);
            backend.put(
                &format!("{db}/FULL/x.7z.manifest.json"),
                json,
                created,
                None,
            );
        }
        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            max_full_age_hours: 10_000,
            // Used up by the first archive; its sidecar belongs to it.
            scrub_time_limit: Some(std::time::Duration::from_nanos(1)),
            verify_scrub_ttl_hours: 168,
            scrub_max_age_hours: 216,
            ..WatchConfig::default()
        };
        let later = now + Duration::hours(200);
        for (at, pending, sha_calls) in [(now, 2, 2), (now, 0, 4), (later, 2, 6), (later, 0, 8)] {
            let audit = run_remote_audit_planned_with_cancel(
                &cfg, &backend, TEST_SCOPE, "", false, at, None,
            );
            let report = audit.await.unwrap().report;
            assert!(report.healthy, "{:?}", report.problems);
            assert_eq!(report.scrub_pending, pending);
            assert_eq!(backend.sha_call_count(), sha_calls);
        }

        // Too late: reported until everything was checked. Without any check, that is stated
        // instead of an alarm.
        let late = later + Duration::hours(217);
        for (skip, limit, overdue, healthy) in [
            (false, Some(std::time::Duration::ZERO), 4, false),
            (true, None, 0, true),
            (false, None, 0, true),
        ] {
            let cfg = WatchConfig {
                scrub_time_limit: limit,
                ..cfg.clone()
            };
            let audit = run_remote_audit_planned_with_cancel(
                &cfg, &backend, TEST_SCOPE, "", skip, late, None,
            );
            let report = audit.await.unwrap().report;
            assert_eq!(report.healthy, healthy, "{:?}", report.problems);
            assert_eq!(report.scrub_overdue, overdue);
            assert_eq!(report.contents_not_checked, skip);
            assert_eq!(report.oldest_check_at_utc.is_none(), skip);
        }
    }

    #[tokio::test]
    async fn s3_audit_flags_locks_below_the_minimum_even_when_the_manifest_agrees() {
        let now = Utc::now();
        let uploaded = now - Duration::hours(3);
        let audit = |lock_until: DateTime<Utc>, created: DateTime<Utc>, min_days: u32, at| async move {
            let dir = tempdir().unwrap();
            let backend = MockS3Backend::default();
            let arch = b"archive-payload".to_vec();
            let sc_bytes = b"sidecar-payload".to_vec();
            let manifest = make_manifest(
                "db1",
                "db.7z",
                &arch,
                created,
                Some(lock_until),
                Some(make_sidecar("db.7z.lzf", &sc_bytes)),
            );
            let manifest_bytes = manifest.to_pretty_json().unwrap().into_bytes();
            for (name, bytes) in [
                ("db.7z", arch),
                ("db.7z.manifest.json", manifest_bytes),
                ("db.7z.lzf", sc_bytes),
            ] {
                backend.put(
                    &format!("DB2WORM/db1/FULL/{name}"),
                    bytes,
                    uploaded,
                    compliance_lock(lock_until),
                );
            }
            let cfg = WatchConfig {
                state_dir: dir.path().to_path_buf(),
                min_worm_lock_days: min_days,
                ..WatchConfig::default()
            };
            run_remote_audit_planned_with_cancel(
                &cfg, &backend, TEST_SCOPE, "DB2WORM", true, at, None,
            )
            .await
            .unwrap()
            .report
        };
        let too_early = |problems: &[String]| {
            problems
                .iter()
                .filter(|p| p.contains("ends too early"))
                .count()
        };

        // A taken-over server locks for one day and writes the same date into the manifest.
        let short = uploaded + Duration::days(1);
        let rep = audit(short, uploaded, 30, now).await;
        assert!(!rep.healthy);
        assert_eq!(too_early(&rep.problems), 3, "{:?}", rep.problems);
        assert_eq!(rep.degraded_sidecars, 1);
        assert!(rep.active_checks.contains(&"min_worm_lock=30d".to_string()));

        // Backdating the manifest does not help: the storage's own upload time counts.
        let rep = audit(short, uploaded - Duration::days(40), 30, now).await;
        assert_eq!(too_early(&rep.problems), 3, "{:?}", rep.problems);

        // The alarm stays after the short lock has run out, until the minimum is over.
        let rep = audit(short, uploaded, 30, uploaded + Duration::days(10)).await;
        assert_eq!(too_early(&rep.problems), 3, "{:?}", rep.problems);
        let rep = audit(short, uploaded, 30, uploaded + Duration::days(31)).await;
        assert_eq!(too_early(&rep.problems), 0, "{:?}", rep.problems);

        // Without a minimum the watcher only has the manifest to compare with.
        let rep = audit(short, uploaded, 0, now).await;
        assert_eq!(too_early(&rep.problems), 0, "{:?}", rep.problems);

        // A full lock passes, also when the server clock runs slightly behind the storage.
        let slow_clock = uploaded + Duration::days(30) - Duration::minutes(59);
        let rep = audit(slow_clock, uploaded, 30, now).await;
        assert!(rep.healthy, "{:?}", rep.problems);
        assert_eq!(rep.worm_immutable_archives, 1);
        let too_short = uploaded + Duration::days(30) - Duration::minutes(61);
        let rep = audit(too_short, uploaded, 30, now).await;
        assert_eq!(too_early(&rep.problems), 3, "{:?}", rep.problems);
    }

    #[tokio::test]
    async fn s3_audit_flags_governance_unlocked_shortened_and_expired_locks() {
        let dir = tempdir().unwrap();
        let now = Utc::now();
        let backend = MockS3Backend::default();

        let arch = b"archive-payload".to_vec();
        let sc_bytes = b"sidecar-payload".to_vec();
        let sc = make_sidecar("db.7z.lzf", &sc_bytes);
        let manifest = make_manifest(
            "db1",
            "db.7z",
            &arch,
            now - Duration::hours(1),
            Some(now + Duration::days(30)),
            Some(sc),
        );
        let manifest_bytes = manifest.to_pretty_json().unwrap().into_bytes();

        // GOVERNANCE mode is NOT Compliance-verified; manifest has None; sidecar has expired Compliance.
        backend.put(
            "DB2WORM/db1/FULL/db.7z",
            arch.clone(),
            now - Duration::hours(1),
            Some(ArtifactWormStatus {
                level: WormProtectionLevel::Configured,
                retain_until_utc: Some(now + Duration::days(30)),
                compliance_mode: false,
            }),
        );
        backend.put(
            "DB2WORM/db1/FULL/db.7z.manifest.json",
            manifest_bytes.clone(),
            now - Duration::hours(1),
            None,
        );
        backend.put(
            "DB2WORM/db1/FULL/db.7z.lzf",
            sc_bytes.clone(),
            now - Duration::hours(1),
            compliance_lock(now - Duration::minutes(1)),
        );

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            require_worm_locked: true,
            worm_lock_grace_minutes: 5,
            ..WatchConfig::default()
        };

        let rep = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", true, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(!rep.healthy);
        assert_eq!(rep.worm_immutable_archives, 0);
        assert_eq!(rep.degraded_sidecars, 1);
        assert!(rep.problems.iter().any(|p| {
            p.contains("Manifest 'DB2WORM/db1/FULL/db.7z.manifest.json' is NOT S3 Object Lock")
        }));
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("Archive 'db.7z' is NOT S3 Object Lock COMPLIANCE-protected"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("recovery sidecar 'db.7z.lzf' is NOT S3 Object Lock"))
        );

        // Shortened retain-until compared to manifest expectation is caught on archive, manifest, AND sidecar!
        backend.put(
            "DB2WORM/db1/FULL/db.7z",
            arch,
            now - Duration::hours(1),
            compliance_lock(now + Duration::days(1)),
        );
        backend.put(
            "DB2WORM/db1/FULL/db.7z.manifest.json",
            manifest_bytes,
            now - Duration::hours(1),
            compliance_lock(now + Duration::days(2)),
        );
        backend.put(
            "DB2WORM/db1/FULL/db.7z.lzf",
            sc_bytes,
            now - Duration::hours(1),
            compliance_lock(now + Duration::days(3)),
        );
        let rep2 = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", true, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(!rep2.healthy);
        assert_eq!(rep2.worm_immutable_archives, 1);
        assert_eq!(rep2.degraded_sidecars, 1);
        assert!(rep2.problems.iter().any(|p| {
            p.contains("Archive 'db.7z'") && p.contains("earlier than manifest expectation")
        }));
        assert!(rep2.problems.iter().any(|p| {
            p.contains("Manifest 'DB2WORM/db1/FULL/db.7z.manifest.json'")
                && p.contains("earlier than manifest expectation")
        }));
        assert!(rep2.problems.iter().any(|p| {
            p.contains("recovery sidecar 'db.7z.lzf'")
                && p.contains("earlier than manifest expectation")
        }));
    }

    #[tokio::test]
    async fn s3_audit_detects_corrupt_archive_sidecar_orphans_stuck_part_and_bad_manifests() {
        let dir = tempdir().unwrap();
        let now = Utc::now();
        let backend = MockS3Backend::default();

        // 1. Corrupt same-size archive with intact sidecar -> repairability hint + excluded from by_db.
        let orig_arch = b"good-archive-bytes-0123".to_vec();
        let bad_arch = b"BAD!-archive-bytes-0123".to_vec();
        let sc_bytes = b"LZRF01-intact-parity".to_vec();
        let sc = make_sidecar("corrupt.7z.lzf", &sc_bytes);
        let m1 = make_manifest("db_bad", "corrupt.7z", &orig_arch, now, None, Some(sc));
        backend.put("DB2WORM/db_bad/FULL/corrupt.7z", bad_arch, now, None);
        backend.put("DB2WORM/db_bad/FULL/corrupt.7z.lzf", sc_bytes, now, None);
        backend.put(
            "DB2WORM/db_bad/FULL/corrupt.7z.manifest.json",
            m1.to_pretty_json().unwrap().into_bytes(),
            now,
            None,
        );

        // 2. Truncated archive + missing sidecar.
        let sc_missing = RecoverySidecarMetadata {
            file_name: "trunc.7z.lzf".to_string(),
            size_bytes: 12,
            sha256: "a".repeat(64),
            format: RecoverySidecarFormat::Lzrf01,
            parity_k: 16,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: RecoveryProtectionStatus::Verified,
        };
        let m2 = make_manifest(
            "db_trunc",
            "trunc.7z",
            b"1234567890",
            now,
            None,
            Some(sc_missing),
        );
        backend.put("DB2WORM/db_trunc/FULL/trunc.7z", b"123".to_vec(), now, None);
        backend.put(
            "DB2WORM/db_trunc/FULL/trunc.7z.manifest.json",
            m2.to_pretty_json().unwrap().into_bytes(),
            now,
            None,
        );

        // 3. Missing archive for manifest.
        let m3 = make_manifest("db_miss", "missing.7z", b"abc", now, None, None);
        backend.put(
            "DB2WORM/db_miss/FULL/missing.7z.manifest.json",
            m3.to_pretty_json().unwrap().into_bytes(),
            now,
            None,
        );

        // 4. Invalid UTF-8, invalid JSON, filename mismatch, stuck .part, orphan archive, ignored file.
        backend.put(
            "DB2WORM/bad/FULL/utf8.7z.manifest.json",
            vec![0xff, 0xfe],
            now,
            None,
        );
        backend.put(
            "DB2WORM/bad/FULL/json.7z.manifest.json",
            b"{broken".to_vec(),
            now,
            None,
        );
        let m_wrong_name = make_manifest("db_name", "real.7z", b"abc", now, None, None);
        backend.put(
            "DB2WORM/bad/FULL/wrong.7z.manifest.json",
            m_wrong_name.to_pretty_json().unwrap().into_bytes(),
            now,
            None,
        );
        backend.put(
            "DB2WORM/db_bad/FULL/stuck.7z.part",
            b"partial".to_vec(),
            now - Duration::hours(48),
            None,
        );
        backend.put(
            "DB2WORM/db_bad/FULL/orphan.7z",
            b"orphan".to_vec(),
            now - Duration::hours(2),
            None,
        );
        backend.put("DB2WORM/README.txt", b"notes".to_vec(), now, None);

        // 5. Intact archive with corrupt sidecar (size mismatch & sha mismatch tested below).
        let sc_bad_bytes = b"CORRUPT-sidecar".to_vec();
        let sc_expect = RecoverySidecarMetadata {
            file_name: "ok.7z.lzf".to_string(),
            size_bytes: sc_bad_bytes.len() as u64,
            sha256: "b".repeat(64),
            format: RecoverySidecarFormat::Lzrf01,
            parity_k: 16,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: RecoveryProtectionStatus::Verified,
        };
        let m_ok = make_manifest("db_ok", "ok.7z", b"ok-data", now, None, Some(sc_expect));
        backend.put("DB2WORM/db_ok/FULL/ok.7z", b"ok-data".to_vec(), now, None);
        backend.put("DB2WORM/db_ok/FULL/ok.7z.lzf", sc_bad_bytes, now, None);
        backend.put(
            "DB2WORM/db_ok/FULL/ok.7z.manifest.json",
            m_ok.to_pretty_json().unwrap().into_bytes(),
            now,
            None,
        );

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            verify_scrub_ttl_hours: 0,
            ..WatchConfig::default()
        };
        let rep = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(!rep.healthy);
        assert_eq!(rep.orphaned_archives, 1);
        assert_eq!(rep.degraded_sidecars, 2);
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("SHA-256 checksum MISMATCH on S3")
                    && p.contains("intact LZLab recovery sidecar"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("Archive size mismatch"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("Missing backup archive on S3"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("Invalid UTF-8 manifest"))
        );
        assert!(rep.problems.iter().any(|p| p.contains("Invalid manifest")));
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("Manifest filename mismatch"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("Stuck partial upload found on S3"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("Orphaned archive without manifest on S3"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("recovery sidecar 'ok.7z.lzf' SHA-256 mismatch"))
        );
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("recovery sidecar 'trunc.7z.lzf' is missing on S3"))
        );

        // Sidecar size mismatch & read error branches.
        backend.put("DB2WORM/db_ok/FULL/ok.7z.lzf", b"short".to_vec(), now, None);
        let rep_sz = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep_sz
                .problems
                .iter()
                .any(|p| p.contains("recovery sidecar 'ok.7z.lzf' size mismatch"))
        );
    }

    #[tokio::test]
    async fn s3_audit_handles_cancellation_disappearing_objects_and_config_errors() {
        let dir = tempdir().unwrap();
        let now = Utc::now();
        let backend = MockS3Backend::default();
        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            ..WatchConfig::default()
        };

        // Pre-cancelled flag aborts cleanly.
        let cancel = AtomicBool::new(true);
        assert!(matches!(
            run_remote_audit_planned_with_cancel(
                &cfg,
                &backend,
                TEST_SCOPE,
                "DB2WORM",
                false,
                now,
                Some(&cancel)
            )
            .await,
            Err(WatchError::Cancelled)
        ));

        // Empty bucket fails closed unless allow_empty_inventory = true.
        let empty_rep =
            run_remote_audit_planned_with_cancel(&cfg, &backend, TEST_SCOPE, "", false, now, None)
                .await
                .unwrap()
                .report;
        assert!(!empty_rep.healthy);
        assert!(
            empty_rep
                .problems
                .iter()
                .any(|p| p.contains("No backup manifests found under S3 prefix"))
        );

        // Simulated read error on archive records problem without panicking; fatal lock error propagates.
        let m = make_manifest("db_err", "e.7z", b"payload", now, None, None);
        backend.put("DB2WORM/db_err/FULL/e.7z", b"payload".to_vec(), now, None);
        backend.put(
            "DB2WORM/db_err/FULL/e.7z.manifest.json",
            m.to_pretty_json().unwrap().into_bytes(),
            now,
            None,
        );
        backend
            .objects
            .lock()
            .unwrap()
            .get_mut("DB2WORM/db_err/FULL/e.7z")
            .unwrap()
            .fail_read_err = true;
        let err_rep = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(!err_rep.healthy);
        assert!(
            err_rep
                .problems
                .iter()
                .any(|p| p.contains("Failed to read 'e.7z' from S3"))
        );

        // `run_s3_audit` rejects plaintext http:// when allow_insecure_http = false.
        let insecure_s3 = WatchS3Config {
            endpoint: "http://127.0.0.1:9000".to_string(),
            region: "us-east-1".to_string(),
            bucket: "b".to_string(),
            subdir: "DB2WORM".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            ca_cert_path: None,
            allow_insecure_http: false,
            skip_sha256_scrub: false,
        };
        assert!(matches!(
            run_s3_audit(&cfg, &insecure_s3, now).await,
            Err(WatchError::Storage(_))
        ));
    }

    #[tokio::test]
    async fn s3_audit_covers_disappearing_objects_oversized_manifests_cache_prune_and_lock_errors()
    {
        let dir = tempdir().unwrap();
        let now = Utc::now();
        let lock_until = now + Duration::days(10);
        let backend = MockS3Backend::default();

        // Seed archive + sidecar and warm the cache first.
        let arch = b"archive-bytes-for-cache".to_vec();
        let sc_bytes = b"sidecar-bytes-for-cache".to_vec();
        let sc = make_sidecar("a.7z.lzf", &sc_bytes);
        let m = make_manifest("db_a", "a.7z", &arch, now, Some(lock_until), Some(sc));
        backend.put(
            "DB2WORM/db_a/FULL/a.7z",
            arch.clone(),
            now,
            compliance_lock(lock_until),
        );
        backend.put(
            "DB2WORM/db_a/FULL/a.7z.lzf",
            sc_bytes.clone(),
            now,
            compliance_lock(lock_until),
        );
        backend.put(
            "DB2WORM/db_a/FULL/a.7z.manifest.json",
            m.to_pretty_json().unwrap().into_bytes(),
            now,
            compliance_lock(lock_until),
        );
        // Oversized manifest (> 4 MiB) and deep path (> MAX_SCAN_DEPTH).
        backend.put(
            "DB2WORM/big/FULL/huge.7z.manifest.json",
            vec![b' '; (MAX_MANIFEST_BYTES as usize) + 16],
            now,
            None,
        );
        let deep_path = format!(
            "DB2WORM/{}/deep.7z.manifest.json",
            vec!["d"; MAX_SCAN_DEPTH + 2].join("/")
        );
        backend.put(&deep_path, b"{}".to_vec(), now, None);

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            require_worm_locked: true,
            worm_lock_grace_minutes: 0,
            verify_scrub_ttl_hours: 24,
            ..WatchConfig::default()
        };
        let rep1 = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep1.problems
                .iter()
                .any(|p| p.contains("exceeds 4 MiB safety limit"))
        );
        // Remove oversized manifest & test disappearing objects + sidecar read errors.
        backend
            .objects
            .lock()
            .unwrap()
            .remove("DB2WORM/big/FULL/huge.7z.manifest.json");

        // 1. Disappearing manifest on read_bytes_capped -> gracefully ignored & cache pruned.
        {
            let mut g = backend.objects.lock().unwrap();
            g.get_mut("DB2WORM/db_a/FULL/a.7z.manifest.json")
                .unwrap()
                .fail_read_not_found = true;
        }
        let rep_nf_m = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert_eq!(rep_nf_m.manifests_total, 0);

        // 2. Fatal read error on manifest propagates WatchError::Storage.
        {
            let mut g = backend.objects.lock().unwrap();
            let obj = g.get_mut("DB2WORM/db_a/FULL/a.7z.manifest.json").unwrap();
            obj.fail_read_not_found = false;
            obj.fail_read_err = true;
        }
        assert!(matches!(
            run_remote_audit_planned_with_cancel(
                &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None
            )
            .await,
            Err(WatchError::Storage(_))
        ));

        // 3. Disappearing manifest on HEAD lock check -> problem recorded, fatal HEAD error -> Err.
        {
            let mut g = backend.objects.lock().unwrap();
            let obj = g.get_mut("DB2WORM/db_a/FULL/a.7z.manifest.json").unwrap();
            obj.fail_read_err = false;
            obj.fail_lock_not_found = true;
        }
        let rep_ml_nf = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep_ml_nf
                .problems
                .iter()
                .any(|p| p.contains("disappeared during S3 Object Lock check"))
        );
        {
            let mut g = backend.objects.lock().unwrap();
            let obj = g.get_mut("DB2WORM/db_a/FULL/a.7z.manifest.json").unwrap();
            obj.fail_lock_not_found = false;
            obj.fail_lock_err = true;
        }
        assert!(matches!(
            run_remote_audit_planned_with_cancel(
                &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None
            )
            .await,
            Err(WatchError::Storage(_))
        ));

        // 4. Disappearing archive on HEAD lock check & fatal HEAD error on archive.
        {
            let mut g = backend.objects.lock().unwrap();
            g.get_mut("DB2WORM/db_a/FULL/a.7z.manifest.json")
                .unwrap()
                .fail_lock_err = false;
            g.get_mut("DB2WORM/db_a/FULL/a.7z")
                .unwrap()
                .fail_lock_not_found = true;
        }
        let rep_al_nf = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep_al_nf
                .problems
                .iter()
                .any(|p| p.contains("Missing backup archive on S3"))
        );
        {
            let mut g = backend.objects.lock().unwrap();
            let a = g.get_mut("DB2WORM/db_a/FULL/a.7z").unwrap();
            a.fail_lock_not_found = false;
            a.fail_lock_err = true;
        }
        assert!(matches!(
            run_remote_audit_planned_with_cancel(
                &cfg, &backend, TEST_SCOPE, "DB2WORM", false, now, None
            )
            .await,
            Err(WatchError::Storage(_))
        ));

        // 5. Disappearing archive during SHA-256 + sidecar lock NotFound/Err & sidecar read Err.
        {
            let mut g = backend.objects.lock().unwrap();
            let a = g.get_mut("DB2WORM/db_a/FULL/a.7z").unwrap();
            a.fail_lock_err = false;
            a.fail_read_not_found = true;
        }
        let mut cfg_fresh = cfg.clone();
        cfg_fresh.verify_scrub_ttl_hours = 0;
        let rep_ar_nf = run_remote_audit_planned_with_cancel(
            &cfg_fresh, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep_ar_nf
                .problems
                .iter()
                .any(|p| p.contains("Missing backup archive on S3"))
        );

        {
            let mut g = backend.objects.lock().unwrap();
            g.get_mut("DB2WORM/db_a/FULL/a.7z")
                .unwrap()
                .fail_read_not_found = false;
            let sc_obj = g.get_mut("DB2WORM/db_a/FULL/a.7z.lzf").unwrap();
            sc_obj.fail_lock_not_found = true;
            sc_obj.fail_read_err = true;
        }
        let rep_sc_nf = run_remote_audit_planned_with_cancel(
            &cfg_fresh, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert_eq!(rep_sc_nf.degraded_sidecars, 1);
        assert!(
            rep_sc_nf
                .problems
                .iter()
                .any(|p| p.contains("recovery sidecar 'a.7z.lzf' disappeared on S3"))
        );
        // Once HEAD reports NotFound, do NOT re-fetch or double-report a read failure for the same sidecar.
        assert!(
            !rep_sc_nf
                .problems
                .iter()
                .any(|p| p.contains("failed to read recovery sidecar 'a.7z.lzf' from S3"))
        );
        {
            let mut g = backend.objects.lock().unwrap();
            let sc_obj = g.get_mut("DB2WORM/db_a/FULL/a.7z.lzf").unwrap();
            sc_obj.fail_lock_not_found = false;
            sc_obj.fail_read_err = true;
        }
        let rep_sc_read = run_remote_audit_planned_with_cancel(
            &cfg_fresh, &backend, TEST_SCOPE, "DB2WORM", false, now, None,
        )
        .await
        .unwrap()
        .report;
        assert_eq!(rep_sc_read.degraded_sidecars, 1);
        assert!(
            rep_sc_read
                .problems
                .iter()
                .any(|p| p.contains("failed to read recovery sidecar 'a.7z.lzf' from S3"))
        );
        {
            let mut g = backend.objects.lock().unwrap();
            let sc_obj = g.get_mut("DB2WORM/db_a/FULL/a.7z.lzf").unwrap();
            sc_obj.fail_lock_not_found = false;
            sc_obj.fail_lock_err = true;
        }
        assert!(matches!(
            run_remote_audit_planned_with_cancel(
                &cfg_fresh, &backend, TEST_SCOPE, "DB2WORM", false, now, None
            )
            .await,
            Err(WatchError::Storage(_))
        ));
    }

    #[tokio::test]
    async fn s3_audit_invalidates_scrub_cache_when_target_bucket_or_endpoint_changes() {
        let dir = tempdir().unwrap();
        let now = Utc::now();
        let ts = now - Duration::minutes(10);

        let good_arch = b"intact-archive-bytes-012345".to_vec();
        let good_sc = b"intact-sidecar-bytes-012345".to_vec();
        let sc = make_sidecar("db.7z.lzf", &good_sc);
        let manifest = make_manifest("db", "db.7z", &good_arch, ts, None, Some(sc));
        let manifest_bytes = manifest.to_pretty_json().unwrap().into_bytes();

        let bucket_a = MockS3Backend::default();
        bucket_a.put("DB2WORM/db/FULL/db.7z", good_arch.clone(), ts, None);
        bucket_a.put("DB2WORM/db/FULL/db.7z.lzf", good_sc.clone(), ts, None);
        bucket_a.put(
            "DB2WORM/db/FULL/db.7z.manifest.json",
            manifest_bytes.clone(),
            ts,
            None,
        );

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            verify_scrub_ttl_hours: 168,
            ..WatchConfig::default()
        };

        // Warm cache on bucket A.
        let r1 = run_remote_audit_planned_with_cancel(
            &cfg,
            &bucket_a,
            "s3|https://s3.example.test|us-east-1|bucket-a",
            "DB2WORM",
            false,
            now,
            None,
        )
        .await
        .unwrap()
        .report;
        assert!(r1.healthy);
        assert_eq!(bucket_a.sha_call_count(), 2);

        // Replacement bucket B has same-size, same-timestamp CORRUPT archive + sidecar!
        let bucket_b = MockS3Backend::default();
        bucket_b.put(
            "DB2WORM/db/FULL/db.7z",
            b"CORR!T-archive-bytes-012345".to_vec(),
            ts,
            None,
        );
        bucket_b.put(
            "DB2WORM/db/FULL/db.7z.lzf",
            b"CORR!T-sidecar-bytes-012345".to_vec(),
            ts,
            None,
        );
        bucket_b.put(
            "DB2WORM/db/FULL/db.7z.manifest.json",
            manifest_bytes,
            ts,
            None,
        );

        let r2 = run_remote_audit_planned_with_cancel(
            &cfg,
            &bucket_b,
            "s3|https://s3.example.test|us-east-1|bucket-b",
            "DB2WORM",
            false,
            now + Duration::minutes(1),
            None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            !r2.healthy,
            "switched bucket MUST NOT reuse stale digest cache"
        );
        assert_eq!(bucket_b.sha_call_count(), 2);
        assert!(
            r2.problems
                .iter()
                .any(|p| p.contains("SHA-256 checksum MISMATCH on S3 for 'db.7z'"))
        );
        assert!(
            r2.problems
                .iter()
                .any(|p| p.contains("recovery sidecar 'db.7z.lzf' SHA-256 mismatch"))
        );

        // From now on the cache belongs to bucket B, so its files are not read again each time.
        let r3 = run_remote_audit_planned_with_cancel(
            &cfg,
            &bucket_b,
            "s3|https://s3.example.test|us-east-1|bucket-b",
            "DB2WORM",
            false,
            now + Duration::minutes(2),
            None,
        )
        .await
        .unwrap()
        .report;
        assert_eq!(r3.problems, r2.problems);
        assert_eq!(bucket_b.sha_call_count(), 2);
    }

    #[tokio::test]
    async fn s3_audit_interrupts_in_progress_scrub_on_shutdown_cancel() {
        use std::sync::Arc;

        let dir = tempdir().unwrap();
        let now = Utc::now();
        let backend = MockS3Backend::default();
        *backend.sha_delay_ms.lock().unwrap() = 5_000;

        let arch = b"large-archive-payload".to_vec();
        let m = make_manifest("slowdb", "slow.7z", &arch, now, None, None);
        backend.put("DB2WORM/slowdb/FULL/slow.7z", arch, now, None);
        backend.put(
            "DB2WORM/slowdb/FULL/slow.7z.manifest.json",
            m.to_pretty_json().unwrap().into_bytes(),
            now,
            None,
        );

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            ..WatchConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            cancel_trigger.store(true, Ordering::SeqCst);
        });

        let started = std::time::Instant::now();
        let res = run_remote_audit_planned_with_cancel(
            &cfg,
            &backend,
            TEST_SCOPE,
            "DB2WORM",
            false,
            now,
            Some(&cancel),
        )
        .await;
        assert!(matches!(res, Err(WatchError::Cancelled)));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "in-flight S3 scrub must abort promptly upon shutdown signal, took {:?}",
            started.elapsed()
        );
        // Endpoint path case is preserved in `s3_cache_target_scope` while host case is normalized.
        let mk = |ep: &str| WatchS3Config {
            endpoint: ep.to_string(),
            region: "EU-Central-1".to_string(),
            bucket: "worm-b".to_string(),
            subdir: "DB2WORM".to_string(),
            access_key_id: "ak".to_string(),
            secret_access_key: SecretString::new("sk".to_string()),
            ca_cert_path: None,
            allow_insecure_http: false,
            skip_sha256_scrub: false,
        };
        assert_eq!(
            s3_cache_target_scope(&mk("https://Gateway.Example/StoreA/")).unwrap(),
            s3_cache_target_scope(&mk("https://gateway.example/StoreA")).unwrap()
        );
        assert_ne!(
            s3_cache_target_scope(&mk("https://gateway.example/StoreA")).unwrap(),
            s3_cache_target_scope(&mk("https://gateway.example/storea")).unwrap()
        );
    }

    #[tokio::test]
    async fn run_s3_audit_works_end_to_end_against_local_http_s3_mock() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;

        let dir = tempdir().unwrap();
        let now = Utc::now();
        let lock_until = now + Duration::days(7);
        let lock_until_str = lock_until.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let last_mod = now.format("%Y-%m-%dT%H:%M:%S.000Z").to_string();

        let arch_bytes = b"mock-s3-archive-payload".to_vec();
        let manifest = make_manifest(
            "demo",
            "demo_full.7z",
            &arch_bytes,
            now - Duration::minutes(5),
            Some(lock_until),
            None,
        );
        let manifest_bytes = manifest.to_pretty_json().unwrap().into_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let arch_len = arch_bytes.len();
        let manifest_len = manifest_bytes.len();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let server = std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if stop_srv.load(Ordering::SeqCst) {
                    break;
                }
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");

                let (status, headers, body): (&str, Vec<String>, Vec<u8>) = if method == "GET"
                    && target.contains("list-type=2")
                {
                    let xml = if target.contains("prefix=DB2WORM%2Fdemo%2FFULL%2F") {
                        format!(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>\
                             <Contents><Key>DB2WORM/demo/FULL/demo_full.7z</Key><LastModified>{last_mod}</LastModified><Size>{arch_len}</Size></Contents>\
                             <Contents><Key>DB2WORM/demo/FULL/demo_full.7z.manifest.json</Key><LastModified>{last_mod}</LastModified><Size>{manifest_len}</Size></Contents>\
                             </ListBucketResult>"
                        )
                    } else if target.contains("prefix=DB2WORM%2Fdemo%2F") {
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated><CommonPrefixes><Prefix>DB2WORM/demo/FULL/</Prefix></CommonPrefixes></ListBucketResult>".to_string()
                    } else {
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated><CommonPrefixes><Prefix>DB2WORM/demo/</Prefix></CommonPrefixes></ListBucketResult>".to_string()
                    };
                    (
                        "200 OK",
                        vec!["Content-Type: application/xml".to_string()],
                        xml.into_bytes(),
                    )
                } else if method == "HEAD" && target.ends_with(".manifest.json") {
                    (
                        "200 OK",
                        vec![
                            format!("Content-Length: {manifest_len}"),
                            "x-amz-object-lock-mode: COMPLIANCE".to_string(),
                            format!("x-amz-object-lock-retain-until-date: {lock_until_str}"),
                        ],
                        Vec::new(),
                    )
                } else if method == "HEAD" && target.ends_with("demo_full.7z") {
                    (
                        "200 OK",
                        vec![
                            format!("Content-Length: {arch_len}"),
                            "x-amz-object-lock-mode: COMPLIANCE".to_string(),
                            format!("x-amz-object-lock-retain-until-date: {lock_until_str}"),
                        ],
                        Vec::new(),
                    )
                } else if method == "GET" && target.ends_with(".manifest.json") {
                    (
                        "200 OK",
                        vec![format!("Content-Length: {manifest_len}")],
                        manifest_bytes.clone(),
                    )
                } else if method == "GET" && target.ends_with("demo_full.7z") {
                    (
                        "200 OK",
                        vec![format!("Content-Length: {arch_len}")],
                        arch_bytes.clone(),
                    )
                } else {
                    ("404 Not Found", Vec::new(), b"not found".to_vec())
                };

                let mut resp = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
                if !headers
                    .iter()
                    .any(|h| h.to_ascii_lowercase().starts_with("content-length:"))
                {
                    resp.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                for h in headers {
                    resp.push_str(&h);
                    resp.push_str("\r\n");
                }
                resp.push_str("\r\n");
                let _ = stream.write_all(resp.as_bytes());
                if method != "HEAD" {
                    let _ = stream.write_all(&body);
                }
                let _ = stream.flush();
            }
        });

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            required_databases: vec!["demo:postgresql:full".to_string()],
            require_worm_locked: true,
            worm_lock_grace_minutes: 0,
            ..WatchConfig::default()
        };
        let s3 = WatchS3Config {
            endpoint: format!("http://{addr}"),
            region: "us-east-1".to_string(),
            bucket: "worm-bucket".to_string(),
            subdir: "DB2WORM".to_string(),
            access_key_id: "AKIA_TEST".to_string(),
            secret_access_key: SecretString::new("SECRET_TEST".to_string()),
            ca_cert_path: None,
            allow_insecure_http: true,
            skip_sha256_scrub: false,
        };

        let report = run_s3_audit(&cfg, &s3, now).await.unwrap();
        stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        server.join().unwrap();
        assert!(report.healthy, "problems: {:?}", report.problems);
        assert_eq!(report.manifests_total, 1);
        assert_eq!(report.manifests_verified_now, 1);
        assert_eq!(report.worm_immutable_archives, 1);
        assert!(dir.path().join("alert_state.json").is_file());
        assert!(dir.path().join("verified_cache_s3.json").is_file());
    }

    #[tokio::test]
    async fn s3_audit_accepts_naturally_matured_compliance_locks_dedups_sidecars_and_audits_pg_pitr()
     {
        let dir = tempdir().unwrap();
        let now = Utc::now();

        // 1. Direct boundary tests for pure S3/watch decision helpers (zero surviving mutants).
        assert!(is_past_worm_grace(now, now, 0));
        assert!(is_past_worm_grace(now, now, -5));
        assert!(!is_past_worm_grace(now, now - Duration::minutes(5), 5));
        assert!(is_past_worm_grace(now, now - Duration::minutes(6), 5));
        assert!(!is_past_worm_grace(now, now - Duration::minutes(4), 5));

        assert!(
            lock_deadline_shortened_msg("A", Some(now), Some(now - Duration::hours(1)), now)
                .is_none()
        );
        assert!(
            lock_deadline_shortened_msg(
                "A",
                Some(now + Duration::hours(1)),
                Some(now + Duration::hours(1) - Duration::seconds(60)),
                now,
            )
            .is_none()
        );
        assert!(
            lock_deadline_shortened_msg(
                "A",
                Some(now + Duration::hours(1)),
                Some(now + Duration::hours(1) - Duration::seconds(61)),
                now,
            )
            .is_some()
        );

        let matured_status = Some(ArtifactWormStatus {
            level: WormProtectionLevel::Standard,
            retain_until_utc: Some(now - Duration::days(2)),
            compliance_mode: true,
        });
        assert_eq!(
            eval_s3_lock_outcome(matured_status, Some(now - Duration::days(2)), now),
            S3LockOutcome::MaturedCompliance
        );
        assert_eq!(
            eval_s3_lock_outcome(
                matured_status,
                Some(now - Duration::days(2) + Duration::seconds(60)),
                now
            ),
            S3LockOutcome::MaturedCompliance
        );
        // Exact `expected == now_utc` boundary with matured actual lock
        assert_eq!(
            eval_s3_lock_outcome(
                Some(ArtifactWormStatus {
                    level: WormProtectionLevel::Standard,
                    retain_until_utc: Some(now),
                    compliance_mode: true,
                }),
                Some(now),
                now,
            ),
            S3LockOutcome::MaturedCompliance
        );
        // Shortened expired COMPLIANCE lock (>60s earlier than manifest expectation) MUST still fail
        assert!(matches!(
            eval_s3_lock_outcome(
                matured_status,
                Some(now - Duration::days(2) + Duration::seconds(61)),
                now
            ),
            S3LockOutcome::Unprotected { .. }
        ));
        // Expired GOVERNANCE lock (`compliance_mode: false`) MUST still fail
        assert!(matches!(
            eval_s3_lock_outcome(
                Some(ArtifactWormStatus {
                    level: WormProtectionLevel::Standard,
                    retain_until_utc: Some(now - Duration::days(2)),
                    compliance_mode: false,
                }),
                Some(now - Duration::days(2)),
                now
            ),
            S3LockOutcome::Unprotected { .. }
        ));
        // Expired COMPLIANCE lock when manifest expected it still locked (`expected > now`) MUST fail
        assert!(matches!(
            eval_s3_lock_outcome(matured_status, Some(now + Duration::days(1)), now),
            S3LockOutcome::Unprotected { .. }
        ));
        // Exact `until == now_utc` is NOT actively locked
        assert!(matches!(
            eval_s3_lock_outcome(compliance_lock(now), Some(now + Duration::days(1)), now),
            S3LockOutcome::Unprotected { .. }
        ));
        assert!(matches!(
            eval_s3_lock_outcome(None, Some(now - Duration::days(1)), now),
            S3LockOutcome::Unprotected { .. }
        ));

        for ext in [
            "a.7z",
            "a.zip",
            "a.bak",
            "a.trn",
            "a.dump",
            "a.lzl",
            "a.lzf",
            "a.lzr",
            "a.wal",
            "a.WAL",
            "a.history",
            "a.backup",
        ] {
            assert!(is_backup_archive_filename(ext), "expected match for {ext}");
        }
        assert!(!is_backup_archive_filename("readme.txt"));
        assert!(!is_backup_archive_filename("noext"));

        // 2. Day-32 backup whose 30-day S3 COMPLIANCE lock naturally matured alongside a fresh
        //    Day-0 backup: ZERO false alarms while only the active backup counts as immutable!
        let backend = MockS3Backend::default();
        let old_bytes = b"day-32-matured-archive".to_vec();
        let old_sc_bytes = b"day-32-matured-sidecar".to_vec();
        let old_sc = make_sidecar("old.7z.lzf", &old_sc_bytes);
        let matured_deadline = now - Duration::days(2);
        let old_m = make_manifest(
            "appdb",
            "old.7z",
            &old_bytes,
            now - Duration::days(32),
            Some(matured_deadline),
            Some(old_sc),
        );
        backend.put(
            "DB2WORM/appdb/FULL/old.7z",
            old_bytes,
            now - Duration::days(32),
            matured_status,
        );
        backend.put(
            "DB2WORM/appdb/FULL/old.7z.lzf",
            old_sc_bytes,
            now - Duration::days(32),
            matured_status,
        );
        backend.put(
            "DB2WORM/appdb/FULL/old.7z.manifest.json",
            old_m.to_pretty_json().unwrap().into_bytes(),
            now - Duration::days(32),
            matured_status,
        );

        let fresh_bytes = b"day-0-active-archive".to_vec();
        let fresh_lock = now + Duration::days(30);
        let fresh_m = make_manifest(
            "appdb",
            "fresh.7z",
            &fresh_bytes,
            now - Duration::hours(1),
            Some(fresh_lock),
            None,
        );
        backend.put(
            "DB2WORM/appdb/FULL/fresh.7z",
            fresh_bytes,
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );
        backend.put(
            "DB2WORM/appdb/FULL/fresh.7z.manifest.json",
            fresh_m.to_pretty_json().unwrap().into_bytes(),
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );

        let cfg = WatchConfig {
            state_dir: dir.path().to_path_buf(),
            require_worm_locked: true,
            worm_lock_grace_minutes: 5,
            ..WatchConfig::default()
        };
        let rep = run_remote_audit_planned_with_cancel(
            &cfg, &backend, TEST_SCOPE, "DB2WORM", true, now, None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep.healthy,
            "unexpected Day-32 false alarms: {:?}",
            rep.problems
        );
        assert_eq!(rep.manifests_total, 2);
        assert_eq!(rep.worm_immutable_archives, 1);
        assert_eq!(rep.degraded_sidecars, 0);

        // 3. Single manifest whose sidecar is BOTH unlocked AND truncated increments degraded_sidecars ONCE!
        let bad_sc_backend = MockS3Backend::default();
        let a3 = b"archive-3".to_vec();
        let sc3_bytes = b"expected-sidecar-bytes".to_vec();
        let sc3 = make_sidecar("a3.7z.lzf", &sc3_bytes);
        let m3 = make_manifest(
            "db3",
            "a3.7z",
            &a3,
            now - Duration::hours(1),
            Some(fresh_lock),
            Some(sc3),
        );
        bad_sc_backend.put(
            "DB2WORM/db3/FULL/a3.7z",
            a3,
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );
        bad_sc_backend.put(
            "DB2WORM/db3/FULL/a3.7z.manifest.json",
            m3.to_pretty_json().unwrap().into_bytes(),
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );
        bad_sc_backend.put(
            "DB2WORM/db3/FULL/a3.7z.lzf",
            b"short".to_vec(),
            now - Duration::hours(1),
            None,
        );
        let rep_dedup = run_remote_audit_planned_with_cancel(
            &cfg,
            &bad_sc_backend,
            TEST_SCOPE,
            "DB2WORM",
            false,
            now,
            None,
        )
        .await
        .unwrap()
        .report;
        assert!(!rep_dedup.healthy);
        assert_eq!(
            rep_dedup.degraded_sidecars, 1,
            "one manifest must increment degraded_sidecars at most once"
        );

        // 4. PostgreSQL physical PITR auditing on S3: detects WAL gaps AND raw `.wal` orphans!
        let pg_backend = MockS3Backend::default();
        let base_bytes = b"pg-basebackup-archive".to_vec();
        let wal2_bytes = b"pg-wal-03-bytes".to_vec();
        let mut pg_base = make_manifest(
            "pg_cluster",
            "pg_base.7z",
            &base_bytes,
            now - Duration::hours(1),
            Some(fresh_lock),
            None,
        );
        pg_base.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("000000010000000000000002".to_string()),
            stop_wal: Some("000000010000000000000002".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: Some(4096),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let mut pg_wal3 = make_manifest(
            "pg_cluster",
            "000000010000000000000003.wal",
            &wal2_bytes,
            now - Duration::minutes(10),
            Some(fresh_lock),
            None,
        );
        pg_wal3.backup_kind = BackupKind::Log;
        pg_wal3.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000000000003".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: Some(now - Duration::minutes(10)),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        pg_backend.put(
            "DB2WORM/pg_cluster/FULL/pg_base.7z",
            base_bytes,
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );
        pg_backend.put(
            "DB2WORM/pg_cluster/FULL/pg_base.7z.manifest.json",
            pg_base.to_pretty_json().unwrap().into_bytes(),
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );
        pg_backend.put(
            "DB2WORM/pg_cluster/LOG/000000010000000000000003.wal",
            wal2_bytes,
            now - Duration::minutes(10),
            compliance_lock(fresh_lock),
        );
        pg_backend.put(
            "DB2WORM/pg_cluster/LOG/000000010000000000000003.wal.manifest.json",
            pg_wal3.to_pretty_json().unwrap().into_bytes(),
            now - Duration::minutes(10),
            compliance_lock(fresh_lock),
        );
        // Orphan raw `.wal` without manifest!
        pg_backend.put(
            "DB2WORM/pg_cluster/LOG/orphan_segment.wal",
            b"orphan".to_vec(),
            now - Duration::hours(2),
            compliance_lock(fresh_lock),
        );
        let pg_cfg = WatchConfig {
            state_dir: dir.path().join("pg_state"),
            check_logs: true,
            max_log_age_minutes: 30,
            require_worm_locked: true,
            worm_lock_grace_minutes: 5,
            orphan_archive_grace_minutes: 30,
            ..WatchConfig::default()
        };
        let rep_gap = run_remote_audit_planned_with_cancel(
            &pg_cfg,
            &pg_backend,
            TEST_SCOPE,
            "DB2WORM",
            true,
            now,
            None,
        )
        .await
        .unwrap()
        .report;
        assert!(!rep_gap.healthy);
        assert_eq!(rep_gap.orphaned_archives, 1);
        assert!(
            rep_gap.problems.iter().any(|p| {
                p.contains("broken PostgreSQL PITR WAL chain")
                    && p.contains("Next step:")
                    && p.contains(&format!("operation_id={}", rep_gap.operation_id))
            }),
            "expected actionable PG PITR WAL gap alert with operation_id, got {:?}",
            rep_gap.problems
        );

        // Add missing WAL `02` and remove orphan -> healthy!
        let wal2_ok_bytes = b"pg-wal-02-bytes".to_vec();
        let mut pg_wal2 = make_manifest(
            "pg_cluster",
            "000000010000000000000002.wal",
            &wal2_ok_bytes,
            now - Duration::minutes(50),
            Some(fresh_lock),
            None,
        );
        pg_wal2.backup_kind = BackupKind::Log;
        pg_wal2.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000000000002".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: Some(now - Duration::minutes(50)),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        pg_backend.put(
            "DB2WORM/pg_cluster/LOG/000000010000000000000002.wal",
            wal2_ok_bytes,
            now - Duration::minutes(50),
            compliance_lock(fresh_lock),
        );
        pg_backend.put(
            "DB2WORM/pg_cluster/LOG/000000010000000000000002.wal.manifest.json",
            pg_wal2.to_pretty_json().unwrap().into_bytes(),
            now - Duration::minutes(50),
            compliance_lock(fresh_lock),
        );
        pg_backend
            .objects
            .lock()
            .unwrap()
            .remove("DB2WORM/pg_cluster/LOG/orphan_segment.wal");
        let rep_ok = run_remote_audit_planned_with_cancel(
            &pg_cfg,
            &pg_backend,
            TEST_SCOPE,
            "DB2WORM",
            true,
            now,
            None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep_ok.healthy,
            "expected healthy PG PITR S3 audit, got {:?}",
            rep_ok.problems
        );

        // Promotion: WAL on timeline 2 has no base backup, so PITR silently stops covering it.
        let tl2_bytes = b"pg-wal-tl2-bytes".to_vec();
        let mut pg_wal_tl2 = make_manifest(
            "pg_cluster",
            "000000020000000000000004.wal",
            &tl2_bytes,
            now - Duration::minutes(5),
            Some(fresh_lock),
            None,
        );
        pg_wal_tl2.backup_kind = BackupKind::Log;
        let mut tl2_pitr = pg_wal2.pg_pitr.clone().unwrap();
        tl2_pitr.timeline_id = 2;
        tl2_pitr.wal_segment_name = Some("000000020000000000000004".to_string());
        pg_wal_tl2.pg_pitr = Some(tl2_pitr);
        let tl2_path = "DB2WORM/pg_cluster/LOG/000000020000000000000004.wal";
        pg_backend.put(
            tl2_path,
            tl2_bytes,
            now - Duration::minutes(5),
            compliance_lock(fresh_lock),
        );
        pg_backend.put(
            &format!("{tl2_path}.manifest.json"),
            pg_wal_tl2.to_pretty_json().unwrap().into_bytes(),
            now - Duration::minutes(5),
            compliance_lock(fresh_lock),
        );
        let rep_tl2 = run_remote_audit_planned_with_cancel(
            &pg_cfg,
            &pg_backend,
            TEST_SCOPE,
            "DB2WORM",
            true,
            now,
            None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep_tl2
                .problems
                .iter()
                .any(|p| p.contains("new timeline") && p.contains("no base backup yet")),
            "expected new-timeline alert, got {:?}",
            rep_tl2.problems
        );

        // 5. Direct unit assertions for `validate_pg_pitr_bucket` (empty/MS SQL/logical -> None,
        //    WAL-only -> Err, custom 64 MiB segsize wraparound `0x3F -> 0x00` -> Ok).
        let mut fake_mssql = pg_base.clone();
        fake_mssql.engine = DatabaseEngine::MsSql;
        assert!(crate::audit::validate_pg_pitr_bucket(&[fake_mssql]).is_none());
        let mut logical_pg = pg_base.clone();
        logical_pg.pg_pitr = None;
        assert!(crate::audit::validate_pg_pitr_bucket(&[logical_pg]).is_none());
        assert!(
            crate::audit::validate_pg_pitr_bucket(std::slice::from_ref(&pg_wal2))
                .unwrap()
                .is_err()
        );
        let mut base_64m = pg_base.clone();
        base_64m.created_at_utc = now - Duration::minutes(40);
        base_64m.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("00000001000000010000003F".to_string()),
            stop_wal: Some("000000010000000200000000".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(64 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: Some(4096),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let mut wal_3f = pg_wal2.clone();
        wal_3f.created_at_utc = now - Duration::minutes(45);
        wal_3f.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("00000001000000010000003F".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024), // older segsize must be superseded by newer base_64m
            last_commit_utc: Some(now - Duration::minutes(45)),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let mut wal_00 = pg_wal3.clone();
        wal_00.created_at_utc = now - Duration::minutes(35);
        wal_00.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000200000000".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: None,
            last_commit_utc: Some(now - Duration::minutes(35)),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let plan_64m = crate::audit::validate_pg_pitr_bucket(&[wal_3f, base_64m, wal_00])
            .unwrap()
            .unwrap();
        assert_eq!(plan_64m.wal_segments.len(), 2);

        // 6. Switching a PostgreSQL target from physical PITR back to logical dumps: a newer
        //    logical FULL supersedes older historical physical manifests so `--check-logs` does
        //    not permanently demand WALs or flag stale physical coverage.
        let mixed_backend = MockS3Backend::default();
        let old_base_bytes = b"old-phys-base".to_vec();
        let mut old_phys_base = make_manifest(
            "pg_mixed",
            "old_base.7z",
            &old_base_bytes,
            now - Duration::days(3),
            Some(fresh_lock),
            None,
        );
        old_phys_base.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("000000010000000000000001".to_string()),
            stop_wal: Some("000000010000000000000001".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: Some(4096),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let new_logical_bytes = b"fresh-logical-dump".to_vec();
        let new_logical_full = make_manifest(
            "pg_mixed",
            "fresh_logical.7z",
            &new_logical_bytes,
            now - Duration::hours(1),
            Some(fresh_lock),
            None,
        );
        mixed_backend.put(
            "DB2WORM/pg_mixed/FULL/old_base.7z",
            old_base_bytes,
            now - Duration::days(3),
            compliance_lock(fresh_lock),
        );
        mixed_backend.put(
            "DB2WORM/pg_mixed/FULL/old_base.7z.manifest.json",
            old_phys_base.to_pretty_json().unwrap().into_bytes(),
            now - Duration::days(3),
            compliance_lock(fresh_lock),
        );
        mixed_backend.put(
            "DB2WORM/pg_mixed/FULL/fresh_logical.7z",
            new_logical_bytes,
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );
        mixed_backend.put(
            "DB2WORM/pg_mixed/FULL/fresh_logical.7z.manifest.json",
            new_logical_full.to_pretty_json().unwrap().into_bytes(),
            now - Duration::hours(1),
            compliance_lock(fresh_lock),
        );
        let rep_mixed = run_remote_audit_planned_with_cancel(
            &pg_cfg,
            &mixed_backend,
            TEST_SCOPE,
            "DB2WORM",
            true,
            now,
            None,
        )
        .await
        .unwrap()
        .report;
        assert!(
            rep_mixed.healthy,
            "newer logical FULL must supersede older physical manifests without stale WAL alerts: {:?}",
            rep_mixed.problems
        );
    }
}
