use super::*;
use crate::config::StorageTargetConfig;

/// Maximum size (16 MiB) allowed for unencrypted `--file` test uploads into `_worm_probes/`.
pub const MAX_TEST_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Result of a database-free WORM/storage connectivity test upload into `<subdir>/_worm_probes/`.
#[derive(Debug, Clone, Serialize)]
pub struct StorageTestUploadReport {
    pub operation_id: OperationId,
    pub remote_rel_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub verified_remote_sha256: bool,
    pub upload_elapsed_ms: u64,
    pub throughput_summary: String,
    pub preflight_warnings: Vec<String>,
}

/// Payload size `0` picks the size from the measured link speed. Default of the UI and the CLI.
pub const UPLOAD_AB_BENCHMARK_AUTO_MIB: u32 = 0;
/// Maximum allowed payload size (`2 GiB`) for the A/B upload speed benchmark on SMB3 targets.
pub const UPLOAD_AB_BENCHMARK_MAX_MIB: u32 = 2048;
/// Maximum payload size (`64 MiB`) for S3 and local targets. Both passes are identical there, and
/// an S3 bucket with a default Object Lock would keep the test files.
pub const UPLOAD_AB_BENCHMARK_MAX_GENERIC_MIB: u32 = 64;
/// Size of the unmeasured warm-up upload, and of the automatic test on S3 and local targets.
const UPLOAD_AB_WARMUP_MIB: u32 = 16;
/// Pass length the automatic size aims for. The warm-up reads low, so real passes are shorter.
const UPLOAD_AB_TARGET_PASS_SECS: f64 = 30.0;
/// Longest pass a chosen size may take, so the browser does not give up on the request.
const UPLOAD_AB_MAX_PASS_SECS: f64 = 120.0;
/// The slower pass must run this long before the result can carry a recommendation. Each transfer
/// has a fixed start-up time of up to about half a second, which decides shorter tests.
pub const UPLOAD_AB_MIN_CONCLUSIVE_MS: u64 = 10_000;
/// Free disk space that must remain beside a large test file.
const UPLOAD_AB_DISK_RESERVE_BYTES: u64 = 1024 * 1024 * 1024;
/// Persistent JSON history file stored inside `<data_dir>/`.
pub const UPLOAD_BENCHMARKS_FILE: &str = "upload_benchmarks.json";
/// Maximum number of persisted upload A/B benchmark runs kept in `upload_benchmarks.json`.
pub const MAX_UPLOAD_BENCHMARK_HISTORY: usize = 50;

static UPLOAD_BENCHMARK_STORE_LOCK: Mutex<()> = Mutex::new(());
/// Two benchmarks at once would measure each other, so they run one after the other.
static UPLOAD_BENCHMARK_RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Marks the test folders of this process, and samples of real backups. The cleanup at startup runs in the background and must
/// not take a benchmark that has already begun for a leftover of an earlier process.
pub(crate) static UPLOAD_BENCHMARK_TMP_PREFIX: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("upload_{}_", OperationId::new()));

/// Parses an explicit `smb_transport_encryption` value strictly (`required` | `auto_in_tailscale`),
/// rejecting typos instead of silently falling back.
pub fn parse_smb_transport_encryption_strict(raw: &str) -> Result<SmbTransportEncryption, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "required" => Ok(SmbTransportEncryption::Required),
        "auto_in_tailscale" => Ok(SmbTransportEncryption::AutoInTailscale),
        other => Err(format!(
            "Invalid smb_transport_encryption '{other}' (expected 'required' or 'auto_in_tailscale')"
        )),
    }
}

/// Deterministic bilingual bottleneck classification derived from live A/B upload measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadBenchmarkDiagnosis {
    pub code: String,
    pub summary_en: String,
    pub summary_de: String,
    pub recommendation_en: String,
    pub recommendation_de: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadBenchmarkRunResult {
    pub label: String,
    pub adaptive_large_mtu: bool,
    pub requested_streams: u8,
    pub effective_chunk_bytes: usize,
    pub active_streams: u8,
    pub resumes_used: u32,
    pub bytes_uploaded: u64,
    pub elapsed_ms: u64,
    pub mb_per_sec: f64,
    pub mbit_per_sec: f64,
    pub cleanup_ok: bool,
    pub cleanup_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadAbBenchmarkReport {
    pub operation_id: OperationId,
    #[serde(default = "Utc::now")]
    pub created_at_utc: DateTime<Utc>,
    pub backend_kind: String,
    pub payload_mib: u32,
    pub payload_bytes: u64,
    pub negotiated: Option<Smb3NegotiatedInfo>,
    pub tailscale_link_mode: Option<String>,
    pub smb_encryption_enforced: Option<bool>,
    pub profile_a: UploadBenchmarkRunResult,
    pub profile_b: UploadBenchmarkRunResult,
    pub speedup_factor: f64,
    pub preflight_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<UploadBenchmarkDiagnosis>,
    /// SMB3 encryption of the baseline pass. `smb_encryption_enforced` is the optimized pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smb_encryption_baseline: Option<bool>,
    /// Set when the unmeasured warm-up file could not be deleted from the storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warmup_cleanup_warning: Option<String>,
    /// [`upload_target_key`] of the measured storage. Missing in runs of older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_key: Option<String>,
}

impl UploadAbBenchmarkReport {
    /// Test files that are still on the storage, one message each.
    pub fn cleanup_warnings(&self) -> impl Iterator<Item = &str> {
        [
            &self.warmup_cleanup_warning,
            &self.profile_a.cleanup_warning,
            &self.profile_b.cleanup_warning,
        ]
        .into_iter()
        .filter_map(|warning| warning.as_deref())
    }
}

/// Classifies the primary throughput bottleneck observed during an A/B upload benchmark so
/// operators know whether to fix Tailscale NAT/DERP, SMB3 double-encryption, stream/MTU sizing,
/// or accept physical NAS/link saturation.
#[must_use]
pub fn diagnose_upload_bottleneck(
    backend_kind: &str,
    tailscale_link_mode: Option<&str>,
    smb_encryption_enforced: Option<bool>,
    profile_a: &UploadBenchmarkRunResult,
    profile_b: &UploadBenchmarkRunResult,
    speedup_factor: f64,
) -> UploadBenchmarkDiagnosis {
    let ts_lower = tailscale_link_mode
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    // Match active `TailscaleLinkMode::DerpRelay` ("DERP Relay (...)") strictly — never
    // `TailscaleLinkMode::Idle` ("Tailscale Idle (home DERP: ...)"), which is not relayed.
    if ts_lower.starts_with("derp relay") {
        return UploadBenchmarkDiagnosis {
            code: "derp_relay".to_string(),
            summary_en: format!(
                "Tailscale traffic is relayed through DERP ({}), capping throughput at {:.1} MB/s ({:.1} Mbit/s).",
                tailscale_link_mode.unwrap_or("DERP Relay"),
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            summary_de: format!(
                "Der Tailscale-Datenverkehr läuft über ein DERP-Relay ({}) und begrenzt den Durchsatz auf {:.1} MB/s ({:.1} Mbit/s).",
                tailscale_link_mode.unwrap_or("DERP Relay"),
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            recommendation_en: "Enable direct Tailscale P2P (allow UDP 41641 / NAT-PMP / UPnP or configure a static UDP port on server and NAS) before tuning SMB3 streams.".to_string(),
            recommendation_de: "Direkte Tailscale-P2P-Verbindung aktivieren (UDP 41641 / NAT-PMP / UPnP freigeben oder festen UDP-Port auf Server und NAS setzen), bevor SMB3-Streams weiter optimiert werden.".to_string(),
        };
    }
    let total_resumes = profile_a
        .resumes_used
        .saturating_add(profile_b.resumes_used);
    if total_resumes > 0 {
        return UploadBenchmarkDiagnosis {
            code: "connection_instability".to_string(),
            summary_en: format!(
                "Auto-resume recovered from {total_resumes} transient disconnect(s) during the benchmark (Profile B: {:.1} MB/s).",
                profile_b.mb_per_sec
            ),
            summary_de: format!(
                "Auto-Resume hat {total_resumes} kurzzeitige Verbindungsabbrüche während des Benchmarks abgefangen (Profil B: {:.1} MB/s).",
                profile_b.mb_per_sec
            ),
            recommendation_en: "Inspect NIC/VPN packet loss, MTU fragmentation, and NAS SMB idle limits; consider lowering parallel_streams to 1–2 if drops persist.".to_string(),
            recommendation_de: "Paketverluste auf Netzwerkkarte/VPN, MTU-Fragmentierung und NAS-SMB-Limits prüfen; bei wiederholten Abbrüchen parallel_streams auf 1–2 begrenzen.".to_string(),
        };
    }
    let slower_pass_ms = profile_a.elapsed_ms.max(profile_b.elapsed_ms);
    if backend_kind == "smb3" && slower_pass_ms < UPLOAD_AB_MIN_CONCLUSIVE_MS {
        let secs = slower_pass_ms as f64 / 1000.0;
        let largest = u64::from(UPLOAD_AB_BENCHMARK_MAX_MIB) * 1024 * 1024;
        let (recommendation_en, recommendation_de) = if !profile_b.cleanup_ok {
            (
                "Keep the current settings. The storage does not let DB2WORM delete test files, so the test stays small.",
                "Aktuelle Einstellungen beibehalten. Der Speicher lässt DB2WORM keine Testdateien löschen, deshalb bleibt der Test klein.",
            )
        } else if profile_b.bytes_uploaded >= largest {
            (
                "Keep the current settings. Even the largest test file is through in a few seconds, so this link is not the bottleneck.",
                "Aktuelle Einstellungen beibehalten. Selbst die größte Testdatei ist in wenigen Sekunden übertragen, die Leitung ist also nicht der Engpass.",
            )
        } else {
            (
                "Keep the current settings and repeat the test with the size 'Automatic'.",
                "Aktuelle Einstellungen beibehalten und den Test mit der Größe „Automatisch“ wiederholen.",
            )
        };
        return UploadBenchmarkDiagnosis {
            code: "test_too_short".to_string(),
            summary_en: format!(
                "The slower pass took only {secs:.1} s. In such a short test the start-up time of the transfer decides, not the stream count or block size."
            ),
            summary_de: format!(
                "Der langsamere Lauf dauerte nur {secs:.1} s. Bei so kurzen Tests entscheidet die Anlaufzeit der Übertragung, nicht die Zahl der Streams oder die Blockgröße."
            ),
            recommendation_en: recommendation_en.to_string(),
            recommendation_de: recommendation_de.to_string(),
        };
    }
    if backend_kind == "smb3" && speedup_factor < 0.85 {
        return UploadBenchmarkDiagnosis {
            code: "profile_b_regression".to_string(),
            summary_en: format!(
                "Profile B ({} KiB × {} stream(s): {:.1} MB/s) was significantly slower than the 64 KiB baseline ({:.1} MB/s, factor {:.2}×) — multi-stream contention or Large-MTU overhead likely hurt NAS write throughput.",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                profile_b.mb_per_sec,
                profile_a.mb_per_sec,
                speedup_factor
            ),
            summary_de: format!(
                "Profil B ({} KiB × {} Stream(s): {:.1} MB/s) war deutlich langsamer als die 64-KiB-Basis ({:.1} MB/s, Faktor {:.2}×) — parallele Streams oder Large-MTU-Overhead bremsen vermutlich das NAS-Schreiben.",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                profile_b.mb_per_sec,
                profile_a.mb_per_sec,
                speedup_factor
            ),
            recommendation_en: "Use the faster baseline: set `storage.smb_parallel_streams` to 1 and turn off `storage.smb_adaptive_large_mtu`.".to_string(),
            recommendation_de: "Die schnellere Basis verwenden: `storage.smb_parallel_streams` auf 1 setzen und `storage.smb_adaptive_large_mtu` ausschalten.".to_string(),
        };
    }
    if backend_kind == "smb3"
        && smb_encryption_enforced == Some(true)
        && ts_lower.starts_with("direct")
        && profile_b.mb_per_sec < 65.0
    {
        return UploadBenchmarkDiagnosis {
            code: "smb_encryption_over_tailscale".to_string(),
            summary_en: format!(
                "Direct Tailscale link with mandatory SMB3 encryption reached {:.1} MB/s ({:.1} Mbit/s); double encryption (SMB3 AES + WireGuard) may be CPU-limiting the NAS or host.",
                profile_b.mb_per_sec, profile_b.mbit_per_sec
            ),
            summary_de: format!(
                "Direkte Tailscale-Verbindung mit erzwungener SMB3-Verschlüsselung erreichte {:.1} MB/s ({:.1} Mbit/s); doppelte Verschlüsselung (SMB3-AES + WireGuard) bremst möglicherweise NAS- oder Host-CPU.",
                profile_b.mb_per_sec, profile_b.mbit_per_sec
            ),
            recommendation_en: "Re-run this A/B test with Profile B set to `auto_in_tailscale` (requires `tailscale_strict` + literal Tailscale IP in SMB UNC, and NAS SMB encryption set to Auto).".to_string(),
            recommendation_de: "A/B-Test mit Profil B auf `auto_in_tailscale` wiederholen (erfordert `tailscale_strict` + direkte Tailscale-IP im SMB-UNC sowie SMB-Verschlüsselung auf dem NAS auf „Auto“).".to_string(),
        };
    }
    if backend_kind == "smb3" && speedup_factor >= 1.25 {
        return UploadBenchmarkDiagnosis {
            code: "large_mtu_multistream_gain".to_string(),
            summary_en: format!(
                "Profile B ({} KiB × {} stream(s)) improved throughput {:.2}× over the 64 KiB baseline ({:.1} → {:.1} MB/s).",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                speedup_factor,
                profile_a.mb_per_sec,
                profile_b.mb_per_sec
            ),
            summary_de: format!(
                "Profil B ({} KiB × {} Stream(s)) steigerte den Durchsatz um Faktor {:.2}× gegenüber 64-KiB-Basis ({:.1} → {:.1} MB/s).",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                speedup_factor,
                profile_a.mb_per_sec,
                profile_b.mb_per_sec
            ),
            recommendation_en: "Keep Adaptive Large-MTU and these parallel stream settings saved for production backups.".to_string(),
            recommendation_de: "Adaptives Large-MTU und diese parallele Stream-Anzahl für den Produktivbetrieb gespeichert lassen.".to_string(),
        };
    }
    if backend_kind == "smb3" {
        UploadBenchmarkDiagnosis {
            code: "nas_or_link_ceiling".to_string(),
            summary_en: format!(
                "Baseline ({:.1} MB/s) and Profile B ({:.1} MB/s, {:.1} Mbit/s) are within {:.2}× — transfer is already near the physical link or NAS write ceiling.",
                profile_a.mb_per_sec, profile_b.mb_per_sec, profile_b.mbit_per_sec, speedup_factor
            ),
            summary_de: format!(
                "Basis ({:.1} MB/s) und Profil B ({:.1} MB/s, {:.1} Mbit/s) liegen bei Faktor {:.2}× — die Übertragung arbeitet bereits nahe am Leitungs- oder NAS-Schreiblimit.",
                profile_a.mb_per_sec, profile_b.mb_per_sec, profile_b.mbit_per_sec, speedup_factor
            ),
            recommendation_en: "Current SMB3 transport settings saturate the available path cleanly; keep Adaptive Large-MTU enabled for larger multi-GB archives.".to_string(),
            recommendation_de: "Die aktuellen SMB3-Einstellungen lasten den verfügbaren Pfad bereits sauber aus; Adaptives Large-MTU für große Multi-GB-Archive aktiviert lassen.".to_string(),
        }
    } else {
        UploadBenchmarkDiagnosis {
            code: "nas_or_link_ceiling".to_string(),
            summary_en: format!(
                "Measured {} upload throughput: Pass A {:.1} MB/s, Pass B {:.1} MB/s ({:.1} Mbit/s).",
                backend_kind.to_ascii_uppercase(),
                profile_a.mb_per_sec,
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            summary_de: format!(
                "Gemessener {}-Upload-Durchsatz: Lauf A {:.1} MB/s, Lauf B {:.1} MB/s ({:.1} Mbit/s).",
                backend_kind.to_ascii_uppercase(),
                profile_a.mb_per_sec,
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            recommendation_en: "Both passes reflect your direct backend/network ceiling (SMB3 stream/MTU tuning applies to SMB3 targets only).".to_string(),
            recommendation_de: "Beide Läufe zeigen das reale Ziel-/Netzwerklimit (SMB3-Stream-/MTU-Optionen gelten nur für SMB3-Ziele).".to_string(),
        }
    }
}

/// Atomic JSON store persisting upload A/B benchmark history under `<data_dir>/upload_benchmarks.json`.
pub struct UploadBenchmarkStore;

impl UploadBenchmarkStore {
    #[must_use]
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join(UPLOAD_BENCHMARKS_FILE)
    }

    pub fn load(data_dir: &Path) -> Result<Vec<UploadAbBenchmarkReport>, String> {
        let _guard = UPLOAD_BENCHMARK_STORE_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        Self::load_unlocked(data_dir)
    }

    /// Loads upload benchmark history newest-first (reversing chronological disk order to match
    /// `CompressionBenchmarkStore::load_newest_first`).
    pub fn load_newest_first(data_dir: &Path) -> Result<Vec<UploadAbBenchmarkReport>, String> {
        let mut records = Self::load(data_dir)?;
        records.reverse();
        Ok(records)
    }

    #[must_use]
    pub fn latest(data_dir: &Path) -> Option<UploadAbBenchmarkReport> {
        Self::load(data_dir).ok().and_then(|mut v| v.pop())
    }

    pub fn append(data_dir: &Path, record: &UploadAbBenchmarkReport) -> Result<(), String> {
        let _guard = UPLOAD_BENCHMARK_STORE_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // Propagate actual read/JSON-parse errors instead of silently overwriting an existing
        // history file with a single record (`load_unlocked` already returns `Ok(vec![])` when absent).
        let mut records = Self::load_unlocked(data_dir)?;
        records.push(record.clone());
        if records.len() > MAX_UPLOAD_BENCHMARK_HISTORY {
            let excess = records.len() - MAX_UPLOAD_BENCHMARK_HISTORY;
            records.drain(0..excess);
        }
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed creating data_dir '{}': {e}", data_dir.display()))?;
        let target = Self::file_path(data_dir);
        let tmp = target.with_extension(format!("tmp.{}", OperationId::new()));
        let json = serde_json::to_string_pretty(&records)
            .map_err(|e| format!("failed serializing upload benchmark history: {e}"))?;
        {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| format!("failed creating '{}': {e}", tmp.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            f.write_all(json.as_bytes())
                .map_err(|e| format!("failed writing '{}': {e}", tmp.display()))?;
            f.sync_all()
                .map_err(|e| format!("failed fsyncing '{}': {e}", tmp.display()))?;
        }
        atomic_replace_file(&tmp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("failed atomically saving '{}': {e}", target.display())
        })
    }

    fn load_unlocked(data_dir: &Path) -> Result<Vec<UploadAbBenchmarkReport>, String> {
        let path = Self::file_path(data_dir);
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("failed parsing '{}': {e}", path.display()))
    }
}

/// File inside `<data_dir>/` with the upload speed of the latest large backup.
pub const UPLOAD_SPEED_FILE: &str = "upload_speed.json";

/// Where an [`UploadSpeedEstimate`] comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadSpeedSource {
    Backup,
    Benchmark,
    /// Entered by the operator.
    Manual,
}

/// Measured upload speed used to estimate how long an archive needs to reach the storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UploadSpeedEstimate {
    /// Decimal megabytes per second (10^6 B/s).
    pub mb_per_sec: f64,
    pub source: UploadSpeedSource,
    pub measured_at_utc: DateTime<Utc>,
}

impl UploadSpeedEstimate {
    /// Minutes needed to upload `gib` GiB.
    #[must_use]
    pub fn minutes_for_gib(&self, gib: f64) -> f64 {
        gib * 1_073.741_824 / self.mb_per_sec.max(0.01) / 60.0
    }
}

/// The latest backup measurement as stored in [`UPLOAD_SPEED_FILE`].
#[derive(Serialize, Deserialize)]
struct StoredUploadSpeed {
    target_key: String,
    #[serde(flatten)]
    estimate: UploadSpeedEstimate,
}

/// Identifies where uploads go, so that a speed measured on one storage is never used for another.
/// A hash, because the history file and API answers need no host names or paths.
#[must_use]
pub fn upload_target_key(storage: &StorageTargetConfig) -> String {
    use sha2::Digest as _;
    let filled = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    // Same precedence as when the storage is opened: local folder, S3, SFTP, SMB3.
    let target = if let Some(path) = &storage.local_path {
        format!("local|{}", path.display())
    } else if let Some(endpoint) = filled(&storage.s3_endpoint) {
        let bucket = filled(&storage.s3_bucket).unwrap_or_default();
        format!("s3|{}|{bucket}", endpoint.to_ascii_lowercase())
    } else if storage.kind() == StorageKind::Sftp {
        format!("sftp|{}", storage.sftp_address())
    } else {
        let unc = filled(&storage.smb_unc).unwrap_or_default();
        format!("smb3|{}", unc.replace('/', "\\").to_lowercase())
    };
    hex::encode(&sha2::Sha256::digest(target.as_bytes())[..8])
}

/// Remembers the upload speed of a real backup. Uploads under ten seconds say little and are skipped.
pub(super) fn save_backup_upload_speed(
    data_dir: &Path,
    storage: &StorageTargetConfig,
    bytes: u64,
    elapsed: std::time::Duration,
    now_utc: DateTime<Utc>,
) {
    let (mb_per_sec, _) = compute_mb_and_mbit_per_sec(bytes, elapsed);
    if elapsed.as_millis() < u128::from(UPLOAD_AB_MIN_CONCLUSIVE_MS) || mb_per_sec <= 0.0 {
        return;
    }
    let stored = StoredUploadSpeed {
        target_key: upload_target_key(storage),
        estimate: UploadSpeedEstimate {
            mb_per_sec,
            source: UploadSpeedSource::Backup,
            measured_at_utc: now_utc,
        },
    };
    let tmp = data_dir.join(format!(".{UPLOAD_SPEED_FILE}.{}.tmp", OperationId::new()));
    let saved = serde_json::to_string_pretty(&stored)
        .map_err(std::io::Error::other)
        .and_then(|json| std::fs::write(&tmp, json))
        .and_then(|()| atomic_replace_file(&tmp, &data_dir.join(UPLOAD_SPEED_FILE)));
    if let Err(err) = saved {
        let _ = std::fs::remove_file(&tmp);
        warn!(error = %err, "Failed to save the measured upload speed");
    }
}

/// The pass of `run` that used the same connection settings as backups do now. The optimized pass
/// may have tried settings that were never saved. S3 and local passes have no such settings.
fn pass_matching_config<'a>(
    run: &'a UploadAbBenchmarkReport,
    cfg: &DaemonConfig,
) -> Option<&'a UploadBenchmarkRunResult> {
    if run.backend_kind != "smb3" {
        return Some(&run.profile_b);
    }
    let encryption = Some(effective_smb_require_encryption(cfg));
    let streams = cfg
        .storage
        .smb_parallel_streams
        .clamp(1, SMB_MAX_PARALLEL_STREAMS);
    [
        (&run.profile_b, run.smb_encryption_enforced),
        (&run.profile_a, run.smb_encryption_baseline),
    ]
    .into_iter()
    .find(|(pass, pass_encryption)| {
        pass.adaptive_large_mtu == cfg.storage.smb_adaptive_large_mtu
            && pass.requested_streams == streams
            && *pass_encryption == encryption
    })
    .map(|(pass, _)| pass)
}

/// Best known upload speed for backups with `cfg`: the newer of the latest large backup and the
/// latest long enough benchmark. A short benchmark only counts while nothing better exists. One
/// over a relay, to another storage, or with other connection settings never counts.
#[must_use]
pub fn latest_upload_speed(cfg: &DaemonConfig) -> Option<UploadSpeedEstimate> {
    let target_key = upload_target_key(&cfg.storage);
    let backup = std::fs::read_to_string(cfg.data_dir.join(UPLOAD_SPEED_FILE))
        .ok()
        .and_then(|raw| serde_json::from_str::<StoredUploadSpeed>(&raw).ok())
        .filter(|stored| stored.target_key == target_key)
        .map(|stored| stored.estimate)
        .filter(|speed| speed.mb_per_sec > 0.0);
    // Newest first, each with the information whether the run was long enough.
    let runs: Vec<(bool, UploadSpeedEstimate)> =
        UploadBenchmarkStore::load_newest_first(&cfg.data_dir)
            .unwrap_or_default()
            .iter()
            .filter(|run| {
                run.target_key.as_ref() == Some(&target_key)
                    && run
                        .diagnosis
                        .as_ref()
                        .is_none_or(|d| d.code != "derp_relay")
            })
            .filter_map(|run| {
                let pass = pass_matching_config(run, cfg).filter(|p| p.mb_per_sec > 0.0)?;
                let slower_ms = run.profile_a.elapsed_ms.max(run.profile_b.elapsed_ms);
                let estimate = UploadSpeedEstimate {
                    mb_per_sec: pass.mb_per_sec,
                    source: UploadSpeedSource::Benchmark,
                    measured_at_utc: run.created_at_utc,
                };
                Some((slower_ms >= UPLOAD_AB_MIN_CONCLUSIVE_MS, estimate))
            })
            .collect();
    let long_run = runs
        .iter()
        .find(|(long, _)| *long)
        .map(|(_, estimate)| estimate.clone());
    backup
        .into_iter()
        .chain(long_run)
        .max_by_key(|speed| speed.measured_at_utc)
        .or_else(|| runs.into_iter().next().map(|(_, estimate)| estimate))
}

/// Renders a concise terminal summary of an A/B upload benchmark report for headless Linux/Windows CLI.
#[must_use]
pub fn render_upload_benchmark_text(report: &UploadAbBenchmarkReport, locale: Locale) -> String {
    use std::fmt::Write as _;
    let is_de = locale == Locale::De;
    let mut out = String::with_capacity(768);
    let _ = writeln!(
        out,
        "DB2WORM Upload A/B Benchmark — {} ({} MiB, op={})",
        report.backend_kind.to_ascii_uppercase(),
        report.payload_mib,
        report.operation_id
    );
    let _ = writeln!(out, "{}", "=".repeat(72));
    if let Some(ref neg) = report.negotiated {
        let _ = writeln!(
            out,
            "{:<18} {} | Cipher={} | LargeMTU={} | MaxWrite={} KiB",
            if is_de {
                "SMB3 ausgehandelt:"
            } else {
                "SMB3 Negotiated:"
            },
            neg.dialect,
            neg.encryption_cipher.as_deref().unwrap_or("none"),
            neg.large_mtu,
            neg.max_write_size / 1024
        );
    }
    if let Some(enc) = report.smb_encryption_enforced {
        let _ = writeln!(
            out,
            "{:<18} {}",
            if is_de {
                "SMB3-Verschl.:"
            } else {
                "SMB3 Encryption:"
            },
            if enc {
                if is_de {
                    "Erzwungen (required)"
                } else {
                    "Required"
                }
            } else if is_de {
                "Auto in Tailscale (WireGuard-Tunnel)"
            } else {
                "Auto in Tailscale (WireGuard tunnel)"
            }
        );
    }
    if let Some(ref ts) = report.tailscale_link_mode {
        let _ = writeln!(out, "{:<18} {}", "Tailscale:", ts);
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<28} {:>9} {:>11} {:>8} {:>8} {:>7}",
        if is_de { "Profil" } else { "Profile" },
        "MB/s",
        "Mbit/s",
        if is_de { "Dauer" } else { "Elapsed" },
        "Chunk",
        "Streams"
    );
    let _ = writeln!(out, "{}", "-".repeat(72));
    for p in [&report.profile_a, &report.profile_b] {
        let chunk_str = if p.effective_chunk_bytes > 0 {
            format!("{} KiB", p.effective_chunk_bytes / 1024)
        } else {
            "-".to_string()
        };
        let _ = writeln!(
            out,
            "{:<28} {:>9.1} {:>11.1} {:>6}ms {:>8} {:>7}",
            p.label, p.mb_per_sec, p.mbit_per_sec, p.elapsed_ms, chunk_str, p.active_streams
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<18} {:.2}x (Resumes: A={}, B={})",
        if is_de {
            "Faktor (B/A):"
        } else {
            "Speedup (B/A):"
        },
        report.speedup_factor,
        report.profile_a.resumes_used,
        report.profile_b.resumes_used
    );
    if let Some(ref diag) = report.diagnosis {
        let _ = writeln!(
            out,
            "{:<18} [{}] {}",
            if is_de { "Diagnose:" } else { "Diagnosis:" },
            diag.code,
            if is_de {
                &diag.summary_de
            } else {
                &diag.summary_en
            }
        );
        let _ = writeln!(
            out,
            "{:<18} {}",
            if is_de {
                "Empfehlung:"
            } else {
                "Recommendation:"
            },
            if is_de {
                &diag.recommendation_de
            } else {
                &diag.recommendation_en
            }
        );
    }
    for warning in report.cleanup_warnings() {
        let _ = writeln!(
            out,
            "{:<18} {warning}",
            if is_de { "Bereinigung:" } else { "Cleanup:" }
        );
    }
    out
}

fn generate_incompressible_benchmark_file(
    path: &Path,
    total_bytes: u64,
) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    let raw = std::fs::File::create(path)?;
    let mut writer = std::io::BufWriter::with_capacity(256 * 1024, raw);
    // Deterministic SplitMix64 stream so NAS Btrfs/ZFS inline compression cannot skew throughput.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ total_bytes;
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = total_bytes;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let mut idx = 0usize;
        while idx < want {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = (want - idx).min(8);
            buf[idx..idx + take].copy_from_slice(&bytes[..take]);
            idx += take;
        }
        writer.write_all(&buf[..want])?;
        remaining -= want as u64;
    }
    writer.flush()?;
    Ok(())
}

fn compute_mb_and_mbit_per_sec(bytes: u64, elapsed: std::time::Duration) -> (f64, f64) {
    if bytes == 0 {
        return (0.0, 0.0);
    }
    let secs = elapsed.as_secs_f64().max(0.001);
    let mb_s = (bytes as f64) / 1_000_000.0 / secs;
    let mbit_s = (bytes as f64) * 8.0 / 1_000_000.0 / secs;
    ((mb_s * 10.0).round() / 10.0, (mbit_s * 10.0).round() / 10.0)
}

/// Picks the payload size from the speed of the warm-up upload.
///
/// `0` (automatic) aims for passes that are long enough to judge. A chosen size is reduced when a
/// pass would take longer than two minutes.
fn plan_upload_payload_mib(requested_mib: u32, warmup_mb_per_sec: f64) -> u32 {
    let mib_for = |secs: f64| (warmup_mb_per_sec * 1_000_000.0 * secs / 1_048_576.0) as u32;
    if requested_mib == UPLOAD_AB_BENCHMARK_AUTO_MIB {
        mib_for(UPLOAD_AB_TARGET_PASS_SECS)
            .next_multiple_of(16)
            .clamp(UPLOAD_AB_WARMUP_MIB, UPLOAD_AB_BENCHMARK_MAX_MIB)
    } else {
        let longest = mib_for(UPLOAD_AB_MAX_PASS_SECS).max(UPLOAD_AB_WARMUP_MIB);
        requested_mib.min(UPLOAD_AB_BENCHMARK_MAX_MIB).min(longest)
    }
}

/// Creates the test file on a blocking thread, large ones only if the disk has room for them.
async fn create_benchmark_payload(dir: &Path, mib: u32) -> Result<PathBuf, PipelineError> {
    let bytes = u64::from(mib) * 1024 * 1024;
    if mib > UPLOAD_AB_BENCHMARK_MAX_GENERIC_MIB
        && let Err(db2worm_core::CoreError::InsufficientDiskSpace {
            mount,
            available_bytes,
            required_bytes,
        }) = check_available_space(dir, bytes + UPLOAD_AB_DISK_RESERVE_BYTES)
    {
        return Err(PipelineError::InsufficientStagingDisk {
            mount,
            available: available_bytes,
            required: required_bytes,
        });
    }
    let path = dir.join(format!("payload_{mib}.bin"));
    let build_path = path.clone();
    tokio::task::spawn_blocking(move || generate_incompressible_benchmark_file(&build_path, bytes))
        .await
        .map_err(|e| {
            PipelineError::Producer(format!("Benchmark payload generator panicked: {e}"))
        })??;
    Ok(path)
}

/// Uploads `payload` once over a connection of its own and deletes the remote file at once.
async fn run_smb_benchmark_pass(
    smb: &Smb3Config,
    payload: &Path,
    rel: &str,
    label: String,
) -> Result<(UploadBenchmarkRunResult, Option<Smb3NegotiatedInfo>), PipelineError> {
    let backend = Smb3StorageBackend::connect(smb).await?;
    let negotiated = backend.negotiated_info().await;
    let started = Instant::now();
    let written = backend.write_file_from_local(payload, rel).await;
    let elapsed = started.elapsed();
    let telemetry = backend.last_upload_telemetry();
    let mut deleted = backend.delete_file(rel).await;
    let _ = backend.close().await;
    if deleted.is_err()
        && let Ok(retry) = Smb3StorageBackend::connect(smb).await
    {
        deleted = match retry.delete_file(rel).await {
            // The first attempt got through, only its answer was lost.
            Err(StorageError::NotFound(_)) => Ok(()),
            result => result,
        };
        let _ = retry.close().await;
    }
    let bytes_uploaded = written?;
    let (mb_per_sec, mbit_per_sec) = compute_mb_and_mbit_per_sec(bytes_uploaded, elapsed);
    let cleanup_warning = deleted
        .err()
        .map(|err| format!("Failed to delete '{rel}': {err}"));
    Ok((
        UploadBenchmarkRunResult {
            label,
            adaptive_large_mtu: smb.adaptive_large_mtu,
            requested_streams: smb.parallel_streams,
            effective_chunk_bytes: telemetry.effective_chunk_bytes,
            active_streams: telemetry.active_streams,
            resumes_used: telemetry.resumes_used,
            bytes_uploaded,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            mb_per_sec,
            mbit_per_sec,
            cleanup_ok: cleanup_warning.is_none(),
            cleanup_warning,
        },
        negotiated,
    ))
}

/// Runs a live A/B upload throughput benchmark against the configured storage target using an
/// incompressible synthetic `.part` payload inside `<subdir>/_worm_probes/`, deleting each `.part`
/// file immediately after flush+close so WORM auto-lock never locks benchmark data.
///
/// For SMB3 targets a small unmeasured upload comes first. It wakes the link and the NAS disks,
/// sets the automatic payload size (`payload_mib = 0`, up to 2 GiB), and proves that test files can
/// be deleted. Then follow:
/// - **Profile A (Baseline):** `64 KiB` fixed chunks × `1` TCP stream using the saved encryption policy
/// - **Profile B (Optimized):** configured `smb_adaptive_large_mtu` (`256 KiB–1 MiB`) × `smb_parallel_streams` (`1..=4`)
pub async fn run_storage_ab_upload_benchmark(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    payload_mib: u32,
) -> Result<UploadAbBenchmarkReport, PipelineError> {
    run_storage_ab_upload_benchmark_with_options(cfg, smb_password, payload_mib, None).await
}

/// Runs a live A/B upload throughput benchmark while optionally overriding SMB3 transport
/// encryption **only for Profile B** (keeping Profile A strictly on the saved encryption policy so
/// the A/B comparison accurately measures the speedup of changing encryption).
pub async fn run_storage_ab_upload_benchmark_with_options(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    payload_mib: u32,
    profile_b_smb_encryption_override: Option<crate::config::SmbTransportEncryption>,
) -> Result<UploadAbBenchmarkReport, PipelineError> {
    let op_id = OperationId::new();
    cfg.validate_smb_transport_policy()
        .map_err(PipelineError::InvalidStorageConfig)?;
    let mut cfg_b_policy = cfg.clone();
    if let Some(enc_override) = profile_b_smb_encryption_override {
        cfg_b_policy.storage.smb_transport_encryption = enc_override;
        cfg_b_policy
            .validate_smb_transport_policy()
            .map_err(PipelineError::InvalidStorageConfig)?;
    }
    let _run_guard = UPLOAD_BENCHMARK_RUN_LOCK.lock().await;
    let mut preflight = check_network_gate(cfg).await?;

    let tmp_root = cfg.data_dir.join("benchmark_tmp");
    std::fs::create_dir_all(&tmp_root)?;
    let tmp = tempfile::Builder::new()
        .prefix(UPLOAD_BENCHMARK_TMP_PREFIX.as_str())
        .tempdir_in(&tmp_root)?;

    let root = normalize_rel_path(&cfg.storage.subdir)?;
    let probe_dir = join_rel(&root, "_worm_probes");
    let rel_a = join_rel(&probe_dir, &format!("db2worm_speedtest_{op_id}_a.part"));
    let rel_b = join_rel(&probe_dir, &format!("db2worm_speedtest_{op_id}_b.part"));

    if cfg.storage.kind() == StorageKind::Smb {
        let unc = cfg.storage.smb_unc.as_deref().ok_or_else(|| {
            PipelineError::InvalidStorageConfig("Configure `storage.smb_unc`.".to_string())
        })?;
        let user = cfg.storage.smb_username.as_deref().ok_or_else(|| {
            PipelineError::InvalidStorageConfig("Configure `storage.smb_username`.".to_string())
        })?;
        let pass = smb_password.ok_or_else(|| {
            PipelineError::InvalidStorageConfig(
                "SMB password missing (set `DB2WORM_SMB_PASSWORD` or save in Secret Vault)."
                    .to_string(),
            )
        })?;
        let require_enc_a = effective_smb_require_encryption(cfg);
        let require_enc_b = effective_smb_require_encryption(&cfg_b_policy);

        // Profile A: Baseline 64 KiB × 1 stream (always preserves saved SMB3 encryption policy)
        let mut cfg_a = Smb3Config::new(unc, user, pass.clone());
        cfg_a.require_encryption = require_enc_a;
        cfg_a.adaptive_large_mtu = false;
        cfg_a.parallel_streams = 1;
        cfg_a.outage_tolerance_secs = 0;
        // Profile B: Configured Adaptive Large-MTU × N parallel streams (+ optional encryption override)
        let mut cfg_b = cfg_a.clone();
        cfg_b.require_encryption = require_enc_b;
        cfg_b.adaptive_large_mtu = cfg.storage.smb_adaptive_large_mtu;
        cfg_b.parallel_streams = cfg
            .storage
            .smb_parallel_streams
            .clamp(1, SMB_MAX_PARALLEL_STREAMS);

        let setup = Smb3StorageBackend::connect(&cfg_a).await?;
        let dir_ready = setup.ensure_dir(&probe_dir).await;
        let _ = setup.close().await;
        dir_ready?;

        let mut warmup_mib = UPLOAD_AB_WARMUP_MIB;
        if payload_mib != UPLOAD_AB_BENCHMARK_AUTO_MIB {
            warmup_mib = warmup_mib.min(payload_mib);
        }
        let warmup_payload = create_benchmark_payload(tmp.path(), warmup_mib).await?;
        let rel_warmup = join_rel(&probe_dir, &format!("db2worm_speedtest_{op_id}_w.part"));
        let (warmup, _) =
            run_smb_benchmark_pass(&cfg_a, &warmup_payload, &rel_warmup, "Warm-up".to_string())
                .await?;
        // Tailscale often starts on a relay after a pause and is direct once data flows.
        if let Ok(after_warmup) = check_network_gate(cfg).await {
            preflight = after_warmup;
        }
        let tailscale_link_mode = preflight
            .target_link_mode
            .as_ref()
            .map(|m| m.summary_label());
        // A storage that keeps test files gets no large ones.
        let payload_mib_used = if warmup.cleanup_ok {
            plan_upload_payload_mib(payload_mib, warmup.mb_per_sec)
        } else {
            warmup_mib
        };
        let payload = if payload_mib_used == warmup_mib {
            warmup_payload
        } else {
            create_benchmark_payload(tmp.path(), payload_mib_used).await?
        };

        let (profile_a, negotiated) = run_smb_benchmark_pass(
            &cfg_a,
            &payload,
            &rel_a,
            "Baseline (64 KiB × 1 stream)".to_string(),
        )
        .await?;
        let enc_suffix = match (require_enc_a, require_enc_b) {
            (false, true) => " · SMB3 AES-GCM",
            (true, false) => " · WireGuard-only",
            _ => "",
        };
        let label_b = format!(
            "{} × {} stream(s){enc_suffix}",
            if cfg_b.adaptive_large_mtu {
                "Adaptive Large-MTU"
            } else {
                "64 KiB"
            },
            cfg_b.parallel_streams
        );
        let (profile_b, _) = run_smb_benchmark_pass(&cfg_b, &payload, &rel_b, label_b).await?;

        let raw_speedup = profile_a.elapsed_ms as f64 / profile_b.elapsed_ms.max(1) as f64;
        let speedup_factor = (raw_speedup * 100.0).round() / 100.0;
        let diagnosis = Some(diagnose_upload_bottleneck(
            "smb3",
            tailscale_link_mode.as_deref(),
            Some(require_enc_b),
            &profile_a,
            &profile_b,
            speedup_factor,
        ));
        let report = UploadAbBenchmarkReport {
            operation_id: op_id,
            created_at_utc: Utc::now(),
            backend_kind: "smb3".to_string(),
            payload_mib: payload_mib_used,
            payload_bytes: u64::from(payload_mib_used) * 1024 * 1024,
            negotiated,
            tailscale_link_mode,
            smb_encryption_enforced: Some(require_enc_b),
            profile_a,
            profile_b,
            speedup_factor,
            preflight_warnings: preflight.warnings,
            diagnosis,
            smb_encryption_baseline: Some(require_enc_a),
            warmup_cleanup_warning: warmup.cleanup_warning,
            target_key: Some(upload_target_key(&cfg.storage)),
        };
        if let Err(err) = UploadBenchmarkStore::append(&cfg.data_dir, &report) {
            warn!(operation_id = %op_id, error = %err, "Failed persisting upload benchmark history");
        }
        return Ok(report);
    }

    let tailscale_link_mode = preflight
        .target_link_mode
        .as_ref()
        .map(|m| m.summary_label());
    let payload_mib_used = if payload_mib == UPLOAD_AB_BENCHMARK_AUTO_MIB {
        UPLOAD_AB_WARMUP_MIB
    } else {
        payload_mib.min(UPLOAD_AB_BENCHMARK_MAX_GENERIC_MIB)
    };
    let payload_path = create_benchmark_payload(tmp.path(), payload_mib_used).await?;

    // Local or S3 backend: execute two clean back-to-back `.part` passes with immediate cleanup.
    let backend = open_configured_storage_interactive(cfg, smb_password, None).await?;
    if let Err(err) = backend.ensure_dir(&probe_dir).await {
        let _ = backend.close().await;
        return Err(PipelineError::Storage(err));
    }
    let backend_kind = match cfg.storage.kind() {
        StorageKind::S3 => "s3",
        StorageKind::Sftp => "sftp",
        StorageKind::Local | StorageKind::Smb => "local",
    }
    .to_string();

    let run_generic = |rel: String, label: String| {
        let payload_ref = payload_path.clone();
        let b = backend.as_ref();
        async move {
            let started = Instant::now();
            let bytes = match b.write_file_from_local(&payload_ref, &rel).await {
                Ok(n) => n,
                Err(err) => {
                    let _ = b.delete_all_versions(&rel).await;
                    return Err(PipelineError::Storage(err));
                }
            };
            let elapsed = started.elapsed();
            let (cleanup_ok, cleanup_warning) = match b.delete_all_versions(&rel).await {
                Ok(_) => (true, None),
                Err(err) => (false, Some(format!("Failed to delete '{rel}': {err}"))),
            };
            let (mb_s, mbit_s) = compute_mb_and_mbit_per_sec(bytes, elapsed);
            Ok((
                UploadBenchmarkRunResult {
                    label,
                    adaptive_large_mtu: false,
                    requested_streams: 1,
                    effective_chunk_bytes: 0,
                    active_streams: 1,
                    resumes_used: 0,
                    bytes_uploaded: bytes,
                    elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                    mb_per_sec: mb_s,
                    mbit_per_sec: mbit_s,
                    cleanup_ok,
                    cleanup_warning,
                },
                elapsed,
            ))
        }
    };

    let res_a = run_generic(rel_a, format!("Pass A ({backend_kind})")).await;
    let (profile_a, elapsed_a) = match res_a {
        Ok(v) => v,
        Err(err) => {
            let _ = backend.close().await;
            return Err(err);
        }
    };
    let res_b = run_generic(rel_b, format!("Pass B ({backend_kind})")).await;
    let _ = backend.close().await;
    let (profile_b, elapsed_b) = res_b?;
    let raw_speedup = if elapsed_b.as_secs_f64() > 0.0 {
        elapsed_a.as_secs_f64() / elapsed_b.as_secs_f64()
    } else {
        1.0
    };
    let speedup_factor = (raw_speedup * 100.0).round() / 100.0;
    let diagnosis = Some(diagnose_upload_bottleneck(
        &backend_kind,
        tailscale_link_mode.as_deref(),
        None,
        &profile_a,
        &profile_b,
        speedup_factor,
    ));
    let report = UploadAbBenchmarkReport {
        operation_id: op_id,
        created_at_utc: Utc::now(),
        backend_kind,
        payload_mib: payload_mib_used,
        payload_bytes: u64::from(payload_mib_used) * 1024 * 1024,
        negotiated: None,
        tailscale_link_mode,
        smb_encryption_enforced: None,
        profile_a,
        profile_b,
        speedup_factor,
        preflight_warnings: preflight.warnings,
        diagnosis,
        smb_encryption_baseline: None,
        warmup_cleanup_warning: None,
        target_key: Some(upload_target_key(&cfg.storage)),
    };
    if let Err(err) = UploadBenchmarkStore::append(&cfg.data_dir, &report) {
        warn!(operation_id = %op_id, error = %err, "Failed persisting upload benchmark history");
    }
    Ok(report)
}

/// Uploads a small test file (either generated or user-supplied via `--file`) atomically into
/// `<subdir>/_worm_probes/` without needing any database server, then streams it back to verify SHA-256.
/// `_worm_probes` is ignored by `db2worm-watch` and `db2worm-restore` so production chains stay clean.
pub async fn upload_worm_test_file(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    custom_file: Option<&Path>,
    note: Option<&str>,
) -> Result<StorageTestUploadReport, PipelineError> {
    let preflight = check_network_gate(cfg).await?;
    let backend = open_configured_storage_interactive(cfg, smb_password, None).await?;
    let res = upload_worm_test_file_to_backend(
        cfg,
        backend.as_ref(),
        custom_file,
        note,
        preflight.warnings,
    )
    .await;
    let _ = backend.close().await;
    res
}

/// Inner testable upload routine operating on any `StorageBackend`.
/// Cleans up `.part` files on write failure, size mismatch, AND rename failure, and surfaces an
/// explicit WORM Auto-Lock diagnostic when atomic rename returns `AccessDenied`.
pub async fn upload_worm_test_file_to_backend(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    custom_file: Option<&Path>,
    note: Option<&str>,
    preflight_warnings: Vec<String>,
) -> Result<StorageTestUploadReport, PipelineError> {
    let op_id = OperationId::new();
    let tmp = tempfile::tempdir()?;
    let now = Utc::now();
    let ts = now.format("%Y%m%dT%H%M%SZ");

    let (local_path, file_name): (PathBuf, String) = if let Some(src) = custom_file {
        if !src.is_file() {
            return Err(PipelineError::Producer(format!(
                "Test file '{}' does not exist or is not a regular file",
                src.display()
            )));
        }
        let meta = std::fs::metadata(src)?;
        if meta.len() > MAX_TEST_UPLOAD_BYTES {
            return Err(PipelineError::Producer(format!(
                "Test file '{}' ({} bytes) exceeds the {} MiB safety limit for unencrypted _worm_probes uploads",
                src.display(),
                meta.len(),
                MAX_TEST_UPLOAD_BYTES / (1024 * 1024)
            )));
        }
        let stem = src
            .file_stem()
            .and_then(|s| s.to_str())
            .map(sanitize_identifier)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "file".to_string());
        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(sanitize_identifier)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bin".to_string());
        (
            src.to_path_buf(),
            format!("db2worm_test_{ts}_{op_id}_{stem}.{ext}"),
        )
    } else {
        let clean_note: String = note
            .unwrap_or("DB2WORM storage & WORM connectivity test")
            .trim()
            .chars()
            .take(512)
            .collect();
        let display_note = if clean_note.is_empty() {
            "DB2WORM storage & WORM connectivity test"
        } else {
            &clean_note
        };
        let fname = format!("db2worm_test_{ts}_{op_id}.txt");
        let p = tmp.path().join(&fname);
        let body = format!(
            "DB2WORM WORM & Storage Test File\n\
             timestamp_utc={}\n\
             operation_id={}\n\
             target_id={}\n\
             vendor_profile={:?}\n\
             note={}\n",
            now.to_rfc3339(),
            op_id,
            cfg.storage.target_id,
            cfg.storage.vendor_profile,
            display_note,
        );
        std::fs::write(&p, body.as_bytes())?;
        (p, fname)
    };

    let (local_sha, local_len) = db2worm_core::sha256_file(&local_path)?;
    let root = normalize_rel_path(&cfg.storage.subdir)?;
    let probe_dir = join_rel(&root, "_worm_probes");
    backend.ensure_dir(&probe_dir).await?;
    let final_rel = join_rel(&probe_dir, &file_name);

    let upload_started = Instant::now();
    if backend.supports_atomic_direct_put() {
        backend
            .write_file_from_local(&local_path, &final_rel)
            .await?;
    } else {
        let part_rel = format!("{final_rel}.part");
        if let Err(err) = backend.write_file_from_local(&local_path, &part_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            return Err(PipelineError::Storage(err));
        }
        let remote_part_len = match backend.file_size(&part_rel).await {
            Ok(sz) => sz,
            Err(err) => {
                let _ = backend.delete_file(&part_rel).await;
                return Err(PipelineError::Storage(err));
            }
        };
        if remote_part_len != Some(local_len) {
            let _ = backend.delete_file(&part_rel).await;
            return Err(PipelineError::RemoteVerificationFailed(format!(
                "Remote .part size mismatch for '{part_rel}': expected {local_len} B, got {remote_part_len:?}"
            )));
        }
        if let Err(err) = backend.rename_no_replace(&part_rel, &final_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            if matches!(err, StorageError::AccessDenied { .. }) {
                return Err(PipelineError::RemoteVerificationFailed(format!(
                    "Atomic rename of '{part_rel}' to '{final_rel}' was denied by storage ({err}). Check that your NAS WORM Auto-Lock grace period is >= 10 minutes (Synology WriteOnce / UniFi ENAS) and the SMB account has write+rename permissions."
                )));
            }
            return Err(PipelineError::Storage(err));
        }
    }
    let upload_elapsed = upload_started.elapsed();
    let upload_elapsed_ms = upload_elapsed.as_millis() as u64;
    let throughput_summary = format_transfer_throughput(local_len, upload_elapsed);

    let verify_started = Instant::now();
    let (remote_sha, remote_len) = backend.compute_remote_sha256(&final_rel).await?;
    let verify_elapsed_ms = verify_started.elapsed().as_millis() as u64;
    if remote_sha != local_sha || remote_len != local_len {
        return Err(PipelineError::RemoteVerificationFailed(format!(
            "Remote SHA-256 verification failed for '{final_rel}' (expected {local_sha}/{local_len} B, got {remote_sha}/{remote_len} B)"
        )));
    }

    info!(
        operation_id = %op_id,
        remote = %final_rel,
        size_bytes = local_len,
        upload_elapsed_ms,
        throughput = %throughput_summary,
        verify_elapsed_ms,
        sha256 = %local_sha,
        "WORM storage test file uploaded and SHA-256 verified"
    );

    Ok(StorageTestUploadReport {
        operation_id: op_id,
        remote_rel_path: final_rel,
        size_bytes: local_len,
        sha256: local_sha,
        verified_remote_sha256: true,
        upload_elapsed_ms,
        throughput_summary,
        preflight_warnings,
    })
}

/// Best-effort pruning of expired test/probe files inside `<subdir>/_worm_probes/` once they are
/// older than `max(retention_days, worm_lock_days)` (never touches files still WORM-locked).
pub async fn cleanup_expired_worm_probes(
    backend: &dyn StorageBackend,
    cfg: &DaemonConfig,
    now_utc: chrono::DateTime<Utc>,
) -> usize {
    let Ok(root) = normalize_rel_path(&cfg.storage.subdir) else {
        return 0;
    };
    let probe_dir = join_rel(&root, "_worm_probes");
    let Ok(entries) = backend.list_dir(&probe_dir).await else {
        return 0;
    };
    let max_days = i64::from(
        cfg.storage
            .retention_days
            .max(cfg.storage.worm_lock_days)
            .clamp(1, 365_000),
    );
    let Some(cutoff) = now_utc.checked_sub_signed(chrono::Duration::days(max_days)) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let Some(mtime) = entry.modified_at_utc else {
            continue;
        };
        if mtime >= cutoff {
            continue;
        }
        let rel = join_rel(&probe_dir, &entry.name);
        match backend.delete_all_versions(&rel).await {
            Ok(_) => removed += 1,
            Err(StorageError::AccessDenied { .. } | StorageError::NotFound(_)) => {}
            Err(err) => {
                warn!(path = %rel, error = %err, "Deferred expired _worm_probes cleanup");
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::plan_upload_payload_mib;

    #[test]
    fn payload_size_follows_the_link_speed() {
        // Automatic: about 30 seconds per pass, in steps of 16 MiB, between 16 MiB and 2 GiB.
        assert_eq!(plan_upload_payload_mib(0, 40.0), 1152);
        assert_eq!(plan_upload_payload_mib(0, 0.1), 16);
        assert_eq!(plan_upload_payload_mib(0, 900.0), 2048);
        // Chosen: kept unless a pass would take more than two minutes.
        assert_eq!(plan_upload_payload_mib(1024, 40.0), 1024);
        assert_eq!(plan_upload_payload_mib(1024, 2.0), 228);
        assert_eq!(plan_upload_payload_mib(1024, 0.01), 16);
        assert_eq!(plan_upload_payload_mib(1, 0.01), 1);
        assert_eq!(plan_upload_payload_mib(9999, 900.0), 2048);
    }
}
