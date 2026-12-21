use super::*;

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

/// Default synthetic payload size (`16 MiB`) for the A/B storage upload speed benchmark.
pub const UPLOAD_AB_BENCHMARK_DEFAULT_MIB: u32 = 16;
/// Minimum allowed payload size (`1 MiB`) for the A/B upload speed benchmark.
pub const UPLOAD_AB_BENCHMARK_MIN_MIB: u32 = 1;
/// Maximum allowed payload size (`64 MiB`) for the A/B upload speed benchmark.
pub const UPLOAD_AB_BENCHMARK_MAX_MIB: u32 = 64;
/// Persistent JSON history file stored inside `<data_dir>/`.
pub const UPLOAD_BENCHMARKS_FILE: &str = "upload_benchmarks.json";
/// Maximum number of persisted upload A/B benchmark runs kept in `upload_benchmarks.json`.
pub const MAX_UPLOAD_BENCHMARK_HISTORY: usize = 50;

static UPLOAD_BENCHMARK_STORE_LOCK: Mutex<()> = Mutex::new(());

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
            recommendation_en: "Reduce `storage.smb_parallel_streams` to 1 (avoids HDD/RAID write contention) and re-test; if still slower, disable `storage.smb_adaptive_large_mtu`.".to_string(),
            recommendation_de: "`storage.smb_parallel_streams` auf 1 reduzieren (vermeidet HDD-/RAID-Schreibkonflikte) und erneut messen; falls weiter langsamer, `storage.smb_adaptive_large_mtu` deaktivieren.".to_string(),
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

/// Runs a live A/B upload throughput benchmark against the configured storage target using an
/// incompressible synthetic `.part` payload (`1..=64 MiB`, default `16 MiB`) inside
/// `<subdir>/_worm_probes/`, deleting each `.part` file immediately after flush+close so WORM
/// auto-lock never locks benchmark data.
///
/// For SMB3 targets:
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
    let clamped_mib = payload_mib.clamp(UPLOAD_AB_BENCHMARK_MIN_MIB, UPLOAD_AB_BENCHMARK_MAX_MIB);
    let payload_bytes = u64::from(clamped_mib) * 1024 * 1024;

    cfg.validate_smb_transport_policy()
        .map_err(PipelineError::InvalidStorageConfig)?;
    let mut cfg_b_policy = cfg.clone();
    if let Some(enc_override) = profile_b_smb_encryption_override {
        cfg_b_policy.storage.smb_transport_encryption = enc_override;
        cfg_b_policy
            .validate_smb_transport_policy()
            .map_err(PipelineError::InvalidStorageConfig)?;
    }
    let preflight = check_network_gate(cfg).await?;
    let tailscale_link_mode = preflight
        .target_link_mode
        .as_ref()
        .map(|m| m.summary_label());

    let tmp = tempfile::tempdir()?;
    let payload_path = tmp.path().join(format!("db2worm_ab_payload_{op_id}.bin"));
    let payload_path_build = payload_path.clone();
    tokio::task::spawn_blocking(move || {
        generate_incompressible_benchmark_file(&payload_path_build, payload_bytes)
    })
    .await
    .map_err(|e| PipelineError::Producer(format!("Benchmark payload generator panicked: {e}")))??;

    let root = normalize_rel_path(&cfg.storage.subdir)?;
    let probe_dir = join_rel(&root, "_worm_probes");
    let rel_a = join_rel(&probe_dir, &format!("db2worm_speedtest_{op_id}_a.part"));
    let rel_b = join_rel(&probe_dir, &format!("db2worm_speedtest_{op_id}_b.part"));

    let is_local = cfg.storage.local_path.is_some();
    let is_s3 = !is_local
        && cfg
            .storage
            .s3_endpoint
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty());

    if !is_local && !is_s3 {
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
        let backend_a = Smb3StorageBackend::connect(&cfg_a).await?;
        let negotiated = backend_a.negotiated_info().await;
        if let Err(err) = backend_a.ensure_dir(&probe_dir).await {
            let _ = backend_a.close().await;
            return Err(PipelineError::Storage(err));
        }
        let started_a = Instant::now();
        let bytes_a = match backend_a.write_file_from_local(&payload_path, &rel_a).await {
            Ok(b) => b,
            Err(err) => {
                let _ = backend_a.delete_file(&rel_a).await;
                let _ = backend_a.close().await;
                return Err(PipelineError::Storage(err));
            }
        };
        let elapsed_a = started_a.elapsed();
        let tel_a = backend_a.last_upload_telemetry();
        let (cleanup_ok_a, cleanup_warn_a) = match backend_a.delete_file(&rel_a).await {
            Ok(()) => (true, None),
            Err(err) => (false, Some(format!("Failed to delete '{rel_a}': {err}"))),
        };
        let _ = backend_a.close().await;
        let (mb_a, mbit_a) = compute_mb_and_mbit_per_sec(bytes_a, elapsed_a);
        let profile_a = UploadBenchmarkRunResult {
            label: "Baseline (64 KiB × 1 stream)".to_string(),
            adaptive_large_mtu: false,
            requested_streams: 1,
            effective_chunk_bytes: tel_a.effective_chunk_bytes,
            active_streams: tel_a.active_streams,
            resumes_used: tel_a.resumes_used,
            bytes_uploaded: bytes_a,
            elapsed_ms: u64::try_from(elapsed_a.as_millis()).unwrap_or(u64::MAX),
            mb_per_sec: mb_a,
            mbit_per_sec: mbit_a,
            cleanup_ok: cleanup_ok_a,
            cleanup_warning: cleanup_warn_a,
        };

        // Profile B: Configured Adaptive Large-MTU × N parallel streams (+ optional Profile B encryption override)
        let target_streams = cfg
            .storage
            .smb_parallel_streams
            .clamp(1, SMB_MAX_PARALLEL_STREAMS);
        let mut cfg_b = Smb3Config::new(unc, user, pass.clone());
        cfg_b.require_encryption = require_enc_b;
        cfg_b.adaptive_large_mtu = cfg.storage.smb_adaptive_large_mtu;
        cfg_b.parallel_streams = target_streams;
        cfg_b.outage_tolerance_secs = 0;
        let backend_b = Smb3StorageBackend::connect(&cfg_b).await?;
        let started_b = Instant::now();
        let bytes_b = match backend_b.write_file_from_local(&payload_path, &rel_b).await {
            Ok(b) => b,
            Err(err) => {
                let _ = backend_b.delete_file(&rel_b).await;
                let _ = backend_b.close().await;
                return Err(PipelineError::Storage(err));
            }
        };
        let elapsed_b = started_b.elapsed();
        let tel_b = backend_b.last_upload_telemetry();
        let (cleanup_ok_b, cleanup_warn_b) = match backend_b.delete_file(&rel_b).await {
            Ok(()) => (true, None),
            Err(err) => (false, Some(format!("Failed to delete '{rel_b}': {err}"))),
        };
        let _ = backend_b.close().await;
        let (mb_b, mbit_b) = compute_mb_and_mbit_per_sec(bytes_b, elapsed_b);
        let enc_suffix = if require_enc_a != require_enc_b {
            if require_enc_b {
                " · SMB3 AES-GCM"
            } else {
                " · WireGuard-only"
            }
        } else {
            ""
        };
        let profile_b = UploadBenchmarkRunResult {
            label: format!(
                "{} × {} stream(s){enc_suffix}",
                if cfg.storage.smb_adaptive_large_mtu {
                    "Adaptive Large-MTU"
                } else {
                    "64 KiB"
                },
                target_streams
            ),
            adaptive_large_mtu: cfg.storage.smb_adaptive_large_mtu,
            requested_streams: target_streams,
            effective_chunk_bytes: tel_b.effective_chunk_bytes,
            active_streams: tel_b.active_streams,
            resumes_used: tel_b.resumes_used,
            bytes_uploaded: bytes_b,
            elapsed_ms: u64::try_from(elapsed_b.as_millis()).unwrap_or(u64::MAX),
            mb_per_sec: mb_b,
            mbit_per_sec: mbit_b,
            cleanup_ok: cleanup_ok_b,
            cleanup_warning: cleanup_warn_b,
        };

        let raw_speedup = if elapsed_b.as_secs_f64() > 0.0 {
            elapsed_a.as_secs_f64() / elapsed_b.as_secs_f64()
        } else {
            1.0
        };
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
            payload_mib: clamped_mib,
            payload_bytes,
            negotiated,
            tailscale_link_mode,
            smb_encryption_enforced: Some(require_enc_b),
            profile_a,
            profile_b,
            speedup_factor,
            preflight_warnings: preflight.warnings,
            diagnosis,
        };
        if let Err(err) = UploadBenchmarkStore::append(&cfg.data_dir, &report) {
            warn!(operation_id = %op_id, error = %err, "Failed persisting upload benchmark history");
        }
        return Ok(report);
    }

    // Local or S3 backend: execute two clean back-to-back `.part` passes with immediate cleanup.
    let backend = open_configured_storage_interactive(cfg, smb_password, None).await?;
    if let Err(err) = backend.ensure_dir(&probe_dir).await {
        let _ = backend.close().await;
        return Err(PipelineError::Storage(err));
    }
    let backend_kind = if is_s3 { "s3" } else { "local" }.to_string();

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
        payload_mib: clamped_mib,
        payload_bytes,
        negotiated: None,
        tailscale_link_mode,
        smb_encryption_enforced: None,
        profile_a,
        profile_b,
        speedup_factor,
        preflight_warnings: preflight.warnings,
        diagnosis,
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
