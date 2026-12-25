pub mod backend;
pub mod error;
pub mod local;
#[cfg(all(unix, any(test, feature = "test-utils")))]
pub mod openssh_test_server;
pub mod profiles;
mod progress;
pub mod protocol;
pub mod retry;
pub mod s3;
pub mod sftp;
#[cfg(all(unix, test))]
mod sftp_openssh_tests;
pub mod smb3;

pub use backend::{
    ArtifactWormStatus, RemoteEntry, StorageBackend, StorageTransferTelemetry, TransferDirection,
    TransferPlan, TransferProgress, TransferProgressCallback, join_rel, normalize_rel_path,
};
pub use error::StorageError;
pub use local::LocalStorageBackend;
pub use profiles::{NasVendorProfile, ProfileAssessment};
pub use protocol::{
    DEFAULT_MAX_STUCK_PART_BYTES, DEFAULT_PART_STALE_AGE_SECS, UploadOptions, UploadOutcome,
    WormProbeResult, reconstruct_manifests_in_dir, run_worm_probe, upload_backup_atomic,
    upload_backup_atomic_with_options, upload_backup_atomic_with_progress,
};
pub use retry::{
    DEFAULT_OUTAGE_TOLERANCE_SECS, MAX_OUTAGE_TOLERANCE_SECS, OutageBudget, OutageRetryPolicy,
};
pub use s3::{
    DEFAULT_S3_MULTIPART_PART_BYTES, ListObjectsPage, ObjectLockStatus, ObjectVersionEntry,
    ParsedEndpoint, S3Config, S3ObjectLockBackend, S3ObjectLockMode, build_sigv4_headers,
    check_s3_xml_error, compute_effective_part_size, extract_host_from_endpoint,
    parse_list_object_versions_xml, parse_list_objects_v2_xml, parse_s3_endpoint,
    rfc3986_percent_encode, rfc3986_percent_encode_path, sha256_hex, sha256_hex_and_base64,
};
pub use sftp::{DEFAULT_SFTP_PORT, SftpConfig, SftpStorageBackend};
pub use smb3::{
    SMB_DEFAULT_PARALLEL_STREAMS, SMB_MAX_PARALLEL_STREAMS, Smb3Config, Smb3NegotiatedInfo,
    Smb3StorageBackend, Smb3UploadTelemetry, join_win_subpath, split_unc_share_and_subpath,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use chrono::Utc;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        SecretString, WormProtectionLevel, sha256_file,
    };
    use tempfile::tempdir;
    use tokio::sync::Barrier;

    use super::*;

    fn sample_manifest_kind(
        file_path: &std::path::Path,
        db: &str,
        kind: BackupKind,
        archive_name: &str,
    ) -> BackupManifest {
        let (sha, len) = sha256_file(file_path).unwrap();
        let now = Utc::now();
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: archive_name.to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: format!("{db}.{}", kind.native_mssql_extension()),
            original_size_bytes: len * 2,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 500 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        }
    }

    pub(crate) fn sample_manifest(
        file_path: &std::path::Path,
        archive_name: &str,
    ) -> BackupManifest {
        sample_manifest_kind(file_path, "eazybusiness", BackupKind::Full, archive_name)
    }

    #[tokio::test]
    async fn atomic_upload_streaming_download_and_manifest_reconstruction_on_simulated_worm() {
        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"encrypted-7z-bytes-here").unwrap();

        let backend = LocalStorageBackend::new_simulated_worm(nas_dir.path()).unwrap();
        let manifest = sample_manifest(&local_archive, "eazybusiness_FULL_01.7z");

        let outcome = upload_backup_atomic(&backend, "DB2Worm", &local_archive, &manifest)
            .await
            .unwrap();
        assert_eq!(outcome.stuck_part_files, 0);
        assert_eq!(outcome.stuck_part_bytes, 0);
        assert!(outcome.stuck_part_warning.is_none());
        assert_eq!(
            backend.file_size(&outcome.archive_rel_path).await.unwrap(),
            Some(manifest.archive_size_bytes)
        );

        // Streaming download & streaming remote SHA-256 (#27, #37)
        let downloaded = staging_dir.path().join("nested").join("restored.7z");
        let dl_bytes = backend
            .read_file_to_local(&outcome.archive_rel_path, &downloaded)
            .await
            .unwrap();
        assert_eq!(dl_bytes, manifest.archive_size_bytes);
        let (dl_sha, _) = sha256_file(&downloaded).unwrap();
        assert_eq!(dl_sha, manifest.archive_sha256);

        let (remote_sha, remote_len) = backend
            .compute_remote_sha256(&outcome.archive_rel_path)
            .await
            .unwrap();
        assert_eq!(remote_sha, manifest.archive_sha256);
        assert_eq!(remote_len, manifest.archive_size_bytes);

        // Uploaded files must now be WORM-locked on our simulated WORM backend.
        assert!(matches!(
            backend.delete_file(&outcome.archive_rel_path).await,
            Err(StorageError::AccessDenied { .. })
        ));
        // Overwriting a missing file must return NotFound (never create, #50).
        assert!(matches!(
            backend
                .overwrite_existing("DB2Worm/missing.txt", b"x")
                .await,
            Err(StorageError::NotFound(_))
        ));

        // Reconstruct catalog directly from NAS manifests without SQLite.
        let rebuilt = reconstruct_manifests_in_dir(&backend, "DB2Worm/eazybusiness/FULL")
            .await
            .unwrap();
        assert_eq!(rebuilt.len(), 1);
        assert_eq!(rebuilt[0], manifest);

        // Error branches: AlreadyExists, NotFound on read/delete, rename locked/already exists
        assert!(matches!(
            backend
                .write_file_from_local(&local_archive, &outcome.archive_rel_path)
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        assert!(matches!(
            backend
                .write_bytes(&outcome.manifest_rel_path, b"dup")
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        assert!(matches!(
            backend.read_bytes("DB2Worm/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend.delete_file("DB2Worm/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend
                .rename_no_replace(&outcome.archive_rel_path, "DB2Worm/other.7z")
                .await,
            Err(StorageError::AccessDenied { .. })
        ));
        assert!(
            backend
                .list_dir("DB2Worm/does-not-exist")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            backend.file_size("DB2Worm/does-not-exist").await.unwrap(),
            None
        );
        assert_eq!(backend.file_size("DB2Worm").await.unwrap(), None);
    }

    #[tokio::test]
    async fn default_storage_backend_trait_methods_work_and_kill_mutants() {
        struct MinimalBackend(LocalStorageBackend);

        #[async_trait::async_trait]
        impl StorageBackend for MinimalBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &std::path::Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.0.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.0.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.0.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.0.delete_file(rel_path).await
            }
        }

        let dir = tempdir().unwrap();
        let backend = MinimalBackend(LocalStorageBackend::new(dir.path().join("nas")).unwrap());
        assert!(!backend.supports_atomic_direct_put());
        assert!(!backend.supports_server_side_sha256());
        assert!(backend.transport_telemetry().await.is_none());
        backend.close().await.unwrap();

        backend
            .write_bytes("sub/sample.bin", b"hello-world")
            .await
            .unwrap();
        let local_out = dir.path().join("dl").join("nested").join("sample.bin");
        let n = backend
            .read_file_to_local("sub/sample.bin", &local_out)
            .await
            .unwrap();
        assert_eq!(n, 11);
        assert_eq!(std::fs::read(&local_out).unwrap(), b"hello-world");

        let (sha, len) = backend
            .compute_remote_sha256("sub/sample.bin")
            .await
            .unwrap();
        assert_eq!(len, 11);
        assert_eq!(sha, sha256_hex(b"hello-world"));

        // Default `read_bytes_capped` enforces cap BEFORE reading and returns bytes when <= cap (#120)
        assert_eq!(
            backend
                .read_bytes_capped("sub/sample.bin", 11)
                .await
                .unwrap(),
            b"hello-world"
        );
        assert!(matches!(
            backend.read_bytes_capped("sub/sample.bin", 10).await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));
        assert_eq!(
            backend
                .write_file_from_local_checked(&local_out, "sub/checked.bin", Some(&sha))
                .await
                .unwrap(),
            11
        );

        // Default `list_part_files` filters out directories and non-`.part` entries (kills backend.rs mutants).
        backend.ensure_dir("parts/dir_trick.part").await.unwrap();
        backend.write_bytes("parts/ok.7z", b"ok").await.unwrap();
        backend
            .write_bytes("parts/aborted.7z.part", b"part")
            .await
            .unwrap();
        let parts = backend.list_part_files("parts").await.unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].name, "aborted.7z.part");
        assert!(!parts[0].is_dir);

        assert_eq!(
            backend.delete_all_versions("sub/sample.bin").await.unwrap(),
            1
        );
        assert_eq!(backend.file_size("sub/sample.bin").await.unwrap(), None);
        assert_eq!(
            backend
                .delete_all_versions("sub/checked.bin")
                .await
                .unwrap(),
            1
        );
    }

    #[test]
    fn normalize_rel_path_and_smb3_helpers_enforce_safety() {
        assert_eq!(normalize_rel_path("").unwrap(), "");
        assert_eq!(normalize_rel_path("a\\b//./c").unwrap(), "a/b/c");
        for bad in [
            "/etc/passwd",
            r"C:\Windows\System32",
            "a/../secret",
            "a/bad\nname.7z",
            "trailing.7z\n",
            "a/trailing.",
            "a/CON",
            "a/NUL.7z",
        ] {
            assert!(
                matches!(normalize_rel_path(bad), Err(StorageError::InvalidPath(_))),
                "path '{bad:?}' must be rejected"
            );
        }
        assert_eq!(join_rel("", "file.7z"), "file.7z");
        assert_eq!(join_rel("dir", "file.7z"), "dir/file.7z");

        // SMB3 default encryption & UNC subpath preservation (#50)
        let smb_cfg = Smb3Config::new(
            r"\\nas.local\sqlbackup\worm_sub",
            "backup",
            SecretString::new("pw"),
        );
        assert!(smb_cfg.require_encryption);
        assert!(smb_cfg.require_smb3);
        let (root, sub) = split_unc_share_and_subpath(r"\\nas.local\sqlbackup\worm_sub").unwrap();
        assert_eq!(root.path(), None);
        assert_eq!(sub, "worm_sub");
        assert_eq!(
            join_win_subpath(&sub, r"DB2WORM\db\FULL\a.7z"),
            r"worm_sub\DB2WORM\db\FULL\a.7z"
        );
        assert_eq!(join_win_subpath(&sub, ""), "worm_sub");
        assert_eq!(join_win_subpath("", r"DB2WORM\a.7z"), r"DB2WORM\a.7z");
    }

    #[tokio::test]
    async fn concurrent_uploaders_never_delete_each_others_in_flight_part_files() {
        // Barrier-based regression test for #16: Uploader A pauses after writing `.part` and before rename,
        // Uploader B runs in the same `Sales/FULL` directory, completes cleanly, then A resumes & finishes.
        struct PausingBackend {
            inner: LocalStorageBackend,
            target_part_prefix: String,
            captured_part_rel: std::sync::Mutex<Option<String>>,
            entered_rename: Arc<Barrier>,
            allow_rename: Arc<Barrier>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for PausingBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &std::path::Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                let matches_archive_part = from_rel
                    .strip_prefix(&self.target_part_prefix)
                    .and_then(|rest| rest.strip_suffix(".part"))
                    .is_some_and(|nonce| !nonce.contains('.'));
                if matches_archive_part {
                    *self.captured_part_rel.lock().unwrap() = Some(from_rel.to_string());
                    tokio::time::timeout(Duration::from_secs(3), self.entered_rename.wait())
                        .await
                        .expect("entered_rename barrier timed out");
                    tokio::time::timeout(Duration::from_secs(3), self.allow_rename.wait())
                        .await
                        .expect("allow_rename barrier timed out");
                }
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.inner.delete_file(rel_path).await
            }
        }

        let nas = tempdir().unwrap();
        let staging = tempdir().unwrap();
        let file_a = staging.path().join("a.7z");
        let file_b = staging.path().join("b.7z");
        std::fs::write(&file_a, b"uploader-a-payload").unwrap();
        std::fs::write(&file_b, b"uploader-b-payload").unwrap();

        let entered_rename = Arc::new(Barrier::new(2));
        let allow_rename = Arc::new(Barrier::new(2));
        let backend = Arc::new(PausingBackend {
            inner: LocalStorageBackend::new(nas.path()).unwrap(),
            target_part_prefix: "DB2WORM/Sales/FULL/sales_a.7z.".to_string(),
            captured_part_rel: std::sync::Mutex::new(None),
            entered_rename: Arc::clone(&entered_rename),
            allow_rename: Arc::clone(&allow_rename),
        });

        let manifest_a = sample_manifest_kind(&file_a, "Sales", BackupKind::Full, "sales_a.7z");
        let manifest_b = sample_manifest_kind(&file_b, "Sales", BackupKind::Full, "sales_b.7z");

        let b_a = Arc::clone(&backend);
        let m_a = manifest_a.clone();
        let p_a = file_a.clone();
        let task_a =
            tokio::spawn(
                async move { upload_backup_atomic(b_a.as_ref(), "DB2WORM", &p_a, &m_a).await },
            );

        // Wait until A has written its nonce-based `sales_a.7z.<nonce>.part` and is paused right before rename.
        tokio::time::timeout(Duration::from_secs(3), entered_rename.wait())
            .await
            .expect("uploader A never reached rename barrier");
        let active_part_rel = backend
            .captured_part_rel
            .lock()
            .unwrap()
            .clone()
            .expect("captured active .part path");

        // Also test an unregistered fresh external `.part` file (< stale age) is untouched under default options!
        backend
            .write_bytes("DB2WORM/Sales/FULL/external_live.7z.part", b"in-flight")
            .await
            .unwrap();

        // Run uploader B with default stale grace: skips BOTH A's active `.part` AND external fresh `.part`.
        let out_b = upload_backup_atomic(backend.as_ref(), "DB2WORM", &file_b, &manifest_b)
            .await
            .unwrap();
        assert_eq!(out_b.cleaned_part_files, 0);
        assert_eq!(out_b.stuck_part_files, 0);

        // Even with `part_stale_age: Duration::ZERO`, Uploader C MUST STILL skip A's active `.part`
        // (kills mutants on `ActivePartGuard::register` / `is_active_part`), while cleaning `external_live.7z.part`!
        let file_c = staging.path().join("c.7z");
        std::fs::write(&file_c, b"uploader-c-payload").unwrap();
        let manifest_c = sample_manifest_kind(&file_c, "Sales", BackupKind::Full, "sales_c.7z");
        let zero_grace = UploadOptions {
            part_stale_age: Duration::ZERO,
            ..UploadOptions::default()
        };
        let out_c = upload_backup_atomic_with_options(
            backend.as_ref(),
            "DB2WORM",
            &file_c,
            &manifest_c,
            &zero_grace,
        )
        .await
        .unwrap();
        assert_eq!(out_c.cleaned_part_files, 1);
        assert_eq!(
            backend.file_size(&active_part_rel).await.unwrap(),
            Some(manifest_a.archive_size_bytes)
        );

        // Resume A and assert A, B, C all completed with intact archive+manifest pairs!
        tokio::time::timeout(Duration::from_secs(3), allow_rename.wait())
            .await
            .expect("allow_rename barrier timed out");
        let out_a = task_a.await.unwrap().unwrap();
        assert_eq!(
            backend.file_size(&out_a.archive_rel_path).await.unwrap(),
            Some(manifest_a.archive_size_bytes)
        );
        assert_eq!(
            backend.file_size(&out_b.archive_rel_path).await.unwrap(),
            Some(manifest_b.archive_size_bytes)
        );
        let rebuilt = reconstruct_manifests_in_dir(backend.as_ref(), "DB2WORM/Sales/FULL")
            .await
            .unwrap();
        assert_eq!(rebuilt.len(), 3);

        // Verify `ActivePartGuard::drop` unregistered A's `.part`: a stale file with that exact name is now cleaned!
        backend
            .write_bytes(&active_part_rel, b"stale-after-drop")
            .await
            .unwrap();
        let file_d = staging.path().join("d.7z");
        std::fs::write(&file_d, b"uploader-d-payload").unwrap();
        let manifest_d = sample_manifest_kind(&file_d, "Sales", BackupKind::Full, "sales_d.7z");
        let out_d = upload_backup_atomic_with_options(
            backend.as_ref(),
            "DB2WORM",
            &file_d,
            &manifest_d,
            &zero_grace,
        )
        .await
        .unwrap();
        assert_eq!(out_d.cleaned_part_files, 1);
    }

    #[tokio::test]
    async fn circuit_breaker_handles_count_capacity_override_and_never_blocks_logs() {
        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"payload-data").unwrap();

        let backend = LocalStorageBackend::new(nas_dir.path()).unwrap();
        backend
            .ensure_dir("DB2WORM/eazybusiness/FULL")
            .await
            .unwrap();

        for i in 1..=2 {
            let stuck = format!("DB2WORM/eazybusiness/FULL/locked_{i}.7z.part");
            backend.write_bytes(&stuck, b"half").await.unwrap();
            backend.lock_path(&stuck).unwrap();
        }
        backend
            .write_bytes("DB2WORM/eazybusiness/FULL/unlocked.7z.part", b"tmp")
            .await
            .unwrap();

        let immediate_count_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 0,
            ..UploadOptions::default()
        };

        // Boundary: 2 locked + 1 unlocked -> cleans unlocked, succeeds with warning
        let manifest = sample_manifest(&local_archive, "ok_attempt.7z");
        let outcome = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &manifest,
            &immediate_count_opts,
        )
        .await
        .unwrap();
        assert_eq!(outcome.cleaned_part_files, 1);
        assert_eq!(outcome.stuck_part_files, 2);
        assert_eq!(outcome.stuck_part_bytes, 8);
        assert!(outcome.stuck_part_warning.is_some());

        // Duplicate archive name must fail with AlreadyExists and clean up its own `.part` (#50)
        let dup = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &manifest,
            &immediate_count_opts,
        )
        .await;
        assert!(matches!(dup, Err(StorageError::AlreadyExists(_))));
        assert_eq!(
            backend
                .file_size("DB2WORM/eazybusiness/FULL/ok_attempt.7z.part")
                .await
                .unwrap(),
            None
        );

        // Add 3rd locked `.part` -> FULL trips when count + capacity exceeded
        let stuck3 = "DB2WORM/eazybusiness/FULL/locked_3.7z.part";
        backend.write_bytes(stuck3, b"half").await.unwrap();
        backend.lock_path(stuck3).unwrap();

        let m2 = sample_manifest(&local_archive, "blocked_full.7z");
        let err = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &m2,
            &immediate_count_opts,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            StorageError::CircuitBreakerTripped {
                stuck_count: 3,
                stuck_bytes: 12,
                ..
            }
        ));

        // Exact capacity boundary: 12 B stuck with cap=12 B trips (`>=`), cap=13 B succeeds (#59)!
        let exact_cap_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 12,
            ..UploadOptions::default()
        };
        assert!(matches!(
            upload_backup_atomic_with_options(
                &backend,
                "DB2WORM",
                &local_archive,
                &m2,
                &exact_cap_opts
            )
            .await,
            Err(StorageError::CircuitBreakerTripped {
                stuck_count: 3,
                stuck_bytes: 12,
                ..
            })
        ));
        let cap_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 13,
            ..UploadOptions::default()
        };
        let cap_out =
            upload_backup_atomic_with_options(&backend, "DB2WORM", &local_archive, &m2, &cap_opts)
                .await
                .unwrap();
        assert_eq!(cap_out.stuck_part_files, 3);
        assert!(cap_out.stuck_part_warning.is_some());

        // Explicit operator override allows FULL even when capacity exceeded (#59)!
        let m3 = sample_manifest(&local_archive, "override_full.7z");
        let override_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 1,
            override_stuck_part_breaker: true,
            ..UploadOptions::default()
        };
        let ov_out = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &m3,
            &override_opts,
        )
        .await
        .unwrap();
        assert_eq!(ov_out.stuck_part_files, 3);

        // LOG tier with 3 locked `.part` files MUST still succeed and raise warning (#59)!
        backend
            .ensure_dir("DB2WORM/eazybusiness/LOG")
            .await
            .unwrap();
        for i in 1..=3 {
            let stuck_log = format!("DB2WORM/eazybusiness/LOG/aborted_{i}.7z.part");
            backend.write_bytes(&stuck_log, b"half").await.unwrap();
            backend.lock_path(&stuck_log).unwrap();
        }
        let log_manifest =
            sample_manifest_kind(&local_archive, "eazybusiness", BackupKind::Log, "log_1.7z");
        let log_out = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &log_manifest,
            &immediate_count_opts,
        )
        .await
        .unwrap();
        assert_eq!(log_out.stuck_part_files, 3);
        assert!(log_out.stuck_part_warning.is_some());
    }

    #[tokio::test]
    async fn remote_verification_catches_same_length_bitflip_and_truncated_manifest() {
        // Regression test for #37: same-length 1-byte corruption AND truncated-but-nonempty manifest.
        struct CorruptingBackend {
            inner: LocalStorageBackend,
            corrupt_archive_byte: bool,
            truncate_manifest: bool,
            fail_readback_io: bool,
        }

        #[async_trait::async_trait]
        impl StorageBackend for CorruptingBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                let mut bytes = std::fs::read(l)?;
                if self.corrupt_archive_byte && !bytes.is_empty() {
                    bytes[0] ^= 0xFF;
                }
                let len = bytes.len() as u64;
                self.inner.write_bytes(r, &bytes).await?;
                Ok(len)
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                if self.truncate_manifest && r.contains(".manifest.json") {
                    self.inner.write_bytes(r, b"{\"truncated\":").await
                } else {
                    self.inner.write_bytes(r, d).await
                }
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.inner.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.overwrite_existing(r, d).await
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                self.inner.delete_file(r).await
            }
            async fn compute_remote_sha256_with_progress(
                &self,
                r: &str,
                on_progress: Option<TransferProgressCallback>,
            ) -> Result<(String, u64), StorageError> {
                if self.fail_readback_io {
                    return Err(StorageError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "transient readback timeout",
                    )));
                }
                self.inner
                    .compute_remote_sha256_with_progress(r, on_progress)
                    .await
            }
        }

        let staging = tempdir().unwrap();
        let archive = staging.path().join("bitflip.7z");
        std::fs::write(&archive, b"exact-length-payload-bytes").unwrap();
        let manifest = sample_manifest(&archive, "bitflip.7z");

        let nas1 = tempdir().unwrap();
        let flip_backend = CorruptingBackend {
            inner: LocalStorageBackend::new(nas1.path()).unwrap(),
            corrupt_archive_byte: true,
            truncate_manifest: false,
            fail_readback_io: false,
        };
        let flip_err = upload_backup_atomic(&flip_backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(
            flip_err,
            StorageError::RemoteChecksumMismatch { .. }
        ));
        // Manifest MUST NOT be published when remote archive SHA-256 fails, and corrupt archive is deleted best-effort (#61).
        assert_eq!(
            flip_backend
                .file_size("DB2WORM/eazybusiness/FULL/bitflip.7z.manifest.json")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            flip_backend
                .file_size("DB2WORM/eazybusiness/FULL/bitflip.7z")
                .await
                .unwrap(),
            None
        );

        // Disabling `verify_remote_content` skips post-upload verification (kills option mutant)
        let m_skip = sample_manifest(&archive, "bitflip_skip.7z");
        let skip_opts = UploadOptions {
            verify_remote_content: false,
            ..UploadOptions::default()
        };
        assert!(
            upload_backup_atomic_with_options(
                &flip_backend,
                "DB2WORM",
                &archive,
                &m_skip,
                &skip_opts
            )
            .await
            .is_ok()
        );

        // Transient readback I/O error after rename MUST preserve the intact renamed archive
        // (never delete it) while refusing to publish `.manifest.json` so idempotent replay can finish!
        let nas_io = tempdir().unwrap();
        let io_backend = CorruptingBackend {
            inner: LocalStorageBackend::new(nas_io.path()).unwrap(),
            corrupt_archive_byte: false,
            truncate_manifest: false,
            fail_readback_io: true,
        };
        let m_io = sample_manifest(&archive, "readback_io.7z");
        let io_err = upload_backup_atomic(&io_backend, "DB2WORM", &archive, &m_io)
            .await
            .unwrap_err();
        assert!(matches!(io_err, StorageError::Io(_)));
        assert_eq!(
            io_backend
                .file_size("DB2WORM/eazybusiness/FULL/readback_io.7z")
                .await
                .unwrap(),
            Some(m_io.archive_size_bytes)
        );
        assert_eq!(
            io_backend
                .file_size("DB2WORM/eazybusiness/FULL/readback_io.7z.manifest.json")
                .await
                .unwrap(),
            None
        );

        let nas2 = tempdir().unwrap();
        let trunc_backend = CorruptingBackend {
            inner: LocalStorageBackend::new(nas2.path()).unwrap(),
            corrupt_archive_byte: false,
            truncate_manifest: true,
            fail_readback_io: false,
        };
        let trunc_err = upload_backup_atomic(&trunc_backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(
            trunc_err,
            StorageError::RemoteManifestInvalid { .. }
        ));

        // Direct-put size mismatch & mismatched manifest backup_id / sha256 (kills protocol mutants)
        struct DirectPutEdgeBackend {
            inner: LocalStorageBackend,
            short_write: bool,
            manifest_override: Option<String>,
        }
        #[async_trait::async_trait]
        impl StorageBackend for DirectPutEdgeBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                if self.short_write {
                    self.inner.write_bytes(r, b"x").await?;
                    Ok(1)
                } else {
                    self.inner.write_file_from_local(l, r).await
                }
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                if let Some(ref ov) = self.manifest_override
                    && r.contains(".manifest.json")
                {
                    self.inner.write_bytes(r, ov.as_bytes()).await
                } else {
                    self.inner.write_bytes(r, d).await
                }
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.inner.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.overwrite_existing(r, d).await
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                self.inner.delete_file(r).await
            }
            fn supports_atomic_direct_put(&self) -> bool {
                true
            }
        }

        let nas3 = tempdir().unwrap();
        let short_direct = DirectPutEdgeBackend {
            inner: LocalStorageBackend::new(nas3.path()).unwrap(),
            short_write: true,
            manifest_override: None,
        };
        assert!(matches!(
            upload_backup_atomic(&short_direct, "DB2WORM", &archive, &manifest).await,
            Err(StorageError::RemoteSizeMismatch { .. })
        ));

        let mut wrong_id_manifest = manifest.clone();
        wrong_id_manifest.backup_id = BackupId::new();
        let nas4 = tempdir().unwrap();
        let wrong_id_backend = DirectPutEdgeBackend {
            inner: LocalStorageBackend::new(nas4.path()).unwrap(),
            short_write: false,
            manifest_override: Some(wrong_id_manifest.to_pretty_json().unwrap()),
        };
        assert!(matches!(
            upload_backup_atomic(&wrong_id_backend, "DB2WORM", &archive, &manifest).await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));

        let mut wrong_sha_manifest = manifest.clone();
        wrong_sha_manifest.archive_sha256 = "f".repeat(64);
        let nas5 = tempdir().unwrap();
        let wrong_sha_backend = DirectPutEdgeBackend {
            inner: LocalStorageBackend::new(nas5.path()).unwrap(),
            short_write: false,
            manifest_override: Some(wrong_sha_manifest.to_pretty_json().unwrap()),
        };
        assert!(matches!(
            upload_backup_atomic(&wrong_sha_backend, "DB2WORM", &archive, &manifest).await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));
    }

    #[tokio::test]
    async fn remote_size_mismatch_aborts_and_cleans_partial_upload() {
        struct TruncatingBackend(LocalStorageBackend);

        #[async_trait::async_trait]
        impl StorageBackend for TruncatingBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                _local_path: &std::path::Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_bytes(rel_dest, b"short").await?;
                Ok(5)
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.0.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.0.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.0.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.0.delete_file(rel_path).await
            }
        }

        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"much-longer-archive-content").unwrap();

        let backend = TruncatingBackend(LocalStorageBackend::new(nas_dir.path()).unwrap());
        assert_eq!(
            backend
                .verify_artifact_protection("DB2WORM/eazybusiness/FULL/any.7z")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            backend
                .verify_artifact_lock_status("DB2WORM/eazybusiness/FULL/any.7z")
                .await
                .unwrap(),
            None
        );

        // Verify default `verify_artifact_lock_status` delegates to `verify_artifact_protection`
        struct LevelOnlyBackend(LocalStorageBackend, WormProtectionLevel);
        #[async_trait::async_trait]
        impl StorageBackend for LevelOnlyBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &std::path::Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.0.file_size(rel_path).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.0.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.0.overwrite_existing(r, d).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.0.delete_file(rel_path).await
            }
            async fn verify_artifact_protection(
                &self,
                _rel_path: &str,
            ) -> Result<Option<WormProtectionLevel>, StorageError> {
                Ok(Some(self.1))
            }
        }
        let level_only = LevelOnlyBackend(
            LocalStorageBackend::new(nas_dir.path()).unwrap(),
            WormProtectionLevel::Configured,
        );
        assert_eq!(
            level_only
                .verify_artifact_lock_status("DB2WORM/eazybusiness/FULL/any.7z")
                .await
                .unwrap(),
            Some(ArtifactWormStatus {
                level: WormProtectionLevel::Configured,
                retain_until_utc: None,
                compliance_mode: false,
            })
        );
        let verified_only = LevelOnlyBackend(
            LocalStorageBackend::new(nas_dir.path()).unwrap(),
            WormProtectionLevel::Verified,
        );
        assert_eq!(
            verified_only
                .verify_artifact_lock_status("DB2WORM/eazybusiness/FULL/any.7z")
                .await
                .unwrap(),
            Some(ArtifactWormStatus {
                level: WormProtectionLevel::Verified,
                retain_until_utc: None,
                compliance_mode: true,
            })
        );
        // Uploading to a backend that reports `Configured` without a server-side retain-until date
        // must preserve the manifest's pre-filled `worm_lock_until_utc` (kills protocol.rs mutants).
        let level_dir = tempdir().unwrap();
        let level_upload_backend = LevelOnlyBackend(
            LocalStorageBackend::new(level_dir.path()).unwrap(),
            WormProtectionLevel::Configured,
        );
        let mut frozen_manifest = sample_manifest(&local_archive, "frozen_lock.7z");
        let frozen_until = chrono::DateTime::parse_from_rfc3339("2027-01-15T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        frozen_manifest.worm_lock_until_utc = Some(frozen_until);
        let frozen_outcome = upload_backup_atomic(
            &level_upload_backend,
            "DB2WORM",
            &local_archive,
            &frozen_manifest,
        )
        .await
        .unwrap();
        assert_eq!(
            frozen_outcome.published_worm_lock_until_utc,
            Some(frozen_until)
        );
        assert_eq!(
            frozen_outcome.verified_worm_status,
            Some(ArtifactWormStatus {
                level: WormProtectionLevel::Configured,
                retain_until_utc: None,
                compliance_mode: false,
            })
        );
        let manifest = sample_manifest(&local_archive, "truncated.7z");
        let err = upload_backup_atomic(&backend, "DB2WORM", &local_archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::RemoteSizeMismatch { .. }));
        assert!(
            backend
                .list_dir("DB2WORM/eazybusiness/FULL")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn worm_probe_distinguishes_worm_mutable_and_propagates_transport_errors() {
        let worm_dir = tempdir().unwrap();
        let worm_backend = LocalStorageBackend::new_simulated_worm(worm_dir.path()).unwrap();
        let worm_res = run_worm_probe(&worm_backend, "DB2Worm", Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(worm_res.detected_level, WormProtectionLevel::Configured);
        assert!(worm_res.overwrite_blocked);
        assert!(worm_res.delete_blocked);

        let mutable_dir = tempdir().unwrap();
        let mutable_backend = LocalStorageBackend::new(mutable_dir.path()).unwrap();
        let t_start = std::time::Instant::now();
        let mutable_res = run_worm_probe(&mutable_backend, "DB2Worm", Duration::from_millis(40))
            .await
            .unwrap();
        assert!(t_start.elapsed() >= Duration::from_millis(30));
        assert_eq!(mutable_res.detected_level, WormProtectionLevel::Standard);
        assert!(!mutable_res.overwrite_blocked);
        assert!(!mutable_res.delete_blocked);

        // Partial protection (blocks overwrite ONLY, still allows delete) MUST be classified as Standard!
        struct ProbeMock {
            inner: LocalStorageBackend,
            fail_overwrite_with_transport: bool,
            fail_delete_with_transport: bool,
        }
        #[async_trait::async_trait]
        impl StorageBackend for ProbeMock {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.inner.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, _d: &[u8]) -> Result<(), StorageError> {
                if self.fail_overwrite_with_transport {
                    Err(StorageError::Smb("simulated disconnect".to_string()))
                } else {
                    Err(StorageError::AccessDenied {
                        path: r.to_string(),
                        detail: "overwrite blocked".to_string(),
                    })
                }
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                if self.fail_delete_with_transport {
                    Err(StorageError::Smb("simulated timeout".to_string()))
                } else {
                    self.inner.delete_file(r).await
                }
            }
        }

        let partial_dir = tempdir().unwrap();
        let partial = ProbeMock {
            inner: LocalStorageBackend::new(partial_dir.path()).unwrap(),
            fail_overwrite_with_transport: false,
            fail_delete_with_transport: false,
        };
        let partial_res = run_worm_probe(&partial, "DB2Worm", Duration::ZERO)
            .await
            .unwrap();
        assert!(partial_res.overwrite_blocked);
        assert!(!partial_res.delete_blocked);
        assert_eq!(partial_res.detected_level, WormProtectionLevel::Standard);

        // An account that may create but not rename or delete files is not WORM protection.
        struct CreateOnly(LocalStorageBackend);
        #[async_trait::async_trait]
        impl StorageBackend for CreateOnly {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.0.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, _t: &str) -> Result<(), StorageError> {
                self.delete_file(f).await
            }
            async fn overwrite_existing(&self, r: &str, _d: &[u8]) -> Result<(), StorageError> {
                self.delete_file(r).await
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                Err(StorageError::AccessDenied {
                    path: r.to_string(),
                    detail: "no delete permission".to_string(),
                })
            }
        }
        let create_only_dir = tempdir().unwrap();
        let create_only = CreateOnly(LocalStorageBackend::new(create_only_dir.path()).unwrap());
        let err = run_worm_probe(&create_only, "DB2Worm", Duration::ZERO)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Next step"), "{err}");

        // Transport errors must propagate instead of silently claiming `Standard` (#50)!
        let net_err_dir = tempdir().unwrap();
        let net_err1 = ProbeMock {
            inner: LocalStorageBackend::new(net_err_dir.path()).unwrap(),
            fail_overwrite_with_transport: true,
            fail_delete_with_transport: false,
        };
        assert!(matches!(
            run_worm_probe(&net_err1, "DB2Worm", Duration::ZERO).await,
            Err(StorageError::Smb(_))
        ));
        let net_err2 = ProbeMock {
            inner: LocalStorageBackend::new(net_err_dir.path()).unwrap(),
            fail_overwrite_with_transport: false,
            fail_delete_with_transport: true,
        };
        assert!(matches!(
            run_worm_probe(&net_err2, "DB2Worm", Duration::ZERO).await,
            Err(StorageError::Smb(_))
        ));

        // Unreadable / missing probe file after auto-lock wait MUST fail instead of reporting Configured (#61).
        struct UnstatProbeMock(LocalStorageBackend);
        #[async_trait::async_trait]
        impl StorageBackend for UnstatProbeMock {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(r).await
            }
            async fn file_size(&self, _r: &str) -> Result<Option<u64>, StorageError> {
                Err(StorageError::S3("HEAD returned 403 Forbidden".to_string()))
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.0.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, _d: &[u8]) -> Result<(), StorageError> {
                Err(StorageError::AccessDenied {
                    path: r.to_string(),
                    detail: "must not be reached".to_string(),
                })
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                Err(StorageError::AccessDenied {
                    path: r.to_string(),
                    detail: "must not be reached".to_string(),
                })
            }
        }
        let unstat = UnstatProbeMock(LocalStorageBackend::new(net_err_dir.path()).unwrap());
        assert!(matches!(
            run_worm_probe(&unstat, "DB2Worm", Duration::ZERO).await,
            Err(StorageError::S3(_))
        ));

        // Zero-byte probe file after wait MUST fail with NotFound (kills `n > 0` mutants in run_worm_probe).
        struct ZeroSizeProbeMock(LocalStorageBackend);
        #[async_trait::async_trait]
        impl StorageBackend for ZeroSizeProbeMock {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(r).await
            }
            async fn file_size(&self, _r: &str) -> Result<Option<u64>, StorageError> {
                Ok(Some(0))
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.0.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, _d: &[u8]) -> Result<(), StorageError> {
                Err(StorageError::AccessDenied {
                    path: r.to_string(),
                    detail: "must not be reached".to_string(),
                })
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                Err(StorageError::AccessDenied {
                    path: r.to_string(),
                    detail: "must not be reached".to_string(),
                })
            }
        }
        let zero_probe = ZeroSizeProbeMock(LocalStorageBackend::new(net_err_dir.path()).unwrap());
        assert!(matches!(
            run_worm_probe(&zero_probe, "DB2Worm", Duration::ZERO).await,
            Err(StorageError::NotFound(_))
        ));
    }

    #[test]
    fn nas_profiles_clamp_worm_levels_honestly_in_en_and_de() {
        use db2worm_core::Locale;

        assert_eq!(
            NasVendorProfile::SynologyWriteOnce.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::Verified
        );
        assert_eq!(
            NasVendorProfile::UbiquitiUniFiEnas.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::Configured
        );
        assert_eq!(
            NasVendorProfile::UbiquitiUniFiUnas.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::SnapshotProtected
        );
        assert_eq!(
            NasVendorProfile::GenericSmb.clamp_level(WormProtectionLevel::Configured),
            WormProtectionLevel::Standard
        );
        assert_eq!(
            NasVendorProfile::TrueNas.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::SnapshotProtected
        );
        assert_eq!(
            NasVendorProfile::S3ObjectLock.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::Verified
        );
        assert_eq!(
            NasVendorProfile::LocalUsbOffline.clamp_level(WormProtectionLevel::SnapshotProtected),
            WormProtectionLevel::Standard
        );
        assert_eq!(
            NasVendorProfile::SynologyWriteOnce.clamp_level(WormProtectionLevel::Standard),
            WormProtectionLevel::Standard
        );
        assert_eq!(
            NasVendorProfile::SynologyWriteOnce.clamp_level(WormProtectionLevel::SnapshotProtected),
            WormProtectionLevel::SnapshotProtected
        );

        let expected: &[(NasVendorProfile, WormProtectionLevel, bool, Option<u64>)] = &[
            (
                NasVendorProfile::SynologyWriteOnce,
                WormProtectionLevel::Verified,
                true,
                Some(600),
            ),
            (
                NasVendorProfile::UbiquitiUniFiEnas,
                WormProtectionLevel::Configured,
                true,
                Some(600),
            ),
            (
                NasVendorProfile::UbiquitiUniFiUnas,
                WormProtectionLevel::SnapshotProtected,
                false,
                None,
            ),
            (
                NasVendorProfile::TrueNas,
                WormProtectionLevel::SnapshotProtected,
                false,
                None,
            ),
            (
                NasVendorProfile::S3ObjectLock,
                WormProtectionLevel::Verified,
                true,
                None,
            ),
            (
                NasVendorProfile::GenericSmb,
                WormProtectionLevel::Standard,
                false,
                None,
            ),
            (
                NasVendorProfile::LocalUsbOffline,
                WormProtectionLevel::Standard,
                false,
                None,
            ),
        ];
        for &(profile, max_lvl, file_worm, autolock) in expected {
            let en = profile.assess(Locale::En);
            let de = profile.assess(Locale::De);
            assert_eq!(en.max_achievable_level, max_lvl);
            assert_eq!(de.max_achievable_level, max_lvl);
            assert_eq!(en.supports_file_level_worm, file_worm);
            assert_eq!(de.supports_file_level_worm, file_worm);
            assert_eq!(en.recommended_autolock_secs, autolock);
            assert_eq!(de.recommended_autolock_secs, autolock);
            assert!(!en.guidance.is_empty());
            assert_ne!(en.guidance, de.guidance);
        }
    }

    #[test]
    fn s3_sigv4_endpoint_https_and_namespaced_xml_parser_work_deterministically() {
        use chrono::TimeZone;

        // HTTPS enforcement & base-path preservation without double-encoding (#43, #120)
        let parsed = parse_s3_endpoint("https://nas.local:9000/s3-gw/", false).unwrap();
        assert_eq!(parsed.origin, "https://nas.local:9000");
        assert_eq!(parsed.host_header, "nas.local:9000");
        assert_eq!(parsed.base_path, "/s3-gw");
        let parsed_enc = parse_s3_endpoint("https://nas.local:9000/my%20gw/", false).unwrap();
        assert_eq!(parsed_enc.base_path, "/my%20gw");
        assert!(parse_s3_endpoint("https://nas.local:9000/a/../b", false).is_ok()); // Url normalizes `..` before path()
        assert!(parse_s3_endpoint("http://nas.local:9000", false).is_err());
        assert!(parse_s3_endpoint("http://nas.local:9000", true).is_ok());
        assert!(parse_s3_endpoint("ftp://nas.local", true).is_err());
        assert!(parse_s3_endpoint("https://nas.local/?q=1", false).is_err());

        // Dynamic S3 multipart sizing scales past 10,000 * 8 MiB and rejects > 5 TiB (#120)
        assert_eq!(
            compute_effective_part_size(50 * GIB, DEFAULT_S3_MULTIPART_PART_BYTES).unwrap(),
            DEFAULT_S3_MULTIPART_PART_BYTES
        );
        assert!(
            compute_effective_part_size(200 * GIB, DEFAULT_S3_MULTIPART_PART_BYTES).unwrap()
                >= (200 * GIB).div_ceil(10_000) as usize
        );
        assert!(
            compute_effective_part_size(6 * 1024 * GIB, DEFAULT_S3_MULTIPART_PART_BYTES).is_err()
        );

        // HTTP 200 XML `<Error>` detection (#120)
        assert!(matches!(
            check_s3_xml_error(
                "S3 CopyObject",
                "a.7z",
                "<Error><Code>AccessDenied</Code><Message>WORM</Message></Error>"
            ),
            Err(StorageError::AccessDenied { .. })
        ));
        assert!(matches!(
            check_s3_xml_error(
                "S3 CopyObject",
                "a.7z",
                "<Error><Code>InternalError</Code><Message>retry</Message></Error>"
            ),
            Err(StorageError::S3(_))
        ));
        assert!(
            check_s3_xml_error(
                "S3 CopyObject",
                "a.7z",
                "<CopyObjectResult><ETag>\"ok\"</ETag></CopyObjectResult>"
            )
            .is_ok()
        );

        assert_eq!(
            extract_host_from_endpoint("https://s3.eu-central-1.amazonaws.com/").unwrap(),
            "s3.eu-central-1.amazonaws.com"
        );
        assert_eq!(
            extract_host_from_endpoint("http://100.64.0.10:8333").unwrap(),
            "100.64.0.10:8333"
        );
        assert!(extract_host_from_endpoint("no-scheme.example.com").is_err());

        let now = Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap();
        let extra = vec![
            (
                "x-amz-object-lock-mode".to_string(),
                S3ObjectLockMode::Compliance.as_header_value().to_string(),
            ),
            (
                "x-amz-object-lock-retain-until-date".to_string(),
                "2027-01-15T12:00:00Z".to_string(),
            ),
            // Duplicate key with different case must deduplicate cleanly (#43)
            (
                "X-Amz-Object-Lock-Mode".to_string(),
                "COMPLIANCE".to_string(),
            ),
        ];
        let headers = build_sigv4_headers(
            "PUT",
            "/db2worm-bucket/backup.7z",
            "",
            "s3.example.internal",
            "eu-central-1",
            "AKIAEXAMPLE",
            "secret-key",
            &sha256_hex(b"payload"),
            &extra,
            now,
        )
        .unwrap();

        let auth = headers
            .get(reqwest::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261216/eu-central-1/s3/aws4_request"
        ));
        assert_eq!(auth.matches("x-amz-object-lock-mode").count(), 1);
        assert!(auth.contains("Signature="));
        assert_eq!(S3ObjectLockMode::Governance.as_header_value(), "GOVERNANCE");

        // RFC 3986 path segment percent encoding & quick-xml namespace/entity handling (#43)
        assert_eq!(
            rfc3986_percent_encode("DB2WORM/eazy business/FULL/"),
            "DB2WORM%2Feazy%20business%2FFULL%2F"
        );
        assert_eq!(
            rfc3986_percent_encode_path("DB2WORM/eazy business/a+b.7z"),
            "DB2WORM/eazy%20business/a%2Bb.7z"
        );
        // Namespaced XML, double-escaped `&amp;lt;` (must stay `&lt;`, NOT `<`), numeric `&#39;`, and out-of-prefix keys!
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<s3:ListBucketResult xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/">
  <s3:IsTruncated>true</s3:IsTruncated>
  <s3:NextContinuationToken>tok/2&amp;lt;&#39;next</s3:NextContinuationToken>
  <s3:CommonPrefixes><s3:Prefix>DB2WORM/eazybusiness/</s3:Prefix></s3:CommonPrefixes>
  <s3:CommonPrefixes><s3:Prefix>OTHER/ignored/</s3:Prefix></s3:CommonPrefixes>
  <s3:Contents attr="1"><s3:Key>DB2WORM/probe&amp;lt;.txt</s3:Key><s3:Size>42</s3:Size><s3:LastModified>2026-12-16T12:00:00Z</s3:LastModified></s3:Contents>
  <s3:Contents><s3:Key>OTHER/outside.txt</s3:Key><s3:Size>10</s3:Size></s3:Contents>
  <s3:Contents><s3:Key>DB2WORM/eazybusiness/FULL/a.7z</s3:Key><s3:Size>999</s3:Size></s3:Contents>
</s3:ListBucketResult>"#;
        let page = parse_list_objects_v2_xml(xml, "DB2WORM/").unwrap();
        assert_eq!(
            page.next_continuation_token.as_deref(),
            Some("tok/2&lt;'next")
        );
        assert_eq!(page.entries.len(), 2);
        assert!(page.entries[0].is_dir && page.entries[0].name == "eazybusiness");
        assert!(
            !page.entries[1].is_dir
                && page.entries[1].name == "probe&lt;.txt"
                && page.entries[1].size_bytes == 42
                && page.entries[1].modified_at_utc.is_some()
        );
        // Truncated ListObjectsV2 without NextContinuationToken or malformed XML must error (#120)
        assert!(
            parse_list_objects_v2_xml(
                "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>",
                ""
            )
            .is_err()
        );
        assert!(parse_list_objects_v2_xml("<ListBucketResult><Broken>", "").is_err());

        let versions_xml = r#"<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <Version><Key>backups/a.7z</Key><VersionId>v1</VersionId></Version>
            <Version><Key>backups/a.7z</Key><VersionId>null</VersionId></Version>
            <DeleteMarker><Key>backups/a.7z</Key><VersionId>dm2</VersionId></DeleteMarker>
            <Version><Key>backups/other.7z</Key><VersionId>v9</VersionId></Version>
        </ListVersionsResult>"#;
        let versions = parse_list_object_versions_xml(versions_xml, "backups/a.7z").unwrap();
        // `null` holds data as well: it is from before versioning was switched on.
        assert_eq!(versions.len(), 3);
        assert!(!versions[0].is_delete_marker && versions[0].version_id == "v1");
        assert!(!versions[1].is_delete_marker && versions[1].version_id == "null");
        assert!(versions[2].is_delete_marker && versions[2].version_id == "dm2");

        // NextVersionIdMarker == "null" MUST be preserved verbatim for pagination (#31).
        let null_marker_xml = r#"<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <IsTruncated>true</IsTruncated>
            <NextKeyMarker>backups/a.7z</NextKeyMarker>
            <NextVersionIdMarker>null</NextVersionIdMarker>
            <Version><Key>backups/a.7z</Key><VersionId>v1</VersionId></Version>
        </ListVersionsResult>"#;
        let null_page =
            s3::parse_list_object_versions_page_xml(null_marker_xml, "backups/a.7z").unwrap();
        assert_eq!(null_page.next_key_marker.as_deref(), Some("backups/a.7z"));
        assert_eq!(null_page.next_version_id_marker.as_deref(), Some("null"));
    }

    #[tokio::test]
    async fn s3_object_lock_multipart_checksum_versioning_and_governance_cap_against_mock_server() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct MockVersion {
            version_id: String,
            data: Vec<u8>,
            lock_mode: Option<String>,
            retain_until: Option<String>,
        }

        struct MockMultipart {
            key: String,
            lock_mode: Option<String>,
            retain_until: Option<String>,
            parts: BTreeMap<usize, Vec<u8>>,
        }

        #[derive(Default)]
        struct MockS3State {
            versions: BTreeMap<String, Vec<MockVersion>>,
            multiparts: BTreeMap<String, MockMultipart>,
            aborted_uploads: Vec<String>,
            deleted_order: Vec<String>,
            next_id: usize,
            fail_part_number: Option<usize>,
            fail_complete_invalid_part: bool,
            complete_attempts: usize,
            active_part_uploads: usize,
            abort_saw_in_flight_parts: bool,
        }

        let state = Arc::new(Mutex::new(MockS3State::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_state = Arc::clone(&state);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&srv_state);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let mut content_len = 0usize;
                    let mut lock_mode: Option<String> = None;
                    let mut retain_until: Option<String> = None;
                    let mut checksum_sha256: Option<String> = None;
                    let mut if_none_match: Option<String> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vv = v.trim().to_string();
                            match kl.as_str() {
                                "content-length" => content_len = vv.parse().unwrap_or(0),
                                "x-amz-object-lock-mode" => lock_mode = Some(vv),
                                "x-amz-object-lock-retain-until-date" => retain_until = Some(vv),
                                "x-amz-checksum-sha256" => checksum_sha256 = Some(vv),
                                "if-none-match" => if_none_match = Some(vv),
                                _ => {}
                            }
                        }
                    }
                    while buf.len() < header_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_len].to_vec();
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    // Support endpoint base path `/s3-gw/test-bucket/...` (#43)
                    let stripped_base = path.strip_prefix("/s3-gw").unwrap_or(path);
                    let key = stripped_base
                        .strip_prefix("/test-bucket/")
                        .unwrap_or("")
                        .to_string();

                    let query_param = |name: &str| -> Option<String> {
                        query.split('&').find_map(|p| {
                            let (k, v) = p.split_once('=').unwrap_or((p, ""));
                            (k == name).then(|| v.replace("%2F", "/"))
                        })
                    };

                    let resp: Vec<u8> = match method {
                        "POST" if query.contains("uploads") => {
                            let mut guard = st.lock().unwrap();
                            guard.next_id += 1;
                            let uid = format!("up-{}", guard.next_id);
                            guard.multiparts.insert(
                                uid.clone(),
                                MockMultipart {
                                    key,
                                    lock_mode,
                                    retain_until,
                                    parts: BTreeMap::new(),
                                },
                            );
                            let xml = format!(
                                "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                            );
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                            .into_bytes()
                        }
                        "POST" if query_param("uploadId").is_some() => {
                            let uid = query_param("uploadId").unwrap();
                            let mut guard = st.lock().unwrap();
                            guard.complete_attempts += 1;
                            if guard.fail_complete_invalid_part {
                                let xml = "<Error><Code>InvalidPart</Code><Message>bad part</Message></Error>";
                                format!(
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                    xml.len()
                                )
                                .into_bytes()
                            } else {
                                let mp = guard.multiparts.remove(&uid).unwrap();
                                // Assert `<CompleteMultipartUpload>` lists `<PartNumber>` in strict ascending order!
                                let xml_body = String::from_utf8_lossy(&body);
                                let mut seen_parts = Vec::new();
                                let mut rest = xml_body.as_ref();
                                while let Some(idx) = rest.find("<PartNumber>") {
                                    rest = &rest[idx + "<PartNumber>".len()..];
                                    if let Some(end) = rest.find("</PartNumber>") {
                                        seen_parts.push(rest[..end].parse::<usize>().unwrap());
                                        rest = &rest[end..];
                                    }
                                }
                                let expected_parts: Vec<usize> = (1..=mp.parts.len()).collect();
                                assert_eq!(
                                    seen_parts, expected_parts,
                                    "CompleteMultipartUpload parts must be sorted ascending: {xml_body}"
                                );
                                let mut combined = Vec::new();
                                for part_bytes in mp.parts.values() {
                                    combined.extend_from_slice(part_bytes);
                                }
                                guard.next_id += 1;
                                let vid = format!("v-{}", guard.next_id);
                                guard.versions.entry(mp.key).or_default().push(MockVersion {
                                    version_id: vid.clone(),
                                    data: combined,
                                    lock_mode: mp.lock_mode,
                                    retain_until: mp.retain_until,
                                });
                                let xml = "<CompleteMultipartUploadResult><ETag>\"mp\"</ETag></CompleteMultipartUploadResult>";
                                format!(
                                    "HTTP/1.1 200 OK\r\nx-amz-version-id: {vid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                    xml.len()
                                )
                                .into_bytes()
                            }
                        }
                        "PUT" if query_param("uploadId").is_some() => {
                            let uid = query_param("uploadId").unwrap();
                            let pnum: usize = query_param("partNumber").unwrap().parse().unwrap();
                            // Strictly assert valid `x-amz-checksum-sha256` on every part (#26)
                            let (_, expected_b64) = sha256_hex_and_base64(&body);
                            assert_eq!(checksum_sha256.as_deref(), Some(expected_b64.as_str()));
                            st.lock().unwrap().active_part_uploads += 1;
                            // Delay odd parts slightly so concurrent multipart uploads finish out of order.
                            if !pnum.is_multiple_of(2) {
                                tokio::time::sleep(Duration::from_millis(8)).await;
                            }
                            let mut guard = st.lock().unwrap();
                            guard.active_part_uploads -= 1;
                            if guard.fail_part_number == Some(pnum) {
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else if let Some(mp) = guard.multiparts.get_mut(&uid) {
                                mp.parts.insert(pnum, body);
                                format!(
                                    "HTTP/1.1 200 OK\r\nETag: \"p{pnum}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                .into_bytes()
                            } else {
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                        "PUT" => {
                            // Strictly assert AWS Object Lock checksum header on locked PUTs (#26)!
                            if lock_mode.is_some() {
                                let (_, expected_b64) = sha256_hex_and_base64(&body);
                                assert_eq!(checksum_sha256.as_deref(), Some(expected_b64.as_str()));
                            }
                            let mut guard = st.lock().unwrap();
                            if if_none_match.as_deref() == Some("*")
                                && guard.versions.get(&key).is_some_and(|v| !v.is_empty())
                            {
                                b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                guard.next_id += 1;
                                let vid = format!("v-{}", guard.next_id);
                                guard.versions.entry(key).or_default().push(MockVersion {
                                    version_id: vid.clone(),
                                    data: body,
                                    lock_mode,
                                    retain_until,
                                });
                                format!(
                                    "HTTP/1.1 200 OK\r\nx-amz-version-id: {vid}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                .into_bytes()
                            }
                        }
                        "HEAD" => {
                            let guard = st.lock().unwrap();
                            if let Some(obj) = guard.versions.get(&key).and_then(|v| v.last()) {
                                let mut extra = format!("x-amz-version-id: {}\r\n", obj.version_id);
                                if let Some(m) = &obj.lock_mode {
                                    extra.push_str(&format!("x-amz-object-lock-mode: {m}\r\n"));
                                }
                                if let Some(u) = &obj.retain_until {
                                    extra.push_str(&format!(
                                        "x-amz-object-lock-retain-until-date: {u}\r\n"
                                    ));
                                }
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                                    obj.data.len()
                                )
                                .into_bytes()
                            } else {
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                        "GET" if stripped_base == "/test-bucket" && query.contains("versions") => {
                            let prefix = query_param("prefix").unwrap_or_default();
                            let guard = st.lock().unwrap();
                            let mut xml = String::from("<ListVersionsResult>");
                            for (k, list) in &guard.versions {
                                if k.starts_with(&prefix) {
                                    // Match real S3 `ListObjectVersions` ordering (newest-first) (#31).
                                    for v in list.iter().rev() {
                                        xml.push_str(&format!(
                                            "<Version><Key>{k}</Key><VersionId>{}</VersionId></Version>",
                                            v.version_id
                                        ));
                                    }
                                }
                            }
                            xml.push_str("</ListVersionsResult>");
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                            .into_bytes()
                        }
                        "GET" if stripped_base == "/test-bucket" => {
                            let prefix = query_param("prefix").unwrap_or_default();
                            let guard = st.lock().unwrap();
                            let mut dirs = BTreeSet::new();
                            let mut files = Vec::new();
                            for (k, list) in &guard.versions {
                                let obj = list.last().unwrap();
                                if let Some(rest) = k.strip_prefix(&prefix) {
                                    if let Some((dir, _)) = rest.split_once('/') {
                                        dirs.insert(format!("{prefix}{dir}/"));
                                    } else {
                                        files.push((k.clone(), obj.data.len()));
                                    }
                                }
                            }
                            let mut xml =
                                String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                            for d in dirs {
                                xml.push_str(&format!(
                                    "<CommonPrefixes><Prefix>{d}</Prefix></CommonPrefixes>"
                                ));
                            }
                            for (k, len) in files {
                                xml.push_str(&format!(
                                    "<Contents><Key>{k}</Key><Size>{len}</Size></Contents>"
                                ));
                            }
                            xml.push_str("</ListBucketResult>");
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                            .into_bytes()
                        }
                        "GET" => {
                            let guard = st.lock().unwrap();
                            if let Some(obj) = guard.versions.get(&key).and_then(|v| v.last()) {
                                let mut out = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    obj.data.len()
                                )
                                .into_bytes();
                                out.extend_from_slice(&obj.data);
                                out
                            } else {
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                        "DELETE" if query_param("uploadId").is_some() => {
                            let uid = query_param("uploadId").unwrap();
                            let mut guard = st.lock().unwrap();
                            if guard.active_part_uploads > 0 {
                                guard.abort_saw_in_flight_parts = true;
                            }
                            guard.multiparts.remove(&uid);
                            guard.aborted_uploads.push(uid);
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        }
                        _ => {
                            let target_vid = query_param("versionId").unwrap();
                            let mut guard = st.lock().unwrap();
                            guard.deleted_order.push(target_vid.clone());
                            let list = guard.versions.get_mut(&key).unwrap();
                            let pos = list
                                .iter()
                                .position(|v| v.version_id == target_vid)
                                .unwrap();
                            if list[pos].lock_mode.is_some() {
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                list.remove(pos);
                                if list.is_empty() {
                                    guard.versions.remove(&key);
                                }
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                    };
                    let _ = sock.write_all(&resp).await;
                });
            }
        });

        let staging = tempdir().unwrap();
        // Multi-part payload (> 4 × 1024 B part_size -> 7 parts!) verifying concurrent uploads, sorting & #26-#28/#43!
        let archive = staging.path().join("s3_multipart.7z");
        let payload: Vec<u8> = (0..6200u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&archive, &payload).unwrap();
        let manifest = sample_manifest(&archive, "eazybusiness_FULL_s3.7z");

        // Endpoint includes base path `/s3-gw` (#43) and small part size (1024 B) to exercise real Multipart Upload (#27).
        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}/s3-gw"),
            region: "eu-central-1".to_string(),
            bucket: "test-bucket".to_string(),
            prefix: "backups".to_string(),
            access_key_id: "AKIATEST".to_string(),
            secret_access_key: SecretString::new("super-secret"),
            object_lock_mode: Some(S3ObjectLockMode::Compliance),
            retention_days: 30,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1024,
            ca_cert_path: None,
            outage_tolerance_secs: 1,
        })
        .unwrap();
        assert!(backend.supports_atomic_direct_put());

        let outcome = upload_backup_atomic(&backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap();
        assert_eq!(outcome.stuck_part_files, 0);
        // S3 Object Lock HEAD verification before manifest publication MUST embed the real
        // server-assigned `retain_until_utc` directly into the published `.manifest.json`!
        let verified_status = outcome
            .verified_worm_status
            .expect("S3 upload should capture verified lock status");
        assert_eq!(verified_status.level, WormProtectionLevel::Verified);
        assert!(verified_status.retain_until_utc.is_some());
        assert_eq!(
            outcome.published_worm_lock_until_utc,
            verified_status.retain_until_utc
        );
        let remote_manifest_bytes = backend
            .read_bytes(&outcome.manifest_rel_path)
            .await
            .unwrap();
        let remote_manifest =
            BackupManifest::from_json(std::str::from_utf8(&remote_manifest_bytes).unwrap())
                .unwrap();
        assert_eq!(
            remote_manifest.worm_lock_until_utc,
            verified_status.retain_until_utc
        );

        // Idempotent retry on already-published S3 backup preserves `published_worm_lock_until_utc` & `verified_worm_status`!
        let retry_outcome = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &archive,
            &manifest,
            &UploadOptions {
                allow_idempotent_retry: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            retry_outcome.published_worm_lock_until_utc,
            verified_status.retain_until_utc
        );
        assert_eq!(
            retry_outcome.verified_worm_status.map(|s| s.level),
            Some(WormProtectionLevel::Verified)
        );

        // Zero `.part` versions should exist on S3 because Multipart Upload published directly (#28)!
        {
            let guard = state.lock().unwrap();
            assert!(!guard.versions.keys().any(|k| k.ends_with(".part")));
        }

        // Streaming download matches exact bytes (#27)
        let dl_file = staging.path().join("s3_downloaded.7z");
        let dl_len = backend
            .read_file_to_local(&outcome.archive_rel_path, &dl_file)
            .await
            .unwrap();
        assert_eq!(dl_len, payload.len() as u64);
        assert_eq!(std::fs::read(&dl_file).unwrap(), payload);

        // HEAD Object Lock verification MUST confirm WormProtectionLevel::Verified for COMPLIANCE!
        let lock_status = backend
            .verify_object_lock(&outcome.archive_rel_path)
            .await
            .unwrap();
        assert_eq!(lock_status.mode, Some(S3ObjectLockMode::Compliance));
        assert_eq!(lock_status.level, WormProtectionLevel::Verified);

        // Versioned DELETE on Compliance-locked object MUST pass versionId and receive 403 AccessDenied (#28)!
        assert!(matches!(
            backend.delete_file(&outcome.archive_rel_path).await,
            Err(StorageError::AccessDenied { .. })
        ));
        // Duplicate PUT with `If-None-Match: *` returns AlreadyExists; missing key returns NotFound
        assert!(matches!(
            backend
                .write_bytes(&outcome.manifest_rel_path, b"dup")
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        assert!(matches!(
            backend.read_bytes("DB2WORM/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend.delete_file("DB2WORM/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));

        // GOVERNANCE mode must cap at `WormProtectionLevel::Configured`, NEVER `Verified` (#28/#43)!
        let gov_backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}/s3-gw"),
            region: "eu-central-1".to_string(),
            bucket: "test-bucket".to_string(),
            prefix: "backups".to_string(),
            access_key_id: "AKIATEST".to_string(),
            secret_access_key: SecretString::new("super-secret"),
            object_lock_mode: Some(S3ObjectLockMode::Governance),
            retention_days: 30,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1024,
            ca_cert_path: None,
            outage_tolerance_secs: 1,
        })
        .unwrap();
        gov_backend
            .write_bytes("DB2WORM/gov.txt", b"gov")
            .await
            .unwrap();
        let gov_lock = gov_backend
            .verify_object_lock("DB2WORM/gov.txt")
            .await
            .unwrap();
        assert_eq!(gov_lock.mode, Some(S3ObjectLockMode::Governance));
        assert_eq!(gov_lock.level, WormProtectionLevel::Configured);
        // Probing / overwriting GOVERNANCE MUST refuse with AccessDenied and NOT create v2 (#31).
        assert!(matches!(
            gov_backend
                .overwrite_existing("DB2WORM/gov.txt", b"tampered")
                .await,
            Err(StorageError::AccessDenied { .. })
        ));
        assert_eq!(
            gov_backend
                .list_object_versions("DB2WORM/gov.txt")
                .await
                .unwrap()
                .len(),
            1
        );

        // Unlocked object with multiple versions: `delete_all_versions` truly reclaims all versions (#28)!
        let unlocked_backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}/s3-gw"),
            region: "eu-central-1".to_string(),
            bucket: "test-bucket".to_string(),
            prefix: "backups".to_string(),
            access_key_id: "AKIATEST".to_string(),
            secret_access_key: SecretString::new("super-secret"),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1024,
            ca_cert_path: None,
            outage_tolerance_secs: 1,
        })
        .unwrap();
        // Uploading to an unlocked (Standard) S3 bucket MUST clear any pre-filled `worm_lock_until_utc`!
        let mut unlocked_manifest = sample_manifest(&archive, "eazybusiness_FULL_unlocked.7z");
        unlocked_manifest.worm_lock_until_utc = Some(Utc::now() + chrono::Duration::days(30));
        let unlocked_out = upload_backup_atomic(
            &unlocked_backend,
            "DB2WORM_UNLOCKED",
            &archive,
            &unlocked_manifest,
        )
        .await
        .unwrap();
        assert_eq!(
            unlocked_out.verified_worm_status.map(|s| s.level),
            Some(WormProtectionLevel::Standard)
        );
        assert_eq!(unlocked_out.published_worm_lock_until_utc, None);
        let unlocked_rm_bytes = unlocked_backend
            .read_bytes(&unlocked_out.manifest_rel_path)
            .await
            .unwrap();
        let unlocked_rm =
            BackupManifest::from_json(std::str::from_utf8(&unlocked_rm_bytes).unwrap()).unwrap();
        assert_eq!(unlocked_rm.worm_lock_until_utc, None);
        // `overwrite_existing` on missing key must return NotFound (never create a locked object, #120)!
        assert!(matches!(
            unlocked_backend
                .overwrite_existing("DB2WORM/reclaim.bin", b"v1")
                .await,
            Err(StorageError::NotFound(_))
        ));
        unlocked_backend
            .write_bytes("DB2WORM/reclaim.bin", b"v1")
            .await
            .unwrap();
        unlocked_backend
            .overwrite_existing("DB2WORM/reclaim.bin", b"v2")
            .await
            .unwrap();
        state.lock().unwrap().deleted_order.clear();
        assert_eq!(
            unlocked_backend
                .delete_all_versions("DB2WORM/reclaim.bin")
                .await
                .unwrap(),
            2
        );
        // Must delete oldest-first (`ListObjectVersions` returns newest-first, #31).
        let del_order = state.lock().unwrap().deleted_order.clone();
        assert_eq!(del_order.len(), 2);
        let v0_num: usize = del_order[0].strip_prefix("v-").unwrap().parse().unwrap();
        let v1_num: usize = del_order[1].strip_prefix("v-").unwrap().parse().unwrap();
        assert!(
            v0_num < v1_num,
            "expected oldest-first deletion order, got {del_order:?}"
        );

        // CompleteMultipartUpload 400 InvalidPart MUST surface XML error without fallback retry (#31).
        let mp_tmp = tempfile::tempdir().unwrap();
        let mp_src = mp_tmp.path().join("bad-complete.bin");
        std::fs::write(&mp_src, vec![b'x'; 2048]).unwrap();
        {
            let mut g = state.lock().unwrap();
            g.fail_complete_invalid_part = true;
            g.complete_attempts = 0;
        }
        let inv_err = unlocked_backend
            .write_file_from_local(&mp_src, "DB2WORM/bad-complete.bin")
            .await
            .unwrap_err();
        assert!(
            matches!(inv_err, StorageError::S3(ref m) if m.contains("InvalidPart")),
            "unexpected error: {inv_err:?}"
        );
        assert_eq!(state.lock().unwrap().complete_attempts, 1);
        assert_eq!(state.lock().unwrap().aborted_uploads.len(), 1);
        state.lock().unwrap().fail_complete_invalid_part = false;
        assert!(
            unlocked_backend
                .list_object_versions("DB2WORM/reclaim.bin")
                .await
                .unwrap()
                .is_empty()
        );

        // Multipart checksum mismatch MUST abort upload BEFORE CompleteMultipartUpload (#120)!
        let bad_sha = "0".repeat(64);
        assert!(matches!(
            backend
                .write_file_from_local_checked(
                    &archive,
                    "DB2WORM/eazybusiness/FULL/bad_sha.7z",
                    Some(&bad_sha),
                )
                .await,
            Err(StorageError::RemoteChecksumMismatch { .. })
        ));
        assert_eq!(state.lock().unwrap().aborted_uploads.len(), 2);
        assert_eq!(
            backend
                .file_size("DB2WORM/eazybusiness/FULL/bad_sha.7z")
                .await
                .unwrap(),
            None
        );

        // Interrupted multipart upload MUST settle in-flight parts before calling AbortMultipartUpload (#27)!
        state.lock().unwrap().fail_part_number = Some(2);
        let fail_err = backend
            .write_file_from_local(&archive, "DB2WORM/eazybusiness/FULL/aborted_mp.7z")
            .await;
        assert!(fail_err.is_err());
        assert_eq!(state.lock().unwrap().aborted_uploads.len(), 3);
        assert!(
            !state.lock().unwrap().abort_saw_in_flight_parts,
            "AbortMultipartUpload must wait for concurrent in-flight UploadPart requests to settle"
        );
        state.lock().unwrap().fail_part_number = None;

        // `read_bytes_capped` enforces cap on S3 GET (#120)
        assert!(matches!(
            backend
                .read_bytes_capped(&outcome.archive_rel_path, 16)
                .await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));

        // Corrupt/non-UTF-8/filename-mismatched manifests MUST NOT abort `reconstruct_manifests_in_dir` (#120)!
        unlocked_backend
            .write_bytes("DB2WORM/eazybusiness/FULL/corrupt.manifest.json", b"{bad")
            .await
            .unwrap();
        unlocked_backend
            .write_bytes(
                "DB2WORM/eazybusiness/FULL/bad_utf8.manifest.json",
                &[0xFF, 0xFE],
            )
            .await
            .unwrap();

        // ListObjectsV2 + zero-SQLite manifest reconstruction MUST find DB directory & healthy manifest!
        let dbs = backend.list_dir("DB2WORM").await.unwrap();
        assert!(dbs.iter().any(|d| d.is_dir && d.name == "eazybusiness"));

        let rebuilt = reconstruct_manifests_in_dir(&backend, "DB2WORM/eazybusiness/FULL")
            .await
            .unwrap();
        assert_eq!(rebuilt.len(), 1);
        let mut expected_rebuilt = manifest.clone();
        expected_rebuilt.worm_lock_until_utc = lock_status.retain_until_utc;
        assert_eq!(rebuilt[0], expected_rebuilt);

        server.abort();
    }

    #[tokio::test]
    async fn storage_progress_callbacks_cover_default_trait_local_and_direct_put_paths() {
        use std::path::Path;
        use std::sync::Mutex;

        // Minimal wrapper relying strictly on `StorageBackend`'s default `_with_progress` methods
        // (and configurable direct-put mode) so every default branch in `backend.rs` & `protocol.rs` is exercised.
        struct DefaultTraitWrapper {
            inner: LocalStorageBackend,
            direct_put: bool,
        }

        #[async_trait::async_trait]
        impl StorageBackend for DefaultTraitWrapper {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.inner.delete_file(rel_path).await
            }
            fn supports_atomic_direct_put(&self) -> bool {
                self.direct_put
            }
        }

        let dir = tempdir().unwrap();
        let src = dir.path().join("prog_full.7z");
        let payload = vec![0x5Au8; 160 * 1024];
        std::fs::write(&src, &payload).unwrap();
        let (src_sha, src_len) = sha256_file(&src).unwrap();

        // 1. Default trait methods emit exact Upload + VerifyRead completion events
        let wrap = DefaultTraitWrapper {
            inner: LocalStorageBackend::new(dir.path().join("default_root")).unwrap(),
            direct_put: false,
        };
        let events: Arc<Mutex<Vec<TransferProgress>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let cb: TransferProgressCallback = Arc::new(move |ev| sink.lock().unwrap().push(ev));
        let written = wrap
            .write_file_from_local_with_progress(
                &src,
                "a.7z",
                Some(&src_sha),
                Some(Arc::clone(&cb)),
            )
            .await
            .unwrap();
        assert_eq!(written, src_len);
        let (got_sha, got_len) = wrap
            .compute_remote_sha256_with_progress("a.7z", Some(Arc::clone(&cb)))
            .await
            .unwrap();
        assert_eq!(got_sha, src_sha);
        assert_eq!(got_len, src_len);
        let dl_default = dir.path().join("default_dl.7z");
        let dl_len = wrap
            .read_file_to_local_with_progress("a.7z", &dl_default, Some(Arc::clone(&cb)))
            .await
            .unwrap();
        assert_eq!(dl_len, src_len);
        assert_eq!(std::fs::read(&dl_default).unwrap(), payload);
        {
            let evs = events.lock().unwrap();
            assert_eq!(evs.len(), 3);
            assert_eq!(
                evs[0],
                TransferProgress {
                    direction: TransferDirection::Upload,
                    bytes_done: src_len,
                    total_bytes: src_len,
                    plan: None,
                }
            );
            assert_eq!(
                evs[1],
                TransferProgress {
                    direction: TransferDirection::VerifyRead,
                    bytes_done: src_len,
                    total_bytes: src_len,
                    plan: None,
                }
            );
            assert_eq!(
                evs[2],
                TransferProgress {
                    direction: TransferDirection::Download,
                    bytes_done: src_len,
                    total_bytes: src_len,
                    plan: None,
                }
            );
        }

        // 2. Non-direct-put `upload_backup_atomic_with_progress` emits Upload, VerifyRead & Download events
        let local_backend = LocalStorageBackend::new(dir.path().join("local_root")).unwrap();
        let m1 = sample_manifest_kind(&src, "ProgDB", BackupKind::Full, "prog_full.7z");
        let local_events: Arc<Mutex<Vec<TransferProgress>>> = Arc::new(Mutex::new(Vec::new()));
        let sink2 = Arc::clone(&local_events);
        let cb2: TransferProgressCallback = Arc::new(move |ev| sink2.lock().unwrap().push(ev));
        let local_out = upload_backup_atomic_with_progress(
            &local_backend,
            "DB2WORM",
            &src,
            &m1,
            &UploadOptions::default(),
            Some(Arc::clone(&cb2)),
        )
        .await
        .unwrap();
        let local_dl = dir.path().join("local_dl.7z");
        assert_eq!(
            local_backend
                .read_file_to_local_with_progress(&local_out.archive_rel_path, &local_dl, Some(cb2))
                .await
                .unwrap(),
            src_len
        );
        {
            let evs = local_events.lock().unwrap();
            assert!(
                evs.iter()
                    .any(|e| e.direction == TransferDirection::Upload && e.bytes_done == src_len)
            );
            assert!(
                evs.iter().any(
                    |e| e.direction == TransferDirection::VerifyRead && e.bytes_done == src_len
                )
            );
            assert!(
                evs.iter()
                    .any(|e| e.direction == TransferDirection::Download && e.bytes_done == src_len)
            );
        }

        // 3. Direct-put `upload_backup_atomic_with_progress` emits Upload AND post-publish VerifyRead events!
        let direct_wrap = DefaultTraitWrapper {
            inner: LocalStorageBackend::new(dir.path().join("direct_root")).unwrap(),
            direct_put: true,
        };
        let m2 = sample_manifest_kind(&src, "DirectDB", BackupKind::Full, "direct_full.7z");
        let direct_events: Arc<Mutex<Vec<TransferProgress>>> = Arc::new(Mutex::new(Vec::new()));
        let sink3 = Arc::clone(&direct_events);
        let cb3: TransferProgressCallback = Arc::new(move |ev| sink3.lock().unwrap().push(ev));
        upload_backup_atomic_with_progress(
            &direct_wrap,
            "DB2WORM",
            &src,
            &m2,
            &UploadOptions::default(),
            Some(cb3),
        )
        .await
        .unwrap();
        {
            let evs = direct_events.lock().unwrap();
            assert!(
                evs.iter()
                    .any(|e| e.direction == TransferDirection::Upload && e.bytes_done == src_len)
            );
            assert!(
                evs.iter().any(
                    |e| e.direction == TransferDirection::VerifyRead && e.bytes_done == src_len
                )
            );
        }
    }

    #[tokio::test]
    async fn progress_events_carry_the_position_inside_the_backup() {
        let dir = tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path().join("nas")).unwrap();
        let archive = dir.path().join("orders.7z");
        let sidecar = dir.path().join("orders.7z.lzf");
        std::fs::write(&archive, vec![7u8; 5000]).unwrap();
        std::fs::write(&sidecar, vec![9u8; 300]).unwrap();
        let mut manifest = sample_manifest(&archive, "orders.7z");
        manifest.schema_version = db2worm_core::MANIFEST_SCHEMA_VERSION_V2;
        manifest.archive_codec = Some(db2worm_core::ArchiveCodec::SevenZip);
        manifest.recovery_sidecar = Some(db2worm_core::RecoverySidecarMetadata {
            file_name: "orders.7z.lzf".to_string(),
            size_bytes: 300,
            sha256: sha256_file(&sidecar).unwrap().0,
            format: db2worm_core::RecoverySidecarFormat::Lzrf01,
            parity_k: 32,
            tool_version: "0.9.0".to_string(),
            tool_sha256: None,
            status: db2worm_core::RecoveryProtectionStatus::Verified,
        });

        for read_back in [true, false] {
            let events: Arc<std::sync::Mutex<Vec<TransferProgress>>> = Arc::default();
            let sink = Arc::clone(&events);
            upload_backup_atomic_with_progress(
                &backend,
                if read_back { "slow" } else { "fast" },
                &archive,
                &manifest,
                &UploadOptions {
                    local_recovery_sidecar_path: Some(sidecar.clone()),
                    verify_remote_archive_sha256: read_back,
                    ..Default::default()
                },
                Some(Arc::new(move |ev| sink.lock().unwrap().push(ev))),
            )
            .await
            .unwrap();

            let finished: Vec<_> = events
                .lock()
                .unwrap()
                .iter()
                .filter(|ev| ev.bytes_done == ev.total_bytes)
                .map(|ev| (ev.direction, ev.total_bytes, ev.plan.unwrap()))
                .collect();
            let first = TransferPlan {
                file_index: 1,
                file_count: 2,
                bytes_before: 0,
                bytes_all: 5300,
                read_back,
            };
            let second = TransferPlan {
                file_index: 2,
                bytes_before: 5000,
                ..first
            };
            let mut expected = vec![(TransferDirection::Upload, 5000, first)];
            if read_back {
                expected.push((TransferDirection::VerifyRead, 5000, first));
            }
            expected.push((TransferDirection::Upload, 300, second));
            if read_back {
                expected.push((TransferDirection::VerifyRead, 300, second));
            }
            assert_eq!(finished, expected);
        }
    }
}
