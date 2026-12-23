//! The main path of the SFTP backend against the OpenSSH server of the machine.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use db2worm_core::{WormProtectionLevel, sha256_file};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::openssh_test_server::OpenSshServer;
use crate::protocol::{
    UploadOptions, reconstruct_manifests_in_dir, run_worm_probe, upload_backup_atomic_with_options,
};
use crate::{SftpStorageBackend, StorageBackend, StorageError};

/// Forwards connections to `target` and drops the first one after `cut_after` uploaded bytes.
async fn cutting_proxy(target: u16, cut_after: usize) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let mut left = if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                cut_after
            } else {
                usize::MAX
            };
            tokio::spawn(async move {
                let server = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                let upload = async {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n @ 1..) = from_client.read(&mut buf).await {
                        if n >= left || to_server.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        left -= n;
                    }
                };
                tokio::select! {
                    () = upload => {},
                    _ = tokio::io::copy(&mut from_server, &mut to_client) => {},
                }
            });
        }
    });
    (port, connections)
}

#[tokio::test]
async fn openssh_backup_survives_a_cut_and_restores_intact() {
    let Some(server) = OpenSshServer::start() else {
        return;
    };
    let (port, connections) = cutting_proxy(server.port, 20 * 1024 * 1024).await;
    let mut cfg = server.config();
    cfg.port = port;
    cfg.outage_tolerance_secs = 30;
    let backend = SftpStorageBackend::connect(&cfg).await.unwrap();

    let staging = tempdir().unwrap();
    let archive = staging.path().join("a.7z");
    let data: Vec<u8> = (0..40 * 1024 * 1024u32)
        .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 24).unwrap())
        .collect();
    std::fs::write(&archive, data).unwrap();
    let manifest = crate::tests::sample_manifest(&archive, "shop_FULL_01.7z");
    let outcome = upload_backup_atomic_with_options(
        &backend,
        "DB2WORM",
        &archive,
        &manifest,
        &UploadOptions::default(),
    )
    .await
    .unwrap();
    assert!(connections.load(Ordering::SeqCst) >= 2, "nothing was cut");
    let telemetry = backend.transport_telemetry().await.unwrap();
    assert!(telemetry.resumes_used >= 1);

    let restored = staging.path().join("restored.7z");
    backend
        .read_file_to_local(&outcome.archive_rel_path, &restored)
        .await
        .unwrap();
    assert_eq!(sha256_file(&restored).unwrap().0, manifest.archive_sha256);
    let dir = outcome.archive_rel_path.rsplit_once('/').unwrap().0;
    assert_eq!(
        reconstruct_manifests_in_dir(&backend, dir)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(backend.list_part_files(dir).await.unwrap().is_empty());

    let probe = run_worm_probe(&backend, "DB2WORM", std::time::Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(probe.detected_level, WormProtectionLevel::Standard);
    // Old backups can be cleaned up.
    backend
        .delete_all_versions(&outcome.archive_rel_path)
        .await
        .unwrap();
    assert!(!server.data_dir().join(&outcome.archive_rel_path).exists());
    backend.close().await.unwrap();
}

#[tokio::test]
async fn openssh_key_is_checked_before_the_login() {
    let Some(server) = OpenSshServer::start() else {
        return;
    };
    let mut cfg = server.config();
    cfg.host_key = None;
    match SftpStorageBackend::connect(&cfg).await {
        Err(StorageError::SftpHostKeyUnconfirmed { presented, .. }) => {
            assert_eq!(presented, server.host_key);
        }
        other => panic!("{other:?}"),
    }
    cfg.host_key = Some(format!("SHA256:{}", "A".repeat(43)));
    assert!(matches!(
        SftpStorageBackend::connect(&cfg).await,
        Err(StorageError::SftpHostKeyChanged { .. })
    ));
    let mut wrong_user_key = server.config();
    wrong_user_key.private_key = None;
    wrong_user_key.password = Some(db2worm_core::SecretString::new("wrong"));
    assert!(matches!(
        SftpStorageBackend::connect(&wrong_user_key).await,
        Err(StorageError::Sftp(_))
    ));
}
