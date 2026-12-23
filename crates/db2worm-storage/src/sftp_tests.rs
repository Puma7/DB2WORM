//! Runs the SFTP backend against an SSH server inside the test process, which can refuse logins and
//! cut connections on demand. `sftp_openssh_tests.rs` repeats the main path with a real OpenSSH.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{Read, Seek, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize};

use db2worm_core::sha256_file;
use russh::keys::{Algorithm, EcdsaCurve};
use russh::server::{Auth, ChannelOpenHandle, Msg, Response, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File as NameEntry, FileAttributes, Handle, Name, SftpHandle, SftpString, Status,
};
use tempfile::{TempDir, tempdir};

use super::*;
use crate::protocol::{
    UploadOptions, reconstruct_manifests_in_dir, run_worm_probe, upload_backup_atomic_with_options,
};

const USER: &str = "backup";
const PASSWORD: &str = "correct horse";

/// What the test server does, and what it has seen.
#[derive(Default)]
struct Behavior {
    /// Refuses the plain password method and asks for the password in a dialog.
    prompts_only: bool,
    /// The dialog asks for a one-time code with visible input.
    prompts_for_code: bool,
    no_sftp: bool,
    /// Replies to every rename after replacing the target, like some servers do.
    rename_replaces: bool,
    /// Written or read bytes after which the connection breaks once; negative means never.
    cut_after_bytes: AtomicI64,
    /// Performs the next rename, creation or deletion, then breaks the connection before the reply.
    cut_after_change: AtomicBool,
    /// Every write fails as on a full disk.
    disk_full: AtomicBool,
    login_attempts: AtomicUsize,
    connections: AtomicUsize,
}

impl Behavior {
    fn new() -> Self {
        Self {
            cut_after_bytes: AtomicI64::new(-1),
            ..Self::default()
        }
    }
}

struct TestServer {
    port: u16,
    host_key: String,
    root: TempDir,
    behavior: Arc<Behavior>,
}

impl TestServer {
    async fn start(behavior: Behavior) -> Self {
        Self::start_with_key(behavior, Algorithm::Ed25519, None).await
    }

    async fn start_with_key(
        behavior: Behavior,
        algorithm: Algorithm,
        accepted_key: Option<russh::keys::PublicKey>,
    ) -> Self {
        let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).unwrap();
        let host_key = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let mut config = russh::server::Config::default();
        config.keys = vec![key];
        config.auth_rejection_time = Duration::ZERO;
        let config = Arc::new(config);
        let root = tempdir().unwrap();
        let behavior = Arc::new(behavior);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (dir, shared) = (root.path().to_path_buf(), Arc::clone(&behavior));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let cut = Arc::new(tokio::sync::Notify::new());
                let session = SshSession {
                    root: dir.clone(),
                    behavior: Arc::clone(&shared),
                    accepted_key: accepted_key.clone(),
                    cut: Arc::clone(&cut),
                    channels: HashMap::new(),
                };
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    // A relay in between lets the server drop the TCP connection at any moment.
                    let (near, far) = tokio::io::duplex(1024 * 1024);
                    let (mut stream, mut near) = (stream, near);
                    tokio::spawn(async move {
                        if let Ok(running) = russh::server::run_stream(config, far, session).await {
                            let _ = running.await;
                        }
                    });
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut stream, &mut near) => {}
                        () = cut.notified() => {}
                    }
                });
            }
        });
        Self {
            port,
            host_key,
            root,
            behavior,
        }
    }

    fn config(&self) -> SftpConfig {
        SftpConfig {
            host: "127.0.0.1".to_string(),
            port: self.port,
            username: USER.to_string(),
            base_path: String::new(),
            password: Some(SecretString::new(PASSWORD)),
            private_key: None,
            host_key: Some(self.host_key.clone()),
            outage_tolerance_secs: 30,
        }
    }

    async fn connect(&self) -> SftpStorageBackend {
        SftpStorageBackend::connect(&self.config()).await.unwrap()
    }

    fn connections(&self) -> usize {
        self.behavior.connections.load(Ordering::SeqCst)
    }
}

struct SshSession {
    root: PathBuf,
    behavior: Arc<Behavior>,
    accepted_key: Option<russh::keys::PublicKey>,
    cut: Arc<tokio::sync::Notify>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl russh::server::Handler for SshSession {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.behavior.login_attempts.fetch_add(1, Ordering::SeqCst);
        if self.behavior.prompts_only {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(
                    [MethodKind::KeyboardInteractive].as_slice(),
                )),
                partial_success: false,
            });
        }
        Ok(if user == USER && password == PASSWORD {
            Auth::Accept
        } else {
            Auth::Reject {
                proceed_with_methods: Some(MethodSet::from([MethodKind::Password].as_slice())),
                partial_success: false,
            }
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.behavior.login_attempts.fetch_add(1, Ordering::SeqCst);
        let known = self
            .accepted_key
            .as_ref()
            .is_some_and(|accepted| accepted.key_data() == key.public_key.key_data());
        Ok(if user == USER && known {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(mut response) = response else {
            return Ok(Auth::Partial {
                name: Cow::Borrowed(""),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(
                    Cow::Borrowed("Secret:"),
                    self.behavior.prompts_for_code,
                )]),
            });
        };
        let answer = response.next();
        Ok(
            if answer.is_some_and(|a| a.as_ref() == PASSWORD.as_bytes()) {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.remove(&id).unwrap();
        if self.behavior.no_sftp {
            session.channel_failure(id)?;
            session.close(id)?;
            return Ok(());
        }
        session.channel_success(id)?;
        let files = Files {
            root: self.root.clone(),
            behavior: Arc::clone(&self.behavior),
            cut: Arc::clone(&self.cut),
            open: HashMap::new(),
            listed: HashMap::new(),
            next_handle: 0,
        };
        russh_sftp::server::run(channel.into_stream(), files).await;
        Ok(())
    }
}

/// Serves the files below `root`; the login folder is `root` itself.
struct Files {
    root: PathBuf,
    behavior: Arc<Behavior>,
    cut: Arc<tokio::sync::Notify>,
    open: HashMap<Vec<u8>, std::fs::File>,
    listed: HashMap<Vec<u8>, bool>,
    next_handle: u32,
}

fn status_of(err: &std::io::Error) -> StatusCode {
    match err.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn done(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: String::new(),
    }
}

impl Files {
    fn local(&self, path: &SftpString) -> PathBuf {
        self.root
            .join(path.to_string_lossy().trim_start_matches('/'))
    }

    fn handle(&mut self) -> Vec<u8> {
        self.next_handle += 1;
        self.next_handle.to_string().into_bytes()
    }

    /// Never answers when the connection has to break now.
    async fn cut_connection(&self) {
        self.cut.notify_one();
        std::future::pending::<()>().await;
    }

    async fn after_change(&self) {
        if self.behavior.cut_after_change.swap(false, Ordering::SeqCst) {
            self.cut_connection().await;
        }
    }

    async fn count_bytes(&self, n: usize) {
        let left = self.behavior.cut_after_bytes.load(Ordering::SeqCst);
        if left < 0 {
            return;
        }
        let left = left - i64::try_from(n).unwrap();
        self.behavior.cut_after_bytes.store(left, Ordering::SeqCst);
        if left < 0 {
            self.cut_connection().await;
        }
    }
}

impl russh_sftp::server::Handler for Files {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let file = std::fs::OpenOptions::from(pflags)
            .open(self.local(&filename))
            .map_err(|e| status_of(&e))?;
        if pflags.contains(OpenFlags::CREATE) {
            self.after_change().await;
        }
        let handle = self.handle();
        self.open.insert(handle.clone(), file);
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.open.remove(handle.as_bytes());
        self.listed.remove(handle.as_bytes());
        Ok(done(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        self.count_bytes(len as usize).await;
        let file = self.open.get_mut(handle.as_bytes()).unwrap();
        let mut data = vec![0; len as usize];
        file.seek(SeekFrom::Start(offset)).unwrap();
        let n = file.read(&mut data).map_err(|e| status_of(&e))?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        data.truncate(n);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        if self.behavior.disk_full.load(Ordering::SeqCst) {
            return Err(StatusCode::Failure);
        }
        self.count_bytes(data.len()).await;
        let file = self.open.get_mut(handle.as_bytes()).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&data).map_err(|e| status_of(&e))?;
        Ok(done(id))
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let meta = std::fs::symlink_metadata(self.local(&path)).map_err(|e| status_of(&e))?;
        Ok(Attrs {
            id,
            attrs: (&meta).into(),
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let meta = std::fs::metadata(self.local(&path)).map_err(|e| status_of(&e))?;
        Ok(Attrs {
            id,
            attrs: (&meta).into(),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let meta = self.open[handle.as_bytes()].metadata().unwrap();
        Ok(Attrs {
            id,
            attrs: (&meta).into(),
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let dir = self.local(&path);
        std::fs::read_dir(&dir).map_err(|e| status_of(&e))?;
        let handle = dir.to_str().unwrap().as_bytes().to_vec();
        self.listed.insert(handle.clone(), false);
        Ok(Handle {
            id,
            handle: handle.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let sent = self.listed.get_mut(handle.as_bytes()).unwrap();
        if std::mem::replace(sent, true) {
            return Err(StatusCode::Eof);
        }
        let dir = PathBuf::from(String::from_utf8(handle.as_bytes().to_vec()).unwrap());
        let mut files: Vec<NameEntry> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let meta = entry.path().symlink_metadata().unwrap();
                NameEntry::new(entry.file_name().to_str().unwrap(), (&meta).into())
            })
            .collect();
        // Names a hostile or old server may send; none of them may reach the caller.
        for name in [&b"../escape.7z"[..], b"latin1-\xe4.7z", b".", b".."] {
            files.push(NameEntry::new(name.to_vec(), FileAttributes::empty()));
        }
        Ok(Name { id, files })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        std::fs::create_dir(self.local(&path)).map_err(|e| status_of(&e))?;
        Ok(done(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        std::fs::remove_file(self.local(&filename)).map_err(|e| status_of(&e))?;
        self.after_change().await;
        Ok(done(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let (from, to) = (self.local(&oldpath), self.local(&newpath));
        if to.exists() && !self.behavior.rename_replaces {
            return Err(StatusCode::Failure);
        }
        std::fs::rename(from, to).map_err(|e| status_of(&e))?;
        self.after_change().await;
        Ok(done(id))
    }
}

fn sample_file(dir: &TempDir, name: &str, len: usize) -> PathBuf {
    let path = dir.path().join(name);
    let data: Vec<u8> = (0..len)
        .map(|i| u8::try_from((i * 31 + i / 251) % 256).unwrap())
        .collect();
    std::fs::write(&path, data).unwrap();
    path
}

#[test]
fn host_key_and_folder_are_validated() {
    let digest = "A".repeat(43);
    let full = format!("SHA256:{digest}");
    assert_eq!(parse_sftp_host_key(&full).unwrap(), full);
    assert_eq!(parse_sftp_host_key(&format!(" {digest}= ")).unwrap(), full);
    for bad in ["", "SHA256:", "SHA256:short", "MD5:aa:bb:cc", &digest[..42]] {
        assert!(
            matches!(parse_sftp_host_key(bad), Err(StorageError::Sftp(_))),
            "{bad}"
        );
    }

    for (raw, clean) in [
        ("", ""),
        (" / ", "/"),
        ("backups/", "backups"),
        ("/srv//db/", "/srv/db"),
    ] {
        assert_eq!(normalize_sftp_base_path(raw).unwrap(), clean);
    }
    for bad in ["../other", "/srv/../etc", "a\nb"] {
        assert!(matches!(
            normalize_sftp_base_path(bad),
            Err(StorageError::InvalidPath(_))
        ));
    }
}

#[tokio::test]
async fn backup_roundtrip_with_checked_upload_and_download() {
    let server = TestServer::start(Behavior::new()).await;
    let mut cfg = server.config();
    cfg.base_path = "/offsite/db".to_string();
    let backend = SftpStorageBackend::connect(&cfg).await.unwrap();
    let staging = tempdir().unwrap();
    let archive = sample_file(&staging, "a.7z", 3 * 1024 * 1024 + 17);
    let mut manifest = crate::tests::sample_manifest(&archive, "shop_FULL_01.7z");
    // A lock date from the settings must not survive on a target that cannot lock.
    manifest.worm_lock_until_utc = Some(Utc::now() + chrono::Duration::days(30));

    let outcome = upload_backup_atomic_with_options(
        &backend,
        "DB2WORM",
        &archive,
        &manifest,
        &UploadOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.verified_worm_status.unwrap().level,
        WormProtectionLevel::Standard
    );
    assert_eq!(outcome.published_worm_lock_until_utc, None);
    assert!(
        server
            .root
            .path()
            .join("offsite/db")
            .join(&outcome.archive_rel_path)
            .is_file()
    );

    let restored = staging.path().join("sub/restored.7z");
    let bytes = backend
        .read_file_to_local(&outcome.archive_rel_path, &restored)
        .await
        .unwrap();
    assert_eq!(bytes, manifest.archive_size_bytes);
    assert_eq!(sha256_file(&restored).unwrap().0, manifest.archive_sha256);

    let dir = outcome.archive_rel_path.rsplit_once('/').unwrap().0;
    let found = reconstruct_manifests_in_dir(&backend, dir).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].backup_id, manifest.backup_id);

    // The same name again is refused and leaves no partial file behind.
    let again = upload_backup_atomic_with_options(
        &backend,
        "DB2WORM",
        &archive,
        &manifest,
        &UploadOptions::default(),
    )
    .await;
    assert!(matches!(again, Err(StorageError::AlreadyExists(_))));
    assert!(backend.list_part_files(dir).await.unwrap().is_empty());
    assert_eq!(backend.list_dir(dir).await.unwrap().len(), 2);

    let telemetry = backend.transport_telemetry().await.unwrap();
    assert_eq!(
        (telemetry.protocol.as_str(), telemetry.resumes_used),
        ("sftp", 0)
    );
    assert!(!format!("{backend:?}").contains(PASSWORD));
    backend.close().await.unwrap();
    backend.close().await.unwrap();
}

#[tokio::test]
async fn single_operations_report_missing_and_existing_files() {
    let server = TestServer::start(Behavior {
        rename_replaces: true,
        ..Behavior::new()
    })
    .await;
    let backend = server.connect().await;
    backend.write_bytes("dir/a.txt", b"one").await.unwrap();
    backend.write_bytes("dir/b.txt", b"two").await.unwrap();

    assert_eq!(backend.read_bytes("dir/a.txt").await.unwrap(), b"one");
    assert_eq!(
        backend.read_bytes_capped("dir/a.txt", 3).await.unwrap(),
        b"one"
    );
    assert!(matches!(
        backend.read_bytes_capped("dir/a.txt", 2).await,
        Err(StorageError::RemoteManifestInvalid { .. })
    ));
    assert!(matches!(
        backend.write_bytes("dir/a.txt", b"x").await,
        Err(StorageError::AlreadyExists(_))
    ));
    // Never relies on the server to refuse replacing an existing target.
    assert!(matches!(
        backend.rename_no_replace("dir/a.txt", "dir/b.txt").await,
        Err(StorageError::AlreadyExists(_))
    ));
    assert_eq!(backend.read_bytes("dir/b.txt").await.unwrap(), b"two");
    assert!(matches!(
        backend.rename_no_replace("dir/none", "dir/c.txt").await,
        Err(StorageError::NotFound(_))
    ));

    backend
        .overwrite_existing("dir/a.txt", b"new")
        .await
        .unwrap();
    assert_eq!(backend.read_bytes("dir/a.txt").await.unwrap(), b"new");
    for missing in [
        backend.overwrite_existing("dir/none", b"x").await,
        backend.delete_file("dir/none").await,
        backend.read_bytes("dir/none").await.map(|_| ()),
        backend.read_bytes("dir").await.map(|_| ()),
    ] {
        assert!(matches!(missing, Err(StorageError::NotFound(_))));
    }
    assert_eq!(backend.file_size("dir/a.txt").await.unwrap(), Some(3));
    assert_eq!(backend.file_size("dir").await.unwrap(), None);
    assert_eq!(backend.file_size("dir/none").await.unwrap(), None);
    assert!(backend.list_dir("none").await.unwrap().is_empty());
    assert!(matches!(
        backend.delete_file("").await,
        Err(StorageError::InvalidPath(_))
    ));

    let entries = backend.list_dir("dir").await.unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "b.txt"]);
    assert!(entries[0].modified_at_utc.is_some());
    let top = backend.list_dir("").await.unwrap();
    assert!(top.len() == 1 && top[0].is_dir && top[0].size_bytes == 0);

    // A file in the way of a folder is an error, not a silent success.
    assert!(matches!(
        backend.ensure_dir("dir/a.txt/sub").await,
        Err(StorageError::Sftp(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn links_are_neither_listed_nor_read() {
    let server = TestServer::start(Behavior::new()).await;
    let backend = server.connect().await;
    backend.write_bytes("dir/a.txt", b"one").await.unwrap();
    std::os::unix::fs::symlink("a.txt", server.root.path().join("dir/link.txt")).unwrap();
    assert_eq!(backend.list_dir("dir").await.unwrap().len(), 1);
    assert_eq!(backend.file_size("dir/link.txt").await.unwrap(), None);
    assert!(matches!(
        backend.read_bytes("dir/link.txt").await,
        Err(StorageError::NotFound(_))
    ));
}

#[tokio::test]
async fn never_counts_as_protected_against_deletion() {
    let server = TestServer::start(Behavior::new()).await;
    let backend = server.connect().await;
    let probe = run_worm_probe(&backend, "DB2WORM", Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(probe.detected_level, WormProtectionLevel::Standard);
    assert_eq!(
        backend.verify_artifact_protection("any").await.unwrap(),
        Some(WormProtectionLevel::Standard)
    );
    assert!(!backend.supports_atomic_direct_put());
}

#[tokio::test]
async fn no_login_before_the_host_key_is_confirmed() {
    let server = TestServer::start(Behavior::new()).await;
    let mut cfg = server.config();
    cfg.host_key = Some("  ".to_string());
    match SftpStorageBackend::connect(&cfg).await {
        Err(StorageError::SftpHostKeyUnconfirmed { presented, .. }) => {
            assert_eq!(presented, server.host_key);
        }
        other => panic!("unexpected: {other:?}"),
    }

    cfg.host_key = Some(format!("SHA256:{}", "A".repeat(43)));
    match SftpStorageBackend::connect(&cfg).await {
        Err(StorageError::SftpHostKeyChanged {
            presented,
            expected,
            ..
        }) => {
            assert_eq!(presented, server.host_key);
            assert_eq!(Some(expected), cfg.host_key);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(server.behavior.login_attempts.load(Ordering::SeqCst), 0);
    // Neither case is worth another attempt.
    assert_eq!(server.connections(), 2);
}

#[tokio::test]
async fn refused_logins_fail_at_once_and_name_the_reason() {
    let server = TestServer::start(Behavior::new()).await;
    let connect = |password: Option<&str>, key: Option<String>| {
        let mut cfg = server.config();
        cfg.password = password.map(SecretString::new);
        cfg.private_key = key.map(SecretString::new);
        async move {
            match SftpStorageBackend::connect(&cfg).await {
                Err(StorageError::Sftp(msg)) => msg,
                other => panic!("unexpected: {other:?}"),
            }
        }
    };
    let msg = connect(Some("wrong-secret"), None).await;
    assert!(msg.contains("wrong user name or password"), "{msg}");
    assert!(!msg.contains("wrong-secret"));
    assert!(connect(None, None).await.contains("no password"));

    let mut rng = russh::keys::key::safe_rng();
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let pem = key.to_openssh(Default::default()).unwrap().to_string();
    assert!(
        connect(None, Some(pem))
            .await
            .contains("does not accept the private key")
    );
    let locked = key.encrypt(&mut rng, "phrase").unwrap();
    let locked = locked.to_openssh(Default::default()).unwrap().to_string();
    assert!(
        connect(None, Some(locked.clone()))
            .await
            .contains("passphrase")
    );
    assert!(
        connect(Some("other"), Some(locked))
            .await
            .contains("wrong passphrase")
    );
    let rsa = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----";
    assert!(
        connect(None, Some(rsa.to_string()))
            .await
            .contains("RSA keys are not supported")
    );
}

#[tokio::test]
async fn key_login_works_with_and_without_passphrase() {
    let mut rng = russh::keys::key::safe_rng();
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    ] {
        let key = PrivateKey::random(&mut rng, algorithm.clone()).unwrap();
        let public = key.public_key().clone();
        let server = TestServer::start_with_key(Behavior::new(), algorithm, Some(public)).await;
        let mut cfg = server.config();
        // Pasted text often comes with extra blank lines.
        let pem = key.to_openssh(Default::default()).unwrap().to_string();
        cfg.private_key = Some(SecretString::new(format!("\n{pem}\n\n")));
        cfg.password = None;
        SftpStorageBackend::connect(&cfg).await.unwrap();

        let locked = key.encrypt(&mut rng, "phrase").unwrap();
        cfg.private_key = Some(SecretString::new(
            locked.to_openssh(Default::default()).unwrap().to_string(),
        ));
        cfg.password = Some(SecretString::new("phrase"));
        SftpStorageBackend::connect(&cfg).await.unwrap();
    }
}

#[tokio::test]
async fn falls_back_from_key_to_password_and_to_a_password_dialog() {
    let mut rng = russh::keys::key::safe_rng();
    let unknown = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let server = TestServer::start(Behavior::new()).await;
    let mut cfg = server.config();
    cfg.private_key = Some(SecretString::new(
        unknown.to_openssh(Default::default()).unwrap().to_string(),
    ));
    SftpStorageBackend::connect(&cfg).await.unwrap();

    let dialog = TestServer::start(Behavior {
        prompts_only: true,
        ..Behavior::new()
    })
    .await;
    dialog.connect().await;
    let mut wrong = dialog.config();
    wrong.password = Some(SecretString::new("wrong"));
    assert!(matches!(
        SftpStorageBackend::connect(&wrong).await,
        Err(StorageError::Sftp(_))
    ));

    // The password never goes into a dialog that asks for a one-time code.
    let code = TestServer::start(Behavior {
        prompts_only: true,
        prompts_for_code: true,
        ..Behavior::new()
    })
    .await;
    assert!(matches!(
        SftpStorageBackend::connect(&code.config()).await,
        Err(StorageError::Sftp(_))
    ));
}

#[tokio::test]
async fn interrupted_transfers_resume_and_stay_intact() {
    let server = TestServer::start(Behavior::new()).await;
    let backend = server.connect().await;
    let staging = tempdir().unwrap();
    let len = 20 * 1024 * 1024;
    let source = sample_file(&staging, "big.7z", len);
    let expected = sha256_file(&source).unwrap();

    // Past the first checkpoint, so the second connection must not start over.
    server
        .behavior
        .cut_after_bytes
        .store(18 * 1024 * 1024, Ordering::SeqCst);
    let written = backend
        .write_file_from_local(&source, "big.part")
        .await
        .unwrap();
    assert_eq!(written, len as u64);
    assert_eq!(server.connections(), 2);
    assert_eq!(
        sha256_file(&server.root.path().join("big.part")).unwrap(),
        expected
    );

    server
        .behavior
        .cut_after_bytes
        .store(5 * 1024 * 1024, Ordering::SeqCst);
    assert_eq!(
        backend.compute_remote_sha256("big.part").await.unwrap(),
        expected
    );
    server
        .behavior
        .cut_after_bytes
        .store(5 * 1024 * 1024, Ordering::SeqCst);
    let copy = staging.path().join("copy.7z");
    backend.read_file_to_local("big.part", &copy).await.unwrap();
    assert_eq!(sha256_file(&copy).unwrap(), expected);
    assert_eq!(server.connections(), 4);
    assert_eq!(backend.transport_telemetry().await.unwrap().resumes_used, 3);
}

#[tokio::test]
async fn a_change_whose_reply_got_lost_is_not_reported_as_failed() {
    let server = TestServer::start(Behavior::new()).await;
    let backend = server.connect().await;
    let cut_next = || {
        server
            .behavior
            .cut_after_change
            .store(true, Ordering::SeqCst);
    };
    cut_next();
    backend.write_bytes("a.part", b"data").await.unwrap();
    cut_next();
    backend.rename_no_replace("a.part", "a.7z").await.unwrap();
    assert_eq!(backend.read_bytes("a.7z").await.unwrap(), b"data");
    cut_next();
    backend.delete_file("a.7z").await.unwrap();
    assert_eq!(backend.file_size("a.7z").await.unwrap(), None);
    assert_eq!(server.connections(), 4);
}

#[tokio::test]
async fn a_full_disk_fails_at_once_and_leaves_nothing_behind() {
    let server = TestServer::start(Behavior::new()).await;
    let backend = server.connect().await;
    server.behavior.disk_full.store(true, Ordering::SeqCst);
    let err = backend.write_bytes("a.part", b"data").await.unwrap_err();
    assert!(err.to_string().contains("free space"), "{err}");
    assert_eq!(backend.file_size("a.part").await.unwrap(), None);
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn unreachable_or_foreign_servers_give_a_clear_error() {
    let server = TestServer::start(Behavior {
        no_sftp: true,
        ..Behavior::new()
    })
    .await;
    assert!(matches!(
        SftpStorageBackend::connect(&server.config()).await,
        Err(StorageError::Sftp(_))
    ));

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = server.config();
    cfg.port = closed.local_addr().unwrap().port();
    cfg.outage_tolerance_secs = 0;
    drop(closed);
    match SftpStorageBackend::connect(&cfg).await {
        Err(StorageError::Io(err)) => {
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
            assert!(err.to_string().contains("cannot reach the SFTP server"));
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(matches!(
        SftpStorageBackend::connect(&SftpConfig {
            host_key: Some("nonsense".to_string()),
            ..cfg
        })
        .await,
        Err(StorageError::Sftp(_))
    ));
}
