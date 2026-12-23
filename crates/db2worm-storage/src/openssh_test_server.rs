//! Starts the OpenSSH server of the machine for tests: own port, own keys, login with a key only.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use db2worm_core::SecretString;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use tempfile::TempDir;

use crate::sftp::SftpConfig;

const SSHD: &str = "/usr/sbin/sshd";

/// A running OpenSSH server. It stops when dropped.
pub struct OpenSshServer {
    process: Child,
    dir: TempDir,
    pub port: u16,
    pub username: String,
    /// Private key of the only allowed login, OpenSSH format.
    pub private_key: String,
    /// `SHA256:...` fingerprint of the server.
    pub host_key: String,
}

fn new_key(path: &Path) -> PrivateKey {
    use std::os::unix::fs::PermissionsExt;
    let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
    std::fs::write(path, key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    key
}

impl OpenSshServer {
    /// `None` on a machine without an OpenSSH server.
    #[must_use]
    pub fn start() -> Option<Self> {
        if !Path::new(SSHD).is_file() {
            eprintln!("SKIPPED: {SSHD} is not installed");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::create_dir(path("data")).unwrap();
        // Started as root, sshd insists on this folder.
        let _ = std::fs::create_dir("/run/sshd");
        let host = new_key(&path("host_key"));
        let login = new_key(&path("login_key"));
        std::fs::write(
            path("authorized_keys"),
            login.public_key().to_openssh().unwrap(),
        )
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(
            path("sshd_config"),
            format!(
                "ListenAddress 127.0.0.1\nPort {port}\nHostKey {}\nAuthorizedKeysFile {}\nPidFile none\nUsePAM no\nStrictModes no\nPermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nSubsystem sftp internal-sftp\n",
                path("host_key").display(),
                path("authorized_keys").display(),
            ),
        )
        .unwrap();
        let user = Command::new("id").arg("-un").output().unwrap();
        let process = Command::new(SSHD)
            .args(["-D", "-e", "-f"])
            .arg(path("sshd_config"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(path("sshd.log")).unwrap())
            .spawn()
            .unwrap();
        let mut server = Self {
            process,
            port,
            username: String::from_utf8(user.stdout).unwrap().trim().to_string(),
            private_key: login.to_openssh(LineEnding::LF).unwrap().to_string(),
            host_key: host.public_key().fingerprint(HashAlg::Sha256).to_string(),
            dir,
        };
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(server);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let log = std::fs::read_to_string(server.dir.path().join("sshd.log")).unwrap_or_default();
        let _ = server.process.kill();
        panic!("sshd did not start: {log}");
    }

    /// Folder that `config` uses on the server.
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    /// Settings with the right login and the confirmed server key.
    #[must_use]
    pub fn config(&self) -> SftpConfig {
        SftpConfig {
            host: "127.0.0.1".to_string(),
            port: self.port,
            username: self.username.clone(),
            base_path: self.data_dir().display().to_string(),
            password: None,
            private_key: Some(SecretString::new(self.private_key.clone())),
            host_key: Some(self.host_key.clone()),
            outage_tolerance_secs: 0,
        }
    }
}

impl Drop for OpenSshServer {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
