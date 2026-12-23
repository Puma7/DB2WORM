//! Rules for the fields of an SFTP target. The configuration, the web interface and the connection
//! itself all use these.

use thiserror::Error;

use crate::manifest::validate_single_filename;

/// Which field of an SFTP target is wrong. The text names the key in the configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SftpTargetProblem {
    #[error(
        "storage.sftp_host must be a host name or IP address only, without sftp://, user or folder"
    )]
    Host,
    #[error("storage.sftp_port must be 1..=65535")]
    Port,
    #[error("storage.sftp_username is required for an SFTP target")]
    Username,
    #[error("storage.sftp_path must be a folder like /backups, without '..'")]
    Path,
    #[error("storage.sftp_host_key must be 'SHA256:' followed by 43 characters")]
    HostKey,
}

/// Fields of an SFTP target as entered. An empty path means the folder after the login.
#[derive(Debug, Clone, Copy)]
pub struct SftpTargetFields<'a> {
    pub host: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub path: &'a str,
    /// `None` until the user has confirmed the key of the server.
    pub host_key: Option<&'a str>,
}

impl SftpTargetFields<'_> {
    /// Names the first wrong or missing field.
    pub fn check(&self) -> Result<(), SftpTargetProblem> {
        let host = self.host.trim();
        if host.is_empty()
            || host.contains(['/', '\\', '@'])
            || host.contains(|c: char| c.is_whitespace() || c.is_control())
        {
            return Err(SftpTargetProblem::Host);
        }
        if self.port == 0 {
            return Err(SftpTargetProblem::Port);
        }
        if self.username.trim().is_empty() {
            return Err(SftpTargetProblem::Username);
        }
        normalize_sftp_base_path(self.path).ok_or(SftpTargetProblem::Path)?;
        if let Some(key) = self.host_key {
            normalize_sftp_host_key(key).ok_or(SftpTargetProblem::HostKey)?;
        }
        Ok(())
    }
}

/// Normalizes a host key fingerprint as printed by `ssh-keygen -lf` to `SHA256:...`.
#[must_use]
pub fn normalize_sftp_host_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('=');
    let digest = trimmed.strip_prefix("SHA256:").unwrap_or(trimmed);
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, digest);
    decoded
        .is_ok_and(|bytes| bytes.len() == 32)
        .then(|| format!("SHA256:{digest}"))
}

/// Normalizes the folder on the server: absolute or relative to the login, no trailing slash.
#[must_use]
pub fn normalize_sftp_base_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rel = normalize_relative_path(trimmed.trim_start_matches('/'))?;
    Some(if trimmed.starts_with('/') {
        format!("/{rel}")
    } else {
        rel
    })
}

/// Normalizes a relative path to forward slashes (`a/b/c`). `None` for path traversal (`..`),
/// absolute roots, drive/ADS colons, control characters, trailing dots/spaces, and Windows reserved
/// device names (#50).
#[must_use]
pub fn normalize_relative_path(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        validate_single_filename(segment, "path_segment").ok()?;
        parts.push(segment);
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_first_wrong_field() {
        let key = format!("SHA256:{}", "A".repeat(43));
        let good = SftpTargetFields {
            host: "backup.example.com",
            port: 22,
            username: "backup",
            path: "/srv/db",
            host_key: Some(&key),
        };
        assert_eq!(good.check(), Ok(()));
        let minimal = SftpTargetFields {
            host: "::1",
            path: "",
            host_key: None,
            ..good
        };
        assert_eq!(minimal.check(), Ok(()));

        for host in ["", " ", "sftp://host", "a\\b", "me@host", "my host", "a\0b"] {
            let bad = SftpTargetFields { host, ..good };
            assert_eq!(bad.check(), Err(SftpTargetProblem::Host), "{host:?}");
        }
        let bad = SftpTargetFields { port: 0, ..good };
        assert_eq!(bad.check(), Err(SftpTargetProblem::Port));
        let bad = SftpTargetFields {
            username: " ",
            ..good
        };
        assert_eq!(bad.check(), Err(SftpTargetProblem::Username));
        let bad = SftpTargetFields {
            path: "../other",
            ..good
        };
        assert_eq!(bad.check(), Err(SftpTargetProblem::Path));
        let bad = SftpTargetFields {
            host_key: Some(""),
            ..good
        };
        assert_eq!(bad.check(), Err(SftpTargetProblem::HostKey));
    }

    #[test]
    fn normalizes_keys_and_folders() {
        let digest = "A".repeat(43);
        let full = format!("SHA256:{digest}");
        for raw in [full.clone(), format!(" {digest}= ")] {
            assert_eq!(normalize_sftp_host_key(&raw).as_ref(), Some(&full));
        }
        for bad in ["", "SHA256:", "SHA256:short", "MD5:aa:bb:cc", &digest[..42]] {
            assert_eq!(normalize_sftp_host_key(bad), None, "{bad}");
        }

        for (raw, clean) in [
            ("", ""),
            (" / ", "/"),
            ("backups/", "backups"),
            ("/srv//./db/", "/srv/db"),
        ] {
            assert_eq!(normalize_sftp_base_path(raw).as_deref(), Some(clean));
        }
        for bad in ["../other", "/srv/../etc", "a\nb"] {
            assert_eq!(normalize_sftp_base_path(bad), None, "{bad:?}");
        }
        assert_eq!(normalize_relative_path("a\\b").as_deref(), Some("a/b"));
        assert_eq!(normalize_relative_path("/a"), None);
    }
}
