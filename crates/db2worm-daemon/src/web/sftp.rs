//! Fields and guards of the SFTP storage target (beta), shared by settings, connection test and wizards.

use super::*;
use crate::config::{SFTP_PASSWORD_KEY, SFTP_PRIVATE_KEY_KEY, SftpLogin, StorageTargetConfig};

/// SFTP fields of a request. The port is text, because form bodies carry only text.
#[derive(Deserialize, Default)]
pub struct SftpInput {
    pub sftp_host: Option<String>,
    pub sftp_port: Option<String>,
    pub sftp_username: Option<String>,
    pub sftp_path: Option<String>,
    pub sftp_host_key: Option<String>,
    pub sftp_password_once: Option<String>,
    pub sftp_private_key_once: Option<String>,
}

impl std::fmt::Debug for SftpInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpInput")
            .field("sftp_host", &self.sftp_host)
            .field("sftp_port", &self.sftp_port)
            .finish_non_exhaustive()
    }
}

impl SftpInput {
    /// Whether the request names an SFTP server or login.
    pub(super) fn is_given(&self) -> bool {
        [
            &self.sftp_host,
            &self.sftp_username,
            &self.sftp_path,
            &self.sftp_host_key,
        ]
        .into_iter()
        .any(|field| field.as_deref().is_some_and(|v| !v.trim().is_empty()))
    }

    /// Login typed in for this request only.
    pub(super) fn login_once(&self) -> Option<SftpLogin> {
        let secret = |value: &Option<String>| {
            value
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .map(SecretString::new)
        };
        let login = SftpLogin {
            password: secret(&self.sftp_password_once),
            private_key: secret(&self.sftp_private_key_once),
        };
        (!login.is_empty()).then_some(login)
    }

    /// Takes over the given fields and makes `storage_type` the only target when it involves SFTP.
    /// Call it after the fields and the storage type of the other targets were applied.
    pub(super) fn apply(self, storage: &mut StorageTargetConfig, storage_type: Option<&str>) {
        let clean = |v: String| Some(v.trim().to_string()).filter(|v| !v.is_empty());
        if let Some(host) = self.sftp_host {
            storage.sftp_host = clean(host);
        }
        if let Some(port) = self.sftp_port {
            // Zero is refused by `check_fields`, so a typo is reported instead of ignored.
            storage.sftp_port = clean(port).map(|p| p.parse().unwrap_or(0));
        }
        if let Some(username) = self.sftp_username {
            storage.sftp_username = clean(username);
        }
        if let Some(path) = self.sftp_path {
            storage.sftp_path = clean(path);
        }
        if let Some(host_key) = self.sftp_host_key {
            storage.sftp_host_key = clean(host_key);
        }
        match storage_type
            .map(|t| t.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("sftp") => {
                storage.local_path = None;
                storage.smb_unc = None;
                storage.smb_username = None;
                storage.s3_endpoint = None;
                storage.s3_region = None;
                storage.s3_bucket = None;
                storage.s3_ca_cert_path = None;
            }
            Some("smb" | "s3" | "local") => {
                storage.sftp_host = None;
                storage.sftp_port = None;
                storage.sftp_username = None;
                storage.sftp_path = None;
                storage.sftp_host_key = None;
            }
            _ => {}
        }
        storage.align_profile_with_kind();
    }
}

/// `storage_type` value of the active target, as used by the forms.
pub(super) fn storage_type_slug(storage: &StorageTargetConfig) -> &'static str {
    match storage.kind() {
        StorageKind::Local => "local",
        StorageKind::S3 => "s3",
        StorageKind::Sftp => "sftp",
        StorageKind::Smb => "smb",
    }
}

/// Explains the first wrong or missing SFTP field. `Ok` for every other kind of target.
pub(super) fn check_fields(storage: &StorageTargetConfig, locale: Locale) -> Result<(), String> {
    if storage.kind() != StorageKind::Sftp {
        return Ok(());
    }
    let host = storage.sftp_host.as_deref().unwrap_or_default().trim();
    if host.contains(['/', '\\', '@']) || host.contains(char::is_whitespace) {
        return Err(say!(
            locale,
            "Trage beim SFTP-Server nur den Namen oder die IP-Adresse ein, ohne sftp://, Benutzer oder Ordner.",
            "Enter only the name or IP address of the SFTP server, without sftp://, user or folder."
        ));
    }
    if storage.sftp_port == Some(0) {
        return Err(say!(
            locale,
            "Der SFTP-Port muss eine Zahl von 1 bis 65535 sein. Lass das Feld leer für den Standard 22.",
            "The SFTP port must be a number from 1 to 65535. Leave the field empty for the default 22."
        ));
    }
    if storage
        .sftp_username
        .as_deref()
        .is_none_or(|u| u.trim().is_empty())
    {
        return Err(say!(
            locale,
            "Der Benutzername für den SFTP-Server fehlt. Du findest ihn in den Zugangsdaten deines Anbieters.",
            "The user name for the SFTP server is missing. Your provider lists it with the login data."
        ));
    }
    if let Some(path) = storage.sftp_path.as_deref()
        && db2worm_storage::normalize_sftp_base_path(path).is_err()
    {
        return Err(say!(
            locale,
            "Der Ordner '{path}' ist ungültig. Nutze einen Pfad wie /backups ohne „..“.",
            "The folder '{path}' is not valid. Use a path like /backups without \"..\"."
        ));
    }
    if let Some(key) = storage.sftp_host_key.as_deref()
        && db2worm_storage::parse_sftp_host_key(key).is_err()
    {
        return Err(say!(
            locale,
            "Der Serverschlüssel ist ungültig. Er beginnt mit SHA256: und hat danach 43 Zeichen. Leere das Feld und lies ihn neu vom Server.",
            "The server key is not valid. It starts with SHA256: followed by 43 characters. Clear the field and read it from the server again."
        ));
    }
    Ok(())
}

/// Like [`check_fields`], and also requires the confirmed server key that every backup needs.
pub(super) fn check_before_save(
    storage: &StorageTargetConfig,
    locale: Locale,
) -> Result<(), String> {
    check_fields(storage, locale)?;
    if storage.kind() == StorageKind::Sftp && storage.sftp_host_key.is_none() {
        return Err(say!(
            locale,
            "Der Serverschlüssel ist noch nicht bestätigt. Klicke auf „Serverschlüssel lesen“, vergleiche ihn mit der Angabe deines Anbieters und übernimm ihn.",
            "The server key is not confirmed yet. Click \"Read server key\", compare it with the one your provider publishes, and accept it."
        ));
    }
    Ok(())
}

/// Decides which login an action may use. Stored secrets only go to the saved server (#92).
/// Without a confirmed server key no login is needed: the action stops when it has read the key.
pub(super) fn choose_login(
    storage: &mut StorageTargetConfig,
    saved: &StorageTargetConfig,
    once: Option<SftpLogin>,
    locale: Locale,
) -> Result<(), String> {
    if storage.kind() != StorageKind::Sftp {
        return Ok(());
    }
    // Until it is decided otherwise, the stored secrets stay here, even if a caller ignores an error.
    storage.sftp_login_once = Some(SftpLogin::default());
    check_fields(storage, locale)?;
    let unconfirmed = storage.sftp_host_key.is_none();
    if unconfirmed || once.is_some() {
        storage.sftp_login_once = Some(once.unwrap_or_default());
        return Ok(());
    }
    if saved.kind() == StorageKind::Sftp && storage.same_sftp_server(saved) {
        storage.sftp_login_once = None;
        return Ok(());
    }
    Err(say!(
        locale,
        "Der SFTP-Server ist noch nicht gespeichert. Gib Passwort oder privaten Schlüssel hier ein oder speichere zuerst, denn gespeicherte Zugangsdaten gehen nie an einen ungespeicherten Server (#92).",
        "The SFTP server is not saved yet. Enter the password or private key here or save first, because stored logins are never sent to a server that is not saved (#92)."
    ))
}

/// Removes one-time SFTP secrets from a text.
pub(super) fn redact_login(raw: &str, login: Option<&SftpLogin>) -> String {
    let Some(login) = login else {
        return raw.to_string();
    };
    let without_password = redact_secret(raw, login.password.as_ref());
    redact_secret(&without_password, login.private_key.as_ref())
}

/// Key that the server showed when it is not confirmed yet.
pub(super) fn unconfirmed_host_key(err: &PipelineError) -> Option<String> {
    match err {
        PipelineError::Storage(StorageError::SftpHostKeyUnconfirmed { presented, .. }) => {
            Some(presented.clone())
        }
        _ => None,
    }
}

/// Error text for the page. Host key problems get their own words in both languages.
pub(super) fn explain_error(err: &PipelineError, locale: Locale) -> String {
    match err {
        PipelineError::Storage(StorageError::SftpHostKeyUnconfirmed { server, presented }) => say!(
            locale,
            "Der Server {server} ist erreichbar und zeigt den Schlüssel {presented}. Es wurden noch keine Zugangsdaten gesendet. Vergleiche den Schlüssel mit der Angabe deines Anbieters und übernimm ihn nur, wenn beide gleich sind.",
            "The server {server} can be reached and shows the key {presented}. No login was sent yet. Compare the key with the one your provider publishes and accept it only if both are the same."
        ),
        PipelineError::Storage(StorageError::SftpHostKeyChanged {
            server,
            expected,
            presented,
        }) => say!(
            locale,
            "Achtung: Der Server {server} zeigt einen anderen Schlüssel als bestätigt. Bestätigt ist {expected}, gezeigt wird {presented}. Es wurden keine Zugangsdaten gesendet. Frage deinen Anbieter, ob er den Schlüssel geändert hat. Nur dann leere das Feld und lies den Schlüssel neu.",
            "Warning: the server {server} shows a different key than the confirmed one. Confirmed is {expected}, shown is {presented}. No login was sent. Ask your provider whether the key was changed. Only then clear the field and read the key again."
        ),
        other => other.to_string(),
    }
}

/// SFTP values for the pages.
pub(super) struct SftpView {
    pub(super) host: String,
    pub(super) port: String,
    pub(super) username: String,
    pub(super) path: String,
    pub(super) host_key: String,
    pub(super) password_stored: bool,
    pub(super) private_key_stored: bool,
}

impl SftpView {
    pub(super) fn new(storage: &StorageTargetConfig, vault: &SecretVault) -> Self {
        let password = vault.source_for(SFTP_PASSWORD_KEY);
        let private_key = vault.source_for(SFTP_PRIVATE_KEY_KEY);
        Self {
            host: storage.sftp_host.clone().unwrap_or_default(),
            port: storage.sftp_port.map(|p| p.to_string()).unwrap_or_default(),
            username: storage.sftp_username.clone().unwrap_or_default(),
            path: storage.sftp_path.clone().unwrap_or_default(),
            host_key: storage.sftp_host_key.clone().unwrap_or_default(),
            password_stored: password.is_configured(),
            private_key_stored: private_key.is_configured(),
        }
    }
}
