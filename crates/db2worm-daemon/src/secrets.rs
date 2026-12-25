use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use db2worm_core::{OperationId, SecretString, atomic_replace_file};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

pub const VAULT_FILE_NAME: &str = "secrets.enc.json";
pub const VAULT_KEY_FILE_NAME: &str = ".vault.key";
pub const ADMIN_TOKEN_VAULT_KEY: &str = "DB2WORM_ADMIN_TOKEN";
const MIN_ADMIN_TOKEN_LEN: usize = 16;
const MAX_ADMIN_TOKEN_LEN: usize = 512;
const VAULT_LOCK_FILE_NAME: &str = ".vault.lock";

const VAULT_FORMAT_VERSION: u8 = 1;
const MASTER_KEY_LEN: usize = 32;
const VAULT_AAD: &[u8] = b"db2worm-secret-vault-v1";

static VAULT_IO_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Invalid secret key name: {0}")]
    InvalidKey(String),

    #[error("Secret value must not be empty")]
    EmptyValue,

    #[error("Secret vault I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Secret vault data is corrupt or unsupported: {0}")]
    Corrupt(String),

    #[error("Secret vault encryption/decryption failed (wrong key or tampered file)")]
    Crypto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretSource {
    Env,
    Vault,
    Missing,
}

impl SecretSource {
    #[must_use]
    pub const fn is_configured(self) -> bool {
        !matches!(self, Self::Missing)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Vault => "vault",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u8,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Encrypted local secret store anchored inside `data_dir` (`secrets.enc.json` + `.vault.key`).
///
/// Never writes plaintext secrets into `db2worm.toml` or logs. Protected by both an in-process
/// mutex and a cross-process OS advisory lock (`.vault.lock`). On Windows, explicit NTFS DACLs
/// restrict `.vault.key` and `secrets.enc.json` to `SYSTEM`, `Administrators`, and the owning
/// account; on Unix `data_dir` is set to `0700` and vault files are created with mode `0600`.
#[derive(Debug, Default)]
pub struct SecretVault {
    entries: BTreeMap<String, String>,
}

impl Drop for SecretVault {
    fn drop(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
    }
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl SecretVault {
    /// Loads and decrypts `<data_dir>/secrets.enc.json`, returning an empty vault when absent.
    pub fn load(data_dir: &Path) -> Result<Self, VaultError> {
        let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if !vault_file_path(data_dir).try_exists()? {
            return Ok(Self::default());
        }
        let _file_lock = acquire_vault_file_lock(data_dir)?;
        Self::load_unlocked(data_dir)
    }

    fn load_unlocked(data_dir: &Path) -> Result<Self, VaultError> {
        let vault_path = vault_file_path(data_dir);
        if !vault_path.try_exists()? {
            return Ok(Self::default());
        }
        let raw_envelope = std::fs::read_to_string(&vault_path)?;
        let env: VaultEnvelope = serde_json::from_str(&raw_envelope)
            .map_err(|e| VaultError::Corrupt(format!("invalid envelope JSON: {e}")))?;
        if env.version != VAULT_FORMAT_VERSION {
            return Err(VaultError::Corrupt(format!(
                "unsupported vault version {}",
                env.version
            )));
        }
        let nonce_bytes = BASE64
            .decode(env.nonce_b64.trim())
            .map_err(|e| VaultError::Corrupt(format!("invalid nonce base64: {e}")))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| VaultError::Corrupt(format!("nonce length must be {NONCE_LEN} bytes")))?;
        let mut ciphertext = BASE64
            .decode(env.ciphertext_b64.trim())
            .map_err(|e| VaultError::Corrupt(format!("invalid ciphertext base64: {e}")))?;

        let mut key_bytes = read_master_key(data_dir)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| VaultError::Crypto);
        key_bytes.zeroize();
        let key = LessSafeKey::new(unbound?);

        let parsed = match key.open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(VAULT_AAD),
            &mut ciphertext,
        ) {
            Ok(plaintext) => serde_json::from_slice::<BTreeMap<String, String>>(plaintext)
                .map_err(|e| VaultError::Corrupt(format!("invalid vault payload JSON: {e}"))),
            Err(_) => Err(VaultError::Crypto),
        };
        ciphertext.zeroize();
        let raw_entries = parsed?;
        let mut entries = BTreeMap::new();
        for (k, v) in raw_entries {
            let canonical = k.trim().to_ascii_uppercase();
            if let Some(mut prev) = entries.insert(canonical, v) {
                prev.zeroize();
            }
        }
        Ok(Self { entries })
    }

    fn save_unlocked(&self, data_dir: &Path) -> Result<(), VaultError> {
        ensure_private_dir(data_dir)?;
        let mut key_bytes = read_or_create_master_key(data_dir)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| VaultError::Crypto);
        key_bytes.zeroize();
        let key = LessSafeKey::new(unbound?);

        let mut nonce_arr = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce_arr)
            .map_err(|_| VaultError::Corrupt("OS CSPRNG unavailable".to_string()))?;

        let mut in_out = serde_json::to_vec(&self.entries)
            .map_err(|e| VaultError::Corrupt(format!("serialize vault entries failed: {e}")))?;
        let seal_res = key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(VAULT_AAD),
            &mut in_out,
        );
        if seal_res.is_err() {
            in_out.zeroize();
            return Err(VaultError::Crypto);
        }

        let env = VaultEnvelope {
            version: VAULT_FORMAT_VERSION,
            nonce_b64: BASE64.encode(nonce_arr),
            ciphertext_b64: BASE64.encode(&in_out),
        };
        in_out.zeroize();

        let body = serde_json::to_vec_pretty(&env)
            .map_err(|e| VaultError::Corrupt(format!("serialize envelope failed: {e}")))?;
        write_private_atomic(&vault_file_path(data_dir), &body)
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<SecretString> {
        if is_admin_token_key(key) {
            return None;
        }
        let canonical = key.trim().to_ascii_uppercase();
        self.entries
            .get(&canonical)
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .map(SecretString::new)
    }

    /// Sets a value under its canonical key and wipes the replaced one from memory.
    fn insert(&mut self, clean_key: String, value: &str) {
        if let Some(mut old) = self.entries.insert(clean_key, value.to_string()) {
            old.zeroize();
        }
    }

    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        if is_admin_token_key(key) {
            return false;
        }
        let canonical = key.trim().to_ascii_uppercase();
        self.entries
            .get(&canonical)
            .is_some_and(|v| !v.trim().is_empty())
    }

    /// Dedicated accessor for the Web UI admin token so `doctor` and auth startup reuse a loaded
    /// vault snapshot without opening `DB2WORM_ADMIN_TOKEN` through generic `get`/`resolve` (#73, #74).
    #[must_use]
    pub fn admin_token(&self) -> Option<SecretString> {
        self.entries
            .get(ADMIN_TOKEN_VAULT_KEY)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(|v| SecretString::new(v.to_string()))
    }

    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.entries
            .keys()
            .filter(|k| !k.eq_ignore_ascii_case(ADMIN_TOKEN_VAULT_KEY))
            .cloned()
            .collect()
    }

    /// Resolves a secret using process environment first, then this loaded vault snapshot.
    #[must_use]
    pub fn resolve(&self, key: &str) -> Option<SecretString> {
        self.resolve_with(key, |k| std::env::var(k).ok())
    }

    /// Reports secret source using process environment first, then this loaded vault snapshot.
    #[must_use]
    pub fn source_for(&self, key: &str) -> SecretSource {
        self.source_for_with(key, |k| std::env::var(k).ok())
    }

    /// Resolves a secret alongside its origin (`Env`, `Vault`, or `Missing`) using the exact
    /// runtime case-fallback lookup semantics shared across backup/restore and recovery checks.
    #[must_use]
    pub(crate) fn resolve_with_source<F>(
        &self,
        key: &str,
        env_lookup: F,
    ) -> (SecretSource, Option<SecretString>)
    where
        F: Fn(&str) -> Option<String>,
    {
        let trimmed = key.trim();
        if trimmed.is_empty() || is_admin_token_key(trimmed) {
            return (SecretSource::Missing, None);
        }
        if let Some(raw) = lookup_env_case_fallback(trimmed, &env_lookup) {
            return (SecretSource::Env, Some(SecretString::new(raw)));
        }
        if let Some(secret) = self.get(trimmed) {
            return (SecretSource::Vault, Some(secret));
        }
        (SecretSource::Missing, None)
    }

    fn resolve_with<F>(&self, key: &str, env_lookup: F) -> Option<SecretString>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.resolve_with_source(key, env_lookup).1
    }

    fn source_for_with<F>(&self, key: &str, env_lookup: F) -> SecretSource
    where
        F: Fn(&str) -> Option<String>,
    {
        let trimmed = key.trim();
        if trimmed.is_empty() || is_admin_token_key(trimmed) {
            return SecretSource::Missing;
        }
        if lookup_env_case_fallback(trimmed, &env_lookup).is_some() {
            return SecretSource::Env;
        }
        if self.contains(trimmed) {
            return SecretSource::Vault;
        }
        SecretSource::Missing
    }
}

fn lookup_env_case_fallback<F>(trimmed: &str, env_lookup: &F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = env_lookup(trimmed)
        && !raw.trim().is_empty()
    {
        return Some(raw);
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper != trimmed
        && let Some(raw) = env_lookup(&upper)
        && !raw.trim().is_empty()
    {
        return Some(raw);
    }
    None
}

/// Validates and canonicalizes (uppercase ASCII) a secret variable name so the vault cannot
/// shadow sensitive host/auth controls.
pub fn validate_secret_key(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 128 {
        return Err(VaultError::InvalidKey(
            "key name must be 2..=128 ASCII characters".to_string(),
        ));
    }
    let mut chars = trimmed.chars();
    let first = chars.next().unwrap_or('\0');
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(VaultError::InvalidKey(
            "key name may only contain ASCII letters, digits, and '_' (starting with a letter or '_')"
                .to_string(),
        ));
    }
    const FORBIDDEN: &[&str] = &[
        "DB2WORM_ADMIN_TOKEN",
        "DB2WORM_SCRIPTS_DIR",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
    ];
    if FORBIDDEN.iter().any(|f| trimmed.eq_ignore_ascii_case(f)) {
        return Err(VaultError::InvalidKey(format!(
            "'{trimmed}' is reserved and cannot be stored in the Web UI secret vault"
        )));
    }
    Ok(trimmed.to_ascii_uppercase())
}

/// Changes the vault in one step: no other request or process can read or write it in between.
fn update_vault<T>(
    data_dir: &Path,
    change: impl FnOnce(&mut SecretVault) -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    ensure_private_dir(data_dir)?;
    let _file_lock = acquire_vault_file_lock(data_dir)?;
    let mut vault = SecretVault::load_unlocked(data_dir)?;
    let result = change(&mut vault)?;
    vault.save_unlocked(data_dir)?;
    Ok(result)
}

/// Returns the canonical key when `key` and `value` can be stored.
fn validate_secret(key: &str, value: &str) -> Result<String, VaultError> {
    let clean_key = validate_secret_key(key)?;
    if value.trim().is_empty() {
        return Err(VaultError::EmptyValue);
    }
    const MAX_SECRET_VALUE_BYTES: usize = 8 * 1024;
    if value.len() > MAX_SECRET_VALUE_BYTES {
        return Err(VaultError::InvalidKey(format!(
            "Secret value for '{clean_key}' exceeds {MAX_SECRET_VALUE_BYTES}-byte safety limit"
        )));
    }
    Ok(clean_key)
}

/// Encrypts and persists a single secret inside `<data_dir>/secrets.enc.json`.
pub fn save_secret(data_dir: &Path, key: &str, value: &str) -> Result<String, VaultError> {
    let clean_key = validate_secret(key, value)?;
    update_vault(data_dir, |vault| {
        vault.insert(clean_key.clone(), value);
        Ok(clean_key)
    })
}

/// Separates an archive password key from the running number of a value that was replaced.
const PREVIOUS_VALUE_INFIX: &str = "_PREVIOUS_";

/// Stores a new archive password and keeps the replaced one under `<KEY>_PREVIOUS_<n>`: locked
/// backups stay encrypted with the password they were written with. Returns the stored key and the
/// key of the replaced value, if there was a different one.
pub fn replace_archive_password(
    data_dir: &Path,
    key: &str,
    value: &str,
) -> Result<(String, Option<String>), VaultError> {
    let clean_key = validate_secret(key, value)?;
    update_vault(data_dir, |vault| {
        let kept_as = match vault.get(&clean_key) {
            Some(old) if old.expose() != value => Some(keep_replaced(vault, &clean_key, &old)?),
            _ => None,
        };
        vault.insert(clean_key.clone(), value);
        Ok((clean_key, kept_as))
    })
}

/// Stores `old` under the next free `<KEY>_PREVIOUS_<n>`, unless the history already has it.
fn keep_replaced(
    vault: &mut SecretVault,
    key: &str,
    old: &SecretString,
) -> Result<String, VaultError> {
    let prefix = format!("{key}{PREVIOUS_VALUE_INFIX}");
    let history: Vec<String> = vault
        .keys()
        .into_iter()
        .filter(|k| k.starts_with(&prefix))
        .collect();
    if let Some(known) = history
        .iter()
        .find(|k| vault.get(k).is_some_and(|v| v.expose() == old.expose()))
    {
        return Ok(known.clone());
    }
    let next = history
        .iter()
        .filter_map(|k| k[prefix.len()..].parse::<u32>().ok())
        .max()
        .map_or(1, |n| n.saturating_add(1));
    let history_key = validate_secret_key(&format!("{prefix}{next}"))?;
    vault.insert(history_key.clone(), old.expose());
    Ok(history_key)
}

/// All replaced archive passwords in the vault, the most recent ones first.
#[must_use]
pub fn previous_archive_passwords(data_dir: &Path) -> Vec<SecretString> {
    let vault = match SecretVault::load(data_dir) {
        Ok(vault) => vault,
        Err(err) => {
            tracing::warn!(error = %err, "Previous archive passwords could not be read from the vault");
            return Vec::new();
        }
    };
    previous_archive_password_keys(&vault)
        .iter()
        .filter_map(|key| vault.get(key))
        .collect()
}

/// Vault keys of all replaced archive passwords, the most recent ones first.
pub(crate) fn previous_archive_password_keys(vault: &SecretVault) -> Vec<String> {
    let mut numbered: Vec<(u32, String)> = vault
        .keys()
        .into_iter()
        .filter_map(|key| {
            let (_, number) = key.rsplit_once(PREVIOUS_VALUE_INFIX)?;
            Some((number.parse().ok()?, key))
        })
        .collect();
    numbered.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    numbered.into_iter().map(|(_, key)| key).collect()
}

/// Removes a stored secret from `<data_dir>/secrets.enc.json`. Returns `true` if a value existed.
pub fn delete_secret(data_dir: &Path, key: &str) -> Result<bool, VaultError> {
    let clean_key = validate_secret_key(key)?;
    let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if !vault_file_path(data_dir).try_exists()? {
        return Ok(false);
    }
    let _file_lock = acquire_vault_file_lock(data_dir)?;
    let mut vault = SecretVault::load_unlocked(data_dir)?;
    let removed = vault.entries.remove(&clean_key).map(|mut old| {
        old.zeroize();
        true
    });
    if removed.is_some() {
        vault.save_unlocked(data_dir)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Generates a cryptographically strong 256-bit hex admin token for `db2wormd auth set --generate`.
pub fn generate_secure_admin_token() -> Result<String, VaultError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| VaultError::Corrupt("OS CSPRNG unavailable".to_string()))?;
    let hex_tok = hex::encode(bytes);
    bytes.zeroize();
    Ok(hex_tok)
}

/// CLI-only helper that stores the Web UI admin login token encrypted inside `<data_dir>/secrets.enc.json`.
///
/// The Web UI HTTP API continues to reject `DB2WORM_ADMIN_TOKEN` in `validate_secret_key` so a
/// compromised browser session can never replace or clear admin authentication.
pub fn save_admin_token_in_vault(data_dir: &Path, token: &str) -> Result<(), VaultError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(VaultError::EmptyValue);
    }
    if trimmed.len() < MIN_ADMIN_TOKEN_LEN || trimmed.len() > MAX_ADMIN_TOKEN_LEN {
        return Err(VaultError::InvalidKey(format!(
            "Admin token must be {MIN_ADMIN_TOKEN_LEN}..={MAX_ADMIN_TOKEN_LEN} characters long"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(VaultError::InvalidKey(
            "Admin token must not contain control characters or newlines".to_string(),
        ));
    }
    let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    ensure_private_dir(data_dir)?;
    let _file_lock = acquire_vault_file_lock(data_dir)?;
    let mut vault = SecretVault::load_unlocked(data_dir)?;
    if let Some(mut old) = vault
        .entries
        .insert(ADMIN_TOKEN_VAULT_KEY.to_string(), trimmed.to_string())
    {
        old.zeroize();
    }
    vault.save_unlocked(data_dir)?;
    Ok(())
}

/// CLI-only helper removing a Vault-stored Web UI admin token. Returns `true` if one existed.
pub fn clear_admin_token_in_vault(data_dir: &Path) -> Result<bool, VaultError> {
    let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if !vault_file_path(data_dir).try_exists()? {
        return Ok(false);
    }
    let _file_lock = acquire_vault_file_lock(data_dir)?;
    let mut vault = SecretVault::load_unlocked(data_dir)?;
    let removed = vault.entries.remove(ADMIN_TOKEN_VAULT_KEY).map(|mut old| {
        old.zeroize();
        true
    });
    if removed.is_some() {
        vault.save_unlocked(data_dir)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Resolves the Web UI admin login token with priority: `DB2WORM_ADMIN_TOKEN` env var > encrypted Vault.
///
/// Propagates `VaultError` when `secrets.enc.json` exists (or cannot be inspected) but fails to load
/// or decrypt, so a corrupt vault or missing master key never silently disables authentication.
pub fn resolve_admin_token(
    data_dir: &Path,
) -> Result<Option<(SecretString, SecretSource)>, VaultError> {
    resolve_admin_token_with(data_dir, |k| std::env::var(k).ok())
}

/// Testable variant of `resolve_admin_token` accepting a custom env lookup.
pub fn resolve_admin_token_with<F>(
    data_dir: &Path,
    env_lookup: F,
) -> Result<Option<(SecretString, SecretSource)>, VaultError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = env_lookup(ADMIN_TOKEN_VAULT_KEY) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(Some((
                SecretString::new(trimmed.to_string()),
                SecretSource::Env,
            )));
        }
    }
    let vault = SecretVault::load(data_dir)?;
    let Some(val) = vault.entries.get(ADMIN_TOKEN_VAULT_KEY) else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some((
            SecretString::new(trimmed.to_string()),
            SecretSource::Vault,
        )))
    }
}

/// Lists all secret key names stored in the local encrypted vault (never returns values).
#[must_use]
pub fn list_vault_keys(data_dir: &Path) -> Vec<String> {
    match SecretVault::load(data_dir) {
        Ok(v) => v.keys(),
        Err(err) => {
            tracing::warn!(
                data_dir = %data_dir.display(),
                error = %err,
                "Failed to load local secret vault while listing keys"
            );
            Vec::new()
        }
    }
}

/// Resolves a secret with priority: process environment variable > encrypted local vault.
#[must_use]
pub fn resolve_secret(data_dir: &Path, key: &str) -> Option<SecretString> {
    resolve_secret_with(data_dir, key, |k| std::env::var(k).ok())
}

/// Like [`resolve_secret`], but propagates encrypted vault I/O / permission / crypto errors
/// instead of silently collapsing them to `None` (so CLI callers never mistake `os error 5` /
/// `EACCES` on `secrets.enc.json` for a missing password).
pub fn resolve_secret_checked(
    data_dir: &Path,
    key: &str,
) -> Result<Option<SecretString>, VaultError> {
    resolve_secret_checked_with(data_dir, key, |k| std::env::var(k).ok())
}

/// Formats an OS-aware, beginner-friendly remediation hint when reading the Secret Vault fails
/// (especially Windows `os error 5` / Access Denied when running CLI without elevation, or Unix
/// `EACCES` when running outside the `db2worm` service account).
#[must_use]
pub fn format_vault_access_hint(data_dir: &Path, err: &VaultError) -> String {
    format_vault_access_hint_for_platform(data_dir, err, cfg!(windows))
}

#[must_use]
pub(crate) fn format_vault_access_hint_for_platform(
    data_dir: &Path,
    err: &VaultError,
    is_windows: bool,
) -> String {
    let vault_path = vault_file_path(data_dir);
    if let VaultError::Io(io_err) = err
        && io_err.kind() == std::io::ErrorKind::PermissionDenied
    {
        if is_windows {
            return format!(
                "Encrypted Secret Vault at '{}' could not be read due to Windows NTFS permissions ({io_err}). Re-run this command in an elevated Administrator PowerShell, or trigger the check inside the Web UI (which runs under the DB2WORM Windows Service account).",
                vault_path.display()
            );
        }
        return format!(
            "Encrypted Secret Vault at '{}' could not be read due to file permissions ({io_err}). Re-run this command as the DB2WORM service user (on Linux: `sudo db2worm check`), or trigger the check inside the Web UI.",
            vault_path.display()
        );
    }
    format!(
        "Encrypted Secret Vault at '{}' could not be read: {err}. Verify `.vault.key` and `secrets.enc.json` integrity with `db2wormd doctor`.",
        vault_path.display()
    )
}

/// Reports where a secret is currently sourced from without ever returning its value.
#[must_use]
pub fn secret_source(data_dir: &Path, key: &str) -> SecretSource {
    secret_source_with(data_dir, key, |k| std::env::var(k).ok())
}

fn is_admin_token_key(key: &str) -> bool {
    key.trim().eq_ignore_ascii_case(ADMIN_TOKEN_VAULT_KEY)
}

fn resolve_secret_checked_with<F>(
    data_dir: &Path,
    key: &str,
    env_lookup: F,
) -> Result<Option<SecretString>, VaultError>
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = key.trim();
    if trimmed.is_empty() || is_admin_token_key(trimmed) {
        return Ok(None);
    }
    if let Some(raw) = lookup_env_case_fallback(trimmed, &env_lookup) {
        return Ok(Some(SecretString::new(raw)));
    }
    let vault = SecretVault::load(data_dir)?;
    Ok(vault.get(trimmed))
}

fn resolve_secret_with<F>(data_dir: &Path, key: &str, env_lookup: F) -> Option<SecretString>
where
    F: Fn(&str) -> Option<String>,
{
    match resolve_secret_checked_with(data_dir, key, env_lookup) {
        Ok(val) => val,
        Err(err) => {
            tracing::warn!(
                data_dir = %data_dir.display(),
                error = %err,
                "Failed to load local secret vault while resolving secret"
            );
            None
        }
    }
}

fn secret_source_with<F>(data_dir: &Path, key: &str, env_lookup: F) -> SecretSource
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = key.trim();
    if trimmed.is_empty() || is_admin_token_key(trimmed) {
        return SecretSource::Missing;
    }
    if lookup_env_case_fallback(trimmed, &env_lookup).is_some() {
        return SecretSource::Env;
    }
    match SecretVault::load(data_dir) {
        Ok(v) if v.contains(trimmed) => SecretSource::Vault,
        Ok(_) => SecretSource::Missing,
        Err(err) => {
            tracing::warn!(
                data_dir = %data_dir.display(),
                error = %err,
                "Failed to load local secret vault while checking secret source"
            );
            SecretSource::Missing
        }
    }
}

#[must_use]
pub fn vault_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_FILE_NAME)
}

#[must_use]
pub fn vault_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_KEY_FILE_NAME)
}

fn ensure_private_dir(dir: &Path) -> Result<(), VaultError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 0710 is what `setfacl -m u:mssql:--x` leaves on a private directory: the group bits hold
        // the ACL mask. Resetting them would lock a local SQL Server out of its staging directory.
        let has_traverse_acl =
            std::fs::metadata(dir).is_ok_and(|meta| meta.permissions().mode() & 0o077 == 0o010);
        if !has_traverse_acl {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn acquire_vault_file_lock(data_dir: &Path) -> Result<std::fs::File, VaultError> {
    let lock_path = data_dir.join(VAULT_LOCK_FILE_NAME);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

/// Creates a folder that only the service account and administrators may enter, for copies of
/// database contents. Missing parents are created as well; an existing folder is tightened.
pub(crate) fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        // New files inherit from the folder, so the grants have to be passed on.
        restrict_windows_acl(dir, false).map_err(std::io::Error::other)?;
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn restrict_windows_file_acl(path: &Path) -> Result<(), VaultError> {
    restrict_windows_acl(path, false)
}

#[cfg(windows)]
pub(crate) fn restrict_windows_acl(path: &Path, reset_first: bool) -> Result<(), VaultError> {
    static CURRENT_USER_SID: Mutex<Option<String>> = Mutex::new(None);
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let sys32 = PathBuf::from(&system_root).join("System32");
    // Retry `whoami.exe` on transient failure instead of permanently caching `None`, and fail
    // closed when ACL hardening cannot complete so secret files never inherit broad permissions (#38).
    let user_sid = {
        let mut cache = CURRENT_USER_SID.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(sid) = cache.as_ref() {
            sid.clone()
        } else {
            let out = std::process::Command::new(sys32.join("whoami.exe"))
                .args(["/user", "/fo", "csv", "/nh"])
                .output()
                .map_err(|e| {
                    VaultError::Io(std::io::Error::other(format!(
                        "failed running whoami.exe to harden vault ACL: {e}"
                    )))
                })?;
            if !out.status.success() {
                return Err(VaultError::Io(std::io::Error::other(format!(
                    "whoami.exe exited with {:?} while hardening vault ACL",
                    out.status.code()
                ))));
            }
            let line = String::from_utf8_lossy(&out.stdout);
            let sid = line
                .trim()
                .rsplit(',')
                .next()
                .map(|s| s.trim().trim_matches('"'))
                .filter(|s| s.starts_with("S-1-"))
                .ok_or_else(|| {
                    VaultError::Io(std::io::Error::other(
                        "could not parse current user SID from whoami.exe output",
                    ))
                })?
                .to_string();
            *cache = Some(sid.clone());
            sid
        }
    };
    if reset_first {
        let reset_out = std::process::Command::new(sys32.join("icacls.exe"))
            .arg(path)
            .arg("/reset")
            .output()
            .map_err(|e| {
                VaultError::Io(std::io::Error::other(format!(
                    "unable to execute icacls.exe /reset on '{}': {e}",
                    path.display()
                )))
            })?;
        if !reset_out.status.success() {
            return Err(VaultError::Io(std::io::Error::other(format!(
                "icacls.exe /reset exited with {:?} on '{}'",
                reset_out.status.code(),
                path.display()
            ))));
        }
    }
    // Files created in a folder take over its rights.
    let rights = if path.is_dir() { "(OI)(CI)(F)" } else { "(F)" };
    let mut cmd = std::process::Command::new(sys32.join("icacls.exe"));
    cmd.arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("*S-1-5-18:{rights}"))
        .arg("/grant:r")
        .arg(format!("*S-1-5-32-544:{rights}"));
    if !user_sid.eq_ignore_ascii_case("S-1-5-18") {
        cmd.arg("/grant:r").arg(format!("*{user_sid}:{rights}"));
    }
    let out = cmd.output().map_err(|e| {
        VaultError::Io(std::io::Error::other(format!(
            "unable to execute icacls.exe to tighten Windows NTFS ACL on '{}': {e}",
            path.display()
        )))
    })?;
    if !out.status.success() {
        return Err(VaultError::Io(std::io::Error::other(format!(
            "icacls.exe exited with {:?} while hardening Windows NTFS ACL on '{}'",
            out.status.code(),
            path.display()
        ))));
    }
    Ok(())
}

fn read_master_key(data_dir: &Path) -> Result<[u8; MASTER_KEY_LEN], VaultError> {
    let key_path = vault_key_path(data_dir);
    if !key_path.exists() {
        return Err(VaultError::Corrupt(format!(
            "vault master key '{}' is missing",
            key_path.display()
        )));
    }
    let mut raw = std::fs::read(&key_path)?;
    if raw.len() != MASTER_KEY_LEN {
        let len = raw.len();
        raw.zeroize();
        return Err(VaultError::Corrupt(format!(
            "vault master key must be {MASTER_KEY_LEN} bytes (got {len})"
        )));
    }
    let mut arr = [0u8; MASTER_KEY_LEN];
    arr.copy_from_slice(&raw);
    raw.zeroize();
    Ok(arr)
}

fn read_or_create_master_key(data_dir: &Path) -> Result<[u8; MASTER_KEY_LEN], VaultError> {
    let key_path = vault_key_path(data_dir);
    if key_path.exists() {
        return read_master_key(data_dir);
    }
    ensure_private_dir(data_dir)?;
    let mut key = [0u8; MASTER_KEY_LEN];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| VaultError::Corrupt("OS CSPRNG unavailable".to_string()))?;

    #[cfg(unix)]
    let open_res = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)
    };
    #[cfg(not(unix))]
    let open_res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&key_path);

    let mut file = match open_res {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            key.zeroize();
            return read_master_key(data_dir);
        }
        Err(e) => {
            key.zeroize();
            return Err(VaultError::Io(e));
        }
    };

    let mut guard = TempFileGuard::new(key_path.clone());
    #[cfg(windows)]
    if let Err(err) = restrict_windows_file_acl(&key_path) {
        key.zeroize();
        return Err(err);
    }
    if let Err(e) = file.write_all(&key).and_then(|()| file.sync_all()) {
        drop(file);
        key.zeroize();
        return Err(VaultError::Io(e));
    }
    guard.disarm();
    Ok(key)
}

fn write_private_atomic(dest: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.tmp");
    let tmp_path = dest.with_file_name(format!(".{name}.{}.tmp", OperationId::new()));
    let mut guard = TempFileGuard::new(tmp_path.clone());
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        #[cfg(windows)]
        restrict_windows_file_acl(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    atomic_replace_file(&tmp_path, dest)?;
    guard.disarm();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn replaced_archive_passwords_stay_available() {
        let dir = tempfile::tempdir().unwrap();
        let replace = |value: &str| {
            replace_archive_password(dir.path(), "db2worm_7z_password", value)
                .unwrap()
                .1
        };
        assert_eq!(replace("first-password"), None);
        assert_eq!(replace("first-password"), None);
        assert!(previous_archive_passwords(dir.path()).is_empty());
        assert_eq!(
            replace("second-password").as_deref(),
            Some("DB2WORM_7Z_PASSWORD_PREVIOUS_1")
        );
        assert_eq!(
            replace("third-password").as_deref(),
            Some("DB2WORM_7Z_PASSWORD_PREVIOUS_2")
        );
        // Switching back and forth does not store the same password twice.
        replace("second-password");
        assert_eq!(
            replace("third-password").as_deref(),
            Some("DB2WORM_7Z_PASSWORD_PREVIOUS_2")
        );
        let previous: Vec<String> = previous_archive_passwords(dir.path())
            .iter()
            .map(|p| p.expose().to_string())
            .collect();
        assert_eq!(
            previous,
            ["third-password", "second-password", "first-password"]
        );
        assert_eq!(
            SecretVault::load(dir.path())
                .unwrap()
                .get("DB2WORM_7Z_PASSWORD")
                .unwrap()
                .expose(),
            "third-password"
        );
    }

    #[test]
    fn overlapping_password_changes_lose_no_password() {
        let dir = tempfile::tempdir().unwrap();
        std::thread::scope(|scope| {
            for n in 0..8 {
                let path = dir.path();
                scope.spawn(move || {
                    replace_archive_password(path, "DB2WORM_7Z_PASSWORD", &format!("password-{n}"))
                        .unwrap();
                });
            }
        });
        // Seven of the eight values were replaced, each by the next one.
        assert_eq!(previous_archive_passwords(dir.path()).len(), 7);
    }

    #[cfg(unix)]
    #[test]
    fn saving_a_secret_keeps_the_traverse_acl_of_the_data_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode_after_save = |before: u32| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(before)).unwrap();
            save_secret(dir.path(), "DB2WORM_7Z_PASSWORD", "Archive-Key-42").unwrap();
            std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode_after_save(0o710), 0o710);
        assert_eq!(mode_after_save(0o755), 0o700);
        assert_eq!(mode_after_save(0o750), 0o700);
        assert_eq!(mode_after_save(0o700), 0o700);
    }

    #[test]
    fn key_validation_rejects_bad_and_reserved_names() {
        assert_eq!(
            validate_secret_key("  DB2WORM_SMB_PASSWORD  ").expect("valid"),
            "DB2WORM_SMB_PASSWORD"
        );
        assert_eq!(
            validate_secret_key("SQL_PROD_PW_1").expect("valid"),
            "SQL_PROD_PW_1"
        );
        assert!(validate_secret_key("").is_err());
        assert!(validate_secret_key("A").is_err());
        assert!(validate_secret_key(&"A".repeat(129)).is_err());
        assert!(validate_secret_key("1BAD_START").is_err());
        assert!(validate_secret_key("BAD-DASH").is_err());
        assert!(validate_secret_key("DB2WORM_ADMIN_TOKEN").is_err());
        assert!(validate_secret_key("db2worm_scripts_dir").is_err());
        assert!(validate_secret_key("LD_PRELOAD").is_err());
    }

    #[test]
    fn vault_roundtrip_encryption_overwrite_delete_and_env_precedence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();

        // Missing vault loads empty without creating files.
        let empty = SecretVault::load(data_dir).expect("empty load");
        assert!(empty.keys().is_empty());
        assert_eq!(
            secret_source_with(data_dir, "", |_| None),
            SecretSource::Missing
        );
        assert!(resolve_secret_with(data_dir, "", |_| None).is_none());
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None),
            SecretSource::Missing
        );
        assert!(!SecretSource::Missing.is_configured());
        assert_eq!(SecretSource::Missing.as_str(), "missing");

        // Blank values are rejected.
        assert!(matches!(
            save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "   "),
            Err(VaultError::EmptyValue)
        ));

        // Save two secrets and verify ciphertext file does not contain plaintext.
        save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "Sup3r-Secret-SMB!").expect("save smb");
        save_secret(data_dir, "DB2WORM_7Z_PASSWORD", "Archive-Key-42").expect("save 7z");

        let raw_on_disk = std::fs::read_to_string(vault_file_path(data_dir)).expect("read vault");
        assert!(!raw_on_disk.contains("Sup3r-Secret-SMB!"));
        assert!(!raw_on_disk.contains("Archive-Key-42"));
        assert!(!raw_on_disk.contains("DB2WORM_SMB_PASSWORD"));

        assert_eq!(
            list_vault_keys(data_dir),
            vec![
                "DB2WORM_7Z_PASSWORD".to_string(),
                "DB2WORM_SMB_PASSWORD".to_string()
            ]
        );
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None),
            SecretSource::Vault
        );
        assert!(SecretSource::Vault.is_configured());
        assert_eq!(SecretSource::Vault.as_str(), "vault");
        assert_eq!(
            resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None)
                .expect("from vault")
                .expose(),
            "Sup3r-Secret-SMB!"
        );

        // Env takes precedence over vault without exposing vault override.
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| Some(
                "FromEnv".to_string()
            )),
            SecretSource::Env
        );
        assert!(SecretSource::Env.is_configured());
        assert_eq!(SecretSource::Env.as_str(), "env");
        assert_eq!(
            resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| Some(
                "FromEnv".to_string()
            ))
            .expect("from env")
            .expose(),
            "FromEnv"
        );
        // Blank env falls through to vault.
        assert_eq!(
            resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| Some(
                "   ".to_string()
            ))
            .expect("vault fallback")
            .expose(),
            "Sup3r-Secret-SMB!"
        );

        // Overwrite existing secret & verify public wrappers.
        save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "Rotated-SMB-2026").expect("rotate");
        assert_eq!(
            resolve_secret(data_dir, "DB2WORM_SMB_PASSWORD")
                .expect("resolved")
                .expose(),
            "Rotated-SMB-2026"
        );
        assert!(secret_source(data_dir, "DB2WORM_SMB_PASSWORD").is_configured());

        // Delete existing & non-existing secrets.
        assert!(delete_secret(data_dir, "DB2WORM_SMB_PASSWORD").expect("delete"));
        assert!(!delete_secret(data_dir, "DB2WORM_SMB_PASSWORD").expect("delete again"));
        assert_eq!(
            list_vault_keys(data_dir),
            vec!["DB2WORM_7Z_PASSWORD".to_string()]
        );
    }

    #[test]
    fn vault_detects_tampering_bad_version_and_missing_or_corrupt_master_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();
        save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "TopSecret!").expect("save");

        // 1. Corrupt ciphertext bit -> AES-GCM authentication tag MUST reject.
        let vpath = vault_file_path(data_dir);
        let original = std::fs::read_to_string(&vpath).expect("read");
        let mut env: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        let mut ct = BASE64.decode(&env.ciphertext_b64).expect("decode ct");
        ct[0] ^= 0xFF;
        env.ciphertext_b64 = BASE64.encode(&ct);
        std::fs::write(&vpath, serde_json::to_vec(&env).expect("ser")).expect("write tampered");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Crypto)
        ));

        // 2. Unsupported version rejected.
        let mut bad_ver: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_ver.version = 99;
        std::fs::write(&vpath, serde_json::to_vec(&bad_ver).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 3. Invalid nonce length rejected.
        let mut bad_nonce: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_nonce.nonce_b64 = BASE64.encode([1u8; 4]);
        std::fs::write(&vpath, serde_json::to_vec(&bad_nonce).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 4. Restore valid vault, corrupt master key length -> rejected.
        std::fs::write(&vpath, &original).expect("restore");
        let kpath = vault_key_path(data_dir);
        let orig_key = std::fs::read(&kpath).expect("read key");
        std::fs::write(&kpath, b"short").expect("write short key");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 5. Remove master key completely -> rejected.
        std::fs::remove_file(&kpath).expect("remove key");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 6. Invalid envelope JSON, invalid nonce base64, invalid ciphertext base64 -> Corrupt.
        std::fs::write(&vpath, "not-valid-json").expect("bad json");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));
        assert!(list_vault_keys(data_dir).is_empty());

        let mut bad_nb64: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_nb64.nonce_b64 = "!!!not-base64!!!".to_string();
        std::fs::write(&vpath, serde_json::to_vec(&bad_nb64).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        let mut bad_cb64: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_cb64.ciphertext_b64 = "!!!not-base64!!!".to_string();
        std::fs::write(&vpath, serde_json::to_vec(&bad_cb64).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 7. Restore key & vault -> loads cleanly again; invalid key rejected by save/delete.
        std::fs::write(&vpath, &original).expect("restore");
        std::fs::write(&kpath, &orig_key).expect("restore key");
        assert!(save_secret(data_dir, "BAD-KEY", "val").is_err());
        assert!(delete_secret(data_dir, "BAD-KEY").is_err());
        assert!(resolve_secret(data_dir, "DB2WORM_NONEXISTENT_TEST_KEY_999").is_none());
        assert_eq!(
            secret_source(data_dir, "DB2WORM_NONEXISTENT_TEST_KEY_999"),
            SecretSource::Missing
        );
        let loaded = SecretVault::load(data_dir).expect("reload");
        assert_eq!(
            loaded.get("DB2WORM_SMB_PASSWORD").expect("val").expose(),
            "TopSecret!"
        );
    }

    #[test]
    fn vault_canonicalizes_case_snapshots_and_preserves_existing_master_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();

        // Deleting from absent vault returns Ok(false) without creating files.
        assert!(!delete_secret(data_dir, "db2worm_smb_password").expect("absent delete"));
        assert!(!vault_file_path(data_dir).exists());

        // Case-insensitive save, lookup, snapshot resolve/source_for, and delete.
        assert_eq!(
            validate_secret_key("db2worm_smb_password").expect("canonical"),
            "DB2WORM_SMB_PASSWORD"
        );
        let saved_key =
            save_secret(data_dir, "db2worm_smb_password", "CaseSecret1").expect("save lowercase");
        assert_eq!(saved_key, "DB2WORM_SMB_PASSWORD");
        let key_before = std::fs::read(vault_key_path(data_dir)).expect("read master key");

        // Overwrite with mixed case rotates value without changing master key.
        save_secret(data_dir, "Db2Worm_Smb_Password", "CaseSecret2").expect("overwrite mixed");
        let key_after = std::fs::read(vault_key_path(data_dir)).expect("read master key again");
        assert_eq!(key_before, key_after);

        let snap = SecretVault::load(data_dir).expect("load snapshot");
        assert!(snap.contains("db2worm_smb_password"));
        assert_eq!(
            snap.get("db2worm_smb_password").expect("get").expose(),
            "CaseSecret2"
        );
        assert_eq!(
            snap.source_for_with("db2worm_smb_password", |_| None),
            SecretSource::Vault
        );
        assert_eq!(
            snap.source_for_with("db2worm_smb_password", |k| {
                (k == "DB2WORM_SMB_PASSWORD").then(|| "EnvUpper".to_string())
            }),
            SecretSource::Env
        );
        assert_eq!(
            snap.resolve_with("db2worm_smb_password", |k| {
                (k == "DB2WORM_SMB_PASSWORD").then(|| "EnvUpper".to_string())
            })
            .expect("env fallback")
            .expose(),
            "EnvUpper"
        );
        assert_eq!(
            snap.resolve("db2worm_smb_password")
                .expect("snap resolve")
                .expose(),
            "CaseSecret2"
        );
        assert_eq!(snap.source_for(""), SecretSource::Missing);
        assert!(snap.resolve("").is_none());
        assert_eq!(
            snap.source_for("DB2WORM_MISSING_KEY_XYZ"),
            SecretSource::Missing
        );

        // Corrupt vault triggers warn path cleanly in wrappers without panicking.
        std::fs::write(vault_file_path(data_dir), "{bad").expect("corrupt");
        assert!(resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None).is_none());
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None),
            SecretSource::Missing
        );
        assert!(list_vault_keys(data_dir).is_empty());

        // CLI-only admin token vault helpers: enforce length/control checks, hide from Web UI key list,
        // and preserve env-var precedence over Vault storage.
        let admin_tmp = tempfile::tempdir().expect("admin tmpdir");
        let admin_dir = admin_tmp.path();
        assert!(matches!(
            save_admin_token_in_vault(admin_dir, "   "),
            Err(VaultError::EmptyValue)
        ));
        assert!(matches!(
            save_admin_token_in_vault(admin_dir, "too-short"),
            Err(VaultError::InvalidKey(_))
        ));
        assert!(matches!(
            save_admin_token_in_vault(admin_dir, "valid-length-but\nhas-newline"),
            Err(VaultError::InvalidKey(_))
        ));
        let generated = generate_secure_admin_token().expect("generate token");
        assert_eq!(generated.len(), 64);
        save_admin_token_in_vault(admin_dir, &generated).expect("save admin token");
        assert!(
            !list_vault_keys(admin_dir).contains(&ADMIN_TOKEN_VAULT_KEY.to_string()),
            "admin token must not be listed as a Web UI editable secret"
        );
        // Issue #73: operational accessors must isolate DB2WORM_ADMIN_TOKEN (case-insensitive).
        let loaded_vault = SecretVault::load(admin_dir).expect("vault load");
        let admin_tok = loaded_vault.admin_token();
        assert_eq!(
            admin_tok.as_ref().map(SecretString::expose),
            Some(generated.as_str())
        );
        for key in [ADMIN_TOKEN_VAULT_KEY, "db2worm_admin_token"] {
            assert!(loaded_vault.get(key).is_none());
            assert!(!loaded_vault.contains(key));
            assert!(loaded_vault.resolve_with(key, |_| None).is_none());
            assert_eq!(
                loaded_vault.source_for_with(key, |_| None),
                SecretSource::Missing
            );
            assert!(
                resolve_secret_with(admin_dir, key, |_| Some("env-leak".to_string())).is_none()
            );
            assert_eq!(
                secret_source_with(admin_dir, key, |_| Some("env-leak".to_string())),
                SecretSource::Missing
            );
        }
        let (tok_vault, src_vault) = resolve_admin_token_with(admin_dir, |_| None)
            .expect("vault load")
            .expect("vault admin token");
        assert_eq!(src_vault, SecretSource::Vault);
        assert_eq!(tok_vault.expose(), generated);
        let (tok_env, src_env) = resolve_admin_token_with(admin_dir, |k| {
            (k == ADMIN_TOKEN_VAULT_KEY).then(|| "env-override-token-123456".to_string())
        })
        .expect("env load")
        .expect("env admin token");
        assert_eq!(src_env, SecretSource::Env);
        assert_eq!(tok_env.expose(), "env-override-token-123456");
        assert!(clear_admin_token_in_vault(admin_dir).expect("clear admin token"));
        assert!(!clear_admin_token_in_vault(admin_dir).expect("clear absent admin token"));
        assert!(
            resolve_admin_token_with(admin_dir, |_| None)
                .expect("empty vault")
                .is_none()
        );
        // Corrupt vault MUST propagate Err rather than silently disabling admin authentication.
        assert!(resolve_admin_token_with(data_dir, |_| None).is_err());

        // Oversized secret values (>8 KiB) are rejected to keep the encrypted vault bounded.
        let huge_val = "a".repeat(9 * 1024);
        assert!(matches!(
            save_secret(data_dir, "DB2WORM_TOO_BIG", &huge_val),
            Err(VaultError::InvalidKey(_))
        ));

        // TempFileGuard deletes orphaned temp file on Drop.
        let orphan = data_dir.join("orphan.tmp");
        std::fs::write(&orphan, b"tmp").expect("write orphan");
        {
            let _g = TempFileGuard::new(orphan.clone());
        }
        assert!(!orphan.exists());

        // resolve_secret_checked propagates vault errors instead of pretending secret is missing,
        // and format_vault_access_hint emits clear Windows/Linux permission remediation hints.
        assert!(resolve_secret_checked_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None).is_err());
        assert_eq!(
            resolve_secret_checked_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| Some(
                "env-secret".to_string()
            ))
            .expect("env wins over corrupt vault")
            .as_ref()
            .map(SecretString::expose),
            Some("env-secret")
        );
        assert!(
            resolve_secret_checked_with(data_dir, ADMIN_TOKEN_VAULT_KEY, |_| None)
                .expect("admin key isolated")
                .is_none()
        );
        let perm_err = VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Access is denied (os error 5)",
        ));
        let win_hint = format_vault_access_hint_for_platform(data_dir, &perm_err, true);
        assert!(win_hint.contains("Administrator PowerShell"));
        assert!(win_hint.contains("NTFS"));
        let unix_hint = format_vault_access_hint_for_platform(data_dir, &perm_err, false);
        assert!(unix_hint.contains("sudo db2worm"));
        let crypto_hint = format_vault_access_hint(data_dir, &VaultError::Crypto);
        assert!(crypto_hint.contains("db2wormd doctor"));
    }
}
