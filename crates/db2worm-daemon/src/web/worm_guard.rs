//! Confirmation and alert when a change makes the WORM lock of future backups weaker.

use super::*;

/// What a configuration change takes away from the WORM lock of future backups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WormLockWeakening {
    days: Option<(u32, u32)>,
    /// The S3 lock could no longer be relied on against administrators of the bucket.
    leaves_compliance: bool,
    /// The new target cannot lock files at all, the old one could.
    loses_file_lock: bool,
}

/// `true` when the storage itself can lock single files. Snapshots do not count.
fn locks_files(storage: &crate::config::StorageTargetConfig) -> bool {
    let profile = match storage.kind() {
        StorageKind::S3 => NasVendorProfile::S3ObjectLock,
        StorageKind::Sftp => NasVendorProfile::Sftp,
        StorageKind::Smb | StorageKind::Local => storage.vendor_profile,
    };
    matches!(
        profile.clamp_level(WormProtectionLevel::Verified),
        WormProtectionLevel::Verified | WormProtectionLevel::Configured
    )
}

impl WormLockWeakening {
    /// `None` as long as no backup exists: a first setup may choose any lock period freely.
    pub(super) fn detect(
        state: &AppState,
        before: &DaemonConfig,
        after: &DaemonConfig,
    ) -> Option<Self> {
        let weakening = Self::between(before, after)?;
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let has_backups = cat
            .list_backups(None, 1)
            .map_or(true, |rows| !rows.is_empty());
        has_backups.then_some(weakening)
    }

    pub(super) fn between(before: &DaemonConfig, after: &DaemonConfig) -> Option<Self> {
        let (old, new) = (&before.storage, &after.storage);
        let days = (new.worm_lock_days < old.worm_lock_days)
            .then_some((old.worm_lock_days, new.worm_lock_days));
        // "Auto" (`None`) means compliance.
        let is_governance =
            |mode| matches!(mode, Some(db2worm_storage::S3ObjectLockMode::Governance));
        let leaves_compliance = new.s3_endpoint.is_some()
            && is_governance(new.s3_object_lock_mode)
            && !is_governance(old.s3_object_lock_mode);
        let loses_file_lock = locks_files(old) && !locks_files(new);
        (days.is_some() || leaves_compliance || loses_file_lock).then_some(Self {
            days,
            leaves_compliance,
            loses_file_lock,
        })
    }

    pub(super) fn describe(&self, locale: Locale) -> String {
        let mut parts = Vec::new();
        if let Some((old, new)) = self.days {
            parts.push(match locale {
                Locale::De => format!("WORM-Sperrdauer von {old} auf {new} Tage gesenkt"),
                Locale::En => format!("WORM lock lowered from {old} to {new} days"),
            });
        }
        if self.leaves_compliance {
            parts.push(match locale {
                Locale::De => "S3 Object Lock von Compliance auf Governance gestellt".to_string(),
                Locale::En => "S3 Object Lock changed from Compliance to Governance".to_string(),
            });
        }
        if self.loses_file_lock {
            parts.push(match locale {
                Locale::De => {
                    "Das neue Speicherziel kann einzelne Dateien nicht sperren".to_string()
                }
                Locale::En => "The new storage target cannot lock single files".to_string(),
            });
        }
        parts.join("; ")
    }

    pub(super) fn confirm_required_error(&self, locale: Locale, op_id: OperationId) -> String {
        let what = self.describe(locale);
        match locale {
            Locale::De => format!(
                "Nicht gespeichert: {what}. Neue Backups wären dadurch schlechter geschützt. Bestätige die Änderung mit dem Kästchen bei der Sperrdauer und speichere erneut (op={op_id})."
            ),
            Locale::En => format!(
                "Not saved: {what}. New backups would be less protected. Confirm the change with the checkbox next to the lock period and save again (op={op_id})."
            ),
        }
    }
}

/// Records a weaker WORM lock in the history and alerts the operator. Uses the channels from before
/// the change, so switching them off in the same step does not hide it.
pub(super) fn announce_worm_lock_weakening(
    state: &AppState,
    before: &DaemonConfig,
    after: &DaemonConfig,
    op_id: OperationId,
) {
    let Some(weakening) = WormLockWeakening::detect(state, before, after) else {
        return;
    };
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "settings.worm_lock_weakened",
            weakening.describe(Locale::En),
        ));
    }
    let locale = before.locale;
    let what = weakening.describe(locale);
    let server = &before.server.server_name;
    let message = match locale {
        Locale::De => NotificationMessage {
            operation_id: op_id,
            severity: "CRITICAL".to_string(),
            title: format!("DB2WORM-Sicherheitshinweis: WORM-Sperre auf '{server}' abgeschwächt"),
            body: format!(
                "{what}. Bereits gesperrte Backups behalten ihre Sperre, neue sind schlechter geschützt. Warst du das nicht, prüfe den Server auf unbefugten Zugriff und stelle den alten Wert wieder ein (op={op_id})."
            ),
        },
        Locale::En => NotificationMessage {
            operation_id: op_id,
            severity: "CRITICAL".to_string(),
            title: format!("DB2WORM Security Alert: WORM lock weakened on '{server}'"),
            body: format!(
                "{what}. Backups that are already locked keep their lock, new ones are less protected. If this was not you, check the server for unauthorized access and restore the previous value (op={op_id})."
            ),
        },
    };
    let configs = [before.clone(), after.clone()];
    tokio::spawn(async move {
        for cfg in configs {
            let Ok(notify_cfg) =
                tokio::task::spawn_blocking(move || crate::executor::hydrated_notify_config(&cfg))
                    .await
            else {
                continue;
            };
            match Notifier::new(notify_cfg) {
                Ok(notifier) if notifier.has_alert_channels() => {
                    for err in notifier.dispatch_report(&message).await.errors {
                        tracing::warn!(operation_id = %op_id, error = %err, "Alert about the weaker WORM lock could not be sent");
                    }
                    return;
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(operation_id = %op_id, error = %err, "Alert channels are not usable");
                }
            }
        }
    });
}
