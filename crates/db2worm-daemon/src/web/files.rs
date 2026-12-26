//! Page for the backups of files and folders (Beta).

use super::*;

use std::path::Path;

use db2worm_catalog::CatalogBackupRow;
use db2worm_core::BackupKind;
use db2worm_core::file_index::restorable_file_backups;

use crate::file_backup::{
    FILE_SCAN_KEY, FileRestore, default_restore_target, forget_base, local_copy_target,
    open_catalog, spawn_file_backup, spawn_file_catalog_scan, spawn_file_restore,
};
use crate::file_jobs::{FILE_JOB_SCOPE, FileJobConfig, MAX_FULL_EVERY_DAYS};
use crate::pipeline::{is_inside, local_copy_folder_conflict};

const PAGE: &str = "/files";
/// Backups offered for a restore, newest first.
const MAX_LISTED_BACKUPS: usize = 500;

#[derive(Debug, Default, Deserialize)]
pub(super) struct FilesParams {
    /// Id of the job to edit.
    edit: Option<String>,
    new: Option<String>,
    lang: Option<String>,
    theme: Option<String>,
    flash_id: Option<String>,
}

impl FilesParams {
    fn ui(&self) -> UiParams {
        UiParams {
            lang: self.lang.clone(),
            theme: self.theme.clone(),
            ..UiParams::default()
        }
    }
}

struct FileJobView {
    id: String,
    name: String,
    folders: Vec<String>,
    schedule: String,
    last_backup: TimeCell,
    last_run: Option<runs::LastRunView>,
    next_run: String,
    stored: String,
    state_class: &'static str,
    state_label: String,
    has_failed: bool,
    is_running: bool,
}

struct WeekdayView {
    number: u32,
    label: &'static str,
    is_on: bool,
}

struct FileFormView {
    id: String,
    name: String,
    enabled: bool,
    folders: String,
    exclude: String,
    start_time: String,
    weekdays: Vec<WeekdayView>,
    full_every_days: u32,
    is_lzlab: bool,
    encrypt: bool,
    local_copy_dir: String,
    local_copy_retention_days: String,
}

struct FileBackupView {
    id: String,
    label: String,
}

#[derive(Template)]
#[template(path = "files.html")]
struct FilesTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    time_zone: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    csrf_token: String,
    auth_active: bool,
    status_message: String,
    status_is_error: bool,
    is_hotspare: bool,
    is_windows: bool,
    max_full_every_days: u32,
    /// Operation to watch; the page loads again when it is over.
    running_op: String,
    jobs: Vec<FileJobView>,
    form: Option<FileFormView>,
    backups: Vec<FileBackupView>,
    default_target: String,
}

fn weekday_views(selected: &[u32], locale: Locale) -> Vec<WeekdayView> {
    let labels = match locale {
        Locale::De => ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"],
        Locale::En => ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
    };
    (1..)
        .zip(labels)
        .map(|(number, label)| WeekdayView {
            number,
            label,
            is_on: selected.contains(&number),
        })
        .collect()
}

fn form_view(job: &FileJobConfig, locale: Locale) -> FileFormView {
    FileFormView {
        id: job.id.clone(),
        name: job.name.clone(),
        enabled: job.enabled,
        folders: job
            .folders
            .iter()
            .map(|f| f.display().to_string())
            .collect::<Vec<_>>()
            .join("\n"),
        exclude: job.exclude.join("\n"),
        // Empty after a wrong entry.
        start_time: if job.start_hour < 24 && job.start_minute < 60 {
            format!("{:02}:{:02}", job.start_hour, job.start_minute)
        } else {
            String::new()
        },
        weekdays: weekday_views(&job.weekdays, locale),
        full_every_days: job.full_every_days,
        is_lzlab: job.format == ArchiveFormat::LzLab,
        encrypt: job.encrypt,
        local_copy_dir: job
            .local_copy_dir
            .as_ref()
            .map(|dir| dir.display().to_string())
            .unwrap_or_default(),
        local_copy_retention_days: job
            .local_copy_retention_days
            .map(|days| days.to_string())
            .unwrap_or_default(),
    }
}

fn schedule_label(job: &FileJobConfig, locale: Locale) -> String {
    let time = format!("{:02}:{:02}", job.start_hour, job.start_minute);
    if job.weekdays.len() >= 7 {
        return say!(locale, "täglich {time}", "daily {time}");
    }
    let days = weekday_views(&job.weekdays, locale)
        .iter()
        .filter(|d| d.is_on)
        .map(|d| d.label)
        .collect::<Vec<_>>()
        .join(", ");
    format!("{days} {time}")
}

fn rows_of<'a>(
    rows: &'a [CatalogBackupRow],
    job_id: &'a str,
) -> impl Iterator<Item = &'a CatalogBackupRow> {
    rows.iter()
        .filter(move |r| r.manifest.database_name == job_id)
}

fn job_views(
    state: &AppState,
    cfg: &DaemonConfig,
    chrome: &UiChrome,
    rows: &[CatalogBackupRow],
    running: &HashMap<String, OperationId>,
    clock: &DisplayClock,
    locale: Locale,
) -> Vec<FileJobView> {
    let alerts =
        AlertState::load(&cfg.data_dir.join("daemon_alert_state.json")).unwrap_or_default();
    cfg.file_jobs
        .iter()
        .map(|job| {
            let last = rows_of(rows, &job.id)
                .map(|r| r.manifest.created_at_utc)
                .max();
            let has_failed = alerts.scoped.contains_key(&job.alert_scope());
            let is_running = running.contains_key(&job.id);
            let (state_class, state_label) = if is_running {
                ("badge-info", say!(locale, "läuft", "running"))
            } else if !job.enabled {
                ("badge-muted", say!(locale, "aus", "off"))
            } else if has_failed {
                ("badge-err", say!(locale, "unvollständig", "incomplete"))
            } else if last.is_none() {
                (
                    "badge-warn",
                    say!(locale, "noch keine Sicherung", "no backup yet"),
                )
            } else {
                ("badge-ok", say!(locale, "gesichert", "backed up"))
            };
            FileJobView {
                id: job.id.clone(),
                name: job.name.clone(),
                folders: job
                    .folders
                    .iter()
                    .map(|f| f.display().to_string())
                    .collect(),
                schedule: schedule_label(job, locale),
                last_backup: TimeCell::new(clock, last, Utc::now(), locale),
                last_run: runs::last_run_of_job(
                    state,
                    &job.alert_scope(),
                    None,
                    chrome,
                    clock,
                    locale,
                ),
                next_run: fmt_opt_time(
                    clock,
                    job.enabled
                        .then(|| crate::file_jobs::next_run(job, cfg, Utc::now()))
                        .flatten(),
                ),
                stored: format_bytes_human(
                    rows_of(rows, &job.id)
                        .map(|r| r.manifest.archive_size_bytes)
                        .sum(),
                ),
                state_class,
                state_label,
                has_failed: has_failed && job.enabled && !is_running,
                is_running,
            }
        })
        .collect()
}

/// Also lists backups of jobs that this server does not know, for example after a new installation.
fn backup_views(
    cfg: &DaemonConfig,
    rows: &[CatalogBackupRow],
    clock: &DisplayClock,
    locale: Locale,
) -> Vec<FileBackupView> {
    let mut by_source: HashMap<(&str, Option<&str>), Vec<db2worm_core::BackupManifest>> =
        HashMap::new();
    for row in rows {
        by_source
            .entry((
                &row.manifest.database_name,
                row.manifest.source_id.as_deref(),
            ))
            .or_default()
            .push(row.manifest.clone());
    }
    let mut usable: Vec<_> = by_source
        .values()
        .flat_map(|manifests| restorable_file_backups(manifests))
        .collect();
    usable.sort_by_key(|m| std::cmp::Reverse(m.created_at_utc));
    usable
        .into_iter()
        .take(MAX_LISTED_BACKUPS)
        .map(|m| FileBackupView {
            id: m.backup_id.to_string(),
            label: format!(
                "{} · {} · {}",
                clock.format(m.created_at_utc, "%Y-%m-%d %H:%M"),
                job_name(cfg, &m.database_name),
                if m.backup_kind == BackupKind::Full {
                    say!(locale, "Vollsicherung", "full backup")
                } else {
                    say!(locale, "geänderte Dateien", "changed files")
                }
            ),
        })
        .collect()
}

fn job_name<'a>(cfg: &'a DaemonConfig, id: &'a str) -> &'a str {
    cfg.file_jobs
        .iter()
        .find(|j| j.id == id)
        .map_or(id, |j| j.name.as_str())
}

/// What the page says at the top.
struct Notice {
    message: String,
    is_error: bool,
}

impl Notice {
    fn ok(message: String) -> Self {
        Self {
            message,
            is_error: false,
        }
    }

    /// The message says what to do next. The operation id finds it again in the log.
    fn error(op_id: OperationId, message: String) -> Self {
        tracing::warn!(operation_id = %op_id, message, "File backup page showed an error");
        Self {
            message: format!("{message} (op={op_id})"),
            is_error: true,
        }
    }
}

async fn render_page(
    state: &Arc<AppState>,
    locale: Locale,
    theme: Theme,
    form: Option<FileJobConfig>,
    notice: Notice,
) -> Response {
    let state = Arc::clone(state);
    let page = tokio::task::spawn_blocking(move || {
        let cfg = state.config_snapshot();
        let chrome = UiChrome::build(&cfg, locale, theme);
        let clock = cfg.display_clock(locale);
        let mut notice = notice;
        let listed = open_catalog(&cfg.data_dir).and_then(|catalog| {
            catalog
                .list_backups(None, usize::MAX)
                .map_err(|err| err.to_string())
        });
        let rows = listed.unwrap_or_else(|err| {
            if notice.message.is_empty() {
                notice = Notice::error(OperationId::new(), err);
            }
            Vec::new()
        });
        let running: HashMap<String, OperationId> = cfg
            .file_jobs
            .iter()
            .filter_map(|job| {
                let op = state
                    .coordinator
                    .active_operation(&format!("{FILE_JOB_SCOPE}{}", job.id))?;
                Some((job.id.clone(), op))
            })
            .collect();
        let running_op = running
            .values()
            .copied()
            .next()
            .or_else(|| state.coordinator.active_operation(FILE_SCAN_KEY));
        // Without a job the form is the next step.
        let form = form
            .or_else(|| (cfg.file_jobs.is_empty() && rows.is_empty()).then(FileJobConfig::default));
        let jobs = job_views(&state, &cfg, &chrome, &rows, &running, &clock, locale);
        render_template(FilesTemplate {
            is_de: locale == Locale::De,
            lang: chrome.lang,
            theme: chrome.theme,
            alt_theme: chrome.alt_theme,
            theme_toggle_label: chrome.theme_toggle_label,
            mode_label: chrome.mode_label,
            time_zone: chrome.time_zone,
            nav_overview: chrome.nav_overview,
            nav_jobs: chrome.nav_jobs,
            nav_restore: chrome.nav_restore,
            nav_standby: chrome.nav_standby,
            nav_history: chrome.nav_history,
            nav_settings: chrome.nav_settings,
            css_version: chrome.css_version,
            current_path: PAGE.to_string(),
            page_title: say!(locale, "Dateien und Ordner", "Files and Folders"),
            csrf_token: state.csrf_token.clone(),
            auth_active: state.admin_token.is_some(),
            status_message: notice.message,
            status_is_error: notice.is_error,
            is_hotspare: cfg.server.role == ServerRole::Hotspare,
            is_windows: cfg!(windows),
            max_full_every_days: MAX_FULL_EVERY_DAYS,
            running_op: running_op.map(|op| op.to_string()).unwrap_or_default(),
            jobs,
            form: form.map(|job| form_view(&job, locale)),
            backups: backup_views(&cfg, &rows, &clock, locale),
            default_target: cfg.data_dir.join("restored-files").display().to_string(),
        })
    })
    .await;
    page.unwrap_or_else(|e| Html(format!("Files render error: {e}")))
        .into_response()
}

pub(super) async fn files_page_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<FilesParams>,
) -> Response {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params.ui()));
    let (message, is_error) = state.take_flash(params.flash_id.as_deref());
    let form = params
        .edit
        .as_deref()
        .and_then(|id| cfg.file_jobs.iter().find(|j| j.id == id).cloned())
        .or_else(|| params.new.is_some().then(FileJobConfig::default));
    render_page(&state, locale, theme, form, Notice { message, is_error }).await
}

fn lines(body: &str, key: &str) -> Vec<String> {
    extract_urlencoded_field(body, key)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// Reads the form. Wrong values stay in it, so that the check of the configuration names them.
fn job_from_form(body: &str) -> FileJobConfig {
    let field = |key| {
        extract_urlencoded_field(body, key)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let start = field("start_time");
    let (hour, minute) = start.split_once(':').unwrap_or((&start, ""));
    FileJobConfig {
        id: field("id"),
        name: field("name"),
        enabled: !field("enabled").is_empty(),
        folders: lines(body, "folders")
            .into_iter()
            .map(PathBuf::from)
            .collect(),
        exclude: lines(body, "exclude"),
        start_hour: hour.parse().unwrap_or(u32::MAX),
        start_minute: minute.parse().unwrap_or(u32::MAX),
        weekdays: extract_all_urlencoded_fields(body, "weekdays")
            .iter()
            .filter_map(|day| day.parse().ok())
            .collect(),
        full_every_days: field("full_every_days").parse().unwrap_or(0),
        format: if field("format") == "lz_lab" {
            ArchiveFormat::LzLab
        } else {
            ArchiveFormat::SevenZip
        },
        encrypt: !field("encrypt").is_empty(),
        local_copy_dir: Some(field("local_copy_dir"))
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from),
        local_copy_retention_days: field("local_copy_retention_days")
            .parse()
            .ok()
            .filter(|days| *days > 0),
    }
}

/// The id is also a folder on the storage, so a new job never gets one that is in use.
fn free_id(name: &str, jobs: &[FileJobConfig]) -> String {
    let base = Some(slugify_id(name))
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| "files".to_string());
    let is_free = |id: &String| jobs.iter().all(|j| j.id != *id);
    std::iter::once(base.clone())
        .chain((2..).map(|n| format!("{base}-{n}")))
        .find(is_free)
        .unwrap_or(base)
}

/// Whether restored files would lie among the working files of DB2WORM, which are cleaned up, or
/// among the backups. A path with `..` counts as such, because it hides where it leads.
fn is_own_folder(cfg: &DaemonConfig, target: &Path) -> bool {
    let restored = cfg.data_dir.join("restored-files");
    target
        .components()
        .any(|part| part == std::path::Component::ParentDir)
        || (is_inside(target, &cfg.data_dir) && !is_inside(target, &restored))
        || cfg
            .storage
            .local_path
            .as_deref()
            .is_some_and(|storage| is_inside(target, storage))
}

/// Folders that the service cannot read right now, with the reason.
fn unreadable_folders(folders: &[PathBuf]) -> Vec<String> {
    folders
        .iter()
        .filter_map(|folder| {
            let read = std::fs::metadata(folder).and_then(|meta| {
                if meta.is_dir() {
                    std::fs::read_dir(folder).map(drop)
                } else {
                    std::fs::File::open(folder).map(drop)
                }
            });
            read.err()
                .map(|err| format!("{} ({err})", folder.display()))
        })
        .collect()
}

pub(super) async fn save_file_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let _cfg_guard = state.config_write_lock.lock().await;
    let mut candidate = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&candidate, &headers, Some(&params));
    let entered = job_from_form(&body);
    let mut job = entered.clone();
    if let Some(known) = candidate.file_jobs.iter_mut().find(|j| j.id == job.id) {
        *known = job.clone();
    } else {
        job.id = free_id(&job.name, &candidate.file_jobs);
        candidate.file_jobs.push(job.clone());
    }
    if let Some(target) = local_copy_target(&job)
        && let Some(reason) = local_copy_folder_conflict(&candidate, None, &target.root)
    {
        let notice = Notice::error(
            op_id,
            say!(
                locale,
                "Nicht gespeichert: Der Ordner für die zweite Kopie liegt im Backup-Speicher selbst oder im Arbeitsordner von DB2WORM. Wähle einen Ordner auf einem anderen Laufwerk.",
                "Not saved, second copy: {reason}"
            ),
        );
        return render_page(&state, locale, theme, Some(entered), notice).await;
    }
    if let Err(err) = save_config_async(candidate.clone(), state.config_path.clone()).await {
        let notice = Notice::error(
            op_id,
            say!(locale, "Nicht gespeichert: {err}", "Not saved: {err}"),
        );
        return render_page(&state, locale, theme, Some(entered), notice).await;
    }
    state.replace_config(candidate);
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "file_jobs.save",
            format!("Saved file backup job '{}'", job.name),
        ));
    }
    let name = &job.name;
    let folders = job.folders.clone();
    let unreadable = tokio::task::spawn_blocking(move || unreadable_folders(&folders))
        .await
        .unwrap_or_default()
        .join(", ");
    let notice = if unreadable.is_empty() {
        Notice::ok(say!(
            locale,
            "„{name}“ ist gespeichert.",
            "'{name}' is saved."
        ))
    } else {
        Notice::error(
            op_id,
            say!(
                locale,
                "„{name}“ ist gespeichert, aber DB2WORM kann das gerade nicht lesen: {unreadable}. Prüfe den Pfad und ob der Dienst dort lesen darf.",
                "'{name}' is saved, but DB2WORM cannot read this right now: {unreadable}. Check the path and whether the service may read there."
            ),
        )
    };
    back_to_page(&state, notice, locale, theme)
}

fn back_to_page(state: &AppState, notice: Notice, locale: Locale, theme: Theme) -> Response {
    let flash = state.push_flash(notice.message, notice.is_error);
    build_prg_redirect(PAGE, locale, theme, &flash, None)
}

pub(super) async fn delete_file_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let _cfg_guard = state.config_write_lock.lock().await;
    let mut candidate = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&candidate, &headers, Some(&params));
    let name = job_name(&candidate, &id).to_string();
    // From the configuration: the form could send any path.
    let job_id = candidate
        .file_jobs
        .iter()
        .find(|j| j.id == id)
        .map(|j| j.id.clone());
    candidate.file_jobs.retain(|j| j.id != id);
    let notice = match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            if let Some(job) = job_id {
                forget_base(&candidate.data_dir, &job);
            }
            state.replace_config(candidate);
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "file_jobs.delete",
                    format!("Deleted file backup job '{name}'"),
                ));
            }
            Notice::ok(say!(
                locale,
                "„{name}“ ist gelöscht. Die vorhandenen Sicherungen bleiben im Speicher und lassen sich weiter zurückholen.",
                "'{name}' is deleted. Its backups stay on the storage and can still be restored."
            ))
        }
        Err(err) => Notice::error(
            op_id,
            say!(locale, "Nicht gelöscht: {err}", "Not deleted: {err}"),
        ),
    };
    back_to_page(&state, notice, locale, theme)
}

pub(super) async fn run_file_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let notice = if cfg.server.role == ServerRole::Hotspare {
        Notice::error(
            OperationId::new(),
            say!(
                locale,
                "Nicht gestartet: Ein Ersatzserver macht keine Sicherungen. Ändere zuerst die Rolle in den Einstellungen.",
                "Not started: a standby server makes no backups. Change its role in the settings first."
            ),
        )
    } else if let Some(job) = cfg.file_jobs.iter().find(|j| j.id == id) {
        let op = spawn_file_backup(&state, &job.id);
        let name = &job.name;
        Notice::ok(say!(
            locale,
            "„{name}“ ist gestartet (op={op}). Du kannst die Seite schließen, die Sicherung läuft weiter.",
            "'{name}' has started (op={op}). You can close this page, the backup goes on."
        ))
    } else {
        Notice::error(
            OperationId::new(),
            say!(
                locale,
                "Nicht gestartet: Diesen Job gibt es nicht mehr. Lade die Seite neu und wähle einen vorhandenen.",
                "Not started: this job no longer exists. Reload the page and choose an existing one."
            ),
        )
    };
    back_to_page(&state, notice, locale, theme)
}

pub(super) async fn read_file_catalog_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let title = say!(
        locale,
        "Datei-Sicherungen im Speicher suchen",
        "Look for file backups on the storage"
    );
    let op = spawn_file_catalog_scan(&state, title);
    let notice = Notice::ok(say!(
        locale,
        "DB2WORM liest die Liste aus dem Speicher (op={op}). Die Seite zeigt sie, sobald sie da ist.",
        "DB2WORM reads the list from the storage (op={op}). The page shows it as soon as it is there."
    ));
    back_to_page(&state, notice, locale, theme)
}

pub(super) async fn restore_files_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let field = |key| {
        extract_urlencoded_field(&body, key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let data_dir = cfg.data_dir.clone();
    let wanted = field("backup_id");
    let chosen = tokio::task::spawn_blocking(move || {
        let id = wanted?;
        let rows = open_catalog(&data_dir)
            .ok()?
            .list_backups(None, usize::MAX)
            .ok()?;
        rows.into_iter()
            .map(|r| r.manifest)
            .find(|m| m.backup_id.to_string() == id)
    })
    .await
    .ok()
    .flatten();
    let Some(chosen) = chosen else {
        let notice = Notice::error(
            OperationId::new(),
            say!(
                locale,
                "Nichts gestartet: Bitte wähle zuerst eine Sicherung aus.",
                "Nothing started: choose a backup first."
            ),
        );
        return back_to_page(&state, notice, locale, theme);
    };
    let target_dir = field("target_dir").map_or_else(
        || default_restore_target(&cfg.data_dir, &chosen.database_name, Utc::now()),
        PathBuf::from,
    );
    if !Path::new(&target_dir).is_absolute() {
        let shown = target_dir.display();
        let notice = Notice::error(
            OperationId::new(),
            say!(
                locale,
                "Nichts gestartet: „{shown}“ ist kein vollständiger Pfad. Gib den Zielordner mit ganzem Pfad ein oder lass das Feld leer.",
                "Nothing started: '{shown}' is not a complete path. Enter the target folder with its full path, or leave the field empty."
            ),
        );
        return back_to_page(&state, notice, locale, theme);
    }
    if is_own_folder(&cfg, &target_dir) {
        let shown = target_dir.display();
        let notice = Notice::error(
            OperationId::new(),
            say!(
                locale,
                "Nichts gestartet: „{shown}“ gehört DB2WORM selbst oder ist der Backup-Speicher. Wähle einen anderen Ordner oder lass das Feld leer.",
                "Nothing started: '{shown}' belongs to DB2WORM itself or is the backup storage. Choose another folder, or leave the field empty."
            ),
        );
        return back_to_page(&state, notice, locale, theme);
    }
    let shown = target_dir.display().to_string();
    let op = spawn_file_restore(
        &state,
        FileRestore {
            job_name: job_name(&cfg, &chosen.database_name).to_string(),
            backup_id: chosen.backup_id,
            target_dir,
            only: field("only"),
        },
    );
    let notice = Notice::ok(say!(
        locale,
        "Das Zurückholen läuft (op={op}). Die Dateien landen in {shown}. Ob alles geklappt hat, steht im Verlauf.",
        "The restore is running (op={op}). The files go to {shown}. The history shows whether everything worked."
    ));
    back_to_page(&state, notice, locale, theme)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_for_the_second_copy_survives_the_form() {
        let job = job_from_form(
            "name=A&folders=%2Fsrv%2Fa&start_time=20%3A00&local_copy_dir=+%2Fmnt%2Fusb+&local_copy_retention_days=7",
        );
        assert_eq!(job.local_copy_dir.as_deref(), Some(Path::new("/mnt/usb")));
        assert_eq!(job.local_copy_retention_days, Some(7));
        let view = form_view(&job, Locale::En);
        assert_eq!(view.local_copy_dir, "/mnt/usb");
        assert_eq!(view.local_copy_retention_days, "7");
        let none = job_from_form("local_copy_dir=+&local_copy_retention_days=0");
        assert_eq!(
            (none.local_copy_dir, none.local_copy_retention_days),
            (None, None)
        );
    }

    #[test]
    fn restored_files_never_go_among_the_files_of_db2worm() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            ..DaemonConfig::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        for (target, is_own) in [
            ("out", false),
            ("data/restored-files/x", false),
            ("data", true),
            ("data/standby_work/x", true),
            ("nas/DB2WORM", true),
            ("out/../data/staging", true),
        ] {
            assert_eq!(
                is_own_folder(&cfg, &dir.path().join(target)),
                is_own,
                "{target}"
            );
        }
    }
}
