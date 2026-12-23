use super::*;

use crate::fleet::{MainServer, MainServerState, WatcherView, look_at_watcher, main_servers};
use crate::health_verdict::HealthLevel;
use crate::status::{DaemonStatusReport, collect_daemon_status_from_store};

/// One server on the page.
struct ServerCard {
    role: String,
    name: String,
    badge_class: &'static str,
    badge: String,
    /// What is known, one sentence each.
    facts: Vec<String>,
    /// Address and label of the page with more about it.
    link: Option<(&'static str, String)>,
}

#[derive(Template)]
#[template(path = "servers.html")]
struct ServersTemplate {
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
    cards: Vec<ServerCard>,
    has_alert_channels: bool,
}

/// Shows this server and what it knows about the others.
pub(super) async fn servers_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    tokio::task::spawn_blocking(move || {
        let now = Utc::now();
        let status = {
            let catalog = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            collect_daemon_status_from_store(&cfg, Some(&catalog), now, locale, |k| {
                std::env::var(k).ok()
            })
            .ok()
        };
        let standby = StandbyStateStore::load(&cfg.data_dir);
        let watcher = look_at_watcher(&cfg, now);
        let chrome = UiChrome::build(&cfg, locale, theme);
        render_template(ServersTemplate {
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
            current_path: "/servers".to_string(),
            page_title: say!(locale, "Alle Server", "All Servers"),
            csrf_token: state.csrf_token.clone(),
            auth_active: state.admin_token.is_some(),
            cards: server_cards(
                &cfg,
                &main_servers(&cfg, &standby, now),
                watcher.as_ref(),
                status.as_ref(),
                locale,
            ),
            has_alert_channels: Notifier::new(cfg.notify.clone())
                .is_ok_and(|notifier| notifier.has_alert_channels()),
        })
    })
    .await
    .unwrap_or_else(|e| Html(format!("Servers render error: {e}")))
}

fn server_cards(
    cfg: &DaemonConfig,
    mains: &[MainServer],
    watcher: Option<&WatcherView>,
    status: Option<&DaemonStatusReport>,
    locale: Locale,
) -> Vec<ServerCard> {
    let is_hotspare = cfg.server.role == ServerRole::Hotspare;
    let clock = cfg.display_clock(locale);
    let mut cards: Vec<ServerCard> = mains
        .iter()
        .map(|main| main_card(main, &clock, locale))
        .collect();
    if is_hotspare && mains.is_empty() {
        cards.push(ServerCard {
            role: say!(locale, "Hauptserver", "Main server"),
            name: String::new(),
            badge_class: "badge-info",
            badge: say!(locale, "Nicht eingerichtet", "Not set up"),
            facts: vec![say!(
                locale,
                "Dieser Server holt noch keine Sicherungen eines Hauptservers.",
                "This server does not fetch the backups of a main server yet."
            )],
            link: Some((
                "/setup",
                say!(locale, "Assistent öffnen", "Open the wizard"),
            )),
        });
    }
    cards.push(own_card(cfg, status, locale));
    if !is_hotspare && mains.is_empty() {
        cards.push(ServerCard {
            role: say!(locale, "Ersatzserver", "Standby server"),
            name: String::new(),
            badge_class: "badge-info",
            badge: say!(locale, "Von hier nicht sichtbar", "Not visible from here"),
            facts: vec![say!(
                locale,
                "Das ist Absicht: Haupt- und Ersatzserver verbinden sich nie. Öffne diese Seite auf dem Ersatzserver, dort siehst du alle zusammen.",
                "This is on purpose: the main and the standby server never connect. Open this page on the standby server to see all of them together."
            )],
            link: Some((
                "/standby",
                say!(locale, "Ersatzserver einrichten", "Set up a standby server"),
            )),
        });
    }
    cards.push(watcher_card(watcher, &clock, locale));
    cards
}

fn main_card(main: &MainServer, clock: &DisplayClock, locale: Locale) -> ServerCard {
    let (badge_class, badge, meaning) = match &main.state {
        MainServerState::Reporting { missing } if missing.is_empty() => (
            "badge-ok",
            say!(locale, "Meldet sich", "Reporting"),
            say!(locale, "Neue Sicherungen kommen an.", "New backups arrive."),
        ),
        MainServerState::Reporting { missing } => {
            let names = missing.join(", ");
            (
                "badge-warn",
                say!(locale, "Teilweise", "Partly"),
                say!(
                    locale,
                    "Der Server meldet sich, aber von diesen Datenbanken kommt nichts mehr: {names}",
                    "The server reports, but nothing arrives any more from these databases: {names}"
                ),
            )
        }
        MainServerState::Silent => (
            "badge-err",
            say!(locale, "Meldet sich nicht", "Silent"),
            say!(
                locale,
                "Es kommen keine neuen Sicherungen mehr an. Prüfe auf dem Hauptserver, ob DB2WORM läuft.",
                "No new backups arrive any more. Check on the main server whether DB2WORM is running."
            ),
        ),
        MainServerState::NotLooked => (
            "badge-warn",
            say!(locale, "Unklar", "Unclear"),
            say!(
                locale,
                "Dieser Server hat zuletzt nicht im Speicher nachgesehen. Vielleicht läuft gerade eine lange Prüfung, oder der Speicher ist nicht erreichbar.",
                "This server has not looked into the storage lately. A long check may be running, or the storage cannot be reached."
            ),
        ),
        MainServerState::NoBackupYet => (
            "badge-info",
            say!(locale, "Noch keine Sicherung", "No backup yet"),
            say!(
                locale,
                "Hier ist noch keine Sicherung dieses Servers angekommen.",
                "No backup of this server has arrived here yet."
            ),
        ),
        MainServerState::TakenOver => (
            "badge-info",
            say!(locale, "Abgelöst", "Replaced"),
            say!(
                locale,
                "Der Ersatzserver hat seine Datenbanken übernommen.",
                "The standby server took over its databases."
            ),
        ),
        MainServerState::Paused => (
            "badge-warn",
            say!(locale, "Nicht überwacht", "Not watched"),
            say!(
                locale,
                "Die Spiegelung ist angehalten. Solange fällt ein Ausfall nicht auf.",
                "The mirror is stopped. Until it runs again, nobody notices an outage."
            ),
        ),
    };
    let mut facts = vec![meaning];
    if let Some(at) = main.last_backup_utc {
        let at = clock.minute(at);
        facts.push(say!(
            locale,
            "Letzte übernommene Sicherung: {at}",
            "Last backup applied here: {at}"
        ));
    }
    if let Some(at) = main.alert_from_utc {
        let at = clock.minute(at);
        facts.push(say!(
            locale,
            "Alarm, wenn bis {at} keine neuere Sicherung kommt",
            "Alert if no newer backup arrives by {at}"
        ));
    }
    let folder = &main.folder;
    facts.push(if folder.is_empty() {
        say!(
            locale,
            "Speicher: oberster Ordner",
            "Storage: top-level folder"
        )
    } else {
        say!(
            locale,
            "Ordner im Speicher: {folder}",
            "Folder in the storage: {folder}"
        )
    });
    ServerCard {
        role: say!(locale, "Hauptserver", "Main server"),
        name: main.mirrors.join(", "),
        badge_class,
        badge,
        facts,
        link: Some((
            "/standby",
            say!(locale, "Spiegelungen ansehen", "Show the mirrors"),
        )),
    }
}

fn own_card(cfg: &DaemonConfig, status: Option<&DaemonStatusReport>, locale: Locale) -> ServerCard {
    let role = match cfg.server.role {
        ServerRole::Backup => say!(locale, "Hauptserver (hier)", "Main server (this one)"),
        ServerRole::Hotspare => say!(locale, "Ersatzserver (hier)", "Standby server (this one)"),
        ServerRole::Combined => say!(
            locale,
            "Haupt- und Ersatzserver (hier)",
            "Main and standby server (this one)"
        ),
    };
    let (badge_class, badge) = match status.map(|s| s.health.level) {
        Some(HealthLevel::Problem) => (
            "badge-err",
            say!(locale, "Läuft, mit Problem", "Running, with a problem"),
        ),
        Some(HealthLevel::Warning) => (
            "badge-warn",
            say!(locale, "Läuft, mit Hinweis", "Running, with a warning"),
        ),
        Some(_) => ("badge-ok", say!(locale, "Läuft", "Running")),
        None => (
            "badge-warn",
            say!(locale, "Zustand unbekannt", "State unknown"),
        ),
    };
    let mut facts: Vec<String> = status
        .map(|s| s.health.headline.clone())
        .into_iter()
        .collect();
    let pings = cfg
        .notify
        .dead_man_switch_url
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty());
    let is_hotspare = cfg.server.role == ServerRole::Hotspare;
    facts.push(match (is_hotspare, pings) {
        (_, true) => say!(
            locale,
            "Fällt dieser Server aus, merkt es der eingetragene Ping-Dienst.",
            "If this server fails, the configured ping service notices."
        ),
        (true, false) => say!(
            locale,
            "Fällt dieser Server selbst aus, merkt es niemand. Trage dafür eine Ping-URL eines externen Dienstes ein, zum Beispiel Healthchecks.io.",
            "If this server itself fails, nobody notices. Enter a ping URL of an external service for that, for example Healthchecks.io."
        ),
        (false, false) => say!(
            locale,
            "Fällt dieser Server aus, merkt es nur ein Ersatzserver, der seine Sicherungen holt, der Wächter oder eine Ping-URL.",
            "If this server fails, only a standby server that fetches its backups, the watcher or a ping URL notices."
        ),
    });
    ServerCard {
        role,
        name: cfg.server.server_name.clone(),
        badge_class,
        badge,
        facts,
        link: Some(if pings {
            ("/", say!(locale, "Zur Übersicht", "Open the overview"))
        } else {
            (
                "/settings#section-alerts",
                say!(locale, "Ping-URL eintragen", "Enter a ping URL"),
            )
        }),
    }
}

fn watcher_card(watcher: Option<&WatcherView>, clock: &DisplayClock, locale: Locale) -> ServerCard {
    let role = say!(locale, "Wächter", "Watcher");
    let name = "db2worm-watch".to_string();
    let Some(view) = watcher else {
        return ServerCard {
            role,
            name,
            badge_class: "badge-info",
            badge: say!(locale, "Kein Bericht", "No report"),
            facts: vec![
                say!(
                    locale,
                    "Der Wächter prüft die Sicherungen unabhängig von beiden Servern. Er ist freiwillig.",
                    "The watcher checks the backups independently of both servers. It is optional."
                ),
                say!(
                    locale,
                    "Läuft er schon, trage den Pfad seiner Berichtsdatei watcher_status.json als watcher_status_path in db2worm.toml ein.",
                    "If it already runs, set watcher_status_path in db2worm.toml to the path of its report file watcher_status.json."
                ),
            ],
            link: None,
        };
    };
    let at = clock.minute(view.last_sign_utc);
    let mut facts = Vec::new();
    let (badge_class, badge) = match &view.report {
        _ if view.is_silent => {
            facts.push(say!(
                locale,
                "Prüfe, ob db2worm-watch noch läuft.",
                "Check whether db2worm-watch is still running."
            ));
            ("badge-err", say!(locale, "Meldet sich nicht", "Silent"))
        }
        None => {
            facts.push(say!(
                locale,
                "Der Bericht ist gerade nicht lesbar. Bleibt das drei Tage so, kommt ein Alarm.",
                "The report cannot be read right now. If that lasts three days, an alert follows."
            ));
            ("badge-warn", say!(locale, "Unklar", "Unclear"))
        }
        Some(report) if report.healthy => {
            facts.push(if report.contents_not_checked {
                say!(
                    locale,
                    "Er findet keine Fehler, prüft aber die Inhalte der Sicherungen nicht.",
                    "It finds no errors, but does not check the contents of the backups."
                )
            } else {
                say!(
                    locale,
                    "Die gespeicherten Sicherungen sind in Ordnung.",
                    "The stored backups are fine."
                )
            });
            ("badge-ok", say!(locale, "Meldet sich", "Reporting"))
        }
        Some(report) => {
            let n = report.problems.len();
            facts.push(say!(
                locale,
                "Er meldet {n} Problem(e) mit den gespeicherten Sicherungen.",
                "It reports {n} problem(s) with the stored backups."
            ));
            (
                "badge-err",
                say!(locale, "Meldet Probleme", "Reports problems"),
            )
        }
    };
    facts.push(if view.was_ever_seen {
        say!(locale, "Letzter Bericht: {at}", "Last report: {at}")
    } else {
        say!(
            locale,
            "Noch nie ein Bericht gelesen, gesucht seit {at}",
            "No report could be read yet, looking since {at}"
        )
    });
    let path = view.path.display();
    facts.push(say!(locale, "Berichtsdatei: {path}", "Report file: {path}"));
    ServerCard {
        role,
        name,
        badge_class,
        badge,
        facts,
        link: view.report.is_some().then(|| {
            (
                "/#watcher-details",
                say!(locale, "Details ansehen", "Show details"),
            )
        }),
    }
}
