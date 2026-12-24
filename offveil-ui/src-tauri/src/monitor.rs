//! Watches protection while the panel is closed: keeps the tray up to date and
//! sends the notifications `alerts` asks for. It never opens a WebView.

use crate::alerts::{self, Alert, Alerts, Health, Observation};
use crate::ui_prefs::UiPrefsStore;
use crate::{autoconnect, core_ipc, diagnostics, QUITTING};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use tauri::{AppHandle, Manager};

static WAKE: OnceLock<SyncSender<()>> = OnceLock::new();
static USER_ACTED: AtomicBool = AtomicBool::new(false);
static HEALTH: Mutex<Health> = Mutex::new(Health::Off);

/// Re-evaluate now: the cached status or the language changed.
pub fn wake() {
    if let Some(wake) = WAKE.get() {
        let _ = wake.try_send(()); // A pending wake-up covers this one.
    }
}

/// The user asked for a change, so what follows is not a surprise.
pub fn user_acted() {
    USER_ACTED.store(true, Ordering::SeqCst);
}

fn english() -> bool {
    crate::TRAY_LOCALE_EN.load(Ordering::SeqCst)
}

fn label_for(health: Health, english: bool) -> &'static str {
    match (health, english) {
        (Health::Off, false) => "Koruma kapalı",
        (Health::Off, true) => "Not protected",
        (Health::Connecting, false) => "Bağlanıyor…",
        (Health::Connecting, true) => "Connecting…",
        (Health::Reconnecting, false) => "Yeniden bağlanıyor…",
        (Health::Reconnecting, true) => "Reconnecting…",
        (Health::Protected, false) => "Koruma açık",
        (Health::Protected, true) => "Protected",
        (Health::Searching, false) => "Yeni yol deneniyor…",
        (Health::Searching, true) => "Trying another path…",
        (Health::Limited, false) => "Sınırlı koruma",
        (Health::Limited, true) => "Limited protection",
        (Health::Vpn, false) => "VPN açık, koruma sınırlı",
        (Health::Vpn, true) => "VPN is on, protection is limited",
        (Health::Offline, false) => "Bağlantı yok",
        (Health::Offline, true) => "No connection",
        (Health::Broken, false) => "Bağlantı sorunu",
        (Health::Broken, true) => "Connection problem",
    }
}

/// Current state in the tray language.
pub fn label() -> &'static str {
    let health = *HEALTH.lock().unwrap_or_else(|e| e.into_inner());
    label_for(health, english())
}

pub fn tooltip() -> String {
    format!("offveil: {}", label())
}

fn message(alert: Alert, english: bool) -> (&'static str, &'static str) {
    match (alert, english) {
        (Alert::Down, false) => ("Koruma kapandı", "offveil’i açmak için tıklayın."),
        (Alert::Down, true) => ("Protection is off", "Click to open offveil."),
        (Alert::Limited, false) => ("Koruma sınırlı çalışıyor", "Bazı siteler açılmayabilir."),
        (Alert::Limited, true) => ("Protection is limited", "Some sites may not open."),
        (Alert::ConnectFailed, false) => ("offveil bağlanamadı", "Ayrıntı için tıklayın."),
        (Alert::ConnectFailed, true) => ("offveil couldn’t connect", "Click for details."),
        (Alert::Recovered, false) => ("Koruma geri geldi", ""),
        (Alert::Recovered, true) => ("Protection is back", ""),
    }
}

/// Names the blocked services; `None` leaves the general text in place.
fn limited_body(services: &[&str], english: bool) -> Option<String> {
    let (last, rest) = services.split_last()?;
    let and = if english { "and" } else { "ve" };
    let names = match rest {
        [] => last.to_string(),
        _ => format!("{} {and} {last}", rest.join(", ")),
    };
    Some(if english {
        format!("{names} can’t be reached right now.")
    } else {
        format!("{names} şu an açılmıyor.")
    })
}

pub fn spawn(app: &AppHandle) {
    let (send, receive) = sync_channel(1);
    if WAKE.set(send).is_err() {
        return;
    }
    #[cfg(target_os = "macos")]
    let handle = app.clone();
    #[cfg(target_os = "macos")]
    crate::notify::init(move || {
        let app = handle.clone();
        let _ = handle.run_on_main_thread(move || crate::show_main(&app));
    });
    wake();
    let app = app.clone();
    std::thread::spawn(move || run(&app, receive));
}

fn run(app: &AppHandle, wake: Receiver<()>) {
    let mut alerts = Alerts::default();
    let mut shown = None;
    #[cfg(target_os = "macos")]
    let mut permission_asked = false;
    loop {
        match wake.recv_timeout(alerts.next_check(Instant::now())) {
            Ok(()) => {}
            // The visible panel polls on its own and wakes this loop.
            Err(RecvTimeoutError::Timeout) => match core_ipc::status() {
                Ok(status) => crate::store_status(Some(status)),
                Err(e) if core_ipc::is_unreachable(&e) => crate::store_status(None),
                Err(_) => continue, // Busy core: the last known state stands.
            },
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if QUITTING.load(Ordering::SeqCst) {
            continue;
        }
        let status = crate::cached_status();
        let health = Health::of(status.as_ref());
        if health.working() {
            autoconnect::clear_failure();
        }
        // Read after the status: a stop clears the mark before it takes effect.
        let wanted = core_ipc::protection_wanted();
        let connect_failed = autoconnect::failed();

        let attention = match health {
            Health::Limited | Health::Broken => true,
            // The dot stays while a limited session tries again.
            Health::Searching => status
                .as_ref()
                .is_some_and(|s| !alerts::reason(s).is_empty()),
            Health::Off => wanted || connect_failed,
            _ => false,
        };
        let view = (health, attention, english());
        if shown != Some(view) {
            shown = Some(view);
            *HEALTH.lock().unwrap_or_else(|e| e.into_inner()) = health;
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || {
                if let Err(error) = crate::refresh_tray(&handle, attention) {
                    diagnostics::record_error("tray", &error);
                }
            });
        }

        let visible = app
            .get_webview_window("main")
            .is_some_and(|w| w.is_visible().unwrap_or(false));
        let enabled = app.state::<UiPrefsStore>().get(app).notifications;
        #[cfg(target_os = "macos")]
        if enabled && visible && !permission_asked && health == Health::Protected {
            permission_asked = true;
            crate::notify::request_permission();
        }
        let alert = alerts.step(
            Instant::now(),
            Observation {
                health,
                wanted,
                gave_up: status.as_ref().is_some_and(|s| s.recovery_failed),
                online: has_route(),
                quiet: visible || !enabled,
                user_acted: USER_ACTED.swap(false, Ordering::SeqCst) || crate::active_ui_ops() > 0,
                connect_failed,
                blocked_unused: status.as_ref().is_some_and(alerts::blocked_unused),
            },
        );
        if let Some(alert) = alert {
            let (title, body) = message(alert, english());
            let named = status
                .as_ref()
                .filter(|_| alert == Alert::Limited)
                .and_then(|s| limited_body(&alerts::down_services(s), english()));
            let body = named.as_deref().unwrap_or(body);
            if let Err(error) = crate::notify::show(&app.config().identifier, title, body) {
                diagnostics::record_error("notification", &error);
            }
        }
    }
}

/// Connecting a UDP socket only looks up a route; nothing is sent.
fn has_route() -> bool {
    std::net::UdpSocket::bind(("0.0.0.0", 0))
        .and_then(|socket| socket.connect(("1.1.1.1", 53)))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limited_message_names_the_services() {
        for (services, english, want) in [
            (vec![], false, None),
            (vec!["A"], false, Some("A şu an açılmıyor.")),
            (vec!["A", "B"], false, Some("A ve B şu an açılmıyor.")),
            (
                vec!["A", "B", "C"],
                true,
                Some("A, B and C can’t be reached right now."),
            ),
        ] {
            assert_eq!(limited_body(&services, english).as_deref(), want);
        }
    }

    #[test]
    fn every_text_exists_in_both_languages() {
        for health in [
            Health::Off,
            Health::Connecting,
            Health::Reconnecting,
            Health::Protected,
            Health::Searching,
            Health::Limited,
            Health::Vpn,
            Health::Offline,
            Health::Broken,
        ] {
            assert_ne!(label_for(health, false), label_for(health, true));
        }
        for alert in [
            Alert::Down,
            Alert::Limited,
            Alert::ConnectFailed,
            Alert::Recovered,
        ] {
            assert_ne!(message(alert, false).0, message(alert, true).0);
        }
    }
}
