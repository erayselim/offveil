//! The "always full protection" choice. The UI remembers it so it can change
//! while the core is stopped; the core keeps its own copy for the starts it
//! makes by itself after a crash.

use crate::ui_prefs::UiPrefsStore;
use crate::{core_ipc, diagnostics};
use std::sync::Mutex;
use tauri::{AppHandle, Manager};

/// A start must not hand the core a choice that is being changed.
static CHANGE: Mutex<()> = Mutex::new(());

pub fn set(app: &AppHandle, enabled: bool) -> Result<bool, String> {
    let _change = CHANGE.lock().unwrap_or_else(|e| e.into_inner());
    saved_for_later(core_ipc::full_protection_set(enabled))?;
    let prefs = app
        .state::<UiPrefsStore>()
        .update(app, |p| p.full_protection = enabled);
    Ok(prefs.full_protection)
}

/// Hands the choice to a running core. Protection matters more than this
/// setting, so a failure is recorded and does not stop a start.
pub fn sync(app: &AppHandle) {
    let _change = CHANGE.lock().unwrap_or_else(|e| e.into_inner());
    let enabled = app.state::<UiPrefsStore>().get(app).full_protection;
    if let Err(error) = saved_for_later(core_ipc::full_protection_set(enabled)) {
        diagnostics::record_error("full_protection", &error);
    }
}

/// A stopped core gets the choice before its next start.
fn saved_for_later(result: Result<(), String>) -> Result<(), String> {
    match result {
        Err(e) if core_ipc::is_unreachable(&e) => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_stopped_core_defers_the_choice() {
        assert!(saved_for_later(Ok(())).is_ok());
        assert!(saved_for_later(Err("pipe not found".into())).is_ok());
        for failure in ["engine_failed: disk full", "core response timed out"] {
            assert!(saved_for_later(Err(failure.into())).is_err());
        }
    }
}
