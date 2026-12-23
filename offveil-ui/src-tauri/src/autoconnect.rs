//! Auto-connect defaults on for Windows and macOS; an explicit opt-out is preserved.
//!
//! The core service is demand-start. After a reboot it is stopped, so we
//! start it (Windows `StartService` / Darwin passwordless `sudo -n … start`)
//! then IPC `start`. Never prompts for admin.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use tauri::{AppHandle, Manager};

use crate::core_ipc;
use crate::service::{self, BootstrapState};
use crate::QUITTING;
use crate::{full_protection, split_tunnel};

static CONNECTING: AtomicBool = AtomicBool::new(false);
static CANCELLED: AtomicBool = AtomicBool::new(false);
/// The last run gave up without being told to.
static FAILED: AtomicBool = AtomicBool::new(false);

pub fn cancel_pending() {
    CANCELLED.store(true, Ordering::SeqCst);
    clear_failure();
}

pub fn failed() -> bool {
    FAILED.load(Ordering::SeqCst)
}

pub fn clear_failure() {
    FAILED.store(false, Ordering::SeqCst);
}

fn disabled_marker(app: &AppHandle) -> PathBuf {
    let dir = app
        .path()
        .app_config_dir()
        .unwrap_or_else(|_| fallback_config_dir());
    dir.join("autoconnect-disabled")
}

fn fallback_config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var("APPDATA").unwrap_or_default()).join("com.offveil.app")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join("Library/Application Support/com.offveil.app")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        PathBuf::from("com.offveil.app")
    }
}

pub fn pref_enabled(app: &AppHandle) -> bool {
    // Older macOS versions also wrote autoconnect-enabled. It is no longer
    // needed: only the disabled marker determines the saved preference.
    !disabled_marker(app).is_file()
}

fn write_pref(app: &AppHandle, enabled: bool) -> Result<(), String> {
    let path = disabled_marker(app);
    if enabled {
        if path.is_file() {
            std::fs::remove_file(&path).map_err(|e| format!("autoconnect pref: {e}"))?;
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("autoconnect pref: {e}"))?;
    }
    std::fs::write(&path, b"1").map_err(|e| format!("autoconnect pref: {e}"))
}

pub fn set_enabled(app: &AppHandle, enabled: bool) -> Result<bool, String> {
    write_pref(app, enabled)?;
    if enabled {
        CANCELLED.store(false, Ordering::SeqCst);
        spawn(app);
    }
    Ok(enabled)
}

/// Best-effort: bring the service up and turn protection on. Never prompts admin.
pub fn spawn(app: &AppHandle) {
    if !pref_enabled(app) || CANCELLED.load(Ordering::SeqCst) {
        return;
    }
    if CONNECTING.swap(true, Ordering::SeqCst) {
        return;
    }
    let marker = disabled_marker(app);
    let config_dir = split_tunnel::config_dir(app);
    let app = app.clone();
    thread::spawn(move || {
        // spawn() is called during setup and from a synchronous UI command.
        // Probe IPC and compare Mac payloads here, so neither can stall tray
        // clicks or window presentation on the main event loop.
        // Missing service / start grant cannot recover without admin: don't retry.
        clear_failure();
        let connected = !matches!(service::probe().state, BootstrapState::NeedsInstall)
            && try_connect_loop(&app, &marker, &config_dir);
        if !connected && !stopped(&marker) {
            FAILED.store(true, Ordering::SeqCst);
            crate::monitor::wake();
        }
        CONNECTING.store(false, Ordering::SeqCst);
    });
}

/// Quitting, disconnecting and switching the setting off end a run on purpose.
fn stopped(disabled: &Path) -> bool {
    QUITTING.load(Ordering::SeqCst) || CANCELLED.load(Ordering::SeqCst) || disabled.is_file()
}

fn is_permanent_err(err: &str) -> bool {
    err.contains(service::NEEDS_INSTALL)
        || err.contains("OpenService: 5")
        || err.contains("password is required")
}

fn try_connect_loop(app: &AppHandle, disabled: &Path, config_dir: &Path) -> bool {
    for attempt in 0..16 {
        if stopped(disabled) {
            return false;
        }
        match try_connect_once(app, disabled, config_dir) {
            Ok(()) => return true,
            Err(e) if is_permanent_err(&e) => {
                eprintln!("offveil autoconnect: skipped ({e})");
                return false;
            }
            Err(e) => {
                eprintln!("offveil autoconnect ({attempt}): {e}");
                thread::sleep(Duration::from_millis(if attempt < 4 { 400 } else { 1500 }));
            }
        }
    }
    false
}

fn try_connect_once(app: &AppHandle, disabled: &Path, config_dir: &Path) -> Result<(), String> {
    if stopped(disabled) {
        return Err("quitting".into());
    }
    if let Ok(s) = core_ipc::status() {
        crate::cache_status(Some(s.clone()));
        split_tunnel::sync_pending_in_dir(config_dir)?;
        full_protection::sync(app);
        if s.protection || s.state == "starting" {
            return Ok(());
        }
    }
    service::start_installed()?;
    if stopped(disabled) {
        return Err("quitting".into());
    }
    split_tunnel::sync_pending_in_dir(config_dir)?;
    full_protection::sync(app);
    if let Ok(s) = core_ipc::status() {
        crate::cache_status(Some(s.clone()));
        if s.protection || s.state == "starting" {
            return Ok(());
        }
    }
    if stopped(disabled) {
        return Err("quitting".into());
    }
    match core_ipc::start() {
        Ok(s) => {
            let ok = s.protection || s.state == "starting" || s.state == "active";
            crate::cache_status(Some(s));
            if ok {
                Ok(())
            } else {
                Err("start returned without protection".into())
            }
        }
        Err(e) if e.contains("already_running") => Ok(()),
        Err(e) => Err(e),
    }
}
