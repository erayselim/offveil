mod alerts;
mod app_updates;
mod autoconnect;
mod autostart;
mod command;
mod core_ipc;
mod diagnostics;
mod full_protection;
mod monitor;
#[cfg(any(windows, target_os = "macos"))]
#[cfg_attr(windows, path = "notify_windows.rs")]
#[cfg_attr(target_os = "macos", path = "notify_macos.rs")]
mod notify;
#[cfg(not(any(windows, target_os = "macos")))]
mod notify {
    pub fn show(_app_id: &str, _title: &str, _body: &str) -> Result<(), String> {
        Err("notifications are not supported on this platform".into())
    }
}
#[cfg(any(target_os = "macos", test))]
mod payload;
mod service;
mod split_tunnel;
mod tray_icon;
mod ui_prefs;

use app_updates::{UpdateManager, UpdatePrefs, UpdateStateSnapshot};
use core_ipc::{DiagnosticsBundle, SplitTunnelApp, SplitTunnelConfig, Status, TestReport};
use serde::Serialize;
use service::BootstrapInfo;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
#[cfg(not(target_os = "macos"))]
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::{
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::PageLoadEvent,
    AppHandle, Emitter, Manager, PhysicalPosition, RunEvent, Theme, WebviewUrl,
    WebviewWindowBuilder, WindowEvent,
};
use ui_prefs::UiPrefsStore;

/// True while we are intentionally quitting (stop core service first).
pub(crate) static QUITTING: AtomicBool = AtomicBool::new(false);
/// Cancel a pending click-outside hide (tray click races with blur).
static BLUR_HIDE: AtomicBool = AtomicBool::new(false);
/// Blur-to-tray only after the window has been focused once (avoids hiding on launch).
static EVER_FOCUSED: AtomicBool = AtomicBool::new(false);
static NATIVE_DIALOG_DEPTH: AtomicUsize = AtomicUsize::new(0);
/// Number of in-flight UI-initiated IPC operations whose promise still expects a reply.
static ACTIVE_UI_OPS: AtomicUsize = AtomicUsize::new(0);
/// True while WebView2 TrySuspend is asynchronously completing.
static WEBVIEW_SUSPENDING: AtomicBool = AtomicBool::new(false);
/// Last known core status cached in Rust so lazy WebView recreates hydrate instantly.
static CACHED_STATUS: OnceLock<Mutex<Option<Status>>> = OnceLock::new();

/// True after the core reported protection on, until we stop it ourselves.
#[cfg(not(target_os = "macos"))]
static PROTECTION_SEEN: AtomicBool = AtomicBool::new(false);

/// Runs `stop` against a live core. A crashed core is back within seconds and
/// restores protection, so an unreachable one that was protecting is brought up
/// first; otherwise the request would be lost. macOS stops through the installed
/// binary, which needs no running core.
#[cfg(not(target_os = "macos"))]
fn stop_through_core<T>(
    was_protecting: &AtomicBool,
    reachable: impl FnOnce() -> bool,
    start: impl FnOnce() -> bool,
    stop: impl FnOnce() -> T,
) -> Option<T> {
    let live = reachable() || (was_protecting.load(Ordering::SeqCst) && start());
    let result = live.then(stop);
    was_protecting.store(false, Ordering::SeqCst);
    result
}

#[cfg(not(target_os = "macos"))]
fn stop_core_with<T>(stop: impl FnOnce() -> T) -> Option<T> {
    stop_through_core(
        &PROTECTION_SEEN,
        core_ipc::is_reachable,
        || service::start_installed().is_ok(),
        stop,
    )
}

pub(crate) fn cache_status(status: Option<Status>) {
    store_status(status);
    monitor::wake();
}

pub(crate) fn store_status(status: Option<Status>) {
    #[cfg(not(target_os = "macos"))]
    if status.as_ref().is_some_and(|s| s.protection) {
        PROTECTION_SEEN.store(true, Ordering::SeqCst);
    }
    let lock = CACHED_STATUS.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    *guard = status;
}

pub(crate) fn cached_status() -> Option<Status> {
    let lock = CACHED_STATUS.get_or_init(|| Mutex::new(None));
    lock.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub(crate) struct NativeDialogGuard;

impl Drop for NativeDialogGuard {
    fn drop(&mut self) {
        NATIVE_DIALOG_DEPTH.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) fn begin_native_dialog() -> NativeDialogGuard {
    NATIVE_DIALOG_DEPTH.fetch_add(1, Ordering::SeqCst);
    cancel_blur_hide();
    NativeDialogGuard
}

pub(crate) fn native_dialog_active() -> bool {
    NATIVE_DIALOG_DEPTH.load(Ordering::SeqCst) > 0
}

struct UiOpGuard {
    app: AppHandle,
}

impl Drop for UiOpGuard {
    fn drop(&mut self) {
        monitor::user_acted();
        if ACTIVE_UI_OPS.fetch_sub(1, Ordering::SeqCst) == 1 {
            schedule_post_op_idle(self.app.clone());
        }
    }
}

fn begin_ui_op(app: &AppHandle) -> UiOpGuard {
    ACTIVE_UI_OPS.fetch_add(1, Ordering::SeqCst);
    UiOpGuard { app: app.clone() }
}

pub(crate) fn active_ui_ops() -> usize {
    ACTIVE_UI_OPS.load(Ordering::SeqCst)
}

pub(crate) fn strip_windows_verbatim(path: &std::path::Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return std::path::PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return std::path::PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}
/// Started with --tray / --minimized; do not auto-show after first paint.
static START_HIDDEN: AtomicBool = AtomicBool::new(false);
/// WebView has finished its first document load (safe to uncloak).
static WEBVIEW_READY: AtomicBool = AtomicBool::new(false);
/// Cancels an in-flight show/hide fade when the other starts.
static MAIN_GEN: AtomicU64 = AtomicU64::new(0);
/// True while the hide fade is running (window still visible).
static DISMISSING: AtomicBool = AtomicBool::new(false);
/// Native tray menu labels: false = Turkish, true = English.
pub(crate) static TRAY_LOCALE_EN: AtomicBool = AtomicBool::new(false);
/// Disabled first line of the tray menu that names the current state.
#[cfg(not(target_os = "macos"))]
static TRAY_STATUS: Mutex<Option<MenuItem<tauri::Wry>>> = Mutex::new(None);

const TRAY_ID: &str = "main";
const REVEAL_MS: u64 = 160;
/// Wait this long after hiding to tray before destroying the WebView process
/// tree; short reopens resume quickly while longer tray idles release it.
const IDLE_DESTROY_DELAY: Duration = Duration::from_secs(25);

/// Fully transparent native fill so CSS `clip-path` can anti-alias the corners.
/// `SetWindowRgn` is a 1-bit mask and looks pixelated; do not bring it back.
const WINDOW_BG_CLEAR: tauri::window::Color = tauri::window::Color(0, 0, 0, 0);

async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("task join: {e}"))?
}

#[tauri::command]
async fn probe_bootstrap() -> BootstrapInfo {
    tauri::async_runtime::spawn_blocking(service::probe)
        .await
        .unwrap_or_else(|_| BootstrapInfo {
            state: service::BootstrapState::NeedsInstall,
            message: "Durum alınamadı".into(),
            core_path: None,
            service_installed: false,
            pipe_ok: false,
        })
}

fn main_window_hwnd(app: &AppHandle) -> Option<isize> {
    #[cfg(windows)]
    {
        app.get_webview_window("main")
            .and_then(|win| win.hwnd().ok().map(|h| h.0 as isize))
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitialSnapshot {
    cached_status: Option<Status>,
    autostart_on: bool,
    autoconnect_on: bool,
    notifications_on: bool,
    full_protection_on: bool,
    update_state: UpdateStateSnapshot,
    prefs_persisted: bool,
}

#[tauri::command]
fn get_initial_snapshot(app: AppHandle) -> InitialSnapshot {
    let prefs_persisted = app.state::<UiPrefsStore>().has_persisted_file(&app);
    InitialSnapshot {
        cached_status: cached_status(),
        autostart_on: autostart::pref_enabled(&app),
        autoconnect_on: autoconnect::pref_enabled(&app),
        notifications_on: app.state::<UiPrefsStore>().get(&app).notifications,
        full_protection_on: app.state::<UiPrefsStore>().get(&app).full_protection,
        update_state: app.state::<UpdateManager>().snapshot(),
        prefs_persisted,
    }
}

#[tauri::command]
async fn ensure_service(app: AppHandle) -> Result<BootstrapInfo, String> {
    let _op = begin_ui_op(&app);
    let parent_hwnd = main_window_hwnd(&app);
    let result = run_blocking(move || service::ensure_service(parent_hwnd)).await;
    if let Err(ref error) = result {
        diagnostics::record_error("setup", error);
    }
    result
}

#[tauri::command]
async fn get_status() -> Result<Status, String> {
    let result = run_blocking(|| {
        // Do not pre-ping (was doubling latency / freezes). status itself fails fast if down.
        match core_ipc::status() {
            Ok(s) => Ok(s),
            Err(e) if core_ipc::is_unreachable(&e) => {
                Err(format!("not_connected: Core servisine bağlanılamadı ({e})"))
            }
            Err(e) => Err(e),
        }
    })
    .await;
    match &result {
        Ok(s) => cache_status(Some(s.clone())),
        Err(error) if error.starts_with("not_connected:") => cache_status(None),
        Err(error) => diagnostics::record_error("status", error),
    }
    result
}

#[tauri::command]
async fn set_protection(app: AppHandle, enabled: bool) -> Result<Status, String> {
    if QUITTING.load(Ordering::SeqCst) {
        return Err("Uygulama kapanıyor".into());
    }
    let _op = begin_ui_op(&app);
    let config_dir = split_tunnel::config_dir(&app);
    let handle = app.clone();
    let result = run_blocking(move || {
        if QUITTING.load(Ordering::SeqCst) {
            return Err("Uygulama kapanıyor".into());
        }
        if enabled {
            service::start_installed()?;
            split_tunnel::sync_pending_in_dir(&config_dir)?;
            full_protection::sync(&handle);
            match core_ipc::start() {
                // The core restored protection itself after a crash.
                Err(e) if e.contains("already_running") => core_ipc::status(),
                result => result,
            }
        } else {
            autoconnect::cancel_pending();
            #[cfg(target_os = "macos")]
            {
                service::stop_for_update()?;
                Ok(core_ipc::Status::stopped())
            }
            #[cfg(not(target_os = "macos"))]
            {
                match stop_core_with(core_ipc::stop) {
                    // Nothing was running, or it had not come back up yet.
                    None => Ok(core_ipc::Status::stopped()),
                    Some(Err(e)) if e.contains("not_running") => Ok(core_ipc::Status::stopped()),
                    Some(result) => result,
                }
            }
        }
    })
    .await;
    match &result {
        Ok(s) => {
            cache_status(Some(s.clone()));
            if enabled {
                app_updates::trigger_silent_check_if_enabled(&app);
            }
        }
        Err(error) => diagnostics::record_error("protection", error),
    }
    result
}

#[tauri::command]
async fn restart_protection(app: AppHandle) -> Result<Status, String> {
    if QUITTING.load(Ordering::SeqCst) {
        return Err("Uygulama kapanıyor".into());
    }
    let _op = begin_ui_op(&app);
    let config_dir = split_tunnel::config_dir(&app);
    let handle = app.clone();
    let result = run_blocking(move || {
        if QUITTING.load(Ordering::SeqCst) {
            return Err("Uygulama kapanıyor".into());
        }
        service::start_installed()?;
        split_tunnel::sync_pending_in_dir(&config_dir)?;
        full_protection::sync(&handle);
        core_ipc::restart()
    })
    .await;
    match &result {
        Ok(s) => cache_status(Some(s.clone())),
        Err(error) => diagnostics::record_error("restart", error),
    }
    result
}

#[tauri::command]
async fn revert_network(app: AppHandle) -> Result<Status, String> {
    if QUITTING.load(Ordering::SeqCst) {
        return Err("Uygulama kapanıyor".into());
    }
    let _op = begin_ui_op(&app);
    autoconnect::cancel_pending();
    let parent_hwnd = main_window_hwnd(&app);
    let result = run_blocking(move || {
        if core_ipc::is_reachable() {
            match core_ipc::repair() {
                Ok(s) => return Ok(s),
                Err(e) if core_ipc::is_unknown_method(&e) => {
                    // Stale offveil-core (pre-repair). Tear it down so the
                    // next start can load the current binary.
                    let _ = core_ipc::stop();
                    let _ = core_ipc::shutdown();
                    std::thread::sleep(Duration::from_millis(600));
                }
                Err(e) => return Err(e),
            }
        }
        match service::start_installed() {
            Ok(()) => {}
            Err(e) if service::is_needs_install(&e) => {
                service::ensure_service(parent_hwnd)?;
            }
            Err(e) => return Err(e),
        }
        match core_ipc::repair() {
            Ok(s) => Ok(s),
            Err(e) if core_ipc::is_unknown_method(&e) => {
                // Still an old image: stop is the best live cleanup we have.
                match core_ipc::stop() {
                    Ok(s) => Ok(s),
                    Err(stop_err) if stop_err.contains("not_running") => {
                        Ok(core_ipc::Status::stopped())
                    }
                    Err(stop_err) => Err(stop_err),
                }
            }
            Err(e) => Err(e),
        }
    })
    .await;
    if let Ok(ref s) = result {
        cache_status(Some(s.clone()));
    }
    result
}

#[tauri::command]
async fn run_connection_test(app: AppHandle) -> Result<TestReport, String> {
    let _op = begin_ui_op(&app);
    run_blocking(|| {
        if !core_ipc::is_reachable() {
            return Err("not_connected: Core servisine bağlanılamadı".into());
        }
        core_ipc::test_connection(None)
    })
    .await
}

#[tauri::command]
async fn export_diagnostics(app: AppHandle) -> Result<Option<DiagnosticsBundle>, String> {
    let _op = begin_ui_op(&app);
    run_blocking(move || diagnostics::export(app)).await
}

#[tauri::command]
fn open_diag_folder(path: String) -> Result<(), String> {
    let p = std::path::PathBuf::from(&path);
    if let Ok(file) = p.canonicalize() {
        if diagnostics::is_exported(&file) {
            return open_folder(file.parent().ok_or("geçersiz destek dosyası yolu")?);
        }
    }
    let target = if p.is_file() {
        p.parent()
            .map(|x| x.to_path_buf())
            .ok_or_else(|| "geçersiz yol".to_string())?
    } else {
        p
    };
    let canon = target
        .canonicalize()
        .map_err(|e| format!("yol açılamadı: {e}"))?;
    if !path_under_diag_root(&canon) {
        return Err(diag_deny_msg().into());
    }
    open_folder(&canon)
}

fn diag_allow_root() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let mut root = std::path::PathBuf::from(
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()),
        );
        root.push("offveil");
        root
    }
    #[cfg(target_os = "macos")]
    {
        std::path::PathBuf::from("/Library/Application Support/offveil")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::path::PathBuf::from("/tmp/offveil")
    }
}

fn diag_deny_msg() -> &'static str {
    #[cfg(windows)]
    {
        r"yalnızca ProgramData\offveil altı açılır"
    }
    #[cfg(target_os = "macos")]
    {
        "yalnızca Application Support/offveil altı açılır"
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        "yalnızca offveil veri klasörü açılır"
    }
}

fn path_under_diag_root(canon: &std::path::Path) -> bool {
    let root = diag_allow_root();
    let root_canon = root.canonicalize().unwrap_or(root);
    if canon.starts_with(&root_canon) {
        return true;
    }
    if let Ok(extra) = std::env::var("OFFVEIL_DIAG_DIR") {
        let extra = std::path::PathBuf::from(extra);
        let extra = extra.canonicalize().unwrap_or(extra);
        if canon.starts_with(&extra) {
            return true;
        }
    }
    false
}

fn open_folder(path: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let display_path = strip_windows_verbatim(path);
        let explorer = std::env::var_os("SystemRoot")
            .map(|r| std::path::PathBuf::from(r).join("explorer.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from("explorer.exe"));
        std::process::Command::new(explorer)
            .arg(display_path)
            .spawn()
            .map_err(|e| format!("explorer: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(path)
            .spawn()
            .map_err(|e| format!("open: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = path;
        Err("klasör açma bu platformda yok".into())
    }
}

#[tauri::command]
async fn core_path() -> Option<String> {
    tauri::async_runtime::spawn_blocking(|| {
        service::resolve_core_path().map(|p| p.display().to_string())
    })
    .await
    .ok()
    .flatten()
}

pub(crate) async fn prepare_update_for_install() -> Result<(), String> {
    autoconnect::cancel_pending();
    #[cfg(target_os = "macos")]
    QUITTING.store(true, Ordering::SeqCst);
    let result = run_blocking(|| {
        #[cfg(target_os = "macos")]
        return service::stop_for_update();
        #[cfg(not(target_os = "macos"))]
        {
            stop_core_with(|| {
                if core_ipc::shutdown().is_err() {
                    let _ = core_ipc::stop();
                }
                std::thread::sleep(std::time::Duration::from_millis(600));
            });
            Ok(())
        }
    })
    .await;
    if let Err(ref error) = result {
        diagnostics::record_error("prepare_update", error);
    }
    result
}

pub(crate) fn cancel_update_after_error() {
    #[cfg(target_os = "macos")]
    QUITTING.store(false, Ordering::SeqCst);
}

pub(crate) fn finish_update_after_install(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    {
        QUITTING.store(true, Ordering::SeqCst);
        app.restart();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

fn wants_tray_start() -> bool {
    std::env::args().any(|a| a == "--tray" || a == "--minimized")
}

fn cancel_blur_hide() {
    BLUR_HIDE.store(false, Ordering::SeqCst);
}

/// Win32 popup menus (tray) stay light unless the process opts into dark mode.
fn set_win32_popup_mode(dark: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

        // uxtheme!SetPreferredAppMode: Default=0 AllowDark=1 ForceDark=2 ForceLight=3
        let mode: i32 = if dark { 2 } else { 3 };
        unsafe {
            let uxtheme = LoadLibraryA(c"uxtheme.dll".as_ptr().cast());
            if uxtheme.is_null() {
                return;
            }
            if let Some(set_mode) = GetProcAddress(uxtheme, 135usize as *const u8) {
                let set_mode: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(set_mode);
                let _ = set_mode(mode);
            }
            if let Some(flush) = GetProcAddress(uxtheme, 136usize as *const u8) {
                let flush: unsafe extern "system" fn() = std::mem::transmute(flush);
                flush();
            }
            if let Some(refresh) = GetProcAddress(uxtheme, 104usize as *const u8) {
                let refresh: unsafe extern "system" fn() = std::mem::transmute(refresh);
                refresh();
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = dark;
    }
}

fn set_dwm_cloaked(win: &tauri::WebviewWindow, cloaked: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_CLOAK};
        if let Ok(hwnd) = win.hwnd() {
            let value: i32 = i32::from(cloaked);
            unsafe {
                let _ = DwmSetWindowAttribute(
                    hwnd.0,
                    DWMWA_CLOAK as u32,
                    (&value as *const i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (win, cloaked);
    }
}

#[cfg(windows)]
mod panel_frame;

fn apply_native_chrome(win: &tauri::WebviewWindow) {
    // Do not call set_decorations() here: Tauri toggles the Win32 frame
    // asynchronously and flashes native chrome if the window is visible.
    let _ = win.set_shadow(false);
    let _ = win.set_skip_taskbar(true);
    let dark = win.theme().map(|t| t == Theme::Dark).unwrap_or(true);
    let _ = win.set_background_color(Some(WINDOW_BG_CLEAR));
    #[cfg(windows)]
    {
        use windows_sys::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMSBT_NONE, DWMWA_BORDER_COLOR, DWMWA_SYSTEMBACKDROP_TYPE,
            DWMWA_TRANSITIONS_FORCEDISABLED, DWMWA_USE_IMMERSIVE_DARK_MODE,
            DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND,
        };
        const DWMWA_COLOR_NONE: u32 = 0xFFFFFFFE;
        if let Ok(hwnd) = win.hwnd() {
            let handle = hwnd.0;
            let color = DWMWA_COLOR_NONE;
            let corner = DWMWCP_DONOTROUND;
            let immersive_dark: i32 = i32::from(dark);
            let no_transition: i32 = 1;
            let backdrop = DWMSBT_NONE;
            unsafe {
                panel_frame::ensure(handle);
                let _ = DwmSetWindowAttribute(
                    handle,
                    DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                    (&immersive_dark as *const i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    handle,
                    DWMWA_TRANSITIONS_FORCEDISABLED as u32,
                    (&no_transition as *const i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    handle,
                    DWMWA_BORDER_COLOR as u32,
                    (&color as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    handle,
                    DWMWA_SYSTEMBACKDROP_TYPE as u32,
                    (&backdrop as *const i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    handle,
                    DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                    (&corner as *const i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = dark;
    }
}

fn window_ready(_label: &str) -> bool {
    WEBVIEW_READY.load(Ordering::SeqCst)
}

fn bump_gen() -> u64 {
    MAIN_GEN.fetch_add(1, Ordering::SeqCst) + 1
}

fn current_gen() -> u64 {
    MAIN_GEN.load(Ordering::SeqCst)
}

#[tauri::command]
fn set_panel_idle(window: tauri::WebviewWindow, idle: bool) {
    let gen = current_gen();
    if !DISMISSING.load(Ordering::SeqCst)
        && window.is_visible().unwrap_or(false)
        && (!idle || (active_ui_ops() == 0 && !native_dialog_active()))
    {
        set_webview_memory_target(&window, idle, gen);
    }
}

/// Request lower inactive WebView2 memory usage when scripts must stay alive
/// (e.g. an in-flight IPC reply is still pending while hidden).
fn set_webview_memory_target(win: &tauri::WebviewWindow, low: bool, gen: u64) {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
        };
        use windows_core::Interface;

        let _ = win.with_webview(move |webview| {
            if current_gen() != gen {
                return;
            }
            unsafe {
                let Ok(core) = webview.controller().CoreWebView2() else {
                    return;
                };
                let Ok(core) = core.cast::<ICoreWebView2_19>() else {
                    return;
                };
                let target = if low {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
                } else {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
                };
                let _ = core.SetMemoryUsageTargetLevel(target);
            }
        });
    }
    #[cfg(not(windows))]
    let _ = (win, low, gen);
}

/// Suspend the hidden WebView2 renderer when no JS work is pending, or fall
/// back to LOW memory target if an IPC operation is still in-flight.
fn suspend_hidden_webview(win: &tauri::WebviewWindow, gen: u64) {
    if active_ui_ops() > 0 || native_dialog_active() {
        set_webview_memory_target(win, true, gen);
        return;
    }
    #[cfg(windows)]
    {
        use webview2_com::{
            Microsoft::Web::WebView2::Win32::{
                ICoreWebView2_19, ICoreWebView2_3, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
            },
            TrySuspendCompletedHandler,
        };
        use windows_core::Interface;

        let _ = win.with_webview(move |webview| {
            if current_gen() != gen || QUITTING.load(Ordering::SeqCst) {
                return;
            }
            unsafe {
                let controller = webview.controller();
                let _ = controller.SetIsVisible(false);
                let Ok(core) = controller.CoreWebView2() else {
                    return;
                };
                let Ok(core3) = core.cast::<ICoreWebView2_3>() else {
                    if let Ok(core19) = core.cast::<ICoreWebView2_19>() {
                        let _ = core19
                            .SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
                    }
                    return;
                };
                WEBVIEW_SUSPENDING.store(true, Ordering::SeqCst);
                let core3_cb = core3.clone();
                let controller_cb = controller.clone();
                let handler = TrySuspendCompletedHandler::create(Box::new(move |res, ok| {
                    WEBVIEW_SUSPENDING.store(false, Ordering::SeqCst);
                    let suspended = res.is_ok() && ok;
                    if current_gen() != gen {
                        if suspended {
                            let _ = core3_cb.Resume();
                            if !DISMISSING.load(Ordering::SeqCst)
                                && !QUITTING.load(Ordering::SeqCst)
                            {
                                let _ = controller_cb.SetIsVisible(true);
                            }
                        }
                    } else if !suspended {
                        if let Ok(core19) = core3_cb.cast::<ICoreWebView2_19>() {
                            let _ = core19.SetMemoryUsageTargetLevel(
                                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
                            );
                        }
                    }
                    Ok(())
                }));
                if core3.TrySuspend(&handler).is_err() {
                    WEBVIEW_SUSPENDING.store(false, Ordering::SeqCst);
                    if let Ok(core19) = core.cast::<ICoreWebView2_19>() {
                        let _ = core19
                            .SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
                    }
                }
            }
        });
    }
    #[cfg(not(windows))]
    let _ = (win, gen);
}

/// Wake a suspended WebView2 before showing or destroying it.
/// WebView2 `DestroyWindow` can hang if invoked while suspended.
fn resume_webview(win: &tauri::WebviewWindow, gen: u64, make_visible: bool) {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2_19, ICoreWebView2_3, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
        };
        use windows_core::{Interface, BOOL};

        let _ = win.with_webview(move |webview| {
            if make_visible && current_gen() != gen {
                return;
            }
            unsafe {
                let controller = webview.controller();
                if make_visible {
                    let _ = controller.SetIsVisible(true);
                }
                let Ok(core) = controller.CoreWebView2() else {
                    return;
                };
                if let Ok(core3) = core.cast::<ICoreWebView2_3>() {
                    let mut suspended = BOOL(0);
                    if core3.IsSuspended(&mut suspended).is_ok() && suspended.as_bool() {
                        let _ = core3.Resume();
                    }
                }
                if make_visible {
                    if let Ok(core19) = core.cast::<ICoreWebView2_19>() {
                        let _ = core19.SetMemoryUsageTargetLevel(
                            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
                        );
                    }
                }
            }
        });
    }
    #[cfg(not(windows))]
    let _ = (win, gen, make_visible);
}

fn schedule_idle_destroy(app: AppHandle, gen: u64, delay: Duration) {
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        let app_for_main = app.clone();
        let _ = app.run_on_main_thread(move || {
            if current_gen() != gen
                || QUITTING.load(Ordering::SeqCst)
                || DISMISSING.load(Ordering::SeqCst)
                || native_dialog_active()
                || active_ui_ops() > 0
                || app_for_main.state::<UpdateManager>().is_installing()
            {
                return;
            }
            if WEBVIEW_SUSPENDING.load(Ordering::SeqCst) {
                schedule_idle_destroy(app_for_main, gen, Duration::from_millis(500));
                return;
            }
            let Some(win) = app_for_main.get_webview_window("main") else {
                return;
            };
            if win.is_visible().unwrap_or(false) {
                return;
            }
            resume_webview(&win, gen, false);
            WEBVIEW_READY.store(false, Ordering::SeqCst);
            EVER_FOCUSED.store(false, Ordering::SeqCst);
            BLUR_HIDE.store(false, Ordering::SeqCst);
            DISMISSING.store(false, Ordering::SeqCst);
            WEBVIEW_SUSPENDING.store(false, Ordering::SeqCst);
            let _ = win.destroy();
        });
    });
}

fn schedule_post_op_idle(app: AppHandle) {
    std::thread::spawn(move || {
        // Give JS microtasks a moment to settle the completed command response.
        std::thread::sleep(Duration::from_secs(1));
        let app_for_main = app.clone();
        let _ = app.run_on_main_thread(move || {
            if QUITTING.load(Ordering::SeqCst)
                || DISMISSING.load(Ordering::SeqCst)
                || native_dialog_active()
                || active_ui_ops() > 0
            {
                return;
            }
            let Some(win) = app_for_main.get_webview_window("main") else {
                return;
            };
            if win.is_visible().unwrap_or(false) {
                return;
            }
            let gen = current_gen();
            suspend_hidden_webview(&win, gen);
            schedule_idle_destroy(app_for_main, gen, IDLE_DESTROY_DELAY);
        });
    });
}

fn create_main_window(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    if let Some(win) = app.get_webview_window("main") {
        return Some(win);
    }
    WEBVIEW_READY.store(false, Ordering::SeqCst);
    EVER_FOCUSED.store(false, Ordering::SeqCst);
    DISMISSING.store(false, Ordering::SeqCst);
    BLUR_HIDE.store(false, Ordering::SeqCst);
    WEBVIEW_SUSPENDING.store(false, Ordering::SeqCst);

    let dark = app
        .state::<UiPrefsStore>()
        .get(app)
        .dark_theme
        .unwrap_or(true);
    let win = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("offveil")
        .inner_size(420.0, 520.0)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .decorations(false)
        .transparent(true)
        .shadow(false)
        .skip_taskbar(true)
        .visible(false)
        .theme(Some(if dark { Theme::Dark } else { Theme::Light }))
        // Disables wry's Windows OLE IDropTarget registration, avoiding its
        // per-destroy COM reference leak when windows are lazily recreated.
        .disable_drag_drop_handler()
        .build()
        .ok()?;

    set_dwm_cloaked(&win, true);
    #[cfg(windows)]
    if let Ok(hwnd) = win.hwnd() {
        unsafe { panel_frame::install(hwnd.0) };
    }
    apply_native_chrome(&win);
    position_over_tray(&win);
    Some(win)
}

/// Freeze #root opacity without a transition (safe to call while cloaked/hidden).
fn page_set_hidden_now(win: &tauri::WebviewWindow, hidden: bool) {
    let js = if hidden {
        "document.documentElement.classList.add('window-no-anim','window-hidden')"
    } else {
        "document.documentElement.classList.remove('window-no-anim','window-hidden')"
    };
    let _ = win.eval(js);
}

/// CSS-fade the opaque #root. Does not use SetLayeredWindowAttributes, so
/// per-pixel corner transparency stays intact.
fn page_fade(win: &tauri::WebviewWindow, hide: bool) {
    let js = if hide {
        "document.documentElement.classList.remove('window-no-anim');\
         document.documentElement.classList.add('window-hidden')"
    } else {
        "document.documentElement.classList.remove('window-no-anim');\
         requestAnimationFrame(function(){\
           requestAnimationFrame(function(){\
             document.documentElement.classList.remove('window-hidden')\
           })\
         })"
    };
    let _ = win.eval(js);
}

fn finish_reveal(win: &tauri::WebviewWindow) {
    page_set_hidden_now(win, true);
    set_dwm_cloaked(win, false);
    page_fade(win, false);
}

fn reveal_webview(win: &tauri::WebviewWindow) {
    DISMISSING.store(false, Ordering::SeqCst);
    let gen = bump_gen();
    resume_webview(win, gen, true);
    let _ = win.app_handle().emit("window-revealing", ());
    set_dwm_cloaked(win, true);
    page_set_hidden_now(win, true);
    let _ = win.show();
    if win.is_minimized().unwrap_or(false) {
        let _ = win.unminimize();
    }
    // Leave DWM and the WebView background configured once at creation.
    #[cfg(windows)]
    if let Ok(hwnd) = win.hwnd() {
        unsafe { panel_frame::ensure(hwnd.0) };
    }
    let _ = win.set_focus();
    if window_ready(win.label()) {
        finish_reveal(win);
    }
}

fn dismiss_webview(window: &tauri::WebviewWindow) {
    let _ = window.app_handle().emit("window-dismissing", ());
    if QUITTING.load(Ordering::SeqCst) {
        DISMISSING.store(false, Ordering::SeqCst);
        let gen = bump_gen();
        resume_webview(window, gen, false);
        page_set_hidden_now(window, true);
        set_dwm_cloaked(window, true);
        let _ = window.hide();
        let _ = window.set_skip_taskbar(true);
        return;
    }
    DISMISSING.store(true, Ordering::SeqCst);
    let gen = bump_gen();
    page_fade(window, true);
    let app = window.app_handle().clone();
    let label = window.label().to_string();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(REVEAL_MS));
        let app_for_main = app.clone();
        let _ = app.run_on_main_thread(move || {
            if current_gen() != gen || QUITTING.load(Ordering::SeqCst) {
                return;
            }
            if let Some(window) = app_for_main.get_webview_window(&label) {
                page_set_hidden_now(&window, true);
                set_dwm_cloaked(&window, true);
                let _ = window.hide();
                #[cfg(windows)]
                if let Ok(hwnd) = window.hwnd() {
                    unsafe { panel_frame::ensure(hwnd.0) };
                }
                DISMISSING.store(false, Ordering::SeqCst);
                suspend_hidden_webview(&window, gen);
                schedule_idle_destroy(app_for_main, gen, IDLE_DESTROY_DELAY);
            }
        });
    });
}

fn hide_window_to_tray(window: &tauri::Window) {
    if let Some(win) = window.app_handle().get_webview_window(window.label()) {
        dismiss_webview(&win);
        return;
    }
    let _ = window.hide();
    let _ = window.set_skip_taskbar(true);
}

fn position_over_tray(win: &tauri::WebviewWindow) {
    let monitor = win
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| win.primary_monitor().ok().flatten());
    let Some(monitor) = monitor else {
        return;
    };
    let scale = monitor.scale_factor();
    let work = monitor.work_area();
    let outer = win.outer_size().unwrap_or_else(|_| {
        tauri::PhysicalSize::new((420.0 * scale) as u32, (520.0 * scale) as u32)
    });
    let margin = (12.0 * scale).round() as i32;
    let x = work.position.x + work.size.width as i32 - outer.width as i32 - margin;
    // Windows taskbar is typically bottom; macOS menu bar is top.
    #[cfg(target_os = "macos")]
    let y = work.position.y + margin;
    #[cfg(not(target_os = "macos"))]
    let y = work.position.y + work.size.height as i32 - outer.height as i32 - margin;
    let _ = win.set_position(PhysicalPosition::new(
        x.max(work.position.x),
        y.max(work.position.y),
    ));
}

pub(crate) fn show_main(app: &AppHandle) {
    START_HIDDEN.store(false, Ordering::SeqCst);
    cancel_blur_hide();
    if let Some(win) = app.get_webview_window("main") {
        position_over_tray(&win);
        reveal_webview(&win);
    } else {
        let _ = bump_gen();
        let _ = create_main_window(app);
    }
}

#[cfg(not(target_os = "macos"))]
fn toggle_main(app: &AppHandle) {
    cancel_blur_hide();
    if let Some(win) = app.get_webview_window("main") {
        let visible = win.is_visible().unwrap_or(false);
        if visible && !DISMISSING.load(Ordering::SeqCst) {
            dismiss_webview(&win);
        } else {
            show_main(app);
        }
    } else {
        show_main(app);
    }
}

#[cfg(not(target_os = "macos"))]
fn tray_labels(english: bool) -> (&'static str, &'static str) {
    if english {
        ("Show", "Quit")
    } else {
        ("Göster", "Çıkış")
    }
}

#[cfg(not(target_os = "macos"))]
fn build_tray_menu(app: &AppHandle, english: bool) -> tauri::Result<Menu<tauri::Wry>> {
    let (show, quit) = tray_labels(english);
    let status_i = MenuItem::with_id(app, "tray-status", monitor::label(), false, None::<&str>)?;
    *TRAY_STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(status_i.clone());
    let status_sep = PredefinedMenuItem::separator(app)?;
    let show_i = MenuItem::with_id(app, "tray-show", show, true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_i = MenuItem::with_id(app, "tray-quit", quit, true, None::<&str>)?;
    Menu::with_items(app, &[&status_i, &status_sep, &show_i, &sep, &quit_i])
}

/// Shows the current state in the tray. Runs on the main thread.
pub(crate) fn refresh_tray(app: &AppHandle, attention: bool) -> Result<(), String> {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        tray.set_tooltip(Some(monitor::tooltip()))
            .map_err(|e| format!("Failed to set tray tooltip: {e}"))?;
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(item) = &*TRAY_STATUS.lock().unwrap_or_else(|e| e.into_inner()) {
        item.set_text(monitor::label())
            .map_err(|e| format!("Failed to set tray status: {e}"))?;
    }
    tray_icon::set_attention(app, attention)
}

#[cfg(not(target_os = "macos"))]
fn apply_tray_locale(app: &AppHandle, english: bool) {
    let Ok(menu) = build_tray_menu(app, english) else {
        return;
    };
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_menu(Some(menu));
    }
}

fn schedule_blur_hide(app: AppHandle) {
    BLUR_HIDE.store(true, Ordering::SeqCst);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(180));
        let app_for_main = app.clone();
        let _ = app.run_on_main_thread(move || {
            if !BLUR_HIDE.swap(false, Ordering::SeqCst) {
                return;
            }
            if QUITTING.load(Ordering::SeqCst) || native_dialog_active() {
                return;
            }
            if let Some(win) = app_for_main.get_webview_window("main") {
                if !win.is_focused().unwrap_or(false) {
                    dismiss_webview(&win);
                }
            }
        });
    });
}

#[tauri::command]
fn hide_to_tray(app: AppHandle) {
    cancel_blur_hide();
    if let Some(win) = app.get_webview_window("main") {
        dismiss_webview(&win);
    }
}

#[tauri::command]
fn set_native_theme(app: AppHandle, dark: bool) {
    app.state::<UiPrefsStore>().update(&app, |p| {
        p.dark_theme = Some(dark);
    });
    set_win32_popup_mode(dark);
    app.set_theme(Some(if dark { Theme::Dark } else { Theme::Light }));
    if let Some(win) = app.get_webview_window("main") {
        apply_native_chrome(&win);
    }
}

#[tauri::command]
fn set_tray_locale(app: AppHandle, locale: String) {
    let english = locale.eq_ignore_ascii_case("en");
    app.state::<UiPrefsStore>().update(&app, |p| {
        p.locale = Some(if english { "en" } else { "tr" }.into());
    });
    if TRAY_LOCALE_EN.swap(english, Ordering::SeqCst) == english {
        return;
    }
    #[cfg(not(target_os = "macos"))]
    apply_tray_locale(&app, english);
    monitor::wake();
}

#[tauri::command]
fn notifications_set(app: AppHandle, enabled: bool) -> bool {
    app.state::<UiPrefsStore>()
        .update(&app, |p| p.notifications = enabled)
        .notifications
}

/// Applies to a running session before it returns.
#[tauri::command]
async fn full_protection_set(app: AppHandle, enabled: bool) -> Result<bool, String> {
    let _op = begin_ui_op(&app);
    run_blocking(move || full_protection::set(&app, enabled)).await
}

/// macOS keeps its own permission; the setting alone cannot override it.
#[tauri::command]
async fn notifications_blocked() -> bool {
    #[cfg(target_os = "macos")]
    return tauri::async_runtime::spawn_blocking(notify::blocked)
        .await
        .unwrap_or(false);
    #[cfg(not(target_os = "macos"))]
    false
}

/// Change the tray appearance: `"system"` or `"default"` (the green brand icon).
#[tauri::command]
fn set_app_icon(app: AppHandle, variant: String) -> Result<(), String> {
    app.state::<UiPrefsStore>().update(&app, |p| {
        p.app_icon = Some(variant.clone());
    });
    tray_icon::set_preference(&app, &variant)
}

#[tauri::command]
fn tray_quit(app: AppHandle) {
    quit_with_core(&app);
}

#[tauri::command]
fn autostart_is_enabled(app: AppHandle) -> bool {
    autostart::pref_enabled(&app)
}

#[tauri::command]
fn autostart_set(app: AppHandle, enabled: bool) -> Result<bool, String> {
    autostart::set_enabled(&app, enabled)
}

#[tauri::command]
async fn get_split_tunnel(app: AppHandle) -> Result<SplitTunnelConfig, String> {
    run_blocking(move || split_tunnel::get_config(&app)).await
}

#[tauri::command]
async fn set_split_tunnel(
    app: AppHandle,
    config: SplitTunnelConfig,
) -> Result<SplitTunnelConfig, String> {
    let _op = begin_ui_op(&app);
    run_blocking(move || split_tunnel::set_config(&app, config)).await
}

#[tauri::command]
async fn pick_split_tunnel_apps(app: AppHandle) -> Result<Vec<SplitTunnelApp>, String> {
    let _op = begin_ui_op(&app);
    run_blocking(move || split_tunnel::pick_apps(app)).await
}

#[tauri::command]
async fn list_running_apps() -> Result<Vec<SplitTunnelApp>, String> {
    run_blocking(split_tunnel::list_running_apps).await
}

#[tauri::command]
fn autoconnect_is_enabled(app: AppHandle) -> bool {
    autoconnect::pref_enabled(&app)
}

#[tauri::command]
fn autoconnect_set(app: AppHandle, enabled: bool) -> Result<bool, String> {
    autoconnect::set_enabled(&app, enabled)
}

fn stop_core_for_exit() {
    autoconnect::cancel_pending();
    #[cfg(target_os = "macos")]
    if let Err(error) = service::stop_for_update() {
        eprintln!("offveil quit: {error}");
    }
    #[cfg(not(target_os = "macos"))]
    stop_core_with(|| {
        let _ = core_ipc::shutdown();
        // Brief wait for the service manager to release the transport.
        std::thread::sleep(std::time::Duration::from_millis(400));
    });
}

/// Stop offveil-core (protection + demand-start service), then exit the UI.
/// Started by a notification left over from an earlier run, or by any web page
/// that uses the protocol. That opens the panel but must not turn protection on.
fn opened_by_link(mut args: impl Iterator<Item = String>) -> bool {
    args.any(|arg| arg.starts_with("offveil:"))
}

fn quit_with_core(app: &AppHandle) {
    if QUITTING.swap(true, Ordering::SeqCst) {
        return;
    }
    let hide_app = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(win) = hide_app.get_webview_window("main") {
            dismiss_webview(&win);
        }
    });
    let app = app.clone();
    std::thread::spawn(move || {
        stop_core_for_exit();
        app.exit(0);
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    set_win32_popup_mode(true);
    let start_hidden = wants_tray_start();
    START_HIDDEN.store(start_hidden, Ordering::SeqCst);

    let builder = tauri::Builder::default();
    // Must be registered first so secondary instances hand off args and exit
    // before initializing another tray icon, WebView, or autoconnect loop.
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
        if argv.iter().any(|a| a == "--tray" || a == "--minimized") {
            return;
        }
        let handle = app.clone();
        let _ = app.run_on_main_thread(move || {
            show_main(&handle);
        });
    }));

    builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            get_initial_snapshot,
            set_panel_idle,
            probe_bootstrap,
            ensure_service,
            get_status,
            set_protection,
            restart_protection,
            revert_network,
            run_connection_test,
            export_diagnostics,
            open_diag_folder,
            app_updates::update_get_state,
            app_updates::update_check,
            app_updates::update_start_download,
            app_updates::update_install,
            app_updates::update_cancel_install_after,
            app_updates::update_set_prefs,
            app_updates::update_sync_prefs,
            core_path,
            hide_to_tray,
            set_native_theme,
            set_tray_locale,
            set_app_icon,
            tray_quit,
            autostart_is_enabled,
            autostart_set,
            autoconnect_is_enabled,
            autoconnect_set,
            notifications_set,
            notifications_blocked,
            full_protection_set,
            get_split_tunnel,
            set_split_tunnel,
            pick_split_tunnel_apps,
            list_running_apps
        ])
        .setup(move |app| {
            let prefs_store = UiPrefsStore::default();
            let prefs = prefs_store.get(app.handle());
            let dark_theme = prefs.dark_theme.unwrap_or(true);
            set_win32_popup_mode(dark_theme);
            if let Some(ref loc) = prefs.locale {
                TRAY_LOCALE_EN.store(loc.eq_ignore_ascii_case("en"), Ordering::SeqCst);
            }
            if let Some(ref icon) = prefs.app_icon {
                tray_icon::init_preference(icon);
            }
            let update_prefs = UpdatePrefs {
                auto_check: prefs.auto_check_updates,
                auto_download: prefs.auto_download_updates,
            };
            app.manage(prefs_store);
            app.manage(UpdateManager::new(update_prefs));

            let tray = TrayIconBuilder::with_id(TRAY_ID)
                .tooltip(monitor::tooltip())
                .icon(tray_icon::image()?)
                .icon_as_template(tray_icon::is_template())
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        #[cfg(target_os = "macos")]
                        show_main(tray.app_handle());
                        #[cfg(not(target_os = "macos"))]
                        toggle_main(tray.app_handle());
                    }
                });

            // macOS has no tray menu: a click opens the application directly.
            // Do not attach one later when the frontend changes language either.
            #[cfg(not(target_os = "macos"))]
            let tray = tray
                .menu(&build_tray_menu(
                    app.handle(),
                    TRAY_LOCALE_EN.load(Ordering::SeqCst),
                )?)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "tray-show" => show_main(app),
                    "tray-quit" => quit_with_core(app),
                    _ => {}
                });

            let _ = tray.build(app)?;
            tray_icon::watch_system_theme(app.handle());
            monitor::spawn(app.handle());

            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }

            let autostart_app = app.handle().clone();
            std::thread::spawn(move || {
                autostart::sync_on_launch(&autostart_app);
            });
            if !opened_by_link(std::env::args()) {
                autoconnect::spawn(app.handle());
            }
            app_updates::spawn_startup_check(app.handle());

            app.set_theme(Some(if dark_theme {
                Theme::Dark
            } else {
                Theme::Light
            }));

            // When launched with --tray / --minimized, defer creating the WebView
            // until the user opens the tray panel.
            if !start_hidden {
                let _ = create_main_window(app.handle());
            }
            Ok(())
        })
        .on_page_load(|webview, payload| {
            if payload.event() != PageLoadEvent::Finished {
                return;
            }
            let label = webview.label().to_string();
            if label != "main" {
                return;
            }
            WEBVIEW_READY.store(true, Ordering::SeqCst);
            let app = webview.app_handle();
            if let Some(win) = app.get_webview_window(&label) {
                apply_native_chrome(&win);
                if win.is_visible().unwrap_or(false) {
                    finish_reveal(&win);
                } else if !START_HIDDEN.load(Ordering::SeqCst) {
                    show_main(app);
                }
            }
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                hide_window_to_tray(window);
            }
            WindowEvent::Destroyed => {
                if window.label() == "main" {
                    WEBVIEW_READY.store(false, Ordering::SeqCst);
                    EVER_FOCUSED.store(false, Ordering::SeqCst);
                    DISMISSING.store(false, Ordering::SeqCst);
                    BLUR_HIDE.store(false, Ordering::SeqCst);
                    WEBVIEW_SUSPENDING.store(false, Ordering::SeqCst);
                }
            }
            WindowEvent::Focused(false) => {
                if EVER_FOCUSED.load(Ordering::SeqCst)
                    && !QUITTING.load(Ordering::SeqCst)
                    && !native_dialog_active()
                {
                    schedule_blur_hide(window.app_handle().clone());
                }
            }
            WindowEvent::Focused(true) => {
                EVER_FOCUSED.store(true, Ordering::SeqCst);
                cancel_blur_hide();
            }
            WindowEvent::Resized(_) => {
                if !QUITTING.load(Ordering::SeqCst) && window.is_minimized().unwrap_or(false) {
                    let _ = window.unminimize();
                    hide_window_to_tray(window);
                }
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("error while building offveil UI")
        .run(|app, event| match event {
            RunEvent::ExitRequested { api, code, .. } => {
                // Tray hide and idle WebView disposal must not quit; only explicit quit exits.
                if code.is_none() {
                    api.prevent_exit();
                }
            }
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => {
                show_main(app);
            }
            RunEvent::Exit => {
                // Ensure Cmd+Q or OS-initiated termination never leaves offveil-core running.
                if !QUITTING.swap(true, Ordering::SeqCst) {
                    stop_core_for_exit();
                }
            }
            _ => {
                let _ = app;
            }
        });
}

#[cfg(test)]
mod tests {
    use super::{diag_allow_root, opened_by_link, path_under_diag_root, strip_windows_verbatim};
    use std::path::Path;

    #[test]
    fn only_a_link_launch_leaves_protection_alone() {
        let launch = |arg: &str| opened_by_link(["offveil.exe", arg].map(String::from).into_iter());
        assert!(launch("offveil:open"));
        assert!(!launch("--tray"));
        assert!(!launch(""));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn stop_reaches_a_core_that_is_restarting_after_a_crash() {
        use super::stop_through_core;
        use std::sync::atomic::{AtomicBool, Ordering};

        // (was protecting, reachable, can start) -> stop request delivered
        for (protecting, reachable, starts, delivered) in [
            (true, false, true, true),
            (true, false, false, false),
            (true, true, false, true),
            (false, true, false, true),
            // Never wake an idle service only to stop it, e.g. during an update.
            (false, false, true, false),
        ] {
            let seen = AtomicBool::new(protecting);
            let result = stop_through_core(&seen, || reachable, || starts, || ());
            assert_eq!(result.is_some(), delivered);
            assert!(!seen.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn diag_root_is_machine_data_dir() {
        let root = diag_allow_root();
        let s = root.to_string_lossy();
        assert!(s.contains("offveil"));
        #[cfg(windows)]
        assert!(s.contains("offveil"));
        #[cfg(target_os = "macos")]
        assert!(s.contains("Application Support"));
    }

    #[test]
    fn diag_allowlist_rejects_other_trees() {
        assert!(!path_under_diag_root(Path::new("/tmp")));
        assert!(!path_under_diag_root(Path::new(r"C:\Windows")));
    }

    #[cfg(windows)]
    #[test]
    fn strip_verbatim_removes_extended_prefixes() {
        assert_eq!(
            strip_windows_verbatim(Path::new(r"\\?\C:\Users\eray\Downloads")),
            Path::new(r"C:\Users\eray\Downloads")
        );
        assert_eq!(
            strip_windows_verbatim(Path::new(r"\\?\UNC\server\share\file.zip")),
            Path::new(r"\\server\share\file.zip")
        );
        assert_eq!(
            strip_windows_verbatim(Path::new(r"C:\ProgramData\offveil")),
            Path::new(r"C:\ProgramData\offveil")
        );
    }
}
