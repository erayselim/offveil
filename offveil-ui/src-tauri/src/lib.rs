mod app_updates;
mod autoconnect;
mod autostart;
mod command;
mod core_ipc;
mod diagnostics;
#[cfg(any(target_os = "macos", test))]
mod payload;
mod service;
mod split_tunnel;
mod tray_icon;

use core_ipc::{DiagnosticsBundle, SplitTunnelApp, SplitTunnelConfig, Status, TestReport};
use service::BootstrapInfo;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
#[cfg(not(target_os = "macos"))]
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::{
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::PageLoadEvent,
    AppHandle, Emitter, Manager, PhysicalPosition, RunEvent, Theme, WindowEvent,
};

/// True while we are intentionally quitting (stop core service first).
pub(crate) static QUITTING: AtomicBool = AtomicBool::new(false);
/// Cancel a pending click-outside hide (tray click races with blur).
static BLUR_HIDE: AtomicBool = AtomicBool::new(false);
/// Blur-to-tray only after the window has been focused once (avoids hiding on launch).
static EVER_FOCUSED: AtomicBool = AtomicBool::new(false);
static NATIVE_DIALOG_DEPTH: AtomicUsize = AtomicUsize::new(0);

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
static TRAY_LOCALE_EN: AtomicBool = AtomicBool::new(false);

const TRAY_ID: &str = "main";
const REVEAL_MS: u64 = 160;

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

#[tauri::command]
async fn ensure_service(app: AppHandle) -> Result<BootstrapInfo, String> {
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
    if let Err(ref error) = result {
        if !error.starts_with("not_connected:") {
            diagnostics::record_error("status", error);
        }
    }
    result
}

#[tauri::command]
async fn set_protection(app: AppHandle, enabled: bool) -> Result<Status, String> {
    if QUITTING.load(Ordering::SeqCst) {
        return Err("Uygulama kapanıyor".into());
    }
    let config_dir = split_tunnel::config_dir(&app);
    let result = run_blocking(move || {
        if QUITTING.load(Ordering::SeqCst) {
            return Err("Uygulama kapanıyor".into());
        }
        if enabled {
            service::start_installed()?;
            split_tunnel::sync_pending_in_dir(&config_dir)?;
            core_ipc::start()
        } else {
            autoconnect::cancel_pending();
            #[cfg(target_os = "macos")]
            {
                service::stop_for_update()?;
                Ok(core_ipc::Status::stopped())
            }
            #[cfg(not(target_os = "macos"))]
            {
                if !core_ipc::is_reachable() {
                    Ok(core_ipc::Status::stopped())
                } else {
                    core_ipc::stop()
                }
            }
        }
    })
    .await;
    if let Err(ref error) = result {
        diagnostics::record_error("protection", error);
    }
    result
}

#[tauri::command]
async fn restart_protection(app: AppHandle) -> Result<Status, String> {
    if QUITTING.load(Ordering::SeqCst) {
        return Err("Uygulama kapanıyor".into());
    }
    let config_dir = split_tunnel::config_dir(&app);
    let result = run_blocking(move || {
        if QUITTING.load(Ordering::SeqCst) {
            return Err("Uygulama kapanıyor".into());
        }
        service::start_installed()?;
        split_tunnel::sync_pending_in_dir(&config_dir)?;
        core_ipc::restart()
    })
    .await;
    if let Err(ref error) = result {
        diagnostics::record_error("restart", error);
    }
    result
}

#[tauri::command]
async fn revert_network(app: AppHandle) -> Result<Status, String> {
    if QUITTING.load(Ordering::SeqCst) {
        return Err("Uygulama kapanıyor".into());
    }
    autoconnect::cancel_pending();
    let parent_hwnd = main_window_hwnd(&app);
    run_blocking(move || {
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
                // Still an old image — stop is the best live cleanup we have.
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
    .await
}

#[tauri::command]
async fn run_connection_test() -> Result<TestReport, String> {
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

#[tauri::command]
async fn prepare_update() -> Result<(), String> {
    autoconnect::cancel_pending();
    #[cfg(target_os = "macos")]
    QUITTING.store(true, Ordering::SeqCst);
    let result = run_blocking(|| {
        #[cfg(target_os = "macos")]
        return service::stop_for_update();
        #[cfg(not(target_os = "macos"))]
        {
            if core_ipc::is_reachable() {
                if core_ipc::shutdown().is_err() {
                    let _ = core_ipc::stop();
                }
                std::thread::sleep(std::time::Duration::from_millis(600));
            }
            Ok(())
        }
    })
    .await;
    if let Err(ref error) = result {
        diagnostics::record_error("prepare_update", error);
    }
    result
}

#[tauri::command]
fn cancel_update() {
    #[cfg(target_os = "macos")]
    QUITTING.store(false, Ordering::SeqCst);
}

#[tauri::command]
fn finish_update(app: AppHandle) {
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
            DwmSetWindowAttribute, DWMNCRP_DISABLED, DWMSBT_NONE, DWMWA_BORDER_COLOR,
            DWMWA_CAPTION_COLOR, DWMWA_NCRENDERING_POLICY, DWMWA_SYSTEMBACKDROP_TYPE,
            DWMWA_TRANSITIONS_FORCEDISABLED, DWMWA_USE_IMMERSIVE_DARK_MODE,
            DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowLongPtrW, SetWindowLongPtrW, SetWindowPos, GWL_EXSTYLE, GWL_STYLE,
            SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, WS_BORDER,
            WS_CAPTION, WS_DLGFRAME, WS_EX_CLIENTEDGE, WS_EX_DLGMODALFRAME, WS_EX_STATICEDGE,
            WS_EX_TOOLWINDOW, WS_EX_WINDOWEDGE, WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_POPUP,
            WS_SYSMENU, WS_THICKFRAME,
        };
        const DWMWA_COLOR_NONE: u32 = 0xFFFFFFFE;
        if let Ok(hwnd) = win.hwnd() {
            let handle = hwnd.0;
            let color = DWMWA_COLOR_NONE;
            let corner = DWMWCP_DONOTROUND;
            let immersive_dark: i32 = i32::from(dark);
            let no_transition: i32 = 1;
            let backdrop = DWMSBT_NONE;
            let no_nc = DWMNCRP_DISABLED;
            unsafe {
                let style = GetWindowLongPtrW(handle, GWL_STYLE);
                let _ = SetWindowLongPtrW(
                    handle,
                    GWL_STYLE,
                    (style
                        & !(WS_CAPTION as isize
                            | WS_BORDER as isize
                            | WS_THICKFRAME as isize
                            | WS_DLGFRAME as isize
                            | WS_SYSMENU as isize
                            | WS_MINIMIZEBOX as isize
                            | WS_MAXIMIZEBOX as isize))
                        | WS_POPUP as isize,
                );
                // Keep WS_EX_NOREDIRECTIONBITMAP — WebView2 needs it for
                // per-pixel transparency so CSS-rounded corners can show through.
                let ex = GetWindowLongPtrW(handle, GWL_EXSTYLE);
                let _ = SetWindowLongPtrW(
                    handle,
                    GWL_EXSTYLE,
                    (ex & !(WS_EX_CLIENTEDGE as isize
                        | WS_EX_WINDOWEDGE as isize
                        | WS_EX_DLGMODALFRAME as isize
                        | WS_EX_STATICEDGE as isize))
                        | WS_EX_TOOLWINDOW as isize,
                );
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
                    DWMWA_CAPTION_COLOR as u32,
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
                let _ = DwmSetWindowAttribute(
                    handle,
                    DWMWA_NCRENDERING_POLICY as u32,
                    (&no_nc as *const i32).cast(),
                    std::mem::size_of::<i32>() as u32,
                );
                let _ = SetWindowPos(
                    handle,
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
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

/// Request lower inactive WebView2 memory usage without suspending scripts or
/// discarding the page (updates and in-flight IPC must keep running).
fn set_webview_memory_target(win: &tauri::WebviewWindow, hidden: bool, gen: u64) {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
        };
        use windows_core::Interface;

        // COM access runs on the WebView's thread. A delayed hide callback must
        // not lower the memory target after a newer tray click has revealed it.
        let _ = win.with_webview(move |webview| {
            if current_gen() != gen {
                return;
            }
            // Older runtimes can lack this interface; memory tuning must never
            // prevent showing the window or interrupt background operations.
            unsafe {
                let Ok(core) = webview.controller().CoreWebView2() else {
                    return;
                };
                let Ok(core) = core.cast::<ICoreWebView2_19>() else {
                    return;
                };
                let target = if hidden {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
                } else {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
                };
                let _ = core.SetMemoryUsageTargetLevel(target);
            }
        });
    }
    #[cfg(not(windows))]
    let _ = (win, hidden, gen);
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
    set_webview_memory_target(win, false, gen);
    let _ = win.app_handle().emit("window-revealing", ());
    set_dwm_cloaked(win, true);
    page_set_hidden_now(win, true);
    let _ = win.set_skip_taskbar(true);
    let _ = win.show();
    let _ = win.unminimize();
    // show() can drop DWM cloak / restore a caption; hide that before uncloak.
    set_dwm_cloaked(win, true);
    apply_native_chrome(win);
    let _ = win.set_focus();
    if window_ready(win.label()) {
        finish_reveal(win);
    }
}

fn dismiss_webview(window: &tauri::WebviewWindow) {
    let _ = window.app_handle().emit("window-dismissing", ());
    apply_native_chrome(window);
    if QUITTING.load(Ordering::SeqCst) {
        DISMISSING.store(false, Ordering::SeqCst);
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
                apply_native_chrome(&window);
                let _ = window.set_skip_taskbar(true);
                DISMISSING.store(false, Ordering::SeqCst);
                set_webview_memory_target(&window, true, gen);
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

fn show_main(app: &AppHandle) {
    START_HIDDEN.store(false, Ordering::SeqCst);
    cancel_blur_hide();
    if let Some(win) = app.get_webview_window("main") {
        position_over_tray(&win);
        reveal_webview(&win);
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
    let show_i = MenuItem::with_id(app, "tray-show", show, true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_i = MenuItem::with_id(app, "tray-quit", quit, true, None::<&str>)?;
    Menu::with_items(app, &[&show_i, &sep, &quit_i])
}

#[cfg(not(target_os = "macos"))]
fn apply_tray_locale(app: &AppHandle, english: bool) {
    TRAY_LOCALE_EN.store(english, Ordering::SeqCst);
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
    set_win32_popup_mode(dark);
    app.set_theme(Some(if dark { Theme::Dark } else { Theme::Light }));
    if let Some(win) = app.get_webview_window("main") {
        apply_native_chrome(&win);
    }
}

#[tauri::command]
fn set_tray_locale(_app: AppHandle, locale: String) {
    let english = locale.eq_ignore_ascii_case("en");
    if TRAY_LOCALE_EN.load(Ordering::SeqCst) == english {
        return;
    }
    #[cfg(not(target_os = "macos"))]
    apply_tray_locale(&_app, english);
}

/// Change the tray appearance: `"system"` or `"default"` (the green brand icon).
#[tauri::command]
fn set_app_icon(app: AppHandle, variant: String) -> Result<(), String> {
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
    run_blocking(move || split_tunnel::set_config(&app, config)).await
}

#[tauri::command]
async fn pick_split_tunnel_apps(app: AppHandle) -> Result<Vec<SplitTunnelApp>, String> {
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
    if core_ipc::is_reachable() {
        let _ = core_ipc::shutdown();
        // Brief wait for the service manager to release the transport.
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
}

/// Stop offveil-core (protection + demand-start service), then exit the UI.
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
            probe_bootstrap,
            ensure_service,
            get_status,
            set_protection,
            restart_protection,
            revert_network,
            run_connection_test,
            export_diagnostics,
            open_diag_folder,
            prepare_update,
            finish_update,
            cancel_update,
            app_updates::check_app_update,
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
            get_split_tunnel,
            set_split_tunnel,
            pick_split_tunnel_apps,
            list_running_apps
        ])
        .setup(move |app| {
            let tray = TrayIconBuilder::with_id(TRAY_ID)
                .tooltip("offveil")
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

            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }

            let autostart_app = app.handle().clone();
            std::thread::spawn(move || {
                autostart::sync_on_launch(&autostart_app);
            });
            autoconnect::spawn(app.handle());

            if let Some(win) = app.get_webview_window("main") {
                set_dwm_cloaked(&win, true);
                apply_native_chrome(&win);
                let _ = win.set_skip_taskbar(true);
                if start_hidden {
                    dismiss_webview(&win);
                } else {
                    position_over_tray(&win);
                }
            }
            app.set_theme(Some(Theme::Dark));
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
                } else if label == "main" && !START_HIDDEN.load(Ordering::SeqCst) {
                    show_main(app);
                } else {
                    // --tray also starts a WebView. Apply the target after its
                    // initial page load, even if the hide fade finished first.
                    set_webview_memory_target(&win, true, current_gen());
                }
            }
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                hide_window_to_tray(window);
            }
            WindowEvent::Focused(false) => {
                if let Some(win) = window.app_handle().get_webview_window(window.label()) {
                    apply_native_chrome(&win);
                }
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
                // Tray hide must not quit; only explicit quit (code Some) exits.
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
    use super::{diag_allow_root, path_under_diag_root, strip_windows_verbatim};
    use std::path::Path;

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
