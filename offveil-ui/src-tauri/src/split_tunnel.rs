//! Per-app split-tunnel bridge: local offline cache, core synchronization,
//! native app picker (.exe/.lnk on Windows, .app on macOS), and visible
//! running-application enumeration.

use crate::core_ipc::{self, SplitTunnelApp, SplitTunnelConfig};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;

const CACHE_FILE: &str = "split-tunnel.json";
const PENDING_MARKER: &str = "split-tunnel.pending";
const CURRENT_VERSION: u32 = 1;
const MAX_APPS: usize = 256;
const MAX_NAME_BYTES: usize = 256;
const MAX_PATH_BYTES: usize = 4096;

static CACHE_LOCK: Mutex<()> = Mutex::new(());

pub fn default_config() -> SplitTunnelConfig {
    SplitTunnelConfig {
        version: CURRENT_VERSION,
        mode: "all".into(),
        apps: Vec::new(),
    }
}

pub fn config_dir(app: &AppHandle) -> PathBuf {
    app.path()
        .app_config_dir()
        .unwrap_or_else(|_| fallback_config_dir())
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

fn cache_path(dir: &Path) -> PathBuf {
    dir.join(CACHE_FILE)
}

fn pending_path(dir: &Path) -> PathBuf {
    dir.join(PENDING_MARKER)
}

fn is_offline_err(err: &str) -> bool {
    core_ipc::is_unreachable(err) || core_ipc::is_unknown_method(err)
}

pub fn get_config(app: &AppHandle) -> Result<SplitTunnelConfig, String> {
    let dir = config_dir(app);
    get_config_in(&dir, core_ipc::split_tunnel_get, core_ipc::split_tunnel_set)
}

pub fn set_config(app: &AppHandle, cfg: SplitTunnelConfig) -> Result<SplitTunnelConfig, String> {
    let dir = config_dir(app);
    set_config_in(&dir, cfg, core_ipc::split_tunnel_set)
}

/// Push offline split-tunnel changes to core when a pending marker exists.
/// Safe to call right before `core_ipc::start()` or from `autoconnect`.
pub fn sync_pending_in_dir(dir: &Path) -> Result<(), String> {
    sync_pending_with(dir, core_ipc::split_tunnel_set).map(|_| ())
}

fn get_config_in<FG, FS>(dir: &Path, get_fn: FG, set_fn: FS) -> Result<SplitTunnelConfig, String>
where
    FG: FnOnce() -> Result<SplitTunnelConfig, String>,
    FS: FnOnce(&SplitTunnelConfig) -> Result<SplitTunnelConfig, String>,
{
    let _guard = CACHE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if pending_path(dir).is_file() {
        if let Some(local) = load_cache_unlocked(dir) {
            match set_fn(&local) {
                Ok(applied) => {
                    let _ = save_cache_unlocked(dir, &applied, false);
                    return Ok(applied);
                }
                Err(e) if is_offline_err(&e) => return Ok(local),
                Err(e) => return Err(e),
            }
        }
        let _ = std::fs::remove_file(pending_path(dir));
    }

    match get_fn() {
        Ok(remote) => {
            let _ = save_cache_unlocked(dir, &remote, false);
            Ok(remote)
        }
        Err(e) if is_offline_err(&e) => Ok(load_cache_unlocked(dir).unwrap_or_else(default_config)),
        Err(e) => Err(e),
    }
}

fn set_config_in<FS>(
    dir: &Path,
    cfg: SplitTunnelConfig,
    set_fn: FS,
) -> Result<SplitTunnelConfig, String>
where
    FS: FnOnce(&SplitTunnelConfig) -> Result<SplitTunnelConfig, String>,
{
    let normalized = normalize_config(cfg)?;
    let _guard = CACHE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    match set_fn(&normalized) {
        Ok(applied) => {
            save_cache_unlocked(dir, &applied, false)?;
            Ok(applied)
        }
        Err(e) if is_offline_err(&e) => {
            save_cache_unlocked(dir, &normalized, true)?;
            Ok(normalized)
        }
        Err(e) => Err(e),
    }
}

fn sync_pending_with<FS>(dir: &Path, set_fn: FS) -> Result<bool, String>
where
    FS: FnOnce(&SplitTunnelConfig) -> Result<SplitTunnelConfig, String>,
{
    let _guard = CACHE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if !pending_path(dir).is_file() {
        return Ok(false);
    }
    let Some(local) = load_cache_unlocked(dir) else {
        let _ = std::fs::remove_file(pending_path(dir));
        return Ok(false);
    };
    let applied = set_fn(&local)?;
    save_cache_unlocked(dir, &applied, false)?;
    Ok(true)
}

fn load_cache_unlocked(dir: &Path) -> Option<SplitTunnelConfig> {
    let raw = std::fs::read(cache_path(dir)).ok()?;
    let parsed: SplitTunnelConfig = serde_json::from_slice(&raw).ok()?;
    normalize_config(parsed).ok()
}

fn save_cache_unlocked(dir: &Path, cfg: &SplitTunnelConfig, pending: bool) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("split tunnel cache dir: {e}"))?;
    let mut data = serde_json::to_vec_pretty(cfg).map_err(|e| format!("split tunnel json: {e}"))?;
    data.push(b'\n');

    let target = cache_path(dir);
    let tmp = dir.join(format!("{CACHE_FILE}.{}.tmp", uuid::Uuid::new_v4()));
    std::fs::write(&tmp, &data).map_err(|e| format!("split tunnel cache write: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("split tunnel cache rename: {e}"));
    }

    let marker = pending_path(dir);
    if pending {
        std::fs::write(&marker, b"1").map_err(|e| format!("split tunnel pending marker: {e}"))?;
    } else if marker.is_file() {
        let _ = std::fs::remove_file(&marker);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Validation & normalization
// ---------------------------------------------------------------------------

pub fn normalize_config(cfg: SplitTunnelConfig) -> Result<SplitTunnelConfig, String> {
    normalize_config_for_os(cfg, cfg!(windows))
}

fn normalize_config_for_os(
    cfg: SplitTunnelConfig,
    is_windows: bool,
) -> Result<SplitTunnelConfig, String> {
    if !matches!(cfg.mode.as_str(), "all" | "inclusive" | "exclusive") {
        return Err("invalid split_tunnel mode".into());
    }
    if cfg.apps.len() > MAX_APPS {
        return Err(format!("too many applications (max {MAX_APPS})"));
    }

    let mut out = Vec::with_capacity(cfg.apps.len());
    let mut seen = HashSet::with_capacity(cfg.apps.len());

    for (idx, app) in cfg.apps.into_iter().enumerate() {
        let cleaned =
            clean_path_for_os(&app.path, is_windows).map_err(|e| format!("apps[{idx}]: {e}"))?;
        let name = normalize_name(&app.name, &cleaned, is_windows)
            .map_err(|e| format!("apps[{idx}]: {e}"))?;
        let key = canonical_key(&cleaned, is_windows);
        if !seen.insert(key) {
            continue;
        }
        out.push(SplitTunnelApp {
            id: app.id,
            name,
            path: cleaned,
            match_scope: app.match_scope,
        });
    }

    Ok(SplitTunnelConfig {
        version: CURRENT_VERSION,
        mode: cfg.mode,
        apps: out,
    })
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
}

fn normalize_name(raw_name: &str, cleaned_path: &str, is_windows: bool) -> Result<String, String> {
    if has_control_chars(raw_name) || raw_name.len() > MAX_NAME_BYTES {
        return Err("invalid application name".into());
    }
    let trimmed = raw_name.trim();
    if !trimmed.is_empty() {
        return Ok(trimmed.to_string());
    }
    Ok(default_name_for_path(cleaned_path, is_windows))
}

fn canonical_key(cleaned_path: &str, is_windows: bool) -> String {
    if is_windows {
        cleaned_path.to_ascii_lowercase()
    } else {
        cleaned_path.to_string()
    }
}

fn clean_path_for_os(raw: &str, is_windows: bool) -> Result<String, String> {
    if has_control_chars(raw) || raw.len() > MAX_PATH_BYTES {
        return Err("invalid application path".into());
    }
    if is_windows {
        clean_windows_path(raw)
    } else {
        clean_posix_path(raw)
    }
}

fn clean_windows_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid application path".into());
    }
    let replaced = trimmed.replace('/', "\\");
    let stripped = if replaced.len() >= 8 && replaced[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
        format!(r"\\{}", &replaced[8..])
    } else if let Some(rest) = replaced.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        replaced
    };

    let bytes = stripped.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let segs = clean_segments(stripped[3..].split('\\'));
        if segs.is_empty() {
            return Err("invalid application path".into());
        }
        return Ok(format!(r"{drive}:\{}", segs.join(r"\")));
    }

    if let Some(rest) = stripped.strip_prefix(r"\\") {
        if !rest.starts_with('\\') {
            let parts: Vec<&str> = rest.split('\\').collect();
            if parts.len() >= 3 {
                let server = parts[0];
                let share = parts[1];
                if !server.is_empty()
                    && !share.is_empty()
                    && server != "."
                    && server != ".."
                    && share != "."
                    && share != ".."
                {
                    let segs = clean_segments(parts[2..].iter().copied());
                    if !segs.is_empty() {
                        return Ok(format!(r"\\{server}\{share}\{}", segs.join(r"\")));
                    }
                }
            }
        }
    }

    Err("invalid application path".into())
}

fn clean_posix_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err("invalid application path".into());
    }
    let segs = clean_segments(trimmed[1..].split('/'));
    if segs.is_empty() {
        return Err("invalid application path".into());
    }
    Ok(format!("/{}", segs.join("/")))
}

fn clean_segments<'a>(parts: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut stack = Vec::new();
    for seg in parts {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack
}

fn default_name_for_path(cleaned_path: &str, is_windows: bool) -> String {
    if is_windows {
        let base = cleaned_path.rsplit('\\').next().unwrap_or(cleaned_path);
        if base.len() > 4 && base[base.len() - 4..].eq_ignore_ascii_case(".exe") {
            return base[..base.len() - 4].to_string();
        }
        return base.to_string();
    }
    if let Some(bundle) = find_macos_app_bundle(cleaned_path) {
        let base = bundle.rsplit('/').next().unwrap_or(&bundle);
        if base.len() > 4 && base[base.len() - 4..].eq_ignore_ascii_case(".app") {
            return base[..base.len() - 4].to_string();
        }
        return base.to_string();
    }
    cleaned_path
        .rsplit('/')
        .next()
        .unwrap_or(cleaned_path)
        .to_string()
}

fn find_macos_app_bundle(cleaned_path: &str) -> Option<String> {
    if !cleaned_path.starts_with('/') || cleaned_path == "/" {
        return None;
    }
    let segs: Vec<&str> = cleaned_path[1..].split('/').collect();
    for (idx, seg) in segs.iter().enumerate() {
        if seg.len() > 4 && seg[seg.len() - 4..].eq_ignore_ascii_case(".app") {
            return Some(format!("/{}", segs[..=idx].join("/")));
        }
    }
    None
}

fn is_offveil_binary(cleaned_path: &str, is_windows: bool) -> bool {
    let base = if is_windows {
        cleaned_path.rsplit('\\').next().unwrap_or(cleaned_path)
    } else if let Some(bundle) = find_macos_app_bundle(cleaned_path) {
        let b = bundle.rsplit('/').next().unwrap_or(&bundle);
        return b.eq_ignore_ascii_case("offveil.app");
    } else {
        cleaned_path.rsplit('/').next().unwrap_or(cleaned_path)
    };
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(stem, "offveil" | "offveil-core" | "sing-box" | "ciadpi")
}

// ---------------------------------------------------------------------------
// File picker
// ---------------------------------------------------------------------------

pub fn pick_apps(app: AppHandle) -> Result<Vec<SplitTunnelApp>, String> {
    let _guard = crate::begin_native_dialog();

    let mut dialog = app.dialog().file();
    #[cfg(windows)]
    {
        dialog = dialog.add_filter("Applications", &["exe", "lnk"]);
    }
    #[cfg(target_os = "macos")]
    {
        dialog = dialog
            .add_filter("Applications", &["app"])
            .set_directory("/Applications");
    }
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }

    let Some(picked) = dialog.blocking_pick_files() else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for file in picked {
        let Ok(path) = file.into_path() else {
            continue;
        };
        if let Some(entry) = resolve_picked_path(&path) {
            let key = canonical_key(&entry.path, cfg!(windows));
            if seen.insert(key) {
                out.push(entry);
            }
        }
    }
    Ok(out)
}

fn resolve_picked_path(path: &Path) -> Option<SplitTunnelApp> {
    #[cfg(windows)]
    {
        let resolved = if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
        {
            resolve_windows_shortcut(path)?
        } else {
            path.to_string_lossy().into_owned()
        };
        // Normalize short names and junctions once, when the user picks the file.
        let canonical = std::fs::canonicalize(&resolved).ok();
        let cleaned = clean_windows_path(
            canonical
                .as_deref()
                .and_then(Path::to_str)
                .unwrap_or(&resolved),
        )
        .ok()?;
        if is_offveil_binary(&cleaned, true) {
            return None;
        }
        let name =
            read_pe_app_name(&cleaned).unwrap_or_else(|| default_name_for_path(&cleaned, true));
        Some(SplitTunnelApp {
            id: String::new(),
            name,
            path: cleaned,
            match_scope: None,
        })
    }
    #[cfg(target_os = "macos")]
    {
        let raw = path.to_string_lossy().into_owned();
        let cleaned = clean_posix_path(&raw).ok()?;
        let normalized = find_macos_app_bundle(&cleaned).unwrap_or(cleaned);
        if is_offveil_binary(&normalized, false) {
            return None;
        }
        let name = read_macos_bundle_name(Path::new(&normalized))
            .unwrap_or_else(|| default_name_for_path(&normalized, false));
        Some(SplitTunnelApp {
            id: String::new(),
            name,
            path: normalized,
            match_scope: None,
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let raw = path.to_string_lossy().into_owned();
        let cleaned = clean_posix_path(&raw).ok()?;
        if is_offveil_binary(&cleaned, false) {
            return None;
        }
        let name = default_name_for_path(&cleaned, false);
        Some(SplitTunnelApp {
            id: String::new(),
            name,
            path: cleaned,
            match_scope: None,
        })
    }
}

// ---------------------------------------------------------------------------
// Running applications
// ---------------------------------------------------------------------------

pub fn list_running_apps() -> Result<Vec<SplitTunnelApp>, String> {
    #[cfg(windows)]
    {
        list_running_apps_windows()
    }
    #[cfg(target_os = "macos")]
    {
        list_running_apps_macos()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(Vec::new())
    }
}

#[cfg(any(windows, test))]
fn is_windows_system_app(cleaned_path: &str) -> bool {
    if is_offveil_binary(cleaned_path, true) {
        return true;
    }
    let lower = cleaned_path.to_ascii_lowercase();
    let base = lower.rsplit('\\').next().unwrap_or(&lower);
    if matches!(
        base,
        "explorer.exe"
            | "applicationframehost.exe"
            | "shellexperiencehost.exe"
            | "startmenuexperiencehost.exe"
            | "searchhost.exe"
            | "searchapp.exe"
            | "textinputhost.exe"
            | "lockapp.exe"
            | "systemsettings.exe"
            | "runtimebroker.exe"
            | "taskmgr.exe"
            | "conhost.exe"
            | "svchost.exe"
            | "dwm.exe"
            | "csrss.exe"
            | "winlogon.exe"
            | "sihost.exe"
            | "ctfmon.exe"
            | "widgets.exe"
            | "phoneexperiencehost.exe"
    ) {
        return true;
    }
    if lower.len() >= 3 && lower.as_bytes()[1] == b':' && lower.as_bytes()[2] == b'\\' {
        let rest = &lower[3..];
        if rest.starts_with("windows\\system32\\")
            || rest.starts_with("windows\\syswow64\\")
            || rest.starts_with("windows\\systemapps\\")
            || rest.starts_with("windows\\immersivecontrolpanel\\")
            || rest.starts_with("windows\\winsxs\\")
        {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn list_running_apps_windows() -> Result<Vec<SplitTunnelApp>, String> {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM};
    use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowLongW, GetWindowTextLengthW, GetWindowThreadProcessId,
        IsWindowVisible, GWL_EXSTYLE, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW,
    };

    struct EnumState {
        self_pid: u32,
        pids: HashSet<u32>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (ex_style & WS_EX_TOOLWINDOW) != 0 && (ex_style & WS_EX_APPWINDOW) == 0 {
            return 1;
        }
        if GetWindowTextLengthW(hwnd) <= 0 {
            return 1;
        }
        let mut cloaked: u32 = 0;
        let hr = DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as u32,
            (&mut cloaked as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        if hr == 0 && cloaked != 0 {
            return 1;
        }

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 {
            let state = &mut *(lparam as *mut EnumState);
            if pid != state.self_pid {
                state.pids.insert(pid);
            }
        }
        1
    }

    let mut state = EnumState {
        self_pid: std::process::id(),
        pids: HashSet::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), (&mut state as *mut EnumState) as LPARAM);
    }

    let mut by_key: HashMap<String, SplitTunnelApp> = HashMap::new();
    for pid in state.pids {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            continue;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 || len == 0 {
            continue;
        }
        let raw_path = String::from_utf16_lossy(&buf[..len as usize]);
        let Ok(cleaned) = clean_windows_path(&raw_path) else {
            continue;
        };
        if is_windows_system_app(&cleaned) {
            continue;
        }
        let key = canonical_key(&cleaned, true);
        if by_key.contains_key(&key) {
            continue;
        }
        let name =
            read_pe_app_name(&cleaned).unwrap_or_else(|| default_name_for_path(&cleaned, true));
        by_key.insert(
            key,
            SplitTunnelApp {
                id: String::new(),
                name,
                path: cleaned,
                match_scope: None,
            },
        );
    }

    let mut apps: Vec<SplitTunnelApp> = by_key.into_values().collect();
    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| {
                a.path
                    .to_ascii_lowercase()
                    .cmp(&b.path.to_ascii_lowercase())
            })
    });
    Ok(apps)
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_system_app(cleaned_path: &str) -> bool {
    if is_offveil_binary(cleaned_path, false) {
        return true;
    }
    cleaned_path.starts_with("/System/Library/")
        || cleaned_path.starts_with("/usr/libexec/")
        || cleaned_path == "/System/Applications/Utilities/ScreenSharing.app"
}

#[cfg(any(target_os = "macos", test))]
#[derive(serde::Deserialize)]
struct JxaApp {
    // NSRunningApplication.processIdentifier is pid_t (i32) and can be -1
    // for apps whose process is unmanaged or not yet mapped by LaunchServices.
    pid: i64,
    #[serde(default)]
    name: String,
    path: String,
}

#[cfg(any(target_os = "macos", test))]
fn parse_jxa_running_apps(raw: &[u8], self_pid: u32) -> Vec<SplitTunnelApp> {
    use std::collections::HashMap;
    let Ok(entries) = serde_json::from_slice::<Vec<JxaApp>>(raw) else {
        return Vec::new();
    };
    let mut by_key: HashMap<String, SplitTunnelApp> = HashMap::new();
    for item in entries {
        if item.pid > 0 && item.pid as u32 == self_pid {
            continue;
        }
        let Ok(cleaned) = clean_posix_path(&item.path) else {
            continue;
        };
        let bundle = find_macos_app_bundle(&cleaned).unwrap_or(cleaned);
        if is_macos_system_app(&bundle) {
            continue;
        }
        let name = if !item.name.trim().is_empty() {
            item.name.trim().to_string()
        } else {
            read_macos_bundle_name(Path::new(&bundle))
                .unwrap_or_else(|| default_name_for_path(&bundle, false))
        };
        by_key.entry(bundle.clone()).or_insert(SplitTunnelApp {
            id: String::new(),
            name,
            path: bundle,
            match_scope: None,
        });
    }
    by_key.into_values().collect()
}

#[cfg(target_os = "macos")]
fn list_running_apps_macos() -> Result<Vec<SplitTunnelApp>, String> {
    use std::collections::HashMap;
    use std::time::Duration;

    let self_pid = std::process::id();
    let mut by_key: HashMap<String, SplitTunnelApp> = HashMap::new();

    // Primary: NSWorkspace.sharedWorkspace.runningApplications (regular GUI apps).
    let script = r#"
ObjC.import("AppKit");
const apps = $.NSWorkspace.sharedWorkspace.runningApplications;
const out = [];
for (let i = 0; i < apps.count; i++) {
  const a = apps.objectAtIndex(i);
  if (a.activationPolicy !== 0) continue;
  const url = a.bundleURL;
  if (!url || !url.path) continue;
  out.push({
    pid: a.processIdentifier,
    name: a.localizedName ? ObjC.unwrap(a.localizedName) : "",
    path: ObjC.unwrap(url.path)
  });
}
JSON.stringify(out);
"#;
    let mut cmd = std::process::Command::new("/usr/bin/osascript");
    cmd.args(["-l", "JavaScript", "-e", script]);
    if let Ok(output) = crate::command::run(&mut cmd, Duration::from_secs(3)) {
        if output.status.success() {
            for entry in parse_jxa_running_apps(&output.stdout, self_pid) {
                by_key.entry(entry.path.clone()).or_insert(entry);
            }
        }
    }

    // Fallback: scan ps for .app bundles if osascript returned nothing.
    if by_key.is_empty() {
        let mut ps = std::process::Command::new("/bin/ps");
        ps.args(["-axo", "pid=,comm="]);
        if let Ok(output) = crate::command::run(&mut ps, Duration::from_secs(3)) {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    let Some((pid_str, comm)) = trimmed.split_once(char::is_whitespace) else {
                        continue;
                    };
                    if pid_str.parse::<u32>().ok() == Some(self_pid) {
                        continue;
                    }
                    let Ok(cleaned) = clean_posix_path(comm.trim()) else {
                        continue;
                    };
                    let Some(bundle) = find_macos_app_bundle(&cleaned) else {
                        continue;
                    };
                    if is_macos_system_app(&bundle) || by_key.contains_key(&bundle) {
                        continue;
                    }
                    let name = read_macos_bundle_name(Path::new(&bundle))
                        .unwrap_or_else(|| default_name_for_path(&bundle, false));
                    by_key.insert(
                        bundle.clone(),
                        SplitTunnelApp {
                            id: String::new(),
                            name,
                            path: bundle,
                            match_scope: None,
                        },
                    );
                }
            }
        }
    }

    let mut apps: Vec<SplitTunnelApp> = by_key.into_values().collect();
    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(apps)
}

// ---------------------------------------------------------------------------
// Windows PE version info (FileDescription / ProductName)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn read_pe_app_name(path: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };

    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut handle: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return None;
    }

    let mut data = vec![0u8; size as usize];
    let ok = unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, size, data.as_mut_ptr().cast()) };
    if ok == 0 {
        return None;
    }

    let mut translations: Vec<(u16, u16)> = Vec::new();
    let trans_query: Vec<u16> = r"\VarFileInfo\Translation"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut trans_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut trans_len: u32 = 0;
    let has_trans = unsafe {
        VerQueryValueW(
            data.as_ptr().cast(),
            trans_query.as_ptr(),
            &mut trans_ptr,
            &mut trans_len,
        )
    };
    if has_trans != 0 && !trans_ptr.is_null() && trans_len >= 4 {
        let count = (trans_len as usize) / 4;
        let words = unsafe { std::slice::from_raw_parts(trans_ptr.cast::<u16>(), count * 2) };
        for pair in words.chunks_exact(2) {
            translations.push((pair[0], pair[1]));
        }
    }
    translations.extend_from_slice(&[(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]);

    for field in ["FileDescription", "ProductName"] {
        for &(lang, codepage) in &translations {
            let sub_block = format!(r"\StringFileInfo\{lang:04x}{codepage:04x}\{field}");
            let wide_sub: Vec<u16> = sub_block.encode_utf16().chain(std::iter::once(0)).collect();
            let mut val_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut val_len: u32 = 0;
            let found = unsafe {
                VerQueryValueW(
                    data.as_ptr().cast(),
                    wide_sub.as_ptr(),
                    &mut val_ptr,
                    &mut val_len,
                )
            };
            if found != 0 && !val_ptr.is_null() && val_len > 0 {
                let slice =
                    unsafe { std::slice::from_raw_parts(val_ptr.cast::<u16>(), val_len as usize) };
                let trimmed_u16 = match slice.iter().position(|&c| c == 0) {
                    Some(pos) => &slice[..pos],
                    None => slice,
                };
                let text = String::from_utf16_lossy(trimmed_u16).trim().to_string();
                if !text.is_empty() && !has_control_chars(&text) && text.len() <= MAX_NAME_BYTES {
                    return Some(text);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// macOS Info.plist reader (CFBundleDisplayName / CFBundleName)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", test))]
fn read_macos_bundle_name(bundle_root: &Path) -> Option<String> {
    let plist_path = bundle_root.join("Contents").join("Info.plist");
    let raw = std::fs::read(&plist_path).ok()?;
    if raw.len() > 2 * 1024 * 1024 {
        return None;
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        if text.contains("<plist") {
            if let Some(name) = parse_xml_plist_string(text, "CFBundleDisplayName")
                .or_else(|| parse_xml_plist_string(text, "CFBundleName"))
            {
                return Some(name);
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::time::Duration;
        let mut cmd = std::process::Command::new("/usr/bin/plutil");
        cmd.args(["-convert", "json", "-o", "-"]).arg(&plist_path);
        if let Ok(out) = crate::command::run(&mut cmd, Duration::from_secs(2)) {
            if out.status.success() {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    for key in ["CFBundleDisplayName", "CFBundleName"] {
                        if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                            let t = s.trim();
                            if !t.is_empty() && !has_control_chars(t) && t.len() <= MAX_NAME_BYTES {
                                return Some(t.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn parse_xml_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let pos = xml.find(&needle)?;
    let after_key = xml[pos + needle.len()..].trim_start();
    let rest = after_key.strip_prefix("<string>")?;
    let end = rest.find("</string>")?;
    let decoded = decode_xml_entities(rest[..end].trim());
    if decoded.is_empty() || has_control_chars(&decoded) || decoded.len() > MAX_NAME_BYTES {
        return None;
    }
    Some(decoded)
}

#[cfg(any(target_os = "macos", test))]
fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

// ---------------------------------------------------------------------------
// Safe MS-SHLLINK (.lnk) parser + Squirrel Update.exe resolver
// ---------------------------------------------------------------------------

#[cfg(any(windows, test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedLnk {
    link_info_path: Option<String>,
    env_target: Option<String>,
    relative_path: Option<String>,
    working_dir: Option<String>,
    arguments: Option<String>,
    force_no_link_info: bool,
}

#[cfg(any(windows, test))]
const LNK_HEADER_SIZE: u32 = 0x0000_004C;
#[cfg(any(windows, test))]
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

#[cfg(any(windows, test))]
const FLAG_HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
#[cfg(any(windows, test))]
const FLAG_HAS_LINK_INFO: u32 = 0x0000_0002;
#[cfg(any(windows, test))]
const FLAG_HAS_NAME: u32 = 0x0000_0004;
#[cfg(any(windows, test))]
const FLAG_HAS_RELATIVE_PATH: u32 = 0x0000_0008;
#[cfg(any(windows, test))]
const FLAG_HAS_WORKING_DIR: u32 = 0x0000_0010;
#[cfg(any(windows, test))]
const FLAG_HAS_ARGUMENTS: u32 = 0x0000_0020;
#[cfg(any(windows, test))]
const FLAG_HAS_ICON_LOCATION: u32 = 0x0000_0040;
#[cfg(any(windows, test))]
const FLAG_IS_UNICODE: u32 = 0x0000_0080;
#[cfg(any(windows, test))]
const FLAG_FORCE_NO_LINK_INFO: u32 = 0x0000_0100;

#[cfg(any(windows, test))]
fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(any(windows, test))]
fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[cfg(any(windows, test))]
fn read_c_ansi(data: &[u8], off: usize) -> Option<String> {
    let slice = data.get(off..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    decode_ansi(&slice[..end])
}

#[cfg(any(windows, test))]
fn decode_ansi(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
        let needed = unsafe {
            MultiByteToWideChar(
                CP_ACP,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed > 0 {
            let mut wide = vec![0u16; needed as usize];
            let written = unsafe {
                MultiByteToWideChar(
                    CP_ACP,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    wide.as_mut_ptr(),
                    needed,
                )
            };
            if written > 0 {
                return Some(String::from_utf16_lossy(&wide[..written as usize]));
            }
        }
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(any(windows, test))]
fn read_c_utf16(data: &[u8], off: usize) -> Option<String> {
    let slice = data.get(off..)?;
    let mut units = Vec::new();
    for pair in slice.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some(String::from_utf16_lossy(&units))
}

#[cfg(any(windows, test))]
fn combine_link_path(base: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        return base.to_string();
    }
    if base.is_empty() {
        return suffix.to_string();
    }
    if base.ends_with('\\') || suffix.starts_with('\\') {
        format!("{base}{suffix}")
    } else {
        format!(r"{base}\{suffix}")
    }
}

#[cfg(any(windows, test))]
fn parse_lnk_bytes(data: &[u8]) -> Option<ParsedLnk> {
    if data.len() < LNK_HEADER_SIZE as usize {
        return None;
    }
    if read_u32_le(data, 0)? != LNK_HEADER_SIZE {
        return None;
    }
    if data.get(4..20)? != LNK_CLSID {
        return None;
    }

    let flags = read_u32_le(data, 20)?;
    let is_unicode = (flags & FLAG_IS_UNICODE) != 0;
    let mut out = ParsedLnk {
        force_no_link_info: (flags & FLAG_FORCE_NO_LINK_INFO) != 0,
        ..Default::default()
    };
    let mut cur = LNK_HEADER_SIZE as usize;

    // 1. LinkTargetIDList
    if (flags & FLAG_HAS_LINK_TARGET_ID_LIST) != 0 {
        let id_list_size = read_u16_le(data, cur)? as usize;
        cur = cur.checked_add(2)?.checked_add(id_list_size)?;
        if cur > data.len() {
            return None;
        }
    }

    // 2. LinkInfo
    if (flags & FLAG_HAS_LINK_INFO) != 0 {
        let info_size = read_u32_le(data, cur)? as usize;
        if info_size < 28 || cur.checked_add(info_size)? > data.len() {
            return None;
        }
        let info = &data[cur..cur + info_size];
        let header_size = read_u32_le(info, 4)? as usize;
        let info_flags = read_u32_le(info, 8)?;
        let local_base_off = read_u32_le(info, 16)? as usize;
        let net_rel_off = read_u32_le(info, 20)? as usize;
        let suffix_off = read_u32_le(info, 24)? as usize;

        if (info_flags & 1) != 0 {
            let local_base = if header_size >= 0x24 {
                let uni_off = read_u32_le(info, 28).unwrap_or(0) as usize;
                if uni_off != 0 {
                    read_c_utf16(info, uni_off)
                } else {
                    None
                }
            } else {
                None
            }
            .or_else(|| {
                if local_base_off != 0 {
                    read_c_ansi(info, local_base_off)
                } else {
                    None
                }
            });

            let suffix = if header_size >= 0x24 {
                let uni_off = read_u32_le(info, 32).unwrap_or(0) as usize;
                if uni_off != 0 {
                    read_c_utf16(info, uni_off)
                } else {
                    None
                }
            } else {
                None
            }
            .or_else(|| {
                if suffix_off != 0 {
                    read_c_ansi(info, suffix_off)
                } else {
                    None
                }
            })
            .unwrap_or_default();

            if let Some(base) = local_base {
                let combined = combine_link_path(&base, &suffix);
                if !combined.is_empty() {
                    out.link_info_path = Some(combined);
                }
            }
        } else if (info_flags & 2) != 0 && net_rel_off != 0 && net_rel_off < info.len() {
            let net = &info[net_rel_off..];
            if net.len() >= 20 {
                let net_name_off = read_u32_le(net, 8).unwrap_or(0) as usize;
                let net_name = if net_name_off > 0x14 {
                    read_u32_le(net, 20)
                        .filter(|&o| o != 0)
                        .and_then(|o| read_c_utf16(net, o as usize))
                } else {
                    None
                }
                .or_else(|| {
                    if net_name_off != 0 {
                        read_c_ansi(net, net_name_off)
                    } else {
                        None
                    }
                });
                let suffix = if suffix_off != 0 {
                    read_c_ansi(info, suffix_off).unwrap_or_default()
                } else {
                    String::new()
                };
                if let Some(share) = net_name {
                    let combined = combine_link_path(&share, &suffix);
                    if !combined.is_empty() {
                        out.link_info_path = Some(combined);
                    }
                }
            }
        }
        cur += info_size;
    }

    // 3. StringData (order mandated by MS-SHLLINK §2.4)
    let read_string = |cur: &mut usize| -> Option<String> {
        let count = read_u16_le(data, *cur)? as usize;
        *cur = cur.checked_add(2)?;
        if is_unicode {
            let byte_len = count.checked_mul(2)?;
            let slice = data.get(*cur..cur.checked_add(byte_len)?)?;
            *cur += byte_len;
            let units: Vec<u16> = slice
                .chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        } else {
            let slice = data.get(*cur..cur.checked_add(count)?)?;
            *cur += count;
            decode_ansi(slice)
        }
    };

    if (flags & FLAG_HAS_NAME) != 0 {
        let _ = read_string(&mut cur)?;
    }
    if (flags & FLAG_HAS_RELATIVE_PATH) != 0 {
        out.relative_path = Some(read_string(&mut cur)?);
    }
    if (flags & FLAG_HAS_WORKING_DIR) != 0 {
        out.working_dir = Some(read_string(&mut cur)?);
    }
    if (flags & FLAG_HAS_ARGUMENTS) != 0 {
        out.arguments = Some(read_string(&mut cur)?);
    }
    if (flags & FLAG_HAS_ICON_LOCATION) != 0 {
        let _ = read_string(&mut cur)?;
    }

    // 4. ExtraData blocks
    while cur + 4 <= data.len() {
        let block_size = read_u32_le(data, cur)? as usize;
        if block_size < 4 {
            break;
        }
        if cur
            .checked_add(block_size)
            .is_none_or(|end| end > data.len())
        {
            break;
        }
        if block_size >= 8 {
            let sig = read_u32_le(data, cur + 4)?;
            // EnvironmentVariableDataBlock (0xA0000001)
            if sig == 0xA000_0001 && block_size >= 0x314 {
                let block = &data[cur..cur + block_size];
                let uni = read_c_utf16(block, 268).filter(|s| !s.is_empty());
                let ansi = read_c_ansi(block, 8).filter(|s| !s.is_empty());
                out.env_target = uni.or(ansi);
            }
        }
        cur += block_size;
    }

    Some(out)
}

#[cfg(any(windows, test))]
fn expand_windows_env_vars<F>(input: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var = &after[..end];
            if !var.is_empty() {
                if let Some(val) = lookup(var) {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(var);
                    out.push('%');
                }
            }
            rest = &after[end + 1..];
        } else {
            out.push('%');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(any(windows, test))]
fn resolve_windows_shortcut(lnk_path: &Path) -> Option<String> {
    let raw = std::fs::read(lnk_path).ok()?;
    if raw.len() > 4 * 1024 * 1024 {
        return None;
    }
    resolve_lnk_from_bytes(lnk_path, &raw, |k| std::env::var(k).ok())
}

#[cfg(any(windows, test))]
fn resolve_lnk_from_bytes<F>(lnk_path: &Path, raw: &[u8], env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let parsed = parse_lnk_bytes(raw)?;

    let mut candidates = Vec::new();
    if !parsed.force_no_link_info {
        if let Some(p) = &parsed.link_info_path {
            if !p.is_empty() {
                candidates.push(p.clone());
            }
        }
    }
    if let Some(env_raw) = &parsed.env_target {
        let expanded = expand_windows_env_vars(env_raw, &env_lookup);
        if !expanded.is_empty() {
            candidates.push(expanded);
        }
    }
    if let Some(rel) = &parsed.relative_path {
        if let Some(parent) = lnk_path.parent() {
            let joined = parent.join(rel.replace('\\', std::path::MAIN_SEPARATOR_STR));
            let s = joined.to_string_lossy().into_owned();
            if !s.is_empty() {
                candidates.push(s);
            }
        }
    }

    // Prefer the first candidate that exists on disk (e.g. Unicode env_target
    // over a codepage-mismatched ANSI LinkInfo path), falling back to the first
    // valid candidate for synthetic/unit-test paths.
    let raw_target = candidates
        .iter()
        .find(|c| Path::new(c).exists())
        .or_else(|| candidates.first())?
        .clone();
    let cleaned = clean_windows_path(&raw_target).ok()?;

    if let Some(args) = &parsed.arguments {
        if let Some(squirrel) = resolve_squirrel_target(&cleaned, args) {
            return Some(squirrel);
        }
    }
    Some(cleaned)
}

#[cfg(any(windows, test))]
fn extract_process_start_arg(args: &str) -> Option<String> {
    let tokens = split_windows_args(args);
    let mut iter = tokens.into_iter();
    while let Some(tok) = iter.next() {
        let lower = tok.to_ascii_lowercase();
        if lower == "--processstart" {
            return iter.next().filter(|s| !s.is_empty());
        }
        if let Some(val) = lower.strip_prefix("--processstart=") {
            if !val.is_empty() {
                let offset = tok.len() - val.len();
                return Some(tok[offset..].to_string());
            }
        }
    }
    None
}

#[cfg(any(windows, test))]
fn split_windows_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;

    for ch in s.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

#[cfg(any(windows, test))]
fn strip_versioned_app_prefix(name: &str) -> Option<&str> {
    let lower = name.to_ascii_lowercase();
    for prefix in ["app-", "phoenix-"] {
        if lower.starts_with(prefix) {
            return Some(&name[prefix.len()..]);
        }
    }
    None
}

#[cfg(any(windows, test))]
fn is_squirrel_app_dir(name: &str) -> bool {
    let Some(ver) = strip_versioned_app_prefix(name) else {
        return false;
    };
    let mut chars = ver.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_digit())
}

#[cfg(any(windows, test))]
fn parse_squirrel_version_key(name: &str) -> Vec<u64> {
    let ver = strip_versioned_app_prefix(name).unwrap_or(name);
    ver.split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>().unwrap_or(0))
        .collect()
}

#[cfg(any(windows, test))]
fn resolve_squirrel_target(cleaned_target: &str, args: &str) -> Option<String> {
    let base = cleaned_target.rsplit('\\').next()?;
    if !base.eq_ignore_ascii_case("update.exe") {
        return None;
    }
    let exe_arg = extract_process_start_arg(args)?;
    if has_control_chars(&exe_arg) || exe_arg.contains("..") {
        return None;
    }

    // Only accept a bare executable filename (or single relative filename) under the Squirrel root.
    let exe_name = exe_arg.trim_matches('"').rsplit(['\\', '/']).next()?.trim();
    if exe_name.is_empty() || exe_name == "." || exe_name == ".." {
        return None;
    }

    let root = Path::new(cleaned_target).parent()?;
    resolve_squirrel_in_dir(root, exe_name)
}

#[cfg(any(windows, test))]
fn resolve_squirrel_in_dir(root: &Path, exe_name: &str) -> Option<String> {
    let mut app_dirs: Vec<(Vec<u64>, String, PathBuf)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if is_squirrel_app_dir(&dir_name) {
                app_dirs.push((
                    parse_squirrel_version_key(&dir_name),
                    dir_name,
                    entry.path(),
                ));
            }
        }
    }

    app_dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    for (_, _, dir) in app_dirs {
        if let Some(found) = find_file_case_insensitive(&dir, exe_name) {
            return Some(found.to_string_lossy().into_owned());
        }
    }
    find_file_case_insensitive(root, exe_name).map(|p| p.to_string_lossy().into_owned())
}

#[cfg(any(windows, test))]
fn find_file_case_insensitive(dir: &Path, target_name: &str) -> Option<PathBuf> {
    let direct = dir.join(target_name);
    if direct.is_file() {
        return Some(direct);
    }
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .eq_ignore_ascii_case(target_name)
            && entry.path().is_file()
        {
            return Some(entry.path());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "offveil-split-tunnel-{tag}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn normalize_validates_and_deduplicates_windows() {
        let cfg = SplitTunnelConfig {
            version: 0,
            mode: "exclusive".into(),
            apps: vec![
                SplitTunnelApp {
                    id: String::new(),
                    name: String::new(),
                    path: r"\\?\c:/Apps/MyApp/./MyApp.exe".into(),
                    match_scope: None,
                },
                SplitTunnelApp {
                    id: String::new(),
                    name: "Duplicate Case".into(),
                    path: r"C:\apps\myapp\myapp.exe".into(),
                    match_scope: None,
                },
            ],
        };
        let norm = normalize_config_for_os(cfg, true).unwrap();
        assert_eq!(norm.version, 1);
        assert_eq!(norm.mode, "exclusive");
        assert_eq!(norm.apps.len(), 1);
        assert_eq!(norm.apps[0].path, r"C:\Apps\MyApp\MyApp.exe");
        assert_eq!(norm.apps[0].name, "MyApp");
    }

    #[test]
    fn normalize_validates_and_deduplicates_posix() {
        let cfg = SplitTunnelConfig {
            version: 1,
            mode: "inclusive".into(),
            apps: vec![
                SplitTunnelApp {
                    id: String::new(),
                    name: String::new(),
                    path: "/Applications/Sample.app/Contents/MacOS/Sample".into(),
                    match_scope: None,
                },
                SplitTunnelApp {
                    id: String::new(),
                    name: "Exact Dup".into(),
                    path: "/Applications/Sample.app/Contents/../Contents/MacOS/Sample".into(),
                    match_scope: None,
                },
            ],
        };
        let norm = normalize_config_for_os(cfg, false).unwrap();
        assert_eq!(norm.apps.len(), 1);
        assert_eq!(norm.apps[0].name, "Sample");
        assert_eq!(
            norm.apps[0].path,
            "/Applications/Sample.app/Contents/MacOS/Sample"
        );
    }

    #[test]
    fn normalize_rejects_invalid_inputs() {
        let bad_mode = SplitTunnelConfig {
            version: 1,
            mode: "bogus".into(),
            apps: vec![],
        };
        assert!(normalize_config_for_os(bad_mode, true).is_err());

        let rel_path = SplitTunnelConfig {
            version: 1,
            mode: "exclusive".into(),
            apps: vec![SplitTunnelApp {
                id: String::new(),
                name: "Rel".into(),
                path: r"relative\app.exe".into(),
                match_scope: None,
            }],
        };
        assert!(normalize_config_for_os(rel_path, true).is_err());

        let nul_path = SplitTunnelConfig {
            version: 1,
            mode: "exclusive".into(),
            apps: vec![SplitTunnelApp {
                id: String::new(),
                name: "Nul".into(),
                path: "C:\\Apps\\a\0b.exe".into(),
                match_scope: None,
            }],
        };
        assert!(normalize_config_for_os(nul_path, true).is_err());

        let too_many = SplitTunnelConfig {
            version: 1,
            mode: "exclusive".into(),
            apps: (0..=MAX_APPS)
                .map(|i| SplitTunnelApp {
                    id: String::new(),
                    name: format!("App{i}"),
                    path: format!(r"C:\Apps\App{i}\app.exe"),
                    match_scope: None,
                })
                .collect(),
        };
        assert!(normalize_config_for_os(too_many, true).is_err());
    }

    #[test]
    fn cache_offline_save_and_online_sync_lifecycle() {
        let dir = temp_dir("cache-sync");
        let sample_path = if cfg!(windows) {
            r"C:\Apps\Alpha\Alpha.exe"
        } else {
            "/Applications/Alpha.app"
        };

        // 1. Offline get with no cache returns default "all".
        let initial = get_config_in(
            &dir,
            || Err("pipe not found".into()),
            |_| unreachable!("no pending marker"),
        )
        .unwrap();
        assert_eq!(initial.mode, "all");
        assert!(initial.apps.is_empty());

        // 2. Offline set writes cache and creates pending marker.
        let offline_cfg = SplitTunnelConfig {
            version: 1,
            mode: "exclusive".into(),
            apps: vec![SplitTunnelApp {
                id: String::new(),
                name: "Alpha".into(),
                path: sample_path.into(),
                match_scope: None,
            }],
        };
        let saved = set_config_in(&dir, offline_cfg, |_| Err("pipe not found".into())).unwrap();
        assert_eq!(saved.mode, "exclusive");
        assert_eq!(saved.apps.len(), 1);
        assert!(cache_path(&dir).is_file());
        assert!(pending_path(&dir).is_file());

        // 3. Offline get returns cached offline config while still pending.
        let still_offline = get_config_in(
            &dir,
            || unreachable!("should try pending push first"),
            |_| Err("pipe not found".into()),
        )
        .unwrap();
        assert_eq!(still_offline.mode, "exclusive");
        assert_eq!(still_offline.apps.len(), 1);
        assert!(pending_path(&dir).is_file());

        // 4. Service becomes reachable: get_config pushes pending local config and clears marker.
        let pushed: RefCell<Option<SplitTunnelConfig>> = RefCell::new(None);
        let synced = get_config_in(
            &dir,
            || unreachable!("pending push takes precedence over get"),
            |cfg| {
                *pushed.borrow_mut() = Some(cfg.clone());
                let mut applied = cfg.clone();
                applied.apps[0].id = "core-id-1".into();
                applied.apps[0].match_scope = Some("directory".into());
                Ok(applied)
            },
        )
        .unwrap();
        assert!(pushed.borrow().is_some());
        assert!(!pending_path(&dir).is_file());
        assert_eq!(synced.apps[0].id, "core-id-1");

        // 5. Subsequent get pulls directly from core and refreshes cache.
        let from_core = get_config_in(
            &dir,
            || {
                Ok(SplitTunnelConfig {
                    version: 1,
                    mode: "inclusive".into(),
                    apps: synced.apps.clone(),
                })
            },
            |_| unreachable!("no pending marker"),
        )
        .unwrap();
        assert_eq!(from_core.mode, "inclusive");

        // 6. When core goes down again, cache has the refreshed remote config.
        let fallback = get_config_in(
            &dir,
            || Err("socket not found".into()),
            |_| unreachable!("no pending marker"),
        )
        .unwrap();
        assert_eq!(fallback.mode, "inclusive");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_pending_pushes_before_start() {
        let dir = temp_dir("sync-pending");
        let sample_path = if cfg!(windows) {
            r"C:\Apps\Beta\Beta.exe"
        } else {
            "/Applications/Beta.app"
        };
        let cfg = SplitTunnelConfig {
            version: 1,
            mode: "inclusive".into(),
            apps: vec![SplitTunnelApp {
                id: String::new(),
                name: "Beta".into(),
                path: sample_path.into(),
                match_scope: None,
            }],
        };
        let _ = set_config_in(&dir, cfg, |_| Err("pipe not found".into())).unwrap();
        assert!(pending_path(&dir).is_file());

        let did_sync = sync_pending_with(&dir, |c| Ok(c.clone())).unwrap();
        assert!(did_sync);
        assert!(!pending_path(&dir).is_file());

        // Second sync is a no-op.
        let again = sync_pending_with(&dir, |_| unreachable!("already synced")).unwrap();
        assert!(!again);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn build_test_lnk(
        local_base_path: Option<&str>,
        arguments: Option<&str>,
        env_target: Option<&str>,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut flags: u32 = FLAG_IS_UNICODE;
        if local_base_path.is_some() {
            flags |= FLAG_HAS_LINK_INFO;
        }
        if arguments.is_some() {
            flags |= FLAG_HAS_ARGUMENTS;
        }

        // ShellLinkHeader (76 bytes)
        buf.extend_from_slice(&LNK_HEADER_SIZE.to_le_bytes());
        buf.extend_from_slice(&LNK_CLSID);
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.resize(LNK_HEADER_SIZE as usize, 0);

        // LinkInfo with Unicode LocalBasePath
        if let Some(path) = local_base_path {
            let mut info = Vec::new();
            let header_size: u32 = 0x24;
            let info_flags: u32 = 1; // VolumeIDAndLocalBasePath
            let local_base_ansi_off: u32 = header_size;
            let ansi_bytes: Vec<u8> = path.bytes().chain(std::iter::once(0)).collect();
            let suffix_ansi_off: u32 = local_base_ansi_off + ansi_bytes.len() as u32;
            let local_base_uni_off: u32 = suffix_ansi_off + 1;
            let uni_bytes: Vec<u8> = path
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(|u| u.to_le_bytes())
                .collect();
            let suffix_uni_off: u32 = local_base_uni_off + uni_bytes.len() as u32;
            let total_size: u32 = suffix_uni_off + 2;

            info.extend_from_slice(&total_size.to_le_bytes());
            info.extend_from_slice(&header_size.to_le_bytes());
            info.extend_from_slice(&info_flags.to_le_bytes());
            info.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
            info.extend_from_slice(&local_base_ansi_off.to_le_bytes());
            info.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
            info.extend_from_slice(&suffix_ansi_off.to_le_bytes());
            info.extend_from_slice(&local_base_uni_off.to_le_bytes());
            info.extend_from_slice(&suffix_uni_off.to_le_bytes());
            info.extend_from_slice(&ansi_bytes);
            info.push(0); // empty ANSI suffix
            info.extend_from_slice(&uni_bytes);
            info.extend_from_slice(&0u16.to_le_bytes()); // empty Unicode suffix
            assert_eq!(info.len(), total_size as usize);
            buf.extend_from_slice(&info);
        }

        // StringData: COMMAND_LINE_ARGUMENTS (Unicode)
        if let Some(args) = arguments {
            let units: Vec<u16> = args.encode_utf16().collect();
            buf.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                buf.extend_from_slice(&u.to_le_bytes());
            }
        }

        // ExtraData: EnvironmentVariableDataBlock (0xA0000001)
        if let Some(env_str) = env_target {
            let mut block = vec![0u8; 0x314];
            block[0..4].copy_from_slice(&(0x314u32).to_le_bytes());
            block[4..8].copy_from_slice(&(0xA000_0001u32).to_le_bytes());
            for (i, b) in env_str.bytes().take(259).enumerate() {
                block[8 + i] = b;
            }
            for (i, u) in env_str.encode_utf16().take(259).enumerate() {
                let off = 268 + i * 2;
                block[off..off + 2].copy_from_slice(&u.to_le_bytes());
            }
            buf.extend_from_slice(&block);
        }

        // TerminalBlock
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf
    }

    #[test]
    fn lnk_string_data_uses_the_same_ansi_code_page_as_link_info() {
        let mut bytes = build_test_lnk(None, None, None);
        bytes[20..24].copy_from_slice(&FLAG_HAS_ARGUMENTS.to_le_bytes());
        bytes.truncate(LNK_HEADER_SIZE as usize);
        let text = b"\xddstanbul";
        bytes.extend_from_slice(&(text.len() as u16).to_le_bytes());
        bytes.extend_from_slice(text);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let parsed = parse_lnk_bytes(&bytes).unwrap();
        assert_eq!(parsed.arguments, read_c_ansi(text, 0));
    }

    #[test]
    fn lnk_parser_extracts_unicode_path_and_arguments() {
        let bytes = build_test_lnk(
            Some(r"C:\Program Files (x86)\Demo App\demo.exe"),
            Some("--flag value"),
            None,
        );
        let parsed = parse_lnk_bytes(&bytes).unwrap();
        assert_eq!(
            parsed.link_info_path.as_deref(),
            Some(r"C:\Program Files (x86)\Demo App\demo.exe")
        );
        assert_eq!(parsed.arguments.as_deref(), Some("--flag value"));
    }

    #[test]
    fn lnk_parser_expands_env_target_and_rejects_corrupt_bytes() {
        let bytes = build_test_lnk(None, None, Some(r"%LOCALAPPDATA%\Example\Example.exe"));
        let resolved = resolve_lnk_from_bytes(Path::new("shortcut.lnk"), &bytes, |k| {
            if k.eq_ignore_ascii_case("LOCALAPPDATA") {
                Some(r"C:\Users\alice\AppData\Local".into())
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(
            resolved,
            r"C:\Users\alice\AppData\Local\Example\Example.exe"
        );

        // Truncated/malformed buffers must return None safely without panicking.
        assert!(parse_lnk_bytes(&[]).is_none());
        assert!(parse_lnk_bytes(&[0u8; 76]).is_none());
        let mut corrupt = bytes.clone();
        corrupt.truncate(40);
        assert!(parse_lnk_bytes(&corrupt).is_none());
    }

    #[test]
    fn squirrel_update_exe_resolves_highest_version_executable() {
        let root = temp_dir("squirrel");
        let old_dir = root.join("app-1.0.9");
        let new_dir = root.join("app-1.0.12");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();
        std::fs::write(old_dir.join("Client.exe"), b"old").unwrap();
        std::fs::write(new_dir.join("Client.exe"), b"new").unwrap();
        std::fs::write(root.join("Update.exe"), b"upd").unwrap();

        assert_eq!(
            extract_process_start_arg(r#"--processStart "Client.exe" --silent"#).as_deref(),
            Some("Client.exe")
        );
        assert_eq!(
            extract_process_start_arg("--processStart=Client.exe").as_deref(),
            Some("Client.exe")
        );

        let resolved = resolve_squirrel_in_dir(&root, "Client.exe").unwrap();
        assert_eq!(PathBuf::from(resolved), new_dir.join("Client.exe"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn macos_plist_reads_display_name_and_fallback() {
        let dir = temp_dir("plist");
        let contents = dir.join("Sample.app").join("Contents");
        std::fs::create_dir_all(&contents).unwrap();
        std::fs::write(
            contents.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>ShortName</string>
  <key>CFBundleDisplayName</key>
  <string>Sample &amp; Friends</string>
</dict>
</plist>"#,
        )
        .unwrap();
        assert_eq!(
            read_macos_bundle_name(&dir.join("Sample.app")).as_deref(),
            Some("Sample & Friends")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_and_offveil_process_filters() {
        assert!(is_windows_system_app(
            r"C:\Program Files\offveil\offveil.exe"
        ));
        assert!(is_windows_system_app(
            r"C:\Program Files\offveil\offveil-core.exe"
        ));
        assert!(is_windows_system_app(
            r"C:\Program Files\offveil\sing-box.exe"
        ));
        assert!(is_windows_system_app(
            r"C:\Program Files\offveil\ciadpi.exe"
        ));
        assert!(is_windows_system_app(r"C:\Windows\explorer.exe"));
        assert!(is_windows_system_app(r"C:\Windows\System32\svchost.exe"));
        assert!(!is_windows_system_app(
            r"C:\Program Files\Browser\browser.exe"
        ));

        assert!(is_macos_system_app("/Applications/offveil.app"));
        assert!(is_macos_system_app("/usr/local/bin/offveil-core"));
        assert!(is_macos_system_app(
            "/System/Library/CoreServices/Finder.app"
        ));
        assert!(!is_macos_system_app("/Applications/Firefox.app"));
    }

    #[test]
    fn parse_jxa_running_apps_handles_negative_pid() {
        let json = br#"[
            {"pid": -1, "name": "ChatApp", "path": "/Applications/ChatApp.app"},
            {"pid": 4242, "name": "Offveil", "path": "/Applications/Other.app"},
            {"pid": 777, "name": "Browser", "path": "/Applications/Firefox.app"}
        ]"#;
        let apps = parse_jxa_running_apps(json, 4242);
        let paths: Vec<&str> = apps.iter().map(|a| a.path.as_str()).collect();
        assert!(paths.contains(&"/Applications/ChatApp.app"));
        assert!(paths.contains(&"/Applications/Firefox.app"));
        assert!(!paths.contains(&"/Applications/Other.app"));
    }

    #[test]
    fn resolve_squirrel_in_dir_supports_phoenix_dir() {
        let root = temp_dir("phoenix");
        let old_dir = root.join("app-1.0.9182");
        let phoenix_dir = root.join("phoenix-2.0.101321");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&phoenix_dir).unwrap();
        std::fs::write(old_dir.join("Client.exe"), b"").unwrap();
        std::fs::write(phoenix_dir.join("Client.exe"), b"").unwrap();

        assert!(is_squirrel_app_dir("phoenix-2.0.101321"));
        assert!(!is_squirrel_app_dir("phoenix-beta"));
        assert_eq!(
            parse_squirrel_version_key("phoenix-2.0.101321"),
            vec![2, 0, 101321]
        );

        let resolved = resolve_squirrel_in_dir(&root, "Client.exe").unwrap();
        assert_eq!(PathBuf::from(resolved), phoenix_dir.join("Client.exe"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
