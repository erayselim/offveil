//! User-login autostart for the tray UI.
//!
//! Windows: HKCU Run with a quoted command (tauri-plugin-autostart 0.5 writes
//! an unquoted path, so `C:\Program Files\offveil\` never starts).
//! Darwin: `~/Library/LaunchAgents/com.offveil.app.plist` (RunAtLoad, no
//! KeepAlive). Product default is on — same as Windows.

use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};

#[cfg(windows)]
const VALUE_NAME: &str = "offveil";
#[cfg(windows)]
const LEGACY_VALUE_NAMES: &[&str] = &["offveil-ui"];
#[cfg(windows)]
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const APPROVED_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const TRAY_ARG: &str = "--tray";
/// 02 + 8 zero bytes = enabled in Task Manager / Settings > Startup apps.
#[cfg(windows)]
const STARTUP_APPROVED_ENABLED: [u8; 12] = [
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn disabled_marker(app: &AppHandle) -> PathBuf {
    let dir = app
        .path()
        .app_config_dir()
        .unwrap_or_else(|_| fallback_config_dir());
    dir.join("autostart-disabled")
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
    !disabled_marker(app).is_file()
}

fn write_pref(app: &AppHandle, enabled: bool) -> Result<(), String> {
    let path = disabled_marker(app);
    if enabled {
        if path.is_file() {
            std::fs::remove_file(&path).map_err(|e| format!("autostart pref: {e}"))?;
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("autostart pref: {e}"))?;
    }
    std::fs::write(&path, b"1").map_err(|e| format!("autostart pref: {e}"))
}

fn exe_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    Ok(strip_verbatim(exe))
}

fn strip_verbatim(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    for prefix in [r"\\?\", r"//?/"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return PathBuf::from(rest);
        }
    }
    path
}

fn is_cargo_debug_exe(path: &Path) -> bool {
    let mut saw_target = false;
    for c in path.components() {
        let s = c.as_os_str();
        if s == "target" {
            saw_target = true;
        } else if saw_target && s == "debug" {
            return true;
        }
    }
    false
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn is_transient_macos_bundle(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/Volumes/") || s.contains("/AppTranslocation/")
}

#[cfg(windows)]
fn run_command() -> Result<String, String> {
    let exe = exe_path()?;
    let path = exe.to_string_lossy().replace('"', "");
    Ok(format!("\"{path}\" {TRAY_ARG}"))
}

/// On installed builds, make the registry match the user preference (default on).
pub fn sync_on_launch(app: &AppHandle) {
    let want = pref_enabled(app);
    if let Ok(exe) = exe_path() {
        if is_cargo_debug_exe(&exe) {
            return;
        }
        #[cfg(target_os = "macos")]
        if want && is_transient_macos_bundle(&exe) {
            return;
        }
    }
    if let Err(e) = apply_registry(want, false) {
        eprintln!("offveil autostart sync: {e}");
    }
}

pub fn set_enabled(app: &AppHandle, enabled: bool) -> Result<bool, String> {
    // Persist the marker before touching the OS login registration so a failure
    // or signal cannot leave the preference out of sync.
    write_pref(app, enabled)?;
    if let Err(e) = apply_registry(enabled, true) {
        let _ = write_pref(app, !enabled);
        return Err(e);
    }
    Ok(enabled)
}

fn apply_registry(enabled: bool, force_approve: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        if enabled {
            let cmd = run_command()?;
            win::set_sz(RUN_SUBKEY, VALUE_NAME, &cmd)?;
            if force_approve || !win::value_exists(APPROVED_SUBKEY, VALUE_NAME) {
                win::set_bin(APPROVED_SUBKEY, VALUE_NAME, &STARTUP_APPROVED_ENABLED)?;
            }
        } else {
            win::delete_value(RUN_SUBKEY, VALUE_NAME);
            win::delete_value(APPROVED_SUBKEY, VALUE_NAME);
        }
        for name in LEGACY_VALUE_NAMES {
            win::delete_value(RUN_SUBKEY, name);
            win::delete_value(APPROVED_SUBKEY, name);
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = force_approve;
        apply_launch_agent(enabled)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (enabled, force_approve);
        Ok(())
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const AGENT_LABEL: &str = "com.offveil.app";

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn launch_agent_plist(exe: &Path) -> String {
    let path = xml_escape(&exe.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{AGENT_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{path}</string>
		<string>{TRAY_ARG}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<false/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
</dict>
</plist>
"#
    )
}

#[cfg(target_os = "macos")]
fn agent_plist_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default())
        .join("Library/LaunchAgents")
        .join(format!("{AGENT_LABEL}.plist"))
}

#[cfg(target_os = "macos")]
fn apply_launch_agent(enabled: bool) -> Result<(), String> {
    let plist_path = agent_plist_path();
    if enabled {
        let exe = exe_path()?;
        if is_transient_macos_bundle(&exe) {
            return Err("Uygulama geçici disk kalıbından çalışıyor; önce Applications klasörüne taşıyın".into());
        }
        let body = launch_agent_plist(&exe);
        if let Some(parent) = plist_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("LaunchAgents: {e}"))?;
        }
        std::fs::write(&plist_path, body).map_err(|e| format!("LaunchAgent write: {e}"))?;
        // Re-enable in case a prior disable wrote a launchd override.
        // Do not bootstrap: RunAtLoad would spawn a second UI. Next login loads the file.
        set_launchd_enabled(true);
        Ok(())
    } else {
        if plist_path.is_file() {
            std::fs::remove_file(&plist_path).map_err(|e| format!("LaunchAgent remove: {e}"))?;
        }
        // Do NOT call `launchctl bootout` on our own active LaunchAgent job:
        // that sends SIGTERM to the running UI process immediately. Because
        // KeepAlive is false, removing the plist + `launchctl disable` stops
        // future logins without killing the active session.
        set_launchd_enabled(false);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn set_launchd_enabled(enabled: bool) {
    let uid = unsafe {
        #[link(name = "c")]
        extern "C" {
            fn getuid() -> u32;
        }
        getuid()
    };
    let target = format!("gui/{uid}/{AGENT_LABEL}");
    let verb = if enabled { "enable" } else { "disable" };
    let _ = std::process::Command::new("/bin/launchctl")
        .args([verb, &target])
        .status();
}

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    pub fn value_exists(subkey: &str, name: &str) -> bool {
        let sub = wide(subkey);
        let mut hkey = std::ptr::null_mut();
        let status = unsafe {
            RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey)
        };
        if status != ERROR_SUCCESS {
            return false;
        }
        let wname = wide(name);
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        q == ERROR_SUCCESS
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_write(subkey: &str) -> Result<windows_sys::Win32::System::Registry::HKEY, String> {
        let sub = wide(subkey);
        let mut hkey = std::ptr::null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                0,
                std::ptr::null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW {subkey}: {status}"));
        }
        Ok(hkey)
    }

    pub fn set_sz(subkey: &str, name: &str, value: &str) -> Result<(), String> {
        let hkey = open_write(subkey)?;
        let wname = wide(name);
        let wval = wide(value);
        let status = unsafe {
            RegSetValueExW(
                hkey,
                wname.as_ptr(),
                0,
                REG_SZ,
                wval.as_ptr().cast(),
                (wval.len() * 2) as u32,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if status != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW {name}: {status}"));
        }
        Ok(())
    }

    pub fn set_bin(subkey: &str, name: &str, value: &[u8]) -> Result<(), String> {
        let hkey = open_write(subkey)?;
        let wname = wide(name);
        let status = unsafe {
            RegSetValueExW(
                hkey,
                wname.as_ptr(),
                0,
                REG_BINARY,
                value.as_ptr(),
                value.len() as u32,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if status != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW bin {name}: {status}"));
        }
        Ok(())
    }

    pub fn delete_value(subkey: &str, name: &str) {
        let Ok(hkey) = open_write(subkey) else {
            return;
        };
        let wname = wide(name);
        unsafe {
            let _ = RegDeleteValueW(hkey, wname.as_ptr());
            let _ = RegCloseKey(hkey);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_agent_plist_is_login_not_keepalive() {
        let xml = launch_agent_plist(Path::new(
            "/Applications/offveil.app/Contents/MacOS/offveil",
        ));
        assert!(xml.contains("<string>com.offveil.app</string>"));
        assert!(xml.contains("--tray"));
        assert!(xml.contains("<key>RunAtLoad</key>"));
        let after = xml
            .split("<key>KeepAlive</key>")
            .nth(1)
            .expect("KeepAlive key");
        assert!(
            after.trim_start().starts_with("<false/>"),
            "KeepAlive must be false so Quit does not respawn the UI: {after}"
        );
        assert!(xml.contains("/Applications/offveil.app/Contents/MacOS/offveil"));
    }

    #[test]
    fn launch_agent_plist_escapes_xml() {
        let xml = launch_agent_plist(Path::new("/tmp/offveil&ui<x>"));
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("&lt;"));
        assert!(!xml.contains("/tmp/offveil&ui<x>"));
    }

    #[test]
    fn transient_macos_bundles_detected() {
        assert!(is_transient_macos_bundle(Path::new(
            "/Volumes/offveil/offveil.app/Contents/MacOS/offveil"
        )));
        assert!(is_transient_macos_bundle(Path::new(
            "/private/var/folders/xx/yy/T/AppTranslocation/1234/d/offveil.app/Contents/MacOS/offveil"
        )));
        assert!(!is_transient_macos_bundle(Path::new(
            "/Applications/offveil.app/Contents/MacOS/offveil"
        )));
    }
}
