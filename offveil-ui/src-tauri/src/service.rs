//! Demand-start core bootstrap.
//!
//! After NSIS / LaunchDaemon setup, `offveil-core` is demand-start. The UI is
//! unprivileged. Windows: Authenticated Users may `StartService` (SDDL).
//! Darwin: `%admin` may `sudo -n … start` (`/etc/sudoers.d/offveil`).
//! Toggle, restart, and login auto-connect never prompt again.
//!
//! Elevated `offveil-core setup` handles first install, a broken start grant,
//! or a changed bundled Mac payload after an app update. Windows SCM stays
//! `cfg(windows)`; Darwin uses launchctl via the canonical binary.

use std::env;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::core_ipc;

#[cfg(windows)]
const SERVICE_NAME: &str = "offveil-core";
const PIPE_WAIT: Duration = Duration::from_secs(20);
const SETUP_PIPE_WAIT: Duration = Duration::from_secs(30);

#[cfg(any(windows, test))]
const ERROR_ACCESS_DENIED: u32 = 5;
#[cfg(any(windows, test))]
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
#[cfg(any(windows, test))]
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
#[cfg(windows)]
const ERROR_CANCELLED: u32 = 1223;

/// Prefix the UI uses to drop into the one-time admin setup screen.
pub const NEEDS_INSTALL: &str = "needs_install:";

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapState {
    Ready,
    NeedsInstall,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BootstrapInfo {
    pub state: BootstrapState,
    pub message: String,
    pub core_path: Option<String>,
    pub service_installed: bool,
    pub pipe_ok: bool,
}

fn core_in_dir(dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let names = ["offveil-core.exe"];
    #[cfg(not(windows))]
    let names = ["offveil-core"];

    let canon_dir = dir.canonicalize().ok()?;
    for name in names {
        let candidate = dir.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if let Ok(canon) = candidate.canonicalize() {
            if canon.starts_with(&canon_dir) {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn resolve_core_path() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Ok(p) = env::var("OFFVEIL_CORE_PATH") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }

    // Installed bundles place offveil-core right beside the UI exe (Windows)
    // or in Contents/Resources (macOS). Release builds trust only this path
    // (and the root-owned macOS LaunchDaemon location) before elevation.
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(found) = core_in_dir(dir).or_else(|| {
                dir.parent()
                    .and_then(|contents| core_in_dir(&contents.join("Resources")))
            }) {
                return Some(found);
            }
            #[cfg(debug_assertions)]
            {
                if let Some(found) = core_in_dir(&dir.join("offveil-core")) {
                    return Some(found);
                }
                for ancestor in dir.ancestors().skip(1) {
                    let core_dir = ancestor.join("offveil-core");
                    if let Some(found) =
                        core_in_dir(&core_dir).or_else(|| core_in_dir(&core_dir.join("dist")))
                    {
                        return Some(found);
                    }
                }
            }
        }
    }

    #[cfg(debug_assertions)]
    if let Ok(cwd) = env::current_dir() {
        for dir in [
            cwd.clone(),
            cwd.join("offveil-core"),
            cwd.join("offveil-core").join("dist"),
            cwd.join("..").join("offveil-core"),
            cwd.join("..").join("offveil-core").join("dist"),
            cwd.join("..").join("..").join("offveil-core"),
            cwd.join("..").join("..").join("offveil-core").join("dist"),
        ] {
            if let Some(found) = core_in_dir(&dir) {
                return Some(found);
            }
        }
    }

    #[cfg(all(windows, debug_assertions))]
    if let Ok(pf) = env::var("ProgramFiles") {
        if let Some(found) = core_in_dir(&PathBuf::from(pf).join("offveil")) {
            return Some(found);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(found) = core_in_dir(Path::new("/Library/Application Support/offveil")) {
            return Some(found);
        }
    }

    None
}

#[cfg(windows)]
pub fn service_installed() -> bool {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    };

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let name: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        let ok = !svc.is_null();
        if !svc.is_null() {
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        ok
    }
}

#[cfg(target_os = "macos")]
pub fn service_installed() -> bool {
    Path::new(darwin::LAUNCH_DAEMON_PLIST).is_file() && Path::new(darwin::CANONICAL_CORE).is_file()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn service_installed() -> bool {
    false
}

/// True if this (filtered) token may `StartService`. False on a default SCM
/// DACL from `offveil-core install` without `setup` / NSIS `sdset`.
#[cfg(windows)]
fn service_start_granted() -> bool {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_START,
    };

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let name: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_START);
        let ok = !svc.is_null();
        if !svc.is_null() {
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        ok
    }
}

#[cfg(target_os = "macos")]
fn service_start_granted() -> bool {
    // Sudoers is the SERVICE_START analogue; the file existing is the fast check.
    Path::new(darwin::SUDOERS_PATH).is_file()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn service_start_granted() -> bool {
    false
}

pub fn is_needs_install(err: &str) -> bool {
    err.starts_with(NEEDS_INSTALL)
}

#[cfg(any(windows, test))]
fn elevation_required(code: u32) -> bool {
    code == ERROR_ACCESS_DENIED || code == ERROR_SERVICE_DOES_NOT_EXIST
}

fn wait_for_pipe(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let mut step = Duration::from_millis(50);
    while Instant::now() < deadline {
        if core_ipc::is_reachable() {
            return true;
        }
        thread::sleep(step);
        step = (step + Duration::from_millis(50)).min(Duration::from_millis(150));
    }
    false
}

/// Start the already-installed demand-start service without UAC.
/// Requires the SDDL grant (Authenticated Users → SERVICE_START).
pub fn start_installed() -> Result<(), String> {
    if core_update_required() {
        return Err(format!(
            "{NEEDS_INSTALL} Yeni core sürümü için yönetici onayı gerekiyor"
        ));
    }
    if !service_installed() {
        return Err(format!("{NEEDS_INSTALL} offveil-core servisi kurulu değil"));
    }
    if core_ipc::is_reachable() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        return darwin::start_responsive_service(
            darwin::start_launchd,
            darwin::stop_launchd,
            || wait_for_pipe(PIPE_WAIT),
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        start_scm()?;
        if wait_for_pipe(PIPE_WAIT) {
            return Ok(());
        }
        Err("servis başladı ama IPC hazır olmadı".into())
    }
}

#[cfg(windows)]
fn start_scm() -> Result<(), String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_START,
    };

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(format!("OpenSCManager: {}", GetLastError()));
        }
        let name: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return Err(scm_start_err("OpenService", err));
        }
        let ok = StartServiceW(svc, 0, std::ptr::null());
        let err = if ok == 0 { GetLastError() } else { 0 };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 && err != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(scm_start_err("StartService", err));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn scm_start_err(op: &str, err: u32) -> String {
    if elevation_required(err) {
        format!("{NEEDS_INSTALL} {op}: {err}")
    } else {
        format!("{op}: {err}")
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn start_scm() -> Result<(), String> {
    Err("Windows dışı platformda servis yok".into())
}

pub fn probe() -> BootstrapInfo {
    // Fast path first — must return in <<1s when core is down.
    let pipe_ok = core_ipc::is_reachable();
    let installed = service_installed();
    let core_path = resolve_core_path().map(|p| p.display().to_string());

    if core_update_required() {
        return BootstrapInfo {
            state: BootstrapState::NeedsInstall,
            message: "Güncelleme: yeni core sürümü için yönetici onayı gerekiyor".into(),
            core_path,
            service_installed: installed,
            pipe_ok,
        };
    }
    if pipe_ok && installed {
        return BootstrapInfo {
            state: BootstrapState::Ready,
            message: "Servis hazır".into(),
            core_path,
            service_installed: installed,
            pipe_ok: true,
        };
    }

    if installed && service_start_granted() {
        // Demand-start: registered but stopped is the normal post-reboot state.
        // The UI stays on the main switch; StartService has no UAC.
        return BootstrapInfo {
            state: BootstrapState::Ready,
            message: "Servis kurulu".into(),
            core_path,
            service_installed: true,
            pipe_ok: false,
        };
    }

    BootstrapInfo {
        state: BootstrapState::NeedsInstall,
        message: "İlk kurulum: offveil core servisi kurulacak (tek yönetici onayı)".into(),
        core_path,
        service_installed: installed,
        pipe_ok: false,
    }
}

/// Make the core reachable. `StartService` first; elevate `setup` only if the
/// service is missing or its DACL rejects start.
pub fn ensure_service(parent_hwnd: Option<isize>) -> Result<BootstrapInfo, String> {
    // A live socket alone does not establish a valid installation. A legacy
    // daemon can still answer after its canonical files disappeared; bypassing
    // start_installed here would return NeedsInstall without ever asking setup.
    match start_installed() {
        Ok(()) => return Ok(probe()),
        Err(e) if is_needs_install(&e) => { /* repair / first install */ }
        Err(e) => return Err(e),
    }

    let core = resolve_core_path().ok_or_else(|| {
        "offveil-core bulunamadı. Uygulamayı yeniden kurun.".to_string()
    })?;

    // The elevated installer quiesces the previous launchd job and restores
    // network state before replacing the payload, even if old IPC is stuck.
    elevate_setup(&core, parent_hwnd)?;
    #[cfg(target_os = "macos")]
    {
        *PAYLOAD_STALE.lock().unwrap() = None;
        if core_update_required() {
            return Err("Yeni core dosyaları kurulamadı; kurulumu yeniden deneyin".into());
        }
    }

    if wait_for_pipe(SETUP_PIPE_WAIT) {
        return Ok(BootstrapInfo {
            state: BootstrapState::Ready,
            message: "Servis kuruldu ve çalışıyor".into(),
            core_path: Some(core.display().to_string()),
            service_installed: true,
            pipe_ok: true,
        });
    }

    Err("Servis kuruldu ama IPC hazır olmadı (zaman aşımı). Core loglarına bakın.".into())
}

#[cfg(target_os = "macos")]
static PAYLOAD_STALE: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);

fn core_update_required() -> bool {
    #[cfg(target_os = "macos")]
    {
        if !service_installed() {
            return false;
        }
        let mut cached = PAYLOAD_STALE.lock().unwrap();
        *cached.get_or_insert_with(|| {
            // Only compare packaged payloads. Development / canonical-only runs
            // must not trigger elevation or compare the installed file to itself.
            let Ok(exe) = env::current_exe() else {
                return false;
            };
            let Some(dir) = exe.parent() else {
                return false;
            };
            if dir.file_name().is_none_or(|name| name != "MacOS") {
                return false;
            }
            let installed = Path::new(darwin::CANONICAL_CORE).parent().unwrap();
            let source = if dir.join("offveil-core").is_file() {
                dir.to_path_buf()
            } else {
                dir.parent().unwrap().join("Resources")
            };
            !crate::payload::matches(&source, installed)
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Finish network cleanup and wait for the old daemon before replacing code.
#[cfg(target_os = "macos")]
pub fn stop_for_update() -> Result<(), String> {
    // Protection can be off while an earlier start still owns the engine lock.
    // Ask launchd to stop the installed service; never depend on engine RPC here.
    if !service_installed() {
        return Ok(());
    }
    darwin::stop_launchd()
}

fn elevate_setup(core: &Path, parent_hwnd: Option<isize>) -> Result<(), String> {
    let _dialog_guard = crate::begin_native_dialog();
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, RPC_E_CHANGED_MODE, S_FALSE, S_OK, WAIT_OBJECT_0,
            WAIT_TIMEOUT,
        };
        use windows_sys::Win32::System::Com::{
            CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        };
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
        use windows_sys::Win32::UI::Shell::{
            ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

        struct ComGuard(bool);
        impl Drop for ComGuard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe { CoUninitialize() };
                }
            }
        }
        let hr = unsafe {
            CoInitializeEx(
                std::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        let _com = ComGuard(hr == S_OK || hr == S_FALSE);
        if hr < 0 && hr != RPC_E_CHANGED_MODE {
            return Err(format!("elevate: CoInitializeEx {hr:#x}"));
        }

        let file: Vec<u16> = core
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let params: Vec<u16> = "setup".encode_utf16().chain(std::iter::once(0)).collect();
        let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();

        let mut info = unsafe { std::mem::zeroed::<SHELLEXECUTEINFOW>() };
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        if let Some(hwnd) = parent_hwnd {
            info.hwnd = hwnd as *mut std::ffi::c_void;
        }
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;

        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                return Err(
                    "Kurulum iptal edildi veya başarısız (UAC reddedilmiş olabilir)".into(),
                );
            }
            return Err(format!("elevate: ShellExecuteEx {err}"));
        }
        if info.hProcess.is_null() {
            return Err("elevate: süreç henüz oluşmadı".into());
        }

        let wait = unsafe { WaitForSingleObject(info.hProcess, 90_000) };
        let mut exit: u32 = 1;
        let got = unsafe { GetExitCodeProcess(info.hProcess, &mut exit) };
        unsafe { CloseHandle(info.hProcess) };

        if wait == WAIT_TIMEOUT {
            return Err("Servis kurulumu zaman aşımına uğradı".into());
        }
        if wait != WAIT_OBJECT_0 || got == 0 {
            return Err("Kurulum iptal edildi veya başarısız (UAC reddedilmiş olabilir)".into());
        }
        if exit != 0 {
            return Err(format!("offveil-core setup çıkış kodu {exit}"));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = parent_hwnd;
        darwin::elevate_setup(core)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (core, parent_hwnd);
        Err("Bu platformda servis kurulumu yok".into())
    }
}

/// Darwin LaunchDaemon control. Windows SCM stays in the `cfg(windows)` blocks above.
#[allow(dead_code)]
mod darwin {
    #[allow(dead_code)]
    pub const LAUNCH_DAEMON_PLIST: &str = "/Library/LaunchDaemons/offveil-core.plist";
    #[allow(dead_code)]
    pub const CANONICAL_CORE: &str = "/Library/Application Support/offveil/offveil-core";
    #[allow(dead_code)]
    pub const SUDOERS_PATH: &str = "/etc/sudoers.d/offveil";

    /// Same quoting as offveil-core `appservice.ElevateScript`.
    pub fn elevate_script(exe: &std::path::Path, user: &str, action: &str) -> String {
        let shell = format!(
            "OFFVEIL_SETUP_USER={} {} {}",
            sh_quote(user),
            sh_quote(&exe.display().to_string()),
            sh_quote(action)
        );
        format!(
            "do shell script {} with administrator privileges",
            as_quote(&shell)
        )
    }

    fn sh_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', r#"'"'"'"#))
    }

    fn as_quote(s: &str) -> String {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }

    pub fn sudo_needs_install(stderr: &str) -> bool {
        let s = stderr.to_ascii_lowercase();
        s.contains("password is required")
            || s.contains("a terminal is required")
            || s.contains("not allowed to execute")
            || s.contains("no such file")
    }

    /// kickstart does not replace an already-running, unresponsive job. Recover
    /// once through managed stop (including DNS restoration), then start fresh.
    /// This runs before the protection RPC; never replay a timed-out start RPC.
    #[cfg(any(target_os = "macos", test))]
    pub fn start_responsive_service(
        mut start: impl FnMut() -> Result<(), String>,
        mut stop: impl FnMut() -> Result<(), String>,
        mut ready: impl FnMut() -> bool,
    ) -> Result<(), String> {
        start()?;
        if ready() {
            return Ok(());
        }
        eprintln!("offveil: daemon did not answer ping; attempting managed recovery");
        stop()?;
        start()?;
        if ready() {
            return Ok(());
        }
        Err("Servis yeniden başlatıldı ama IPC yanıt vermiyor; destek dosyasını kaydedin".into())
    }

    #[cfg(target_os = "macos")]
    pub fn start_launchd() -> Result<(), String> {
        use std::process::Command;

        let exe = std::path::Path::new(CANONICAL_CORE);
        if !exe.is_file() {
            return Err(format!(
                "{} offveil-core LaunchDaemon not installed",
                super::NEEDS_INSTALL
            ));
        }
        let output = crate::command::run(
            Command::new("/usr/bin/sudo").args(["-n", CANONICAL_CORE, "start"]),
            std::time::Duration::from_secs(30),
        )?;
        if output.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&output.stderr);
        if sudo_needs_install(&err) {
            return Err(format!("{} sudo start: {err}", super::NEEDS_INSTALL));
        }
        Err(format!("launchctl start: {}", err.trim()))
    }

    #[cfg(target_os = "macos")]
    pub fn stop_launchd() -> Result<(), String> {
        use std::process::Command;
        let output = crate::command::run(
            Command::new("/usr/bin/sudo").args(["-n", CANONICAL_CORE, "stop"]),
            std::time::Duration::from_secs(75),
        )?;
        if output.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&output.stderr);
        if sudo_needs_install(&err) {
            return Err(format!("{} sudo stop: {err}", super::NEEDS_INSTALL));
        }
        Err(format!("Sistem servisi durdurulamadı: {}", err.trim()))
    }

    #[cfg(target_os = "macos")]
    pub fn elevate_setup(core: &std::path::Path) -> Result<(), String> {
        use std::process::Command;
        use std::time::Duration;

        if !core.is_file() {
            return Err("offveil-core bulunamadı".into());
        }
        let user = std::env::var("USER").unwrap_or_default();
        let script = elevate_script(core, &user, "setup");
        let output = crate::command::run(
            Command::new("/usr/bin/osascript").args(["-e", &script]),
            Duration::from_secs(120),
        )?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let low = stderr.to_ascii_lowercase();
        if low.contains("canceled") || low.contains("cancelled") || low.contains("-128") {
            return Err("Kurulum iptal edildi (yönetici onayı reddedildi)".into());
        }
        Err(format!(
            "offveil-core setup çıkış kodu {}: {}",
            output.status.code().unwrap_or(1),
            stderr.trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_denied_and_missing_need_elevation() {
        assert!(elevation_required(ERROR_ACCESS_DENIED));
        assert!(elevation_required(ERROR_SERVICE_DOES_NOT_EXIST));
        assert!(!elevation_required(ERROR_SERVICE_ALREADY_RUNNING));
        assert!(!elevation_required(1053));
    }

    #[test]
    fn needs_install_prefix() {
        assert!(is_needs_install(&format!("{NEEDS_INSTALL} OpenService: 5")));
        assert!(!is_needs_install("StartService: 1053"));
        assert!(!is_needs_install("servis başladı ama IPC hazır olmadı"));
    }

    #[test]
    fn elevate_script_matches_core_contract() {
        let s = darwin::elevate_script(
            std::path::Path::new("/Library/Application Support/offveil/offveil-core"),
            "eray",
            "setup",
        );
        assert!(s.contains("with administrator privileges"));
        assert!(s.contains("OFFVEIL_SETUP_USER="));
        assert!(s.contains("setup"));
        assert!(s.contains("Application Support"));
        assert!(!s.contains("Network Extension"));
    }

    #[test]
    fn sudo_password_prompt_means_needs_install() {
        assert!(darwin::sudo_needs_install("sudo: a password is required\n"));
        assert!(darwin::sudo_needs_install(
            "sudo: a terminal is required to read the password"
        ));
        assert!(!darwin::sudo_needs_install("launchctl start: failed: 5"));
    }

    #[test]
    fn hung_daemon_is_stopped_before_a_single_restart() {
        use std::cell::RefCell;
        let calls = RefCell::new(Vec::new());
        let mut checks = 0;
        darwin::start_responsive_service(
            || {
                calls.borrow_mut().push("start");
                Ok(())
            },
            || {
                calls.borrow_mut().push("stop");
                Ok(())
            },
            || {
                checks += 1;
                checks == 2
            },
        )
        .unwrap();
        assert_eq!(*calls.borrow(), ["start", "stop", "start"]);
    }

    #[test]
    fn responsive_daemon_is_not_restarted() {
        darwin::start_responsive_service(
            || Ok(()),
            || panic!("responsive daemon must stay running"),
            || true,
        )
        .unwrap();
    }

    #[test]
    fn recovery_does_not_start_over_failed_network_cleanup() {
        let mut starts = 0;
        let err = darwin::start_responsive_service(
            || {
                starts += 1;
                Ok(())
            },
            || Err("DNS restoration failed".into()),
            || false,
        )
        .unwrap_err();
        assert_eq!(starts, 1);
        assert_eq!(err, "DNS restoration failed");
    }

    #[test]
    fn recovery_is_bounded_and_preserves_setup_errors() {
        let mut starts = 0;
        assert!(darwin::start_responsive_service(
            || {
                starts += 1;
                Ok(())
            },
            || Ok(()),
            || false,
        )
        .unwrap_err()
        .contains("IPC"));
        assert_eq!(starts, 2);
        assert!(is_needs_install(
            &darwin::start_responsive_service(
                || Err(format!("{NEEDS_INSTALL} missing canonical core")),
                || panic!("setup error must not trigger recovery"),
                || panic!("setup error must not wait"),
            )
            .unwrap_err()
        ));
    }
}
