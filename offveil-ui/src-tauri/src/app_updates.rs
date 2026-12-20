//! Pick the update channel (stable, or beta for prerelease installs), discover
//! Mac releases on that channel, then orchestrate Tauri's signed updater from
//! Rust so checks and downloads survive idle WebView disposal.

use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::ui_prefs::UiPrefsStore;
use crate::QUITTING;

const REPO_DOWNLOADS: &str = "https://github.com/erayselim/offveil/releases/download/";

/// Windows beta installs read this pointer instead of GitHub Latest. Every
/// release, beta or stable, updates it, so beta installs also reach stable.
const BETA_ENDPOINT: &str =
    "https://github.com/erayselim/offveil/releases/download/updates-beta/latest-beta.json";

const FLASH_DURATION: Duration = Duration::from_secs(5);
const STARTUP_CHECK_DELAY: Duration = Duration::from_secs(4);
const AUTO_CHECK_COOLDOWN: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum UpdatePhase {
    Idle,
    Checking,
    UpToDate,
    Failed,
    Available,
    Downloading,
    Ready,
    Installing,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePrefs {
    pub auto_check: bool,
    pub auto_download: bool,
}

impl Default for UpdatePrefs {
    fn default() -> Self {
        Self {
            auto_check: true,
            auto_download: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStateSnapshot {
    pub phase: UpdatePhase,
    pub version: Option<String>,
    pub body: Option<String>,
    pub download_pct: u8,
    pub dialog_error: Option<String>,
    pub prefs: UpdatePrefs,
}

struct UpdateInner {
    phase: UpdatePhase,
    pending: Option<Update>,
    downloaded_bytes: Option<Vec<u8>>,
    download_pct: u8,
    dialog_error: Option<String>,
    prefs: UpdatePrefs,
    in_flight: bool,
    user_waiting: bool,
    install_after: bool,
    auto_downloaded_ver: Option<String>,
    last_auto_check_ok_at: Option<Instant>,
    flash_gen: u64,
}

impl UpdateInner {
    fn new(prefs: UpdatePrefs) -> Self {
        Self {
            phase: UpdatePhase::Idle,
            pending: None,
            downloaded_bytes: None,
            download_pct: 0,
            dialog_error: None,
            prefs,
            in_flight: false,
            user_waiting: false,
            install_after: false,
            auto_downloaded_ver: None,
            last_auto_check_ok_at: None,
            flash_gen: 0,
        }
    }

    fn snapshot(&self) -> UpdateStateSnapshot {
        UpdateStateSnapshot {
            phase: self.phase,
            version: self.pending.as_ref().map(|u| u.version.clone()),
            body: self.pending.as_ref().and_then(|u| u.body.clone()),
            download_pct: self.download_pct,
            dialog_error: self.dialog_error.clone(),
            prefs: self.prefs,
        }
    }
}

pub struct UpdateManager {
    inner: Mutex<UpdateInner>,
}

impl UpdateManager {
    pub fn new(prefs: UpdatePrefs) -> Self {
        Self {
            inner: Mutex::new(UpdateInner::new(prefs)),
        }
    }

    pub fn snapshot(&self) -> UpdateStateSnapshot {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.snapshot()
    }

    pub fn is_installing(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.phase == UpdatePhase::Installing
    }

    fn emit_snapshot(app: &AppHandle, snapshot: &UpdateStateSnapshot) {
        let _ = app.emit("update-state", snapshot);
    }

    fn schedule_flash_clear(app: AppHandle, gen: u64, kind: UpdatePhase) {
        tauri::async_runtime::spawn(async move {
            tokio_sleep(FLASH_DURATION).await;
            let mgr = app.state::<UpdateManager>();
            let snapshot = {
                let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                if guard.flash_gen == gen && guard.phase == kind {
                    guard.phase = UpdatePhase::Idle;
                    Some(guard.snapshot())
                } else {
                    None
                }
            };
            if let Some(snap) = snapshot {
                Self::emit_snapshot(&app, &snap);
            }
        });
    }
}

async fn tokio_sleep(duration: Duration) {
    let _ = tauri::async_runtime::spawn_blocking(move || {
        std::thread::sleep(duration);
    })
    .await;
}

/// An unpublished feed is allowed; network failures must be shown as failures.
fn is_no_newer_release(err: &str) -> bool {
    let s = err.to_ascii_lowercase();
    if s.contains("mac update discovery:") || s.contains("mac release json:") {
        return false;
    }
    s.contains("404") || s.contains("no release")
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    state: String,
}

/// A prerelease install follows the beta channel; a stable install never
/// sees prereleases. There is no setting: installing a beta opts in.
fn beta_channel(current: &semver::Version) -> bool {
    !current.pre.is_empty()
}

fn mac_manifest_name(version: &semver::Version) -> &'static str {
    if version.pre.is_empty() {
        "latest-mac.json"
    } else {
        "latest-mac-beta.json"
    }
}

// Do not use GitHub Latest: it excludes prereleases and may be Windows-only.
fn newest_manifest(
    releases: &[Release],
    current: &semver::Version,
) -> Option<(semver::Version, reqwest::Url)> {
    let beta = beta_channel(current);
    releases
        .iter()
        .filter(|r| !r.draft)
        .filter_map(|r| {
            let version =
                semver::Version::parse(r.tag_name.strip_prefix('v').unwrap_or(&r.tag_name)).ok()?;
            if version <= *current || (!beta && !version.pre.is_empty()) {
                return None;
            }
            let manifest = mac_manifest_name(&version);
            let asset = r
                .assets
                .iter()
                .find(|a| a.name == manifest && a.state == "uploaded")?;
            let archive = r
                .assets
                .iter()
                .find(|a| a.name.ends_with("_aarch64.app.tar.gz") && a.state == "uploaded")?;
            if !r
                .assets
                .iter()
                .any(|a| a.name == format!("{}.sig", archive.name) && a.state == "uploaded")
            {
                return None;
            }
            let mut expected = reqwest::Url::parse(REPO_DOWNLOADS).ok()?;
            expected
                .path_segments_mut()
                .ok()?
                .pop_if_empty()
                .extend([r.tag_name.as_str(), manifest]);
            if reqwest::Url::parse(&asset.browser_download_url).ok()? != expected {
                return None;
            }
            Some((version, expected))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
}

fn release_client() -> Result<reqwest::Client, String> {
    // Discovery runs before the updater's own request, which would normally
    // initialize ring. reqwest/rustls-no-provider otherwise panics here.
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .user_agent(concat!("offveil/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())
}

async fn mac_manifest(
    current: &semver::Version,
) -> Result<Option<(semver::Version, reqwest::Url)>, String> {
    let client = release_client()?;
    let mut releases = Vec::new();
    // Bound discovery to the most recent 300 published releases / 3 requests.
    for page in 1..=3 {
        let batch = client
            .get(format!(
                "https://api.github.com/repos/erayselim/offveil/releases?per_page=100&page={page}"
            ))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
            .send()
            .await
            .map_err(|e| format!("Mac update discovery: {e}"))?
            .error_for_status()
            .map_err(|e| format!("Mac update discovery: {e}"))?
            .json::<Vec<Release>>()
            .await
            .map_err(|e| format!("Mac release JSON: {e}"))?;
        let last_page = batch.len() < 100;
        releases.extend(batch);
        if last_page {
            break;
        }
    }
    Ok(newest_manifest(&releases, current))
}

async fn discover_update(app: &AppHandle) -> Result<Option<Update>, String> {
    let mut builder = app.updater_builder().timeout(Duration::from_secs(20));
    let mut expected_version = None;
    if cfg!(target_os = "macos") {
        let current = &app.package_info().version;
        let Some((version, url)) = mac_manifest(current).await? else {
            return Ok(None);
        };
        expected_version = Some(version.to_string());
        builder = builder.endpoints(vec![url]).map_err(|e| e.to_string())?;
    } else if beta_channel(&app.package_info().version) {
        let url = reqwest::Url::parse(BETA_ENDPOINT).map_err(|e| e.to_string())?;
        builder = builder.endpoints(vec![url]).map_err(|e| e.to_string())?;
    }
    let Some(update) = builder
        .build()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    if expected_version
        .as_deref()
        .is_some_and(|v| v != update.version)
    {
        return Err("Mac release tag and update manifest versions differ".into());
    }
    Ok(Some(update))
}

pub fn spawn_startup_check(app: &AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio_sleep(STARTUP_CHECK_DELAY).await;
        if QUITTING.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let auto_check = {
            let mgr = handle.state::<UpdateManager>();
            mgr.snapshot().prefs.auto_check
        };
        if auto_check {
            trigger_check(handle, true);
        }
    });
}

pub fn trigger_silent_check_if_enabled(app: &AppHandle) {
    let auto_check = {
        let mgr = app.state::<UpdateManager>();
        mgr.snapshot().prefs.auto_check
    };
    if auto_check {
        trigger_check(app.clone(), true);
    }
}

pub fn trigger_check(app: AppHandle, silent: bool) {
    let should_spawn = {
        let mgr = app.state::<UpdateManager>();
        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
        match guard.phase {
            UpdatePhase::Downloading
            | UpdatePhase::Installing
            | UpdatePhase::Available
            | UpdatePhase::Ready => return,
            _ => {}
        }
        if silent {
            if let Some(last) = guard.last_auto_check_ok_at {
                if last.elapsed() < AUTO_CHECK_COOLDOWN {
                    return;
                }
            }
        }
        if guard.in_flight {
            if !silent {
                guard.user_waiting = true;
                guard.flash_gen += 1;
                guard.phase = UpdatePhase::Checking;
                let snap = guard.snapshot();
                drop(guard);
                UpdateManager::emit_snapshot(&app, &snap);
            }
            return;
        }
        guard.in_flight = true;
        guard.dialog_error = None;
        if !silent {
            guard.user_waiting = true;
            guard.flash_gen += 1;
            guard.phase = UpdatePhase::Checking;
            let snap = guard.snapshot();
            drop(guard);
            UpdateManager::emit_snapshot(&app, &snap);
        }
        true
    };

    if !should_spawn {
        return;
    }

    tauri::async_runtime::spawn(async move {
        let result = discover_update(&app).await;
        let (snap, flash, auto_download) = {
            let mgr = app.state::<UpdateManager>();
            let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.in_flight = false;
            let show_result = guard.user_waiting;
            guard.user_waiting = false;

            match result {
                Ok(Some(update)) => {
                    guard.last_auto_check_ok_at = Some(Instant::now());
                    let ver = update.version.clone();
                    guard.pending = Some(update);
                    guard.downloaded_bytes = None;
                    guard.download_pct = 0;
                    guard.auto_downloaded_ver = None;
                    guard.phase = UpdatePhase::Available;
                    let should_auto_download = guard.prefs.auto_download
                        && guard.auto_downloaded_ver.as_deref() != Some(ver.as_str());
                    if should_auto_download {
                        guard.auto_downloaded_ver = Some(ver);
                    }
                    (guard.snapshot(), None, should_auto_download)
                }
                Ok(None) => {
                    guard.last_auto_check_ok_at = Some(Instant::now());
                    guard.pending = None;
                    guard.downloaded_bytes = None;
                    if show_result {
                        guard.flash_gen += 1;
                        let gen = guard.flash_gen;
                        guard.phase = UpdatePhase::UpToDate;
                        (guard.snapshot(), Some((gen, UpdatePhase::UpToDate)), false)
                    } else {
                        guard.phase = UpdatePhase::Idle;
                        (guard.snapshot(), None, false)
                    }
                }
                Err(err) => {
                    guard.pending = None;
                    guard.downloaded_bytes = None;
                    if is_no_newer_release(&err) {
                        guard.last_auto_check_ok_at = Some(Instant::now());
                        if show_result {
                            guard.flash_gen += 1;
                            let gen = guard.flash_gen;
                            guard.phase = UpdatePhase::UpToDate;
                            (guard.snapshot(), Some((gen, UpdatePhase::UpToDate)), false)
                        } else {
                            guard.phase = UpdatePhase::Idle;
                            (guard.snapshot(), None, false)
                        }
                    } else if show_result {
                        guard.flash_gen += 1;
                        let gen = guard.flash_gen;
                        guard.phase = UpdatePhase::Failed;
                        (guard.snapshot(), Some((gen, UpdatePhase::Failed)), false)
                    } else {
                        guard.phase = UpdatePhase::Idle;
                        (guard.snapshot(), None, false)
                    }
                }
            }
        };

        UpdateManager::emit_snapshot(&app, &snap);
        if let Some((gen, kind)) = flash {
            UpdateManager::schedule_flash_clear(app.clone(), gen, kind);
        }
        if auto_download {
            trigger_download(app, false);
        }
    });
}

pub fn trigger_download(app: AppHandle, install_after: bool) {
    let update = {
        let mgr = app.state::<UpdateManager>();
        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pending) = guard.pending.clone() else {
            return;
        };
        match guard.phase {
            UpdatePhase::Installing => return,
            UpdatePhase::Downloading => {
                if install_after {
                    guard.install_after = true;
                }
                return;
            }
            UpdatePhase::Ready => {
                drop(guard);
                if install_after {
                    trigger_install(app);
                }
                return;
            }
            _ => {}
        }
        guard.install_after = install_after;
        guard.dialog_error = None;
        guard.download_pct = 0;
        guard.downloaded_bytes = None;
        guard.phase = UpdatePhase::Downloading;
        let snap = guard.snapshot();
        drop(guard);
        UpdateManager::emit_snapshot(&app, &snap);
        pending
    };

    tauri::async_runtime::spawn(async move {
        let mut downloaded: u64 = 0;
        let mut last_pct: u8 = 0;
        let app_for_progress = app.clone();
        let download_res = update
            .download(
                |chunk_len, content_len| {
                    downloaded = downloaded.saturating_add(chunk_len as u64);
                    if let Some(total) = content_len.filter(|t| *t > 0) {
                        let pct = ((downloaded.saturating_mul(100)) / total).min(100) as u8;
                        if pct != last_pct {
                            last_pct = pct;
                            let mgr = app_for_progress.state::<UpdateManager>();
                            let snap = {
                                let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                                guard.download_pct = pct;
                                guard.snapshot()
                            };
                            UpdateManager::emit_snapshot(&app_for_progress, &snap);
                        }
                    }
                },
                || {},
            )
            .await;

        let (snap, should_install) = {
            let mgr = app.state::<UpdateManager>();
            let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
            match download_res {
                Ok(bytes) => {
                    guard.downloaded_bytes = Some(bytes);
                    guard.download_pct = 100;
                    guard.phase = UpdatePhase::Ready;
                    let install_now = guard.install_after;
                    (guard.snapshot(), install_now)
                }
                Err(err) => {
                    guard.dialog_error = Some(err.to_string());
                    guard.download_pct = 0;
                    guard.downloaded_bytes = None;
                    guard.phase = UpdatePhase::Available;
                    (guard.snapshot(), false)
                }
            }
        };

        UpdateManager::emit_snapshot(&app, &snap);
        if should_install {
            trigger_install(app);
        }
    });
}

pub fn trigger_install(app: AppHandle) {
    let (update, bytes) = {
        let mgr = app.state::<UpdateManager>();
        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.phase == UpdatePhase::Installing {
            return;
        }
        let Some(update) = guard.pending.clone() else {
            return;
        };
        let Some(bytes) = guard.downloaded_bytes.take() else {
            return;
        };
        guard.dialog_error = None;
        guard.phase = UpdatePhase::Installing;
        let snap = guard.snapshot();
        drop(guard);
        UpdateManager::emit_snapshot(&app, &snap);
        (update, bytes)
    };

    tauri::async_runtime::spawn(async move {
        if let Err(err) = crate::prepare_update_for_install().await {
            crate::cancel_update_after_error();
            let mgr = app.state::<UpdateManager>();
            let snap = {
                let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.downloaded_bytes = Some(bytes);
                guard.dialog_error = Some(err);
                guard.phase = UpdatePhase::Ready;
                guard.snapshot()
            };
            UpdateManager::emit_snapshot(&app, &snap);
            return;
        }

        let install_res = tauri::async_runtime::spawn_blocking(move || {
            let res = update.install(&bytes).map_err(|e| e.to_string());
            (res, bytes)
        })
        .await;

        match install_res {
            Ok((Ok(()), _)) => {
                crate::finish_update_after_install(&app);
            }
            Ok((Err(err), bytes)) => {
                crate::cancel_update_after_error();
                let mgr = app.state::<UpdateManager>();
                let snap = {
                    let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.downloaded_bytes = Some(bytes);
                    guard.dialog_error = Some(err);
                    guard.phase = UpdatePhase::Ready;
                    guard.snapshot()
                };
                UpdateManager::emit_snapshot(&app, &snap);
            }
            Err(join_err) => {
                crate::cancel_update_after_error();
                let mgr = app.state::<UpdateManager>();
                let snap = {
                    let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.dialog_error = Some(format!("install task: {join_err}"));
                    guard.phase = UpdatePhase::Available;
                    guard.snapshot()
                };
                UpdateManager::emit_snapshot(&app, &snap);
            }
        }
    });
}

#[tauri::command]
pub fn update_get_state(mgr: State<'_, UpdateManager>) -> UpdateStateSnapshot {
    mgr.snapshot()
}

#[tauri::command]
pub fn update_check(app: AppHandle, silent: bool) {
    trigger_check(app, silent);
}

#[tauri::command]
pub fn update_start_download(app: AppHandle, install_after: bool) {
    trigger_download(app, install_after);
}

#[tauri::command]
pub fn update_install(app: AppHandle) {
    trigger_install(app);
}

#[tauri::command]
pub fn update_cancel_install_after(mgr: State<'_, UpdateManager>) {
    let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
    if guard.phase == UpdatePhase::Downloading {
        guard.install_after = false;
    }
}

#[tauri::command]
pub fn update_set_prefs(app: AppHandle, prefs: UpdatePrefs) -> UpdateStateSnapshot {
    let store = app.state::<UiPrefsStore>();
    store.update(&app, |p| {
        p.auto_check_updates = prefs.auto_check;
        p.auto_download_updates = prefs.auto_download;
    });

    let (snap, should_check, should_download) = {
        let mgr = app.state::<UpdateManager>();
        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prefs = prefs;
        let should_check = prefs.auto_check && guard.phase == UpdatePhase::Idle;
        let should_download = if prefs.auto_download && guard.phase == UpdatePhase::Available {
            if let Some(ref pending) = guard.pending {
                if guard.auto_downloaded_ver.as_deref() != Some(pending.version.as_str()) {
                    guard.auto_downloaded_ver = Some(pending.version.clone());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };
        (guard.snapshot(), should_check, should_download)
    };

    UpdateManager::emit_snapshot(&app, &snap);
    if should_download {
        trigger_download(app, false);
    } else if should_check {
        trigger_check(app, true);
    }
    snap
}

/// Migrate existing `localStorage` update preferences on first launch after
/// upgrading to Rust-persisted prefs; once persisted, Rust is authoritative.
#[tauri::command]
pub fn update_sync_prefs(app: AppHandle, prefs: UpdatePrefs) -> UpdateStateSnapshot {
    let store = app.state::<UiPrefsStore>();
    if store.has_persisted_file(&app) {
        return app.state::<UpdateManager>().snapshot();
    }
    update_set_prefs(app, prefs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_can_initialize_tls_before_the_updater() {
        release_client().unwrap();
    }

    #[test]
    fn no_newer_release_matches_unpublished_feed_only() {
        assert!(is_no_newer_release("status 404 Not Found"));
        assert!(is_no_newer_release("No release found"));
        assert!(!is_no_newer_release("Mac update discovery: 404"));
        assert!(!is_no_newer_release("Mac release JSON: 404"));
        assert!(!is_no_newer_release("dns error: failed to lookup"));
    }

    fn release(tag: &str, draft: bool, has_mac: bool) -> Release {
        let manifest = if tag.contains('-') {
            "latest-mac-beta.json"
        } else {
            "latest-mac.json"
        };
        Release {
            tag_name: tag.into(),
            draft,
            assets: if has_mac {
                vec![
                    Asset {
                        name: manifest.into(),
                        browser_download_url: format!("{REPO_DOWNLOADS}{tag}/{manifest}"),
                        state: "uploaded".into(),
                    },
                    Asset {
                        name: "offveil_aarch64.app.tar.gz".into(),
                        browser_download_url: String::new(),
                        state: "uploaded".into(),
                    },
                    Asset {
                        name: "offveil_aarch64.app.tar.gz.sig".into(),
                        browser_download_url: String::new(),
                        state: "uploaded".into(),
                    },
                ]
            } else {
                vec![]
            },
        }
    }

    #[test]
    fn finds_numeric_prerelease_order_ignoring_windows_and_drafts() {
        let releases = vec![
            release("v1.0.0-mac.9", false, true),
            release("v1.0.0-mac.10", false, true),
            release("v3.0.0", false, false),
            release("v4.0.0", true, true),
        ];
        let result =
            newest_manifest(&releases, &semver::Version::parse("1.0.0-mac.8").unwrap()).unwrap();
        assert_eq!(result.0.to_string(), "1.0.0-mac.10");
    }

    #[test]
    fn stable_beats_prerelease_and_never_downgrades() {
        let releases = vec![
            release("v1.0.0-mac.10", false, true),
            release("v1.0.0", false, true),
        ];
        assert_eq!(
            newest_manifest(&releases, &semver::Version::parse("1.0.0-mac.9").unwrap())
                .unwrap()
                .0
                .to_string(),
            "1.0.0"
        );
        assert!(newest_manifest(&releases, &semver::Version::parse("1.0.0").unwrap()).is_none());
    }

    #[test]
    fn shared_rc_upgrades_both_previous_mac_releases() {
        let releases = vec![release("v1.0.0-rc.1", false, true)];
        for version in ["1.0.0-mac.3", "1.0.0-mac.4"] {
            let selected =
                newest_manifest(&releases, &semver::Version::parse(version).unwrap()).unwrap();
            assert_eq!(selected.0.to_string(), "1.0.0-rc.1");
        }
    }

    #[test]
    fn rc_is_newer_than_the_previous_windows_versions() {
        let rc = semver::Version::parse("1.0.0-rc.1").unwrap();
        for prior in ["1.0.0-b4", "1.0.0-b5"] {
            assert!(rc > semver::Version::parse(prior).unwrap());
        }
    }

    #[test]
    fn private_beta_four_build_can_update_to_beta_five_or_final() {
        let current = semver::Version::parse("1.0.4-beta.4.1").unwrap();
        assert!(current > semver::Version::parse("1.0.4-beta.4").unwrap());
        assert!(semver::Version::parse("1.0.4-beta.5").unwrap() > current);
        assert!(semver::Version::parse("1.0.4").unwrap() > current);
    }

    #[test]
    fn rejects_manifest_outside_this_release() {
        let mut release = release("v1.0.1", false, true);
        release.assets[0].browser_download_url = "https://example.com/latest-mac.json".into();
        assert!(newest_manifest(&[release], &semver::Version::parse("1.0.0").unwrap()).is_none());
    }

    #[test]
    fn stable_never_sees_a_beta_but_a_beta_reaches_stable() {
        let beta = vec![release("v1.1.0-beta.1", false, true)];
        let stable = semver::Version::parse("1.0.3").unwrap();
        assert!(newest_manifest(&beta, &stable).is_none());
        let releases = vec![
            release("v1.1.0-beta.1", false, true),
            release("v1.1.0", false, true),
        ];
        let current = semver::Version::parse("1.1.0-beta.1").unwrap();
        assert_eq!(
            newest_manifest(&releases, &current).unwrap().0.to_string(),
            "1.1.0"
        );
        assert!(beta_channel(&current) && !beta_channel(&stable));
    }

    #[test]
    fn prerelease_installs_follow_the_beta_channel() {
        let releases = vec![release("v1.1.0-beta.1", false, true)];
        let current = semver::Version::parse("1.0.4-beta.4").unwrap();
        assert_eq!(
            newest_manifest(&releases, &current).unwrap().0.to_string(),
            "1.1.0-beta.1"
        );
    }

    #[test]
    fn a_beta_with_the_stable_manifest_name_is_ignored() {
        let mut beta = release("v1.1.0-beta.2", false, true);
        beta.assets[0].name = "latest-mac.json".into();
        beta.assets[0].browser_download_url =
            format!("{REPO_DOWNLOADS}v1.1.0-beta.2/latest-mac.json");
        let current = semver::Version::parse("1.1.0-beta.1").unwrap();
        assert!(newest_manifest(&[beta], &current).is_none());
    }

    #[test]
    fn beta_four_is_discovered_from_beta_three() {
        let releases = vec![
            release("v1.0.4-beta.3", false, true),
            release("v1.0.4-beta.4", false, true),
        ];
        let current = semver::Version::parse("1.0.4-beta.3").unwrap();
        assert_eq!(
            newest_manifest(&releases, &current).unwrap().0.to_string(),
            "1.0.4-beta.4"
        );
    }

    #[test]
    fn skips_releases_while_payloads_are_still_uploading() {
        let mut release = release("v1.0.1", false, true);
        release.assets[1].state = "open".into();
        assert!(newest_manifest(&[release], &semver::Version::parse("1.0.0").unwrap()).is_none());
        let mut release = self::release("v1.0.1", false, true);
        release.assets.pop();
        assert!(newest_manifest(&[release], &semver::Version::parse("1.0.0").unwrap()).is_none());
    }
}
