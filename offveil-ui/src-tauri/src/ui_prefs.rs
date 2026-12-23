//! Lightweight UI preferences persisted on disk so the tray host can apply
//! icon, locale, popup theme, and auto-update settings before any WebView is
//! created (e.g. `--tray` startup or after idle WebView disposal).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UiPrefs {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub dark_theme: Option<bool>,
    #[serde(default)]
    pub app_icon: Option<String>,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub auto_download_updates: bool,
    #[serde(default = "default_true")]
    pub notifications: bool,
    #[serde(default)]
    pub full_protection: bool,
}

fn default_true() -> bool {
    true
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            locale: None,
            dark_theme: None,
            app_icon: None,
            auto_check_updates: true,
            auto_download_updates: false,
            notifications: true,
            full_protection: false,
        }
    }
}

pub struct UiPrefsStore {
    inner: Mutex<StoreState>,
}

struct StoreState {
    loaded: bool,
    had_file: bool,
    prefs: UiPrefs,
}

impl Default for UiPrefsStore {
    fn default() -> Self {
        Self {
            inner: Mutex::new(StoreState {
                loaded: false,
                had_file: false,
                prefs: UiPrefs::default(),
            }),
        }
    }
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

fn prefs_path(app: &AppHandle) -> PathBuf {
    let dir = app
        .path()
        .app_config_dir()
        .unwrap_or_else(|_| fallback_config_dir());
    dir.join("ui-prefs.json")
}

fn read_from_path(path: &Path) -> (UiPrefs, bool) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (UiPrefs::default(), false);
    };
    match serde_json::from_str::<UiPrefs>(&raw) {
        Ok(mut prefs) => {
            normalize(&mut prefs);
            (prefs, true)
        }
        Err(_) => (UiPrefs::default(), false),
    }
}

fn write_to_path(path: &Path, prefs: &UiPrefs) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("ui prefs dir: {e}"))?;
    }
    let data = serde_json::to_vec_pretty(prefs).map_err(|e| format!("ui prefs encode: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, &data).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(path, &data).map_err(|e| format!("ui prefs write: {e}"))
}

fn normalize(prefs: &mut UiPrefs) {
    if let Some(ref loc) = prefs.locale {
        if loc.eq_ignore_ascii_case("en") {
            prefs.locale = Some("en".into());
        } else if loc.eq_ignore_ascii_case("tr") {
            prefs.locale = Some("tr".into());
        } else {
            prefs.locale = None;
        }
    }
    if let Some(ref icon) = prefs.app_icon {
        if icon == "default" {
            prefs.app_icon = Some("default".into());
        } else {
            prefs.app_icon = Some("system".into());
        }
    }
}

impl UiPrefsStore {
    pub fn get(&self, app: &AppHandle) -> UiPrefs {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.loaded {
            let (prefs, had_file) = read_from_path(&prefs_path(app));
            guard.prefs = prefs;
            guard.had_file = had_file;
            guard.loaded = true;
        }
        guard.prefs.clone()
    }

    pub fn has_persisted_file(&self, app: &AppHandle) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.loaded {
            let (prefs, had_file) = read_from_path(&prefs_path(app));
            guard.prefs = prefs;
            guard.had_file = had_file;
            guard.loaded = true;
        }
        guard.had_file
    }

    pub fn update<F>(&self, app: &AppHandle, mutate: F) -> UiPrefs
    where
        F: FnOnce(&mut UiPrefs),
    {
        let path = prefs_path(app);
        let to_write = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.loaded {
                let (prefs, had_file) = read_from_path(&path);
                guard.prefs = prefs;
                guard.had_file = had_file;
                guard.loaded = true;
            }
            let prev = guard.prefs.clone();
            mutate(&mut guard.prefs);
            normalize(&mut guard.prefs);
            let changed = guard.prefs != prev || !guard.had_file;
            if changed {
                guard.had_file = true;
                Some(guard.prefs.clone())
            } else {
                None
            }
        };
        if let Some(prefs) = to_write {
            if let Err(err) = write_to_path(&path, &prefs) {
                eprintln!("offveil ui_prefs: {err}");
            }
            prefs
        } else {
            self.get(app)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_returns_defaults() {
        let dir = std::env::temp_dir().join(format!("offveil-ui-prefs-{}", uuid::Uuid::new_v4()));
        let path = dir.join("ui-prefs.json");
        let (prefs, existed) = read_from_path(&path);
        assert!(!existed);
        assert_eq!(prefs, UiPrefs::default());
        assert!(prefs.auto_check_updates);
        assert!(!prefs.auto_download_updates);
    }

    #[test]
    fn roundtrip_and_normalization() {
        let dir = std::env::temp_dir().join(format!("offveil-ui-prefs-{}", uuid::Uuid::new_v4()));
        let path = dir.join("ui-prefs.json");
        let mut prefs = UiPrefs {
            locale: Some("EN".into()),
            dark_theme: Some(false),
            app_icon: Some("default".into()),
            auto_check_updates: false,
            auto_download_updates: true,
            notifications: false,
            full_protection: true,
        };
        normalize(&mut prefs);
        write_to_path(&path, &prefs).unwrap();

        let (loaded, existed) = read_from_path(&path);
        assert!(existed);
        assert_eq!(loaded.locale.as_deref(), Some("en"));
        assert_eq!(loaded.dark_theme, Some(false));
        assert_eq!(loaded.app_icon.as_deref(), Some("default"));
        assert!(!loaded.auto_check_updates);
        assert!(loaded.auto_download_updates);
        assert!(!loaded.notifications);
        assert!(loaded.full_protection);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notifications_are_on_for_files_written_before_the_setting() {
        let prefs: UiPrefs = serde_json::from_str(r#"{"locale":"tr"}"#).unwrap();
        assert!(prefs.notifications);
        assert!(!prefs.full_protection);
    }

    #[test]
    fn malformed_json_falls_back_to_defaults() {
        let dir = std::env::temp_dir().join(format!("offveil-ui-prefs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ui-prefs.json");
        std::fs::write(&path, b"{not valid json").unwrap();

        let (loaded, existed) = read_from_path(&path);
        assert!(!existed);
        assert_eq!(loaded, UiPrefs::default());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
