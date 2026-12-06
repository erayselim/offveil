export type Locale = "tr" | "en";

export type Messages = {
  protected: string;
  protectedHint: string;
  limited: string;
  limitedHint: string;
  offline: string;
  offlineHint: string;
  notProtected: string;
  notProtectedHint: string;
  broken: string;
  brokenHint: string;
  preparing: string;
  waitingAdmin: string;
  needsAdmin: string;
  starting: string;
  reconnecting: string;
  reconnectingHint: string;
  disconnecting: string;
  refresh: string;
  refreshing: string;
  connectionTest: string;
  diagnostics: string;
  diagnosticsSaving: string;
  autostart: string;
  autoconnect: string;
  toggleOn: string;
  toggleOff: string;
  show: string;
  quit: string;
  setupDoneNoPipe: string;
  openFolder: string;
  shareIssue: string;
  langTr: string;
  langEn: string;
  language: string;
  appearance: string;
  themeSystem: string;
  themeSystemHint: string;
  themeDark: string;
  themeDarkHint: string;
  themeLight: string;
  themeLightHint: string;
  appIcon: string;
  appIconHint: string;
  appIconDefault: string;
  appIconSystem: string;
  autostartHint: string;
  autoconnectHint: string;
  connectionTestOff: string;
  settings: string;
  back: string;
  hideToTray: string;
  close: string;
  cancel: string;
  closeConfirmTitle: string;
  closeConfirmHint: string;
  reset: string;
  resetConfirmTitle: string;
  resetConfirmHint: string;
  resetConfirm: string;
  resetting: string;
  resetDone: string;
  checkUpdates: string;
  checkingUpdates: string;
  upToDate: string;
  updateCheckFailed: string;
  updateAvailableTitle: string;
  updateAvailableHint: string;
  updateInstall: string;
  updateInstallCta: string;
  updateInstalling: string;
  updateDownloadAndInstall: string;
  updateLater: string;
  updateRestartHint: string;
  updating: string;
  updateDownloading: string;
  updateDownloadPct: string;
  autoCheckUpdates: string;
  autoCheckUpdatesHint: string;
  autoDownloadUpdates: string;
  autoDownloadUpdatesHint: string;
  whatsNew: string;
  whatsNewEmpty: string;
  creditsDesc: string;
  creditsLicense: string;
  creditsDevelopedBy: string;
  privateRelayHint: string;
  splitTunnel: string;
  splitTunnelMode: string;
  splitTunnelModeAll: string;
  splitTunnelModeInclusive: string;
  splitTunnelModeExclusive: string;
  splitTunnelSummaryAll: string;
  splitTunnelSummaryInclusive: string;
  splitTunnelSummaryExclusive: string;
  splitTunnelHintAll: string;
  splitTunnelHintInclusive: string;
  splitTunnelHintExclusive: string;
  splitTunnelAddFile: string;
  splitTunnelRunningApps: string;
  splitTunnelSearchPlaceholder: string;
  splitTunnelRefreshRunning: string;
  splitTunnelClearSearch: string;
  splitTunnelRunningLoading: string;
  splitTunnelRunningEmpty: string;
  splitTunnelRunningNoMatch: string;
  splitTunnelAdded: string;
  splitTunnelListTitle: string;
  splitTunnelEmptyInclusive: string;
  splitTunnelEmptyExclusive: string;
  splitTunnelRemoveApp: string;
  splitTunnelSaving: string;
  splitTunnelLimitReached: string;
};

const tr: Messages = {
  protected: "Koruma Aktif",
  protectedHint: "Güvenli gezinme ve tam erişim etkin",
  limited: "Sınırlı Koruma",
  limitedHint: "DNS koruması açık. Bazı engelli hizmetler için yol aranıyor.",
  offline: "Bağlantı Yok",
  offlineHint: "İnternet bağlantısı yok gibi görünüyor. Bağlantı gelince koruma sürer.",
  notProtected: "Koruma Kapalı",
  notProtectedHint: "Korumayı açmak için dokunun",
  broken: "Bozuldu",
  brokenHint: "Yenilemek için dokun.",
  preparing: "Hazırlanıyor…",
  waitingAdmin: "Servis kuruluyor. Açılırsa yönetici penceresini onaylayın.",
  needsAdmin: "Kurulumu tamamlamak için düğmeye basın.",
  starting: "Bağlanıyor…",
  reconnecting: "Yeniden bağlanıyor…",
  reconnectingHint: "Ağ bağlantısı yenileniyor. Koruma durumu doğrulanıyor.",
  disconnecting: "Kesiliyor…",
  refresh: "Yenile",
  refreshing: "Yenileniyor…",
  connectionTest: "Bağlantıyı kontrol et",
  diagnostics: "Destek dosyası al",
  diagnosticsSaving: "Destek dosyası hazırlanıyor…",
  autostart: "Başlangıçta çalıştır",
  autoconnect: "Otomatik bağlan",
  toggleOn: "Korumayı kapat",
  toggleOff: "Korumayı aç",
  show: "Göster",
  quit: "Çıkış",
  setupDoneNoPipe: "Kurulum tamamlandı ama servis henüz yanıt vermiyor.",
  openFolder: "Klasörü aç",
  shareIssue: "Issue’ya ekle",
  langTr: "Türkçe",
  langEn: "English",
  language: "Dil",
  appearance: "Görünüm",
  themeSystem: "Sistem",
  themeSystemHint: "Sistem temasını kullan",
  themeDark: "Koyu",
  themeDarkHint: "Koyu görünümü kullan",
  themeLight: "Açık",
  themeLightHint: "Açık görünümü kullan",
  appIcon: "Uygulama ikonu",
  appIconHint: "Sistem, ikonu sistem tepsisi / menü çubuğu görünümüne uyarlar.",
  appIconDefault: "Yeşil",
  appIconSystem: "Sistem",
  autostartHint: "Uygulama açılışta otomatik başlar.",
  autoconnectHint: "Uygulama açılınca koruma da başlar.",
  connectionTestOff: "Önce korumayı aç.",
  settings: "Ayarlar",
  back: "Geri",
  hideToTray: "Gizle",
  close: "Kapat",
  cancel: "Vazgeç",
  closeConfirmTitle: "offveil kapatılsın mı?",
  closeConfirmHint: "Koruma durur.",
  reset: "Değişiklikleri geri al",
  resetConfirmTitle: "Değişiklikler geri alınsın mı?",
  resetConfirmHint: "Koruma kapanır. DNS ve ağ ayarları eski haline döner.",
  resetConfirm: "Geri al",
  resetting: "Geri alınıyor…",
  resetDone: "Geri alındı.",
  checkUpdates: "Güncellemeleri denetle",
  checkingUpdates: "Denetleniyor…",
  upToDate: "Güncelsiniz.",
  updateCheckFailed: "Denetlenemedi.",
  updateAvailableTitle: "Güncelleme var",
  updateAvailableHint: "{version} sürümü indirilmeye hazır.",
  updateInstall: "Kur",
  updateInstallCta: "Güncellemeyi kur",
  updateInstalling: "Kuruluyor…",
  updateDownloadAndInstall: "İndir ve kur",
  updateLater: "Sonra",
  updateRestartHint: "offveil yeniden başlayacak.",
  updating: "Güncelleme hazırlanıyor…",
  updateDownloading: "İndiriliyor…",
  updateDownloadPct: "{percent}% indirildi",
  autoCheckUpdates: "Otomatik denetle",
  autoCheckUpdatesHint: "Açılışta yeni sürüm var mı bakar.",
  autoDownloadUpdates: "Otomatik indir",
  autoDownloadUpdatesHint: "Varsa arka planda indirir. Kurulum sizin onayınızla.",
  whatsNew: "Neler yeni",
  whatsNewEmpty: "Bu sürüm için not yok.",
  creditsDesc: "Özel ve açık erişim için yerel koruma.",
  creditsLicense: "Apache-2.0",
  creditsDevelopedBy: "Geliştiren",
  privateRelayHint: "iCloud Özel Aktarma kapalı olsun.",
  splitTunnel: "Bölünmüş tünelleme",
  splitTunnelMode: "Mod",
  splitTunnelModeAll: "Tümü",
  splitTunnelModeInclusive: "Yalnızca seçili",
  splitTunnelModeExclusive: "Hariç tut",
  splitTunnelSummaryAll: "Tüm uygulamalar",
  splitTunnelSummaryInclusive: "Yalnızca seçili · {count}",
  splitTunnelSummaryExclusive: "Hariç tutulanlar · {count}",
  splitTunnelHintAll: "Tüm uygulamalar koruma altındadır.",
  splitTunnelHintInclusive: "Yalnızca listedeki uygulamalar tünellenir.",
  splitTunnelHintExclusive: "Listedeki uygulamalar doğrudan bağlanır.",
  splitTunnelAddFile: "Dosyadan ekle",
  splitTunnelRunningApps: "Çalışan uygulamalar",
  splitTunnelSearchPlaceholder: "Uygulama ara…",
  splitTunnelRefreshRunning: "Listeyi yenile",
  splitTunnelClearSearch: "Aramayı temizle",
  splitTunnelRunningLoading: "Uygulamalar taranıyor…",
  splitTunnelRunningEmpty: "Çalışan uygulama bulunamadı.",
  splitTunnelRunningNoMatch: "Eşleşen uygulama yok.",
  splitTunnelAdded: "Eklendi",
  splitTunnelListTitle: "Uygulamalar",
  splitTunnelEmptyInclusive: "Liste boşken hiçbir uygulama tünellenmez.",
  splitTunnelEmptyExclusive: "Henüz hariç tutulan uygulama yok.",
  splitTunnelRemoveApp: "{name} kaldır",
  splitTunnelSaving: "Kaydediliyor…",
  splitTunnelLimitReached: "En fazla {max} uygulama eklenebilir.",
};

const en: Messages = {
  protected: "Protected",
  protectedHint: "Safe browsing and full access are active",
  limited: "Limited Protection",
  limitedHint: "DNS protection is on. Still looking for a path to some blocked services.",
  offline: "No Connection",
  offlineHint: "The network looks offline. Protection resumes when it is back.",
  notProtected: "Not Protected",
  notProtectedHint: "Tap to enable protection",
  broken: "Broken",
  brokenHint: "Tap to refresh.",
  preparing: "Preparing…",
  waitingAdmin: "Installing the service. Approve the administrator prompt if shown.",
  needsAdmin: "Press the button to complete setup.",
  starting: "Connecting…",
  reconnecting: "Reconnecting…",
  reconnectingHint: "Rebuilding the network connection and verifying protection.",
  disconnecting: "Disconnecting…",
  refresh: "Refresh",
  refreshing: "Refreshing…",
  connectionTest: "Check connection",
  diagnostics: "Save a support file",
  diagnosticsSaving: "Preparing support file…",
  autostart: "Start on startup",
  autoconnect: "Auto-connect",
  toggleOn: "Turn protection off",
  toggleOff: "Turn protection on",
  show: "Show",
  quit: "Quit",
  setupDoneNoPipe: "Setup finished but the service is not responding yet.",
  openFolder: "Open folder",
  shareIssue: "Attach to issue",
  langTr: "Türkçe",
  langEn: "English",
  language: "Language",
  appearance: "Appearance",
  themeSystem: "System",
  themeSystemHint: "Use system setting",
  themeDark: "Dark",
  themeDarkHint: "Use dark appearance",
  themeLight: "Light",
  themeLightHint: "Use light appearance",
  appIcon: "App icon",
  appIconHint: "System adapts the icon to the tray / menu bar appearance.",
  appIconDefault: "Green",
  appIconSystem: "System",
  autostartHint: "Start automatically with your device.",
  autoconnectHint: "Turn protection on when the app starts.",
  connectionTestOff: "Turn protection on first.",
  settings: "Settings",
  back: "Back",
  hideToTray: "Hide",
  close: "Close",
  cancel: "Cancel",
  closeConfirmTitle: "Close offveil?",
  closeConfirmHint: "Protection will stop.",
  reset: "Revert changes",
  resetConfirmTitle: "Revert changes?",
  resetConfirmHint: "Protection will stop. DNS and leftover network settings are restored.",
  resetConfirm: "Revert",
  resetting: "Reverting…",
  resetDone: "Reverted.",
  checkUpdates: "Check for Updates",
  checkingUpdates: "Checking…",
  upToDate: "You're up to date.",
  updateCheckFailed: "Couldn't check.",
  updateAvailableTitle: "Update available",
  updateAvailableHint: "{version} is ready to install.",
  updateInstall: "Install",
  updateInstallCta: "Install update",
  updateInstalling: "Installing…",
  updateDownloadAndInstall: "Download and install",
  updateLater: "Later",
  updateRestartHint: "offveil will restart.",
  updating: "Preparing the update…",
  updateDownloading: "Downloading…",
  updateDownloadPct: "{percent}% downloaded",
  autoCheckUpdates: "Check automatically",
  autoCheckUpdatesHint: "Looks for a new version when the app starts.",
  autoDownloadUpdates: "Download automatically",
  autoDownloadUpdatesHint: "Downloads in the background. Install still needs your OK.",
  whatsNew: "What's new",
  whatsNewEmpty: "No notes for this version.",
  creditsDesc: "Local protection for private, open access.",
  creditsLicense: "Apache-2.0",
  creditsDevelopedBy: "Developed by",
  privateRelayHint: "Keep iCloud Private Relay off.",
  splitTunnel: "Split tunneling",
  splitTunnelMode: "Mode",
  splitTunnelModeAll: "All",
  splitTunnelModeInclusive: "Only selected",
  splitTunnelModeExclusive: "Exclude",
  splitTunnelSummaryAll: "All apps",
  splitTunnelSummaryInclusive: "Only selected · {count}",
  splitTunnelSummaryExclusive: "Excluded · {count}",
  splitTunnelHintAll: "All apps use protection.",
  splitTunnelHintInclusive: "Only apps in this list use the tunnel.",
  splitTunnelHintExclusive: "Apps in this list connect directly.",
  splitTunnelAddFile: "Add from file",
  splitTunnelRunningApps: "Running apps",
  splitTunnelSearchPlaceholder: "Search apps…",
  splitTunnelRefreshRunning: "Refresh list",
  splitTunnelClearSearch: "Clear search",
  splitTunnelRunningLoading: "Scanning apps…",
  splitTunnelRunningEmpty: "No running apps found.",
  splitTunnelRunningNoMatch: "No matching apps.",
  splitTunnelAdded: "Added",
  splitTunnelListTitle: "Apps",
  splitTunnelEmptyInclusive: "No apps are tunneled while the list is empty.",
  splitTunnelEmptyExclusive: "No excluded apps yet.",
  splitTunnelRemoveApp: "Remove {name}",
  splitTunnelSaving: "Saving…",
  splitTunnelLimitReached: "You can add up to {max} apps.",
};

const STORAGE_KEY = "offveil.locale";

export function detectLocale(): Locale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "tr" || saved === "en") return saved;
  } catch {
    /* ignore */
  }
  const nav = (navigator.language || "en").toLowerCase();
  return nav.startsWith("tr") ? "tr" : "en";
}

export function persistLocale(locale: Locale) {
  try {
    localStorage.setItem(STORAGE_KEY, locale);
  } catch {
    /* ignore */
  }
}

export function t(locale: Locale): Messages {
  return locale === "tr" ? tr : en;
}

export function formatTestLine(
  locale: Locale,
  rep: {
    asn: string;
    isp_hint?: string;
    results: { target: string; class: string; path: string; ok: boolean }[];
  },
): string {
  const asn = rep.asn || "?";
  const isp = rep.isp_hint ? ` · ${rep.isp_hint}` : "";
  const label = locale === "tr" ? "Test" : "Test";
  if (!rep.results?.length) return `${label} · ASN ${asn}${isp}`;
  const r = rep.results[0];
  return `${label} · ${r.target} · ${r.class} → ${r.path} · ASN ${asn}${isp}`;
}

export function formatDiagLine(locale: Locale, path: string): string {
  return locale === "tr"
    ? `Destek dosyası hazır · ${path}`
    : `Support file ready · ${path}`;
}

export function formatUpdateHint(locale: Locale, version: string): string {
  return t(locale).updateAvailableHint.replace("{version}", version);
}

export function formatUpdatePct(locale: Locale, percent: number): string {
  return t(locale).updateDownloadPct.replace("{percent}", String(percent));
}

export function updateFootLabel(
  locale: Locale,
  phase:
    | "idle"
    | "checking"
    | "upToDate"
    | "failed"
    | "available"
    | "downloading"
    | "ready"
    | "installing",
): string {
  const m = t(locale);
  switch (phase) {
    case "checking":
      return m.checkingUpdates;
    case "upToDate":
      return m.upToDate;
    case "failed":
      return m.updateCheckFailed;
    case "available":
      return m.updateAvailableTitle;
    case "downloading":
      return m.updateDownloading;
    case "ready":
      return m.updateInstallCta;
    case "installing":
      return m.updateInstalling;
    default:
      return m.checkUpdates;
  }
}
