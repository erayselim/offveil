export type Locale = "tr" | "en";

export type Messages = {
  protected: string;
  protectedHint: string;
  limited: string;
  limitedHint: string;
  groupsDownHint: string;
  groupsPartialHint: string;
  dnsPlainFallbackHint: string;
  dnsNotSteeredHint: string;
  dnsPolicyHint: string;
  vpnHint: string;
  vpnDnsHint: string;
  dnsPortBusyHint: string;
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
  searching: string;
  searchingHint: string;
  disconnecting: string;
  refresh: string;
  refreshing: string;
  connectionTest: string;
  diagnostics: string;
  diagnosticsSaving: string;
  autostart: string;
  autoconnect: string;
  notifications: string;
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
  notificationsHint: string;
  fullProtection: string;
  fullProtectionHint: string;
  fullProtectionBusy: string;
  notificationsBlocked: string;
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
  protected: "Koruma açık",
  protectedHint: "Bağlantınız korunuyor.",
  limited: "Sınırlı koruma",
  limitedHint: "DNS koruması açık. Bazı servislere bağlantı deneniyor.",
  groupsDownHint: "{names} şu an açılmıyor. Diğer siteler için koruma sürüyor.",
  groupsPartialHint: "Bağlantınız korunuyor, ancak {names} güncellemesi takılabilir.",
  dnsPlainFallbackHint: "Şifreli DNS’e ulaşılamıyor; geçici olarak şifresiz DNS kullanılıyor.",
  dnsNotSteeredHint: "Sistem DNS’i offveil’i kullanmıyor. Bazı siteler açılmayabilir.",
  dnsPolicyHint: "Grup ilkesi DNS ayarını geçersiz kılıyor. Bazı siteler açılmayabilir.",
  vpnHint: "VPN açık. Trafiğiniz VPN’den çıksın diye yalnızca DNS koruması çalışıyor.",
  vpnDnsHint: "VPN açık ve kendi DNS’ini kullanıyor. Koruma, VPN kapanınca kendiliğinden döner.",
  dnsPortBusyHint: "DNS portunu {app} kullanıyor. O programı kapatıp yeniden deneyin.",
  offline: "Bağlantı yok",
  offlineHint: "İnternet bağlantısı kesildi. Bağlantı gelince koruma devam eder.",
  notProtected: "Koruma kapalı",
  notProtectedHint: "Korumayı açmak için tıklayın.",
  broken: "Bağlantı sorunu",
  brokenHint: "Yeniden denemek için tıklayın.",
  preparing: "Hazırlanıyor…",
  waitingAdmin: "Servis kuruluyor. Yönetici izni istenirse onaylayın.",
  needsAdmin: "Kurulumu tamamlamak için tıklayın.",
  starting: "Bağlanıyor…",
  reconnecting: "Yeniden bağlanıyor…",
  reconnectingHint: "Bağlantı yenileniyor, koruma kontrol ediliyor.",
  searching: "Yeni yol deneniyor…",
  searchingHint: "Koruma açık. Açılmayan siteler için başka bir yol aranıyor.",
  disconnecting: "Bağlantı kesiliyor…",
  refresh: "Yenile",
  refreshing: "Yenileniyor…",
  connectionTest: "Bağlantıyı kontrol et",
  diagnostics: "Destek dosyası al",
  diagnosticsSaving: "Destek dosyası hazırlanıyor…",
  autostart: "Başlangıçta çalıştır",
  autoconnect: "Otomatik bağlan",
  notifications: "Bildirimler",
  toggleOn: "Korumayı kapat",
  toggleOff: "Korumayı aç",
  show: "Göster",
  quit: "Çıkış",
  setupDoneNoPipe: "Kurulum tamamlandı ama servis henüz yanıt vermiyor.",
  openFolder: "Klasörü aç",
  shareIssue: "Sorun bildir",
  langTr: "Türkçe",
  langEn: "English",
  language: "Dil",
  appearance: "Görünüm",
  themeSystem: "Sistem",
  themeSystemHint: "Sistem temasını kullan",
  themeDark: "Koyu",
  themeDarkHint: "Koyu temayı kullan",
  themeLight: "Açık",
  themeLightHint: "Açık temayı kullan",
  appIcon: "Uygulama ikonu",
  appIconHint: "Sistem seçeneği ikonu sistem temasına uyarlar.",
  appIconDefault: "Yeşil",
  appIconSystem: "Sistem",
  autostartHint: "Bilgisayar açıldığında uygulama otomatik başlar.",
  autoconnectHint: "Uygulama açıldığında korumayı otomatik başlatır.",
  notificationsHint: "Koruma kapanırsa veya sınırlı kalırsa haber verir.",
  fullProtection: "Engel algılamayı atla",
  fullProtectionHint: "Kapalı kalması önerilir. Açıkken engel bulunmasa da web trafiğini işler, daha çok işlemci ve bellek kullanır. Bazı siteler açılmıyorsa deneyin.",
  fullProtectionBusy: "Uygulanıyor…",
  notificationsBlocked: "Sistem Ayarları’nda offveil bildirimleri kapalı.",
  connectionTestOff: "Önce korumayı açın.",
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
  resetDone: "Geri alındı",
  checkUpdates: "Güncellemeleri denetle",
  checkingUpdates: "Denetleniyor…",
  upToDate: "Güncelsiniz",
  updateCheckFailed: "Denetlenemedi",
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
  updateDownloadPct: "%{percent} indirildi",
  autoCheckUpdates: "Otomatik denetle",
  autoCheckUpdatesHint: "Uygulama açılınca güncellemeleri kontrol eder.",
  autoDownloadUpdates: "Otomatik indir",
  autoDownloadUpdatesHint: "Yeni sürümü arka planda indirir, kurmadan önce onay ister.",
  whatsNew: "Neler yeni",
  whatsNewEmpty: "Bu sürüm için not yok.",
  creditsDesc: "Özgür ve güvenli erişim için yerel koruma.",
  creditsLicense: "Apache-2.0",
  creditsDevelopedBy: "Geliştiren",
  privateRelayHint: "iCloud Özel Aktarma’yı kapatın.",
  splitTunnel: "Bölünmüş tünelleme",
  splitTunnelMode: "Mod",
  splitTunnelModeAll: "Tümü",
  splitTunnelModeInclusive: "Yalnızca seçili",
  splitTunnelModeExclusive: "Hariç tut",
  splitTunnelSummaryAll: "Tüm uygulamalar",
  splitTunnelSummaryInclusive: "Yalnızca seçili · {count}",
  splitTunnelSummaryExclusive: "Hariç tutulanlar · {count}",
  splitTunnelHintAll: "Tüm uygulamalar korunur.",
  splitTunnelHintInclusive: "Yalnızca listedeki uygulamalar korumadan geçer.",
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
  splitTunnelEmptyInclusive: "Liste boşken hiçbir uygulama korunmaz.",
  splitTunnelEmptyExclusive: "Henüz hariç tutulan uygulama yok.",
  splitTunnelRemoveApp: "{name} uygulamasını kaldır",
  splitTunnelSaving: "Kaydediliyor…",
  splitTunnelLimitReached: "En fazla {max} uygulama eklenebilir.",
};

const en: Messages = {
  protected: "Protected",
  protectedHint: "Your connection is protected.",
  limited: "Limited protection",
  limitedHint: "DNS protection is on. Still trying to reach some blocked services.",
  groupsDownHint: "{names} can’t be reached right now. Other sites are still protected.",
  groupsPartialHint: "Your connection is protected, but {names} updates may get stuck.",
  dnsPlainFallbackHint: "Encrypted DNS is unreachable; using unencrypted DNS temporarily.",
  dnsNotSteeredHint: "System DNS isn’t using offveil. Some sites may not open.",
  dnsPolicyHint: "Group Policy overrides the DNS setting. Some sites may not open.",
  vpnHint: "A VPN is on. Only DNS protection runs, so your traffic stays inside the VPN.",
  vpnDnsHint: "A VPN is on and uses its own DNS. Protection returns by itself when the VPN disconnects.",
  dnsPortBusyHint: "{app} is using the DNS port. Close it and try again.",
  offline: "No connection",
  offlineHint: "No internet connection. Protection resumes when you're back online.",
  notProtected: "Not protected",
  notProtectedHint: "Click to turn protection on.",
  broken: "Connection issue",
  brokenHint: "Click to reconnect.",
  preparing: "Preparing…",
  waitingAdmin: "Installing service. Approve the admin prompt if it appears.",
  needsAdmin: "Click to finish setup.",
  starting: "Connecting…",
  reconnecting: "Reconnecting…",
  reconnectingHint: "Restoring connection and checking protection.",
  searching: "Trying another path…",
  searchingHint: "Protection is on. Looking for another way to open blocked sites.",
  disconnecting: "Disconnecting…",
  refresh: "Refresh",
  refreshing: "Refreshing…",
  connectionTest: "Check connection",
  diagnostics: "Save support file",
  diagnosticsSaving: "Preparing support file…",
  autostart: "Launch at startup",
  autoconnect: "Auto-connect",
  notifications: "Notifications",
  toggleOn: "Turn protection off",
  toggleOff: "Turn protection on",
  show: "Show",
  quit: "Quit",
  setupDoneNoPipe: "Setup finished, but the service isn't responding yet.",
  openFolder: "Open folder",
  shareIssue: "Report issue",
  langTr: "Türkçe",
  langEn: "English",
  language: "Language",
  appearance: "Appearance",
  themeSystem: "System",
  themeSystemHint: "Match system theme",
  themeDark: "Dark",
  themeDarkHint: "Use dark theme",
  themeLight: "Light",
  themeLightHint: "Use light theme",
  appIcon: "App icon",
  appIconHint: "System matches the icon to your taskbar or menu bar.",
  appIconDefault: "Green",
  appIconSystem: "System",
  autostartHint: "Launch automatically when your computer starts.",
  autoconnectHint: "Turn protection on when the app starts.",
  notificationsHint: "Tell me when protection goes off or stays limited.",
  fullProtection: "Skip block detection",
  fullProtectionHint: "Best left off. When on, it processes web traffic even if no blocking is found, using more CPU and memory. Try it if some sites don’t open.",
  fullProtectionBusy: "Applying…",
  notificationsBlocked: "offveil notifications are off in System Settings.",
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
  resetConfirmHint: "Protection will stop, and your DNS and network settings will be restored.",
  resetConfirm: "Revert",
  resetting: "Reverting…",
  resetDone: "Reverted",
  checkUpdates: "Check for updates",
  checkingUpdates: "Checking…",
  upToDate: "You're up to date",
  updateCheckFailed: "Check failed",
  updateAvailableTitle: "Update available",
  updateAvailableHint: "{version} is ready to download.",
  updateInstall: "Install",
  updateInstallCta: "Install update",
  updateInstalling: "Installing…",
  updateDownloadAndInstall: "Download and install",
  updateLater: "Later",
  updateRestartHint: "offveil will restart.",
  updating: "Preparing update…",
  updateDownloading: "Downloading…",
  updateDownloadPct: "{percent}% downloaded",
  autoCheckUpdates: "Check automatically",
  autoCheckUpdatesHint: "Check for updates when the app opens.",
  autoDownloadUpdates: "Download automatically",
  autoDownloadUpdatesHint: "Downloads updates in the background and asks before installing.",
  whatsNew: "What's new",
  whatsNewEmpty: "No notes for this version.",
  creditsDesc: "Local protection for open, private internet access.",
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
  splitTunnelHintAll: "All apps are protected.",
  splitTunnelHintInclusive: "Only listed apps use protection.",
  splitTunnelHintExclusive: "Listed apps connect directly.",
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
  splitTunnelEmptyInclusive: "No apps are protected while the list is empty.",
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
