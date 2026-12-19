**Download:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta release.** Stable `1.1.0` and `1.0.x` installs stay on the stable channel; run the installer above to test this beta. Already on `1.1.1-beta.1`? Update directly inside the app via **Settings → Check for Updates**. Future betas and the `1.1.1` stable release arrive on the same channel.

### What's new in {{VERSION}}

- **Single instance & window lifecycle:** Prevented duplicate `offveil` processes when launched from Start Menu, Search, or shortcuts — relaunching now brings the existing tray window forward. Fixed status polling races, redundant split-tunnel refreshes, and update-dialog dismissal while downloading.
- **Security hardening:** Locked `C:\ProgramData\offveil` with a protected `SYSTEM` + `Administrators` DACL, reparse-point checks, and atomic temp-file writes. Validated cached ByeDPI strategy arguments against an allowlist and restricted release builds to resolve `offveil-core` strictly from the app's own install directory.
- **Installer & autostart reliability:** Fixed Windows NSIS per-machine upgrades so `%ProgramData%\offveil` (including split-tunnel settings) and user autostart opt-outs are preserved. macOS autostart now skips transient DMG/Translocation paths.
- **Core DNS, shutdown & recovery:** Hardened local DNS stub/session cleanup and immediate cancellation on `stop`/`repair`, fixed macOS daemon shutdown and `uninstall` ordering, and ensured returning from offline to the same network triggers automatic self-heal.
- **UI copy & documentation:** Standardized Turkish/English status labels and phrasing, aligned the Turkish issue template with in-app labels, and updated the threat model.
- **Includes all `1.1.1-beta.1` fixes:** TLS 1.3 HRR bypass, ByeDPI `on_fin` stability, DPI classification, cold-start TUN retries, macOS launcher split-tunneling, and Go `1.26.12`.

Windows may show SmartScreen and macOS may ask you to allow an unnotarized app ([Windows guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Checksums are in `SHA256SUMS.txt`.

Hit a problem? Export a report via **Settings → Save a support file** (app names, file paths, and public IPs are never included).

---

### Türkçe

**İndir:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta sürümü.** Kararlı `1.1.0` ve `1.0.x` kurulumlarına otomatik gelmez; bu betayı test etmek için yukarıdaki kurucuyu çalıştırın. Halihazırda `1.1.1-beta.1` kuruluysa uygulama içinden (**Ayarlar → Güncellemeleri denetle**) doğrudan güncelleyebilirsiniz. Sonraki beta sürümleri ve `1.1.1` kararlı sürümü de aynı kanaldan gelir.

### {{VERSION}} yenilikleri

- **Tekil uygulama ve pencere yaşam döngüsü:** Başlat Menüsü, Arama veya kısayoldan tekrar açıldığında birden fazla `offveil` süreci oluşması engellendi; mevcut tepsi penceresi öne getiriliyor. Durum sorgulama yarışları, gereksiz bölünmüş tünelleme yenilemeleri ve indirme sırasında güncelleme penceresinin kapatılması düzeltildi.
- **Güvenlik sertleştirmesi:** `C:\ProgramData\offveil` korumalı `SYSTEM` + `Administrators` DACL, reparse-point doğrulaması ve atomik yazma ile kilitlendi. Önbellekteki ByeDPI strateji argümanları izin listesiyle doğrulanıyor ve release derlemelerinde `offveil-core` yalnızca uygulamanın kendi kurulum dizininden çözülüyor.
- **Kurulum ve otomatik başlatma:** Windows NSIS yükseltmelerinde `%ProgramData%\offveil` (bölünmüş tünelleme ayarları dahil) ve kullanıcının otomatik başlatma tercihinin korunması sağlandı. macOS'ta geçici DMG/Translocation yollarının otomatik başlatmaya yazılması engellendi.
- **DNS, kapanış ve toparlanma:** Yerel DNS stub/oturum temizliği ve `stop`/`repair` anında iptal akışı sertleştirildi, macOS servis kapanışı ve `uninstall` sırası düzeltildi; çevrimdışıdan aynı ağa dönüşte otomatik onarımın tetiklenmesi sağlandı.
- **Arayüz metinleri ve dokümantasyon:** Türkçe/İngilizce durum etiketleri ve hitap dili tutarlı hale getirildi, Türkçe sorun bildirim şablonu uygulama içi adlarla eşleştirildi ve tehdit modeli güncellendi.
- **`1.1.1-beta.1` düzeltmelerini de içerir:** TLS 1.3 HRR uyumluluğu, ByeDPI `on_fin` kararlılığı, DPI sınıflandırması, soğuk TUN yeniden denemesi, macOS ince launcher bölünmüş tünellemesi ve Go `1.26.12`.

Windows'ta SmartScreen, macOS'ta geliştirici uyarısı çıkabilir ([Windows rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Doğrulama özetleri `SHA256SUMS.txt` dosyasındadır.

Bir sorunla karşılaşırsanız **Ayarlar → Destek dosyası al** ile kayıt oluşturup paylaşabilirsiniz (uygulama adları, dosya yolları ve genel IP'ler dahil edilmez).
