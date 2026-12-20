**Download:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta release.** Stable `1.1.0` and `1.0.x` installs stay on the stable channel; run the installer above to test this beta. Already on `1.1.1-beta.1`, `1.1.1-beta.2`, or `1.1.1-beta.3`? Update directly inside the app via **Settings -> Check for Updates**. Future betas and the `1.1.1` stable release arrive on the same channel.

### What's new in {{VERSION}}

- **On-demand tray WebView lifecycle:** The panel is no longer kept alive from startup. It is created only when opened, stops status polling while hidden, suspends immediately when dismissed, and closes the WebView 25 seconds later.
- **Lower idle panel RAM on Windows:** After 8 seconds without interaction on the main screen, offveil requests the WebView2 `LOW` memory target and restores `NORMAL` on pointer, keyboard, scroll, focus, or view changes.
- **Compact core daemon heap:** Configured `offveil-core` with `GOGC=35` and `GOMEMLIMIT=16 MiB` (explicit env overrides are still honored) and returned temporary startup, stop, and repair spikes to the OS asynchronously via `debug.FreeOSMemory()`.
- **Rust-side updates and UI prefs:** Moved update checks/downloads and lightweight UI preferences into Rust so tray icon state, locale, theme, and auto-update checks work cleanly even after the WebView is closed.
- **Windows panel frame flicker fix:** Added a window subclass filter (`panel_frame.rs`) so tao's style rewrites on visibility changes do not flash a native titlebar frame when revealing the panel.
- **Includes all `1.1.1-beta.1`, `1.1.1-beta.2`, and `1.1.1-beta.3` fixes:** Tiered encrypted DNS failover (alternative DoH and DoT) with plaintext fallback warning, non-blocking DNS recovery, ByeDPI/sing-box patches, scoped QUIC fallback, TLS 1.3 HRR bypass, single-instance enforcement, security hardening, and Go `1.26.12`.

#### Measured Windows RAM (`WorkingSetPrivate` median)

Single device (Windows 10.0.26200, 12 logical CPUs), 15 consecutive 1-second samples per state, comparing `1.1.1-beta.3` to this build architecture (before the frame-flicker-only patch):

| State | `1.1.1-beta.3` | New | Change |
| --- | ---: | ---: | ---: |
| Disconnected, initial tray | 38.78 MiB | 6.21 MiB | -84% |
| Connected, tray (+60 s) | 50.57 MiB | 22.57 to 23.56 MiB | -53% to -55% |
| Connected, panel open (idle, 8 s+) | 133.43 MiB | 40.70 MiB | -69.5% |
| `offveil-core` (connected, panel open) | 25.68 MiB | 17.50 MiB | -31.9% |

Connected tray Private Bytes (+60 s) also dropped from 253.88 MiB to 70.75 MiB (-72.1%). Right after opening or hiding the panel, WebView2 stays alive for up to 25 seconds so memory temporarily peaks around 100 to 147 MiB. macOS measurements have not been taken yet.

Windows may show SmartScreen and macOS may ask you to allow an unnotarized app ([Windows guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Checksums are in `SHA256SUMS.txt`.

Hit a problem? Export a report via **Settings -> Save a support file** (app names, file paths, and public IPs are never included).

---

### Türkçe

**İndir:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta sürümü.** Kararlı `1.1.0` ve `1.0.x` kurulumlarına otomatik gelmez; bu betayı test etmek için yukarıdaki kurucuyu çalıştırın. Halihazırda `1.1.1-beta.1`, `1.1.1-beta.2` veya `1.1.1-beta.3` kuruluysa uygulama içinden (**Ayarlar -> Güncellemeleri denetle**) doğrudan güncelleyebilirsiniz. Sonraki beta sürümleri ve `1.1.1` kararlı sürümü de aynı kanaldan gelir.

### {{VERSION}} yenilikleri

- **İsteğe bağlı tepsi WebView yaşam döngüsü:** Panel artık başlangıçta boşuna ayakta tutulmuyor. Yalnızca açıldığında oluşturuluyor, gizliyken durum sorgularını durduruyor, kapatıldığında hemen askıya alınıyor ve 25 saniye sonra WebView tamamen kapatılıyor.
- **Windows'ta açık panelde daha düşük RAM:** Ana ekranda 8 saniye etkileşim olmadığında WebView2 için `LOW` bellek hedefi isteniyor; fare, klavye, kaydırma, odak veya ekran değişiminde `NORMAL` hedefine dönülüyor.
- **Daha sıkı core heap limitleri:** `offveil-core` için varsayılan `GOGC=35` ve `GOMEMLIMIT=16 MiB` ayarlandı (elle verilen ortam değişkenleri hâlâ geçerli). Başlatma, durdurma ve onarım sırasındaki geçici artışlar `debug.FreeOSMemory()` ile işletim sistemine geri veriliyor.
- **Rust tarafında güncelleme ve tercih yönetimi:** Güncelleme denetimi/indirmesi ve temel arayüz tercihleri Rust'a taşındı. Tepsi simgesi, dil, tema ve otomatik güncelleme akışı WebView kapandıktan sonra da kesintisiz çalışıyor.
- **Windows panel çerçeve titremesi düzeltmesi:** Görünürlük değişiminde tao'nun pencere stillerini yeniden yazması yüzünden anlık beliren native çerçeveyi engellemek için pencere alt sınıf filtresi (`panel_frame.rs`) eklendi.
- **`1.1.1-beta.1`, `1.1.1-beta.2` ve `1.1.1-beta.3` düzeltmelerini de içerir:** Kademeli şifreli DNS yedeği (alternatif DoH ve DoT) ve şifresiz geçiş uyarısı, bloklamayan DNS toparlanması, ByeDPI/sing-box yamaları, sınırlı QUIC geçişi, TLS 1.3 HRR uyumluluğu, tekil uygulama örneği, güvenlik sertleştirmesi ve Go `1.26.12`.

#### Windows RAM ölçümleri (`WorkingSetPrivate` medyanı)

Tek cihazda (Windows 10.0.26200, 12 mantıksal işlemci), her durumda 15 ardışık saniyelik örnek alınarak `1.1.1-beta.3` ile yeni bellek mimarisi karşılaştırıldı (çerçeve düzeltmesi öncesi ölçüm):

| Durum | `1.1.1-beta.3` | Yeni | Değişim |
| --- | ---: | ---: | ---: |
| Bağlantı kapalı, ilk tepsi | 38,78 MiB | 6,21 MiB | -%84 |
| Bağlantı açık, tepsi (+60 sn) | 50,57 MiB | 22,57–23,56 MiB | -%53 / -%55 |
| Bağlantı açık, panel açık (boşta, 8 sn+) | 133,43 MiB | 40,70 MiB | -%69,5 |
| `offveil-core` (bağlantı açık, panel açık) | 25,68 MiB | 17,50 MiB | -%31,9 |

Bağlantı açık tepside (+60 sn) Private Bytes da 253,88 MiB'den 70,75 MiB'ye indi (-%72,1). Panel ilk açıldığında veya gizlendikten sonraki ilk 25 saniyede WebView2 henüz açık olduğu için kullanım geçici olarak ~100–147 MiB bandına çıkar. macOS için henüz ölçüm alınmadı.

Windows'ta SmartScreen, macOS'ta geliştirici uyarısı çıkabilir ([Windows rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Doğrulama özetleri `SHA256SUMS.txt` dosyasındadır.

Bir sorunla karşılaşırsanız **Ayarlar -> Destek dosyası al** ile kayıt oluşturup paylaşabilirsiniz (uygulama adları, dosya yolları ve genel IP'ler dahil edilmez).
