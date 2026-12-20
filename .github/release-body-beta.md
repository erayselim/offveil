**Download:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta release.** Stable `1.1.0` and `1.0.x` installs stay on the stable channel; run the installer above to test this beta. Already on `1.1.1-beta.1` or `1.1.1-beta.2`? Update directly inside the app via **Settings → Check for Updates**. Future betas and the `1.1.1` stable release arrive on the same channel.

### What's new in {{VERSION}}

- **Tiered encrypted DNS failover:** Kept the fast primary DoH path (Google, Quad9 including `149.112.112.112`, Cloudflare) unchanged on healthy lines, and added pinned-IP alternative DoH providers (Control D unfiltered, DNS.SB, Wikimedia DNS, AdGuard unfiltered) plus DoT (TCP/853) before falling back to unencrypted UDP as a last resort.
- **DNS recovery & visibility:** Switched circuit-breaker recovery to a non-blocking background probe with exponential backoff, kept bootstrap resolver IPs outside TUN capture, added PII-free transport and error-class diagnostics, and surfaced a clear warning whenever unencrypted DNS fallback is active.
- **Sidecar TCP timeouts & split-tunnel reloads:** Patched ByeDPI to restore TCP timeouts and patched `sing-box` to confirm live split-tunnel rule-set reloads before reconciling existing connections.
- **Scoped QUIC fallback & recovery verification:** Required two working controls to fail QUIC twice before broad QUIC fallback, preserved healthy groups during strategy scans, and refined egress verification.
- **Support diagnostics:** Added an opt-in route-speed comparison (`-compare-routes`) and a Gateway WebSocket Hello check in support exports.
- **Includes all `1.1.1-beta.1` and `1.1.1-beta.2` fixes:** TLS 1.3 HRR bypass, single-instance enforcement, Windows/macOS security hardening, NSIS upgrade preservation, and Go `1.26.12`.

Windows may show SmartScreen and macOS may ask you to allow an unnotarized app ([Windows guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Checksums are in `SHA256SUMS.txt`.

Hit a problem? Export a report via **Settings → Save a support file** (app names, file paths, and public IPs are never included).

---

### Türkçe

**İndir:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta sürümü.** Kararlı `1.1.0` ve `1.0.x` kurulumlarına otomatik gelmez; bu betayı test etmek için yukarıdaki kurucuyu çalıştırın. Halihazırda `1.1.1-beta.1` veya `1.1.1-beta.2` kuruluysa uygulama içinden (**Ayarlar → Güncellemeleri denetle**) doğrudan güncelleyebilirsiniz. Sonraki beta sürümleri ve `1.1.1` kararlı sürümü de aynı kanaldan gelir.

### {{VERSION}} yenilikleri

- **Kademeli şifreli DNS yedeği:** Sağlıklı hatlarda birincil DoH hızı (Google, `149.112.112.112` dahil Quad9, Cloudflare) korunurken, ulaşılamadığı durumlarda sabit IP + TLS doğrulamalı alternatif DoH sağlayıcıları (Control D filtresiz, DNS.SB, Wikimedia DNS, AdGuard filtresiz) ve DoT (TCP/853) katmanları eklendi; şifresiz UDP yalnızca son çare olarak kullanılır.
- **DNS toparlanması ve görünürlük:** Devre kesici toparlanması kullanıcı sorgularını bekletmeyen arka plan probu ve üstel geri çekilme ile yenilendi, tüm bootstrap DNS IP’leri TUN dışlamalarıyla senkronlandı, destek kayıtlarına PII içermeyen taşıma/hata sınıfı eklendi ve şifresiz DNS’e geçildiğinde ana ekranda sade bir uyarı gösterilmesi sağlandı.
- **Yan süreç zaman aşımı ve bölünmüş tünelleme:** ByeDPI TCP zaman aşımlarını geri yükleyecek, `sing-box` ise canlı bölünmüş tünelleme kural yüklemelerini mevcut bağlantıları kesmeden önce onaylayacak şekilde yamalandı.
- **QUIC geçişi ve toparlanma doğrulaması:** Genel QUIC geçişi yalnızca iki sağlıklı kontrol hedefi QUIC’te iki kez başarısız olduğunda devreye alınacak şekilde sınırlandı; strateji taramalarında çalışan grupların korunması güçlendirildi.
- **Destek tanıları:** Destek dosyasına Gateway WebSocket Hello kontrolü ve isteğe bağlı rota hız karşılaştırması (`-compare-routes`) eklendi.
- **`1.1.1-beta.1` ve `1.1.1-beta.2` düzeltmelerini de içerir:** TLS 1.3 HRR uyumluluğu, tekil uygulama örneği, Windows/macOS güvenlik sertleştirmesi, NSIS yükseltmelerinde ayarların korunması ve Go `1.26.12`.

Windows'ta SmartScreen, macOS'ta geliştirici uyarısı çıkabilir ([Windows rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Doğrulama özetleri `SHA256SUMS.txt` dosyasındadır.

Bir sorunla karşılaşırsanız **Ayarlar → Destek dosyası al** ile kayıt oluşturup paylaşabilirsiniz (uygulama adları, dosya yolları ve genel IP'ler dahil edilmez).
