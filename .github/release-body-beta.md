**Download:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta release.** Stable `1.1.0` and `1.0.x` installs stay on the stable channel; run the installer above to test this beta. Once installed, future betas and the `1.1.1` stable release arrive in-app via **Settings → Check for Updates**.

### What's new in {{VERSION}}

- **TLS 1.3 HRR bypass:** Patched ByeDPI and `sing-box` now desync and fragment the second `ClientHello` sent after a TLS 1.3 `HelloRetryRequest` (used by newer hybrid post-quantum clients). Strategy scanning and health checks now test this handshake path directly.
- **ByeDPI stability:** Fixed client-side close handling (`on_fin`) on Windows and macOS so health probes no longer rotate the `--auto-mode` cache and trigger periodic drops. Windows now builds patched ByeDPI from pinned source.
- **DPI classification:** Direct probing uses a single-segment classical `ClientHello`, verifies TLS 1.2 directly, and checks canary vs. control QUIC filtering so restrictive networks are not misclassified as DNS-only.
- **Startup and sleep/wake recovery:** Raised cold-start TUN readiness budgets with an automatic retry on transient timeouts, extended Windows UI IPC start/restart timeouts, and deferred offline wake heals so protection recovers automatically once the network returns.
- **Per-app split tunneling:** macOS resolves thin-launcher apps by `CFBundleIdentifier` to include their runtime bundles under `Application Support`, both platforms recognize `phoenix-*` versioned app directories, and macOS running-app listing handles `-1` PIDs cleanly.
- **Strategy cache and security:** Added a local network-fingerprint fallback when ASN lookup times out, and updated Go to `1.26.12` and `golang.org/x/net` to `v0.64.0`.

Windows may show SmartScreen and macOS may ask you to allow an unnotarized app ([Windows guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Checksums are in `SHA256SUMS.txt`.

Hit a problem? Export a report via **Settings → Save a support file** (app names, file paths, and public IPs are never included).

---

### Türkçe

**İndir:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta sürümü.** Kararlı `1.1.0` ve `1.0.x` kurulumlarına otomatik gelmez; bu betayı test etmek için yukarıdaki kurucuyu çalıştırın. Kurduktan sonra sonraki beta sürümleri ve `1.1.1` kararlı sürümü uygulama içinden (**Ayarlar → Güncellemeleri denetle**) gelir.

### {{VERSION}} yenilikleri

- **TLS 1.3 HRR uyumluluğu:** Yamalı ByeDPI ve `sing-box`, TLS 1.3 `HelloRetryRequest` sonrası gönderilen ikinci `ClientHello` paketini de desync/parçalama kapsamına aldı. Strateji taraması ve sağlık kontrolleri artık bu el sıkışma akışını doğrudan doğruluyor.
- **ByeDPI kararlılığı:** Windows ve macOS'ta istemci kapanışı (`on_fin`) düzeltildi; sağlık probları artık `--auto-mode` önbelleğini bozup döngüsel kopmalara yol açmıyor. Windows'ta ByeDPI sabitlenmiş kaynaktan yamalı derleniyor.
- **DPI sınıflandırması:** Doğrudan ölçüm artık klasik tek segment `ClientHello` kullanıyor, TLS 1.2'yi doğrudan test ediyor ve canary/kontrol QUIC ayrımıyla sıkı ağların yanlışlıkla yalnızca DNS modunda kalmasını önlüyor.
- **Başlatma ve uyku/uyanma toparlanması:** Soğuk TUN başlatma zaman aşımı artırılıp geçici zaman aşımında otomatik yeniden deneme eklendi, Windows arayüz IPC başlatma süreleri genişletildi ve uykudan uyanmada çevrimdışı yakalanan onarım ağ geri gelene kadar erteleniyor.
- **Uygulama bazlı bölünmüş tünelleme:** macOS ince launcher uygulamalarını `CFBundleIdentifier` üzerinden `Application Support` altındaki çalışma paketleriyle eşleştiriyor, her iki platform `phoenix-*` sürümlü dizinleri tanıyor ve macOS çalışan uygulama listesi `-1` PID değerlerini sorunsuz işliyor.
- **Strateji önbelleği ve güvenlik:** ASN sorgusu zaman aşımına uğradığında yerel ağ parmak izi yedeği eklendi; Go `1.26.12` ve `golang.org/x/net` `v0.64.0` sürümlerine güncellendi.

Windows'ta SmartScreen, macOS'ta geliştirici uyarısı çıkabilir ([Windows rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Doğrulama özetleri `SHA256SUMS.txt` dosyasındadır.

Bir sorunla karşılaşırsanız **Ayarlar → Destek dosyası al** ile kayıt oluşturup paylaşabilirsiniz (uygulama adları, dosya yolları ve genel IP'ler dahil edilmez).
