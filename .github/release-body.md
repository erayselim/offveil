**Download:** [Windows (x64)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta release.** Stable `1.0.x` installs stay on the stable channel; run the installer above to switch to the beta. If you are already on `1.1.0-beta.1` or `beta.2`, update in-app via **Settings → Check for Updates**. Future betas and `1.1.0` stable will arrive in-app as well.

### What's new

- **Faster startup, connection, and smaller footprint:** Parallelized network probing and UI startup, moved remote ruleset refreshes to the background, expanded the local DNS cache, capped gateway memory, and optimized the release binary size.
- **Per-app split tunneling:** Pick **All**, **Only selected**, or **Exclude** from the home screen. Add apps from disk (`.exe`/`.lnk` on Windows, `.app` on macOS) or from running apps. Child processes are covered, and list edits apply live without dropping TUN.
- **Harder DPI and tunnel fallback:** Improved TLS 1.2 and QUIC handling, built-in `tls_record_fragment` fallback when ByeDPI cannot run, and a pre-handshake UDP noise relay on networks that throttle WireGuard.
- **macOS stability:** Higher file-descriptor limits for ByeDPI, sliding-window recovery budgets, and fewer unnecessary reconnects after wake.
- **Layered protection (1.1.0):** Measures your network first and starts only the layers needed; games, downloads, and unfiltered traffic go direct.

Windows may show SmartScreen; macOS may ask to allow an unnotarized app ([Windows guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Checksums are in `SHA256SUMS.txt`. Docs: [Network architecture](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/network-architecture.md) · [Diagnostics](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/network-diagnostics.md).

Hit a snag? Share a report via **Settings → Save a support file** (app names, paths, and public IPs are never included).

### Türkçe

**İndir:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta sürümü.** Kararlı `1.0.x` kurulumlarına otomatik gelmez; geçmek için yukarıdaki kurucuyu çalıştırın. `1.1.0-beta.1` veya `beta.2` kullanıyorsanız uygulama içinden (**Ayarlar → Güncellemeleri denetle**) doğrudan güncelleyebilirsiniz. Sonraki beta'lar ve `1.1.0` kararlı sürümü de uygulama içinden gelir.

- **Daha hızlı açılış, bağlanma ve düşük kaynak kullanımı:** Ağ ölçümü ve arayüz açılışı paralelleştirildi, uzak ruleset kontrolü arka plana alındı, yerel DNS önbelleği büyütüldü, tünel bellek tavanı eklendi ve uygulama boyutu küçültüldü.
- **Uygulama bazlı bölünmüş tünelleme:** Ana ekrandan **Tümü**, **Yalnızca seçili** veya **Hariç tut** modunu seçin. Dosyadan (`.exe`/`.lnk` veya `.app`) ya da çalışan uygulamalardan ekleyin; alt süreçler kapsanır, liste değişiklikleri TUN'u koparmadan canlı uygulanır.
- **Daha dayanıklı DPI ve tünel:** Gelişmiş TLS 1.2 / QUIC geri dönüşü, ByeDPI çalışmazsa yerleşik `tls_record_fragment` yedeği ve WireGuard'ı kısıtlayan hatlar için el sıkışma öncesi UDP noise rölesi.
- **macOS kararlılığı:** ByeDPI için yüksek dosya tanıtıcısı (FD) limiti, kayar pencereli kurtarma ve uykudan uyandırma sonrası gereksiz yenileme azaltımı.
- **Katmanlı koruma (1.1.0):** Önce ağı ölçer, yalnızca gereken katmanı açar; oyunlar, indirmeler ve engelsiz trafik doğrudan gider.

Windows'ta SmartScreen, macOS'ta geliştirici uyarısı çıkabilir ([Windows](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md)). Doğrulama özetleri `SHA256SUMS.txt` dosyasındadır. Sorun olursa **Ayarlar → Destek dosyası al** ile paylaşabilirsiniz (uygulama adları, yolları ve genel IP'ler dahil edilmez).
