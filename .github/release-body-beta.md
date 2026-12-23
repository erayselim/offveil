**Download:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta release.** Stable installs are not offered this version. On an earlier `1.1.1` beta, update from **Settings > Check for Updates**.

### What's new

**Connection**

- Windows: protection returns by itself after a crash, and a power cut no longer leaves DNS broken.
- Windows: sites that accept the connection but never reply are retried another way after 3 seconds.
- Blocked services use the working method on the first try. It is remembered when your local address changes.
- Short internet drops no longer switch DNS to unencrypted.
- Printer, NAS and router names work while protection is on.

**VPN**

- With another full-tunnel VPN on, offveil keeps only DNS protection so your traffic stays in that VPN.
- Fixed: names could stop resolving next to WireGuard on Windows.

**App**

- The tray or menu bar icon shows the protection state. A notification appears if protection drops or stays limited. You can turn it off in Settings.
- New setting: **Skip block detection**. Off by default. Try it if some sites don't open.
- App list changes made during a reconnect are no longer lost.
- Windows: if another program holds the DNS port, offveil uses another local address or names that program.

**Security**

- Windows: the WARP key moved from Program Files to a folder only administrators can read.

Hit a problem? [Report it](https://github.com/erayselim/offveil/issues/new/choose) and attach the file from **Settings > Save a support file**. It leaves out app names, file paths and public IPs.

Windows SmartScreen or macOS may warn about the app: [Windows guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS guide](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md). Checksums are in `SHA256SUMS.txt`.

---

### Türkçe

**İndir:** [Windows (64-bit)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_x64-setup.exe) · [macOS (Apple Silicon)]({{DOWNLOAD_BASE}}/offveil_{{VERSION}}_aarch64.dmg)

> **Beta sürümü.** Kararlı sürüm kullananlara sunulmaz. Önceki bir `1.1.1` betasındaysanız **Ayarlar > Güncellemeleri denetle** ile güncelleyin.

### Yenilikler

**Bağlantı**

- Windows: çökmeden sonra koruma kendiliğinden döner, elektrik kesintisi DNS'i bozuk bırakmaz.
- Windows: bağlantıyı kabul edip yanıt vermeyen siteler 3 saniye sonra başka bir yolla denenir.
- Engelli servislerde çalışan yöntem ilk denemede kullanılır. Yerel adresiniz değişse de hatırlanır.
- Kısa internet kopmalarında DNS şifresiz moda geçmez.
- Yazıcı, NAS ve modem adları koruma açıkken de çalışır.

**VPN**

- Tüm trafiği taşıyan başka bir VPN açıkken offveil yalnızca DNS korumasını çalıştırır, trafiğiniz o VPN'de kalır.
- Düzeltildi: Windows'ta WireGuard açıkken site adları çözülmeyebiliyordu.

**Uygulama**

- Tepsi veya menü çubuğu simgesi koruma durumunu gösterir. Koruma kapanır veya uzun süre sınırlı kalırsa bildirim gelir. Ayarlar'dan kapatabilirsiniz.
- Yeni ayar: **Engel algılamayı atla**. Kapalı gelir. Bazı siteler açılmıyorsa deneyin.
- Yeniden bağlanırken uygulama listesinde yapılan değişiklikler artık kaybolmaz.
- Windows: DNS portunu başka bir program tutuyorsa offveil başka bir yerel adres kullanır, olmazsa o programın adını gösterir.

**Güvenlik**

- Windows: WARP anahtarı, Program Files'tan yalnızca yöneticilerin okuyabildiği bir klasöre taşındı.

[Sorun bildirirken](https://github.com/erayselim/offveil/issues/new/choose) **Ayarlar > Destek dosyası al** ile oluşturduğunuz dosyayı ekleyin. İçinde uygulama adları, dosya yolları ve genel IP adresleri bulunmaz.

Windows SmartScreen veya macOS uyarı gösterebilir: [Windows rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/antivirus.md) · [macOS rehberi](https://github.com/erayselim/offveil/blob/{{TAG}}/docs/beta-mac.md). Doğrulama özetleri `SHA256SUMS.txt` dosyasındadır.
