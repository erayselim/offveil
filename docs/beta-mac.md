# macOS installation and troubleshooting

offveil runs on Apple Silicon (M1 and later) with macOS 12 or newer. Intel Macs are not supported.

## Install

1. Download `offveil_*_aarch64.dmg` from [GitHub Releases](https://github.com/erayselim/offveil/releases/latest).
2. Verify its SHA-256 against `SHA256SUMS.txt` on the same release:

   ```bash
   shasum -a 256 ~/Downloads/offveil_*_aarch64.dmg
   ```

3. Open the DMG and drag **offveil** into **Applications**, then launch it from Applications.
4. Because this build is ad-hoc signed (not notarized with an Apple Developer ID), macOS will block the first launch. Open **System Settings → Privacy & Security → Open Anyway**, then confirm **Open**.
5. Approve the one-time administrator prompt to install the background service (`LaunchDaemon`). After that, toggling protection does not ask for a password.

## Updates

Use **Settings → Check for Updates** inside the app. Updates are verified with the Tauri Ed25519 updater signature before installing. If the bundled core or sidecars changed, offveil will ask for administrator approval once to refresh them.

## Troubleshooting

### Gatekeeper / "unidentified developer"

An unidentified-developer warning is expected on an ad-hoc build. A "damaged app" or malware warning is not — note the exact wording if you report an issue.

You can check the installed bundle's signature and quarantine flag:

```bash
sw_vers
uname -m
codesign --verify --deep --strict --verbose=2 "/Applications/offveil.app"
xattr -p com.apple.quarantine "/Applications/offveil.app"
```

`uname -m` should print `arm64`. If the checksum and `codesign --verify` both pass but **Open Anyway** still won't launch it, you can clear the quarantine attribute on offveil alone (without touching Gatekeeper globally):

```bash
xattr -dr com.apple.quarantine "/Applications/offveil.app"
open "/Applications/offveil.app"
```

Do not use this workaround for a malware warning or a failed signature check.

### Connection issues (iCloud Private Relay)

If protection connects but sites still fail to load, turn off **System Settings → Apple Account → iCloud → Private Relay** and **Network → Wi-Fi → Details → Limit IP Address Tracking** (or the same option under Ethernet), then test again.

### Saving a support file

Open **Settings → Save a support file** to export a redacted diagnostic ZIP (app names, file paths, and public IPs are stripped). This works even if the background daemon isn't running.

If the UI won't open at all, you can collect the same ZIP from Terminal:

```bash
/Applications/offveil.app/Contents/MacOS/offveil-core support
```

It saves to `~/Downloads` by default (use `--output /path/to/support.zip` to pick another path).

Attach the ZIP when opening an issue, along with your macOS version, offveil version, and the exact error message.
