# SmartScreen, Smart App Control, and Defender

Windows binaries for offveil are not Authenticode-signed, so Windows has no Microsoft publisher reputation to trust automatically.

Only download offveil from this repository's [GitHub Releases](https://github.com/erayselim/offveil/releases). Third-party mirrors are not trusted.

## SmartScreen

Unsigned installers usually trigger "Windows protected your PC":

1. Click **More info**.
2. Click **Run anyway**.
3. If you want to verify the file first, check its SHA-256 hash below.

## Smart App Control (SAC)

Smart App Control is separate from SmartScreen. On some Windows 11 installations, SAC blocks unsigned executables with no "Run anyway" option.

offveil currently cannot run on machines with SAC enabled. We do not recommend turning SAC off, because on some Windows 11 systems it cannot be turned back on without a clean install.

## Windows Defender / antivirus false positives

Unsigned TUN and DPI tools are frequently flagged by heuristic scanners. If `offveil.exe`, `offveil-core.exe`, `sing-box.exe`, `ciadpi.exe`, or `wintun.dll` gets quarantined:

1. Restore the file from **Windows Security → Protection history**.
2. Add a folder exclusion for `C:\Program Files\offveil`.
3. If you open an issue, include your Windows version and the exact threat name Defender showed.

Do not disable Defender globally.

## Verifying downloads

Compare the installer hash against `SHA256SUMS.txt` on the same GitHub Release:

```powershell
Get-FileHash -Algorithm SHA256 .\offveil_*_x64-setup.exe
```

Optional build provenance check using GitHub CLI:

```powershell
gh attestation verify .\offveil_*_x64-setup.exe --owner erayselim
```

## What is signed

Even without an Authenticode certificate, every release asset is verified in other ways:

| Layer | Mechanism |
| --- | --- |
| Release files | `SHA256SUMS.txt` on the release |
| Build provenance | GitHub artifact attestation (`actions/attest-build-provenance`) |
| App updates | Tauri Ed25519 signature (`latest.json` + `.sig`, public key embedded in the UI) |
| Network ruleset | Ed25519 signature (`active.json.sig`, public key embedded in core) |

Signing keys live only in GitHub Actions secrets. See [docs/maintainer-secrets.md](maintainer-secrets.md).

## Maintainer checklist (per public release)

1. Check the installer on VirusTotal (triage only).
2. Submit the installer to [Microsoft WDSI](https://www.microsoft.com/en-us/wdsi/filesubmission) to reduce Defender false positives.
