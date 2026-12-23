# Beta testing

Beta builds are published as GitHub pre-releases for testers. Stable installs stay on the stable channel and never receive betas automatically.

To join a beta, download the installer from [GitHub Releases](https://github.com/erayselim/offveil/releases) and verify it against `SHA256SUMS.txt`. Once on a beta build, **Settings → Check for Updates** will pull newer betas and, when it ships, the next stable release.

If the OS blocks the installer, see the [Windows security guide](antivirus.md) or [macOS install guide](beta-mac.md).

## What to test

- Clean install and upgrade over an existing installation.
- Toggle protection on, off, and back on; check that normal browsing keeps working.
- A full-tunnel VPN of your own while offveil is on: sites open and traffic stays in the VPN.
- Services filtered on your ISP (for example Discord text/voice/media and DNS-blocked sites).
- Per-app split tunneling (**All**, **Only selected**, **Exclude**) and live list edits.
- Network changes (Wi-Fi / hotspot switch) and sleep/wake recovery.
- Stopping or quitting the app leaves DNS, routes, and the network adapter clean.
- Download speed and game ping with protection on vs. off.

## Reporting results

Open an issue through the [issue forms](https://github.com/erayselim/offveil/issues/new/choose) and include:

- offveil version, OS version, and ISP (if relevant)
- Steps to reproduce and exact error message
- A support ZIP from **Settings → Save a support file** when possible

For build and publishing steps, see [docs/releases.md](releases.md).
