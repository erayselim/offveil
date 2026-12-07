# Security policy

## Supported versions

Only the latest public GitHub Release is supported.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories:

https://github.com/erayselim/offveil/security/advisories/new

Do not open a public issue for unfixed vulnerabilities.

## Disclosure

Reports are acknowledged within 7 days. Fixes or public advisories are shipped within 90 days unless a coordinated delay is agreed.

## What we ship

- Source code is licensed under Apache-2.0.
- Windows installers are not Authenticode-signed, and macOS builds are ad-hoc signed without Apple notarization. Release integrity is backed by `SHA256SUMS.txt`, GitHub artifact attestations, and Ed25519 updater signatures. See [docs/antivirus.md](docs/antivirus.md) and [docs/beta-mac.md](docs/beta-mac.md).
- Remote ruleset updates are Ed25519-signed; unsigned or invalid files are rejected.
- No telemetry or remote crash reporting. Support ZIPs are generated locally with app names, file paths, and public IPs stripped, and are only shared if you choose to attach them.

## Out of scope

- SmartScreen, Smart App Control, Gatekeeper, or Defender warnings caused by unsigned/ad-hoc-signed TUN binaries (expected; see the install guides).
- A local authenticated desktop user controlling `offveil-core` over local IPC (Windows named pipe `AU` to `SYSTEM`, or macOS root daemon socket). Accepted for single-user desktop machines; see [docs/threat-model.md](docs/threat-model.md).
