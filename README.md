<img src="https://cdn.gtaup.com/_-GYV5he.svg" alt="offveil" width="360" />

**Windows and macOS client for open network access.**

One switch. offveil checks what your network actually blocks and turns on only what's needed: local DoH first, local DPI bypass when connections are filtered, and a tunnel only for what still fails. Games, downloads, and unfiltered traffic stay on your normal connection. You can also include or exclude specific apps.

<a href="https://github.com/erayselim/offveil/releases/latest"><img src="https://img.shields.io/github/v/release/erayselim/offveil?style=flat-square&color=2CC295" alt="Release" /></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/erayselim/offveil?style=flat-square&color=2CC295" alt="License" /></a>
<a href="https://github.com/erayselim/offveil/releases"><img src="https://img.shields.io/github/downloads/erayselim/offveil/total?style=flat-square&color=2CC295" alt="Downloads" /></a>

---

| Protected | Not protected |
| --- | --- |
| <img src="https://cdn.gtaup.com/h-L5p8w_.webp" width="260" alt="Protected" /> | <img src="https://cdn.gtaup.com/hB4d5scI.webp" width="260" alt="Not protected" /> |

## Download

**[Windows 64-bit](https://github.com/erayselim/offveil/releases/download/v1.1.0/offveil_1.1.0_x64-setup.exe)** · **[macOS (Apple Silicon)](https://github.com/erayselim/offveil/releases/download/v1.1.0/offveil_1.1.0_aarch64.dmg)**

Current stable release: **v1.1.0** ([all releases](https://github.com/erayselim/offveil/releases)). Intel Macs are not supported.

Already installed? Update inside the app via **Settings → Check for Updates**. Beta builds are published as GitHub pre-releases for testers and never auto-push to stable users.

### First launch notes

- **Windows:** Installs per-machine to `C:\Program Files\offveil` and registers `offveil-core` as a manual-start service. Because the installer is not Authenticode-signed, SmartScreen will warn you. Click **More info → Run anyway**. Windows 11 Smart App Control blocks unsigned apps with no override; we don't ask you to turn it off. Details in [docs/antivirus.md](docs/antivirus.md).
- **macOS:** Drag `offveil.app` to Applications, try opening it, then allow it under **System Settings → Privacy & Security → Open Anyway** (the app is ad-hoc signed, not notarized). Details in [docs/beta-mac.md](docs/beta-mac.md).

### Verify downloads

Compare the file hash against `SHA256SUMS.txt` on the release page:

```powershell
# Windows
Get-FileHash -Algorithm SHA256 .\offveil_*_x64-setup.exe
```

```bash
# macOS
shasum -a 256 ~/Downloads/offveil_*_aarch64.dmg
```

Optional GitHub build provenance check:

```powershell
gh attestation verify .\offveil_*_x64-setup.exe --owner erayselim
```

If something breaks, save a support file from **Settings → Save a support file** (app names, paths, and public IPs are stripped) and open an issue using the [bug form](.github/ISSUE_TEMPLATE/bug.yml) or [Turkish form](.github/ISSUE_TEMPLATE/beta.yml).

## Why offveil?

Most bypass tools make you choose between two annoying extremes: either you hand-tune `.bat` files and raw CLI flags every time your ISP tweaks its filter, or you push your entire connection through a VPN and live with higher game ping, slower downloads, and broken banking sites.

offveil is built to stay out of your way:

- **Measures first, touches only what's blocked.** It checks your network before starting extra layers. If DNS is enough, it never even creates a TUN adapter. Unfiltered sites, games, OS updates, banks, and downloads stay on your normal connection.
- **No `.bat` files or flag hunting.** When an ISP changes how it filters, offveil scans for a working desync strategy automatically and caches it per network. If local desync can't open a destination, only that group falls back to a tunnel.
- **Per-app split tunneling that actually works.** Choose **All**, **Only selected**, or **Exclude** from the UI. Child processes (like game launchers or Electron apps) are handled automatically, and list edits apply live without dropping your connection.
- **Built for daily use, not tinkering.** Native Windows Service and macOS LaunchDaemon, automatic recovery after sleep/wake or Wi-Fi switches, clean teardown on stop, and zero telemetry.

### How it compares

| | **offveil** | **GoodbyeDPI / Zapret** | **ByeDPI / SpoofDPI (standalone)** | **Cloudflare WARP / VPNs** |
| --- | --- | --- | --- | --- |
| **Setup** | One switch, desktop UI | CLI flags / `.bat` scripts | CLI + manual proxy config | One switch, desktop UI |
| **Auto strategy & fallback** | Automatic scan + selective tunnel fallback | Manual preset hunting | Manual flags, no tunnel fallback | Full tunnel always |
| **Impact on games & downloads** | Direct by default; [no clear speed or ping change](docs/network-architecture.md#cost-of-the-tcp-layer) in an early test on a ~50 Mbps line | Direct, but global WinDivert/packet hooks | Proxy-only (no UDP/non-proxy apps) | Adds latency & routes all traffic |
| **Per-app split tunneling** | Built-in (live updates + child processes) | No | Manual per-app proxy | Limited or paid |
| **Platforms** | Windows & macOS (Apple Silicon) | Windows (GoodbyeDPI) / Linux-first (Zapret) | Cross-platform CLI | Cross-platform |
| **Privacy & updates** | Open source, zero telemetry, signed rulesets | Open source, manual updates | Open source, manual updates | Closed source / account or remote exit |

*(offveil builds on top of great open-source tools like ByeDPI and sing-box. The difference is the engine around them that probes, adapts, and recovers automatically.)*

## Under the hood

Every piece of the stack was picked for low resource usage, clean OS integration, and verifiability:

- **Core engine in Go (`offveil-core`):** Runs as a native Windows Service or macOS LaunchDaemon with a tight IPC boundary (named pipe with locked DACL on Windows, root Unix socket on macOS). Handles local DoH (Google with ECS first, raced with Quad9/Cloudflare), active network probing, strategy scanning, and recovery.
- **Desktop UI in Tauri 2 + React (`offveil-ui`):** Uses the OS WebView instead of bundling Chromium/Electron, keeping the installer small, startup fast, and idle memory low. The UI does no networking of its own.
- **Selective gateway via `sing-box`:** Built from pinned upstream source with a vulnerability-checked Go toolchain. Owns a single TUN interface so switching routes or updating split-tunnel lists happens live without tearing down the adapter.
- **Local TCP desync via `ByeDPI` (`ciadpi`):** Runs in pass-through mode first so unfiltered connections pay zero split/disorder overhead, with a built-in `tls_record_fragment` fallback and a WireGuard handshake fallback when ISPs throttle UDP.
- **Ed25519-signed rulesets & verifiable builds:** Network policy updates are cryptographically signed and can adapt to new ISP blocks without waiting for a full app release. Every release ships with `SHA256SUMS.txt` and GitHub build provenance attestations.

### Memory usage (Windows)

Measured on Windows 11 (10.0.26200, 12 logical CPUs) using `WorkingSetPrivate` across 15 consecutive 1-second samples (median, single session, no synthetic traffic):

| State | `1.1.1-beta.3` | `1.1.1-beta.4` | Change |
| --- | ---: | ---: | ---: |
| Disconnected, initial tray | 38.78 MiB | 6.21 MiB | -84% |
| Connected, tray (+60 s after hide) | 50.57 MiB | 22.57 to 23.56 MiB | -53% to -55% |
| Connected, panel open (idle, 8 s+) | 133.43 MiB | 40.70 MiB | -69.5% |
| `offveil-core` (connected, panel open) | 25.68 MiB | 17.50 MiB | -31.9% |

Right after opening the panel or hiding it, WebView2 stays alive for 25 seconds so total usage temporarily peaks around 100 to 147 MiB before dropping once the WebView closes. In the connected tray state (+60 s), Private Bytes dropped from 253.88 MiB to 70.75 MiB (-72.1%).

macOS memory numbers have not been measured yet.

For the full technical breakdown, see [docs/network-architecture.md](docs/network-architecture.md).

## Repo layout

```text
offveil-core/   Background service (Windows Service & macOS LaunchDaemon), probing, sidecars
offveil-ui/     Tauri 2 + React desktop app
ruleset/        Signed network policy and direct exclusions
docs/           Architecture, IPC contract, threat model, troubleshooting
```

- How protection layers work: [docs/network-architecture.md](docs/network-architecture.md)
- IPC contract: [docs/contracts.md](docs/contracts.md)
- Engine recovery: [docs/engine-reliability.md](docs/engine-reliability.md)

## Build from source

`offveil-core` needs admin/root privileges at runtime. Quick Windows build:

```powershell
cd offveil-core
.\scripts\fetch-wintun.ps1
.\scripts\fetch-byedpi.ps1
.\scripts\fetch-sing-box.ps1
go build -o offveil-core.exe ./cmd/offveil-core
```

```powershell
cd offveil-ui
$env:OFFVEIL_CORE_PATH = (Resolve-Path ..\offveil-core\offveil-core.exe).Path
npm install
npm run tauri dev
```

For macOS and full dev instructions, see [offveil-core/README.md](offveil-core/README.md) and [offveil-ui/README.md](offveil-ui/README.md).

## Contributing & security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately through [SECURITY.md](SECURITY.md) rather than opening a public issue.

## License

Apache-2.0 ([LICENSE](LICENSE)). Third-party sidecars and licenses are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
