# offveil-core

Background service for offveil (Windows Service on Windows, LaunchDaemon on macOS). Talks to the UI over local IPC:

- **Windows:** named pipe `\\.\pipe\offveil-core`
- **macOS:** Unix socket `/var/run/offveil/core.sock` (`OFFVEIL_IPC_SOCK` overrides for dev)

IPC schema: [docs/contracts.md](../docs/contracts.md).

## Sidecars

### Windows (x64)

```powershell
.\scripts\fetch-wintun.ps1
.\scripts\fetch-byedpi.ps1
.\scripts\fetch-sing-box.ps1
Copy-Item third_party\wintun\wintun.dll .\wintun.dll
Copy-Item third_party\byedpi\ciadpi.exe .\ciadpi.exe
Copy-Item third_party\sing-box\sing-box.exe .\sing-box.exe
```

Sidecars must sit next to `offveil-core.exe` or under `third_party/`.

### macOS (Apple Silicon)

Uses the same pinned tags, built for Darwin (never use the Linux aarch64 ByeDPI tarball):

```bash
./scripts/fetch-sing-box-darwin-arm64.sh
./scripts/build-byedpi-darwin.sh
# Outputs: third_party/sing-box/sing-box and third_party/byedpi/ciadpi
```

### Optional Reality fallback

If WARP is unreachable, a Reality fallback can be supplied via `data/reality.json` or `OFFVEIL_REALITY_JSON`.

## Commands

```text
go build -o offveil-core.exe ./cmd/offveil-core

offveil-core run                     # foreground (dev, admin/root)
offveil-core install                 # register the system service
offveil-core setup                   # install if needed, then start (one elevation)
offveil-core start|stop|status
offveil-core client -method ping
offveil-core client -method start
offveil-core client -method status
offveil-core client -method test
offveil-core client -method diagnostics
offveil-core support -check-network  # export support ZIP with network checks
offveil-core client -method repair
offveil-core uninstall
```

The UI does not run elevated. On Windows it issues `start` over the pipe after `StartService`, falling back to elevated `offveil-core setup` only when the service isn't registered.

For routing layers and diagnostics, see [docs/network-architecture.md](../docs/network-architecture.md) and [docs/network-diagnostics.md](../docs/network-diagnostics.md).

## Windows IPC ACL

Protected DACL: `LocalSystem` (FA) + `Authenticated Users` (GR/GW). No `Everyone`, no `Anonymous`. `go-winio` sets `FILE_PIPE_REJECT_REMOTE_CLIENTS`.
