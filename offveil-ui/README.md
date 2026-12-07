# offveil-ui

Tauri 2 + React desktop client. It does no networking of its own — all protection, probing, split-tunneling, and diagnostics run in `offveil-core` over local IPC ([docs/contracts.md](../docs/contracts.md)).

- **Windows:** named pipe `\\.\pipe\offveil-core`
- **macOS:** Unix socket `/var/run/offveil/core.sock` (`OFFVEIL_IPC_SOCK` overrides for dev)

## Dev (Windows)

```powershell
cd ..\offveil-core
go build -o offveil-core.exe .\cmd\offveil-core

cd ..\offveil-ui
$env:OFFVEIL_CORE_PATH = (Resolve-Path ..\offveil-core\offveil-core.exe).Path
npm install
npm run tauri dev
```

## Dev (macOS, Apple Silicon)

```bash
cd ../offveil-core
CGO_ENABLED=0 go build -o offveil-core ./cmd/offveil-core
# optional foreground daemon:
# OFFVEIL_IPC_SOCK=$TMPDIR/offveil-$UID/core.sock ./offveil-core run

cd ../offveil-ui
export OFFVEIL_CORE_PATH="$(pwd)/../offveil-core/offveil-core"
npm install
npm run tauri dev
```

On macOS, the first protection start runs a one-time administrator prompt (`osascript`) → `offveil-core setup` (LaunchDaemon + sudoers). After that, toggling protection is passwordless.

## Tauri bridge

The Rust layer (`src-tauri/src/`) bridges the React UI to `offveil-core` for service bootstrap (`probe_bootstrap`, `ensure_service`), protection state (`get_status`, `set_protection`), per-app split tunneling, support ZIP export, and signed in-app updates.
