Older releases kept runtime files in a `data` directory beside the executable.
The core now uses `data` under the machine data root:

- Windows: `%ProgramData%\offveil\data`
- macOS: `/Library/Application Support/offveil/data`

It holds:

- `warp-account.json` (Cloudflare WARP device registration and last profile)
- `warp-endpoint.json` (last working WARP endpoint per network)
- `sing-box-*.json` (config of a running process; can include keys)
- `reality.json` (optional; only if you drop in your own credentials)

None of those belong in git. A core started from this directory moves files it
finds here to the new place. Missing WARP files are created automatically when
the tunnel is first needed.

Each launched process owns its config, which is removed when the process exits.
Remote providers are verified without a TUN before the shared gateway is
created; no application allowlist or process-name preset is stored here.
