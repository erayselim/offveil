# Privacy and threat model

## Assumptions

- Attacker: ISP / national DPI, DNS poisoning, IP drop.
- Out of scope: targeted nation-state malware, physical device access,
  a malicious local administrator.

## Product surfaces

| Surface | Risk | Mitigation |
|---------|------|------------|
| Named pipe IPC `\\.\pipe\offveil-core` | Local privilege abuse | SDDL `SY` (full) + `AU` (RW); `FILE_PIPE_REJECT_REMOTE_CLIENTS`; method allowlist; 64 KiB request cap |
| LOCAL SYSTEM service `offveil-core` | Broad OS rights | Minimal RPC; Job Object kill-on-close; crash and boot-time cleanup; protected `%ProgramData%\offveil` DACL (`SY` + `BA`), reparse-point rejection, atomic writes, and cached strategy arg allowlist |
| Elevated setup (`offveil-core setup`) | Binary planting before elevation | Release builds resolve `offveil-core` strictly from the app's own install/bundle directory (no `OFFVEIL_CORE_PATH` or CWD lookup; symlinks rejected) |
| App auto-update | Supply chain | HTTPS GitHub Releases + Tauri Ed25519 pubkey; unsigned NSIS still hits SmartScreen/SAC |
| Ruleset update | Supply chain | Ed25519; unsigned/invalid remote discarded; prod private key only in CI |
| Tunnel secrets (WARP private key and token, optional Reality credentials, sing-box configs with the selector API secret) | Another local user or a non-elevated program reads them | Kept in `data` under the machine root: `SY` + `BA` only on Windows, `root` with mode `0700` on macOS. A sing-box config is deleted when its process exits and again at service start |
| Diagnostics | PII leak | Local zip, PII scrub; no telemetry; user attaches it to an issue |
| Sidecars | GPL/MIT/Wintun terms + extra binaries | SHA-256 pin at fetch; same folder as core |

## IPC (accepted residual risk)

Any authenticated Windows user on the machine can call `start` / `stop` /
`shutdown` / `diagnostics` on the SYSTEM service. That is accepted for a
single-user home PC. It is not a multi-user kiosk design.

Remote (SMB) pipe clients are rejected.

## Tunnel secrets before 1.1.1

Windows releases up to 1.1.1-beta.4 kept the tunnel secrets in
`C:\Program Files\offveil\data`, which every local user could read. Installing
a newer version, or starting its service, moves the WARP account to
`%ProgramData%\offveil\data` and deletes the old files. The key itself is not
changed by the move, so a program that copied it earlier still has it.

Uninstalling keeps `%ProgramData%\offveil`, still protected, unless "delete
application data" is selected.

## Local names

Names that belong to the attached network go to its own resolver without
encryption, as they would without offveil. That resolver, or whoever controls
the DHCP server, can announce a DNS suffix it does not own. It then sees lookups
below that suffix, but a public address from it is not believed. It can still
deny a name or point it at a private address, except for the canary domains.

## Privacy

- No telemetry.
- To tell whether a blocked service matters, core remembers when programs looked up
  each canary group (Discord, for example). These times stay in memory, without the
  names looked up. A support ZIP shows only that a blocked group is in use (`impact`).
- No crash minidump (SYSTEM process memory would leak PII / packet
  scraps). Panic text goes to `%ProgramData%\offveil\logs`.
- Anonymous probe sharing, if added, would be opt-in.

## Update pinning

- App: Tauri updater endpoint is `releases/latest/download/latest.json` on
  this GitHub repo. Artifacts are signed with the embedded updater pubkey.
  GitHub Latest is the Windows `v*` release. Mac `v*-mac*` prereleases do
  not upload `latest.json` and do not set `make_latest`. Platform keys
  (`windows-x86_64`, later `darwin-aarch64`) isolate OS; a missing Mac
  key is "no update", not a Windows installer.
- Ruleset: `channel.json` `base_url` + `.sig`. Rotate by putting a new key
  in the embed and the Actions secret; list the old key in
  `ruleset/keys/REVOKED.md`.
- Maintainers never upload binaries from a laptop. CI on `v*` tags only
  (Windows) and `v*-mac*` tags (Apple Silicon prerelease).
