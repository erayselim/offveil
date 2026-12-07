# Contributing

Supported targets: Windows 10/11 (x64) and macOS 12+ (Apple Silicon). Do not commit secrets, sidecar binaries, or runtime credentials (`offveil-core/data/*.json`, `.secrets/`).

## Setup

Install Go 1.26.11, Node 22, and a stable Rust toolchain, then follow the build steps in [README.md](README.md) (or [offveil-core/README.md](offveil-core/README.md) and [offveil-ui/README.md](offveil-ui/README.md)).

Run tests locally before opening a PR:

```powershell
cd offveil-core
go test ./...

cd ..\offveil-ui
npm ci
npm run typecheck
```

IPC and ruleset schemas live in [docs/contracts.md](docs/contracts.md). Bump `contracts_version` on any breaking change.

## Pull requests

- Keep the UI minimal. No ISP presets or raw DPI/desync knobs.
- Keep user-facing docs short, direct, and in English (release notes include both English and Turkish).
- CI runs `go test`, `tsc`, and Rust/release tests on every PR.

## Issues

- Bug report (English): [.github/ISSUE_TEMPLATE/bug.yml](.github/ISSUE_TEMPLATE/bug.yml)
- Sorun bildir (Türkçe): [.github/ISSUE_TEMPLATE/beta.yml](.github/ISSUE_TEMPLATE/beta.yml)
- Security vulnerability: [SECURITY.md](SECURITY.md)
