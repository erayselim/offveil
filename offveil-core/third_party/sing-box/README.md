# sing-box 1.13.14 (Windows amd64)

Built from pinned source by `scripts/fetch-sing-box.ps1` (Windows) or
`scripts/fetch-sing-box-darwin-arm64.sh` (Mac).

- Upstream: https://github.com/SagerNet/sing-box
- Release: v1.13.14
- Source checksum: `h1:p9/eqwilCgzyR/DpKM8hq7ppvzPIq1QMLgZWT3Cbg10=`
- Patches: `../../patches/singbox-tlsfragment-hrr.patch` (TLS record fragmentation), `../../patches/singbox-split-apps.patch` (process lookup and split rule reload)
- Toolchain: Go 1.26.12; locked dependencies and build instructions in
  `../../tools/singbox/`.

Used as the general network tunnel sidecar (WARP WireGuard or VLESS Reality).
