# Pinned sing-box source build

The sidecar builds from upstream v1.13.14 (commit
`25a600db24f7680ad9806ce5427bd0ab8afe1114`) with
`../../patches/singbox-tlsfragment-hrr.patch` applied so `tls_record_fragment`
also fragments the second ClientHello sent after a TLS 1.3 `HelloRetryRequest`.
The `singbox-split-apps.patch` patch retries missing process information,
handles Windows dual-stack UDP and adds an authenticated loopback reload
operation for the fixed split rule-set. The request accepts no file path.
This separate Go module locks security updates to its dependencies without
linking GPL code into offveil-core. Both supported platforms use Go 1.26.12,
CGO disabled and `with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api`.
Optional upstream features that offveil does not configure are not enabled.

From this directory, run:

```sh
go run build.go ../../third_party/sing-box
```

The builder checks the upstream module checksum, verifies downloaded modules,
extracts the verified archive into a temporary directory, applies the reviewed
patches, runs govulncheck against the patched tagged source on the host platform,
builds with `-mod=readonly -trimpath`, and repacks the patched source into
`sing-box-1.13.14-source.zip`. A scan or build failure stops packaging.
The Windows and Darwin fetch entry points invoke this builder; the Darwin
wrapper also ad-hoc signs the executable before staging it.

GitHub releases include `sing-box-1.13.14-source.zip`, the exact patched Go
module source archive matching the distributed binary. Dependency versions,
checksums, patches, and the full build recipe are in this repository in the
same offveil release tag. Dependencies are fetched through Go's module checksum
verification.

The upstream GPL LICENSE and COPYING files remain in both installers. The
archive also contains its Go dependency declarations and license.
