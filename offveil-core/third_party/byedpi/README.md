# ByeDPI / ciadpi (desync SOCKS)

Built from pinned [hufrea/byedpi](https://github.com/hufrea/byedpi) `v0.17.3`
(`7efde1b1296eaaa187b70e951894dde17527489c`, MIT) with the reviewed patches
under `patches/`.

| | |
|--|--|
| Version | 0.17.3 (patched) |
| Commit | `7efde1b1296eaaa187b70e951894dde17527489c` |
| Windows patches | `byedpi-on-fin-client-close.patch`, `byedpi-hrr-clienthello.patch`, `byedpi-restore-timeout.patch`, `byedpi-response-timeout.patch` |
| Windows SHA-256 | `e35b07130c445b95b4f8939395c7407b378733a6048bb0f067e1a7ec2732ab8d` (MSYS2 gcc 14.2.0; other compilers differ) |
| Binary | `ciadpi.exe` (Windows) / `ciadpi` (macOS) |

Core starts it as a Job Object child on `127.0.0.1:18080`.

```powershell
.\scripts\fetch-byedpi.ps1
Copy-Item third_party\byedpi\ciadpi.exe .\ciadpi.exe
```

Default strategy (`byedpi:windows-safe`) starts with TTL-independent TLS record
splitting (`--split 2 --tlsrec 1+s --mod-http h,d`), falls back to split +
disorder on `--auto torst`, and uses `--disorder 1 --fake -1 --ttl 4` on
`--auto ssl_err`. See `internal/desync/strategies.go`. Core runs every strategy
behind an empty first group (`--auto-mode 1 --cache-ttl 300 --auto torst,ssl_err`,
`internal/desync/chain.go`): an unfiltered connection is relayed as is, and the
strategy applies only after a reset, timeout or missing ServerHello.

`--timeout 3` covers two cases. The socket option ends a connection whose data
is never acknowledged. `byedpi-response-timeout.patch` adds a timer for a peer
that acknowledges the ClientHello and then stays silent. It runs from the
ClientHello to the first reply byte, for TLS only, since a slow HTTP answer is
normal. The last group keeps waiting instead of closing, so a server with a
slow handshake still opens. If it never answers, the cached choice is dropped
when the client gives up. After a reset, HTTP requests other than GET, HEAD and
OPTIONS are not sent again; the next connection uses the strategy instead. The
patch also gives Windows a 64-bit monotonic clock; the upstream one overflows
`long`, and timers never expire while the proxy is busy.

Groups measured as blocked on the current line (`Config.BlockedHosts`) get the
strategy on their first attempt through `--proto tls --hosts`, with an untouched
attempt as last resort. The same process serves both, so there is no second helper.

When a canary group stays closed, a background `Scan` tries the built-in
candidates plus signed ruleset candidates (tlsrec / split / disorder / fake
with TTL 3 to 6 / OOB) with a 32-second budget, two isolated helpers and six to
ten seconds per trial within the total budget. After setup, the timeout patch
restores the socket's previous retransmission timeout when available. This
keeps the short setup timeout out of bulk transfers. A candidate must open that
group's canary and keep two of three neutral controls working, then pass again
through the real helper and the gateway. Only that verified winner is stored
under the network identity in
`%ProgramData%\offveil\desync\desync-strategies.json` (`OFFVEIL_DESYNC_CACHE`
override). Ruleset candidates are limited to an allowlist of ByeDPI flags.

Trials preserve the physical egress bind, use separate loopback ports, and
are cancelled on stop. Failed real-port verification restores the previous
strategy. A partial success is not persisted as an ISP-wide winner.

Darwin: do not use `byedpi-*-aarch64.tar.gz` (Linux). Build the same tag:

```bash
./scripts/build-byedpi-darwin.sh
```

`ciadpi` (no `.exe`) is ad-hoc signed after copy. Default strategy
`byedpi:darwin-safe` excludes fake, disorder/disoob and other TTL-changing
operations. It uses `--timeout 3` with `split2-tlsrec` primary,
`split2-tlsrec-mid` fallback and OOB as last resort. The build applies the
checked-in patches under `patches/` after verifying the upstream commit:
`byedpi-darwin-bind-interface.patch` pins outbound sockets with `IP_BOUND_IF` /
`IPV6_BOUND_IF` using `OFFVEIL_BIND_INTERFACE`; `byedpi-darwin-accept.patch` and
`byedpi-darwin-poll-fd.patch` raise the FD limit and harden accept/poll loops;
`byedpi-on-fin-client-close.patch` prevents client-side closes from triggering
`ssl_err` or rotating cached groups; `byedpi-hrr-clienthello.patch` desyncs a
second ClientHello sent after a TLS 1.3 HelloRetryRequest (including after a
leading ChangeCipherSpec record); `byedpi-darwin-timeout.patch` enables
`--timeout` via `TCP_CONNECTIONTIMEOUT` and `TCP_RXT_CONNDROPTIME`. The restore
and first-response timeout patches are shared with Windows.
