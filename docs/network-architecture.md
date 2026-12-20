# Network architecture

1.1.0 protects in layers and adds a layer only when the network needs it.
Nothing is sent through a remote tunnel by default.

```mermaid
flowchart TD
    On[Switch on] --> DNS["DNS layer: all lookups to the local DoH stub"]
    DNS --> Measure{"Canaries open directly?"}
    Measure -->|Yes| DnsOnly["DNS only: no TUN, no proxy"]
    Measure -->|No| TCP["TCP layer: IPv4 web traffic through local desync"]
    TCP --> Groups{"Each canary group opens?"}
    Groups -->|Yes| Protected[Protected]
    Groups -->|No| Scan["Strategy scan aimed at that group"]
    Scan -->|Found| Protected
    Scan -->|None| Tunnel["That group only moves to the tunnel"]
    Tunnel -->|Works| Protected
    Tunnel -->|Fails| Limited[Limited]
```

## Layers

**DNS.** Every lookup goes to the local stub. Each new network starts with
Google, whose EDNS Client Subnet support can help CDNs select a nearby node.
Primary DoH providers (`8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`,
`1.1.1.1`, `1.0.0.1`) race after 150 ms. If primary DoH fails or stalls, core
escalates to pinned-IP alternative DoH resolvers (Control D unfiltered, DNS.SB,
Wikimedia DNS, AdGuard unfiltered) and then DoT (TCP/853) before falling back
to unencrypted UDP as a last resort. All bootstrap resolver IPs stay outside
TUN capture. A working encrypted fallback gets priority for up to five minutes
before the primary is retried. If every encrypted tier fails, a circuit breaker
uses unencrypted UDP temporarily, marks DNS status as limited, and probes
encrypted recovery in the background with exponential backoff (60 s to 5 min)
without blocking user queries. A known censorship answer cannot trigger a
plaintext retry.

**Measurement.** Core opens a certificate-verified TLS connection to each canary
group's first host, the Discord Gateway when listed, the first TLS 1.2 target
and neutral controls on the physical interface. The three-second slow TLS
threshold excludes DNS lookup and TCP setup.
Controls failing too means no internet, not filtering.

**TCP layer.** Only when filtering is measured. One sing-box process owns the
TUN, which captures public IPv4 only. IPv4 TCP 80/443 and canary-group TCP
(including non-443 TLS signaling ports) go to ByeDPI. Its first group leaves
the connection alone; with `--auto-mode 1` (`post_resp`) and `--cache-ttl 300`,
ByeDPI applies the strategy after a reset, timeout or missing ServerHello
(including resets after ServerHello) and remembers that destination for 5
minutes. Unfiltered sites therefore pay no split/disorder cost, and transient
resets on shared CDN IPs expire quickly. General UDP stays direct. Broad QUIC fallback requires two distinct
controls with working TLS to fail QUIC twice with no successful QUIC probes.
A network change refreshes the policy. For canary groups on
`desync`, QUIC is dropped and `h3` ALPN advertisements are stripped in the DNS
stub so clients fall back to TCP/443 instead of hitting QUIC Initial filtering;
groups moved to the tunnel carry their own UDP and QUIC through the tunnel.
Exclusions (game stores, OS updates, banks, government sites) always go direct.
While this layer is up, the DNS stub answers AAAA with NODATA so protected
traffic stays on IPv4.

**Tunnel.** Only for a canary group that local desync cannot open. The tunnel
lives in the same gateway behind per-group selectors; switching a group does not
rebuild the adapter. WARP registers over the physical interface; endpoints on
`162.159.192.0/24` and `162.159.193.0/24` are tried across UDP 2408, 500, 1701
and 4500, and the first that passes the control quorum is remembered for that
network. If plain WireGuard UDP fails across all candidates, preflight retries
through a local loopback UDP noise relay bound to the physical interface, which
sends random non-WireGuard packets on the same 5-tuple before each WireGuard
Handshake Initiation. A configured Reality server is used when WARP is not
reachable.

## Per-app split tunneling

By default (`all`), every application follows the active layers and the gateway
omits process lookup (`route.find_process`) and local split rule-sets for zero
extra overhead. When set to `inclusive` (only selected apps) or `exclusive`
(selected apps bypass), core enables process resolution in sing-box and loads a
local rule-set. Inclusive and exclusive modes use separate files so a mode
change cannot invert a running rule while staging its replacement.

- **Rule order and `socks-in` isolation.** The split-tunnel rule matches only
  `inbound: ["tun-in"]`, placed right after `ExcludeSuffixes` and before
  `tls_record_fragment` fallback, QUIC drop, canary selectors and general TCP
  80/443 desync. Bypassed apps exit on `direct`, while core's own `socks-in`
  probes stay unaffected even in `inclusive` mode.
- **Child process coverage.** Static matching covers the first packet: on
  Windows, private install roots (including Squirrel `app-X.Y.Z` subdirectories)
  match by directory prefix; on macOS, `.app` bundles match by bundle prefix.
  Roblox and versioned
  browser paths match sibling versions without matching the entire parent.
  Shared system or user folders (`Windows`, `System32`, `Program Files`,
  `Desktop`, `Downloads`, `%TEMP%`, `/usr/bin`, `/Applications`) never expand
  and match only the exact binary path. All paths are regex-escaped before
  compiling. For out-of-tree children (such as a launcher spawning a binary in
  another folder), core tracks the parent-child PID tree, skips OS shells and
  brokers, and writes updates atomically to `split-apps.json`.
- **Live updates.** Adding or removing apps within `inclusive` or `exclusive`
  mode writes an atomic replacement. The authenticated loopback controller
  reloads the configured file and acknowledges installation before core
  reconciles existing connections. Failure restores the previous configuration.
  A control error never triggers a global disconnect. Connections without an
  identifiable owner are left alone. In inclusive mode an unresolved owner
  can bypass protection. Switching modes (`all` / `inclusive` / `exclusive`) rebuilds
  the gateway.
- **DNS layer boundary.** On Windows, system DNS queries originate from the
  shared DNS Client service (`svchost.exe`), so the local DoH stub remains
  system-wide. Per-app split tunneling applies to the TUN, desync and selective
  tunnel layers.

## Canary groups

Groups come from the signed ruleset (`ruleset/active.json`, schema 3).
`persistent` groups are filtered on most lines and decide whether the TCP layer
is needed. `crisis` groups are filtered on specific days and are checked every
fifth round. The ruleset can be updated without an app release, including new
ByeDPI candidates; their flags are checked against an allowlist.

## Health and states

The gateway probes each due group's `probe_hosts` (and optional `tls12_hosts`
pinned to TLS 1.2) every 30 s. Two consecutive failures or three failures in five rounds start a direct scan
(prioritizing TTL-independent `tlsrec` and signed ruleset candidates) that must
open every required host (including TLS 1.2 targets and the first probe, TLS 1.2 and HRR targets of
other healthy desync groups) without breaking the controls. The winner is
verified with the pass-through wrapper on an isolated port, then on the live helper and gateway
before it is kept, and cached for the network's ASN and physical fingerprint. If
no single strategy works for all healthy desync groups, the current strategy is
kept and only the failing group moves to the tunnel; if tunnel validation fails, the gateway attempts to restore the local route
and monitors it during a two-minute retry cooldown. Provider preparation
failures retain the ten-minute backoff.

| State | When |
| --- | --- |
| Açık / Protected | All layers up, persistent groups open |
| Sınırlı / Limited | TCP layer could not start (DNS stays on), helper fell back to `tls_record_fragment`, encrypted DNS fell back temporarily to unencrypted UDP, or a persistent group opens on no path |
| Bağlantı yok / No connection | Controls fail on the physical interface |
| Yeniden bağlanıyor / Reconnecting | A component restarts or a heal is running |
| Bozuldu / Broken | DNS stub stopped, or recovery gave up |

## Startup and recovery

Before the gateway starts, core closes any stale `offveil` adapter and waits for
PnP removal to settle. On Windows, gateway startup waits for both the loopback
SOCKS listener and the Wintun adapter inside its retry loop, retrying transient
cold-start adapter errors automatically before falling back. If the ByeDPI helper cannot start or exhausts its restart budget, the selective
gateway switches to sing-box's built-in `tls_record_fragment` route option over
direct egress (`Sınırlı koruma`) instead of failing to `Bozuldu`, and retries
starting ByeDPI in the background every two minutes. If the TCP layer itself
cannot start, protection stays on with DNS only and retries the layer three
times, two minutes apart. A network change on the same interface restarts only
the helper with the new source address and re-measures; a different interface
rebuilds the stack.

## Validation

Unit tests cover the generated gateway (no full-tunnel route, exclusion order,
selector defaults, IPv4-only capture, split-tunnel rule order and `socks-in`
isolation), per-app path scoping and regex escaping, dynamic child tracking,
diagnostics privacy, the pass-through chain, ruleset limits, classification,
group escalation, fallback and the update channels. Native tests run
`sing-box check` on every configuration, switch selectors and hot-reload local
split rule-sets on a live gateway without TUN. TUN traffic, MTU and cleanup
need a physical device on the affected ISP; see the beta checklist in
[releases](releases.md).
