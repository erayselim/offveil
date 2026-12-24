# Network architecture

1.1.0 protects in layers and adds a layer only when the network needs it.
Nothing is sent through a remote tunnel by default.

```mermaid
flowchart TD
    On[Switch on] --> DNS["DNS layer: all lookups to the local DoH stub"]
    DNS --> VPN{"Full-tunnel VPN connected?"}
    VPN -->|Yes| DnsVpn["DNS only until it disconnects"]
    VPN -->|No| Measure{"Canaries open directly?"}
    Measure -->|"Yes, automatic"| DnsOnly["DNS only: no TUN, no proxy"]
    Measure -->|"No, or detection is skipped"| TCP["TCP layer: IPv4 web traffic through local desync"]
    TCP --> Groups{"Each canary group opens?"}
    Groups -->|Yes| Protected[Protected]
    Groups -->|No| Scan["Strategy scan aimed at that group"]
    Scan -->|Found| Protected
    Scan -->|None| Tunnel["That group only moves to the tunnel"]
    Tunnel -->|Works| Protected
    Tunnel -->|Fails| Limited[Limited]
```

## Layers

**DNS.** Every lookup goes to the local stub. Names of the local network (bare
names, `.local`, `.lan`, `.home.arpa`, `.internal` and adapter DNS suffixes) are
passed to that network's own resolver over its own interface; see
[contracts.md](contracts.md#routing-and-verification) for the exact rules. Each new network starts with
Google, whose EDNS Client Subnet support can help CDNs select a nearby node.
Primary DoH providers (`8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`,
`1.1.1.1`, `1.0.0.1`) race after 150 ms. If primary DoH fails or stalls, core
escalates to pinned-IP alternative DoH resolvers (Control D unfiltered, DNS.SB,
Wikimedia DNS, AdGuard unfiltered) and then DoT (TCP/853) before falling back
to unencrypted UDP as a last resort. All bootstrap resolver IPs stay outside
TUN capture. A working encrypted fallback gets priority for up to five minutes
before the primary is retried. If every encrypted tier keeps failing while the
line answers plain DNS, a circuit breaker uses unencrypted UDP temporarily,
marks DNS status as limited, and probes encrypted recovery in the background
with exponential backoff (5 s to 5 min) without blocking user queries. A short
outage or a missing network does not open it. A known censorship answer cannot trigger a
plaintext retry.

**Measurement.** Core opens a certificate-verified TLS connection to each canary
group's first host, the Discord Gateway when listed, the first TLS 1.2 target
and neutral controls on the physical interface. The three-second slow TLS
threshold excludes DNS lookup and TCP setup.
Controls failing too means no internet, not filtering.

**TCP layer.** Only when filtering is measured, or always when the user turns
on "Skip block detection" (off by default and recommended off), and never next to a
[full-tunnel VPN](#other-vpns). One sing-box process owns the
TUN, which captures public IPv4 only. IPv4 TCP 80/443 and canary-group TCP
(including non-443 TLS signaling ports) go to ByeDPI. Its first group leaves
the connection alone; with `--auto-mode 1` (`post_resp`) and `--cache-ttl 300`,
ByeDPI applies the strategy after a reset, timeout or missing ServerHello
(including resets after ServerHello) and remembers that destination for 5
minutes. The timeout includes a server that accepts the ClientHello and stays
silent for three seconds. That timer applies to TLS only, and the last strategy
group keeps waiting for slow servers. HTTP requests with side effects, such as
POST, are never replayed, even after a reset. Canary groups
that measured as blocked skip the untouched attempt and use the strategy at once,
in the same ByeDPI process. A source-address change clears that list.
Unfiltered sites therefore pay no split/disorder cost, and transient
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
rebuild the adapter. WARP registers over the physical interface. The last good
profile is saved with the account and is used when the WARP API does not give a
usable answer within five seconds; only HTTP 401 and 404 cause a new
registration. Endpoints on
`162.159.192.0/24` and `162.159.193.0/24` are tried across UDP 2408, 500, 1701
and 4500, and the first that passes the control quorum is remembered for that
network. If plain WireGuard UDP fails across all candidates, preflight retries
through a local loopback UDP noise relay bound to the physical interface, which
sends random non-WireGuard packets on the same 5-tuple before each WireGuard
Handshake Initiation. A configured Reality server is used when WARP is not
reachable.

## Other VPNs

The gateway's routes are longer than the `/0` or `/1` routes of a full-tunnel
VPN, and its direct traffic is pinned to the physical interface. Next to such a
VPN it would carry the user's traffic around it. Core therefore keeps the TCP
layer off while one is connected and reports `vpn_active`. The DNS layer stays
on; its encrypted queries follow the system routes, so they go through the VPN.
Some VPNs block port 53 to every address but their own DNS servers, loopback
included: WireGuard for Windows does with a `/0` tunnel and a `DNS` line. No
name would resolve then. While a VPN is connected, core sends itself a check
query through the system resolver every five seconds. When none arrives it
takes the system DNS rule back, lets the DNS of the VPN answer and reports
`vpn_dns`; the rule returns with the disconnect. This is done on Windows only.
Core's own lookup of the provider still uses the physical interface. Filtering
is not measured, because a VPN may block that interface.

Detection knows no product names. It reads the routing table without offveil's
own adapter and asks which interface carries most public IPv4 addresses. That
interface is a VPN when it is a tunnel by type; when it is PPP and another
interface holds a host route to its server; or when it is software Ethernet that
does not share a hardware address with a network card and there is another way
out. Split tunnels, overlay networks, virtual machine and WSL adapters, virtual
switches and dial-up lines do not match. IPv6-only VPNs are not looked for: the
gateway captures IPv4 only.

The table is read before the layer starts and every two seconds after that. A
VPN that connects closes the layer on the next look; if a component is being
replaced at that moment, right after that ends. The layer returns once two looks
in a row find no VPN and the line has been measured again.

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
- **One owner at a time.** Recovery, mode changes, group escalation and layer
  start never replace the gateway or its helpers concurrently. User changes and
  group moves wait for the running operation, then look at the current gateway
  again; periodic checks skip the round. A gateway that lost its place is closed
  instead of adopted. After a recovery the app tracker follows the new gateway.
- **DNS layer boundary.** On Windows, system DNS queries originate from the
  shared DNS Client service (`svchost.exe`), so the local DoH stub remains
  system-wide. Per-app split tunneling applies to the TUN, desync and selective
  tunnel layers.

## Canary groups

Groups come from the signed ruleset (`ruleset/active.json`, schema 3).
`persistent` groups are filtered on most lines and decide whether the TCP layer
is needed. `crisis` groups are filtered on specific days and are checked every
fifth round, and so is any
[group not in use](contracts.md#routing-and-verification). The ruleset can be
updated without an app release, including new ByeDPI candidates; their flags are
checked against an allowlist.

## Health and states

The gateway probes each due group's `probe_hosts` (and optional `tls12_hosts`
pinned to TLS 1.2) every 30 s. A first failure is checked again after about
five seconds. Two consecutive failures or three failures in five rounds start a
direct scan (prioritizing TTL-independent `tlsrec` and signed ruleset
candidates) that must open every required host (including TLS 1.2 targets and
the first probe, TLS 1.2 and HRR targets of other healthy desync groups)
without breaking the controls. The winner is verified with the pass-through
wrapper on an isolated port, then on the live helper and gateway before it is
kept, and cached for the network's ASN and default gateway. On another line of
the same ASN it is only the first candidate until it opens a blocked group
there. If no single strategy works for all healthy desync groups, the current
strategy is kept and only the failing group moves to the tunnel; if tunnel
validation fails, the gateway attempts to restore the local route and monitors
it during a two-minute retry cooldown. Provider preparation failures retain the
ten-minute backoff, or one hour for a group not in use.

| State | When |
| --- | --- |
| Açık / Protected | All layers up; no persistent group in use is blocked. The panel mentions an updater that fails |
| Sınırlı / Limited | TCP layer could not start (DNS stays on), helper fell back to `tls_record_fragment`, encrypted DNS fell back temporarily to unencrypted UDP, or a persistent group in use opens on no path |
| Sınırlı, VPN açık / Limited, a VPN is on | A full-tunnel VPN is connected; at most the DNS layer runs; no alert |
| Yeni yol deneniyor / Trying another path | A strategy scan or tunnel preparation runs for a group in use that does not open; protection stays on |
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

## Cost of the TCP layer

While the TCP layer runs, all public IPv4 traffic enters the virtual adapter,
including game UDP and excluded apps, which then leave directly.
`scripts/measure-impact.ps1` compares protection off, DNS only and the TCP
layer; it checks the actual state first and never changes it.

First measurement: Windows 11, 12 logical CPUs, a line of about 50 Mbps without
measured filtering, three rounds per run, median (lowest to highest). The
computer was in use, so this is an indication and not a controlled benchmark.

| State | Download, Mbps | UDP round trip, ms | Jitter, ms | Lost packets | offveil CPU, % of one core |
| --- | ---: | ---: | ---: | ---: | ---: |
| Off, first | 50.5 (44.1 to 50.7) | 20.5 (20.5 to 20.9) | 0.16 (0.16 to 0.39) | 0 of 600 | 0 |
| DNS only | 48.4 (46.8 to 50.2) | 20.9 (20.5 to 21.0) | 0.19 (0.17 to 0.20) | 0 of 600 | 1.9 (1.0 to 2.5) |
| TCP layer | 50.1 (49.4 to 50.1) | 20.8 (20.8 to 21.2) | 0.40 (0.37 to 0.43) | 0 of 600 | 18.8 (17.6 to 25.0) |
| Off, last | 49.0 (41.9 to 50.7) | 21.5 (21.2 to 22.0) | 0.60 (0.20 to 0.63) | 1 of 600 | 0 |

The two runs with protection off differ as much as the states do, so no loss of
speed, latency or packets is visible here. A small one would not be. The CPU cost
is clear: the TCP layer took about a fifth of one core, under 2% of this
processor, at 50 Mbps. That includes other traffic of the computer. UDP was
measured on an idle line at 25 packets per second, not in a game or during a
download. Faster lines have not been measured; the CPU cost may matter there.

## Validation

Unit tests cover the generated gateway (no full-tunnel route, exclusion order,
selector defaults, IPv4-only capture, split-tunnel rule order and `socks-in`
isolation), per-app path scoping and regex escaping, dynamic child tracking,
diagnostics privacy, the pass-through chain, ruleset limits, classification,
group escalation, fallback and the update channels. Native tests run `sing-box
check` on every configuration, switch selectors and hot-reload local split
rule-sets on a live gateway without TUN. TUN traffic, MTU and cleanup need a
physical device on the affected ISP; see the beta checklist in
[releases](releases.md).