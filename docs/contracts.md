# Core contracts

This describes 1.1.0. IPC envelopes remain version 1; network policy files use
schema 3. See [network architecture](network-architecture.md).

## Process and privilege model

The unprivileged Tauri UI talks only to the local core service. Core owns DNS,
capture and child processes. Windows uses `LOCAL SYSTEM` and a demand-start
`offveil-core` service; macOS uses a root LaunchDaemon. Protection is started and
stopped explicitly. The UI does not configure adapters, routes or DNS.

Windows IPC is `\\.\pipe\offveil-core`, with LocalSystem and Authenticated Users
access, no Anonymous/Everyone, and remote pipe clients rejected. On macOS the
root socket is `/var/run/offveil/core.sock`; interactive use is under the temp
directory, overridable with `OFFVEIL_IPC_SOCK`. Permissions are same-user or the
authorized setup group. There is no remote control endpoint.

## IPC

Requests are line-delimited JSON:

```json
{"id":"request-id","method":"status","params":{}}
```

Responses preserve the request ID and return either a result or an RPC error:

```json
{"id":"request-id","ok":true,"result":{}}
```

```json
{"id":"request-id","ok":false,"error":{"code":"not_running","message":"Core protection is stopped"}}
```

| Method | Parameters | Result |
|---|---|---|
| ping / health | none | version, contracts_version, service |
| start | optional mode: auto | Status |
| stop | none | Status |
| restart | none | Status after stop/start |
| status | none | Status |
| test | optional targets: hostname array | endpoint diagnostic report; never changes routes or policy |
| diagnostics | none | DiagnosticsBundle with the redacted report inline |
| repair | none | stopped Status plus best-effort restore steps |
| shutdown | none | stops protection and the demand-start service |
| split_tunnel_get | none | SplitTunnelConfig (`version`, `mode`, `apps`) |
| split_tunnel_set | `mode` (`all` \| `inclusive` \| `exclusive`), `apps` | normalized SplitTunnelConfig; applies live when selective gateway is running |
| full_protection_set | `enabled` (boolean) | `{"enabled":...}`; stored, and applied to a running session before the answer |

Error codes are `not_running`, `already_running`, `privilege`, `tun_failed`,
`engine_failed`, `dns_port_busy`, `internal` and `bad_request`. `dns_port_busy`
means no loopback address had the DNS port free; its message ends with
`port 53 is in use by <program>`. `mode` accepts only `auto`.
IPC readiness is part of service readiness. Unexpected listener loss cleans up
owned network state and exits unsuccessfully for the supervisor to handle.

### Status

```json
{
  "state":"active",
  "protection":true,
  "summary":"Açık",
  "outbound_hint":"desync",
  "since":"2026-10-27T00:00:00Z",
  "targets":[
    {"id":"tcp","label":"TCP","outcome":"ok","path":"desync"},
    {"id":"udp","label":"UDP","outcome":"ok","path":"direct"}
  ],
  "last_error":null,
  "health":"ok",
  "network":{
    "mode":"selective",
    "coverage":"dns_web_desync",
    "dpi":"present",
    "layers":{"dns":"up","tcp":"up","tunnel":"off"},
    "groups":[
      {"id":"discord","label":"Discord","kind":"persistent","path":"desync","healthy":true,"checked":true}
    ],
    "tcp_path":"desync",
    "udp_path":"direct",
    "ipv4":true,
    "ipv6":false,
    "healthy":true
  }
}
```

States are `stopped`, `starting`, `active`, `degraded`, `stopping`. Only a
broken session is `degraded`: the DNS stub is down, or a required component
used up its restart budget. Everything else is `active` and `network.reason`
explains it:

| `network.reason` | Summary | Meaning |
| --- | --- | --- |
| (none) | Açık | All layers up; no persistent group in use is blocked |
| `dns_only_fallback` | Sınırlı koruma | Filtering measured, TCP layer could not start; DNS still on |
| `desync_fallback` | Sınırlı koruma | Local ByeDPI helper unavailable; gateway uses built-in `tls_record_fragment` and retries helper periodically |
| `dns_not_steered` | Sınırlı koruma | The stub runs, but the system resolver does not use it: the rule could not be written (`dns.steering=failed`) or a check query never arrived (`unreached`) |
| `dns_policy_override` | Sınırlı koruma | As above, and Group Policy NRPT rules are present; Windows then ignores local rules (`dns.steering=policy`) |
| `vpn_active` | Sınırlı koruma | A full-tunnel VPN of another program carries the IPv4 traffic, so the TCP layer stays off (`mode=dns_only`) and nothing is measured. Not a fault and not a reason to notify; clears after the VPN disconnects |
| `vpn_dns` | Sınırlı koruma | As above, and the VPN blocks the local stub, so the system DNS rule is taken back and the DNS of the VPN answers (`dns.steering=vpn`). Windows only; the rule returns after the VPN disconnects |
| `dns_plain_fallback` | Sınırlı koruma | Encrypted DNS tiers (primary DoH, alternative DoH, DoT) are unreachable; local stub temporarily uses unencrypted UDP and probes recovery in the background |
| `group_unreachable` | Sınırlı koruma | A persistent group in use opens on no path (`groups[].impact=down`) |
| `offline` | Bağlantı yok | Neutral controls fail on the physical interface too |
| `recovering` | Yeniden bağlanıyor | A required component is restarting (`transition=transport_recovery`) |
| `dns_unavailable`, `component_unavailable` | Bozuldu | Broken; `last_error` is set |

`network.mode` is `dns_only` (no filtering measured or a VPN is connected, no
TUN), `selective` (TUN and helper, or built-in `tls_record_fragment` fallback)
or `fallback`. `layers.dns` is `up`, `plain_fallback`, `bypassed` (stub up,
system resolver not using it) or `down`. `layers.tcp` is `off`, `up`,
`fallback`, `failed` or `down`. `layers.tunnel` is `off`, `ready` (a tunnel
exists in the gateway) or `up` (a group uses it). `groups[].path` is `desync`,
`tunnel` or `direct` (DNS-only modes). Group IDs and labels come from the
signed ruleset. The 1.0.4 beta `remote`/`local` modes and
`remote_transport_unavailable` reason are still understood by the UI for
mixed-version installs.

The optional `transition` field identifies automatic `network_heal`,
`transport_recovery` or `path_search`. `path_search` means protection is on
while core runs a strategy scan or prepares a tunnel for a group that does not
open; it clears when that work ends and is not a problem to notify about. A
full-stack heal can temporarily have `state=stopped` or `starting` and
`protection=false`; the UI shows reconnection while the operation is pending.
Explicit Stop clears it and cancels the pending restart.

Optional diagnostics fields include `capture`, `dns`, `desync`, `tunnel`,
`ruleset`, `expand`, `udp`, `heal`, `network` and `split_tunnel`. New fields
remain optional for older IPC clients.

### Split tunneling

`split_tunnel_get` and `split_tunnel_set` exchange `SplitTunnelConfig`:

```json
{
  "version": 1,
  "mode": "exclusive",
  "apps": [
    {"id":"0123456789abcdef","name":"App","path":"C:\\Apps\\App\\app.exe","match_scope":"directory"}
  ]
}
```

- `mode` is `all` (default), `inclusive` (only listed apps) or `exclusive` (listed apps bypass to `direct`).
- `apps` holds up to 256 entries. Each entry requires an absolute path without control characters or null bytes (`path` max 4096 bytes, `name` max 256 bytes). Unknown JSON fields and invalid values return `bad_request`.
- Core normalizes paths, deduplicates case-insensitively on Windows and case-sensitively on macOS, derives a stable `id`, and reports `match_scope` (`directory`, `bundle` or `exact`).
- `split_tunnel_set` answers after the change is applied. If a component is recovering, the change waits for it; several waiting changes apply in arrival order. If the gateway is down, a list change is stored and the recovered gateway loads it. Clients should allow at least 75 seconds.
- `Status.split_tunnel` and `diagnostics.json` `split_tunnel` expose only `{"mode":"...","app_count":N}`; application names and file paths never appear in status or support exports.

### Full protection

Shown in the app as "Skip block detection", recommended off.

By default the TCP layer runs only on a line that filters. With
`full_protection_set {"enabled":true}` it always runs, so sites outside the
canary list can open too. The choice is stored in `protection.json` in the
machine data root; a missing or unreadable file means automatic. The measured
`network.dpi` stays as it is, and the `force-tcp-layer` diagnostics flag is a
separate switch.

A change waits for a running gateway recovery, like `split_tunnel_set`. Turning
the choice off measures the line first (up to seven seconds): the layer is
removed only when no filtering is found. If the layer cannot start, the choice
is kept and status is `dns_only_fallback`. Next to a full-tunnel VPN the choice
is stored and takes effect when the VPN disconnects. Allow at least 75 seconds.

### Test and support results

IPC `test` reports ASN/ISP metadata and rows with target, class, expected path and
classification completion. `ok=true` does not mean the chosen bypass works.
This request runs outside the lifecycle lock and cannot publish after its
session has stopped or changed. It never changes network identity or routing.

A DiagnosticsBundle has path, created_at, sha256, version, optional note and
`report`: the same redacted document that is written to the ZIP. Unprivileged
collectors use `report` and never read the root-owned diagnostics directory.
The ZIP contains diagnostics.json, summary.md and manifest.json. The digest
covers diagnostics.json. Exports preserve the last active session after Stop,
but always state current protection separately. A new failed startup replaces
an older successful snapshot so its error remains visible.

Durable failure events (last 64) include classification changes, layer start
and fallback, adapter readiness, strategy trials, group escalation and WARP
endpoint results. They survive daemon exits and offline collection.

## Routing and verification

System DNS uses the local stub at `127.0.0.1:53`. If another program holds that
port, Windows uses the first free address of `127.0.0.2` to `127.0.0.5`.
`dns.listen_addr` is the address in use; the NRPT rule, the steering check, the
gateway and a restarted resolver all follow it. Windows steers the resolver
with catch-all NRPT in a volatile registry key, so a power loss or blue screen
removes the rule together with the stub; macOS snapshots and sets eligible
physical-service DNS with `networksetup`. After steering, core looks up a
random name under the reserved `example.com` through the OS and expects it at
the stub. Three misses report limited protection; the check then repeats every
30 seconds until one query arrives, because a start without a network looks the
same. The gateway sends its own DNS to the stub on every platform. Upstreams
are tried Google first (EDNS Client Subnet keeps CDN answers local), then
Quad9, then Cloudflare, with a race after 150 ms.

A failed lookup gets a second encrypted try together with the plain query, and
a plain answer is used only if that try fails too (2.5 seconds in total at
most). The circuit breaker to plain DNS opens only when encrypted DNS failed at
least twice, not in parallel, over at least two seconds, while the line answered
plain DNS. It pauses for 5 seconds, doubles up to 5 minutes while background
probes fail, and closes when a network change is reported, even if the network
turns out to be the same one.

Bare names, `.local`, `.lan`, `.home.arpa` and `.internal` go only to the
resolvers of the attached networks and fail when those do not answer. Names
below an adapter's DNS suffix ask that adapter's resolver first; private
addresses and an authoritative "no such name" are final, anything else is
settled by encrypted DNS. A public suffix (`com`, `com.tr`) or a canary domain
never counts as local. Local names are not logged or counted as seen hosts.

Known poisoned answers are dropped; the signed ruleset can
add fingerprints. While the TCP layer is up the stub answers AAAA with NODATA
and strips IPv6 hints, so protected web traffic stays on IPv4.

At startup core probes neutral controls and the first host of each canary group
over the physical interface. If every canary opens, only the DNS layer runs. If
any canary is reset, dropped, throttled or tampered with, the TCP layer starts.
DNS-only sessions re-measure every five minutes and after a network change.

The TCP layer captures public IPv4 only. IPv4 TCP 80/443 and canary-group TCP
go to the local helper, whose first group leaves connections untouched; with
`--auto-mode 1` (`post_resp`) and `--cache-ttl 300`, ByeDPI applies the
strategy after a reset, timeout or missing ServerHello (including
post-ServerHello resets) and caches the destination for 5 minutes so shared CDN
IPs do not stay pinned to a fallback group. A timeout also covers a peer that
acknowledges the ClientHello but sends nothing for three seconds (TLS only).
HTTP requests with side effects, such as POST, are never replayed. Domains of a
canary group measured as blocked at startup get the strategy on their first TLS
attempt. General UDP and QUIC stay direct; QUIC is dropped for desync-only
canary groups (and `h3` ALPN stripped in DNS) so clients use TCP, while
tunneled groups carry their own UDP and QUIC. Exclusions (game stores, OS
updates, banks, government sites) always go direct.

Canary groups are probed through the gateway every 30 s across all
`probe_hosts` and any configured `tls12_hosts` pinned to TLS 1.2 (crisis groups
every fifth round). A first failure is checked again about five seconds later.
That early check counts only if the neutral controls pass through the same
gateway, so a short outage starts nothing. Two failures start a direct strategy
scan (without the pass-through wrapper, prioritizing TTL-independent `tlsrec`
and signed ruleset candidates) aimed at that group's required hosts (including
TLS 1.2) plus the first probe host of any other canary group currently healthy
on desync. A candidate must open them without breaking the controls and is
verified live with the pass-through wrapper on the real helper and gateway
before it is kept. If no single strategy opens all healthy desync groups
together, the active strategy stays untouched and, after one more failed check
without waiting for the next round, only the failing group moves to the tunnel.
The tunnel is prepared off the lifecycle lock: WARP registration over the
physical interface, then endpoint preflight across documented hosts and UDP
ports. Group paths switch at runtime through sing-box selectors (`tcp`, `udp`,
and `quic`) over a loopback API with a per-gateway secret; the TUN is not
rebuilt. Optional `groups[].failed_host`, `groups[].failed_mode` (`tls13`,
`tls12`, `hrr`) and `groups[].tls12_class` report only ruleset hostnames and
failure classes.

A group is in use while programs keep looking up its domains: at least two lookups
a minute or more apart, and the last one less than an hour ago. A single burst, such
as a page that embeds the service or the Discord check of a support export, does
not count. A group not in use is probed every fifth round. If it is blocked, core still looks for a path once, so that one
is ready when needed, and then hourly instead of every ten minutes. Using the
group starts an overdue search at once. `transition=path_search` is set only for
groups in use.

`groups[].impact` is set while a persistent group is unreachable and in use:

- `down`: the service does not open. This limits the status.
- `partial`: only `tls12_hosts` other than the first probe host fail, so the
  service works but its updater may not. Protection stays on and the panel says so.

Failure classes distinguish timeout, EOF, reset, refused, certificate,
configuration and other dial/probe failures. A handshake slower than three
seconds on an otherwise healthy line counts as throttling.

## Network policy format

```json
{
  "schema_version":3,
  "version":9,
  "network":{"control_hosts":["www.cloudflare.com","www.microsoft.com","example.com"],"routes":[]},
  "canaries":[{"id":"discord","label":"Discord","kind":"persistent","probe_hosts":["discord.com","updates.discord.com","gateway.discord.gg"],"tls12_hosts":["updates.discord.com"],"domain_suffix":["discord.com","discord.gg"]}],
  "exclude":["steampowered.com"],
  "strategies":[{"id":"byedpi:fake-ttl4","platform":"windows","args":["--disorder","1","--fake","-1","--ttl","4"]}],
  "poison_ips":[]
}
```

See [ruleset/README.md](../ruleset/README.md) for field limits. Schema/version
checks apply to embedded, adjacent, cached and remote content. Remote/cache
content requires a valid Ed25519 signature. Strategy arguments are filtered by a
flag allowlist; listen, bind, daemon and file options are refused.

A learned strategy is stored for seven days under the ASN and a hash of the
default gateway address, so a new DHCP lease or IPv6 address does not lose it.
Without an exact match, the last strategy of the same ASN is tried first (or,
while the ASN is unknown, the one last used behind the same gateway address). It
is stored for the new line only after it opened a group that this line blocks.
Two lines of one provider with the same gateway address share an entry; the
regular checks correct it if it does not work.

Network change detection uses a fingerprint of the local IPv4 address. The IPv6
/64 prefix is used only on networks without IPv4 or with a shared 464XLAT address,
so an IPv6 route that comes and goes is not a change. If the fingerprint changes
but the adapter, its IPv4 address, the gateway and the provider do not, core keeps
what it knows about the groups.

## Lifecycle and cleanup

Each protection session has a generation and cancellation context. Stop,
replacement and self-heal invalidate background work. Status and diagnostics
remain available from immutable snapshots during startup/repair. Slow probes,
strategy scans, tunnel preparation and component recovery run outside the
lifecycle lock. Late sessions are closed rather than adopted.

Before a gateway starts, core removes a stale `offveil` Wintun adapter and waits
for PnP teardown to settle. On Windows, gateway startup waits for both SOCKS and
the adapter inside its retry loop so transient cold-start adapter errors retry
before falling back. A network change on the same physical interface restarts
only the helper (new source address) and re-measures; a different interface
rebuilds the stack.

While protection is on, core keeps a "should be on" mark outside the process: a
volatile `HKLM\SOFTWARE\offveil-core-resume` key on Windows, `resume.json` with
the boot session ID on macOS. Stop, Repair, shutdown and an orderly service
stop clear it, and it is void after a reboot. A core that starts and finds the
mark turns protection on by itself, at most three times in ten minutes
including failed starts; the journal records `resumed`, `resume_failed` and
`resume_exhausted`. Windows SCM restarts a crashed core after five seconds.
launchd does not (`KeepAlive=false`), so on macOS this happens at the next
start. The UI only reads the mark, which standard users can, to tell an
unexpected loss of protection from an intended stop. Crash traces of any
goroutine go to `logs/crash.log` and are filed as `panic-<time>.log` (last ten)
at the next start.

While the panel is closed the tray process polls `status` every ten seconds, and
every two for up to a minute while a loss or a recovery is being judged; it opens
no WebView. The tooltip and, on Windows, the first menu line name the state,
and a dot marks limited, broken or unexpectedly lost protection. Notifications
come from the same process, never from the service: protection down for 20 seconds
(30 while it is reconnecting), limited for three minutes, a failed launch
connection, and recovery that has held for ten seconds after a reported problem.
The limited notification names the services that do not open. There is no recovery
notification when a blocked service only fell out of use.
`recovery_failed: true` means the core lost protection and will not retry by
itself; it is reported without waiting. Intended stops, sleep, a missing network, a
visible panel and the **Notifications** setting keep it silent. Otherwise there is
at most one problem per 15 minutes.

On Windows a click opens the `offveil:` protocol registered by the installer, which
also works from the notification center. It shows the panel of the running app. If
it has to start the app, auto-connect is skipped: a link never turns protection on.

Tunnel secrets live in `data` under the machine data root: `warp-account.json`
(device registration and the last good WARP profile), `warp-endpoint.json`,
optional `reality.json`, and one `sing-box-*.json` per running gateway or
preflight process. A config is deleted when its process exits; leftovers of a
crash go at the next service start. Windows setup and service start also move
these files out of the older `data` directory beside the executable.

Core uses kill-on-close child ownership and one Wait per process. Cleanup is
best-effort in reverse ownership order: gateway and helper, resolver, capture,
job. No credentials, public IPs, SSID, account data, raw provider responses,
browsing DNS history or split-tunnel application names/paths enter support
exports.