export type NetworkGroup = {
  id: string;
  label?: string;
  kind: string;
  path: string;
  healthy: boolean;
  checked: boolean;
  unreachable?: boolean;
  /** Set only while the group is blocked and in use. */
  impact?: GroupImpact;
};

/** `down`: the service does not open. `partial`: only its updater fails. */
export type GroupImpact = "down" | "partial";

export type NetworkStatus = {
  mode: string;
  coverage: string;
  healthy: boolean;
  reason?: string;
  dpi?: string;
  layers?: { dns: string; tcp: string; tunnel: string };
  groups?: NetworkGroup[] | null;
};

export type DnsStatus = {
  doh_mode?: string;
  transport?: string;
  plain_fallbacks?: number;
};

type ConnectionStatus = {
  state: string;
  transition?: string;
  protection: boolean;
  last_error?: string | null;
  network?: NetworkStatus | null;
  dns?: DnsStatus | null;
  tunnel?: { retry_hint?: boolean; up?: boolean } | null;
};

export type ConnectionState =
  | "off" | "connecting" | "reconnecting" | "disconnecting"
  | "searching" | "limited" | "offline" | "protected" | "broken";

// Protection works but does not cover everything. The last entry is the
// 1.0.4 beta core's local fallback, kept for mixed-version installs.
const LIMITED_REASONS = new Set([
  "dns_only_fallback",
  "desync_fallback",
  "dns_plain_fallback",
  "dns_not_steered",
  "dns_policy_override",
  "vpn_active",
  "vpn_dns",
  "group_unreachable",
  "remote_transport_unavailable",
]);

export function connectionState(status: ConnectionStatus | null): ConnectionState {
  if (status?.transition === "network_heal") return "reconnecting";
  // A group or provider change keeps the limited path in service; only a
  // replaced gateway (tunnel.up=false) is a real reconnection.
  if (status?.transition === "transport_recovery" &&
    !(isLimitedStatus(status) && status.tunnel?.up !== false)) {
    return "reconnecting";
  }
  if (status?.state === "starting") return "connecting";
  if (status?.state === "stopping") return "disconnecting";
  if (isBrokenStatus(status)) return "broken";
  if (isOfflineStatus(status)) return "offline";
  // Protection stays on while core looks for a way to open a blocked group.
  if (status?.protection && status.transition === "path_search") return "searching";
  if (isLimitedStatus(status)) return "limited";
  return status?.protection ? "protected" : "off";
}

/** Names of the services in use that are blocked in the given way. */
export function affectedGroups(status: ConnectionStatus | null, impact: GroupImpact): string[] {
  return (status?.network?.groups ?? [])
    .filter((group) => group.impact === impact)
    .map((group) => group.label || group.id);
}

// Core names the program that keeps it from starting on the DNS port.
export function dnsPortHolder(error: string | null | undefined): string | null {
  return /\bport \d+ is in use by (.+)$/.exec(error ?? "")?.[1] ?? null;
}

export function isPlainDnsFallback(status: ConnectionStatus | null): boolean {
  return Boolean(
    status?.protection &&
      !status.last_error &&
      (status.network?.reason === "dns_plain_fallback" ||
        status.network?.layers?.dns === "plain_fallback" ||
        status.dns?.doh_mode === "plain_skip"),
  );
}

export function isLimitedStatus(status: ConnectionStatus | null): boolean {
  return Boolean(
    status?.protection &&
      status.network?.reason &&
      LIMITED_REASONS.has(status.network.reason) &&
      !status.last_error,
  );
}

export function isOfflineStatus(status: ConnectionStatus | null): boolean {
  return Boolean(status?.protection && status.network?.reason === "offline" && !status.last_error);
}

// Broken means the core gave up: the resolver died or a required component
// exhausted its restarts. Limited coverage and a missing internet are not.
export function isBrokenStatus(status: ConnectionStatus | null): boolean {
  if (!status?.protection) return false;
  if (isLimitedStatus(status) || isOfflineStatus(status)) return false;
  if (status.state === "degraded" || status.last_error) return true;
  if (status.network) return false;
  return Boolean(status.tunnel?.retry_hint);
}
