import { invoke } from "@tauri-apps/api/core";

export type SplitTunnelMode = "all" | "inclusive" | "exclusive";

export type SplitTunnelApp = {
  id?: string;
  name: string;
  path: string;
  match_scope?: string;
};

export type SplitTunnelConfig = {
  version: number;
  mode: SplitTunnelMode;
  apps: SplitTunnelApp[];
};

export type SplitTunnelSummary = {
  mode: SplitTunnelMode;
  app_count: number;
};

export type SplitTunnelTriggerLabels = {
  all: string;
  inclusive: string;
  exclusive: string;
};

export const SPLIT_TUNNEL_VERSION = 1;
export const MAX_SPLIT_TUNNEL_APPS = 256;

export const DEFAULT_SPLIT_TUNNEL_CONFIG: SplitTunnelConfig = {
  version: SPLIT_TUNNEL_VERSION,
  mode: "all",
  apps: [],
};

export function isSplitTunnelMode(value: string): value is SplitTunnelMode {
  return value === "all" || value === "inclusive" || value === "exclusive";
}

function isWindowsPath(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    /^[a-zA-Z]:[\\/]/.test(trimmed) ||
    trimmed.startsWith("\\\\") ||
    (!trimmed.startsWith("/") && trimmed.includes("\\"))
  );
}

/**
 * Canonical deduplication key matching core/Rust rules:
 * Windows paths are case-insensitive with `\` separators;
 * POSIX paths are case-sensitive with `/` separators.
 */
export function normalizeAppKey(appPath: string): string {
  const trimmed = appPath.trim();
  if (!trimmed) return "";

  if (isWindowsPath(trimmed)) {
    let normalized = trimmed.replace(/\//g, "\\");
    if (normalized.slice(0, 8).toLowerCase() === "\\\\?\\unc\\") {
      normalized = `\\\\${normalized.slice(8)}`;
    } else if (normalized.startsWith("\\\\?\\")) {
      normalized = normalized.slice(4);
    }

    const isUnc = normalized.startsWith("\\\\");
    const rest = isUnc ? normalized.slice(2) : normalized;
    const collapsed = rest.replace(/\\+/g, "\\").replace(/\\+$/, "");
    const finalPath = isUnc ? `\\\\${collapsed}` : collapsed;
    return finalPath.toLowerCase();
  }

  const collapsed = trimmed.replace(/\/+/g, "/");
  if (collapsed.length > 1) {
    return collapsed.replace(/\/+$/, "");
  }
  return collapsed;
}

export function normalizeSplitTunnelConfig(
  raw: Partial<SplitTunnelConfig> | null | undefined,
): SplitTunnelConfig {
  const mode =
    typeof raw?.mode === "string" && isSplitTunnelMode(raw.mode)
      ? raw.mode
      : "all";
  const version =
    typeof raw?.version === "number" && raw.version > 0
      ? raw.version
      : SPLIT_TUNNEL_VERSION;
  const sourceApps = Array.isArray(raw?.apps) ? raw.apps : [];
  const apps: SplitTunnelApp[] = [];
  const seen = new Set<string>();

  for (const item of sourceApps) {
    if (!item || typeof item.path !== "string") continue;
    const key = normalizeAppKey(item.path);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    apps.push({
      ...(item.id ? { id: item.id } : {}),
      name: typeof item.name === "string" ? item.name.trim() : "",
      path: item.path.trim(),
      ...(item.match_scope ? { match_scope: item.match_scope } : {}),
    });
    if (apps.length >= MAX_SPLIT_TUNNEL_APPS) break;
  }

  return { version, mode, apps };
}

export function hasSplitTunnelApp(
  apps: readonly SplitTunnelApp[],
  candidatePath: string,
): boolean {
  const target = normalizeAppKey(candidatePath);
  if (!target) return false;
  return apps.some((app) => normalizeAppKey(app.path) === target);
}

export function mergeSplitTunnelApps(
  existing: readonly SplitTunnelApp[],
  incoming: readonly SplitTunnelApp[],
  maxApps = MAX_SPLIT_TUNNEL_APPS,
): { apps: SplitTunnelApp[]; added: number; truncated: boolean } {
  const out: SplitTunnelApp[] = [...existing];
  const seen = new Set<string>();
  for (const app of existing) {
    const key = normalizeAppKey(app.path);
    if (key) seen.add(key);
  }

  let added = 0;
  let truncated = false;

  for (const candidate of incoming) {
    const key = normalizeAppKey(candidate.path);
    if (!key || seen.has(key)) continue;
    if (out.length >= maxApps) {
      truncated = true;
      break;
    }
    seen.add(key);
    out.push({
      ...(candidate.id ? { id: candidate.id } : {}),
      name: candidate.name.trim(),
      path: candidate.path.trim(),
      ...(candidate.match_scope ? { match_scope: candidate.match_scope } : {}),
    });
    added++;
  }

  return { apps: out, added, truncated };
}

export function removeSplitTunnelApp(
  apps: readonly SplitTunnelApp[],
  targetPath: string,
): SplitTunnelApp[] {
  const key = normalizeAppKey(targetPath);
  if (!key) return [...apps];
  return apps.filter((app) => normalizeAppKey(app.path) !== key);
}

export function filterRunningApps(
  apps: readonly SplitTunnelApp[],
  query: string,
): SplitTunnelApp[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [...apps];
  return apps.filter(
    (app) =>
      app.name.toLowerCase().includes(needle) ||
      app.path.toLowerCase().includes(needle),
  );
}

/**
 * Shorten a filesystem path for compact list rows while keeping the root
 * and trailing executable or bundle name legible.
 */
export function shortenAppPath(appPath: string, maxLen = 40): string {
  const trimmed = appPath.trim();
  if (trimmed.length <= maxLen || maxLen < 8) return trimmed;

  const win = isWindowsPath(trimmed);
  const sep = win ? "\\" : "/";
  let prefix = "";
  let rest = trimmed;

  if (win) {
    rest = trimmed.replace(/\//g, "\\");
    if (/^[a-zA-Z]:\\/.test(rest)) {
      prefix = rest.slice(0, 3);
      rest = rest.slice(3);
    } else if (rest.startsWith("\\\\")) {
      const uncParts = rest.slice(2).split("\\").filter(Boolean);
      if (uncParts.length >= 2) {
        prefix = `\\\\${uncParts[0]}\\${uncParts[1]}\\`;
        rest = uncParts.slice(2).join("\\");
      }
    }
  } else if (rest.startsWith("/")) {
    prefix = "/";
    rest = rest.slice(1);
  }

  const parts = rest.split(sep).filter(Boolean);
  if (parts.length <= 1) {
    const tailLen = Math.max(4, maxLen - prefix.length - 1);
    return `${prefix}…${trimmed.slice(-tailLen)}`;
  }

  const head = `${prefix}…${sep}`;
  const tail: string[] = [parts[parts.length - 1]];
  let currentLen = head.length + tail[0].length;

  for (let i = parts.length - 2; i >= 0; i--) {
    const nextLen = currentLen + parts[i].length + 1;
    if (nextLen > maxLen) break;
    tail.unshift(parts[i]);
    currentLen = nextLen;
  }

  const candidate = `${head}${tail.join(sep)}`;
  if (candidate.length <= maxLen) {
    return candidate;
  }

  const tailLen = Math.max(4, maxLen - head.length - 1);
  return `${head}…${tail[tail.length - 1].slice(-tailLen)}`;
}

export function formatSplitTunnelTriggerLabel(
  source: Pick<SplitTunnelConfig, "mode" | "apps"> | SplitTunnelSummary,
  labels: SplitTunnelTriggerLabels,
): string {
  const count = "apps" in source ? source.apps.length : source.app_count;
  if (source.mode === "inclusive") {
    return labels.inclusive.replace("{count}", String(count));
  }
  if (source.mode === "exclusive") {
    return labels.exclusive.replace("{count}", String(count));
  }
  return labels.all;
}

export function splitTunnelSummaryMatches(
  config: SplitTunnelConfig,
  summary: SplitTunnelSummary | null | undefined,
): boolean {
  if (!summary || !isSplitTunnelMode(summary.mode)) return true;
  return config.mode === summary.mode && config.apps.length === summary.app_count;
}

export async function getSplitTunnel(): Promise<SplitTunnelConfig> {
  const raw = await invoke<SplitTunnelConfig>("get_split_tunnel");
  return normalizeSplitTunnelConfig(raw);
}

export async function setSplitTunnel(
  config: SplitTunnelConfig,
): Promise<SplitTunnelConfig> {
  const normalized = normalizeSplitTunnelConfig(config);
  const raw = await invoke<SplitTunnelConfig>("set_split_tunnel", {
    config: normalized,
  });
  return normalizeSplitTunnelConfig(raw);
}

export async function pickSplitTunnelApps(): Promise<SplitTunnelApp[]> {
  const raw = await invoke<SplitTunnelApp[]>("pick_split_tunnel_apps");
  return Array.isArray(raw) ? raw : [];
}

export async function listRunningApps(): Promise<SplitTunnelApp[]> {
  const raw = await invoke<SplitTunnelApp[]>("list_running_apps");
  return Array.isArray(raw) ? raw : [];
}
