import {
  forwardRef,
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { openUrl } from "@tauri-apps/plugin-opener";
import { ChevronRight, X } from "lucide-react";
import {
  AnimatePresence,
  domAnimation,
  LazyMotion,
  useReducedMotion,
} from "motion/react";
import * as motion from "motion/react-m";
import {
  ChevronDownIcon,
  type ChevronDownIconHandle,
} from "@/components/icons/chevron-down";
import {
  CloudDownloadIcon,
  type CloudDownloadIconHandle,
} from "@/components/icons/cloud-download";
import { DeleteIcon, type DeleteIconHandle } from "@/components/icons/delete";
import { PaletteIcon, type PaletteIconHandle } from "@/components/icons/palette";
import {
  SettingsIcon,
  type SettingsIconHandle,
} from "@/components/icons/settings";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Separator } from "@/components/ui/separator";
import { ProtectionPad } from "@/components/protection-pad";
import {
  dismissTooltips,
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import {
  applyAppIcon,
  detectAppIcon,
  persistAppIcon,
  type AppIconVariant,
} from "./app-icon";
import { Lockup } from "./brand";
import {
  affectedGroups,
  connectionState,
  isBrokenStatus as isBroken,
  isLimitedStatus,
  dnsPortHolder,
  isPlainDnsFallback,
  type DnsStatus,
  type NetworkStatus,
} from "./connection-status";
import {
  detectLocale,
  formatDiagLine,
  formatTestLine,
  persistLocale,
  t,
  updateFootLabel,
  type Locale,
} from "./i18n";
import {
  DEFAULT_SPLIT_TUNNEL_CONFIG,
  formatSplitTunnelTriggerLabel,
  getSplitTunnel,
  setSplitTunnel,
  splitTunnelSummaryMatches,
  type SplitTunnelConfig,
  type SplitTunnelSummary,
} from "./split-tunnel";
import {
  isUpdateActionPhase,
  isUpdateBusyPhase,
  type UpdateStateSnapshot,
} from "./updates";
import { useAppUpdates } from "./use-app-updates";
import { useStatusPolling } from "./use-status-polling";
import { usePanelIdle } from "./use-panel-idle";
import {
  applyTheme,
  detectThemePref,
  persistThemePref,
  type ThemePref,
} from "./theme";

const AppearancePage = lazy(() =>
  import("@/components/appearance-page").then((mod) => ({
    default: mod.AppearancePage,
  })),
);
const SettingsPage = lazy(() =>
  import("@/components/settings-page").then((mod) => ({
    default: mod.SettingsPage,
  })),
);
const SplitTunnelPage = lazy(() =>
  import("@/components/split-tunnel-page").then((mod) => ({
    default: mod.SplitTunnelPage,
  })),
);
const UpdateFlowDialog = lazy(() =>
  import("./update-dialog").then((mod) => ({
    default: mod.UpdateFlowDialog,
  })),
);

type BootstrapState = "ready" | "needs_install";

type BootstrapInfo = {
  state: BootstrapState;
  message: string;
  core_path: string | null;
  service_installed: boolean;
  pipe_ok: boolean;
};

function requiresAdminSetup(b: BootstrapInfo | null): boolean {
  return b?.state === "needs_install";
}

function isNeedsInstallError(e: unknown): boolean {
  return String(e).includes("needs_install:");
}

type TargetStatus = {
  id: string;
  label: string;
  outcome: string;
  path: string;
};

type Status = {
  state: string;
  transition?: string;
  protection: boolean;
  summary: string;
  outbound_hint?: string | null;
  targets: TargetStatus[];
  last_error?: string | null;
  tunnel?: { retry_hint?: boolean; up?: boolean } | null;
  network?: NetworkStatus | null;
  dns?: DnsStatus | null;
  split_tunnel?: SplitTunnelSummary | null;
};

type TestReport = {
  asn: string;
  isp_hint?: string;
  results: { target: string; class: string; path: string; ok: boolean }[];
};

type DiagnosticsBundle = {
  path: string;
  created_at: string;
  sha256: string;
  version: string;
  note?: string;
};

type InitialSnapshot = {
  cachedStatus: Status | null;
  autostartOn: boolean;
  autoconnectOn: boolean;
  notificationsOn: boolean;
  fullProtectionOn: boolean;
  updateState: UpdateStateSnapshot;
  prefsPersisted: boolean;
};

type UiPhase = "loading" | "setup" | "ready" | "busy" | "error";
type Panel = "home" | "settings" | "appearance" | "split-tunnel";
type BusyKind = "connect" | "disconnect" | "refresh" | "reset" | null;

const PANEL_EASE = [0.22, 1, 0.36, 1] as const;

function withNames(text: string, names: string[], locale: Locale): string {
  return text.replace("{names}", new Intl.ListFormat(locale).format(names));
}

function limitedHint(status: Status | null, locale: Locale, m: ReturnType<typeof t>): string {
  const down = affectedGroups(status, "down");
  switch (status?.network?.reason) {
    case "group_unreachable":
      return down.length ? withNames(m.groupsDownHint, down, locale) : m.limitedHint;
    case "dns_plain_fallback":
      return m.dnsPlainFallbackHint;
    case "dns_not_steered":
      return m.dnsNotSteeredHint;
    case "dns_policy_override":
      return m.dnsPolicyHint;
    case "vpn_active":
      return m.vpnHint;
    case "vpn_dns":
      return m.vpnDnsHint;
    default:
      return m.limitedHint;
  }
}

function copyFor(
  locale: Locale,
  phase: UiPhase,
  status: Status | null,
  busyKind: BusyKind,
): { title: string; hint: string } {
  const m = t(locale);
  if (phase === "loading") return { title: m.notProtected, hint: m.preparing };
  if (phase === "setup") {
    return {
      title: m.notProtected,
      hint: busyKind ? m.waitingAdmin : m.needsAdmin,
    };
  }
  if (busyKind === "refresh") {
    return { title: m.reconnecting, hint: m.refreshing };
  }
  if (busyKind === "reset") {
    return { title: m.notProtected, hint: m.resetting };
  }
  if (busyKind === "disconnect") {
    return { title: isLimitedStatus(status) ? m.limited : m.protected, hint: m.disconnecting };
  }
  if (busyKind === "connect") {
    return { title: m.starting, hint: m.preparing };
  }
  const connection = connectionState(status);
  if (connection === "reconnecting") {
    return { title: m.reconnecting, hint: m.reconnectingHint };
  }
  if (connection === "connecting") {
    return { title: m.starting, hint: m.preparing };
  }
  if (connection === "disconnecting") {
    return { title: m.disconnecting, hint: m.preparing };
  }
  if (connection === "broken") {
    return { title: m.broken, hint: m.brokenHint };
  }
  if (connection === "offline") {
    return { title: m.offline, hint: m.offlineHint };
  }
  if (connection === "searching") {
    return { title: m.searching, hint: m.searchingHint };
  }
  if (connection === "limited") {
    return {
      title: m.limited,
      hint: limitedHint(status, locale, m),
    };
  }
  if (connection === "protected") {
    const partial = affectedGroups(status, "partial");
    const hint = partial.length ? withNames(m.groupsPartialHint, partial, locale) : m.protectedHint;
    return {
      title: m.protected,
      hint: isPlainDnsFallback(status) ? m.dnsPlainFallbackHint : hint,
    };
  }
  const holder = dnsPortHolder(status?.last_error);
  return {
    title: m.notProtected,
    hint: holder ? m.dnsPortBusyHint.replace("{app}", holder) : m.notProtectedHint,
  };
}

const MIN_BUSY_MS = 300;

async function holdBusy(started: number) {
  const left = MIN_BUSY_MS - (Date.now() - started);
  if (left > 0) {
    await new Promise((resolve) => setTimeout(resolve, left));
  }
}

function HeaderIconButton({
  label,
  pressed,
  onClick,
  onMouseEnter,
  onMouseLeave,
  children,
}: {
  label: string;
  pressed?: boolean;
  onClick: () => void;
  onMouseEnter?: () => void;
  onMouseLeave?: () => void;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <Tooltip open={open} onOpenChange={setOpen}>
      <TooltipTrigger asChild>
        <button
          type="button"
          className="header-icon-btn"
          aria-label={label}
          aria-pressed={pressed}
          onClick={() => {
            setOpen(false);
            onClick();
          }}
          onMouseEnter={onMouseEnter}
          onMouseLeave={onMouseLeave}
        >
          {children}
        </button>
      </TooltipTrigger>
      <TooltipContent side="bottom">{label}</TooltipContent>
    </Tooltip>
  );
}

const PanelFrame = forwardRef<HTMLDivElement, { children: ReactNode }>(
  function PanelFrame({ children }, ref) {
    const reduce = useReducedMotion();
    return (
      <motion.div
        ref={ref}
        className="flex min-h-0 flex-1 flex-col"
        initial={reduce ? false : { opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        exit={reduce ? undefined : { opacity: 0, y: -6 }}
        transition={{ duration: reduce ? 0 : 0.22, ease: PANEL_EASE }}
      >
        {children}
      </motion.div>
    );
  },
);

export default function App() {
  const [locale, setLocale] = useState<Locale>(() => detectLocale());
  const [themePref, setThemePref] = useState<ThemePref>(() => detectThemePref());
  const [appIcon, setAppIconPref] = useState<AppIconVariant>(() =>
    detectAppIcon(),
  );
  const [phase, setPhase] = useState<UiPhase>("loading");
  const [bootstrap, setBootstrap] = useState<BootstrapInfo | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [busyKind, setBusyKind] = useState<BusyKind>(null);
  const [testNote, setTestNote] = useState<string | null>(null);
  const [diagNote, setDiagNote] = useState<string | null>(null);
  const [autostartOn, setAutostartOn] = useState(true);
  const [autoconnectOn, setAutoconnectOn] = useState(true);
  const [notificationsOn, setNotificationsOn] = useState(true);
  const [fullProtectionOn, setFullProtectionOn] = useState(false);
  const [fullProtectionBusy, setFullProtectionBusy] = useState(false);
  const [notificationsBlocked, setNotificationsBlocked] = useState(false);
  const [diagPath, setDiagPath] = useState<string | null>(null);
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [panel, setPanel] = useState<Panel>("home");
  const [splitTunnel, setSplitTunnelState] = useState<SplitTunnelConfig>(
    DEFAULT_SPLIT_TUNNEL_CONFIG,
  );
  const [splitTunnelSaving, setSplitTunnelSaving] = useState(false);
  const [splitTunnelError, setSplitTunnelError] = useState<string | null>(null);
  const [quitOpen, setQuitOpen] = useState(false);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetHint, setResetHint] = useState(false);
  const statusRequestRef = useRef<Promise<Status | null> | null>(null);
  const statusEpochRef = useRef(0);
  const statusErrorRef = useRef(false);
  const statusJsonRef = useRef<string | null>(null);
  const splitTunnelRef = useRef<SplitTunnelConfig>(splitTunnel);
  splitTunnelRef.current = splitTunnel;
  const splitTunnelSaveSeqRef = useRef(0);
  const splitTunnelSavingRef = useRef(false);
  const resetHintTimer = useRef<number | null>(null);
  const paletteIconRef = useRef<PaletteIconHandle>(null);
  const settingsIconRef = useRef<SettingsIconHandle>(null);
  const chevronIconRef = useRef<ChevronDownIconHandle>(null);
  const deleteIconRef = useRef<DeleteIconHandle>(null);
  const cloudIconRef = useRef<CloudDownloadIconHandle>(null);
  const m = t(locale);
  const updates = useAppUpdates({ locale });
  const hydrateUpdates = updates.hydrate;

  const applyStatus = useCallback((next: Status | null) => {
    const serialized = next ? JSON.stringify(next) : null;
    if (statusJsonRef.current === serialized) return;
    statusJsonRef.current = serialized;
    setStatus(next);
  }, []);

  const fail = (e: unknown) => {
    statusErrorRef.current = false;
    const holder = dnsPortHolder(String(e));
    setError(holder ? t(locale).dnsPortBusyHint.replace("{app}", holder) : String(e));
  };

  const flashResetHint = () => {
    setResetHint(true);
    if (resetHintTimer.current) window.clearTimeout(resetHintTimer.current);
    resetHintTimer.current = window.setTimeout(() => {
      setResetHint(false);
      resetHintTimer.current = null;
    }, 5000);
  };

  const setLang = (next: Locale) => {
    setLocale(next);
    persistLocale(next);
    document.documentElement.lang = next;
  };

  const setTheme = (next: ThemePref) => {
    setThemePref(next);
    persistThemePref(next);
    applyTheme(next);
  };

  const setAppIcon = (next: AppIconVariant) => {
    setAppIconPref(next);
    persistAppIcon(next);
    applyAppIcon(next);
  };

  useEffect(() => {
    applyTheme(themePref);
    document.documentElement.lang = locale;
    void invoke("set_tray_locale", { locale }).catch(() => {
      /* not running inside Tauri */
    });
  }, [themePref, locale]);

  useEffect(() => {
    applyAppIcon(appIcon);
  }, [appIcon]);

  useEffect(() => {
    if (themePref !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => applyTheme("system");
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [themePref]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.key !== "Escape" || panel === "home" || quitOpen) {
        return;
      }
      e.preventDefault();
      setPanel("home");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [panel, quitOpen]);

  useEffect(() => {
    let cancelled = false;
    const unlisteners: Array<() => void> = [];
    const win = getCurrentWindow();
    const track = (pending: Promise<() => void>) => {
      void pending
        .then((fn) => {
          if (cancelled) {
            fn();
            return;
          }
          unlisteners.push(fn);
        })
        .catch(() => {
          /* not running inside Tauri */
        });
    };

    track(
      win.onFocusChanged(({ payload: focused }) => {
        if (!focused) dismissTooltips();
      }),
    );
    track(listen("window-dismissing", () => dismissTooltips()));
    track(listen("window-revealing", () => dismissTooltips()));

    return () => {
      cancelled = true;
      for (const unlisten of unlisteners) unlisten();
    };
  }, []);

  const refreshSplitTunnel = useCallback(async () => {
    if (splitTunnelSavingRef.current) return;
    const seq = splitTunnelSaveSeqRef.current;
    try {
      const cfg = await getSplitTunnel();
      if (!splitTunnelSavingRef.current && splitTunnelSaveSeqRef.current === seq) {
        setSplitTunnelState((prev) =>
          JSON.stringify(prev) === JSON.stringify(cfg) ? prev : cfg,
        );
      }
    } catch {
      /* keep current state */
    }
  }, []);

  const onSaveSplitTunnel = useCallback(async (next: SplitTunnelConfig) => {
    const seq = ++splitTunnelSaveSeqRef.current;
    splitTunnelSavingRef.current = true;
    setSplitTunnelSaving(true);
    setSplitTunnelError(null);
    try {
      const applied = await setSplitTunnel(next);
      if (splitTunnelSaveSeqRef.current === seq) {
        setSplitTunnelState(applied);
      }
    } catch (e) {
      if (splitTunnelSaveSeqRef.current === seq) {
        setSplitTunnelError(String(e));
      }
    } finally {
      if (splitTunnelSaveSeqRef.current === seq) {
        splitTunnelSavingRef.current = false;
        setSplitTunnelSaving(false);
      }
    }
  }, []);

  const refreshStatus = useCallback(() => {
    if (statusRequestRef.current) return statusRequestRef.current;
    const epoch = statusEpochRef.current;
    const request = (async () => {
      try {
        const s = await invoke<Status>("get_status");
        if (statusEpochRef.current !== epoch) return null;
        applyStatus(s);
        if (statusErrorRef.current) {
          statusErrorRef.current = false;
          setError(null);
        }
        setPhase("ready");
        return s;
      } catch (e) {
        if (statusEpochRef.current !== epoch) return null;
        const msg = String(e);
        if (msg.includes("not_connected")) {
          const b = await invoke<BootstrapInfo>("probe_bootstrap");
          if (statusEpochRef.current !== epoch) return null;
          setBootstrap(b);
          applyStatus(null);
          setPhase(requiresAdminSetup(b) ? "setup" : "ready");
        } else {
          statusErrorRef.current = true;
          setError(msg);
          setPhase("error");
        }
        return null;
      }
    })();
    statusRequestRef.current = request;
    const clear = () => { statusRequestRef.current = null; };
    void request.then(clear, clear);
    return request;
  }, [applyStatus]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const snap = await invoke<InitialSnapshot>("get_initial_snapshot");
        if (cancelled) return;
        setAutostartOn(snap.autostartOn);
        setAutoconnectOn(snap.autoconnectOn);
        setNotificationsOn(snap.notificationsOn);
        setFullProtectionOn(snap.fullProtectionOn);
        hydrateUpdates(snap.updateState, snap.prefsPersisted);
        if (snap.cachedStatus) {
          applyStatus(snap.cachedStatus);
          setPhase("ready");
        }
      } catch {
        /* browser preview or command unavailable */
      }

      try {
        const b = await invoke<BootstrapInfo>("probe_bootstrap");
        if (cancelled) return;
        setBootstrap(b);
        if (requiresAdminSetup(b)) {
          setPhase("setup");
        } else if (!b.pipe_ok) {
          // Demand-start service is installed but stopped; skip a doomed
          // get_status -> second probe_bootstrap roundtrip on cold launch.
          applyStatus(null);
          setError(null);
          setPhase("ready");
        } else {
          await refreshStatus();
        }
      } catch (reason) {
        if (cancelled) return;
        setError(String(reason));
        setPhase("error");
      }

      if (!cancelled) {
        void refreshSplitTunnel();
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [applyStatus, hydrateUpdates, refreshSplitTunnel, refreshStatus]);

  useEffect(() => {
    if (panel !== "settings") return;
    let cancelled = false;
    void invoke<boolean>("notifications_blocked")
      .then((blocked) => {
        if (!cancelled) setNotificationsBlocked(blocked);
      })
      .catch(() => {
        /* not running inside Tauri */
      });
    return () => {
      cancelled = true;
    };
  }, [panel]);

  const statusSplitMode = status?.split_tunnel?.mode;
  const statusSplitCount = status?.split_tunnel?.app_count;

  useEffect(() => {
    if (splitTunnelSavingRef.current) return;
    if (statusSplitMode === undefined || statusSplitCount === undefined) return;
    if (
      !splitTunnelSummaryMatches(splitTunnelRef.current, {
        mode: statusSplitMode,
        app_count: statusSplitCount,
      })
    ) {
      void refreshSplitTunnel();
    }
  }, [
    statusSplitMode,
    statusSplitCount,
    refreshSplitTunnel,
  ]);

  useStatusPolling((phase === "ready" || phase === "error") && !busy, refreshStatus);
  usePanelIdle(
    panel === "home" && !busy && !quitOpen && !resetOpen &&
    !updates.dialogOpen && !isUpdateBusyPhase(updates.phase),
  );

  useEffect(() => {
    return () => {
      if (resetHintTimer.current) window.clearTimeout(resetHintTimer.current);
    };
  }, []);

  async function onInstall() {
    statusEpochRef.current += 1;
    setBusy(true);
    setBusyKind("connect");
    statusErrorRef.current = false;
    setError(null);
    const started = Date.now();
    try {
      const b = await invoke<BootstrapInfo>("ensure_service");
      setBootstrap(b);
      if (b.pipe_ok) {
        await refreshStatus();
        void refreshSplitTunnel();
      } else {
        setPhase("setup");
        setError(m.setupDoneNoPipe);
      }
    } catch (e) {
      fail(e);
      setPhase("setup");
    } finally {
      await holdBusy(started);
      setBusy(false);
      setBusyKind(null);
    }
  }

  async function onToggle() {
    if (busy) return;
    statusEpochRef.current += 1;
    const next = !(status?.protection ?? false);
    setBusy(true);
    setBusyKind(next ? "connect" : "disconnect");
    statusErrorRef.current = false;
    setError(null);
    const started = Date.now();
    try {
      const s = await invoke<Status>("set_protection", { enabled: next });
      applyStatus(s);
      setPhase("ready");
      if (next) void refreshSplitTunnel();
    } catch (e) {
      const b = await invoke<BootstrapInfo>("probe_bootstrap");
      setBootstrap(b);
      if (requiresAdminSetup(b) || isNeedsInstallError(e)) {
        setPhase("setup");
      } else {
        fail(e);
        await refreshStatus(); // the home screen reads the reason from it
      }
    } finally {
      await holdBusy(started);
      setBusy(false);
      setBusyKind(null);
    }
  }

  async function onRefresh() {
    statusEpochRef.current += 1;
    setBusy(true);
    setBusyKind("refresh");
    statusErrorRef.current = false;
    setError(null);
    const started = Date.now();
    try {
      const s = await invoke<Status>("restart_protection");
      applyStatus(s);
      setTestNote(null);
      setDiagNote(null);
      setPhase("ready");
      void refreshSplitTunnel();
    } catch (e) {
      if (isNeedsInstallError(e)) {
        setPhase("setup");
      } else {
        fail(e);
        try {
          await refreshStatus();
        } catch {
          /* keep prior status */
        }
      }
    } finally {
      await holdBusy(started);
      setBusy(false);
      setBusyKind(null);
    }
  }

  async function onPad() {
    if (busy) return;
    if (phase === "setup" || (phase === "error" && requiresAdminSetup(bootstrap))) {
      await onInstall();
      return;
    }
    if (isBroken(status)) {
      await onRefresh();
      return;
    }
    await onToggle();
  }

  async function onConnectionTest() {
    if (busy || !(status?.protection ?? false)) return;
    setBusy(true);
    setError(null);
    try {
      const rep = await invoke<TestReport>("run_connection_test");
      const line = formatTestLine(locale, rep);
      setTestNote(line);
      await refreshStatus();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  async function onDiagnostics() {
    if (diagBusy) return;
    setDiagBusy(true);
    setDiagError(null);
    try {
      const bundle = await invoke<DiagnosticsBundle | null>("export_diagnostics");
      if (!bundle) return;
      setDiagPath(bundle.path);
      const line = formatDiagLine(locale, bundle.path);
      setDiagNote(line);
    } catch (e) {
      setDiagError(String(e));
    } finally {
      setDiagBusy(false);
    }
  }

  async function onAutostartToggle() {
    const next = !autostartOn;
    try {
      const on = await invoke<boolean>("autostart_set", { enabled: next });
      setAutostartOn(on);
    } catch (e) {
      fail(e);
    }
  }

  async function onAutoconnectToggle() {
    const next = !autoconnectOn;
    try {
      const on = await invoke<boolean>("autoconnect_set", { enabled: next });
      setAutoconnectOn(on);
    } catch (e) {
      fail(e);
    }
  }

  async function onNotificationsToggle() {
    try {
      setNotificationsOn(
        await invoke<boolean>("notifications_set", { enabled: !notificationsOn }),
      );
    } catch (e) {
      fail(e);
    }
  }

  async function onFullProtectionToggle() {
    if (busy || fullProtectionBusy) return;
    setFullProtectionBusy(true);
    setError(null);
    try {
      setFullProtectionOn(
        await invoke<boolean>("full_protection_set", { enabled: !fullProtectionOn }),
      );
      await refreshStatus();
    } catch (e) {
      fail(e);
    } finally {
      setFullProtectionBusy(false);
    }
  }

  async function onOpenDiagFolder() {
    if (!diagPath) return;
    try {
      await invoke("open_diag_folder", { path: diagPath });
    } catch (e) {
      fail(e);
    }
  }

  async function onShareIssue() {
    try {
      await openUrl(
        "https://github.com/erayselim/offveil/issues/new?template=beta.yml",
      );
    } catch (e) {
      fail(e);
    }
  }

  function hideToTray() {
    dismissTooltips();
    void invoke("hide_to_tray");
  }

  function confirmQuit() {
    setQuitOpen(false);
    void invoke("tray_quit");
  }

  async function onRevert() {
    if (busy) return;
    statusEpochRef.current += 1;
    setResetOpen(false);
    setBusy(true);
    setBusyKind("reset");
    statusErrorRef.current = false;
    setError(null);
    const started = Date.now();
    try {
      const s = await invoke<Status>("revert_network");
      applyStatus(s);
      setTestNote(null);
      setDiagNote(null);
      setPhase("ready");
      flashResetHint();
    } catch (e) {
      if (isNeedsInstallError(e)) {
        setPhase("setup");
      } else {
        fail(e);
        try {
          await refreshStatus();
        } catch {
          /* keep prior status */
        }
      }
    } finally {
      await holdBusy(started);
      setBusy(false);
      setBusyKind(null);
    }
  }

  const protection = status?.protection ?? false;
  const broken = isBroken(status);
  const on = protection && !broken;
  const { title, hint } = copyFor(locale, phase, status, busyKind);
  const showExtraPlainDnsNote =
    on &&
    isPlainDnsFallback(status) &&
    hint !== m.dnsPlainFallbackHint;
  const padOn = on || broken;
  const connection = connectionState(status);
  const reconnecting = connection === "reconnecting" || connection === "connecting" || connection === "disconnecting";
  const splitTriggerLabel = formatSplitTunnelTriggerLabel(splitTunnel, {
    all: m.splitTunnelSummaryAll,
    inclusive: m.splitTunnelSummaryInclusive,
    exclusive: m.splitTunnelSummaryExclusive,
  });

  return (
    <LazyMotion features={domAnimation} strict>
    <TooltipProvider>
      <div className="relative flex h-full flex-col overflow-hidden bg-background">
        <div className="relative flex min-h-0 flex-1 flex-col pt-[22px] pb-6">
          <header className="flex h-8 shrink-0 items-center justify-between gap-4 px-8">
            <div
              className="flex h-full min-w-0 flex-1 items-center"
              data-tauri-drag-region
            >
              <Lockup className="pointer-events-none block h-[26px] w-auto" />
            </div>
            <div className="flex shrink-0 items-center gap-0.5">
              <HeaderIconButton
                label={m.appearance}
                pressed={panel === "appearance"}
                onClick={() => {
                  setPanel((p) => (p === "appearance" ? "home" : "appearance"));
                }}
                onMouseEnter={() => paletteIconRef.current?.startAnimation()}
                onMouseLeave={() => paletteIconRef.current?.stopAnimation()}
              >
                <PaletteIcon ref={paletteIconRef} size={17} />
              </HeaderIconButton>
              <HeaderIconButton
                label={m.settings}
                pressed={panel === "settings"}
                onClick={() => {
                  setPanel((p) => (p === "settings" ? "home" : "settings"));
                }}
                onMouseEnter={() => settingsIconRef.current?.startAnimation()}
                onMouseLeave={() => settingsIconRef.current?.stopAnimation()}
              >
                <SettingsIcon ref={settingsIconRef} size={17} />
              </HeaderIconButton>
              <HeaderIconButton
                label={m.hideToTray}
                onClick={hideToTray}
                onMouseEnter={() => chevronIconRef.current?.startAnimation()}
                onMouseLeave={() => chevronIconRef.current?.stopAnimation()}
              >
                <ChevronDownIcon ref={chevronIconRef} size={17} />
              </HeaderIconButton>
              <HeaderIconButton
                label={m.close}
                onClick={() => setQuitOpen(true)}
              >
                <X size={17} strokeWidth={2} />
              </HeaderIconButton>
            </div>
          </header>

          <AnimatePresence mode="wait" initial={false}>
            <PanelFrame key={panel}>
              {panel === "home" && (
                <>
                  <section
                    className="flex min-h-0 flex-1 flex-col items-center justify-center px-8"
                    aria-live="polite"
                  >
                    <ProtectionPad
                      on={padOn}
                      busy={busy || reconnecting}
                      label={protection ? m.toggleOn : m.toggleOff}
                      onClick={() => void onPad()}
                    />
                    <div className="protection-status">
                      <h2>{title}</h2>
                      <p>{hint}</p>
                      {showExtraPlainDnsNote && <p>{m.dnsPlainFallbackHint}</p>}
                    </div>
                    <button
                      type="button"
                      className={
                        splitTunnel.mode !== "all"
                          ? "split-trigger is-active"
                          : "split-trigger"
                      }
                      aria-label={`${m.splitTunnel}: ${splitTriggerLabel}`}
                      onClick={() => {
                        setSplitTunnelError(null);
                        setPanel("split-tunnel");
                        void refreshSplitTunnel();
                      }}
                    >
                      {splitTunnel.mode !== "all" && (
                        <span className="split-trigger-dot" aria-hidden="true" />
                      )}
                      <span className="split-trigger-label">
                        {splitTriggerLabel}
                      </span>
                      <ChevronRight
                        className="split-trigger-chevron"
                        strokeWidth={2}
                        aria-hidden="true"
                      />
                    </button>
                  </section>

                  <footer className="flex shrink-0 flex-col gap-4 px-8 pt-4">
                    <Separator />
                    <div className="flex items-center justify-between gap-3">
                      <button
                        type="button"
                        className="home-foot-btn"
                        disabled={busy}
                        onClick={() => setResetOpen(true)}
                        onMouseEnter={() =>
                          deleteIconRef.current?.startAnimation()
                        }
                        onMouseLeave={() =>
                          deleteIconRef.current?.stopAnimation()
                        }
                      >
                        <DeleteIcon ref={deleteIconRef} size={16} />
                        {busyKind === "reset"
                          ? m.resetting
                          : resetHint
                            ? m.resetDone
                            : m.reset}
                      </button>
                      <button
                        type="button"
                        className={
                          isUpdateActionPhase(updates.phase)
                            ? "home-foot-btn is-action"
                            : "home-foot-btn"
                        }
                        disabled={busy || isUpdateBusyPhase(updates.phase)}
                        onClick={() => updates.onButtonClick()}
                        onMouseEnter={() =>
                          cloudIconRef.current?.startAnimation()
                        }
                        onMouseLeave={() =>
                          cloudIconRef.current?.stopAnimation()
                        }
                      >
                        <CloudDownloadIcon ref={cloudIconRef} size={16} />
                        <span aria-live="polite">
                          {updateFootLabel(locale, updates.phase)}
                        </span>
                      </button>
                    </div>
                  </footer>
                </>
              )}

              {panel !== "home" && (
                <Suspense fallback={null}>
                  {panel === "settings" && (
                    <SettingsPage
                      m={m}
                      locale={locale}
                      onLocale={setLang}
                      onBack={() => setPanel("home")}
                      autostartOn={autostartOn}
                      onAutostartToggle={() => void onAutostartToggle()}
                      autoconnectOn={autoconnectOn}
                      onAutoconnectToggle={() => void onAutoconnectToggle()}
                      notificationsOn={notificationsOn}
                      notificationsBlocked={notificationsBlocked}
                      onNotificationsToggle={() => void onNotificationsToggle()}
                      fullProtectionOn={fullProtectionOn}
                      fullProtectionBusy={fullProtectionBusy}
                      onFullProtectionToggle={() => void onFullProtectionToggle()}
                      autoCheckOn={updates.prefs.autoCheck}
                      onAutoCheckToggle={() =>
                        updates.setPrefs({
                          ...updates.prefs,
                          autoCheck: !updates.prefs.autoCheck,
                        })
                      }
                      autoDownloadOn={updates.prefs.autoDownload}
                      onAutoDownloadToggle={() =>
                        updates.setPrefs({
                          ...updates.prefs,
                          autoDownload: !updates.prefs.autoDownload,
                        })
                      }
                      busy={busy}
                      protection={protection}
                      onConnectionTest={() => void onConnectionTest()}
                      onDiagnostics={() => void onDiagnostics()}
                      testNote={testNote}
                      diagNote={diagNote}
                      diagBusy={diagBusy}
                      error={diagError ?? error}
                      diagPath={diagPath}
                      onOpenDiagFolder={() => void onOpenDiagFolder()}
                      onShareIssue={() => void onShareIssue()}
                    />
                  )}

                  {panel === "appearance" && (
                    <AppearancePage
                      themePref={themePref}
                      onChange={setTheme}
                      appIcon={appIcon}
                      onAppIconChange={setAppIcon}
                      onBack={() => setPanel("home")}
                      m={m}
                    />
                  )}

                  {panel === "split-tunnel" && (
                    <SplitTunnelPage
                      config={splitTunnel}
                      saving={splitTunnelSaving}
                      error={splitTunnelError}
                      m={m}
                      onSave={onSaveSplitTunnel}
                      onBack={() => setPanel("home")}
                    />
                  )}
                </Suspense>
              )}
            </PanelFrame>
          </AnimatePresence>
        </div>
        <Dialog open={quitOpen} onOpenChange={setQuitOpen}>
          <DialogContent
            showCloseButton={false}
            overlayClassName="bg-foreground/25"
            className="max-w-72 gap-5 rounded-2xl p-5"
          >
            <DialogHeader className="gap-1">
              <DialogTitle className="app-page-title">
                {m.closeConfirmTitle}
              </DialogTitle>
              <DialogDescription className="pref-hint">
                {m.closeConfirmHint}
              </DialogDescription>
            </DialogHeader>
            <div className="confirm-actions">
              <DialogClose asChild>
                <button type="button">{m.cancel}</button>
              </DialogClose>
              <button
                type="button"
                className="is-confirm"
                onClick={confirmQuit}
              >
                {m.close}
              </button>
            </div>
          </DialogContent>
        </Dialog>
        <Dialog open={resetOpen} onOpenChange={setResetOpen}>
          <DialogContent
            showCloseButton={false}
            overlayClassName="bg-foreground/25"
            className="max-w-72 gap-5 rounded-2xl p-5"
          >
            <DialogHeader className="gap-1">
              <DialogTitle className="app-page-title">
                {m.resetConfirmTitle}
              </DialogTitle>
              <DialogDescription className="pref-hint">
                {m.resetConfirmHint}
              </DialogDescription>
            </DialogHeader>
            <div className="confirm-actions">
              <DialogClose asChild>
                <button type="button">{m.cancel}</button>
              </DialogClose>
              <button
                type="button"
                className="is-confirm"
                disabled={busy}
                onClick={() => void onRevert()}
              >
                {m.resetConfirm}
              </button>
            </div>
          </DialogContent>
        </Dialog>
        {updates.dialogOpen && (
          <Suspense fallback={null}>
            <UpdateFlowDialog
              open={updates.dialogOpen}
              phase={updates.phase}
              locale={locale}
              version={updates.version ?? ""}
              notes={updates.notes}
              downloadPct={updates.downloadPct}
              error={updates.dialogError}
              m={m}
              onOpenChange={(open) => {
                if (!open) updates.closeDialog();
              }}
              onPrimary={() => updates.onPrimary()}
            />
          </Suspense>
        )}
      </div>
    </TooltipProvider>
    </LazyMotion>
  );
}
