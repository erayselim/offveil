import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AppWindow,
  Check,
  CircleAlertIcon,
  FolderPlus,
  Plus,
  RefreshCw,
  Search,
  X,
} from "lucide-react";

import { AppPage, ChoiceSeg } from "@/components/app-page";
import { Alert, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { Messages } from "@/i18n";
import {
  MAX_SPLIT_TUNNEL_APPS,
  filterRunningApps,
  hasSplitTunnelApp,
  isSplitTunnelMode,
  listRunningApps,
  mergeSplitTunnelApps,
  pickSplitTunnelApps,
  removeSplitTunnelApp,
  shortenAppPath,
  type SplitTunnelApp,
  type SplitTunnelConfig,
  type SplitTunnelMode,
} from "@/split-tunnel";

export function SplitTunnelPage({
  config,
  saving,
  error,
  m,
  onSave,
  onBack,
}: {
  config: SplitTunnelConfig;
  saving: boolean;
  error: string | null;
  m: Messages;
  onSave: (next: SplitTunnelConfig) => Promise<void>;
  onBack: () => void;
}) {
  const [localError, setLocalError] = useState<string | null>(null);
  const [picking, setPicking] = useState(false);
  const [runningOpen, setRunningOpen] = useState(false);
  const [runningLoading, setRunningLoading] = useState(false);
  const [runningApps, setRunningApps] = useState<SplitTunnelApp[]>([]);
  const [query, setQuery] = useState("");
  const searchInputRef = useRef<HTMLInputElement>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadRunning = useCallback(async () => {
    setRunningLoading(true);
    setLocalError(null);
    try {
      const items = await listRunningApps();
      if (mountedRef.current) {
        setRunningApps(items);
      }
    } catch (e) {
      if (mountedRef.current) {
        setLocalError(String(e));
      }
    } finally {
      if (mountedRef.current) {
        setRunningLoading(false);
      }
    }
  }, []);

  const toggleRunningPicker = () => {
    const nextOpen = !runningOpen;
    setRunningOpen(nextOpen);
    if (nextOpen) {
      setQuery("");
      void loadRunning();
      requestAnimationFrame(() => searchInputRef.current?.focus());
    }
  };

  const handleModeChange = (value: string) => {
    if (saving || !isSplitTunnelMode(value) || value === config.mode) return;
    setLocalError(null);
    if (value === "all") {
      setRunningOpen(false);
    }
    void onSave({ ...config, mode: value });
  };

  const commitAddedApps = async (incoming: SplitTunnelApp[]) => {
    if (incoming.length === 0) return;
    setLocalError(null);
    const merged = mergeSplitTunnelApps(config.apps, incoming);
    if (merged.truncated) {
      setLocalError(
        m.splitTunnelLimitReached.replace("{max}", String(MAX_SPLIT_TUNNEL_APPS)),
      );
    }
    if (merged.added === 0) return;
    await onSave({ ...config, apps: merged.apps });
  };

  const handlePickFiles = async () => {
    if (saving || picking) return;
    setPicking(true);
    setLocalError(null);
    try {
      const picked = await pickSplitTunnelApps();
      if (!mountedRef.current || picked.length === 0) return;
      await commitAddedApps(picked);
    } catch (e) {
      if (mountedRef.current) {
        setLocalError(String(e));
      }
    } finally {
      if (mountedRef.current) {
        setPicking(false);
      }
    }
  };

  const handleAddRunning = (app: SplitTunnelApp) => {
    if (saving || hasSplitTunnelApp(config.apps, app.path)) return;
    void commitAddedApps([app]);
  };

  const handleRemoveApp = (app: SplitTunnelApp) => {
    if (saving) return;
    setLocalError(null);
    const nextApps = removeSplitTunnelApp(config.apps, app.path);
    void onSave({ ...config, apps: nextApps });
  };

  const modeHint: Record<SplitTunnelMode, string> = {
    all: m.splitTunnelHintAll,
    inclusive: m.splitTunnelHintInclusive,
    exclusive: m.splitTunnelHintExclusive,
  };

  const filteredRunning = useMemo(
    () => filterRunningApps(runningApps, query),
    [runningApps, query],
  );

  const activeError = localError ?? error;
  const showApps = config.mode !== "all";
  const busy = saving || picking;

  return (
    <AppPage title={m.splitTunnel} backLabel={m.back} onBack={onBack}>
      <div className="field-block">
        <div className="pref-label" id="split-tunnel-mode-label">
          {m.splitTunnelMode}
        </div>
        <ChoiceSeg
          className="split-mode-seg"
          labelledBy="split-tunnel-mode-label"
          value={config.mode}
          disabled={saving}
          onChange={handleModeChange}
          options={[
            { value: "all", label: m.splitTunnelModeAll },
            { value: "inclusive", label: m.splitTunnelModeInclusive },
            { value: "exclusive", label: m.splitTunnelModeExclusive },
          ]}
        />
        <p className="pref-hint">{modeHint[config.mode]}</p>
      </div>

      {showApps && (
        <div className="split-section">
          <div className="split-actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              className="split-action-btn"
              disabled={busy}
              onClick={() => void handlePickFiles()}
            >
              <FolderPlus aria-hidden="true" />
              <span>{m.splitTunnelAddFile}</span>
            </Button>
            <Button
              type="button"
              variant={runningOpen ? "outline" : "secondary"}
              size="sm"
              className="split-action-btn"
              aria-expanded={runningOpen}
              disabled={saving}
              onClick={toggleRunningPicker}
            >
              <AppWindow aria-hidden="true" />
              <span>{m.splitTunnelRunningApps}</span>
            </Button>
          </div>

          {runningOpen && (
            <div
              className="split-running-panel"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  if (query) {
                    setQuery("");
                  } else {
                    setRunningOpen(false);
                  }
                }
              }}
            >
              <div className="split-search-row">
                <div className="split-search-wrap">
                  <Search className="split-search-icon" aria-hidden="true" />
                  <input
                    ref={searchInputRef}
                    type="text"
                    className="split-search-input"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder={m.splitTunnelSearchPlaceholder}
                    aria-label={m.splitTunnelSearchPlaceholder}
                    autoComplete="off"
                    spellCheck={false}
                  />
                  {query && (
                    <button
                      type="button"
                      className="split-icon-btn"
                      aria-label={m.splitTunnelClearSearch}
                      onClick={() => {
                        setQuery("");
                        searchInputRef.current?.focus();
                      }}
                    >
                      <X size={13} aria-hidden="true" />
                    </button>
                  )}
                </div>
                <button
                  type="button"
                  className="split-icon-btn"
                  aria-label={m.splitTunnelRefreshRunning}
                  disabled={runningLoading}
                  onClick={() => void loadRunning()}
                >
                  <RefreshCw
                    size={14}
                    className={runningLoading ? "animate-spin" : undefined}
                    aria-hidden="true"
                  />
                </button>
              </div>

              {runningLoading ? (
                <p className="split-running-empty">{m.splitTunnelRunningLoading}</p>
              ) : filteredRunning.length === 0 ? (
                <p className="split-running-empty">
                  {runningApps.length === 0
                    ? m.splitTunnelRunningEmpty
                    : m.splitTunnelRunningNoMatch}
                </p>
              ) : (
                <div className="split-running-list no-scrollbar" role="list">
                  {filteredRunning.map((app) => {
                    const added = hasSplitTunnelApp(config.apps, app.path);
                    return (
                      <button
                        key={app.path}
                        type="button"
                        role="listitem"
                        className="split-running-item"
                        aria-pressed={added}
                        disabled={added || saving}
                        onClick={() => handleAddRunning(app)}
                      >
                        <span className="split-app-copy">
                          <span className="split-app-name">{app.name}</span>
                          <span className="split-app-path" title={app.path}>
                            {shortenAppPath(app.path, 38)}
                          </span>
                        </span>
                        <span
                          className={
                            added
                              ? "split-running-mark is-added"
                              : "split-running-mark"
                          }
                          aria-label={added ? m.splitTunnelAdded : undefined}
                        >
                          {added ? (
                            <Check size={14} aria-hidden="true" />
                          ) : (
                            <Plus size={14} aria-hidden="true" />
                          )}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          <div className="field-block">
            {config.apps.length > 0 && (
              <div className="split-list-head">
                <span className="pref-label">{m.splitTunnelListTitle}</span>
                <span className="split-list-count">{config.apps.length}</span>
              </div>
            )}

            {config.apps.length === 0 ? (
              <div className="split-empty">
                <p className="pref-hint">
                  {config.mode === "inclusive"
                    ? m.splitTunnelEmptyInclusive
                    : m.splitTunnelEmptyExclusive}
                </p>
              </div>
            ) : (
              <div className="split-app-list" role="list">
                {config.apps.map((app) => (
                  <div key={app.id || app.path} className="split-app-row" role="listitem">
                    <div className="split-app-copy">
                      <span className="split-app-name">{app.name}</span>
                      <span className="split-app-path" title={app.path}>
                        {shortenAppPath(app.path, 40)}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="split-app-remove"
                      aria-label={m.splitTunnelRemoveApp.replace("{name}", app.name)}
                      disabled={saving}
                      onClick={() => handleRemoveApp(app)}
                    >
                      <X size={15} strokeWidth={2} aria-hidden="true" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {saving && (
        <p className="pref-hint" role="status" aria-live="polite">
          {m.splitTunnelSaving}
        </p>
      )}

      {activeError && (
        <Alert variant="destructive">
          <CircleAlertIcon />
          <AlertTitle>{activeError}</AlertTitle>
        </Alert>
      )}
    </AppPage>
  );
}
