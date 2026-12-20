import { useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";

const VISIBLE_INTERVAL_MS = 2500;

// Protection lives in the daemon. Hidden windows stop polling completely so
// WebView2 can suspend/dispose cleanly; revealing requests a fresh snapshot immediately.
export function useStatusPolling(
  enabled: boolean,
  refresh: () => Promise<unknown>,
) {
  useEffect(() => {
    if (!enabled) return;
    let disposed = false;
    let visible = !document.hidden;
    let visibilityRevision = 0;
    let timer: number | undefined;
    let running = false;
    let refreshOnCompletion = false;
    const unlisteners: Array<() => void> = [];

    const clearTimer = () => {
      if (timer !== undefined) {
        window.clearTimeout(timer);
        timer = undefined;
      }
    };

    const schedule = (delay: number) => {
      clearTimer();
      if (disposed || !visible) return;
      timer = window.setTimeout(() => void poll(), delay);
    };

    const poll = async () => {
      clearTimer();
      if (disposed || !visible) return;
      if (running) {
        refreshOnCompletion = true;
        return;
      }
      running = true;
      try {
        await refresh();
      } catch {
        // The status command owns error presentation. Keep the timer bounded.
      } finally {
        running = false;
        if (!disposed && visible) {
          const delay = refreshOnCompletion ? 0 : VISIBLE_INTERVAL_MS;
          refreshOnCompletion = false;
          schedule(delay);
        } else {
          refreshOnCompletion = false;
        }
      }
    };

    const setVisible = (next: boolean) => {
      if (disposed) return;
      visibilityRevision++;
      if (next === visible) return;
      visible = next;
      if (visible) void poll();
      else clearTimer();
    };

    const track = (registration: Promise<() => void>) => {
      void registration
        .then((unlisten) => {
          if (disposed) unlisten();
          else unlisteners.push(unlisten);
        })
        .catch(() => {
          /* browser preview has no native window */
        });
    };

    const win = getCurrentWindow();
    const readVisibility = () => {
      const revision = visibilityRevision;
      void win
        .isVisible()
        .then((nativeVisible) => {
          if (revision === visibilityRevision) {
            setVisible(nativeVisible && !document.hidden);
          }
        })
        .catch(() => {
          if (revision === visibilityRevision) setVisible(!document.hidden);
        });
    };
    const onVisibility = () => {
      visibilityRevision++;
      if (document.hidden) setVisible(false);
      else readVisibility();
    };

    track(listen("window-dismissing", () => setVisible(false)));
    track(listen("window-revealing", () => setVisible(true)));
    track(
      win.onFocusChanged(({ payload: focused }) => {
        if (focused) setVisible(true);
        else readVisibility();
      }),
    );
    document.addEventListener("visibilitychange", onVisibility);
    if (visible) schedule(VISIBLE_INTERVAL_MS);
    readVisibility();

    return () => {
      disposed = true;
      clearTimer();
      document.removeEventListener("visibilitychange", onVisibility);
      for (const unlisten of unlisteners) unlisten();
    };
  }, [enabled, refresh]);
}
