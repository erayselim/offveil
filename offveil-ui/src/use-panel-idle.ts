import { invoke } from "@tauri-apps/api/core";
import { useEffect } from "react";

const IDLE_MS = 8000;

// Only hint at a smaller working set. Live status polling must keep running.
export function usePanelIdle(enabled: boolean) {
  useEffect(() => {
    if (!enabled || !navigator.userAgent.includes("Windows")) return;
    let low = false;
    let timer: number | undefined;
    const target = (idle: boolean) => {
      if (idle === low) return;
      low = idle;
      void invoke("set_panel_idle", { idle }).catch(() => {});
    };
    const activity = () => {
      window.clearTimeout(timer);
      target(false);
      if (!document.hidden) {
        timer = window.setTimeout(() => {
          if (!document.hidden) target(true);
        }, IDLE_MS);
      }
    };
    const events = ["pointermove", "pointerdown", "keydown", "wheel", "focus"];
    for (const event of events) window.addEventListener(event, activity, true);
    document.addEventListener("visibilitychange", activity);
    activity();
    return () => {
      window.clearTimeout(timer);
      for (const event of events) window.removeEventListener(event, activity, true);
      document.removeEventListener("visibilitychange", activity);
      target(false);
    };
  }, [enabled]);
}
