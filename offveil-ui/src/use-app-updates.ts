import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { Locale } from "./i18n";
import {
  detectUpdatePrefs,
  persistUpdatePrefs,
  type UpdatePrefs,
} from "./update-prefs";
import type { UpdateStateSnapshot, UpdateUiPhase } from "./updates";
import { notesFromUpdateBody } from "./whats-new";

export function useAppUpdates({
  locale,
}: {
  locale: Locale;
}) {
  const [prefs, setPrefsState] = useState<UpdatePrefs>(() =>
    detectUpdatePrefs(),
  );
  const [phase, setPhase] = useState<UpdateUiPhase>("idle");
  const [version, setVersion] = useState<string | null>(null);
  const [body, setBody] = useState<string | null>(null);
  const [downloadPct, setDownloadPct] = useState(0);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [dialogError, setDialogError] = useState<string | null>(null);

  const phaseRef = useRef<UpdateUiPhase>("idle");

  const applySnapshot = useCallback((snap: UpdateStateSnapshot) => {
    phaseRef.current = snap.phase;
    setPhase(snap.phase);
    setVersion(snap.version);
    setBody(snap.body);
    setDownloadPct(snap.downloadPct);
    setDialogError(snap.dialogError);
    setPrefsState(snap.prefs);
    persistUpdatePrefs(snap.prefs);
  }, []);

  const hydrate = useCallback(
    (snap: UpdateStateSnapshot, prefsPersisted: boolean) => {
      if (!prefsPersisted) {
        const legacyPrefs = detectUpdatePrefs();
        void invoke<UpdateStateSnapshot>("update_sync_prefs", {
          prefs: legacyPrefs,
        })
          .then(applySnapshot)
          .catch(() => {
            applySnapshot(snap);
          });
        return;
      }
      applySnapshot(snap);
    },
    [applySnapshot],
  );

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;

    void listen<UpdateStateSnapshot>("update-state", (event) => {
      if (!disposed) applySnapshot(event.payload);
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {
        /* not running inside Tauri */
      });

    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [applySnapshot]);

  const onButtonClick = useCallback(() => {
    const current = phaseRef.current;
    if (current === "checking" || current === "installing") return;
    if (
      current === "available" ||
      current === "downloading" ||
      current === "ready"
    ) {
      setDialogOpen(true);
      return;
    }
    void invoke("update_check", { silent: false }).catch(() => {
      /* not running inside Tauri */
    });
  }, []);

  const onPrimary = useCallback(() => {
    const current = phaseRef.current;
    if (current === "installing") return;
    setDialogOpen(true);
    if (current === "ready") {
      void invoke("update_install").catch(() => {});
      return;
    }
    void invoke("update_start_download", { installAfter: true }).catch(
      () => {},
    );
  }, []);

  const closeDialog = useCallback(() => {
    if (phaseRef.current === "installing") return;
    if (phaseRef.current === "downloading") {
      void invoke("update_cancel_install_after").catch(() => {});
    }
    setDialogOpen(false);
  }, []);

  const setPrefs = useCallback(
    (next: UpdatePrefs) => {
      setPrefsState(next);
      persistUpdatePrefs(next);
      void invoke<UpdateStateSnapshot>("update_set_prefs", { prefs: next })
        .then(applySnapshot)
        .catch(() => {
          /* not running inside Tauri */
        });
    },
    [applySnapshot],
  );

  const notes = notesFromUpdateBody(body, locale);

  return {
    prefs,
    setPrefs,
    phase,
    version,
    downloadPct,
    dialogOpen,
    dialogError,
    notes,
    hydrate,
    onButtonClick,
    onPrimary,
    closeDialog,
  };
}
