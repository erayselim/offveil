import type { UpdatePrefs } from "./update-prefs";

export type UpdateUiPhase =
  | "idle"
  | "checking"
  | "upToDate"
  | "failed"
  | "available"
  | "downloading"
  | "ready"
  | "installing";

export type UpdateStateSnapshot = {
  phase: UpdateUiPhase;
  version: string | null;
  body: string | null;
  downloadPct: number;
  dialogError: string | null;
  prefs: UpdatePrefs;
};

export function isUpdateActionPhase(phase: UpdateUiPhase): boolean {
  return (
    phase === "available" ||
    phase === "downloading" ||
    phase === "ready" ||
    phase === "installing"
  );
}

export function isUpdateBusyPhase(phase: UpdateUiPhase): boolean {
  return phase === "checking" || phase === "installing";
}
