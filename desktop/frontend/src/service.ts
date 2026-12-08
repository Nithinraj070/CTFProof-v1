import { Call } from "@wailsio/runtime";
import type { Draft, Inventory, PolicyReview, Progress, ValidationResult } from "./types";
import { normalizeDraft, normalizeInventory, normalizeReview, normalizeResult } from "./normalize";

const service = "ctfproof.local/ctfproof/desktop/internal/workspace.Service";
export const SELECTION_CANCELLED = "Selection cancelled.";

export const desktopService = {
  selectFolder: () => (Call.ByName(`${service}.SelectFolder`) as Promise<Inventory>).then(normalizeInventory),
  refresh: () => (Call.ByName(`${service}.Refresh`) as Promise<Inventory>).then(normalizeInventory),
  openPolicy: () => (Call.ByName(`${service}.OpenPolicy`) as Promise<Draft>).then(normalizeDraft),
  reviewPolicy: (draft: Draft) => (Call.ByName(`${service}.ReviewPolicy`, draft) as Promise<PolicyReview>).then(normalizeReview),
  savePolicy: (draft: Draft) => Call.ByName(`${service}.SavePolicy`, draft) as Promise<boolean>,
  validate: (draft: Draft) => (Call.ByName(`${service}.Validate`, draft) as Promise<ValidationResult>).then(normalizeResult),
  progress: () => Call.ByName(`${service}.Progress`) as Promise<Progress>,
  cancel: () => Call.ByName(`${service}.Cancel`) as Promise<boolean>,
  exportReport: () => Call.ByName(`${service}.ExportReport`) as Promise<boolean>,
  reset: () => Call.ByName(`${service}.Reset`) as Promise<boolean>,
  openDocs: () => Call.ByName(`${service}.OpenDocs`) as Promise<void>,
};
