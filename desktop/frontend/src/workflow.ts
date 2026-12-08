import type { Draft, Inventory, Progress } from "./types";

export const emptyDraft = (): Draft => ({
  classifications: [],
  declared_flags: [],
  flag_formats: [],
  exceptions: [],
});

export function classifyCounts(inventory: Inventory, draft: Draft) {
  const bySource = new Map(draft.classifications.map(item => [item.source_id, item.disposition]));
  let player = 0;
  let author = 0;
  let unclassified = 0;
  for (const file of inventory.files) {
    const disposition = bySource.get(file.id);
    if (disposition === "player") player += 1;
    else if (disposition === "author") author += 1;
    else unclassified += 1;
  }
  return { player, author, unclassified, total: inventory.files.length };
}

export function canReview(inventory: Inventory | null, draft: Draft) {
  if (!inventory || !inventory.complete) return false;
  const counts = classifyCounts(inventory, draft);
  return counts.total > 0 && counts.unclassified === 0 && draft.classifications.length === counts.total;
}

export function visibleFlags(flags: string[]) {
  return flags.filter(value => value.trim().length > 0);
}

export function hasDuplicateFlags(flags: string[]) {
  const values = visibleFlags(flags);
  return new Set(values).size !== values.length;
}

const stageNames: Record<string, string> = {
  inventory: "Challenge inventory review",
  snapshot: "Secure snapshot capture",
  manifest: "Manifest validation",
  policy_content: "Policy and root content inspection",
  archives: "Archive inspection",
  archives_content: "Archive member content inspection",
  content: "Root content inspection",
  report: "Redacted report generation",
  eligibility: "Final eligibility evaluation",
};

export function progressLabel(progress: Progress | null) {
  if (!progress?.active) return "Preparing validation";
  return stageNames[progress.stage] ?? "Validation in progress";
}
