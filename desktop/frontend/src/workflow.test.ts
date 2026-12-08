import { describe, expect, it } from "vitest";
import { canReview, classifyCounts, emptyDraft, hasDuplicateFlags, progressLabel, visibleFlags } from "./workflow";
import { normalizeDraft, normalizeInventory, normalizeResult, normalizeReview } from "./normalize";
import type { Draft, Inventory, Progress } from "./types";

const inventory: Inventory = {
  root: "local-root",
  files: [
    { id: "source-a", path: "challenge/README.md", size: 12, warnings: [] },
    { id: "source-b", path: "challenge/release.zip", size: 64, warnings: ["Unsupported member may make coverage incomplete"] },
  ],
  issues: [],
  complete: true,
};
const classified: Draft = {
  ...emptyDraft(),
  classifications: [
    { source_id: "source-a", disposition: "player" },
    { source_id: "source-b", disposition: "author" },
  ],
};

describe("workspace scope gate", () => {
  it("requires a complete inventory and a disposition for every source ID", () => {
    expect(canReview(inventory, classified)).toBe(true);
    expect(classifyCounts(inventory, classified)).toEqual({ player: 1, author: 1, unclassified: 0, total: 2 });
    expect(canReview(inventory, { ...classified, classifications: classified.classifications.slice(0, 1) })).toBe(false);
    expect(canReview({ ...inventory, complete: false }, classified)).toBe(false);
  });

  it("does not accept an unexpected or stale source ID", () => {
    const stale = { ...classified, classifications: [
      { source_id: "stale-id", disposition: "player" as const },
      classified.classifications[1],
    ] };
    expect(classifyCounts(inventory, stale)).toEqual({ player: 0, author: 1, unclassified: 1, total: 2 });
    expect(canReview(inventory, stale)).toBe(false);
  });
});

describe("sensitive flag input helpers", () => {
  it("drops visually blank editor rows without altering declared flag characters", () => {
    expect(visibleFlags([" FLAG{synthetic} ", "", "  "])).toEqual([" FLAG{synthetic} "]);
  });

  it("detects duplicate declared values without exposing them in messages", () => {
    expect(hasDuplicateFlags(["synthetic-canary", "synthetic-canary"])).toBe(true);
    expect(hasDuplicateFlags(["synthetic-one", "synthetic-two"])).toBe(false);
  });
});

describe("nullable Go response normalization", () => {
  it("normalizes empty inventory and draft arrays", () => {
    expect(normalizeInventory({ root: "", files: null as never, issues: null as never, complete: true }).files).toEqual([]);
    expect(normalizeDraft({ classifications: null as never, declared_flags: null as never, flag_formats: null as never, exceptions: null as never })).toEqual(emptyDraft());
    expect(normalizeReview({ valid: true, player_count: 0, author_count: 0, declared_flag_count: 0, errors: null as never }).errors).toEqual([]);
  });

  it("normalizes nil report findings, dispositions, and member rows", () => {
    const result = normalizeResult({
      status: "complete", coverage_complete: true, release_eligible: false, detector_set_complete: true,
      blocker_count: 0, warning_count: 0,
      coverage: { files_discovered: 0, files_inspected: 0, unsupported_files: 0, rejected_files: 0, unknown_files: 0, complete: true, archive_files_discovered: 2, archive_files_validated: 1, archive_entries_validated: 0 },
      archive_coverage: { discovered: 0, structurally_valid: 0, unsupported: 0, failed: 0, incomplete: 0, not_inspected: 0 },
      findings: null as never,
      exposure: {
        discovered: 0, scanned: 0, excluded: 0, unsupported: 0, failed: 0, incomplete: 0,
        findings: null as never, sources: null as never,
        members: { discovered: 0, scanned: 0, unsupported: 0, failed: 0, incomplete: 0, uninspected_archives: 0, items: null as never },
      },
    });
    expect(result.coverage.archive_files_discovered).toBe(2);
    expect(result.coverage.archive_files_validated).toBe(1);
    expect(result.findings).toEqual([]);
    expect(result.exposure?.findings).toEqual([]);
    expect(result.exposure?.sources).toEqual([]);
    expect(result.exposure?.members.items).toEqual([]);
  });
});

describe("backend progress labels", () => {
  it("maps real grouped backend stages and keeps unknown values generic", () => {
    expect(progressLabel({ active: true, stage: "archives_content", cancellable: true } satisfies Progress)).toBe("Archive member content inspection");
    expect(progressLabel({ active: true, stage: "unknown", cancellable: false })).toBe("Validation in progress");
    expect(progressLabel(null)).toBe("Preparing validation");
  });
});
