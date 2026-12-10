import { describe, expect, it } from "vitest";
import { canReview, classifyCounts, emptyDraft, hasDuplicateFlags, progressLabel, visibleFlags } from "./workflow";
import { normalizeDraft, normalizeInventory, normalizeResult, normalizeReview } from "./normalize";
import type { Draft, Inventory, Progress, ValidationResult } from "./types";

const inventory: Inventory = {
  root: "local-root",
  files: [
    { id: "source-a", path: "challenge/README.md", size: 12, warnings: [], candidates: [] },
    { id: "source-b", path: "challenge/release.zip", size: 64, warnings: ["Unsupported member may make coverage incomplete"], candidates: [] },
  ],
  issues: [],
  complete: true,
};
const classified: Draft = {
  ...emptyDraft(),
  classifications: [
    { source_id: "source-a", disposition: "player", profiles: ["text-v1"] },
    { source_id: "source-b", disposition: "author", profiles: [] },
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
      { source_id: "stale-id", disposition: "player" as const, profiles: ["text-v1"] },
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
    expect(normalizeDraft({ challenge_name: "", flag_declaration: "", classifications: null as never, declared_flags: null as never, flag_formats: null as never })).toEqual(emptyDraft());
    expect(normalizeReview({ valid: true, player_count: 0, author_count: 0, declared_flag_count: 0, errors: null as never }).errors).toEqual([]);
  });

  it("normalizes V2 raw-scan coverage without granting release eligibility", () => {
    const result = normalizeResult({
      schema: "ctfproof.desktop-report/v2", status: "partial", coverage_complete: false, raw_byte_scan_complete: true,
      detection_run: true, release_eligible: true, sources: null as never, findings: null as never,
    } satisfies ValidationResult);
    expect(result.coverage_complete).toBe(false);
    expect(result.raw_byte_scan_complete).toBe(true);
    expect(result.release_eligible).toBe(false);
    expect(result.findings).toEqual([]);
    expect(result.sources).toEqual([]);
  });
});

describe("backend progress labels", () => {
  it("maps V2 capture and scan stages and keeps unknown values generic", () => {
    expect(progressLabel({ active: true, stage: "raw_scan", cancellable: true } satisfies Progress)).toBe("Raw-byte declared-flag scan");
    expect(progressLabel({ active: true, stage: "identification", cancellable: false } satisfies Progress)).toBe("Bounded format identification");
    expect(progressLabel({ active: true, stage: "unknown", cancellable: false })).toBe("Validation in progress");
    expect(progressLabel(null)).toBe("Preparing validation");
  });
});
