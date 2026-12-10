export type InventoryCandidate = { format: string; confidence: string; profile: string; enabled: boolean };
export type DiscoveryFile = { id: string; path: string; size: number; warnings: string[]; candidates: InventoryCandidate[] };
export type Finding = { code: string; severity: string; message: string };
export type Inventory = { root: string; files: DiscoveryFile[]; issues: Finding[]; complete: boolean };
export type Classification = { source_id: string; disposition: "player" | "author" | ""; profiles: string[] };
export type FlagFormat = { id: string; prefix: string; suffix: string; max_body_bytes: number };
export type Draft = {
  challenge_name: string;
  flag_declaration: "known" | "no_flag" | "";
  classifications: Classification[];
  declared_flags: string[];
  flag_formats: FlagFormat[];
};
export type PolicyReview = { valid: boolean; player_count: number; author_count: number; declared_flag_count: number; errors: string[] };
export type Progress = { active: boolean; stage: string; cancellable: boolean };
export type InspectionProfile = { version: string; disposition: string; reason_code: string };
export type InspectionSource = {
  source_id: string; path: string; disposition: string; raw_byte_scan: string;
  candidates: InventoryCandidate[]; profiles: InspectionProfile[];
};
export type InspectionFinding = {
  source_id: string; path: string; rule_id: string; severity: string; channel: string;
  offset: number; length: number; evidence: string;
};
export type ValidationResult = {
  schema: "ctfproof.desktop-report/v2" | string;
  status: "complete" | "partial" | "incomplete";
  snapshot_digest?: string; policy_digest?: string; scope_digest?: string;
  coverage_complete: boolean; raw_byte_scan_complete: boolean; detection_run: boolean; release_eligible: boolean;
  sources: InspectionSource[]; findings: InspectionFinding[]; error_code?: string;
};
