export type DiscoveryFile = { id: string; path: string; size: number; warnings: string[] };
export type Finding = { code: string; severity: string; message: string };
export type Inventory = { root: string; files: DiscoveryFile[]; issues: Finding[]; complete: boolean };
export type Classification = { source_id: string; disposition: "player" | "author" | "" };
export type FlagFormat = { id: string; prefix: string; suffix: string; max_body_bytes: number };
export type PolicyException = { rule: string; source_id: string; reason: string };
export type Draft = {
  classifications: Classification[];
  declared_flags: string[];
  flag_formats: FlagFormat[];
  exceptions: PolicyException[];
};
export type PolicyReview = { valid: boolean; player_count: number; author_count: number; declared_flag_count: number; errors: string[] };
export type Progress = { active: boolean; stage: string; cancellable: boolean };
export type ExposureFinding = { rule_id: string; severity: string; path: string; member?: string; line: number; column: number; evidence: string };
export type SourceDisposition = { path: string; disposition: string; reason?: string };
export type MemberDisposition = { archive: string; member: string; disposition: string; reason?: string };
export type ValidationResult = {
  status: "complete" | "incomplete";
  coverage_complete: boolean;
  release_eligible: boolean;
  detector_set_complete: boolean;
  blocker_count: number;
  warning_count: number;
  release_eligibility_reasons?: string[];
  coverage: {
    files_discovered: number; files_inspected: number; unsupported_files: number;
    rejected_files: number; unknown_files: number; complete: boolean;
    archive_files_discovered: number; archive_files_validated: number; archive_entries_validated: number;
  };
  archive_coverage: { discovered: number; structurally_valid: number; unsupported: number; failed: number; incomplete: number; not_inspected: number };
  findings: Finding[];
  exposure?: {
    discovered: number; scanned: number; excluded: number; unsupported: number; failed: number; incomplete: number;
    findings: ExposureFinding[]; sources: SourceDisposition[];
    members: { discovered: number; scanned: number; unsupported: number; failed: number; incomplete: number; uninspected_archives: number; items: MemberDisposition[] };
  };
};
