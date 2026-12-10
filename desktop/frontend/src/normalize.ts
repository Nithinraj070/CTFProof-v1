import type { Draft, Inventory, PolicyReview, ValidationResult } from "./types";

export function normalizeInventory(input: Inventory | null | undefined): Inventory {
  const value = input ?? ({} as Inventory);
  return {
    ...value,
    root: typeof value.root === "string" ? value.root : "",
    complete: value.complete === true,
    issues: Array.isArray(value.issues) ? value.issues.filter(Boolean) : [],
    files: Array.isArray(value.files) ? value.files.filter(Boolean).map(file => ({
      ...file,
      id: typeof file.id === "string" ? file.id : "",
      path: typeof file.path === "string" ? file.path : "[REDACTED]",
      size: Number.isFinite(file.size) ? file.size : 0,
      warnings: Array.isArray(file.warnings) ? file.warnings.filter((item): item is string => typeof item === "string") : [],
      candidates: Array.isArray(file.candidates) ? file.candidates.filter(Boolean) : [],
    })) : [],
  };
}

export function normalizeDraft(input: Draft | null | undefined): Draft {
  const value = input ?? ({} as Draft);
  return {
    challenge_name: typeof value.challenge_name === "string" ? value.challenge_name : "",
    flag_declaration: value.flag_declaration === "known" || value.flag_declaration === "no_flag" ? value.flag_declaration : "",
    classifications: Array.isArray(value.classifications) ? value.classifications.filter(Boolean).map(item => ({ ...item, profiles: Array.isArray(item.profiles) ? item.profiles.filter((profile): profile is string => typeof profile === "string") : [] })) : [],
    declared_flags: Array.isArray(value.declared_flags) ? value.declared_flags.filter((item): item is string => typeof item === "string") : [],
    flag_formats: Array.isArray(value.flag_formats) ? value.flag_formats.filter(Boolean) : [],
  };
}

export function normalizeReview(input: PolicyReview | null | undefined): PolicyReview {
  const value = input ?? ({} as PolicyReview);
  return { ...value, valid: value.valid === true, errors: Array.isArray(value.errors) ? value.errors.filter((item): item is string => typeof item === "string") : [] };
}

export function normalizeResult(input: ValidationResult | null | undefined): ValidationResult {
  if (!input) throw new Error("Validation returned no result.");
  const value = input;
  return {
    ...value,
    status: value.status === "complete" || value.status === "partial" ? value.status : "incomplete",
    coverage_complete: value.coverage_complete === true,
    raw_byte_scan_complete: value.raw_byte_scan_complete === true,
    detection_run: value.detection_run === true,
    release_eligible: false,
    sources: Array.isArray(value.sources) ? value.sources.filter(Boolean).map(source => ({
      ...source,
      path: typeof source.path === "string" ? source.path : "[REDACTED]",
      candidates: Array.isArray(source.candidates) ? source.candidates.filter(Boolean) : [],
      profiles: Array.isArray(source.profiles) ? source.profiles.filter(Boolean) : [],
    })) : [],
    findings: Array.isArray(value.findings) ? value.findings.filter(Boolean) : [],
  };
}
