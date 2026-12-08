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
    })) : [],
  };
}

export function normalizeDraft(input: Draft | null | undefined): Draft {
  const value = input ?? ({} as Draft);
  return {
    classifications: Array.isArray(value.classifications) ? value.classifications.filter(Boolean) : [],
    declared_flags: Array.isArray(value.declared_flags) ? value.declared_flags.filter((item): item is string => typeof item === "string") : [],
    flag_formats: Array.isArray(value.flag_formats) ? value.flag_formats.filter(Boolean) : [],
    exceptions: Array.isArray(value.exceptions) ? value.exceptions.filter(Boolean) : [],
  };
}

export function normalizeReview(input: PolicyReview | null | undefined): PolicyReview {
  const value = input ?? ({} as PolicyReview);
  return { ...value, valid: value.valid === true, errors: Array.isArray(value.errors) ? value.errors.filter((item): item is string => typeof item === "string") : [] };
}

export function normalizeResult(input: ValidationResult | null | undefined): ValidationResult {
  if (!input) throw new Error("Validation returned no result.");
  const value = input;
  const exposure = value.exposure;
  return {
    ...value,
    findings: Array.isArray(value.findings) ? value.findings.filter(Boolean) : [],
    release_eligibility_reasons: Array.isArray(value.release_eligibility_reasons) ? value.release_eligibility_reasons.filter((item): item is string => typeof item === "string") : [],
    exposure: exposure ? {
      ...exposure,
      findings: Array.isArray(exposure.findings) ? exposure.findings.filter(Boolean) : [],
      sources: Array.isArray(exposure.sources) ? exposure.sources.filter(Boolean) : [],
      members: {
        ...exposure.members,
        items: Array.isArray(exposure.members?.items) ? exposure.members.items.filter(Boolean) : [],
      },
    } : undefined,
  };
}
