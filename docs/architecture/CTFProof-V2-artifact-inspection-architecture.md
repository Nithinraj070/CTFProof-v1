# CTFProof V2 artifact inspection architecture

Status as of 2026-12-09. Stage 0 design. The Desktop baseline is commit d8178a7500bc46977a16ffe9dcd558ddbba6da36 on PR #4. Its base is main at 0e9d17920faf65f0c86590eee66e201cefe8c714. Its existing tests cover V1 inspection and Desktop integration. No V2 format profile is enabled at this baseline.

## Architecture decisions

| Decision | Selected design | Acceptance condition |
| --- | --- | --- |
| V1 boundary | Add a V2 core under internal with its own policy and report versions. Keep current entry points and results. Share secure capture and isolate new format behavior from V1. | Windows vendor-mode regressions and a baseline CLI contract check. |
| Source of truth | Bind the inspection to the verified capture, exact scope, policy version, profile versions and mandatory detector set. | Reject stale identity, contradictory scope, and incomplete evidence. |
| Handler selection | Use a closed, trusted registry. Each profile supplies format and revision, surfaces, required limits and isolation. Probe bounded captured bytes for candidates. Structurally validate before claiming a format profile. | Claims cannot be inferred from filename extensions or substituted by the worker. |
| Shared detection | Format handlers emit bounded streams to one detector API. Match exact declared UTF-8 literals independently of surrounding characters and read boundaries. Track configured and heuristic candidates separately. | Fixtures cover overlaps, byte splits, punctuation, adjacent text, and start and end of stream. |
| Worker boundary | Separate parent validation, resource accounting and safe report construction from untrusted-data parsing. Keep shared detection beside extraction in workers so raw decoded data stays worker-local. | Verified Windows isolation and host-validated evidence precede complex parser activation. |
| Eligibility | Keep V2 policy and report types separate from the existing V1 packaging capability. Profiles without established trust or coverage cannot authorize release. | Coverage, policy and mandatory-rule results meet independent gates. |
| Dependencies | Use the existing pinned Windows bindings and Go standard library first. | Parser dependency review covers the exact distribution and full dependency tree before admission. |

## Capture and format dispatch

Discovery enumerates metadata through the secure Windows root. It supports an owner reviewing all paths without reading preview content. The trusted engine captures bytes through verified handles and makes those bytes authoritative for identification, inspection and any future release material. Later stages consume the verified snapshot. Treat capture as a consistent set of per-file observations with a verified inventory, with no claim of an atomic whole-directory snapshot. A changed or inaccessible source fails closed.

The parent assigns opaque root IDs and member ordinals tied to the capture and validated container lineage. Root IDs resolve through the parent-owned table. Paths emitted by a parser are untrusted content. A format probe can return candidate, unknown, conflicting signature or extension mismatch. A matching prefix means candidate until structural checks confirm the declared profile. Recognized conflicting structures require a failed or incomplete outcome. Generic polyglot detection remains limited to explicit signatures and parser checks. Within formats that are container packages, such as Office, structure and required relationships disambiguate the ZIP candidate.

A handler defines a finite set of surfaces. The parent predeclares their IDs and acceptable location types. Every required surface must finish successfully and be counted once for full coverage of that profile. Untouched surfaces retain explicit status. Unknown members, unreadable content, unsupported features and truncation prevent full coverage. Profile descriptions distinguish metadata, decoded text, strings and raw byte scanning. No format approval generalizes to all encodings or semantics.

## Streams and findings

Stream metadata carries source ID, parent lineage, format, handler revision, surface ID and offset kind. Validated byte or code-unit positions are useful for direct text, packet and binary scans. Document objects and text runs may require logical positions. Decode only those encodings defined by the profile. For initial text, prefer strict ASCII and UTF-8, plus BOM-directed UTF-16LE and UTF-16BE. Preserve source offsets through decoding where the mapping exists. Avoid guesses, replacement characters and cross-boundary joins between unrelated streams. The detector consumes explicit stream boundaries and validates bounded, monotonic coordinates.

Exact detection uses bounded literal patterns and a streaming algorithm with deterministic overlap behavior. Match inside arbitrary text, without trimming or case folding. Use fixed markers and rule IDs in evidence. Configured-format rules use bounded literal delimiters and separately labelled severity. Heuristics stay disabled until precision and scope are defined. Bytes that never reach a promised surface are recorded as a coverage defect. Raw payload, declarations, snippets, reasons and value-derived fingerprints remain outside public reports and diagnostics.

The parent validates frame length before allocation, protocol and handler revision, request binding, IDs, state transitions, coverage records, offsets, output caps, resource claims and clean EOF/exit. It resolves locations and uses conservative redaction when safe reconstruction is unavailable. A request digest prevents cross-job response substitution. A matching digest alone does not prove parser truthfulness. The parent owns counters, deadlines and policy decisions. See [the parser threat model](../security/CTFProof-V2-parser-threat-model.md).

## Limits and outcome

The initial ceiling is the existing V1 capture profile of 1,000 total tree entries with a 16 MiB per-file / 64 MiB source budget. V2 can start lower. Retain the 60-second operation deadline and treat budget changes for larger images as a separate decision requiring headroom measurements and review. Worker input, expanded bytes, decoded bytes, container depth and count, per-container and total entries, finding count, worker response bytes and concurrency receive explicit ceilings. Charge input and output before admitting more work. Sequential worker dispatch is the first control for shared accounting. Expansion is measured on actual input and output across the entire inspection. The parser cannot refund budgets or reset a counter for another member. See [existing release budgets](../phase-1/19-global-resource-and-coverage-results.md).

Use independent fields for coverage and eligibility, together with the exact disposition of each object. Declared nominal scope never compensates for missing measurement. A BLOCKER can coexist with full coverage. Author-only material never enters selected release scope. Until migration approval, V2 reports remain analysis-only and package eligibility remains closed.

## References

- [Format profile matrix](CTFProof-V2-supported-format-matrix.md)
- [V1 compatibility and milestones](CTFProof-V2-migration-and-milestones.md)
- [V2 inspection policy input](CTFProof-V2-inspection-policy.md)
- [Parser dependency audit](../research/CTFProof-V2-parser-library-audit.md)
- [Current Desktop architecture](../../desktop/ARCHITECTURE.md)
