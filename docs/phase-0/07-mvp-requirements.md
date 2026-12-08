# MVP requirements
Proposal date: 2026-12-04. All acceptance checks below are future release requirements, not tests run during Phase 0.

| ID / priority | Requirement | Acceptance evidence | Depends on |
|---|---|---|---|
| R1 P0 | Offline, no code execution/network | Run with network denied; fixtures containing executable hooks remain inert | Architecture |
| R2 P0 | Bounded typed ctfcli parsing | Reject duplicate keys, custom tags, excessive nesting, invalid types; precise safe diagnostics | Parser review |
| R3 P0 | Safe inventory | Reject escape paths, links/reparse points, devices and ambiguous names; enumerate every selected regular file | Filesystem spike |
| R4 P0 | Public-scope exposure checks | Detect literal declared static flags and suspicious credential/solution file patterns in synthetic handouts | R2,R3 |
| R5 P0 | Honest coverage | Oversized, encrypted, unsupported or unreadable content produces incomplete status | R3 |
| R6 P0 | Redacted stable reports | No raw flag/credential or source snippets in default output; deterministic ordering | R2–R5 |
| R7 P0 | Safe deterministic ZIP | Same snapshot/policy/version yields identical bytes; no private files; fail on races/output conflicts | R3,R6 |
| R8 P1 | Explain exceptions | Rule/path/reason scoped; unused exceptions reported; invalid exceptions rejected | R6 |
| R9 P1 | Limited config hints | Explain privileged/socket/unpinned-image patterns as warnings, never auto-fix | R6 |
| R10 P2 | Broader integrations | Defer to subsequent release with separate acceptance criteria | Pilot |

## Coverage contract
Initial archive scope: inspect one ZIP layer in memory/streaming, bounded by actual bytes read; no disk extraction. Nested or encrypted members remain unsupported and make the audit incomplete unless removed from release. ZIP_STORED and DEFLATE only initially. Unsupported formats are not silently treated as clean.

Proposed defaults for pilot tuning: manifest 1 MiB, 10,000 files/members, 100 MiB per file, 1 GiB total content, depth 32, 100:1 expansion limit and 60-second wall-clock cap. Limits apply cumulatively, not separately per nested object. Larger legitimate forensic handouts will need explicit approved limits; exceeding one must never return success.

Exit contract proposal: 0 complete with no blocking findings; 1 complete with blocking findings; 2 invalid invocation/configuration or incomplete/error. Warnings and exclusions remain visible even at 0.

## Definition of done
Documented supported schema subset; adversarial fixtures on Windows/Linux/macOS; parser/inventory fuzzing; byte-level reproducibility checks; no source mutation; clean offline installation workflow; reviewed licences/SBOM; independent security review of filesystem and reporting; pilot threshold from document 04 met. No unresolved high-severity release issues.

Non-goals: run healthchecks/solvers, install dependencies, build Docker images, fetch URLs/schema references, load executable plugins, scan Git history, prove vulnerability absence. Dependency reproducibility means recording declared locks/image digests and file hashes, not establishing runtime repeatability.

Rationale: [ctfcli lint](https://raw.githubusercontent.com/CTFd/ctfcli/master/ctfcli/core/lint.py) overlaps basic checks; [Python ZIP guidance](https://docs.python.org/3/library/zipfile.html) documents archive hazards. Accessed 2026-12-04.
