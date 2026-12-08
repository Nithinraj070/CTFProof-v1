# Architecture options
Proposal dated 2026-12-04.

## Requirements first
Read hostile local files, preserve established metadata, constrain resource use, identify release scope, explain findings and export reproducible bytes. Work offline with no daemon, account, database or paid service. Support Windows, macOS and Linux; platform-specific security behaviour must be tested.

| Criterion | A: core library + CLI | B: local web dashboard + service | C: thin wrappers around ecosystem tools |
|---|---|---|---|
| Security | Small I/O boundary; no browser/server | Adds localhost API, browser-origin and report rendering risks | Inherits subprocess/config behaviour of tools |
| Complexity | Moderate parsing/filesystem work | A plus server/frontend/lifecycle | Low initially, complex version combinations |
| Maintainability | Clear typed interfaces | Two UI/API surfaces | Dependent on upstream command contracts |
| Performance | Streaming/snapshot budgets | Similar core plus UI cost | Multiple scans/processes |
| Reliability | One operation and exit contract | Port/process/session failures | Partial tool failure semantics |
| Installation | Versioned binary | Multiple runtime assets | Users install several tools |
| Offline | Yes | Yes if all assets bundled | Depends on each invoked path |
| Extensibility | Compiled adapters and data rules | Same plus UI plugins risk | Easy additions, inconsistent findings |
| Testing | Fixtures, fuzzing, CLI snapshots | Adds browser/API tests | Tool-version matrix |
| Dependencies | Small if no plugin engine | Larger | Multiple executables |
| ₹0 feasibility | Yes on existing hardware | Yes locally, higher maintenance | Yes only for free offline modes |

These are engineering assessments, not benchmark results.

## Recommendation
Select A. Internal modules: bounded filesystem reader; immutable snapshot/inventory; format adapter; typed internal model; rule engine; report formatter; deterministic package writer. Only the I/O layer opens paths. Rule functions consume data and cannot spawn commands or fetch URLs. Do not promise a stable external library API in v0.1.

~~~mermaid
flowchart LR
 CLI[CLI arguments and owner policy] --> IO[Bounded root reader]
 IO --> SNAP[Content snapshot]
 SNAP --> AD[ctfcli adapter]
 AD --> MODEL[Typed model]
 MODEL --> RULES[Static rules]
 SNAP --> RULES
 RULES --> REP[Text / JSON and coverage]
 SNAP --> PKG[Deterministic ZIP]
 REP --> GATE[Package eligibility]
 GATE --> PKG
~~~

No database is justified for one-shot scans. Store outputs only where explicitly requested; never auto-write into challenge source. No telemetry or automatic updates. A local dashboard can later render a sanitised report, but is not an MVP prerequisite.

Containment is substantive work: [Go's root APIs](https://go.dev/blog/osroot) help prevent traversal but do not prevent every mount-based escape (accessed 2026-12-04). A clean immutable copy or dedicated staging directory may be necessary for hostile concurrent filesystem scenarios. Prototype this before committing to a language.

Alternative C is suitable for a pilot baseline and optional integrations, but invoking competing tools by default conflicts with a predictable no-execution/no-network contract. Architecture approval is conditional on the filesystem and parser feasibility gate in document 10.
