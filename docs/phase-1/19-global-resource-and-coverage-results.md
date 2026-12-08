# Phase 1.1 — Global Resource and Coverage Controls

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

**Date:** 2026-12-05  
**Scope:** Windows feasibility experiment using synthetic inputs only. No production application code was added.

## Verdict — PARTIAL

The experiment demonstrates shared release-level counters for the source tree, text, archive inputs, archive entries, decompressed output, and expansion ratios. It also demonstrates that worker timeout, memory exhaustion, crashes, malformed responses, unsupported files, source changes, and budget failures leave coverage incomplete and block the experimental package path.

This is not a hard whole-process resource boundary. The Windows Job Object limits apply to parser workers, while source traversal, snapshot allocation, text scanning, and package assembly still run in the parent process. Filesystem calls cannot be interrupted by the current parent-side deadline checks, and no disk quota was tested. Do not approve production release inspection on this evidence alone.

## Proposed release profile

The experiment uses fixed trusted settings. Repository content cannot change them. Directory and file limits are separate caps plus a combined tree-entry cap.

| Resource | Candidate limit | Enforcement in experiment |
|---|---:|---|
| Source files | 1,000 | Counted during root-relative inventory before snapshot capture; one extra entry rejects the inventory. |
| Source directories | 1,000 | Counted during inventory. |
| Combined files and directories | 1,000 | Shared tree-entry counter; checked before an entry is appended or descended into. |
| Individual source file | 16 MiB | Checked from metadata before capture; snapshot capture receives the same maximum. |
| Total source bytes | 64 MiB | Overflow-safe cumulative preflight, then actual captured-byte recount before inspection. |
| Archive count | 16 | Cumulative inventory count before any archive worker starts. |
| Total archive input | 64 MiB | Cumulative source-size preflight and a second cumulative charge before each worker call. The individual source-file cap also applies to each archive. |
| Archive entries | 1,000 | Shared across all archives; each worker receives only the remaining count. |
| Per-entry decompressed bytes | 16 MiB | Passed as a fixed per-entry limit to the strict ZIP worker. |
| Total decompressed bytes | 64 MiB | Shared across archives; each worker receives only the remaining output allowance. Actual decompressed bytes returned by the strict inspector are charged. |
| Per-entry and aggregate expansion ratio | 100:1 each | Per-entry ratio is enforced by the strict ZIP validator. Aggregate ratio uses cumulative compressed payload and decompressed-byte counters; the worker receives the previous totals. |
| Total text bytes | 16 MiB | Shared across `.txt`, `.md`, `.log`, `.yaml`, and `.yml` input before text validation or YAML worker invocation. YAML also retains the prior 64 KiB manifest cap. |
| Path depth | 32 components | Validated during inventory before recursion. |
| Path length | 240 bytes | Validated during inventory. This is a byte count, not a character count. |
| Total release wall time | 60 seconds | Checked during inventory and between content operations; the remaining time is passed to each worker. Packaging checks the same deadline before and after assembly. |
| Cumulative worker CPU time | 60 seconds | Sum of worker-reported process CPU time; each worker also receives the remaining Windows Job Object CPU allowance. |
| Worker committed memory | 256 MiB per worker process | Windows Job Object process-memory cap. Workers are sequential, not concurrent. |
| Package output | 65 MiB | Overflow-safe upper-bound calculation before assembly and actual byte-length check afterward. Package assembly is in memory in this harness. |

The candidate values use the earlier provisional 1,000-entry, 16 MiB per-file, 64 MiB snapshot, and 100:1 values as a base. Archive and text aggregates are now explicit. The 16-archive cap and 1,000 archive-entry aggregate keep metadata and worker count finite. The 65 MiB package ceiling leaves bounded room for ZIP headers above the 64 MiB source cap. These are feasibility defaults, not workload-validated product limits.

For fast boundary tests, several tests lower limits to small values while exercising the same accounting paths. The suite asserts the full default configuration separately; it does not read a 64 MiB release or create 1,000 files to prove the default maximum throughput.

## Experimental flow and coverage semantics

The harness is in `global_release_windows_test.go` (historical lab evidence). It performs bounded root-relative inventory, snapshots only after inventory passes, checks captured file sizes against inventory, recounts actual captured bytes with overflow-safe arithmetic, then scans supported content. YAML and ZIP are delegated to the existing trusted Windows workers; there is no alternate parser or retry. ZIP workers receive the remaining aggregate output, ratio, and entry allowances. Worker frames are checked against the requested input and budget before their metrics are credited.

The test coverage record includes discovered, captured, and inspected files; discovered and inspected archives; archive entries and byte totals; unsupported and rejected counts; unknown files and subtrees; worker calls and failures; elapsed times; and a first incomplete reason. `TotalWall` ends when inspection returns; package assembly is deadline-gated but is not added to that metric. The record does not include YAML values or file contents. There are no intentional skips in this profile, so `SkippedFiles` and `SkippedSubtrees` remain zero. Unsupported files are counted as unsupported and unknown, not silently skipped.

Coverage is complete only when inventory completed, every captured file has a supported type and successful inspection, no unknown item remains, and the whole operation stays within its deadline. A budget overrun, unsupported format, changed or inaccessible source, parser rejection, worker timeout or memory limit, crash, invalid response, or arithmetic failure makes coverage incomplete. The file or subtree that failed and any unvisited remainder are reported as unknown; successful earlier work remains counted. The current worker protocol does not distinguish every malformed-input rejection from every worker-side resource rejection, so some such failures have the general reason `worker-failure-or-invalid-response`; they still fail closed and count the current file as unknown.

`packageRelease` refuses any result without complete inventory and content coverage, checks the package upper bound, and rechecks the deadline around package assembly. Tests also pass incomplete coverage to the shared `packaging.ZIP` gate and confirm rejection. This proves the experimental path only: production must make the package capability derive from the validated snapshot and coverage result rather than allowing callers to assert a free-form `Complete: true` value.

## Adversarial tests and results

All fixtures are harmless and synthetic. The focused suite passed on the tested Windows host.

| Test area | Evidence |
|---|---|
| Aggregate source bytes | Two individually accepted text files exactly filled a test cap of 8 bytes and completed. A third file crossed it; inventory stopped, marked an unknown subtree, and packaging was refused. |
| File, directory, and individual-file caps | Reduced caps rejected the second file, second directory, and a 4-byte file against a 3-byte per-file cap before snapshot capture. |
| Archive count and input bytes | Two valid synthetic archives exceeded a one-archive count cap and a cumulative input cap set one byte below their combined sizes. Both results were incomplete. |
| Aggregate decompression | Two 2,048-byte STORED entries each fit alone. With a shared 3,000-byte output budget, archive one was credited at 2,048 bytes; archive two was rejected by the worker allowance. Coverage reported one archive inspected, one file unknown, and no package eligibility. |
| Expansion ratios and entry count | A stored archive followed by a deflated archive crossed a test aggregate ratio of 1:1. Separate tests crossed a per-entry ratio of 1:1 and a shared one-entry limit across two archives. The second archive received no successful credit. |
| Text aggregate | Two valid text files exceeded a 7-byte shared text cap; the first 4 bytes were counted, the remaining file was unknown, and packaging was refused. |
| Overflow and boundaries | `reserveWithin` accepted the exact `uint64` maximum and rejected the next byte; checked addition and ratio multiplication overflow were rejected. Package-size arithmetic overflow was rejected. |
| Paths and source stability | A 33-component tree and a path longer than the configured byte limit were rejected. Deleting a file after inventory simulated a source becoming inaccessible; changing its size after inventory was rejected before content inspection. |
| Unsupported format | A synthetic `.exe` was counted as unsupported and unknown while the two supported text files were counted inspected; coverage remained incomplete and `SkippedFiles` stayed zero. |
| Worker failures | Through the release harness, timeout, a 256 MiB worker-memory cap, crash, and malformed response each stopped after one worker call, marked the current file unknown, left skipped count zero, and failed the package gate. Existing ZIP worker tests also exercised CPU limit, memory limit, crash, deadline, short, trailing, and invalid frames. |
| Packaging after incomplete coverage | Each failure case was passed to the release package gate and rejected. A complete synthetic snapshot with incomplete coverage was also rejected by `packaging.ZIP`. An expired total deadline was rejected by the package wrapper. |

The current successful ZIP worker sample read 151 input bytes and reported 12 decompressed bytes; its Job Object peak committed memory was 49,119,232 bytes, process CPU 15,625,000 ns, and wall time 19,073,400 ns. The worker failure matrix separately observed a 3,015,625,000 ns CPU report with a 1,839,667,700 ns wall time in its CPU-limit case. These are run samples, not a global process-memory or timing guarantee. The release-harness memory-limit case reached its 268,435,456-byte configured worker cap and was incomplete.

## Execution environment and checks

- Windows 10 Home Single Language, version 26H2, build 26300 (`10.0.26300.0`), `windows/amd64`.
- Test fixtures and temporary directories were on the C: volume, reported as NTFS.
- Go `go1.27.4 windows/amd64`, from the repository-local toolchain.
- Focused command: `go test -count=1 -timeout=90s -run '^(TestGlobalRelease|TestZIPWorkerIsolationAndFailClosedPackaging|TestInspectStrictAcceptedProfile)' -v ./yaml ./archive` — **PASS**, exit 0. It covered the release-level cases plus existing ZIP-worker isolation and strict ZIP acceptance tests.
- Focused vet: `go vet ./yaml ./archive ./filesystem ./packaging ./snapshot` — **PASS**, exit 0.
- Requested `go vet ./...` from the experiment module — **not clean**, exit 1 with 349 diagnostics. The recursive package pattern entered the bundled Go distribution at `toolchain/go/test`, whose compiler test fixtures intentionally contain mixed packages, relative imports, and malformed examples. This failure is unrelated to the focused CTFProof experiment packages; the relevant package vet command above passed. The bundled toolchain was left unchanged.
- No network access, Docker, challenge execution, or challenge dependency installation was used.

## Windows findings and limits of the evidence

The tested worker uses Windows Job Objects for per-process committed-memory and CPU limits, kill-on-close behavior, and a parent-controlled wall deadline. A worker that reaches its memory cap, misses the deadline, exits, or returns an invalid frame does not yield complete coverage. This is Windows-only evidence. No Linux or macOS controls were tested.

The test harness’s parent still holds the snapshot and assembles the output ZIP. A worker Job Object therefore does not cap total process-tree memory for the whole release operation. `runtime.TotalAlloc` was not treated as a hard limit. Parent CPU for inventory, UTF-8 checks, snapshot copying, or package assembly is not included in the cumulative worker CPU counter. The wall-clock checks cannot interrupt a blocking filesystem call, and the package check detects an overrun only after in-memory assembly returns. No disk quota, disk-full scenario, sustained full-limit load, permission-denied ACL case, or whole-process kill test was run in this subtask.

The inaccessible-file case deletes a file between inventory and snapshot capture; it does not prove behavior under an actual access-denied ACL. The source-change fixture changes file size; same-size mutation races were not repeated here. Coverage is a test-harness structure, not a finalized user-facing report renderer. The generic worker reason also means a future report must retain structured failure categories if it needs to distinguish malformed content from a worker-side budget rejection.

## Production recommendation

Keep the limits above as candidate defaults and retain the single strict YAML and ZIP implementations from the previous subtasks. Before production approval, move the complete CPU- and memory-bound release inspection path into a trusted, supervised Windows worker under one Job Object, with a parent-owned end-to-end wall deadline and a bounded, versioned result protocol. Keep the worker sequential, offline, data-only, and unable to launch or interpret challenge content. The parent should refuse a malformed, incomplete, oversized, late, or missing worker result without fallback. Bind successful package eligibility to an immutable snapshot and the complete coverage record, then publish only after a bounded package-size check.

The process boundary still does not impose a disk quota by itself. Keep archive inspection in memory (no extraction) and enforce the package and temporary-output byte ceilings separately. Run the same global-budget and coverage suite on each supported operating system before claiming portability. Until the whole-process memory, parent CPU, blocking-filesystem, and disk-growth gaps are addressed, keep the verdict **PARTIAL**.

## Related reports and experiment artifacts

- [10 — Phase 1 final recommendation](10-phase-1-final-recommendation.md)
- [07 — Resource budget results](07-resource-budget-results.md)
- [08 — Security test results](08-security-test-results.md)
- [03 — Snapshot consistency results](03-snapshot-consistency-results.md)
- [14 — YAML parser resource limits](14-yaml-parser-resource-limits-results.md)
- [15 — Strict ZIP validation](15-strict-zip-validation-results.md)
- [16 — ZIP worker integration](16-zip-worker-integration-results.md)
- [18 — Atomic output publication](18-atomic-output-publication-results.md)
- Global release harness (historical lab evidence)
- Budgeted ZIP worker protocol (historical lab evidence)
- Strict archive validator (historical lab evidence)

