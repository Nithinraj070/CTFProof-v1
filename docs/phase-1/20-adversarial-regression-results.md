# CTFProof Phase 1.1 — Adversarial Regression Testing

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

**Date:** 2026-12-05  
**Verdict: PARTIAL**

## Scope and method

This was a Windows feasibility regression, not production implementation. Synthetic files and archives only; no challenge content was executed and no network access or dependency installation was used. The experiment harness connects the existing inventory, direct root-relative capture, snapshot, YAML/ZIP workers, global coverage accounting, package gate, and atomic publisher. The harness and bridge are test-only under `experiments/phase-1-feasibility/`.

The integration test harness is in global_release_windows_test.go (historical lab evidence); the snapshot-from-captured-bytes helper is in snapshot/probe.go (historical lab evidence), and the test-only atomic-publisher bridge is in regression_publication_bridge_windows.go (historical lab evidence).

The relevant prior evidence remains in [11 — Concurrent Source Modification](11-concurrent-source-modification-results.md), [12 — Root-Relative Share Mode](12-root-relative-share-mode-results.md), [13 — Direct Native Root Open](13-direct-native-root-open-results.md), [14 — YAML Parser Resource Limits](14-yaml-parser-resource-limits-results.md), [15 — Strict ZIP Validation](15-strict-zip-validation-results.md), [16 — ZIP Worker Integration](16-zip-worker-integration-results.md), [17 — Windows Private Storage](17-windows-private-storage-results.md), [18 — Atomic Output Publication](18-atomic-output-publication-results.md), and [19 — Global Resource and Coverage](19-global-resource-and-coverage-results.md). Those reports were not edited.

## Environment

- Windows 10 Home Single Language, 26H2, build `10.0.26300.10075`, amd64.
- `C:` is NTFS.
- Bundled Go: `go1.27.4 windows/amd64`.
- The integrated junction creation and final-name reparse collision tests were denied for this account. Direct-native hard-link attempts were denied; the legacy share-mode test did create a late hard link and exposed a gap. Results requiring unavailable operations are marked skipped below.
- Tests ran from `experiments/phase-1-feasibility` with `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`, and local `GOPATH`, `GOCACHE`, and `GOTMPDIR` paths.

The harness's default release profile was asserted by `TestGlobalReleaseConfigDocumentationValues`: 1,000 files, 1,000 directories and 1,000 total tree entries; 64 MiB total source bytes and 16 MiB per file; 16 archives and 64 MiB total archive input; 16 MiB per archive entry and 64 MiB total decompressed bytes; 1,000 aggregate archive entries; per-entry and aggregate expansion ratios of 100; 16 MiB total text; path depth 32 and path length 240; 60 seconds wall time and 60 seconds cumulative worker CPU; 256 MiB committed-memory cap per worker; and 65 MiB maximum package size. These are test-harness settings, not production guarantees. The exact-boundary source test used a reduced 8-byte budget and rejected the ninth byte.

## Integration results

| Area | Evidence | Result |
|---|---|---|
| Inventory → capture → snapshot → workers → package → publication | Four synthetic source files, including one YAML manifest, one ZIP and one nested text file. The test captured bytes through `CaptureDirectRoot`, constructed the snapshot from those captured bytes, ran the existing workers and published through the real atomic publisher bridge. | **PASS in this test.** Coverage reported 4 captured/inspected files, 1 archive, 1 archive member, 24 decompressed bytes and 2 worker calls. The 785-byte package read back with the expected digest. A source file changed after capture; the published package retained the captured version. This demonstrates that later source changes do not alter an already captured snapshot. |
| Mutation while inventory is in progress | A deterministic hook changed the source after `ReadDir` but before `Lstat`; deletion and same-size rename/replacement were tested separately. | **Deletion failed closed; replacement exposed a gap.** Deletion left inventory incomplete. A same-size replacement retained the listed path and completed inspection/package eligibility. |
| Worker failure → coverage → package gate | Crashed worker and the existing timeout, memory-limit, CPU-limit, short/invalid/trailing-response tests. The integrated crash test counted package and publisher calls. | **PASS for exercised failures.** Worker failure left coverage incomplete and unknown; neither packaging nor publication was called. No parser fallback or retry ran. |
| Global counters and worker response accounting | Exact and over-boundary aggregate source-byte cases; multiple archives; aggregate decompressed-byte, entry-count and expansion-ratio cases; frame values over-reporting output, compressed bytes and entries, and mismatching input echo. | **PASS for exercised cases.** Exact source-byte boundary completed; plus one byte failed. The aggregate expansion limit rejected the second archive after the first was credited. Invalid worker accounting frames were rejected. |
| Content coverage | Three synthetic files: two supported text files and one unsupported `.exe`. | **PASS as a fail-closed result.** Reported 3 discovered/captured, 2 inspected, 1 unsupported and 1 unknown; `Complete=false`, with no silent clean-coverage result. |
| YAML and ZIP containment | Re-ran the v4 YAML adversarial cases and Windows worker tests, plus the strict ZIP package tests. YAML cases included wide/deep inputs, aliases/cycles, anchors, duplicate keys, custom tags, multiple documents, large scalars, malformed UTF-8, null/unexpected types, entry count, size and parser errors. | **PASS for tested controls.** All named YAML cases rejected or accepted as expected. The parser worker reported a maximum of 10,001 examined nodes before the 10,000-node policy rejected the input; the maximum measured worker committed memory in the final run was 55,701,504 bytes. The 64 KiB input check rejected before worker launch. Worker deadline, CPU, memory, crash and malformed-frame cases failed closed. `go test ./archive` passed its existing adversarial structural tests. No new fuzz campaign was run. |
| Snapshot-to-package integrity | Integration test mutated a source after capture, then compared packaged/read-back bytes and SHA-256. | **PASS for the captured snapshot.** Package data came from the captured byte set and digest matched. This does not prove a point-in-time snapshot across inventory and capture. |
| Atomic publication | Focused existing publisher tests for normal publication, short writes, write/disk-full simulation, flush and rename injection, destination collision, concurrent visibility, cleanup failure and pre/post-publication process termination. | **PASS for those test cases.** The integrated happy path also used the real publisher and read the final file back. The current final-name reparse collision test was skipped; see limitations. These tests do not prove power-loss durability. |

### Source/snapshot race findings

The integrated harness rejects deletion during inventory, deletion between completed inventory and capture, and a size-changing replacement between those stages. A pre-existing writer also causes `RootedFailureSharing`, leaves coverage incomplete and prevents parser, package and publisher calls.

Two same-size rename/path-substitution tests **reproduced a gap**. One replaced the file after the root directory's `ReadDir` but before inventory's `Lstat`; the other replaced it after inventory and before protected capture. In both cases the replacement kept the same path and size, was captured and inspected, and `packageRelease` accepted the resulting snapshot. The bytes later inspected match the captured replacement, but inventory did not establish that these were the bytes present when it listed or measured the source. A size check is therefore not a source-identity check, and the current pipeline is not a consistent point-in-time release snapshot.

An integrated junction-substitution test was added but **skipped** because `cmd.exe mklink /J` returned `Access is denied`. Separate existing direct-native tests did pass static junction rejection, a junction swap after opening a directory, and an 800-iteration concurrent replacement stress test with zero outside-sentinel returns. Those results do not replace the skipped integrated test. Direct-native hard-link creation tests were also skipped in this run because `os.Link` returned `Access is denied`.

### Package approval is caller-forgeable

`TestIntegratedCallerCannotForgeValidatedCoverage` deliberately constructed the current in-package `releaseOutcome` with all three coverage booleans set, a real snapshot and a fresh start time. `packageRelease` returned package bytes; the lower-level `packaging.ZIP` also accepted a caller-created `Coverage{Complete:true}` with the matching digest. The test **passed by reproducing a security gap**; it did not publish those forged bytes.

Therefore, while the integrated harness blocks packaging after worker failure and other tested incomplete results, the current API does not prove that every caller must obtain approval from validated inspection evidence. This fails the required unforgeable coverage/package gate.

Release-level incomplete-coverage cases in the focused matrix call the package gate and verify rejection. The integrated worker-crash case additionally verifies that the publisher call count stays zero. The caller-forgery test is intentionally separate and records the current bypass.

## Test and vet commands

Commands below ran in the feasibility module using the environment settings listed above.

| Command | Result |
|---|---|
| `go test -count=1 -v -timeout=180s -run '^(TestIntegrated|TestGlobalRelease|TestYAMLWorkerJobLimitsAndProtocol|TestYAMLWorkerAdversarialMeasurements|TestZIPWorkerIsolationAndFailClosedPackaging|TestV4ResourcePolicyCases)' ./yaml` | **PASS**, 15.937 s. Includes inventory-time deletion and replacement tests, the known-gap/forgery reproducers and one skipped integrated junction test. |
| `go test -count=1 -timeout=120s ./archive` | **PASS**, 0.437 s. |
| `go test -count=1 -v -timeout=180s -run '^(TestAtomicPublication(NormalAndDigest|ShortWrites|WriteFailureAndDiskFullSimulation|FlushAndCommitFailures|ExistingDestinationUnchanged|CleanupFailureAfterCommit|ConcurrentVisibility|ProcessTerminationBoundaries|ReparseDestinationCollision)|TestDirectNative.*)$' ./filesystem` | **PASS**, 4.017 s; expected skips for final-name reparse creation and two hard-link cases due to access denial. |
| `go test -count=1 -timeout=60s ./snapshot` | **PASS**, 0.406 s. |
| `go vet ./yaml ./archive ./filesystem ./snapshot ./packaging` | **PASS**, no diagnostics. |
| `go test -count=1 -timeout=180s ./filesystem` | **FAIL**. The legacy `TestRootedHardLinkCreationDuringProtectiveOpen` returned a package-eligible capture after creating a late hard link; an isolated rerun failed at iteration 0. `TestAtomicPublicationDestinationPermissionFailure` reached its test cleanup, but `testing.TempDir` failed to remove its deliberately restricted directory (`Access is denied`). |
| `go vet ./...` | **FAIL**, 349 diagnostic lines. The command descends into `toolchain/go/test` and its compiler test fixtures. It reports intentionally mixed Go packages, malformed/relative imports and build-constraint exclusions. |

The failed legacy hard-link test exercises the older `os.Root`/`ReOpenFile` probe, not the direct-native capture wired into the integrated harness. It is consistent with the already documented limitation that the older share-mode path cannot reliably freeze link-count observations. It still means the broad filesystem suite is not green and that production must not select that older path. The permission test's cleanup failure is a test-harness issue, but the broad command remains failed; it is not counted as a pass.

`go vet ./...` includes the bundled Go source because the toolchain is stored below the experiment module root and has no nested `go.mod`. The wildcard visits `toolchain/go/test`, where compiler test inputs intentionally contain mixed packages, relative imports and malformed examples. No bundled toolchain file was changed. Safe corrections are to keep the toolchain outside the module tree or to vet only intended module packages, as in the passing targeted command above.

## Unresolved limits and production blockers

1. **Bind coverage to evidence.** Replace caller-settable approval booleans with a closed pipeline result or another unforgeable internal gate bound to the inspected snapshot digest. Do not allow package creation from manually constructed coverage values.
2. **Resolve inventory-to-capture consistency.** Same-size source replacement/path substitution currently passes. Production must bind identity/version evidence across inventory and capture, or use a capture-first design that makes all later decisions operate only on that verified snapshot. Do not describe current capture as a whole-tree atomic snapshot.
3. **Keep the direct-native path under review.** The integrated test uses it, but this account could not create hard links for its current direct-native hard-link regression cases. The legacy share-mode test fails on a late hard link. Repeat these checks with a host/account that can create links before accepting a production link policy.
4. **Resolve output path races.** The ancestor-path race documented in report 18 remains unresolved. The final-name reparse-point collision test remains skipped because this account cannot create the required link. Neither issue is solved by this integration run.
5. **Separate visibility from durability.** Atomic visibility tests passed, but system-crash/power-loss durability and directory-metadata persistence are still unproven.
6. **Keep resource caps honest.** Parser/ZIP worker Job Object limits and per-release counters composed in these tests, but they do not establish a hard process-wide memory, parent-process CPU or total disk-use bound for a production release service. `TotalAlloc` and test-process peak observations are measurements, not hard limits.
7. **Do not claim portability.** This run covered Windows 10 on NTFS only; Linux and macOS controls were not tested.

## Verdict

**PARTIAL — useful controls compose in the tested Windows/NTFS harness, but the complete security requirement is not met.** Fail-closed behavior was demonstrated for exercised parser/worker failures, aggregate budgets, unsupported content, and injected publication failures. However, the same-size inventory/capture substitution and caller-forgeable coverage approval were both reproduced. The reparse/hard-link skips, unresolved publication ancestor race, incomplete durability evidence, parent resource-bound gaps, and failed broad filesystem suite remain open. Do not use this result to authorize production package release.
