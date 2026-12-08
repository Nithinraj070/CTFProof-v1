# CTFProof Phase 1.1 — Critical Release Security Remediation

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

**Date:** 2026-12-06  
**Overall verdict: PARTIAL**

Both report-20 findings were addressed in the feasibility package and their exploit cases were rerun. Capture-first behavior is now explicit: a same-path replacement before secure capture is treated as the candidate's authoritative captured content, and all later inspection and package generation use only that immutable snapshot. Package authorization now uses an opaque capability that only the trusted release inspection entry point can return through the external API.

The scoped fixes passed their tests. The overall verdict remains PARTIAL because the existing broad filesystem suite still fails in legacy/test-cleanup cases, direct-native hard-link tests were unavailable under this account, and the capture-first contract is deliberately not an atomic whole-directory snapshot.

## Scope and environment

- Windows 10 Home Single Language 26H2, build `10.0.26300.10075`, amd64.
- `C:` is NTFS; bundled Go is `go1.27.4 windows/amd64`.
- Synthetic files only. No challenge content was executed; network and dependency downloads were disabled with `GOPROXY=off` and `GOSUMDB=off`.
- Changes are confined to the existing `experiments/phase-1-feasibility/` tree and this new report. Reports 11–20 were not modified.

## Fix 1 — Capture-first snapshot contract

The shared Windows pipeline now lives in release_windows.go (historical lab evidence). It enumerates candidate paths, then opens each file through `filesystem.CaptureDirectRoot`. The secure capture checks the opened object and handle identity/type/reparse status, reads and hashes through that handle, and returns the captured bytes. The pipeline verifies the returned hash, bounds each capture by the remaining per-file, total-source and archive-input budgets, and copies the captured byte set into the immutable `snapshot.Snapshot`.

Inventory `Lstat` metadata is used to enumerate directory structure and classify obvious non-regular entries; its file size is no longer used as the source-byte budget or compared against the later capture. Those byte limits are applied to the actual protected capture. Parser workers, ZIP workers, text scanning, coverage counters, validation, and deterministic package encoding all consume entries from the snapshot. After capture, the validation and package paths do not reopen original source paths.

The two report-20 same-size replacement cases were reproduced:

| Scenario | Observed result |
|---|---|
| Replacement after the directory `ReadDir`, during inventory and before `Lstat` | The secure capture read the replacement. Its bytes were inspected and appeared in the package. |
| Rename and same-size replacement after inventory, before protected capture | The secure capture read the replacement. Its bytes were inspected and appeared in the package. |
| Size-changing replacement within configured capture budgets | The captured bytes became the release input and the package included them. |
| Candidate deletion during inventory or before capture | Inspection remained incomplete; no validation capability or package was produced. |

This resolves the two same-size cases under the defined capture-first contract; it does not claim that capture freezes a directory tree at one instant. A validation covers the candidate paths observed during traversal and the bytes captured from their verified handles. Files added after their parent directory has been enumerated are not guaranteed to be included. This limitation is stated in the public `ValidateRelease` documentation.

The successful end-to-end test also changes a source after capture and confirms the published package still contains the captured bytes. It verifies that inspection and packaging consume the snapshot rather than reopening the source.

## Fix 2 — Opaque validation capability

The public API is in the same trusted `yamlprobe` package as the inspection pipeline, and the former boolean authorization API was removed from packaging/probe.go (historical lab evidence):

- `ValidateRelease(*os.Root) (Validation, error)` runs the fixed trusted profile and returns a capability only for complete inspection.
- `Validation` has no exported fields. Its private state binds the immutable snapshot, digest, coverage, limits, time and authorization seal.
- `Validation.Package()` accepts no snapshot, digest, or coverage values from the caller. It rejects a zero or incomplete value, verifies the snapshot digest and coverage counts again, enforces package limits and encodes only the bound snapshot.
- Incomplete inspection returns the zero capability with an error.
- The former public `packaging.Coverage{Complete: ...}` and `packaging.ZIP(snapshot, coverage)` authorization path has been removed. `packaging.Digest` remains a hash helper; it does not grant package eligibility.

The external-package test is validation_external_windows_test.go (historical lab evidence), using `package yamlprobe_test`. It verifies that every `Validation` field is unexported, its zero value is rejected, an unsupported/incomplete release returns no usable capability, and the package method has no caller-supplied snapshot parameter. It also closes and modifies the source tree after successful validation, then confirms package bytes still match the captured snapshot and repeated package calls are deterministic.

An in-package tampering test separately changes the completion state, digest, and embedded snapshot. Each modified or substituted value is rejected. The only ordinary external route to a successful capability is the trusted `ValidateRelease` inspection pipeline. Go package encapsulation is an API boundary; it is not intended to defend against same-process `unsafe` code or malicious code added inside the trusted package.

## Filesystem path selection and existing failures

The composed validation pipeline calls `CaptureDirectRoot`. `CaptureRooted`, the older `os.Root` plus `ReOpenFile` share-mode candidate, is retained as a historical comparison and is marked as unused by the release path.

The full filesystem test command was rerun and remains **failed**:

- `TestRootedHardLinkCreationDuringProtectiveOpen` (legacy share-mode candidate) again created a late hard link and returned a package-eligible capture at iteration 0. This candidate is not used by `ValidateRelease` and is not the selected capture path; the failure remains visible in the suite.
- `TestAtomicPublicationDestinationPermissionFailure` reached test cleanup, where `testing.TempDir` could not remove the deliberately restricted directory (`Access is denied`). This remains a test-harness cleanup failure, not a passing test result.

The selected direct-native tests passed for rooted capture, static junction rejection, existing-writer rejection, write/rename/delete blocking, handle-verification failure, directory-handle junction substitution and concurrent junction-replacement stress. Direct-native hard-link alias and creation cases were skipped because this Windows account received `Access is denied` from `os.Link`; no new hard-link guarantee is claimed.

## Verification

Commands ran from `experiments/phase-1-feasibility` with `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`, and local Go cache paths.

| Command | Result |
|---|---|
| `go test -count=1 -timeout=180s ./packaging ./snapshot ./yaml` | **PASS**, 13.843 s for the YAML package; packaging and snapshot also passed. Covers worker/budget and external API tests. |
| `go test -count=1 -v -timeout=180s -run '^(TestCaptureFirstSameSizeMutationBetweenInventoryAndCaptureUsesCapturedBytes|TestCaptureFirstSameSizeSubstitutionDuringInventoryUsesCapturedBytes|TestGlobalReleaseDepthPathChangeAndInaccessibleSource|TestIntegratedReleaseSnapshotWorkersPackageAndAtomicPublish|TestIntegratedWorkerFailureNeverCallsPublisher|TestValidationRejectsInternalMutationAndSnapshotSubstitution|TestExternalValidationCapabilityBoundary)$' ./yaml` | **PASS**, 0.625 s. Both same-size replacement cases packaged the captured replacement bytes; deletion remained incomplete; external and internal capability checks passed. |
| `go test -count=1 -timeout=180s ./filesystem` | **FAIL**, as detailed above. These failures were not suppressed or changed by this remediation. |
| `go test -count=1 -v -timeout=180s -run '^TestDirectNative.*$' ./filesystem` | **PASS**, 1.155 s. The two direct-native hard-link tests skipped because link creation was denied. The 800-iteration junction replacement test returned no outside sentinel bytes. |
| `go vet ./yaml ./archive ./filesystem ./snapshot ./packaging` | **PASS**, no diagnostics. |

## Remaining limits

1. Candidate enumeration plus protected capture does not provide an atomic whole-directory snapshot; additions after a directory listing may not be observed.
2. Direct-native hard-link creation tests could not run under this account. The legacy share-mode probe still fails its late-link test and must remain unused.
3. The output ancestor-path race, final-name reparse collision skip, and crash-durability limitations recorded in report 18 were outside this two-finding remediation and remain unresolved.
4. This work validates only the Windows/NTFS feasibility path. No Linux or macOS behavior is claimed.

## Verdict

**PARTIAL.** The two critical report-20 findings are addressed in the tested API: the same-size replacements are safe under the explicitly defined captured-candidate contract, and ordinary external callers cannot manufacture or substitute a successful validation capability. The full filesystem suite remains failed for the legacy hard-link probe and restricted-directory test cleanup, and the listed platform and directory-snapshot limits remain open. This is feasibility evidence only, not production authorization.
