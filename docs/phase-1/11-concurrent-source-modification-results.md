# Concurrent source modification results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

Date: 2026-12-05. Scope: isolated Windows feasibility experiment using synthetic files only. Environment recorded by the Phase 1 reports: Go 1.27.4, Windows/amd64.

## Decision

**Partial result; do not mark the production blocker resolved.** A Windows file handle opened with read access and `FILE_SHARE_READ` blocked tested writes and path replacement while the handle stayed open. A conflicting writer that was already open caused this protective open to fail. The probe did not combine the restrictive open with the existing `os.Root` containment boundary, so it does not establish a safe production capture path.

The next design should open each selected source for reading with restrictive sharing before checking file metadata or reading bytes. It must read, hash, analyse and package from that same handle or its captured in-memory bytes. If the restrictive open fails, the scan must be incomplete; it must never fall back to an ordinary open and report success.

## Why Phase 1's metadata checks were insufficient

The earlier snapshot experiment accepted an equal-size rewrite after the writer restored the original modification time. Size and modification-time checks therefore cannot prove that the bytes remained unchanged during capture. A content hash describes the bytes that were actually read; it does not prove that those bytes represented a stable source file while they were being read.

An atomic filesystem snapshot and a consistent captured-byte snapshot are different guarantees. A filesystem snapshot exposes a point-in-time view of a filesystem or volume. A captured-byte snapshot can guarantee that later analysis and packaging use the same bytes already captured, while still capturing different source files at different times. Phase 1 established the latter only after capture; it did not establish an atomic view of the input tree.

## Windows share-mode experiment

The new Windows-only probe calls `CreateFile` for an existing fixture, requesting `GENERIC_READ` and allowing only `FILE_SHARE_READ`. The Microsoft API documentation describes sharing as a compatibility check between open handles: incompatible existing or later access requests cause the open to fail. The sharing restrictions remain in effect until the handle closes. This supports a fail-closed approach, but is not a filesystem snapshot and does not bind a pathname to an `os.Root` boundary.

| Synthetic fixture experiment | Observed result | Meaning |
|---|---|---|
| Ordinary Go read open, followed by write through an existing hard-link alias | Write succeeded | Ordinary open alone does not stop the concurrent modification reproduced here. |
| Restrictive read handle, followed by write through an existing hard-link alias | Write failed with a sharing violation | The open handle blocked the tested content mutation through that alias. |
| Rename or remove the opened source path | Both failed with sharing violations | The opened file could not be replaced by moving or deleting that path during the handle lifetime. |
| Create another hard link while the restrictive handle is open | Link creation succeeded; write through the new alias failed | Sharing blocks the tested write but does not prevent hard-link creation. Link-count policy cannot assume links are frozen. |
| Rename a separate replacement file over the opened path | Failed with `Access is denied`; original path and replacement canary remained | Replacement did not occur in this run; this host returned a different error from the direct sharing-violation cases. |
| Open a second restrictive read handle | Succeeded | Compatible read-only peers can coexist. |
| Keep a writable handle open before attempting the restrictive read open | Restrictive open failed with a sharing violation; existing writer then changed the content | A failed lock gives no protection. Capture must stop and report incomplete rather than continue with a weaker handle. |

The first write test is an explicit baseline. The remaining tests exercised only temporary synthetic fixtures and made no changes to challenge files or unrelated host files.

## Windows options and recommendation

1. **Use a Windows restrictive share mode per source file.** This can prevent compatible future write and delete opens after the handle is successfully acquired. On any conflict, abort capture of that file and mark the overall scan incomplete. This is the strongest result established by this experiment.
2. **Use a filesystem or volume snapshot.** This is the route to a point-in-time view, but it is a separate, more complex capability with platform, privilege, lifecycle and support requirements. It has not been implemented or tested here.
3. **Use metadata-before/after checks or retry-on-change.** Keep these as diagnostics only. The equal-size, restored-mtime test already demonstrates that metadata checks can miss a replacement.
4. **Copy the selected bytes into the bounded in-memory snapshot, then process only those bytes.** This preserves consistency between analysis and the produced package after capture. It does not make multi-file capture atomic.

Recommendation: investigate a Windows root-relative open that combines the restrictive share flags with the existing containment checks. Do not treat `Lstat` followed by an absolute-path `CreateFile` as a proven solution: the path may change between those operations, and the current probe does not use the root handle. Go documents `os.Root` as a directory-tree containment boundary, but the experiment did not show that its normal `Root.Open` access flags can be combined with these custom Windows share flags.

## Remaining risks and acceptance tests

- No whole-tree point-in-time guarantee: selected files are opened over an interval, and files not yet opened may still change. A future design must either obtain a real filesystem snapshot or explicitly promise only stable per-file captured bytes plus incomplete status on lock conflicts.
- No root-relative restrictive-open integration has been demonstrated. Test traversal attempts and parent-directory replacement races against the combined design before calling it safe.
- A hard link can be added during the restrictive handle lifetime. Confirm how link-count policy and outside-root aliases are handled; do not claim that the handle prevents link creation.
- This was a local Windows fixture run. SMB, third-party filesystems, other Windows versions, mapped-write edge cases and filesystem filters were not tested.
- Keep analysis and packaging bound to captured bytes. Never reopen original paths after capture.
- Add an adversarial test where an existing writer causes lock acquisition to fail and verify the public scan result cannot be successful or complete.

## Evidence and sources

- Windows share-mode experiment (historical lab evidence)
- Windows adversarial tests (historical lab evidence)
- Focused test output (historical lab evidence)
- Focused test and vet exit codes (historical lab evidence)
- [Prior snapshot consistency report](03-snapshot-consistency-results.md)
- [Prior filesystem security report](02-filesystem-security-results.md)
- Microsoft documents that `CreateFileW` share flags govern compatible read, write and delete opens, and that delete access includes rename: [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew), accessed 2026-12-05.
- Go documents `os.Root` as restricting access to a directory tree: [os.Root](https://pkg.go.dev/os#Root), accessed 2026-12-05.

Validation recorded in `windows-share-focused.txt` and `windows-share-focused-exits.txt`: focused Windows tests passed (`go test -v -run 'TestWindows(Share|PreexistingWriter)' -count=1 -timeout=20s ./filesystem`); the recorded `go vet ./filesystem` exit code is 0. On the current documentation pass, `go` was not available on PATH and was not found in the usual installation locations, so I could not independently repeat either command. These recorded results validate the isolated experiment only and are not a production-security approval.
