# Phase 1.1 — Atomic Output Publication Results

**Date:** 2026-12-05  
**Scope:** Isolated Windows feasibility experiment only. No production implementation.

## Verdict — PARTIAL

Atomic visibility was demonstrated on the tested Windows/NTFS setup: the final name was absent until commit, and readers observed only complete files after commit. Existing destinations were preserved. Process termination immediately before and after the commit also left, respectively, no final name or a complete final file.

Crash durability is unproven. The selected API is path-based, and the attempted handle-relative rename APIs were not usable on this host. A race that changes an ancestor path after identity checks is therefore still a residual risk. Reparse-point collision testing was skipped because this account could not create a Windows symlink. Do not treat this feasibility result as a general guarantee for arbitrary output directories or filesystems.

## Experiment and environment

All new experiment code and logs are under `experiments/phase-1-feasibility/filesystem/`:

- `atomic_publication_windows.go`
- `atomic_publication_windows_test.go`
- `private-publication-results/focused-tests.txt`
- `private-publication-results/go-vet.txt`
- `private-publication-results/check-exits.txt`
- `private-publication-results/vet-exit.txt`

The experiment reused the protected directory and child-file ACL checks from `private_storage_windows.go`, covered by the unchanged Subtask 4 report. It ran with Go 1.27.4 on Windows amd64, Windows version `10.0.26300`, and the C: volume reported as NTFS. The package-wide experiment tests passed (`go test ./...`, 5.040 s); `go vet ./...` passed. The suite also includes earlier feasibility tests, not just publication tests.

## Publication sequence

The experiment creates a random 128-bit temporary name with `O_CREATE|O_EXCL` inside the verified private destination directory. That directory receives its protected DACL at creation; the child inherits it and the opened child handle is checked before package bytes are written. The experiment then:

1. Writes all bytes, handling partial writes and rejecting zero-progress writes.
2. Calls `File.Sync` and verifies the staged file length and SHA-256 by reading the file back.
3. Rechecks the file DACL, file identity, type, and single-link count.
4. Verifies destination directory identity (volume and file index), type, reparse status, and DACL through handles.
5. Publishes with same-directory `MoveFileExW`, using `MOVEFILE_WRITE_THROUGH` only. It deliberately omits `MOVEFILE_REPLACE_EXISTING` and `MOVEFILE_COPY_ALLOWED`.
6. Reopens the final name under the held root and checks identity, DACL, length, and SHA-256 again.

The temporary and final names are direct children of one directory, so this design does not request a cross-volume move. A different-volume output design was not tested and must not silently add copy-and-delete behavior.

## API investigation

The Go 1.27.4 source inspected in the bundled toolchain shows that Windows `os.Rename` calls `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`; the runtime experiment confirmed that it replaces an existing name. It is not a no-overwrite primitive. Go's Windows `os.Root.Rename` implementation uses replace-existing rename flags in its native path and fallback; the local runtime call returned `The handle is invalid` on the tested root handle. Neither was selected. See the [Go `os.Rename` documentation](https://pkg.go.dev/os#Rename) and [Go `os.Root.Rename` documentation](https://pkg.go.dev/os#Root.Rename).

`MoveFileExW` with no replace flag failed on an existing destination while preserving both the old destination bytes and the source name. With both names in the same directory and `MOVEFILE_COPY_ALLOWED` absent, this was the simplest working no-overwrite commit tested here. Microsoft documents the flags and move behavior in [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw).

Two handle-bound candidates were investigated. `SetFileInformationByHandle(FileRenameInfoEx)` with an open source-file handle and destination-directory handle returned `ERROR_INVALID_PARAMETER`; the candidate test confirmed the source remained and no destination appeared. Go's `os.Root.Rename` also failed at runtime on this root handle. `CreateHardLinkW` was denied in the protected private directory (`Access is denied`) but succeeded in an ordinary temporary directory. These alternatives were not selected. The Win32 API and structure are described in [SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle) and [FILE_RENAME_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info).

The local Go source confirms that Windows `File.Sync` reaches `FlushFileBuffers`. Microsoft describes that API in [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers). No directory-handle metadata flush or physical power-loss test was performed.

Network access was not used. API references above are linked for owner review; runtime conclusions come from the local Go source, the installed Windows SDK headers, and the tests listed here.

## Test results

| Case | Result | Evidence |
|---|---|---|
| Normal publication and expected digest | PASS | Staged and final content hashes matched. |
| Existing destination collision | PASS | Existing output stayed byte-for-byte unchanged; no temp was left after ordinary failure cleanup. |
| Four concurrent publishers | PASS | Exactly one won; a polling reader observed only absence or one of the complete expected 1 MiB payloads. |
| Short writes | PASS | Chunked writes completed and the final digest matched. |
| Write failure / disk-full behavior | PASS, simulated | Writer failed after a partial write with a synthetic Windows disk-full error; no final name appeared. The volume was not filled. |
| Flush failure | PASS, injected | Injected flush error returned failure and did not publish a final name. |
| Rename failure | PASS, injected | Injected commit error left no final name and cleanup removed the temp. |
| Cleanup failure | PASS, injected | Error was returned; no final was published. The abandoned temp was observed and manually removed by the test. |
| Destination permissions | PASS | A directory created with a restrictive DACL denied file-creation access; publication failed closed without a final name. |
| Process termination before commit | PASS | Final name was absent; a complete flushed temporary file remained. |
| Process termination immediately after commit | PASS | Only the final name remained and its bytes and SHA-256 matched. |
| Final-name reparse-point collision | SKIPPED | Symlink creation was unavailable for this account. No passing runtime result is claimed. |
| Handle-relative rename candidate | UNAVAILABLE | `SetFileInformationByHandle(FileRenameInfoEx)` returned `The parameter is incorrect`; candidate left source unchanged. |
| Hard-link candidate | UNAVAILABLE in protected dir | `CreateHardLinkW` returned `Access is denied` in the protected directory; it succeeded in an ordinary temp directory. |

The process-termination tests use child processes exiting at injected boundaries. They do not simulate kernel failure, system crash, storage-controller failure, or power loss.

## Atomic visibility and crash durability

**Atomic visibility:** Demonstrated for the tested NTFS case. Staging uses a different temporary name. The final name is introduced only by the same-directory rename. Collision, concurrent-reader, injected failure, and process-exit tests found no partially written final package. This is evidence for the tested configuration, not a proof for all Windows filesystems or redirected/network paths.

**Crash durability:** Not demonstrated. `File.Sync`/`FlushFileBuffers` and `MOVEFILE_WRITE_THROUGH` were requested, but a successful process return does not establish survival through a real system crash or power loss. Directory metadata durability and storage-device cache behavior were not tested. The final recommendation must not claim crash durability.

## Windows-specific limits and residual risks

- The final rename still resolves full path strings after directory handles were verified. The protected directory handle and identity checks reduce risk, but the rename is not bound to that handle. An ancestor path substitution between verification and `MoveFileExW` remains untested and unresolved.
- The final-name symlink/reparse collision test could not run on this account. No behavior beyond the existing-name no-overwrite test is claimed for that case.
- Real disk exhaustion was not attempted; the error path used an injected partial writer and synthetic disk-full error.
- The pre-commit process-exit test leaves a random complete temporary file. Ordinary in-process errors attempt cleanup and surface cleanup errors. No startup scavenger was added: prefix/age alone cannot safely prove a temp is abandoned while another publisher may be active. Production recovery should use a uniquely owned per-run directory and remove it only after establishing exclusive ownership and verifying its identity/DACL.
- Only this Windows/NTFS environment was tested. FAT, ReFS, SMB/network shares, removable media, other Windows versions, Linux, and macOS remain unvalidated.
- There was no real disk-full, power-loss, or kernel-crash test. No network or challenge content was used or executed.

## Recommendation

For further Windows feasibility work, keep the output directory private and on the destination volume, stage and hash the complete file inside that same directory, then use the tested no-replace `MoveFileExW` call without copy flags. Treat any returned error or post-publication verification error as incomplete and ineligible for packaging. Require a controlled, stable parent path under the stated threat model; if concurrent ancestor/reparse substitution must be resisted, do not proceed to production until a handle-relative rename is made to work and tested on the supported Windows configuration.

Keep atomic visibility and crash durability as separate acceptance claims. The first is supported by these tests on this host; the second remains unproven. Existing reports were left unchanged.
