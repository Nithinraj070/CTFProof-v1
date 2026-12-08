# Root-relative Windows file opening with restrictive sharing

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

Date: 2026-12-05. Environment: Windows/amd64, bundled Go 1.27.4. Experiments used synthetic files in the Phase 1 fixture tree or temporary directories. No production modules were changed.

## Final result

**PARTIAL — the combined containment and restrictive-sharing path worked in this tested Windows setup, but the API contract and some race cases remain unproven.** The prototype first opens a file through `os.Root`, then calls Windows `ReOpenFile` using that contained handle with read access and `FILE_SHARE_READ`. The second handle reported the same volume serial and file index as the first handle. All bytes read and hashed came from the second, restrictive handle.

The result is a feasibility prototype, not production approval.

## API and architecture investigation

### Go `os.Root`

Go documents `os.Root` as limiting operations to paths beneath a held directory tree. In the bundled Go 1.27.4 Windows source, `Root.Open` resolves names through the internal Windows `openat` implementation. That implementation uses `NtCreateFile` with a directory handle in `OBJECT_ATTRIBUTES.RootDirectory` and sets `OBJ_DONT_REPARSE` for root opens. This gives the prototype a path-resolution boundary without joining the root name to an untrusted relative path.

The `os.Root` API does not expose its native directory handle or a caller supplied Windows share mode. Importing Go's `internal/syscall/windows` package is disallowed by Go's internal-package rules and would couple a product to private runtime internals.

### Windows `CreateFileW` and `ReOpenFile`

`CreateFileW` accepts a path string and share flags but has no `RootDirectory` parameter. Constructing an absolute string from `root.Name()` and the challenge filename would not provide the required root-relative guarantee, so the prototype does not use that approach.

Microsoft documents `ReOpenFile` as reopening a file object with different access rights and sharing mode. The prototype passes the handle returned by `os.Root.Open` to `ReOpenFile`, requests `GENERIC_READ`, and allows only `FILE_SHARE_READ`. It does not pass a path a second time. Tests on this machine show that `ReOpenFile` accepts the handle produced by Go's root-relative Windows open and that both handles report the same volume serial and file index.

There is a documentation caveat: Microsoft's `ReOpenFile` page says the original object must have been created by `CreateFile`. Go's current Windows `os.Root.Open` implementation uses `NtCreateFile` internally. This prototype's successful call is empirical evidence for the tested Go and Windows setup; the cited API pages do not explicitly promise this pairing across supported filesystems and Windows versions. That is one reason for the PARTIAL result.

### Direct `NtCreateFile` alternative

Microsoft documents user-mode `NtCreateFile` with a relative object name under `OBJECT_ATTRIBUTES.RootDirectory`, along with a `ShareAccess` parameter. A custom implementation could obtain and hold its own native root directory handle and open each source in one root-relative call with restrictive sharing.

That option avoids the two-open bridge, but requires maintaining native structures, UTF-16 name handling, NT status conversion, per-component traversal, reparse rejection, handle lifecycle and identity checks. Go's equivalent routines are in an internal package, not a supported application API. Duplicating those internals would need a focused Windows security review and pinned compatibility tests. This experiment did not implement that alternative.

## Prototype behavior

New isolated files:

- rooted_share_windows.go (historical lab evidence)
- rooted_share_windows_test.go (historical lab evidence)

The capture sequence is:

1. Validate the relative name and size limit. Absolute, drive, UNC, parent-traversal, alternate-stream and non-portable names are rejected.
2. Call `root.Open(name)`. This is the only pathname resolution for the source; the root-relative handle is retained as a bootstrap handle and no source bytes are read from it.
3. Check the bootstrap handle's regular-file type and native identity.
4. Call `ReOpenFile` on that handle with read access and `FILE_SHARE_READ` only. If this fails, return an incomplete result. Do not read from the bootstrap handle or fall back to an ordinary path open.
5. Check the new handle's type and native identity against the bootstrap handle. Check the hard-link count before reading.
6. Seek and read from the restrictive handle, enforce the byte limit, then hash those captured bytes. Only this successful path marks the experiment result package eligible.

The result distinguishes rejected names, incomplete opens/protection/verification/reads and successful protected capture. A failure has no returned content and cannot be package eligible. The `UnrestrictedFallback` field remains false; no fallback path exists.

## Test matrix and results

| Scenario | Actual result | Classification |
|---|---|---|
| Normal file inside trusted root | Captured bytes and SHA-256 matched; volume and file index matched across handles; final handle was regular | Protected and captured |
| Absolute, drive, UNC, traversal and ADS-style names | Rejected before a source read | Rejected |
| Static junction targeting outside root | Go root open failed; no bytes or package eligibility returned | Incomplete, fail closed; the OS error was not classified specifically as a reparse error |
| Junction substitution after bootstrap open | The deterministic fixture rename returned `Access is denied`, so this exact schedule was skipped | Unsupported in this fixture/handle configuration |
| Junction replacement concurrent with captures | 1,200 capture attempts; 266 successful fixture replacements; 183 protected captures; 1,017 incomplete results; 0 rejected results; no outside sentinel returned | Finite race evidence only |
| Existing hard-link alias with attempted writer | 64 of 64 concurrent writer attempts were sharing violations; all 64 linked sources were rejected before read | Protected handle, then rejected by link-count policy |
| New hard link created while the restrictive handle was open | Creation succeeded 16 of 16 times; writes through each new alias were blocked 16 of 16 times; each observed multi-link capture was rejected | Sharing does not prevent link creation |
| Writer open before protective open | Protective `ReOpenFile` failed with a classified sharing violation; zero content was read; no fallback occurred; package eligibility stayed false | Incomplete |
| Write, rename, delete and replacement during capture | Across 64 rounds, all 64 writes, renames, deletes and replacement renames were blocked; captured bytes stayed unchanged | Protected and captured |
| Injected handle-verification failure | Closed protected handle caused verification failure; no read and no package eligibility | Incomplete |
| Read-only peer | A second restrictive read handle succeeded | Supported in this test |
| Missing file | No bytes or package eligibility returned | Incomplete |

The junction-race test used the known outside-target fixture junction and verified that every successful result contained only the expected inside sentinel bytes. The test checks returned content; it does not prove that no possible schedule can escape.

## Race results and limitations

The 1,200-iteration junction stress test and repeated file operation tests are evidence for this Windows setup, not proof that all races are impossible. The deterministic after-bootstrap junction rename could not run because the fixture directory rename was denied while the root-relative handle was open. The concurrent stress did achieve 266 successful swaps, with all successful captures returning inside content and all remaining attempts incomplete.

Windows allowed a new hard link to be created while the restrictive handle was open. Writes through the alias were denied. The prototype checks the link count after acquiring the restrictive handle and rejects observed multi-link files, but this share mode cannot prevent a link from being added after that check. If CTFProof keeps a rule that every hard-linked file must be rejected, this experiment does not prove that rule against a concurrent link creator. The content remains protected from the tested writes, but the link-count policy needs a separate decision and test.

The static outside-target junction returned an incomplete open result rather than a specific “reparse rejected” status. The result is fail-closed, but error classification could be improved without weakening root enforcement.

## Compatibility and remaining risks

- Verified only on this Windows/amd64 host with Go 1.27.4 and the bundled toolchain. The volume's filesystem type and Windows build number were not available in the captured test record.
- No Linux or macOS compatibility claim. The implementation is Windows-only.
- No SMB, ReFS, CsvFS, third-party filesystem, antivirus/filter driver, mapped-writer, or other Windows-version tests were run.
- File identity uses the Windows volume serial and file index returned by `GetFileInformationByHandle`. Filesystems that do not provide reliable identifiers must fail closed; that behavior is not tested here.
- `ReOpenFile` documentation's stated input-handle requirement does not explicitly cover the `NtCreateFile` handle used by the current Go `os.Root` implementation. The empirical pass needs confirmation against supported Windows/filesystem combinations before product use.
- This gives per-file stability after restrictive open, not an atomic point-in-time snapshot of the complete challenge tree. A writer conflict on any selected file must keep the full scan incomplete.
- Hard-link creation remains possible while a file is open. Share mode blocks tested data writes, not link creation.
- No elevated privilege, account setting, service, Docker, network access, or challenge execution was used.

## Recommendation

Keep the experiment and investigate the ReOpenFile bridge further, but do not yet adopt it as a production security contract. It is the smallest route that combined `os.Root` containment and restrictive sharing in this test, and it passed the adversarial cases that ran. Before production, obtain a documented compatibility answer for passing Go's `NtCreateFile`-originated handle to `ReOpenFile`, test supported Windows filesystems, decide how concurrent new hard links affect policy, and resolve the skipped deterministic reparse substitution case.

If that documented compatibility cannot be established, prototype a dedicated Windows root-handle layer that uses root-relative `NtCreateFile` with restrictive `ShareAccess` in the same open. That design must receive focused review because it duplicates lower-level path and reparse handling.

## Validation and evidence

Focused command, run with network access disabled and the bundled Go 1.27.4 toolchain:

```text
go test -v -run 'TestRooted' -count=1 -timeout=90s ./filesystem
```

Result: PASS; one deterministic junction-substitution test was explicitly skipped after `Access is denied`. `go vet ./filesystem`: PASS (exit 0). Raw outputs: focused test log (historical lab evidence) and exit codes (historical lab evidence).

Primary API references accessed 2026-12-05:

- Microsoft [ReOpenFile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile)
- Microsoft [NtCreateFile for user mode](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile)
- Microsoft [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
- Go [`os.Root`](https://pkg.go.dev/os#Root)
- Go Windows [`os.Root` implementation](https://go.dev/src/os/root_windows.go)
- Go Windows [`openat` implementation](https://go.dev/src/internal/syscall/windows/at_windows.go)
