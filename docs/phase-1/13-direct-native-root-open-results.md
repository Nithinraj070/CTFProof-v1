# Direct native root-relative Windows open

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

Date: 2026-12-05. Tested environment: Windows/amd64 with bundled Go 1.27.4. The C: volume's filesystem type and Windows build number were not captured. All test content was synthetic.

## Verdict

**PASS — required controls were demonstrated under this tested configuration.** The direct prototype opened the trusted drive root and each directory component using `NtCreateFile` handles. It opened the final file relative to its held parent handle, applying `FILE_SHARE_READ` in that same final `NtCreateFile` call. The final handle was verified and used for reading and hashing. No fallback path exists.

This is a feasibility result, not production approval. It covers this one Windows/amd64 environment and local drive only.

## API contract analysis

Microsoft's user-mode `NtCreateFile` documentation supports the needed pieces:

- `OBJECT_ATTRIBUTES.RootDirectory` can be a directory handle returned by an earlier `NtCreateFile`; when supplied, `ObjectName` is relative to that handle.
- `ShareAccess` accepts `FILE_SHARE_READ`, `FILE_SHARE_WRITE`, and `FILE_SHARE_DELETE`; omitting write and delete sharing prevents conflicting later opens and rejects incompatible existing handles.
- `FILE_OPEN_REPARSE_POINT` opens a reparse point itself and bypasses normal reparse processing. This prototype opens one path component per call, checks the returned handle's attributes, and rejects any reparse point before using it as the next directory handle.
- The user-mode page says `OBJECT_ATTRIBUTES.Attributes` can be zero or `OBJ_CASE_INSENSITIVE`. The prototype uses only `OBJ_CASE_INSENSITIVE`; it does not rely on `OBJ_DONT_REPARSE`.

Before opening any root handle, the prototype calls `GetDriveTypeW` on the absolute drive root and allows only removable, fixed, CD-ROM, and RAM drive classifications. Unknown, no-root, and remote-drive classifications are rejected. Microsoft documents `GetDriveTypeW` as identifying these drive categories, including remote network drives. The trusted directory is then established from the NT volume root `\??\C:\`, opened by `NtCreateFile`. The prototype opens every component of the selected root relative to the previous directory handle and keeps those handles open until capture ends. The selected source name is validated and split into single components; it is never joined to an absolute path for the final open. UNC roots are rejected. This drive-type check is a classification gate, not proof of the underlying filesystem or a complete guarantee about every possible volume mapping.

## Architecture comparison

| Area | A. `os.Root.Open` + `ReOpenFile` | B. Direct `NtCreateFile` traversal |
|---|---|---|
| Published contract | `os.Root` has a documented root boundary and `ReOpenFile` documents share-mode reopening, but `ReOpenFile` describes its input as created by `CreateFile`; Go's current Windows `os.Root` handle originates from its internal `NtCreateFile` path. | The user-mode `NtCreateFile` page documents `RootDirectory`, relative object names, share access, and `FILE_OPEN_REPARSE_POINT`. |
| Containment | Experimentally preserved the file identity from a root-opened handle, but the input-handle documentation left a compatibility gap. | Each lookup is a single relative component under a handle returned by `NtCreateFile`; no source pathname is re-resolved. |
| Sharing | Applied in a second handle open; tested successfully on this host. | `FILE_SHARE_READ` is applied on the final file open itself. |
| Reparse handling | Relies on the Go root implementation and its internal Windows behavior. | Opens each component with `FILE_OPEN_REPARSE_POINT`, inspects it, and rejects reparse objects before continuing. |
| Races | Same-file identity was checked across the two opens; path substitution between them remained an API-contract concern. | Directory handles stay anchored during traversal; deterministic and stress substitutions used the original held directory object or failed closed. |
| Dependencies | Standard library plus direct `ReOpenFile` call. | `golang.org/x/sys/windows` publishes `NtCreateFile`, `OBJECT_ATTRIBUTES`, `NTUnicodeString`, and `IO_STATUS_BLOCK`. The experiment module did not already depend on that package, so this spike used a narrow local Windows-only binding and did not fetch or add a dependency. |
| Maintenance | Less custom native code, but the exact handle-origin combination needs a documented compatibility answer. | More native code and status/layout handling. Prefer the maintained `golang.org/x/sys/windows` binding for a production investigation rather than retaining the manual structures used by this spike. |
| Compatibility | Windows only; tested locally. | This experiment accepts local drive-letter roots only. UNC, SMB, other filesystems and other Windows releases were not tested. |

## Experimental implementation

New isolated files:

- direct_nt_windows.go (historical lab evidence)
- direct_nt_windows_test.go (historical lab evidence)

The native calls sit behind `callNtCreateFile`. Go build constraints restrict the prototype and tests to Windows. The local wrapper declares the `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, and `IO_STATUS_BLOCK` layouts, calls `NtCreateFile` and translates `NTSTATUS` through `RtlNtStatusToDosError`. The final handle requests read data, read attributes and synchronous I/O; its share access is `FILE_SHARE_READ` only. It requests `FILE_NON_DIRECTORY_FILE`, `FILE_OPEN_REPARSE_POINT`, and synchronous I/O.

Every intermediate and trusted-root component is opened as a directory with `FILE_OPEN_REPARSE_POINT`. The returned handle must be a disk directory without the reparse attribute before it is used as the next `RootDirectory`. The final handle must be a disk file without directory, device or reparse attributes. Volume serial and file index are checked before and after the read; link count is checked before and after capture. Data and SHA-256 are produced only from the final native handle.

The `golang.org/x/sys/windows` API is available as a maintained alternative to the manual wrapper. Its package documentation exposes the call and structure types needed here. No dependency or system-wide installation was added during the spike.

## Test matrix and results

| Scenario | Result |
|---|---|
| Normal relative file | Protected capture succeeded; SHA-256 matched; native file identity was nonzero and unchanged; final handle type was a disk file. |
| Absolute, drive, UNC, parent traversal and ADS-style source names | Rejected before reading. |
| Junction as first relative component, later component, and trusted-root component | All three rejected; no data or package eligibility returned. |
| Existing writer before final open | Final `NtCreateFile` failed with sharing violation; result was incomplete, with no read, no fallback and no package eligibility. |
| New write handle after protected open | Blocked by sharing violation. |
| Rename, delete and replacement during capture | All failed; original bytes were captured and hashed. Replacement attempt returned `Access is denied` on this host. |
| Existing hard-link alias writer | 48 of 48 writer attempts were blocked; all 48 observed linked sources were rejected before reading. |
| New hard link made while final handle was open | Link creation succeeded 16 of 16 times; writes through those aliases were blocked 16 of 16 times; link count verification rejected all 16 before reading. |
| Injected handle-verification uncertainty | Returned incomplete with no data or package eligibility. This is control-flow fault injection, not a simulated kernel metadata failure. |
| Missing file and unsupported UNC root | Failed closed with no content or package eligibility. |
| Deterministic junction substitution after opening a directory handle | Passed: the path entry was changed to an outside-target junction before opening the next component; the final relative open read only the inside file through the already held directory handle. |
| Concurrent junction replacement | 800 attempts; 77 successful replacements; 114 protected captures, 430 rejected results and 256 incomplete results; no outside sentinel content was returned. |

The junction stress test compares every successful result with the expected inside sentinel content. It is finite evidence and does not prove every possible schedule safe.

An early version of the verification fault-injection test closed a raw native handle before a Windows syscall; that caused a Go runtime exception. The test now injects uncertainty at the verification boundary without invalidating the operating-system handle. The final run below passed.

## Race results and security limitations

- Junction substitution after a directory handle was opened did not redirect the final open. The child open used the held directory handle, and the test read the inside sentinel.
- When the junction occupied a component before that component was opened, the prototype opened the reparse object itself, detected the reparse attribute and rejected it before reading source bytes.
- The final file share mode blocks tested new write, delete, rename and replacement opens. An existing writer causes an incomplete result.
- A hard link can still be created while a restrictive file handle is open. Writes through it were blocked. This experiment checks the link count both before and after reading, but a link could be created after the final count check; therefore a policy that promises “this file has exactly one name for the entire operation” is still unproven. Content mutation through the tested aliases remained blocked.
- Per-file restrictive opens do not create an atomic point-in-time snapshot of the whole directory tree. Files are opened over time. Any failed source open must make the overall validation incomplete.
- The test proves behavior for this local Windows configuration only. No SMB, ReFS, CsvFS, third-party filesystem, antivirus filter, other Windows release, Linux or macOS result is claimed.
- The root gate uses `GetDriveTypeW` to reject drives classified as remote, but no network trace was captured and the underlying C: filesystem type was not recorded. This experiment therefore makes no claim that `GetDriveTypeW` alone identifies every storage or filter configuration.
- The Windows build number and local drive filesystem type were not captured. Those configurations require separate testing.
- The local structure layouts and NT status conversion are explicit assumptions in the feasibility wrapper. Production work should use the maintained `golang.org/x/sys/windows` bindings, pin a reviewed version, and test its behavior rather than copying these layouts.

## Recommendation

The direct approach is the stronger candidate for a Windows backend: it uses a documented user-mode `NtCreateFile` contract, opens each path component relative to a previously obtained directory handle, rejects reparse objects before using them for traversal, and applies restrictive sharing in the final file open.

Keep this as a feasibility result. Before production use, replace the local native binding with a reviewed `golang.org/x/sys/windows` dependency, test the documented sequence on each supported filesystem and Windows release, and decide whether concurrent hard-link creation is acceptable when captured bytes are protected. Do not claim atomic whole-tree snapshot semantics.

## Validation and sources

Focused Windows run, with network access disabled and the bundled Go 1.27.4 toolchain:

```text
go test -v -run 'TestDirectNative' -count=1 -timeout=120s ./filesystem
```

Result: PASS, no skipped direct-native tests. `go vet ./filesystem`: PASS (exit 0). Raw evidence: focused output (historical lab evidence), test and vet exit codes (historical lab evidence).

Primary references accessed 2026-12-05:

- Microsoft [NtCreateFile user-mode documentation](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile)
- Microsoft [OBJECT_ATTRIBUTES](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_object_attributes)
- Microsoft [GetDriveTypeW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew)
- Go [os.Root](https://pkg.go.dev/os#Root)
- Go Windows [os.Root implementation](https://go.dev/src/os/root_windows.go)
- Go [`golang.org/x/sys/windows` API](https://pkg.go.dev/golang.org/x/sys/windows) and [`NtCreateFile` binding source](https://github.com/golang/sys/blob/master/windows/syscall_windows.go)
- Prior [ReOpenFile bridge report](12-root-relative-share-mode-results.md)
