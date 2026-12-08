# Windows private storage results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

Date: 2026-12-05  
Verdict: **PARTIAL**

The core feasibility gate passed on the tested Windows/amd64 setup: the directory received a restrictive protected DACL during creation, handle-based inspection confirmed the directory and child-file ACLs, and the tested failure and cleanup paths returned errors without exposing a writable file. The overall result remains partial because this run could not test access denial from a second user or create a reparse-point fixture. This is feasibility evidence, not production approval.

## Scope and test configuration

The isolated Windows experiment is in private_storage_windows.go (historical lab evidence) with focused tests in private_storage_windows_test.go (historical lab evidence). Raw results are in private-storage-results (historical lab evidence).

Tests ran on Windows/amd64 with bundled Go 1.27.4. Fixtures were synthetic and remained under the experiment's result directory. No challenge content, account, system-wide permission, module dependency or earlier report was changed. The filesystem type and Windows build number were not collected.

## API and binding investigation

Windows supports passing a security descriptor to CreateDirectory and CreateFile through SECURITY_ATTRIBUTES. If the security attributes are null, the new object's default ACL is inherited from its parent. The experiment therefore supplies its DACL to CreateDirectoryW at creation time; it does not create a default-permission directory and repair it afterward. Microsoft's [file security documentation](https://learn.microsoft.com/windows/win32/fileio/file-security-and-access-rights) and [DACL creation example](https://learn.microsoft.com/en-us/windows/win32/secbp/creating-a-dacl) describe this API path.

The fixed SDDL template is:

    O:<CURRENT_USER_SID>D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<CURRENT_USER_SID>)

D:P protects the directory DACL from parent inheritance. Its only allow ACEs give full control to SYSTEM, Administrators and the current user SID. There are no Everyone, Users, Authenticated Users, deny, callback, object-specific or unknown ACEs. The OICI flags let these ACEs inherit to child files. The SDDL is converted with ConvertStringSecurityDescriptorToSecurityDescriptorW; the returned local allocation is freed with LocalFree, as documented by Microsoft ([SDDL conversion API](https://learn.microsoft.com/en-us/windows/win32/api/sddl/nf-sddl-convertstringsecuritydescriptortosecuritydescriptorw)).

The experiment uses Go's Windows syscall types for token/SID, SECURITY_ATTRIBUTES, file handles and file identity. It calls documented Advapi32/Kernel32 functions for SDDL conversion, GetSecurityInfo, ACL inspection and handle disposition. The two local structure definitions mirror documented ACL_SIZE_INFORMATION and FILE_DISPOSITION_INFO layouts; no undocumented NT structure layout is copied. GetSecurityInfo requires READ_CONTROL and returns a descriptor that must be released with LocalFree; see Microsoft's [handle-based security API](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo). The DACL-protected control bit is checked using the documented SE_DACL_PROTECTED flag ([security descriptor control](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/security-descriptor-control)).

The maintained [golang.org/x/sys/windows package](https://pkg.go.dev/golang.org/x/sys/windows) is the preferred production binding. Its security helpers and constants were reviewed in the copy vendored inside the bundled Go toolchain, but that copy is not a project module dependency and was not used by this experiment. Network access was not needed, so no dependency was added. The prototype uses a small set of direct Win32 calls to keep the experiment self-contained; production should pin and use the maintained module rather than grow these wrappers.

## Creation, verification and cleanup design

1. The code builds the security descriptor from a fixed template and current process token SID. Repository data cannot supply or edit the SDDL.
2. CreateDirectoryW receives the descriptor as part of the creation call. Name collisions and other API errors stop the operation; there is no fallback creation path.
3. The new directory is opened with FILE_FLAG_OPEN_REPARSE_POINT and FILE_FLAG_BACKUP_SEMANTICS. The code rejects reparse-point and non-directory attributes. A handle without delete-sharing pins the path while the rooted Go directory is opened. Their volume/file identities are compared before returning storage.
4. GetSecurityInfo reads the actual owner and DACL from the directory handle. The checker requires the exact protected DACL, three expected trustees, full-control masks and no extra ACEs. It also checks the DACL control bit and ACE count.
5. Snapshot and packaging temporary files use os.Root.OpenFile with create-exclusive semantics. The file handle's owner and complete DACL are checked before CreateFile returns it; callers cannot write sensitive bytes through this API until verification succeeds. All three ACEs must be inherited (ID), with no extra ACEs. The OS mode argument is not treated as the Windows security control.
6. Cleanup removes only tracked child names. It closes the root and pinned handle, reopens the directory with delete access, compares its file identity to the checked identity, verifies its DACL again and marks that handle for deletion. Microsoft documents the required DELETE access and FILE_DISPOSITION_INFO contract for [handle-based deletion](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle) ([structure](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_disposition_info)). A path or permission mismatch returns an error instead of deleting a different object.

The first focused run found a Windows sharing-mode conflict: a verification handle with delete access prevented Go's os.OpenRoot from opening the directory. The experiment was changed to pin the directory with a non-delete handle, then compare identities. Focused tests and go vet passed after that change.

## Adversarial tests and results

| Test | Result |
|---|---|
| Protected directory/file SDDL acceptance and broad or malformed variants | Passed 12 cases total: valid directory, valid inherited file, unexpected file inheritance flags, Everyone, Users, Authenticated Users, wrong owner, missing user ACE, unexpected write mask, unprotected DACL, inherited directory ACE and deny ACE. |
| Broad parent inheritance | Passed. A test-only temporary parent was assigned an Everyone full-control DACL. The new directory read back with only the intended protected DACL. |
| Owner and child-file ACLs | Passed. The actual directory DACL control string read back as P; snapshot and package-temp files read back with no DACL control flags and only the expected inherited ACEs. The current SID itself was not written to logs. |
| Snapshot and packaging temporary output | Passed. Both child files were created exclusively, checked before write/use, and removed by cleanup. |
| Existing directory and child-file collisions | Passed. The existing object was not opened as private storage or overwritten. A path outside the requested parent was rejected before creation. |
| Cleanup behavior | Passed. Tracked files and their directory were removed. An untracked synthetic entry caused cleanup to return an error and remained present; cleanup did not recursively remove unknown content. |
| Invalid SDDL and invalid handle inspection | Passed. Both returned errors. |
| Symlink/reparse child collision | Skipped. Windows denied symlink creation for this account, so this run did not inject a reparse child. |
| Independent-user access denial | Not run. No separate unprivileged identity was available for this test, and no account was created or changed. |

The test log records only ACL control flags and test outcomes; it does not retain SDDL containing the local SID. Results and exit codes are in focused-tests.txt (historical lab evidence), go-vet.txt (historical lab evidence) and check-exits.txt (historical lab evidence).

## Fail-closed behavior

Input path validation, SDDL conversion, directory creation, handle opening, attribute checks, identity comparison, owner/DACL inspection, child-file creation and child-file inspection all return errors on failure. No file handle is returned for writing until its actual ACL has passed inspection. Existing-name collisions are not retried as opens. There is no alternate ACL profile.

If safe cleanup cannot prove it is deleting the originally verified directory, cleanup returns an error and leaves the directory for owner review. If directory inspection fails before its identity and ACL are trusted, the experiment does not delete an object by path; an empty directory may remain, but no sensitive bytes have been written. Cleanup failure can therefore leave temporary material behind and must be surfaced by a caller.

## Limitations and production recommendation

- DACL inspection is not the same as an observed access denial. No second unprivileged Windows identity was tested.
- The symlink fixture was unavailable, so reparse interference was not exercised by this subtask. Repeat that test under a symlink-capable test configuration before relying on the reparse claim.
- A create-time ACL-application failure was not fault-injected. Invalid SDDL conversion and a CreateDirectoryW collision were tested; both fail without a fallback. No post-create ACL update is present.
- This profile protects data from other SIDs, not from another process running as the same user. The permitted owner has full control, and a same-user process can read or change the DACL. GetSecurityInfo documentation also notes that concurrent security-descriptor changes can race inspection.
- Cleanup is intentionally conservative: unknown children are not recursively deleted. A failure may leave an empty or partially cleaned private directory for later handling.
- The experiment is Windows-only. It does not establish behavior on Linux or macOS, on network filesystems, or on other Windows filesystems. Filesystem type and Windows OS build were not collected.

For production, use a pinned golang.org/x/sys/windows binding, keep the DACL template trusted and fixed, apply it in the directory creation call, root all child operations at the verified directory, verify each child handle before writing, and treat any ACL/identity/cleanup uncertainty as failure. Use the same mechanism for snapshot files and packaging temporary outputs. A separate storage owner/process identity would be needed if protection between processes running as the same Windows user is required. Obtain owner review before using this experiment as a production design.
