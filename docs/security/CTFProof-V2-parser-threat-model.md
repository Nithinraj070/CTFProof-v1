# CTFProof V2 parser threat model

Stage 0 assessment checked 2026-12-09 on the Windows Desktop baseline. The current workers use Job Objects and bounded pipes. Job Objects provide process controls and resource management. V1 does not establish the V2 worker filesystem and network confinement requirement. [Windows Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)

## Trust boundary

Trust the operating system, the versioned CTFProof binaries and their build provenance, the parent-owned plan and the owner's explicit policy. Treat challenge bytes, names, structures, parser output, worker counters and subprocess state as hostile. Owner policy is confidential even when supplied intentionally. Matching content, filenames, provider values, policy reasons and source snippets can all contain secrets. Synthetic inputs are used for development verification.

| Threat | Required behavior and evidence |
| --- | --- |
| Source replacement or reparse traversal | Use the existing verified root and immutable capture. Check identity and observable metadata at the capture boundary. Reuse captured bytes throughout. Include deletion, replacement and changed-inventory regressions. |
| Ambiguous layout or container member aliases | Reject invalid ranges, overlapping or conflicting structures, unsupported features and filename ambiguities. Derive identity from verified parent/source IDs and canonical member ordinals. |
| Resource exhaustion | Bound input and allocations before constructing parser objects. Use parent-issued input/output, item, recursion, finding, process and wall-clock budgets. Check overflow and avoid trusting declared expanded sizes. Prove limit behavior with controlled benign stress fixtures. |
| Worker compromise or response corruption | Threat model assumes a worker can emit arbitrary bytes. Require OS isolation before complex formats. Validate request binding, strict schemas, authorized IDs, handler identity, allowed locations, ordered results, bounded counts, exact consumption where observable, and successful process exit. A valid-looking frame cannot attest that compromised code inspected honestly. |
| External input or active content | The worker receives captured bytes on inherited transport handles, with no repository path, credentials, update agents, plugins, delegated services or shell. Prove unavailable network, source access, unintended writes and child creation using trusted capability probes. Treat startup, configuration or isolation failure as incomplete. |
| Exposure through logs, paths or rendering | Workers emit only fixed codes, validated numerics and bounded identifiers. Parent owns safe display mapping and redacts or replaces unsafe segments. Discard raw stderr. Use no path or raw payload interpolation in errors. Test every output channel with benign canaries. |
| False clean or cross-scope approval | Per-profile coverage must exactly reconcile roots, children and promised surfaces. Failure, unknown work, cancellation or budget saturation blocks eligibility. An owner acknowledgement cannot cause a missing surface to become inspected. |

## Windows isolation gate

Evaluate a private AppContainer or LPAC token with zero network capabilities and tight file ACLs. Use an inherited-handle allowlist containing only the intended pipes and verified process controls. Design for a worker executable and first-party dependency paths without loading challenge-selected libraries. Constrain process count and Job Object membership before releasing input, and avoid runaway workers when cancellation or a parent crash occurs. Prefer an attribute-based launch or suspended creation with verified assignment where supported. Verify token identity and job attachment in the parent before sending bytes. Existing Windows bindings and supported versions require inspection before implementation. [Microsoft AppContainer implementation](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer) · [Process thread attribute API](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)

Verify each security claim on supported Windows AMD64 versions. Tests must confirm that workers cannot open a synthetic parent-owned file, write to unintended paths, start a child, access loopback or external endpoints, or receive unintended handles. Verify startup, valid pipe round trip, malformed response, nonzero exit, crash, timeout, cancellation, budgets and rapid cleanup. Use controlled local test probes, never real secrets or targets. Some baseline OS resources remain accessible even in an application sandbox. Document actual residual access. Until these tests pass, an isolation model is a design. Protocol tests with a simulated transport do not validate Windows containment.

## Windows feasibility evidence

On Windows 11 26H2 x64, build 26300.10075, a synthetic worker probe derived a SID for an unregistered disposable profile. Process creation then returned ERROR_FILE_NOT_FOUND. A second, owner-approved probe created a temporary profile with zero network capabilities and added read/execute permission only to its purpose-built executable. The same-user synthetic-file control succeeded. The restricted launch returned ERROR_INVALID_ENVIRONMENT before the child started. Pipe access, file denial, child limits and network denial were therefore untested.

Windows reported success deleting the profile. Independent ACL inspection found no remaining AppContainer ACE on the test executable. Exact restoration remained unverified because the DACL inheritance control flag differed. The probe stopped and the worker activation gate stayed closed. A verified launcher must show successful startup, access denials, clean exit, bounded lifetime and verifiable cleanup before it can run complex parsers. No published profile relies on this experiment.

## Residual limitations

The snapshot is per-file, and preview metadata comparisons need not detect a same-size mutation with restored metadata. The packaged executable trust and operating-system integrity are prerequisites. Job Objects alone do not provide network or filesystem confinement. Reader caps and committed worker memory limits alone cannot establish total peak resident memory. Unknown encodings and uninspected surfaces can hide content. No detector can establish a credential's operational status offline.
