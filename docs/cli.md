# CTFProof CLI — Phase 2.3 content exposure

## Build

Use the repository's Go 1.27 compatible toolchain and checked-in vendor tree:

```powershell
New-Item -ItemType Directory -Force bin | Out-Null
go build -mod=vendor -o bin\ctfproof.exe .\cmd\ctfproof
```

No dependency downloads are needed for this build.

## Validate a challenge directory

```powershell
.\bin\ctfproof.exe validate --policy C:\owner\release-policy.yml C:\path\to\challenge
```

The owner supplies a `ctfproof.exposure/v1` policy file outside the challenge directory. See the [policy schema and supported text profile](phase-2.3-content-exposure-policy.md). The validator rejects missing or invalid policies and paths through symbolic links or reparse points. It checks that every captured file has an exact player-facing or author-only disposition.

The profile requires one root `challenge.yml` or `challenge.yaml` with a non-empty `name` and checks its YAML structure separately from exposure. Workers scan supported player-facing root text and ZIP members for declared flags, flag formats, credential patterns, private keys, and suspicious paths. Findings contain a rule ID, severity, sanitized relative path, 1-based line and Unicode-scalar column, and fixed `[REDACTED]` evidence. ZIP member findings use a fixed `[REDACTED]` member location because the parent cannot independently verify policy-dependent masks. Path warnings use line 1, column 1. Author-only files are excluded from exposure scanning. Unsupported selected content, invalid UTF-8, NUL bytes, and exhausted limits make coverage incomplete.

The command prints one JSON result for a valid invocation. Exit `0` means coverage completed with zero blockers; warnings may remain. Exit `1` means coverage completed and found at least one blocker. Exit `2` means invocation failed or coverage was incomplete. `coverage_complete` mirrors `coverage.complete`. `release_eligible` is a separate gate: it requires complete coverage, verified snapshot/policy/scope/rule-set bindings, the complete ten-rule V1 detector set, at least one explicitly declared owner flag, and zero blockers. A complete scan with a blocker remains coverage-complete but is ineligible. Empty `declared_flags` is never eligible. Exceptions report a redacted reason and used or unused status; they acknowledge findings without changing findings, severity, coverage, or eligibility. A member finding uses an exception only if its rule and exact containing archive match.

The JSON schema is `ctfproof.validation-report/v1` and includes tool, policy and rule-set versions; binding verification flags; blocker and warning counts; fixed resource limits; actual snapshot, source, text and archive byte counters; root source terminal dispositions; archive counts; member terminal dispositions; findings; exceptions; and fixed eligibility reason codes. Root sources distinguish `scanned`, `excluded`, `unsupported`, `failed`, and `incomplete`. A selected ZIP is one root source and has a separate container result. Each validated ZIP member has a separate disposition record with a fixed `[REDACTED]` member location. If a failed or skipped archive has no trustworthy member inventory, `uninspected_archives` records that gap; it is not counted as clean coverage. The `sources` list includes only the exact policy-bound captured snapshot and does not imply that every path in the challenge directory was scanned.

An eligible validation capability carries both the full captured-snapshot binding and the exact owner-policy scope. Its package snapshot accessor returns a newly verified immutable snapshot containing only parent-resolved IDs for `player_paths`; `author_only_paths` and any unlisted content are not exposed through the packaging seam. This is only a read-only input boundary. A package writer and publication implementation are not part of this release.

ZIP inspection accepts only single-disk classic ZIP archives with `ZIP_STORED` or `ZIP_DEFLATE` members, printable-ASCII safe unique paths, matching local and central records, and valid CRC and actual decompressed sizes. It rejects ZIP64, encryption, unsupported compression, extra fields, comments, preambles, trailing bytes, explicit directory entries and DOS directory/volume/device/reparse attributes, links, conflicting paths, Windows device names and ambiguous layouts. It rejects members with a `.zip` name or a leading ZIP signature; it does not recursively inspect nested archive formats. It does not extract members to disk or execute them. The `archives` JSON field lists each relative archive filename, status, fixed failure code and reason when applicable, and byte/member counters. Coverage counters distinguish discovered, attempted and validated archives and include measured ZIP-worker CPU time. After the first archive failure, later archives are marked `not_inspected` and no more ZIP workers are started.

The ZIP worker scans member text after size, stream, checksum, and nested ZIP checks. It returns only bounded numeric findings, redaction masks, and validated counters; it never returns raw member contents. The parent resolves member IDs from bounded ZIP directory metadata in the captured archive. A structural success can coexist with incomplete exposure coverage when a member is unsupported or the text budget runs out.

The trusted profile caps the tree at 1,000 total entries (with separate 1,000-file and 1,000-directory caps), individual files at 16 MiB, total captured input at 64 MiB, inspected text at 16 MiB, path depth at 32 components, path length at 240 UTF-8 bytes, and the operation at 60 seconds. A manifest and owner policy are limited to 64 KiB; YAML is limited to depth 32 and 10,000 nodes, with zero aliases and anchors. ZIP limits are 16 MiB per archive, 16 archives per release, 64 MiB of archive input, 1,000 members across the release, 16 MiB decompressed per member, 64 MiB decompressed across the release, and 100:1 per-member and aggregate expansion ratios. The central directory is limited to 1 MiB and ZIP decompression uses a fixed 32 KiB buffer. The manifest/exposure worker has a 128 MiB Windows Job Object memory cap and its own 60-second process CPU limit. ZIP workers have a 256 MiB per-process cap; the parent measures their user CPU time and lowers each sequential worker's Job Object ceiling against the shared 60-second ZIP-worker CPU budget. Windows checks process user-time limits periodically, so measured CPU can exceed the configured ceiling before termination; a worker that pushes the cumulative measured value past 60 seconds fails coverage. The parent also applies the shared 60-second release wall-clock deadline. The parent application itself does not have a hard process-wide memory cap, and synchronous filesystem and process-launch calls cannot always be interrupted while the operating system call is in progress.

## Current security boundary

- The validator uses the selected direct-native Windows root-relative capture path through maintained `golang.org/x/sys/windows` bindings. Source bytes are read and hashed from the same verified handle, then copied into an immutable in-memory snapshot.
- Inventory metadata does not decide source byte counts. The captured bytes are authoritative for later checks. Same-size replacements before capture are therefore accepted as the candidate's captured version; deletion, access failure, reparse points, and budget overruns fail closed.
- File identity and link count are checked before and after capture. A concurrent hard-link change after the final check remains unproven; the direct-native hard-link tests could not run under the current account.
- Manifest and ZIP parsers run in trusted child processes with fixed bounded protocols, Windows Job Object memory/CPU limits, and the parent release deadline. Workers receive captured bytes only and do not open challenge paths or execute challenge content. ZIP results are checked by the parent against the remaining release budgets before coverage can complete.
- The worker inherits the current user token. The core has no network client, but OS-level network denial and a restricted token are not implemented.
- The root exposure worker parses policy and scans selected text under the manifest worker's 128 MiB Job Object profile. The parent also parses the size/depth-bounded owner policy to independently derive root path masks and rejects any differing worker mask before creating report locations. That parent-side policy parse is not covered by the child Job Object. Each ZIP worker checks the same policy digest. The parent validates binary responses and resolves locations from source and member IDs. The 16 MiB text allowance and the 4,096 finding limit are shared across root text and all ZIPs. Exceeding either limit reports incomplete coverage.
- This does not create an atomic snapshot of the whole directory. Added files after a directory has been enumerated may not appear in the captured candidate list.
- Parent-process memory/CPU and blocking filesystem calls do not have hard process limits.
- Token matches identify supported credential shapes. Pattern coverage is finite, and file or member paths alone yield warnings. A positive warning-only result may be release-eligible when the declared scope is complete, declared flags are non-empty, bindings verify, and there are no blockers.

The production API supports only the tested Windows path in this slice. Other operating systems return an explicit unsupported-platform result.

## Development checks

```powershell
go test -mod=vendor ./cmd/... ./internal/...
go vet -mod=vendor ./cmd/... ./internal/...
```

The earlier Phase 1 reports remain feasibility evidence and are unchanged by this implementation.
