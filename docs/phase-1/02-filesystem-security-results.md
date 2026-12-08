# Filesystem security results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.
Date: 2026-12-05. Verified environment: Go 1.27.4, Windows/amd64. No Linux/macOS security compatibility claim.

## Controls exercised
The reader validates names, checks each component with Root.Lstat, opens with Root.Open, verifies a regular-file handle, rejects multiple hard links/reparse attributes using Win32 metadata and reads at most limit+1 bytes. Errors are generic and do not echo supplied content. Root provides the containment boundary; pre-open component checks alone are insufficient.

| Scenario | Actual result | Limitation |
|---|---|---|
| Absolute, parent, drive-relative/absolute, UNC, ADS paths | Rejected by portable path policy | No UNC connection attempted |
| Duplicate/case collision, file-directory prefix conflict | Rejected | ASCII case folding only |
| Composed/decomposed Unicode names | Both rejected | Conservative ASCII-only profile, not normalisation support |
| Reserved device names, controls, trailing dot/space | Rejected | Compatibility restrictions may reject legitimate names |
| Hard link | Native link-count check rejected fixture | Same-volume synthetic link only |
| Junction/reparse point | Static fixture rejected; direct Root open could not escape | Other reparse tags not tested |
| ADS | Hidden stream created; explicit stream path rejected; base read succeeded | No ADS enumeration; selected base-stream scope only |
| Junction swap stress | 298 swaps; 33 accepted inside reads, 967 rejections; no outside bytes | One finite schedule, not a proof |
| File size changed before/during capture | Rejected | Does not prove all concurrent changes detected |
| Equal-size rewrite with restored mtime | Accepted, deliberately reproduced | Metadata is not a stability guarantee |
| Symlink | SKIPPED: Windows privilege unavailable | No symlink safety result |
| Rename open directory | SKIPPED: Windows sharing violation | No anchored-rename result |
| Directory as file | Rejected | Named pipes/devices not created on host |

The sibling outside sentinel remains inside the experiment fixtures; no unrelated host file was read. Sandbox blocked link creation initially; the approved unsandboxed fixture run established hard-link and junction behaviour. No privilege/account settings were changed.

## Unresolved boundaries
Internal link substitution between Lstat and Open can evade the intended “reject every link” policy even where Root still contains access. Hard links added after the link-count check and ancestor mount/reparse subtleties remain unresolved. A file may have multiple names outside a root without path traversal. Mount-boundary and malicious local-administrator scenarios were researched, not mounted or exercised. Reject unsupported special files and avoid opening them before a safe type decision in any portable design.

Recommendation: retain Go and Root, but scope near-term work to owner-controlled quiescent local directories. Production support for hostile concurrent trees needs a reviewed Windows open strategy and platform-specific tests. Do not advertise this prototype as a secure general repository walker.

Evidence: tests (historical lab evidence), test matrix (historical lab evidence). Source-backed context: [Root documentation](https://pkg.go.dev/os#Root), [Windows implementation](https://go.dev/src/os/root_windows.go), [containment limitations](https://go.dev/blog/osroot), accessed 2026-12-05.
