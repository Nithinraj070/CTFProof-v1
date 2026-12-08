# Resource budget results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.
Date: 2026-12-05. All values remain proposals unless identified as probe implementation limits.

| Phase 0 value | Evidence / problem | Proposed next default |
|---|---|---|
| Manifest 1 MiB | Preparse byte check works; parser allocation amplifies input | 64 KiB until further hostile-parser work |
| 10,000 files/members | Name list cap and pre-reader count tested at scaled boundaries | 1,000 for first pilot; retain configurable reviewed upper cap |
| 100 MiB file | Bounded reads work; full-capacity benchmark not performed | 16 MiB initial in-memory profile |
| 1 GiB total | Copies and ZIP buffers amplify resident memory | 64 MiB snapshot content initially |
| Depth 32 | v3 checks only after AST allocation | Retain target; enforce during parsing or supervised worker |
| Ratio 100:1 | Tested high-ratio rejection using actual output | Retain; ratio is one control, not standalone bomb defence |
| Operation 60 seconds | Harness timeout exists | Retain target; core cancellation/OS deadline unresolved |

These recommendations may reject legitimate large forensic images, memory dumps and PCAP handouts. No representative author corpus was measured. The pilot should record exclusions and users' reviewed needs rather than silently increase caps.

## Accounting layers
Snapshot total counts captured source bytes across files. ZIP inspection total counts compressed input plus decompressed content across members of that archive. The probe does not implement a global end-to-end counter shared across multiple archives, snapshot copies, reports and package buffers. Therefore “all limits cumulative” is not yet fully achieved.

Limit+1 detection adds at most one extra read at a failing boundary before incomplete. Caller-supplied byte slices and metadata arrays can already be allocated before checks. Memory ceilings must include source buffers, AST, hashes, slice copies, decompressor workspace, output and metadata, not just file lengths.

## Measurements and enforcement
Recorded wide YAML input around 40 KB allocated about 4.6 MB (v3/v4) or 23.6 MB (goccy). These are TotalAlloc deltas, not peak memory. No worst-case RSS measurement or OS memory-limit test was performed. Windows inherited ACLs prevent treating temporary directories as private.

Go test -timeout=60s supervises test execution; it does not make individual prototype calls cancellation-safe. A blocked filesystem read or parser cannot be reliably interrupted merely by checking a context after it returns. A worker deadline/job-object or platform-specific I/O design needs a focused follow-up. Go's soft memory limit is not an adversarial hard boundary.

## Decision
Reduced in-memory budgets are credible for further controlled experiments. Fully hostile input under a hard wall-clock/RSS contract remains unresolved and blocks production approval. Do not interpret passing small fixtures as validation at 1 GiB scale.

Evidence: test events (historical lab evidence), source limits (historical lab evidence), [Go runtime memory-limit semantics](https://pkg.go.dev/runtime/debug#SetMemoryLimit), source accessed 2026-12-05.
