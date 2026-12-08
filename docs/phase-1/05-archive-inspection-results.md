# Archive inspection results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.
Date: 2026-12-05.

## Profile and verified tests
The probe accepts bounded byte slices and inspects one ZIP layer without extraction. It first checks EOCD location, end-record disk markers, count and central-directory shape/size before zip.NewReader creates member objects. A 1 MiB central-directory cap limits metadata processed by this preflight. Supported compression methods are STORED and DEFLATE.

Tests accepted ordinary small archives and rejected traversal/absolute/drive paths, duplicate/case names, non-ASCII names, symlink/special entries, encrypted central flags, unsupported methods, malformed central directory, false declared sizes, excessive member count, per-member/cumulative bytes, high ratio and recognised nested ZIPs.

Actual output bytes are read through a limit, charged cumulatively alongside compressed archive input, checked for errors and compared with declared sizes. Declared sizes help early rejection but never replace actual-byte accounting. Limit+1 reads permit detection and can consume one detection byte beyond the configured allowance before rejection. This must be included in a future strict budget specification.

The experiment caps configurable values (64 MiB input/member, 128 MiB total, 10,000 members, ratio up to 1,000) to prevent integer overflow in budget arithmetic. Tests use smaller values, not a demonstrated full-capacity load benchmark.

## What is not proved
This preflight is not a complete ZIP grammar verifier. Local-header/central-directory disagreement, overlapping data ranges, unusual extra fields/ZIP64, SFX preambles and polyglot containers have not been exhaustively rejected or tested. Do not claim that every unsupported ZIP feature reliably produces incomplete in this prototype. This is a release blocker for a strict supported-profile claim.

Nested detection uses .zip names and initial ZIP signatures. It catches the constructed fixtures but cannot reliably recognise disguised, prefixed or alternative archive formats. “Only one layer” is the inspection depth; it does not establish absence of deeper containers. Encrypted payload fixture uses header mutation rather than actual cryptographic encryption.

Resource bounds begin with an already-loaded bounded input slice. A production pipeline must apply the compressed-file cap before that allocation, share aggregate counters with snapshot/other archives and bound CPU/time. Internal zip.NewReader parsing and decompressor allocation are not a hard RSS guarantee.

## Decision
The Go standard library is a viable mechanism for a restricted ZIP reader, not a complete security policy. Continue only with stricter profile validation, overflow-safe arithmetic and fuzz/adversarial review. Unsupported/incomplete content must block package release. No disk extraction belongs in the MVP.

Evidence: archive tests (historical lab evidence), fuzz log (historical lab evidence). Source-backed context: [reader implementation](https://go.dev/src/archive/zip/reader.go), [API](https://pkg.go.dev/archive/zip), accessed 2026-12-05.
