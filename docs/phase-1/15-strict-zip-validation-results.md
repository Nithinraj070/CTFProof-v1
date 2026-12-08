# Strict ZIP validation results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

Date: 2026-12-05  
Verdict: **PARTIAL — structural controls are implemented and demonstrated in an isolated Windows experiment; hard resource guarantees and release-gate integration remain unproven.**

## Scope and evidence

This follow-up adds an experimental strict preflight and tests in `archive/strict_profile.go` (historical lab evidence) and `archive/strict_profile_test.go` (historical lab evidence). The older probe and prior reports were left unchanged. All fixtures use generated strings and metadata; no challenge repository or executable content was used. The parser core has no network client, command runner, extraction path, or dependency installer. Network denial was not tested at the operating-system level.

The host was Windows/amd64 with the project-bundled Go 1.27.4 toolchain. Focused archive tests and `go vet ./archive` passed. Test output and commands are preserved under `archive/results` (historical lab evidence). The final verbose run reports 11 top-level passing tests and 53 passing test/subtest nodes, including existing probe tests. These are assertions over synthetic fixtures, not 53 independent security controls. During test authoring, the first ZIP64 end-record cases panicked because the fixture branch had not copied the baseline archive; fixture setup was corrected and the final complete suite passed.

## Go `archive/zip` source investigation

The pinned, locally exercised parser is the Go standard library `archive/zip` from the bundled Go 1.27.4 toolchain. The relevant local source files are `experiments/phase-1-feasibility/toolchain/go/src/archive/zip/reader.go`, `struct.go`, and `writer.go`. The upstream [`reader.go`](https://go.dev/src/archive/zip/reader.go) documents an archive `baseOffset` specifically to support ZIPs with a shell-script preamble; `NewReader` therefore does not enforce the no-preamble profile proposed here. `File.Open` validates a local header lazily, then uses central-directory compressed size to bound its section. The standard library's descriptor reader accepts a descriptor with or without the customary signature and compares CRC while deliberately ignoring descriptor size fields because of format ambiguity. Those are general-purpose compatibility choices, not the strict policy required here.

`zip.NewReader` is called only after the experiment's byte-level preflight, entry-count check and central-directory metadata cap. Its resulting names, methods, flags, CRC and declared sizes are compared with the preflight records. The experiment independently decompresses the exact validated compressed-data slice with Go's standard `compress/flate` reader and verifies CRC and actual output length. It also requires the reader to consume the entire compressed slice, rejecting unused compressed-tail bytes. This avoids relying on `zip.NewReader` alone for grammar validation or on the general reader's data-descriptor interpretation. The format's central directory, local headers, ZIP64 extension, extra fields and descriptors are specified in PKWARE's [ZIP APPNOTE](https://support.pkware.com/pkzip/appnote); this experiment intentionally accepts only a small subset.

## Tested profile

`InspectStrict` accepts only a byte-exact, single-disk classic ZIP with these characteristics:

- ZIP_STORED or ZIP_DEFLATE, with only UTF-8, DEFLATE option and data-descriptor flag bits allowed where applicable. Traditional/strong encryption and other flags are rejected.
- One central-directory record per member; no multi-disk markers, ZIP64 sentinels, ZIP64 or unknown extra fields, local/central comments, archive comments, SFX prefix, trailing data, or gaps between records.
- Every central entry points to an in-range local header. Filename bytes, flags, method, required-version and DOS time/date agree. CRC and sizes agree when bit 3 is clear. With bit 3 set, local CRC/sizes must be zero and exactly one signed 16-byte classic descriptor must immediately follow the compressed data and match the central CRC and sizes. Unsigned and ZIP64 descriptors are rejected.
- Local records and compressed data ranges are sorted, non-overlapping and exactly cover byte range `[0, central-directory-offset)`. This excludes unaccounted prefix/gap bytes, overlapping entries, and hidden bytes between local records and the central directory.
- Only regular or untyped DOS-style entries are accepted; directory, link and special-file entries are rejected. Names use the pre-existing conservative portable ASCII/path policy, including duplicate/case/prefix conflict checks.
- The central directory is at most 1 MiB and has exact record count/extent. Experiment configuration hard caps are 64 MiB input, 64 MiB per member, 128 MiB input-plus-output, 10,000 entries and 1,000:1 expansion ratio. The prior budget report recommends a narrower first-pilot target: 64 MiB input, 1,000 members, 16 MiB/member, 64 MiB cumulative snapshot content and 100:1 ratio. Those production targets were not load-tested at full size.

All members are checked; there is no selected-member or disk-extraction path in this experiment. Compressed bytes are charged as the actual complete in-memory archive length. Decompressed output is streamed through a fixed 32 KiB buffer and charged cumulatively as bytes are produced, with per-member and total checks, final size/CRC checks and an expansion-ratio check. Each read is capped to the remaining member/total allowance plus one detection byte, so an overrun can consume at most one extra output byte before rejection. Declared sizes are used for safe range construction and early rejection but do not substitute for actual output measurement. The strict implementation does not return partial success when a check fails; it returns the shared incomplete error. The production caller still needs an explicit eligibility gate that maps every error to an incomplete result and blocks packaging.

## Adversarial test matrix

All inputs below were synthetic. “Rejected” means the strict inspection returned incomplete; accepted cases completed checks for all members.

| Structure / behavior | Fixture and observed outcome |
|---|---|
| Stored and deflated ordinary files | Accepted |
| Signed classic data descriptor emitted by Go writer | Accepted; CRC and 32-bit sizes matched |
| Local/central name, method, CRC/size, required-version or time/date disagreement | Rejected by local/CDF checks (field-specific mutations for name, method and CRC/size were exercised; version/time comparison is implemented but has no isolated mutation fixture) |
| Bad local offset and overlapping member ranges | Rejected |
| Central/local extra fields, malformed extra length, well-formed unknown extra, ZIP64 extra ID | Rejected; all nonzero extra-field lengths are outside the supported profile |
| ZIP64 size/offset sentinels, ZIP64 locator/end records, and EOCD count/size sentinels | Rejected |
| Multi-disk EOCD field and per-entry disk-start field | Rejected |
| SFX preamble, a hidden byte gap, archive comment and trailing data | Rejected |
| Encrypted and strong-encryption flags | Rejected |
| Unsupported compression method and invalid non-ASCII name bytes | Rejected |
| Duplicate names, file/directory prefix conflict | Rejected by name policy |
| Signed descriptor CRC/size corruption and unsigned descriptor | Rejected |
| Deflate stream with a byte remaining inside declared compressed range | General-purpose `zip.NewReader` can open the synthetic fixture; strict reader rejects the unused compressed tail |
| Member output, cumulative actual output, and input byte caps | Rejected at configured test boundaries |
| Corrupt deflate bytes with plausible declared sizes | Rejected |
| 500-entry wide archive with cap set to 499 | Rejected before standard-reader member construction |
| Obvious nested ZIP (`.zip` name / local-header magic) | Rejected; this shallow marker check does not prove absence of every embedded container |
| Malformed random inputs | Bounded fuzz run below; no crash observed |

The previous archive report also records tested traversal, absolute/drive paths, duplicate/case-conflicting names, symlink/special entries, false sizes, count and central-directory bounds, high ratio, nested ZIP fixtures, and actual output caps. Those tests still exercise the older `Inspect` probe, not all the new strict-profile branches, so they are not counted as strict-profile evidence.

## Fuzz and resource measurements

The final command was `go test -run '^$' -fuzz '^FuzzInspectStrict$' -fuzztime=5s -parallel=1 -timeout=30s ./archive`, using the isolated Go toolchain/cache and offline module settings. It completed 306,149 executions in 5.482 seconds, with one worker and five baseline seeds, no crash and one additional interesting coverage input. This is a short bounded Windows fuzz run, not exhaustive grammar, semantic, race or cross-platform validation.

The benchmark `BenchmarkInspectStrict` used a small single-member DEFLATE fixture. The final benchmark measured 26,748 ns/op, 78,579 B/op and 29 allocations/op in the `go test` benchmark process. A separately launched benchmark test executable reported 57,622,528 bytes peak working set and 5,422 ms total processor time over a nominal two-second benchmark interval. This working-set figure includes Go runtime and test-harness overhead; it is not parser-only RSS or a memory limit. `B/op` is allocation volume per operation and must not be read as resident memory. No Go `TotalAlloc`, benchmark value or measured peak proves a hard memory ceiling.

Test run: 0.340 seconds, exit 0. `go vet ./archive`: exit 0. Fuzz, benchmark and verification logs are in `archive/results/strict-tests-final.txt`, `strict-vet-final.txt`, `strict-fuzz-final.txt`, `strict-benchmark-final.txt` and `rss-benchmark-final-*`. The benchmark/fuzz and tests used the bundled Windows Go 1.27.4 toolchain; CPU is an Intel Core i9-13900H. No controlled CPU quota, low-memory process run, hard timeout/kill, or worst-case 64 MiB input benchmark was performed.

## Rejected legitimate archives and interoperability cost

This profile will reject otherwise valid, common ZIPs with timestamps or other extra fields, comments, directory entries, ZIP64, encryption, compression methods other than stored/deflate, unsigned descriptors, data descriptors using ZIP64 sizes, SFX/JAR wrappers, archive-prefix/suffix bytes, multi-disk layouts, and metadata conventions that differ between local and central records. Large CTF handouts such as disk images, captures or memory dumps may exceed pilot byte/member limits. No corpus of real CTF platform exports was tested, so rejection rates and author impact are unknown. Do not relax the profile to accept an archive without a reviewed compatibility case and matching adversarial tests.

## In-process parser versus worker

| Control | Strict in-process experiment | Dedicated trusted worker |
|---|---|---|
| Structural rejection and decompressed-byte accounting | Demonstrated on synthetic fixture matrix | Can reuse the same validator |
| CPU deadline / forced stop | Not available inside this synchronous call; a context check cannot interrupt a stuck inflater | A supervisor can terminate the worker at a wall-clock deadline |
| Hard process memory bound | Not demonstrated; input slice and Go runtime are already allocated | Potentially enforceable with OS process/job controls, but must be implemented and tested per OS |
| Environment/protocol isolation | Same application process/environment | Can launch with a minimal trusted environment and bounded length-prefixed request/response; no challenge code or network capability should be present |
| Windows, Linux, macOS evidence | Windows/amd64 only, structural tests only | No worker, Job Object, memory or termination tests were performed on any platform |

Windows Job Objects can set per-process or job-wide committed-memory limits, user-mode CPU-time limits, and kill associated processes when the last job handle closes. A parent can also use `TerminateJobObject` after its own monotonic wall-clock deadline. These are candidate controls, not validated behavior in this experiment; committed-memory limits are not a measured working-set/RSS ceiling. [Microsoft Job Objects documentation](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects), [limit fields](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information), [termination API](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-terminatejobobject).

For future Linux support, cgroup v2 `memory.max` is the kernel memory containment candidate and CPU controls can be combined with a parent deadline; `memory.high` is a throttle, not a hard termination boundary. Kernel documentation notes memory accounting can temporarily exceed `memory.max` under some conditions. `RLIMIT_CPU` limits CPU time rather than wall-clock time. [Linux cgroup v2 memory controller](https://docs.kernel.org/admin-guide/cgroup-v2.html), [Linux `setrlimit`](https://man7.org/linux/man-pages/man2/setrlimit.2.html). For macOS, Apple's `setrlimit` documentation lists inherited process CPU and physical-memory resource limits; exact semantics, current support, forced process-tree termination, and suitable memory guarantees require validation against supported macOS versions. [Apple `setrlimit` reference](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setrlimit.2.html). None of these platform controls were implemented or exercised here, and no cross-platform guarantee is claimed.

A worker is a useful containment boundary only if the launcher, inherited handles/environment, request framing, output cap, process-tree behavior and forced-termination path are themselves tested. The helper must execute only trusted parser code, never repository files. No challenge code, shell, network client, Docker or package installer belongs in that process.

## Recommendation and fail-closed requirements

Keep the strict parser as a feasibility prototype. The byte-level preflight plus actual bounded decompression is the simplest demonstrated way to prevent the known layout ambiguity, but the in-process design does not satisfy a hard hostile-input CPU/RSS contract. Before production approval, use a dedicated trusted parser worker supervised by the parent, starting with Windows Job Object process/time/memory limits; prove behavior with forced timeout, memory exhaustion, crash and malformed protocol tests. Decide whether a worker is truly needed only after those platform controls are demonstrated. Until then, report **PARTIAL** and do not treat archives as release-eligible based solely on `InspectStrict`.

Any size/depth/member limit violation, parser error, unsupported feature, malformed structure, checksum failure, worker timeout/memory stop/crash or invalid worker response must yield incomplete status. There must be no fallback to the older probe or another permissive parser. The caller must not expose raw member values in reports. The present archive-only prototype does not exercise release packaging integration or sensitive-value reporting, and therefore makes no claim those application-level requirements are satisfied.

## Residual risks

- The API accepts an already allocated `[]byte`; limiting the read before allocation and aggregating counters across snapshots, multiple archives, reports and packaging buffers remain integration work.
- The per-archive cumulative limit does not establish a pipeline-wide resource budget. Synchronous DEFLATE cannot be reliably interrupted in this API.
- Go runtime heap/GC and decompressor behavior are not bounded by these length checks to a hard RSS value. Worst-case allocation/CPU at the configured maxima is unmeasured.
- ZIP polyglot detection is limited to byte-exact container layout: no preamble, gaps, comments or trailing bytes. It cannot establish that every member's bytes lack another interpretation, and nested-container recognition is only a marker/extension check.
- The Windows experiment does not validate Linux/macOS behavior, sandbox restrictions, network denial, process-tree termination or worker controls.
- This is not a professional security audit. The experiment implements a candidate validator and provides finite evidence; it does not prove freedom from all parser bugs or false-success coverage errors.

## Source and experiment artifacts

- [Go `archive/zip/reader.go`](https://go.dev/src/archive/zip/reader.go)
- [Go `archive/zip/struct.go`](https://go.dev/src/archive/zip/struct.go)
- [Go `archive/zip/writer.go`](https://go.dev/src/archive/zip/writer.go)
- [PKWARE ZIP APPNOTE](https://support.pkware.com/pkzip/appnote)
- Strict validator (historical lab evidence)
- Synthetic tests and fuzz target (historical lab evidence)
- Final focused tests (historical lab evidence)
- Final vet log (historical lab evidence)
- Final fuzz log (historical lab evidence)
- Final benchmark log (historical lab evidence)
- Process working-set measurement (historical lab evidence)
