# CTFProof V2 supported-format matrix

Stage 0 planning inventory checked 2026-12-09. V1 currently inspects its supported UTF-8 text profile, one strict ZIP layer and the root manifest subject to scope and resource limits. The remaining rows describe candidate profiles. Every V2 row starts with no implementation evidence and no release eligibility. Maintain fixture totals, failures and Windows measurements here as each profile lands.

| Family | Candidate identification and surfaces | Explicit boundaries | Gate |
| --- | --- | --- | --- |
| Text and source | UTF-8 and ASCII validity with text-profile hints. BOM-directed UTF-16LE/BE. Complete decoded text with raw-source byte positions. | Invalid encodings, unexplained binary bytes and unsupported transforms. No script execution, semantic code analysis or guessing character sets. | Candidate handler and synthetic decoder corpus pass on Windows Go 1.27.4. Kept inactive pending a trusted worker boundary and pipeline integration. |
| ZIP | Local and central structure, filename, member ordinal, stored or deflated bytes. Reuse strict agreement, bounds, CRC and accounting. | Encrypted, split, incompatible extra records, special entries, malformed and ambiguous paths. Nested analysis stays gated until Stage 4. | Stage 2 differential tests against strict V1 and trusted capture binding. |
| TAR and GZIP | Strict bounded TAR headers, regular member streams, single bounded GZIP member and integrity check. | Defer or reject sparse records, links, undisclosed extensions, special entries and ambiguous tails. Preserve the distinction between compression and an archive. | Single-member fixed-header GZIP text candidate passes exact-consumption, CRC, output/ratio budget and malformed-input tests. Kept inactive pending a trusted worker boundary and pipeline integration. TAR remains unimplemented. |
| PCAP and PCAPNG | File/block headers, verified packet boundaries, captured bytes by supported link type, packet index and byte location. | Truncated payload, unknown block or interface features and unsupported link types stay visible. No live capture, stream reassembly, transport decryption or assumed coverage of uncaptured bytes. | Stage 2 version and endianness fixtures, packet/interface/count limits. |
| PDF | Header and object structure, selected document metadata and decoded text operators, supported embedded streams separately. | No rendering, actions, scripts, external references, OCR, arbitrary filters or silent object recovery. Unsupported streams or unreadable font mappings remain incomplete. | Stage 2 candidate only after parser audit and verified OS isolation. |
| DOCX, XLSX, PPTX | Strict ZIP plus content types and part relationships, supported text parts and metadata, logical part and token locations. | Macros and embedded or external objects remain unopened. Audit every unhandled selected part, relationship, XML feature and encrypted Office content. | Stage 2 only after package graph, XML budget and malformed fixtures. |
| Images and media | Format signature and structural checks, initially PNG textual metadata if the profile can bound and verify it. | Pixel and audio streams, OCR, steganalysis and unsupported metadata are outside the selected analytical surface. Metadata-only stays partial. | Stage 2 CRC, decompression and metadata fixtures. |
| PE, ELF, Mach-O | Anchored signature and bounded header or section tables, static fields, selected resources and explicit encoded strings where the profile verifies offset mapping. | Never load binaries or libraries. No dynamic behavior, disassembly, obfuscation recovery or quantified full binary coverage from static strings. | Stage 2 isolated parser review. Metadata or strings remain partial. |
| RAW memory | Owner-selected opaque binary profile plus strict size cap. Enumerate bounded ASCII and explicit UTF-16 strings from the captured stream with file offsets. | No reliable generic RAW signature. No kernel-object or address-space reconstruction and no symbol fetching. A string pass is partial. | Stage 3 synthetic contiguous bytes, block splits, load and limits. |
| E01/EWF and filesystems | Recognize supported segment signatures. Begin with validated metadata. File enumeration requires verified volume, partition and filesystem profiles, with contained paths mapped by the parent. | Unavailable segments, compressed chunk limits, unsupported partitions/filesystems, filesystem replay and unverified offsets. No mounting or disk writes. | Stage 3 exact dependency audit and isolation before any deeper parser. |
| Nested containers | Parent-owned tree with globally charged recursive members. Each decoded object is probed separately. | Limits on depth, bytes or entries stop descent visibly and never mark the affected node complete. Prohibit path extraction and member execution. | Stage 4 global fan-out, malformed tree and no-fallback tests. |
| Encrypted and opaque content | Supported wrapper signatures and validated encryption metadata. | Unavailable plaintext remains incomplete. Owner-supplied decryption is gated on credential lifetime and an approved isolation and key-handling design. | Stage 4 explicit disposition. Decryption remains separately gated. |
| Other binaries and OSINT artifacts | Only reviewed local artifact profiles. Plain offline text follows the text profile. | No external fetches, execution, active validation or automatic transforms. Unknown files remain unsupported. | A registered profile and coverage evidence are required. |

## Initial core measurements

The inactive V2 registry recognizes bounded format candidates only. The first test corpus exercised signature/extension disagreement, ambiguous prefixes, immutable snapshot identity and candidate redaction. Windows Go 1.27.4 tests exercised exact embedded flags, matches split across reads, configured literal boundaries, strict UTF-8 failure, worker framing and shared budgets. These are core tests, with no activated V2 inspection profiles.

One local benchmark on Windows x64 with an Intel Core i9-13900H scanned a synthetic 1 MiB sequence of repeated prefixes with no suffix at about 1.84 ms/op and 2.39 MB allocated/op over the one-second Go benchmark. Allocated bytes are cumulative Go allocations, with no claim about peak memory or a production resource limit.

An eight-second Go fuzz run on the worker response validator passed 195,077 mutated cases with four synthetic seeds. The campaign exercised the response parser under a simulated transport.

## Measuring coverage and detection

For each profile publish the parser revision, exact accepted versions, required surfaces, exclusions, supported OS and isolation level. Count positive and negative synthetic cases by surface, encoding and location. Report match and false-positive counts together with malformed cases, bounded failure cases and deviations from expected dispositions. Capture byte counters, allocations, peak worker memory where available, elapsed and CPU time. Record the test host, fixture generator and seeds. Avoid inferring detection recall on arbitrary CTF content from synthetic tests.

- [PCAP draft](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/)
- [PCAPNG draft](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/)
- [PKWARE ZIP APPNOTE](https://support.pkware.com/pkzip/appnote)
- [GZIP RFC 1952](https://www.rfc-editor.org/rfc/rfc1952)
- [Office Open XML ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [ISO 32000-2 PDF](https://pdfa.org/resource/iso-32000-2/)
- [PNG Third Edition](https://www.w3.org/TR/png-3/)

## Stage 2 text and GZIP candidates

The current branch contains isolated candidate handlers in `internal/artifact`; they are not registered with the application and do not affect V1 behavior or release eligibility.

- Text accepts strict UTF-8 (including ASCII and an optional UTF-8 BOM) and BOM-directed UTF-16LE/BE. It rejects malformed UTF-8, UTF-32 BOMs, BOMless UTF-16, invalid surrogate pairs, binary NULs and disallowed control characters. A synthetic corpus covers endian handling, non-BMP characters, BOMs, malformed inputs, budget boundaries, cancellation and raw-byte offset mapping. Findings remain redacted.
- GZIP accepts exactly one RFC 1952 member with a fixed header (no optional fields), valid trailer and exact input consumption. It streams UTF-8 text into the shared detector, applies per-entry output and expansion-ratio bounds, and charges actual input and output to a shared release budget. Synthetic tests cover CRC failure, truncation, optional fields, second members, trailing bytes, malformed text, cancellation and aggregate output limits.
- Both handlers are in-process feasibility candidates. GZIP explicitly notes that a single inflater read can consume CPU before cancellation is observed. Neither handler is activated until a trusted worker/process resource boundary and parent-validated integration exist. These tests therefore establish candidate behavior only, not OS-enforced containment or release-wide coverage.

Windows x64, Go 1.27.4, Intel Core i9-13900H. Full vendored test suite and `go vet` passed on this branch. One-second benchmarks measured UTF-16 text decoding at 436.7 µs/op, 242,024 B/op and 16 allocs/op, and synthetic 256 KiB GZIP text inspection at 475.6 µs/op, 599,073 B/op and 25 allocs/op. These are Go benchmark allocation totals, not peak memory or hard resource guarantees.
