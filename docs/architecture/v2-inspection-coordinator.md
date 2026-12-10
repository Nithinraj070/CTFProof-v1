# V2 inspection coordinator status

`internal/v2inspection` verifies the parsed owner policy and its binding to the
immutable snapshot, assigns source IDs from that snapshot, limits format
identification to a 512-byte prefix per source under a shared item cap, and
reconciles each declared source/profile.

It also runs the shared exact-declared-flag detector over each player-facing
captured source as raw bytes. The streaming scanner recognizes UTF-8 and
UTF-16LE/BE byte representations at even or odd offsets, uses the shared
aggregate budget, and reports parent-assigned source IDs, raw byte offsets and
redacted evidence. This is byte-sequence matching: it does not validate or
decode a well-formed UTF-16 text stream. It can find literal flags inside
arbitrary binary content.

Raw-byte scanning is not format inspection. It does not decode PCAP packets,
memory structures, encrypted content, E01 files or any other format-specific
surface. The compile-time format profile table remains metadata only and every
format handler is inactive. Selected profiles therefore remain
`not_inspected` pending verified parser isolation, or `unsupported` when a
format is not identified. The report distinguishes `raw_byte_scan_complete`
from `coverage_complete`; format coverage remains incomplete until required
format-specific work is performed. Findings remain reportable when coverage is
incomplete, and release eligibility remains false.

The earlier Windows AppContainer worker probe did not establish a working,
OS-enforced isolation boundary. No parser activation or OS security
configuration change is authorized by this implementation. Synthetic
end-to-end tests exercise policy binding, manifest-less scope, captured-byte
scanning, finding provenance, redaction and incomplete format coverage. They
do not demonstrate worker isolation or parser containment.

The next coordinator milestone requires a parent-owned handler interface and
dispatch path that consumes validated `artifact.Result` capabilities, validates
response cardinality and provenance, collects centrally scanned findings, and
accounts for nested inspection surfaces. Until isolation is independently
verified, those paths must use safe test doubles only and all production
inspection remains incomplete.
