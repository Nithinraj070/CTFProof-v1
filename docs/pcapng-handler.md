# PCAPNG handler package (inactive)

## Scope and dependency decision

This checkpoint adds an isolated internal/pcapng package. It is not registered as an active V2 profile and is not called by the Desktop coordinator. It parses bounded PCAPNG structures and extracts selected packet payload byte surfaces for package-level tests. The existing format registry may identify PCAPNG as a candidate, but that candidate does not activate this parser or grant an inspection plan.

No parser dependency was added. The existing Go modules do not contain a PCAPNG parser; the implementation uses only the Go standard library and the existing internal/artifact byte-scanning contracts. This avoids changing go.mod, go.sum, or the offline vendor tree. The local parser is intentionally limited and is not a claim that a hand-written parser is safer than a mature library.

Candidate comparison was limited to source and module metadata; neither candidate was added or tested in this checkout:

- The original [google/gopacket v1.1.19 module](https://github.com/google/gopacket/tree/v1.1.19/pcapgo) provides PCAPNG readers in pure Go and uses BSD-3-Clause. Its module graph includes `golang.org/x/net`, `golang.org/x/sys`, `github.com/vishvananda/netlink`, and `github.com/vishvananda/netns`. This release line is old, so it is not the preferred new dependency.
- The [gopacket/gopacket v1.8.1 fork](https://github.com/gopacket/gopacket/tree/v1.8.1/pcapgo) is the more current candidate found during this review. Its module declares Go 1.25 and includes netlink, netns, x/net, and x/sys dependencies; the project identifies BSD-3-Clause. Its parser APIs do not themselves provide CTFProof's cumulative capture, packet, reassembly-memory, findings, or deadline controls. Windows use of this exact version and the complete transitive notice set were not validated here.

No parser dependency was adopted. The current `go.mod`, `go.sum`, and offline vendor tree therefore stay unchanged. This preserves offline builds; the parser remains locally maintained and limited, and the candidate review is not a complete third-party licence audit. Upstream references: [original repository licence](https://github.com/google/gopacket/blob/v1.1.19/LICENSE), [fork module metadata](https://github.com/gopacket/gopacket/blob/v1.8.1/go.mod), [fork licence](https://github.com/gopacket/gopacket/blob/v1.8.1/LICENSE), and [fork pcapgo API](https://pkg.go.dev/github.com/gopacket/gopacket@v1.8.1/pcapgo).
## Implemented bounded structure and extraction

Parse reads from an io.Reader, applies a default 16 MiB capture cap and 1 MiB block cap before allocating each block, and validates aligned block lengths, available bytes, matching trailing lengths, section byte order, section version, section length, interface references, packet lengths, and option lengths/padding. It records block offsets, global packet numbers, section/interface identity, raw timestamp ticks, timestamp resolution/offset metadata, and original versus captured packet length.

Supported blocks: Section Header Block, Interface Description Block, Enhanced Packet Block, and Simple Packet Block. Other block types are counted unsupported and leave structure coverage incomplete.

Extract currently supports Ethernet, bounded VLAN tags, IPv4, IPv6 with a bounded set of extension headers, TCP, and UDP. It extracts packet payloads without executing them. IPv4 and IPv6 fragments are explicitly incomplete; IP fragment reassembly is not implemented. Nonzero bytes after declared IP/UDP boundaries are rejected as incomplete rather than silently ignored; zero Ethernet padding is tolerated. Unsupported link types and network protocols, malformed/truncated packet structures, encrypted transport indications, missing TCP segments, and conflicting TCP overlaps keep extraction coverage incomplete.

TCP sequence payloads are sorted and reconstructed only when the observed captured segments form a contiguous, non-conflicting byte sequence. Identical retransmissions are collapsed. Gaps, conflicting overlaps, and detected tuple reuse are incomplete; packet payloads remain separately available for scanning. This is conservative captured-segment reconstruction, not a complete TCP implementation: handshake state, ACK/window analysis, retransmission policy, connection teardown, mid-capture connection reuse, and every sequence-wrap ambiguity are not fully modeled.

ScanPayloads calls the existing artifact.ScanBytes exact declared-flag engine. It does not implement another detector. Findings preserve the existing redacted finding value and add packet number(s), interface, source capture block offset(s), packet-payload offset(s), stream offset, and extraction method. New offset kinds distinguish packet-payload and reconstructed-stream offsets from source-file offsets.

## Resource bounds

Defaults in DefaultLimits:

| Resource | Bound |
|---|---:|
| Capture input | 16 MiB |
| Individual block | 1 MiB |
| Blocks | 100,000 |
| Packets | 10,000 |
| Interfaces | 64 |
| Buffered TCP segment copies | 4 MiB aggregate |
| TCP directional connections | 1,024 |
| IPv6 extension headers per packet | 8 |
| Parse/extraction processing deadline | 5 seconds per operation |

The parser keeps packet slices backed by already bounded block buffers. TCP reassembly copies only captured TCP payloads and charges them to the aggregate buffer limit. Detection work uses the shared artifact.Budget.

The deadline is cooperative and is not an OS CPU or memory limit. An arbitrary blocking io.Reader cannot be forcibly stopped by this in-process package. Production activation remains blocked pending verified OS-enforced worker isolation.

## Test coverage and limitations

Synthetic tests in pcapng_test.go exercise both section byte orders, multiple sections/interfaces, timestamp metadata, IDB options, EPB/SPB records, malformed and truncated structures, input/block/packet limits, Ethernet/VLAN and IPv4/IPv6 TCP/UDP extraction, fragmentation, unsupported protocols, encrypted traffic, trailing-byte coverage, TCP ordering/retransmission/gaps/conflicting overlaps, section-isolated flows, shared scanner redaction/provenance, and flags crossing contiguous TCP payload segments.

Verification on Go 1.27.5 Windows/amd64 passed: gofmt, focused and full Go tests, focused and full go vet, full package build, and a bounded 10-second parser fuzz run (about 2.64 million executions). Tests use synthetic captures only; no challenge archive or real capture is used. This package is not an OS-isolated worker or complete packet analyzer, and production profile activation remains blocked pending verified OS-enforced worker isolation.
