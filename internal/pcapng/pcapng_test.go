package pcapng

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"
	"unicode/utf16"

	"ctfproof.local/ctfproof/internal/artifact"
)

type delayedReader struct {
	inner   *bytes.Reader
	delay   time.Duration
	delayed bool
}

func (r *delayedReader) Read(p []byte) (int, error) {
	if !r.delayed {
		r.delayed = true
		time.Sleep(r.delay)
	}
	return r.inner.Read(p)
}
func block(order binary.ByteOrder, typ uint32, body []byte) []byte {
	length := uint32(12 + len(body))
	out := make([]byte, length)
	order.PutUint32(out[:4], typ)
	order.PutUint32(out[4:8], length)
	copy(out[8:], body)
	order.PutUint32(out[len(out)-4:], length)
	return out
}

func section(order binary.ByteOrder) []byte {
	body := make([]byte, 16)

	order.PutUint32(body[:4], bomLE)

	order.PutUint16(body[4:6], 1)
	order.PutUint16(body[6:8], 0)
	order.PutUint64(body[8:16], ^uint64(0))
	return block(order, shbType, body)
}

func idb(order binary.ByteOrder, link uint16, snap uint32, options []byte) []byte {
	body := make([]byte, 8+len(options))
	order.PutUint16(body[:2], link)
	order.PutUint32(body[4:8], snap)
	copy(body[8:], options)
	return block(order, idbType, body)
}

func epb(order binary.ByteOrder, iface uint32, packet []byte, original uint32) []byte {
	pad := (len(packet) + 3) &^ 3
	body := make([]byte, 20+pad)
	order.PutUint32(body[:4], iface)
	order.PutUint32(body[4:8], 0)
	order.PutUint32(body[8:12], 100)
	order.PutUint32(body[12:16], uint32(len(packet)))
	if original == 0 {
		original = uint32(len(packet))
	}
	order.PutUint32(body[16:20], original)
	copy(body[20:], packet)
	return block(order, epbType, body)
}

func captureBytes(order binary.ByteOrder, frames ...[]byte) []byte {
	out := append([]byte{}, section(order)...)
	out = append(out, idb(order, 1, 65535, nil)...)
	for _, frame := range frames {
		out = append(out, epb(order, 0, frame, 0)...)
	}
	return out
}

func ethernet(typ uint16, payload []byte) []byte {
	out := make([]byte, 14+len(payload))
	binary.BigEndian.PutUint16(out[12:14], typ)
	copy(out[14:], payload)
	return out
}

func vlan(typ uint16, payload []byte) []byte {
	out := make([]byte, 18+len(payload))
	binary.BigEndian.PutUint16(out[12:14], 0x8100)
	binary.BigEndian.PutUint16(out[14:16], 7)
	binary.BigEndian.PutUint16(out[16:18], typ)
	copy(out[18:], payload)
	return out
}
func ipv4(proto byte, payload []byte, fragment uint16) []byte {
	out := make([]byte, 20+len(payload))
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[6:8], fragment)
	out[8] = 64
	out[9] = proto
	copy(out[12:16], []byte{10, 0, 0, 1})
	copy(out[16:20], []byte{10, 0, 0, 2})
	copy(out[20:], payload)
	return ethernet(0x0800, out)
}

func tcp(src, dst uint16, seq uint32, flags byte, payload []byte) []byte {
	out := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(out[:2], src)
	binary.BigEndian.PutUint16(out[2:4], dst)
	binary.BigEndian.PutUint32(out[4:8], seq)
	out[12] = 5 << 4
	out[13] = flags
	copy(out[20:], payload)
	return out
}

func udp(src, dst uint16, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(out[:2], src)
	binary.BigEndian.PutUint16(out[2:4], dst)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(out)))
	copy(out[8:], payload)
	return out
}

func ipv6(next byte, payload []byte) []byte {
	out := make([]byte, 40+len(payload))
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(len(payload)))
	out[6] = next
	copy(out[8:24], []byte{0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	copy(out[24:40], []byte{0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	copy(out[40:], payload)
	return ethernet(0x86dd, out)
}

func encodeUTF16(value string, order binary.ByteOrder) []byte {
	units := utf16.Encode([]rune(value))
	encoded := make([]byte, len(units)*2)
	for i, unit := range units {
		order.PutUint16(encoded[i*2:], unit)
	}
	return encoded
}
func parseForTest(t *testing.T, data []byte, limits Limits) Capture {
	t.Helper()
	result, err := Parse(context.Background(), bytes.NewReader(data), limits)
	if err != nil {
		t.Fatalf("parse synthetic capture failed: %v", err)
	}
	return result
}

func TestParseSectionOrdersInterfacesAndMetadata(t *testing.T) {
	le := binary.LittleEndian
	options := make([]byte, 32)
	le.PutUint16(options[0:2], 2)
	le.PutUint16(options[2:4], 4)
	copy(options[4:8], []byte("eth0"))
	le.PutUint16(options[8:10], 9)
	le.PutUint16(options[10:12], 1)
	options[12] = 9
	le.PutUint16(options[16:18], 14)
	le.PutUint16(options[18:20], 8)
	offset := int64(-2)
	le.PutUint64(options[20:28], uint64(offset))
	data := append([]byte{}, section(le)...)
	data = append(data, idb(le, 1, 65535, options)...)
	data = append(data, epb(le, 0, ipv4(17, udp(53, 50000, []byte("dns")), 0), 0)...)
	data = append(data, section(binary.BigEndian)...)
	data = append(data, idb(binary.BigEndian, 1, 65535, nil)...)
	data = append(data, epb(binary.BigEndian, 0, ipv4(17, udp(53, 50000, []byte("dns2")), 0), 0)...)
	capture := parseForTest(t, data, DefaultLimits())
	if capture.Sections != 2 || len(capture.Interfaces) != 2 || len(capture.Packets) != 2 || !capture.StructureComplete {
		t.Fatal("multiple sections or endianness not accounted for")
	}
	if capture.Interfaces[0].Name != "eth0" || capture.Interfaces[0].TimestampResolution != 9 || capture.Interfaces[0].TimestampOffset != -2 || capture.Packets[0].Timestamp != 100 || !capture.Packets[0].HasTimestamp ||
		capture.Interfaces[1].Section != 2 || capture.Packets[1].Section != 2 {
		t.Fatal("interface metadata or section identity was lost")
	}
}

func TestParseMultipleInterfacesAndSimplePacketBlock(t *testing.T) {
	order := binary.LittleEndian
	data := append([]byte{}, section(order)...)
	data = append(data, idb(order, 1, 65535, nil)...)
	data = append(data, idb(order, 1, 65535, nil)...)
	frame := ipv4(17, udp(7, 8, []byte("simple")), 0)
	body := make([]byte, 4+((len(frame)+3)&^3))
	order.PutUint32(body[:4], uint32(len(frame)))
	copy(body[4:], frame)
	data = append(data, block(order, spbType, body)...)
	data = append(data, epb(order, 1, ipv4(17, udp(8, 7, []byte("second iface")), 0), 0)...)
	capture := parseForTest(t, data, DefaultLimits())
	if len(capture.Interfaces) != 2 || len(capture.Packets) != 2 || capture.Packets[0].Interface != 0 || capture.Packets[0].HasTimestamp || capture.Packets[1].Interface != 1 {
		t.Fatal("interface metadata or simple/enhanced packet semantics were incorrect")
	}
}

func TestParseRejectsMalformedAndTruncatedStructures(t *testing.T) {
	valid := captureBytes(binary.LittleEndian, ipv4(17, udp(1, 2, []byte("x")), 0))
	tests := []struct {
		name string
		data []byte
	}{
		{"invalid block length", func() []byte { v := append([]byte{}, valid...); binary.LittleEndian.PutUint32(v[32:36], 7); return v }()},
		{"bad section byte order magic", func() []byte {
			v := append([]byte{}, valid...)
			v[8] = 0
			v[9] = 0
			v[10] = 0
			v[11] = 0
			return v
		}()},
		{"unsupported section version", func() []byte { v := append([]byte{}, valid...); binary.LittleEndian.PutUint16(v[12:14], 2); return v }()},
		{"truncated last block", valid[:len(valid)-2]},
		{"captured length exceeds available packet", func() []byte {
			v := append([]byte{}, valid...)
			binary.LittleEndian.PutUint32(v[68:72], 1000)
			return v
		}()},
		{"bad trailing block length", func() []byte { v := append([]byte{}, valid...); v[len(v)-1] ^= 1; return v }()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Parse(context.Background(), bytes.NewReader(test.data), DefaultLimits()); err == nil {
				t.Fatal("malformed capture was accepted")
			}
		})
	}
}

func TestParseHonorsCaptureBlockPacketAndTimeBudgets(t *testing.T) {
	data := captureBytes(binary.LittleEndian, ipv4(17, udp(1, 2, []byte("a")), 0), ipv4(17, udp(1, 2, []byte("b")), 0))
	limits := DefaultLimits()
	limits.MaxCaptureBytes = uint64(len(data) - 1)
	if _, err := Parse(context.Background(), bytes.NewReader(data), limits); !errors.Is(err, ErrLimit) {
		t.Fatal("capture byte limit was not enforced")
	}
	limits = DefaultLimits()
	limits.MaxCaptureBytes = uint64(len(data))
	if _, err := Parse(context.Background(), bytes.NewReader(data), limits); err != nil {
		t.Fatal("exact capture-byte boundary was rejected")
	}
	limits = DefaultLimits()
	limits.MaxPackets = 1
	if _, err := Parse(context.Background(), bytes.NewReader(data), limits); !errors.Is(err, ErrLimit) {
		t.Fatal("packet count limit was not enforced")
	}
	limits = DefaultLimits()
	limits.MaxBlocks = 2
	if _, err := Parse(context.Background(), bytes.NewReader(data), limits); !errors.Is(err, ErrLimit) {
		t.Fatal("block count limit was not enforced")
	}
	limits = DefaultLimits()
	limits.MaxBlockBytes = 32
	if _, err := Parse(context.Background(), bytes.NewReader(data), limits); !errors.Is(err, ErrLimit) {
		t.Fatal("per-block byte limit was not enforced")
	}
	limits = DefaultLimits()
	limits.MaxProcessingTime = 5 * time.Millisecond
	delayed := &delayedReader{inner: bytes.NewReader(data), delay: 20 * time.Millisecond}
	if _, err := Parse(context.Background(), delayed, limits); !errors.Is(err, ErrTimeout) {
		t.Fatal("processing deadline was not enforced")
	}
}

func TestBudgetsRejectBeforeAllocatingOverBudgetBlock(t *testing.T) {
	onePacket := captureBytes(binary.LittleEndian,
		ipv4(17, udp(1, 2, []byte("one")), 0),
		ipv4(17, udp(1, 2, []byte("two")), 0),
	)
	limits := DefaultLimits()
	limits.MaxPackets = 1
	got, err := Parse(context.Background(), bytes.NewReader(onePacket), limits)
	if !errors.Is(err, ErrLimit) || got.BytesRead != uint64(len(section(binary.LittleEndian))+len(idb(binary.LittleEndian, 1, 65535, nil))+len(epb(binary.LittleEndian, 0, ipv4(17, udp(1, 2, []byte("one")), 0), 0))+8) {
		t.Fatal("packet budget did not stop after the next block header")
	}

	manyInterfaces := append([]byte{}, section(binary.LittleEndian)...)
	manyInterfaces = append(manyInterfaces, idb(binary.LittleEndian, 1, 65535, nil)...)
	manyInterfaces = append(manyInterfaces, idb(binary.LittleEndian, 1, 65535, nil)...)
	limits = DefaultLimits()
	limits.MaxInterfaces = 1
	got, err = Parse(context.Background(), bytes.NewReader(manyInterfaces), limits)
	if !errors.Is(err, ErrLimit) || got.BytesRead != uint64(len(section(binary.LittleEndian))+len(idb(binary.LittleEndian, 1, 65535, nil))+8) {
		t.Fatal("interface budget did not stop after the next block header")
	}
}
func TestExtractAndSharedScannerPreservePacketProvenance(t *testing.T) {
	const flag = "CTFProof{PCAPNG_PACKET_CANARY}"
	frame := ipv4(6, tcp(44321, 80, 100, 0x18, append([]byte("text:"), []byte(flag)...)), 0)
	capture := parseForTest(t, captureBytes(binary.LittleEndian, frame), DefaultLimits())
	extracted, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || !extracted.Coverage.Complete || len(extracted.Payloads) != 2 {
		t.Fatal("TCP packet and reconstructed stream surfaces were not produced")
	}
	rules, err := artifact.NewRules([]string{flag}, nil)
	if err != nil {
		t.Fatal("create synthetic exact rule")
	}
	budget, err := artifact.NewBudget(artifact.BudgetLimits{InputBytes: artifact.MaxStreamBytes, OutputBytes: artifact.MaxStreamBytes, Items: artifact.MaxWorkerItems, Findings: artifact.MaxFindings, ResponseBytes: artifact.MaxResponseBytes})
	if err != nil {
		t.Fatal("create shared scan budget")
	}
	scan, err := ScanPayloads(context.Background(), 7, extracted.Payloads, rules, budget)
	if err != nil || !scan.CoverageComplete || len(scan.Findings) != 2 {
		t.Fatal("shared scanner did not report packet and stream matches")
	}
	for _, finding := range scan.Findings {
		if finding.Match.SourceID != 7 || finding.Match.Evidence != "[REDACTED]" ||
			(finding.Match.OffsetKind != artifact.OffsetPacketPayloadBytes && finding.Match.OffsetKind != artifact.OffsetTCPStreamBytes) ||
			len(finding.Location.PacketNumbers) != 1 || finding.Location.PacketNumbers[0] != 1 || len(finding.Location.BlockOffsets) != 1 {
			t.Fatal("finding lost redaction or packet/block provenance")
		}
	}
}

func TestInspectReturnsSummariesAndRedactedFindingsOnly(t *testing.T) {
	const flag = "CTFProof{INSPECT_RESULT_CANARY}"
	frame := ipv4(17, udp(12000, 12001, []byte(flag)), 0)
	rules, err := artifact.NewRules([]string{flag}, nil)
	if err != nil {
		t.Fatal("create exact rule")
	}
	budget, err := artifact.NewBudget(artifact.BudgetLimits{InputBytes: artifact.MaxStreamBytes, OutputBytes: artifact.MaxStreamBytes, Items: artifact.MaxWorkerItems, Findings: artifact.MaxFindings, ResponseBytes: artifact.MaxResponseBytes})
	if err != nil {
		t.Fatal("create scan budget")
	}
	result, err := Inspect(context.Background(), 13, bytes.NewReader(captureBytes(binary.LittleEndian, frame)), rules, budget, DefaultLimits())
	if err != nil || !result.Complete() || len(result.Scan.Findings) != 1 || result.Scan.Findings[0].Match.Evidence != "[REDACTED]" {
		t.Fatal("inspection did not return complete summary and redacted finding")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal("marshal inspection result")
	}
	if bytes.Contains(encoded, []byte(flag)) {
		t.Fatal("inspection result exposed raw packet content")
	}
}
func TestExtractVLANAndIPv6TCP(t *testing.T) {
	vlanFrame := vlan(0x0800, ipv4(17, udp(100, 200, []byte("tagged")), 0)[14:])
	capture := parseForTest(t, captureBytes(binary.LittleEndian, vlanFrame), DefaultLimits())
	got, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || !got.Coverage.Complete || len(got.Payloads) != 1 || string(got.Payloads[0].Bytes) != "tagged" {
		t.Fatal("tagged Ethernet/IPv4/UDP payload was not extracted")
	}

	ipv6Frame := ipv6(6, tcp(32000, 80, 10, 0x18, []byte("v6 tcp")))
	capture = parseForTest(t, captureBytes(binary.LittleEndian, ipv6Frame), DefaultLimits())
	got, err = Extract(context.Background(), capture, DefaultLimits())
	if err != nil || !got.Coverage.Complete || len(got.Payloads) != 2 || string(got.Payloads[0].Bytes) != "v6 tcp" {
		t.Fatal("IPv6/TCP packet payload and contiguous captured stream were not extracted")
	}
}
func TestExtractUDPIPv6UnsupportedAndFragments(t *testing.T) {
	frames := [][]byte{
		ipv4(17, udp(1000, 2000, []byte("udp")), 0),
		ipv6(17, udp(1000, 2000, []byte("v6"))),
		ipv6(60, append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, udp(1000, 2000, []byte("ext"))...)),
		ipv6(44, append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, udp(1000, 2000, []byte("frag"))...)),
		ipv4(17, udp(1, 2, []byte("frag")), 0x2000),
		ethernet(0x0806, make([]byte, 28)),
	}
	capture := parseForTest(t, captureBytes(binary.LittleEndian, frames...), DefaultLimits())
	got, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || got.Coverage.FragmentedPackets != 2 || got.Coverage.UnsupportedPackets != 1 || got.Coverage.Complete {
		t.Fatal("fragmented or unsupported packets were reported complete")
	}
	if len(got.Payloads) != 3 {
		t.Fatal("supported IPv4 UDP and IPv6 UDP payloads were not extracted")
	}
}

func TestTCPFlowsNeverJoinAcrossSections(t *testing.T) {
	const flag = "CTFProof{CROSS_SECTION_BOUNDARY}"
	split := len(flag) / 2
	firstPayload, secondPayload := []byte(flag[:split]), []byte(flag[split:])
	data := append([]byte{}, section(binary.LittleEndian)...)
	data = append(data, idb(binary.LittleEndian, 1, 65535, nil)...)
	data = append(data, epb(binary.LittleEndian, 0, ipv4(6, tcp(1234, 80, 100, 0x18, firstPayload), 0), 0)...)
	data = append(data, section(binary.LittleEndian)...)
	data = append(data, idb(binary.LittleEndian, 1, 65535, nil)...)
	data = append(data, epb(binary.LittleEndian, 0, ipv4(6, tcp(1234, 80, 100+uint32(split), 0x18, secondPayload), 0), 0)...)

	capture := parseForTest(t, data, DefaultLimits())
	extracted, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || !extracted.Coverage.Complete || extracted.Coverage.StreamsReconstructed != 2 || len(extracted.Payloads) != 4 {
		t.Fatal("TCP payloads from distinct sections were combined or omitted")
	}
	rules, err := artifact.NewRules([]string{flag}, nil)
	if err != nil {
		t.Fatal("create exact rule")
	}
	budget, err := artifact.NewBudget(artifact.BudgetLimits{InputBytes: artifact.MaxStreamBytes, OutputBytes: artifact.MaxStreamBytes, Items: artifact.MaxWorkerItems, Findings: artifact.MaxFindings, ResponseBytes: artifact.MaxResponseBytes})
	if err != nil {
		t.Fatal("create scan budget")
	}
	scan, err := ScanPayloads(context.Background(), 14, extracted.Payloads, rules, budget)
	if err != nil || len(scan.Findings) != 0 {
		t.Fatal("flag assembled across unrelated PCAPNG sections")
	}
}
func TestTCPReassemblyOrderRetransmissionGapAndOverlap(t *testing.T) {
	type segmentCase struct {
		seq  uint32
		data []byte
	}
	makeCapture := func(segments ...segmentCase) Capture {
		frames := make([][]byte, 0, len(segments))
		for _, seg := range segments {
			frames = append(frames, ipv4(6, tcp(1, 2, seg.seq, 0x18, seg.data), 0))
		}
		return parseForTest(t, captureBytes(binary.LittleEndian, frames...), DefaultLimits())
	}
	outOfOrder, err := Extract(context.Background(), makeCapture(segmentCase{103, []byte("def")}, segmentCase{100, []byte("abc")}), DefaultLimits())
	if err != nil || outOfOrder.Coverage.StreamsReconstructed != 1 || string(outOfOrder.Payloads[len(outOfOrder.Payloads)-1].Bytes) != "abcdef" {
		t.Fatal("out-of-order contiguous stream was not reassembled")
	}
	retransmit, err := Extract(context.Background(), makeCapture(segmentCase{100, []byte("abc")}, segmentCase{100, []byte("abc")}), DefaultLimits())
	if err != nil || retransmit.Coverage.StreamsReconstructed != 1 || string(retransmit.Payloads[len(retransmit.Payloads)-1].Bytes) != "abc" {
		t.Fatal("identical retransmission was not deduplicated")
	}
	missing, err := Extract(context.Background(), makeCapture(segmentCase{100, []byte("abc")}, segmentCase{106, []byte("xyz")}), DefaultLimits())
	if err != nil || missing.Coverage.MissingSegments == 0 || missing.Coverage.Complete {
		t.Fatal("sequence gap was not incomplete")
	}
	conflict, err := Extract(context.Background(), makeCapture(segmentCase{100, []byte("abcd")}, segmentCase{102, []byte("xxef")}), DefaultLimits())
	if err != nil || conflict.Coverage.ConflictingSegments == 0 || conflict.Coverage.Complete {
		t.Fatal("conflicting overlap was not rejected")
	}
}

func TestTCPFlagAcrossReconstructedSegmentBoundary(t *testing.T) {
	const flag = "CTFProof{STREAM_CANARY}"
	split := len(flag) / 2
	frame1 := ipv4(6, tcp(1234, 80, 10, 0x18, []byte(flag[:split])), 0)
	frame2 := ipv4(6, tcp(1234, 80, 10+uint32(split), 0x18, []byte(flag[split:])), 0)
	capture := parseForTest(t, captureBytes(binary.LittleEndian, frame1, frame2), DefaultLimits())
	extracted, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || extracted.Coverage.StreamsReconstructed != 1 {
		t.Fatal("contiguous stream did not reconstruct")
	}
	rules, _ := artifact.NewRules([]string{flag}, nil)
	budget, _ := artifact.NewBudget(artifact.BudgetLimits{InputBytes: artifact.MaxStreamBytes, OutputBytes: artifact.MaxStreamBytes, Items: artifact.MaxWorkerItems, Findings: artifact.MaxFindings, ResponseBytes: artifact.MaxResponseBytes})
	scan, err := ScanPayloads(context.Background(), 9, extracted.Payloads, rules, budget)
	if err != nil {
		t.Fatal("shared stream scan failed")
	}
	found := false
	for _, f := range scan.Findings {
		if f.Match.OffsetKind == artifact.OffsetTCPStreamBytes {
			found = true
			if len(f.Location.PacketNumbers) != 2 || f.Match.Evidence != "[REDACTED]" {
				t.Fatal("cross-packet finding lost provenance or redaction")
			}
		}
	}
	if !found {
		t.Fatal("flag across TCP segment boundary was missed")
	}
}

func TestTrailingNonPaddingBytesRemainIncomplete(t *testing.T) {
	udpWithTail := append(udp(100, 200, []byte("payload")), []byte("tail")...)
	udpCapture := parseForTest(t, captureBytes(binary.LittleEndian, ipv4(17, udpWithTail, 0)), DefaultLimits())
	udpResult, err := Extract(context.Background(), udpCapture, DefaultLimits())
	if err != nil || udpResult.Coverage.MalformedPackets == 0 || udpResult.Coverage.Complete {
		t.Fatal("bytes beyond the UDP length were silently excluded from coverage")
	}

	frameWithTail := append([]byte{}, ipv4(17, udp(100, 200, []byte("payload")), 0)...)
	frameWithTail = append(frameWithTail, []byte("tail")...)
	frameCapture := parseForTest(t, captureBytes(binary.LittleEndian, frameWithTail), DefaultLimits())
	frameResult, err := Extract(context.Background(), frameCapture, DefaultLimits())
	if err != nil || frameResult.Coverage.MalformedPackets == 0 || frameResult.Coverage.Complete {
		t.Fatal("nonzero Ethernet trailer bytes were silently excluded from coverage")
	}
}
func TestEncryptedCaptureAndTruncatedPacketRemainIncomplete(t *testing.T) {
	tls := []byte{0x17, 3, 3, 0, 4, 1, 2, 3, 4}
	capture := parseForTest(t, captureBytes(binary.LittleEndian, ipv4(6, tcp(50000, 443, 1, 0x18, tls), 0)), DefaultLimits())
	got, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || got.Coverage.EncryptedTraffic != 1 || got.Coverage.Complete {
		t.Fatal("encrypted payload was treated as inspected")
	}
	truncatedFrame := ipv4(17, udp(1, 2, []byte("longer than captured")), 0)
	truncatedFrame = truncatedFrame[:len(truncatedFrame)-3]
	truncated := parseForTest(t, captureBytes(binary.LittleEndian, truncatedFrame), DefaultLimits())
	got, err = Extract(context.Background(), truncated, DefaultLimits())
	if err != nil || got.Coverage.MalformedPackets == 0 || got.Coverage.Complete {
		t.Fatal("truncated packet was treated as fully inspected")
	}
}

func TestUDPSharedScannerFindsUTF8AndBothUTF16Forms(t *testing.T) {
	const flag = "CTFProof{UDP_CANARY}"
	payload := append([]byte("!"), []byte(flag)...)
	payload = append(payload, '?')
	payload = append(payload, encodeUTF16(flag, binary.LittleEndian)...)
	payload = append(payload, '!')
	payload = append(payload, encodeUTF16(flag, binary.BigEndian)...)
	frame := ipv4(17, udp(12000, 12001, payload), 0)
	capture := parseForTest(t, captureBytes(binary.LittleEndian, frame), DefaultLimits())
	extracted, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || !extracted.Coverage.Complete || len(extracted.Payloads) != 1 {
		t.Fatal("UDP payload extraction failed")
	}
	rules, _ := artifact.NewRules([]string{flag}, nil)
	budget, _ := artifact.NewBudget(artifact.BudgetLimits{InputBytes: artifact.MaxStreamBytes, OutputBytes: artifact.MaxStreamBytes, Items: artifact.MaxWorkerItems, Findings: artifact.MaxFindings, ResponseBytes: artifact.MaxResponseBytes})
	scan, err := ScanPayloads(context.Background(), 11, extracted.Payloads, rules, budget)
	if err != nil || len(scan.Findings) != 3 {
		t.Fatal("shared scanner did not detect each exact encoding in the UDP surface")
	}
	for _, finding := range scan.Findings {
		if finding.Match.Evidence != "[REDACTED]" || finding.Location.PacketNumbers[0] != 1 {
			t.Fatal("UDP match lost redaction or packet provenance")
		}
	}
}

func TestTCPConnectionTupleReuseRemainsIncomplete(t *testing.T) {
	first := ipv4(6, tcp(1, 2, 100, 0x02, []byte("old")), 0)
	second := ipv4(6, tcp(1, 2, 500, 0x02, []byte("new")), 0)
	capture := parseForTest(t, captureBytes(binary.LittleEndian, first, second), DefaultLimits())
	got, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || got.Coverage.Complete || got.Coverage.ConflictingSegments == 0 {
		t.Fatal("TCP tuple reuse was treated as a single trustworthy stream")
	}
}

func FuzzParseDoesNotPanic(f *testing.F) {
	f.Add(section(binary.LittleEndian))
	f.Add([]byte("not pcapng"))
	f.Fuzz(func(t *testing.T, data []byte) {
		limits := DefaultLimits()
		limits.MaxCaptureBytes = 1 << 20
		limits.MaxBlockBytes = 1 << 18
		limits.MaxBlocks = 2048
		limits.MaxPackets = 1024
		_, _ = Parse(context.Background(), bytes.NewReader(data), limits)
	})
}

func TestUDPFlagsAtPayloadBoundaries(t *testing.T) {
	const flag = "CTFProof{EDGE}"
	frames := [][]byte{ipv4(17, udp(100, 200, []byte(flag+"tail")), 0), ipv4(17, udp(100, 200, []byte("head"+flag)), 0)}
	capture := parseForTest(t, captureBytes(binary.LittleEndian, frames...), DefaultLimits())
	extracted, err := Extract(context.Background(), capture, DefaultLimits())
	if err != nil || len(extracted.Payloads) != 2 {
		t.Fatal("UDP boundary payloads were not extracted")
	}
	rules, _ := artifact.NewRules([]string{flag}, nil)
	budget, _ := artifact.NewBudget(artifact.BudgetLimits{InputBytes: artifact.MaxStreamBytes, OutputBytes: artifact.MaxStreamBytes, Items: artifact.MaxWorkerItems, Findings: artifact.MaxFindings, ResponseBytes: artifact.MaxResponseBytes})
	scan, err := ScanPayloads(context.Background(), 12, extracted.Payloads, rules, budget)
	if err != nil || len(scan.Findings) != 2 || scan.Findings[0].Match.Offset != 0 || scan.Findings[1].Match.Offset != 4 {
		t.Fatal("flag at a packet payload boundary was missed or misoffset")
	}
}

func TestLimitsCannotExceedTrustedCeilings(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxCaptureBytes++
	if limits.valid() {
		t.Fatal("caller raised the trusted capture ceiling")
	}
	limits = DefaultLimits()
	limits.MaxBufferedStreamBytes++
	if limits.valid() {
		t.Fatal("caller raised the trusted stream-buffer ceiling")
	}
	limits = DefaultLimits()
	limits.MaxPackets++
	if limits.valid() {
		t.Fatal("caller raised the trusted packet ceiling")
	}
	limits = DefaultLimits()
	limits.MaxProcessingTime++
	if limits.valid() {
		t.Fatal("caller raised the trusted processing-time ceiling")
	}
}

func TestExtractEnforcesAggregateStreamBuffersAndConnections(t *testing.T) {
	frames := [][]byte{ipv4(6, tcp(1, 2, 10, 0x18, []byte("abc")), 0), ipv4(6, tcp(3, 4, 20, 0x18, []byte("def")), 0)}
	capture := parseForTest(t, captureBytes(binary.LittleEndian, frames...), DefaultLimits())
	limits := DefaultLimits()
	limits.MaxBufferedStreamBytes = 5
	if _, err := Extract(context.Background(), capture, limits); !errors.Is(err, ErrLimit) {
		t.Fatal("aggregate stream-buffer budget was exceeded")
	}
	limits = DefaultLimits()
	limits.MaxConnections = 1
	if _, err := Extract(context.Background(), capture, limits); !errors.Is(err, ErrLimit) {
		t.Fatal("connection-count budget was exceeded")
	}
}
