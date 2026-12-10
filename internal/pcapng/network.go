package pcapng

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"sort"
	"strconv"
)

type Coverage struct {
	StructureComplete    bool
	MetadataInspected    bool
	SupportedPackets     uint64
	PayloadsExtracted    uint64
	StreamsReconstructed uint64
	EncryptedTraffic     uint64
	UnsupportedPackets   uint64
	FragmentedPackets    uint64
	MalformedPackets     uint64
	MissingSegments      uint64
	ConflictingSegments  uint64
	TruncatedCapture     bool
	Complete             bool
}

type Span struct {
	Start               uint64
	Length              uint64
	PacketNumber        uint64
	BlockOffset         uint64
	PacketPayloadOffset uint64
	Interface           uint32
}

type Payload struct {
	Bytes         []byte
	StreamID      uint32
	SurfaceID     string
	Extraction    string
	Interface     uint32
	PacketNumbers []uint64
	BlockOffsets  []uint64
	Spans         []Span
	Reconstructed bool
}

type Extraction struct {
	Payloads []Payload
	Coverage Coverage
}

type endpoint struct {
	addr netip.Addr
	port uint16
}

type tcpKey struct {
	section uint32
	iface   uint32
	src     endpoint
	dst     endpoint
}

type tcpSegment struct {
	seq    uint32
	data   []byte
	packet Packet
}

type tcpFlow struct {
	segments  []tcpSegment
	synSeq    uint32
	synSeen   bool
	ambiguous bool
}

func Extract(ctx context.Context, capture Capture, limits Limits) (Extraction, error) {
	out := Extraction{Payloads: []Payload{}, Coverage: Coverage{StructureComplete: capture.StructureComplete,
		MetadataInspected: true, TruncatedCapture: capture.Truncated}}
	if ctx == nil || !limits.valid() {
		return out, ErrInvalid
	}
	if capture.BytesRead > limits.MaxCaptureBytes || uint64(len(capture.Packets)) > limits.MaxPackets || uint64(len(capture.Interfaces)) > limits.MaxInterfaces {
		return out, ErrLimit
	}
	var packetBytes uint64
	for _, packet := range capture.Packets {
		if uint64(len(packet.Data)) > uint64(limits.MaxBlockBytes) || uint64(len(packet.Data)) > limits.MaxCaptureBytes-packetBytes {
			return out, ErrLimit
		}
		packetBytes += uint64(len(packet.Data))
	}
	ctx, cancel := context.WithTimeout(ctx, limits.MaxProcessingTime)
	defer cancel()
	flows := make(map[tcpKey]*tcpFlow)
	flowOrder := make([]tcpKey, 0)
	var buffered uint64
	var streamID uint32 = 1
	for _, packet := range capture.Packets {
		if err := ctx.Err(); err != nil {
			out.Coverage.Complete = false
			return out, ErrTimeout
		}
		iface, ok := interfaceFor(capture.Interfaces, packet.Section, packet.Interface)
		if !ok {
			out.Coverage.MalformedPackets++
			continue
		}
		proto, src, dst, payload, fragmented, malformed := networkPayload(packet.Data, iface.LinkType, limits.MaxIPv6Extensions)
		if malformed {
			out.Coverage.MalformedPackets++
			continue
		}
		if fragmented {
			out.Coverage.FragmentedPackets++
			continue
		}
		switch proto {
		case 6:
			srcPort, dstPort, seq, flags, body, ok := parseTCP(payload)
			if !ok {
				out.Coverage.MalformedPackets++
				continue
			}
			if len(body) == 0 {
				out.Coverage.SupportedPackets++
				continue
			}
			if looksEncrypted(srcPort, dstPort, body) {
				out.Coverage.EncryptedTraffic++
				continue
			}
			out.Coverage.SupportedPackets++
			streamID, err := checkedNextID(streamID)
			if err != nil {
				return out, err
			}
			out.Payloads = append(out.Payloads, packetPayload(packet, streamID, "tcp-packet-payload", "tcp-segment", body))
			key := tcpKey{section: packet.Section, iface: packet.Interface, src: endpoint{src, srcPort}, dst: endpoint{dst, dstPort}}
			flow := flows[key]
			if flow == nil {
				if uint64(len(flows)) >= limits.MaxConnections {
					return out, ErrLimit
				}
				flow = &tcpFlow{}
				flows[key] = flow
				flowOrder = append(flowOrder, key)
			}
			if flags&0x02 != 0 {
				if flow.synSeen && flow.synSeq != seq {
					flow.ambiguous = true
				}
				if !flow.synSeen && len(flow.segments) != 0 {
					flow.ambiguous = true
				}
				flow.synSeen, flow.synSeq = true, seq
				seq++
			}
			if uint64(len(body)) > limits.MaxBufferedStreamBytes-buffered {
				return out, ErrLimit
			}
			buffered += uint64(len(body))
			flow.segments = append(flow.segments, tcpSegment{seq: seq, data: append([]byte(nil), body...), packet: packet})
		case 17:
			srcPort, dstPort, body, ok := parseUDP(payload)
			if !ok {
				out.Coverage.MalformedPackets++
				continue
			}
			out.Coverage.SupportedPackets++
			if len(body) == 0 {
				continue
			}
			if looksEncrypted(srcPort, dstPort, body) {
				out.Coverage.EncryptedTraffic++
				continue
			}
			streamID, err := checkedNextID(streamID)
			if err != nil {
				return out, err
			}
			out.Payloads = append(out.Payloads, packetPayload(packet, streamID, "udp-packet-payload", "udp-datagram", body))
		default:
			out.Coverage.UnsupportedPackets++
		}
	}
	for _, key := range flowOrder {
		flow := flows[key]
		if err := ctx.Err(); err != nil {
			return out, ErrTimeout
		}
		reassembled, spans, complete, conflict := reassemble(flow.segments)
		if flow.ambiguous {
			conflict = true
		}
		if conflict {
			out.Coverage.ConflictingSegments++
			continue
		}
		if !complete {
			out.Coverage.MissingSegments++
			continue
		}
		if len(reassembled) == 0 {
			continue
		}
		streamID, err := checkedNextID(streamID)
		if err != nil {
			return out, err
		}
		packetNumbers := uniquePackets(spans)
		blockOffsets := uniqueBlocks(spans)
		out.Payloads = append(out.Payloads, Payload{Bytes: reassembled, StreamID: streamID, SurfaceID: "tcp-reassembled-stream",
			Extraction: "tcp-sequence-reassembly", Interface: spans[0].Interface, PacketNumbers: packetNumbers,
			BlockOffsets: blockOffsets, Spans: spans, Reconstructed: true})
		out.Coverage.StreamsReconstructed++
	}
	out.Coverage.PayloadsExtracted = uint64(len(out.Payloads))
	out.Coverage.Complete = capture.StructureComplete && capture.UnsupportedBlocks == 0 &&
		out.Coverage.UnsupportedPackets == 0 && out.Coverage.FragmentedPackets == 0 &&
		out.Coverage.MalformedPackets == 0 && out.Coverage.MissingSegments == 0 &&
		out.Coverage.ConflictingSegments == 0 && out.Coverage.EncryptedTraffic == 0 && !capture.Truncated
	return out, nil
}

func checkedNextID(current uint32) (uint32, error) {
	if current == ^uint32(0) {
		return 0, ErrLimit
	}
	return current + 1, nil
}

func interfaceFor(interfaces []Interface, section, index uint32) (Interface, bool) {
	for _, iface := range interfaces {
		if iface.Section == section && iface.Index == index {
			return iface, true
		}
	}
	return Interface{}, false
}

func packetPayload(packet Packet, id uint32, surface, extraction string, data []byte) Payload {
	return Payload{Bytes: data, StreamID: id, SurfaceID: surface, Extraction: extraction, Interface: packet.Interface,
		PacketNumbers: []uint64{packet.Number}, BlockOffsets: []uint64{packet.BlockOffset},
		Spans: []Span{{Start: 0, Length: uint64(len(data)), PacketNumber: packet.Number, BlockOffset: packet.BlockOffset, Interface: packet.Interface}}}
}

func networkPayload(frame []byte, linkType uint16, maxExt uint8) (uint8, netip.Addr, netip.Addr, []byte, bool, bool) {
	if linkType != 1 {
		return 0, netip.Addr{}, netip.Addr{}, nil, false, false
	}
	if len(frame) < 14 {
		return 0, netip.Addr{}, netip.Addr{}, nil, false, true
	}
	etherType, offset := binary.BigEndian.Uint16(frame[12:14]), 14
	for i := 0; (etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100) && i < 4; i++ {
		if len(frame) < offset+4 {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	switch etherType {
	case 0x0800:
		if len(frame) < offset+20 || frame[offset]>>4 != 4 {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		hlen := int(frame[offset]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(frame[offset+2 : offset+4]))
		if hlen < 20 || total < hlen || len(frame) < offset+total {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		if !allZero(frame[offset+total:]) {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		frag := binary.BigEndian.Uint16(frame[offset+6 : offset+8])
		if frag&0x8000 != 0 {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		src := netip.AddrFrom4([4]byte(frame[offset+12 : offset+16]))
		dst := netip.AddrFrom4([4]byte(frame[offset+16 : offset+20]))
		if frag&0x3fff != 0 {
			return 0, src, dst, nil, true, false
		}
		return frame[offset+9], src, dst, frame[offset+hlen : offset+total], false, false
	case 0x86dd:
		if len(frame) < offset+40 || frame[offset]>>4 != 6 {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		plen := int(binary.BigEndian.Uint16(frame[offset+4 : offset+6]))
		if plen == 0 || len(frame) < offset+40+plen {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		if !allZero(frame[offset+40+plen:]) {
			return 0, netip.Addr{}, netip.Addr{}, nil, false, true
		}
		src := netip.AddrFrom16([16]byte(frame[offset+8 : offset+24]))
		dst := netip.AddrFrom16([16]byte(frame[offset+24 : offset+40]))
		next, pos, end, count := frame[offset+6], offset+40, offset+40+plen, uint8(0)
		for next == 0 || next == 43 || next == 44 || next == 51 || next == 60 {
			count++
			if count > maxExt || pos+2 > end {
				return 0, src, dst, nil, false, true
			}
			if next == 44 {
				return 0, src, dst, nil, true, false
			}
			old := next
			next = frame[pos]
			length := 0
			if old == 51 {
				length = (int(frame[pos+1]) + 2) * 4
			} else {
				length = (int(frame[pos+1]) + 1) * 8
			}
			if length < 8 || pos+length > end {
				return 0, src, dst, nil, false, true
			}
			pos += length
		}
		return next, src, dst, frame[pos:end], false, false
	default:
		return 0, netip.Addr{}, netip.Addr{}, nil, false, false
	}
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}
func parseTCP(data []byte) (uint16, uint16, uint32, uint8, []byte, bool) {
	if len(data) < 20 {
		return 0, 0, 0, 0, nil, false
	}
	hlen := int(data[12]>>4) * 4
	if hlen < 20 || hlen > len(data) {
		return 0, 0, 0, 0, nil, false
	}
	return binary.BigEndian.Uint16(data[:2]), binary.BigEndian.Uint16(data[2:4]),
		binary.BigEndian.Uint32(data[4:8]), data[13], data[hlen:], true
}

func parseUDP(data []byte) (uint16, uint16, []byte, bool) {
	if len(data) < 8 {
		return 0, 0, nil, false
	}
	length := int(binary.BigEndian.Uint16(data[4:6]))
	if length < 8 || length != len(data) {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint16(data[:2]), binary.BigEndian.Uint16(data[2:4]), data[8:length], true
}

func looksEncrypted(srcPort, dstPort uint16, payload []byte) bool {
	// Well-known encrypted transport ports are conservatively incomplete;
	// unusual ports are covered when a TLS record header is recognizable.
	if srcPort == 443 || dstPort == 443 || srcPort == 8443 || dstPort == 8443 {
		return true
	}
	return len(payload) >= 5 && payload[0] >= 0x14 && payload[0] <= 0x17 && payload[1] == 3 && payload[2] <= 4
}
func reassemble(segments []tcpSegment) ([]byte, []Span, bool, bool) {
	if len(segments) == 0 {
		return nil, nil, true, false
	}
	base := segments[0].seq
	sort.SliceStable(segments, func(i, j int) bool { return int32(segments[i].seq-base) < int32(segments[j].seq-base) })
	stream := make([]byte, 0)
	spans := make([]Span, 0, len(segments))
	first := segments[0].seq
	for _, seg := range segments {
		delta := int32(seg.seq - first)
		if delta < 0 {
			return nil, nil, false, true
		}
		start := uint64(delta)
		if start > uint64(len(stream)) {
			return nil, nil, false, false
		}
		overlap := uint64(len(stream)) - start
		if overlap > uint64(len(seg.data)) {
			overlap = uint64(len(seg.data))
		}
		if overlap > 0 {
			existingStart := int(start)
			if existingStart+int(overlap) > len(stream) || !bytes.Equal(stream[existingStart:existingStart+int(overlap)], seg.data[:overlap]) {
				return nil, nil, false, true
			}
		}
		if overlap == uint64(len(seg.data)) {
			continue
		} // exact retransmission or fully covered identical overlap
		newStart := uint64(len(stream))
		tail := seg.data[overlap:]
		stream = append(stream, tail...)
		spans = append(spans, Span{Start: newStart, Length: uint64(len(tail)), PacketNumber: seg.packet.Number,
			BlockOffset: seg.packet.BlockOffset, PacketPayloadOffset: overlap, Interface: seg.packet.Interface})
	}
	return stream, spans, true, false
}

func uniquePackets(spans []Span) []uint64 {
	m := map[uint64]bool{}
	out := []uint64{}
	for _, s := range spans {
		if !m[s.PacketNumber] {
			m[s.PacketNumber] = true
			out = append(out, s.PacketNumber)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
func uniqueBlocks(spans []Span) []uint64 {
	m := map[uint64]bool{}
	out := []uint64{}
	for _, s := range spans {
		if !m[s.BlockOffset] {
			m[s.BlockOffset] = true
			out = append(out, s.BlockOffset)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// PacketLabel is a stable location label for concise diagnostics.
func PacketLabel(number uint64) string { return "packet-" + strconv.FormatUint(number, 10) }
