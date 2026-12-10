package pcapng

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

var (
	ErrInvalid    = errors.New("pcapng input is invalid")
	ErrLimit      = errors.New("pcapng resource limit exceeded")
	ErrTimeout    = errors.New("pcapng processing deadline exceeded")
	ErrIncomplete = errors.New("pcapng inspection incomplete")
)

const (
	shbType uint32 = 0x0a0d0d0a
	idbType uint32 = 1
	spbType uint32 = 3
	epbType uint32 = 6
	bomLE   uint32 = 0x1a2b3c4d
	bomBE   uint32 = 0x4d3c2b1a
)

type Limits struct {
	MaxCaptureBytes        uint64
	MaxBlockBytes          uint32
	MaxBlocks              uint64
	MaxPackets             uint64
	MaxInterfaces          uint64
	MaxBufferedStreamBytes uint64
	MaxConnections         uint64
	MaxIPv6Extensions      uint8
	MaxProcessingTime      time.Duration
}

func DefaultLimits() Limits {
	return Limits{MaxCaptureBytes: 16 << 20, MaxBlockBytes: 1 << 20, MaxBlocks: 100000, MaxPackets: 10000,
		MaxInterfaces: 64, MaxBufferedStreamBytes: 4 << 20, MaxConnections: 1024, MaxIPv6Extensions: 8,
		MaxProcessingTime: 5 * time.Second}
}

func (l Limits) valid() bool {
	trusted := DefaultLimits()
	return l.MaxCaptureBytes >= 28 && l.MaxCaptureBytes <= trusted.MaxCaptureBytes &&
		l.MaxBlockBytes >= 28 && l.MaxBlockBytes <= trusted.MaxBlockBytes &&
		l.MaxBlocks > 0 && l.MaxBlocks <= trusted.MaxBlocks &&
		l.MaxPackets > 0 && l.MaxPackets <= trusted.MaxPackets &&
		l.MaxInterfaces > 0 && l.MaxInterfaces <= trusted.MaxInterfaces &&
		l.MaxConnections > 0 && l.MaxConnections <= trusted.MaxConnections &&
		l.MaxBufferedStreamBytes > 0 && l.MaxBufferedStreamBytes <= trusted.MaxBufferedStreamBytes &&
		l.MaxIPv6Extensions > 0 && l.MaxIPv6Extensions <= trusted.MaxIPv6Extensions &&
		l.MaxProcessingTime > 0 && l.MaxProcessingTime <= trusted.MaxProcessingTime
}

type Interface struct {
	Section             uint32
	Index               uint32
	LinkType            uint16
	SnapLength          uint32
	Name                string
	TimestampResolution uint8
	TimestampOffset     int64
}

type Packet struct {
	Number         uint64
	Section        uint32
	Interface      uint32
	BlockOffset    uint64
	Timestamp      uint64
	HasTimestamp   bool
	OriginalLength uint32
	Data           []byte
}

type Capture struct {
	BytesRead         uint64
	Blocks            uint64
	Sections          uint32
	Packets           []Packet
	Interfaces        []Interface
	UnsupportedBlocks uint64
	Truncated         bool
	StructureComplete bool
}

type countedReader struct {
	r    io.Reader
	read uint64
	max  uint64
}

func (r *countedReader) Read(p []byte) (int, error) {
	if r.read >= r.max {
		var probe [1]byte
		n, err := r.r.Read(probe[:])
		if n < 0 || n > 1 {
			return 0, ErrInvalid
		}
		if n > 0 {
			return 0, ErrLimit
		}
		if err == io.EOF {
			return 0, io.EOF
		}
		if err != nil {
			return 0, err
		}
		return 0, ErrLimit
	}
	remaining := r.max - r.read
	if uint64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := r.r.Read(p)
	if n < 0 || n > len(p) {
		return 0, ErrInvalid
	}
	r.read += uint64(n)
	return n, err
}

// Parse reads a bounded PCAPNG capture. Packet Data slices refer to bounded
// block buffers owned by the returned Capture; packet data is not copied.
func Parse(ctx context.Context, input io.Reader, limits Limits) (Capture, error) {
	out := Capture{Packets: []Packet{}, Interfaces: []Interface{}}
	if ctx == nil || input == nil || !limits.valid() {
		return out, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, limits.MaxProcessingTime)
	defer cancel()
	r := &countedReader{r: input, max: limits.MaxCaptureBytes}
	var order binary.ByteOrder
	var interfaces []Interface
	var section uint32
	var blockOffset uint64
	var sectionRemaining int64 = -1

	for {
		if ctx.Err() != nil {
			out.BytesRead = r.read
			return out, ErrTimeout
		}
		var hdr [8]byte
		n, err := io.ReadFull(r, hdr[:])
		if err == io.EOF && n == 0 {
			break
		}
		if err != nil {
			out.Truncated = true
			out.BytesRead = r.read
			if errors.Is(err, ErrLimit) {
				return out, ErrLimit
			}
			return out, ErrInvalid
		}
		if out.Blocks >= limits.MaxBlocks {
			out.BytesRead = r.read
			return out, ErrLimit
		}
		isSHB := binary.LittleEndian.Uint32(hdr[:4]) == shbType
		blockOrder := order
		prefix := make([]byte, 8)
		copy(prefix, hdr[:])
		if isSHB {
			if sectionRemaining >= 0 && sectionRemaining != 0 {
				out.BytesRead = r.read
				return out, ErrInvalid
			}
			var bom [4]byte
			if _, err := io.ReadFull(r, bom[:]); err != nil {
				out.Truncated = true
				out.BytesRead = r.read
				return out, ErrInvalid
			}
			switch binary.LittleEndian.Uint32(bom[:]) {
			case bomLE:
				blockOrder = binary.LittleEndian
			case bomBE:
				blockOrder = binary.BigEndian
			default:
				out.BytesRead = r.read
				return out, ErrInvalid
			}
			order = blockOrder
			prefix = append(prefix, bom[:]...)
		} else if order == nil {
			out.BytesRead = r.read
			return out, ErrInvalid
		}
		length := blockOrder.Uint32(hdr[4:8])
		blockType := blockOrder.Uint32(hdr[:4])
		if blockType == idbType && uint64(len(out.Interfaces)) >= limits.MaxInterfaces {
			out.BytesRead = r.read
			return out, ErrLimit
		}
		if (blockType == epbType || blockType == spbType) && uint64(len(out.Packets)) >= limits.MaxPackets {
			out.BytesRead = r.read
			return out, ErrLimit
		}
		minimum := uint32(12)
		if isSHB {
			minimum = 28
		}
		if length < minimum || length%4 != 0 || uint64(length) < uint64(len(prefix))+4 {
			out.BytesRead = r.read
			return out, ErrInvalid
		}
		if length > limits.MaxBlockBytes || uint64(length) > limits.MaxCaptureBytes-blockOffset {
			out.BytesRead = r.read
			return out, ErrLimit
		}
		block := make([]byte, int(length))
		copy(block, prefix)
		if _, err := io.ReadFull(r, block[len(prefix):]); err != nil {
			out.Truncated = true
			out.BytesRead = r.read
			if errors.Is(err, ErrLimit) {
				return out, ErrLimit
			}
			return out, ErrInvalid
		}
		if blockOrder.Uint32(block[len(block)-4:]) != length {
			out.BytesRead = r.read
			return out, ErrInvalid
		}

		out.Blocks++

		if isSHB {
			if blockOrder.Uint16(block[12:14]) != 1 || blockOrder.Uint16(block[14:16]) != 0 {
				out.BytesRead = r.read
				return out, ErrInvalid
			}
			sectionRaw := blockOrder.Uint64(block[16:24])
			if sectionRaw != ^uint64(0) && sectionRaw > uint64(^uint64(0)>>1) {
				out.BytesRead = r.read
				return out, ErrInvalid
			}
			sectionLength := int64(sectionRaw)
			if sectionLength < -1 {
				out.BytesRead = r.read
				return out, ErrInvalid
			}
			section++
			out.Sections = section
			interfaces = []Interface{}
			if err := parseOptions(block[24:len(block)-4], blockOrder, nil); err != nil {
				out.BytesRead = r.read
				return out, err
			}
			sectionRemaining = sectionLength
		} else {
			if sectionRemaining >= 0 {
				sectionRemaining -= int64(length)
				if sectionRemaining < 0 {
					out.BytesRead = r.read
					return out, ErrInvalid
				}
			}
			switch blockOrder.Uint32(block[:4]) {
			case idbType:
				if len(block) < 20 {
					out.BytesRead = r.read
					return out, ErrInvalid
				}

				iface := Interface{Section: section, Index: uint32(len(interfaces)), LinkType: blockOrder.Uint16(block[8:10]),
					SnapLength: blockOrder.Uint32(block[12:16]), TimestampResolution: 6}
				if err := parseOptions(block[16:len(block)-4], blockOrder, &iface); err != nil {
					out.BytesRead = r.read
					return out, err
				}
				interfaces = append(interfaces, iface)
				out.Interfaces = append(out.Interfaces, iface)
			case epbType:
				p, err := parseEPB(block, blockOrder, section, interfaces)
				if err != nil {
					out.BytesRead = r.read
					return out, err
				}
				p.BlockOffset = blockOffset

				p.Number = uint64(len(out.Packets)) + 1
				out.Packets = append(out.Packets, p)
			case spbType:
				p, err := parseSPB(block, blockOrder, section, interfaces)
				if err != nil {
					out.BytesRead = r.read
					return out, err
				}
				p.BlockOffset = blockOffset

				p.Number = uint64(len(out.Packets)) + 1
				out.Packets = append(out.Packets, p)
			default:
				out.UnsupportedBlocks++
			}
		}
		blockOffset += uint64(length)
	}
	out.BytesRead = r.read
	if ctx.Err() != nil {
		return out, ErrTimeout
	}
	if out.Sections == 0 || out.Blocks == 0 || r.read != blockOffset || sectionRemaining > 0 {
		return out, ErrInvalid
	}
	out.StructureComplete = out.UnsupportedBlocks == 0 && !out.Truncated
	return out, nil
}

func parseOptions(data []byte, order binary.ByteOrder, iface *Interface) error {
	for offset := 0; offset < len(data); {
		if len(data)-offset < 4 {
			return ErrInvalid
		}
		code := order.Uint16(data[offset : offset+2])
		length := int(order.Uint16(data[offset+2 : offset+4]))
		offset += 4
		if code == 0 {
			if length != 0 {
				return ErrInvalid
			}
			for _, b := range data[offset:] {
				if b != 0 {
					return ErrInvalid
				}
			}
			return nil
		}
		padded := (length + 3) &^ 3
		if length > len(data)-offset || padded > len(data)-offset {
			return ErrInvalid
		}
		value := data[offset : offset+length]
		for _, pad := range data[offset+length : offset+padded] {
			if pad != 0 {
				return ErrInvalid
			}
		}
		switch code {
		case 2:
			if iface != nil {
				iface.Name = string(value)
			}
		case 9:
			if iface != nil {
				if len(value) != 1 {
					return ErrInvalid
				}
				iface.TimestampResolution = value[0]
			}
		case 14:
			if iface != nil {
				if len(value) != 8 {
					return ErrInvalid
				}
				iface.TimestampOffset = int64(order.Uint64(value))
			}
		}
		offset += padded
	}
	return nil
}

func parseEPB(block []byte, order binary.ByteOrder, section uint32, interfaces []Interface) (Packet, error) {
	if len(block) < 32 {
		return Packet{}, ErrInvalid
	}
	id := order.Uint32(block[8:12])
	if uint64(id) >= uint64(len(interfaces)) {
		return Packet{}, ErrInvalid
	}
	capLen := order.Uint32(block[20:24])
	origLen := order.Uint32(block[24:28])
	if capLen > origLen || uint64(capLen) > uint64(len(block)-32) {
		return Packet{}, ErrInvalid
	}
	padded := (uint64(capLen) + 3) &^ 3
	if padded > uint64(len(block)-32) {
		return Packet{}, ErrInvalid
	}
	iface := interfaces[id]
	if iface.SnapLength != 0 && capLen > iface.SnapLength {
		return Packet{}, ErrInvalid
	}
	optStart := 28 + int(padded)
	if optStart > len(block)-4 {
		return Packet{}, ErrInvalid
	}
	for _, pad := range block[28+int(capLen) : optStart] {
		if pad != 0 {
			return Packet{}, ErrInvalid
		}
	}
	if err := parseOptions(block[optStart:len(block)-4], order, nil); err != nil {
		return Packet{}, err
	}
	ts := uint64(order.Uint32(block[12:16]))<<32 | uint64(order.Uint32(block[16:20]))
	return Packet{Section: section, Interface: iface.Index, Timestamp: ts, HasTimestamp: true,
		OriginalLength: origLen, Data: block[28 : 28+int(capLen)]}, nil
}

func parseSPB(block []byte, order binary.ByteOrder, section uint32, interfaces []Interface) (Packet, error) {
	if len(block) < 16 || len(interfaces) == 0 {
		return Packet{}, ErrInvalid
	}
	origLen := order.Uint32(block[8:12])
	iface := interfaces[0]
	capLen := origLen
	if iface.SnapLength != 0 && capLen > iface.SnapLength {
		capLen = iface.SnapLength
	}
	padded := (uint64(capLen) + 3) &^ 3
	if padded != uint64(len(block)-16) {
		return Packet{}, ErrInvalid
	}
	for _, pad := range block[12+int(capLen) : len(block)-4] {
		if pad != 0 {
			return Packet{}, ErrInvalid
		}
	}
	return Packet{Section: section, Interface: iface.Index, OriginalLength: origLen, Data: block[12 : 12+int(capLen)]}, nil
}
