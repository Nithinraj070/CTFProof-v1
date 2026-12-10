package pcapng

import (
	"context"
	"io"

	"ctfproof.local/ctfproof/internal/artifact"
)

type CaptureSummary struct {
	BytesRead         uint64
	Blocks            uint64
	Sections          uint32
	PacketCount       uint64
	InterfaceCount    uint64
	UnsupportedBlocks uint64
	Truncated         bool
	StructureComplete bool
}

type Inspection struct {
	Capture  CaptureSummary
	Coverage Coverage
	Scan     ScanResult
}

// Complete reports whether structure, supported packet content, and all
// extracted scan surfaces were covered. It is not release eligibility.
func (i Inspection) Complete() bool {
	return i.Capture.StructureComplete && i.Coverage.Complete && i.Scan.CoverageComplete
}

// Inspect parses and scans PCAPNG surfaces with the shared artifact byte
// engine. Its result contains summaries and redacted findings, never raw packet
// or application payload bytes. It does not activate a production profile.
func Inspect(ctx context.Context, sourceID uint32, input io.Reader, rules artifact.Rules, budget *artifact.Budget, limits Limits) (Inspection, error) {
	var result Inspection
	if ctx == nil || !limits.valid() {
		return result, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, limits.MaxProcessingTime)
	defer cancel()
	capture, err := Parse(ctx, input, limits)
	result.Capture = CaptureSummary{
		BytesRead: capture.BytesRead, Blocks: capture.Blocks, Sections: capture.Sections,
		PacketCount: uint64(len(capture.Packets)), InterfaceCount: uint64(len(capture.Interfaces)),
		UnsupportedBlocks: capture.UnsupportedBlocks, Truncated: capture.Truncated,
		StructureComplete: capture.StructureComplete,
	}
	if err != nil {
		return result, err
	}
	extraction, err := Extract(ctx, capture, limits)
	result.Coverage = extraction.Coverage
	if err != nil {
		return result, err
	}
	scan, err := ScanPayloads(ctx, sourceID, extraction.Payloads, rules, budget)
	result.Scan = scan
	return result, err
}

type Provenance struct {
	Interface     uint32
	PacketNumbers []uint64
	BlockOffsets  []uint64
	PacketOffsets []uint64
	Extraction    string
	StreamOffset  uint64
}

type Finding struct {
	Match    artifact.Finding
	Location Provenance
}

type ScanResult struct {
	Findings         []Finding
	ScannedPayloads  uint64
	CoverageComplete bool
}

func ScanPayloads(ctx context.Context, sourceID uint32, payloads []Payload, rules artifact.Rules, budget *artifact.Budget) (ScanResult, error) {
	out := ScanResult{Findings: []Finding{}, CoverageComplete: true}
	if ctx == nil || sourceID == 0 || !rules.Valid() || budget == nil || len(payloads) > int(2*DefaultLimits().MaxPackets) {
		return out, artifact.ErrInvalid
	}
	var payloadBytes uint64
	for _, payload := range payloads {
		if uint64(len(payload.Bytes)) > DefaultLimits().MaxCaptureBytes+DefaultLimits().MaxBufferedStreamBytes-payloadBytes {
			return out, artifact.ErrBudget
		}
		payloadBytes += uint64(len(payload.Bytes))
	}
	for _, payload := range payloads {
		if err := ctx.Err(); err != nil {
			out.CoverageComplete = false
			return out, artifact.ErrBudget
		}
		if len(payload.Bytes) == 0 || payload.StreamID == 0 || len(payload.Spans) == 0 ||
			(payload.Reconstructed && payload.Extraction != "tcp-sequence-reassembly") {
			out.CoverageComplete = false
			return out, artifact.ErrInvalid
		}
		offsetKind := artifact.OffsetPacketPayloadBytes
		if payload.Reconstructed {
			offsetKind = artifact.OffsetTCPStreamBytes
		}
		descriptor := artifact.StreamDescriptor{SourceID: sourceID, StreamID: payload.StreamID, Format: artifact.FormatRawBytes,
			HandlerVersion: artifact.RawByteScannerVersion, SurfaceID: payload.SurfaceID, OffsetKind: offsetKind}
		scan, err := artifact.ScanBytes(ctx, reader(payload.Bytes), descriptor, rules, budget)
		if err != nil || !scan.CoverageComplete {
			out.Findings = append(out.Findings, mapFindings(scan.Findings, payload)...)
			out.CoverageComplete = false
			if err != nil {
				return out, err
			}
			return out, ErrIncomplete
		}
		out.ScannedPayloads++
		out.Findings = append(out.Findings, mapFindings(scan.Findings, payload)...)
	}
	return out, nil
}

type byteReader struct {
	data []byte
	pos  int
}

func reader(data []byte) io.Reader { return &byteReader{data: data} }
func (r *byteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func mapFindings(matches []artifact.Finding, payload Payload) []Finding {
	out := make([]Finding, 0, len(matches))
	for _, match := range matches {
		start, end := match.Offset, match.Offset+uint64(match.Length)
		location := Provenance{Interface: payload.Interface, PacketNumbers: []uint64{}, BlockOffsets: []uint64{}, PacketOffsets: []uint64{},
			Extraction: payload.Extraction, StreamOffset: match.Offset}
		seenPackets, seenBlocks := map[uint64]bool{}, map[uint64]bool{}
		for _, span := range payload.Spans {
			spanEnd := span.Start + span.Length
			if end <= span.Start || start >= spanEnd {
				continue
			}
			if !seenPackets[span.PacketNumber] {
				seenPackets[span.PacketNumber] = true
				location.PacketNumbers = append(location.PacketNumbers, span.PacketNumber)
			}
			if !seenBlocks[span.BlockOffset] {
				seenBlocks[span.BlockOffset] = true
				location.BlockOffsets = append(location.BlockOffsets, span.BlockOffset)
			}
			if start > span.Start {
				location.PacketOffsets = append(location.PacketOffsets, span.PacketPayloadOffset+start-span.Start)
			} else {
				location.PacketOffsets = append(location.PacketOffsets, span.PacketPayloadOffset)
			}
		}
		match.OffsetKind = func() artifact.OffsetKind {
			if payload.Reconstructed {
				return artifact.OffsetTCPStreamBytes
			}
			return artifact.OffsetPacketPayloadBytes
		}()
		out = append(out, Finding{Match: match, Location: location})
	}
	return out
}
