package artifact

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"

	"ctfproof.local/ctfproof/internal/limits"
)

// GZIPTextResult describes one experimental, single-member GZIP text scan.
// It contains no source path, decompressed bytes, or matched value. This
// handler is not registered or activated by the production inspection flow.
type GZIPTextResult struct {
	Disposition      Disposition
	CoverageComplete bool
	SourceID         uint32
	ParentID         uint32
	StreamID         uint32
	InputBytes       uint64
	OutputBytes      uint64
	Findings         []Finding
}

// InspectGZIPText strictly decodes one RFC 1952 member and scans its UTF-8
// payload. The current profile accepts only a fixed header (no optional
// fields), one member, a valid trailer, and exact input consumption.
//
// The caller supplies captured bytes; this function performs no filesystem,
// network, or process activity. OS resource isolation remains a separate gate
// before any future activation. Calls sharing a release budget must be
// dispatched sequentially so the allowance check and actual byte charge form
// a hard aggregate cap across handlers.
func InspectGZIPText(ctx context.Context, input []byte, descriptor StreamDescriptor, rules Rules, budget *Budget) (GZIPTextResult, error) {
	result := GZIPTextResult{
		Disposition: DispositionPartial,
		InputBytes:  uint64(len(input)),
	}
	if descriptor.validate() != nil || descriptor.Format != FormatGZIP || descriptor.HandlerVersion != "gzip-single-v1" ||
		descriptor.SurfaceID != "decompressed-stream" || ctx == nil || !rules.Valid() || budget == nil {
		return result, ErrInvalid
	}
	result.SourceID, result.ParentID, result.StreamID = descriptor.SourceID, descriptor.ParentID, descriptor.StreamID
	if err := ctx.Err(); err != nil {
		return result, ErrBudget
	}
	if len(input) == 0 || uint64(len(input)) > limits.MaxArchiveInputBytes {
		return result, ErrBudget
	}
	// Count the captured representation once before inspecting its header or
	// invoking the inflater. ScanUTF8 separately charges decoded detector input.
	if budget.ChargeInput(uint64(len(input))) != nil {
		return result, ErrBudget
	}
	if len(input) < 10 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 8 {
		return result, ErrInvalid
	}
	// RFC 1952 flags: FTEXT is advisory and optional fields are not in this
	// deliberately restricted profile. All bits must be zero.
	if input[3] != 0 {
		result.Disposition = DispositionUnsupported
		return result, ErrUnsupported
	}
	if uint64(len(input)) < 20 {
		return result, ErrInvalid
	}

	// Bound actual output to the stricter of the existing per-entry limit and
	// 100 times the compressed DEFLATE payload. The fixed profile has a
	// ten-byte header and eight-byte trailer, and the exact-consumption check
	// below rejects bytes that would make this accounting ambiguous.
	outputLimit := limits.MaxArchiveEntryOutputBytes
	compressedPayloadBytes := uint64(len(input) - 18)
	ratioLimit := compressedPayloadBytes * limits.MaxArchiveExpansionRatio
	if ratioLimit < outputLimit {
		outputLimit = ratioLimit
	}
	source := bytes.NewReader(input)
	decoder, err := gzip.NewReader(source)
	if err != nil {
		return result, ErrInvalid
	}
	decoder.Multistream(false)
	stream := &boundedGZIPTextReader{ctx: ctx, reader: decoder, budget: budget, maxOutput: outputLimit}
	scan, scanErr := ScanUTF8(ctx, stream, descriptor, rules, budget)
	closeErr := decoder.Close()
	result.Findings = scan.Findings
	result.OutputBytes = stream.outputBytes
	if stream.failure != nil {
		return result, stream.failure
	}
	if ctx.Err() != nil || scanErr == ErrBudget {
		return result, ErrBudget
	}
	if scanErr != nil || closeErr != nil || !scan.CoverageComplete {
		return result, ErrInvalid
	}
	// Multistream(false) leaves the bytes.Reader at the exact end of the first
	// member. Any remaining byte is trailing data or another member.
	if source.Len() != 0 {
		return result, ErrInvalid
	}
	result.Disposition = DispositionFullyInspected
	result.CoverageComplete = true
	return result, nil
}

// boundedGZIPTextReader checks release-wide output allowance before each
// inflater read and charges the actual expanded bytes before exposing them to
// ScanUTF8. It uses at most the scanner's fixed read buffer plus a one-byte
// sentinel at a limit boundary; it never buffers the whole decompressed file.
// A single DEFLATE Read can still consume CPU before returning, so process
// isolation is required before this candidate can be activated.
type boundedGZIPTextReader struct {
	ctx         context.Context
	reader      io.Reader
	budget      *Budget
	maxOutput   uint64
	outputBytes uint64
	probedEOF   bool
	failure     error
}

func (r *boundedGZIPTextReader) Read(p []byte) (int, error) {
	if r.failure != nil {
		return 0, r.failure
	}
	if err := r.ctx.Err(); err != nil {
		r.failure = ErrBudget
		return 0, r.failure
	}
	if len(p) == 0 {
		return 0, nil
	}
	remaining := r.maxOutput - r.outputBytes
	shared := r.budget.outputRemaining()
	if shared < remaining {
		remaining = shared
	}
	if remaining == 0 {
		if r.probedEOF {
			r.failure = ErrBudget
			return 0, r.failure
		}
		r.probedEOF = true
		var sentinel [1]byte
		n, err := r.reader.Read(sentinel[:])
		if n > 0 {
			r.outputBytes += uint64(n) // report the observed over-budget byte.
			r.failure = ErrBudget
			return 0, r.failure
		}
		if err != io.EOF {
			if r.ctx.Err() != nil {
				r.failure = ErrBudget
			} else {
				r.failure = ErrInvalid
			}
			return 0, r.failure
		}
		return 0, io.EOF
	}
	if uint64(len(p)) > remaining {
		p = p[:int(remaining)]
	}
	n, err := r.reader.Read(p)
	if n > 0 {
		r.outputBytes += uint64(n)
		if r.budget.ChargeOutput(uint64(n)) != nil {
			r.failure = ErrBudget
			return 0, r.failure
		}
	}
	if r.ctx.Err() != nil {
		r.failure = ErrBudget
		return 0, r.failure
	}
	if n > 0 && bytes.IndexByte(p[:n], 0) >= 0 {
		r.failure = ErrUnsupported
		return 0, r.failure
	}
	if err != nil && err != io.EOF {
		r.failure = ErrInvalid
		return 0, r.failure
	}
	return n, err
}

func (b *Budget) outputRemaining() uint64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.output >= b.max.OutputBytes {
		return 0
	}
	return b.max.OutputBytes - b.output
}
