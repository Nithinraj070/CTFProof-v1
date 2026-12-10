package artifact

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"strconv"
	"unicode/utf16"
)

const RawByteScannerVersion = "raw-byte-scan-v1"

type bytePattern struct {
	data    []byte
	surface string
}

// ScanBytes searches arbitrary captured bytes for exact declared flag values
// represented as UTF-8, UTF-16LE, or UTF-16BE. It uses the shared Rules,
// Finding, and parent-owned Budget contracts. It does not decode or claim to
// inspect the containing file format.
func ScanBytes(ctx context.Context, reader io.Reader, descriptor StreamDescriptor, rules Rules, budget *Budget) (ScanResult, error) {
	result := ScanResult{Disposition: DispositionNotInspected}
	if ctx == nil || reader == nil || descriptor.validate() != nil || !rules.Valid() || budget == nil ||
		descriptor.Format != FormatRawBytes || descriptor.HandlerVersion != RawByteScannerVersion ||
		descriptor.OffsetKind != OffsetSourceBytes {
		return result, ErrInvalid
	}
	patterns := makeBytePatterns(rules.exact)
	maxPattern := 0
	for _, pattern := range patterns {
		if len(pattern.data) > maxPattern {
			maxPattern = len(pattern.data)
		}
	}
	result.Disposition = DispositionPartial
	buffer := make([]byte, ScanChunkBytes)
	carry := make([]byte, 0, maxPattern)
	found := make(map[string]Finding)
	for {
		if ctx.Err() != nil {
			result.Findings = orderedFindings(found)
			return result, ErrBudget
		}
		usage := budget.Usage()
		remaining := MaxStreamBytes - result.BytesRead
		budgetRemaining := budget.max.InputBytes - usage.InputBytes
		if budgetRemaining < remaining {
			remaining = budgetRemaining
		}
		readSize := len(buffer)
		if remaining == 0 {
			readSize = 1 // one-byte probe distinguishes exact limit from overflow
		} else if remaining < uint64(readSize) {
			readSize = int(remaining)
		}
		n, readErr := reader.Read(buffer[:readSize])
		if n < 0 || n > readSize {
			result.Findings = orderedFindings(found)
			return result, ErrInvalid
		}
		if n > 0 {
			if uint64(n) > MaxStreamBytes-result.BytesRead || uint64(n) > budgetRemaining || budget.ChargeInput(uint64(n)) != nil {
				result.BytesRead += uint64(n)
				result.Findings = orderedFindings(found)
				return result, ErrBudget
			}
			chunk := make([]byte, len(carry)+n)
			copy(chunk, carry)
			copy(chunk[len(carry):], buffer[:n])
			base := result.BytesRead - uint64(len(carry))
			result.BytesRead += uint64(n)
			if err := matchBytePatterns(ctx, chunk, base, descriptor, patterns, found, budget); err != nil {
				result.Findings = orderedFindings(found)
				return result, err
			}
			keep := 0
			if maxPattern > 0 {
				keep = maxPattern - 1
			}
			if keep > len(chunk) {
				keep = len(chunk)
			}
			carry = append(carry[:0], chunk[len(chunk)-keep:]...)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil || n == 0 {
			result.Findings = orderedFindings(found)
			return result, ErrInvalid
		}
	}
	if ctx.Err() != nil {
		result.Findings = orderedFindings(found)
		return result, ErrBudget
	}
	result.Findings = orderedFindings(found)
	result.Disposition = DispositionFullyInspected
	result.CoverageComplete = true
	return result, nil
}

func makeBytePatterns(flags []string) []bytePattern {
	patterns := make([]bytePattern, 0, len(flags)*3)
	for _, flag := range flags {
		patterns = append(patterns,
			bytePattern{data: []byte(flag), surface: "raw-byte-literals-utf8"},
			bytePattern{data: encodeUTF16(flag, binary.LittleEndian), surface: "raw-byte-literals-utf16le"},
			bytePattern{data: encodeUTF16(flag, binary.BigEndian), surface: "raw-byte-literals-utf16be"},
		)
	}
	return patterns
}

func encodeUTF16(value string, order binary.ByteOrder) []byte {
	units := utf16.Encode([]rune(value))
	result := make([]byte, len(units)*2)
	for i, unit := range units {
		order.PutUint16(result[i*2:], unit)
	}
	return result
}

func matchBytePatterns(ctx context.Context, data []byte, base uint64, descriptor StreamDescriptor, patterns []bytePattern, found map[string]Finding, budget *Budget) error {
	for _, pattern := range patterns {
		if ctx.Err() != nil {
			return ErrBudget
		}
		if len(pattern.data) == 0 || len(pattern.data) > len(data) {
			continue
		}
		for search := 0; search <= len(data)-len(pattern.data); {
			relative := indexBytes(data[search:], pattern.data)
			if relative < 0 {
				break
			}
			start := search + relative
			offset := base + uint64(start)
			// UTF-16 literals are accepted only on a two-byte source boundary.
			// This prevents a little-endian run from also matching the opposite
			// endian pattern shifted by one byte across a preceding NUL.
			if pattern.surface != "raw-byte-literals-utf8" && offset&1 != 0 {
				search = start + 1
				continue
			}
			key := pattern.surface + ":" + strconv.FormatUint(offset, 10)
			if _, exists := found[key]; !exists {
				if len(found) >= MaxFindings || budget.ChargeFinding(1) != nil {
					return ErrBudget
				}
				finding := Finding{RuleID: "FLAG-EXACT-DECLARED", Severity: "BLOCKER", SourceID: descriptor.SourceID,
					ParentID: descriptor.ParentID, StreamID: descriptor.StreamID, SurfaceID: pattern.surface,
					Offset: offset, Length: uint32(len(pattern.data)), OffsetKind: OffsetSourceBytes, Evidence: "[REDACTED]"}
				found[key] = finding
			}
			search = start + 1
		}
	}
	return nil
}

// indexBytes is kept as a small wrapper so the matching loop can advance one
// byte and report overlapping occurrences without exposing pattern values.
func indexBytes(data, pattern []byte) int {
	return bytes.Index(data, pattern)
}
