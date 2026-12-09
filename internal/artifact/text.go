package artifact

import (
	"bytes"
	"context"
	"encoding/binary"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MaxTextRawBytes     uint64 = MaxStreamBytes
	MaxTextDecodedBytes uint64 = MaxStreamBytes
	textMapInterval            = 256
)

type TextEncoding string

const (
	TextUTF8    TextEncoding = "utf-8"
	TextUTF8BOM TextEncoding = "utf-8-bom"
	TextUTF16LE TextEncoding = "utf-16le-bom"
	TextUTF16BE TextEncoding = "utf-16be-bom"
)

// TextScanResult separates captured-source size from decoded detector input.
// ScanText charges RawBytes and ScanUTF8 charges DecodedBytes to the same
// aggregate input budget. Callers must not charge these bytes a second time.
type TextScanResult struct {
	ScanResult
	Encoding     TextEncoding
	RawBytes     uint64
	DecodedBytes uint64
}

type textOrigin struct {
	decoded uint32
	source  uint32
}

// ScanText decodes a bounded captured byte slice under a strict text profile,
// then reuses ScanUTF8. Returned finding offsets and lengths identify raw
// source bytes, including any leading BOM.
func ScanText(ctx context.Context, captured []byte, descriptor StreamDescriptor, rules Rules, budget *Budget) (TextScanResult, error) {
	result := TextScanResult{ScanResult: ScanResult{Disposition: DispositionNotInspected}, RawBytes: uint64(len(captured))}
	if ctx == nil || descriptor.validate() != nil || descriptor.Format != FormatText || descriptor.HandlerVersion != "text-v1" || descriptor.SurfaceID != "decoded-text" || descriptor.OffsetKind != OffsetDecodedUTF8Bytes || !rules.Valid() || budget == nil {
		return result, ErrInvalid
	}
	if uint64(len(captured)) > MaxTextRawBytes {
		result.Disposition = DispositionPartial
		return result, ErrBudget
	}
	if err := ctx.Err(); err != nil {
		result.Disposition = DispositionPartial
		return result, ErrBudget
	}
	if err := budget.ChargeInput(uint64(len(captured))); err != nil {
		result.Disposition = DispositionPartial
		return result, ErrBudget
	}
	usage := budget.Usage()
	if usage.InputBytes > budget.max.InputBytes {
		result.Disposition = DispositionPartial
		return result, ErrBudget
	}
	maxDecoded := budget.max.InputBytes - usage.InputBytes
	if maxDecoded > MaxTextDecodedBytes {
		maxDecoded = MaxTextDecodedBytes
	}
	if usage.OutputBytes > budget.max.OutputBytes {
		result.Disposition = DispositionPartial
		return result, ErrBudget
	}
	outputRemaining := budget.max.OutputBytes - usage.OutputBytes
	if maxDecoded > outputRemaining {
		maxDecoded = outputRemaining
	}
	decoded, encoding, origins, err := decodeStrictText(ctx, captured, maxDecoded)
	result.Encoding = encoding
	if err != nil {
		result.Disposition = DispositionPartial
		if err == ErrBudget {
			return result, ErrBudget
		}
		return result, ErrInvalid
	}
	result.DecodedBytes = uint64(len(decoded))
	if err := budget.ChargeOutput(result.DecodedBytes); err != nil {
		result.Disposition = DispositionPartial
		return result, ErrBudget
	}
	scan, scanErr := ScanUTF8(ctx, bytes.NewReader(decoded), descriptor, rules, budget)
	result.ScanResult = scan
	if scanErr != nil {
		result.ScanResult = incompleteTextResult(scan)
		result.Findings = nil
		return result, scanErr
	}
	mappedFindings := append([]Finding(nil), result.Findings...)
	for index := range mappedFindings {
		if ctx.Err() != nil {
			result.ScanResult = incompleteTextResult(scan)
			result.Findings = nil
			return result, ErrBudget
		}
		finding := &mappedFindings[index]
		start := finding.Offset
		end := start + uint64(finding.Length)
		var sourceStart, sourceEnd uint64
		switch encoding {
		case TextUTF8, TextUTF8BOM:
			bom := uint64(0)
			if encoding == TextUTF8BOM {
				bom = 3
			}
			sourceStart, sourceEnd = start+bom, end+bom
		case TextUTF16LE, TextUTF16BE:
			var order binary.ByteOrder = binary.LittleEndian
			if encoding == TextUTF16BE {
				order = binary.BigEndian
			}
			var ok bool
			sourceStart, ok = mapUTF16Offset(captured, decoded, origins, start, order)
			if !ok {
				result.ScanResult = incompleteTextResult(scan)
				result.Findings = nil
				return result, ErrInvalid
			}
			sourceEnd, ok = mapUTF16Offset(captured, decoded, origins, end, order)
			if !ok {
				result.ScanResult = incompleteTextResult(scan)
				result.Findings = nil
				return result, ErrInvalid
			}
		default:
			result.ScanResult = incompleteTextResult(scan)
			result.Findings = nil
			return result, ErrInvalid
		}
		if sourceEnd < sourceStart || sourceEnd-sourceStart > uint64(^uint32(0)) {
			result.ScanResult = incompleteTextResult(scan)
			result.Findings = nil
			return result, ErrInvalid
		}
		finding.Offset = sourceStart
		finding.Length = uint32(sourceEnd - sourceStart)
		finding.OffsetKind = OffsetSourceBytes
	}
	result.Findings = mappedFindings
	return result, nil
}

func incompleteTextResult(scan ScanResult) ScanResult {
	scan.CoverageComplete = false
	scan.Disposition = DispositionPartial
	return scan
}

func decodeStrictText(ctx context.Context, raw []byte, maxDecoded uint64) ([]byte, TextEncoding, []textOrigin, error) {
	if uint64(len(raw)) > MaxTextRawBytes {
		return nil, "", nil, ErrBudget
	}
	if len(raw) >= 4 && (bytes.Equal(raw[:4], []byte{0x00, 0x00, 0xfe, 0xff}) || bytes.Equal(raw[:4], []byte{0xff, 0xfe, 0x00, 0x00})) {
		return nil, "", nil, ErrInvalid
	}
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
		return decodeUTF16(ctx, raw, binary.LittleEndian, TextUTF16LE, maxDecoded)
	}
	if len(raw) >= 2 && raw[0] == 0xfe && raw[1] == 0xff {
		return decodeUTF16(ctx, raw, binary.BigEndian, TextUTF16BE, maxDecoded)
	}
	encoding := TextUTF8
	content := raw
	if len(raw) >= 3 && bytes.Equal(raw[:3], []byte{0xef, 0xbb, 0xbf}) {
		encoding = TextUTF8BOM
		content = raw[3:]
	}
	if uint64(len(content)) > maxDecoded {
		return nil, "", nil, ErrBudget
	}
	if !validTextControls(ctx, content) {
		if ctx.Err() != nil {
			return nil, "", nil, ErrBudget
		}
		return nil, "", nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, "", nil, ErrBudget
	}
	return content, encoding, nil, nil
}

func decodeUTF16(ctx context.Context, raw []byte, order binary.ByteOrder, encoding TextEncoding, maxDecoded uint64) ([]byte, TextEncoding, []textOrigin, error) {
	if len(raw) < 2 || (len(raw)-2)%2 != 0 {
		return nil, "", nil, ErrInvalid
	}
	units := (len(raw) - 2) / 2
	capacity := units * 3
	if uint64(capacity) > maxDecoded {
		capacity = int(maxDecoded)
	}
	decoded := make([]byte, 0, capacity)
	origins := make([]textOrigin, 1, len(decoded)/textMapInterval+2)
	origins[0] = textOrigin{decoded: 0, source: 2}
	nextCheckpoint := uint64(textMapInterval)
	nextContextCheck := 1 << 15
	for source := 2; source < len(raw); {
		if source >= nextContextCheck {
			if ctx.Err() != nil {
				return nil, "", nil, ErrBudget
			}
			nextContextCheck = source + (1 << 15)
		}
		unit := order.Uint16(raw[source : source+2])
		runeValue := rune(unit)
		width := 2
		if unit >= 0xd800 && unit <= 0xdbff {
			if source+4 > len(raw) {
				return nil, "", nil, ErrInvalid
			}
			low := order.Uint16(raw[source+2 : source+4])
			if low < 0xdc00 || low > 0xdfff {
				return nil, "", nil, ErrInvalid
			}
			runeValue = utf16.DecodeRune(rune(unit), rune(low))
			width = 4
		} else if unit >= 0xdc00 && unit <= 0xdfff {
			return nil, "", nil, ErrInvalid
		}
		runeWidth := utf8.RuneLen(runeValue)
		if runeWidth < 0 || uint64(len(decoded))+uint64(runeWidth) > maxDecoded {
			return nil, "", nil, ErrBudget
		}
		if unicode.IsControl(runeValue) && runeValue != '\t' && runeValue != '\n' && runeValue != '\r' {
			return nil, "", nil, ErrInvalid
		}
		decoded = utf8.AppendRune(decoded, runeValue)
		source += width
		if uint64(len(decoded)) >= nextCheckpoint {
			origins = append(origins, textOrigin{decoded: uint32(len(decoded)), source: uint32(source)})
			nextCheckpoint = uint64(len(decoded)) + textMapInterval
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, "", nil, ErrBudget
	}
	return decoded, encoding, origins, nil
}

func validTextControls(ctx context.Context, data []byte) bool {
	nextContextCheck := 0
	for offset := 0; offset < len(data); {
		if offset >= nextContextCheck {
			if ctx.Err() != nil {
				return false
			}
			nextContextCheck = offset + (1 << 15)
		}
		runeValue, size := utf8.DecodeRune(data[offset:])
		if runeValue == utf8.RuneError && size == 1 && data[offset] >= utf8.RuneSelf {
			return false
		}
		if unicode.IsControl(runeValue) && runeValue != '\t' && runeValue != '\n' && runeValue != '\r' {
			return false
		}
		offset += size
	}
	return true
}

func mapUTF16Offset(raw, decoded []byte, origins []textOrigin, target uint64, order binary.ByteOrder) (uint64, bool) {
	if target > uint64(len(decoded)) || len(origins) == 0 {
		return 0, false
	}
	low, high := 0, len(origins)
	for low < high {
		mid := low + (high-low)/2
		if uint64(origins[mid].decoded) <= target {
			low = mid + 1
		} else {
			high = mid
		}
	}
	origin := origins[low-1]
	decodedOffset, sourceOffset := int(origin.decoded), int(origin.source)
	for uint64(decodedOffset) < target {
		if sourceOffset+2 > len(raw) {
			return 0, false
		}
		unit := order.Uint16(raw[sourceOffset : sourceOffset+2])
		runeValue := rune(unit)
		width := 2
		if unit >= 0xd800 && unit <= 0xdbff {
			if sourceOffset+4 > len(raw) {
				return 0, false
			}
			low := order.Uint16(raw[sourceOffset+2 : sourceOffset+4])
			if low < 0xdc00 || low > 0xdfff {
				return 0, false
			}
			runeValue = utf16.DecodeRune(rune(unit), rune(low))
			width = 4
		} else if unit >= 0xdc00 && unit <= 0xdfff {
			return 0, false
		}
		decodedOffset += utf8.RuneLen(runeValue)
		sourceOffset += width
		if uint64(decodedOffset) > target {
			return 0, false
		}
	}
	if uint64(decodedOffset) != target {
		return 0, false
	}
	return uint64(sourceOffset), true
}
