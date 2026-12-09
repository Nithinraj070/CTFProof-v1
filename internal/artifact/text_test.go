package artifact

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"unicode/utf16"
)

func scanSyntheticText(t *testing.T, raw []byte, flag string) (TextScanResult, error) {
	t.Helper()
	rules, err := NewRules([]string{flag}, nil)
	if err != nil {
		t.Fatal("synthetic text rule setup failed")
	}
	budget := testBudget(t, uint64(len(raw)))
	return ScanText(context.Background(), raw, testDescriptor(), rules, budget)
}

func TestScanTextUTF8ASCIIAndBOMOffsets(t *testing.T) {
	const flag = "CTF{SYNTHETIC_UTF8_CANARY}"
	for _, test := range []struct {
		name     string
		prefix   []byte
		encoding TextEncoding
		bomBytes uint64
	}{
		{name: "ascii", prefix: []byte("plain "), encoding: TextUTF8},
		{name: "utf8 bom", prefix: []byte{0xef, 0xbb, 0xbf}, encoding: TextUTF8BOM, bomBytes: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := append(append([]byte(nil), test.prefix...), []byte(flag)...)
			result, err := scanSyntheticText(t, raw, flag)
			if err != nil || !result.CoverageComplete || result.Encoding != test.encoding || result.RawBytes != uint64(len(raw)) || result.DecodedBytes != uint64(len(raw))-test.bomBytes {
				t.Fatal("supported UTF-8 text did not complete with accurate byte counters")
			}
			if len(result.Findings) != 1 || result.Findings[0].Offset != uint64(len(test.prefix)) || result.Findings[0].Length != uint32(len(flag)) || result.Findings[0].OffsetKind != OffsetSourceBytes {
				t.Fatal("UTF-8 finding did not use raw-source byte offsets")
			}
			encoded, err := json.Marshal(result)
			if err != nil || bytes.Contains(encoded, []byte(flag)) || !bytes.Contains(encoded, []byte("[REDACTED]")) {
				t.Fatal("UTF-8 canary escaped redaction")
			}
		})
	}
}

func TestScanTextUTF16EndianNonBMPAndRawOffsetMapping(t *testing.T) {
	const flag = "CTF{SYNTHETIC_UTF16_CANARY}"
	for _, test := range []struct {
		name     string
		order    binary.ByteOrder
		marker   []byte
		encoding TextEncoding
	}{
		{name: "little endian", order: binary.LittleEndian, marker: []byte{0xff, 0xfe}, encoding: TextUTF16LE},
		{name: "big endian", order: binary.BigEndian, marker: []byte{0xfe, 0xff}, encoding: TextUTF16BE},
	} {
		t.Run(test.name, func(t *testing.T) {
			prefix := bytes.Repeat([]byte{'x'}, 400)
			text := string(prefix) + "🙂" + flag
			raw := encodeUTF16ForTest(test.order, test.marker, text)
			result, err := scanSyntheticText(t, raw, flag)
			if err != nil || !result.CoverageComplete || result.Encoding != test.encoding || result.RawBytes != uint64(len(raw)) || result.DecodedBytes != uint64(len(text)) {
				t.Fatal("supported UTF-16 text did not complete with accurate byte counters")
			}
			wantOffset := uint64(2 + len(prefix)*2 + 4)
			wantLength := uint32(len(flag) * 2)
			if len(result.Findings) != 1 || result.Findings[0].Offset != wantOffset || result.Findings[0].Length != wantLength || result.Findings[0].OffsetKind != OffsetSourceBytes {
				t.Fatalf("UTF-16 finding did not map to raw bytes after BOM and surrogate pair: %#v", result.Findings)
			}
			serialized, marshalErr := json.Marshal(result)
			if marshalErr != nil || bytes.Contains(serialized, []byte(flag)) {
				t.Fatal("UTF-16 canary escaped report redaction")
			}
		})
	}
}

func TestScanTextRejectsMalformedOrBinaryInputs(t *testing.T) {
	const flag = "CTF{SYNTHETIC}"
	tests := map[string][]byte{
		"utf32 little endian marker": {0xff, 0xfe, 0x00, 0x00},
		"utf32 big endian marker":    {0x00, 0x00, 0xfe, 0xff},
		"utf8 malformed":             {0xc0, 0xaf},
		"binary nul":                 {'a', 0, 'b'},
		"binary control":             {'a', 0x1b, 'b'},
		"utf16 odd tail":             {0xff, 0xfe, 'a'},
		"utf16 unpaired high":        {0xff, 0xfe, 0x00, 0xd8},
		"utf16 unpaired low":         {0xff, 0xfe, 0x00, 0xdc},
		"utf16 high then non-low":    {0xff, 0xfe, 0x00, 0xd8, 0x41, 0x00},
		"bomless utf16 ascii":        {'A', 0x00, 'B', 0x00},
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			result, err := scanSyntheticText(t, raw, flag)
			if !errors.Is(err, ErrInvalid) || result.CoverageComplete || result.Disposition != DispositionPartial {
				t.Fatal("unsupported or malformed content received complete coverage")
			}
		})
	}
}

func TestScanTextLimitsCancellationAndOffsetBoundaries(t *testing.T) {
	const flag = "CTF{EDGE}"
	raw := append([]byte{0xef, 0xbb, 0xbf}, []byte(flag)...)
	result, err := scanSyntheticText(t, raw, flag)
	if err != nil || len(result.Findings) != 1 || result.Findings[0].Offset != 3 || result.Findings[0].Offset+uint64(result.Findings[0].Length) != uint64(len(raw)) {
		t.Fatal("BOM and end-of-stream boundaries were mapped incorrectly")
	}
	oversized := make([]byte, MaxTextRawBytes+1)
	rules, _ := NewRules([]string{flag}, nil)
	oversizedBudget := testBudget(t, MaxSourceBytes)
	if result, err := ScanText(context.Background(), oversized, testDescriptor(), rules, oversizedBudget); !errors.Is(err, ErrBudget) || result.CoverageComplete {
		t.Fatal("oversized raw input was decoded or treated as complete")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	budget := testBudget(t, 0)
	result, err = ScanText(ctx, raw, testDescriptor(), rules, budget)
	if !errors.Is(err, ErrBudget) || result.CoverageComplete || result.Disposition != DispositionPartial {
		t.Fatal("cancelled text decoding was treated as complete")
	}
}

func TestScanTextUTF16UsesRemainingSharedDecodedBudget(t *testing.T) {
	raw := encodeUTF16ForTest(binary.LittleEndian, []byte{0xff, 0xfe}, "ééé")
	budget, err := NewBudget(BudgetLimits{InputBytes: uint64(len(raw)) + 5, OutputBytes: 16, Items: 1, Findings: 1, ResponseBytes: 16})
	if err != nil {
		t.Fatal("small shared budget setup failed")
	}
	rules, _ := NewRules(nil, nil)
	result, err := ScanText(context.Background(), raw, testDescriptor(), rules, budget)
	if !errors.Is(err, ErrBudget) || result.CoverageComplete || result.DecodedBytes != 0 || budget.Usage().InputBytes != uint64(len(raw)) {
		t.Fatal("UTF-16 decode exceeded remaining aggregate budget before scanner accounting")
	}
}

func TestScanTextSharesAggregateRawAndDecodedBudgets(t *testing.T) {
	rules, _ := NewRules(nil, nil)
	budget, err := NewBudget(BudgetLimits{InputBytes: 100, OutputBytes: 10, Items: 10, Findings: 10, ResponseBytes: 100})
	if err != nil {
		t.Fatal("aggregate text budget setup failed")
	}
	first, err := ScanText(context.Background(), []byte("12345"), testDescriptor(), rules, budget)
	if err != nil || !first.CoverageComplete {
		t.Fatal("first aggregate text surface failed")
	}
	second, err := ScanText(context.Background(), []byte("67890"), testDescriptor(), rules, budget)
	if err != nil || !second.CoverageComplete || budget.Usage().OutputBytes != 10 || budget.Usage().InputBytes != 20 {
		t.Fatal("exact aggregate raw+decoded and output boundaries were not accounted")
	}
	third, err := ScanText(context.Background(), []byte("x"), testDescriptor(), rules, budget)
	if !errors.Is(err, ErrBudget) || third.CoverageComplete || budget.Usage().OutputBytes != 10 {
		t.Fatal("aggregate decoded output exhaustion was not incomplete")
	}
}

func BenchmarkScanTextUTF16Decode(b *testing.B) {
	text := bytes.Repeat([]byte("safe synthetic text\n"), 2048)
	raw := encodeUTF16ForTest(binary.LittleEndian, []byte{0xff, 0xfe}, string(text))
	rules, _ := NewRules(nil, nil)
	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		budget, _ := NewBudget(BudgetLimits{InputBytes: MaxSourceBytes, OutputBytes: MaxStreamBytes, Items: MaxWorkerItems, Findings: MaxFindings, ResponseBytes: MaxResponseBytes})
		result, err := ScanText(context.Background(), raw, testDescriptor(), rules, budget)
		if err != nil || !result.CoverageComplete {
			b.Fatal("synthetic UTF-16 benchmark scan failed")
		}
	}
}

func encodeUTF16ForTest(order binary.ByteOrder, marker []byte, text string) []byte {
	encoded := append([]byte(nil), marker...)
	for _, unit := range utf16.Encode([]rune(text)) {
		var bytes [2]byte
		order.PutUint16(bytes[:], unit)
		encoded = append(encoded, bytes[:]...)
	}
	return encoded
}
