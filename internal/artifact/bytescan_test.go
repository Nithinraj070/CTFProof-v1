package artifact

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"testing"
)

const byteScanCanary = "CTFProof{BINARY_CANARY_37}"

func byteScanDescriptor() StreamDescriptor {
	return StreamDescriptor{SourceID: 7, StreamID: 1, Format: FormatRawBytes, HandlerVersion: RawByteScannerVersion,
		SurfaceID: "raw-byte-literals", OffsetKind: OffsetSourceBytes}
}

func byteScanBudget(t *testing.T, maxInput uint64) *Budget {
	t.Helper()
	budget, err := NewBudget(BudgetLimits{InputBytes: maxInput, OutputBytes: MaxStreamBytes, Items: MaxWorkerItems,
		Findings: MaxFindings, ResponseBytes: MaxResponseBytes})
	if err != nil {
		t.Fatal("create synthetic raw-byte budget")
	}
	return budget
}

func TestScanBytesFindsDeclaredFlagInUTF8AndBothUTF16Orders(t *testing.T) {
	flagBytes := []byte(byteScanCanary)
	utf16le := encodeUTF16(byteScanCanary, binary.LittleEndian)
	utf16be := encodeUTF16(byteScanCanary, binary.BigEndian)
	input := append([]byte{0x00, 0xff, 'x'}, flagBytes...)
	input = append(input, 0x81, 0x82)
	leOffset := uint64(len(input))
	input = append(input, utf16le...)
	input = append(input, 0xde, 0xad)
	beOffset := uint64(len(input))
	input = append(input, utf16be...)
	rules, err := NewRules([]string{byteScanCanary}, nil)
	if err != nil {
		t.Fatal("create synthetic declared-flag rule")
	}
	result, err := ScanBytes(context.Background(), bytes.NewReader(input), byteScanDescriptor(), rules, byteScanBudget(t, uint64(len(input))))
	if err != nil || !result.CoverageComplete || result.Disposition != DispositionFullyInspected || result.BytesRead != uint64(len(input)) {
		t.Fatal("bounded scan did not complete over captured synthetic bytes")
	}
	if len(result.Findings) != 3 {
		surfaces := make([]string, 0, len(result.Findings))
		for _, finding := range result.Findings {
			surfaces = append(surfaces, finding.SurfaceID+":"+strconv.FormatUint(finding.Offset, 10))
		}
		t.Fatalf("expected three encoding-specific matches, got %d (%v)", len(result.Findings), surfaces)
	}
	want := map[string]uint64{"raw-byte-literals-utf8": 3, "raw-byte-literals-utf16le": leOffset, "raw-byte-literals-utf16be": beOffset}
	for _, finding := range result.Findings {
		if finding.SourceID != 7 || finding.RuleID != "FLAG-EXACT-DECLARED" || finding.Severity != "BLOCKER" || finding.Evidence != "[REDACTED]" || finding.OffsetKind != OffsetSourceBytes {
			t.Fatal("raw-byte finding lost source provenance or redaction")
		}
		if finding.Offset != want[finding.SurfaceID] {
			t.Fatalf("unexpected raw source offset for %s", finding.SurfaceID)
		}
		if finding.SurfaceID == "raw-byte-literals-utf8" && finding.Length != uint32(len(byteScanCanary)) ||
			finding.SurfaceID != "raw-byte-literals-utf8" && finding.Length != uint32(len(byteScanCanary)*2) {
			t.Fatal("raw-byte finding length did not match the encoded byte representation")
		}
	}
	serialized, err := json.Marshal(result)
	if err != nil || bytes.Contains(serialized, []byte(byteScanCanary)) {
		t.Fatal("raw declared flag escaped JSON redaction")
	}
}

func TestScanBytesFindsMatchesAcrossStreamingBoundary(t *testing.T) {
	rules, err := NewRules([]string{byteScanCanary}, nil)
	if err != nil {
		t.Fatal("create synthetic rule")
	}
	input := bytes.Repeat([]byte{0xa5}, ScanChunkBytes-3)
	wantOffset := uint64(len(input))
	input = append(input, []byte(byteScanCanary)...)
	input = append(input, bytes.Repeat([]byte{0x5a}, 20)...)
	result, err := ScanBytes(context.Background(), bytes.NewReader(input), byteScanDescriptor(), rules, byteScanBudget(t, uint64(len(input))))
	if err != nil || !result.CoverageComplete || len(result.Findings) != 1 || result.Findings[0].Offset != wantOffset {
		t.Fatal("raw exact-flag match crossing the stream boundary was missed")
	}
}

func TestScanBytesFindsUTF16MatchAcrossStreamingBoundary(t *testing.T) {
	rules, err := NewRules([]string{byteScanCanary}, nil)
	if err != nil {
		t.Fatal("create synthetic rule")
	}
	input := bytes.Repeat([]byte{0xa5}, ScanChunkBytes-1)
	wantOffset := uint64(len(input))
	input = append(input, encodeUTF16(byteScanCanary, binary.LittleEndian)...)
	input = append(input, bytes.Repeat([]byte{0x5a}, 20)...)
	result, err := ScanBytes(context.Background(), bytes.NewReader(input), byteScanDescriptor(), rules, byteScanBudget(t, uint64(len(input))))
	if err != nil || !result.CoverageComplete || len(result.Findings) != 1 || result.Findings[0].Offset != wantOffset || result.Findings[0].SurfaceID != "raw-byte-literals-utf16le" {
		t.Fatal("UTF-16 raw literal crossing the stream boundary was missed or misclassified")
	}
}

func TestScanBytesFindsEveryPossibleTwoChunkSplit(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	chunkSize := len(byteScanCanary) + 1
	for split := 1; split < len(byteScanCanary); split++ {
		prefix := bytes.Repeat([]byte{0xa5}, chunkSize-split)
		input := append(prefix, []byte(byteScanCanary)...)
		observer := &readSizeObserver{reader: bytes.NewReader(input)}
		result, err := scanBytesWithChunkSize(context.Background(), observer, byteScanDescriptor(), rules, byteScanBudget(t, uint64(len(input))), chunkSize)
		if err != nil || !result.CoverageComplete || len(result.Findings) != 1 || result.Findings[0].Offset != uint64(len(prefix)) || observer.maxRead > chunkSize {
			t.Fatalf("flag split after byte %d was missed, duplicated, misoffset, or read beyond the configured chunk", split)
		}
	}
}

func TestScanBytesSmallChunksMultipleOccurrencesAndBoundedReads(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	input := append([]byte("pre:"), []byte(byteScanCanary)...)
	input = append(input, []byte(":middle:")...)
	secondOffset := uint64(len(input))
	input = append(input, []byte(byteScanCanary)...)
	input = append(input, []byte(":post")...)
	for _, chunkSize := range []int{len(byteScanCanary) + 1, len(byteScanCanary)/2 + 1, 7, 1} {
		observer := &readSizeObserver{reader: bytes.NewReader(input)}
		result, err := scanBytesWithChunkSize(context.Background(), observer, byteScanDescriptor(), rules, byteScanBudget(t, uint64(len(input))), chunkSize)
		if err != nil || !result.CoverageComplete || len(result.Findings) != 2 || result.Findings[0].Offset != 4 || result.Findings[1].Offset != secondOffset || observer.maxRead > chunkSize {
			t.Fatalf("chunk size %d lost or duplicated a match, misreported offsets, or exceeded its read batch", chunkSize)
		}
	}
}

func TestScanBytesStartEndEmptyAndInvalidByteData(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	for _, test := range []struct {
		name  string
		input []byte
		count int
	}{
		{name: "offset zero and final possible start", input: append(append([]byte(byteScanCanary), 0xff, 0x00), []byte(byteScanCanary)...), count: 2},
		{name: "partial suffix", input: []byte(byteScanCanary[:len(byteScanCanary)-1]), count: 0},
		{name: "malformed utf8 without literal", input: []byte{0xff, 0xc0, 0x80, 0xfe}, count: 0},
		{name: "empty", input: nil, count: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := ScanBytes(context.Background(), bytes.NewReader(test.input), byteScanDescriptor(), rules, byteScanBudget(t, uint64(len(test.input))+1))
			if err != nil || !result.CoverageComplete || len(result.Findings) != test.count {
				t.Fatal("raw-byte match result or completion state was incorrect")
			}
		})
	}
}

func TestScanBytesLargeNoMatchUsesBoundedReadBatches(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	input := bytes.Repeat([]byte{0xa5}, 4<<20)
	observer := &readSizeObserver{reader: bytes.NewReader(input)}
	result, err := ScanBytes(context.Background(), observer, byteScanDescriptor(), rules, byteScanBudget(t, uint64(len(input))))
	if err != nil || !result.CoverageComplete || result.BytesRead != uint64(len(input)) || len(result.Findings) != 0 || observer.maxRead > ScanChunkBytes {
		t.Fatal("large no-match stream exceeded bounded reads or reported incorrect coverage")
	}
}

type readSizeObserver struct {
	reader  *bytes.Reader
	maxRead int
}

func (r *readSizeObserver) Read(p []byte) (int, error) {
	if len(p) > r.maxRead {
		r.maxRead = len(p)
	}
	return r.reader.Read(p)
}

func TestScanBytesFailsClosedAtAggregateInputBudget(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	input := []byte("prefix" + byteScanCanary)
	result, err := ScanBytes(context.Background(), bytes.NewReader(input), byteScanDescriptor(), rules, byteScanBudget(t, 8))
	if !errors.Is(err, ErrBudget) || result.CoverageComplete || result.Disposition == DispositionFullyInspected {
		t.Fatal("input budget overflow was treated as a complete raw-byte scan")
	}
}

func TestScanBytesRejectsInvalidDescriptorAndCancellation(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	invalid := byteScanDescriptor()
	invalid.SourceID = 0
	if _, err := ScanBytes(context.Background(), bytes.NewReader(nil), invalid, rules, byteScanBudget(t, 10)); !errors.Is(err, ErrInvalid) {
		t.Fatal("zero source identity was accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := ScanBytes(ctx, bytes.NewReader([]byte(byteScanCanary)), byteScanDescriptor(), rules, byteScanBudget(t, 100))
	if !errors.Is(err, ErrBudget) || result.CoverageComplete {
		t.Fatal("cancelled raw-byte scan became complete")
	}
}

type cancelAfterRead struct {
	reader *bytes.Reader
	cancel context.CancelFunc
	done   bool
}

func (r *cancelAfterRead) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if !r.done {
		r.done = true
		r.cancel()
	}
	return n, err
}

func TestScanBytesCancellationAfterFindingKeepsBlockerAndFailsCoverage(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	reader := &cancelAfterRead{reader: bytes.NewReader([]byte(byteScanCanary)), cancel: cancel}
	result, err := ScanBytes(ctx, reader, byteScanDescriptor(), rules, byteScanBudget(t, 100))
	if !errors.Is(err, ErrBudget) || result.CoverageComplete || len(result.Findings) != 1 || result.Findings[0].Severity != "BLOCKER" {
		t.Fatal("cancellation discarded the blocker or granted complete raw-byte coverage")
	}
}

type bytesThenError struct{ reader *bytes.Reader }

func (r bytesThenError) Read(p []byte) (int, error) {
	if r.reader.Len() == 0 {
		return 0, errors.New("synthetic source read failure")
	}
	return r.reader.Read(p)
}

var _ io.Reader = bytesThenError{}

func TestScanBytesKeepsBlockerButFailsCoverageOnReadError(t *testing.T) {
	rules, _ := NewRules([]string{byteScanCanary}, nil)
	input := append([]byte{0x00, 0xfe}, []byte(byteScanCanary)...)
	result, err := ScanBytes(context.Background(), bytesThenError{reader: bytes.NewReader(input)}, byteScanDescriptor(), rules, byteScanBudget(t, 100))
	if !errors.Is(err, ErrInvalid) || result.CoverageComplete || len(result.Findings) != 1 || result.Findings[0].Severity != "BLOCKER" {
		t.Fatal("read failure lost a detected blocker or was treated as complete")
	}
	if err.Error() == "synthetic source read failure" || bytes.Contains([]byte(err.Error()), []byte(byteScanCanary)) {
		t.Fatal("raw reader error escaped the scanner boundary")
	}
}
