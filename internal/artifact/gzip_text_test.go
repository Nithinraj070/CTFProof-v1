package artifact

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"math/rand"
	"testing"
)

const gzipCanary = "CTF{GZIP_SYNTHETIC_CANARY_9e4d}"

func gzipDescriptor() StreamDescriptor {
	return StreamDescriptor{
		SourceID:       11,
		ParentID:       7,
		StreamID:       19,
		Format:         FormatGZIP,
		HandlerVersion: "gzip-single-v1",
		SurfaceID:      "decompressed-stream",
		OffsetKind:     OffsetDecodedUTF8Bytes,
	}
}

func gzipRules(t *testing.T) Rules {
	t.Helper()
	rules, err := NewRules([]string{gzipCanary}, nil)
	if err != nil {
		t.Fatalf("make synthetic rules: %v", err)
	}
	return rules
}

func gzipBudget(t *testing.T, input, output uint64) *Budget {
	t.Helper()
	budget, err := NewBudget(BudgetLimits{
		InputBytes: input, OutputBytes: output, Items: 100, Findings: 20, ResponseBytes: 4096,
	})
	if err != nil {
		t.Fatalf("make budget: %v", err)
	}
	return budget
}

func syntheticGZIP(t *testing.T, payload []byte) []byte {
	t.Helper()
	var encoded bytes.Buffer
	writer := gzip.NewWriter(&encoded)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}

func TestInspectGZIPTextSingleMemberAndRedactedFinding(t *testing.T) {
	payload := []byte("training material\n" + gzipCanary + "\nend\n")
	input := syntheticGZIP(t, payload)
	result, err := InspectGZIPText(context.Background(), input, gzipDescriptor(), gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
	if err != nil {
		t.Fatalf("inspect valid synthetic gzip: %v", err)
	}
	if !result.CoverageComplete || result.Disposition != DispositionFullyInspected || result.InputBytes != uint64(len(input)) || result.OutputBytes != uint64(len(payload)) {
		t.Fatalf("unexpected result state/counts: %+v", result)
	}
	if len(result.Findings) != 1 || result.Findings[0].Offset != uint64(bytes.Index(payload, []byte(gzipCanary))) || result.Findings[0].Evidence != "[REDACTED]" {
		t.Fatalf("unexpected finding: %+v", result.Findings)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(gzipCanary)) {
		t.Fatal("result JSON leaked synthetic canary")
	}
}

func TestInspectGZIPTextRejectsTrailingBytesAndSecondMember(t *testing.T) {
	first := syntheticGZIP(t, []byte("first member"))
	second := syntheticGZIP(t, []byte("second member"))
	tests := []struct {
		name  string
		input []byte
	}{
		{name: "trailing bytes", input: append(append([]byte(nil), first...), []byte("tail")...)},
		{name: "concatenated member", input: append(append([]byte(nil), first...), second...)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := InspectGZIPText(context.Background(), test.input, gzipDescriptor(), gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
			if !errors.Is(err, ErrInvalid) || result.CoverageComplete || result.Disposition != DispositionPartial {
				t.Fatalf("expected fail-closed incomplete result, got result=%+v err=%v", result, err)
			}
		})
	}
}

func TestInspectGZIPTextRejectsMalformedHeaderAndOptionalFlags(t *testing.T) {
	valid := syntheticGZIP(t, []byte("safe text"))
	tests := []struct {
		name      string
		input     []byte
		wantError error
	}{
		{name: "wrong method", input: append([]byte(nil), valid...), wantError: ErrInvalid},
		{name: "optional filename", input: append([]byte(nil), valid...), wantError: ErrUnsupported},
		{name: "truncated member", input: append([]byte(nil), valid[:len(valid)-1]...), wantError: ErrInvalid},
	}
	tests[0].input[2] = 0
	tests[1].input[3] = 0x08
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := InspectGZIPText(context.Background(), test.input, gzipDescriptor(), gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
			if !errors.Is(err, test.wantError) || result.CoverageComplete {
				t.Fatalf("expected incomplete %v, got result=%+v err=%v", test.wantError, result, err)
			}
		})
	}
}

func TestInspectGZIPTextRejectsBadChecksumAndUnsupportedText(t *testing.T) {
	valid := syntheticGZIP(t, []byte("safe text"))
	badChecksum := append([]byte(nil), valid...)
	badChecksum[len(badChecksum)-8] ^= 0x80
	badUTF8 := syntheticGZIP(t, []byte{0xff, 0xfe, 0xfd})
	nulText := syntheticGZIP(t, []byte("text\x00binary"))
	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "bad crc", data: badChecksum},
		{name: "invalid utf8", data: badUTF8},
		{name: "nul binary", data: nulText},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := InspectGZIPText(context.Background(), test.data, gzipDescriptor(), gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
			if err == nil || result.CoverageComplete {
				t.Fatalf("expected fail-closed result, got result=%+v err=%v", result, err)
			}
		})
	}
}

func TestInspectGZIPTextExpansionAndSharedOutputBudgets(t *testing.T) {
	// Repeated bytes produce a harmless, highly expanding stream.
	large := syntheticGZIP(t, bytes.Repeat([]byte("A"), 32<<10))
	result, err := InspectGZIPText(context.Background(), large, gzipDescriptor(), gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
	if !errors.Is(err, ErrBudget) || result.CoverageComplete {
		t.Fatalf("expected per-stream expansion rejection, got result=%+v err=%v", result, err)
	}

	firstPayload := bytes.Repeat([]byte("first-"), 400)
	secondPayload := bytes.Repeat([]byte("second-"), 400)
	first := syntheticGZIP(t, firstPayload)
	second := syntheticGZIP(t, secondPayload)
	sharedOutputBudget := uint64(len(firstPayload) + len(secondPayload) - 1)
	shared := gzipBudget(t, 1<<20, sharedOutputBudget)
	firstResult, firstErr := InspectGZIPText(context.Background(), first, gzipDescriptor(), gzipRules(t), shared)
	secondResult, secondErr := InspectGZIPText(context.Background(), second, gzipDescriptor(), gzipRules(t), shared)
	if firstErr != nil || !firstResult.CoverageComplete || !errors.Is(secondErr, ErrBudget) || secondResult.CoverageComplete {
		t.Fatalf("shared output budget was not enforced: first=%+v err1=%v second=%+v err2=%v", firstResult, firstErr, secondResult, secondErr)
	}
	if shared.Usage().OutputBytes != sharedOutputBudget {
		t.Fatalf("expected exact shared output budget charge, got %+v", shared.Usage())
	}

	sharedInputLimit := uint64(len(first) + len(firstPayload) + len(second) - 1)
	sharedInput := gzipBudget(t, sharedInputLimit, 1<<20)
	firstResult, firstErr = InspectGZIPText(context.Background(), first, gzipDescriptor(), gzipRules(t), sharedInput)
	secondResult, secondErr = InspectGZIPText(context.Background(), second, gzipDescriptor(), gzipRules(t), sharedInput)
	if firstErr != nil || !firstResult.CoverageComplete || !errors.Is(secondErr, ErrBudget) || secondResult.CoverageComplete {
		t.Fatalf("shared raw-plus-decoded input budget was not enforced: first=%+v err1=%v second=%+v err2=%v", firstResult, firstErr, secondResult, secondErr)
	}
}

func TestInspectGZIPTextInputBudgetCancellationAndProfileBoundary(t *testing.T) {
	input := syntheticGZIP(t, []byte("bounded text"))
	limited := gzipBudget(t, uint64(len(input))+4, 1<<20)
	result, err := InspectGZIPText(context.Background(), input, gzipDescriptor(), gzipRules(t), limited)
	if !errors.Is(err, ErrBudget) || result.CoverageComplete {
		t.Fatalf("expected scanner input budget failure: result=%+v err=%v", result, err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	result, err = InspectGZIPText(canceled, input, gzipDescriptor(), gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
	if !errors.Is(err, ErrBudget) || result.CoverageComplete {
		t.Fatalf("expected cancellation failure: result=%+v err=%v", result, err)
	}

	badDescriptor := gzipDescriptor()
	badDescriptor.HandlerVersion = "gzip-other-v1"
	result, err = InspectGZIPText(context.Background(), input, badDescriptor, gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
	if !errors.Is(err, ErrInvalid) || result.CoverageComplete {
		t.Fatalf("expected handler identity rejection: result=%+v err=%v", result, err)
	}
}

func TestInspectGZIPTextRedactionAcrossErrorAndJSON(t *testing.T) {
	input := syntheticGZIP(t, []byte("private="+gzipCanary))
	input[len(input)-8] ^= 1 // corrupt trailer; never return partial content
	result, err := InspectGZIPText(context.Background(), input, gzipDescriptor(), gzipRules(t), gzipBudget(t, 1<<20, 1<<20))
	if err == nil || result.CoverageComplete {
		t.Fatalf("expected malformed member error, result=%+v", result)
	}
	encoded, marshalErr := json.Marshal(struct {
		Result GZIPTextResult `json:"result"`
		Error  string         `json:"error"`
	}{result, err.Error()})
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	if bytes.Contains(encoded, []byte(gzipCanary)) || bytes.Contains([]byte(err.Error()), []byte(gzipCanary)) {
		t.Fatal("canary leaked through an error or report encoding")
	}
}

func BenchmarkInspectGZIPText256KiB(b *testing.B) {
	random := rand.New(rand.NewSource(42))
	payload := make([]byte, 256<<10)
	for i := range payload {
		payload[i] = byte('!' + random.Intn(94))
	}
	var encoded bytes.Buffer
	writer := gzip.NewWriter(&encoded)
	if _, err := writer.Write(payload); err != nil {
		b.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		b.Fatal(err)
	}
	input := append([]byte(nil), encoded.Bytes()...)
	rules, err := NewRules(nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		budget, err := NewBudget(BudgetLimits{InputBytes: 1 << 20, OutputBytes: 1 << 20, Items: 1, Findings: 1, ResponseBytes: 4096})
		if err != nil {
			b.Fatal(err)
		}
		result, err := InspectGZIPText(context.Background(), input, gzipDescriptor(), rules, budget)
		if err != nil || !result.CoverageComplete {
			b.Fatalf("unexpected result: coverage=%v err=%v", result.CoverageComplete, err)
		}
	}
}
