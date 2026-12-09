package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func testBudget(t *testing.T, input uint64) *Budget {
	t.Helper()
	budget, err := NewBudget(BudgetLimits{InputBytes: MaxSourceBytes, OutputBytes: MaxStreamBytes, Items: 1000, Findings: 1000, ResponseBytes: MaxResponseBytes})
	if err != nil {
		t.Fatal("budget setup failed")
	}
	if input > MaxSourceBytes {
		t.Fatal("test budget input over cap")
	}
	return budget
}

func testDescriptor() StreamDescriptor {
	return StreamDescriptor{SourceID: 1, StreamID: 1, Format: FormatText, HandlerVersion: "text-v1", SurfaceID: "decoded-text", OffsetKind: OffsetDecodedUTF8Bytes}
}

func TestRegistryCandidatesAreBoundedAndNeverEnabled(t *testing.T) {
	registry := NewRegistry()
	profiles := registry.Profiles()
	for i := range profiles {
		if profiles[i].Enabled {
			t.Fatal("unverified profile is enabled")
		}
		profiles[i].Enabled = true
	}
	for _, profile := range registry.Profiles() {
		if profile.Enabled {
			t.Fatal("returned profile slice changed trusted registry")
		}
	}
	if got := registry.Identify("note.txt", []byte("ordinary text")); len(got) != 1 || got[0].Format != FormatText || got[0].Confidence != ConfidenceHint || got[0].Enabled {
		t.Fatalf("unexpected text hint: %#v", got)
	}
	if got := registry.Identify("note.txt", []byte("\x1f\x8bdata")); len(got) != 1 || got[0].Format != FormatGZIP || got[0].Confidence != ConfidenceMismatch {
		t.Fatalf("GZIP/text mismatch lost: %#v", got)
	}
	polyglot := make([]byte, 262)
	copy(polyglot, "%PDF-1.7")
	copy(polyglot[257:], "ustar")
	got := registry.Identify("capture.tar", polyglot)
	if len(got) != 2 || got[0].Confidence != ConfidenceAmbiguous || got[1].Confidence != ConfidenceAmbiguous {
		t.Fatalf("ambiguous signatures not preserved: %#v", got)
	}
	if got := registry.Identify("bundle.docx", []byte("PK\x03\x04")); len(got) != 2 || got[0].Format != FormatZIP || got[0].Confidence != ConfidenceAmbiguous || got[1].Format != FormatOOXML || got[1].Confidence != ConfidenceAmbiguous {
		t.Fatalf("ZIP backed OOXML remained ambiguous candidate: %#v", got)
	}
	if got := registry.Identify("blob.bin", []byte("\x7fELF")); len(got) != 1 || got[0].Format != FormatELF || got[0].Confidence != ConfidenceSignature {
		t.Fatalf("generic extension altered ELF signature: %#v", got)
	}
	if got := registry.Identify("blob.bin", []byte("unknown")); len(got) != 0 {
		t.Fatalf("generic .bin was treated as a format: %#v", got)
	}
	long := bytes.Repeat([]byte{'x'}, MaxProbeBytes+64)
	if got := registry.Identify("blob.pdf", long); len(got) != 1 || got[0].Confidence != ConfidenceHint {
		t.Fatalf("probe exceeded bounded prefix or claimed PDF: %#v", got)
	}
}

func TestDefaultProfilesCannotGrantWorkPlan(t *testing.T) {
	registry := NewRegistry()
	payload := []byte("synthetic document")
	spec := validPlanSpec(payload)
	if _, err := registry.NewPlan(spec); !errors.Is(err, ErrUnsupported) {
		t.Fatal("unverified built-in handler was activated")
	}
}

func TestExactLiteralMatchesAcrossChunkAndAtBoundaries(t *testing.T) {
	flag := "CTFProof{SYNTHETIC_CANARY}"
	rules, err := NewRules([]string{flag}, nil)
	if err != nil {
		t.Fatal("synthetic rule setup failed")
	}
	prefix := bytes.Repeat([]byte{'x'}, ScanChunkBytes-len(flag)/2)
	payload := append(prefix, []byte("left"+flag+"right "+flag)...)
	got, err := ScanUTF8(context.Background(), bytes.NewReader(payload), testDescriptor(), rules, testBudget(t, uint64(len(payload))))
	if err != nil || !got.CoverageComplete || got.Disposition != DispositionFullyInspected {
		t.Fatal("bounded text stream did not finish")
	}
	if len(got.Findings) != 2 {
		t.Fatalf("embedded and terminal flags not both found: %d", len(got.Findings))
	}
	want := []uint64{uint64(len(prefix) + len("left")), uint64(len(prefix) + len("left"+flag+"right "))}
	for i, finding := range got.Findings {
		if finding.Offset != want[i] || finding.RuleID != "FLAG-EXACT-DECLARED" || finding.Severity != "BLOCKER" || finding.Evidence != "[REDACTED]" {
			t.Fatal("exact finding was not fixed-code/redacted")
		}
	}
	serialized, err := json.Marshal(got)
	if err != nil || bytes.Contains(serialized, []byte(flag)) {
		t.Fatal("matched canary escaped through JSON")
	}
}

func TestLiteralFormatBoundaryAndSplitSuffix(t *testing.T) {
	const body = "abcd"
	rules, err := NewRules(nil, []LiteralFormat{{ID: "owner-canary-id", Prefix: "CTF{", Suffix: "}", MaxBodyBytes: uint32(len(body))}})
	if err != nil {
		t.Fatal("format rule setup failed")
	}
	prefix := bytes.Repeat([]byte{'x'}, ScanChunkBytes-2)
	payload := append(prefix, []byte("CTF{"+body+"}")...)
	got, err := ScanUTF8(context.Background(), bytes.NewReader(payload), testDescriptor(), rules, testBudget(t, uint64(len(payload))))
	if err != nil || !got.CoverageComplete || len(got.Findings) != 1 {
		t.Fatal("candidate at the exact body limit was missed")
	}
	finding := got.Findings[0]
	if finding.RuleID != "FLAG-FORMAT-CANDIDATE" || finding.Severity != "WARNING" || finding.Offset != uint64(len(prefix)) {
		t.Fatal("format candidate identifiers or offset are invalid")
	}
	serialized, _ := json.Marshal(got)
	if bytes.Contains(serialized, []byte(body)) || bytes.Contains(serialized, []byte("owner-canary-id")) {
		t.Fatal("configured policy data escaped a redacted finding")
	}
}

func TestUTF8SplittingAndMalformedTextRemainExplicit(t *testing.T) {
	flag := "CTF{flag}"
	rules, _ := NewRules([]string{flag}, nil)
	prefix := bytes.Repeat([]byte{'a'}, ScanChunkBytes-1)
	payload := append(prefix, append([]byte("🙂"), []byte(flag)...)...)
	got, err := ScanUTF8(context.Background(), bytes.NewReader(payload), testDescriptor(), rules, testBudget(t, uint64(len(payload))))
	if err != nil || len(got.Findings) != 1 || got.Findings[0].Offset != uint64(len(prefix)+len("🙂")) {
		t.Fatal("split UTF-8 stream lost byte-accurate match offset")
	}
	bad := []byte{'o', 'k', 0xff}
	failed, err := ScanUTF8(context.Background(), bytes.NewReader(bad), testDescriptor(), rules, testBudget(t, uint64(len(bad))))
	if !errors.Is(err, ErrInvalid) || failed.CoverageComplete || failed.Disposition != DispositionPartial {
		t.Fatal("malformed UTF-8 received complete coverage")
	}
}

func TestAggregateBudgetExactLimitAndExhaustion(t *testing.T) {
	rules, _ := NewRules([]string{"canary"}, nil)
	budget, err := NewBudget(BudgetLimits{InputBytes: 10, OutputBytes: 100, Items: 10, Findings: 10, ResponseBytes: 100})
	if err != nil {
		t.Fatal("budget setup failed")
	}
	first, err := ScanUTF8(context.Background(), strings.NewReader("12345"), testDescriptor(), rules, budget)
	if err != nil || !first.CoverageComplete {
		t.Fatal("first shared-budget item failed at a valid boundary")
	}
	second, err := ScanUTF8(context.Background(), strings.NewReader("67890"), testDescriptor(), rules, budget)
	if err != nil || !second.CoverageComplete || budget.Usage().InputBytes != 10 {
		t.Fatal("aggregate budget did not accept the exact total limit")
	}
	third, err := ScanUTF8(context.Background(), strings.NewReader("x"), testDescriptor(), rules, budget)
	if !errors.Is(err, ErrBudget) || third.CoverageComplete || third.Disposition != DispositionPartial {
		t.Fatal("aggregate exhaustion was not incomplete")
	}
}

func TestWorkerItemAllowancesRespectGlobalAndProfileCaps(t *testing.T) {
	if _, err := NewBudget(BudgetLimits{InputBytes: 10, OutputBytes: 10, Items: MaxWorkerItems + 1, Findings: 1, ResponseBytes: 10}); !errors.Is(err, ErrInvalid) {
		t.Fatal("global item ceiling accepted an oversized budget")
	}
	payload := []byte("text")
	registry := NewRegistry()
	registry.profiles[0].Enabled = true
	registry.profiles[0].Limits.MaxEntries = 2
	plan, err := registry.NewPlan(validPlanSpec(payload))
	if err != nil || plan.MaxItems() != 2 {
		t.Fatal("plan did not bind the trusted profile item ceiling")
	}
	budget, _ := NewBudget(BudgetLimits{InputBytes: 10, OutputBytes: 10, Items: 10, Findings: 1, ResponseBytes: 10})
	if _, err := budget.ReserveWorkerWork(plan, 1, 3, 1, 1); !errors.Is(err, ErrInvalid) {
		t.Fatal("worker allowance exceeded its profile entry ceiling")
	}
	budget, _ = NewBudget(BudgetLimits{InputBytes: 10, OutputBytes: 10, Items: 10, Findings: 1, ResponseBytes: 10})
	if _, err := budget.ReserveWorkerWork(plan, 1, 2, 1, 1); err != nil {
		t.Fatal("exact profile entry boundary was rejected")
	}
}

func TestRepeatedPrefixesWithoutSuffixStayBounded(t *testing.T) {
	rules, err := NewRules(nil, []LiteralFormat{{ID: "synthetic", Prefix: "A", Suffix: "Z", MaxBodyBytes: MaxFormatBodyBytes}})
	if err != nil {
		t.Fatal("format setup failed")
	}
	payload := bytes.Repeat([]byte("A"), 1<<20)
	started := time.Now()
	result, err := ScanUTF8(context.Background(), bytes.NewReader(payload), testDescriptor(), rules, testBudget(t, uint64(len(payload))))
	if err != nil || !result.CoverageComplete || len(result.Findings) != 0 {
		t.Fatal("absent suffix adversarial input did not finish cleanly")
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("1 MiB bounded scan exceeded regression ceiling: %v", elapsed)
	}
}

func BenchmarkRepeatedPrefixesWithoutSuffix(b *testing.B) {
	rules, _ := NewRules(nil, []LiteralFormat{{ID: "synthetic", Prefix: "A", Suffix: "Z", MaxBodyBytes: MaxFormatBodyBytes}})
	payload := bytes.Repeat([]byte("A"), 1<<20)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		budget, _ := NewBudget(BudgetLimits{InputBytes: MaxSourceBytes, OutputBytes: MaxStreamBytes, Items: MaxWorkerItems, Findings: MaxFindings, ResponseBytes: MaxResponseBytes})
		result, err := ScanUTF8(context.Background(), bytes.NewReader(payload), testDescriptor(), rules, budget)
		if err != nil || !result.CoverageComplete {
			b.Fatal("bounded adversarial scan failed")
		}
	}
}

func TestCancellationAndReadFailureNeverComplete(t *testing.T) {
	rules, _ := NewRules(nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := ScanUTF8(ctx, bytes.NewReader([]byte("text")), testDescriptor(), rules, testBudget(t, 4))
	if !errors.Is(err, ErrBudget) || result.CoverageComplete || result.BytesRead != 0 {
		t.Fatal("cancellation was claimed complete")
	}
	result, err = ScanUTF8(context.Background(), failingReader{}, testDescriptor(), rules, testBudget(t, 16))
	if !errors.Is(err, ErrInvalid) || result.CoverageComplete {
		t.Fatal("read failure was claimed complete")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestPlanPayloadAndWorkerProtocolFailClosed(t *testing.T) {
	payload := []byte("safe synthetic text")
	registry := NewRegistry()
	registry.profiles[0].Enabled = true
	plan, err := registry.NewPlan(validPlanSpec(payload))
	if err != nil || plan.VerifyPayload(payload) != nil {
		t.Fatal("test work plan could not bind captured payload")
	}
	if err := plan.VerifyPayload([]byte("same length changed data")); !errors.Is(err, ErrInvalid) {
		t.Fatal("substituted payload passed plan binding")
	}
	budget, _ := NewBudget(BudgetLimits{InputBytes: 100, OutputBytes: 100, Items: 10, Findings: 10, ResponseBytes: 4096})
	allowance, err := budget.ReserveWorkerWork(plan, 100, 10, 10, 4096)
	if err != nil {
		t.Fatal("parent could not reserve a bounded worker allowance")
	}
	base := wireResult{RequestDigest: plan.RequestDigest(), Protocol: ProtocolV1, Format: plan.Format(), HandlerVersion: plan.HandlerVersion(),
		Surfaces:           []wireSurface{{SurfaceID: "decoded-text", State: SurfaceContentInspected, StreamID: 1, InputBytes: uint64(len(payload)), OutputBytes: uint64(len(payload)), Items: 1}},
		Findings:           []wireFinding{{RuleID: "FLAG-EXACT-DECLARED", Severity: "BLOCKER", SourceID: 1, StreamID: 1, SurfaceID: "decoded-text", Offset: 0, Length: 1, OffsetKind: OffsetDecodedUTF8Bytes}},
		ReportedInputBytes: uint64(len(payload)), ReportedOutputBytes: uint64(len(payload)), ReportedItems: 1, Complete: true}
	frame := encodeWireForTest(t, base)
	result, err := ValidateWorkerResponse(bytes.NewReader(frame), plan, payload, allowance)
	if err != nil || !result.CoverageComplete() || result.ReleaseEligible() || len(result.Findings()) != 1 || result.Findings()[0].Evidence != "[REDACTED]" || !result.Validated() {
		t.Fatal("validated worker response did not produce redacted analysis-only coverage")
	}
	raw, _ := json.Marshal(result)
	if bytes.Contains(raw, []byte("safe synthetic text")) {
		t.Fatal("raw text reached report")
	}
	if _, err := ValidateWorkerResponse(bytes.NewReader(frame), plan, payload, allowance); !errors.Is(err, ErrProtocol) {
		t.Fatal("worker allowance was reusable")
	}
}

func TestWorkerProtocolRejectsTamperingAndBudgetClaims(t *testing.T) {
	payload := []byte("abc")
	registry := NewRegistry()
	registry.profiles[0].Enabled = true
	plan, _ := registry.NewPlan(validPlanSpec(payload))
	newAllowance := func() WorkerAllowance {
		budget, _ := NewBudget(BudgetLimits{InputBytes: 10, OutputBytes: 10, Items: 10, Findings: 10, ResponseBytes: 4096})
		allowance, err := budget.ReserveWorkerWork(plan, 10, 10, 10, 4096)
		if err != nil {
			t.Fatal("reservation failed")
		}
		return allowance
	}
	good := wireResult{RequestDigest: plan.RequestDigest(), Protocol: ProtocolV1, Format: plan.Format(), HandlerVersion: plan.HandlerVersion(), Surfaces: []wireSurface{{SurfaceID: "decoded-text", State: SurfaceContentInspected, StreamID: 1, InputBytes: 3, OutputBytes: 3, Items: 1}}, ReportedInputBytes: 3, ReportedOutputBytes: 3, ReportedItems: 1, Complete: true}
	tests := map[string]func(*wireResult){
		"wrong request":           func(w *wireResult) { w.RequestDigest[0] ^= 1 },
		"omitted coverage":        func(w *wireResult) { w.Surfaces[0].State = SurfacePartiallyInspected },
		"worker budget inflation": func(w *wireResult) { w.ReportedOutputBytes = ^uint64(0) },
		"source identifier": func(w *wireResult) {
			w.Findings = []wireFinding{{RuleID: "FLAG-EXACT-DECLARED", Severity: "BLOCKER", SourceID: 2, StreamID: 1, SurfaceID: "decoded-text", Length: 1, OffsetKind: OffsetDecodedUTF8Bytes}}
		},
		"forged path rule": func(w *wireResult) {
			w.Findings = []wireFinding{{RuleID: "C:/private/canary", Severity: "BLOCKER", SourceID: 1, StreamID: 1, SurfaceID: "decoded-text", Length: 1, OffsetKind: OffsetDecodedUTF8Bytes}}
		},
		"raw evidence field": func(w *wireResult) {},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			w := good
			w.Surfaces = append([]wireSurface(nil), good.Surfaces...)
			w.Findings = append([]wireFinding(nil), good.Findings...)
			mutate(&w)
			frame := encodeWireForTest(t, w)
			if name == "raw evidence field" {
				frame = appendRawJSONKey(t, frame, `"evidence":"SECRET_CANARY"`)
			}
			result, err := ValidateWorkerResponse(bytes.NewReader(frame), plan, payload, newAllowance())
			if !errors.Is(err, ErrProtocol) || result.CoverageComplete() || result.ReleaseEligible() || len(result.Findings()) != 0 || len(result.SurfaceResults()) != 0 || result.Validated() {
				t.Fatal("tampered response did not fail closed without partial output")
			}
		})
	}
	frame := encodeWireForTest(t, good)
	if _, err := ValidateWorkerResponse(bytes.NewReader(append(frame, 1)), plan, payload, newAllowance()); !errors.Is(err, ErrProtocol) {
		t.Fatal("trailing protocol bytes were accepted")
	}
	nullFindings := bytes.Replace(frame[4:], []byte(`"findings":[]`), []byte(`"findings":null`), 1)
	if _, err := ValidateWorkerResponse(bytes.NewReader(prefixFrame(nullFindings)), plan, payload, newAllowance()); !errors.Is(err, ErrProtocol) {
		t.Fatal("null findings collection was accepted as an empty array")
	}
	withZeroOffset := good
	withZeroOffset.Findings = []wireFinding{{RuleID: "FLAG-EXACT-DECLARED", Severity: "BLOCKER", SourceID: 1, StreamID: 1, SurfaceID: "decoded-text", Offset: 0, Length: 1, OffsetKind: OffsetDecodedUTF8Bytes}}
	nullOffset := encodeWireForTest(t, withZeroOffset)
	nullOffsetBody := bytes.Replace(nullOffset[4:], []byte(`"offset":0`), []byte(`"offset":null`), 1)
	if _, err := ValidateWorkerResponse(bytes.NewReader(prefixFrame(nullOffsetBody)), plan, payload, newAllowance()); !errors.Is(err, ErrProtocol) {
		t.Fatal("null numeric finding offset was accepted as zero")
	}
	duplicate := duplicateJSONKeyFrame(frame)
	if _, err := ValidateWorkerResponse(bytes.NewReader(duplicate), plan, payload, newAllowance()); !errors.Is(err, ErrProtocol) {
		t.Fatal("duplicate JSON keys were accepted")
	}
	caseAlias := strings.Replace(string(frame[4:]), `"protocol"`, `"Protocol"`, 1)
	if _, err := ValidateWorkerResponse(bytes.NewReader(prefixFrame([]byte(caseAlias))), plan, payload, newAllowance()); !errors.Is(err, ErrProtocol) {
		t.Fatal("case-folded worker key was accepted")
	}
}

func validPlanSpec(payload []byte) PlanSpec {
	return PlanSpec{SourceID: 1, SnapshotDigest: sha256.Sum256([]byte("snapshot")), ScopeDigest: sha256.Sum256([]byte("scope")), PolicyDigest: sha256.Sum256([]byte("policy")), ContentDigest: sha256.Sum256(payload), ContentBytes: uint64(len(payload)), Format: FormatText, HandlerVersion: "text-v1", RuleSet: RuleSetVersion, Surfaces: []SurfaceSpec{{ID: "decoded-text", StreamID: 1, OffsetKind: OffsetDecodedUTF8Bytes, Required: true}}}
}

func encodeWireForTest(t *testing.T, wire wireResult) []byte {
	t.Helper()
	data, err := json.Marshal(wire)
	if err != nil {
		t.Fatal("worker fixture could not be encoded")
	}
	return prefixFrame(data)
}
func prefixFrame(data []byte) []byte {
	framed := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint32(framed, uint32(len(data)))
	copy(framed[4:], data)
	return framed
}
func appendRawJSONKey(t *testing.T, frame []byte, field string) []byte {
	t.Helper()
	body := strings.TrimSuffix(string(frame[4:]), "}") + "," + field + "}"
	return prefixFrame([]byte(body))
}
func duplicateJSONKeyFrame(frame []byte) []byte {
	body := strings.Replace(string(frame[4:]), `"protocol":"ctfproof.artifact-worker/v1"`, `"protocol":"ctfproof.artifact-worker/v1","protocol":"ctfproof.artifact-worker/v1"`, 1)
	return prefixFrame([]byte(body))
}
