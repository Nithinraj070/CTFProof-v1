package artifact

import (
	"bytes"
	"encoding/json"
	"testing"
)

func FuzzWorkerFrameFailsClosed(f *testing.F) {
	payload := []byte("synthetic")
	registry := NewRegistry()
	registry.profiles[0].Enabled = true
	plan, err := registry.NewPlan(validPlanSpec(payload))
	if err != nil {
		f.Fatal(err)
	}
	count := uint64(len(payload))
	valid := wireResult{
		RequestDigest:  plan.RequestDigest(),
		Protocol:       ProtocolV1,
		Format:         plan.Format(),
		HandlerVersion: plan.HandlerVersion(),
		Surfaces: []wireSurface{{
			SurfaceID: "decoded-text", State: SurfaceContentInspected, StreamID: 1,
			InputBytes: count, OutputBytes: count, Items: 1,
		}},
		Findings: []wireFinding{{RuleID: "FLAG-EXACT-DECLARED", Severity: "BLOCKER", SourceID: 1,
			StreamID: 1, SurfaceID: "decoded-text", Length: 1, OffsetKind: OffsetDecodedUTF8Bytes}},
		ReportedInputBytes: count, ReportedOutputBytes: count, ReportedItems: 1, Complete: true,
	}
	seed, err := json.Marshal(valid)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add(bytes.Replace(seed, []byte("\"offset\":0"), []byte("\"offset\":null"), 1))
	f.Add([]byte("{\"findings\":null}"))
	f.Add([]byte{0xff, 0x00})
	f.Fuzz(func(t *testing.T, body []byte) {
		const maxFrame = 4096
		if len(body) > maxFrame {
			return
		}
		budget, err := NewBudget(BudgetLimits{InputBytes: 32, OutputBytes: 32, Items: 1, Findings: 2, ResponseBytes: maxFrame})
		if err != nil {
			t.Fatal(err)
		}
		allowance, err := budget.ReserveWorkerWork(plan, 32, 1, 2, maxFrame)
		if err != nil {
			t.Fatal(err)
		}
		result, err := ValidateWorkerResponse(bytes.NewReader(prefixFrame(body)), plan, payload, allowance)
		if result.ReleaseEligible() {
			t.Fatal("inactive work became release-eligible")
		}
		if err != nil {
			if result.CoverageComplete() || len(result.SurfaceResults()) != 0 || len(result.Findings()) != 0 || result.Validated() {
				t.Fatal("invalid frame exposed coverage evidence")
			}
			return
		}
		if !result.CoverageComplete() || len(result.SurfaceResults()) != 1 || result.SurfaceResults()[0].SurfaceID != "decoded-text" || !result.Validated() {
			t.Fatal("accepted frame lacked the promised surface")
		}
		for _, finding := range result.Findings() {
			if finding.Evidence != "[REDACTED]" || finding.SourceID != 1 {
				t.Fatal("accepted finding disclosed evidence or substituted a source")
			}
		}
	})
}
