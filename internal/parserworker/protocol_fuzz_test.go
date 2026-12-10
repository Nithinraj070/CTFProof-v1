package parserworker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func FuzzReadResponse(f *testing.F) {
	requestID, planID := "fuzz-request", "fuzz-plan"
	input := []byte("seed")
	digest := sha256.Sum256(input)
	inputSHA := hex.EncodeToString(digest[:])
	expected := Expected{RequestID: requestID, PlanID: planID, SourceID: 1, Handler: "pcapng", HandlerVersion: "v1",
		InputLength: uint64(len(input)), InputSHA256: inputSHA,
		Limits:         Limits{MaxInputBytes: 64, MaxOutputBytes: 1024, MaxItems: 10, MaxFindings: 10},
		SurfaceLengths: map[string]uint64{"surface-1": 64}, AllowedRules: map[string]bool{"FLAG-EXACT-DECLARED": true}}
	seed := Response{Protocol: ProtocolVersion, RequestID: requestID, PlanID: planID, SourceID: 1, Handler: "pcapng", HandlerVersion: "v1",
		InputSHA256: inputSHA, Status: "complete", CoverageComplete: true, InputBytes: uint64(len(input)), Items: 1}
	var encoded bytes.Buffer
	if err := WriteResponse(&encoded, seed); err == nil {
		f.Add(encoded.Bytes())
	}
	f.Add([]byte(""))
	f.Add([]byte("CTFW"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > int(MaxResponseFrameBytes)+frameHeaderBytes {
			t.Skip()
		}
		_, _ = ReadResponse(bytes.NewReader(data), expected)
	})
}
