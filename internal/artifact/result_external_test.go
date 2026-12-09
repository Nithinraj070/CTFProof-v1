package artifact_test

import (
	"encoding/json"
	"testing"

	"ctfproof.local/ctfproof/internal/artifact"
)

func TestExternalCallerCannotForgeValidatedWorkerResult(t *testing.T) {
	var result artifact.Result
	if result.Validated() || result.CoverageComplete() || result.ReleaseEligible() || result.SourceID() != 0 {
		t.Fatal("zero-value result granted validated coverage or eligibility")
	}
	encoded, err := json.Marshal(result)
	if err != nil || string(encoded) == "" {
		t.Fatal("safe result serialization failed")
	}
}
