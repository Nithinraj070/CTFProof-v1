package inspectionpolicy_test

import (
	"testing"

	"ctfproof.local/ctfproof/internal/inspectionpolicy"
)

func TestExternalCallerCannotForgePolicyOrBoundScope(t *testing.T) {
	var policy inspectionpolicy.Policy
	if policy.ChallengeName() != "" || policy.DeclaredFlagCount() != 0 {
		t.Fatal("zero-value policy exposed validated state")
	}
	if _, err := policy.CanonicalDigest(); err == nil {
		t.Fatal("zero-value policy produced an authorization digest")
	}
	var bound inspectionpolicy.Bound
	if _, ok := bound.Resolve(1); ok {
		t.Fatal("zero-value scope resolved a source identifier")
	}
	var coverage inspectionpolicy.Coverage
	if coverage.Complete() || coverage.ReleaseEligible() || coverage.Records() != nil {
		t.Fatal("zero-value coverage granted a clean or eligible result")
	}
}
