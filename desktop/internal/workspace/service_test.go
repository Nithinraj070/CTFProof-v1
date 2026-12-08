package workspace

import (
	"encoding/json"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/report"
)

func validDraft() Draft {
	return Draft{
		Classifications: []Classification{{SourceID: "valid-id", Disposition: "player"}},
		DeclaredFlags:   []string{"SYNTHETIC_CANARY{never-report}"},
		FlagFormats:     []FlagFormat{},
		Exceptions:      []Exception{},
	}
}

func TestDraftIsRevalidatedAndCanonicalPolicyParses(t *testing.T) {
	service := New(Dialogs{})
	service.sourceIDs = map[string]string{"valid-id": "challenge.yml"}
	data, policy, err := service.encodeAndParse(validDraft())
	if err != nil {
		t.Fatal("valid synthetic policy rejected")
	}
	parsed, err := exposure.ParsePolicy(data)
	if err != nil || len(parsed.PlayerPaths()) != 1 || len(parsed.DeclaredFlags()) != 1 {
		t.Fatal("canonical policy did not parse")
	}
	if _, err := policy.CanonicalDigest(); err != nil {
		t.Fatal("canonical policy digest unavailable")
	}
}

func TestDraftRejectsInvalidAndOversizedValuesWithoutEcho(t *testing.T) {
	service := New(Dialogs{})
	service.sourceIDs = map[string]string{"bad-id": "../secret.txt", "valid-id": "challenge.yml"}
	canary := "SYNTHETIC_POLICY_CANARY"
	tests := []Draft{
		{Classifications: []Classification{{SourceID: "bad-id", Disposition: "player"}}, DeclaredFlags: []string{canary}},
		{Classifications: []Classification{{SourceID: "valid-id", Disposition: "unexpected"}}, DeclaredFlags: []string{canary}},
	}
	for _, draft := range tests {
		_, _, err := service.encodeAndParse(draft)
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Fatal("invalid draft was accepted or sensitive value was echoed")
		}
	}
}

func TestReviewSummaryNeverContainsPolicyValues(t *testing.T) {
	canary := "FLAG_REVIEW_CANARY_7391"
	policy, err := exposure.ParsePolicy([]byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml]\nauthor_only_paths: []\ndeclared_flags:\n  - value: " + canary + "\nflag_formats: []\n"))
	if err != nil {
		t.Fatal("synthetic policy rejected")
	}
	summary := reviewOf(policy)
	if strings.Contains(strings.Join(summary.Errors, " "), canary) {
		t.Fatal("policy value leaked through review errors")
	}
}

func TestRedactedReportEncodingHasStableCLIJSONShape(t *testing.T) {
	encoded, err := marshalRedactedResult(report.Result{SchemaVersion: report.SchemaVersionV1, Status: report.StatusIncomplete})
	if err != nil {
		t.Fatal("report encoding failed")
	}
	if !strings.HasSuffix(string(encoded), "\n") || strings.Contains(string(encoded), "<") {
		t.Fatal("report JSON does not match CLI encoder conventions")
	}
}

func TestCancelledNativeSelectionUsesFixedSentinel(t *testing.T) {
	service := New(Dialogs{SelectFolder: func() (string, error) { return "", ErrSelectionCancelled }})
	_, err := service.SelectFolder()
	if err != ErrSelectionCancelled || err.Error() != SelectionCancelledMessage {
		t.Fatal("native dialog cancellation sentinel changed")
	}
	if service.Progress().Active || service.root != "" {
		t.Fatal("cancelled folder selection changed service state")
	}
}

func TestInventoryIdentifiersDoNotExposeSourceNames(t *testing.T) {
	name := "solutions/GH_TOKEN_CANARY.txt"
	byID, byPath, err := makeSourceIDs([]string{name})
	if err != nil || len(byID) != 1 || byPath[name] == "" {
		t.Fatal("opaque inventory identifier was not created")
	}
	id := byPath[name]
	if byID[id] != name || id == name {
		t.Fatal("opaque identifier mapping is invalid")
	}
	draft := Draft{Classifications: []Classification{{SourceID: id, Disposition: "player"}}}
	encoded, err := json.Marshal(draft)
	if err != nil || strings.Contains(string(encoded), name) || strings.Contains(string(encoded), "GH_TOKEN_CANARY") {
		t.Fatal("raw source name escaped through policy transport DTO")
	}
	byID2, byPath2, err := makeSourceIDs([]string{name})
	if err != nil || byPath2[name] == id || byID2[byPath2[name]] != name {
		t.Fatal("identifier did not rotate for a new discovery")
	}
}
