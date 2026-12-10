package workspace

import (
	"encoding/json"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/inspectionpolicy"
)

func validDraft() Draft {
	return Draft{
		ChallengeName:   "Synthetic challenge",
		FlagDeclaration: "known",
		Classifications: []Classification{{SourceID: "valid-id", Disposition: "player", Profiles: []string{"text-v1"}}},
		DeclaredFlags:   []string{"SYNTHETIC_CANARY{never-report}"},
		FlagFormats:     []FlagFormat{},
	}
}

func TestDraftIsRevalidatedAndCanonicalPolicyParses(t *testing.T) {
	service := New(Dialogs{})
	service.sourceIDs = map[string]string{"valid-id": "challenge.yml"}
	data, policy, err := service.encodeAndParse(validDraft())
	if err != nil {
		t.Fatal("valid synthetic policy rejected")
	}
	parsed, err := inspectionpolicy.Parse(data)
	if err != nil || parsed.SourceCount() != 1 || parsed.DeclaredFlagCount() != 1 {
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
		{ChallengeName: "Synthetic", FlagDeclaration: "known", Classifications: []Classification{{SourceID: "bad-id", Disposition: "player", Profiles: []string{"text-v1"}}}, DeclaredFlags: []string{canary}},
		{ChallengeName: "Synthetic", FlagDeclaration: "known", Classifications: []Classification{{SourceID: "valid-id", Disposition: "unexpected"}}, DeclaredFlags: []string{canary}},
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
	policy, err := inspectionpolicy.Parse([]byte("schema_version: ctfproof.inspection/v2\nchallenge_name: Synthetic\nscope:\n  sources:\n    - path: challenge.txt\n      disposition: player_facing\n      profiles: [text-v1]\nflags:\n  declaration: known\n  declared_flags:\n    - value: " + canary + "\n  formats: []\n"))
	if err != nil {
		t.Fatal("synthetic policy rejected")
	}
	summary := reviewOf(policy)
	if strings.Contains(strings.Join(summary.Errors, " "), canary) {
		t.Fatal("policy value leaked through review errors")
	}
}

func TestRedactedReportEncodingHasStableCLIJSONShape(t *testing.T) {
	encoded, err := json.Marshal(DesktopResult{Schema: "ctfproof.desktop-report/v2", Status: "incomplete"})
	if err != nil {
		t.Fatal("report encoding failed")
	}
	if strings.Contains(string(encoded), "<") || !strings.Contains(string(encoded), "coverage_complete") {
		t.Fatal("desktop V2 report JSON is missing expected safe fields")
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
	draft := Draft{ChallengeName: "Synthetic", FlagDeclaration: "no_flag", Classifications: []Classification{{SourceID: id, Disposition: "player", Profiles: []string{"text-v1"}}}}
	encoded, err := json.Marshal(draft)
	if err != nil || strings.Contains(string(encoded), name) || strings.Contains(string(encoded), "GH_TOKEN_CANARY") {
		t.Fatal("raw source name escaped through policy transport DTO")
	}
	byID2, byPath2, err := makeSourceIDs([]string{name})
	if err != nil || byPath2[name] == id || byID2[byPath2[name]] != name {
		t.Fatal("identifier did not rotate for a new discovery")
	}
}
