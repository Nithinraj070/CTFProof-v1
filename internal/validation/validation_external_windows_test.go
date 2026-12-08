//go:build windows

package validation_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/packaging"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/validation"
	"ctfproof.local/ctfproof/internal/workerjob"
)

func TestCTFProofTrustedExposureWorkerProcess(t *testing.T) {
	if os.Getenv(workerjob.Env) == exposure.WorkerMode {
		os.Exit(exposure.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestExternalValidationCapabilityBoundary(t *testing.T) {
	typeOfCapability := reflect.TypeOf(validation.Capability{})
	for i := 0; i < typeOfCapability.NumField(); i++ {
		if typeOfCapability.Field(i).IsExported() {
			t.Fatalf("capability field %q is exported", typeOfCapability.Field(i).Name)
		}
	}

	var zero validation.Capability
	if _, err := zero.SnapshotDigest(); err == nil {
		t.Fatal("external caller used a zero capability")
	}
	if _, err := packaging.FromValidation(zero); err == nil {
		t.Fatal("external caller passed a zero capability to packaging")
	}

	root := t.TempDir()
	write(t, filepath.Join(root, "challenge.yml"), []byte("name: external\n"))
	write(t, filepath.Join(root, "README.md"), []byte("external package boundary\n"))
	out := validation.Validate(context.Background(), root)
	result := out.Report()
	if result.Status != report.StatusComplete || !result.Coverage.Complete {
		t.Fatalf("valid synthetic fixture did not complete: %+v", result)
	}
	capability, err := out.Capability()
	if err != nil {
		t.Fatalf("get trusted capability: %v", err)
	}
	mutableReport := out.Report()
	mutableReport.Coverage.Complete = false
	mutableReport.SnapshotSHA256 = "substituted"
	write(t, filepath.Join(root, "challenge.yml"), []byte("name: changed\n"))
	if _, err := packaging.FromValidation(capability); err == nil {
		t.Fatal("package eligibility opened without an owner-controlled release scope")
	}
	if _, err := capability.SnapshotForPackaging(); err == nil {
		t.Fatal("the package-named snapshot accessor bypassed the closed detector gate")
	}

	badRoot := t.TempDir()
	write(t, filepath.Join(badRoot, "challenge.yml"), []byte("name: incomplete\n"))
	write(t, filepath.Join(badRoot, "payload.zip"), []byte("unsupported synthetic bytes"))
	bad := validation.Validate(context.Background(), badRoot)
	badReport := bad.Report()
	badReport.Status = report.StatusComplete
	badReport.Coverage.Complete = true
	if _, err := bad.Capability(); err == nil {
		t.Fatal("incomplete result yielded a validation capability")
	}
	if _, err := packaging.FromValidation(zero); err == nil {
		t.Fatal("caller-modified incomplete report passed package gate")
	}
}

func TestExternalPolicyEligibilityAndScopeBoundPackaging(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "challenge")
	policyPath := filepath.Join(base, "owner-policy.yml")
	flag := "FLAG{synthetic_declared_value}"
	authorCanary := "AUTHOR_ONLY_CANARY_4a71"
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "challenge.yml"), []byte("name: external\n"))
	write(t, filepath.Join(root, "README.md"), []byte("clean player text\n"))
	write(t, filepath.Join(root, "solutions.txt"), []byte("author solution contains "+flag+" and "+authorCanary))
	policy := func(paths, authorOnly, declarations string) []byte {
		return []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [" + paths + "]\nauthor_only_paths: [" + authorOnly + "]\ndeclared_flags: " + declarations + "\nflag_formats: []\nexceptions: []\n")
	}
	ownerPolicy := policy("challenge.yml, README.md", "solutions.txt", "[{value: \""+flag+"\"}]")
	if _, err := exposure.ParsePolicy(ownerPolicy); err != nil {
		t.Fatalf("synthetic owner policy did not parse: %v", err)
	}
	write(t, policyPath, ownerPolicy)
	clean := validation.ValidateWithPolicy(context.Background(), root, policyPath)
	cleanReport := clean.Report()
	if cleanReport.Status != report.StatusComplete || !cleanReport.CoverageComplete || !cleanReport.ReleaseEligible ||
		cleanReport.BlockerCount != 0 || cleanReport.WarningCount != 0 || !cleanReport.DetectorSetComplete ||
		cleanReport.PolicySchemaVersion != "ctfproof.exposure/v1" || cleanReport.RuleSetVersion == "" ||
		cleanReport.Binding != (report.BindingStatus{SnapshotVerified: true, PolicyVerified: true, ScopeVerified: true, RuleSetVerified: true}) ||
		cleanReport.Exposure == nil || cleanReport.Exposure.DeclaredFlagsCount != 1 ||
		!cleanReport.Exposure.DispositionRecordsComplete || len(cleanReport.Exposure.Sources) != 3 ||
		cleanReport.Exposure.Scanned != 2 || cleanReport.Exposure.Excluded != 1 {
		t.Fatalf("clean owner-scoped validation did not become eligible: %+v", cleanReport)
	}
	encodedReport, err := json.Marshal(cleanReport)
	if err != nil || strings.Contains(string(encodedReport), flag) || strings.Contains(string(encodedReport), authorCanary) {
		t.Fatal("validation JSON exposed declared flag or author-only content")
	}
	capability, err := clean.Capability()
	if err != nil {
		t.Fatalf("get eligible capability: %v", err)
	}
	packaged, err := packaging.FromValidation(capability)
	if err != nil {
		t.Fatalf("eligible scoped snapshot was denied: %v", err)
	}
	entries, err := packaged.Entries()
	if err != nil || len(entries) != 2 || packaged.Digest() == ([32]byte{}) {
		t.Fatalf("packaging seam did not retain the exact validated snapshot: entries=%d err=%v", len(entries), err)
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		seen[entry.Name()] = true
		if entry.Name() == "solutions.txt" || strings.Contains(string(entry.Bytes()), authorCanary) || strings.Contains(string(entry.Bytes()), flag) {
			t.Fatal("packaging source included author-only or otherwise unscanned content")
		}
	}
	if !seen["challenge.yml"] || !seen["README.md"] || seen["solutions.txt"] {
		t.Fatalf("packaging source paths did not exactly match player_paths: %v", seen)
	}

	write(t, filepath.Join(root, "README.md"), []byte("player data: "+flag+"\n"))
	blockedOutcome := validation.ValidateWithPolicy(context.Background(), root, policyPath)
	blocked := blockedOutcome.Report()
	if blocked.Status != report.StatusComplete || !blocked.CoverageComplete || blocked.ReleaseEligible || blocked.BlockerCount != 1 ||
		blocked.Exposure == nil || blocked.Exposure.Findings[0].Severity != "BLOCKER" || blocked.Exposure.Findings[0].Evidence != "[REDACTED]" {
		t.Fatalf("complete blocker result did not stay package-ineligible: %+v", blocked)
	}
	if _, err := blockedOutcome.Capability(); err == nil {
		t.Fatal("complete blocker result issued a packaging capability")
	}

	write(t, filepath.Join(root, "README.md"), []byte("clean player text\n"))
	write(t, policyPath, policy("challenge.yml, README.md", "solutions.txt", "[]"))
	empty := validation.ValidateWithPolicy(context.Background(), root, policyPath).Report()
	if !empty.CoverageComplete || empty.ReleaseEligible || empty.Exposure == nil || empty.Exposure.DeclaredFlagsCount != 0 {
		t.Fatalf("empty declared flag policy met eligibility requirements: %+v", empty)
	}
	if empty.BlockerCount != 0 || len(empty.ReleaseReasons) == 0 {
		t.Fatal("empty declared flag policy did not report a fixed eligibility reason")
	}
	if _, err := validation.ValidateWithPolicy(context.Background(), root, policyPath).Capability(); err == nil {
		t.Fatal("empty declared flag policy issued a release capability")
	}

	write(t, filepath.Join(root, "image.png"), []byte("synthetic unsupported media"))
	write(t, policyPath, policy("challenge.yml, README.md, image.png", "solutions.txt", "[{value: \""+flag+"\"}]"))
	unsupported := validation.ValidateWithPolicy(context.Background(), root, policyPath).Report()
	if unsupported.Status != report.StatusIncomplete || unsupported.CoverageComplete || unsupported.ReleaseEligible ||
		unsupported.Exposure == nil || unsupported.Exposure.Unsupported != 1 || !unsupported.Exposure.DispositionRecordsComplete {
		t.Fatalf("unsupported selected source did not fail closed with a terminal disposition: %+v", unsupported)
	}
}

func write(t *testing.T, path string, bytes []byte) {
	t.Helper()
	if err := os.WriteFile(path, bytes, 0600); err != nil {
		t.Fatalf("write synthetic file: %v", err)
	}
}
