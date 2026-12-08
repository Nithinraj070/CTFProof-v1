//go:build windows

package validation

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	strictarchive "ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/manifest"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/securefs"
)

func TestCTFProofTrustedWorkerProcess(t *testing.T) {
	if os.Getenv("CTFPROOF_INTERNAL_WORKER") != "manifest-v1" {
		return
	}
	os.Exit(manifest.WorkerMain(os.Stdin, os.Stdout))
}

func TestCTFProofTrustedArchiveWorkerProcess(t *testing.T) {
	if os.Getenv("CTFPROOF_INTERNAL_WORKER") != "archive-v1" {
		return
	}
	os.Exit(strictarchive.WorkerMain(os.Stdin, os.Stdout))
}

func TestSameSizeReplacementAfterReadDirUsesCapturedBytes(t *testing.T) {
	root := makeChallenge(t)
	manifestPath := filepath.Join(root, "challenge.yml")
	replacement := []byte("name: bravo\n")
	if len(replacement) != len([]byte("name: alpha\n")) {
		t.Fatal("test replacement must preserve the source size")
	}
	replaced := false
	out := validateWithHooks(context.Background(), root, &testHooks{
		afterReadDir: func(dir string) {
			if dir == "." && !replaced {
				writeTestFile(t, manifestPath, replacement)
				replaced = true
			}
		},
	})
	if !replaced {
		t.Fatal("inventory hook did not run")
	}
	assertComplete(t, out)
	assertSnapshotFile(t, out, "challenge.yml", replacement)
}

func TestSameSizeReplacementBeforeCaptureUsesCapturedBytes(t *testing.T) {
	root := makeChallenge(t)
	manifestPath := filepath.Join(root, "challenge.yml")
	replacement := []byte("name: bravo\n")
	oldPath := filepath.Join(filepath.Dir(root), "ctfproof-old-manifest")
	var replaced bool
	out := validateWithHooks(context.Background(), root, &testHooks{
		afterInventory: func() {
			if err := os.Rename(manifestPath, oldPath); err != nil {
				t.Fatalf("move original source: %v", err)
			}
			writeTestFile(t, manifestPath, replacement)
			replaced = true
		},
	})
	defer os.Remove(oldPath)
	if !replaced {
		t.Fatal("replacement hook did not run")
	}
	assertComplete(t, out)
	assertSnapshotFile(t, out, "challenge.yml", replacement)
}

func TestDeletionDuringCaptureFailsClosed(t *testing.T) {
	root := makeChallenge(t)
	manifestPath := filepath.Join(root, "challenge.yml")
	out := validateWithHooks(context.Background(), root, &testHooks{
		beforeCapture: func(name string) {
			if name == "challenge.yml" {
				if err := os.Remove(manifestPath); err != nil {
					t.Fatalf("delete source: %v", err)
				}
			}
		},
	})
	if out.Report().Status != report.StatusIncomplete || out.Report().Coverage.Complete {
		t.Fatalf("deleted source produced complete coverage: %+v", out.Report())
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("deleted source yielded a validation capability")
	}
}

func TestSourceMutationAfterCaptureDoesNotChangeSnapshot(t *testing.T) {
	root := makeChallenge(t)
	manifestPath := filepath.Join(root, "challenge.yml")
	captured := []byte("name: alpha\n")
	changed := []byte("name: bravo\n")
	mutated := false
	out := validateWithHooks(context.Background(), root, &testHooks{
		afterCapture: func(name string) {
			if name == "challenge.yml" {
				writeTestFile(t, manifestPath, changed)
				mutated = true
			}
		},
	})
	if !mutated {
		t.Fatal("source mutation hook did not run")
	}
	assertComplete(t, out)
	assertSnapshotFile(t, out, "challenge.yml", captured)
	capability, err := out.Capability()
	if err != nil {
		t.Fatalf("get capability: %v", err)
	}
	snap := capability.snapshot
	entries, err := snap.Entries()
	if err != nil {
		t.Fatalf("read snapshot entries: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() == "challenge.yml" && string(entry.Bytes()) != string(captured) {
			t.Fatal("post-capture source mutation changed snapshot bytes")
		}
	}
}

func TestMalformedArchiveLeavesCoverageIncomplete(t *testing.T) {
	root := makeChallenge(t)
	writeTestFile(t, filepath.Join(root, "bundle.zip"), []byte("synthetic unsupported archive bytes"))
	out := Validate(context.Background(), root)
	result := out.Report()
	if result.Status != report.StatusIncomplete || result.Coverage.Complete || result.Coverage.UnknownFiles == 0 || result.Coverage.RejectedFiles == 0 {
		t.Fatalf("malformed archive was reported as complete: %+v", result)
	}
	if len(result.Archives) != 1 || result.Archives[0].Status != "rejected" || result.Archives[0].FailureCode != strictarchive.FailureMalformed.String() {
		t.Fatalf("malformed archive report lacks exact fixed failure: %+v", result.Archives)
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("incomplete coverage yielded a capability")
	}
}

func TestUnscopedReportRedactsArchiveNames(t *testing.T) {
	root := makeChallenge(t)
	canary := "ghp_" + strings.Repeat("aB12", 9)
	writeTestFile(t, filepath.Join(root, "bundle-"+canary+".zip"), []byte("malformed synthetic archive"))
	result := Validate(context.Background(), root).Report()
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(canary)) || len(result.Archives) != 1 || result.Archives[0].Name != "[REDACTED]" {
		t.Fatal("unscoped validation report exposed a sensitive archive filename")
	}
}

func TestArchiveFailureStopsLaterWorkerLaunches(t *testing.T) {
	root := makeChallenge(t)
	writeTestFile(t, filepath.Join(root, "a-bad.zip"), []byte("malformed synthetic archive"))
	writeTestFile(t, filepath.Join(root, "b-valid.zip"), makeTestZIP(t, "payload.txt", []byte("later archive")))
	out := Validate(context.Background(), root)
	result := out.Report()
	if result.Status != report.StatusIncomplete || result.Coverage.Complete || result.Coverage.ArchiveFilesDiscovered != 2 ||
		result.Coverage.ArchiveFilesInspected != 1 || result.Coverage.ArchiveFilesValidated != 0 || len(result.Archives) != 2 {
		t.Fatalf("archive failure did not stop later worker work: coverage=%+v archives=%+v", result.Coverage, result.Archives)
	}
	if result.Archives[0].Status != "rejected" || result.Archives[1].Status != "not_inspected" ||
		result.Archives[1].FailureCode != "prior_archive_incomplete" {
		t.Fatalf("archive report did not distinguish rejected and skipped inputs: %+v", result.Archives)
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("archive failure or skipped coverage yielded a validation capability")
	}
}

func TestValidArchiveIsBoundToCapturedSnapshotAndReportOmitsMemberContent(t *testing.T) {
	root := makeChallenge(t)
	archivePath := filepath.Join(root, "bundle.zip")
	marker := []byte("CTF{SYNTHETIC_SECRET_CONTENT}")
	archiveBytes := makeTestZIP(t, "member-name-canary.txt", marker)
	writeTestFile(t, archivePath, archiveBytes)
	changed := false
	out := validateWithHooks(context.Background(), root, &testHooks{
		afterCapture: func(name string) {
			if name == "bundle.zip" {
				writeTestFile(t, archivePath, []byte("replaced after capture"))
				changed = true
			}
		},
	})
	if !changed {
		t.Fatal("archive source mutation hook did not run")
	}
	assertComplete(t, out)
	result := out.Report()
	if result.Coverage.ArchiveFilesDiscovered != 1 || result.Coverage.ArchiveFilesValidated != 1 ||
		result.Coverage.ArchiveEntriesValidated != 1 || result.Coverage.ArchiveDecompressedBytes != uint64(len(marker)) {
		t.Fatalf("valid archive coverage counters are wrong: %+v", result.Coverage)
	}
	if len(result.Archives) != 1 || result.Archives[0].Name != "[REDACTED]" || result.Archives[0].Status != "complete" {
		t.Fatalf("valid archive lacks a complete report entry: %+v", result.Archives)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, marker) || bytes.Contains(encoded, []byte("member-name-canary.txt")) {
		t.Fatal("archive member name or bytes appeared in the validation report")
	}
	assertSnapshotFile(t, out, "bundle.zip", archiveBytes)
}

func TestArchiveEntryBudgetIsSharedAcrossRelease(t *testing.T) {
	root := makeChallenge(t)
	for archiveIndex := 0; archiveIndex < 3; archiveIndex++ {
		archivePath := filepath.Join(root, fmt.Sprintf("bundle-%d.zip", archiveIndex))
		writeEntryZIP(t, archivePath, 400)
	}
	out := Validate(context.Background(), root)
	result := out.Report()
	if result.Status != report.StatusIncomplete || result.Coverage.Complete || result.Coverage.ArchiveEntriesValidated != 800 ||
		result.Coverage.ArchiveFilesValidated != 2 || len(result.Archives) != 3 {
		t.Fatalf("archive entry budget reset between files: coverage=%+v archives=%+v", result.Coverage, result.Archives)
	}
	if result.Archives[2].FailureCode != strictarchive.FailureResourceLimit.String() {
		t.Fatalf("third archive did not fail at shared entry budget: %+v", result.Archives[2])
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("release with archive entry overflow yielded capability")
	}
}

func TestArchiveCountBudgetIsSharedAcrossRelease(t *testing.T) {
	root := makeChallenge(t)
	for i := 0; i < limits.MaxArchiveCount+1; i++ {
		writeTestFile(t, filepath.Join(root, fmt.Sprintf("bundle-%02d.zip", i)), emptyTestZIP(t))
	}
	out := Validate(context.Background(), root)
	result := out.Report()
	if result.Status != report.StatusIncomplete || result.Coverage.ArchiveFilesDiscovered != limits.MaxArchiveCount+1 ||
		result.Coverage.ArchiveFilesValidated != limits.MaxArchiveCount || len(result.Archives) != limits.MaxArchiveCount+1 {
		t.Fatalf("archive count budget was not global: coverage=%+v archives=%d", result.Coverage, len(result.Archives))
	}
	if result.Archives[len(result.Archives)-1].FailureCode != strictarchive.FailureResourceLimit.String() {
		t.Fatalf("archive beyond shared count was not rejected: %+v", result.Archives[len(result.Archives)-1])
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("release with archive count overflow yielded capability")
	}
}

func TestTextBudgetIsSharedAcrossRootFilesAndBlocksCapability(t *testing.T) {
	root := makeChallenge(t)
	writeTestFile(t, filepath.Join(root, "README.md"), bytes.Repeat([]byte{'x'}, int(limits.MaxTextBytes)))
	writeTestFile(t, filepath.Join(root, "zzz-over.txt"), []byte("x"))
	out := Validate(context.Background(), root)
	result := out.Report()
	if result.Status != report.StatusIncomplete || result.Coverage.Complete || result.Coverage.TextBytes != limits.MaxTextBytes {
		t.Fatalf("text budget did not stop at the release-wide boundary: status=%s coverage=%+v", result.Status, result.Coverage)
	}
	found := false
	for _, item := range result.Findings {
		if item.Code == "TEXT_BUDGET_EXCEEDED" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("over-budget source did not produce a fixed budget finding")
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("release exceeding the text budget yielded a validation capability")
	}
}

func TestAggregateArchiveOutputBudgetAcrossRelease(t *testing.T) {
	root := makeChallenge(t)
	const perArchiveOutput = 13 << 20
	for i := 0; i < 5; i++ {
		writeExpandingTestZIP(t, filepath.Join(root, fmt.Sprintf("expanded-%d.zip", i)), perArchiveOutput, int64(i+1))
	}
	out := Validate(context.Background(), root)
	result := out.Report()
	if result.Status != report.StatusIncomplete || result.Coverage.Complete || result.Coverage.ArchiveFilesValidated != 4 ||
		result.Coverage.ArchiveDecompressedBytes != 4*perArchiveOutput || len(result.Archives) != 5 {
		t.Fatalf("aggregate output budget did not compose across archives: coverage=%+v archives=%+v", result.Coverage, result.Archives)
	}
	if result.Archives[4].FailureCode != strictarchive.FailureResourceLimit.String() {
		t.Fatalf("archive exceeding aggregate output was not rejected: %+v", result.Archives[4])
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("release with aggregate expansion overflow yielded capability")
	}
}

func TestIncompleteDirectoryEnumerationBlocksCapability(t *testing.T) {
	rootPath := t.TempDir()
	for i := 0; i <= limits.MaxTreeEntries; i++ {
		writeTestFile(t, filepath.Join(rootPath, fmt.Sprintf("f%04d.txt", i)), []byte("x"))
	}
	out := Validate(context.Background(), rootPath)
	result := out.Report()
	if result.Status != report.StatusIncomplete || result.Coverage.Complete || result.Coverage.UnknownSubtrees == 0 {
		t.Fatalf("entry overflow did not produce incomplete coverage: %+v", result)
	}
	if _, err := out.Capability(); err == nil {
		t.Fatal("incomplete directory enumeration yielded a validation capability")
	}
}

func TestNestedDirectoriesShareGlobalEntryBudget(t *testing.T) {
	rootPath := t.TempDir()
	for i := 0; i < 600; i++ {
		writeTestFile(t, filepath.Join(rootPath, fmt.Sprintf("a%04d.txt", i)), []byte("x"))
	}
	nested := filepath.Join(rootPath, "z-nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 400; i++ {
		writeTestFile(t, filepath.Join(nested, fmt.Sprintf("n%04d.txt", i)), []byte("x"))
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	candidates, coverage, findings, complete := inventory(context.Background(), root, nil)
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if complete || coverage.UnknownSubtrees == 0 || len(candidates) != 600 {
		t.Fatalf("nested entries did not share global budget: complete=%v coverage=%+v candidates=%d", complete, coverage, len(candidates))
	}
	foundLimit := false
	for _, finding := range findings {
		foundLimit = foundLimit || finding.Code == "TREE_ENTRY_LIMIT"
	}
	if !foundLimit {
		t.Fatalf("global tree limit finding missing: %+v", findings)
	}
}

func TestManifestParserRejectsAliasesDuplicatesAndMultipleDocuments(t *testing.T) {
	cases := map[string]string{
		"alias":      "name: alpha\nother: &anchor value\nagain: *anchor\n",
		"duplicate":  "name: alpha\nname: bravo\n",
		"multi-doc":  "name: alpha\n---\nname: bravo\n",
		"custom-tag": "name: !custom alpha\n",
		"wrong-type": "name: 7\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			root := makeChallenge(t)
			writeTestFile(t, filepath.Join(root, "challenge.yml"), []byte(body))
			out := Validate(context.Background(), root)
			if out.Report().Status != report.StatusIncomplete || out.Report().Coverage.Complete {
				t.Fatalf("bad manifest produced complete coverage: %+v", out.Report())
			}
			if _, err := out.Capability(); err == nil {
				t.Fatal("bad manifest yielded a capability")
			}
		})
	}
}

func TestInternalCapabilityTamperingIsRejected(t *testing.T) {
	root := makeChallenge(t)
	out := Validate(context.Background(), root)
	assertComplete(t, out)
	modified := out.capability
	modified.coverage.FilesInspected++
	if err := modified.verify(); err == nil {
		t.Fatal("modified internal coverage passed the capability check")
	}
	modified = out.capability
	modified.result.SnapshotSHA256 = "00"
	if err := modified.verify(); err == nil {
		t.Fatal("modified snapshot binding passed the capability check")
	}
}

func TestScopedCapabilityBindsPolicyScopeAndRuleSet(t *testing.T) {
	root := makeChallenge(t)
	policy := filepath.Join(t.TempDir(), "owner.yml")
	writeTestFile(t, policy, []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, README.md]\nauthor_only_paths: []\n"+
		"declared_flags: [{value: \"FLAG{synthetic_owner_value}\"}]\nflag_formats: []\nexceptions: []\n"))
	out := ValidateWithPolicy(context.Background(), root, policy)
	if !out.Report().ReleaseEligible {
		t.Fatalf("clean scoped fixture was not package-eligible: %+v", out.Report())
	}
	capability, err := out.Capability()
	if err != nil {
		t.Fatalf("get scoped capability: %v", err)
	}
	mutated := capability
	mutated.policyDigest[0] ^= 1
	if err := mutated.verify(); err == nil {
		t.Fatal("policy digest substitution passed scoped capability verification")
	}
	mutated = capability
	mutated.scopeDigest[0] ^= 1
	if err := mutated.verify(); err == nil {
		t.Fatal("scope digest substitution passed scoped capability verification")
	}
	mutated = capability
	mutated.ruleSetVersion = "other-rules/v1"
	if err := mutated.verify(); err == nil {
		t.Fatal("rule-set substitution passed scoped capability verification")
	}
	mutated = capability
	mutated.scope = exposure.RootScan{}
	if err := mutated.verify(); err == nil {
		t.Fatal("zero scope substitution passed scoped capability verification")
	}
	mutated = capability
	mutated.result.ReleaseEligible = false
	if _, err := mutated.SnapshotForPackaging(); err == nil {
		t.Fatal("modified release eligibility passed package authorization")
	}
}

func TestDiscoverIsMetadataOnlyAndValidationRejectsChangedInventory(t *testing.T) {
	root := makeChallenge(t)
	d := Discover(context.Background(), root)
	if !d.Complete || len(d.Files) != 2 {
		t.Fatalf("unexpected discovery completeness/file count: complete=%v files=%d", d.Complete, len(d.Files))
	}
	for _, f := range d.Files {
		if f.Size == 0 {
			t.Fatalf("metadata size not populated for %q", f.Path)
		}
	}
	policy := []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, README.md]\nauthor_only_paths: []\ndeclared_flags: [{value: \"FLAG{synthetic_owner_value}\"}]\nflag_formats: []\nexceptions: []\n")
	var events []string
	out := ValidateDiscovery(context.Background(), d, policy, func(code string) { events = append(events, code) })
	if !out.Report().CoverageComplete {
		t.Fatalf("unchanged discovery failed validation: %+v", out.Report())
	}
	if len(events) == 0 || events[0] != "inventory" {
		t.Fatalf("progress events not emitted: %v", events)
	}
	wantEvents := []string{"inventory", "snapshot", "policy_content", "manifest", "report", "eligibility"}
	if strings.Join(events, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("unexpected progress phase sequence: %v", events)
	}
	// Same-size replacement is observably stale because the captured file ID
	// differs from the preview fingerprint, even though byte counts match.
	path := filepath.Join(root, "README.md")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, []byte("synthetic fixture\n"))
	stale := ValidateDiscovery(context.Background(), d, policy, nil).Report()
	if stale.CoverageComplete || stale.ReleaseEligible || !hasFinding(stale.Findings, "INVENTORY_STALE") {
		t.Fatalf("replacement was not rejected: %+v", stale)
	}
}

func TestDiscoveryMutationIsRejectedAndInvalidPreviewCannotValidate(t *testing.T) {
	root := makeChallenge(t)
	d := Discover(context.Background(), root)
	if !d.Complete {
		t.Fatal("fixture discovery incomplete")
	}
	d.Files[0].Size++
	policy := []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, README.md]\nauthor_only_paths: []\ndeclared_flags: [{value: \"FLAG{synthetic_owner_value}\"}]\nflag_formats: []\nexceptions: []\n")
	report := ValidateDiscovery(context.Background(), d, policy, nil).Report()
	if report.CoverageComplete || report.ReleaseEligible || !hasFinding(report.Findings, "INVENTORY_STALE") {
		t.Fatalf("modified preview was accepted: %+v", report)
	}
}

func TestDiscoveryRejectsMissingPolicyAndRootSubstitution(t *testing.T) {
	root := makeChallenge(t)
	d := Discover(context.Background(), root)
	if !d.Complete {
		t.Fatal("fixture discovery incomplete")
	}
	opened, err := securefs.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if !d.MatchesRoot(opened) {
		t.Fatal("discovery did not match its original root handle")
	}
	_ = opened.Close()
	other := makeChallenge(t)
	otherRoot, err := securefs.OpenRoot(other)
	if err != nil {
		t.Fatal(err)
	}
	defer otherRoot.Close()
	if d.MatchesRoot(otherRoot) {
		t.Fatal("discovery matched a substituted challenge root")
	}
	missing := ValidateDiscovery(context.Background(), d, nil, nil).Report()
	if missing.CoverageComplete || missing.ReleaseEligible || !hasFinding(missing.Findings, "POLICY_UNAVAILABLE") {
		t.Fatal("missing owner policy did not fail closed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := ValidateDiscovery(ctx, d, []byte("valid-shape-not-reached"), nil).Report()
	if result.CoverageComplete || result.ReleaseEligible {
		t.Fatal("cancelled discovery validation became complete")
	}
}

func makeChallenge(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "challenge.yml"), []byte("name: alpha\n"))
	writeTestFile(t, filepath.Join(root, "README.md"), []byte("synthetic fixture\n"))
	return root
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write synthetic fixture: %v", err)
	}
}

func hasFinding(findings []report.Finding, code string) bool {
	for _, finding := range findings {
		if finding.Code == code {
			return true
		}
	}
	return false
}

func makeTestZIP(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	part, err := writer.Create(name)
	if err != nil {
		t.Fatalf("create synthetic archive member: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("write synthetic archive member: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close synthetic archive: %v", err)
	}
	return buffer.Bytes()
}

func emptyTestZIP(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := zip.NewWriter(&buffer).Close(); err != nil {
		t.Fatalf("close empty synthetic archive: %v", err)
	}
	return buffer.Bytes()
}

func writeEntryZIP(t *testing.T, path string, count int) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create synthetic entry archive: %v", err)
	}
	writer := zip.NewWriter(file)
	for i := 0; i < count; i++ {
		part, err := writer.Create(fmt.Sprintf("member-%04d", i))
		if err != nil {
			t.Fatalf("create synthetic entry: %v", err)
		}
		if _, err := part.Write(nil); err != nil {
			t.Fatalf("write synthetic entry: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close synthetic entry archive: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close synthetic archive file: %v", err)
	}
}

func writeExpandingTestZIP(t *testing.T, path string, size int, seed int64) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create synthetic expanding archive: %v", err)
	}
	writer := zip.NewWriter(file)
	part, err := writer.Create("payload.bin")
	if err != nil {
		t.Fatalf("create synthetic expanding member: %v", err)
	}
	random := rand.New(rand.NewSource(seed))
	buffer := make([]byte, 64<<10)
	for remaining := size; remaining > 0; {
		count := min(remaining, len(buffer))
		count -= count % 2
		for i := 0; i < count; i += 2 {
			value := byte(random.Intn(256))
			buffer[i], buffer[i+1] = value, value
		}
		if _, err := part.Write(buffer[:count]); err != nil {
			t.Fatalf("write synthetic expanding member: %v", err)
		}
		remaining -= count
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close synthetic expanding archive: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close expanding archive file: %v", err)
	}
}

func assertComplete(t *testing.T, out Outcome) {
	t.Helper()
	result := out.Report()
	if result.Status != report.StatusComplete || !result.Coverage.Complete {
		t.Fatalf("expected complete scoped result, got %+v", result)
	}
	if _, err := out.Capability(); err != nil {
		t.Fatalf("expected capability: %v", err)
	}
}

func assertSnapshotFile(t *testing.T, out Outcome, name string, expected []byte) {
	t.Helper()
	capability, err := out.Capability()
	if err != nil {
		t.Fatalf("get capability: %v", err)
	}
	snap := capability.snapshot
	entries, err := snap.Entries()
	if err != nil {
		t.Fatalf("read snapshot entries: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() == name {
			if string(entry.Bytes()) != string(expected) {
				t.Fatalf("snapshot %s differs from captured bytes", name)
			}
			if !entry.Identity().SingleLink() || entry.SHA256() == ([32]byte{}) {
				t.Fatalf("snapshot entry %s lacks verified identity or digest", name)
			}
			if !snap.Verify() {
				t.Fatal("snapshot verification failed")
			}
			return
		}
	}
	t.Fatalf("snapshot did not contain %s", name)
}
