//go:build windows

package workspace

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/manifest"
	"ctfproof.local/ctfproof/internal/workerjob"
)

func TestCTFProofTrustedWorkerProcess(t *testing.T) {
	switch os.Getenv(workerjob.Env) {
	case "manifest-v1":
		os.Exit(manifest.WorkerMain(os.Stdin, os.Stdout))
	case exposure.WorkerMode:
		os.Exit(exposure.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestCTFProofTrustedExposureWorkerProcess(t *testing.T) {
	if os.Getenv(workerjob.Env) == exposure.WorkerMode {
		os.Exit(exposure.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestCTFProofTrustedArchiveWorkerProcess(t *testing.T) {
	if os.Getenv(workerjob.Env) == "archive-v1" {
		os.Exit(archive.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestServiceValidationScenarios(t *testing.T) {
	canary := "CTF{DESKTOP_SERVICE_CANARY_8142}"
	cases := []struct {
		name             string
		files            map[string][]byte
		authorOnly       []string
		flags            []string
		wantComplete     bool
		wantEligible     bool
		wantFindings     bool
		wantExportReport bool
	}{
		{name: "clean raw scan", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "guide.txt": []byte("Synthetic player guide.\n")}, flags: []string{canary}, wantComplete: false, wantEligible: false, wantExportReport: true},
		{name: "root flag leak", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "guide.txt": []byte("flag=" + canary + "\n")}, flags: []string{canary}, wantComplete: false, wantEligible: false, wantFindings: true, wantExportReport: true},
		{name: "zip raw bytes find literal but format remains incomplete", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "bundle.zip": syntheticZip(t, "handout.txt", []byte("flag="+canary))}, flags: []string{canary}, wantComplete: false, wantEligible: false, wantFindings: true, wantExportReport: true},
		{name: "explicit no flag", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "guide.txt": []byte("safe\n")}, flags: []string{}, wantComplete: false, wantEligible: false, wantExportReport: true},
		{name: "unsupported selected content remains incomplete", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "media.png": []byte{0x89, 'P', 'N', 'G'}}, flags: []string{canary}, wantComplete: false, wantEligible: false, wantExportReport: true},
		{name: "author-only flag content is excluded", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "solutions.txt": []byte(canary)}, authorOnly: []string{"solutions.txt"}, flags: []string{canary}, wantComplete: false, wantEligible: false, wantFindings: false, wantExportReport: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := makeWorkspaceRoot(t, tc.files)
			reportPath := filepath.Join(filepath.Dir(root), "report.json")
			service := New(Dialogs{SelectFolder: func() (string, error) { return root, nil },
				SaveReport: func() (string, error) { return reportPath, nil }})
			inventory, err := service.SelectFolder()
			if err != nil || !inventory.Complete {
				t.Fatalf("discovery failed: err=%v complete=%v issues=%v", err, inventory.Complete, inventory.Issues)
			}
			draft := draftForInventory(inventory, tc.authorOnly, tc.flags)
			review, err := service.ReviewPolicy(draft)
			if err != nil || !review.Valid {
				t.Fatalf("policy review failed: err=%v review=%+v", err, review)
			}
			result, err := service.Validate(draft)
			if err != nil {
				t.Fatalf("validation call failed: %v", err)
			}
			if result.CoverageComplete != tc.wantComplete || result.ReleaseEligible != tc.wantEligible || !result.RawByteScanComplete {
				t.Fatalf("unexpected validation state: status=%s raw=%v coverage=%v eligible=%v", result.Status, result.RawByteScanComplete, result.CoverageComplete, result.ReleaseEligible)
			}
			if (len(result.Findings) != 0) != tc.wantFindings {
				t.Fatalf("unexpected findings: %+v", result.Findings)
			}
			if tc.wantExportReport {
				ok, err := service.ExportReport()
				if err != nil || !ok {
					t.Fatalf("redacted report export failed: ok=%v err=%v", ok, err)
				}
				data, err := os.ReadFile(reportPath)
				if err != nil {
					t.Fatal("exported report missing")
				}
				if bytes.Contains(data, []byte(canary)) {
					t.Fatal("declared flag canary appeared in exported report")
				}
				var decoded DesktopResult
				if err := json.Unmarshal(data, &decoded); err != nil || decoded.RawByteScanComplete != result.RawByteScanComplete || decoded.CoverageComplete != result.CoverageComplete {
					t.Fatal("exported report did not preserve the result status")
				}
			}
		})
	}
}

func TestServiceManifestlessBinaryWorkflowUsesRawScanAndKeepsFormatCoverageIncomplete(t *testing.T) {
	const flagA = "CTFProof{DESKTOP_BINARY_CANARY_A}"
	const flagB = "CTFProof{DESKTOP_BINARY_CANARY_B}"
	const authorFlag = "CTFProof{DESKTOP_AUTHOR_ONLY_CANARY}"
	utf16Data := make([]byte, 0, len(flagB)*2)
	for _, unit := range utf16.Encode([]rune(flagB)) {
		utf16Data = append(utf16Data, byte(unit), byte(unit>>8))
	}
	root := makeWorkspaceRoot(t, map[string][]byte{
		"challenge.bin":                    append([]byte{0xde, 0xad, 0x00, 0xff}, []byte(flagA)...),
		"memory.raw":                       append([]byte{0x00, 0x81, 0xfe}, utf16Data...),
		"README.md":                        []byte("Synthetic manifest-less challenge instructions.\n"),
		"solutions/" + authorFlag + ".txt": []byte(authorFlag),
	})
	reportPath := filepath.Join(filepath.Dir(root), "v2-report.json")
	service := New(Dialogs{SelectFolder: func() (string, error) { return root, nil }, SaveReport: func() (string, error) { return reportPath, nil }})
	inventory, err := service.SelectFolder()
	if err != nil || !inventory.Complete || len(inventory.Files) != 4 {
		t.Fatalf("manifest-less discovery failed: complete=%v files=%d err=%v", inventory.Complete, len(inventory.Files), err)
	}
	authorPathRedacted := false
	for _, file := range inventory.Files {
		if file.Path == "solutions/[REDACTED]" {
			authorPathRedacted = true
		}
		if file.Path == "README.md" && (len(file.Candidates) != 1 || file.Candidates[0].Profile != "text-v1") {
			t.Fatal("bounded snapshot candidate identification did not report README as a text candidate")
		}
	}
	draft := draftForInventory(inventory, []string{"solutions/[REDACTED]"}, []string{flagA, flagB})
	if !authorPathRedacted {
		t.Fatal("owner-only source filename containing flag syntax was not redacted in inventory")
	}
	review, err := service.ReviewPolicy(draft)
	if err != nil || !review.Valid {
		t.Fatalf("V2 external policy review failed: valid=%v err=%v errors=%v", review.Valid, err, review.Errors)
	}
	result, err := service.Validate(draft)
	if err != nil || result.Status != "partial" || !result.RawByteScanComplete || result.CoverageComplete || result.ReleaseEligible {
		t.Fatalf("V2 raw-byte result had incorrect channels or eligibility: %+v err=%v", result, err)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("expected the two player-facing raw-byte flags only, got %d findings", len(result.Findings))
	}
	for _, finding := range result.Findings {
		if finding.Evidence != "[REDACTED]" || finding.Length == 0 || finding.Path == "" || finding.Channel != "raw-byte-scan-v1" ||
			(finding.Offset != 4 && finding.Offset != 3) {
			t.Fatalf("raw scan finding lost redaction, channel or offset evidence: %+v", finding)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal("serialize V2 result")
	}
	for _, canary := range []string{flagA, flagB, authorFlag} {
		if bytes.Contains(encoded, []byte(canary)) {
			t.Fatal("a declared or author-only canary appeared in V2 result JSON")
		}
	}
	if ok, err := service.ExportReport(); err != nil || !ok {
		t.Fatalf("export V2 report: ok=%v err=%v", ok, err)
	}
	exported, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal("exported V2 report missing")
	}
	for _, canary := range []string{flagA, flagB, authorFlag} {
		if bytes.Contains(exported, []byte(canary)) {
			t.Fatal("a declared or author-only canary appeared in exported JSON")
		}
	}
}

func TestServiceRejectsMissingClassificationAndStaleSource(t *testing.T) {
	root := makeWorkspaceRoot(t, map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "guide.txt": []byte("safe\n")})
	service := New(Dialogs{SelectFolder: func() (string, error) { return root, nil }})
	inventory, err := service.SelectFolder()
	if err != nil || len(inventory.Files) != 2 {
		t.Fatal("workspace discovery failed")
	}
	draft := draftForInventory(inventory, nil, []string{"CTF{DECLARED}"})
	draft.Classifications = draft.Classifications[:1]
	if review, err := service.ReviewPolicy(draft); err != nil || review.Valid {
		t.Fatal("policy missing a source classification was accepted")
	}
	draft = draftForInventory(inventory, nil, []string{"CTF{DECLARED}"})
	if review, err := service.ReviewPolicy(draft); err != nil || !review.Valid {
		t.Fatal("valid complete scope was rejected")
	}
	if err := os.WriteFile(filepath.Join(root, "guide.txt"), []byte("changed length after discovery"), 0600); err != nil {
		t.Fatal("mutate synthetic source")
	}
	result, err := service.Validate(draft)
	if err != nil || result.CoverageComplete || result.ReleaseEligible || result.Status != "incomplete" || result.RawByteScanComplete {
		t.Fatalf("stale discovery did not fail closed: err=%v result=%+v", err, result)
	}
}

func TestServiceRequiresNativePathSelectionAndResetsState(t *testing.T) {
	service := New(Dialogs{SelectFolder: func() (string, error) { return "", ErrSelectionCancelled }})
	if _, err := service.SelectFolder(); err != ErrSelectionCancelled {
		t.Fatal("selection cancellation was not preserved")
	}
	if service.Progress().Active || !service.Reset() || service.root != "" || service.discovery != nil {
		t.Fatal("reset did not clear service state")
	}
}

func TestServiceOwnerPolicySaveOpenAndNoOverwrite(t *testing.T) {
	root := makeWorkspaceRoot(t, map[string][]byte{"challenge.yml": []byte("name: synthetic\n")})
	base := filepath.Dir(root)
	policyPath := filepath.Join(base, "owner-policy.yml")
	service := New(Dialogs{SelectFolder: func() (string, error) { return root, nil },
		SavePolicy: func() (string, error) { return policyPath, nil }, OpenPolicy: func() (string, error) { return policyPath, nil }})
	inventory, err := service.SelectFolder()
	if err != nil {
		t.Fatal("workspace selection failed")
	}
	draft := draftForInventory(inventory, nil, []string{"CTF{OWNER_POLICY_CANARY}"})
	if review, err := service.ReviewPolicy(draft); err != nil || !review.Valid {
		t.Fatal("valid policy was not reviewable")
	}
	if ok, err := service.SavePolicy(draft); err != nil || !ok {
		t.Fatal("owner policy save failed")
	}
	loaded, err := service.OpenPolicy()
	if err != nil || len(loaded.DeclaredFlags) != 1 || loaded.DeclaredFlags[0] != "CTF{OWNER_POLICY_CANARY}" {
		t.Fatal("owner policy could not be reopened through native selection")
	}
	if review, err := service.ReviewPolicy(loaded); err != nil || !review.Valid {
		t.Fatal("reopened policy did not bind to current opaque source IDs")
	}
	if ok, err := service.SavePolicy(loaded); err == nil || ok {
		t.Fatal("existing policy destination was overwritten")
	}
}

func TestServiceOutsideOperationsRejectReplacedRootIdentity(t *testing.T) {
	root := makeWorkspaceRoot(t, map[string][]byte{"challenge.yml": []byte("name: synthetic\n")})
	base := filepath.Dir(root)
	policyPath := filepath.Join(base, "owner-policy.yml")
	reportPath := filepath.Join(base, "report.json")
	service := New(Dialogs{SelectFolder: func() (string, error) { return root, nil },
		SavePolicy: func() (string, error) { return policyPath, nil }, OpenPolicy: func() (string, error) { return policyPath, nil },
		SaveReport: func() (string, error) { return reportPath, nil }})
	inventory, err := service.SelectFolder()
	if err != nil {
		t.Fatal("workspace selection failed")
	}
	draft := draftForInventory(inventory, nil, []string{"CTF{ROOT_IDENTITY_CANARY}"})
	if review, err := service.ReviewPolicy(draft); err != nil || !review.Valid {
		t.Fatal("valid policy was not reviewable")
	}
	if _, err := service.Validate(draft); err != nil {
		t.Fatal("synthetic validation call failed")
	}
	old := filepath.Join(base, "renamed-original")
	if err := os.Rename(root, old); err != nil {
		t.Fatal("rename original challenge root")
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal("create replacement challenge root")
	}
	if err := os.WriteFile(filepath.Join(root, "challenge.yml"), []byte("name: replacement\n"), 0600); err != nil {
		t.Fatal("create replacement manifest")
	}
	if ok, err := service.SavePolicy(draft); err == nil || ok {
		t.Fatal("policy save accepted a replaced root identity")
	}
	if _, err := service.OpenPolicy(); err == nil {
		t.Fatal("policy open accepted a replaced root identity")
	}
	if ok, err := service.ExportReport(); err == nil || ok {
		t.Fatal("report export accepted a replaced root identity")
	}
	if _, err := os.Stat(policyPath); !os.IsNotExist(err) {
		t.Fatal("failed root identity check created a policy file")
	}
	if _, err := os.Stat(reportPath); !os.IsNotExist(err) {
		t.Fatal("failed root identity check created a report file")
	}
}

func draftForInventory(inventory Inventory, authorOnly, flags []string) Draft {
	authorSet := make(map[string]struct{}, len(authorOnly))
	for _, path := range authorOnly {
		authorSet[path] = struct{}{}
	}
	draft := Draft{ChallengeName: "Synthetic Desktop Challenge", DeclaredFlags: append([]string(nil), flags...), FlagFormats: []FlagFormat{}}
	if len(flags) == 0 {
		draft.FlagDeclaration = "no_flag"
	} else {
		draft.FlagDeclaration = "known"
	}
	for _, file := range inventory.Files {
		disposition := "player"
		if _, author := authorSet[file.Path]; author {
			disposition = "author"
		}
		profiles := []string{"text-v1"}
		if disposition == "author" {
			profiles = nil
		}
		draft.Classifications = append(draft.Classifications, Classification{SourceID: file.ID, Disposition: disposition, Profiles: profiles})
	}
	return draft
}

func makeWorkspaceRoot(t *testing.T, files map[string][]byte) string {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "challenge")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal("create challenge root")
	}
	for name, data := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal("create synthetic challenge parent")
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal("create synthetic challenge file")
		}
	}
	return root
}

func syntheticZip(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := zip.NewWriter(&out)
	file, err := writer.Create(name)
	if err != nil {
		t.Fatal("create synthetic ZIP member")
	}
	if _, err := file.Write(data); err != nil {
		t.Fatal("write synthetic ZIP member")
	}
	if err := writer.Close(); err != nil {
		t.Fatal("close synthetic ZIP")
	}
	return out.Bytes()
}
