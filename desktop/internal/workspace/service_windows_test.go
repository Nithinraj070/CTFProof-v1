//go:build windows

package workspace

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/manifest"
	"ctfproof.local/ctfproof/internal/report"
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
		wantStatus       report.Status
		wantComplete     bool
		wantEligible     bool
		wantFindings     bool
		wantExportReport bool
	}{
		{name: "clean", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "guide.txt": []byte("Synthetic player guide.\n")}, flags: []string{canary}, wantStatus: report.StatusComplete, wantComplete: true, wantEligible: true, wantExportReport: true},
		{name: "root flag leak", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "guide.txt": []byte("flag=" + canary + "\n")}, flags: []string{canary}, wantStatus: report.StatusComplete, wantComplete: true, wantEligible: false, wantFindings: true, wantExportReport: true},
		{name: "zip member flag leak", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "bundle.zip": syntheticZip(t, "handout.txt", []byte("flag="+canary))}, flags: []string{canary}, wantStatus: report.StatusComplete, wantComplete: true, wantEligible: false, wantFindings: true, wantExportReport: true},
		{name: "no declared flags", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "guide.txt": []byte("safe\n")}, flags: []string{}, wantStatus: report.StatusComplete, wantComplete: true, wantEligible: false, wantExportReport: true},
		{name: "unsupported selected content", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "media.png": []byte{0x89, 'P', 'N', 'G'}}, flags: []string{canary}, wantStatus: report.StatusIncomplete, wantComplete: false, wantEligible: false, wantExportReport: true},
		{name: "author-only flag content", files: map[string][]byte{"challenge.yml": []byte("name: synthetic\n"), "solutions.txt": []byte(canary)}, authorOnly: []string{"solutions.txt"}, flags: []string{canary}, wantStatus: report.StatusComplete, wantComplete: true, wantEligible: true, wantFindings: false, wantExportReport: true},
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
			if result.Status != tc.wantStatus || result.CoverageComplete != tc.wantComplete || result.ReleaseEligible != tc.wantEligible {
				codes := make([]string, 0, len(result.Findings))
				for _, finding := range result.Findings {
					codes = append(codes, finding.Code)
				}
				t.Fatalf("unexpected validation state: status=%s coverage=%v eligible=%v finding_codes=%v", result.Status, result.CoverageComplete, result.ReleaseEligible, codes)
			}
			if (len(result.Exposure.Findings) != 0) != tc.wantFindings {
				t.Fatalf("unexpected findings: %+v", result.Exposure.Findings)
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
				var decoded report.Result
				if err := json.Unmarshal(data, &decoded); err != nil || decoded.Status != tc.wantStatus {
					t.Fatal("exported report did not preserve the result status")
				}
			}
		})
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
	if err != nil || result.CoverageComplete || result.ReleaseEligible || result.Status != report.StatusIncomplete {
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
	draft := Draft{DeclaredFlags: append([]string(nil), flags...), FlagFormats: []FlagFormat{}, Exceptions: []Exception{}}
	for _, file := range inventory.Files {
		disposition := "player"
		if _, author := authorSet[file.Path]; author {
			disposition = "author"
		}
		draft.Classifications = append(draft.Classifications, Classification{SourceID: file.ID, Disposition: disposition})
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
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), data, 0600); err != nil {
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
