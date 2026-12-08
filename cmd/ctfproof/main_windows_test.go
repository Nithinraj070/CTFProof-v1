//go:build windows

package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/manifest"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/validation"
	"ctfproof.local/ctfproof/internal/workerjob"
)

func TestCTFProofTrustedWorkerProcess(t *testing.T) {
	if os.Getenv(workerjob.Env) == "manifest-v1" {
		os.Exit(manifest.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestCTFProofTrustedArchiveWorkerProcess(t *testing.T) {
	if os.Getenv(workerjob.Env) == "archive-v1" {
		os.Exit(archive.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestCTFProofTrustedExposureWorkerProcess(t *testing.T) {
	if os.Getenv(workerjob.Env) == exposure.WorkerMode {
		os.Exit(exposure.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestValidateCLIWithRedactedExactAndFormatFindings(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "challenge")
	const canary = "TEST-EXACT-CANARY-3012"
	const other = "TEST-SECOND-DECLARED-7654"
	const candidate = "TEST-CANDIDATE-BODY-5518"
	const prefix = "TEST-CANDIDATE-START-5340{"
	const suffix = "}TEST-CANDIDATE-END-5340"
	const reason = "TEST-ACKNOWLEDGMENT-2626"
	name := "src/" + canary + ".txt"
	writeFixture(t, filepath.Join(root, "challenge.yml"), "name: synthetic\n")
	writeFixture(t, filepath.Join(root, filepath.FromSlash(name)), "α🙂 "+canary+" "+canary+" "+other+"\r\n"+prefix+candidate+suffix)
	writeFixture(t, filepath.Join(root, "owner.bin"), canary+"\x00")
	policyPath := filepath.Join(base, "owner.yml")
	policy := "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, " + name + "]\nauthor_only_paths: [owner.bin]\n" +
		"declared_flags: [{value: " + canary + "}, {value: " + other + "}]\nflag_formats: [{id: fixture, prefix: '" + prefix + "', suffix: '" + suffix + "', max_body_bytes: 128}]\n" +
		"exceptions: [{rule: FLAG-EXACT-DECLARED, path: " + name + ", reason: " + reason +
		"}, {rule: SECRET-PEM-PRIVATE-KEY, path: " + name + ", reason: " + reason + "}]\n"
	writeFixture(t, policyPath, policy)
	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policyPath, root)
	assertCanariesRedacted(t, stdout+stderr, canary, other, candidate, prefix, suffix, reason)
	var r report.Result
	if err := json.Unmarshal([]byte(stdout), &r); err != nil || code != 1 || stderr != "" || r.Exposure == nil ||
		!r.Coverage.Complete || r.ReleaseEligible || r.BlockerCount != 3 || r.WarningCount != 1 ||
		r.Exposure.Scanned != 2 || r.Exposure.Excluded != 1 || len(r.Exposure.Findings) != 4 {
		t.Fatalf("unexpected scoped CLI result: exit=%d, error=%v", code, err)
	}
	for i, finding := range r.Exposure.Findings {
		if finding.Path != "[REDACTED]" || finding.Evidence != "[REDACTED]" {
			t.Fatal("finding location or evidence was not redacted")
		}
		if i < 3 && (finding.RuleID != exposure.RuleExactFlag || finding.Severity != "BLOCKER") {
			t.Fatal("declared match or acknowledged blocker lost its severity")
		}
	}
	if acks := r.Exposure.Exceptions; len(acks) != 2 || !acks[0].Used || acks[1].Used ||
		acks[0].Path != "[REDACTED]" || acks[0].Reason != "[REDACTED]" || acks[1].Reason != "[REDACTED]" {
		t.Fatal("used and unused acknowledgements were not separately redacted and reported")
	}
	if r.Exposure.Findings[0].Line != 1 || r.Exposure.Findings[0].Column != 4 ||
		r.Exposure.Findings[3].RuleID != exposure.RuleFlagFormat || r.Exposure.Findings[3].Severity != "WARNING" ||
		r.Exposure.Findings[3].Line != 2 || r.Exposure.Findings[3].Column != 1 {
		t.Fatal("CRLF or Unicode scalar coordinates were incorrect")
	}
	if _, err := validation.ValidateWithPolicy(context.Background(), root, policyPath).Capability(); err == nil {
		t.Fatal("partial detector set returned a validation capability")
	}
	// Project a secret entirely out of player scope. Warnings stay visible,
	// and an empty declaration list leaves eligibility closed.
	writeFixture(t, filepath.Join(root, filepath.FromSlash(name)), prefix+candidate+suffix)
	policy = strings.Replace(policy, "[{value: "+canary+"}, {value: "+other+"}]", "[]", 1)
	// Remove the synthetic canary from the selected filename when it is no
	// longer a declared value and therefore cannot be recognized.
	if err := os.Rename(filepath.Join(root, filepath.FromSlash(name)), filepath.Join(root, "src", "plain.txt")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, policyPath, strings.ReplaceAll(policy, name, "src/plain.txt"))
	code, stdout, stderr = runFixtureCLI(t, "validate", root, "--policy", policyPath)
	assertCanariesRedacted(t, stdout+stderr, canary, other, candidate, prefix, suffix, reason)
	r = report.Result{}
	if err := json.Unmarshal([]byte(stdout), &r); err != nil || code != 0 || !r.Coverage.Complete || r.ReleaseEligible ||
		r.Exposure == nil || len(r.Exposure.Findings) != 1 || r.Exposure.Findings[0].Severity != "WARNING" {
		t.Fatalf("warning-only scan or empty declarations produced the wrong result: exit=%d, error=%v", code, err)
	}
}

func TestCLIWarningOnlyContentCanRemainEligible(t *testing.T) {
	root, policyPath := zipRelease(t)
	const declared = "TESTVALUE-NOT-PRESENT-9281"
	const body = "TESTVALUE-FORMAT-BODY-3027"
	const prefix = "TESTVALUE-FORMAT-PREFIX-7812{"
	const suffix = "}TESTVALUE-FORMAT-SUFFIX-6409"
	writeFixture(t, filepath.Join(root, "candidate.txt"), prefix+body+suffix+"\n")
	writeFixture(t, policyPath, "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, candidate.txt]\n"+
		"author_only_paths: []\ndeclared_flags: [{value: "+declared+"}]\n"+"flag_formats: [{id: demo, prefix: '"+prefix+"', suffix: '"+suffix+"', max_body_bytes: 128}]\n")
	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policyPath, root)
	assertCanariesRedacted(t, stdout+stderr, declared, body, prefix, suffix)
	var result report.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 0 || stderr != "" ||
		!result.CoverageComplete || !result.ReleaseEligible || result.BlockerCount != 0 || result.WarningCount != 1 ||
		result.Exposure == nil || len(result.Exposure.Findings) != 1 || result.Exposure.Findings[0].RuleID != exposure.RuleFlagFormat ||
		result.Exposure.Findings[0].Severity != "WARNING" || result.Exposure.Findings[0].Evidence != "[REDACTED]" {
		t.Fatalf("warning-only flag-format candidate blocked or leaked from an otherwise eligible release (exit %d, error %v)", code, err)
	}
}

func TestValidateCLIRejectsInvalidScopeAndUnsupportedText(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "challenge")
	writeFixture(t, filepath.Join(root, "challenge.yml"), "name: synthetic\n")
	writeFixture(t, filepath.Join(root, "bad.txt"), "\xff")
	writeFixture(t, filepath.Join(root, "bad.key"), "bad\x00")
	writeFixture(t, filepath.Join(root, "image.png"), "unsupported type")
	const canary = "TEST-INVALID-POLICY-CANARY-8872"
	const valid = "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, bad.txt, bad.key, image.png]\nauthor_only_paths: []\ndeclared_flags: []\nflag_formats: []\n"
	outside := filepath.Join(base, "owner.yml")
	for _, tc := range []struct {
		name, input         string
		unsupported, failed uint64
	}{
		{"selected content", valid, 1, 2},
		{"malformed policy", valid + "unexpected: " + canary, 0, 0},
		{"unlisted path", strings.Replace(valid, ", image.png", "", 1), 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFixture(t, outside, tc.input)
			code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", outside, root)
			assertCanariesRedacted(t, stdout+stderr, canary)
			var r report.Result
			if err := json.Unmarshal([]byte(stdout), &r); err != nil || code != 2 || r.Coverage.Complete || r.ReleaseEligible ||
				r.Exposure == nil || r.Exposure.Unsupported != tc.unsupported || r.Exposure.Failed != tc.failed {
				t.Fatalf("invalid input did not fail closed: exit=%d, error=%v", code, err)
			}
		})
	}
	inside := filepath.Join(root, canary+".yml")
	writeFixture(t, inside, valid)
	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", inside, root)
	assertCanariesRedacted(t, stdout+stderr, canary)
	if code != 2 || !strings.Contains(stdout, "POLICY_UNAVAILABLE") {
		t.Fatal("policy inside the root did not fail closed")
	}
	code, stdout, stderr = runFixtureCLI(t, "validate", root)
	if code != 2 || stdout != "" || !strings.Contains(stderr, "--policy") {
		t.Fatal("missing policy did not fail closed")
	}
}

func TestValidateCLIPreservesStrictZIPCheck(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "challenge")
	writeFixture(t, filepath.Join(root, "challenge.yml"), "name: synthetic\n")
	file, err := os.Create(filepath.Join(root, "handout.zip"))
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(file)
	if err := z.Close(); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(base, "owner.yml")
	writeFixture(t, policy, "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, handout.zip]\nauthor_only_paths: []\ndeclared_flags: []\nflag_formats: []\n")
	code, stdout, _ := runFixtureCLI(t, "validate", "--policy", policy, root)
	var r report.Result
	if err := json.Unmarshal([]byte(stdout), &r); err != nil || code != 0 || !r.Coverage.Complete || r.ReleaseEligible ||
		r.Coverage.ArchiveFilesValidated != 1 || r.Exposure == nil || r.Exposure.Incomplete != 0 || r.Exposure.Scanned != 2 {
		t.Fatalf("ZIP structure and exposure were not treated separately: exit=%d, error=%v", code, err)
	}
}

func assertCanariesRedacted(t *testing.T, output string, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		if strings.Contains(output, canary) {
			t.Fatal("a synthetic policy or source canary leaked to process output")
		}
	}
}

func writeFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func runFixtureCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	code := run(args, stdout, stderr)
	read := func(f *os.File) string {
		data, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	return code, read(stdout), read(stderr)
}
