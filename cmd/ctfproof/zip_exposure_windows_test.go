//go:build windows

package main

import (
	"archive/zip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
)

func TestCLIWithMemberParityAndRedaction(t *testing.T) {
	root, policy := zipRelease(t)
	const flag = "TESTVALUE-EXACT-8102"
	const candidate = "TESTVALUE-CANDIDATE-3291"
	const password = "TESTVALUE-PASSWORD-7719"
	const dbUser = "TESTVALUE-DBUSER-9882"
	const dbPassword = "TESTVALUE-DBPASS-9882"
	const reason = "TESTVALUE-REASON-8047"
	token := "ghp_" + strings.Repeat("aXb7", 9)
	gitlab := "glpat-" + strings.Repeat("w3Df", 5)
	aws := strings.Repeat("xZ+8", 10)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	payload := "é🙂 " + flag + "\r\nDEMO{" + candidate + "}\npassword='" + password +
		"'\npostgres://" + dbUser + ":" + dbPassword + "@db.example/local\n" + token + "\n" + gitlab +
		"\naws_secret_access_key=" + aws + "\n" + block
	rootFile := "staff/" + password + ".pem"
	outer := "package-" + candidate + ".zip"
	member := "staff/" + dbPassword + ".pem"
	writeFixture(t, filepath.Join(root, filepath.FromSlash(rootFile)), payload)
	writeStoredZIP(t, filepath.Join(root, outer), []zipText{{member, payload}, {".env.example", "api_key=YOUR_API_KEY_HERE"}})
	writeFixture(t, policy, "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, "+rootFile+", "+outer+"]\n"+
		"author_only_paths: []\ndeclared_flags: [{value: "+flag+"}]\nflag_formats: [{id: demo, prefix: 'DEMO{', suffix: '}', max_body_bytes: 128}]\n"+
		"exceptions: [{rule: FLAG-EXACT-DECLARED, path: "+rootFile+", reason: "+reason+"}]\n")
	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policy, root)
	assertCanariesRedacted(t, stdout+stderr, flag, candidate, password, dbUser, dbPassword, reason, token, gitlab, aws, strings.Split(block, "\n")[1])
	var result report.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 1 || stderr != "" || !result.Coverage.Complete ||
		result.ReleaseEligible || result.Exposure == nil || result.Exposure.Scanned != 3 ||
		result.BlockerCount == 0 || result.Exposure.Discovered != 3 || !result.Exposure.DispositionRecordsComplete ||
		result.Exposure.Members.Scanned != 2 || !result.Exposure.Members.DispositionRecordsComplete || len(result.Exposure.Members.Items) != 2 ||
		result.ArchiveCoverage.Discovered != 1 || result.ArchiveCoverage.StructurallyValid != 1 ||
		len(result.Exposure.Exceptions) != 1 || !result.Exposure.Exceptions[0].Used {
		t.Fatalf("unexpected CLI coverage or eligibility (exit %d, JSON error %v, result %+v)", code, err, result)
	}
	rootRules, zipRules := map[string]int{}, map[string]int{}
	for _, finding := range result.Exposure.Findings {
		if finding.Evidence != "[REDACTED]" {
			t.Fatal("non-fixed evidence")
		}
		if finding.Member == "" {
			if finding.Path != "[REDACTED]" {
				t.Fatalf("unexpected root path for %s", finding.RuleID)
			}
			rootRules[finding.RuleID]++
		} else {
			if finding.Path != "[REDACTED]" || finding.Member != "[REDACTED]" {
				t.Fatalf("unexpected ZIP path for %s", finding.RuleID)
			}
			zipRules[finding.RuleID]++
		}
		if finding.RuleID == exposure.RuleExactFlag && (finding.Line != 1 || finding.Column != 4 || finding.Severity != "BLOCKER") {
			t.Fatal("incorrect scalar position or severity")
		}
	}
	for _, item := range result.Exposure.Members.Items {
		if item.Member != "[REDACTED]" || item.Disposition != "scanned" {
			t.Fatal("member disposition exposed a path or did not preserve its terminal status")
		}
	}
	for _, id := range exposure.MandatoryRuleIDs() {
		if rootRules[id] != 1 || zipRules[id] != 1 {
			t.Errorf("rule %s: root count %d, member count %d", id, rootRules[id], zipRules[id])
		}
	}
}

func TestCLIEmbeddedFilenameSecretsStayOutOfRootAndZIPOutput(t *testing.T) {
	root, policy := zipRelease(t)
	github := "ghp_" + strings.Repeat("fH31", 9)
	gitlab := "glpat-" + strings.Repeat("fL42", 5)
	const password = "TESTVALUE-PATH-PASSWORD-8072"
	paths := []string{"challenge.yml", "handout.zip"}
	var members []zipText
	for _, material := range []string{github, gitlab, "password=" + password} {
		for _, separator := range []string{"-", "_"} {
			basename := "solutions" + separator + material + separator + "notes.txt"
			name := "root-files/" + basename
			writeFixture(t, filepath.Join(root, filepath.FromSlash(name)), "ordinary content")
			paths = append(paths, name)
			members = append(members, zipText{"member-files/" + basename, "ordinary content"})
		}
	}
	writeStoredZIP(t, filepath.Join(root, "handout.zip"), members)
	input := simpleZIPPolicy(strings.Join(paths, ", "))
	writeFixture(t, policy, input)
	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policy, root)
	assertCanariesRedacted(t, stdout+stderr, github, gitlab, password)
	var result report.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 0 || stderr != "" ||
		!result.CoverageComplete || result.ReleaseEligible || result.Exposure == nil {
		t.Fatalf("unexpected scoped result: exit=%d, error=%v", code, err)
	}
	var rootFindings, memberFindings int
	for _, finding := range result.Exposure.Findings {
		if finding.RuleID != "PATH-SOLUTION-MATERIAL" || finding.Severity != "WARNING" {
			t.Fatal("filename evidence changed detector severity")
		}
		switch {
		case finding.Path == "root-files/[REDACTED]" && finding.Member == "":
			rootFindings++
		case finding.Path == "handout.zip" && finding.Member == "[REDACTED]":
			memberFindings++
		default:
			t.Fatal("a source location did not use the expected redaction")
		}
	}
	if rootFindings != len(members) || memberFindings != len(members) {
		t.Fatalf("expected warning parity: root=%d member=%d", rootFindings, memberFindings)
	}
	writeFixture(t, policy, input+"unknown_field: "+github+"\n")
	code, stdout, stderr = runFixtureCLI(t, "validate", "--policy", policy, root)
	assertCanariesRedacted(t, stdout+stderr, github, gitlab, password)
	if code != 2 || !strings.Contains(stdout, "POLICY_OR_EXPOSURE_INCOMPLETE") {
		t.Fatal("invalid inputs did not produce the fixed error")
	}
}

func TestCLIRootPathCanariesAreRedactedFromAllReportLocations(t *testing.T) {
	root, policyPath := zipRelease(t)
	const declared = "TESTVALUE-ROOT-DECLARED-6631"
	const prefix = "TESTVALUE-ROOT-PREFIX-3815"
	const suffix = "TESTVALUE-ROOT-SUFFIX-9024"
	const body = "TESTVALUE-ROOT-FORMAT-BODY-1172"
	const reason = "TESTVALUE-ROOT-EXCEPTION-REASON-8934"
	const credential = "TESTVALUE-ROOT-CREDENTIAL-7120"

	declaredPath := "src/" + declared + ".txt"
	formatPath := "formats/solutions-" + prefix + body + suffix + ".txt"
	reasonPath := "notes/" + reason + ".txt"
	solutionPath := "solutions/" + declared + ".txt"
	archivePath := "bundle-" + declared + ".zip"
	credentialArchivePath := "bundle-password=" + credential + ".zip"
	paths := []string{declaredPath, formatPath, reasonPath, solutionPath, archivePath, credentialArchivePath}
	for _, name := range paths[:4] {
		writeFixture(t, filepath.Join(root, filepath.FromSlash(name)), "ordinary synthetic text\n")
	}
	writeStoredZIP(t, filepath.Join(root, filepath.FromSlash(archivePath)), []zipText{{"readme.txt", "ordinary synthetic text"}})
	writeStoredZIP(t, filepath.Join(root, filepath.FromSlash(credentialArchivePath)), []zipText{{"readme.txt", "ordinary synthetic text"}})
	writeFixture(t, policyPath, "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, "+strings.Join(paths, ", ")+"]\n"+
		"author_only_paths: []\ndeclared_flags: [{value: "+declared+"}]\n"+
		"flag_formats: [{id: fixture, prefix: "+prefix+", suffix: "+suffix+", max_body_bytes: 128}]\n"+
		"exceptions: [{rule: PATH-SOLUTION-MATERIAL, path: "+reasonPath+", reason: "+reason+"}, "+
		"{rule: PATH-SOLUTION-MATERIAL, path: "+formatPath+", reason: "+reason+"}]\n")

	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policyPath, root)
	assertCanariesRedacted(t, stdout+stderr, declared, prefix, suffix, body, reason, credential)
	var result report.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 0 || stderr != "" ||
		result.SchemaVersion != report.SchemaVersionV1 || !result.CoverageComplete || !result.ReleaseEligible ||
		!result.DetectorSetComplete || result.BlockerCount != 0 || result.WarningCount != 2 ||
		result.Binding != (report.BindingStatus{SnapshotVerified: true, PolicyVerified: true, ScopeVerified: true, RuleSetVerified: true}) ||
		result.Exposure == nil || result.Exposure.Discovered != 7 || result.Exposure.Scanned != 7 ||
		!result.Exposure.DispositionRecordsComplete || len(result.Exposure.Sources) != 7 || len(result.Archives) != 2 ||
		result.ArchiveCoverage.Discovered != 2 || result.ArchiveCoverage.StructurallyValid != 2 ||
		result.Exposure.Members.Discovered != 2 || result.Exposure.Members.Scanned != 2 ||
		!result.Exposure.Members.DispositionRecordsComplete || len(result.Exposure.Members.Items) != 2 ||
		len(result.Exposure.Exceptions) != 2 {
		t.Fatalf("unexpected scoped result: exit=%d, error=%v", code, err)
	}
	var reasonPathSeen, formatPathSeen bool
	for _, exception := range result.Exposure.Exceptions {
		if exception.Reason != "[REDACTED]" {
			t.Fatal("exception reason exposed a policy canary")
		}
		switch exception.Path {
		case "notes/[REDACTED]":
			reasonPathSeen = !exception.Used
		case "formats/[REDACTED]":
			formatPathSeen = exception.Used
		default:
			t.Fatal("exception path did not use the parent-derived policy mask")
		}
	}
	if !reasonPathSeen || !formatPathSeen {
		t.Fatal("exception acknowledgements were not bound to the exact root findings")
	}
	for _, archive := range result.Archives {
		if archive.Name != "[REDACTED]" {
			t.Fatal("archive result exposed a declared-flag or credential path canary")
		}
	}
	var solutionWarnings int
	for _, finding := range result.Exposure.Findings {
		if finding.RuleID == "PATH-SOLUTION-MATERIAL" {
			if (finding.Path != "solutions/[REDACTED]" && finding.Path != "formats/[REDACTED]") || finding.Member != "" {
				t.Fatal("solution warning did not retain only the safe root path component")
			}
			solutionWarnings++
		}
	}
	if solutionWarnings != 2 {
		t.Fatal("solution warning did not exercise both declared-flag and configured-format root names")
	}
}

func TestCLIAcknowledgesOnlyMatchingRuleAndExactParentArchive(t *testing.T) {
	root, policy := zipRelease(t)
	const flag = "TESTVALUE-ZIP-DECLARED-7286"
	const reason = "TESTVALUE-ACK-REASON-9032"
	writeStoredZIP(t, filepath.Join(root, "a.zip"), []zipText{{"a.txt", flag}})
	writeStoredZIP(t, filepath.Join(root, "b.zip"), []zipText{{"b.txt", "password=TESTVALUE-OTHER-7892"}})
	input := strings.Replace(simpleZIPPolicy("challenge.yml, a.zip, b.zip"), "declared_flags: []", "declared_flags: [{value: "+flag+"}]", 1)
	writeFixture(t, policy, input+"exceptions:\n"+
		"  - {rule: FLAG-EXACT-DECLARED, path: a.zip, reason: "+reason+"}\n"+
		"  - {rule: SECRET-PEM-PRIVATE-KEY, path: a.zip, reason: "+reason+"}\n"+
		"  - {rule: FLAG-EXACT-DECLARED, path: b.zip, reason: "+reason+"}\n")
	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policy, root)
	assertCanariesRedacted(t, stdout+stderr, flag, reason, "TESTVALUE-OTHER-7892")
	var result report.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 1 || stderr != "" ||
		!result.CoverageComplete || result.ReleaseEligible || result.Exposure == nil || len(result.Exposure.Findings) != 2 {
		t.Fatalf("acknowledgement changed findings or coverage: exit=%d, error=%v", code, err)
	}
	acks := result.Exposure.Exceptions
	if len(acks) != 3 || !acks[0].Used || acks[1].Used || acks[2].Used {
		t.Fatal("usage was not scoped to the exact archive and rule")
	}
	for _, ack := range acks {
		if ack.Path != "[REDACTED]" || ack.Reason != "[REDACTED]" {
			t.Fatal("fixture did not exercise colliding display paths and redacted reasons")
		}
	}
	if found := result.Exposure.Findings[0]; found.RuleID != exposure.RuleExactFlag || found.Severity != "BLOCKER" || found.Member != "[REDACTED]" {
		t.Fatal("used acknowledgement removed or downgraded the member blocker")
	}
}

func TestCLIReportsUnsupportedFailedAndMalformedZIP(t *testing.T) {
	root, policy := zipRelease(t)
	path := filepath.Join(root, "a.zip")
	writeStoredZIP(t, path, []zipText{{"invalid.txt", "\xff"}, {"binary.png", "binary"}, {"key.pem", "-----BEGIN OPENSSH PRIVATE KEY-----\n"}, {"contains-null.txt", "bad\x00"}})
	writeFixture(t, policy, simpleZIPPolicy("challenge.yml, a.zip"))
	code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policy, root)
	var result report.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 2 || stderr != "" ||
		result.ReleaseEligible || result.Coverage.Complete || result.Exposure == nil ||
		result.Exposure.Members.Unsupported != 2 || result.Exposure.Members.Failed != 2 || result.Exposure.Incomplete != 1 ||
		!result.Exposure.Members.DispositionRecordsComplete || len(result.Exposure.Members.Items) != 4 ||
		result.ArchiveCoverage.StructurallyValid != 1 {
		t.Fatal("invalid and unsupported ZIP member coverage was not reported")
	}
	writeFixture(t, path, "not a zip")
	code, stdout, _ = runFixtureCLI(t, "validate", "--policy", policy, root)
	result = report.Result{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != 2 || result.Coverage.Complete ||
		result.Coverage.ArchiveFilesValidated != 0 || result.Exposure == nil || result.Exposure.Failed != 1 ||
		result.Exposure.DispositionRecordsComplete == false || result.ArchiveCoverage.Failed != 1 ||
		result.Exposure.Members.DispositionRecordsComplete || result.Exposure.Members.UninspectedArchives != 1 {
		t.Fatal("malformed ZIP was accepted or did not report failure")
	}
}

func TestCLISharedRootAndMultiZIPTextBudget(t *testing.T) {
	root, policy := zipRelease(t)
	half := int(limits.MaxTextBytes / 2)
	rootText := strings.Repeat("x", half-len("name: synthetic\n"))
	writeFixture(t, filepath.Join(root, "body.txt"), rootText)
	writeStoredZIP(t, filepath.Join(root, "a.zip"), []zipText{{"a.txt", strings.Repeat("y", half/2)}})
	writeFixture(t, policy, simpleZIPPolicy("challenge.yml, body.txt, a.zip, b.zip"))
	for _, over := range []int{0, 1} {
		writeStoredZIP(t, filepath.Join(root, "b.zip"), []zipText{{"b.txt", strings.Repeat("z", half/2)}, {"c.txt", strings.Repeat("z", over)}})
		code, stdout, _ := runFixtureCLI(t, "validate", "--policy", policy, root)
		var result report.Result
		if err := json.Unmarshal([]byte(stdout), &result); err != nil || code != over*2 ||
			result.Coverage.Complete != (over == 0) || result.ReleaseEligible ||
			result.Coverage.TextBytes != limits.MaxTextBytes || result.Exposure == nil ||
			result.Exposure.Members.Incomplete != uint64(over) || result.Exposure.Members.Scanned != uint64(3-over) {
			t.Fatalf("aggregate root/ZIP text boundary failed at +%d bytes (exit %d)", over, code)
		}
	}
}

type zipText struct{ name, body string }

func writeStoredZIP(t *testing.T, file string, members []zipText) {
	t.Helper()
	handle, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	writer := zip.NewWriter(handle)
	for _, member := range members {
		entry, err := writer.CreateHeader(&zip.FileHeader{Name: member.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(member.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
}

func zipRelease(t *testing.T) (string, string) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "challenge")
	writeFixture(t, filepath.Join(root, "challenge.yml"), "name: synthetic\n")
	return root, filepath.Join(base, "owner.yml")
}

func simpleZIPPolicy(paths string) string {
	return "schema_version: ctfproof.exposure/v1\nplayer_paths: [" + paths + "]\n" +
		"author_only_paths: []\ndeclared_flags: []\nflag_formats: []\n"
}
