//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
)

// The hashes pin the full report from the Desktop PR baseline d8178a7.
// Only snapshot_sha256 is removed. Its source identities differ for each run.
// These non-archive fixtures do not report any measured worker CPU time.
func TestV1CLIContract(t *testing.T) {
	const declaredFlag = "TEST-V1-BASELINE-FLAG-8764"
	for _, fixture := range []struct {
		name, filename, input, reportHash string
		manifest, complete, eligible      bool
		exitCode                          int
	}{
		{"clean", "handout.txt", "Expected synthetic handout.\n", "146d2738c7f49b1ddf8636ffb0746706f0463301a629ac0a4c7f00408d4eb0d0", true, true, true, 0},
		{"blocked", "handout.txt", "Public text before " + declaredFlag + " and after.\n", "e2e5450f0565cb0d0abf1e20991d9dbdf238281a16b47b4eb6269b0f2d441a95", true, true, false, 1},
		{"unsupported", "handout.bin", "Unsupported fixture.\x00", "ce61d301d4d43903f34ccf9120e96ce78ab809173a8fad90150eafda511703b9", true, false, false, 2},
		{"no-manifest", "handout.txt", "Expected synthetic handout.\n", "a24880cfe8a178551ce0924c7cf58f3dcf5192b6c080cadcfb017357bec97068", false, false, false, 2},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "source")
			writeFixture(t, filepath.Join(root, fixture.filename), fixture.input)
			selected := fixture.filename
			if fixture.manifest {
				writeFixture(t, filepath.Join(root, "challenge.yml"), "name: synthetic baseline\n")
				selected = "challenge.yml, " + selected
			}
			writeFixture(t, filepath.Join(root, "owner.txt"), declaredFlag)
			policy := filepath.Join(dir, "policy.yml")
			writeFixture(t, policy, "schema_version: ctfproof.exposure/v1\n"+
				"player_paths: ["+selected+"]\n"+
				"author_only_paths: [owner.txt]\n"+
				"declared_flags: [{value: "+declaredFlag+"}]\nflag_formats: []\n")

			code, stdout, stderr := runFixtureCLI(t, "validate", "--policy", policy, root)
			assertCanariesRedacted(t, stdout+stderr, declaredFlag)
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(stdout), &fields); err != nil {
				t.Fatal("V1 CLI did not produce a JSON report")
			}
			if code != fixture.exitCode || stderr != "" ||
				string(fields["schema_version"]) != "\"ctfproof.validation-report/v1\"" ||
				string(fields["coverage_complete"]) != strconv.FormatBool(fixture.complete) ||
				string(fields["release_eligible"]) != strconv.FormatBool(fixture.eligible) {
				t.Fatalf("V1 CLI outcome changed: exit=%d, coverage=%s, eligibility=%s",
					code, fields["coverage_complete"], fields["release_eligible"])
			}
			delete(fields, "snapshot_sha256")
			normalized, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(normalized)
			if got := hex.EncodeToString(digest[:]); got != fixture.reportHash {
				t.Errorf("normalized V1 report changed: got %s, want %s", got, fixture.reportHash)
			}
		})
	}
}
