//go:build windows

package inspectionpolicy_test

import (
	"os"
	"path/filepath"
	"testing"

	"ctfproof.local/ctfproof/internal/artifact"
	"ctfproof.local/ctfproof/internal/inspectionpolicy"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
)

const snapshotPolicy = `schema_version: ctfproof.inspection/v2
challenge_name: synthetic challenge
scope:
  sources:
    - path: player.txt
      disposition: player_facing
      profiles: [text-v1]
    - path: solution.txt
      disposition: author_only
      profiles: []
flags:
  declaration: no_flag
  declared_flags: []
  formats: []
`

func TestPolicyScopeBindsExactSnapshotAndParentSourceIDs(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "player.txt"), []byte("synthetic player text"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootPath, "solution.txt"), []byte("synthetic author text"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatal("open synthetic capture root")
	}
	player, playerErr := root.Capture("player.txt", 1024)
	solution, solutionErr := root.Capture("solution.txt", 1024)
	closeErr := root.Close()
	if playerErr != nil || solutionErr != nil || closeErr != nil {
		t.Fatal("capture synthetic sources")
	}
	snap, err := snapshot.New([]securefs.CapturedFile{player, solution}, 2048)
	if err != nil {
		t.Fatal("create synthetic snapshot")
	}
	policy, err := inspectionpolicy.Parse([]byte(snapshotPolicy))
	if err != nil {
		t.Fatal("parse synthetic external policy")
	}
	bound, err := policy.Bind(snap)
	if err != nil || !bound.Verify(snap) {
		t.Fatal("policy did not bind verified snapshot")
	}
	coverage, coverageErr := bound.ReconcileCoverage(snap, nil)
	if coverageErr != nil || coverage.Complete() || coverage.ReleaseEligible() || len(coverage.Records()) != 2 {
		t.Fatal("missing profile outcomes were not reported as incomplete, ineligible coverage")
	}
	coverageRecords := coverage.Records()
	if len(coverageRecords[0].Profiles()) != 1 || coverageRecords[0].Profiles()[0].Disposition() != artifact.DispositionNotInspected || len(coverageRecords[1].Profiles()) != 0 || coverageRecords[1].Disposition() != inspectionpolicy.DispositionAuthorOnly {
		t.Fatal("player profile and author-only exclusion were not accounted separately")
	}
	forgedSuccess, forgedErr := bound.ReconcileCoverage(snap, []inspectionpolicy.ProfileOutcome{{SourceID: 1, ProfileVersion: "text-v1", Failure: artifact.DispositionFullyInspected}})
	if forgedErr == nil || forgedSuccess.Complete() || forgedSuccess.ReleaseEligible() {
		t.Fatal("caller-created success disposition became complete coverage")
	}
	duplicate, duplicateErr := bound.ReconcileCoverage(snap, []inspectionpolicy.ProfileOutcome{{SourceID: 1, ProfileVersion: "text-v1"}, {SourceID: 1, ProfileVersion: "text-v1"}})
	if duplicateErr == nil || duplicate.Complete() {
		t.Fatal("duplicate coverage records were accepted")
	}
	authorResult, authorErr := bound.ReconcileCoverage(snap, []inspectionpolicy.ProfileOutcome{{SourceID: 2, ProfileVersion: "text-v1"}})
	if authorErr == nil || authorResult.Complete() {
		t.Fatal("author-only content received a player-facing inspection result")
	}
	first, ok1 := bound.Resolve(1)
	second, ok2 := bound.Resolve(2)
	if !ok1 || !ok2 || first.Path() != "player.txt" || first.Disposition() != inspectionpolicy.DispositionPlayerFacing || second.Path() != "solution.txt" || second.Disposition() != inspectionpolicy.DispositionAuthorOnly {
		t.Fatal("parent source IDs did not resolve the exact declared scope")
	}
	profiles := first.Profiles()
	profiles[0] = "tampered"
	if again, _ := bound.Resolve(1); again.Profiles()[0] != "text-v1" {
		t.Fatal("caller mutation changed bound profile selection")
	}

	changedPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(changedPath, "player.txt"), []byte("changed synthetic player text"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(changedPath, "solution.txt"), []byte("synthetic author text"), 0600); err != nil {
		t.Fatal(err)
	}
	changedRoot, err := securefs.OpenRoot(changedPath)
	if err != nil {
		t.Fatal("open changed synthetic root")
	}
	changedPlayer, e1 := changedRoot.Capture("player.txt", 1024)
	changedSolution, e2 := changedRoot.Capture("solution.txt", 1024)
	changedClose := changedRoot.Close()
	if e1 != nil || e2 != nil || changedClose != nil {
		t.Fatal("capture changed synthetic sources")
	}
	changedSnap, err := snapshot.New([]securefs.CapturedFile{changedPlayer, changedSolution}, 2048)
	if err != nil {
		t.Fatal("create changed synthetic snapshot")
	}
	if bound.Verify(changedSnap) {
		t.Fatal("old policy binding verified a changed snapshot")
	}
}
