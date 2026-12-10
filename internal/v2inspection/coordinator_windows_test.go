//go:build windows

package v2inspection

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/artifact"
	"ctfproof.local/ctfproof/internal/inspectionpolicy"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
)

const coordinatorCanary = "CTFProof{COORDINATOR_PRIVATE_CANARY_4}"

func coordinatorPolicy(playerPath, playerProfile, flags string) []byte {
	return []byte(`schema_version: ctfproof.inspection/v2
challenge_name: Synthetic Coordinator Challenge
scope:
  sources:
    - path: ` + playerPath + `
      disposition: player_facing
      profiles: [` + playerProfile + `]
    - path: solution.txt
      disposition: author_only
      profiles: []
flags:
  declaration: known
  declared_flags:
    - value: '` + flags + `'
  formats: []
`)
}

func coordinatorSnapshot(t *testing.T, playerPath, playerData string) snapshot.Snapshot {
	t.Helper()
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, filepath.FromSlash(playerPath)), []byte(playerData), 0600); err != nil {
		t.Fatal("write synthetic player input")
	}
	if err := os.WriteFile(filepath.Join(rootPath, "solution.txt"), []byte("synthetic author-only text"), 0600); err != nil {
		t.Fatal("write synthetic author input")
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatal("open synthetic root")
	}
	player, playerErr := root.Capture(playerPath, 1<<20)
	solution, solutionErr := root.Capture("solution.txt", 1<<20)
	closeErr := root.Close()
	if playerErr != nil || solutionErr != nil || closeErr != nil {
		t.Fatal("capture synthetic inputs")
	}
	snap, err := snapshot.New([]securefs.CapturedFile{player, solution}, 2<<20)
	if err != nil {
		t.Fatal("create immutable synthetic snapshot")
	}
	return snap
}

func TestCoordinatorPreflightIsParentBoundAndNeverReportsCleanCoverage(t *testing.T) {
	snap := coordinatorSnapshot(t, "challenge.txt", "synthetic safe text")
	policy, err := inspectionpolicy.Parse(coordinatorPolicy("challenge.txt", "text-v1", coordinatorCanary))
	if err != nil {
		t.Fatal("parse synthetic V2 owner policy")
	}
	bound, err := policy.Bind(snap)
	if err != nil {
		t.Fatal("bind V2 policy to captured snapshot")
	}
	report, err := NewCoordinator().Inspect(context.Background(), policy, bound, snap)
	if err != nil {
		t.Fatal("run bounded parent preflight")
	}
	if report.CoverageComplete() || report.DetectionRun() || report.ReleaseEligible() || len(report.Sources()) != 2 {
		t.Fatal("preflight claimed complete scanning or release eligibility")
	}
	sources := report.Sources()
	if sources[0].SourceID() != 1 || sources[0].Disposition() != inspectionpolicy.DispositionPlayerFacing || len(sources[0].Profiles()) != 1 ||
		sources[0].Profiles()[0].Disposition() != artifact.DispositionNotInspected || sources[0].Profiles()[0].ReasonCode() != "parser_isolation_unverified" {
		t.Fatal("inactive selected profile was not explicitly left uninspected")
	}
	if sources[1].SourceID() != 2 || sources[1].Disposition() != inspectionpolicy.DispositionAuthorOnly || len(sources[1].Profiles()) != 0 {
		t.Fatal("author-only source did not remain explicitly excluded")
	}
	encoded, err := json.Marshal(report)
	if err != nil || bytesContainAny(encoded, coordinatorCanary, "challenge.txt", "solution.txt", "synthetic safe text") {
		t.Fatal("preflight report exposed policy, path or source content")
	}
}

func TestCoordinatorRejectsStaleSnapshotAndMismatchedPolicy(t *testing.T) {
	first := coordinatorSnapshot(t, "challenge.txt", "first synthetic contents")
	second := coordinatorSnapshot(t, "challenge.txt", "different synthetic contents")
	policy, err := inspectionpolicy.Parse(coordinatorPolicy("challenge.txt", "text-v1", coordinatorCanary))
	if err != nil {
		t.Fatal("parse synthetic V2 policy")
	}
	bound, err := policy.Bind(first)
	if err != nil {
		t.Fatal("bind first snapshot")
	}
	if _, err := NewCoordinator().Inspect(context.Background(), policy, bound, second); !errors.Is(err, ErrIncomplete) {
		t.Fatal("stale snapshot was accepted")
	}
	otherPolicy, err := inspectionpolicy.Parse(coordinatorPolicy("challenge.txt", "text-v1", "CTFProof{OTHER_SYNTHETIC}"))
	if err != nil {
		t.Fatal("parse second synthetic policy")
	}
	if _, err := NewCoordinator().Inspect(context.Background(), otherPolicy, bound, first); !errors.Is(err, ErrIncomplete) {
		t.Fatal("policy substituted after snapshot binding was accepted")
	}
}

func TestCoordinatorRejectsInvalidPolicyAndCancellation(t *testing.T) {
	snap := coordinatorSnapshot(t, "challenge.txt", "synthetic text")
	var zeroPolicy inspectionpolicy.Policy
	var zeroBound inspectionpolicy.Bound
	if _, err := NewCoordinator().Inspect(context.Background(), zeroPolicy, zeroBound, snap); !errors.Is(err, ErrIncomplete) {
		t.Fatal("zero-value owner policy or scope was accepted")
	}
	policy, err := inspectionpolicy.Parse(coordinatorPolicy("challenge.txt", "text-v1", coordinatorCanary))
	if err != nil {
		t.Fatal("parse synthetic policy")
	}
	bound, err := policy.Bind(snap)
	if err != nil {
		t.Fatal("bind synthetic policy")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report, err := NewCoordinator().Inspect(ctx, policy, bound, snap)
	if !errors.Is(err, ErrIncomplete) || report.CoverageComplete() || report.ReleaseEligible() {
		t.Fatal("cancelled inspection produced complete coverage")
	}
}

func TestPolicyRejectsEmptySelectedProfiles(t *testing.T) {
	if _, err := inspectionpolicy.Parse(coordinatorPolicy("challenge.txt", "", coordinatorCanary)); err == nil {
		t.Fatal("owner policy with no player-facing inspection profile was accepted")
	}
}

func TestCoordinatorMarksUnknownSelectedFormatUnsupported(t *testing.T) {
	snap := coordinatorSnapshot(t, "unknown.bin", "synthetic opaque binary")
	policy, err := inspectionpolicy.Parse(coordinatorPolicy("unknown.bin", "text-v1", coordinatorCanary))
	if err != nil {
		t.Fatal("parse synthetic policy for unsupported format")
	}
	bound, err := policy.Bind(snap)
	if err != nil {
		t.Fatal("bind synthetic unsupported policy")
	}
	report, err := NewCoordinator().Inspect(context.Background(), policy, bound, snap)
	if err != nil {
		t.Fatal("run unsupported-format preflight")
	}
	var selected SourceStatus
	for _, source := range report.Sources() {
		if source.Disposition() == inspectionpolicy.DispositionPlayerFacing {
			selected = source
		}
	}
	if report.CoverageComplete() || selected.SourceID() == 0 || len(selected.Profiles()) != 1 || selected.Profiles()[0].Disposition() != artifact.DispositionUnsupported || selected.Profiles()[0].ReasonCode() != "format_not_identified" {
		t.Fatal("unidentified selected format was not explicitly unsupported")
	}
}

func TestDefaultRegistryIsCompileTimeBoundedAndInactive(t *testing.T) {
	registry := NewRegistry()
	profiles := registry.Profiles()
	if len(profiles) == 0 {
		t.Fatal("built-in candidate table is empty")
	}
	for i := range profiles {
		if profiles[i].Active() || profiles[i].RequiredIsolation() != RequiredIsolationWindowsAppContainer || profiles[i].Resources().MaxInputBytes == 0 {
			t.Fatal("profile lacks default-disabled state, required isolation or resource metadata")
		}
		profiles[i].variants = append(profiles[i].variants, ".attacker")
	}
	for _, profile := range registry.Profiles() {
		if profile.Active() || strings.HasSuffix(strings.Join(profile.Variants(), ","), ".attacker") {
			t.Fatal("returned registry data mutated the trusted built-in table")
		}
	}
}

func bytesContainAny(data []byte, values ...string) bool {
	for _, value := range values {
		if strings.Contains(string(data), value) {
			return true
		}
	}
	return false
}
