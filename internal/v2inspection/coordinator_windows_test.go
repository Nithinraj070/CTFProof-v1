//go:build windows

package v2inspection

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf16"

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
	return coordinatorSnapshotFiles(t, map[string][]byte{
		playerPath: []byte(playerData), "solution.txt": []byte("synthetic author-only text"),
	})
}

func coordinatorSnapshotFiles(t *testing.T, files map[string][]byte) snapshot.Snapshot {
	t.Helper()
	rootPath := t.TempDir()
	for name, data := range files {
		fullPath := filepath.Join(rootPath, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatal("create synthetic parent directory")
		}
		if err := os.WriteFile(fullPath, data, 0600); err != nil {
			t.Fatal("write synthetic captured source")
		}
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatal("open synthetic root")
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	captured := make([]securefs.CapturedFile, 0, len(names))
	for _, name := range names {
		entry, captureErr := root.Capture(name, 1<<20)
		if captureErr != nil {
			t.Fatal("capture synthetic source through verified root")
		}
		captured = append(captured, entry)
	}
	if err := root.Close(); err != nil {
		t.Fatal("close synthetic secure root")
	}
	snap, err := snapshot.New(captured, 2<<20)
	if err != nil {
		t.Fatal("create immutable synthetic snapshot")
	}
	return snap
}

func TestCoordinatorManifestlessSyntheticBinaryChallengeFindsRedactedBlockers(t *testing.T) {
	const binaryFlag = "CTFProof{SYNTHETIC_BINARY_FLAG}"
	const memoryFlag = "CTFProof{SYNTHETIC_MEMORY_FLAG}"
	const authorFlag = "CTFProof{SYNTHETIC_AUTHOR_ONLY_FLAG}"
	binaryContent := append([]byte{0x00, 0xff, 0x1a, 'A'}, []byte(binaryFlag)...)
	memoryContent := append([]byte{0xde, 0xad, 0x00, 0xfe}, coordinatorUTF16(memoryFlag, binary.LittleEndian)...)
	snap := coordinatorSnapshotFiles(t, map[string][]byte{
		"challenge.bin": binaryContent,
		"memory.raw":    memoryContent,
		"ordinary.bin":  {0x00, 0x81, 0xfe, 0x04, 0x00, 0x33},
		"solution.txt":  []byte("author-only " + authorFlag),
	})
	policyYAML := []byte(`schema_version: ctfproof.inspection/v2
challenge_name: Synthetic Manifestless Binary Challenge
scope:
  sources:
    - path: challenge.bin
      disposition: player_facing
      profiles: [text-v1]
    - path: memory.raw
      disposition: player_facing
      profiles: [text-v1]
    - path: ordinary.bin
      disposition: player_facing
      profiles: [text-v1]
    - path: solution.txt
      disposition: author_only
      profiles: []
flags:
  declaration: known
  declared_flags:
    - value: '` + binaryFlag + `'
    - value: '` + memoryFlag + `'
    - value: '` + authorFlag + `'
  formats: []
`)
	policy, err := inspectionpolicy.Parse(policyYAML)
	if err != nil {
		t.Fatal("parse explicit external synthetic owner policy")
	}
	bound, err := policy.Bind(snap)
	if err != nil {
		t.Fatal("bind external policy to complete captured source set")
	}
	report, err := NewCoordinator().Inspect(context.Background(), policy, bound, snap)
	if err != nil {
		t.Fatal("run manifest-less parent-controlled byte inspection")
	}
	if !report.RawByteScanComplete() || !report.DetectionRun() || report.CoverageComplete() || report.ReleaseEligible() {
		t.Fatal("raw scan status was confused with format coverage or release eligibility")
	}
	findings := report.Findings()
	if len(findings) != 2 {
		t.Fatalf("expected two player-facing blocker findings, got %d", len(findings))
	}
	want := map[string]uint64{"challenge.bin": 4, "memory.raw": 4}
	for _, finding := range findings {
		source, ok := bound.Resolve(finding.SourceID)
		if !ok || finding.Offset != want[source.Path()] || finding.RuleID != "FLAG-EXACT-DECLARED" || finding.Severity != "BLOCKER" ||
			finding.Evidence != "[REDACTED]" || finding.Handler != artifact.RawByteScannerVersion {
			t.Fatal("finding lost correct source identity, offset, blocker classification, or redaction")
		}
		delete(want, source.Path())
	}
	if len(want) != 0 {
		t.Fatal("a synthetic flag was not mapped to its expected source")
	}
	for _, source := range report.Sources() {
		if source.Disposition() == inspectionpolicy.DispositionPlayerFacing && source.RawByteDisposition() != artifact.DispositionFullyInspected {
			t.Fatal("a declared player-facing source did not receive raw-byte scan accounting")
		}
		if source.Disposition() == inspectionpolicy.DispositionPlayerFacing && (len(source.Profiles()) != 1 ||
			source.Profiles()[0].Disposition() != artifact.DispositionUnsupported || source.Profiles()[0].ReasonCode() != "format_not_identified") {
			t.Fatal("raw-byte match falsely implied format-specific support")
		}
		if source.Disposition() == inspectionpolicy.DispositionAuthorOnly && source.RawByteDisposition() != artifact.DispositionExcluded {
			t.Fatal("author-only source was not explicitly excluded from scanning")
		}
		if source.Disposition() == inspectionpolicy.DispositionAuthorOnly && len(source.Candidates()) != 0 {
			t.Fatal("author-only source was format-probed despite exclusion")
		}
	}
	serialized, err := json.Marshal(report)
	if err != nil || bytesContainAny(serialized, binaryFlag, memoryFlag, authorFlag) {
		t.Fatal("owner flags escaped redacted V2 report")
	}
}

func coordinatorUTF16(value string, order binary.ByteOrder) []byte {
	units := utf16.Encode([]rune(value))
	result := make([]byte, len(units)*2)
	for i, unit := range units {
		order.PutUint16(result[i*2:], unit)
	}
	return result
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
	if !report.RawByteScanComplete() || !report.DetectionRun() || report.CoverageComplete() || report.ReleaseEligible() || len(report.Sources()) != 2 {
		t.Fatal("raw scan status was confused with format coverage or release eligibility")
	}
	sources := report.Sources()
	if sources[0].SourceID() != 1 || sources[0].Disposition() != inspectionpolicy.DispositionPlayerFacing || sources[0].RawByteDisposition() != artifact.DispositionFullyInspected || len(sources[0].Profiles()) != 1 ||
		sources[0].Profiles()[0].Disposition() != artifact.DispositionNotInspected || sources[0].Profiles()[0].ReasonCode() != "parser_isolation_unverified" {
		t.Fatal("inactive selected profile was not explicitly left uninspected")
	}
	if sources[1].SourceID() != 2 || sources[1].Disposition() != inspectionpolicy.DispositionAuthorOnly || sources[1].RawByteDisposition() != artifact.DispositionExcluded || len(sources[1].Profiles()) != 0 {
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
