//go:build windows

package exposure

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
)

func TestPolicyBindsExactScopeToVerifiedSnapshotAndParentSourceIDs(t *testing.T) {
	policy, err := ParsePolicy([]byte(validPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	snap := makeSyntheticSnapshot(t, map[string][]byte{
		"challenge.yml":      []byte("name: synthetic\n"),
		"handout.zip":        []byte("synthetic archive bytes"),
		"solutions/flag.txt": []byte("author-only synthetic content"),
	})
	bound, err := policy.BindSnapshot(snap)
	if err != nil {
		t.Fatalf("bind exact policy scope to snapshot: %v", err)
	}
	if !bound.Verify(snap) || !bound.HasDeclaredFlags() {
		t.Fatal("valid policy binding did not verify")
	}
	policyDigest, err := bound.PolicyDigest()
	if err != nil || policyDigest == ([32]byte{}) {
		t.Fatalf("bound policy digest missing: %v", err)
	}
	scopeDigest, err := bound.ScopeDigest()
	if err != nil || scopeDigest == ([32]byte{}) {
		t.Fatalf("bound scope digest missing: %v", err)
	}
	if got := bound.PlayerSourceIDs(); len(got) != 2 {
		t.Fatalf("player source ID count = %d, want 2", len(got))
	}
	for _, id := range bound.PlayerSourceIDs() {
		name, disposition, ok := bound.ResolveSourceID(id)
		if !ok || disposition != SourcePlayerFacing || (name != "challenge.yml" && name != "handout.zip") {
			t.Fatalf("parent could not resolve validated player source ID %d: %q %d %v", id, name, disposition, ok)
		}
	}
	name, disposition, ok := bound.ResolveSourceID(SourceID(3))
	if !ok || name != "solutions/flag.txt" || disposition != SourceAuthorOnly {
		t.Fatalf("author-only source was not parent-resolved distinctly: %q %d %v", name, disposition, ok)
	}
	if _, _, ok := bound.ResolveSourceID(0); ok {
		t.Fatal("zero worker source ID was accepted")
	}
	if _, _, ok := bound.ResolveSourceID(SourceID(99)); ok {
		t.Fatal("unknown worker source ID was accepted")
	}
	changed := makeSyntheticSnapshot(t, map[string][]byte{
		"challenge.yml":      []byte("name: changed\n"),
		"handout.zip":        []byte("synthetic archive bytes"),
		"solutions/flag.txt": []byte("author-only synthetic content"),
	})
	if bound.Verify(changed) {
		t.Fatal("policy binding survived snapshot content substitution")
	}
	modifiedMap := bound
	modifiedMap.sources[0].path = "forged.txt"
	if modifiedMap.Verify(snap) {
		t.Fatal("modified parent source map survived binding verification")
	}
}

func TestPolicyBindingRejectsMissingUnlistedAndCaseSubstitutedPaths(t *testing.T) {
	baseFiles := map[string][]byte{
		"challenge.yml":      []byte("name: synthetic\n"),
		"handout.zip":        []byte("synthetic archive bytes"),
		"solutions/flag.txt": []byte("author-only synthetic content"),
	}

	policy, err := ParsePolicy([]byte(strings.Replace(validPolicyYAML, "challenge.yml", "missing.yml", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.BindSnapshot(makeSyntheticSnapshot(t, baseFiles)); err == nil {
		t.Fatal("policy path missing from snapshot was accepted")
	}

	policy, err = ParsePolicy([]byte(validPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	unlisted := make(map[string][]byte, len(baseFiles)+1)
	for name, data := range baseFiles {
		unlisted[name] = data
	}
	unlisted["extra.md"] = []byte("unlisted synthetic text")
	if _, err := policy.BindSnapshot(makeSyntheticSnapshot(t, unlisted)); err == nil {
		t.Fatal("unlisted snapshot file was silently omitted from scope")
	}

	caseMismatch := strings.Replace(validPolicyYAML, "challenge.yml", "Challenge.yml", 1)
	policy, err = ParsePolicy([]byte(caseMismatch))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.BindSnapshot(makeSyntheticSnapshot(t, baseFiles)); err == nil {
		t.Fatal("case-substituted path was treated as an exact canonical path")
	}
}

func TestEmptyDeclaredFlagsCannotPassBoundEligibilityPrerequisite(t *testing.T) {
	empty := strings.Replace(validPolicyYAML, `  - value: "CTF{DECLARED_SYNTHETIC_CANARY}"`, "  []", 1)
	empty = strings.Replace(empty, "declared_flags:\n  []", "declared_flags: []", 1)
	policy, err := ParsePolicy([]byte(empty))
	if err != nil {
		t.Fatalf("parse empty declared flag list: %v", err)
	}
	bound, err := policy.BindSnapshot(makeSyntheticSnapshot(t, map[string][]byte{
		"challenge.yml":      []byte("name: synthetic\n"),
		"handout.zip":        []byte("synthetic archive bytes"),
		"solutions/flag.txt": []byte("author-only synthetic content"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if bound.HasDeclaredFlags() {
		t.Fatal("empty declared_flags passed the bound release-eligibility prerequisite")
	}
}

func makeSyntheticSnapshot(t *testing.T, files map[string][]byte) snapshot.Snapshot {
	t.Helper()
	rootPath := t.TempDir()
	for name, data := range files {
		full := filepath.Join(rootPath, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatalf("make synthetic snapshot directory: %v", err)
		}
		if err := os.WriteFile(full, data, 0600); err != nil {
			t.Fatalf("write synthetic snapshot file: %v", err)
		}
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatalf("open synthetic root securely: %v", err)
	}
	captured := make([]securefs.CapturedFile, 0, len(files))
	for name := range files {
		item, captureErr := root.Capture(name, limits.MaxFileBytes)
		if captureErr != nil {
			_ = root.Close()
			t.Fatalf("capture synthetic source %q: %v", name, captureErr)
		}
		captured = append(captured, item)
	}
	if err := root.Close(); err != nil {
		t.Fatalf("close synthetic source root: %v", err)
	}
	snap, err := snapshot.New(captured, limits.MaxSourceBytes)
	if err != nil {
		t.Fatalf("create immutable synthetic snapshot: %v", err)
	}
	return snap
}
