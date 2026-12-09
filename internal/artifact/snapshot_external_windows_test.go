//go:build windows

package artifact_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/artifact"
	"ctfproof.local/ctfproof/internal/snapshot"
	"ctfproof.local/ctfproof/internal/validation"
)

func TestVerifiedCaptureProducesOnlyOpaqueFormatCandidates(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	const canaryPath = "SYNTHETIC-FILENAME-DO-NOT-REPORT"
	const canaryPayload = "SYNTHETIC-CONTENT-DO-NOT-REPORT"
	// A magic prefix alone is insufficient to establish GZIP structure.
	prefix := []byte{0x1f, 0x8b, 0x08}
	path := filepath.Join(root, canaryPath+".txt")
	if err := os.WriteFile(path, append(prefix, canaryPayload...), 0600); err != nil {
		t.Fatal(err)
	}
	discovery := validation.Discover(ctx, root)
	captured, err := validation.CaptureDiscoverySnapshot(ctx, discovery)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("Synthetic ordinary text after capture."), 0600); err != nil {
		t.Fatal(err)
	}
	registry := artifact.NewRegistry()
	catalog, err := registry.ProbeSnapshot(captured)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.RegistryVersion != artifact.RegistryVersion || catalog.SnapshotDigest != captured.Digest() || len(catalog.Sources) != 1 {
		t.Fatal("candidate catalog did not bind to the verified snapshot")
	}
	source := catalog.Sources[0]
	if source.SourceID != 1 || source.Size != uint64(3+len(canaryPayload)) || len(source.Candidates) != 1 {
		t.Fatal("candidate did not describe the captured prefix")
	}
	candidate := source.Candidates[0]
	if candidate.Format != artifact.FormatGZIP || candidate.Confidence != artifact.ConfidenceMismatch || candidate.Enabled {
		t.Fatal("signature mismatch was promoted beyond discovery")
	}
	display, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(display, []byte(canaryPath)) || bytes.Contains(display, []byte(canaryPayload)) {
		t.Fatal("candidate catalog disclosed a captured path or content")
	}
	// A digest of an individual file can be a fingerprint of a declared flag.
	// Check that only the bound snapshot digest survives JSON serialization.
	if strings.Count(strings.ToLower(string(display)), "digest\"") != 1 {
		t.Fatal("candidate catalog disclosed a per-source digest")
	}
	if _, err := registry.ProbeSnapshot(snapshot.Snapshot{}); !errors.Is(err, artifact.ErrSnapshot) {
		t.Fatal("unverified snapshot produced candidate evidence")
	}
}
