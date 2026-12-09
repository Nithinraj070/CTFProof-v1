//go:build windows

package validation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ctfproof.local/ctfproof/internal/snapshot"
)

func TestCaptureDiscoverySnapshotWithoutManifest(t *testing.T) {
	root := t.TempDir()
	want := []byte("synthetic challenge without a manifest\n")
	writeTestFile(t, filepath.Join(root, "handout.txt"), want)

	discovery := Discover(context.Background(), root)
	if !discovery.Complete || len(discovery.Files) != 1 {
		t.Fatalf("manifest-free discovery failed: complete=%v files=%d", discovery.Complete, len(discovery.Files))
	}

	snap, err := CaptureDiscoverySnapshot(context.Background(), discovery)
	if err != nil {
		t.Fatalf("capture manifest-free snapshot: %v", err)
	}
	if !snap.Verify() || snap.FileCount() != 1 || snap.TotalBytes() != uint64(len(want)) {
		t.Fatal("captured snapshot has unexpected verification or accounting")
	}
	assertDiscoverySnapshotFile(t, snap, "handout.txt", want)
}

func TestCaptureDiscoverySnapshotUsesCapturedBytesAfterSourceMutation(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "handout.txt")
	original := []byte("original synthetic handout\n")
	changed := []byte("changed synthetic handout!\n")
	if len(original) != len(changed) {
		t.Fatal("fixture mutation must preserve size")
	}
	writeTestFile(t, path, original)

	discovery := Discover(context.Background(), root)
	snap, err := CaptureDiscoverySnapshot(context.Background(), discovery)
	if err != nil {
		t.Fatalf("capture snapshot: %v", err)
	}
	writeTestFile(t, path, changed)
	assertDiscoverySnapshotFile(t, snap, "handout.txt", original)
	if !snap.Verify() {
		t.Fatal("source mutation changed snapshot integrity")
	}
}

func TestCaptureDiscoverySnapshotRejectsSameSizeReplacementBeforeCapture(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "handout.txt")
	writeTestFile(t, path, []byte("original synthetic handout\n"))
	discovery := Discover(context.Background(), root)

	retired := filepath.Join(filepath.Dir(root), "retired-handout.txt")
	if err := os.Rename(path, retired); err != nil {
		t.Fatal("move discovered source")
	}
	t.Cleanup(func() { _ = os.Remove(retired) })
	replacement := []byte("replacement synthetic file\n")
	if len(replacement) != len([]byte("original synthetic handout\n")) {
		t.Fatal("fixture replacement must preserve size")
	}
	writeTestFile(t, path, replacement)
	if _, err := CaptureDiscoverySnapshot(context.Background(), discovery); !errors.Is(err, ErrDiscoveryCapture) {
		t.Fatal("same-size replacement did not fail closed")
	}
}

func TestCaptureDiscoverySnapshotRejectsInventoryAdditionsAndDeletions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, string)
	}{
		{
			name: "addition",
			change: func(t *testing.T, root string) {
				writeTestFile(t, filepath.Join(root, "new.txt"), []byte("new synthetic source\n"))
			},
		},
		{
			name: "deletion",
			change: func(t *testing.T, root string) {
				if err := os.Remove(filepath.Join(root, "handout.txt")); err != nil {
					t.Fatal("remove discovered source")
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "handout.txt"), []byte("synthetic source\n"))
			discovery := Discover(context.Background(), root)
			tc.change(t, root)
			if _, err := CaptureDiscoverySnapshot(context.Background(), discovery); !errors.Is(err, ErrDiscoveryCapture) {
				t.Fatal("changed directory inventory did not fail closed")
			}
		})
	}
}

func TestCaptureDiscoverySnapshotRejectsIncompleteAndCancelledDiscovery(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "handout.txt"), []byte("synthetic source\n"))
	discovery := Discover(context.Background(), root)
	discovery.Complete = false
	if _, err := CaptureDiscoverySnapshot(context.Background(), discovery); !errors.Is(err, ErrDiscoveryCapture) {
		t.Fatal("incomplete discovery yielded a snapshot")
	}

	discovery = Discover(context.Background(), root)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CaptureDiscoverySnapshot(ctx, discovery); !errors.Is(err, ErrDiscoveryCapture) {
		t.Fatal("cancelled capture yielded a snapshot")
	}
}

func assertDiscoverySnapshotFile(t *testing.T, snap snapshot.Snapshot, name string, want []byte) {
	t.Helper()
	entries, err := snap.Entries()
	if err != nil {
		t.Fatal("verify captured entries")
	}
	for _, entry := range entries {
		if entry.Name() == name {
			prefix := entry.Prefix(4)
			if len(prefix) != 4 || string(prefix) != string(want[:4]) {
				t.Fatal("bounded prefix returned unexpected captured bytes")
			}
			prefix[0] ^= 0xff
			if string(entry.Prefix(4)) != string(want[:4]) {
				t.Fatal("mutating a returned prefix changed the immutable snapshot")
			}
			got := entry.Bytes()
			if string(got) != string(want) {
				t.Fatal("snapshot did not retain the expected captured bytes")
			}
			got[0] ^= 0xff
			if string(entry.Bytes()) != string(want) {
				t.Fatal("mutating a returned byte slice changed the immutable snapshot")
			}
			return
		}
	}
	t.Fatal("snapshot did not contain the expected source")
}
