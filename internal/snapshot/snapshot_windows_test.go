//go:build windows

package snapshot

import (
	"os"
	"path/filepath"
	"testing"

	"ctfproof.local/ctfproof/internal/securefs"
)

func TestSnapshotAccessorsReturnCopiesAndIntegrityDetectsInternalMutation(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "one.txt"), []byte("captured bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatalf("open synthetic root: %v", err)
	}
	captured, err := root.Capture("one.txt", 1024)
	closeErr := root.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("capture or close failed: capture=%v close=%v", err, closeErr)
	}
	snap, err := New([]securefs.CapturedFile{captured}, 1024)
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	originalDigest := snap.Digest()
	entries, err := snap.Entries()
	if err != nil {
		t.Fatal(err)
	}
	copyBytes := entries[0].Bytes()
	copyBytes[0] ^= 0xff
	if !snap.Verify() || snap.Digest() != originalDigest {
		t.Fatal("mutating returned data changed the immutable snapshot")
	}
	snap.entries[0].data[0] ^= 0xff
	if snap.Verify() {
		t.Fatal("modified internal snapshot bytes passed integrity verification")
	}
}

func TestSnapshotSelectIDsBuildsOnlyVerifiedOrderedSubset(t *testing.T) {
	rootPath := t.TempDir()
	for name, data := range map[string]string{"a.txt": "player-a", "b.txt": "author", "c.txt": "player-c"} {
		if err := os.WriteFile(filepath.Join(rootPath, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	captured := make([]securefs.CapturedFile, 0, 3)
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		item, captureErr := root.Capture(name, 1024)
		if captureErr != nil {
			_ = root.Close()
			t.Fatal(captureErr)
		}
		captured = append(captured, item)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	source, err := New(captured, 1024)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := source.SelectIDs([]uint32{1, 3}, 1024)
	if err != nil || !selected.Verify() || selected.FileCount() != 2 || selected.Digest() == source.Digest() {
		t.Fatalf("valid source selection failed: count=%d err=%v", selected.FileCount(), err)
	}
	entries, err := selected.Entries()
	if err != nil || len(entries) != 2 || entries[0].Name() != "a.txt" || entries[1].Name() != "c.txt" ||
		string(entries[0].Bytes()) != "player-a" || string(entries[1].Bytes()) != "player-c" {
		t.Fatalf("selected snapshot content differed: entries=%+v err=%v", entries, err)
	}
	for _, invalid := range [][]uint32{nil, {0}, {2, 1}, {1, 1}, {4}} {
		if _, err := source.SelectIDs(invalid, 1024); err == nil {
			t.Fatalf("invalid selection IDs were accepted: %v", invalid)
		}
	}
	if _, err := source.SelectIDs([]uint32{1, 3}, 1); err == nil {
		t.Fatal("subset exceeding its byte limit was accepted")
	}
}
