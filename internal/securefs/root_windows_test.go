//go:build windows

package securefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadDirHonorsExactBudgetAndEmptyDirectory(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.Mkdir(filepath.Join(rootPath, "exact"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"c.txt", "a.txt", "b.txt"} {
		writeSecureFSTestFile(t, filepath.Join(rootPath, "exact", name))
	}
	if err := os.Mkdir(filepath.Join(rootPath, "empty"), 0700); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	entries, err := root.ReadDir("exact", 3)
	if err != nil {
		t.Fatalf("ReadDir at exact budget: %v", err)
	}
	if len(entries) != 3 || entries[0].Name() != "exact/a.txt" || entries[1].Name() != "exact/b.txt" || entries[2].Name() != "exact/c.txt" {
		t.Fatalf("expected 3 deterministic entries, got %#v", entries)
	}
	entries, err = root.ReadDir("empty", 0)
	if err != nil || len(entries) != 0 {
		t.Fatalf("empty directory at zero budget: entries=%v err=%v", entries, err)
	}
}

func TestReadDirDetectsOverflowWithOnlyOneExtraEntry(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.Mkdir(filepath.Join(rootPath, "wide"), 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		writeSecureFSTestFile(t, filepath.Join(rootPath, "wide", fmt.Sprintf("f%d", i)))
	}
	root, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	entries, err := root.ReadDir("wide", 3)
	if !errors.Is(err, ErrEntryBudgetExceeded) || entries != nil {
		t.Fatalf("expected fail-closed overflow with no partial list, entries=%v err=%v", entries, err)
	}
}

func TestReadDirAllocationIsBoundedByRequestedBatch(t *testing.T) {
	rootPath := t.TempDir()
	wide := filepath.Join(rootPath, "wide")
	if err := os.Mkdir(wide, 0700); err != nil {
		t.Fatal(err)
	}
	const directoryEntries = 4096
	for i := 0; i < directoryEntries; i++ {
		writeSecureFSTestFile(t, filepath.Join(wide, fmt.Sprintf("f%04d", i)))
	}
	root, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	entries, err := root.ReadDir("wide", 8)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrEntryBudgetExceeded) || entries != nil {
		t.Fatalf("expected bounded overflow result, entries=%v err=%v", entries, err)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("bounded read of a 4,096-entry directory with remaining=8 allocated %d bytes", allocated)
	if allocated > 256<<10 {
		t.Fatalf("enumerating 9 entries allocated %d bytes for a %d-entry directory", allocated, directoryEntries)
	}
}

func TestDirectoryReplacementAfterVerificationKeepsEnumeratingVerifiedHandle(t *testing.T) {
	rootPath := t.TempDir()
	originalPath := filepath.Join(rootPath, "changing")
	movedPath := filepath.Join(rootPath, "moved")
	if err := os.Mkdir(originalPath, 0700); err != nil {
		t.Fatal(err)
	}
	writeSecureFSTestFile(t, filepath.Join(originalPath, "verified.txt"))
	root, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	verifiedHandle, err := root.openVerifiedDirectory("changing")
	if err != nil {
		t.Fatal(err)
	}
	defer verifiedHandle.Close()
	if err := os.Rename(originalPath, movedPath); err != nil {
		t.Skipf("host did not allow renaming an opened directory handle: %v", err)
	}
	if err := os.Mkdir(originalPath, 0700); err != nil {
		t.Fatal(err)
	}
	writeSecureFSTestFile(t, filepath.Join(originalPath, "replacement.txt"))

	entries, err := readBoundedDirectory(verifiedHandle, "changing", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "changing/verified.txt" {
		t.Fatalf("enumeration followed the replaced path instead of its verified handle: %#v", entries)
	}
}

func TestReadDirRejectsReparseDirectoryWhenSupported(t *testing.T) {
	parent := t.TempDir()
	rootPath := filepath.Join(parent, "root")
	targetPath := filepath.Join(parent, "target")
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(targetPath, 0700); err != nil {
		t.Fatal(err)
	}
	writeSecureFSTestFile(t, filepath.Join(targetPath, "outside.txt"))
	linkPath := filepath.Join(rootPath, "linked")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Skipf("host does not permit creating a synthetic directory reparse point: %v", err)
	}
	root, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	entries, err := root.ReadDir("linked", 10)
	if !errors.Is(err, ErrReparsePoint) || entries != nil {
		t.Fatalf("reparse directory was not rejected: entries=%v err=%v", entries, err)
	}
}

func writeSecureFSTestFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatalf("write synthetic test entry: %v", err)
	}
}
