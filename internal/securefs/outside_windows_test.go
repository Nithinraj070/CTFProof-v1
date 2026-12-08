//go:build windows

package securefs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestReadOutsideFileChecksRootAndByteLimit(t *testing.T) {
	base := t.TempDir()
	rootPath := filepath.Join(base, "challenge")
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	outside, inside := filepath.Join(base, "owner.yml"), filepath.Join(rootPath, "untrusted.yml")
	for _, file := range []string{outside, inside} {
		if err := os.WriteFile(file, []byte("abc"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if physicalVolumeRoot(root.native) {
		t.Fatal("physical volume root check accepted the challenge subdirectory handle")
	}
	if data, err := root.ReadOutsideFile(outside, 3); err != nil || string(data) != "abc" {
		t.Fatalf("sibling file failed at exact limit: %v", err)
	}
	if _, err := root.ReadOutsideFile(outside, 2); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("outside file one byte over the limit: %v", err)
	}
	if _, err := root.ReadOutsideFile(inside, 3); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("root descendant was accepted: %v", err)
	}
	if _, err := root.ReadOutsideFile(filepath.Join(base, "missing.yml"), 3); err == nil {
		t.Fatal("missing owner file was accepted")
	}
}

func TestReadOutsideFileRejectsReparsePaths(t *testing.T) {
	base := t.TempDir()
	rootPath, external := filepath.Join(base, "challenge"), filepath.Join(base, "external")
	for _, dir := range []string{rootPath, external} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(external, "owner.yml")
	if err := os.WriteFile(target, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, tc := range []struct{ name, target, leaf string }{
		{"file symlink", target, ""}, {"directory symlink", external, "owner.yml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := filepath.Join(base, tc.name)
			if err := os.Symlink(tc.target, link); err != nil {
				t.Skipf("host does not allow synthetic symlinks: %v", err)
			}
			if _, err := root.ReadOutsideFile(filepath.Join(link, tc.leaf), 16); err == nil {
				t.Fatal("reparse path was followed")
			}
		})
	}
	t.Run("junction", func(t *testing.T) {
		link := filepath.Join(base, "junction")
		cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "mklink", "/J", link, external)
		if err := cmd.Run(); err != nil {
			t.Skipf("host does not allow a synthetic junction: %v", err)
		}
		t.Cleanup(func() { _ = os.Remove(link) })
		if _, err := root.ReadOutsideFile(filepath.Join(link, "owner.yml"), 16); err == nil {
			t.Fatal("junction was followed")
		}
	})
}

func TestReadOutsideFileRejectsDescendantOfRenamedRoot(t *testing.T) {
	base := t.TempDir()
	original, renamed := filepath.Join(base, "challenge"), filepath.Join(base, "renamed")
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(original, "policy.yml"), []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(original)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.Rename(original, renamed); err != nil {
		t.Skipf("host did not permit renaming an open challenge root: %v", err)
	}
	if _, err := root.ReadOutsideFile(filepath.Join(renamed, "policy.yml"), 16); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("same root identity at a different path was accepted: %v", err)
	}
}
