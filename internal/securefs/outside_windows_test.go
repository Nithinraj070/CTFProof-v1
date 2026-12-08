//go:build windows

package securefs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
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

func TestMetadataIsHandleBoundAndOutsideNewFileDoesNotOverwrite(t *testing.T) {
	base := t.TempDir()
	if fsName := testFilesystemName(base); fsName != "NTFS" {
		t.Skip("ACL verification requires NTFS")
	}
	rootPath := filepath.Join(base, "challenge")
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(rootPath, "source.txt")
	if err := os.WriteFile(name, []byte("stable"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	fp, err := r.Metadata("source.txt")
	if err != nil || fp.Size() != 6 || !fp.Identity().Valid() {
		t.Fatalf("metadata unavailable: %+v %v", fp, err)
	}
	captured, err := r.Capture("source.txt", 16)
	if err != nil {
		t.Fatal(err)
	}
	if !captured.Fingerprint().Equal(fp) {
		t.Fatal("metadata differs from captured handle")
	}
	out := filepath.Join(base, "report.json")
	if err := r.WriteOutsideNewFile(out, []byte("complete")); err != nil {
		t.Fatalf("create outside output: %v", err)
	}
	if data, err := os.ReadFile(out); err != nil || string(data) != "complete" {
		t.Fatalf("output mismatch: %v", err)
	}
	info, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(info.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		info.Close()
		t.Fatalf("read output DACL: %v", err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		info.Close()
		t.Fatal(err)
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		info.Close()
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		info.Close()
		t.Fatal(err)
	}
	if !privateOutputACLMatches(windows.Handle(info.Fd()), tokenUser.User.Sid, system) {
		info.Close()
		t.Fatal("created file ACL did not match the exact protected user+SYSTEM policy")
	}
	foundUser, foundSystem := false, false
	if acl.AceCount != 2 {
		info.Close()
		t.Fatalf("output DACL contains %d ACEs; expected only owner and SYSTEM", acl.AceCount)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			info.Close()
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		foundUser = foundUser || sid.Equals(tokenUser.User.Sid)
		foundSystem = foundSystem || sid.Equals(system)
	}
	info.Close()
	if !foundUser || !foundSystem {
		t.Fatalf("restrictive output DACL missing user or SYSTEM principal")
	}
	ordinary, err := os.CreateTemp(base, "ordinary-acl-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	if privateOutputACLMatches(windows.Handle(ordinary.Fd()), tokenUser.User.Sid, system) {
		ordinary.Close()
		t.Fatal("ordinary inherited test-file ACL was accepted as the private output DACL")
	}
	ordinary.Close()
	if err := r.WriteOutsideNewFile(filepath.Join(rootPath, "inside.json"), []byte("denied")); err == nil {
		t.Fatal("output creation inside challenge root was accepted")
	}
	if err := r.WriteOutsideNewFile(out, []byte("overwrite")); err == nil {
		t.Fatal("existing output was overwritten")
	}
}

func testFilesystemName(path string) string {
	volume := filepath.VolumeName(path) + `\`
	units, err := windows.UTF16FromString(volume)
	if err != nil {
		return ""
	}
	var fsName [32]uint16
	if err := windows.GetVolumeInformation(&units[0], nil, 0, nil, nil, nil, &fsName[0], uint32(len(fsName))); err != nil {
		return ""
	}
	return windows.UTF16ToString(fsName[:])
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
