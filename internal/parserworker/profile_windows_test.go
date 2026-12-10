//go:build windows

package parserworker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestAppContainerProfileLifecycle(t *testing.T) {
	requireAppContainerProbe(t)
	manager := newAppContainerProfileManager()
	var leases []*appContainerProfileLease
	t.Cleanup(func() {
		for i := len(leases) - 1; i >= 0; i-- {
			if err := leases[i].Release(); err != nil {
				t.Errorf("release profile lease: %v", err)
			}
		}
		if err := manager.Close(); err != nil {
			t.Errorf("cleanup owned AppContainer profile: %v", err)
		}
	})

	first, err := manager.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	leases = append(leases, first)
	second, err := manager.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	leases = append(leases, second)
	if first.Name != second.Name || first.SID.String() != second.SID.String() {
		t.Fatal("manager did not reuse its own live profile identity")
	}
	derived, err := deriveAppContainerSID(first.Name)
	if err != nil {
		t.Fatalf("independently derive profile package SID: %v", err)
	}
	if derived.String() != first.SID.String() {
		_ = windows.FreeSid(derived)
		t.Fatal("derived package SID does not match the created profile SID")
	}
	if err := windows.FreeSid(derived); err != nil {
		t.Fatalf("free independently derived SID: %v", err)
	}
	if err := manager.Close(); !errors.Is(err, errProfileInUse) {
		t.Fatalf("manager deleted profile while leases were active: %v", err)
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	if err := second.Release(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("delete and verify owned profile: %v", err)
	}
	if _, err := manager.Acquire(); !errors.Is(err, errProfileClosed) {
		t.Fatalf("closed manager permitted profile reuse: %v", err)
	}
}

func TestAppContainerCreateDoesNotAdoptOrDeleteExistingProfile(t *testing.T) {
	requireAppContainerProbe(t)
	name := uniqueTestProfileName(t)
	sid, err := createAppContainerProfile(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := deleteAppContainerProfile(name); err != nil {
			t.Errorf("cleanup test-owned profile: %v", err)
		}
		if err := windows.FreeSid(sid); err != nil {
			t.Errorf("free test-owned SID: %v", err)
		}
	})

	if _, err := createAppContainerProfile(name); !errors.Is(err, errProfileExists) {
		t.Fatalf("duplicate profile name was not rejected safely: %v", err)
	}
	derived, err := deriveAppContainerSID(name)
	if err != nil {
		t.Fatalf("existing profile was removed after duplicate creation attempt: %v", err)
	}
	if derived.String() != sid.String() {
		t.Fatal("duplicate creation changed the existing profile identity")
	}
	if err := windows.FreeSid(derived); err != nil {
		t.Fatalf("free derived profile SID: %v", err)
	}
}

func requireAppContainerProbe(t *testing.T) {
	t.Helper()
	if os.Getenv("CTFPROOF_ENABLE_APPCONTAINER_TESTS") != "1" {
		t.Skip("set CTFPROOF_ENABLE_APPCONTAINER_TESTS=1 to create and clean a disposable current-user AppContainer profile")
	}
}

func uniqueTestProfileName(t *testing.T) string {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	return appContainerProfilePrefix + hex.EncodeToString(nonce[:])
}
