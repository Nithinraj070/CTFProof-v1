//go:build windows

package parserworker

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestDisposableFileDACLRestoration changes only a file created in t.TempDir.
// It verifies that a temporary AppContainer-shaped ACE can be removed while
// restoring the original owner, group, DACL, and descriptor control bits.
func TestDisposableFileDACLRestoration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ctfproof-security-fixture.bin")
	if err := os.WriteFile(path, []byte("synthetic executable placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}

	const descriptorParts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	before, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, descriptorParts)
	if err != nil {
		t.Fatalf("capture initial descriptor: %v", err)
	}
	beforeControl, _, err := before.Control()
	if err != nil {
		t.Fatalf("capture initial descriptor control: %v", err)
	}
	originalDACL, _, err := before.DACL()
	if err != nil && err != windows.ERROR_OBJECT_NOT_FOUND {
		t.Fatalf("capture initial DACL: %v", err)
	}

	// SACL inspection is recorded when the current token permits it. This test
	// never writes the SACL.
	beforeSACL, saclErr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION)
	if saclErr != nil {
		t.Logf("SACL capture unavailable; it will not be modified: %v", saclErr)
	}

	ownerBefore, _, err := before.Owner()
	if err != nil {
		t.Fatalf("read original owner: %v", err)
	}
	groupBefore, _, err := before.Group()
	if err != nil {
		t.Fatalf("read original group: %v", err)
	}

	// The SID is synthetic and is not an installed package identity. The ACE is
	// applied only to the disposable test file and removed during restoration.
	syntheticSID, err := windows.StringToSid("S-1-15-2-1234-5678-9012-3456-7890-1234-5678")
	if err != nil {
		t.Fatalf("create synthetic SID: %v", err)
	}
	access := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(syntheticSID),
		},
	}
	temporaryDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{access}, originalDACL)
	if err != nil {
		t.Fatalf("construct temporary DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, temporaryDACL, nil); err != nil {
		t.Fatalf("apply disposable DACL change: %v", err)
	}

	// Restore immediately and fail visibly if any step does not complete.
	restoreInformation := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if beforeControl&windows.SE_DACL_PROTECTED != 0 {
		restoreInformation |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		restoreInformation |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, restoreInformation, nil, nil, originalDACL, nil); err != nil {
		t.Fatalf("restore original DACL: %v", err)
	}

	after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, descriptorParts)
	if err != nil {
		t.Fatalf("read restored descriptor: %v", err)
	}
	afterControl, _, err := after.Control()
	if err != nil {
		t.Fatalf("read restored descriptor control: %v", err)
	}
	ownerAfter, _, err := after.Owner()
	if err != nil {
		t.Fatalf("read restored owner: %v", err)
	}
	groupAfter, _, err := after.Group()
	if err != nil {
		t.Fatalf("read restored group: %v", err)
	}
	if before.String() != after.String() || beforeControl != afterControl || ownerBefore.String() != ownerAfter.String() || groupBefore.String() != groupAfter.String() {
		t.Fatal("restored owner, group, DACL, or descriptor control flags differ from the captured baseline")
	}
	if saclErr == nil {
		afterSACL, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION)
		if err != nil || beforeSACL.String() != afterSACL.String() {
			t.Fatalf("SACL changed or could not be re-read: %v", err)
		}
	}
}
