//go:build windows

package parserworker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsAppContainerWorkerLaunchVerifiesTokenAndJob(t *testing.T) {
	requireAppContainerProbe(t)
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		t.Skip("Go executable is not available at the active GOROOT")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source location unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	testTemp := t.TempDir()
	workerPath := filepath.Join(testTemp, "ctfproof-parser-worker.exe")
	cachePath := filepath.Join(testTemp, "gocache")
	build := exec.Command(goExe, "build", "-mod=vendor", "-o", workerPath, "./cmd/ctfproof-parser-worker")
	build.Dir = root
	build.Env = []string{
		"SystemRoot=" + os.Getenv("SystemRoot"),
		"PATH=" + os.Getenv("PATH"),
		"TMP=" + testTemp, "TEMP=" + testTemp, "GOCACHE=" + cachePath,
		"GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off",
	}
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("offline trusted worker build failed: %v (%s)", err, string(output))
	}

	manager := newAppContainerProfileManager()
	lease, err := manager.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	profileSID := lease.SID
	profileName := lease.Name
	if err := lease.Release(); err != nil {
		t.Fatal(err)
	}
	managerClosed := false
	t.Cleanup(func() {
		if !managerClosed {
			if err := manager.Close(); err != nil {
				t.Errorf("cleanup app container test profile %q: %v", profileName, err)
			}
		}
	})

	restore, err := temporarilyGrantFileReadExecute(workerPath, profileSID)
	if err != nil {
		t.Fatal(err)
	}
	restored := false
	t.Cleanup(func() {
		if !restored {
			if err := restore(); err != nil {
				t.Errorf("restore synthetic worker executable descriptor: %v", err)
			}
		}
	})

	request := workerRequest(t, DiagnosticHandler, DiagnosticVersion, DiagnosticFormat)
	config := LaunchConfig{
		WorkerExecutable: workerPath,
		IsolationProfile: RequiredIsolationProfile,
		Request:          request,
		Expected:         workerExpected(request),
		Deadline:         10 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	result, err := launchWithProfileManager(ctx, config, manager, false)
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("diagnostic worker should return incomplete coverage: state=%d err=%v", result.State, err)
	}
	if result.State != StateCleanupComplete || result.Response.CoverageComplete || result.Response.FailureCode != "inspection-disabled" {
		t.Fatalf("worker result did not remain incomplete through cleanup: %+v", result)
	}
	if !result.Verified.AppContainerIdentity || !result.Verified.EmptyCapabilities || !result.Verified.JobMembership || !result.Verified.JobLimits {
		t.Fatalf("parent did not verify all required launch controls: %+v", result.Verified)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	restored = true
	if err := manager.Close(); err != nil {
		t.Fatalf("delete and verify test-owned worker profile: %v", err)
	}
	managerClosed = true
}

func temporarilyGrantFileReadExecute(path string, sid *windows.SID) (func() error, error) {
	if sid == nil {
		return nil, ErrInvalidLaunchConfig
	}
	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	before, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, parts)
	if err != nil {
		return nil, err
	}
	control, _, err := before.Control()
	if err != nil {
		return nil, err
	}
	originalDACL, _, err := before.DACL()
	if err != nil && err != windows.ERROR_OBJECT_NOT_FOUND {
		return nil, err
	}
	access := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
	updatedDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{access}, originalDACL)
	if err != nil {
		return nil, err
	}
	updateInformation := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		updateInformation |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		updateInformation |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, updateInformation, nil, nil, updatedDACL, nil); err != nil {
		return nil, err
	}
	var restored bool
	restore := func() error {
		if restored {
			return nil
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, updateInformation, nil, nil, originalDACL, nil); err != nil {
			return err
		}
		after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, parts)
		if err != nil {
			return err
		}
		afterControl, _, err := after.Control()
		if err != nil {
			return err
		}
		if before.String() != after.String() || control != afterControl {
			return errors.New("synthetic worker executable descriptor did not return to its captured baseline")
		}
		restored = true
		return nil
	}
	afterGrant, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, parts)
	if err != nil {
		return nil, errors.Join(err, restore())
	}
	if !strings.Contains(afterGrant.String(), sid.String()) {
		return nil, errors.Join(errors.New("temporary executable DACL did not contain the AppContainer SID"), restore())
	}
	return restore, nil
}
