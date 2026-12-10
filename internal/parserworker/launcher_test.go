package parserworker

import (
	"errors"
	"testing"
	"time"
)

func TestLaunchConfigRequiresTrustedExecutableShapeAndFixedIsolation(t *testing.T) {
	request := workerRequest(t, DiagnosticHandler, DiagnosticVersion, DiagnosticFormat)
	valid := LaunchConfig{WorkerExecutable: `C:\Program Files\CTFProof\ctfproof-parser-worker.exe`,
		IsolationProfile: RequiredIsolationProfile, Request: request, Expected: workerExpected(request), Deadline: 5 * time.Second}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for name, mutate := range map[string]func(*LaunchConfig){
		"relative executable": func(c *LaunchConfig) { c.WorkerExecutable = `ctfproof-parser-worker.exe` },
		"wrong executable":    func(c *LaunchConfig) { c.WorkerExecutable = `C:\Temp\untrusted.exe` },
		"wrong isolation":     func(c *LaunchConfig) { c.IsolationProfile = "unrestricted" },
		"no deadline":         func(c *LaunchConfig) { c.Deadline = 0 },
		"too long deadline":   func(c *LaunchConfig) { c.Deadline = time.Hour },
	} {
		t.Run(name, func(t *testing.T) {
			config := valid
			mutate(&config)
			if err := config.Validate(); !errors.Is(err, ErrInvalidLaunchConfig) {
				t.Fatalf("expected invalid config, got %v", err)
			}
		})
	}
}

func TestLifecycleRejectsSkippingVerificationStages(t *testing.T) {
	var lifecycle Lifecycle
	if err := lifecycle.Advance(StateConfigValidated); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Advance(StateProfileReady); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Advance(StateJobConfigured); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Advance(StateProcessCreatedSuspended); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Advance(StateResumed); !errors.Is(err, ErrInvalidLaunchConfig) {
		t.Fatalf("process resumed before Job Object/token verification: %v", err)
	}
	if lifecycle.State() != StateProcessCreatedSuspended {
		t.Fatal("invalid transition changed lifecycle state")
	}
}
