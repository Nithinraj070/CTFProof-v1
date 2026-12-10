package parserworker

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

var ErrInvalidLaunchConfig = errors.New("worker launch configuration is invalid")

const RequiredIsolationProfile = "windows-appcontainer-empty-capabilities-v1"

type LifecycleState uint8

const (
	StateUninitialized LifecycleState = iota
	StateConfigValidated
	StateAppContainerUnavailable
	StateProfileReady
	StateJobConfigured
	StateProcessCreatedSuspended
	StateJobAssigned
	StateTokenVerified
	StateResumed
	StateInputReleased
	StateResponseValidated
	StateExited
	StateFailed
	StateCleanupComplete
)

type LaunchConfig struct {
	WorkerExecutable string
	IsolationProfile string
	Request          Request
	Expected         Expected
	Deadline         time.Duration
}

type LaunchResult struct {
	State                  LifecycleState
	Response               Response
	Verified               IsolationEvidence
	PeakJobMemoryBytes     uint64
	PeakProcessMemoryBytes uint64
}

type IsolationEvidence struct {
	AppContainerIdentity bool
	EmptyCapabilities    bool
	JobMembership        bool
	JobLimits            bool
}

type Lifecycle struct {
	state LifecycleState
}

func (l *Lifecycle) State() LifecycleState {
	if l == nil {
		return StateFailed
	}
	return l.state
}

func (l *Lifecycle) Advance(next LifecycleState) error {
	if l == nil {
		return ErrInvalidLaunchConfig
	}
	valid := false
	switch l.state {
	case StateUninitialized:
		valid = next == StateConfigValidated || next == StateFailed
	case StateConfigValidated:
		valid = next == StateAppContainerUnavailable || next == StateProfileReady || next == StateFailed
	case StateProfileReady:
		valid = next == StateJobConfigured || next == StateFailed
	case StateJobConfigured:
		valid = next == StateProcessCreatedSuspended || next == StateFailed
	case StateProcessCreatedSuspended:
		valid = next == StateJobAssigned || next == StateFailed
	case StateJobAssigned:
		valid = next == StateTokenVerified || next == StateFailed
	case StateTokenVerified:
		valid = next == StateResumed || next == StateFailed
	case StateResumed:
		valid = next == StateInputReleased || next == StateFailed
	case StateInputReleased:
		valid = next == StateResponseValidated || next == StateFailed
	case StateResponseValidated:
		valid = next == StateExited || next == StateFailed
	case StateExited, StateFailed:
		valid = next == StateCleanupComplete
	}
	if !valid {
		return ErrInvalidLaunchConfig
	}
	l.state = next
	return nil
}

type Launcher interface {
	Launch(context.Context, LaunchConfig) (LaunchResult, error)
}

func (c LaunchConfig) Validate() error {
	if c.WorkerExecutable == "" || !filepath.IsAbs(c.WorkerExecutable) ||
		filepath.Base(c.WorkerExecutable) != "ctfproof-parser-worker.exe" ||
		c.IsolationProfile != RequiredIsolationProfile || c.Request.Validate() != nil ||
		validateExpected(c.Expected) != nil || c.Expected.RequestID != c.Request.RequestID || c.Expected.PlanID != c.Request.PlanID ||
		c.Expected.SourceID != c.Request.SourceID || c.Expected.Handler != c.Request.Handler ||
		c.Expected.HandlerVersion != c.Request.HandlerVersion || c.Expected.InputLength != c.Request.InputLength ||
		c.Expected.InputSHA256 != c.Request.InputSHA256 || c.Expected.Limits != c.Request.Limits ||
		c.Deadline < 100*time.Millisecond || c.Deadline > time.Minute {
		return ErrInvalidLaunchConfig
	}
	return nil
}
