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
	Deadline         time.Duration
}

type LaunchResult struct {
	State LifecycleState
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
		valid = next == StateAppContainerUnavailable || next == StateProcessCreatedSuspended || next == StateFailed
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
		c.Deadline < 100*time.Millisecond || c.Deadline > time.Minute {
		return ErrInvalidLaunchConfig
	}
	return nil
}
