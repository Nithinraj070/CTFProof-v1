//go:build windows

package parserworker

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type windowsLauncher struct{}

func NewLauncher() Launcher { return windowsLauncher{} }

func (windowsLauncher) Launch(ctx context.Context, config LaunchConfig) (LaunchResult, error) {
	return launchWithProfileManager(ctx, config, newAppContainerProfileManager(), true)
}

func launchWithProfileManager(ctx context.Context, config LaunchConfig, manager *appContainerProfileManager, closeManager bool) (result LaunchResult, launchErr error) {
	var lifecycle Lifecycle
	var lease *appContainerProfileLease
	defer func() {
		if lease != nil {
			if err := lease.Release(); err != nil {
				launchErr = errors.Join(launchErr, fmt.Errorf("release AppContainer profile lease: %w", err))
			}
		}
		if manager != nil && closeManager {
			if err := manager.Close(); err != nil {
				launchErr = errors.Join(launchErr, fmt.Errorf("clean up owned AppContainer profile: %w", err))
			}
		}
		if lifecycle.State() != StateFailed && lifecycle.State() != StateExited {
			if err := lifecycle.Advance(StateFailed); err != nil {
				launchErr = errors.Join(launchErr, fmt.Errorf("record failed worker lifecycle: %w", err))
			}
		}
		if lifecycle.State() == StateFailed || lifecycle.State() == StateExited {
			if err := lifecycle.Advance(StateCleanupComplete); err != nil {
				launchErr = errors.Join(launchErr, fmt.Errorf("record worker cleanup completion: %w", err))
			}
		}
		result.State = lifecycle.State()
	}()

	if ctx == nil || config.Validate() != nil {
		return result, ErrInvalidLaunchConfig
	}
	if err := ctx.Err(); err != nil {
		return result, ErrIncomplete
	}
	if err := lifecycle.Advance(StateConfigValidated); err != nil {
		return result, err
	}
	lease, launchErr = manager.Acquire()
	if launchErr != nil {
		return result, launchErr
	}
	if err := lifecycle.Advance(StateProfileReady); err != nil {
		return result, err
	}
	deadline := time.Now().Add(config.Deadline)
	launchCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	result, launchErr = runAppContainerRequest(launchCtx, config, lease, &lifecycle)
	if launchErr != nil {
		return result, launchErr
	}
	if result.Response.Status != "complete" || !result.Response.CoverageComplete {
		return result, ErrIncomplete
	}
	return result, nil
}
