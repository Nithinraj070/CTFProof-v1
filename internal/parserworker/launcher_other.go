//go:build !windows

package parserworker

import "context"

type unavailableLauncher struct{}

func NewLauncher() Launcher { return unavailableLauncher{} }

func (unavailableLauncher) Launch(ctx context.Context, config LaunchConfig) (LaunchResult, error) {
	var lifecycle Lifecycle
	if ctx == nil || config.Validate() != nil {
		_ = lifecycle.Advance(StateFailed)
		return LaunchResult{State: lifecycle.State()}, ErrInvalidLaunchConfig
	}
	if lifecycle.Advance(StateConfigValidated) != nil || lifecycle.Advance(StateAppContainerUnavailable) != nil {
		return LaunchResult{State: StateFailed}, ErrInvalidLaunchConfig
	}
	return LaunchResult{State: lifecycle.State()}, ErrWorkerUnavailable
}
