//go:build windows

package parserworker

import "context"

type windowsLauncher struct{}

func NewLauncher() Launcher { return windowsLauncher{} }

// Launch remains closed until the disposable ACL restoration exercise and
// real AppContainer verification have passed. It performs no profile, ACL,
// process, or system-security mutation and never starts an unrestricted child.
func (windowsLauncher) Launch(ctx context.Context, config LaunchConfig) (LaunchResult, error) {
	var lifecycle Lifecycle
	if ctx == nil || config.Validate() != nil {
		_ = lifecycle.Advance(StateFailed)
		return LaunchResult{State: lifecycle.State()}, ErrInvalidLaunchConfig
	}
	if err := ctx.Err(); err != nil {
		_ = lifecycle.Advance(StateFailed)
		return LaunchResult{State: lifecycle.State()}, ErrIncomplete
	}
	if lifecycle.Advance(StateConfigValidated) != nil || lifecycle.Advance(StateAppContainerUnavailable) != nil {
		return LaunchResult{State: StateFailed}, ErrInvalidLaunchConfig
	}
	return LaunchResult{State: lifecycle.State()}, ErrWorkerUnavailable
}
