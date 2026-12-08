//go:build !windows

package workerjob

import "context"

func Run(context.Context, string, string, Exchange) error { return ErrIncomplete }
