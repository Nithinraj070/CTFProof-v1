//go:build !windows

package manifest

import (
	"context"
	"io"
)

func runWorker(context.Context, []byte) (Result, error) { return Result{}, ErrIncomplete }
func WorkerMain(io.Reader, io.Writer) int               { return 2 }
