//go:build !windows

package archive

import (
	"context"
	"io"
	"time"
)

func inspectInWorker(context.Context, []byte, Allowance) (Stats, FailureCode, time.Duration) {
	return Stats{}, FailureWorkerUnavailable, 0
}

func WorkerMain(io.Reader, io.Writer) int { return 2 }

func inspectContentInWorker(context.Context, []byte, Allowance, ContentRequest, []zipMember, uint64) (Stats, FailureCode, time.Duration, ContentResult) {
	return Stats{}, FailureWorkerUnavailable, 0, ContentResult{}
}
