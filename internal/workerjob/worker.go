// Package workerjob runs a trusted executable mode in a bounded Windows job.
package workerjob

import (
	"errors"
	"io"
)

const Env = "CTFPROOF_INTERNAL_WORKER"

var ErrIncomplete = errors.New("trusted worker did not complete")

// Exchange owns the bounded protocol. It may close the input when all
// requests have been sent. Run requires a clean exit and EOF after Exchange.
type Exchange func(input io.WriteCloser, output io.Reader) error
