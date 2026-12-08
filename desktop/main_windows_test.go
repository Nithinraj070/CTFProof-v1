//go:build windows && !server

package main

import (
	"bytes"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/exposure"
)

func TestWorkerDispatchRejectsMalformedInput(t *testing.T) {
	const canary = "CTF{SYNTHETIC_INVALID_WORKER_FRAME}"
	for _, mode := range []string{"manifest-v1", "archive-v1", exposure.WorkerMode} {
		t.Run(mode, func(t *testing.T) {
			var out bytes.Buffer
			code, handled := runWorker(mode, strings.NewReader(canary), &out)
			if !handled {
				t.Fatal("worker mode was not dispatched")
			}
			if mode == "manifest-v1" {
				// Manifest rejects framed requests with a fixed status byte.
				frame := out.Bytes()
				if code != 0 || len(frame) != 16 || string(frame[:4]) != "CTFM" || frame[6] != 1 {
					t.Fatal("manifest did not return its rejection frame")
				}
			} else if code == 0 {
				t.Fatal("malformed worker input was not rejected")
			}
			if bytes.Contains(out.Bytes(), []byte(canary)) {
				t.Fatal("malformed worker input appeared in the worker response")
			}
		})
	}
	if _, handled := runWorker("", strings.NewReader(""), &bytes.Buffer{}); handled {
		t.Fatal("normal GUI startup was dispatched as a worker")
	}
}
