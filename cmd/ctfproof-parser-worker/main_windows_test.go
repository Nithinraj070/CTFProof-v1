//go:build windows

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"ctfproof.local/ctfproof/internal/parserworker"
)

func TestWorkerExecutableProtocolRoundTrip(t *testing.T) {
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		t.Skip("Go executable is not available at the active GOROOT")
	}
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source path unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "..", ".."))
	exe := filepath.Join(t.TempDir(), "ctfproof-parser-worker.exe")
	build := exec.Command(goExe, "build", "-mod=vendor", "-o", exe, "./cmd/ctfproof-parser-worker")
	build.Dir = root
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("offline worker build failed: %v (%s)", err, string(output))
	}

	request, err := parserworker.NewRequest("process-request", "process-plan", 1,
		parserworker.DiagnosticHandler, parserworker.DiagnosticVersion, parserworker.DiagnosticFormat,
		[]byte("synthetic diagnostic bytes"), parserworker.Limits{MaxInputBytes: 1024, MaxOutputBytes: 4096, MaxItems: 4, MaxFindings: 4})
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := parserworker.WriteRequest(&wire, request); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe)
	child.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	child.Dir = os.Getenv("SystemRoot")
	child.Stdin = bytes.NewReader(wire.Bytes())
	var stdout, stderr boundedBuffer
	stdout.max, stderr.max = int(parserworker.MaxResponseFrameBytes)+16, 4096
	child.Stdout, child.Stderr = &stdout, &stderr
	if err := child.Run(); err != nil {
		t.Fatalf("worker process failed: %v; stderr bytes=%d", err, stderr.Len())
	}
	if stderr.Len() != 0 {
		t.Fatalf("worker wrote diagnostics to stderr (%d bytes)", stderr.Len())
	}
	response, err := parserworker.ReadResponse(bytes.NewReader(stdout.Bytes()), parserworker.Expected{
		RequestID: request.RequestID, PlanID: request.PlanID, SourceID: request.SourceID, Handler: request.Handler,
		HandlerVersion: request.HandlerVersion, InputLength: request.InputLength, InputSHA256: request.InputSHA256,
		Limits: request.Limits, SurfaceLengths: map[string]uint64{"placeholder": 32}, AllowedRules: map[string]bool{"FLAG-EXACT-DECLARED": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if response.CoverageComplete || response.FailureCode != "inspection-disabled" {
		t.Fatalf("worker diagnostic reported clean coverage: %+v", response)
	}

	malformed := exec.Command(exe)
	malformed.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	malformed.Dir = os.Getenv("SystemRoot")
	malformed.Stdin = bytes.NewReader([]byte("not a worker frame"))
	var malformedOut, malformedErr boundedBuffer
	malformedOut.max, malformedErr.max = 4096, 4096
	malformed.Stdout, malformed.Stderr = &malformedOut, &malformedErr
	if err := malformed.Run(); err == nil || malformed.ProcessState.ExitCode() != 1 {
		t.Fatalf("malformed worker request did not fail closed with exit 1: %v", err)
	}
	if malformedOut.Len() != 0 || malformedErr.Len() != 0 {
		t.Fatal("malformed request caused worker output or raw diagnostic leakage")
	}

	// A parent deadline can terminate a worker blocked on a synthetic, partial
	// IPC frame. This tests process cancellation only; it does not prove a Job
	// Object or AppContainer restriction.
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readPipe.Close()
	defer writePipe.Close()
	blockedCtx, stop := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer stop()
	blocked := exec.CommandContext(blockedCtx, exe)
	blocked.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	blocked.Dir = os.Getenv("SystemRoot")
	blocked.Stdin = readPipe
	var blockedOut, blockedErr boundedBuffer
	blockedOut.max, blockedErr.max = int(parserworker.MaxResponseFrameBytes)+16, 4096
	blocked.Stdout, blocked.Stderr = &blockedOut, &blockedErr
	_ = writePipe // Keep the pipe open without sending an IPC header.
	if err := blocked.Run(); err == nil || blockedCtx.Err() != context.DeadlineExceeded {
		t.Fatalf("deadline did not terminate blocked worker: run=%v context=%v", err, blockedCtx.Err())
	}
}

type boundedBuffer struct {
	bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.max-b.Len() {
		return 0, os.ErrInvalid
	}
	return b.Buffer.Write(p)
}
