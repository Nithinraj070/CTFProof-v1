package parserworker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

func TestRunDiagnosticProfileNeverClaimsInspectionCoverage(t *testing.T) {
	request := workerRequest(t, DiagnosticHandler, DiagnosticVersion, DiagnosticFormat)
	var input, output bytes.Buffer
	if err := WriteRequest(&input, request); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), &input, &output); err != nil {
		t.Fatal(err)
	}
	response, err := ReadResponse(&output, workerExpected(request))
	if err != nil {
		t.Fatal(err)
	}
	if response.Status != "incomplete" || response.CoverageComplete || response.FailureCode != "inspection-disabled" {
		t.Fatalf("diagnostic profile reported a clean scan: %+v", response)
	}
}

func TestRunUnsupportedProfileIsStructuredAndIncomplete(t *testing.T) {
	request := workerRequest(t, "pcapng", "pcapng-v1", "pcapng")
	var input, output bytes.Buffer
	if err := WriteRequest(&input, request); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), &input, &output); err != nil {
		t.Fatal(err)
	}
	response, err := ReadResponse(&output, workerExpected(request))
	if err != nil {
		t.Fatal(err)
	}
	if response.Status != "incomplete" || response.CoverageComplete || response.FailureCode != "unsupported-profile" {
		t.Fatalf("unsupported profile did not fail closed: %+v", response)
	}
}

func TestRunRejectsMalformedAndOversizedRequests(t *testing.T) {
	t.Run("malformed JSON", func(t *testing.T) {
		data := frame(kindRequest, []byte(`{"protocol":"ctfproof.parser-worker/v1","input":"bad"`))
		var output bytes.Buffer
		if err := Run(context.Background(), bytes.NewReader(data), &output); err == nil {
			t.Fatal("malformed request accepted")
		}
		if output.Len() != 0 {
			t.Fatal("malformed request received a response")
		}
	})
	t.Run("oversized frame", func(t *testing.T) {
		header := make([]byte, frameHeaderBytes)
		copy(header[:4], "CTFW")
		header[4] = 1
		header[6] = byte(kindRequest)
		put32(header[8:12], MaxRequestFrameBytes+1)
		reader := &countingReader{data: header}
		var output bytes.Buffer
		if err := Run(context.Background(), reader, &output); !errors.Is(err, ErrLimit) {
			t.Fatalf("expected size failure, got %v", err)
		}
		if reader.read != frameHeaderBytes || output.Len() != 0 {
			t.Fatal("oversize request read body or emitted output")
		}
	})
}

func TestRunCancellationAndOutputFailure(t *testing.T) {
	request := workerRequest(t, DiagnosticHandler, DiagnosticVersion, DiagnosticFormat)
	var wire bytes.Buffer
	if err := WriteRequest(&wire, request); err != nil {
		t.Fatal(err)
	}

	t.Run("already cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var output bytes.Buffer
		if err := Run(ctx, bytes.NewReader(wire.Bytes()), &output); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("expected cancellation, got %v", err)
		}
		if output.Len() != 0 {
			t.Fatal("cancelled worker emitted response")
		}
	})

	t.Run("cancellation after bounded read", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		reader := cancelAfterRead{Reader: bytes.NewReader(wire.Bytes()), cancel: cancel}
		var output bytes.Buffer
		if err := Run(ctx, reader, &output); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("expected cancellation, got %v", err)
		}
		if output.Len() != 0 {
			t.Fatal("cancelled worker emitted response")
		}
	})

	t.Run("output failure", func(t *testing.T) {
		writer := failWriter{}
		if err := Run(context.Background(), bytes.NewReader(wire.Bytes()), writer); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("expected bounded transport error, got %v", err)
		}
	})
}

func TestRunOutputIsBounded(t *testing.T) {
	request := workerRequest(t, "pcapng", "pcapng-v1", "pcapng")
	var input bytes.Buffer
	if err := WriteRequest(&input, request); err != nil {
		t.Fatal(err)
	}
	writer := &cappedWriter{remaining: 24}
	err := Run(context.Background(), &input, writer)
	if err == nil || writer.written > 24 {
		t.Fatalf("output cap not enforced: err=%v bytes=%d", err, writer.written)
	}
}

func TestRunRejectsResponseLargerThanParentIssuedWireBudget(t *testing.T) {
	request, err := NewRequest("small-output", "small-output-plan", 1, DiagnosticHandler, DiagnosticVersion, DiagnosticFormat,
		[]byte("synthetic"), Limits{MaxInputBytes: 64, MaxOutputBytes: 1, MaxItems: 1, MaxFindings: 1})
	if err != nil {
		t.Fatal(err)
	}
	var input, output bytes.Buffer
	if err := WriteRequest(&input, request); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), &input, &output); !errors.Is(err, ErrLimit) {
		t.Fatalf("expected output budget error, got %v", err)
	}
	if output.Len() != 0 {
		t.Fatal("worker emitted a partial response beyond the parent-issued budget")
	}
}

func workerRequest(t *testing.T, handler, version, format string) Request {
	t.Helper()
	request, err := NewRequest("worker-request", "worker-plan", 1, handler, version, format, []byte("synthetic-only"),
		Limits{MaxInputBytes: 1024, MaxOutputBytes: 4096, MaxItems: 10, MaxFindings: 10})
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func workerExpected(request Request) Expected {
	return Expected{RequestID: request.RequestID, PlanID: request.PlanID, SourceID: request.SourceID, Handler: request.Handler,
		HandlerVersion: request.HandlerVersion, InputLength: request.InputLength, InputSHA256: request.InputSHA256,
		Limits: request.Limits, SurfaceLengths: map[string]uint64{"placeholder-surface": 128},
		AllowedRules: map[string]bool{"FLAG-EXACT-DECLARED": true}}
}

type cancelAfterRead struct {
	io.Reader
	cancel context.CancelFunc
}

func (r cancelAfterRead) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == nil {
		r.cancel()
	}
	return n, err
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type cappedWriter struct{ remaining, written int }

func (w *cappedWriter) Write(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, nil
	}
	n := len(p)
	if n > w.remaining {
		n = w.remaining
	}
	w.remaining -= n
	w.written += n
	return n, nil
}
