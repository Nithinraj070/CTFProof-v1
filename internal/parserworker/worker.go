package parserworker

import (
	"context"
	"errors"
	"io"
	"time"
)

var ErrWorkerUnavailable = errors.New("inspection worker profile is unavailable")

const (
	DiagnosticHandler = "diagnostic"
	DiagnosticVersion = "diagnostic-v1"
	DiagnosticFormat  = "raw"
	MaxProcessingTime = 5 * time.Second
)

type profile struct {
	handler string
	version string
	format  string
	inspect func(context.Context, Request) Response
}

// fixedProfiles is compile-time only. The diagnostic profile deliberately
// reports incomplete inspection; no parser profile is enabled here.
func fixedProfiles() []profile {
	return []profile{{handler: DiagnosticHandler, version: DiagnosticVersion, format: DiagnosticFormat,
		inspect: func(ctx context.Context, req Request) Response {
			if ctx.Err() != nil {
				return incomplete(req, "cancelled", 0)
			}
			// Digest and length binding are checked by Request.Validate. The
			// diagnostic does not inspect content, so it cannot report clean.
			return incomplete(req, "inspection-disabled", req.InputLength)
		}}}
}

// Run reads one bounded request and writes one bounded response. It never logs
// protocol data or raw errors. A syntactically valid request to an unsupported
// profile gets a structured incomplete response; malformed requests fail.
func Run(ctx context.Context, input io.Reader, output io.Writer) error {
	if ctx == nil || input == nil || output == nil {
		return ErrInvalid
	}
	if ctx.Err() != nil {
		return ErrIncomplete
	}
	request, err := ReadRequest(input)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return ErrIncomplete
	}
	var response *Response
	for _, candidate := range fixedProfiles() {
		if request.Handler == candidate.handler && request.HandlerVersion == candidate.version && request.Format == candidate.format {
			result := candidate.inspect(ctx, request)
			response = &result
			break
		}
	}
	if response == nil {
		result := incomplete(request, "unsupported-profile", request.InputLength)
		response = &result
	}
	if err := ctx.Err(); err != nil {
		return ErrIncomplete
	}
	if err := WriteResponseBounded(output, *response, request.Limits.MaxOutputBytes); err != nil {
		return err
	}
	return nil
}

func incomplete(request Request, code string, inputBytes uint64) Response {
	return Response{Protocol: ProtocolVersion, RequestID: request.RequestID, PlanID: request.PlanID,
		SourceID: request.SourceID, Handler: request.Handler, HandlerVersion: request.HandlerVersion,
		InputSHA256: request.InputSHA256, Status: "incomplete", CoverageComplete: false,
		InputBytes: inputBytes, OutputBytes: 0, Items: 0, Findings: []Finding{}, FailureCode: code}
}
