package parserworker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func fixture(t *testing.T) (Request, Expected, Response) {
	t.Helper()
	input := []byte("synthetic capture bytes")
	limits := Limits{MaxInputBytes: 1 << 20, MaxOutputBytes: 64 << 10, MaxItems: 100, MaxFindings: 20}
	request, err := NewRequest("request-1", "plan-1", 7, "pcapng", "pcapng-v1", "pcapng", input, limits)
	if err != nil {
		t.Fatal(err)
	}
	expected := Expected{RequestID: request.RequestID, PlanID: request.PlanID, SourceID: request.SourceID,
		Handler: request.Handler, HandlerVersion: request.HandlerVersion, InputLength: request.InputLength,
		InputSHA256: request.InputSHA256, Limits: limits,
		SurfaceLengths: map[string]uint64{"tcp-stream-1": 128}, AllowedRules: map[string]bool{"FLAG-EXACT-DECLARED": true}}
	response := Response{Protocol: ProtocolVersion, RequestID: request.RequestID, PlanID: request.PlanID,
		SourceID: request.SourceID, Handler: request.Handler, HandlerVersion: request.HandlerVersion,
		InputSHA256: request.InputSHA256, Status: "complete", CoverageComplete: true,
		InputBytes: request.InputLength, OutputBytes: 16, Items: 1,
		Findings: []Finding{{RuleID: "FLAG-EXACT-DECLARED", SurfaceID: "tcp-stream-1", Offset: 12, Length: 8,
			OffsetKind: "tcp-stream-bytes", Evidence: "[REDACTED]"}}}
	return request, expected, response
}

func TestRequestRoundTripAndImmutableInput(t *testing.T) {
	input := []byte("synthetic immutable capture")
	request, err := NewRequest("request-a", "plan-a", 1, "pcapng", "pcapng-v1", "pcapng", input,
		Limits{MaxInputBytes: 1024, MaxOutputBytes: 4096, MaxItems: 10, MaxFindings: 10})
	if err != nil {
		t.Fatal(err)
	}
	input[0] = 'X'
	if request.Input[0] == 'X' {
		t.Fatal("request retained caller-owned mutable input")
	}
	mutated := request
	mutated.Input = append([]byte(nil), request.Input...)
	mutated.Input[0] = 'Y'
	var wire bytes.Buffer
	if err := WriteRequest(&wire, mutated); err == nil {
		t.Fatal("mutated captured input passed digest validation")
	}
	if err := WriteRequest(&wire, request); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadRequest(bytes.NewReader(wire.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.SourceID != request.SourceID || !bytes.Equal(decoded.Input, request.Input) || decoded.InputSHA256 != request.InputSHA256 {
		t.Fatal("request round trip changed bound input")
	}
}

func TestResponseValidationRejectsIdentityCoverageAndLocationTampering(t *testing.T) {
	_, expected, base := fixture(t)
	cases := map[string]func(*Response){
		"request id":              func(r *Response) { r.RequestID = "other" },
		"source id":               func(r *Response) { r.SourceID++ },
		"input digest":            func(r *Response) { r.InputSHA256 = string(bytes.Repeat([]byte("0"), 64)) },
		"false clean":             func(r *Response) { r.CoverageComplete = false },
		"incomplete but complete": func(r *Response) { r.Status = "incomplete" },
		"missing input":           func(r *Response) { r.InputBytes-- },
		"unknown surface":         func(r *Response) { r.Findings[0].SurfaceID = "unplanned" },
		"unknown rule":            func(r *Response) { r.Findings[0].RuleID = "UNAPPROVED" },
		"offset overflow":         func(r *Response) { r.Findings[0].Offset = 127; r.Findings[0].Length = 2 },
		"raw evidence":            func(r *Response) { r.Findings[0].Evidence = "synthetic-secret-canary" },
		"unbounded counters":      func(r *Response) { r.Items = expected.Limits.MaxItems + 1 },
		"duplicate finding":       func(r *Response) { r.Findings = append(r.Findings, r.Findings[0]) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			response := cloneResponse(base)
			mutate(&response)
			if ValidateResponse(response, expected) == nil {
				t.Fatal("tampered response accepted")
			}
		})
	}
}

func TestResponseRoundTripAndUnknownFieldRejection(t *testing.T) {
	_, expected, response := fixture(t)
	var wire bytes.Buffer
	if err := WriteResponse(&wire, response); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadResponse(bytes.NewReader(wire.Bytes()), expected)
	if err != nil || len(decoded.Findings) != 1 {
		t.Fatalf("response round trip: findings=%d err=%v", len(decoded.Findings), err)
	}

	payload, err := json.Marshal(map[string]any{"protocol": ProtocolVersion, "request_id": response.RequestID,
		"plan_id": response.PlanID, "source_id": response.SourceID, "handler": response.Handler,
		"handler_version": response.HandlerVersion, "input_sha256": response.InputSHA256,
		"status": "complete", "coverage_complete": true, "input_bytes": response.InputBytes,
		"output_bytes": response.OutputBytes, "items": response.Items, "findings": response.Findings,
		"untrusted_path": "C:/should/not/be/accepted"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadResponse(bytes.NewReader(frame(kindResponse, payload)), expected); err == nil {
		t.Fatal("unknown JSON field accepted")
	}
}

func TestFrameBoundsAndMalformedInput(t *testing.T) {
	_, expected, _ := fixture(t)
	// Declared oversize is rejected from the fixed header without reading a body.
	header := make([]byte, frameHeaderBytes)
	copy(header[:4], "CTFW")
	header[4] = 1
	header[6] = byte(kindResponse)
	put32(header[8:12], uint32(expected.Limits.MaxOutputBytes+1))
	counting := &countingReader{data: header}
	if _, err := ReadResponse(counting, expected); !errors.Is(err, ErrLimit) {
		t.Fatalf("expected ErrLimit, got %v", err)
	}
	if counting.read != frameHeaderBytes {
		t.Fatalf("read body before checking size: %d bytes", counting.read)
	}

	for name, data := range map[string][]byte{
		"truncated header": header[:5],
		"truncated body":   frame(kindResponse, []byte(`{"protocol":"ctfproof.parser-worker/v1"}`))[:frameHeaderBytes+5],
		"wrong magic":      append([]byte("BAD!"), header[4:]...),
		"reserved bits":    func() []byte { b := frame(kindResponse, []byte(`{}`)); b[12] = 1; return b }(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadResponse(bytes.NewReader(data), expected); err == nil {
				t.Fatal("malformed frame accepted")
			}
		})
	}
}

func TestRequestRejectsInvalidBoundsAndDigest(t *testing.T) {
	input := bytes.Repeat([]byte{'A'}, 5)
	digest := sha256.Sum256(input)
	request := Request{Protocol: ProtocolVersion, RequestID: "r", PlanID: "p", SourceID: 1, Handler: "pcapng",
		HandlerVersion: "v1", Format: "pcapng", InputLength: uint64(len(input)), InputSHA256: hex.EncodeToString(digest[:]), Input: input,
		Limits: Limits{MaxInputBytes: 4, MaxOutputBytes: 100, MaxItems: 1, MaxFindings: 1}}
	if request.Validate() == nil {
		t.Fatal("request above input budget accepted")
	}
	request.Limits.MaxInputBytes = 10
	request.InputSHA256 = "00"
	if request.Validate() == nil {
		t.Fatal("incorrect payload digest accepted")
	}
}

func TestResponsePreservesIncompleteDisposition(t *testing.T) {
	_, expected, response := fixture(t)
	response.Status = "incomplete"
	response.CoverageComplete = false
	response.FailureCode = "worker-crash"
	if err := ValidateResponse(response, expected); err != nil {
		t.Fatalf("well-formed incomplete response rejected: %v", err)
	}
	if response.CoverageComplete || response.Status == "complete" {
		t.Fatal("worker failure was promoted to complete coverage")
	}
}

func cloneResponse(in Response) Response {
	out := in
	out.Findings = append([]Finding(nil), in.Findings...)
	return out
}

func frame(kind uint16, payload []byte) []byte {
	out := make([]byte, frameHeaderBytes+len(payload))
	copy(out[:4], "CTFW")
	out[4] = 1
	out[6] = byte(kind)
	put32(out[8:12], uint32(len(payload)))
	copy(out[frameHeaderBytes:], payload)
	return out
}

func put32(dst []byte, value uint32) {
	dst[0] = byte(value)
	dst[1] = byte(value >> 8)
	dst[2] = byte(value >> 16)
	dst[3] = byte(value >> 24)
}

type countingReader struct {
	data []byte
	read int
}

func (r *countingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	r.read += n
	return n, nil
}

func TestFramesRejectDuplicateJSONKeysAndTrailingBytes(t *testing.T) {
	request, expected, response := fixture(t)

	requestPayload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	requestJSON := strings.Replace(string(requestPayload), `"request_id":"request-1"`, `"request_id":"request-1","request_id":"request-1"`, 1)
	if requestJSON == string(requestPayload) {
		t.Fatal("request fixture did not contain the expected key")
	}
	if _, err := ReadRequest(bytes.NewReader(frame(kindRequest, []byte(requestJSON)))); err == nil {
		t.Fatal("duplicate request JSON key accepted")
	}
	if _, err := ReadRequest(bytes.NewReader(append(frame(kindRequest, requestPayload), 0))); err == nil {
		t.Fatal("trailing request byte accepted")
	}

	responsePayload, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	responseJSON := strings.Replace(string(responsePayload), `"status":"complete"`, `"status":"incomplete","status":"complete"`, 1)
	if responseJSON == string(responsePayload) {
		t.Fatal("response fixture did not contain the expected key")
	}
	if _, err := ReadResponse(bytes.NewReader(frame(kindResponse, []byte(responseJSON))), expected); err == nil {
		t.Fatal("duplicate response JSON key accepted")
	}
	if _, err := ReadResponse(bytes.NewReader(append(frame(kindResponse, responsePayload), 0)), expected); err == nil {
		t.Fatal("trailing response byte accepted")
	}
}
