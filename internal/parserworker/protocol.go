// Package parserworker defines the bounded parent/worker wire contract.
// It deliberately contains no process launcher and grants no isolation claim.
package parserworker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

const (
	ProtocolVersion              = "ctfproof.parser-worker/v1"
	MaxInputBytes         uint64 = 16 << 20
	MaxRequestFrameBytes  uint32 = 23 << 20
	MaxResponseFrameBytes uint32 = 1 << 20
	MaxFindings                  = 1000
	MaxItems              uint64 = 100000
	frameHeaderBytes             = 16
	kindRequest           uint16 = 1
	kindResponse          uint16 = 2
)

var (
	ErrInvalid    = errors.New("parser worker message is invalid")
	ErrLimit      = errors.New("parser worker message exceeds limits")
	ErrIncomplete = errors.New("parser worker response is incomplete")
	idPattern     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
)

type Limits struct {
	MaxInputBytes  uint64 `json:"max_input_bytes"`
	MaxOutputBytes uint64 `json:"max_output_bytes"`
	MaxItems       uint64 `json:"max_items"`
	MaxFindings    uint32 `json:"max_findings"`
}

// Request intentionally has no policy, flag, path, or environment fields.
// Input is captured source content, not a filesystem path or reopened file.
type Request struct {
	Protocol       string `json:"protocol"`
	RequestID      string `json:"request_id"`
	PlanID         string `json:"plan_id"`
	SourceID       uint32 `json:"source_id"`
	Handler        string `json:"handler"`
	HandlerVersion string `json:"handler_version"`
	Format         string `json:"format"`
	InputLength    uint64 `json:"input_length"`
	InputSHA256    string `json:"input_sha256"`
	Input          []byte `json:"input"`
	Limits         Limits `json:"limits"`
}

type Finding struct {
	RuleID     string `json:"rule_id"`
	SurfaceID  string `json:"surface_id"`
	Offset     uint64 `json:"offset"`
	Length     uint32 `json:"length"`
	OffsetKind string `json:"offset_kind"`
	Evidence   string `json:"evidence"`
}

type Response struct {
	Protocol         string    `json:"protocol"`
	RequestID        string    `json:"request_id"`
	PlanID           string    `json:"plan_id"`
	SourceID         uint32    `json:"source_id"`
	Handler          string    `json:"handler"`
	HandlerVersion   string    `json:"handler_version"`
	InputSHA256      string    `json:"input_sha256"`
	Status           string    `json:"status"`
	CoverageComplete bool      `json:"coverage_complete"`
	InputBytes       uint64    `json:"input_bytes"`
	OutputBytes      uint64    `json:"output_bytes"`
	Items            uint64    `json:"items"`
	Findings         []Finding `json:"findings"`
	FailureCode      string    `json:"failure_code,omitempty"`
}

// Expected is parent-owned authorization. SurfaceLengths maps each permitted
// surface to its maximum addressable byte length; worker locations cannot add
// or replace parent source metadata.
type Expected struct {
	RequestID      string
	PlanID         string
	SourceID       uint32
	Handler        string
	HandlerVersion string
	InputLength    uint64
	InputSHA256    string
	Limits         Limits
	SurfaceLengths map[string]uint64
	AllowedRules   map[string]bool
}

func NewRequest(requestID, planID string, sourceID uint32, handler, handlerVersion, format string, input []byte, limits Limits) (Request, error) {
	if !validID(requestID) || !validID(planID) || sourceID == 0 || !validID(handler) || !validID(handlerVersion) || !validID(format) ||
		len(input) == 0 || uint64(len(input)) > MaxInputBytes || !validLimits(limits, uint64(len(input))) {
		return Request{}, ErrInvalid
	}
	digest := sha256.Sum256(input)
	return Request{Protocol: ProtocolVersion, RequestID: requestID, PlanID: planID, SourceID: sourceID, Handler: handler,
		HandlerVersion: handlerVersion, Format: format, InputLength: uint64(len(input)), InputSHA256: hex.EncodeToString(digest[:]),
		Input: append([]byte(nil), input...), Limits: limits}, nil
}

func validLimits(l Limits, input uint64) bool {
	return l.MaxInputBytes > 0 && l.MaxInputBytes <= MaxInputBytes && input <= l.MaxInputBytes &&
		l.MaxOutputBytes > 0 && l.MaxOutputBytes <= uint64(MaxResponseFrameBytes) &&
		l.MaxItems > 0 && l.MaxItems <= MaxItems && l.MaxFindings > 0 && l.MaxFindings <= MaxFindings
}

func validID(value string) bool { return idPattern.MatchString(value) }

func (r Request) Validate() error {
	if r.Protocol != ProtocolVersion || !validID(r.RequestID) || !validID(r.PlanID) || r.SourceID == 0 ||
		!validID(r.Handler) || !validID(r.HandlerVersion) || !validID(r.Format) ||
		len(r.Input) == 0 || uint64(len(r.Input)) != r.InputLength || !validLimits(r.Limits, r.InputLength) {
		return ErrInvalid
	}
	digest := sha256.Sum256(r.Input)
	if r.InputSHA256 != hex.EncodeToString(digest[:]) {
		return ErrInvalid
	}
	return nil
}

func WriteRequest(w io.Writer, request Request) error {
	if w == nil || request.Validate() != nil {
		return ErrInvalid
	}
	return writeFrame(w, kindRequest, request, MaxRequestFrameBytes)
}

func ReadRequest(r io.Reader) (Request, error) {
	var request Request
	if r == nil {
		return request, ErrInvalid
	}
	if err := readFrame(r, kindRequest, MaxRequestFrameBytes, &request); err != nil {
		return Request{}, err
	}
	if err := request.Validate(); err != nil {
		return Request{}, ErrInvalid
	}
	return request, nil
}

func WriteResponse(w io.Writer, response Response) error {
	if w == nil {
		return ErrInvalid
	}
	return writeFrame(w, kindResponse, response, MaxResponseFrameBytes)
}

// WriteResponseBounded enforces the request's parent-issued wire response cap
// before any response bytes are written.
func WriteResponseBounded(w io.Writer, response Response, maxFrameBytes uint64) error {
	if w == nil || maxFrameBytes == 0 || maxFrameBytes > uint64(MaxResponseFrameBytes) {
		return ErrInvalid
	}
	return writeFrame(w, kindResponse, response, uint32(maxFrameBytes))
}

func ReadResponse(r io.Reader, expected Expected) (Response, error) {
	var response Response
	if r == nil || validateExpected(expected) != nil {
		return response, ErrInvalid
	}
	maxFrame := uint32(expected.Limits.MaxOutputBytes)
	if err := readFrame(r, kindResponse, maxFrame, &response); err != nil {
		return Response{}, err
	}
	if err := ValidateResponse(response, expected); err != nil {
		return Response{}, err
	}
	return response, nil
}

// ValidateResponse checks framing claims against parent-owned expectations.
// A valid response is not proof that a worker ran honestly, exited cleanly, or
// had the required OS restrictions; callers must establish those separately.
func ValidateResponse(r Response, e Expected) error {
	if validateExpected(e) != nil || r.Protocol != ProtocolVersion || r.RequestID != e.RequestID || r.PlanID != e.PlanID ||
		r.SourceID != e.SourceID || r.Handler != e.Handler || r.HandlerVersion != e.HandlerVersion || r.InputSHA256 != e.InputSHA256 ||
		(r.Status != "complete" && r.Status != "incomplete") || r.CoverageComplete != (r.Status == "complete") ||
		r.InputBytes > e.InputLength || r.OutputBytes > e.Limits.MaxOutputBytes || r.Items > e.Limits.MaxItems ||
		len(r.Findings) > int(e.Limits.MaxFindings) || (r.Status == "complete" && (r.InputBytes != e.InputLength || r.FailureCode != "")) ||
		(r.Status == "incomplete" && (r.FailureCode == "" || !validID(r.FailureCode))) {
		return ErrIncomplete
	}
	seen := make(map[string]struct{}, len(r.Findings))
	for _, f := range r.Findings {
		limit, allowedSurface := e.SurfaceLengths[f.SurfaceID]
		if !allowedSurface || !e.AllowedRules[f.RuleID] || f.Length == 0 || f.Offset > limit || uint64(f.Length) > limit-f.Offset ||
			!validID(f.RuleID) || !validID(f.SurfaceID) || (f.OffsetKind != "source-bytes" && f.OffsetKind != "packet-payload-bytes" && f.OffsetKind != "tcp-stream-bytes") ||
			f.Evidence != "[REDACTED]" {
			return ErrIncomplete
		}
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%d", f.RuleID, f.SurfaceID, f.OffsetKind, f.Offset, f.Length)
		if _, exists := seen[key]; exists {
			return ErrIncomplete
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateExpected(e Expected) error {
	if !validID(e.RequestID) || !validID(e.PlanID) || e.SourceID == 0 || !validID(e.Handler) || !validID(e.HandlerVersion) ||
		e.InputLength == 0 || e.InputLength > MaxInputBytes || !validLimits(e.Limits, e.InputLength) ||
		e.InputSHA256 == "" || len(e.SurfaceLengths) == 0 || len(e.SurfaceLengths) > 64 || len(e.AllowedRules) == 0 || len(e.AllowedRules) > 1000 {
		return ErrInvalid
	}
	if _, err := hex.DecodeString(e.InputSHA256); err != nil || len(e.InputSHA256) != sha256.Size*2 {
		return ErrInvalid
	}
	for id, length := range e.SurfaceLengths {
		if !validID(id) || length == 0 || length > MaxInputBytes {
			return ErrInvalid
		}
	}
	for id, allowed := range e.AllowedRules {
		if !validID(id) || !allowed {
			return ErrInvalid
		}
	}
	return nil
}

func writeFrame(w io.Writer, kind uint16, value any, max uint32) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return ErrInvalid
	}
	if len(payload) == 0 || uint64(len(payload)) > uint64(max) {
		return ErrLimit
	}
	header := make([]byte, frameHeaderBytes)
	copy(header[:4], "CTFW")
	binary.LittleEndian.PutUint16(header[4:6], 1)
	binary.LittleEndian.PutUint16(header[6:8], kind)
	binary.LittleEndian.PutUint32(header[8:12], uint32(len(payload)))
	if err := writeAll(w, header); err != nil {
		return err
	}
	return writeAll(w, payload)
}

func readFrame(r io.Reader, kind uint16, max uint32, destination any) error {
	var header [frameHeaderBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return ErrIncomplete
	}
	if string(header[:4]) != "CTFW" || binary.LittleEndian.Uint16(header[4:6]) != 1 || binary.LittleEndian.Uint16(header[6:8]) != kind ||
		binary.LittleEndian.Uint32(header[12:16]) != 0 {
		return ErrInvalid
	}
	length := binary.LittleEndian.Uint32(header[8:12])
	if length == 0 || length > max {
		return ErrLimit
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(r, payload); err != nil {
		return ErrIncomplete
	}
	if err := validateUniqueJSON(payload); err != nil {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return ErrInvalid
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return ErrInvalid
	}
	var trailing [1]byte
	if n, err := io.ReadFull(r, trailing[:]); n != 0 || err != io.EOF {
		return ErrInvalid
	}
	return nil
}

func validateUniqueJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var readValue func(uint8) error
	readValue = func(depth uint8) error {
		if depth > 16 {
			return ErrInvalid
		}
		token, err := decoder.Token()
		if err != nil {
			return ErrInvalid
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return ErrInvalid
				}
				key, ok := keyToken.(string)
				if !ok {
					return ErrInvalid
				}
				if _, exists := seen[key]; exists {
					return ErrInvalid
				}
				seen[key] = struct{}{}
				if err := readValue(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return ErrInvalid
			}
		case '[':
			for decoder.More() {
				if err := readValue(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
		return nil
	}
	if err := readValue(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return fmt.Errorf("%w", ErrInvalid)
		}
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
