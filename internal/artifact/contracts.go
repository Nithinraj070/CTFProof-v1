package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"math"
	"regexp"
	"strconv"
	"sync/atomic"
)

const (
	PolicySchemaV2                 = "ctfproof.inspection/v2"
	ProtocolV1                     = "ctfproof.artifact-worker/v1"
	RuleSetVersion                 = "ctfproof.detectors/v2-locked"
	MaxSurfaceCount                = 64
	MaxResponseBytes               = 1 << 20
	MaxFindings                    = 1000
	MaxWorkerItems          uint64 = 1000
	MaxProbeBytesForProfile uint64 = 16 << 20
)

var (
	ErrUnsupported = errors.New("artifact profile is unsupported")
	ErrInvalid     = errors.New("artifact request is invalid or incomplete")
	ErrProtocol    = errors.New("artifact worker response is invalid or incomplete")
	ErrBudget      = errors.New("artifact resource budget exceeded")
)

type Disposition uint8

const (
	DispositionNotInspected Disposition = iota
	DispositionIdentifiedOnly
	DispositionMetadataOnly
	DispositionPartial
	DispositionFullyInspected
	DispositionUnsupported
	DispositionFailed
	DispositionExcluded
)

type SurfaceState uint8

const (
	SurfaceNotInspected SurfaceState = iota
	SurfaceMetadataInspected
	SurfaceContentInspected
	SurfacePartiallyInspected
	SurfaceUnsupported
	SurfaceFailed
)

type OffsetKind uint8

const (
	OffsetNone OffsetKind = iota
	OffsetSourceBytes
	OffsetDecodedUTF8Bytes
	OffsetUTF16CodeUnits
	OffsetPacketIndex
	OffsetLogicalText
	OffsetPacketPayloadBytes
	OffsetTCPStreamBytes
)

var safeID = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,127}$`)

type StreamDescriptor struct {
	SourceID       uint32
	ParentID       uint32
	StreamID       uint32
	Format         Format
	HandlerVersion string
	SurfaceID      string
	OffsetKind     OffsetKind
}

func (d StreamDescriptor) validate() error {
	if d.SourceID == 0 || d.StreamID == 0 || !knownFormat(d.Format) || !safeID.MatchString(d.HandlerVersion) ||
		!safeID.MatchString(d.SurfaceID) || (d.OffsetKind != OffsetDecodedUTF8Bytes && d.OffsetKind != OffsetSourceBytes && d.OffsetKind != OffsetPacketPayloadBytes && d.OffsetKind != OffsetTCPStreamBytes) ||
		(d.ParentID != 0 && d.ParentID == d.SourceID) {
		return ErrInvalid
	}
	return nil
}

func knownFormat(format Format) bool {
	switch format {
	case FormatText, FormatRawBytes, FormatZIP, FormatTAR, FormatGZIP, FormatPCAP, FormatPCAPNG, FormatPDF, FormatOOXML, FormatPNG, FormatJPEG, FormatGIF, FormatPE, FormatELF, FormatMachO, FormatEWF:
		return true
	default:
		return false
	}
}

type SurfaceSpec struct {
	ID         string
	StreamID   uint32
	ParentID   uint32
	OffsetKind OffsetKind
	Required   bool
}

type PlanSpec struct {
	SourceID       uint32
	SnapshotDigest [32]byte
	ScopeDigest    [32]byte
	PolicyDigest   [32]byte
	ContentDigest  [32]byte
	ContentBytes   uint64
	Format         Format
	HandlerVersion string
	RuleSet        string
	Surfaces       []SurfaceSpec
}

// WorkPlan is an immutable capability to run a single predeclared surface
// group. It contains no source path or source bytes.
type WorkPlan struct {
	spec          PlanSpec
	maxItems      uint64
	requestDigest [32]byte
}

func (r Registry) NewPlan(spec PlanSpec) (WorkPlan, error) {
	if spec.SourceID == 0 || zeroDigest(spec.SnapshotDigest) || zeroDigest(spec.ScopeDigest) || zeroDigest(spec.PolicyDigest) || zeroDigest(spec.ContentDigest) ||
		spec.ContentBytes == 0 || spec.ContentBytes > MaxProbeBytesForProfile || !safeID.MatchString(spec.HandlerVersion) || spec.RuleSet != RuleSetVersion ||
		len(spec.Surfaces) == 0 || len(spec.Surfaces) > MaxSurfaceCount {
		return WorkPlan{}, ErrInvalid
	}
	var matched *Profile
	for _, profile := range r.profiles {
		if profile.Format == spec.Format && profile.Version == spec.HandlerVersion {
			copy := profile
			matched = &copy
			break
		}
	}
	if matched == nil || !matched.Enabled {
		return WorkPlan{}, ErrUnsupported
	}
	if len(spec.Surfaces) != len(matched.Surfaces) {
		return WorkPlan{}, ErrInvalid
	}
	seen := make(map[string]bool, len(spec.Surfaces))
	for i, surface := range spec.Surfaces {
		if surface.ID != matched.Surfaces[i] || surface.StreamID == 0 || !safeID.MatchString(surface.ID) || seen[surface.ID] || !surface.Required ||
			surface.OffsetKind != OffsetDecodedUTF8Bytes || (surface.ParentID != 0 && surface.ParentID == spec.SourceID) {
			return WorkPlan{}, ErrInvalid
		}
		seen[surface.ID] = true
	}
	streamIDs := make(map[uint32]bool, len(spec.Surfaces))
	for _, surface := range spec.Surfaces {
		if streamIDs[surface.StreamID] {
			return WorkPlan{}, ErrInvalid
		}
		streamIDs[surface.StreamID] = true
	}
	if matched.Limits.MaxInputBytes == 0 || spec.ContentBytes > matched.Limits.MaxInputBytes {
		return WorkPlan{}, ErrBudget
	}
	spec.Surfaces = append([]SurfaceSpec(nil), spec.Surfaces...)
	plan := WorkPlan{spec: spec, maxItems: matched.Limits.MaxEntries}
	plan.requestDigest = planDigest(spec, plan.maxItems)
	return plan, nil
}

func (p WorkPlan) Valid() bool {
	return p.spec.SourceID != 0 && p.maxItems > 0 && p.maxItems <= MaxWorkerItems && !zeroDigest(p.requestDigest) && p.requestDigest == planDigest(p.spec, p.maxItems)
}

func (p WorkPlan) RequestDigest() [32]byte  { return p.requestDigest }
func (p WorkPlan) SourceID() uint32         { return p.spec.SourceID }
func (p WorkPlan) SnapshotDigest() [32]byte { return p.spec.SnapshotDigest }
func (p WorkPlan) ScopeDigest() [32]byte    { return p.spec.ScopeDigest }
func (p WorkPlan) PolicyDigest() [32]byte   { return p.spec.PolicyDigest }
func (p WorkPlan) Format() Format           { return p.spec.Format }
func (p WorkPlan) HandlerVersion() string   { return p.spec.HandlerVersion }
func (p WorkPlan) MaxItems() uint64         { return p.maxItems }
func (p WorkPlan) Surfaces() []SurfaceSpec  { return append([]SurfaceSpec(nil), p.spec.Surfaces...) }

// VerifyPayload binds bounded captured bytes before a parent writes them to a
// worker transport. The expected digest and length are part of the plan digest.
func (p WorkPlan) VerifyPayload(payload []byte) error {
	if !p.Valid() || uint64(len(payload)) != p.spec.ContentBytes || sha256.Sum256(payload) != p.spec.ContentDigest {
		return ErrInvalid
	}
	return nil
}

func planDigest(spec PlanSpec, maxItems uint64) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("CTFProof artifact plan v1\x00"))
	var numeric [4]byte
	binary.LittleEndian.PutUint32(numeric[:], spec.SourceID)
	_, _ = h.Write(numeric[:])
	_, _ = h.Write(spec.SnapshotDigest[:])
	_, _ = h.Write(spec.ScopeDigest[:])
	_, _ = h.Write(spec.PolicyDigest[:])
	_, _ = h.Write(spec.ContentDigest[:])
	var contentLength [8]byte
	binary.LittleEndian.PutUint64(contentLength[:], spec.ContentBytes)
	_, _ = h.Write(contentLength[:])
	binary.LittleEndian.PutUint64(contentLength[:], maxItems)
	_, _ = h.Write(contentLength[:])
	writeString(h, string(spec.Format))
	writeString(h, spec.HandlerVersion)
	writeString(h, spec.RuleSet)
	for _, surface := range spec.Surfaces {
		writeString(h, surface.ID)
		binary.LittleEndian.PutUint32(numeric[:], surface.StreamID)
		_, _ = h.Write(numeric[:])
		binary.LittleEndian.PutUint32(numeric[:], surface.ParentID)
		_, _ = h.Write(numeric[:])
		_, _ = h.Write([]byte{byte(surface.OffsetKind)})
		if surface.Required {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func writeString(h hash.Hash, value string) {
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(value)))
	_, _ = h.Write(size[:])
	_, _ = io.WriteString(h, value)
}

func zeroDigest(value [32]byte) bool { return value == [32]byte{} }

type SurfaceResult struct {
	SurfaceID   string
	State       SurfaceState
	StreamID    uint32
	InputBytes  uint64
	OutputBytes uint64
	Items       uint64
}

type Finding struct {
	RuleID     string
	Severity   string
	SourceID   uint32
	ParentID   uint32
	StreamID   uint32
	SurfaceID  string
	Offset     uint64
	Length     uint32
	OffsetKind OffsetKind
	Evidence   string
}

type workerResult struct {
	RequestDigest       [32]byte
	Protocol            string
	Format              Format
	HandlerVersion      string
	Surfaces            []SurfaceResult
	Findings            []Finding
	ReportedInputBytes  uint64
	ReportedOutputBytes uint64
	ReportedItems       uint64
	Complete            bool
}

type WorkerAllowance struct {
	planDigest  [32]byte
	maxInput    uint64
	maxOutput   uint64
	maxItems    uint64
	maxFindings uint64
	maxResponse uint64
	consumed    *atomic.Bool
}

type wireSurface struct {
	SurfaceID   string       `json:"surface_id"`
	State       SurfaceState `json:"state"`
	StreamID    uint32       `json:"stream_id"`
	InputBytes  uint64       `json:"input_bytes"`
	OutputBytes uint64       `json:"output_bytes"`
	Items       uint64       `json:"items"`
}

type wireFinding struct {
	RuleID     string     `json:"rule_id"`
	Severity   string     `json:"severity"`
	SourceID   uint32     `json:"source_id"`
	ParentID   uint32     `json:"parent_id"`
	StreamID   uint32     `json:"stream_id"`
	SurfaceID  string     `json:"surface_id"`
	Offset     uint64     `json:"offset"`
	Length     uint32     `json:"length"`
	OffsetKind OffsetKind `json:"offset_kind"`
}

type wireResult struct {
	RequestDigest       [32]byte      `json:"request_digest"`
	Protocol            string        `json:"protocol"`
	Format              Format        `json:"format"`
	HandlerVersion      string        `json:"handler_version"`
	Surfaces            []wireSurface `json:"surfaces"`
	Findings            []wireFinding `json:"findings"`
	ReportedInputBytes  uint64        `json:"reported_input_bytes"`
	ReportedOutputBytes uint64        `json:"reported_output_bytes"`
	ReportedItems       uint64        `json:"reported_items"`
	Complete            bool          `json:"complete"`
}

// DecodeWorkerResponse reads one bounded frame, validates its exact EOF, and
// returns only closed codes, redacted findings and numeric source locations.
func decodeWorkerResponse(reader io.Reader, plan WorkPlan, maxResponse uint64) (workerResult, error) {
	if reader == nil || !plan.Valid() {
		return workerResult{}, ErrProtocol
	}
	var length uint32
	if binary.Read(reader, binary.LittleEndian, &length) != nil || length == 0 || uint64(length) > maxResponse || length > MaxResponseBytes {
		return workerResult{}, ErrProtocol
	}
	frame := make([]byte, length)
	if _, err := io.ReadFull(reader, frame); err != nil {
		return workerResult{}, ErrProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	var wire wireResult
	if !validResponseJSON(frame) || decoder.Decode(&wire) != nil {
		return workerResult{}, ErrProtocol
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return workerResult{}, ErrProtocol
	}
	var trailing [1]byte
	if n, err := reader.Read(trailing[:]); n != 0 || err != io.EOF {
		return workerResult{}, ErrProtocol
	}
	result := workerResult{RequestDigest: wire.RequestDigest, Protocol: wire.Protocol, Format: wire.Format, HandlerVersion: wire.HandlerVersion,
		Surfaces: make([]SurfaceResult, len(wire.Surfaces)), Findings: make([]Finding, len(wire.Findings)), ReportedInputBytes: wire.ReportedInputBytes,
		ReportedOutputBytes: wire.ReportedOutputBytes, ReportedItems: wire.ReportedItems, Complete: wire.Complete}
	for i, s := range wire.Surfaces {
		result.Surfaces[i] = SurfaceResult{SurfaceID: s.SurfaceID, State: s.State, StreamID: s.StreamID, InputBytes: s.InputBytes, OutputBytes: s.OutputBytes, Items: s.Items}
	}
	for i, f := range wire.Findings {
		result.Findings[i] = Finding{RuleID: f.RuleID, Severity: f.Severity, SourceID: f.SourceID, ParentID: f.ParentID, StreamID: f.StreamID, SurfaceID: f.SurfaceID, Offset: f.Offset, Length: f.Length, OffsetKind: f.OffsetKind, Evidence: "[REDACTED]"}
	}
	return result, nil
}

func validResponseJSON(frame []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.UseNumber()
	if walkJSON(decoder, "root", 0) != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

func walkJSON(decoder *json.Decoder, kind string, depth int) error {
	if depth > 4 {
		return ErrProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrProtocol
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		if kind != "scalar" || token == nil {
			return ErrProtocol
		}
		return nil
	}
	switch delimiter {
	case '{':
		allowed := responseObjectKeys(kind)
		if len(allowed) == 0 {
			return ErrProtocol
		}
		seen := make(map[string]bool, len(allowed))
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			if keyErr != nil {
				return ErrProtocol
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return ErrProtocol
			}
			permitted := false
			for _, candidate := range allowed {
				if candidate == key {
					permitted = true
					break
				}
			}
			if !permitted {
				return ErrProtocol
			}
			seen[key] = true
			child := "scalar"
			if kind == "root" && key == "request_digest" {
				child = "digest"
			}
			if kind == "root" && key == "surfaces" {
				child = "surfaces"
			}
			if kind == "root" && key == "findings" {
				child = "findings"
			}
			if walkJSON(decoder, child, depth+1) != nil {
				return ErrProtocol
			}
		}
		end, endErr := decoder.Token()
		if endErr != nil || end != json.Delim('}') || len(seen) != len(allowed) {
			return ErrProtocol
		}
	case '[':
		if kind == "digest" {
			count := 0
			for decoder.More() {
				count++
				if count > sha256.Size {
					return ErrProtocol
				}
				token, tokenErr := decoder.Token()
				number, ok := token.(json.Number)
				if tokenErr != nil || !ok {
					return ErrProtocol
				}
				value, parseErr := strconv.ParseUint(string(number), 10, 8)
				if parseErr != nil || value > 255 {
					return ErrProtocol
				}
			}
			end, endErr := decoder.Token()
			if endErr != nil || end != json.Delim(']') || count != sha256.Size {
				return ErrProtocol
			}
			return nil
		}
		child := ""
		limit := MaxSurfaceCount
		if kind == "surfaces" {
			child = "surface"
		}
		if kind == "findings" {
			child = "finding"
			limit = MaxFindings
		}
		if child == "" {
			return ErrProtocol
		}
		count := 0
		for decoder.More() {
			count++
			if count > limit || walkJSON(decoder, child, depth+1) != nil {
				return ErrProtocol
			}
		}
		end, endErr := decoder.Token()
		if endErr != nil || end != json.Delim(']') {
			return ErrProtocol
		}
	default:
		return ErrProtocol
	}
	return nil
}

func responseObjectKeys(kind string) []string {
	switch kind {
	case "root":
		return []string{"request_digest", "protocol", "format", "handler_version", "surfaces", "findings", "reported_input_bytes", "reported_output_bytes", "reported_items", "complete"}
	case "surface":
		return []string{"surface_id", "state", "stream_id", "input_bytes", "output_bytes", "items"}
	case "finding":
		return []string{"rule_id", "severity", "source_id", "parent_id", "stream_id", "surface_id", "offset", "length", "offset_kind"}
	default:
		return nil
	}
}

// ValidateWorkerResponse consumes one parent's prior reservation and rejects
// the whole response if any field fails validation.
func ValidateWorkerResponse(reader io.Reader, plan WorkPlan, payload []byte, allowance WorkerAllowance) (Result, error) {
	result := Result{registryVersion: RegistryVersion, policyVersion: PolicySchemaV2, profile: plan.Format(), handlerVersion: plan.HandlerVersion(), disposition: DispositionPartial}
	if allowance.consumed == nil || allowance.planDigest != plan.requestDigest || !allowance.consumed.CompareAndSwap(false, true) {
		return result, ErrProtocol
	}
	if plan.VerifyPayload(payload) != nil {
		return result, ErrProtocol
	}
	worker, err := decodeWorkerResponse(reader, plan, allowance.maxResponse)
	if err != nil {
		return result, ErrProtocol
	}
	return validateWorkerResult(plan, payload, worker, allowance)
}

func validateWorkerResult(plan WorkPlan, payload []byte, worker workerResult, allowance WorkerAllowance) (Result, error) {
	result := Result{registryVersion: RegistryVersion, policyVersion: PolicySchemaV2, profile: plan.Format(), handlerVersion: plan.HandlerVersion(), disposition: DispositionPartial}
	if !plan.Valid() || plan.VerifyPayload(payload) != nil || worker.RequestDigest != plan.RequestDigest() || worker.Protocol != ProtocolV1 ||
		worker.Format != plan.Format() || worker.HandlerVersion != plan.HandlerVersion() || !worker.Complete || len(worker.Surfaces) != len(plan.spec.Surfaces) || len(worker.Findings) > MaxFindings ||
		worker.ReportedInputBytes != plan.spec.ContentBytes || worker.ReportedInputBytes > allowance.maxInput || worker.ReportedOutputBytes > allowance.maxOutput || worker.ReportedItems > allowance.maxItems || uint64(len(worker.Findings)) > allowance.maxFindings ||
		worker.ReportedInputBytes > math.MaxUint64-worker.ReportedOutputBytes || worker.ReportedInputBytes+worker.ReportedOutputBytes > MaxSourceBytes {
		return result, ErrProtocol
	}
	result.snapshotDigest = plan.SnapshotDigest()
	result.scopeDigest = plan.ScopeDigest()
	result.policyDigest = plan.PolicyDigest()
	result.sourceID = plan.SourceID()
	validatedSurfaces := make([]SurfaceResult, 0, len(plan.spec.Surfaces))
	validatedFindings := make([]Finding, 0, len(worker.Findings))
	var input, output, items uint64
	for index, spec := range plan.spec.Surfaces {
		surface := worker.Surfaces[index]
		if surface.SurfaceID != spec.ID || surface.StreamID != spec.StreamID || surface.State != SurfaceContentInspected || surface.InputBytes > allowance.maxInput ||
			surface.OutputBytes > allowance.maxOutput || surface.Items > allowance.maxItems || input > math.MaxUint64-surface.InputBytes || output > math.MaxUint64-surface.OutputBytes || items > math.MaxUint64-surface.Items {
			return result, ErrProtocol
		}
		input += surface.InputBytes
		output += surface.OutputBytes
		items += surface.Items
		validatedSurfaces = append(validatedSurfaces, surface)
	}
	if input != worker.ReportedInputBytes || output != worker.ReportedOutputBytes || items != worker.ReportedItems || input > allowance.maxInput || output > allowance.maxOutput || items > allowance.maxItems {
		return result, ErrProtocol
	}
	for _, finding := range worker.Findings {
		validSeverity := finding.RuleID == "FLAG-EXACT-DECLARED" && finding.Severity == "BLOCKER" || finding.RuleID == "FLAG-FORMAT-CANDIDATE" && finding.Severity == "WARNING"
		validLocation := finding.SourceID == plan.SourceID() && finding.Length > 0
		validSurface := false
		for index, surface := range plan.spec.Surfaces {
			scanned := worker.Surfaces[index]
			if surface.StreamID == finding.StreamID && surface.ID == finding.SurfaceID && surface.OffsetKind == finding.OffsetKind && surface.ParentID == finding.ParentID &&
				finding.Offset <= scanned.OutputBytes && uint64(finding.Length) <= scanned.OutputBytes-finding.Offset {
				validSurface = true
				break
			}
		}
		if !validSeverity || !validLocation || !validSurface {
			return Result{registryVersion: RegistryVersion, policyVersion: PolicySchemaV2, disposition: DispositionPartial}, ErrProtocol
		}
		finding.Evidence = "[REDACTED]"
		validatedFindings = append(validatedFindings, finding)
	}
	result.surfaces = validatedSurfaces
	result.findings = validatedFindings
	result.inputBytes = input
	result.outputBytes = output
	result.items = items
	result.disposition = DispositionFullyInspected
	result.coverageComplete = true
	result.releaseEligible = false
	result.validated = true
	return result, nil
}

type Result struct {
	registryVersion  string
	policyVersion    string
	snapshotDigest   [32]byte
	scopeDigest      [32]byte
	policyDigest     [32]byte
	sourceID         uint32
	profile          Format
	handlerVersion   string
	disposition      Disposition
	coverageComplete bool
	releaseEligible  bool
	surfaces         []SurfaceResult
	findings         []Finding
	inputBytes       uint64
	outputBytes      uint64
	items            uint64
	validated        bool
}

// Validated is true only for a complete response accepted by the parent-side
// protocol validator. The zero value and external struct literals cannot set
// this private capability bit.
func (r Result) Validated() bool {
	return r.validated && r.coverageComplete && r.disposition == DispositionFullyInspected && r.sourceID != 0 &&
		!zeroDigest(r.snapshotDigest) && !zeroDigest(r.scopeDigest) && !zeroDigest(r.policyDigest)
}
func (r Result) Registry() string { return r.registryVersion }
func (r Result) Policy() string   { return r.policyVersion }
func (r Result) SnapshotDigest() [32]byte {
	if !r.Validated() {
		return [32]byte{}
	}
	return r.snapshotDigest
}
func (r Result) ScopeDigest() [32]byte {
	if !r.Validated() {
		return [32]byte{}
	}
	return r.scopeDigest
}
func (r Result) PolicyDigest() [32]byte {
	if !r.Validated() {
		return [32]byte{}
	}
	return r.policyDigest
}
func (r Result) SourceID() uint32 {
	if !r.Validated() {
		return 0
	}
	return r.sourceID
}
func (r Result) Format() Format  { return r.profile }
func (r Result) Handler() string { return r.handlerVersion }
func (r Result) Disposition() Disposition {
	if !r.Validated() {
		return DispositionPartial
	}
	return r.disposition
}
func (r Result) CoverageComplete() bool          { return r.Validated() }
func (r Result) ReleaseEligible() bool           { return r.Validated() && r.releaseEligible }
func (r Result) SurfaceResults() []SurfaceResult { return append([]SurfaceResult(nil), r.surfaces...) }
func (r Result) Findings() []Finding             { return append([]Finding(nil), r.findings...) }
func (r Result) InputBytes() uint64              { return r.inputBytes }
func (r Result) OutputBytes() uint64             { return r.outputBytes }
func (r Result) Items() uint64                   { return r.items }
func (r Result) String() string                  { return "artifact.Result<validated-redacted>" }
func (r Result) GoString() string                { return r.String() }

func (r Result) MarshalJSON() ([]byte, error) {
	type safeResult struct {
		RegistryVersion  string          `json:"registry_version"`
		PolicyVersion    string          `json:"policy_version"`
		Profile          Format          `json:"profile"`
		HandlerVersion   string          `json:"handler_version"`
		Disposition      Disposition     `json:"disposition"`
		CoverageComplete bool            `json:"coverage_complete"`
		ReleaseEligible  bool            `json:"release_eligible"`
		Surfaces         []SurfaceResult `json:"surfaces"`
		Findings         []Finding       `json:"findings"`
		InputBytes       uint64          `json:"input_bytes"`
		OutputBytes      uint64          `json:"output_bytes"`
		Items            uint64          `json:"items"`
	}
	return json.Marshal(safeResult{r.registryVersion, r.policyVersion, r.profile, r.handlerVersion, r.Disposition(), r.CoverageComplete(), r.ReleaseEligible(), r.SurfaceResults(), r.Findings(), r.inputBytes, r.outputBytes, r.items})
}
