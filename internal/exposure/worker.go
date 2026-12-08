package exposure

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"path"
	"sort"
	"strings"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/snapshot"
	"ctfproof.local/ctfproof/internal/workerjob"
)

const WorkerMode = "exposure-v1"

const workerTestName = "TestCTFProofTrustedExposureWorkerProcess"

var wireOrder = binary.LittleEndian

type scopeRequest struct {
	Snapshot [32]byte
	Bytes    uint32
	Count    uint32
}

type sourceRequest struct {
	Size     uint32
	PathSize uint16
}

type scopeResponse struct {
	Magic      [4]byte
	Policy     [32]byte
	Scope      [32]byte
	Declared   uint8
	Exceptions uint16
}

type exceptionResponse struct {
	Source SourceID
	Rule   ruleCode
}

type sourceResponse struct {
	Redaction   uint32
	Disposition SourceDisposition
}

type scanResponse struct {
	ID     SourceID
	Count  uint16
	Status textStatus
}

type RootStatus uint8

const (
	RootScanned RootStatus = iota + 1
	RootExcluded
	RootUnsupported
	RootFailed
	RootIncomplete
	RootArchivePending
)

type RootSource struct {
	Status   RootStatus
	Location string // already redacted and parent-resolved
}

type RootScan struct {
	binding    BoundPolicy
	sources    []RootSource // snapshot order
	findings   []report.ExposureFinding
	exceptions []boundAcknowledgement
	textBytes  uint64
}

type boundAcknowledgement struct {
	source SourceID
	report.ExceptionAcknowledgement
}

func (r RootScan) Verify(snap snapshot.Snapshot) bool {
	return uint64(len(r.sources)) == snap.FileCount() && r.binding.Verify(snap)
}

// PlayerSourceIDs returns the parent-assigned snapshot IDs included in the
// exact player-facing scope. The caller must present the same verified
// snapshot; raw policy paths never come from the worker.
func (r RootScan) PlayerSourceIDs(snap snapshot.Snapshot) ([]uint32, error) {
	if !r.Verify(snap) {
		return nil, ErrInvalidPolicy
	}
	ids := r.binding.PlayerSourceIDs()
	if len(ids) == 0 {
		return nil, ErrInvalidPolicy
	}
	out := make([]uint32, len(ids))
	for i, id := range ids {
		if id == 0 || uint64(id) > uint64(len(r.sources)) || i > 0 && id <= ids[i-1] {
			return nil, ErrInvalidPolicy
		}
		out[i] = uint32(id)
	}
	return out, nil
}

func (r RootScan) Sources() []RootSource { return append([]RootSource(nil), r.sources...) }
func (r RootScan) Findings() []report.ExposureFinding {
	return append([]report.ExposureFinding(nil), r.findings...)
}
func (r RootScan) TextBytes() uint64 { return r.textBytes }
func (r RootScan) Exceptions() []report.ExceptionAcknowledgement {
	out := make([]report.ExceptionAcknowledgement, len(r.exceptions))
	for i, ack := range r.exceptions {
		out[i] = ack.ExceptionAcknowledgement
	}
	return out
}

// MarkArchiveAcknowledgements reconciles validated member findings by the
// exact containing snapshot file. Display locations can collide after masking
// and are never used as the identity of an exception target.
func (r RootScan) MarkArchiveAcknowledgements(source SourceID, members []MemberScan, out []report.ExceptionAcknowledgement) {
	if len(out) == 0 || len(out) != len(r.exceptions) {
		return
	}
	_, disposition, ok := r.binding.ResolveSourceID(source)
	if !ok || disposition != SourcePlayerFacing || r.sources[source-1].Status != RootArchivePending {
		return
	}
	found := make(map[string]bool, len(requiredRuleIDs))
	for _, member := range members {
		for _, finding := range member.Findings {
			found[finding.RuleID] = true
		}
	}
	for i, ack := range r.exceptions {
		if ack.source == source && found[ack.RuleID] {
			out[i].Used = true
		}
	}
}

func (r RootScan) PolicyDigest() ([32]byte, error) { return r.binding.PolicyDigest() }
func (r RootScan) ScopeDigest() ([32]byte, error)  { return r.binding.ScopeDigest() }
func (r RootScan) HasDeclaredFlags() bool          { return r.binding.HasDeclaredFlags() }
func (r RootScan) DeclaredFlagsCount() uint64 {
	if !r.binding.validDigests() {
		return 0
	}
	return uint64(len(r.binding.policy.declaredFlags))
}
func (r RootScan) RuleSetVersion() string {
	if !r.binding.validDigests() {
		return ""
	}
	return PolicyRuleSetV1
}

// InspectRootText sends only verified snapshot bytes to the isolated parser
// and scanner. It accepts results only after the whole exchange and clean exit.
func InspectRootText(ctx context.Context, snap snapshot.Snapshot, ownerPolicy []byte) (RootScan, error) {
	return inspectRootText(ctx, snap, ownerPolicy, WorkerMode)
}

func inspectRootText(ctx context.Context, snap snapshot.Snapshot, ownerPolicy []byte, workerMode string) (RootScan, error) {
	entries, err := snap.Entries()
	if err != nil || len(entries) == 0 || len(entries) > limits.MaxFiles || len(ownerPolicy) == 0 || len(ownerPolicy) > limits.MaxManifestBytes {
		return RootScan{}, ErrInvalidPolicy
	}
	for _, entry := range entries {
		if !validCanonicalPath(entry.Name()) || entry.Size() > limits.MaxFileBytes {
			return RootScan{}, ErrInvalidPolicy
		}
	}
	var result RootScan
	err = workerjob.Run(ctx, workerMode, workerTestName, func(input io.WriteCloser, output io.Reader) error {
		var err error
		result, err = exchangeRootText(input, output, snap.Digest(), entries, ownerPolicy)
		return err
	})
	if err != nil || !result.Verify(snap) {
		return RootScan{}, ErrInvalidPolicy
	}
	return result, nil
}

func exchangeRootText(input io.WriteCloser, output io.Reader, digest [32]byte, entries []snapshot.Entry, policy []byte) (RootScan, error) {
	trustedPolicy, err := ParsePolicy(policy)
	if err != nil {
		return RootScan{}, ErrInvalidPolicy
	}
	names := make([]string, len(entries))
	for i := range entries {
		names[i] = entries[i].Name()
	}
	trustedSources, err := trustedPolicy.bindSourceNames(names)
	if err != nil {
		return RootScan{}, ErrInvalidPolicy
	}
	policyDigest := trustedPolicy.digest
	scopeDigest := scopeDigest(policyDigest, digest)

	out := bufio.NewWriter(input)
	in := bufio.NewReader(output)
	request := scopeRequest{Snapshot: digest, Bytes: uint32(len(policy)), Count: uint32(len(entries))}
	if binary.Write(out, wireOrder, request) != nil || writeBytes(out, policy) != nil {
		return RootScan{}, ErrInvalidPolicy
	}
	for _, entry := range entries {
		name := entry.Name()
		row := sourceRequest{Size: uint32(entry.Size()), PathSize: uint16(len(name))}
		if binary.Write(out, wireOrder, row) != nil || writeBytes(out, []byte(name)) != nil {
			return RootScan{}, ErrInvalidPolicy
		}
	}
	if out.Flush() != nil {
		return RootScan{}, ErrInvalidPolicy
	}
	var response scopeResponse
	if binary.Read(in, wireOrder, &response) != nil || response.Magic != [4]byte{'C', 'T', 'F', 'E'} ||
		response.Declared > 1 || (response.Declared == 1) != (len(trustedPolicy.declaredFlags) != 0) ||
		response.Exceptions != uint16(len(trustedPolicy.exceptions)) ||
		response.Policy != policyDigest || response.Scope != scopeDigest {
		return RootScan{}, ErrInvalidPolicy
	}
	result := RootScan{
		binding: BoundPolicy{policy: clonePolicy(trustedPolicy), snapshotDigest: digest, policyDigest: policyDigest,
			scopeDigest: scopeDigest, declared: len(trustedPolicy.declaredFlags) != 0, valid: true,
			sources: trustedSources},
		sources: make([]RootSource, len(entries)),
	}
	expectedAcknowledgements := make(map[exceptionResponse]struct{}, len(trustedPolicy.exceptions))
	sourceIDs := make(map[string]SourceID, len(trustedSources))
	for i, source := range trustedSources {
		sourceIDs[source.path] = SourceID(i + 1)
	}
	for _, exception := range trustedPolicy.exceptions {
		source, ok := sourceIDs[exception.path]
		if !ok {
			return RootScan{}, ErrInvalidPolicy
		}
		var rule ruleCode
		for i, ruleID := range requiredRuleIDs {
			if exception.rule == ruleID {
				rule = ruleCode(i + 1)
				break
			}
		}
		if rule == 0 {
			return RootScan{}, ErrInvalidPolicy
		}
		expectedAcknowledgements[exceptionResponse{Source: source, Rule: rule}] = struct{}{}
	}
	if len(expectedAcknowledgements) != len(trustedPolicy.exceptions) {
		return RootScan{}, ErrInvalidPolicy
	}
	var players int
	used := make([]uint16, len(entries))
	for i := range entries {
		var row sourceResponse
		if binary.Read(in, wireOrder, &row) != nil || (row.Disposition != SourcePlayerFacing && row.Disposition != SourceAuthorOnly) {
			return RootScan{}, ErrInvalidPolicy
		}
		if row.Disposition == SourcePlayerFacing {
			players++
		}
		name, disposition, ok := result.binding.ResolveSourceID(SourceID(i + 1))
		if !ok || disposition != trustedSources[i].disposition || row.Disposition != disposition ||
			row.Redaction>>uint(strings.Count(name, "/")+1) != 0 {
			return RootScan{}, ErrInvalidPolicy
		}
		// Path policy, declared flags, configured formats, exception reasons,
		// and credential patterns are all evaluated independently by the
		// trusted parent. A worker bitmap mismatch fails closed; only this
		// parent-derived mask can be used in report locations.
		expectedRedaction := pathRedactions(name, trustedPolicy)
		if row.Redaction != expectedRedaction {
			return RootScan{}, ErrInvalidPolicy
		}
		result.sources[i].Location = sanitizedPath(name, expectedRedaction)
		if row.Disposition == SourcePlayerFacing {
			result.findings = appendPathFindings(result.findings, name, result.sources[i].Location)
			used[i] = uint16(pathRules(name)) << (credentialPath - 1)
		}
	}
	if players == 0 {
		return RootScan{}, ErrInvalidPolicy
	}
	budget := NewBudget()
	for i, entry := range entries {
		id := SourceID(i + 1)
		name, disposition, _ := result.binding.ResolveSourceID(id)
		row := &result.sources[i]
		row.Status = rootStatus(name, disposition)
		if row.Status != RootScanned {
			continue
		}
		if !budget.TryReserve(entry.Size()) {
			row.Status = RootIncomplete
			continue
		}
		data := entry.Bytes()
		if writeBytes(out, data) != nil || out.Flush() != nil {
			return RootScan{}, ErrInvalidPolicy
		}
		hits, status, err := readScanResponse(in, id, entry.Size(), maxRootFindings-len(result.findings))
		if err != nil {
			return RootScan{}, err
		}
		matches, err := locateMatches(data, hits)
		if err != nil {
			return RootScan{}, err
		}
		switch status {
		case textInvalid:
			row.Status = RootFailed
		case textFindingLimit:
			row.Status = RootIncomplete
		case textUnsupported:
			row.Status = RootUnsupported
		}
		for _, match := range matches {
			result.findings = append(result.findings, findingAt(row.Location, match))
			used[i] |= 1 << (match.Rule - 1)
		}
	}
	seen := make(map[exceptionResponse]bool, response.Exceptions)
	for range response.Exceptions {
		var ack exceptionResponse
		if binary.Read(in, wireOrder, &ack) != nil || ack.Rule < exactFlag || ack.Rule > solutionPath || seen[ack] {
			return RootScan{}, ErrInvalidPolicy
		}
		if _, expected := expectedAcknowledgements[ack]; !expected {
			return RootScan{}, ErrInvalidPolicy
		}
		if _, disposition, ok := result.binding.ResolveSourceID(ack.Source); !ok || disposition != SourcePlayerFacing {
			return RootScan{}, ErrInvalidPolicy
		}
		delete(expectedAcknowledgements, ack)
		seen[ack] = true
		result.exceptions = append(result.exceptions, boundAcknowledgement{
			source: ack.Source,
			ExceptionAcknowledgement: report.ExceptionAcknowledgement{
				RuleID: requiredRuleIDs[ack.Rule-1], Path: result.sources[ack.Source-1].Location, Reason: Redacted,
				Used: used[ack.Source-1]&(1<<(ack.Rule-1)) != 0,
			},
		})
	}
	if len(expectedAcknowledgements) != 0 {
		return RootScan{}, ErrInvalidPolicy
	}
	result.textBytes = budget.Used()
	if input.Close() != nil {
		return RootScan{}, ErrInvalidPolicy
	}
	// Check the buffered stream so prefetched trailing bytes cannot be hidden.
	if _, err := in.ReadByte(); err != io.EOF {
		return RootScan{}, ErrInvalidPolicy
	}
	return result, nil
}

func readScanResponse(in io.Reader, id SourceID, size uint64, allowance int) ([]textHit, textStatus, error) {
	var response scanResponse
	if binary.Read(in, wireOrder, &response) != nil || response.ID != id || int(response.Count) > allowance ||
		(response.Status != textScanned && response.Status != textInvalid && response.Status != textFindingLimit && response.Status != textUnsupported) ||
		(response.Status == textInvalid && response.Count != 0) ||
		(response.Status == textFindingLimit && int(response.Count) != allowance) {
		return nil, 0, ErrInvalidPolicy
	}
	hits := make([]textHit, response.Count)
	if binary.Read(in, wireOrder, hits) != nil {
		return nil, 0, ErrInvalidPolicy
	}
	for i, h := range hits {
		if h.Rule < exactFlag || h.Rule > databaseURI || uint64(h.Offset) >= size {
			return nil, 0, ErrInvalidPolicy
		}
		if i > 0 {
			p := hits[i-1]
			if h.Offset < p.Offset || h.Offset == p.Offset && h.Rule <= p.Rule {
				return nil, 0, ErrInvalidPolicy
			}
		}
	}
	return hits, response.Status, nil
}

// WorkerMain receives policy bytes and source names, binds the declared scope,
// then scans only selected text. Responses contain no strings from the inputs.
func WorkerMain(input io.Reader, output io.Writer) (code int) {
	defer func() {
		if recover() != nil {
			code = 2
		}
	}()
	in, out := bufio.NewReader(input), bufio.NewWriter(output)
	var request scopeRequest
	if binary.Read(in, wireOrder, &request) != nil || request.Bytes == 0 || request.Bytes > limits.MaxManifestBytes ||
		request.Count == 0 || request.Count > limits.MaxFiles || request.Snapshot == ([32]byte{}) {
		return 2
	}
	policyBytes := make([]byte, request.Bytes)
	if _, err := io.ReadFull(in, policyBytes); err != nil {
		return 2
	}
	policy, err := ParsePolicy(policyBytes)
	if err != nil {
		return 2
	}
	names, sizes, err := readSourceRequests(in, request.Count)
	if err != nil {
		return 2
	}
	sources, err := policy.bindSourceNames(names)
	if err != nil {
		return 2
	}
	response := scopeResponse{Magic: [4]byte{'C', 'T', 'F', 'E'}, Policy: policy.digest,
		Scope: scopeDigest(policy.digest, request.Snapshot), Exceptions: uint16(len(policy.exceptions))}
	if len(policy.declaredFlags) != 0 {
		response.Declared = 1
	}
	if binary.Write(out, wireOrder, response) != nil {
		return 2
	}
	for _, source := range sources {
		row := sourceResponse{Disposition: source.disposition, Redaction: pathRedactions(source.path, policy)}
		if binary.Write(out, wireOrder, row) != nil {
			return 2
		}
	}
	if out.Flush() != nil {
		return 2
	}
	budget, allowance := NewBudget(), maxRootFindings
	for _, source := range sources {
		if source.disposition == SourcePlayerFacing {
			allowance -= pathFindingCount(source.path)
		}
	}
	for i, source := range sources {
		size := sizes[i]
		if rootStatus(source.path, source.disposition) != RootScanned || !budget.TryReserve(uint64(size)) {
			continue
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(in, data); err != nil {
			return 2
		}
		findings, status := scanText(data, policy, allowance)
		allowance -= len(findings)
		frame := scanResponse{ID: source.id, Count: uint16(len(findings)), Status: status}
		if binary.Write(out, wireOrder, frame) != nil || binary.Write(out, wireOrder, findings) != nil || out.Flush() != nil {
			return 2
		}
	}
	for _, exception := range policy.exceptions {
		i := sort.SearchStrings(names, exception.path)
		if i >= len(names) || names[i] != exception.path {
			return 2
		}
		for code, rule := range requiredRuleIDs {
			if rule == exception.rule && binary.Write(out, wireOrder, exceptionResponse{SourceID(i + 1), ruleCode(code + 1)}) != nil {
				return 2
			}
		}
	}
	if out.Flush() != nil {
		return 2
	}
	if _, err := in.ReadByte(); err != io.EOF {
		return 2
	}
	return 0
}

func readSourceRequests(in io.Reader, count uint32) ([]string, []uint32, error) {
	names, sizes := make([]string, count), make([]uint32, count)
	for i := range names {
		var row sourceRequest
		if binary.Read(in, wireOrder, &row) != nil || row.PathSize == 0 || row.PathSize > limits.MaxPathBytes || uint64(row.Size) > limits.MaxFileBytes {
			return nil, nil, ErrInvalidPolicy
		}
		name := make([]byte, row.PathSize)
		if _, err := io.ReadFull(in, name); err != nil {
			return nil, nil, ErrInvalidPolicy
		}
		names[i], sizes[i] = string(name), row.Size
		if !validCanonicalPath(names[i]) || i > 0 && names[i-1] >= names[i] {
			return nil, nil, ErrInvalidPolicy
		}
	}
	return names, sizes, nil
}

func rootStatus(name string, disposition SourceDisposition) RootStatus {
	switch {
	case disposition == SourceAuthorOnly:
		return RootExcluded
	case strings.EqualFold(path.Ext(name), ".zip"):
		return RootArchivePending
	case !isSupportedText(name):
		return RootUnsupported
	default:
		return RootScanned
	}
}

func sanitizedPath(name string, mask uint32) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		if mask&(1<<i) != 0 {
			parts[i] = Redacted
		}
	}
	return strings.Join(parts, "/")
}

func writeBytes(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}
