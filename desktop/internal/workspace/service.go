// Package workspace provides the narrow, stateful desktop boundary around the
// trusted CTFProof discovery and validation pipeline. It contains no scanning
// or policy-matching logic of its own.
package workspace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"

	"ctfproof.local/ctfproof/internal/artifact"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/inspectionpolicy"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
	"ctfproof.local/ctfproof/internal/v2inspection"
	"ctfproof.local/ctfproof/internal/validation"
	yaml "go.yaml.in/yaml/v4"
)

const SelectionCancelledMessage = "Selection cancelled."

var (
	ErrSelectionCancelled = errors.New(SelectionCancelledMessage)
	errBusy               = errors.New("An operation is already running.")
	errNoWorkspace        = errors.New("Select a challenge folder first.")
	errOperationFailed    = errors.New("The requested operation could not be completed safely.")
	errInvalidPolicy      = errors.New("The owner policy is invalid or outside the supported limits.")
	errNoValidatedReport  = errors.New("A complete validation report is not available.")
)

// Dialogs are narrow adapters to native operating-system dialogs. They return
// selected paths only; frontend callers never submit arbitrary filesystem paths.
type Dialogs struct {
	SelectFolder func() (string, error)
	OpenPolicy   func() (string, error)
	SavePolicy   func() (string, error)
	SaveReport   func() (string, error)
	OpenDocs     func() error
}

type Classification struct {
	SourceID    string   `json:"source_id"`
	Disposition string   `json:"disposition"`
	Profiles    []string `json:"profiles"`
}

type FlagFormat struct {
	ID           string `json:"id" yaml:"id"`
	Prefix       string `json:"prefix" yaml:"prefix"`
	Suffix       string `json:"suffix" yaml:"suffix"`
	MaxBodyBytes uint16 `json:"max_body_bytes" yaml:"max_body_bytes"`
}

// Draft is intentionally a plain transport object. Every method receiving it
// revalidates it through the strict policy parser before using its values.
type Draft struct {
	ChallengeName   string           `json:"challenge_name"`
	FlagDeclaration string           `json:"flag_declaration"`
	Classifications []Classification `json:"classifications"`
	DeclaredFlags   []string         `json:"declared_flags"`
	FlagFormats     []FlagFormat     `json:"flag_formats"`
}

type Inventory struct {
	Root     string           `json:"root"`
	Files    []InventoryFile  `json:"files"`
	Issues   []report.Finding `json:"issues"`
	Complete bool             `json:"complete"`
}

type InventoryFile struct {
	ID         string               `json:"id"`
	Path       string               `json:"path"`
	Size       uint64               `json:"size"`
	Warnings   []string             `json:"warnings"`
	Candidates []InventoryCandidate `json:"candidates"`
}

type InventoryCandidate struct {
	Format     string `json:"format"`
	Confidence string `json:"confidence"`
	Profile    string `json:"profile"`
	Enabled    bool   `json:"enabled"`
}

type PolicyReview struct {
	Valid             bool     `json:"valid"`
	PlayerCount       uint64   `json:"player_count"`
	AuthorCount       uint64   `json:"author_count"`
	DeclaredFlagCount uint64   `json:"declared_flag_count"`
	Errors            []string `json:"errors"`
}

type Progress struct {
	Active      bool   `json:"active"`
	Stage       string `json:"stage"`
	Cancellable bool   `json:"cancellable"`
}

type DesktopFinding struct {
	SourceID string `json:"source_id"`
	Path     string `json:"path"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Channel  string `json:"channel"`
	Offset   uint64 `json:"offset"`
	Length   uint32 `json:"length"`
	Evidence string `json:"evidence"`
}

type DesktopSourceStatus struct {
	SourceID    string                 `json:"source_id"`
	Path        string                 `json:"path"`
	Disposition string                 `json:"disposition"`
	RawByteScan string                 `json:"raw_byte_scan"`
	Candidates  []InventoryCandidate   `json:"candidates"`
	Profiles    []DesktopProfileStatus `json:"profiles"`
}

type DesktopProfileStatus struct {
	Version     string `json:"version"`
	Disposition string `json:"disposition"`
	ReasonCode  string `json:"reason_code"`
}

type DesktopResult struct {
	Schema              string                `json:"schema"`
	Status              string                `json:"status"`
	SnapshotDigest      string                `json:"snapshot_digest,omitempty"`
	PolicyDigest        string                `json:"policy_digest,omitempty"`
	ScopeDigest         string                `json:"scope_digest,omitempty"`
	CoverageComplete    bool                  `json:"coverage_complete"`
	RawByteScanComplete bool                  `json:"raw_byte_scan_complete"`
	DetectionRun        bool                  `json:"detection_run"`
	ReleaseEligible     bool                  `json:"release_eligible"`
	Sources             []DesktopSourceStatus `json:"sources"`
	Findings            []DesktopFinding      `json:"findings"`
	ErrorCode           string                `json:"error_code,omitempty"`
}

type v2PolicyDocument struct {
	SchemaVersion string `yaml:"schema_version"`
	ChallengeName string `yaml:"challenge_name"`
	Scope         struct {
		Sources []v2SourceDoc `yaml:"sources"`
	} `yaml:"scope"`
	Flags struct {
		Declaration   string            `yaml:"declaration"`
		DeclaredFlags []declaredFlagDoc `yaml:"declared_flags"`
		Formats       []FlagFormat      `yaml:"formats"`
	} `yaml:"flags"`
}

type v2SourceDoc struct {
	Path        string   `yaml:"path"`
	Disposition string   `yaml:"disposition"`
	Profiles    []string `yaml:"profiles"`
}

type declaredFlagDoc struct {
	Value string `yaml:"value"`
}

// Service is the only backend object exposed to Wails. It owns the selected
// root, last discovery, active cancellation function, and last redacted report.
type Service struct {
	dialogs Dialogs
	op      sync.Mutex

	mu            sync.Mutex
	root          string
	discovery     *validation.Discovery
	active        bool
	stage         string
	cancel        context.CancelFunc
	lastReport    *DesktopResult
	lastPolicySum [32]byte
	reviewed      bool
	snapshotReady bool
	epoch         uint64
	sourceIDs     map[string]string // opaque ID -> canonical path; never serialized
	pathIDs       map[string]string // canonical path -> opaque ID
}

func New(dialogs Dialogs) *Service { return &Service{dialogs: dialogs} }

func (s *Service) SelectFolder() (Inventory, error) {
	if !s.op.TryLock() {
		return Inventory{}, errBusy
	}
	defer s.op.Unlock()
	if s.busy() {
		return Inventory{}, errBusy
	}
	s.mu.Lock()
	epoch := s.epoch
	s.mu.Unlock()
	if s.dialogs.SelectFolder == nil {
		return Inventory{}, errOperationFailed
	}
	root, err := s.dialogs.SelectFolder()
	if err != nil {
		if errors.Is(err, ErrSelectionCancelled) {
			return Inventory{}, ErrSelectionCancelled
		}
		return Inventory{}, errOperationFailed
	}
	if root == "" {
		return Inventory{}, ErrSelectionCancelled
	}
	return s.discover(root, true, epoch)
}

func (s *Service) Refresh() (Inventory, error) {
	if !s.op.TryLock() {
		return Inventory{}, errBusy
	}
	defer s.op.Unlock()
	s.mu.Lock()
	root := s.root
	epoch := s.epoch
	busy := s.active
	s.mu.Unlock()
	if busy {
		return Inventory{}, errBusy
	}
	if root == "" {
		return Inventory{}, errNoWorkspace
	}
	return s.discover(root, false, epoch)
}

func (s *Service) discover(root string, replace bool, expectedEpoch uint64) (Inventory, error) {
	discovery := validation.Discover(context.Background(), root)
	var candidates map[string][]InventoryCandidate
	previewComplete := discovery.Complete
	if previewComplete {
		ctx, cancel := context.WithTimeout(context.Background(), limits.OperationDeadline)
		captured, captureErr := validation.CaptureDiscoverySnapshot(ctx, discovery)
		cancel()
		if captureErr != nil {
			previewComplete = false
		} else if catalog, probeErr := artifact.NewRegistry().ProbeSnapshot(captured); probeErr != nil || catalog.SnapshotDigest != captured.Digest() {
			previewComplete = false
		} else {
			entries, entriesErr := captured.Entries()
			if entriesErr != nil || len(entries) != len(catalog.Sources) {
				previewComplete = false
			} else {
				candidates = make(map[string][]InventoryCandidate, len(entries))
				profileFor := make(map[artifact.Format]string)
				for _, profile := range artifact.NewRegistry().Profiles() {
					profileFor[profile.Format] = profile.Version
				}
				for index, entry := range entries {
					if catalog.Sources[index].SourceID != uint32(index+1) || catalog.Sources[index].Digest != entry.SHA256() {
						previewComplete = false
						break
					}
					for _, candidate := range catalog.Sources[index].Candidates {
						candidates[entry.Name()] = append(candidates[entry.Name()], InventoryCandidate{Format: string(candidate.Format), Confidence: string(candidate.Confidence), Profile: profileFor[candidate.Format], Enabled: candidate.Enabled})
					}
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active || s.epoch != expectedEpoch {
		return Inventory{}, errBusy
	}
	if replace {
		s.root = root
	}
	ids, paths, idErr := makeSourceIDs(discovery.SourceNames())
	if idErr != nil {
		return Inventory{}, errOperationFailed
	}
	s.epoch++
	s.discovery = &discovery
	s.sourceIDs, s.pathIDs = ids, paths
	s.reviewed = false
	s.lastReport = nil
	s.snapshotReady = previewComplete
	result := inventoryFrom(root, discovery, paths, candidates)
	if !previewComplete {
		result.Complete = false
		result.Issues = append(result.Issues, report.Finding{Code: "SNAPSHOT_PREVIEW_INCOMPLETE", Severity: "error", Message: "Secure capture or bounded format identification did not complete; refresh before review."})
	}
	return result, nil
}

func inventoryFrom(root string, d validation.Discovery, pathIDs map[string]string, byPath map[string][]InventoryCandidate) Inventory {
	files := make([]InventoryFile, 0, len(d.Files))
	names := d.SourceNames()
	for i, file := range d.Files {
		if i >= len(names) {
			break
		}
		files = append(files, InventoryFile{ID: pathIDs[names[i]], Path: safeInventoryPath(names[i]), Size: file.Size,
			Warnings: append([]string(nil), file.Warnings...), Candidates: append([]InventoryCandidate(nil), byPath[names[i]]...)})
	}
	return Inventory{Root: root, Files: files, Issues: append([]report.Finding(nil), d.Issues...), Complete: d.Complete}
}

func safeInventoryPath(name string) string {
	parts := strings.Split(exposure.SafeSourceLocation(name), "/")
	for i, part := range parts {
		if strings.ContainsAny(part, "{}") {
			parts[i] = "[REDACTED]"
		}
	}
	return strings.Join(parts, "/")
}

func makeSourceIDs(names []string) (map[string]string, map[string]string, error) {
	byID, byPath := make(map[string]string, len(names)), make(map[string]string, len(names))
	for _, name := range names {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, nil, err
		}
		id := hex.EncodeToString(nonce[:])
		byID[id], byPath[name] = name, id
	}
	return byID, byPath, nil
}

func (s *Service) OpenPolicy() (Draft, error) {
	if !s.op.TryLock() {
		return Draft{}, errBusy
	}
	defer s.op.Unlock()
	s.mu.Lock()
	root := s.root
	epoch := s.epoch
	discovery := s.discovery
	active := s.active
	s.mu.Unlock()
	if active {
		return Draft{}, errBusy
	}
	if root == "" || discovery == nil {
		return Draft{}, errNoWorkspace
	}
	if s.dialogs.OpenPolicy == nil {
		return Draft{}, errOperationFailed
	}
	path, err := s.dialogs.OpenPolicy()
	if err != nil {
		if errors.Is(err, ErrSelectionCancelled) {
			return Draft{}, ErrSelectionCancelled
		}
		return Draft{}, errOperationFailed
	}
	if path == "" {
		return Draft{}, ErrSelectionCancelled
	}
	s.mu.Lock()
	stale := s.epoch != epoch
	s.mu.Unlock()
	if stale {
		return Draft{}, errOperationFailed
	}
	rootHandle, err := securefs.OpenRoot(root)
	if err != nil || !discovery.MatchesRoot(rootHandle) {
		if rootHandle != nil {
			_ = rootHandle.Close()
		}
		return Draft{}, errOperationFailed
	}
	data, readErr := rootHandle.ReadOutsideFile(path, limits.MaxManifestBytes)
	closeErr := rootHandle.Close()
	defer clear(data)
	if readErr != nil || closeErr != nil || len(data) == 0 {
		return Draft{}, errInvalidPolicy
	}
	policy, err := inspectionpolicy.Parse(data)
	defer clear(data)
	if err != nil {
		return Draft{}, errInvalidPolicy
	}
	s.mu.Lock()
	pathIDs := cloneMap(s.pathIDs)
	s.mu.Unlock()
	draft, ok := draftFromPolicy(policy, pathIDs)
	if !ok {
		return Draft{}, errInvalidPolicy
	}
	s.mu.Lock()
	stale = s.epoch != epoch
	s.mu.Unlock()
	if stale {
		return Draft{}, errOperationFailed
	}
	return draft, nil
}

func draftFromPolicy(p inspectionpolicy.Policy, pathIDs map[string]string) (Draft, bool) {
	d := Draft{ChallengeName: p.ChallengeName(), DeclaredFlags: p.DeclaredFlags(), FlagFormats: make([]FlagFormat, 0)}
	switch p.FlagDeclaration() {
	case inspectionpolicy.FlagDeclarationKnown:
		d.FlagDeclaration = "known"
	case inspectionpolicy.FlagDeclarationNoFlag:
		d.FlagDeclaration = "no_flag"
	default:
		return Draft{}, false
	}
	for _, source := range p.Sources() {
		id, ok := pathIDs[source.Path()]
		if !ok {
			return Draft{}, false
		}
		disposition := "author"
		if source.Disposition() == inspectionpolicy.DispositionPlayerFacing {
			disposition = "player"
		}
		d.Classifications = append(d.Classifications, Classification{SourceID: id, Disposition: disposition, Profiles: source.Profiles()})
	}
	for _, f := range p.FlagFormats() {
		d.FlagFormats = append(d.FlagFormats, FlagFormat{ID: f.ID, Prefix: f.Prefix, Suffix: f.Suffix, MaxBodyBytes: uint16(f.MaxBodyBytes)})
	}
	return d, true
}

func (s *Service) ReviewPolicy(d Draft) (PolicyReview, error) {
	if !s.op.TryLock() {
		return PolicyReview{}, errBusy
	}
	defer s.op.Unlock()
	data, policy, err := s.encodeAndParse(d)
	defer clear(data)
	if err != nil {
		return PolicyReview{Valid: false, Errors: []string{errInvalidPolicy.Error()}}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		return PolicyReview{}, errBusy
	}
	if s.discovery == nil || !s.discovery.Complete || !s.snapshotReady {
		return PolicyReview{Valid: false, Errors: []string{"Refresh a complete inventory before reviewing policy."}}, nil
	}
	if !policyMatchesDiscovery(policy, *s.discovery) {
		return PolicyReview{Valid: false, Errors: []string{errInvalidPolicy.Error()}}, nil
	}
	digest, digestErr := policy.CanonicalDigest()
	if digestErr != nil {
		return PolicyReview{Valid: false, Errors: []string{errInvalidPolicy.Error()}}, nil
	}
	s.lastPolicySum = digest
	s.reviewed = true
	return reviewOf(policy), nil
}

func reviewOf(p inspectionpolicy.Policy) PolicyReview {
	var player, author uint64
	for _, source := range p.Sources() {
		if source.Disposition() == inspectionpolicy.DispositionPlayerFacing {
			player++
		} else {
			author++
		}
	}
	return PolicyReview{Valid: true, PlayerCount: player, AuthorCount: author,
		DeclaredFlagCount: uint64(p.DeclaredFlagCount()), Errors: []string{}}
}

func (s *Service) SavePolicy(d Draft) (bool, error) {
	if !s.op.TryLock() {
		return false, errBusy
	}
	defer s.op.Unlock()
	data, policy, err := s.encodeAndParse(d)
	defer clear(data)
	if err != nil {
		return false, errInvalidPolicy
	}
	s.mu.Lock()
	root := s.root
	discovery := s.discovery
	active := s.active
	reviewed := s.reviewed
	snapshotReady := s.snapshotReady
	approved := s.lastPolicySum
	epoch := s.epoch
	s.mu.Unlock()
	if active {
		return false, errBusy
	}
	if root == "" || discovery == nil || !discovery.Complete || !snapshotReady {
		return false, errNoWorkspace
	}
	digest, err := policy.CanonicalDigest()
	if err != nil || !reviewed || digest != approved || !policyMatchesDiscovery(policy, *discovery) {
		return false, errInvalidPolicy
	}
	if s.dialogs.SavePolicy == nil {
		return false, errOperationFailed
	}
	path, err := s.dialogs.SavePolicy()
	if err != nil {
		if errors.Is(err, ErrSelectionCancelled) {
			return false, ErrSelectionCancelled
		}
		return false, errOperationFailed
	}
	if path == "" {
		return false, ErrSelectionCancelled
	}
	rootHandle, err := securefs.OpenRoot(root)
	if err != nil || !discovery.MatchesRoot(rootHandle) {
		if rootHandle != nil {
			_ = rootHandle.Close()
		}
		return false, errOperationFailed
	}
	s.mu.Lock()
	if s.epoch != epoch || s.root != root {
		s.mu.Unlock()
		_ = rootHandle.Close()
		return false, errOperationFailed
	}
	writeErr := rootHandle.WriteOutsideNewFile(path, data)
	s.mu.Unlock()
	closeErr := rootHandle.Close()
	if writeErr != nil || closeErr != nil {
		return false, errOperationFailed
	}
	return true, nil
}

func (s *Service) Validate(d Draft) (DesktopResult, error) {
	if !s.op.TryLock() {
		return DesktopResult{}, errBusy
	}
	defer s.op.Unlock()
	data, policy, err := s.encodeAndParse(d)
	defer clear(data)
	if err != nil {
		return DesktopResult{}, errInvalidPolicy
	}
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return DesktopResult{}, errBusy
	}
	root := s.root
	discovery := s.discovery
	reviewed, approved := s.reviewed, s.lastPolicySum
	snapshotReady := s.snapshotReady
	digest, digestErr := policy.CanonicalDigest()
	if root == "" || discovery == nil {
		s.mu.Unlock()
		return DesktopResult{}, errNoWorkspace
	}
	if digestErr != nil || !reviewed || digest != approved || !snapshotReady || !policyMatchesDiscovery(policy, *discovery) {
		s.mu.Unlock()
		return DesktopResult{}, errInvalidPolicy
	}
	ctx, cancel := context.WithTimeout(context.Background(), limits.OperationDeadline)
	s.active, s.stage, s.cancel = true, "snapshot", cancel
	s.lastReport = nil
	epoch := s.epoch
	s.mu.Unlock()

	result := DesktopResult{Schema: "ctfproof.desktop-report/v2", Status: "incomplete", CoverageComplete: false, ReleaseEligible: false, Sources: []DesktopSourceStatus{}, Findings: []DesktopFinding{}}
	snap, captureErr := validation.CaptureDiscoverySnapshot(ctx, *discovery)
	if captureErr == nil {
		bound, bindErr := policy.Bind(snap)
		if bindErr == nil {
			s.setStage("identification")
			s.setStage("raw_scan")
			scan, scanErr := v2inspection.NewCoordinator().Inspect(ctx, policy, bound, snap)
			if scanErr == nil {
				result = desktopResult(scan, policy, snap)
				if result.RawByteScanComplete {
					result.Status = "partial"
				}
			} else {
				result = desktopResult(scan, policy, snap)
				result.ErrorCode = "inspection_incomplete"
			}
		} else {
			result.ErrorCode = "policy_scope_binding_failed"
		}
	} else {
		result.ErrorCode = "snapshot_capture_failed"
	}
	s.mu.Lock()
	if s.epoch == epoch {
		s.active, s.stage, s.cancel = false, "", nil
	}
	if s.epoch == epoch && ctx.Err() == nil {
		copyResult := cloneDesktopResult(result)
		s.lastReport = &copyResult
	}
	s.mu.Unlock()
	cancel()
	return result, nil
}

func desktopResult(scan v2inspection.Report, policy inspectionpolicy.Policy, snap snapshot.Snapshot) DesktopResult {
	snapshotDigest := scan.SnapshotDigest()
	out := DesktopResult{Schema: "ctfproof.desktop-report/v2", Status: "incomplete",
		CoverageComplete: scan.CoverageComplete(), RawByteScanComplete: scan.RawByteScanComplete(), DetectionRun: scan.DetectionRun(),
		ReleaseEligible: scan.ReleaseEligible(), Sources: []DesktopSourceStatus{}, Findings: []DesktopFinding{}}
	policyDigest := scan.PolicyDigest()
	scopeDigest := scan.ScopeDigest()
	if snapshotDigest != ([32]byte{}) {
		out.SnapshotDigest = hex.EncodeToString(snapshotDigest[:])
	}
	if policyDigest != ([32]byte{}) && scopeDigest != ([32]byte{}) {
		out.PolicyDigest, out.ScopeDigest = hex.EncodeToString(policyDigest[:]), hex.EncodeToString(scopeDigest[:])
	}
	entries, err := snap.Entries()
	if err != nil {
		out.ErrorCode = "snapshot_integrity_failed"
		return out
	}
	byID := make(map[uint32]snapshot.Entry, len(entries))
	for i, entry := range entries {
		byID[uint32(i+1)] = entry
	}
	candidates := artifact.NewRegistry()
	profiles := candidates.Profiles()
	profileFor := make(map[artifact.Format]string, len(profiles))
	for _, profile := range profiles {
		profileFor[profile.Format] = profile.Version
	}
	for _, source := range scan.Sources() {
		entry, ok := byID[source.SourceID()]
		if !ok {
			out.ErrorCode = "source_mapping_failed"
			out.Sources = nil
			return out
		}
		path := policy.SafeSourcePath(entry.Name())
		row := DesktopSourceStatus{SourceID: strconv.FormatUint(uint64(source.SourceID()), 10), Path: path,
			Disposition: source.Disposition().String(), RawByteScan: artifactDispositionName(source.RawByteDisposition()), Candidates: []InventoryCandidate{}, Profiles: []DesktopProfileStatus{}}
		for _, candidate := range source.Candidates() {
			row.Candidates = append(row.Candidates, InventoryCandidate{Format: string(candidate.Format), Confidence: string(candidate.Confidence), Profile: profileFor[candidate.Format], Enabled: candidate.Enabled})
		}
		for _, profile := range source.Profiles() {
			row.Profiles = append(row.Profiles, DesktopProfileStatus{Version: profile.Version(), Disposition: artifactDispositionName(profile.Disposition()), ReasonCode: profile.ReasonCode()})
		}
		out.Sources = append(out.Sources, row)
	}
	for _, finding := range scan.Findings() {
		entry, ok := byID[finding.SourceID]
		if !ok || finding.Evidence != "[REDACTED]" {
			out.ErrorCode = "finding_mapping_failed"
			out.Findings = nil
			return out
		}
		out.Findings = append(out.Findings, DesktopFinding{SourceID: strconv.FormatUint(uint64(finding.SourceID), 10), Path: policy.SafeSourcePath(entry.Name()),
			RuleID: finding.RuleID, Severity: finding.Severity, Channel: finding.Handler, Offset: finding.Offset, Length: finding.Length, Evidence: "[REDACTED]"})
	}
	return out
}

func artifactDispositionName(value artifact.Disposition) string {
	switch value {
	case artifact.DispositionNotInspected:
		return "not-inspected"
	case artifact.DispositionIdentifiedOnly:
		return "identified-only"
	case artifact.DispositionMetadataOnly:
		return "metadata-only"
	case artifact.DispositionPartial:
		return "partially-inspected"
	case artifact.DispositionFullyInspected:
		return "fully-inspected"
	case artifact.DispositionUnsupported:
		return "unsupported"
	case artifact.DispositionFailed:
		return "failed"
	case artifact.DispositionExcluded:
		return "excluded"
	default:
		return "unknown"
	}
}

func cloneDesktopResult(input DesktopResult) DesktopResult {
	copy := input
	copy.Sources = append([]DesktopSourceStatus(nil), input.Sources...)
	for i := range copy.Sources {
		copy.Sources[i].Candidates = append([]InventoryCandidate(nil), input.Sources[i].Candidates...)
		copy.Sources[i].Profiles = append([]DesktopProfileStatus(nil), input.Sources[i].Profiles...)
	}
	copy.Findings = append([]DesktopFinding(nil), input.Findings...)
	return copy
}

func (s *Service) Progress() Progress {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Progress{Active: s.active, Stage: s.stage, Cancellable: s.active && s.cancel != nil}
}

func (s *Service) Cancel() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || s.cancel == nil {
		return false
	}
	s.cancel()
	s.stage = "cancelling"
	return true
}

func (s *Service) ExportReport() (bool, error) {
	if !s.op.TryLock() {
		return false, errBusy
	}
	defer s.op.Unlock()
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return false, errBusy
	}
	if s.lastReport == nil {
		s.mu.Unlock()
		return false, errNoValidatedReport
	}
	root := s.root
	epoch := s.epoch
	discovery := s.discovery
	result := cloneDesktopResult(*s.lastReport)
	s.mu.Unlock()
	if s.dialogs.SaveReport == nil {
		return false, errOperationFailed
	}
	path, err := s.dialogs.SaveReport()
	if err != nil {
		if errors.Is(err, ErrSelectionCancelled) {
			return false, ErrSelectionCancelled
		}
		return false, errOperationFailed
	}
	if path == "" {
		return false, ErrSelectionCancelled
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return false, errOperationFailed
	}
	rootHandle, err := securefs.OpenRoot(root)
	if err != nil || discovery == nil || !discovery.MatchesRoot(rootHandle) {
		if rootHandle != nil {
			_ = rootHandle.Close()
		}
		return false, errOperationFailed
	}
	s.mu.Lock()
	if s.epoch != epoch || s.root != root {
		s.mu.Unlock()
		_ = rootHandle.Close()
		return false, errOperationFailed
	}
	writeErr := rootHandle.WriteOutsideNewFile(path, encoded)
	s.mu.Unlock()
	closeErr := rootHandle.Close()
	if writeErr != nil || closeErr != nil {
		return false, errOperationFailed
	}
	return true, nil
}

func (s *Service) Reset() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.root = ""
	s.discovery = nil
	s.active = false
	s.stage = ""
	s.cancel = nil
	s.lastReport = nil
	s.lastPolicySum = [32]byte{}
	s.reviewed = false
	s.snapshotReady = false
	s.sourceIDs = nil
	s.pathIDs = nil
	s.epoch++
	return true
}

func (s *Service) OpenDocs() error {
	if !s.op.TryLock() {
		return errBusy
	}
	defer s.op.Unlock()
	if s.dialogs.OpenDocs == nil {
		return errOperationFailed
	}
	if err := s.dialogs.OpenDocs(); err != nil {
		return errOperationFailed
	}
	return nil
}

func (s *Service) encodeAndParse(d Draft) ([]byte, inspectionpolicy.Policy, error) {
	if len(d.ChallengeName) == 0 || len(d.Classifications) == 0 || len(d.Classifications) > inspectionpolicy.MaxSources ||
		len(d.DeclaredFlags) > inspectionpolicy.MaxDeclaredFlags || len(d.FlagFormats) > inspectionpolicy.MaxFormats {
		return nil, inspectionpolicy.Policy{}, errInvalidPolicy
	}
	s.mu.Lock()
	sourceIDs := cloneMap(s.sourceIDs)
	s.mu.Unlock()
	doc := v2PolicyDocument{SchemaVersion: inspectionpolicy.SchemaV2, ChallengeName: d.ChallengeName}
	doc.Scope.Sources = make([]v2SourceDoc, 0, len(d.Classifications))
	for _, c := range d.Classifications {
		path, exists := sourceIDs[c.SourceID]
		if !exists {
			return nil, inspectionpolicy.Policy{}, errInvalidPolicy
		}
		source := v2SourceDoc{Path: path, Profiles: append([]string(nil), c.Profiles...)}
		switch c.Disposition {
		case "player":
			source.Disposition = "player_facing"
		case "author":
			source.Disposition = "author_only"
		default:
			return nil, inspectionpolicy.Policy{}, errInvalidPolicy
		}
		sort.Strings(source.Profiles)
		doc.Scope.Sources = append(doc.Scope.Sources, source)
	}
	doc.Flags.Declaration = d.FlagDeclaration
	doc.Flags.DeclaredFlags = make([]declaredFlagDoc, 0, len(d.DeclaredFlags))
	for _, value := range d.DeclaredFlags {
		doc.Flags.DeclaredFlags = append(doc.Flags.DeclaredFlags, declaredFlagDoc{Value: value})
	}
	doc.Flags.Formats = append([]FlagFormat(nil), d.FlagFormats...)
	for i := range doc.Flags.Formats {
		if doc.Flags.Formats[i].MaxBodyBytes == 0 {
			return nil, inspectionpolicy.Policy{}, errInvalidPolicy
		}
	}
	data, err := yaml.Marshal(doc)
	if err != nil || uint64(len(data)) > limits.MaxManifestBytes {
		return nil, inspectionpolicy.Policy{}, errInvalidPolicy
	}
	policy, err := inspectionpolicy.Parse(data)
	if err != nil {
		return nil, inspectionpolicy.Policy{}, errInvalidPolicy
	}
	return data, policy, nil
}

func policyMatchesDiscovery(p inspectionpolicy.Policy, d validation.Discovery) bool {
	names := d.SourceNames()
	sources := p.Sources()
	if !d.Complete || len(sources) != len(names) {
		return false
	}
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == "" {
			return false
		}
		if _, exists := seen[name]; exists {
			return false
		}
		seen[name] = struct{}{}
	}
	for _, source := range sources {
		if _, ok := seen[source.Path()]; !ok {
			return false
		}
		delete(seen, source.Path())
	}
	return len(seen) == 0
}

func cloneMap(source map[string]string) map[string]string {
	cloned := make(map[string]string, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func (s *Service) setStage(stage string) {
	// Never publish arbitrary strings supplied by lower layers to the frontend.
	safe := "validating"
	switch stage {
	case "inventory", "snapshot", "identification", "raw_scan", "policy_content", "manifest", "archives", "archives_content", "content", "report", "eligibility", "cancelling":
		safe = stage
	}
	s.mu.Lock()
	if s.active {
		s.stage = safe
	}
	s.mu.Unlock()
}

func (s *Service) busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}
