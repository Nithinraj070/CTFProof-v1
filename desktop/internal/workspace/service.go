// Package workspace provides the narrow, stateful desktop boundary around the
// trusted CTFProof discovery and validation pipeline. It contains no scanning
// or policy-matching logic of its own.
package workspace

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/securefs"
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
	SourceID    string `json:"source_id"`
	Disposition string `json:"disposition"`
}

type FlagFormat struct {
	ID           string `json:"id" yaml:"id"`
	Prefix       string `json:"prefix" yaml:"prefix"`
	Suffix       string `json:"suffix" yaml:"suffix"`
	MaxBodyBytes uint16 `json:"max_body_bytes" yaml:"max_body_bytes"`
}

type Exception struct {
	Rule     string `json:"rule"`
	SourceID string `json:"source_id"`
	Reason   string `json:"reason"`
}

// Draft is intentionally a plain transport object. Every method receiving it
// revalidates it through the strict policy parser before using its values.
type Draft struct {
	Classifications []Classification `json:"classifications"`
	DeclaredFlags   []string         `json:"declared_flags"`
	FlagFormats     []FlagFormat     `json:"flag_formats"`
	Exceptions      []Exception      `json:"exceptions"`
}

type Inventory struct {
	Root     string           `json:"root"`
	Files    []InventoryFile  `json:"files"`
	Issues   []report.Finding `json:"issues"`
	Complete bool             `json:"complete"`
}

type InventoryFile struct {
	ID       string   `json:"id"`
	Path     string   `json:"path"`
	Size     uint64   `json:"size"`
	Warnings []string `json:"warnings"`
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

type policyDocument struct {
	SchemaVersion string            `yaml:"schema_version"`
	PlayerPaths   []string          `yaml:"player_paths"`
	AuthorOnly    []string          `yaml:"author_only_paths"`
	DeclaredFlags []declaredFlagDoc `yaml:"declared_flags"`
	FlagFormats   []FlagFormat      `yaml:"flag_formats"`
	Exceptions    []exceptionDoc    `yaml:"exceptions,omitempty"`
}

type declaredFlagDoc struct {
	Value string `yaml:"value"`
}

type exceptionDoc struct {
	Rule   string `yaml:"rule"`
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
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
	lastReport    *report.Result
	lastPolicySum [32]byte
	reviewed      bool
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
	return inventoryFrom(root, discovery, paths), nil
}

func inventoryFrom(root string, d validation.Discovery, pathIDs map[string]string) Inventory {
	files := make([]InventoryFile, 0, len(d.Files))
	names := d.SourceNames()
	for i, file := range d.Files {
		if i >= len(names) {
			break
		}
		files = append(files, InventoryFile{ID: pathIDs[names[i]], Path: file.Path, Size: file.Size,
			Warnings: append([]string(nil), file.Warnings...)})
	}
	return Inventory{Root: root, Files: files, Issues: append([]report.Finding(nil), d.Issues...), Complete: d.Complete}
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
	policy, err := exposure.ParsePolicy(data)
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

func draftFromPolicy(p exposure.Policy, pathIDs map[string]string) (Draft, bool) {
	d := Draft{DeclaredFlags: p.DeclaredFlags(), FlagFormats: make([]FlagFormat, 0), Exceptions: make([]Exception, 0)}
	for _, path := range p.PlayerPaths() {
		id, ok := pathIDs[path]
		if !ok {
			return Draft{}, false
		}
		d.Classifications = append(d.Classifications, Classification{SourceID: id, Disposition: "player"})
	}
	for _, path := range p.AuthorOnlyPaths() {
		id, ok := pathIDs[path]
		if !ok {
			return Draft{}, false
		}
		d.Classifications = append(d.Classifications, Classification{SourceID: id, Disposition: "author"})
	}
	for _, f := range p.FlagFormats() {
		d.FlagFormats = append(d.FlagFormats, FlagFormat{ID: f.ID(), Prefix: f.Prefix(), Suffix: f.Suffix(), MaxBodyBytes: f.MaxBodyBytes()})
	}
	for _, e := range p.Exceptions() {
		id, ok := pathIDs[e.Path()]
		if !ok {
			return Draft{}, false
		}
		d.Exceptions = append(d.Exceptions, Exception{Rule: e.Rule(), SourceID: id, Reason: e.Reason()})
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
	if s.discovery == nil || !s.discovery.Complete {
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

func reviewOf(p exposure.Policy) PolicyReview {
	return PolicyReview{Valid: true, PlayerCount: uint64(len(p.PlayerPaths())), AuthorCount: uint64(len(p.AuthorOnlyPaths())),
		DeclaredFlagCount: uint64(len(p.DeclaredFlags())), Errors: []string{}}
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
	approved := s.lastPolicySum
	epoch := s.epoch
	s.mu.Unlock()
	if active {
		return false, errBusy
	}
	if root == "" || discovery == nil || !discovery.Complete {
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

func (s *Service) Validate(d Draft) (report.Result, error) {
	if !s.op.TryLock() {
		return report.Result{}, errBusy
	}
	defer s.op.Unlock()
	data, policy, err := s.encodeAndParse(d)
	defer clear(data)
	if err != nil {
		return report.Result{}, errInvalidPolicy
	}
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return report.Result{}, errBusy
	}
	root := s.root
	discovery := s.discovery
	reviewed, approved := s.reviewed, s.lastPolicySum
	digest, digestErr := policy.CanonicalDigest()
	if root == "" || discovery == nil {
		s.mu.Unlock()
		return report.Result{}, errNoWorkspace
	}
	if digestErr != nil || !reviewed || digest != approved || !policyMatchesDiscovery(policy, *discovery) {
		s.mu.Unlock()
		return report.Result{}, errInvalidPolicy
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.active, s.stage, s.cancel = true, "validating", cancel
	s.lastReport = nil
	epoch := s.epoch
	s.mu.Unlock()

	outcome := validation.ValidateDiscovery(ctx, *discovery, data, func(stage string) { s.setStage(stage) })
	result := outcome.Report()
	s.mu.Lock()
	if s.epoch == epoch {
		s.active, s.stage, s.cancel = false, "", nil
	}
	if s.epoch == epoch && ctx.Err() == nil {
		copyResult := result.Clone()
		s.lastReport = &copyResult
	}
	s.mu.Unlock()
	cancel()
	return result, nil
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
	result := s.lastReport.Clone()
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
	encoded, err := marshalRedactedResult(result)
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

func (s *Service) encodeAndParse(d Draft) ([]byte, exposure.Policy, error) {
	if len(d.Classifications) == 0 || len(d.Classifications) > exposure.MaxPolicyPaths ||
		len(d.DeclaredFlags) > exposure.MaxDeclaredFlags || len(d.FlagFormats) > exposure.MaxFlagFormats ||
		len(d.Exceptions) > exposure.MaxPolicyExceptions {
		return nil, exposure.Policy{}, errInvalidPolicy
	}
	s.mu.Lock()
	sourceIDs := cloneMap(s.sourceIDs)
	s.mu.Unlock()
	player := make([]string, 0, len(d.Classifications))
	author := make([]string, 0, len(d.Classifications))
	for _, c := range d.Classifications {
		path, exists := sourceIDs[c.SourceID]
		if !exists {
			return nil, exposure.Policy{}, errInvalidPolicy
		}
		switch c.Disposition {
		case "player":
			player = append(player, path)
		case "author":
			author = append(author, path)
		default:
			return nil, exposure.Policy{}, errInvalidPolicy
		}
	}
	flags := make([]declaredFlagDoc, 0, len(d.DeclaredFlags))
	for _, value := range d.DeclaredFlags {
		flags = append(flags, declaredFlagDoc{Value: value})
	}
	formats := make([]FlagFormat, len(d.FlagFormats))
	copy(formats, d.FlagFormats)
	exceptions := make([]exceptionDoc, len(d.Exceptions))
	for i, exception := range d.Exceptions {
		path, exists := sourceIDs[exception.SourceID]
		if !exists {
			return nil, exposure.Policy{}, errInvalidPolicy
		}
		exceptions[i] = exceptionDoc{Rule: exception.Rule, Path: path, Reason: exception.Reason}
	}
	data, err := yaml.Marshal(policyDocument{SchemaVersion: exposure.PolicySchemaV1, PlayerPaths: player,
		AuthorOnly: author, DeclaredFlags: flags, FlagFormats: formats, Exceptions: exceptions})
	if err != nil || uint64(len(data)) > limits.MaxManifestBytes {
		return nil, exposure.Policy{}, errInvalidPolicy
	}
	policy, err := exposure.ParsePolicy(data)
	if err != nil {
		return nil, exposure.Policy{}, errInvalidPolicy
	}
	return data, policy, nil
}

func policyMatchesDiscovery(p exposure.Policy, d validation.Discovery) bool {
	names := d.SourceNames()
	if !d.Complete || len(p.PlayerPaths())+len(p.AuthorOnlyPaths()) != len(names) {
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
	for _, path := range p.PlayerPaths() {
		if _, ok := seen[path]; !ok {
			return false
		}
		delete(seen, path)
	}
	for _, path := range p.AuthorOnlyPaths() {
		if _, ok := seen[path]; !ok {
			return false
		}
		delete(seen, path)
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
	case "inventory", "snapshot", "policy_content", "manifest", "archives", "archives_content", "content", "report", "eligibility", "cancelling":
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

func marshalRedactedResult(result report.Result) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		return nil, err
	}
	return io.ReadAll(&buffer)
}
