// Package inspectionpolicy parses owner-controlled V2 scope outside the
// challenge tree and binds it to the immutable captured snapshot. Policies
// authorize no inspection profile or release by themselves.
package inspectionpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"ctfproof.local/ctfproof/internal/artifact"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/snapshot"
	yaml "go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

const (
	SchemaV2            = "ctfproof.inspection/v2"
	MaxSources          = 1000
	MaxChallengeName    = 128
	MaxDeclaredFlags    = 128
	MaxDeclaredFlagSize = 256
	MaxFormats          = 16
	MaxFormatID         = 64
	MaxDelimiter        = 32
	MaxFormatBody       = 128
)

var ErrInvalid = errors.New("V2 inspection policy is invalid or incomplete")

type FlagDeclaration uint8

const (
	FlagDeclarationUnset FlagDeclaration = iota
	FlagDeclarationKnown
	FlagDeclarationNoFlag
)

type Disposition uint8

const (
	DispositionUnset Disposition = iota
	DispositionPlayerFacing
	DispositionAuthorOnly
)

func (d Disposition) String() string {
	switch d {
	case DispositionPlayerFacing:
		return "player-facing"
	case DispositionAuthorOnly:
		return "author-only"
	default:
		return "unknown"
	}
}

type source struct {
	path        string
	disposition Disposition
	profiles    []string
}

// Source is a defensive, validated view of one declared source.
type Source struct {
	path        string
	disposition Disposition
	profiles    []string
}

func (s Source) Path() string             { return s.path }
func (s Source) Disposition() Disposition { return s.disposition }
func (s Source) Profiles() []string       { return append([]string(nil), s.profiles...) }
func (s Source) String() string           { return "inspectionpolicy.Source<redacted>" }
func (s Source) GoString() string         { return s.String() }

func (p Policy) Sources() []Source {
	if !p.verify() {
		return nil
	}
	out := make([]Source, len(p.sources))
	for i, source := range p.sources {
		out[i] = Source{path: source.path, disposition: source.disposition, profiles: append([]string(nil), source.profiles...)}
	}
	return out
}

// Policy holds bounded values parsed from the explicit external owner input.
// Its fields are private; formatting never prints names, paths, or flags.
type Policy struct {
	challengeName string
	declaration   FlagDeclaration
	declaredFlags []string
	formats       []artifact.LiteralFormat
	sources       []source
	digest        [32]byte
	valid         bool
}

func (Policy) String() string   { return "inspectionpolicy.Policy<redacted>" }
func (Policy) GoString() string { return "inspectionpolicy.Policy<redacted>" }
func (p Policy) ChallengeName() string {
	if !p.verify() {
		return ""
	}
	return p.challengeName
}
func (p Policy) FlagDeclaration() FlagDeclaration {
	if !p.verify() {
		return FlagDeclarationUnset
	}
	return p.declaration
}
func (p Policy) DeclaredFlagCount() int {
	if !p.verify() {
		return 0
	}
	return len(p.declaredFlags)
}
func (p Policy) DeclaredFlags() []string {
	if !p.verify() {
		return nil
	}
	return append([]string(nil), p.declaredFlags...)
}
func (p Policy) FlagFormats() []artifact.LiteralFormat {
	if !p.verify() {
		return nil
	}
	return append([]artifact.LiteralFormat(nil), p.formats...)
}
func (p Policy) SourceCount() int {
	if !p.verify() {
		return 0
	}
	return len(p.sources)
}

// SafeSourcePath returns a root-relative display path with policy values and
// credential-like components redacted. It is intended only for trusted parent
// reporting after the source identifier has been resolved against the bound
// snapshot. It never returns owner-supplied flag material.
func (p Policy) SafeSourcePath(name string) string {
	if !p.verify() || !exposure.ValidScopePath(name) {
		return "[REDACTED]"
	}
	safe := exposure.SafeSourceLocation(name)
	parts := strings.Split(safe, "/")
	for i, part := range parts {
		if strings.ContainsAny(part, "{}") {
			parts[i] = "[REDACTED]"
			continue
		}
		for _, flag := range p.declaredFlags {
			if flag != "" && strings.Contains(part, flag) {
				parts[i] = "[REDACTED]"
				break
			}
		}
		if parts[i] == "[REDACTED]" {
			continue
		}
		for _, format := range p.formats {
			if strings.Contains(part, format.Prefix) || strings.Contains(part, format.Suffix) {
				parts[i] = "[REDACTED]"
				break
			}
		}
	}
	return strings.Join(parts, "/")
}

// DetectorRules returns a new immutable detector value. Callers cannot change
// the policy's stored slices through it. The detector's formatter is redacted.
func (p Policy) DetectorRules() (artifact.Rules, error) {
	if !p.verify() {
		return artifact.Rules{}, ErrInvalid
	}
	return artifact.NewRules(p.declaredFlags, p.formats)
}

func (p Policy) CanonicalDigest() ([32]byte, error) {
	if !p.verify() {
		return [32]byte{}, ErrInvalid
	}
	return p.digest, nil
}

// Parse accepts one strict YAML document. Input values and parser diagnostics
// are never copied into returned errors.
func Parse(data []byte) (Policy, error) {
	if len(data) == 0 || uint64(len(data)) > limits.MaxManifestBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return Policy{}, ErrInvalid
	}
	loader, err := yaml.NewLoader(bytes.NewReader(data), yaml.WithUniqueKeys(true), yaml.WithPlugin(loaderlimits.New(
		loaderlimits.DepthValue(limits.MaxYAMLDepth), loaderlimits.AliasValue(0),
	)))
	if err != nil {
		return Policy{}, ErrInvalid
	}
	var root yaml.Node
	if err := loader.Load(&root); err != nil {
		return Policy{}, ErrInvalid
	}
	var extra yaml.Node
	if err := loader.Load(&extra); !errors.Is(err, io.EOF) {
		return Policy{}, ErrInvalid
	}
	var nodes uint32
	if !validTree(&root, &nodes) || nodes > limits.MaxYAMLNodes || root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return Policy{}, ErrInvalid
	}
	fields, ok := object(root.Content[0], []string{"schema_version", "challenge_name", "scope", "flags"}, []string{"schema_version", "challenge_name", "scope", "flags"})
	if !ok {
		return Policy{}, ErrInvalid
	}
	version, ok := stringScalar(fields["schema_version"])
	if !ok || version != SchemaV2 {
		return Policy{}, ErrInvalid
	}
	challenge, ok := stringScalar(fields["challenge_name"])
	if !ok || !singleLine(challenge) || len(challenge) == 0 || len(challenge) > MaxChallengeName {
		return Policy{}, ErrInvalid
	}
	scopeFields, ok := object(fields["scope"], []string{"sources"}, []string{"sources"})
	if !ok {
		return Policy{}, ErrInvalid
	}
	sources, ok := parseSources(scopeFields["sources"])
	if !ok {
		return Policy{}, ErrInvalid
	}
	flagFields, ok := object(fields["flags"], []string{"declaration", "declared_flags", "formats"}, []string{"declaration", "declared_flags", "formats"})
	if !ok {
		return Policy{}, ErrInvalid
	}
	declarationText, ok := stringScalar(flagFields["declaration"])
	if !ok {
		return Policy{}, ErrInvalid
	}
	var declaration FlagDeclaration
	switch declarationText {
	case "known":
		declaration = FlagDeclarationKnown
	case "no_flag":
		declaration = FlagDeclarationNoFlag
	default:
		return Policy{}, ErrInvalid
	}
	declared, ok := parseDeclaredFlags(flagFields["declared_flags"])
	if !ok || (declaration == FlagDeclarationKnown && len(declared) == 0) || (declaration == FlagDeclarationNoFlag && len(declared) != 0) {
		return Policy{}, ErrInvalid
	}
	formats, ok := parseFormats(flagFields["formats"])
	if !ok {
		return Policy{}, ErrInvalid
	}
	if _, err := artifact.NewRules(declared, formats); err != nil {
		return Policy{}, ErrInvalid
	}
	policy := Policy{challengeName: challenge, declaration: declaration, declaredFlags: declared, formats: formats, sources: sources, valid: true}
	policy.digest = policy.computeDigest()
	return policy, nil
}

// Bound is an opaque mapping from parent-assigned IDs to the exact captured
// paths. Worker responses must carry IDs only; they cannot nominate paths.
type Bound struct {
	policyDigest   [32]byte
	snapshotDigest [32]byte
	scopeDigest    [32]byte
	sources        []sourceBinding
	valid          bool
}

type sourceBinding struct {
	id          uint32
	path        string
	disposition Disposition
	profiles    []string
}

func (Bound) String() string   { return "inspectionpolicy.Bound<redacted>" }
func (Bound) GoString() string { return "inspectionpolicy.Bound<redacted>" }

func (p Policy) Bind(snap snapshot.Snapshot) (Bound, error) {
	if !p.verify() || !snap.Verify() {
		return Bound{}, ErrInvalid
	}
	entries, err := snap.Entries()
	if err != nil || len(entries) == 0 || len(entries) > MaxSources || len(entries) != len(p.sources) {
		return Bound{}, ErrInvalid
	}
	byPath := make(map[string]source, len(p.sources))
	for _, src := range p.sources {
		byPath[src.path] = src
	}
	bound := Bound{policyDigest: p.digest, snapshotDigest: snap.Digest(), sources: make([]sourceBinding, 0, len(entries)), valid: true}
	for i, entry := range entries {
		src, exists := byPath[entry.Name()]
		if !exists {
			return Bound{}, ErrInvalid
		}
		delete(byPath, entry.Name())
		bound.sources = append(bound.sources, sourceBinding{id: uint32(i + 1), path: entry.Name(), disposition: src.disposition, profiles: append([]string(nil), src.profiles...)})
	}
	if len(byPath) != 0 {
		return Bound{}, ErrInvalid
	}
	bound.scopeDigest = scopeDigest(bound.policyDigest, bound.snapshotDigest)
	return bound, nil
}

func (b Bound) Verify(snap snapshot.Snapshot) bool {
	if !b.verify() || !snap.Verify() || snap.Digest() != b.snapshotDigest {
		return false
	}
	entries, err := snap.Entries()
	if err != nil || len(entries) != len(b.sources) {
		return false
	}
	for i, entry := range entries {
		if b.sources[i].id != uint32(i+1) || b.sources[i].path != entry.Name() {
			return false
		}
	}
	return true
}

func (b Bound) Resolve(id uint32) (Source, bool) {
	if !b.verify() || id == 0 || uint64(id) > uint64(len(b.sources)) {
		return Source{}, false
	}
	s := b.sources[id-1]
	if s.id != id {
		return Source{}, false
	}
	return Source{path: s.path, disposition: s.disposition, profiles: append([]string(nil), s.profiles...)}, true
}

func (b Bound) SnapshotDigest() ([32]byte, error) {
	if !b.verify() {
		return [32]byte{}, ErrInvalid
	}
	return b.snapshotDigest, nil
}
func (b Bound) PolicyDigest() ([32]byte, error) {
	if !b.verify() {
		return [32]byte{}, ErrInvalid
	}
	return b.policyDigest, nil
}
func (b Bound) ScopeDigest() ([32]byte, error) {
	if !b.verify() {
		return [32]byte{}, ErrInvalid
	}
	return b.scopeDigest, nil
}

func (p Policy) verify() bool {
	return p.valid && p.digest != ([32]byte{}) && p.computeDigest() == p.digest
}
func (b Bound) verify() bool {
	return b.valid && b.policyDigest != ([32]byte{}) && b.snapshotDigest != ([32]byte{}) && b.scopeDigest == scopeDigest(b.policyDigest, b.snapshotDigest) && len(b.sources) > 0 && len(b.sources) <= MaxSources
}

func (p Policy) computeDigest() [32]byte {
	h := sha256.New()
	write(h, "CTFProof inspection policy v2")
	write(h, SchemaV2)
	write(h, p.challengeName)
	_, _ = h.Write([]byte{byte(p.declaration)})
	flags := append([]string(nil), p.declaredFlags...)
	sort.Strings(flags)
	writeList(h, flags)
	formats := append([]artifact.LiteralFormat(nil), p.formats...)
	sort.Slice(formats, func(i, j int) bool { return formats[i].ID < formats[j].ID })
	writeU64(h, uint64(len(formats)))
	for _, f := range formats {
		write(h, f.ID)
		write(h, f.Prefix)
		write(h, f.Suffix)
		writeU64(h, uint64(f.MaxBodyBytes))
	}
	sources := append([]source(nil), p.sources...)
	sort.Slice(sources, func(i, j int) bool { return sources[i].path < sources[j].path })
	writeU64(h, uint64(len(sources)))
	for _, s := range sources {
		write(h, s.path)
		_, _ = h.Write([]byte{byte(s.disposition)})
		profiles := append([]string(nil), s.profiles...)
		sort.Strings(profiles)
		writeList(h, profiles)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func scopeDigest(policy, snap [32]byte) [32]byte {
	h := sha256.New()
	write(h, "CTFProof V2 scope v1")
	_, _ = h.Write(policy[:])
	_, _ = h.Write(snap[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func write(h hash.Hash, s string) { writeU64(h, uint64(len(s))); _, _ = io.WriteString(h, s) }
func writeList(h hash.Hash, values []string) {
	writeU64(h, uint64(len(values)))
	for _, v := range values {
		write(h, v)
	}
}
func writeU64(h hash.Hash, n uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], n)
	_, _ = h.Write(b[:])
}

func parseSources(node *yaml.Node) ([]source, bool) {
	if node.Kind != yaml.SequenceNode || node.Tag != "!!seq" || len(node.Content) == 0 || len(node.Content) > MaxSources {
		return nil, false
	}
	out := make([]source, 0, len(node.Content))
	seen := make(map[string]bool, len(node.Content))
	player := 0
	knownProfiles := make(map[string]bool)
	for _, profile := range artifact.NewRegistry().Profiles() {
		knownProfiles[profile.Version] = true
	}
	for _, item := range node.Content {
		fields, ok := object(item, []string{"path", "disposition", "profiles"}, []string{"path", "disposition", "profiles"})
		if !ok {
			return nil, false
		}
		p, ok := stringScalar(fields["path"])
		if !ok || !exposure.ValidScopePath(p) || len(p) > limits.MaxPathBytes {
			return nil, false
		}
		for prior := range seen {
			if strings.EqualFold(prior, p) {
				return nil, false
			}
		}
		seen[p] = true
		dispositionText, ok := stringScalar(fields["disposition"])
		if !ok {
			return nil, false
		}
		profiles, ok := stringList(fields["profiles"], 16, true)
		if !ok {
			return nil, false
		}
		for i, name := range profiles {
			if !knownProfiles[name] || (i > 0 && profiles[i-1] >= name) {
				return nil, false
			}
		}
		var disposition Disposition
		switch dispositionText {
		case "player_facing":
			disposition = DispositionPlayerFacing
			player++
			if len(profiles) == 0 {
				return nil, false
			}
		case "author_only":
			disposition = DispositionAuthorOnly
			if len(profiles) != 0 {
				return nil, false
			}
		default:
			return nil, false
		}
		out = append(out, source{path: p, disposition: disposition, profiles: profiles})
	}
	return out, player > 0
}

func parseDeclaredFlags(node *yaml.Node) ([]string, bool) {
	if node.Kind != yaml.SequenceNode || node.Tag != "!!seq" || len(node.Content) > MaxDeclaredFlags {
		return nil, false
	}
	out := make([]string, 0, len(node.Content))
	seen := make(map[string]bool, len(node.Content))
	total := 0
	for _, item := range node.Content {
		fields, ok := object(item, []string{"value"}, []string{"value"})
		if !ok {
			return nil, false
		}
		value, ok := stringScalar(fields["value"])
		if !ok || !singleLine(value) || value == "" || len(value) > MaxDeclaredFlagSize || seen[value] {
			return nil, false
		}
		seen[value] = true
		total += len(value)
		if total > limits.MaxManifestBytes {
			return nil, false
		}
		out = append(out, value)
	}
	return out, true
}

func parseFormats(node *yaml.Node) ([]artifact.LiteralFormat, bool) {
	if node.Kind != yaml.SequenceNode || node.Tag != "!!seq" || len(node.Content) > MaxFormats {
		return nil, false
	}
	out := make([]artifact.LiteralFormat, 0, len(node.Content))
	ids := make(map[string]bool)
	pairs := make(map[string]bool)
	for _, item := range node.Content {
		fields, ok := object(item, []string{"id", "prefix", "suffix", "max_body_bytes"}, []string{"id", "prefix", "suffix", "max_body_bytes"})
		if !ok {
			return nil, false
		}
		id, iok := stringScalar(fields["id"])
		prefix, pok := stringScalar(fields["prefix"])
		suffix, sok := stringScalar(fields["suffix"])
		body, bok := boundedInt(fields["max_body_bytes"])
		if !iok || !safeID(id, MaxFormatID) || !pok || !sok || !singleLine(prefix) || !singleLine(suffix) || len(prefix) == 0 || len(prefix) > MaxDelimiter || len(suffix) == 0 || len(suffix) > MaxDelimiter || !bok || body == 0 || body > MaxFormatBody || ids[id] || pairs[prefix+"\x00"+suffix] {
			return nil, false
		}
		ids[id] = true
		pairs[prefix+"\x00"+suffix] = true
		out = append(out, artifact.LiteralFormat{ID: id, Prefix: prefix, Suffix: suffix, MaxBodyBytes: body})
	}
	if _, err := artifact.NewRules(nil, out); err != nil {
		return nil, false
	}
	return out, true
}

func object(node *yaml.Node, allowed, required []string) (map[string]*yaml.Node, bool) {
	if node == nil || node.Kind != yaml.MappingNode || node.Tag != "!!map" || len(node.Content)%2 != 0 {
		return nil, false
	}
	allow := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		allow[k] = true
	}
	out := make(map[string]*yaml.Node, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		key, ok := stringScalar(node.Content[i])
		if !ok || !allow[key] || out[key] != nil {
			return nil, false
		}
		out[key] = node.Content[i+1]
	}
	for _, k := range required {
		if out[k] == nil {
			return nil, false
		}
	}
	return out, true
}
func stringScalar(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!str" || !utf8.ValidString(n.Value) {
		return "", false
	}
	return n.Value, true
}
func stringList(n *yaml.Node, max int, allowEmpty bool) ([]string, bool) {
	if n == nil || n.Kind != yaml.SequenceNode || n.Tag != "!!seq" || len(n.Content) > max || (!allowEmpty && len(n.Content) == 0) {
		return nil, false
	}
	out := make([]string, 0, len(n.Content))
	for _, item := range n.Content {
		v, ok := stringScalar(item)
		if !ok || !safeID(v, MaxFormatID) {
			return nil, false
		}
		out = append(out, v)
	}
	sort.Strings(out)
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, false
		}
	}
	return out, true
}
func boundedInt(n *yaml.Node) (uint32, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag != "!!int" || n.Value == "" || n.Value[0] == '0' || len(n.Value) > 3 {
		return 0, false
	}
	for _, r := range n.Value {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(n.Value, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}
func safeID(s string, max int) bool {
	if len(s) == 0 || len(s) > max || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, r := range s[1:] {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}
func singleLine(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}
func validTree(n *yaml.Node, count *uint32) bool {
	if n == nil || *count == ^uint32(0) {
		return false
	}
	*count++
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Alias != nil || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	switch n.Kind {
	case yaml.DocumentNode:
	case yaml.MappingNode:
	case yaml.SequenceNode:
	case yaml.ScalarNode:
	default:
		return false
	}
	for _, c := range n.Content {
		if !validTree(c, count) {
			return false
		}
	}
	return true
}
