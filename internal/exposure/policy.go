package exposure

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
	yaml "go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

var ErrInvalidPolicy = errors.New("exposure policy is invalid or incomplete")

const (
	PolicySchemaV1       = "ctfproof.exposure/v1"
	PolicyRuleSetV1      = "ctfproof-exposure-rules/v1"
	MaxPolicyPaths       = limits.MaxFiles
	MaxDeclaredFlags     = 128
	MaxDeclaredFlagBytes = 256
	MaxFlagFormats       = 16
	MaxFormatIDBytes     = 64
	MaxDelimiterBytes    = 32
	MaxFormatBodyBytes   = 128
	MaxPolicyExceptions  = 128
	MaxExceptionReason   = 256
)

var requiredRuleIDs = [...]string{
	"FLAG-EXACT-DECLARED",
	"FLAG-FORMAT-CANDIDATE",
	"SECRET-PEM-PRIVATE-KEY",
	"SECRET-GITHUB-TOKEN",
	"SECRET-GITLAB-TOKEN",
	"SECRET-AWS-ACCESS-SECRET",
	"SECRET-GENERIC-ASSIGNMENT",
	"SECRET-DB-CONNECTION-STRING",
	"PATH-CREDENTIAL-MATERIAL",
	"PATH-SOLUTION-MATERIAL",
}

// mandatoryV1DetectorSetComplete is a reviewed build-time gate. All ten rules
// are registered in requiredRuleIDs, have positive and negative synthetic
// tests in secret_rules_test/text_test, and run on root text plus ZIP members
// in TestCLIWithMemberParityAndRedaction. Callers cannot change it at runtime.
const mandatoryV1DetectorSetComplete = true

func V1DetectorSetComplete() bool { return mandatoryV1DetectorSetComplete }

// FlagFormat is a bounded literal prefix/suffix candidate rule. Its values
// are sensitive policy input and must not be printed or included in reports.
type FlagFormat struct {
	id           string
	prefix       string
	suffix       string
	maxBodyBytes uint16
}

func (f FlagFormat) ID() string           { return f.id }
func (f FlagFormat) Prefix() string       { return f.prefix }
func (f FlagFormat) Suffix() string       { return f.suffix }
func (f FlagFormat) MaxBodyBytes() uint16 { return f.maxBodyBytes }
func (FlagFormat) String() string         { return "exposure.FlagFormat<redacted>" }
func (FlagFormat) GoString() string       { return "exposure.FlagFormat<redacted>" }
func (FlagFormat) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "exposure.FlagFormat<redacted>")
}

// Exception records an owner's acknowledgement. It never suppresses or
// changes a finding. The reason is user-authored and is redacted before output.
type Exception struct {
	rule   string
	path   string
	reason string
}

func (e Exception) Rule() string   { return e.rule }
func (e Exception) Path() string   { return e.path }
func (e Exception) Reason() string { return e.reason }
func (Exception) String() string   { return "exposure.Exception<redacted>" }
func (Exception) GoString() string { return "exposure.Exception<redacted>" }
func (Exception) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "exposure.Exception<redacted>")
}

// Policy contains only validated policy data. Fields are private so callers
// cannot construct policy evidence by setting exported fields. Accessors
// return copies; String and GoString never reveal declared flag values.
type Policy struct {
	playerPaths   []string
	authorOnly    []string
	declaredFlags []string
	flagFormats   []FlagFormat
	exceptions    []Exception
	digest        [32]byte
	valid         bool
}

func ParsePolicy(data []byte) (Policy, error) {
	if len(data) == 0 || uint64(len(data)) > limits.MaxManifestBytes || !utf8.Valid(data) {
		return Policy{}, ErrInvalidPolicy
	}
	for _, b := range data {
		if b == 0 {
			return Policy{}, ErrInvalidPolicy
		}
	}

	loader, err := yaml.NewLoader(bytes.NewReader(data),
		yaml.WithUniqueKeys(true),
		yaml.WithPlugin(loaderlimits.New(
			loaderlimits.DepthValue(limits.MaxYAMLDepth),
			loaderlimits.AliasValue(0),
		)),
	)
	if err != nil {
		return Policy{}, ErrInvalidPolicy
	}
	var root yaml.Node
	if err := loader.Load(&root); err != nil {
		return Policy{}, ErrInvalidPolicy
	}
	var extraDocument yaml.Node
	if err := loader.Load(&extraDocument); !errors.Is(err, io.EOF) {
		return Policy{}, ErrInvalidPolicy
	}

	var nodes uint32
	if !validPolicyTree(&root, &nodes) || nodes > limits.MaxYAMLNodes ||
		root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return Policy{}, ErrInvalidPolicy
	}

	rootNode := root.Content[0]
	fields, ok := strictFields(rootNode,
		[]string{"schema_version", "player_paths", "author_only_paths", "declared_flags", "flag_formats", "exceptions"},
		[]string{"schema_version", "player_paths", "author_only_paths", "declared_flags", "flag_formats"},
	)
	if !ok {
		return Policy{}, ErrInvalidPolicy
	}
	schemaVersion, ok := stringValue(fields["schema_version"])
	if !ok || schemaVersion != PolicySchemaV1 {
		return Policy{}, ErrInvalidPolicy
	}

	playerPaths, ok := stringSequence(fields["player_paths"], true)
	if !ok {
		return Policy{}, ErrInvalidPolicy
	}
	authorOnly, ok := stringSequence(fields["author_only_paths"], false)
	if !ok {
		return Policy{}, ErrInvalidPolicy
	}
	if len(playerPaths)+len(authorOnly) > MaxPolicyPaths || !uniquePaths(playerPaths, authorOnly) {
		return Policy{}, ErrInvalidPolicy
	}
	declaredFlags, ok := parseDeclaredFlags(fields["declared_flags"])
	if !ok {
		return Policy{}, ErrInvalidPolicy
	}
	flagFormats, ok := parseFlagFormats(fields["flag_formats"])
	if !ok {
		return Policy{}, ErrInvalidPolicy
	}
	var exceptions []Exception
	if exceptionNode, exists := fields["exceptions"]; exists {
		exceptions, ok = parseExceptions(exceptionNode, playerPaths)
		if !ok {
			return Policy{}, ErrInvalidPolicy
		}
	}

	policy := Policy{
		playerPaths:   append([]string(nil), playerPaths...),
		authorOnly:    append([]string(nil), authorOnly...),
		declaredFlags: append([]string(nil), declaredFlags...),
		flagFormats:   append([]FlagFormat(nil), flagFormats...),
		exceptions:    append([]Exception(nil), exceptions...),
		valid:         true,
	}
	policy.digest = policy.computeDigest()
	return policy, nil
}

func MandatoryRuleIDs() []string {
	return append([]string(nil), requiredRuleIDs[:]...)
}

func (p Policy) PlayerPaths() []string {
	return append([]string(nil), p.playerPaths...)
}

func (p Policy) AuthorOnlyPaths() []string {
	return append([]string(nil), p.authorOnly...)
}

func (p Policy) DeclaredFlags() []string {
	return append([]string(nil), p.declaredFlags...)
}

func (p Policy) FlagFormats() []FlagFormat {
	return append([]FlagFormat(nil), p.flagFormats...)
}

func (p Policy) Exceptions() []Exception {
	return append([]Exception(nil), p.exceptions...)
}

func (p Policy) HasDeclaredFlags() bool {
	return p.verify() && len(p.declaredFlags) != 0
}

func (p Policy) CanonicalDigest() ([32]byte, error) {
	if !p.verify() {
		return [32]byte{}, ErrInvalidPolicy
	}
	return p.digest, nil
}

// ScopeDigest binds the complete policy to an immutable snapshot identity.
// The digest is for trusted internal authorization and must not be treated as
// proof that declared flags are safe to publish.
func (p Policy) ScopeDigest(snapshotDigest [32]byte) ([32]byte, error) {
	if !p.verify() || snapshotDigest == ([32]byte{}) {
		return [32]byte{}, ErrInvalidPolicy
	}
	return scopeDigest(p.digest, snapshotDigest), nil
}

func scopeDigest(policyDigest, snapshotDigest [32]byte) [32]byte {
	h := sha256.New()
	writeString(h, "CTFProof exposure scope v1")
	_, _ = h.Write(policyDigest[:])
	_, _ = h.Write(snapshotDigest[:])
	return sum256(h)
}

type SourceID uint32

type SourceDisposition uint8

const (
	SourcePlayerFacing SourceDisposition = iota + 1
	SourceAuthorOnly
)

type boundSource struct {
	id          SourceID
	path        string
	disposition SourceDisposition
}

// BoundPolicy ties exact policy scope to one verified immutable snapshot.
// Source IDs are parent-created; workers must never choose or return paths.
type BoundPolicy struct {
	policy         Policy
	snapshotDigest [32]byte
	policyDigest   [32]byte
	scopeDigest    [32]byte
	sources        []boundSource
	isolated       bool // source dispositions were received over the trusted worker protocol
	declared       bool
	valid          bool
}

func (p Policy) BindSnapshot(snap snapshot.Snapshot) (BoundPolicy, error) {
	if !p.verify() || !snap.Verify() {
		return BoundPolicy{}, ErrInvalidPolicy
	}
	entries, err := snap.Entries()
	if err != nil || len(entries) == 0 || len(entries) > limits.MaxFiles {
		return BoundPolicy{}, ErrInvalidPolicy
	}

	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	sources, err := p.bindSourceNames(names)
	if err != nil {
		return BoundPolicy{}, err
	}
	return BoundPolicy{
		policy:         clonePolicy(p),
		snapshotDigest: snap.Digest(),
		policyDigest:   p.digest,
		scopeDigest:    scopeDigest(p.digest, snap.Digest()),
		sources:        sources,
		declared:       len(p.declaredFlags) != 0,
		valid:          true,
	}, nil
}

// bindSourceNames is shared by snapshot binding and the isolated policy parser.
// The worker receives the parent's ordered snapshot names and verifies policy
// scope without acquiring a filesystem handle.
func (p Policy) bindSourceNames(names []string) ([]boundSource, error) {
	player := make(map[string]struct{}, len(p.playerPaths))
	for _, name := range p.playerPaths {
		player[name] = struct{}{}
	}
	author := make(map[string]struct{}, len(p.authorOnly))
	for _, name := range p.authorOnly {
		author[name] = struct{}{}
	}
	if len(names) != len(player)+len(author) {
		return nil, ErrInvalidPolicy
	}
	sources := make([]boundSource, 0, len(names))
	for i, name := range names {
		disposition := SourceDisposition(0)
		if _, ok := player[name]; ok {
			disposition = SourcePlayerFacing
			delete(player, name)
		}
		if _, ok := author[name]; ok {
			if disposition != 0 {
				return nil, ErrInvalidPolicy
			}
			disposition = SourceAuthorOnly
			delete(author, name)
		}
		if disposition == 0 {
			return nil, ErrInvalidPolicy
		}
		sources = append(sources, boundSource{id: SourceID(i + 1), path: name, disposition: disposition})
	}
	return sources, nil
}

func (b BoundPolicy) Verify(snap snapshot.Snapshot) bool {
	if !b.validDigests() || snap.Digest() != b.snapshotDigest {
		return false
	}
	if b.isolated {
		entries, err := snap.Entries()
		if err != nil || len(entries) != len(b.sources) {
			return false
		}
		for i, entry := range entries {
			name, _, ok := b.ResolveSourceID(SourceID(i + 1))
			if !ok || name != entry.Name() || !validCanonicalPath(name) {
				return false
			}
		}
		return true
	}
	rebound, err := b.policy.BindSnapshot(snap)
	if err != nil || rebound.scopeDigest != b.scopeDigest || rebound.policyDigest != b.policyDigest || len(rebound.sources) != len(b.sources) {
		return false
	}
	for i := range b.sources {
		if b.sources[i] != rebound.sources[i] {
			return false
		}
	}
	return true
}

func (b BoundPolicy) SnapshotDigest() ([32]byte, error) {
	if !b.validDigests() {
		return [32]byte{}, ErrInvalidPolicy
	}
	return b.snapshotDigest, nil
}

func (b BoundPolicy) PolicyDigest() ([32]byte, error) {
	if !b.validDigests() {
		return [32]byte{}, ErrInvalidPolicy
	}
	return b.policyDigest, nil
}

func (b BoundPolicy) ScopeDigest() ([32]byte, error) {
	if !b.validDigests() {
		return [32]byte{}, ErrInvalidPolicy
	}
	return b.scopeDigest, nil
}

func (b BoundPolicy) HasDeclaredFlags() bool {
	return b.validDigests() && b.declared
}

func (b BoundPolicy) validDigests() bool {
	return b.valid && b.policyDigest != ([32]byte{}) && b.snapshotDigest != ([32]byte{}) &&
		b.scopeDigest == scopeDigest(b.policyDigest, b.snapshotDigest) &&
		(b.isolated || b.policy.verify() && b.policy.digest == b.policyDigest)
}

// PlayerSourceIDs returns the IDs from the immutable binding. Callers must
// verify the binding against the active snapshot once at the inspection-stage
// boundary before using IDs or resolving worker findings.
func (b BoundPolicy) PlayerSourceIDs() []SourceID {
	if !b.valid {
		return nil
	}
	ids := make([]SourceID, 0, len(b.sources))
	for _, source := range b.sources {
		if source.disposition == SourcePlayerFacing {
			ids = append(ids, source.id)
		}
	}
	return ids
}

// ResolveSourceID maps a worker ID through the parent's immutable source
// table. Verify the binding against the active snapshot once before accepting
// any IDs from the worker response; never accept worker-supplied paths.
func (b BoundPolicy) ResolveSourceID(id SourceID) (string, SourceDisposition, bool) {
	if !b.valid || id == 0 {
		return "", 0, false
	}
	index := uint64(id - 1)
	if index >= uint64(len(b.sources)) {
		return "", 0, false
	}
	source := b.sources[index]
	if source.id != id || (source.disposition != SourcePlayerFacing && source.disposition != SourceAuthorOnly) {
		return "", 0, false
	}
	return source.path, source.disposition, true
}

func (p Policy) String() string        { return "exposure.Policy<redacted>" }
func (p Policy) GoString() string      { return "exposure.Policy<redacted>" }
func (b BoundPolicy) String() string   { return "exposure.BoundPolicy<redacted>" }
func (b BoundPolicy) GoString() string { return "exposure.BoundPolicy<redacted>" }
func (Policy) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "exposure.Policy<redacted>")
}
func (BoundPolicy) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "exposure.BoundPolicy<redacted>")
}

func (p Policy) verify() bool {
	return p.valid && len(p.playerPaths) != 0 && p.digest != ([32]byte{}) && p.computeDigest() == p.digest
}

func clonePolicy(p Policy) Policy {
	p.playerPaths = append([]string(nil), p.playerPaths...)
	p.authorOnly = append([]string(nil), p.authorOnly...)
	p.declaredFlags = append([]string(nil), p.declaredFlags...)
	p.flagFormats = append([]FlagFormat(nil), p.flagFormats...)
	p.exceptions = append([]Exception(nil), p.exceptions...)
	return p
}

func (p Policy) computeDigest() [32]byte {
	h := sha256.New()
	writeString(h, "CTFProof exposure policy v1")
	writeString(h, PolicySchemaV1)
	writeString(h, PolicyRuleSetV1)

	writeSortedStrings(h, p.playerPaths)
	writeSortedStrings(h, p.authorOnly)
	writeSortedStrings(h, p.declaredFlags)

	formats := append([]FlagFormat(nil), p.flagFormats...)
	sort.Slice(formats, func(i, j int) bool { return formats[i].id < formats[j].id })
	writeCount(h, uint64(len(formats)))
	for _, format := range formats {
		writeString(h, format.id)
		writeString(h, format.prefix)
		writeString(h, format.suffix)
		writeCount(h, uint64(format.maxBodyBytes))
	}

	exceptions := append([]Exception(nil), p.exceptions...)
	sort.Slice(exceptions, func(i, j int) bool {
		if exceptions[i].rule != exceptions[j].rule {
			return exceptions[i].rule < exceptions[j].rule
		}
		if exceptions[i].path != exceptions[j].path {
			return exceptions[i].path < exceptions[j].path
		}
		return exceptions[i].reason < exceptions[j].reason
	})
	writeCount(h, uint64(len(exceptions)))
	for _, exception := range exceptions {
		writeString(h, exception.rule)
		writeString(h, exception.path)
		writeString(h, exception.reason)
	}
	return sum256(h)
}

func validPolicyTree(root *yaml.Node, count *uint32) bool {
	if root == nil || count == nil || *count == ^uint32(0) {
		return false
	}
	(*count)++
	if root.Anchor != "" || root.Kind == yaml.AliasNode || root.Alias != nil || root.Style&yaml.TaggedStyle != 0 {
		return false
	}
	switch root.Kind {
	case yaml.DocumentNode:
		if root.Tag != "" && root.Tag != "!!doc" {
			return false
		}
	case yaml.MappingNode:
		if root.Tag != "!!map" || len(root.Content)%2 != 0 {
			return false
		}
	case yaml.SequenceNode:
		if root.Tag != "!!seq" {
			return false
		}
	case yaml.ScalarNode:
		if root.Tag != "!!str" && root.Tag != "!!int" {
			return false
		}
	default:
		return false
	}
	for _, child := range root.Content {
		if !validPolicyTree(child, count) {
			return false
		}
	}
	return true
}

func strictFields(node *yaml.Node, allowed, required []string) (map[string]*yaml.Node, bool) {
	if node == nil || node.Kind != yaml.MappingNode || node.Tag != "!!map" || len(node.Content)%2 != 0 {
		return nil, false
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allowedSet[key] = struct{}{}
	}
	fields := make(map[string]*yaml.Node, len(allowed))
	for i := 0; i < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		key, ok := stringValue(keyNode)
		if !ok || valueNode == nil {
			return nil, false
		}
		if _, known := allowedSet[key]; !known {
			return nil, false
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		fields[key] = valueNode
	}
	for _, key := range required {
		if _, exists := fields[key]; !exists {
			return nil, false
		}
	}
	return fields, true
}

func stringValue(node *yaml.Node) (string, bool) {
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!str" || node.Anchor != "" || !utf8.ValidString(node.Value) {
		return "", false
	}
	return node.Value, true
}

func stringSequence(node *yaml.Node, requireNonEmpty bool) ([]string, bool) {
	if node == nil || node.Kind != yaml.SequenceNode || node.Tag != "!!seq" || len(node.Content) > MaxPolicyPaths {
		return nil, false
	}
	if requireNonEmpty && len(node.Content) == 0 {
		return nil, false
	}
	values := make([]string, 0, len(node.Content))
	for _, child := range node.Content {
		value, ok := stringValue(child)
		if !ok || !validCanonicalPath(value) {
			return nil, false
		}
		values = append(values, value)
	}
	return values, true
}

func parseDeclaredFlags(node *yaml.Node) ([]string, bool) {
	if node == nil || node.Kind != yaml.SequenceNode || node.Tag != "!!seq" || len(node.Content) > MaxDeclaredFlags {
		return nil, false
	}
	flags := make([]string, 0, len(node.Content))
	seen := make(map[string]struct{}, len(node.Content))
	totalBytes := 0
	for _, child := range node.Content {
		fields, ok := strictFields(child, []string{"value"}, []string{"value"})
		if !ok {
			return nil, false
		}
		value, ok := stringValue(fields["value"])
		if !ok || value == "" || len(value) > MaxDeclaredFlagBytes || !safeSingleLine(value) {
			return nil, false
		}
		if _, duplicate := seen[value]; duplicate {
			return nil, false
		}
		seen[value] = struct{}{}
		totalBytes += len(value)
		if totalBytes > int(limits.MaxManifestBytes) {
			return nil, false
		}
		flags = append(flags, value)
	}
	return flags, true
}

func parseFlagFormats(node *yaml.Node) ([]FlagFormat, bool) {
	if node == nil || node.Kind != yaml.SequenceNode || node.Tag != "!!seq" || len(node.Content) > MaxFlagFormats {
		return nil, false
	}
	formats := make([]FlagFormat, 0, len(node.Content))
	ids := make(map[string]struct{}, len(node.Content))
	pairs := make(map[string]struct{}, len(node.Content))
	for _, child := range node.Content {
		fields, ok := strictFields(child,
			[]string{"id", "prefix", "suffix", "max_body_bytes"},
			[]string{"id", "prefix", "suffix", "max_body_bytes"},
		)
		if !ok {
			return nil, false
		}
		id, idOK := stringValue(fields["id"])
		prefix, prefixOK := stringValue(fields["prefix"])
		suffix, suffixOK := stringValue(fields["suffix"])
		maxBodyBytes, bodyOK := boundedBodySize(fields["max_body_bytes"])
		if !idOK || !validFormatID(id) || !prefixOK || !suffixOK ||
			!safeSingleLine(prefix) || !safeSingleLine(suffix) ||
			len(prefix) == 0 || len(prefix) > MaxDelimiterBytes ||
			len(suffix) == 0 || len(suffix) > MaxDelimiterBytes || !bodyOK {
			return nil, false
		}
		if _, duplicate := ids[id]; duplicate {
			return nil, false
		}
		pair := prefix + "\x00" + suffix
		if _, duplicate := pairs[pair]; duplicate {
			return nil, false
		}
		ids[id] = struct{}{}
		pairs[pair] = struct{}{}
		formats = append(formats, FlagFormat{id: id, prefix: prefix, suffix: suffix, maxBodyBytes: maxBodyBytes})
	}
	return formats, true
}

func boundedBodySize(node *yaml.Node) (uint16, bool) {
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!int" || node.Value == "" || node.Value[0] == '0' || len(node.Value) > 3 {
		return 0, false
	}
	for _, r := range node.Value {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(node.Value, 10, 16)
	if err != nil || value == 0 || value > MaxFormatBodyBytes {
		return 0, false
	}
	return uint16(value), true
}

func parseExceptions(node *yaml.Node, playerPaths []string) ([]Exception, bool) {
	if node == nil || node.Kind != yaml.SequenceNode || node.Tag != "!!seq" || len(node.Content) > MaxPolicyExceptions {
		return nil, false
	}
	playerSet := make(map[string]struct{}, len(playerPaths))
	for _, name := range playerPaths {
		playerSet[name] = struct{}{}
	}
	knownRules := make(map[string]struct{}, len(requiredRuleIDs))
	for _, rule := range requiredRuleIDs {
		knownRules[rule] = struct{}{}
	}
	exceptions := make([]Exception, 0, len(node.Content))
	seen := make(map[string]struct{}, len(node.Content))
	for _, child := range node.Content {
		fields, ok := strictFields(child,
			[]string{"rule", "path", "reason"},
			[]string{"rule", "path", "reason"},
		)
		if !ok {
			return nil, false
		}
		rule, ruleOK := stringValue(fields["rule"])
		name, pathOK := stringValue(fields["path"])
		reason, reasonOK := stringValue(fields["reason"])
		if !ruleOK || !pathOK || !reasonOK || !validRuleID(rule) || !validCanonicalPath(name) ||
			!safeSingleLine(reason) || strings.TrimSpace(reason) == "" || len(reason) > MaxExceptionReason {
			return nil, false
		}
		if _, known := knownRules[rule]; !known {
			return nil, false
		}
		if _, player := playerSet[name]; !player {
			return nil, false
		}
		key := rule + "\x00" + name
		for prior := range seen {
			if strings.EqualFold(prior, key) {
				return nil, false
			}
		}
		seen[key] = struct{}{}
		exceptions = append(exceptions, Exception{rule: rule, path: name, reason: reason})
	}
	return exceptions, true
}

func validRuleID(rule string) bool {
	for _, required := range requiredRuleIDs {
		if rule == required {
			return true
		}
	}
	return false
}

func validCanonicalPath(name string) bool {
	if name == "" || len(name) > limits.MaxPathBytes || !utf8.ValidString(name) || !fs.ValidPath(name) ||
		path.IsAbs(name) || path.Clean(name) != name || !securefs.ValidateRelativeName(name) ||
		strings.ContainsAny(name, "*?<>|\"") {
		return false
	}
	if strings.Count(name, "/") >= limits.MaxPathDepth {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return false
		}
	}
	return true
}

// ValidScopePath exposes the exact canonical path predicate to trusted local
// callers that need to reject unsafe source locations before displaying them.
func ValidScopePath(name string) bool { return validCanonicalPath(name) }

func uniquePaths(player, author []string) bool {
	seen := make([]string, 0, len(player)+len(author))
	for _, group := range [][]string{player, author} {
		for _, name := range group {
			for _, prior := range seen {
				if pathScopeConflict(prior, name) {
					return false
				}
			}
			seen = append(seen, name)
		}
	}
	return true
}

func pathScopeConflict(left, right string) bool {
	leftParts, rightParts := strings.Split(left, "/"), strings.Split(right, "/")
	shared := min(len(leftParts), len(rightParts))
	for i := 0; i < shared; i++ {
		if !strings.EqualFold(leftParts[i], rightParts[i]) {
			return false
		}
	}
	return true
}

func safeSingleLine(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func validFormatID(id string) bool {
	if len(id) == 0 || len(id) > MaxFormatIDBytes || id[0] < 'a' || id[0] > 'z' {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func writeSortedStrings(h hash.Hash, values []string) {
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	writeCount(h, uint64(len(sorted)))
	for _, value := range sorted {
		writeString(h, value)
	}
}

func writeString(h hash.Hash, value string) {
	writeCount(h, uint64(len(value)))
	_, _ = h.Write([]byte(value))
}

func writeCount(h hash.Hash, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = h.Write(encoded[:])
}

func sum256(h hash.Hash) (sum [32]byte) {
	copy(sum[:], h.Sum(nil))
	return sum
}
