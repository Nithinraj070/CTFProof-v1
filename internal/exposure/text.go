package exposure

import (
	"bytes"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"ctfproof.local/ctfproof/internal/report"
)

const (
	RuleExactFlag  = "FLAG-EXACT-DECLARED"
	RuleFlagFormat = "FLAG-FORMAT-CANDIDATE"
	Redacted       = "[REDACTED]"
	// Cap output independently of source bytes. Exhaustion is incomplete.
	maxRootFindings = 4096
)

type ruleCode uint8

const (
	exactFlag ruleCode = 1 + iota
	flagFormat
	privateKey
	githubToken
	gitlabToken
	awsSecret
	genericSecret
	databaseURI
	credentialPath
	solutionPath
)

type textStatus uint8

const (
	textScanned textStatus = 1 + iota
	textInvalid
	textFindingLimit
	textUnsupported
)

// A worker hit contains a rule and byte offset, with no matched bytes or
// caller-supplied locations. The parent resolves line and column.
type textHit struct {
	Offset uint32
	Rule   ruleCode
}

type textMatch struct {
	Line   uint32
	Column uint32
	Rule   ruleCode
}

func scanText(data []byte, policy Policy, allowance int) ([]textHit, textStatus) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, textInvalid
	}
	hits := make([]textHit, 0, min(allowance, 16))
	seen := make(map[textHit]struct{})
	emit := func(rule ruleCode, start, _ int) bool {
		h := textHit{uint32(start), rule}
		if _, ok := seen[h]; ok {
			return true
		}
		if len(hits) == allowance {
			return false
		}
		seen[h] = struct{}{}
		hits = append(hits, h)
		return true
	}
	status := textScanned
	if !visitMatches(data, policy, emit) || !visitCredentials(data, emit) {
		status = textFindingLimit
	} else {
		status = visitPEM(data, emit)
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Offset != hits[j].Offset {
			return hits[i].Offset < hits[j].Offset
		}
		return hits[i].Rule < hits[j].Rule
	})
	return hits, status
}

func locateMatches(data []byte, hits []textHit) ([]textMatch, error) {
	matches := make([]textMatch, 0, len(hits))
	line, column := uint32(1), uint32(1)
	offset := 0
	previousCR := false
	for _, h := range hits {
		if uint64(h.Offset) >= uint64(len(data)) || int(h.Offset) < offset || !utf8.RuneStart(data[h.Offset]) {
			return nil, ErrInvalidPolicy
		}
		for offset < int(h.Offset) {
			r, size := utf8.DecodeRune(data[offset:])
			if r == utf8.RuneError && size == 1 {
				return nil, ErrInvalidPolicy
			}
			offset += size
			switch {
			case r == '\n' && previousCR:
			case lineBreak(r):
				line++
				column = 1
			default:
				column++
			}
			previousCR = r == '\r'
		}
		r, size := utf8.DecodeRune(data[offset:])
		if size == 0 || r == utf8.RuneError && size == 1 || lineBreak(r) {
			return nil, ErrInvalidPolicy
		}
		matches = append(matches, textMatch{Line: line, Column: column, Rule: h.Rule})
	}
	return matches, nil
}

// visitMatches visits literal matches without copying the matched bytes. The
// first suffix after a prefix determines the body, including an empty body.
func visitMatches(data []byte, policy Policy, emit func(ruleCode, int, int) bool) bool {
	for _, flag := range policy.declaredFlags {
		if !visitLiteral(data, flag, func(start, end int) bool { return emit(exactFlag, start, end) }) {
			return false
		}
	}
	for _, format := range policy.flagFormats {
		if !visitLiteral(data, format.prefix, func(start, body int) bool {
			end := min(len(data), body+int(format.maxBodyBytes)+len(format.suffix))
			suffix := bytes.Index(data[body:end], []byte(format.suffix))
			return suffix <= 0 || containsLineBreak(data[body:body+suffix]) ||
				emit(flagFormat, start, body+suffix+len(format.suffix))
		}) {
			return false
		}
	}
	return true
}

func visitLiteral(data []byte, literal string, emit func(int, int) bool) bool {
	if literal == "" {
		return true
	}
	for at := 0; at < len(data); {
		start := bytes.Index(data[at:], []byte(literal))
		if start < 0 {
			break
		}
		start += at
		if !emit(start, start+len(literal)) {
			return false
		}
		at = start + 1
	}
	return true
}

func lineBreak(r rune) bool {
	return r == '\r' || r == '\n' || r == '\u0085' || r == '\u2028' || r == '\u2029'
}

func containsLineBreak(data []byte) bool {
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if lineBreak(r) {
			return true
		}
		data = data[size:]
	}
	return false
}

func pathRedactions(name string, policy Policy) uint32 {
	data := []byte(name)
	mask := credentialPathRedactions(name)
	mark := func(start, end int) bool {
		mask |= pathSpanMask(data, start, end)
		return true
	}
	visitMatches(data, policy, func(_ ruleCode, start, end int) bool { return mark(start, end) })
	for _, f := range policy.flagFormats {
		visitLiteral(data, f.prefix, mark)
		visitLiteral(data, f.suffix, mark)
	}
	for _, e := range policy.exceptions {
		visitLiteral(data, e.reason, mark)
	}
	return mask
}

// SafeSourceLocation applies policy-independent credential redaction before a
// path is exposed by metadata-only discovery. Policy-derived redactions are
// applied later by the trusted validation pipeline.
func SafeSourceLocation(name string) string {
	if !validCanonicalPath(name) {
		return "[UNSAFE PATH]"
	}
	return sanitizedPath(name, credentialPathRedactions(name))
}

// Credential patterns are policy independent. The parent applies this mask
// from its own names even when a worker omits the corresponding bits.
func credentialPathRedactions(name string) uint32 {
	var mask uint32
	for i, part := range strings.Split(name, "/") {
		redact := func(_ ruleCode, _, _ int) bool {
			mask |= 1 << i
			return false
		}
		if !visitCredentialContexts([]byte(part), true, redact) {
			continue
		}
		// A versioned token may be followed by a filename extension. Keep
		// dots inside token bodies when matching routable and JWT forms.
		for stem := part; ; {
			ext := path.Ext(stem)
			if ext == "" || len(ext) == len(stem) {
				break
			}
			stem = strings.TrimSuffix(stem, ext)
			if !visitCredentialContexts([]byte(stem), true, redact) {
				break
			}
		}
	}
	data := []byte(name)
	visitCredentials(data, func(_ ruleCode, start, end int) bool {
		mask |= pathSpanMask(data, start, end)
		return true
	})
	return mask
}

func pathSpanMask(data []byte, start, end int) uint32 {
	first := bytes.Count(data[:start], []byte{'/'})
	last := bytes.Count(data[:end], []byte{'/'})
	var mask uint32
	for i := first; i <= last; i++ {
		mask |= 1 << i
	}
	return mask
}

func isSupportedText(name string) bool {
	base := strings.ToLower(path.Base(name))
	if strings.HasPrefix(base, ".env.") {
		return true
	}
	if ext := path.Ext(base); ext == ".example" || ext == ".sample" || ext == ".template" {
		base = strings.TrimSuffix(base, ext)
	}
	switch base {
	case "dockerfile", "containerfile", "makefile", "gnumakefile", "jenkinsfile", ".gitignore", ".dockerignore", ".editorconfig",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk":
		return true
	}
	switch path.Ext(base) {
	case ".txt", ".md", ".rst", ".log", ".csv", ".tsv", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf",
		".env", ".pem", ".key", ".properties", ".xml", ".npmrc", ".pypirc", ".netrc",
		".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hxx",
		".java", ".kt", ".kts", ".sh", ".bash", ".zsh", ".ps1", ".sql", ".rb", ".php", ".pl", ".lua", ".asm", ".s", ".html",
		".htm", ".css", ".scss", ".sass", ".less", ".vue", ".svelte":
		return true
	}
	return false
}

func findingAt(location string, match textMatch) report.ExposureFinding {
	severity := "WARNING"
	switch match.Rule {
	case exactFlag, privateKey, githubToken, gitlabToken, awsSecret:
		severity = "BLOCKER"
	}
	return report.ExposureFinding{RuleID: requiredRuleIDs[match.Rule-1], Severity: severity,
		Path: location, Line: match.Line, Column: match.Column, Evidence: Redacted}
}

func pathFindingCount(name string) int {
	flags := pathRules(name)
	return int(flags&1) + int(flags>>1)
}

func appendPathFindings(out []report.ExposureFinding, name, location string) []report.ExposureFinding {
	flags := pathRules(name)
	for i := range uint8(2) {
		if flags&(1<<i) != 0 {
			out = append(out, findingAt(location, textMatch{Line: 1, Column: 1, Rule: credentialPath + ruleCode(i)}))
		}
	}
	return out
}

// RedactReportLocations applies the fixed fallback when content may contain a
// matched value that cannot be recognized in isolation in a name. For example,
// a password value in one ZIP can also occur in the name of an unrelated file.
// No worker sends raw matched values to enable cross-source comparisons.
func RedactReportLocations(result *report.Result) {
	if result == nil {
		return
	}
	if result.Exposure == nil {
		for i := range result.Archives {
			result.Archives[i].Name = Redacted
		}
		return
	}
	redact := !result.Coverage.Complete
	for _, finding := range result.Exposure.Findings {
		switch finding.RuleID {
		case RuleExactFlag, requiredRuleIDs[credentialPath-1], requiredRuleIDs[solutionPath-1]:
			// These cases are safe with component masks for declared flags.
		default:
			redact = true
		}
	}
	if !redact {
		return
	}
	for i := range result.Exposure.Findings {
		finding := &result.Exposure.Findings[i]
		finding.Path = Redacted
		if finding.Member != "" {
			finding.Member = Redacted
		}
	}
	for i := range result.Exposure.Exceptions {
		result.Exposure.Exceptions[i].Path = Redacted
	}
	for i := range result.Exposure.Sources {
		result.Exposure.Sources[i].Path = Redacted
	}
	for i := range result.Exposure.Members.Items {
		result.Exposure.Members.Items[i].Archive = Redacted
		result.Exposure.Members.Items[i].Member = Redacted
	}
	for i := range result.Archives {
		result.Archives[i].Name = Redacted
	}
}
