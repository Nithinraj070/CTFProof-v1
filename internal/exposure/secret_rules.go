package exposure

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"path"
	"regexp"
	"strings"
)

type emitMatch func(ruleCode, int, int) bool

// These complete, bounded provider grammars are pinned by PolicyRuleSetV1.
// Matching the grammar does not authenticate the token.
const glBody = "[A-Za-z0-9_-]"

type providerRule struct {
	rule   ruleCode
	prefix string
	body   *regexp.Regexp
}

var tokenRules = []providerRule{
	{githubToken, "ghp_", tokenBody("[A-Za-z0-9]{36}")},
	{githubToken, "github_pat_", tokenBody("[A-Za-z0-9_]{82}")},
	{githubToken, "gho_", tokenBody("[A-Za-z0-9]{36}")},
	{githubToken, "ghu_", tokenBody("[A-Za-z0-9]{36}")},
	{githubToken, "ghs_", tokenBody("[A-Za-z0-9]{36}")},
	{githubToken, "ghr_", tokenBody("[A-Za-z0-9]{36}")},
	{gitlabToken, "glpat-", tokenBody(glBody + "{20}|" + glBody + "{27,300}\\.[a-z0-9]{9}")},
	{gitlabToken, "gloas-", tokenBody(glBody + "{64}")},
	{gitlabToken, "gldt-", tokenBody(glBody + "{20}")},
	{gitlabToken, "glrt-", tokenBody(glBody + "{20}|t[0-9]_" + glBody + "{27,300}\\.[a-z0-9]{9}")},
	{gitlabToken, "glrtr-", tokenBody(glBody + "{20}|t[0-9]_" + glBody + "{20}")},
	{gitlabToken, "glcbt-", tokenBody("[A-Za-z0-9]{1,5}_" + glBody + "{20}")},
	{gitlabToken, "gljsrt-", tokenBody(glBody + "{20}")},
	{gitlabToken, "glptt-", tokenBody("[0-9a-f]{40}")},
	{gitlabToken, "glft-", tokenBody(glBody + "{20}")},
	{gitlabToken, "glimt-", tokenBody(glBody + "{25}")},
	{gitlabToken, "glagent-", tokenBody(glBody + "{50}")},
	{gitlabToken, "glwt-", tokenBody(glBody + "{20}")},
	{gitlabToken, "glsoat-", tokenBody(glBody + "{20}")},
	{gitlabToken, "glffct-", tokenBody(glBody + "{20}")},
	{gitlabToken, "_gitlab_session=", tokenBody("[0-9a-z]{32}")},
}

func tokenBody(pattern string) *regexp.Regexp { return regexp.MustCompile("^(?:" + pattern + ")$") }

func digit(b byte) bool { return b >= '0' && b <= '9' }

func tokenChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || digit(b) || b == '-' || b == '_'
}

func allBytes(b []byte, valid func(byte) bool) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !valid(c) {
			return false
		}
	}
	return true
}

func visitCredentials(data []byte, emit emitMatch) bool {
	return visitCredentialContexts(data, false, emit)
}

func credentialStartsAt(data []byte, start int, filename bool) bool {
	if start == 0 {
		return true
	}
	previous := data[start-1]
	return !tokenChar(previous) || filename && (previous == '-' || previous == '_')
}

func visitCredentialContexts(data []byte, filename bool, emit emitMatch) bool {
	for _, rule := range tokenRules {
		if !visitLiteral(data, rule.prefix, func(start, body int) bool {
			if !credentialStartsAt(data, start, filename) {
				return true
			}
			end := body
			for end < len(data) && end-body <= 4096 && (tokenChar(data[end]) || data[end] == '.') {
				end++
			}
			if end-body > 4096 {
				return true
			}
			if end > body && data[end-1] == '.' {
				end--
			}
			word := data[body:end]
			if rule.matchesBody(word) {
				return emit(rule.rule, start, end)
			}
			if filename {
				// A filename can surround the complete token with slug
				// separators. Check candidate ends only for path masking.
				for i, c := range word {
					if (c == '-' || c == '_') && rule.matchesBody(word[:i]) {
						return emit(rule.rule, start, body+i)
					}
				}
			}
			return true
		}) {
			return false
		}
	}
	return visitAssignments(data, filename, emit) && visitDatabaseURIs(data, emit)
}

func (r providerRule) matchesBody(word []byte) bool {
	if r.body.Match(word) {
		return true
	}
	switch r.prefix {
	case "ghs_":
		id, jwt, ok := bytes.Cut(word, []byte{'_'})
		return ok && len(id) <= 20 && allBytes(id, digit) && signedJWTShape(jwt)
	case "glcbt-":
		return signedJWTShape(word)
	default:
		return false
	}
}

func signedJWTShape(data []byte) bool {
	header, body, ok := bytes.Cut(data, []byte{'.'})
	if !ok || len(header) > 512 {
		return false
	}
	payload, signature, ok := bytes.Cut(body, []byte{'.'})
	if !ok || len(signature) < 43 {
		return false
	}
	decode := base64.RawURLEncoding.Strict()
	h, err := decode.DecodeString(string(header))
	var claims struct{ Alg string }
	if err != nil || json.Unmarshal(h, &claims) != nil {
		return false
	}
	switch claims.Alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "HS256", "HS384", "HS512":
	default:
		return false
	}
	p, err := decode.DecodeString(string(payload))
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(p, &fields) != nil || len(fields) == 0 {
		return false
	}
	sig, err := decode.DecodeString(string(signature))
	return err == nil && len(sig) >= 32
}

const assignmentSyntax = "(aws_secret_access_key|password|api_key|client_secret|access_token|secret)['\"]?[ \t]{0,32}[:=][ \t]{0,32}"

var (
	assignment         = regexp.MustCompile("(?i)\\b" + assignmentSyntax)
	filenameAssignment = regexp.MustCompile("(?i)" + assignmentSyntax)
)

func visitAssignments(data []byte, filename bool, emit emitMatch) bool {
	pattern := assignment
	if filename {
		pattern = filenameAssignment
	}
	for from := 0; from < len(data); {
		index := pattern.FindSubmatchIndex(data[from:])
		if index == nil {
			break
		}
		start, valueStart := from+index[0], from+index[1]
		label := data[from+index[2] : from+index[3]]
		from = valueStart
		if !credentialStartsAt(data, start, filename) {
			continue
		}
		value, used := assignmentValue(data[valueStart:])
		if used == 0 || placeholder(value) {
			continue
		}
		rule := genericSecret
		if bytes.EqualFold(label, []byte("aws_secret_access_key")) {
			if len(value) != 40 || !allBytes(value, func(b byte) bool {
				return tokenChar(b) && b != '-' && b != '_' || b == '+' || b == '/' || b == '='
			}) {
				continue
			}
			rule = awsSecret
		}
		if !emit(rule, start, valueStart+used) {
			return false
		}
	}
	return true
}

func assignmentValue(data []byte) ([]byte, int) {
	const limit = 512
	if len(data) == 0 {
		return nil, 0
	}
	if data[0] == '\'' || data[0] == '"' {
		if end := bytes.IndexByte(data[1:min(len(data), limit+2)], data[0]); end >= 0 && !containsLineBreak(data[1:1+end]) {
			return data[1 : 1+end], end + 2
		}
		return nil, 0
	}
	n := bytes.IndexAny(data[:min(len(data), limit+1)], " \t\r\n\u0085\u2028\u2029,;}#'\"")
	if n < 0 {
		n = len(data)
	}
	if n > limit {
		return nil, 0
	}
	return data[:n], n
}

func placeholder(value []byte) bool {
	value = bytes.TrimSpace(value)
	switch strings.ToLower(string(value)) {
	case "", "changeme", "change-me", "placeholder", "example", "redacted", "[redacted]", "null", "none", "true", "false",
		"your_api_key_here", "your_aws_secret_access_key", "your_password", "your_password_here", "your_secret_here":
		return true
	}
	if len(value) == 20 && (bytes.HasPrefix(value, []byte("AKIA")) || bytes.HasPrefix(value, []byte("ASIA"))) &&
		allBytes(value[4:], func(b byte) bool { return digit(b) || b >= 'A' && b <= 'Z' }) {
		return true
	}
	return value[0] == '<' && value[len(value)-1] == '>' || value[0] == '$' ||
		bytes.HasPrefix(value, []byte("{{")) || bytes.HasPrefix(value, []byte("os.Getenv("))
}

var databaseScheme = regexp.MustCompile("(?i)\\b(?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?)://")

func visitDatabaseURIs(data []byte, emit emitMatch) bool {
	for from := 0; from < len(data); {
		index := databaseScheme.FindIndex(data[from:])
		if index == nil {
			break
		}
		start, body := from+index[0], from+index[1]
		from = body
		end := body
		for end < len(data) && end-body <= 1024 && !strings.ContainsRune(" \t\r\n'\"<>/\\?#,;", rune(data[end])) {
			end++
		}
		if end-body > 1024 || containsLineBreak(data[body:end]) {
			continue
		}
		parsed, err := url.Parse(string(data[start:end]))
		if err != nil || parsed.Hostname() == "" || parsed.User == nil {
			continue
		}
		if password, ok := parsed.User.Password(); ok && !placeholder([]byte(password)) && !emit(databaseURI, start, end) {
			return false
		}
	}
	return true
}

func visitPEM(data []byte, emit emitMatch) textStatus {
	const begin = "-----BEGIN "
	const maxBlock = 128 << 10
	status := textScanned
	for from, attempts := 0, 0; from < len(data); {
		n := bytes.Index(data[from:], []byte(begin))
		if n < 0 {
			break
		}
		start := from + n
		from = start + len(begin)
		if start > 0 && data[start-1] != '\n' && data[start-1] != '\r' {
			continue
		}
		head := data[from:min(len(data), from+48)]
		labelEnd := bytes.Index(head, []byte("-----"))
		if labelEnd < 0 {
			continue
		}
		label := string(head[:labelEnd])
		switch label {
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		case "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY":
			status = textUnsupported
			continue
		default:
			if strings.HasSuffix(label, " PRIVATE KEY") {
				status = textUnsupported
			}
			continue
		}
		attempts++
		if attempts > 128 {
			return textUnsupported
		}
		endLine := []byte("-----END " + label + "-----")
		window := data[from:min(len(data), start+maxBlock)]
		end := bytes.Index(window, endLine)
		if end < 0 {
			if len(data)-start >= maxBlock && bytes.Index(window, []byte(begin)) < 0 && bytes.Count(window[:min(len(window), 1024)], []byte{'\n'}) > 4 {
				status = textUnsupported
			}
			continue
		}
		stop := from + end + len(endLine)
		if bytes.Index(window[:end], []byte(begin)) >= 0 ||
			stop < len(data) && data[stop] != '\r' && data[stop] != '\n' {
			continue
		}
		block, tail := pem.Decode(data[start:stop])
		from = stop
		if block == nil || len(tail) != 0 || block.Type != label || len(block.Bytes) == 0 {
			continue
		}
		if len(block.Headers) != 0 {
			status = textUnsupported
			continue
		}
		var sequence asn1.RawValue
		rest, err := asn1.Unmarshal(block.Bytes, &sequence)
		if err != nil || len(rest) != 0 || sequence.Class != asn1.ClassUniversal ||
			sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
			continue
		}
		switch label {
		case "PRIVATE KEY":
			_, err = x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil && hasPKCS8Envelope(block.Bytes) {
				status = textUnsupported
			}
		case "RSA PRIVATE KEY":
			_, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			_, err = x509.ParseECPrivateKey(block.Bytes)
		}
		if err == nil && !emit(privateKey, start, stop) {
			return textFindingLimit
		}
	}
	return status
}

func hasPKCS8Envelope(der []byte) bool {
	var envelope struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}
	rest, err := asn1.Unmarshal(der, &envelope)
	return err == nil && len(rest) == 0 && envelope.Version >= 0 &&
		len(envelope.Algorithm.Algorithm) >= 2 && len(envelope.Key) != 0
}

func pathRules(name string) uint8 {
	var flags uint8
	for _, raw := range strings.Split(name, "/") {
		part := strings.ToLower(raw)
		switch {
		case part == ".env.example" || part == ".env.sample" || part == ".env.template":
		case part == ".env" || strings.HasPrefix(part, ".env.") || strings.HasPrefix(part, "credentials") ||
			part == "secrets" || part == "id_rsa" || part == "id_ed25519" || path.Ext(part) == ".key" || path.Ext(part) == ".pem":
			flags |= 1
		}
		stem := strings.TrimSuffix(part, path.Ext(part))
		for _, word := range strings.FieldsFunc(stem, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			switch word {
			case "flag", "flags", "answer", "answers", "solution", "solutions", "writeup", "writeups", "staff", "author":
				flags |= 2
			}
		}
	}
	return flags
}
