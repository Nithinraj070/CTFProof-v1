package inspectionpolicy

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

const policyFlagCanary = "CTFProof{POLICY_PRIVATE_CANARY_92}"

func policyYAML(declaration, flags string) string {
	return `schema_version: ctfproof.inspection/v2
challenge_name: "Synthetic Web Challenge"
scope:
  sources:
    - path: challenge.txt
      disposition: player_facing
      profiles: [text-v1]
    - path: author/solution.txt
      disposition: author_only
      profiles: []
flags:
  declaration: ` + declaration + `
  declared_flags:` + flags + `
  formats: []
`
}

func TestParseRequiresExplicitKnownFlagsOrNoFlagDeclaration(t *testing.T) {
	known := policyYAML("known", "\n    - value: '"+policyFlagCanary+"'")
	parsed, err := Parse([]byte(known))
	if err != nil || parsed.FlagDeclaration() != FlagDeclarationKnown || parsed.DeclaredFlagCount() != 1 || parsed.SourceCount() != 2 {
		t.Fatal("explicit known-flag policy was rejected")
	}
	rules, err := parsed.DetectorRules()
	if err != nil || !rules.Valid() {
		t.Fatal("validated policy did not provide valid shared detector rules")
	}
	if strings.Contains(fmt.Sprintf("%#v", parsed), policyFlagCanary) || strings.Contains(fmt.Sprintf("%#v", rules), policyFlagCanary) {
		t.Fatal("policy or detector formatting disclosed a flag value")
	}
	noFlag, err := Parse([]byte(policyYAML("no_flag", " []")))
	if err != nil || noFlag.FlagDeclaration() != FlagDeclarationNoFlag || noFlag.DeclaredFlagCount() != 0 {
		t.Fatal("explicit no-flag declaration was rejected")
	}
	if _, err := Parse([]byte(policyYAML("known", " []"))); err == nil {
		t.Fatal("empty known-flag declaration was accepted")
	}
	if _, err := Parse([]byte(policyYAML("", " []"))); err == nil {
		t.Fatal("missing flag declaration was accepted")
	}
}

func TestParseRejectsAmbiguousOrUnsupportedPolicy(t *testing.T) {
	valid := policyYAML("no_flag", " []")
	tests := map[string]string{
		"wrong schema":                  strings.Replace(valid, SchemaV2, "ctfproof.exposure/v1", 1),
		"unknown root field":            strings.Replace(valid, "challenge_name:", "surprise: true\nchallenge_name:", 1),
		"duplicate key":                 strings.Replace(valid, "challenge_name:", "challenge_name: duplicate\nchallenge_name:", 1),
		"multiple documents":            valid + "---\nother: document\n",
		"alias":                         strings.Replace(strings.Replace(valid, "profiles: [text-v1]", "profiles: &items [text-v1]", 1), "profiles: []", "profiles: *items", 1),
		"custom tag":                    strings.Replace(valid, "challenge_name: \"Synthetic Web Challenge\"", "challenge_name: !unsafe \"Synthetic Web Challenge\"", 1),
		"missing source disposition":    strings.Replace(valid, "disposition: player_facing\n", "", 1),
		"unsupported handler version":   strings.Replace(valid, "profiles: [text-v1]", "profiles: [text-v99]", 1),
		"author-only with handler":      strings.Replace(valid, "disposition: author_only\n      profiles: []", "disposition: author_only\n      profiles: [text-v1]", 1),
		"player-facing without handler": strings.Replace(valid, "profiles: [text-v1]", "profiles: []", 1),
		"path traversal":                strings.Replace(valid, "challenge.txt", "../challenge.txt", 1),
		"case-conflicting paths":        strings.Replace(valid, "author/solution.txt", "CHALLENGE.TXT", 1),
		"bidirectional path control":    strings.Replace(valid, "challenge.txt", "challenge\u202Etxt", 1),
		"no player-facing scope":        strings.Replace(valid, "disposition: player_facing", "disposition: author_only", 1),
		"known flag empty":              policyYAML("known", " []"),
		"no-flag with value":            policyYAML("no_flag", "\n    - value: CTF{not-empty}"),
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			parsed, err := Parse([]byte(input))
			digest, digestErr := parsed.CanonicalDigest()
			if err == nil || digestErr == nil || digest != ([32]byte{}) {
				t.Fatal("ambiguous, unsupported or incomplete policy was accepted")
			}
			if strings.Contains(err.Error(), policyFlagCanary) {
				t.Fatal("parser error exposed owner flag input")
			}
		})
	}
}

func TestPolicyDigestIsCanonicalAndSensitiveValuesStayPrivate(t *testing.T) {
	first := policyYAML("known", "\n    - value: '"+policyFlagCanary+"'")
	second := strings.Replace(first, "    - path: challenge.txt\n      disposition: player_facing\n      profiles: [text-v1]\n    - path: author/solution.txt\n      disposition: author_only\n      profiles: []", "    - path: author/solution.txt\n      disposition: author_only\n      profiles: []\n    - path: challenge.txt\n      disposition: player_facing\n      profiles: [text-v1]", 1)
	a, errA := Parse([]byte(first))
	b, errB := Parse([]byte(second))
	da, digestErrA := a.CanonicalDigest()
	db, digestErrB := b.CanonicalDigest()
	if errA != nil || errB != nil || digestErrA != nil || digestErrB != nil || da != db {
		t.Fatal("canonical source ordering changed the policy digest")
	}
	if bytes.Contains(da[:], []byte(policyFlagCanary)) || strings.Contains(fmt.Sprint(a), policyFlagCanary) {
		t.Fatal("digest or policy formatting exposed a declared value")
	}
}

func TestPolicyInputAndConfiguredFormatLimits(t *testing.T) {
	base := policyYAML("no_flag", " []")
	boundary := base + "#" + strings.Repeat("x", int(65536)-len(base)-2) + "\n"
	if len(boundary) != 65536 {
		t.Fatal("test did not construct exact 64 KiB boundary")
	}
	if _, err := Parse([]byte(boundary)); err != nil {
		t.Fatal("exact bounded policy input was rejected")
	}
	if _, err := Parse(append([]byte(boundary), 'x')); err == nil {
		t.Fatal("oversized policy input was accepted")
	}
	formats := make([]string, 16)
	for i := range formats {
		formats[i] = fmt.Sprintf("    - id: format-%02d\n      prefix: 'F%02d{'\n      suffix: '}'\n      max_body_bytes: 64\n", i, i)
	}
	policy16 := strings.Replace(base, "  formats: []", "  formats:\n"+strings.Join(formats, ""), 1)
	if _, err := Parse([]byte(policy16)); err != nil {
		t.Fatal("exactly 16 configured formats were rejected")
	}
	format17 := "    - id: format-16\n      prefix: 'F16{'\n      suffix: '}'\n      max_body_bytes: 64\n"
	policy17 := strings.Replace(policy16, "  declaration: no_flag", format17+"  declaration: no_flag", 1)
	if _, err := Parse([]byte(policy17)); err == nil {
		t.Fatal("17 configured formats were accepted")
	}
}

func TestSafeSourcePathRedactsPolicyValues(t *testing.T) {
	base := policyYAML("known", "\n    - value: '"+policyFlagCanary+"'")
	base = strings.Replace(base, "  formats: []", "  formats:\n    - id: safe-format\n      prefix: 'SYNTH{'\n      suffix: '}'\n      max_body_bytes: 48", 1)
	policy, err := Parse([]byte(base))
	if err != nil {
		t.Fatal("valid redaction policy was rejected")
	}
	for _, tc := range []struct{ path, want string }{
		{"release/" + policyFlagCanary + ".bin", "release/[REDACTED]"},
		{"release/SYNTH{private}.bin", "release/[REDACTED]"},
	} {
		got := policy.SafeSourcePath(tc.path)
		if got != tc.want || strings.Contains(got, policyFlagCanary) || strings.Contains(got, "SYNTH{") || strings.Contains(got, "private") {
			t.Fatalf("policy-sensitive source path was not fully redacted: got=%q", got)
		}
	}
}
