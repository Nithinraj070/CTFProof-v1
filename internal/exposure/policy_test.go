package exposure

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/limits"
)

const validPolicyYAML = `schema_version: ctfproof.exposure/v1
player_paths:
  - challenge.yml
  - handout.zip
author_only_paths:
  - solutions/flag.txt
declared_flags:
  - value: "CTF{DECLARED_SYNTHETIC_CANARY}"
flag_formats:
  - id: ctf-braces
    prefix: "CTF{"
    suffix: "}"
    max_body_bytes: 128
exceptions:
  - rule: PATH-SOLUTION-MATERIAL
    path: handout.zip
    reason: "Intentional teaching clue."
`

func TestParsePolicyAcceptsStrictVersionedPolicy(t *testing.T) {
	policy, err := ParsePolicy([]byte(validPolicyYAML))
	if err != nil {
		t.Fatalf("parse valid synthetic policy: %v", err)
	}
	if got := policy.PlayerPaths(); !equalStrings(got, []string{"challenge.yml", "handout.zip"}) {
		t.Fatalf("player paths mismatch: %#v", got)
	}
	if got := policy.AuthorOnlyPaths(); !equalStrings(got, []string{"solutions/flag.txt"}) {
		t.Fatalf("author-only paths mismatch: %#v", got)
	}
	if got := policy.DeclaredFlags(); !equalStrings(got, []string{"CTF{DECLARED_SYNTHETIC_CANARY}"}) {
		t.Fatalf("declared flags mismatch: %#v", got)
	}
	formats := policy.FlagFormats()
	if len(formats) != 1 || formats[0].ID() != "ctf-braces" || formats[0].Prefix() != "CTF{" || formats[0].Suffix() != "}" || formats[0].MaxBodyBytes() != 128 {
		t.Fatalf("flag format mismatch: %#v", formats)
	}
	exceptions := policy.Exceptions()
	if len(exceptions) != 1 || exceptions[0].Rule() != "PATH-SOLUTION-MATERIAL" || exceptions[0].Path() != "handout.zip" || exceptions[0].Reason() != "Intentional teaching clue." {
		t.Fatalf("exception mismatch: %#v", exceptions)
	}
	if !policy.HasDeclaredFlags() {
		t.Fatal("non-empty declared flag list was not recognized")
	}
	if _, err := policy.CanonicalDigest(); err != nil {
		t.Fatalf("validated policy has no canonical digest: %v", err)
	}
}

func TestParsePolicyAllowsEmptyDeclaredFlagsButMarksThemIneligible(t *testing.T) {
	input := strings.Replace(validPolicyYAML, `  - value: "CTF{DECLARED_SYNTHETIC_CANARY}"`, "  []", 1)
	// The declared flags schema is a sequence of {value: ...} records. Keep an
	// empty sequence here rather than an empty mapping entry.
	input = strings.Replace(input, "declared_flags:\n  []", "declared_flags: []", 1)
	policy, err := ParsePolicy([]byte(input))
	if err != nil {
		t.Fatalf("empty declaration list should be parseable: %v", err)
	}
	if policy.HasDeclaredFlags() || len(policy.DeclaredFlags()) != 0 {
		t.Fatal("empty declared_flags was treated as an eligibility prerequisite")
	}
}

func TestParsePolicyRejectsAdversarialAndAmbiguousInput(t *testing.T) {
	good := validPolicyYAML
	tooManyPaths := "schema_version: ctfproof.exposure/v1\nplayer_paths:\n"
	for i := 0; i <= MaxPolicyPaths; i++ {
		tooManyPaths += fmt.Sprintf("  - file-%04d.txt\n", i)
	}
	tooManyPaths += "author_only_paths: []\ndeclared_flags: []\nflag_formats: []\n"

	tooManyFlags := "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml]\nauthor_only_paths: []\ndeclared_flags:\n"
	for i := 0; i <= MaxDeclaredFlags; i++ {
		tooManyFlags += fmt.Sprintf("  - value: FLAG-%04d\n", i)
	}
	tooManyFlags += "flag_formats: []\n"

	tooManyNodes := good + "unknown_values: [" + strings.Repeat("x,", 5100) + "x]\n"
	tooDeep := good + "unknown_values: " + strings.Repeat("[", limits.MaxYAMLDepth+2) + "x" + strings.Repeat("]", limits.MaxYAMLDepth+2) + "\n"
	tooLarge := []byte("x" + strings.Repeat(" ", int(limits.MaxManifestBytes)))
	malformedUTF8 := append([]byte(good), 0xff)
	withNUL := append([]byte(good), 0)
	longPath := strings.Repeat("a", limits.MaxPathBytes+1) + ".txt"
	deepPath := strings.Repeat("d/", limits.MaxPathDepth) + "file.txt"
	longReason := strings.Repeat("r", MaxExceptionReason+1)
	longFlag := strings.Repeat("F", MaxDeclaredFlagBytes+1)
	tooManyFormats := "schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml]\nauthor_only_paths: []\ndeclared_flags: []\nflag_formats:\n"
	for i := 0; i < 17; i++ {
		tooManyFormats += fmt.Sprintf("  - id: fmt-%02d\n    prefix: 'P%02d{'\n    suffix: '}%02d'\n    max_body_bytes: 12\n", i, i, i)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "input exceeds byte cap", data: tooLarge},
		{name: "malformed UTF-8", data: malformedUTF8},
		{name: "NUL byte", data: withNUL},
		{name: "multiple documents", data: []byte(good + "\n---\nschema_version: ctfproof.exposure/v1\n")},
		{name: "duplicate root key", data: []byte(strings.Replace(good, "player_paths:", "schema_version: ctfproof.exposure/v1\nplayer_paths:", 1))},
		{name: "unknown root field", data: []byte(good + "extra: true\n")},
		{name: "unknown nested field", data: []byte(strings.Replace(good, "    suffix:", "    unsupported_regex: '.*'\n    suffix:", 1))},
		{name: "custom tag", data: []byte(strings.Replace(good, "schema_version: ctfproof.exposure/v1", "schema_version: !custom ctfproof.exposure/v1", 1))},
		{name: "explicit core tag", data: []byte(strings.Replace(good, "schema_version: ctfproof.exposure/v1", "schema_version: !!str ctfproof.exposure/v1", 1))},
		{name: "anchor without alias", data: []byte(strings.Replace(good, "  - challenge.yml", "  - &file challenge.yml", 1))},
		{name: "alias", data: []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: &paths [challenge.yml]\nauthor_only_paths: *paths\ndeclared_flags: []\nflag_formats: []\n")},
		{name: "deep nesting", data: []byte(tooDeep)},
		{name: "node count limit", data: []byte(tooManyNodes)},
		{name: "wrong path-list type", data: []byte(strings.Replace(good, "  - challenge.yml\n  - handout.zip", "  challenge.yml", 1))},
		{name: "missing required field", data: []byte(strings.Replace(good, "author_only_paths:\n  - solutions/flag.txt\n", "", 1))},
		{name: "empty player scope", data: []byte(strings.Replace(good, "player_paths:\n  - challenge.yml\n  - handout.zip", "player_paths: []", 1))},
		{name: "parent traversal", data: []byte(strings.Replace(good, "challenge.yml", "../challenge.yml", 1))},
		{name: "absolute path", data: []byte(strings.Replace(good, "challenge.yml", "C:/challenge.yml", 1))},
		{name: "backslash path", data: []byte(strings.Replace(good, "challenge.yml", `folder\\challenge.yml`, 1))},
		{name: "wildcard path", data: []byte(strings.Replace(good, "challenge.yml", "*.yml", 1))},
		{name: "windows device path", data: []byte(strings.Replace(good, "challenge.yml", "CON.txt", 1))},
		{name: "path too long", data: []byte(strings.Replace(good, "challenge.yml", longPath, 1))},
		{name: "path too deep", data: []byte(strings.Replace(good, "challenge.yml", deepPath, 1))},
		{name: "case-insensitive duplicate path", data: []byte(strings.Replace(good, "  - handout.zip", "  - challenge.yml", 1))},
		{name: "author and player overlap", data: []byte(strings.Replace(good, "  - solutions/flag.txt", "  - challenge.yml", 1))},
		{name: "too many policy paths", data: []byte(tooManyPaths)},
		{name: "declared flag scalar instead of object", data: []byte(strings.Replace(good, `  - value: "CTF{DECLARED_SYNTHETIC_CANARY}"`, `  - "CTF{DECLARED_SYNTHETIC_CANARY}"`, 1))},
		{name: "empty declared flag", data: []byte(strings.Replace(good, `  - value: "CTF{DECLARED_SYNTHETIC_CANARY}"`, `  - value: ""`, 1))},
		{name: "overlong declared flag", data: []byte(strings.Replace(good, `CTF{DECLARED_SYNTHETIC_CANARY}`, longFlag, 1))},
		{name: "duplicate declared flag", data: []byte(strings.Replace(good, "flag_formats:", "  - value: \"CTF{DECLARED_SYNTHETIC_CANARY}\"\nflag_formats:", 1))},
		{name: "too many declared flags", data: []byte(tooManyFlags)},
		{name: "unknown flag-format field", data: []byte(strings.Replace(good, "    suffix:", "    regexp: '.*'\n    suffix:", 1))},
		{name: "empty prefix", data: []byte(strings.Replace(good, `prefix: "CTF{"`, `prefix: ""`, 1))},
		{name: "empty suffix", data: []byte(strings.Replace(good, `suffix: "}"`, `suffix: ""`, 1))},
		{name: "body size zero", data: []byte(strings.Replace(good, "max_body_bytes: 128", "max_body_bytes: 0", 1))},
		{name: "body size leading zero", data: []byte(strings.Replace(good, "max_body_bytes: 128", "max_body_bytes: 012", 1))},
		{name: "body size exceeds cap", data: []byte(strings.Replace(good, "max_body_bytes: 128", "max_body_bytes: 129", 1))},
		{name: "non-canonical body integer", data: []byte(strings.Replace(good, "max_body_bytes: 128", "max_body_bytes: +12", 1))},
		{name: "too many formats", data: []byte(tooManyFormats)},
		{name: "unknown exception rule", data: []byte(strings.Replace(good, "PATH-SOLUTION-MATERIAL", "UNKNOWN-RULE", 1))},
		{name: "exception outside player scope", data: []byte(strings.Replace(good, "path: handout.zip", "path: solutions/flag.txt", 1))},
		{name: "empty exception reason", data: []byte(strings.Replace(good, `reason: "Intentional teaching clue."`, `reason: ""`, 1))},
		{name: "whitespace-only exception reason", data: []byte(strings.Replace(good, `reason: "Intentional teaching clue."`, `reason: "   "`, 1))},
		{name: "line separator in exception reason", data: []byte(strings.Replace(good, `reason: "Intentional teaching clue."`, `reason: "before\u2028after"`, 1))},
		{name: "overlong exception reason", data: []byte(strings.Replace(good, "Intentional teaching clue.", longReason, 1))},
		{name: "file and descendant path conflict", data: []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [docs, docs/readme.md]\nauthor_only_paths: []\ndeclared_flags: []\nflag_formats: []\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if policy, err := ParsePolicy(tc.data); err == nil {
				t.Fatalf("invalid policy was accepted: %s", policy.String())
			} else if err != ErrInvalidPolicy {
				t.Fatalf("unexpected parser error leaked details: %v", err)
			}
		})
	}
}

func TestPolicyFlagFormatV1Boundary(t *testing.T) {
	// Literal counts pin the approved V1 boundary independently of the constant.
	for _, count := range []int{16, 17} {
		t.Run(fmt.Sprintf("formats-%d", count), func(t *testing.T) {
			var input strings.Builder
			input.WriteString("schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml]\nauthor_only_paths: []\ndeclared_flags: []\nflag_formats:\n")
			for i := 0; i < count; i++ {
				fmt.Fprintf(&input, "  - id: format-%02d\n    prefix: 'CTF%02d{'\n    suffix: '}'\n    max_body_bytes: 128\n", i, i)
			}
			policy, err := ParsePolicy([]byte(input.String()))
			if count == 16 {
				if err != nil || len(policy.FlagFormats()) != 16 {
					t.Fatalf("exactly 16 formats must be accepted: %v", err)
				}
			} else if err != ErrInvalidPolicy {
				t.Fatalf("17 formats must be rejected: %v", err)
			}
		})
	}
}

func TestPolicyPathsRejectUnicodeBidirectionalControls(t *testing.T) {
	// Enumerate all Unicode Bidi_Control code points explicitly so this test
	// does not depend on the production Unicode-property check.
	controls := []rune{0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069}
	for _, control := range controls {
		for _, field := range []string{"player", "author-only", "exception"} {
			t.Run(fmt.Sprintf("%s-U+%04X", field, control), func(t *testing.T) {
				input := validPolicyYAML
				deceptive := "safe/" + string(control) + "hidden.txt"
				switch field {
				case "player":
					input = strings.Replace(input, "  - challenge.yml", "  - "+deceptive, 1)
				case "author-only":
					input = strings.Replace(input, "  - solutions/flag.txt", "  - "+deceptive, 1)
				case "exception":
					input = strings.Replace(input, "path: handout.zip", "path: "+deceptive, 1)
				}
				if validCanonicalPath(deceptive) {
					t.Fatal("bidirectional control accepted by canonical path validation")
				}
				if _, err := ParsePolicy([]byte(input)); err != ErrInvalidPolicy {
					t.Fatalf("bidirectional control entered trusted policy paths: %v", err)
				}
			})
		}
	}
	// Ordinary non-ASCII filenames remain valid; reject controls, not scripts.
	input := strings.Replace(validPolicyYAML, "challenge.yml", "资料/挑战.yml", 1)
	if _, err := ParsePolicy([]byte(input)); err != nil {
		t.Fatalf("ordinary Unicode path was rejected: %v", err)
	}
}

func TestPolicyCanonicalDigestsAreStableAndBoundToInputs(t *testing.T) {
	first, err := ParsePolicy([]byte(validPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	reorderedYAML := strings.Replace(validPolicyYAML,
		"  - challenge.yml\n  - handout.zip", "  - handout.zip\n  - challenge.yml", 1)
	second, err := ParsePolicy([]byte(reorderedYAML))
	if err != nil {
		t.Fatal(err)
	}
	firstDigest, err := first.CanonicalDigest()
	if err != nil {
		t.Fatal(err)
	}
	secondDigest, err := second.CanonicalDigest()
	if err != nil {
		t.Fatal(err)
	}
	if firstDigest != secondDigest {
		t.Fatal("equivalent path-set ordering changed the canonical policy digest")
	}
	changed, err := ParsePolicy([]byte(strings.Replace(validPolicyYAML, "CTF{DECLARED_SYNTHETIC_CANARY}", "CTF{CHANGED}", 1)))
	if err != nil {
		t.Fatal(err)
	}
	changedDigest, err := changed.CanonicalDigest()
	if err != nil {
		t.Fatal(err)
	}
	if changedDigest == firstDigest {
		t.Fatal("changed policy input retained the same digest")
	}
	var snapshotA, snapshotB [32]byte
	snapshotA[0], snapshotB[0] = 1, 2
	scopeA, err := first.ScopeDigest(snapshotA)
	if err != nil {
		t.Fatal(err)
	}
	scopeB, err := first.ScopeDigest(snapshotB)
	if err != nil {
		t.Fatal(err)
	}
	if scopeA == scopeB {
		t.Fatal("scope digest was not bound to the immutable snapshot digest")
	}
	if _, err := (Policy{}).CanonicalDigest(); err == nil {
		t.Fatal("zero-value policy produced a canonical digest")
	}
	if _, err := first.ScopeDigest([32]byte{}); err == nil {
		t.Fatal("zero snapshot digest produced a scope digest")
	}
}

func TestPolicyFormattingAndAccessorsDoNotLeakMutableOrSecretValues(t *testing.T) {
	policy, err := ParsePolicy([]byte(validPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}
	canary := "CTF{DECLARED_SYNTHETIC_CANARY}"
	for _, text := range []string{
		fmt.Sprintf("%v", policy), fmt.Sprintf("%+v", policy), fmt.Sprintf("%#v", policy),
		fmt.Sprintf("%d", policy), fmt.Sprintf("%x", policy), fmt.Sprintf("%q", policy),
		fmt.Sprintf("%c", policy),
		fmt.Sprintf("%d", policy.FlagFormats()[0]), fmt.Sprintf("%x", policy.Exceptions()[0]),
	} {
		if strings.Contains(text, canary) || strings.Contains(text, "Intentional teaching clue") {
			t.Fatalf("policy formatting disclosed sensitive content: %q", text)
		}
	}
	paths := policy.PlayerPaths()
	paths[0] = "changed.txt"
	flags := policy.DeclaredFlags()
	flags[0] = "changed flag"
	formats := policy.FlagFormats()
	formats[0] = FlagFormat{}
	if policy.PlayerPaths()[0] != "challenge.yml" || policy.DeclaredFlags()[0] != canary || policy.FlagFormats()[0].Prefix() != "CTF{" {
		t.Fatal("policy accessor allowed mutation of validated policy state")
	}
}

func TestMandatoryRuleRegistryContainsTenUniqueStableIDs(t *testing.T) {
	ids := MandatoryRuleIDs()
	if len(ids) != 10 {
		t.Fatalf("mandatory rule count is %d, want 10", len(ids))
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, duplicate := seen[id]; duplicate {
			t.Fatalf("duplicate mandatory rule ID %q", id)
		}
		seen[id] = struct{}{}
	}
	ids[0] = "caller-mutated"
	if MandatoryRuleIDs()[0] == "caller-mutated" {
		t.Fatal("caller mutated mandatory detector registry")
	}
}

func TestV1ReleaseGateRequiresTheReviewedTenRuleSet(t *testing.T) {
	if !V1DetectorSetComplete() || len(MandatoryRuleIDs()) != 10 {
		t.Fatal("reviewed V1 detector set is not available")
	}
}

func TestPolicyParserNeverReturnsInputValuesInErrors(t *testing.T) {
	canary := "SYNTHETIC-POLICY-ERROR-CANARY"
	bad := []byte(strings.Replace(validPolicyYAML, "CTF{DECLARED_SYNTHETIC_CANARY}", canary, 1) + "unknown: value\n")
	_, err := ParsePolicy(bad)
	if err == nil || err != ErrInvalidPolicy || strings.Contains(err.Error(), canary) {
		t.Fatalf("policy error was missing, non-generic, or leaked input: %v", err)
	}
	if bytes.Contains(bad, []byte(canary)) == false {
		t.Fatal("synthetic test canary was not present in rejected input")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
