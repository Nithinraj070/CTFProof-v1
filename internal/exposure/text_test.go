package exposure

import (
	"reflect"
	"strings"
	"testing"

	"ctfproof.local/ctfproof/internal/limits"
)

func TestFlagRulesAndScalarPositions(t *testing.T) {
	p := Policy{declaredFlags: []string{"FLAG-A", "FLAG-B", "aba", "ab"},
		flagFormats: []FlagFormat{{prefix: "P{", suffix: "}", maxBodyBytes: 4}}}
	data := []byte("α🙂 FLAG-A FLAG-B FLAG-A flag-a\r\nP{éé} P{} P{ééx} P{a\r\nb} P{a\u2028b}\naba")
	hits, status := scanText(data, p, maxRootFindings)
	matches, err := locateMatches(data, hits)
	want := []textMatch{{1, 4, exactFlag}, {1, 11, exactFlag}, {1, 18, exactFlag}, {2, 1, flagFormat}, {5, 1, exactFlag}}
	if err != nil || status != textScanned || !reflect.DeepEqual(matches, want) {
		t.Fatalf("status %d, matches %+v, want %+v", status, matches, want)
	}
	for _, data := range [][]byte{{0xff}, []byte("FLAG-A\x00")} {
		if matches, status := scanText(data, p, maxRootFindings); status != textInvalid || len(matches) != 0 {
			t.Fatalf("invalid UTF-8 or NUL returned matches: %v, %d", matches, status)
		}
	}
}

func TestFlagRulesHandleLongSingleLineAndBoundFindingCount(t *testing.T) {
	p := Policy{declaredFlags: []string{"FLAG-A"}}
	data := []byte(strings.Repeat("a", int(limits.MaxTextBytes)-6) + "FLAG-A")
	hits, status := scanText(data, p, 1)
	matches, err := locateMatches(data, hits)
	if err != nil || status != textScanned || len(matches) != 1 || matches[0].Column != uint32(limits.MaxTextBytes)-5 {
		t.Fatalf("long line scan: %+v, %v", matches, status)
	}
	if matches, status := scanText([]byte("FLAG-A FLAG-A"), p, 1); status != textFindingLimit || len(matches) != 1 {
		t.Fatalf("finding limit was not reported: %+v, %v", matches, status)
	}
}

func TestParentRejectsOffsetsOutsideTextCharacters(t *testing.T) {
	data := []byte("é\r\nFLAG")
	for _, offset := range []uint32{1, 2, 3, uint32(len(data))} {
		if _, err := locateMatches(data, []textHit{{Offset: offset, Rule: exactFlag}}); err != ErrInvalidPolicy {
			t.Fatalf("worker offset %d did not fail closed", offset)
		}
	}
}

func TestFormatBodyBoundariesAndTextProfile(t *testing.T) {
	p := Policy{flagFormats: []FlagFormat{{prefix: "P{", suffix: "}", maxBodyBytes: 128}}}
	data := []byte("P{a} P{" + strings.Repeat("a", 128) + "} P{" + strings.Repeat("a", 129) + "}")
	if hits, status := scanText(data, p, maxRootFindings); status != textScanned || len(hits) != 2 {
		t.Fatalf("format body limits: %+v, %v", hits, status)
	}
	for _, path := range []string{"x.pem", "x.key", ".env", ".env.sample", ".env.production", "src/main.c", "config.yaml.template", "Dockerfile", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"} {
		if !isSupportedText(path) {
			t.Errorf("supported text profile rejected %q", path)
		}
	}
	for _, path := range []string{"image.png", "image.png.example", "data.bin", "archive.zip"} {
		if isSupportedText(path) {
			t.Errorf("text profile accepted unsupported %q", path)
		}
	}
}

func TestPathRedactionRetainsOnlySafeComponents(t *testing.T) {
	p := Policy{declaredFlags: []string{"fixture-secret", "across/parts"},
		flagFormats: []FlagFormat{{prefix: "P{", suffix: "}", maxBodyBytes: 16}},
		exceptions:  []Exception{{reason: "fixture-reason"}}}
	for raw, want := range map[string]string{
		"safe/fixture-secret.txt":       "safe/[REDACTED]",
		"safe/across/parts.txt":         "safe/[REDACTED]/[REDACTED]",
		"safe/P{fixture-candidate}.txt": "safe/[REDACTED]",
		"safe/fixture-reason.txt":       "safe/[REDACTED]",
	} {
		if got := sanitizedPath(raw, pathRedactions(raw, p)); got != want {
			t.Errorf("redaction result %q, want %q", got, want)
		}
	}
}
