package exposure

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
)

func TestProviderPatternsRequireCompleteBodies(t *testing.T) {
	lengths := map[string]int{
		"ghp_": 36, "gho_": 36, "ghu_": 36, "ghs_": 36, "ghr_": 36, "github_pat_": 82,
		"glpat-": 20, "gloas-": 64, "gldt-": 20, "glrt-": 20, "glrtr-": 20, "glcbt-": 20, "gljsrt-": 20,
		"glptt-": 40, "glft-": 20, "glimt-": 25, "glagent-": 50, "glwt-": 20, "glsoat-": 20, "glffct-": 20, "_gitlab_session=": 32,
	}
	for prefix, length := range lengths {
		t.Run(prefix, func(t *testing.T) {
			body := strings.Repeat("ab12", 32)[:length]
			if prefix == "glcbt-" {
				body = "abcd_" + body
			}
			rule := gitlabToken
			if strings.HasPrefix(prefix, "gh") || strings.HasPrefix(prefix, "github") {
				rule = githubToken
			}
			assertRule(t, prefix+body, rule, true)
			for _, bad := range []string{prefix, prefix + body[:len(body)-1], prefix + body + "z", "custom_" + prefix + body} {
				assertRule(t, bad, rule, false)
			}
		})
	}
	encode := base64.RawURLEncoding.EncodeToString
	body := encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(`{"installation_id":1}`)) + "." + encode(bytes.Repeat([]byte{0x4a}, 256))
	assertRule(t, "ghs_12345_"+body, githubToken, true)
	assertRule(t, "glcbt-"+body, gitlabToken, true)
	for _, bad := range []string{"ghs_1234_", "ghs_notdigit_" + body, "ghs_1234_a.b.c", "ghs_1_" + body + ".extra"} {
		assertRule(t, bad, githubToken, false)
	}
}

func TestCredentialAssignmentsAndDatabaseURIs(t *testing.T) {
	synthetic := strings.Repeat("aZ+3", 10)
	assertRule(t, `"aws_secret_access_key": "`+synthetic+`"`, awsSecret, true)
	for _, s := range []string{synthetic, "aws_access_key_id=AKIA0123456789ABCDEF", "ASIA0123456789ABCDEF",
		"aws_secret_access_key=<YOUR_AWS_SECRET_ACCESS_KEY>", "aws_secret_access_key=AKIA0123456789ABCDEF"} {
		assertRule(t, s, awsSecret, false)
		assertRule(t, s, genericSecret, false)
	}
	for _, label := range []string{"password", "api_key", "client_secret", "access_token", "secret"} {
		assertRule(t, label+"='synthetic-canary-value'", genericSecret, true)
		assertRule(t, label, genericSecret, false)
	}
	for _, value := range []string{"changeme", "YOUR_API_KEY_HERE", "$TOKEN", "<placeholder>", "''"} {
		assertRule(t, "api_key="+value, genericSecret, false)
	}
	for _, scheme := range []string{"postgres", "postgresql", "mysql", "mongodb", "mongodb+srv"} {
		assertRule(t, scheme+"://user:synthetic%3Apass@db.example/database", databaseURI, true)
		assertRule(t, scheme+"://user@db.example/database", databaseURI, false)
		assertRule(t, scheme+"://user:@db.example/database", databaseURI, false)
		assertRule(t, scheme+"://user:changeme@db.example/database", databaseURI, false)
	}
	assertRule(t, "postgres://user:pass@bad%host/db", databaseURI, false)
}

func TestPrivateKeyDetectionRequiresStructuralParsing(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certificate, err := x509.CreateCertificate(rand.Reader, cert, cert, &ec.PublicKey, ec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		der   []byte
		want  bool
	}{
		{"PRIVATE KEY", pkcs8, true}, {"RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey), true}, {"EC PRIVATE KEY", sec1, true},
		{"PUBLIC KEY", public, false}, {"CERTIFICATE", certificate, false}, {"PRIVATE KEY", public, false},
		{"RSA PRIVATE KEY", []byte{1, 2, 3}, false},
	} {
		assertRule(t, string(pem.EncodeToMemory(&pem.Block{Type: tc.label, Bytes: tc.der})), privateKey, tc.want)
	}
	assertRule(t, "-----BEGIN PRIVATE KEY-----\nnot-a-key!\n-----END PRIVATE KEY-----", privateKey, false)
	assertRule(t, "-----BEGIN PRIVATE KEY-----", privateKey, false)
	withTrailingDER := append(append([]byte(nil), pkcs8...), 0)
	assertRule(t, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: withTrailingDER})), privateKey, false)
	for _, label := range []string{"ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", "DSA PRIVATE KEY"} {
		data := pem.EncodeToMemory(&pem.Block{Type: label, Bytes: []byte("SYNTHETIC-UNSUPPORTED")})
		if hits, status := scanText(data, Policy{}, 8); status != textUnsupported || len(hits) != 0 {
			t.Fatalf("unsupported key format did not fail coverage: %s", label)
		}
	}
	unknown, err := asn1.Marshal(struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3, 4}}, []byte{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	if hits, status := scanText(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: unknown}), Policy{}, 8); status != textUnsupported || len(hits) != 0 {
		t.Fatal("unsupported PKCS#8 algorithm did not fail closed")
	}
}

func TestPathRulesAndCredentialPathRedaction(t *testing.T) {
	for _, name := range []string{".env", ".env.prod", "credentials-list.txt", "secrets/data.txt", "id_rsa", "id_ed25519", "file.KEY", "pub.pem"} {
		if pathRules(name)&1 == 0 {
			t.Errorf("credential path missing: %q", name)
		}
	}
	for _, name := range []string{".env.example", ".env.sample", ".env.template", "unsolved.txt", "flagship.txt", "answersheet.txt", "secretary.txt"} {
		if pathRules(name) != 0 {
			t.Errorf("false-positive path: %q", name)
		}
	}
	for _, name := range []string{"flag.txt", "answer/notes.md", "solution.py", "writeup.md", "staff/notes.md", "author/data.txt"} {
		if pathRules(name)&2 == 0 {
			t.Errorf("solution path missing: %q", name)
		}
	}
	token := "ghp_" + strings.Repeat("aB12", 9)
	name := "safe/" + token + ".txt"
	if got := sanitizedPath(name, pathRedactions(name, Policy{})); got != "safe/[REDACTED]" {
		t.Fatal("provider candidate in a path was not redacted")
	}
}

func TestPathCredentialBoundariesAreSeparateFromText(t *testing.T) {
	github := "ghp_" + strings.Repeat("gA19", 9)
	gitlab := "glpat-" + strings.Repeat("lB28", 5)
	for _, material := range []string{github, gitlab, "password=TESTVALUE-PATH-4719"} {
		for _, separator := range []string{"-", "_"} {
			for _, suffix := range []string{"", "-notes", "_notes"} {
				name := "public/solutions" + separator + material + suffix + ".txt.template"
				if got := sanitizedPath(name, pathRedactions(name, Policy{})); got != "public/[REDACTED]" {
					t.Fatal("credential at a filename separator reached the display path")
				}
			}
		}
	}
	if credentialPathRedactions("solutions-ghp_short-notes.txt") != 0 {
		t.Fatal("a prefix with an incomplete token body matched")
	}
	assertRule(t, "token: "+github, githubToken, true)
	assertRule(t, "token: "+gitlab, gitlabToken, true)
	assertRule(t, "custom_"+github, githubToken, false)
	assertRule(t, "custom-"+gitlab, gitlabToken, false)
	assertRule(t, github+"-notes", githubToken, false)
	assertRule(t, gitlab+"_notes", gitlabToken, false)
}

func assertRule(t *testing.T, input string, rule ruleCode, want bool) {
	t.Helper()
	hits, status := scanText([]byte(input), Policy{}, 16)
	found := false
	for _, hit := range hits {
		found = found || hit.Rule == rule
	}
	if status != textScanned || found != want {
		t.Fatalf("rule %d match=%t, want %t, status=%d", rule, found, want, status)
	}
}
