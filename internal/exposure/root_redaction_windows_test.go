//go:build windows

package exposure

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"ctfproof.local/ctfproof/internal/snapshot"
)

func TestRootWorkerCannotOmitPolicyDerivedRedaction(t *testing.T) {
	const declared = "TESTVALUE-ROOT-DECLARED-3841"
	const prefix = "TESTVALUE-ROOT-PREFIX-8812{"
	const suffix = "}TESTVALUE-ROOT-SUFFIX-2074"
	const body = "TESTVALUE-ROOT-FORMAT-BODY-4906"
	const reason = "TESTVALUE-ROOT-EXCEPTION-REASON-1550"
	const credential = "TESTVALUE-ROOT-CREDENTIAL-2793"

	cases := []struct {
		name string
		path string
	}{
		{name: "declared flag", path: "src/" + declared + ".txt"},
		{name: "configured format candidate", path: "src/" + prefix + body + suffix + ".txt"},
		{name: "exception reason", path: "src/" + reason + ".txt"},
		{name: "sensitive root archive filename", path: "bundle-" + declared + ".zip"},
		{name: "credential in root archive filename", path: "bundle-password=" + credential + ".zip"},
		{name: "solution warning path", path: "solutions/" + declared + ".txt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policyBytes := []byte(fmt.Sprintf(`schema_version: ctfproof.exposure/v1
player_paths: [%q]
author_only_paths: []
declared_flags: [{value: %q}]
flag_formats: [{id: fixture, prefix: %q, suffix: %q, max_body_bytes: 128}]
exceptions: [{rule: PATH-SOLUTION-MATERIAL, path: %q, reason: %q}]
`, tc.path, declared, prefix, suffix, tc.path, reason))
			policy, err := ParsePolicy(policyBytes)
			if err != nil {
				t.Fatal("synthetic policy was rejected")
			}
			snap := makeSyntheticSnapshot(t, map[string][]byte{tc.path: []byte("ordinary synthetic content")})
			entries, err := snap.Entries()
			if err != nil || len(entries) != 1 {
				t.Fatal("could not read synthetic snapshot entry")
			}
			expected := pathRedactions(tc.path, policy)
			if expected == 0 {
				t.Fatal("fixture does not require path redaction")
			}

			response := validRootWorkerResponse(t, snap.Digest(), entries, policyBytes)
			maskOffset := binary.Size(scopeResponse{})
			var row sourceResponse
			if err := binary.Read(bytes.NewReader(response[maskOffset:]), wireOrder, &row); err != nil || row.Redaction != expected {
				t.Fatal("valid worker fixture did not contain the expected mask")
			}
			valid, err := exchangeRootText(&testWriteCloser{}, bytes.NewReader(response), snap.Digest(), entries, policyBytes)
			if err != nil || !valid.Verify(snap) {
				t.Fatal("untampered trusted worker response was not accepted")
			}
			// Preserve the rest of the valid worker response and framing while
			// forging only the worker's claimed path-redaction bitmap.
			clear(response[maskOffset : maskOffset+4])

			input := &testWriteCloser{}
			got, err := exchangeRootText(input, bytes.NewReader(response), snap.Digest(), entries, policyBytes)
			if err != ErrInvalidPolicy || len(got.sources) != 0 || len(got.findings) != 0 || got.Verify(snap) {
				t.Fatal("tampered worker response produced trusted root locations")
			}
			for _, canary := range []string{declared, prefix, suffix, body, reason, credential, tc.path} {
				if bytes.Contains([]byte(fmt.Sprint(err)), []byte(canary)) {
					t.Fatal("policy or path canary appeared in the parent error")
				}
			}
		})
	}
}

func TestRootWorkerCannotForgeExceptionAcknowledgement(t *testing.T) {
	const name = "solutions/ordinary.txt"
	policyBytes := []byte(`schema_version: ctfproof.exposure/v1
player_paths: [solutions/ordinary.txt]
author_only_paths: []
declared_flags: [{value: DECLARED-CANARY-7201}]
flag_formats: []
exceptions: [{rule: PATH-SOLUTION-MATERIAL, path: solutions/ordinary.txt, reason: SYNTHETIC-REASON-8123}]
`)
	snap := makeSyntheticSnapshot(t, map[string][]byte{name: []byte("ordinary synthetic content")})
	entries, err := snap.Entries()
	if err != nil || len(entries) != 1 {
		t.Fatal("could not read synthetic snapshot entry")
	}
	response := validRootWorkerResponse(t, snap.Digest(), entries, policyBytes)
	// The response remains well-framed with a valid source ID and valid rule
	// code; only the rule is changed to one not declared for this source.
	response[len(response)-1] = byte(exactFlag)
	got, err := exchangeRootText(&testWriteCloser{}, bytes.NewReader(response), snap.Digest(), entries, policyBytes)
	if err != ErrInvalidPolicy || len(got.exceptions) != 0 || got.Verify(snap) {
		t.Fatal("worker acknowledgement not declared by the owner policy was accepted")
	}
}

func validRootWorkerResponse(t *testing.T, digest [32]byte, entries []snapshot.Entry, policy []byte) []byte {
	t.Helper()
	var request bytes.Buffer
	if err := binary.Write(&request, wireOrder, scopeRequest{Snapshot: digest, Bytes: uint32(len(policy)), Count: uint32(len(entries))}); err != nil {
		t.Fatal("could not encode synthetic worker request")
	}
	if err := writeBytes(&request, policy); err != nil {
		t.Fatal("could not encode synthetic policy")
	}
	for _, entry := range entries {
		name := entry.Name()
		if err := binary.Write(&request, wireOrder, sourceRequest{Size: uint32(entry.Size()), PathSize: uint16(len(name))}); err != nil ||
			writeBytes(&request, []byte(name)) != nil {
			t.Fatal("could not encode synthetic source")
		}
	}
	for _, entry := range entries {
		if rootStatus(entry.Name(), SourcePlayerFacing) == RootScanned {
			if err := writeBytes(&request, entry.Bytes()); err != nil {
				t.Fatal("could not encode synthetic source content")
			}
		}
	}
	var response bytes.Buffer
	if code := WorkerMain(bytes.NewReader(request.Bytes()), &response); code != 0 {
		t.Fatal("trusted worker did not produce a valid synthetic response")
	}
	return response.Bytes()
}

type testWriteCloser struct{ bytes.Buffer }

func (*testWriteCloser) Close() error { return nil }
