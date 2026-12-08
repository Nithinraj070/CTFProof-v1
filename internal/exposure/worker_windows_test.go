//go:build windows

package exposure

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/workerjob"
)

const smallPolicy = `schema_version: ctfproof.exposure/v1
player_paths: [a.txt]
author_only_paths: []
declared_flags: [{value: TEST-DECLARED-WORKER-CANARY-0123}]
flag_formats: [{id: sample, prefix: 'TEST-PREFIX-3210{', suffix: '}TEST-SUFFIX-5432', max_body_bytes: 128}]
exceptions: [{rule: FLAG-EXACT-DECLARED, path: a.txt, reason: TEST-EXCEPTION-REASON-9876}]
`

func TestCTFProofTrustedExposureWorkerProcess(t *testing.T) {
	switch os.Getenv(workerjob.Env) {
	case WorkerMode:
		os.Exit(WorkerMain(os.Stdin, os.Stdout))
	case "exposure-test-crash":
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		panic("synthetic crash canary")
	case "exposure-test-timeout":
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		time.Sleep(30 * time.Second)
		os.Exit(2)
	case "exposure-test-malformed":
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		_, _ = os.Stdout.WriteString("synthetic malformed response canary")
		os.Exit(0)
	}
}

func TestWorkerSharesBudgetAcrossSnapshotFiles(t *testing.T) {
	policy := strings.Replace(smallPolicy, "[a.txt]", "[a.txt, b.txt, c.txt]", 1)
	// Snapshot order, independent of policy declaration order, controls which
	// sources can reserve from the same ledger.
	policy = strings.Replace(policy, "[a.txt, b.txt, c.txt]", "[c.txt, a.txt, b.txt]", 1)
	half := bytes.Repeat([]byte{'x'}, int(limits.MaxTextBytes/2))
	for _, tc := range []struct {
		name string
		last []byte
		want RootStatus
	}{
		{"exact", nil, RootScanned},
		{"one byte over", []byte{'x'}, RootIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := makeSyntheticSnapshot(t, map[string][]byte{"a.txt": half, "b.txt": half, "c.txt": tc.last})
			result, err := InspectRootText(context.Background(), snap, []byte(policy))
			if err != nil {
				t.Fatal(err)
			}
			if result.TextBytes() != limits.MaxTextBytes || len(result.sources) != 3 || result.sources[0].Status != RootScanned ||
				result.sources[1].Status != RootScanned || result.sources[2].Status != tc.want || !result.Verify(snap) {
				t.Fatal("unexpected aggregate budget or coverage result")
			}
			parsed, err := ParsePolicy([]byte(policy))
			if err != nil {
				t.Fatal(err)
			}
			want, _ := parsed.ScopeDigest(snap.Digest())
			got, _ := result.binding.ScopeDigest()
			if want != got {
				t.Fatal("isolated policy digest differs from Component 1 canonical binding")
			}
		})
	}
}

func TestExposureWorkerFailuresReturnNoPartialResult(t *testing.T) {
	snap := makeSyntheticSnapshot(t, map[string][]byte{"a.txt": []byte("TEST-DECLARED-WORKER-CANARY-0123")})
	for _, mode := range []string{"exposure-test-crash", "exposure-test-timeout", "exposure-test-malformed"} {
		t.Run(mode, func(t *testing.T) {
			timeout := 10 * time.Second
			if mode == "exposure-test-timeout" {
				timeout = 1500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			got, err := inspectRootText(ctx, snap, []byte(smallPolicy), mode)
			if err != ErrInvalidPolicy || len(got.findings) != 0 || got.Verify(snap) || len(got.sources) != 0 {
				t.Fatal("worker failure produced trusted scope or findings")
			}
			if mode == "exposure-test-timeout" && ctx.Err() != context.DeadlineExceeded {
				t.Fatal("worker returned before the timeout was exercised")
			}
		})
	}
}

func TestWorkerWireAndPanicRedaction(t *testing.T) {
	canaries := []string{"TEST-DECLARED-WORKER-CANARY-0123", "TEST-PREFIX-3210{", "}TEST-SUFFIX-5432", "TEST-EXCEPTION-REASON-9876", "TEST-BODY-CANARY-6543"}
	text := canaries[0] + " " + canaries[1] + canaries[4] + canaries[2]
	var original bytes.Buffer
	_ = binary.Write(&original, wireOrder, scopeRequest{Snapshot: [32]byte{1}, Bytes: uint32(len(smallPolicy)), Count: 1})
	original.WriteString(smallPolicy)
	_ = binary.Write(&original, wireOrder, sourceRequest{Size: uint32(len(text)), PathSize: 5})
	original.WriteString("a.txt")
	original.WriteString(text)
	var wire bytes.Buffer
	if code := WorkerMain(bytes.NewReader(original.Bytes()), &wire); code != 0 || wire.Len() == 0 {
		t.Fatal("valid worker request did not produce a response")
	}
	for _, canary := range canaries {
		if bytes.Contains(wire.Bytes(), []byte(canary)) {
			t.Fatal("worker wire response leaked a synthetic canary")
		}
	}
	if code := WorkerMain(bytes.NewReader(original.Bytes()), panicResponseWriter{}); code != 2 {
		t.Fatal("synthetic writer panic did not fail closed")
	}
}

type panicResponseWriter struct{}

func (panicResponseWriter) Write([]byte) (int, error) { panic("synthetic worker panic canary") }
