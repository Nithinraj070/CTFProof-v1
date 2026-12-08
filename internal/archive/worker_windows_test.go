//go:build windows

package archive

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"testing"
	"time"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"golang.org/x/sys/windows"
)

const archiveTestModeEnv = "CTFPROOF_TEST_ARCHIVE_WORKER_MODE"

func TestCTFProofTrustedArchiveWorkerProcess(t *testing.T) {
	if os.Getenv(archiveWorkerEnv) != archiveWorkerMarker {
		return
	}
	mode := os.Getenv(archiveTestModeEnv)
	if mode == "member-forgery" || mode == "member-extra" || mode == "member-zero-mask" {
		var response bytes.Buffer
		if WorkerMain(os.Stdin, &response) != 0 || response.Len() <= archiveResponseSize {
			os.Exit(2)
		}
		wire := response.Bytes()
		switch mode {
		case "member-forgery":
			wire[archiveResponseSize+4] ^= 0x80
		case "member-extra":
			wire = append(wire, []byte("SYNTHETIC-TRAILING-CANARY")...)
		case "member-zero-mask":
			// Two uint32 IDs precede the bitmap in the first member frame.
			mask := wire[archiveResponseSize+8 : archiveResponseSize+12]
			if binary.LittleEndian.Uint32(mask) == 0 {
				os.Exit(2)
			}
			clear(mask)
		}
		_, _ = os.Stdout.Write(wire)
		os.Exit(0)
	}
	if mode != "" {
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			os.Exit(2)
		}
	}
	switch mode {
	case "crash":
		os.Exit(23)
	case "hang":
		for {
			time.Sleep(time.Hour)
		}
	case "cpu":
		start := make(chan struct{})
		workers := min(runtime.NumCPU(), 8)
		for i := 0; i < workers; i++ {
			go func() {
				<-start
				var value uint64
				for {
					value = value*6364136223846793005 + 1442695040888963407
					if value == 0xdeadbeef {
						_, _ = os.Stderr.Write([]byte("cpu worker reached sentinel"))
					}
				}
			}()
		}
		close(start)
		select {}
	case "memory":
		memory := make([]byte, 512<<20)
		for i := 0; i < len(memory); i += 4096 {
			memory[i] = byte(i)
		}
		for {
			time.Sleep(time.Hour)
		}
	case "malformed":
		_, _ = os.Stdout.Write([]byte("not a worker frame"))
		os.Exit(0)
	case "trailing":
		_, _ = os.Stdout.Write(make([]byte, archiveResponseSize+1))
		os.Exit(0)
	default:
		os.Exit(WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestArchiveContentWorkerWireAndFailures(t *testing.T) {
	const nameCanary = "SYNTHETIC-NAME-CANARY-8492"
	const valueCanary = "SYNTHETIC-VALUE-CANARY-9971"
	const policyCanary = "SYNTHETIC-POLICY-CANARY-9700"
	archiveBytes := makeZIP(t, testEntry{name: nameCanary + ".txt", data: []byte(valueCanary + "\n" + nameCanary), method: zip.Store})
	policy := []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [a.zip]\nauthor_only_paths: []\n" +
		"declared_flags: [{value: " + nameCanary + "}, {value: " + valueCanary + "}]\nflag_formats: []\n" +
		"exceptions: [{rule: FLAG-EXACT-DECLARED, path: a.zip, reason: " + policyCanary + "}]\n")
	p, err := exposure.ParsePolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := p.CanonicalDigest()
	if err != nil {
		t.Fatal(err)
	}
	allowance := Allowance{RemainingEntries: 1, EntryOutputLimit: 128, RemainingOutput: 128, RemainingWorkerCPU: limits.WorkerCPUTime}
	contentAllowance, _ := exposure.NewContentAllowance(0, 10)
	content := ContentRequest{Policy: policy, Digest: digest, SourceID: 3, Location: "a.zip", Allowance: contentAllowance}
	var request, response bytes.Buffer
	header := make([]byte, archiveRequestSize)
	copy(header, "CTFZ")
	header[4], header[6] = 1, 1
	binary.LittleEndian.PutUint32(header[8:12], uint32(len(archiveBytes)))
	binary.LittleEndian.PutUint32(header[12:16], 1)
	binary.LittleEndian.PutUint64(header[16:24], 128)
	binary.LittleEndian.PutUint64(header[24:32], 128)
	request.Write(header)
	request.Write(archiveBytes)
	flags := contentHeader{Digest: digest, SourceID: 3, PolicyLen: uint32(len(policy)), Findings: 10}
	if err := binary.Write(&request, binary.LittleEndian, flags); err != nil {
		t.Fatal(err)
	}
	request.Write(policy)
	if WorkerMain(&request, &response) != 0 || response.Len() <= archiveResponseSize {
		t.Fatal("worker did not emit bounded member records")
	}
	for _, canary := range []string{nameCanary, valueCanary, policyCanary} {
		if bytes.Contains(response.Bytes(), []byte(canary)) {
			t.Fatal("worker echoed raw member or policy material")
		}
	}
	members, compressed, f := strictDirectory(archiveBytes, 1)
	if f != FailureNone {
		t.Fatal(f)
	}
	for _, mode := range []string{"crash", "hang", "malformed", "member-forgery", "member-extra"} {
		t.Run(mode, func(t *testing.T) {
			wall := 5 * time.Second
			if mode == "hang" {
				wall = 300 * time.Millisecond
			}
			var result ContentResult
			stats, failure, _ := inspectInWorkerWithOptions(t.Context(), archiveBytes, allowance, workerOptions{
				extraEnv: []string{archiveTestModeEnv + "=" + mode}, wallLimit: wall, content: &content,
				members: members, compressed: compressed, result: &result,
			})
			if failure == FailureNone || stats != (Stats{}) || len(result.Members) != 0 {
				t.Fatal("worker failure returned partial or trusted member coverage")
			}
		})
	}
	t.Run("member-zero-mask", func(t *testing.T) {
		var result ContentResult
		stats, failure, _ := inspectInWorkerWithOptions(t.Context(), archiveBytes, allowance, workerOptions{
			extraEnv: []string{archiveTestModeEnv + "=member-zero-mask"}, wallLimit: 5 * time.Second, content: &content,
			members: members, compressed: compressed, result: &result,
		})
		if failure != FailureNone || stats.EntryCount != 1 || len(result.Members) != 1 || len(result.Members[0].Findings) != 2 {
			t.Fatal("parent did not safely process the otherwise valid frame")
		}
		for _, finding := range result.Members[0].Findings {
			if finding.Member != "[REDACTED]" || finding.Severity != "BLOCKER" {
				t.Fatal("parent trusted the omitted policy mask or changed the severity")
			}
		}
		encoded, err := json.Marshal(result.Members)
		if err != nil {
			t.Fatal(err)
		}
		for _, canary := range []string{nameCanary, valueCanary, policyCanary} {
			if bytes.Contains(encoded, []byte(canary)) {
				t.Fatal("altered response caused the parent to disclose a canary")
			}
		}
	})
}

func TestArchiveWorkerProtocolAndNoContentEcho(t *testing.T) {
	archiveBytes := makeZIP(t, testEntry{name: "safe.txt", data: []byte("synthetic"), method: zip.Store})
	request := make([]byte, archiveRequestSize+len(archiveBytes))
	copy(request[:4], "CTFZ")
	binary.LittleEndian.PutUint16(request[4:6], 1)
	binary.LittleEndian.PutUint32(request[8:12], uint32(len(archiveBytes)))
	binary.LittleEndian.PutUint32(request[12:16], 1)
	binary.LittleEndian.PutUint64(request[16:24], 32)
	binary.LittleEndian.PutUint64(request[24:32], 32)
	copy(request[archiveRequestSize:], archiveBytes)
	var response bytes.Buffer
	if code := WorkerMain(bytes.NewReader(request), &response); code != 0 {
		t.Fatalf("worker exit=%d", code)
	}
	if response.Len() != archiveResponseSize || bytes.Contains(response.Bytes(), []byte("synthetic")) {
		t.Fatal("worker returned wrong size or echoed content")
	}
	stats, failure := validateArchiveResponse(response.Bytes(), uint32(len(archiveBytes)), sha256.Sum256(archiveBytes), Allowance{
		RemainingEntries: 1, EntryOutputLimit: 32, RemainingOutput: 32,
	})
	if failure != FailureNone || stats.EntryCount != 1 || stats.DecompressedBytes != uint64(len("synthetic")) {
		t.Fatalf("worker returned invalid metrics: stats=%+v failure=%s", stats, failure)
	}
	var trailing bytes.Buffer
	request = append(request, 0)
	if code := WorkerMain(bytes.NewReader(request), &trailing); code == 0 {
		t.Fatal("worker accepted trailing request bytes")
	}
}

func TestArchiveWorkerSubprocessFailuresAreIncomplete(t *testing.T) {
	archiveBytes := makeZIP(t, testEntry{name: "safe", data: []byte("x"), method: zip.Store})
	for _, mode := range []string{"crash", "malformed", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			stats, failure, _ := inspectInWorkerWithOptions(t.Context(), archiveBytes, Allowance{
				RemainingEntries: 1, EntryOutputLimit: 8, RemainingOutput: 8, RemainingWorkerCPU: limits.WorkerCPUTime,
			}, workerOptions{extraEnv: []string{archiveTestModeEnv + "=" + mode}, wallLimit: 5 * time.Second})
			if failure == FailureNone || stats != (Stats{}) {
				t.Fatalf("worker failure became eligible: stats=%+v failure=%s", stats, failure)
			}
		})
	}
	t.Run("deadline", func(t *testing.T) {
		start := time.Now()
		stats, failure, _ := inspectInWorkerWithOptions(t.Context(), archiveBytes, Allowance{
			RemainingEntries: 1, EntryOutputLimit: 8, RemainingOutput: 8, RemainingWorkerCPU: limits.WorkerCPUTime,
		}, workerOptions{extraEnv: []string{archiveTestModeEnv + "=hang"}, wallLimit: 250 * time.Millisecond})
		if failure != FailureWorkerTimeout || stats != (Stats{}) || time.Since(start) > 3*time.Second {
			t.Fatalf("deadline failure stats=%+v code=%s elapsed=%s", stats, failure, time.Since(start))
		}
	})
	for _, mode := range []string{"cpu", "memory"} {
		t.Run(mode+"-fails-closed", func(t *testing.T) {
			wallLimit := 2 * time.Second
			cpuLimit := limits.WorkerCPUTime
			if mode == "memory" {
				cpuLimit = 5 * time.Second
				wallLimit = 6 * time.Second
			}
			start := time.Now()
			stats, failure, cpuUsed := inspectInWorkerWithOptions(t.Context(), archiveBytes, Allowance{
				RemainingEntries: 1, EntryOutputLimit: 8, RemainingOutput: 8, RemainingWorkerCPU: limits.WorkerCPUTime,
			}, workerOptions{extraEnv: []string{archiveTestModeEnv + "=" + mode}, wallLimit: wallLimit, cpuLimit: cpuLimit})
			if failure == FailureNone || stats != (Stats{}) || time.Since(start) >= wallLimit+2*time.Second {
				t.Fatalf("resource-exhausting worker did not fail closed: stats=%+v code=%s elapsed=%s", stats, failure, time.Since(start))
			}
			if mode == "memory" && failure != FailureWorker {
				t.Fatalf("memory Job Object limit did not terminate worker before deadline: code=%s", failure)
			}
			if mode == "cpu" && cpuUsed <= 0 {
				t.Fatal("parent did not measure CPU consumed by the worker")
			}
		})
	}
}

func TestArchiveJobObjectLimitsAreConfigured(t *testing.T) {
	const cpuLimit = 250 * time.Millisecond
	const memoryLimit = uintptr(64 << 20)
	jobLimits := archiveJobLimits(cpuLimit, memoryLimit)
	wantFlags := uint32(windows.JOB_OBJECT_LIMIT_PROCESS_TIME | windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
	if uint32(jobLimits.BasicLimitInformation.LimitFlags) != wantFlags ||
		jobLimits.BasicLimitInformation.PerProcessUserTimeLimit != cpuLimit.Nanoseconds()/100 ||
		jobLimits.ProcessMemoryLimit != memoryLimit {
		t.Fatalf("unexpected Windows Job Object limits: %+v", jobLimits)
	}
}

func TestInspectUsesWorkerWithoutFallback(t *testing.T) {
	valid := makeZIP(t, testEntry{name: "safe", data: []byte("data"), method: zip.Store})
	stats, failure, _ := Inspect(t.Context(), valid, Allowance{
		RemainingEntries: 1, EntryOutputLimit: 8, RemainingOutput: 8, RemainingWorkerCPU: limits.WorkerCPUTime,
	})
	if failure != FailureNone || stats.EntryCount != 1 {
		t.Fatalf("valid worker inspection failed: stats=%+v failure=%s", stats, failure)
	}
	invalid := append([]byte(nil), valid...)
	invalid[len(invalid)-1] = 1
	stats, failure, _ = Inspect(t.Context(), invalid, Allowance{
		RemainingEntries: 1, EntryOutputLimit: 8, RemainingOutput: 8, RemainingWorkerCPU: limits.WorkerCPUTime,
	})
	if failure == FailureNone || stats != (Stats{}) {
		t.Fatalf("invalid archive entered success path: stats=%+v failure=%s", stats, failure)
	}
}

func TestArchiveWorkerResponseRejectsForgedMetrics(t *testing.T) {
	frame := make([]byte, archiveResponseSize)
	copy(frame[:4], "CTFZ")
	binary.LittleEndian.PutUint16(frame[4:6], 1)
	frame[6] = 1
	digest := [32]byte{1, 2, 3}
	copy(frame[12:44], digest[:])
	binary.LittleEndian.PutUint32(frame[44:48], 2)
	allowance := Allowance{RemainingEntries: 1, EntryOutputLimit: 8, RemainingOutput: 8}
	if _, failure := validateArchiveResponse(frame, 20, digest, allowance); failure != FailureWorker {
		t.Fatalf("forged entry metrics accepted: %s", failure)
	}
}

func TestArchiveWorkerRejectsOversizedRequestBeforeAllocation(t *testing.T) {
	request := make([]byte, archiveRequestSize)
	copy(request[:4], "CTFZ")
	binary.LittleEndian.PutUint16(request[4:6], 1)
	binary.LittleEndian.PutUint32(request[8:12], uint32(16<<20+1))
	binary.LittleEndian.PutUint64(request[16:24], 1)
	binary.LittleEndian.PutUint64(request[24:32], 1)
	var response bytes.Buffer
	if code := WorkerMain(bytes.NewReader(request), &response); code == 0 || response.Len() != 0 {
		t.Fatal("worker accepted oversized input or emitted a partial result")
	}
}
