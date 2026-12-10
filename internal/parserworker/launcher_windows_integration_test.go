//go:build windows

package parserworker

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procNetworkIsolationGetAppContainerConfig = windows.NewLazySystemDLL("FirewallAPI.dll").NewProc("NetworkIsolationGetAppContainerConfig")
	procGetProcessHeap                        = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHeap")
	procHeapFree                              = windows.NewLazySystemDLL("kernel32.dll").NewProc("HeapFree")
)

func TestCloseWorkerHandlesSurfacesEveryCleanupFailure(t *testing.T) {
	firstFailure := errors.New("synthetic first close failure")
	secondFailure := errors.New("synthetic second close failure")
	var closed []windows.Handle
	err := closeWorkerHandles([]windows.Handle{1, 0, 2, 3}, func(handle windows.Handle) error {
		closed = append(closed, handle)
		switch handle {
		case 2:
			return firstFailure
		case 3:
			return secondFailure
		default:
			return nil
		}
	})
	if !errors.Is(err, firstFailure) || !errors.Is(err, secondFailure) {
		t.Fatalf("cleanup failures were not both retained: %v", err)
	}
	if len(closed) != 3 || closed[0] != 1 || closed[1] != 2 || closed[2] != 3 {
		t.Fatalf("unexpected handle cleanup attempts: %v", closed)
	}
}

func TestWindowsAppContainerWorkerLaunchVerifiesTokenAndJob(t *testing.T) {
	requireAppContainerProbe(t)
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		t.Skip("Go executable is not available at the active GOROOT")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source location unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	testTemp := t.TempDir()
	workerPath := filepath.Join(testTemp, "ctfproof-parser-worker.exe")
	cachePath := filepath.Join(testTemp, "gocache")
	build := exec.Command(goExe, "build", "-mod=vendor", "-o", workerPath, "./cmd/ctfproof-parser-worker")
	build.Dir = root
	build.Env = []string{
		"SystemRoot=" + os.Getenv("SystemRoot"),
		"PATH=" + os.Getenv("PATH"),
		"TMP=" + testTemp, "TEMP=" + testTemp, "GOCACHE=" + cachePath,
		"GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off",
	}
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("offline trusted worker build failed: %v (%s)", err, string(output))
	}

	manager := newAppContainerProfileManager()
	lease, err := manager.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	profileSID := lease.SID
	profileName := lease.Name
	if err := lease.Release(); err != nil {
		t.Fatal(err)
	}
	managerClosed := false
	t.Cleanup(func() {
		if !managerClosed {
			if err := manager.Close(); err != nil {
				t.Errorf("cleanup app container test profile %q: %v", profileName, err)
			}
		}
	})

	restore, saclCaptured, err := temporarilyGrantFileReadExecute(workerPath, profileSID)
	if err != nil {
		t.Fatal(err)
	}
	if !saclCaptured {
		t.Log("SACL could not be read with this user token; the probe changes only the DACL and verifies owner/group/DACL/control restoration")
	}
	restored := false
	t.Cleanup(func() {
		if !restored {
			if err := restore(); err != nil {
				t.Errorf("restore synthetic worker executable descriptor: %v", err)
			}
		}
	})

	request := workerRequest(t, DiagnosticHandler, DiagnosticVersion, DiagnosticFormat)
	config := LaunchConfig{
		WorkerExecutable: workerPath,
		IsolationProfile: RequiredIsolationProfile,
		Request:          request,
		Expected:         workerExpected(request),
		Deadline:         10 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	result, err := launchWithProfileManager(ctx, config, manager, false)
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("diagnostic worker should return incomplete coverage: state=%d err=%v", result.State, err)
	}
	if result.State != StateCleanupComplete || result.Response.CoverageComplete || result.Response.FailureCode != "inspection-disabled" {
		t.Fatalf("worker result did not remain incomplete through cleanup: %+v", result)
	}
	if !result.Verified.AppContainerIdentity || !result.Verified.EmptyCapabilities || !result.Verified.JobMembership || !result.Verified.JobLimits {
		t.Fatalf("parent did not verify all required launch controls: %+v", result.Verified)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	restored = true
	if err := manager.Close(); err != nil {
		t.Fatalf("delete and verify test-owned worker profile: %v", err)
	}
	managerClosed = true
}

func TestWindowsAppContainerFilesystemAndChildProcessBoundaries(t *testing.T) {
	requireAppContainerProbe(t)
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		t.Skip("Go executable is not available at the active GOROOT")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source location unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	syntheticRoot := t.TempDir()
	protectedFile := filepath.Join(syntheticRoot, "protected-synthetic.txt")
	if err := os.WriteFile(protectedFile, []byte("synthetic protected canary"), 0600); err != nil {
		t.Fatal(err)
	}
	protectedDir := filepath.Join(syntheticRoot, "protected-directory")
	if err := os.Mkdir(protectedDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(protectedDir, "marker.txt"), []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	writeTarget := filepath.Join(syntheticRoot, "unapproved-write.txt")
	ipv4 := startNetworkProbeEndpoint(t, "tcp4", "127.0.0.1:0")
	if ipv4 == nil {
		t.Fatal("could not create controlled IPv4 loopback endpoint")
	}
	ipv6 := startNetworkProbeEndpoint(t, "tcp6", "[::1]:0")
	localAddress := firstLocalIPv4(t)
	var local *networkProbeEndpoint
	if localAddress != "" {
		local = startNetworkProbeEndpoint(t, "tcp4", net.JoinHostPort(localAddress, "0"))
	}
	dns := startSyntheticDNSProbeEndpoint(t)
	if dns == nil {
		t.Fatal("could not create controlled synthetic DNS endpoint")
	}
	for _, endpoint := range []*networkProbeEndpoint{ipv4, ipv6, local} {
		if endpoint != nil {
			verifyEndpointAvailableFromParent(t, endpoint)
		}
	}
	verifySyntheticDNSFromParent(t, dns)

	workerTemp := t.TempDir()
	workerPath := filepath.Join(workerTemp, "ctfproof-parser-worker.exe")
	cachePath := filepath.Join(workerTemp, "gocache")
	ldflags := strings.Join([]string{
		"-X=main.probeFilePathB64=" + base64.StdEncoding.EncodeToString([]byte(protectedFile)),
		"-X=main.probeDirPathB64=" + base64.StdEncoding.EncodeToString([]byte(protectedDir)),
		"-X=main.probeWriteB64=" + base64.StdEncoding.EncodeToString([]byte(writeTarget)),
		"-X=main.probeAddressB64=" + base64.StdEncoding.EncodeToString([]byte(ipv4.listener.Addr().String())),
		"-X=main.probeIPv6B64=" + encodeProbeAddress(ipv6),
		"-X=main.probeLocalB64=" + encodeProbeAddress(local),
		"-X=main.probeDNSB64=" + base64.StdEncoding.EncodeToString([]byte(dns.packetConn.LocalAddr().String())),
	}, " ")
	build := exec.Command(goExe, "build", "-mod=vendor", "-ldflags", ldflags, "-o", workerPath,
		"./internal/parserworker/testdata/isolationprobe")
	build.Dir = root
	build.Env = []string{
		"SystemRoot=" + os.Getenv("SystemRoot"), "PATH=" + os.Getenv("PATH"),
		"TMP=" + workerTemp, "TEMP=" + workerTemp, "GOCACHE=" + cachePath,
		"GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off",
	}
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("offline synthetic isolation-probe build failed: %v (%s)", err, string(output))
	}

	manager := newAppContainerProfileManager()
	lease, err := manager.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	profileSID := lease.SID
	profileName := lease.Name
	exemptions, err := currentLoopbackExemptions()
	if err != nil {
		t.Fatalf("query loopback exemption configuration for the disposable profile: %v", err)
	}
	for _, exemptSID := range exemptions {
		if exemptSID == profileSID.String() {
			t.Fatal("the disposable worker profile is present in the loopback exemption list")
		}
	}
	t.Logf("queried loopback exemption list while the worker profile existed; count=%d; worker SID absent", len(exemptions))
	if err := lease.Release(); err != nil {
		t.Fatal(err)
	}
	managerClosed := false
	t.Cleanup(func() {
		if !managerClosed {
			if err := manager.Close(); err != nil {
				t.Errorf("cleanup synthetic probe profile %q: %v", profileName, err)
			}
		}
	})
	restore, saclCaptured, err := temporarilyGrantFileReadExecute(workerPath, profileSID)
	if err != nil {
		t.Fatal(err)
	}
	if !saclCaptured {
		t.Log("SACL could not be read with this user token; the probe changes only the DACL and verifies owner/group/DACL/control restoration")
	}
	restored := false
	t.Cleanup(func() {
		if !restored {
			if err := restore(); err != nil {
				t.Errorf("restore synthetic probe executable descriptor: %v", err)
			}
		}
	})

	request, err := NewRequest("probe-request", "probe-plan", 1, "probe-all", "probe-v1", "synthetic",
		[]byte("synthetic probe request"), Limits{MaxInputBytes: 1024, MaxOutputBytes: 4096, MaxItems: 10, MaxFindings: 10})
	if err != nil {
		t.Fatal(err)
	}
	config := LaunchConfig{WorkerExecutable: workerPath, IsolationProfile: RequiredIsolationProfile,
		Request: request, Expected: workerExpected(request), Deadline: 15 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := launchWithProfileManager(ctx, config, manager, false)
	if !errors.Is(err, ErrIncomplete) || result.Response.CoverageComplete {
		t.Fatalf("probe must remain incomplete after returning evidence: state=%d error=%v", result.State, err)
	}
	const networkPrefix = "probe-read-5-dir-5-write-5-net4-"
	const childSuffix = "-child-1816"
	if !strings.HasPrefix(result.Response.FailureCode, networkPrefix) || !strings.HasSuffix(result.Response.FailureCode, childSuffix) {
		t.Fatalf("unexpected synthetic isolation API outcomes: %q", result.Response.FailureCode)
	}
	tail := strings.TrimPrefix(result.Response.FailureCode, networkPrefix)
	network4, tail, ok := strings.Cut(tail, "-net6-")
	if !ok {
		t.Fatalf("IPv6 network probe outcome missing: %q", result.Response.FailureCode)
	}
	network6, tail, ok := strings.Cut(tail, "-lan-")
	if !ok {
		t.Fatalf("local-interface network probe outcome missing: %q", result.Response.FailureCode)
	}
	localStatus, dnsTail, ok := strings.Cut(tail, "-dns-")
	if !ok {
		t.Fatalf("synthetic DNS probe outcome missing: %q", result.Response.FailureCode)
	}
	dnsStatus := strings.TrimSuffix(dnsTail, childSuffix)
	if dnsStatus == dnsTail {
		t.Fatalf("unexpected synthetic child-process outcome: %q", result.Response.FailureCode)
	}
	verifyNetworkProbeResult(t, "IPv4 loopback", ipv4, network4)
	verifyNetworkProbeResult(t, "IPv6 loopback", ipv6, network6)
	verifyNetworkProbeResult(t, "local-interface address", local, localStatus)
	verifySyntheticDNSProbeResult(t, dns, dnsStatus)
	if network4 == "allowed" || network6 == "allowed" || localStatus == "allowed" {
		t.Log("one or more host-side TCP endpoints were reachable; AppContainer network denial is not established")
	}
	if !result.Verified.AppContainerIdentity || !result.Verified.EmptyCapabilities || !result.Verified.JobMembership || !result.Verified.JobLimits {
		t.Fatalf("parent failed to verify isolation controls: %+v", result.Verified)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	restored = true
	if err := manager.Close(); err != nil {
		t.Fatalf("delete and verify synthetic probe profile: %v", err)
	}
	managerClosed = true
}

func TestWindowsAppContainerFailuresTerminateAndCleanUp(t *testing.T) {
	requireAppContainerProbe(t)
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		t.Skip("Go executable is not available at the active GOROOT")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source location unavailable")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	workerTemp := t.TempDir()
	workerPath := filepath.Join(workerTemp, "ctfproof-parser-worker.exe")
	build := exec.Command(goExe, "build", "-mod=vendor", "-o", workerPath, "./internal/parserworker/testdata/isolationprobe")
	build.Dir = root
	build.Env = []string{
		"SystemRoot=" + os.Getenv("SystemRoot"), "PATH=" + os.Getenv("PATH"),
		"TMP=" + workerTemp, "TEMP=" + workerTemp, "GOCACHE=" + filepath.Join(workerTemp, "gocache"),
		"GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off",
	}
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("offline synthetic lifecycle-probe build failed: %v (%s)", err, string(output))
	}

	manager := newAppContainerProfileManager()
	lease, err := manager.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	profileSID, profileName := lease.SID, lease.Name
	if err := lease.Release(); err != nil {
		t.Fatal(err)
	}
	managerClosed := false
	t.Cleanup(func() {
		if !managerClosed {
			if err := manager.Close(); err != nil {
				t.Errorf("cleanup synthetic lifecycle profile %q: %v", profileName, err)
			}
		}
	})
	restore, saclCaptured, err := temporarilyGrantFileReadExecute(workerPath, profileSID)
	if err != nil {
		t.Fatal(err)
	}
	if !saclCaptured {
		t.Log("SACL could not be read; this probe modifies only the synthetic executable DACL")
	}
	restored := false
	t.Cleanup(func() {
		if !restored {
			if err := restore(); err != nil {
				t.Errorf("restore synthetic lifecycle executable descriptor: %v", err)
			}
		}
	})
	startupRequest := workerRequest(t, DiagnosticHandler, DiagnosticVersion, DiagnosticFormat)
	startupConfig := LaunchConfig{
		WorkerExecutable: filepath.Join(workerTemp, "missing", "ctfproof-parser-worker.exe"),
		IsolationProfile: RequiredIsolationProfile, Request: startupRequest,
		Expected: workerExpected(startupRequest), Deadline: 4 * time.Second,
	}
	startupContext, cancelStartup := context.WithTimeout(context.Background(), 5*time.Second)
	startupResult, startupErr := launchWithProfileManager(startupContext, startupConfig, manager, false)
	cancelStartup()
	if startupErr == nil || startupResult.State != StateCleanupComplete || startupResult.Response.CoverageComplete {
		t.Fatalf("worker startup failure did not clean up fail-closed: state=%d complete=%t error=%v",
			startupResult.State, startupResult.Response.CoverageComplete, startupErr)
	}

	for _, test := range []struct {
		name     string
		handler  string
		deadline time.Duration
		context  time.Duration
		wantErr  error
		maxTime  time.Duration
	}{
		{name: "crash", handler: "probe-crash", deadline: 4 * time.Second, context: 5 * time.Second},
		{name: "malformed response", handler: "probe-malformed", deadline: 4 * time.Second, context: 5 * time.Second},
		{name: "parent cancellation", handler: "probe-timeout", deadline: 5 * time.Second, context: 300 * time.Millisecond, wantErr: ErrIncomplete},
		{name: "job memory limit", handler: "probe-memory", deadline: 20 * time.Second, context: 25 * time.Second, maxTime: 25 * time.Second},
		{name: "job CPU time limit", handler: "probe-cpu", deadline: 20 * time.Second, context: 25 * time.Second, maxTime: 18 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := NewRequest("failure-request-"+test.handler, "failure-plan", 1, test.handler, "probe-v1", "synthetic",
				[]byte("synthetic failure request"), Limits{MaxInputBytes: 1024, MaxOutputBytes: 4096, MaxItems: 10, MaxFindings: 10})
			if err != nil {
				t.Fatal(err)
			}
			config := LaunchConfig{WorkerExecutable: workerPath, IsolationProfile: RequiredIsolationProfile,
				Request: request, Expected: workerExpected(request), Deadline: test.deadline}
			ctx, cancel := context.WithTimeout(context.Background(), test.context)
			defer cancel()
			started := time.Now()
			result, launchErr := launchWithProfileManager(ctx, config, manager, false)
			elapsed := time.Since(started)
			if launchErr == nil || result.State != StateCleanupComplete || result.Response.CoverageComplete {
				t.Fatalf("worker failure did not fail closed and clean up: state=%d complete=%t error=%v", result.State, result.Response.CoverageComplete, launchErr)
			}
			if test.handler == "probe-memory" {
				t.Logf("OS-reported peaks: job=%d bytes process=%d bytes; parent stopped incomplete worker after %s",
					result.PeakJobMemoryBytes, result.PeakProcessMemoryBytes, elapsed)
				const measuredMemoryCeiling = uint64(240 << 20)
				if result.PeakJobMemoryBytes > measuredMemoryCeiling || result.PeakProcessMemoryBytes > measuredMemoryCeiling {
					t.Fatalf("OS-reported worker memory peak exceeded the hard 240 MiB measured ceiling")
				}
			}
			if test.maxTime > 0 && elapsed > test.maxTime {
				t.Fatalf("OS resource limit did not stop the synthetic worker before the parent deadline: elapsed=%s limit=%s peak-job=%d peak-process=%d",
					elapsed, test.maxTime, result.PeakJobMemoryBytes, result.PeakProcessMemoryBytes)
			}
			if test.maxTime > 0 && (!result.Verified.AppContainerIdentity || !result.Verified.EmptyCapabilities || !result.Verified.JobMembership || !result.Verified.JobLimits) {
				t.Fatalf("resource test ran without verified isolation controls: %+v", result.Verified)
			}
			if test.wantErr != nil && !errors.Is(launchErr, test.wantErr) {
				t.Fatalf("failure class mismatch: got %v want %v", launchErr, test.wantErr)
			}
		})
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	restored = true
	if err := manager.Close(); err != nil {
		t.Fatalf("delete and verify synthetic lifecycle profile: %v", err)
	}
	managerClosed = true
}

type networkProbeEndpoint struct {
	listener net.Listener
	accepted chan struct{}
}

func startNetworkProbeEndpoint(t *testing.T, network, address string) *networkProbeEndpoint {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Logf("could not create controlled %s endpoint: %v", network, err)
		return nil
	}
	endpoint := &networkProbeEndpoint{listener: listener, accepted: make(chan struct{}, 4)}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = connection.Close()
			endpoint.accepted <- struct{}{}
		}
	}()
	return endpoint
}

func encodeProbeAddress(endpoint *networkProbeEndpoint) string {
	if endpoint == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(endpoint.listener.Addr().String()))
}

func verifyEndpointAvailableFromParent(t *testing.T, endpoint *networkProbeEndpoint) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", endpoint.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("controlled endpoint unavailable to parent before worker launch: %v", err)
	}
	_ = connection.Close()
	select {
	case <-endpoint.accepted:
	case <-time.After(time.Second):
		t.Fatal("parent-side endpoint preflight was not accepted")
	}
}

func verifyNetworkProbeResult(t *testing.T, name string, endpoint *networkProbeEndpoint, result string) {
	t.Helper()
	if endpoint == nil {
		if result != "not-tested" {
			t.Fatalf("%s unexpectedly reported a probe result without an endpoint: %q", name, result)
		}
		t.Logf("%s not tested because its controlled endpoint was unavailable", name)
		return
	}
	if result == "allowed" {
		select {
		case <-endpoint.accepted:
			t.Logf("%s connection was accepted by the separate parent process", name)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s probe reported success but the controlled listener did not accept it", name)
		}
		return
	}
	if result == "timeout" {
		t.Logf("%s timed out; this is inconclusive and is not counted as verified denial", name)
		return
	}
	code, err := strconv.ParseUint(result, 10, 32)
	if err != nil || code == 0 {
		t.Fatalf("%s returned an unclassified network outcome: %q", name, result)
	}
	t.Logf("%s connection returned Windows socket error %d with a live controlled listener", name, code)
}

func firstLocalIPv4(t *testing.T) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Logf("could not enumerate local interfaces for a synthetic endpoint: %v", err)
		return ""
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var ip net.IP
			switch value := address.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			ipv4 := ip.To4()
			if ipv4 != nil && !ipv4.IsLoopback() && !ipv4.IsLinkLocalUnicast() && !ipv4.IsUnspecified() {
				return ipv4.String()
			}
		}
	}
	return ""
}

type syntheticDNSProbeEndpoint struct {
	packetConn net.PacketConn
	queries    chan struct{}
}

func startSyntheticDNSProbeEndpoint(t *testing.T) *syntheticDNSProbeEndpoint {
	t.Helper()
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Logf("could not create controlled synthetic DNS endpoint: %v", err)
		return nil
	}
	endpoint := &syntheticDNSProbeEndpoint{packetConn: packetConn, queries: make(chan struct{}, 32)}
	t.Cleanup(func() { _ = packetConn.Close() })
	go func() {
		buffer := make([]byte, 1232)
		for {
			n, source, readErr := packetConn.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			response := syntheticDNSAnswer(buffer[:n])
			if len(response) == 0 {
				continue
			}
			if _, writeErr := packetConn.WriteTo(response, source); writeErr != nil {
				continue
			}
			endpoint.queries <- struct{}{}
		}
	}()
	return endpoint
}

func syntheticDNSAnswer(query []byte) []byte {
	if len(query) < 17 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil
	}
	offset := 12
	for {
		if offset >= len(query) {
			return nil
		}
		labelLength := int(query[offset])
		offset++
		if labelLength == 0 {
			break
		}
		if labelLength > 63 || offset+labelLength > len(query) {
			return nil
		}
		offset += labelLength
	}
	questionEnd := offset + 4
	if questionEnd > len(query) {
		return nil
	}
	queryType := binary.BigEndian.Uint16(query[offset : offset+2])
	var address []byte
	switch queryType {
	case 1:
		address = []byte{192, 0, 2, 1}
	case 28:
		address = []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	default:
		return nil
	}
	answer := make([]byte, questionEnd+12+len(address))
	copy(answer[:2], query[:2])
	binary.BigEndian.PutUint16(answer[2:4], 0x8180)
	binary.BigEndian.PutUint16(answer[4:6], 1)
	binary.BigEndian.PutUint16(answer[6:8], 1)
	copy(answer[12:questionEnd], query[12:questionEnd])
	offset = questionEnd
	answer[offset], answer[offset+1] = 0xc0, 0x0c
	offset += 2
	binary.BigEndian.PutUint16(answer[offset:offset+2], queryType)
	binary.BigEndian.PutUint16(answer[offset+2:offset+4], 1)
	binary.BigEndian.PutUint32(answer[offset+4:offset+8], 1)
	binary.BigEndian.PutUint16(answer[offset+8:offset+10], uint16(len(address)))
	copy(answer[offset+10:], address)
	return answer
}

func lookupSyntheticDNS(server string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: time.Second}
			return dialer.DialContext(ctx, network, server)
		},
	}
	return resolver.LookupHost(ctx, "ctfproof-isolation.invalid.")
}

func verifySyntheticDNSFromParent(t *testing.T, endpoint *syntheticDNSProbeEndpoint) {
	t.Helper()
	addresses, err := lookupSyntheticDNS(endpoint.packetConn.LocalAddr().String())
	if err != nil || !containsString(addresses, "192.0.2.1") {
		t.Fatalf("controlled synthetic DNS endpoint failed its parent preflight: addresses=%v error=%v", addresses, err)
	}
	select {
	case <-endpoint.queries:
	case <-time.After(time.Second):
		t.Fatal("parent-side DNS preflight did not reach the controlled resolver")
	}
	for {
		select {
		case <-endpoint.queries:
		default:
			return
		}
	}
}

func verifySyntheticDNSProbeResult(t *testing.T, endpoint *syntheticDNSProbeEndpoint, result string) {
	t.Helper()
	if result == "resolved" {
		select {
		case <-endpoint.queries:
			t.Log("worker resolved the reserved .invalid name through the controlled loopback DNS responder")
		case <-time.After(time.Second):
			t.Fatal("worker reported DNS success but no query reached the controlled resolver")
		}
		return
	}
	if result == "timeout" {
		t.Log("controlled DNS query timed out; DNS denial is not established")
		return
	}
	t.Fatalf("worker did not resolve the synthetic name through the controlled DNS responder: %q", result)
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func currentLoopbackExemptions() (exemptions []string, retErr error) {
	var count uint32
	var entries *windows.SIDAndAttributes
	status, _, _ := procNetworkIsolationGetAppContainerConfig.Call(
		uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&entries)))
	if status != 0 {
		return nil, fmt.Errorf("NetworkIsolationGetAppContainerConfig returned %d", uint32(status))
	}
	if entries != nil {
		defer func() {
			if err := freeLoopbackExemptionBuffer(entries, count); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}()
	}
	if count > 4096 || (count > 0 && entries == nil) {
		return nil, errors.New("NetworkIsolationGetAppContainerConfig returned an invalid SID list")
	}
	items := unsafe.Slice(entries, int(count))
	exemptions = make([]string, 0, count)
	for _, item := range items {
		if item.Sid == nil {
			return nil, errors.New("NetworkIsolationGetAppContainerConfig returned a null SID")
		}
		exemptions = append(exemptions, item.Sid.String())
	}
	return exemptions, nil
}

func freeLoopbackExemptionBuffer(entries *windows.SIDAndAttributes, count uint32) error {
	if entries == nil {
		if count != 0 {
			return errors.New("cannot free a null loopback exemption list with a non-zero count")
		}
		return nil
	}
	heap, _, _ := procGetProcessHeap.Call()
	if heap == 0 {
		return errors.New("GetProcessHeap returned a null handle")
	}
	base := uintptr(unsafe.Pointer(entries))
	var freeErr error
	if count > 4096 {
		freeErr = errors.New("refusing to walk an oversized loopback exemption list")
	} else {
		items := unsafe.Slice(entries, int(count))
		for _, item := range items {
			if item.Sid != nil {
				if result, _, _ := procHeapFree.Call(heap, 0, uintptr(unsafe.Pointer(item.Sid))); result == 0 {
					freeErr = errors.Join(freeErr, errors.New("HeapFree failed for a loopback exemption SID"))
				}
			}
		}
	}
	if result, _, _ := procHeapFree.Call(heap, 0, base); result == 0 {
		freeErr = errors.Join(freeErr, errors.New("HeapFree failed for the loopback exemption list"))
	}
	return freeErr
}

func temporarilyGrantFileReadExecute(path string, sid *windows.SID) (func() error, bool, error) {
	if sid == nil {
		return nil, false, ErrInvalidLaunchConfig
	}
	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	before, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, parts)
	if err != nil {
		return nil, false, err
	}
	control, _, err := before.Control()
	if err != nil {
		return nil, false, err
	}
	originalDACL, _, err := before.DACL()
	if err != nil && err != windows.ERROR_OBJECT_NOT_FOUND {
		return nil, false, err
	}
	saclBefore, saclErr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION)
	saclCaptured := saclErr == nil
	if saclErr != nil && !errors.Is(saclErr, windows.ERROR_ACCESS_DENIED) && !errors.Is(saclErr, windows.ERROR_PRIVILEGE_NOT_HELD) {
		return nil, false, saclErr
	}
	var saclControl windows.SECURITY_DESCRIPTOR_CONTROL
	if saclCaptured {
		saclControl, _, err = saclBefore.Control()
		if err != nil {
			return nil, false, err
		}
	}
	access := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
	updatedDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{access}, originalDACL)
	if err != nil {
		return nil, false, err
	}
	updateInformation := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		updateInformation |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		updateInformation |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, updateInformation, nil, nil, updatedDACL, nil); err != nil {
		return nil, false, err
	}
	var restored bool
	restore := func() error {
		if restored {
			return nil
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, updateInformation, nil, nil, originalDACL, nil); err != nil {
			return err
		}
		after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, parts)
		if err != nil {
			return err
		}
		afterControl, _, err := after.Control()
		if err != nil {
			return err
		}
		if before.String() != after.String() || control != afterControl {
			return errors.New("synthetic worker executable descriptor did not return to its captured baseline")
		}
		if saclCaptured {
			saclAfter, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION)
			if err != nil {
				return err
			}
			afterSACLControl, _, err := saclAfter.Control()
			if err != nil {
				return err
			}
			if saclBefore.String() != saclAfter.String() || saclControl != afterSACLControl {
				return errors.New("synthetic worker executable SACL did not return to its captured baseline")
			}
		}
		restored = true
		return nil
	}
	afterGrant, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, parts)
	if err != nil {
		return nil, false, errors.Join(err, restore())
	}
	if !strings.Contains(afterGrant.String(), sid.String()) {
		return nil, false, errors.Join(errors.New("temporary executable DACL did not contain the AppContainer SID"), restore())
	}
	return restore, saclCaptured, nil
}
