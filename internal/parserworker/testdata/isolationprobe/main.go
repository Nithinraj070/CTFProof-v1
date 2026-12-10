//go:build windows

// Command isolationprobe is a synthetic test executable. It is built into a
// temporary directory and is never shipped or used by the production worker.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"ctfproof.local/ctfproof/internal/parserworker"
)

var (
	probeFilePathB64 string
	probeDirPathB64  string
	probeWriteB64    string
	probeAddressB64  string
	probeIPv6B64     string
	probeLocalB64    string
	probeDNSB64      string
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "child" {
		return
	}
	request, err := parserworker.ReadRequest(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	switch request.Handler {
	case "probe-crash":
		os.Exit(23)
	case "probe-malformed":
		_, _ = os.Stdout.Write([]byte("malformed synthetic response"))
		return
	case "probe-timeout":
		for {
			time.Sleep(time.Second)
		}
	case "probe-memory":
		for {
			chunk := make([]byte, 1<<20)
			chunk[0] = byte(len(probeMemorySink))
			probeMemorySink = append(probeMemorySink, chunk)
			if len(probeMemorySink)%16 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	case "probe-cpu":
		block := []byte("synthetic bounded CPU probe")
		for {
			probeSink = sha256.Sum256(block)
		}
	case "probe-all":
	default:
		os.Exit(2)
	}
	probeFilePath, ok := decode(probeFilePathB64)
	if !ok {
		os.Exit(5)
	}
	probeDirPath, ok := decode(probeDirPathB64)
	if !ok {
		os.Exit(5)
	}
	probeWrite, ok := decode(probeWriteB64)
	if !ok {
		os.Exit(5)
	}
	probeAddress, ok := decode(probeAddressB64)
	if !ok {
		os.Exit(5)
	}
	probeIPv6Address, ok := decodeOptional(probeIPv6B64)
	if !ok {
		os.Exit(5)
	}
	probeLocalAddress, ok := decodeOptional(probeLocalB64)
	if !ok {
		os.Exit(5)
	}
	probeDNSAddress, ok := decodeOptional(probeDNSB64)
	if !ok {
		os.Exit(5)
	}

	_, readErr := os.ReadFile(probeFilePath)
	_, directoryErr := os.ReadDir(probeDirPath)
	file, writeErr := os.OpenFile(probeWrite, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if file != nil {
		_ = file.Close()
	}
	connection, networkErr := net.DialTimeout("tcp", probeAddress, 1500*time.Millisecond)
	if connection != nil {
		_ = connection.Close()
	}
	ipv6Status := dialStatus(probeIPv6Address)
	localStatus := dialStatus(probeLocalAddress)
	dnsStatus := syntheticDNSStatus(probeDNSAddress)
	executable, executableErr := os.Executable()
	if executableErr != nil {
		os.Exit(3)
	}
	child := exec.Command(executable, "child")
	childErr := child.Start()
	if childErr == nil {
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
	}

	failureCode := fmt.Sprintf("probe-read-%s-dir-%s-write-%s-net4-%s-net6-%s-lan-%s-dns-%s-child-%s",
		resultCode(readErr), resultCode(directoryErr), resultCode(writeErr), resultCode(networkErr),
		ipv6Status, localStatus, dnsStatus, resultCode(childErr))
	response := parserworker.Response{
		Protocol: parserworker.ProtocolVersion, RequestID: request.RequestID, PlanID: request.PlanID,
		SourceID: request.SourceID, Handler: request.Handler, HandlerVersion: request.HandlerVersion,
		InputSHA256: request.InputSHA256, Status: "incomplete", CoverageComplete: false,
		InputBytes: request.InputLength, Items: 5, Findings: []parserworker.Finding{}, FailureCode: failureCode,
	}
	if parserworker.WriteResponseBounded(os.Stdout, response, request.Limits.MaxOutputBytes) != nil {
		os.Exit(4)
	}
}

var probeSink [sha256.Size]byte
var probeMemorySink [][]byte

func decode(value string) (string, bool) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	return string(decoded), err == nil && len(decoded) > 0
}

func decodeOptional(value string) (string, bool) {
	if value == "" {
		return "", true
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	return string(decoded), err == nil
}

func dialStatus(address string) string {
	if address == "" {
		return "not-tested"
	}
	connection, err := net.DialTimeout("tcp", address, 1500*time.Millisecond)
	if connection != nil {
		_ = connection.Close()
	}
	return resultCode(err)
}

func syntheticDNSStatus(server string) string {
	if server == "" {
		return "not-tested"
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: 1500 * time.Millisecond}
			return dialer.DialContext(ctx, network, server)
		},
	}
	addresses, err := resolver.LookupHost(context.Background(), "ctfproof-isolation.invalid.")
	if err != nil {
		return resultCode(err)
	}
	for _, address := range addresses {
		if address == "192.0.2.1" || address == "2001:db8::1" {
			return "resolved"
		}
	}
	return "unexpected"
}

func resultCode(err error) string {
	if err == nil {
		return "allowed"
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		return "timeout"
	}
	var code syscall.Errno
	if errors.As(err, &code) {
		return strconv.FormatUint(uint64(code), 10)
	}
	return "unknown"
}
