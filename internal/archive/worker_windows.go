//go:build windows

package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
	"unsafe"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"golang.org/x/sys/windows"
)

const (
	archiveWorkerEnv    = "CTFPROOF_INTERNAL_WORKER"
	archiveWorkerMarker = "archive-v1"
	archiveRequestSize  = 48
	archiveResponseSize = 64
)

type contentHeader struct {
	Digest    [32]byte
	SourceID  uint32
	PolicyLen uint32
	TextUsed  uint64
	Findings  uint16
}

func WorkerMain(input io.Reader, output io.Writer) (exit int) {
	defer func() {
		if recover() != nil {
			exit = 2
		}
	}()
	var request [archiveRequestSize]byte
	if _, err := io.ReadFull(input, request[:]); err != nil {
		return 2
	}
	if string(request[:4]) != "CTFZ" || binary.LittleEndian.Uint16(request[4:6]) != 1 ||
		binary.LittleEndian.Uint16(request[6:8]) > 1 {
		return 2
	}
	length := binary.LittleEndian.Uint32(request[8:12])
	allowance := Allowance{
		RemainingEntries:   binary.LittleEndian.Uint32(request[12:16]),
		EntryOutputLimit:   binary.LittleEndian.Uint64(request[16:24]),
		RemainingOutput:    binary.LittleEndian.Uint64(request[24:32]),
		PriorCompressed:    binary.LittleEndian.Uint64(request[32:40]),
		PriorOutput:        binary.LittleEndian.Uint64(request[40:48]),
		RemainingWorkerCPU: limits.WorkerCPUTime,
	}
	if length == 0 || !allowance.valid(uint64(length)) {
		return 2
	}
	data := make([]byte, int(length))
	if _, err := io.ReadFull(input, data); err != nil {
		return 2
	}
	withContent := request[6] == 1
	var flags contentHeader
	var policy exposure.Policy
	var contentAllowance exposure.ContentAllowance
	if withContent {
		if binary.Read(input, binary.LittleEndian, &flags) != nil || flags.PolicyLen == 0 || flags.PolicyLen > limits.MaxManifestBytes ||
			flags.SourceID == 0 || flags.SourceID > limits.MaxFiles {
			return 2
		}
		var ok bool
		contentAllowance, ok = exposure.NewContentAllowance(flags.TextUsed, int(flags.Findings))
		if !ok {
			return 2
		}
		rawPolicy := make([]byte, flags.PolicyLen)
		if _, err := io.ReadFull(input, rawPolicy); err != nil {
			return 2
		}
		var err error
		policy, err = exposure.ParsePolicy(rawPolicy)
		digest, digestErr := policy.CanonicalDigest()
		if err != nil || digestErr != nil || digest != flags.Digest {
			return 2
		}
	}
	var extra [1]byte
	for {
		n, err := input.Read(extra[:])
		if n != 0 {
			return 2
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 2
		}
	}

	var stats Stats
	var failure FailureCode
	var memberFrames bytes.Buffer
	if withContent {
		var plan exposure.MemberPlan
		var id uint32
		var writeErr error
		stats, failure = inspectDataWithMembers(data, allowance.parserBudget(), func(member zipMember) bool {
			plan = contentAllowance.PlanMember(member.name, uint64(member.uncompressed))
			return writeErr == nil && plan.NeedsText()
		}, func(member zipMember, data []byte) {
			id++
			if writeErr == nil {
				writeErr = policy.WriteMember(&memberFrames, flags.SourceID, id, member.name, data, plan, &contentAllowance)
			}
		})
		if writeErr != nil {
			return 2
		}
	} else {
		stats, failure = inspectData(data, allowance.parserBudget())
	}
	response := make([]byte, archiveResponseSize)
	copy(response[:4], "CTFZ")
	binary.LittleEndian.PutUint16(response[4:6], 1)
	binary.LittleEndian.PutUint32(response[8:12], length)
	digest := sha256.Sum256(data)
	copy(response[12:44], digest[:])
	if failure == FailureNone {
		response[6] = 1
		binary.LittleEndian.PutUint32(response[44:48], stats.EntryCount)
		binary.LittleEndian.PutUint64(response[48:56], stats.CompressedPayloadBytes)
		binary.LittleEndian.PutUint64(response[56:64], stats.DecompressedBytes)
	} else {
		response[6] = 2
		response[7] = byte(failure)
	}
	if err := writeAll(output, response); err != nil {
		return 2
	}
	if withContent && failure == FailureNone && writeAll(output, memberFrames.Bytes()) != nil {
		return 2
	}
	return 0
}

func inspectInWorker(ctx context.Context, data []byte, allowance Allowance) (Stats, FailureCode, time.Duration) {
	return inspectInWorkerWithOptions(ctx, data, allowance, workerOptions{})
}

type workerOptions struct {
	extraEnv    []string
	wallLimit   time.Duration
	cpuLimit    time.Duration
	memoryLimit uintptr
	content     *ContentRequest
	members     []zipMember
	compressed  uint64
	result      *ContentResult
}

func inspectContentInWorker(ctx context.Context, data []byte, allowance Allowance, request ContentRequest, members []zipMember, compressed uint64) (Stats, FailureCode, time.Duration, ContentResult) {
	var result ContentResult
	stats, failure, cpu := inspectInWorkerWithOptions(ctx, data, allowance,
		workerOptions{content: &request, members: members, compressed: compressed, result: &result})
	return stats, failure, cpu, result
}

func inspectInWorkerWithOptions(ctx context.Context, data []byte, allowance Allowance, options workerOptions) (Stats, FailureCode, time.Duration) {
	if ctx.Err() != nil {
		return Stats{}, FailureWorkerTimeout, 0
	}
	wallLimit := options.wallLimit
	if wallLimit <= 0 || wallLimit > limits.OperationDeadline {
		wallLimit = limits.OperationDeadline
	}
	deadline := time.Now().Add(wallLimit)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return Stats{}, FailureWorkerTimeout, 0
	}
	cpuLimit := options.cpuLimit
	if cpuLimit <= 0 || cpuLimit > allowance.RemainingWorkerCPU {
		cpuLimit = allowance.RemainingWorkerCPU
	}
	if cpuLimit > remaining {
		cpuLimit = remaining
	}
	memoryLimit := options.memoryLimit
	if memoryLimit == 0 || memoryLimit > limits.ArchiveWorkerMemoryBytes {
		memoryLimit = uintptr(limits.ArchiveWorkerMemoryBytes)
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return Stats{}, FailureWorker, 0
	}
	defer windows.CloseHandle(job)
	jobLimits := archiveJobLimits(cpuLimit, memoryLimit)
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&jobLimits)), uint32(unsafe.Sizeof(jobLimits))); err != nil {
		return Stats{}, FailureWorker, 0
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()

	executable, err := os.Executable()
	if err != nil {
		return Stats{}, FailureWorker, 0
	}
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		return Stats{}, FailureWorker, 0
	}
	cmd := exec.Command(executable, "-test.run=^TestCTFProofTrustedArchiveWorkerProcess$")
	cmd.Dir = systemRoot
	cmd.Env = append([]string{"SystemRoot=" + systemRoot, archiveWorkerEnv + "=" + archiveWorkerMarker}, options.extraEnv...)
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Stats{}, FailureWorker, 0
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return Stats{}, FailureWorker, 0
	}
	if err := cmd.Start(); err != nil {
		return Stats{}, FailureWorker, 0
	}
	processHandle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return Stats{}, FailureWorker, processCPUTime(cmd)
	}
	assignErr := windows.AssignProcessToJobObject(job, processHandle)
	_ = windows.CloseHandle(processHandle)
	if assignErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return Stats{}, FailureWorker, processCPUTime(cmd)
	}
	if ctx.Err() != nil || time.Until(deadline) <= 0 {
		cpu := stopArchiveWorker(job, cmd, stdin, stdout)
		return Stats{}, FailureWorkerTimeout, cpu
	}

	request := make([]byte, archiveRequestSize)
	copy(request[:4], "CTFZ")
	binary.LittleEndian.PutUint16(request[4:6], 1)
	binary.LittleEndian.PutUint32(request[8:12], uint32(len(data)))
	binary.LittleEndian.PutUint32(request[12:16], allowance.RemainingEntries)
	binary.LittleEndian.PutUint64(request[16:24], allowance.EntryOutputLimit)
	binary.LittleEndian.PutUint64(request[24:32], allowance.RemainingOutput)
	binary.LittleEndian.PutUint64(request[32:40], allowance.PriorCompressed)
	binary.LittleEndian.PutUint64(request[40:48], allowance.PriorOutput)
	if options.content != nil {
		request[6] = 1
	}
	type writeResult struct{ err error }
	type readResult struct {
		frame   []byte
		err     error
		content ContentResult
	}
	written := make(chan writeResult, 1)
	read := make(chan readResult, 1)
	go func() {
		err := writeAll(stdin, request)
		if err == nil {
			err = writeAll(stdin, data)
		}
		if err == nil && options.content != nil {
			content := options.content
			flags := contentHeader{Digest: content.Digest, SourceID: content.SourceID, PolicyLen: uint32(len(content.Policy)),
				TextUsed: content.Allowance.Text.Used(), Findings: uint16(content.Allowance.Findings)}
			err = binary.Write(stdin, binary.LittleEndian, flags)
			if err == nil {
				err = writeAll(stdin, content.Policy)
			}
		}
		if closeErr := stdin.Close(); err == nil {
			err = closeErr
		}
		written <- writeResult{err: err}
	}()
	go func() {
		frame := make([]byte, archiveResponseSize)
		if _, err := io.ReadFull(stdout, frame); err != nil {
			read <- readResult{err: err}
			return
		}
		content := ContentResult{}
		if options.content != nil {
			stats, failure := validateArchiveResponse(frame, uint32(len(data)), sha256.Sum256(data), allowance)
			if failure == FailureWorker {
				read <- readResult{err: exposure.ErrInvalidPolicy}
				return
			}
			if failure == FailureNone {
				var err error
				content, err = readContentResult(stdout, *options.content, options.members, options.compressed, stats)
				if err != nil {
					read <- readResult{err: err}
					return
				}
			}
		}
		var extra [1]byte
		for {
			n, err := stdout.Read(extra[:])
			if n != 0 {
				read <- readResult{err: errors.New("worker response had trailing bytes")}
				return
			}
			if errors.Is(err, io.EOF) {
				read <- readResult{frame: frame, content: content}
				return
			}
			if err != nil {
				read <- readResult{err: err}
				return
			}
		}
	}()
	var writeErr, readErr error
	var frame []byte
	var inspected ContentResult
	wrote, readDone := false, false
	for !wrote || !readDone {
		select {
		case result := <-written:
			wrote, writeErr = true, result.err
		case result := <-read:
			readDone, frame, readErr = true, result.frame, result.err
			inspected = result.content
		case <-ctx.Done():
			cpu := stopArchiveWorker(job, cmd, stdin, stdout)
			return Stats{}, FailureWorkerTimeout, cpu
		case <-timer.C:
			cpu := stopArchiveWorker(job, cmd, stdin, stdout)
			return Stats{}, FailureWorkerTimeout, cpu
		}
		if wrote && writeErr != nil || readDone && readErr != nil {
			cpu := stopArchiveWorker(job, cmd, stdin, stdout)
			return Stats{}, FailureWorker, cpu
		}
	}
	stats, failure := validateArchiveResponse(frame, uint32(len(data)), sha256.Sum256(data), allowance)
	if failure == FailureWorker {
		cpu := stopArchiveWorker(job, cmd, stdin, stdout)
		return Stats{}, FailureWorker, cpu
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case waitErr := <-waited:
		cpu := processCPUTime(cmd)
		if waitErr != nil {
			return Stats{}, FailureWorker, cpu
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return Stats{}, FailureWorkerTimeout, cpu
		}
	case <-ctx.Done():
		terminateArchiveWorker(job, cmd, stdin, stdout)
		<-waited
		return Stats{}, FailureWorkerTimeout, processCPUTime(cmd)
	case <-timer.C:
		terminateArchiveWorker(job, cmd, stdin, stdout)
		<-waited
		return Stats{}, FailureWorkerTimeout, processCPUTime(cmd)
	}
	if failure == FailureNone && options.result != nil {
		*options.result = inspected
	}
	return stats, failure, processCPUTime(cmd)
}

func readContentResult(reader io.Reader, request ContentRequest, members []zipMember, compressed uint64, stats Stats) (ContentResult, error) {
	var total uint64
	for _, member := range members {
		total += uint64(member.uncompressed)
	}
	if uint32(len(members)) != stats.EntryCount || compressed != stats.CompressedPayloadBytes || total != stats.DecompressedBytes {
		return ContentResult{}, exposure.ErrInvalidPolicy
	}
	out := ContentResult{Allowance: request.Allowance, Members: make([]exposure.MemberScan, 0, len(members))}
	for i, member := range members {
		scan, err := exposure.ReadMember(reader, request.SourceID, uint32(i+1), request.Location, member.name, uint64(member.uncompressed), &out.Allowance)
		if err != nil {
			return ContentResult{}, err
		}
		out.Members = append(out.Members, scan)
	}
	return out, nil
}

func archiveJobLimits(cpuLimit time.Duration, memoryLimit uintptr) windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
	jobLimits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	jobLimits.BasicLimitInformation.PerProcessUserTimeLimit = cpuLimit.Nanoseconds() / 100
	jobLimits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_TIME |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	jobLimits.ProcessMemoryLimit = memoryLimit
	return jobLimits
}

func validateArchiveResponse(frame []byte, inputBytes uint32, digest [32]byte, allowance Allowance) (Stats, FailureCode) {
	if len(frame) != archiveResponseSize || string(frame[:4]) != "CTFZ" || binary.LittleEndian.Uint16(frame[4:6]) != 1 ||
		binary.LittleEndian.Uint32(frame[8:12]) != inputBytes || string(frame[12:44]) != string(digest[:]) {
		return Stats{}, FailureWorker
	}
	stats := Stats{
		EntryCount:             binary.LittleEndian.Uint32(frame[44:48]),
		CompressedPayloadBytes: binary.LittleEndian.Uint64(frame[48:56]),
		DecompressedBytes:      binary.LittleEndian.Uint64(frame[56:64]),
	}
	switch frame[6] {
	case 1:
		if frame[7] != byte(FailureNone) || stats.EntryCount > allowance.RemainingEntries ||
			stats.CompressedPayloadBytes > uint64(inputBytes) || stats.DecompressedBytes > allowance.EntryOutputLimit*uint64(stats.EntryCount) ||
			stats.DecompressedBytes > allowance.RemainingOutput || allowance.PriorCompressed > ^uint64(0)-stats.CompressedPayloadBytes ||
			allowance.PriorOutput > ^uint64(0)-stats.DecompressedBytes {
			return Stats{}, FailureWorker
		}
		combinedCompressed := allowance.PriorCompressed + stats.CompressedPayloadBytes
		combinedOutput := allowance.PriorOutput + stats.DecompressedBytes
		if combinedCompressed > limits.MaxTotalArchiveInputBytes || combinedOutput > limits.MaxTotalArchiveOutputBytes {
			return Stats{}, FailureWorker
		}
		maxOutput, ok := ratioOutputLimit(combinedCompressed, limits.MaxArchiveExpansionRatio)
		if !ok || combinedOutput > maxOutput {
			return Stats{}, FailureWorker
		}
		return stats, FailureNone
	case 2:
		failure := FailureCode(frame[7])
		if failure == FailureNone || failure > FailureNestedArchive || stats != (Stats{}) {
			return Stats{}, FailureWorker
		}
		return Stats{}, failure
	default:
		return Stats{}, FailureWorker
	}
}

func stopArchiveWorker(job windows.Handle, cmd *exec.Cmd, stdin io.WriteCloser, stdout io.ReadCloser) time.Duration {
	terminateArchiveWorker(job, cmd, stdin, stdout)
	_ = cmd.Wait()
	return processCPUTime(cmd)
}

func terminateArchiveWorker(job windows.Handle, cmd *exec.Cmd, stdin io.WriteCloser, stdout io.ReadCloser) {
	_ = windows.TerminateJobObject(job, 0xE0000002)
	_ = cmd.Process.Kill()
	_ = stdin.Close()
	_ = stdout.Close()
}

func processCPUTime(cmd *exec.Cmd) time.Duration {
	if cmd.ProcessState == nil {
		return 0
	}
	return cmd.ProcessState.UserTime()
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
