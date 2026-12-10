//go:build windows

package parserworker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	procThreadAttributeSecurityCapabilities        = 0x00020009
	startfUseStdHandles                            = 0x00000100
	workerProcessMemoryLimit                       = uintptr(256 << 20)
	workerJobMemoryLimit                           = uintptr(224 << 20)
	workerUserCPUTimeLimit                         = 8 * time.Second
	workerStderrLimit                              = 4096
	workerTerminateExitCode                 uint32 = 0xE0000003
)

const (
	tokenIsAppContainer  uint32 = 29
	tokenAppContainerSID uint32 = 31
	tokenCapabilities    uint32 = 30
)

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
var procGetAppContainerFolderPath = windows.NewLazySystemDLL("userenv.dll").NewProc("GetAppContainerFolderPath")

type securityCapabilities struct {
	AppContainerSID *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

type appContainerTokenInformation struct {
	SID *windows.SID
}

type workerPipes struct {
	stdinParent  windows.Handle
	stdinChild   windows.Handle
	stdoutParent windows.Handle
	stdoutChild  windows.Handle
	stderrParent windows.Handle
	stderrChild  windows.Handle
}

type workerResponse struct {
	response Response
	err      error
}

type workerStderr struct {
	data []byte
	err  error
}

func runAppContainerRequest(ctx context.Context, config LaunchConfig, profile *appContainerProfileLease, lifecycle *Lifecycle) (result LaunchResult, retErr error) {
	job, err := createConfiguredWorkerJob()
	if err != nil {
		return result, err
	}
	defer func() {
		var metrics windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		var returned uint32
		if err := windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&metrics)), uint32(unsafe.Sizeof(metrics)), &returned); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("query worker Job Object peak memory: %w", err))
		} else if returned < uint32(unsafe.Sizeof(metrics)) {
			retErr = errors.Join(retErr, errors.New("worker Job Object peak memory information is truncated"))
		} else {
			result.PeakJobMemoryBytes = uint64(metrics.PeakJobMemoryUsed)
			result.PeakProcessMemoryBytes = uint64(metrics.PeakProcessMemoryUsed)
		}
		if err := windows.CloseHandle(job); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close worker Job Object: %w", err))
		}
	}()
	if err := lifecycle.Advance(StateJobConfigured); err != nil {
		return result, err
	}

	pipes, err := createWorkerPipes()
	if err != nil {
		return result, err
	}
	defer func() {
		if err := closeWorkerHandles([]windows.Handle{pipes.stdinParent, pipes.stdinChild, pipes.stdoutParent, pipes.stdoutChild, pipes.stderrParent, pipes.stderrChild}, windows.CloseHandle); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close worker IPC handles: %w", err))
		}
	}()

	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return result, fmt.Errorf("initialize process attribute list: %w", err)
	}
	defer attributes.Delete()
	childHandles := []windows.Handle{pipes.stdinChild, pipes.stdoutChild, pipes.stderrChild}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&childHandles[0]),
		uintptr(len(childHandles))*unsafe.Sizeof(childHandles[0])); err != nil {
		return result, fmt.Errorf("restrict inherited worker handles: %w", err)
	}
	caps := securityCapabilities{AppContainerSID: profile.SID}
	if err := attributes.Update(procThreadAttributeSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
		return result, fmt.Errorf("set AppContainer process attribute: %w", err)
	}

	startup := windows.StartupInfoEx{}
	startup.StartupInfo.Cb = uint32(unsafe.Sizeof(startup))
	startup.StartupInfo.Flags = startfUseStdHandles
	startup.StartupInfo.StdInput = pipes.stdinChild
	startup.StartupInfo.StdOutput = pipes.stdoutChild
	startup.StartupInfo.StdErr = pipes.stderrChild
	startup.ProcThreadAttributeList = attributes.List()

	application, err := windows.UTF16PtrFromString(config.WorkerExecutable)
	if err != nil {
		return result, ErrInvalidLaunchConfig
	}
	commandLine, err := windows.UTF16FromString(`"` + config.WorkerExecutable + `"`)
	if err != nil {
		return result, ErrInvalidLaunchConfig
	}
	windowsDir, err := windows.GetWindowsDirectory()
	if err != nil {
		return result, fmt.Errorf("resolve Windows directory: %w", err)
	}
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return result, fmt.Errorf("resolve worker working directory: %w", err)
	}
	workingDirectory, err := windows.UTF16PtrFromString(systemDir)
	if err != nil {
		return result, err
	}
	environment, err := appContainerEnvironment(profile.SID, windowsDir)
	if err != nil {
		return result, fmt.Errorf("prepare minimal AppContainer environment: %w", err)
	}

	var processInfo windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NO_WINDOW)
	if err := windows.CreateProcess(application, &commandLine[0], nil, nil, true, flags, &environment[0],
		workingDirectory, &startup.StartupInfo, &processInfo); err != nil {
		return result, fmt.Errorf("create restricted worker process: %w", err)
	}
	processAlive := true
	processExited := false
	defer func() {
		if processAlive && !processExited {
			terminateErr := windows.TerminateJobObject(job, workerTerminateExitCode)
			if terminateErr != nil {
				if err := windows.TerminateProcess(processInfo.Process, workerTerminateExitCode); err != nil {
					retErr = errors.Join(retErr, fmt.Errorf("terminate failed worker process: %w", err))
				}
			}
			wait, err := windows.WaitForSingleObject(processInfo.Process, 5000)
			if err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("wait for terminated worker during cleanup: %w", err))
			} else if wait != windows.WAIT_OBJECT_0 {
				retErr = errors.Join(retErr, errors.New("failed worker process did not terminate during cleanup"))
			} else {
				processExited = true
			}
		}
		if processAlive {
			if err := closeWorkerHandles([]windows.Handle{processInfo.Thread, processInfo.Process}, windows.CloseHandle); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("close worker process handles: %w", err))
			}
			processAlive = false
		}
	}()

	for _, child := range []*windows.Handle{&pipes.stdinChild, &pipes.stdoutChild, &pipes.stderrChild} {
		if err := windows.CloseHandle(*child); err != nil {
			return result, fmt.Errorf("close parent copy of worker IPC handle: %w", err)
		}
		*child = 0
	}
	if err := lifecycle.Advance(StateProcessCreatedSuspended); err != nil {
		return result, err
	}
	if err := windows.AssignProcessToJobObject(job, processInfo.Process); err != nil {
		return result, fmt.Errorf("assign suspended worker to Job Object: %w", err)
	}
	if err := verifyJobMembership(processInfo.Process, job); err != nil {
		return result, err
	}
	result.Verified.JobMembership = true
	if err := lifecycle.Advance(StateJobAssigned); err != nil {
		return result, err
	}
	if err := verifyAppContainerToken(processInfo.Process, profile.SID); err != nil {
		return result, err
	}
	result.Verified.AppContainerIdentity = true
	result.Verified.EmptyCapabilities = true
	result.Verified.JobLimits = true
	if err := lifecycle.Advance(StateTokenVerified); err != nil {
		return result, err
	}
	if previous, err := windows.ResumeThread(processInfo.Thread); err != nil || previous != 1 {
		if err != nil {
			return result, fmt.Errorf("resume verified worker: %w", err)
		}
		return result, errors.New("worker thread had an unexpected suspend count")
	}
	if err := lifecycle.Advance(StateResumed); err != nil {
		return result, err
	}

	stdinFile := os.NewFile(uintptr(pipes.stdinParent), "ctfproof-worker-stdin")
	stdoutFile := os.NewFile(uintptr(pipes.stdoutParent), "ctfproof-worker-stdout")
	stderrFile := os.NewFile(uintptr(pipes.stderrParent), "ctfproof-worker-stderr")
	if stdinFile == nil || stdoutFile == nil || stderrFile == nil {
		files := []*os.File{stdinFile, stdoutFile, stderrFile}
		handles := []*windows.Handle{&pipes.stdinParent, &pipes.stdoutParent, &pipes.stderrParent}
		var cleanupErr error
		for i, file := range files {
			if file != nil {
				if err := file.Close(); err != nil {
					cleanupErr = errors.Join(cleanupErr, fmt.Errorf("close parent IPC file wrapper: %w", err))
				}
			} else if *handles[i] != 0 {
				if err := windows.CloseHandle(*handles[i]); err != nil {
					cleanupErr = errors.Join(cleanupErr, fmt.Errorf("close parent IPC handle: %w", err))
				}
			}
			*handles[i] = 0
		}
		return result, errors.Join(errors.New("create parent IPC file wrappers"), cleanupErr)
	}
	pipes.stdinParent, pipes.stdoutParent, pipes.stderrParent = 0, 0, 0
	var stdinCloseOnce sync.Once
	var stdinCloseErr error
	closeStdin := func() error {
		stdinCloseOnce.Do(func() { stdinCloseErr = stdinFile.Close() })
		return stdinCloseErr
	}
	defer func() {
		if err := closeStdin(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close worker stdin: %w", err))
		}
		for _, file := range []*os.File{stdoutFile, stderrFile} {
			if err := file.Close(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("close parent IPC stream: %w", err))
			}
		}
	}()

	writeDone := make(chan error, 1)
	if err := lifecycle.Advance(StateInputReleased); err != nil {
		return result, err
	}
	go func() {
		err := WriteRequest(stdinFile, config.Request)
		closeErr := closeStdin()
		if err == nil {
			err = closeErr
		}
		writeDone <- err
	}()
	responseDone := make(chan workerResponse, 1)
	go func() {
		response, err := ReadResponse(stdoutFile, config.Expected)
		responseDone <- workerResponse{response: response, err: err}
	}()
	stderrDone := make(chan workerStderr, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(stderrFile, workerStderrLimit+1))
		stderrDone <- workerStderr{data: data, err: err}
	}()

	var writeErr error
	var got workerResponse
	writeFinished, responseFinished := false, false
	for !writeFinished || !responseFinished {
		select {
		case writeErr = <-writeDone:
			writeFinished = true
			if writeErr != nil {
				return result, fmt.Errorf("write worker request: %w", writeErr)
			}
		case got = <-responseDone:
			responseFinished = true
			if got.err != nil {
				return result, got.err
			}
		case <-ctx.Done():
			return result, ErrIncomplete
		}
	}
	result.Response = got.response
	if err := lifecycle.Advance(StateResponseValidated); err != nil {
		return result, err
	}
	exitCode, err := waitWorkerProcess(ctx, processInfo.Process)
	if err != nil {
		return result, err
	}
	processExited = true
	if exitCode != 0 {
		return result, errors.New("worker process returned a failure exit code")
	}
	select {
	case stderr := <-stderrDone:
		if stderr.err != nil {
			return result, fmt.Errorf("read worker stderr: %w", stderr.err)
		}
		if len(stderr.data) > workerStderrLimit {
			return result, errors.New("worker stderr exceeded its bounded diagnostic allowance")
		}
		if len(stderr.data) != 0 {
			return result, ErrInvalid
		}
	case <-ctx.Done():
		return result, ErrIncomplete
	}
	if err := lifecycle.Advance(StateExited); err != nil {
		return result, err
	}
	return result, nil
}

func appContainerEnvironment(sid *windows.SID, windowsDir string) ([]uint16, error) {
	if sid == nil || windowsDir == "" {
		return nil, ErrInvalidLaunchConfig
	}
	if err := procGetAppContainerFolderPath.Find(); err != nil {
		return nil, errors.New("AppContainer local-data path API is unavailable")
	}
	sidText, err := windows.UTF16PtrFromString(sid.String())
	if err != nil {
		return nil, errors.New("AppContainer SID could not be encoded")
	}
	var folder *uint16
	hresult, _, _ := procGetAppContainerFolderPath.Call(uintptr(unsafe.Pointer(sidText)), uintptr(unsafe.Pointer(&folder)))
	if uint32(hresult) != 0 || folder == nil {
		return nil, fmt.Errorf("GetAppContainerFolderPath failed with HRESULT 0x%08X", uint32(hresult))
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(folder))
	localAppData := windows.UTF16PtrToString(folder)
	if localAppData == "" {
		return nil, errors.New("AppContainer local-data path is empty")
	}
	tempPath := filepath.Join(localAppData, "Temp")
	entries := []string{
		"LOCALAPPDATA=" + localAppData,
		"SystemRoot=" + windowsDir,
		"TEMP=" + tempPath,
		"TMP=" + tempPath,
	}
	var block []uint16
	for _, entry := range entries {
		encoded, err := windows.UTF16FromString(entry)
		if err != nil {
			return nil, errors.New("AppContainer environment block could not be encoded")
		}
		block = append(block, encoded...)
	}
	block = append(block, 0)
	return block, nil
}

func createWorkerPipes() (workerPipes, error) {
	var pipes workerPipes
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	closeAll := func() error {
		return closeWorkerHandles([]windows.Handle{pipes.stdinParent, pipes.stdinChild, pipes.stdoutParent, pipes.stdoutChild, pipes.stderrParent, pipes.stderrChild}, windows.CloseHandle)
	}
	if err := windows.CreatePipe(&pipes.stdinChild, &pipes.stdinParent, &attributes, 0); err != nil {
		return workerPipes{}, err
	}
	if err := windows.CreatePipe(&pipes.stdoutParent, &pipes.stdoutChild, &attributes, 0); err != nil {
		return workerPipes{}, errors.Join(err, closeAll())
	}
	if err := windows.CreatePipe(&pipes.stderrParent, &pipes.stderrChild, &attributes, 0); err != nil {
		return workerPipes{}, errors.Join(err, closeAll())
	}
	for _, parentHandle := range []windows.Handle{pipes.stdinParent, pipes.stdoutParent, pipes.stderrParent} {
		if err := windows.SetHandleInformation(parentHandle, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
			return workerPipes{}, errors.Join(err, closeAll())
		}
	}
	return pipes, nil
}

func closeWorkerHandles(handles []windows.Handle, closeHandle func(windows.Handle) error) error {
	var closeErr error
	for _, handle := range handles {
		if handle == 0 {
			continue
		}
		if err := closeHandle(handle); err != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("handle %d: %w", handle, err))
		}
	}
	return closeErr
}

func createConfiguredWorkerJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	cleanup := func(err error) (windows.Handle, error) {
		if closeErr := windows.CloseHandle(job); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close unconfigured worker Job Object: %w", closeErr))
		}
		return 0, err
	}
	userTicks := workerUserCPUTimeLimit.Nanoseconds() / 100
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.PerProcessUserTimeLimit = userTicks
	limits.BasicLimitInformation.PerJobUserTimeLimit = userTicks
	limits.BasicLimitInformation.ActiveProcessLimit = 1
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_JOB_MEMORY |
		windows.JOB_OBJECT_LIMIT_PROCESS_TIME | windows.JOB_OBJECT_LIMIT_JOB_TIME |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	limits.ProcessMemoryLimit = workerProcessMemoryLimit
	limits.JobMemoryLimit = workerJobMemoryLimit
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return cleanup(err)
	}
	var actual windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	var returned uint32
	if err := windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&actual)), uint32(unsafe.Sizeof(actual)), &returned); err != nil {
		return cleanup(err)
	}
	if returned < uint32(unsafe.Sizeof(actual)) || actual.BasicLimitInformation.LimitFlags&limits.BasicLimitInformation.LimitFlags != limits.BasicLimitInformation.LimitFlags ||
		actual.BasicLimitInformation.PerProcessUserTimeLimit != userTicks || actual.BasicLimitInformation.PerJobUserTimeLimit != userTicks ||
		actual.BasicLimitInformation.ActiveProcessLimit != 1 || actual.ProcessMemoryLimit != workerProcessMemoryLimit || actual.JobMemoryLimit != workerJobMemoryLimit {
		return cleanup(errors.New("configured Job Object limits did not verify"))
	}
	return job, nil
}

func verifyJobMembership(process, job windows.Handle) error {
	var inJob int32
	result, _, callErr := procIsProcessInJob.Call(uintptr(process), uintptr(job), uintptr(unsafe.Pointer(&inJob)))
	if result == 0 {
		if callErr != windows.ERROR_SUCCESS {
			return fmt.Errorf("query Job Object membership: %w", callErr)
		}
		return errors.New("IsProcessInJob failed")
	}
	if inJob == 0 {
		return errors.New("worker process is not in the configured Job Object")
	}
	return nil
}

func verifyAppContainerToken(process windows.Handle, expectedSID *windows.SID) error {
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("open suspended worker token: %w", err)
	}
	defer token.Close()
	appContainerFlag, err := tokenInformation(token, tokenIsAppContainer)
	if err != nil || len(appContainerFlag) < 4 || binary.LittleEndian.Uint32(appContainerFlag[:4]) != 1 {
		return errors.New("worker token is not verified as an AppContainer token")
	}
	sidInfo, err := tokenInformation(token, tokenAppContainerSID)
	if err != nil || len(sidInfo) < int(unsafe.Sizeof(uintptr(0))) {
		return errors.New("worker AppContainer package SID is unavailable")
	}
	containerSIDInfo := (*appContainerTokenInformation)(unsafe.Pointer(&sidInfo[0]))
	if containerSIDInfo.SID == nil {
		return errors.New("worker token contains no AppContainer package SID")
	}
	actualSID := containerSIDInfo.SID
	if actualSID.String() != expectedSID.String() {
		return errors.New("worker token AppContainer package SID does not match its profile")
	}
	capabilities, err := tokenInformation(token, tokenCapabilities)
	if err != nil {
		return fmt.Errorf("query worker token capabilities: %w", err)
	}
	if len(capabilities) < 4 {
		return errors.New("worker token capability information is truncated")
	}
	if binary.LittleEndian.Uint32(capabilities[:4]) != 0 {
		return errors.New("worker token contains capabilities outside the empty-capability profile")
	}
	runtime.KeepAlive(sidInfo)
	return nil
}

func tokenInformation(token windows.Token, class uint32) ([]byte, error) {
	var needed uint32
	err := windows.GetTokenInformation(token, class, nil, 0, &needed)
	if err != nil && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, err
	}
	if needed == 0 || needed > 1<<20 {
		return nil, errors.New("token information size is invalid")
	}
	buffer := make([]byte, needed)
	if err := windows.GetTokenInformation(token, class, &buffer[0], uint32(len(buffer)), &needed); err != nil {
		return nil, err
	}
	if needed > uint32(len(buffer)) {
		return nil, errors.New("token information exceeded its allocated buffer")
	}
	return buffer[:needed], nil
}

func waitWorkerProcess(ctx context.Context, process windows.Handle) (uint32, error) {
	for {
		select {
		case <-ctx.Done():
			return 0, ErrIncomplete
		default:
		}
		state, err := windows.WaitForSingleObject(process, 50)
		if err != nil {
			return 0, err
		}
		if state == windows.WAIT_OBJECT_0 {
			var exitCode uint32
			if err := windows.GetExitCodeProcess(process, &exitCode); err != nil {
				return 0, err
			}
			return exitCode, nil
		}
		if state != uint32(windows.WAIT_TIMEOUT) {
			return 0, errors.New("unexpected worker process wait result")
		}
	}
}
