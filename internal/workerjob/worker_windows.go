//go:build windows

package workerjob

import (
	"context"
	"io"
	"os"
	"os/exec"
	"unsafe"

	"ctfproof.local/ctfproof/internal/limits"
	"golang.org/x/sys/windows"
)

func Run(ctx context.Context, mode, testName string, exchange Exchange) error {
	ctx, cancel := context.WithTimeout(ctx, limits.OperationDeadline)
	defer cancel()
	if ctx.Err() != nil {
		return ErrIncomplete
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return ErrIncomplete
	}
	defer windows.CloseHandle(job)
	settings := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	settings.BasicLimitInformation.PerProcessUserTimeLimit = limits.WorkerCPUTime.Nanoseconds() / 100
	settings.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_TIME |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	settings.ProcessMemoryLimit = uintptr(limits.WorkerMemoryBytes)
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&settings)), uint32(unsafe.Sizeof(settings))); err != nil {
		return ErrIncomplete
	}
	executable, err := os.Executable()
	systemRoot := os.Getenv("SystemRoot")
	if err != nil || systemRoot == "" {
		return ErrIncomplete
	}
	cmd := exec.Command(executable, "-test.run=^"+testName+"$")
	cmd.Dir = systemRoot
	cmd.Env = []string{"SystemRoot=" + systemRoot, Env + "=" + mode}
	cmd.Stderr = io.Discard
	input, err := cmd.StdinPipe()
	if err != nil {
		return ErrIncomplete
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return ErrIncomplete
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		return ErrIncomplete
	}
	kill := func() {
		_ = windows.TerminateJobObject(job, 0xE0000001)
		_ = cmd.Process.Kill()
		_ = input.Close()
		_ = output.Close()
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, process)
		_ = windows.CloseHandle(process)
	}
	// The child receives input only after the Job Object is attached.
	if err != nil || ctx.Err() != nil {
		kill()
		_ = cmd.Wait()
		return ErrIncomplete
	}
	finished := make(chan error, 1)
	go func() {
		err := exchange(input, output)
		_ = input.Close()
		if err == nil {
			var extra [1]byte
			if n, err := io.ReadFull(output, extra[:]); n != 0 || err != io.EOF {
				finished <- ErrIncomplete
				return
			}
		}
		finished <- err
	}()
	select {
	case err = <-finished:
		if err != nil {
			kill()
			_ = cmd.Wait()
			return ErrIncomplete
		}
	case <-ctx.Done():
		kill()
		<-finished
		_ = cmd.Wait()
		return ErrIncomplete
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case err := <-waited:
		if err != nil || ctx.Err() != nil {
			return ErrIncomplete
		}
		return nil
	case <-ctx.Done():
		kill()
		<-waited
		return ErrIncomplete
	}
}
