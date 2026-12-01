//go:build windows

package apps

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

const maxStderrBytes = 64 * 1024

type cappedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.limit <= 0 {
		return len(p), nil
	}
	rem := c.limit - c.buf.Len()
	if rem <= 0 {
		c.overflow = true
		return len(p), nil
	}
	if len(p) > rem {
		c.buf.Write(p[:rem])
		c.overflow = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

// createKillJob creates the Job Object used to terminate the analyzer's full
// process tree. It is the Windows equivalent of the Unix process-group path.
func createKillJob() (windows.Handle, error) {
	return windows.CreateJobObject(nil, nil)
}

func assignToJob(job windows.Handle, process *os.Process) error {
	handle, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(process.Pid),
	)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return windows.AssignProcessToJobObject(job, handle)
}

// runProcess starts binPath directly, never through a shell. On timeout the
// whole Job Object is terminated so grandchildren cannot outlive the analyzer.
func runProcess(ctx context.Context, binPath string, args []string, stdinData []byte, stdoutLimit int, timeout time.Duration) (stdout []byte, stderrTail string, exitCode int, err error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	outBuf := &cappedBuffer{limit: stdoutLimit}
	errBuf := &cappedBuffer{limit: maxStderrBytes}

	var stdinR, stdinW *os.File
	if stdinData != nil {
		stdinR, stdinW, err = os.Pipe()
		if err != nil {
			return nil, "", 2, err
		}
	}

	stdoutR, stdoutW, pipeErr := os.Pipe()
	if pipeErr != nil {
		if stdinR != nil {
			stdinR.Close()
			stdinW.Close()
		}
		return nil, "", 2, pipeErr
	}
	stderrR, stderrW, pipeErr := os.Pipe()
	if pipeErr != nil {
		stdoutR.Close()
		stdoutW.Close()
		if stdinR != nil {
			stdinR.Close()
			stdinW.Close()
		}
		return nil, "", 2, pipeErr
	}

	argv := make([]string, 0, len(args)+1)
	argv = append(argv, binPath)
	argv = append(argv, args...)
	files := []*os.File{nil, stdoutW, stderrW}
	if stdinR != nil {
		files[0] = stdinR
	}
	proc, startErr := os.StartProcess(binPath, argv, &os.ProcAttr{
		Env:   sanitizedEnv(),
		Files: files,
	})

	// The parent must close its copies of the child's pipe ends.
	if stdinR != nil {
		stdinR.Close()
	}
	stdoutW.Close()
	stderrW.Close()

	if startErr != nil {
		if stdinW != nil {
			stdinW.Close()
		}
		stdoutR.Close()
		stderrR.Close()
		return nil, "", 2, startErr
	}

	if stdinData != nil {
		go func() {
			_, _ = stdinW.Write(stdinData)
			_ = stdinW.Close()
		}()
	}

	var readers sync.WaitGroup
	readers.Add(2)
	go func() {
		defer readers.Done()
		_, _ = io.Copy(outBuf, stdoutR)
		_ = stdoutR.Close()
	}()
	go func() {
		defer readers.Done()
		_, _ = io.Copy(errBuf, stderrR)
		_ = stderrR.Close()
	}()

	job, jobErr := createKillJob()
	if jobErr == nil {
		defer windows.CloseHandle(job)
		// Assign immediately after Start so children inherit job membership.
		_ = assignToJob(job, proc)
	}

	type waitResult struct {
		state *os.ProcessState
		err   error
	}
	done := make(chan waitResult, 1)
	go func() {
		state, waitErr := proc.Wait()
		done <- waitResult{state: state, err: waitErr}
	}()

	var waitErr error
	var procState *os.ProcessState
	select {
	case result := <-done:
		procState = result.state
		waitErr = result.err
	case <-runCtx.Done():
		if jobErr == nil {
			_ = windows.TerminateJobObject(job, 1)
		} else {
			_ = proc.Kill()
		}
		<-done
		readers.Wait()
		return outBuf.buf.Bytes(), tailString(errBuf.buf.String(), 512), 3, fmt.Errorf("timeout after %s", timeout)
	}
	readers.Wait()

	exitCode = 0
	if procState != nil {
		exitCode = procState.ExitCode()
	}
	if outBuf.overflow {
		return nil, tailString(errBuf.buf.String(), 512), 4, fmt.Errorf("stdout exceeded %d bytes", stdoutLimit)
	}
	if waitErr != nil {
		return outBuf.buf.Bytes(), tailString(errBuf.buf.String(), 512), 2, waitErr
	}
	if exitCode != 0 {
		return outBuf.buf.Bytes(), tailString(errBuf.buf.String(), 512), exitCode, fmt.Errorf("exit status %d", exitCode)
	}
	return outBuf.buf.Bytes(), tailString(errBuf.buf.String(), 512), 0, nil
}

func sanitizedEnv() []string {
	keep := []string{
		"PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
		"GOPATH", "GOMODCACHE", "GOCACHE",
		"TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "COMSPEC",
		"M3TAL_REVIEW_ALLOW_CLIPPY", "M3TAL_REVIEW_ALLOW_ESLINT", "M3TAL_REVIEW_ALLOW_UNTRUSTED_TOOLS",
	}
	var env []string
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func tailString(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}
