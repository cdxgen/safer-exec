//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// spawnInitArg re-executes the engine as the parent of the inner process.
const spawnInitArg = "--spawn-init"

func init() {
	if len(os.Args) > 1 && os.Args[1] == spawnInitArg {
		os.Exit(spawnInit())
	}
}

// spawnInit runs the inner process as PID 1 of a new PID namespace, waits for
// it and returns its exit code. `unshare --fork --pid` could do this too, but
// it ends with exit code 1 when a SIGKILL ended PID 1 (it first tries to reset
// the handler of that signal, which the kernel refuses), so a kill at the
// memory limit would look like an ordinary failure of the command.
//
// This process stays outside the PID namespace, so the command cannot see it.
func spawnInit() int {
	// The inner process may ask for a signal at the death of its parent, which
	// the kernel sends when the thread that started it ends.
	runtime.LockOSThread()
	self, err := os.Executable()
	if err != nil {
		return 126
	}
	cmd := exec.Command(self, "--init")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The descriptors from the outer engine are not close-on-exec here, so the
	// inner process inherits them under the same numbers.
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	if err := cmd.Start(); err != nil {
		return 126 // as `unshare` does for a program it cannot execute
	}
	_ = cmd.Wait()
	return exitCodeOf(cmd.ProcessState)
}

// envStartedFd names the descriptor on which the inner process reports that it
// runs.
const envStartedFd = "SAFER_EXEC_STARTED_FD"

// engineExecutable returns the path the engine re-executes. Tests replace it.
var engineExecutable = os.Executable

// startedPipe tells a sandbox that never started from a command that ended with
// one of the exit codes `unshare` uses for that (126 and 127).
type startedPipe struct{ r, w *os.File }

func newStartedPipe() (*startedPipe, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("creating start pipe: %w", err)
	}
	return &startedPipe{r, w}, nil
}

// attach passes the write end to the inner process. Every process between the
// engine and the inner process inherits it as well.
func (p *startedPipe) attach(cmd *exec.Cmd) {
	cmd.ExtraFiles = append(cmd.ExtraFiles, p.w)
	cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%d", envStartedFd, 2+len(cmd.ExtraFiles)))
}

// started reports whether the inner process ran. It must be called after the
// process has ended, and only once.
func (p *startedPipe) started() bool {
	p.w.Close()
	n, _ := p.r.Read(make([]byte, 1))
	return n == 1
}

func (p *startedPipe) close() {
	p.r.Close()
	p.w.Close()
}

// reportStarted is the inner process's side of startedPipe. It closes the
// descriptor, so the command does not inherit it.
func reportStarted() {
	fd, err := strconv.Atoi(os.Getenv(envStartedFd))
	os.Unsetenv(envStartedFd)
	if err != nil || fd < 3 {
		return
	}
	_, _ = unix.Write(fd, []byte{1})
	unix.Close(fd)
}
