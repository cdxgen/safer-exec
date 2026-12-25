//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/httptrace"
)

// spawnInitArg re-executes the engine as the supervisor of a command. On its
// own it starts the inner process of full isolation; followed by a program and
// its arguments it runs that program.
const spawnInitArg = "--spawn-init"

func init() {
	if len(os.Args) > 1 && os.Args[1] == spawnInitArg {
		os.Exit(spawnInit(os.Args[2:]))
	}
}

// spawnInit runs a command, waits for it and returns its exit code, as 128
// plus the signal number when a signal ended it. The command is killed with
// SIGKILL when the supervisor dies, which covers a command that left the
// process group the caller kills at a timeout. With a lifeline (see
// lifetime_linux.go) it is also killed when that ends.
//
// Without argv the command is the inner process, as PID 1 of a new PID
// namespace. `unshare --fork --pid` could do this too, but it ends with exit
// code 1 when a SIGKILL ended PID 1 (it first tries to reset the handler of
// that signal, which the kernel refuses), so a kill at the memory limit would
// look like an ordinary failure of the command. The supervisor stays outside
// the namespace, so the command cannot see it.
//
// With argv there is no PID namespace. The supervisor adopts orphaned
// descendants, so that it can find and kill all of them.
func spawnInit(argv []string) int {
	// The kernel sends the parent death signal of the command when the thread
	// that started it ends.
	runtime.LockOSThread()
	// Without a PID namespace the command shares the user of this process, and
	// must not reach the descriptors it holds.
	protectReportFd()
	lifeline := adoptLifeline()
	if lifeline != nil && ended(lifeline) {
		return 128 + int(syscall.SIGKILL)
	}
	status := supervisorStatusFd()
	inherited := inheritedFds()

	var cmd *exec.Cmd
	if len(argv) == 0 {
		self, err := os.Executable()
		if err != nil {
			return 126
		}
		cmd = exec.Command(self, "--init")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	} else {
		cmd = exec.Command(argv[0], argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{}
		if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
			warnf("dieWithParent: processes the command starts may outlive it: %v", err)
		}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The descriptors from the engine are not close-on-exec here, so the
	// command inherits them under the same numbers.
	if err := cmd.Start(); err != nil {
		return 126 // as `unshare` does for a program it cannot execute
	}
	// They are the command's: the engine waits for some of them to close.
	for _, fd := range inherited {
		_ = unix.Close(fd)
	}

	var broken atomic.Bool
	if lifeline != nil {
		go func() {
			_, _ = lifeline.Read(make([]byte, 1))
			broken.Store(true)
			if len(argv) == 0 {
				// The namespace ends with its PID 1.
				_ = cmd.Process.Kill()
				return
			}
			for ; ; time.Sleep(5 * time.Millisecond) {
				killDescendants()
			}
		}()
	}
	if len(argv) == 0 {
		_ = cmd.Wait()
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			writeStatus(status, fmt.Sprintf("S %d", ws.Signal()))
		}
		return exitCodeOf(cmd.ProcessState)
	}
	code, signal := reap(cmd.Process.Pid, &broken)
	if signal != 0 {
		writeStatus(status, fmt.Sprintf("S %d", signal))
	}
	return code
}

// reap waits for the process pid, reaping the orphans that end meanwhile, and
// returns its exit code, and the signal that ended it or 0. When the run is
// being stopped it waits for all of the descendants.
func reap(pid int, stopping *atomic.Bool) (code, signal int) {
	code = 1
	for {
		var status syscall.WaitStatus
		ended, err := syscall.Wait4(-1, &status, 0, nil)
		switch {
		case err == syscall.EINTR:
		case err != nil:
			return code, signal
		case ended == pid:
			code = status.ExitStatus()
			if status.Signaled() {
				signal = int(status.Signal())
				code = 128 + signal
			}
			if !stopping.Load() {
				return code, signal
			}
		}
	}
}

// killDescendants sends SIGKILL to every descendant of this process. Those it
// misses, such as the children of a thread, become its own when their parents
// die, and the next call finds them.
func killDescendants() {
	self := os.Getpid()
	for pid := range httptrace.PidDescendants(uint32(self)) {
		if int(pid) != self {
			_ = syscall.Kill(int(pid), syscall.SIGKILL)
		}
	}
}

// adoptLifeline returns the read end of the lifeline, or nil without one. The
// command must not inherit it.
func adoptLifeline() *os.File {
	fd, err := strconv.Atoi(os.Getenv(envLifelineFd))
	os.Unsetenv(envLifelineFd)
	if err != nil || fd < 3 {
		return nil
	}
	unix.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "lifeline")
}

// ended reports whether the write end of the lifeline is closed already.
func ended(lifeline *os.File) bool {
	fds := []unix.PollFd{{Fd: int32(lifeline.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n > 0
}

// inheritedFds lists the descriptors above stderr that a program started by
// this process inherits.
func inheritedFds() []int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil
	}
	var fds []int
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || fd <= 2 {
			continue
		}
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			fds = append(fds, fd)
		}
	}
	return fds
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
