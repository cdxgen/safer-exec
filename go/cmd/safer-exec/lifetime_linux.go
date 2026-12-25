//go:build linux

// The lifetime of a run that dies with its parent.
//
// The engine holds the write end of a pipe, the lifeline, and the supervisor
// of each command (--spawn-init) the read end. The pipe ends when the engine
// closes it or dies, and the supervisor then kills the command. The parent
// death signal cannot do this alone: `unshare -U` changes credentials, which
// clears it.

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// timeoutExitCode is the engine's exit code of a run that it stopped at the
// timeout, as on macOS.
const timeoutExitCode = 124

// envLifelineFd names the descriptor on which a supervisor reads the lifeline.
const envLifelineFd = "SAFER_EXEC_LIFELINE_FD"

// startParent is the engine's parent at startup.
var startParent = os.Getppid()

// lifetime stops a run when a signal asks the engine to end. A nil lifetime,
// that of a run without dieWithParent, does nothing.
type lifetime struct {
	r, w    *os.File
	signal  atomic.Int32
	signals chan os.Signal
	pipes   chan os.Signal
	done    chan struct{}
	// timer stops a run of contract 2 at its timeout, and expired is set when
	// it did.
	timer   *time.Timer
	expired atomic.Bool
}

// newLifetime has SIGTERM, SIGINT and SIGHUP stop the run instead of ending
// the engine, and has the kernel send SIGUSR1 when the engine's parent
// dies, which counts as SIGTERM.
//
// Under contract 2 it also stops a run at cfg's timeout, with or without
// dieWithParent.
func newLifetime(cfg config.ExecConfig) (*lifetime, error) {
	timeout := contract2.enabled() && cfg.TimeoutMs > 0
	if !cfg.DieWithParent && !timeout {
		return nil, nil
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("creating lifeline pipe: %w", err)
	}
	l := &lifetime{
		r: r, w: w,
		signals: make(chan os.Signal, 4),
		pipes:   make(chan os.Signal, 1),
		done:    make(chan struct{}),
	}
	if timeout {
		l.timer = time.AfterFunc(time.Duration(cfg.TimeoutMs)*time.Millisecond, l.expire)
	}
	if !cfg.DieWithParent {
		l.signals = nil
		close(l.done)
		return l, nil
	}
	// A caller that ignores SIGINT or SIGHUP, as nohup does, keeps doing so.
	signal.Notify(l.signals, syscall.SIGTERM, syscall.SIGUSR1)
	for _, s := range []os.Signal{syscall.SIGINT, syscall.SIGHUP} {
		if !signal.Ignored(s) {
			signal.Notify(l.signals, s)
		}
	}
	// With the parent gone, so is the reader of the engine's stdout and
	// stderr. A write there must not end the engine before it has cleaned up.
	signal.Notify(l.pipes, syscall.SIGPIPE)
	go func() {
		defer close(l.done)
		for s := range l.signals {
			// The kernel also sends the parent death signal when only the
			// thread that started the engine ends. It sends it again when
			// the process does.
			if s == syscall.SIGUSR1 {
				if os.Getppid() == startParent {
					continue
				}
				s = syscall.SIGTERM
			}
			l.stop(s.(syscall.Signal))
		}
	}()
	// The kernel keeps the request with the thread that made it.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGUSR1), 0, 0, 0); err != nil {
		warnf("PR_SET_PDEATHSIG: %v", err)
	}
	if os.Getppid() != startParent {
		l.stop(syscall.SIGTERM) // the parent died before the request above
	}
	return l, nil
}

// expire stops the run because its time is up.
func (l *lifetime) expire() {
	if l.signal.CompareAndSwap(0, int32(syscall.SIGKILL)) {
		l.expired.Store(true)
		l.w.Close()
	}
}

// disarm keeps the timeout from stopping a run that has ended.
func (l *lifetime) disarm() {
	if l != nil && l.timer != nil {
		l.timer.Stop()
	}
}

// note records for the report why the run was stopped.
func (l *lifetime) note() {
	if l.expired.Load() {
		commandTimedOut()
		commandSignal(int(syscall.SIGKILL))
		return
	}
	engineStopped()
}

// stop ends the lifeline, once.
func (l *lifetime) stop(s syscall.Signal) {
	if l.signal.CompareAndSwap(0, int32(s)) {
		l.w.Close()
	}
}

// stopped returns the signal that stopped the run, or 0.
func (l *lifetime) stopped() syscall.Signal {
	if l == nil {
		return 0
	}
	return syscall.Signal(l.signal.Load())
}

// err returns the result of a stopped run: 128 plus the signal, else nil.
func (l *lifetime) err() error {
	if l != nil && l.expired.Load() {
		return &ExitError{Code: timeoutExitCode}
	}
	if s := l.stopped(); s != 0 {
		return &ExitError{Code: 128 + int(s)}
	}
	return nil
}

// attach passes the read end to the supervisor that cmd starts.
func (l *lifetime) attach(cmd *exec.Cmd) {
	if l == nil {
		return
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, l.r)
	cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%d", envLifelineFd, 2+len(cmd.ExtraFiles)))
}

// supervise makes cmd run under a supervisor, which kills it and everything it
// started when the lifeline ends.
func (l *lifetime) supervise(cmd *exec.Cmd) {
	if l == nil || cmd.Err != nil {
		return
	}
	self, err := engineExecutable()
	if err != nil {
		warnf("dieWithParent: %v", err)
		return
	}
	cmd.Args = append([]string{self, spawnInitArg, cmd.Path}, cmd.Args[1:]...)
	cmd.Path = self
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	l.attach(cmd)
}

func (l *lifetime) close() {
	if l == nil {
		return
	}
	l.disarm()
	if l.signals == nil {
		l.w.Close()
		l.r.Close()
		return
	}
	_ = unix.Prctl(unix.PR_SET_PDEATHSIG, 0, 0, 0, 0)
	runtime.UnlockOSThread()
	signal.Stop(l.signals)
	signal.Stop(l.pipes)
	close(l.signals)
	<-l.done
	l.w.Close()
	l.r.Close()
}

// hasTerminal reports whether the engine has a controlling terminal.
func hasTerminal() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	tty.Close()
	return true
}

// noteSignalExit says which signal an exit code above 128 stands for. The
// supervisor passes a signal on as that code, so the code alone does not tell
// it from a command that exited with it.
func noteSignalExit(code int) {
	if code <= 128 || code > 128+64 {
		return
	}
	s := syscall.Signal(code - 128)
	name := unix.SignalName(s)
	if name == "" {
		name = "a real-time signal"
	}
	infof("the command ended with exit code %d: either signal %d (%s) ended it, or it exited with that code itself", code, int(s), name)
}
