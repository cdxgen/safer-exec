//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// signalWatch holds the termination signals sent to the engine, so that it can
// stop the command and remove its temporary files before it exits.
type signalWatch chan os.Signal

// startParent is the engine's parent at startup.
var startParent = os.Getppid()

// watchParent reports the death of the engine's parent as a SIGTERM, until
// done is closed. macOS has no parent death signal.
func (w signalWatch) watchParent(done <-chan struct{}) {
	for os.Getppid() == startParent {
		select {
		case <-done:
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
	select {
	case w <- syscall.SIGTERM:
	case <-done:
	}
}

// watchSignals catches the signals that ask the engine to end. One that was
// ignored when the engine started, as under nohup, stays ignored.
func watchSignals() signalWatch {
	w := make(signalWatch, 8)
	for _, s := range []os.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM} {
		if !signal.Ignored(s) {
			signal.Notify(w, s)
		}
	}
	// When the parent dies, so does the reader of the engine's stdout and
	// stderr. A write there must not end the engine before it has cleaned up.
	signal.Notify(brokenPipes, syscall.SIGPIPE)
	return w
}

// brokenPipes receives SIGPIPE, which nothing reads.
var brokenPipes = make(chan os.Signal, 1)

func (w signalWatch) stop() {
	signal.Stop(w)
	signal.Stop(brokenPipes)
}

// received returns a signal that arrived, waiting at most for the given time,
// or 0.
func (w signalWatch) received(wait time.Duration) syscall.Signal {
	select {
	case s := <-w:
		return s.(syscall.Signal)
	default:
	}
	select {
	case s := <-w:
		return s.(syscall.Signal)
	case <-time.After(wait):
		return 0
	}
}

// commandEnd is how a supervised run of the command ended.
type commandEnd struct {
	pid      int            // PID of the command, 0 if it was not started
	waitErr  error          // result of waiting for the command
	signal   syscall.Signal // signal that asked the engine to end, or 0
	timedOut bool           // the engine's timeout stopped the command
	running  bool           // the command was left running
	// executed says whether sandbox-exec executed the command. It is set under
	// contract 2.
	executed <-chan bool
}

// err returns the result of the run: an ExitError with the engine's exit code
// unless the command succeeded.
func (e commandEnd) err() error {
	var exitErr *exec.ExitError
	switch {
	case e.signal != 0:
		return &ExitError{Code: 128 + int(e.signal)}
	case e.timedOut:
		return &ExitError{Code: 124}
	case errors.As(e.waitErr, &exitErr):
		return &ExitError{Code: exitCodeOf(exitErr.ProcessState)}
	case e.waitErr != nil:
		return fmt.Errorf("running command: %w", e.waitErr)
	}
	return nil
}

// supervise runs cmd until it ends, cfg's timeout passes or the engine is asked
// to end. The timeout stops the command and everything it started. With
// dieWithParent a signal to the engine and the death of its parent do the same,
// and the processes that the command leaves behind are stopped when it ends by
// itself. Without it they are left running, as on Linux. The error is set when
// the command could not be started.
func (w signalWatch) supervise(cmd *exec.Cmd, cfg config.ExecConfig) (commandEnd, error) {
	if s := w.received(0); s != 0 {
		return commandEnd{signal: s}, nil
	}
	if err := cmd.Start(); err != nil {
		return commandEnd{}, fmt.Errorf("running command: %w", err)
	}
	end := commandEnd{pid: cmd.Process.Pid}
	if contract2.enabled() {
		end.executed = watchExec(end.pid)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if cfg.DieWithParent {
		ended := make(chan struct{})
		defer close(ended)
		go w.watchParent(ended)
	}

	var timeout <-chan time.Time
	if cfg.TimeoutMs > 0 {
		timeout = time.After(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	}

	select {
	case end.waitErr = <-done:
		// A terminal sends its signals to the command and the engine alike, so
		// the command can end before the engine's own signal is delivered. A
		// shell may answer the signal with any exit status, so the engine
		// allows for it after every run, for longer after a failed one.
		wait := 20 * time.Millisecond
		if end.waitErr != nil {
			wait = 100 * time.Millisecond
		}
		end.signal = w.received(wait)
		// What the command left behind ends with it, as with the PID namespace
		// on Linux.
		if cfg.DieWithParent {
			killProcessTree(end.pid)
		}
	case s := <-w:
		end.signal = s.(syscall.Signal)
		if !cfg.DieWithParent {
			infof("received %v; the command keeps running because dieWithParent is off", s)
			end.running = true
			return end, nil
		}
		infof("received %v, stopping the command", s)
		killProcessTree(end.pid)
		_ = cmd.Process.Kill()
		end.waitErr = <-done
	case <-timeout:
		end.timedOut = true
		killProcessTree(end.pid)
		_ = cmd.Process.Kill()
		end.waitErr = <-done
	}
	return end, nil
}

// killProcessTree kills the command with PID root and the processes it started.
// They are all stopped before any is killed, because a process is reparented
// when its parent dies and can then no longer be traced back, and the table is
// read again until it shows no process that may have been forked meanwhile.
//
// A process that is being forked is not in the table yet, although its parent is
// already stopped. So an empty result counts only after a pause, and once more
// after the kill, when each parent has gone and its last fork is over.
func killProcessTree(root int) {
	const pause = 5 * time.Millisecond
	self := os.Getpid()
	found := make(map[int]bool)
	// signalNew sends the signal to the processes that were not found before.
	signalNew := func(sig syscall.Signal) (added int, alive bool) {
		procs, err := processTable()
		if err != nil {
			warnf("cannot list processes, the command's children may still be running: %v", err)
			return 0, false
		}
		for _, p := range procs {
			alive = alive || found[int(p.Proc.P_pid)] && p.Proc.P_stat != processZombie
		}
		pids := commandProcesses(procs, self, root, found)
		for _, pid := range pids {
			_ = syscall.Kill(pid, sig)
			found[pid] = true
		}
		return len(pids), alive
	}
	quiet := 0
	for range 100 {
		if added, _ := signalNew(syscall.SIGSTOP); added > 0 {
			quiet = 0
			continue
		}
		if quiet++; len(found) == 0 || quiet == 3 {
			break
		}
		time.Sleep(pause)
	}
	for pid := range found {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	if len(found) == 0 {
		return
	}
	for range 100 {
		if added, alive := signalNew(syscall.SIGKILL); added == 0 && !alive {
			return
		}
		time.Sleep(pause)
	}
}

// processZombie is SZOMB of sys/proc.h: the process has ended, and its parent
// has not asked for its status yet.
const processZombie = 5

// processTable reads all processes. The table can grow between the two calls
// the kernel needs for it, so a failed read is repeated.
func processTable() (procs []unix.KinfoProc, err error) {
	for range 5 {
		if procs, err = unix.SysctlKinfoProcSlice("kern.proc.all"); err == nil {
			break
		}
	}
	return procs, err
}

// commandProcesses returns the processes of the command that are not in found:
// root, while it is a child of the engine, and every descendant of root and of
// found.
//
// A process whose parent has exited belongs to PID 1. When the engine leads its
// process group, as it does under the Node runner, such a process in the group
// that started after the engine can only come from the command, so it counts
// too. A process that left the group with setsid and lost its parent is not
// found.
func commandProcesses(procs []unix.KinfoProc, self, root int, found map[int]bool) []int {
	var engine *unix.KinfoProc
	for i := range procs {
		if int(procs[i].Proc.P_pid) == self {
			engine = &procs[i]
		}
	}
	leader := engine != nil && int(engine.Eproc.Pgid) == self
	startedAfterEngine := func(p unix.KinfoProc) bool {
		a, b := p.Proc.P_starttime, engine.Proc.P_starttime
		return a.Sec > b.Sec || a.Sec == b.Sec && a.Usec >= b.Usec
	}

	member := make(map[int]bool, len(found))
	for pid := range found {
		member[pid] = true
	}
	var added []int
	add := func(pid int) {
		if pid > 1 && pid != self && !member[pid] {
			member[pid] = true
			added = append(added, pid)
		}
	}
	for _, p := range procs {
		pid, ppid := int(p.Proc.P_pid), int(p.Eproc.Ppid)
		if pid == root && ppid == self ||
			leader && ppid == 1 && int(p.Eproc.Pgid) == self && startedAfterEngine(p) {
			add(pid)
		}
	}
	for grew := true; grew; {
		grew = false
		for _, p := range procs {
			if pid := int(p.Proc.P_pid); !member[pid] && member[int(p.Eproc.Ppid)] {
				add(pid)
				grew = member[pid]
			}
		}
	}
	return added
}
