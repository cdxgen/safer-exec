// Under contract 2 the report says whether the command was started.
// sandbox-exec replaces itself with the command, and ends with a status that
// a command can end with too when it cannot do so. The kernel is therefore
// asked whether the process started another program.

package main

import (
	"errors"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The statuses with which sandbox-exec ends when it cannot load the profile
// (EX_DATAERR) or cannot execute the command (EX_OSERR).
const (
	sandboxExecProfileError = 65
	sandboxExecStartError   = 71
)

// watchExec reports on the returned channel whether the process pid, which
// runs sandbox-exec, executed another program before it ended.
func watchExec(pid int) <-chan bool {
	out := make(chan bool, 1)
	kq, err := unix.Kqueue()
	if err != nil {
		out <- false
		return out
	}
	unix.CloseOnExec(kq)
	change := unix.Kevent_t{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD, Fflags: unix.NOTE_EXEC | unix.NOTE_EXIT}
	if _, err := unix.Kevent(kq, []unix.Kevent_t{change}, nil, nil); err != nil {
		unix.Close(kq)
		out <- false
		return out
	}
	go func() {
		defer unix.Close(kq)
		events := make([]unix.Kevent_t, 1)
		started := false
		for {
			n, err := unix.Kevent(kq, nil, events, nil)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || n == 0 {
				break
			}
			started = started || events[0].Fflags&unix.NOTE_EXEC != 0
			if events[0].Fflags&unix.NOTE_EXIT != 0 {
				break
			}
		}
		out <- started
	}()
	return out
}

// noteCommandEnd records how the supervised command ended. withStatus is set
// for a run whose exit code is that of the command.
func noteCommandEnd(end commandEnd, withStatus bool) {
	if !contract2.enabled() || end.pid == 0 {
		return
	}
	if end.running {
		commandStarted()
		engineStopped()
		return
	}
	var exit *exec.ExitError
	var status syscall.WaitStatus
	if errors.As(end.waitErr, &exit) {
		status, _ = exit.Sys().(syscall.WaitStatus)
	}
	executed := false
	if end.executed != nil {
		select {
		case executed = <-end.executed:
		case <-time.After(time.Second):
		}
	}
	// A start that was not seen counts only when the status does not say that
	// sandbox-exec failed.
	failed := status.Exited() && (status.ExitStatus() == sandboxExecProfileError || status.ExitStatus() == sandboxExecStartError)
	if !executed && failed && end.signal == 0 && !end.timedOut {
		errorf("the command was not started")
		return
	}
	commandStarted()
	switch {
	case end.signal != 0:
		engineStopped()
	case end.timedOut:
		commandTimedOut()
		commandSignal(int(syscall.SIGKILL))
	case withStatus && status.Signaled():
		commandSignal(int(status.Signal()))
	}
}
