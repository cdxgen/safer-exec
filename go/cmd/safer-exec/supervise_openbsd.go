//go:build openbsd

package main

// execve replaces the engine with the command, so whatever has to outlive the
// command's start needs a second process: a timeout, dieWithParent, and the
// relaying of the standard streams under disableNetwork. The supervising engine
// applies no restriction to itself. It starts a second engine, which restricts
// itself and becomes the command.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// startParent is the engine's parent at startup.
var startParent = os.Getppid()

// drainGrace is how long output is still relayed after a run was stopped. A
// process that escaped the stop can hold its pipe open for longer.
const drainGrace = 500 * time.Millisecond

// needsSupervisor reports whether a second process has to stay with the
// command.
func needsSupervisor(cfg config.ExecConfig) bool {
	return cfg.TimeoutMs > 0 || cfg.DieWithParent
}

// supervise runs cfg in a second engine process until the command ends, the
// timeout passes, or, with dieWithParent, the engine is asked to end or loses
// its parent. The command shares the user with this process, so neither holds
// against a command that works to escape it.
func supervise(cfg config.ExecConfig) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding the engine to start the command: %w", err)
	}
	inner := cfg
	inner.TimeoutMs, inner.DieWithParent = 0, false
	data, err := json.Marshal(inner)
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "--init")
	cmd.Env = append(os.Environ(), "SAFER_EXEC_CONFIG_PATH=", "SAFER_EXEC_CONFIG="+string(data))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if reportActive() {
		cmd.ExtraFiles = []*os.File{reportOut}
		cmd.Env = append(cmd.Env, "SAFER_EXEC_REPORT_FD=3")
	}

	// A signal that was ignored when the engine started, as under nohup, stays
	// ignored.
	signals := make(chan os.Signal, 8)
	for _, s := range []os.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM} {
		if !signal.Ignored(s) {
			signal.Notify(signals, s)
		}
	}
	defer signal.Stop(signals)
	// When the parent dies, so does the reader of the engine's stdout and
	// stderr. A write there must not end the engine, neither before it stopped
	// the command nor before it exits with the right code.
	pipes := make(chan os.Signal, 1)
	signal.Notify(pipes, syscall.SIGPIPE)

	status, err := newStatusPipe(cmd)
	if err != nil {
		return err
	}
	defer status.close()

	relay, err := newRelay(cmd, cfg)
	if err != nil {
		return fmt.Errorf("relaying the standard streams: %w", err)
	}
	defer relay.close()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting the engine: %w", err)
	}
	drained := relay.start()

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	var orphaned <-chan struct{}
	if cfg.DieWithParent {
		ended := make(chan struct{})
		defer close(ended)
		orphaned = watchParent(ended)
	}
	var expired <-chan time.Time
	if cfg.TimeoutMs > 0 {
		expired = time.After(time.Duration(cfg.TimeoutMs) * time.Millisecond)
	}

	var (
		waitErr  error
		running  = true
		code     int // exit code of a run that the engine ended, or 0
		giveUp   <-chan time.Time
		finished = func() bool { return !running && drained == nil }
	)
	// stop kills the command and everything it started, once.
	stop := func(exitCode int) {
		if code != 0 {
			return
		}
		code = exitCode
		pid := 0
		if running {
			pid = cmd.Process.Pid
		}
		killProcessTree(pid)
		if running {
			_ = cmd.Process.Kill()
		}
		giveUp = time.After(drainGrace)
	}
	// ask ends the engine for a signal. It reports whether the command is left
	// running, which is what happens without dieWithParent.
	ask := func(s syscall.Signal) bool {
		if !cfg.DieWithParent {
			infof("received %v; the command keeps running because dieWithParent is off", s)
			return true
		}
		infof("received %v, stopping the command", s)
		stop(128 + int(s))
		return false
	}
	// finish records for the report how the command ended.
	finish := func() {
		if running {
			engineStopped()
		}
		status.collect()
		if !running && cmd.ProcessState != nil {
			if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				commandSignal(int(ws.Signal()))
			}
		}
	}
	for !finished() {
		select {
		case waitErr = <-exited:
			running = false
			// A terminal sends its signals to the command and the engine
			// alike, so the command can end before the engine's own signal
			// is delivered.
			select {
			case s := <-signals:
				engineStopped()
				if ask(s.(syscall.Signal)) {
					finish()
					return &ExitError{Code: 128 + int(s.(syscall.Signal))}
				}
			case <-time.After(20 * time.Millisecond):
			}
		case <-drained:
			drained = nil
		case s := <-signals:
			engineStopped()
			if ask(s.(syscall.Signal)) {
				finish()
				return &ExitError{Code: 128 + int(s.(syscall.Signal))}
			}
		case <-orphaned:
			orphaned = nil
			engineStopped()
			infof("the engine's parent is gone, stopping the command")
			stop(128 + int(syscall.SIGTERM))
		case <-expired:
			commandTimedOut()
			commandSignal(int(syscall.SIGKILL))
			stop(124)
		case <-giveUp:
			drained = nil
		}
	}
	finish()
	if code != 0 {
		return &ExitError{Code: code}
	}
	var exit *exec.ExitError
	if errors.As(waitErr, &exit) {
		return &ExitError{Code: exitCodeOf(exit.ProcessState)}
	}
	return waitErr
}

// watchParent closes the returned channel when the engine's parent has died,
// unless done is closed first. OpenBSD has no parent death signal.
func watchParent(done <-chan struct{}) <-chan struct{} {
	gone := make(chan struct{})
	go func() {
		for os.Getppid() == startParent {
			select {
			case <-done:
				return
			case <-time.After(250 * time.Millisecond):
			}
		}
		close(gone)
	}()
	return gone
}

// relay copies the standard streams of the command through pipes. A program
// that asks about a socket it holds is killed without "inet" and "unix", which
// disableNetwork withholds, and the streams that a Node.js caller passes are
// sockets.
type relay struct {
	in      *os.File      // writes to the command's stdin, or nil
	out     [][2]*os.File // read end of a pipe and the stream it is copied to
	command []*os.File    // the ends that the command inherits
}

// newRelay replaces the standard streams of cmd that are sockets with pipes,
// when cfg cuts the network.
func newRelay(cmd *exec.Cmd, cfg config.ExecConfig) (*relay, error) {
	r := &relay{}
	if !cfg.DisableNetwork {
		return r, nil
	}
	if isSocket(os.Stdin) {
		read, write, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		cmd.Stdin, r.in = read, write
		r.command = append(r.command, read)
	}
	for _, stream := range []struct {
		file *os.File
		to   *io.Writer
	}{{os.Stdout, &cmd.Stdout}, {os.Stderr, &cmd.Stderr}} {
		if !isSocket(stream.file) {
			continue
		}
		read, write, err := os.Pipe()
		if err != nil {
			r.close()
			return nil, err
		}
		*stream.to = write
		r.command = append(r.command, write)
		r.out = append(r.out, [2]*os.File{read, stream.file})
	}
	return r, nil
}

func isSocket(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeSocket != 0
}

// start begins copying, after the command was started, and returns a channel
// that is closed when all of its output has been passed on.
func (r *relay) start() <-chan struct{} {
	for _, f := range r.command {
		_ = f.Close()
	}
	r.command = nil
	if r.in != nil {
		// The engine does not wait for its own stdin to end.
		go func(in *os.File) {
			_, _ = io.Copy(in, os.Stdin)
			_ = in.Close()
		}(r.in)
	}
	var copies sync.WaitGroup
	for _, stream := range r.out {
		copies.Add(1)
		go func(from, to *os.File) {
			defer copies.Done()
			_, _ = io.Copy(to, from)
			// Once the reader is gone, the command's writes fail as they
			// would on the stream itself.
			_ = from.Close()
		}(stream[0], stream[1])
	}
	done := make(chan struct{})
	go func() {
		copies.Wait()
		close(done)
	}()
	return done
}

// close closes the ends of pipes that were never handed to a copy.
func (r *relay) close() {
	for _, f := range r.command {
		_ = f.Close()
	}
}

// process is one line of the process table.
type process struct{ pid, ppid, pgid int }

// killProcessTree kills the command with PID root, if it is not 0, and the
// processes it started. They are all stopped before any is killed, because a
// process is reparented when its parent dies and can then no longer be traced
// back, and the table is read again until it shows no process that may have
// been forked meanwhile.
func killProcessTree(root int) {
	self := os.Getpid()
	found := make(map[int]bool)
	for range 100 {
		procs, err := processTable()
		if err != nil {
			warnf("cannot list processes, the command's children may still be running: %v", err)
			if root != 0 {
				found[root] = true
			}
			break
		}
		added := commandProcesses(procs, self, root, found)
		if len(added) == 0 {
			break
		}
		for _, pid := range added {
			_ = syscall.Kill(pid, syscall.SIGSTOP)
			found[pid] = true
		}
	}
	for pid := range found {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// processTable reads all processes with ps, which leaves itself out.
func processTable() ([]process, error) {
	ps := exec.Command("/bin/ps", "-axo", "pid=,ppid=,pgid=")
	out, err := ps.Output()
	if err != nil {
		return nil, err
	}
	var procs []process
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		var n [3]int
		for i, field := range fields {
			if n[i], err = strconv.Atoi(field); err != nil {
				return nil, err
			}
		}
		if n[0] != ps.Process.Pid {
			procs = append(procs, process{n[0], n[1], n[2]})
		}
	}
	return procs, nil
}

// commandProcesses returns the processes of the command that are not in found:
// root, while it is a child of the engine, and every descendant of root and of
// found.
//
// A process whose parent has exited belongs to PID 1. When the engine leads its
// process group, as it does under the Node runner, such a process in the group
// can only come from the command, so it counts too. A process that left the
// group and lost its parent is not found.
func commandProcesses(procs []process, self, root int, found map[int]bool) []int {
	leader := false
	for _, p := range procs {
		if p.pid == self {
			leader = p.pgid == self
		}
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
		if p.pid == root && p.ppid == self || leader && p.ppid == 1 && p.pgid == self {
			add(p.pid)
		}
	}
	for grew := true; grew; {
		grew = false
		for _, p := range procs {
			if !member[p.pid] && member[p.ppid] {
				add(p.pid)
				grew = member[p.pid]
			}
		}
	}
	return added
}
