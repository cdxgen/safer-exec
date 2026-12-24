//go:build linux

package main

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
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
		return 126 // the outer engine falls back to reduced isolation
	}
	_ = cmd.Wait()
	return exitCodeOf(cmd.ProcessState)
}
