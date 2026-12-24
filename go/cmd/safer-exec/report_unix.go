//go:build !windows

package main

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// reportFile adopts the inherited report descriptor and marks it
// close-on-exec, so neither the sandbox launcher nor the workload inherits a
// way to write into it.
func reportFile(fd int) (*os.File, error) {
	f, err := inheritedFile(fd, "report")
	if err != nil {
		return nil, err
	}
	protectReportFd()
	return f, nil
}

// inheritedFile opens descriptor fd and marks it close-on-exec.
func inheritedFile(fd int, name string) (*os.File, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fd %d: %w", fd, err)
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), name), nil
}

// adoptReportFd takes over the report channel an outer engine passed in
// SAFER_EXEC_REPORT_FD (the Linux inner processes: --init, --init-reduced and
// --init-dryrun). The fd is marked close-on-exec, so the sandboxed target
// execs without it, as with the audit pipe. The inner process sends no
// {"report": 1} opener: the outer engine already announced the channel.
func adoptReportFd() {
	v := os.Getenv("SAFER_EXEC_REPORT_FD")
	os.Unsetenv("SAFER_EXEC_REPORT_FD")
	if v == "" || reportOut != nil {
		return
	}
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return
	}
	syscall.CloseOnExec(fd)
	// Same second line of defense as the outer engine: a non-dumpable
	// process hands its /proc entries and its descriptors to root.
	protectReportFd()
	reportOut = os.NewFile(uintptr(fd), "report")
}
