//go:build !windows

package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAdoptReportFd(t *testing.T) {
	if reportActive() {
		t.Skip("report channel open")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// The inner engine finds the channel under the fd the outer engine
	// named in SAFER_EXEC_REPORT_FD; here the write end sits on a fresh
	// descriptor, as an extra file would hand it one.
	defer func(prev *os.File) { reportOut = prev }(reportOut)
	reportOut = nil
	innerFd, err := unix.Dup(int(w.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	os.Setenv("SAFER_EXEC_REPORT_FD", strconv.Itoa(innerFd))
	adoptReportFd()
	if reportOut == nil {
		t.Fatal("adoptReportFd left the channel closed")
	}
	warnf("adopted warning")
	w.Close() // the adopted copy keeps the pipe alive
	reportOut.Close()
	reportOut = nil
	line, err := bufio.NewReader(r).ReadString('\n')
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(line) != `{"message":{"level":"warning","text":"adopted warning"}}` {
		t.Errorf("line = %q", line)
	}
}
