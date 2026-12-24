//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

const processProbe = `
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int sees(int pid) {
	static char buf[1 << 20];
	int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
	size_t n = sizeof buf;
	return sysctl(mib, 3, buf, &n, 0, 0) == 0;
}

int main(int argc, char **argv) {
	int other = atoi(argv[1]);
	int child = fork();
	if (child == 0) { sleep(20); _exit(0); }
	printf("other-args=%d other-signal=%d child-args=%d child-signal=%d\n",
		sees(other), kill(other, 0) == 0, sees(child), kill(child, SIGKILL) == 0);
	waitpid(child, 0, 0);
	return 0;
}
`

// A command must not read the environment of a process outside the sandbox, nor
// signal it, while both work for the processes that it starts.
func TestRun_OtherProcessesAreOutOfReach(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	source, probe := filepath.Join(dir, "probe.c"), filepath.Join(dir, "probe")
	if err := os.WriteFile(source, []byte(processProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-o", probe, source).CombinedOutput(); err != nil {
		t.Skipf("cc: %v: %s", err, out)
	}
	other := exec.Command("/bin/sleep", "60")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	pid := strconv.Itoa(other.Process.Pid)

	out, err := exec.Command(probe, pid).CombinedOutput()
	if want := "other-args=1 other-signal=1 child-args=1 child-signal=1"; err != nil || !strings.Contains(string(out), want) {
		t.Fatalf("without the sandbox: %q, %v", out, err)
	}
	for _, dryRun := range []bool{false, true} {
		_, stdout, stderr := runEngine(t, config.ExecConfig{
			Cmd: probe, Args: []string{pid}, ReadPaths: []string{dir}, EnableDryRun: dryRun,
		})
		if want := "other-args=0 other-signal=0 child-args=1 child-signal=1"; !strings.Contains(stdout, want) {
			t.Errorf("dry run %v: got %q (stderr %q), want %q", dryRun, stdout, stderr, want)
		}
	}
}

// Without the default temporary folders a run cannot read what other programs
// of the user keep in theirs.
func TestNoDefaultTmpHidesTheTemporaryFoldersOfOthers(t *testing.T) {
	dir := t.TempDir()
	secret, granted := filepath.Join(dir, "secret"), filepath.Join(dir, "granted")
	if err := os.Mkdir(granted, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{secret, filepath.Join(granted, "file")} {
		if err := os.WriteFile(file, []byte("content-of-"+filepath.Base(file)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, stdout, stderr := runEngine(t, config.ExecConfig{
		Cmd: "/bin/cat", Args: []string{secret, filepath.Join(granted, "file")},
		ReadPaths: []string{granted}, NoDefaultTmp: true,
	})
	if strings.Contains(stdout, "content-of-secret") || !strings.Contains(stdout, "content-of-file") {
		t.Errorf("got %q (stderr %q)", stdout, stderr)
	}
}
