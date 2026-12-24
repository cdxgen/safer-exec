//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// semProbe opens named semaphores the way a GraalVM native image does, and one
// of another name.
const semProbe = `#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static void probe(const char *name) {
	sem_t *s = sem_open(name, O_CREAT, 0600, 0);
	if (s == SEM_FAILED) { printf("%s: %s\n", name, strerror(errno)); return; }
	sem_unlink(name);
	sem_close(s);
	printf("%s: ok\n", name);
}
int main(void) {
	char name[64];
	snprintf(name, sizeof name, "/cSunMiscSignal-%d", getpid());
	probe(name);
	snprintf(name, sizeof name, "/safer-exec-test-%d", getpid());
	probe(name);
	snprintf(name, sizeof name, "/cSunMiscSignal-%dx", getpid());
	probe(name);
	return 0;
}
`

func TestSeatbeltAllowsTheGraalVMSignalSemaphoreOnly(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang is not available")
	}
	dir := resolvePath(t.TempDir())
	source, program := filepath.Join(dir, "probe.c"), filepath.Join(dir, "probe")
	if err := os.WriteFile(source, []byte(semProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(clang, "-o", program, source).CombinedOutput(); err != nil {
		t.Skipf("cannot compile: %v: %s", err, out)
	}

	code, stdout, stderr := runEngine(t, config.ExecConfig{Cmd: program, ReadPaths: []string{dir}})
	if code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 3 || !strings.HasSuffix(lines[0], ": ok") ||
		!strings.HasSuffix(lines[1], "Operation not permitted") ||
		!strings.HasSuffix(lines[2], "Operation not permitted") {
		t.Errorf("semaphores: %q %s", stdout, stderr)
	}
}

func TestLearnProfileAllowsTheGraalVMSignalSemaphore(t *testing.T) {
	if profile := buildLearnProfile(config.ExecConfig{Cmd: "/usr/bin/true"}, "/dev/null"); !strings.Contains(profile, graalVMSignalRule) {
		t.Errorf("no semaphore rule in:\n%s", profile)
	}
}
