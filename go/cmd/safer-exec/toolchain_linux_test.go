//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// What build tools and tests do, and what must stay refused beside it.
func TestToolchainsInTheSandbox(t *testing.T) {
	if landlockABI() < 6 {
		t.Skip("needs Landlock ABI 6, with which all rulesets are in use")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	spawn := python + ` -c "import os; p = os.posix_spawn('/bin/true', ['true'], os.environ, resetids=True); print(os.waitpid(p, 0)[1])"`
	listen := python + ` -c "
import socket
s = socket.create_server(('127.0.0.1', 0))
c = socket.create_connection(s.getsockname())
print('ok')"`
	semaphore := python + ` -c "import multiprocessing as m; m.Lock(); print('ok')"`
	become := python + ` -c "
import os
for change in (os.setuid, os.setgid, lambda i: os.setresuid(-1, i, -1), lambda i: os.setresuid(i, -1, -1), lambda i: os.setresgid(-1, -1, i)):
    try: change(12345); print('changed')
    except PermissionError: pass
print('ok')"`
	for _, c := range []struct {
		name, script, want string
		loopback, onlyFull bool
		allowExec          []string
	}{
		{name: "link between directories", script: "ln a/f b/linked && echo ok", want: "ok"},
		{name: "move between directories", script: "mv a/f b/moved && echo ok", want: "ok"},
		{name: "move with a list of programs", script: "mv a/f b/moved && echo ok", want: "ok", allowExec: []string{"/bin", "/usr/bin"}},
		{name: "spawn with its own ids", script: spawn, want: "0"},
		{name: "take the ids of others", script: become, want: "ok"},
		{name: "listen on loopback", script: listen, want: "ok", loopback: true, onlyFull: true},
		{name: "shared memory", script: semaphore, want: "ok", onlyFull: true},
	} {
		for _, reduced := range []bool{false, true} {
			if reduced && c.onlyFull {
				continue
			}
			t.Run(c.name+map[bool]string{false: "/full", true: "/reduced"}[reduced], func(t *testing.T) {
				if !reduced && isUserNamespaceRestricted() {
					t.Skip("user namespaces unavailable")
				}
				work := t.TempDir()
				for _, dir := range []string{"a", "b"} {
					if err := os.Mkdir(filepath.Join(work, dir), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(filepath.Join(work, "a/f"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
				stdout, stderr := runHelperEngine(t, testEngineRun{Reduced: reduced, Config: config.ExecConfig{
					ReadPaths: baseReadPaths(), WritePaths: []string{work}, SetUpDev: true,
					DisableNetwork: true, AllowLoopback: c.loopback, AllowExec: c.allowExec,
				}}, "cd "+work+" && "+c.script)
				if strings.TrimSpace(stdout) != c.want {
					t.Errorf("got %q, want %q\nstderr: %s", stdout, c.want, stderr)
				}
			})
		}
	}
}

func TestNothingIsLeftInTheTempFolder(t *testing.T) {
	if isUserNamespaceRestricted() {
		t.Skip("user namespaces unavailable")
	}
	t.Setenv("TMPDIR", t.TempDir())
	runHelperEngine(t, testEngineRun{Config: config.ExecConfig{ReadPaths: baseReadPaths(), SetUpDev: true}}, "true")
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "safer-exec-*"))
	if err != nil || len(left) > 0 {
		t.Errorf("left behind: %v %v", left, err)
	}
}

func TestListenPorts(t *testing.T) {
	for _, c := range []struct {
		item  string
		ports []int
		all   bool
	}{
		{"8080", []int{8080}, false},
		{"127.0.0.1:8080", []int{8080}, false},
		{"127.0.0.1", nil, true},
		{"[::1]:80", []int{80}, false},
	} {
		ports, all := getBindPortsAndWildcard([]string{c.item})
		if !slices.Equal(ports, c.ports) || all != c.all {
			t.Errorf("%s: got %v %v", c.item, ports, all)
		}
	}
}
