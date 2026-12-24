//go:build linux

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// runHelperEngine runs script with sh in an engine process of its own and
// returns what it printed.
func runHelperEngine(t *testing.T, r testEngineRun, script string) (stdout, stderr string) {
	t.Helper()
	r.Config.Cmd = "sh"
	r.Config.Args = []string{"-c", script}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperEngine$")
	cmd.Env = append(os.Environ(), envTestEngine+"="+string(data))
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	_ = cmd.Run()
	return out.String(), errOut.String()
}

// procProbe says for the command itself, for a program it starts and for PID 1
// what of /proc can be opened. read is a builtin, so /proc/self is the shell.
const procProbe = `
try() { if (exec 3< "$1") 2>/dev/null; then echo "$2 yes"; else echo "$2 no"; fi; }
if read line < /proc/self/maps; then echo "own-maps yes"; else echo "own-maps no"; fi
try /proc/1/environ pid1-environ
try /proc/1/maps pid1-maps
try /proc/1/mem pid1-mem
sleep 1 & try /proc/$!/maps child-maps
try /proc/sys/kernel/hostname sys
if ls /proc >/dev/null 2>&1; then echo "list yes"; else echo "list no"; fi
`

func TestProcOfTheSandbox(t *testing.T) {
	if landlockABI() < 3 {
		t.Skip("the filesystem rules need Landlock ABI 3")
	}
	for _, c := range []struct {
		name            string
		reduced, reaper bool
		want            []string
	}{
		// The command is PID 1, and /proc holds the sandbox's processes only.
		{name: "full", want: []string{"own-maps yes", "pid1-environ yes", "child-maps yes", "sys no", "list yes"}},
		// PID 1 is the engine's reaper, which holds the config.
		{name: "reaper", reaper: true, want: []string{"own-maps yes", "pid1-environ no", "pid1-maps no", "pid1-mem no", "child-maps yes", "sys no", "list yes"}},
		// /proc is the host's: the command's own map and nothing else.
		{name: "reduced", reduced: true, want: []string{"own-maps yes", "pid1-environ no", "pid1-maps no", "pid1-mem no", "child-maps no", "sys no", "list no"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !c.reduced && isUserNamespaceRestricted() {
				t.Skip("user namespaces unavailable")
			}
			stdout, stderr := runHelperEngine(t, testEngineRun{Reduced: c.reduced, Config: config.ExecConfig{
				ReadPaths: baseReadPaths(), UseReaper: c.reaper, SetUpDev: true,
			}}, procProbe)
			for _, line := range c.want {
				if !strings.Contains(stdout, line+"\n") {
					t.Errorf("want %q in:\n%s\nstderr: %s", line, stdout, stderr)
				}
			}
		})
	}
}
