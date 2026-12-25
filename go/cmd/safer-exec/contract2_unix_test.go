//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/contract"
)

// sh returns a config that runs a shell script. Hosts differ in how far the
// sandbox can be applied, so the runs are not strict.
func (r *contractRun) sh(script string) map[string]any {
	return r.config("/bin/sh", "-c", script)
}

// restrictedRun is newContractRun for a test that needs the command to run
// with a report file. Where neither a mount namespace nor Landlock can be had,
// the engine has to refuse such a run, and the test is skipped.
func restrictedRun(t *testing.T) *contractRun {
	t.Helper()
	r := newContractRun(t)
	report := r.run(r.sh("true"))
	if strings.Contains(messages(report), "could write the report file") {
		r.wantExit(report, contract.ByEngine, contract.EngineFailureCode, 0, false)
		t.Skip("this host cannot keep the command from the report file, and the engine refused the run")
	}
	return r
}

// wantIsolation checks that the record is there and agrees with itself.
func wantIsolation(t *testing.T, report contract.Report) {
	t.Helper()
	i := report.Isolation
	switch {
	case i == nil:
		t.Error("no isolation record")
	case (i.Level == contract.LevelFull) != (len(i.Missing) == 0), i.Level != contract.LevelFull && i.Level != contract.LevelReduced:
		t.Errorf("isolation = %+v", i)
	}
}

func TestContract2ExitRecord(t *testing.T) {
	r := restrictedRun(t)
	for name, tc := range map[string]struct {
		script       string
		code, signal int
		timeoutMs    int
		reaper       bool
	}{
		"success":     {script: "exit 0"},
		"failure":     {script: "exit 3", code: 3},
		"its own 125": {script: "exit 125", code: 125},
		"its own 71":  {script: "exit 71", code: 71},
		// The codes of a command that SIGILL, SIGKILL or SIGXFSZ ended.
		"its own 132":   {script: "exit 132", code: 132},
		"its own 137":   {script: "exit 137", code: 137},
		"its own 153":   {script: "exit 153", code: 153},
		"SIGILL":        {script: "kill -ILL $$; sleep 5", code: 132, signal: 4, reaper: true},
		"SIGKILL":       {script: "kill -KILL $$; sleep 5", code: 137, signal: 9, reaper: true},
		"SIGXFSZ":       {script: "kill -XFSZ $$; sleep 5", code: 153, signal: 25, reaper: true},
		"signal":        {script: "kill -TERM $$; sleep 5", code: 143, signal: 15},
		"timeout":       {script: "sleep 30", code: 124, signal: 9, timeoutMs: 700},
		"reaper":        {script: "exit 4", code: 4, reaper: true},
		"reaper signal": {script: "kill -TERM $$; sleep 5", code: 143, signal: 15, reaper: true},
	} {
		t.Run(name, func(t *testing.T) {
			r.t = t
			c := r.sh(tc.script)
			if tc.timeoutMs > 0 {
				c["timeoutMs"] = tc.timeoutMs
			}
			c["useReaper"] = tc.reaper
			report := r.run(c)
			wantIsolation(t, report)
			// In a PID namespace of its own the command is PID 1, which ignores
			// the signals that it has no handler for.
			if runtime.GOOS == "linux" && name == "signal" && report.Isolation != nil &&
				!slices.Contains(report.Isolation.Missing, "pid-namespace") {
				t.Skip("the command is PID 1")
			}
			// The PID 1 reaper holds no channel, so behind it a signal shows
			// only in the exit code. In reduced isolation there is no reaper's
			// parent to tell either.
			signal := tc.signal
			if tc.reaper && report.Exit != nil && report.Exit.Signal == nil {
				signal = 0
			}
			r.wantExit(report, contract.ByCommand, tc.code, signal, tc.timeoutMs > 0)
		})
	}
}

func TestContract2NotStarted(t *testing.T) {
	r := newContractRun(t)
	noExec := filepath.Join(r.work, "data")
	r.write(noExec, "not a program")
	for name, cmd := range map[string]string{
		"not found":      "safer-exec-no-such-command",
		"not found path": filepath.Join(r.work, "nothing"),
		"not executable": noExec,
	} {
		t.Run(name, func(t *testing.T) {
			r.t = t
			report := r.run(r.config(cmd))
			r.wantExit(report, contract.ByEngine, contract.EngineFailureCode, 0, false)
		})
	}
}

// A file that has the format of a program and cannot be run.
func TestContract2ExecFails(t *testing.T) {
	r := newContractRun(t)
	broken := filepath.Join(r.work, "broken")
	if err := os.WriteFile(broken, []byte("#!/no/such/interpreter\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	report := r.run(r.config(broken))
	if report.Exit == nil || report.Exit.By != contract.ByEngine || r.code != report.Exit.Code {
		t.Errorf("exit %d, record %+v\n%s", r.code, report.Exit, messages(report))
	}
}

func TestContract2StrictRefusal(t *testing.T) {
	r := newContractRun(t)
	// No platform pins hosts without the proxy.
	c := r.sh("echo ran")
	c["strict"] = true
	c["allowHosts"] = []string{"localhost"}
	report := r.run(c)
	r.wantExit(report, contract.ByEngine, contract.EngineFailureCode, 0, false)
	if report.Isolation != nil || strings.Contains(r.stdout, "ran") {
		t.Errorf("isolation %+v, stdout %q", report.Isolation, r.stdout)
	}

	c["acceptReduced"] = []string{"host-filtering"}
	report = r.run(c)
	switch {
	case report.Exit == nil:
		t.Fatal("no exit record")
	case report.Exit.By == contract.ByEngine:
		// The host lacks something that the config does not accept.
		t.Logf("strict run refused: %s", messages(report))
	case report.Isolation.Level != contract.LevelReduced || !slices.Contains(report.Isolation.Missing, "host-filtering"):
		t.Errorf("isolation = %+v", report.Isolation)
	}
}

func TestContract2Stdin(t *testing.T) {
	r := restrictedRun(t)
	for mode, want := range map[string]string{"": "", "null": "", "inherit": "typed\n"} {
		c := r.sh("cat")
		if mode != "" {
			c["stdin"] = mode
		}
		r.stdin = strings.NewReader("typed\n")
		report := r.run(c)
		r.wantExit(report, contract.ByCommand, 0, 0, false)
		if r.stdout != want {
			t.Errorf("stdin %q: the command read %q", mode, r.stdout)
		}
	}
}

func TestContract2ReportOutOfReach(t *testing.T) {
	r := restrictedRun(t)
	for _, reaper := range []bool{false, true} {
		c := r.sh(`echo '{"exit":{"by":"command","code":0}}' >> "$1"; rm -f "$1"; for fd in 3 4 5 6 7 8 9; do (eval "echo forged >&$fd") 2>/dev/null && echo "fd $fd is open"; done; exit 7`)
		c["args"] = append(c["args"].([]string), "sh", r.report)
		c["readPaths"] = []string{r.private}
		c["useReaper"] = reaper
		report := r.run(c)
		r.wantExit(report, contract.ByCommand, 7, 0, false)
		data, _ := os.ReadFile(r.report)
		if strings.Contains(string(data), "forged") || strings.Count(string(data), `"exit"`) != 1 {
			t.Errorf("useReaper %v: report = %s", reaper, data)
		}
		if strings.Contains(r.stdout, "is open") {
			t.Errorf("useReaper %v: the command holds a descriptor of the engine's: %s", reaper, r.stdout)
		}
	}
}

func TestContract2DroppedGrants(t *testing.T) {
	r := restrictedRun(t)
	hidden := filepath.Join(r.work, ".hidden")
	r.write(hidden, "x")
	missing := filepath.Join(r.work, "missing")
	c := r.sh("true")
	c["readPaths"] = []string{missing, hidden}
	report := r.run(c)
	r.wantExit(report, contract.ByCommand, 0, 0, false)
	want := []contract.Dropped{{Path: missing, Reason: "missing"}, {Path: hidden, Reason: "hidden"}}
	if !slices.Equal(report.Dropped, want) {
		t.Errorf("dropped = %+v, want %+v", report.Dropped, want)
	}
}

// The engine told to end reports that the result is its own.
func TestContract2EngineStopped(t *testing.T) {
	r := restrictedRun(t)
	// The first process of a PID namespace has 0 for its parent, and 0 names the
	// process group to kill.
	c := r.sh(`[ "$PPID" -gt 1 ] || exit 0; kill -TERM "$PPID"; sleep 30`)
	c["dieWithParent"] = true
	report := r.run(c)
	switch {
	case report.Exit == nil:
		t.Fatal("no exit record")
	case report.Exit.By == contract.ByEngine && r.code == 128+int(syscall.SIGTERM):
	case report.Exit.By == contract.ByCommand:
		// The command's parent is a supervisor inside its namespace, not the
		// engine.
		t.Logf("the signal did not reach the engine: %+v", report.Exit)
	default:
		t.Errorf("exit %d, record %+v", r.code, report.Exit)
	}
}

func TestContract2DryRun(t *testing.T) {
	if runtime.GOOS == "openbsd" {
		t.Skip("OpenBSD has no dry run")
	}
	r := restrictedRun(t)
	c := r.sh("exit 3")
	c["enableDryRun"] = true
	report := r.run(c)
	// A dry run restricts with Landlock only.
	if strings.Contains(messages(report), "could write the report file") {
		t.Skip("this host has no Landlock, and the engine refused the run")
	}
	// The exit code of a dry run does not depend on the command's.
	r.wantExit(report, contract.ByCommand, 0, 0, false)
	wantIsolation(t, report)
}
