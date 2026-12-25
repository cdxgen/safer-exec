package main

// The exit record on Windows. These tests run a command in a container, and are
// skipped where one cannot be made.

import (
	"strconv"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/contract"
)

func TestContract2WindowsExitRecord(t *testing.T) {
	requireMXC(t)
	// The engine under test is built elsewhere than the executor lies.
	t.Setenv(launcherEnvVar, launcherPath)
	r := newContractRun(t)
	cmd := func(script string) map[string]any { return r.config("cmd.exe", "/c", script) }

	report := r.run(cmd("exit 0"))
	if report.Exit == nil || report.Exit.By != contract.ByCommand {
		t.Skipf("no container could be made: %s", messages(report))
	}
	r.wantExit(report, contract.ByCommand, 0, 0, false)
	wantWindowsIsolation(t, report)
	for _, code := range []int{3, 124, 125} {
		r.wantExit(r.run(cmd("exit "+strconv.Itoa(code))), contract.ByCommand, code, 0, false)
	}

	// ping fails in a container without a network.
	c := cmd("for /L %i in (1,0,2) do @rem")
	c["timeoutMs"] = 2000
	r.wantExit(r.run(c), contract.ByCommand, timeoutExitCode, 0, true)

	report = r.run(r.config("safer-exec-no-such-command"))
	r.wantExit(report, contract.ByEngine, contract.EngineFailureCode, 0, false)

	c = cmd("exit 0")
	c["strict"] = true
	c["blockJIT"] = true
	report = r.run(c)
	r.wantExit(report, contract.ByEngine, contract.EngineFailureCode, 0, false)
	if report.Isolation != nil {
		t.Errorf("isolation = %+v", report.Isolation)
	}
}

func wantWindowsIsolation(t *testing.T, report contract.Report) {
	t.Helper()
	i := report.Isolation
	if i == nil || (i.Level == contract.LevelFull) != (len(i.Missing) == 0) {
		t.Errorf("isolation = %+v", i)
	}
}
