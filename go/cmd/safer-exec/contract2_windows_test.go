package main

// The exit record on Windows. These tests run a command in a container, and are
// skipped where one cannot be made.

import (
	"os"
	"path/filepath"
	"slices"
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

// A more specific path narrows a write grant in a container.
func TestContract2WindowsProtectedPaths(t *testing.T) {
	requireMXC(t)
	t.Setenv(launcherEnvVar, launcherPath)
	r := newContractRun(t)
	project := filepath.Join(r.work, "project")
	git := filepath.Join(project, ".git")
	nested := filepath.Join(project, "sub", ".git")
	for _, dir := range []string{git, nested} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		r.write(filepath.Join(dir, "config"), "content")
	}
	for name, tc := range map[string]struct {
		script, field string
		want          bool
	}{
		"write beside":     {`echo x> "` + project + `\new"`, "readOnlyPaths", true},
		"read":             {`type "` + git + `\config"`, "readOnlyPaths", true},
		"write":            {`echo x> "` + git + `\config"`, "readOnlyPaths", false},
		"create":           {`echo x> "` + git + `\new"`, "readOnlyPaths", false},
		"move":             {`ren "` + git + `" other`, "readOnlyPaths", false},
		"replaced":         {`ren "` + project + `\sub" moved & mkdir "` + nested + `" & echo x> "` + nested + `\config"`, "readOnlyPaths", false},
		"denied and moved": {`ren "` + project + `\sub" moved & type "` + project + `\moved\.git\config"`, "deniedPaths", false},
		"denied":           {`type "` + git + `\config"`, "deniedPaths", false},
	} {
		t.Run(name, func(t *testing.T) {
			r.t = t
			script := filepath.Join(r.work, "run.cmd")
			r.write(script, "@"+tc.script+" || exit /b 1\r\n@exit /b 0\r\n")
			c := r.config(script)
			c["writePaths"] = []string{project}
			c["allowHiddenBelow"] = []string{project}
			c[tc.field] = []string{git, nested}
			report := r.run(c)
			if report.Exit == nil || report.Exit.By != contract.ByCommand {
				t.Skipf("no container could be made: %s", messages(report))
			}
			// The folder above a path that lies deeper can be moved.
			if missing := slices.Contains(report.Isolation.Missing, map[string]string{"readOnlyPaths": "read-only-paths", "deniedPaths": "denied-paths"}[tc.field]); !missing {
				t.Errorf("missing = %v", report.Isolation.Missing)
			} else if name == "replaced" || name == "denied and moved" {
				return
			}
			if ok := report.Exit.Code == 0; ok != tc.want {
				t.Errorf("succeeded: %v, want %v\n%s%s%s", ok, tc.want, r.stdout, r.stderr, messages(report))
			}
		})
	}
}
