//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// requireLimits skips the test where the host offers no cgroup for the limits.
// With SAFER_EXEC_TEST_LIMITS=1 it fails instead.
func requireLimits(t *testing.T, cfg config.ExecConfig) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(cgroupV2Root, "cgroup.controllers")); err != nil {
		t.Skip("cgroup v2 not available")
	}
	cfg.Strict = true
	if err := prepareLimits(cfg); err != nil {
		if os.Getenv("SAFER_EXEC_TEST_LIMITS") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
}

func wantExitCode(t *testing.T, err error, want int) {
	t.Helper()
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != want {
		t.Errorf("run = %v, want exit code %d", err, want)
	}
}

// TestRun_KilledCommandFails checks the exit codes of SIGILL, SIGKILL and
// SIGXFSZ, which the engine once reported as 0.
func TestRun_KilledCommandFails(t *testing.T) {
	for signal, code := range map[string]int{"ILL": 132, "KILL": 137, "XFSZ": 153, "TERM": 143} {
		for name, cfg := range map[string]config.ExecConfig{
			// The command is PID 1 of its namespace here, so it kills a child.
			"child":  {Args: []string{"-c", fmt.Sprintf("sh -c 'kill -%s $$'; exit $?", signal)}},
			"reaper": {Args: []string{"-c", fmt.Sprintf("kill -%s $$", signal)}, UseReaper: true},
		} {
			t.Run(signal+"/"+name, func(t *testing.T) {
				cfg.Cmd, cfg.ReadPaths = "sh", baseReadPaths()
				_, _, err := runSandbox(t, cfg)
				wantExitCode(t, err, code)
			})
		}
	}
}

func TestRun_StrictMemoryLimitKills(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd: "python3", Args: []string{"-c", "a = [bytearray(b'x') * 1000000 for _ in range(300)]\nprint('survived')"},
		MaxMemoryMB: 64, Strict: true, ReadPaths: baseReadPaths(),
	}
	requireLimits(t, cfg)
	stdout, stderr, err := runSandbox(t, cfg)
	if strings.Contains(err.Error(), "user namespaces unavailable") {
		cfg.Strict = false
		stdout, stderr, err = runSandbox(t, cfg)
	}
	wantExitCode(t, err, 137)
	if strings.Contains(stdout, "survived") {
		t.Error("the command was not stopped at its limit")
	}
	if !strings.Contains(stderr, "memory limit of 64 MB reached") {
		t.Errorf("the limit is not reported: %q", stderr)
	}
}

func TestRun_ProcessLimitRefusesForks(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd: "python3", Args: []string{"-c", `
import subprocess
children = []
try:
    for _ in range(40):
        children.append(subprocess.Popen(["sleep", "30"]))
except OSError:
    pass
print("started", len(children))
for child in children:
    child.kill()`},
		MaxProcesses: 10, ReadPaths: baseReadPaths(),
	}
	requireLimits(t, cfg)
	stdout, stderr, _ := runSandbox(t, cfg)
	_, count, _ := strings.Cut(strings.TrimSpace(stdout), "started ")
	if n, err := strconv.Atoi(count); err != nil || n < 1 || n >= 10 {
		t.Errorf("started %q processes, want fewer than 10", stdout)
	}
	if !strings.Contains(stderr, "process limit of 10 reached") {
		t.Errorf("the limit is not reported: %q", stderr)
	}
}

// TestSetupCgroupV2_StrictRefusesMissingLimit uses a parent cgroup that hands
// out no controllers, so that none of the limit files exist.
func TestSetupCgroupV2_StrictRefusesMissingLimit(t *testing.T) {
	requireLimits(t, config.ExecConfig{MaxMemoryMB: 64})
	home, parent := ownCgroupDir(), sandboxCgroupParent()
	bare := filepath.Join(parent, "bare")
	if err := os.Mkdir(bare, 0o755); err != nil {
		t.Fatal(err)
	}
	saved := cgroupParent
	cgroupParent = bare
	leave := func() {
		if err := writeCgroupFile(home, "cgroup.procs", strconv.Itoa(os.Getpid())); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(bare, fmt.Sprintf("safer-exec-%d", os.Getpid()))); err != nil {
			t.Error(err)
		}
	}
	defer func() {
		cgroupParent = saved
		os.Remove(bare)
	}()
	for file, cfg := range map[string]config.ExecConfig{
		"memory.max": {MaxMemoryMB: 64},
		"cpu.max":    {MaxCPUCores: 0.5},
		"pids.max":   {MaxProcesses: 100},
		"io.max":     {MaxWriteBps: 1 << 20},
	} {
		if path, err := setupCgroupV2(cfg); err != nil || path == "" {
			t.Errorf("%s without strict mode: %q, %v", file, path, err)
		}
		leave()
		cfg.Strict = true
		if _, err := setupCgroupV2(cfg); err == nil || !strings.Contains(err.Error(), file) {
			t.Errorf("%s in strict mode: %v, want a refusal", file, err)
		}
		leave()
	}
}

func TestLimitControllers(t *testing.T) {
	if c := limitControllers(config.ExecConfig{MaxMemoryMB: -1, MaxCPUCores: -1, MaxProcesses: -1}); len(c) != 0 {
		t.Errorf("negative limits need %v", c)
	}
	got := strings.Join(limitControllers(config.ExecConfig{MaxMemoryMB: 1, MaxCPUCores: 1, MaxProcesses: 1, MaxReadBps: 1}), " ")
	if got != "cpu memory pids io" {
		t.Errorf("controllers = %q", got)
	}
}

func TestReportLimitEvents(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "memory.events"), []byte("low 0\noom 3\noom_kill 2\noom_group_kill 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := cgroupEvent(dir, "memory.events", "oom_kill"); n != 2 {
		t.Errorf("oom_kill = %d, want 2", n)
	}
	if n := cgroupEvent(dir, "pids.events", "max"); n != 0 {
		t.Errorf("a missing file counts %d events", n)
	}
}
