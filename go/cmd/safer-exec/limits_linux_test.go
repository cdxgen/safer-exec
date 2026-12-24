//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	if err != nil && strings.Contains(err.Error(), "user namespaces unavailable") {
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

// TestReportLimitEvents_WhoseLimit checks that the warning names the
// configured limit only when the run's own cgroup was out of memory.
func TestReportLimitEvents_WhoseLimit(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		own   bool
	}{
		"v2 own limit":     {map[string]string{"memory.events": "max 9\noom 1\noom_kill 1\n"}, true},
		"v2 other limit":   {map[string]string{"memory.events": "max 0\noom 0\noom_kill 1\n"}, false},
		"v1 memory limit":  {map[string]string{"memory.oom_control": "oom_kill 1\n", "memory.failcnt": "12\n"}, true},
		"v1 with swap":     {map[string]string{"memory.oom_control": "oom_kill 1\n", "memory.failcnt": "0\n", "memory.memsw.failcnt": "3\n"}, true},
		"v1 other's limit": {map[string]string{"memory.oom_control": "oom_kill 1\n", "memory.failcnt": "0\n"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, content := range c.files {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, stderr, _ := captureOutput(t, func(cfg config.ExecConfig) error {
				reportLimitEvents(cfg, []string{dir})
				return nil
			}, config.ExecConfig{MaxMemoryMB: 64})
			want := "a parent cgroup or the host ran out"
			if c.own {
				want = "memory limit of 64 MB reached"
			}
			if !strings.Contains(stderr, want) {
				t.Errorf("warning = %q, want %q", stderr, want)
			}
		})
	}
}

// TestRun_ParentCgroupOutOfMemory puts the sandbox's cgroup under one with a
// lower limit than the configured one.
func TestRun_ParentCgroupOutOfMemory(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd: "python3", Args: []string{"-c", "a = [bytearray(b'x') * 1000000 for _ in range(300)]"},
		MaxMemoryMB: 1024, ReadPaths: baseReadPaths(),
	}
	requireLimits(t, cfg)
	saved := cgroupParent
	tight := filepath.Join(sandboxCgroupParent(), "tight")
	if err := os.Mkdir(tight, 0o755); err != nil {
		t.Skip(err)
	}
	defer func() {
		cgroupParent = saved
		os.Remove(tight)
	}()
	for file, value := range map[string]string{
		"memory.max": "48000000", "memory.swap.max": "0", "cgroup.subtree_control": "+memory",
	} {
		if err := writeCgroupFile(tight, file, value); err != nil {
			t.Skip(err)
		}
	}
	cgroupParent = tight
	_, stderr, err := runSandbox(t, cfg)
	wantExitCode(t, err, 137)
	if !strings.Contains(stderr, "a parent cgroup or the host ran out") || strings.Contains(stderr, "limit of 1024 MB reached") {
		t.Errorf("warning = %q", stderr)
	}
}

// TestRun_DryRunRemovesCgroup checks that a dry run with limits leaves no
// cgroup behind.
func TestRun_DryRunRemovesCgroup(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cgroupV2Root, "cgroup.controllers")); err != nil {
		t.Skip("cgroup v2 not available")
	}
	cfg := config.ExecConfig{Cmd: "true", MaxMemoryMB: 64, EnableDryRun: true}
	_ = prepareLimits(cfg)
	parent := sandboxCgroupParent()
	probe := filepath.Join(parent, "probe")
	if err := os.Mkdir(probe, 0o755); err != nil {
		t.Skip("no cgroup can be created:", err)
	}
	if err := os.Remove(probe); err != nil {
		t.Fatal(err)
	}
	before, _ := filepath.Glob(filepath.Join(parent, "safer-exec-*"))
	if _, _, err := runSandbox(t, cfg); err != nil {
		t.Fatal(err)
	}
	if after, _ := filepath.Glob(filepath.Join(parent, "safer-exec-*")); len(after) > len(before) {
		t.Errorf("left behind: %v", after)
		for _, dir := range after {
			os.Remove(dir)
		}
	}
}

// TestCheckCgroupGrants covers write grants that reach the cgroup file system,
// which would let the command lift its limits.
func TestCheckCgroupGrants(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/sys/fs", link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		cfg     config.ExecConfig
		refused bool
	}{
		{config.ExecConfig{WritePaths: []string{"/sys/fs/cgroup"}}, true},
		{config.ExecConfig{WritePaths: []string{"/sys/fs/cgroup/memory"}}, true},
		{config.ExecConfig{WritePaths: []string{"/sys"}}, true},
		{config.ExecConfig{WritePaths: []string{"/"}}, true},
		{config.ExecConfig{WritePaths: []string{link}}, true},
		{config.ExecConfig{WorkingDir: "/sys/fs/cgroup"}, true},
		{config.ExecConfig{WritePaths: []string{"/sys/fs/cgroup-other", "/tmp"}, WorkingDir: "/tmp"}, false},
		{config.ExecConfig{ReadPaths: []string{"/sys/fs/cgroup"}, WorkingDir: "/"}, false},
	} {
		if c.cfg.WorkingDir == "" {
			c.cfg.WorkingDir = "/"
		}
		c.cfg.MaxProcesses, c.cfg.Strict = 10, true
		if err := checkCgroupGrants(c.cfg); (err != nil) != c.refused {
			t.Errorf("write %v, dir %s: %v", c.cfg.WritePaths, c.cfg.WorkingDir, err)
		}
		c.cfg.Strict = false
		_, stderr, err := captureOutput(t, checkCgroupGrants, c.cfg)
		if err != nil || strings.Contains(stderr, "can be lifted") != c.refused {
			t.Errorf("write %v without strict: %v, %q", c.cfg.WritePaths, err, stderr)
		}
		c.cfg.MaxProcesses, c.cfg.Strict = 0, true
		if err := checkCgroupGrants(c.cfg); err != nil {
			t.Errorf("without limits: %v", err)
		}
	}
}

// TestRun_StrictRefusesCgroupWriteGrant checks that run applies the check.
func TestRun_StrictRefusesCgroupWriteGrant(t *testing.T) {
	cfg := config.ExecConfig{Cmd: "true", MaxProcesses: 100, ReadPaths: baseReadPaths()}
	requireLimits(t, cfg)
	cfg.Strict, cfg.WritePaths = true, []string{"/sys/fs/cgroup"}
	_, _, err := runSandbox(t, cfg)
	if err == nil || !strings.Contains(err.Error(), "can raise its own limits") {
		t.Errorf("run = %v, want a refusal", err)
	}
}

// TestRun_KeepsOpenFileLimit checks that the command gets the soft limit on
// open files of the caller, not the one the Go runtime raises for itself.
func TestRun_KeepsOpenFileLimit(t *testing.T) {
	var saved syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Max <= 512 {
		t.Skip("the hard limit is too low to see a difference")
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: 512, Max: saved.Max}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &saved) }()
	for _, reduced := range []bool{false, true} {
		for _, reaper := range []bool{false, true} {
			t.Run(fmt.Sprintf("reduced=%v/reaper=%v", reduced, reaper), func(t *testing.T) {
				if reduced {
					userNamespacesRestricted = func() bool { return true }
					defer func() { userNamespacesRestricted = isUserNamespaceRestricted }()
				}
				stdout, _, err := runSandbox(t, config.ExecConfig{
					Cmd: "sh", Args: []string{"-c", "ulimit -Sn"}, UseReaper: reaper, ReadPaths: baseReadPaths(),
				})
				if err != nil || stdout != "512\n" {
					t.Errorf("soft limit %q, %v, want 512", stdout, err)
				}
			})
		}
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
