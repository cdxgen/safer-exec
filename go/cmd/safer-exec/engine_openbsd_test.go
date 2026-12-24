//go:build openbsd

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// runEngine runs cfg in a process of its own: unveil and pledge cannot be undone,
// and the engine replaces its process with the command.
func runEngine(t *testing.T, cfg config.ExecConfig) (string, error) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "--init")
	cmd.Env = append(os.Environ(), "SAFER_EXEC_CONFIG="+string(data))
	out, err := cmd.CombinedOutput()
	t.Logf("%s %q: %v\n%s", cfg.Cmd, cfg.Args, err, out)
	return string(out), err
}

// homeDir returns a new directory outside /tmp, which every run can write to.
func homeDir(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	dir, err := os.MkdirTemp(home, "safer-exec-test-*")
	if err != nil {
		t.Skipf("cannot write to the home directory: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// shell returns the configuration of a run of script.
func shell(script string) config.ExecConfig {
	return config.ExecConfig{
		Cmd:       "/bin/sh",
		Args:      []string{"-c", script},
		ReadPaths: []string{"/usr", "/bin"},
		Env:       map[string]string{"PATH": "/usr/bin:/bin"},
	}
}

func TestRun_OpenBSD_Basic(t *testing.T) {
	out, err := runEngine(t, shell("echo hello-openbsd"))
	if err != nil || out != "hello-openbsd\n" {
		t.Errorf("output %q, error %v", out, err)
	}
}

// TestRun_OpenBSD_Files checks that the command, and not only the engine, is
// held to the path grants.
func TestRun_OpenBSD_Files(t *testing.T) {
	dir := homeDir(t)
	in := func(p string) string { return filepath.Join(dir, p) }
	for _, d := range []string{"read", "write", "hidden"} {
		if err := os.Mkdir(in(d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(in(d+"/file"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"cat " + in("read/file"), true},
		{"echo y > " + in("read/file"), false},
		{"cat " + in("write/file"), true},
		{"echo y > " + in("write/new"), true},
		{"cat " + in("hidden/file"), false},
		{"echo y > " + in("hidden/new"), false},
	} {
		cfg := shell(tc.script)
		cfg.ReadPaths = append(cfg.ReadPaths, in("read"), in("write"))
		cfg.WritePaths = []string{in("write")}
		if _, err := runEngine(t, cfg); (err == nil) != tc.want {
			t.Errorf("%s: allowed %v, want %v", tc.script, err == nil, tc.want)
		}
	}
}

// TestRun_OpenBSD_SystemPaths checks that every system path is there for the
// command, and not only the first one.
func TestRun_OpenBSD_SystemPaths(t *testing.T) {
	scripts := []string{"echo x > /tmp/safer-exec-$$ && rm /tmp/safer-exec-$$", "test -r /usr/libexec/ld.so"}
	for _, path := range systemReadPaths {
		if _, err := os.Stat(path); err == nil {
			scripts = append(scripts, "test -r "+path)
		}
	}
	for _, script := range scripts {
		cfg := shell(script)
		cfg.ReadPaths = []string{"/bin"}
		if _, err := runEngine(t, cfg); err != nil {
			t.Errorf("%s: %v", script, err)
		}
	}
}

// TestRun_OpenBSD_NetworkDisabled checks that pledge holds for the command.
func TestRun_OpenBSD_NetworkDisabled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	cfg := shell("perl -MIO::Socket::INET -e 'exit !IO::Socket::INET->new(q(127.0.0.1:" + port + "))'")
	if _, err := runEngine(t, cfg); err != nil {
		t.Errorf("no connection with the network enabled: %v", err)
	}
	cfg.DisableNetwork = true
	if _, err := runEngine(t, cfg); err == nil {
		t.Error("connected with the network disabled")
	}
}

// TestRunDiagnostics_OpenBSD checks that only what the engine does is reported.
func TestRunDiagnostics_OpenBSD(t *testing.T) {
	result := runDiagnostics()
	if result.Platform != "openbsd" || result.Arch == "" || result.Kernel == "" || result.Release != "OpenBSD "+result.Kernel {
		t.Errorf("platform %q, arch %q, kernel %q, release %q", result.Platform, result.Arch, result.Kernel, result.Release)
	}
	for _, name := range []string{"unveil", "pledge", "rlimit_data", "rlimit_nproc"} {
		capability, ok := result.Capabilities[name]
		want := name != "rlimit_nproc" || os.Getuid() != 0
		if !ok || capability.Available != want || capability.Detail == "" {
			t.Errorf("capability %s: %+v", name, capability)
		}
	}
	supported := map[string]bool{
		"network_isolation": true, "file_read_restriction": true, "file_write_restriction": true,
		"memory_limit": true, "process_limit": os.Getuid() != 0, "fork_control": true, "strict_mode": true,
	}
	for name, enabled := range result.Features {
		if enabled != supported[name] {
			t.Errorf("feature %s = %v, want %v", name, enabled, supported[name])
		}
	}
	for name := range supported {
		if _, ok := result.Features[name]; !ok {
			t.Errorf("missing feature: %s", name)
		}
	}
}

func TestRun_OpenBSD_EnvironmentIsolation(t *testing.T) {
	t.Setenv("SAFER_EXEC_OB_HOST", "host")
	cfg := shell("echo $SAFER_EXEC_OB_TEST:$SAFER_EXEC_OB_HOST")
	cfg.Env["SAFER_EXEC_OB_TEST"] = "isolated"
	if out, err := runEngine(t, cfg); err != nil || out != "isolated:\n" {
		t.Errorf("output %q, error %v", out, err)
	}
}

func TestRun_OpenBSD_WorkingDir(t *testing.T) {
	cfg := shell("pwd")
	cfg.WorkingDir = "/tmp"
	if out, err := runEngine(t, cfg); err != nil || out != "/tmp\n" {
		t.Errorf("output %q, error %v", out, err)
	}
}

// TestRun_OpenBSD_MissingPath checks that a grant that cannot be unveiled does
// not stop the run.
func TestRun_OpenBSD_MissingPath(t *testing.T) {
	cfg := shell("echo ok")
	cfg.ReadPaths = append(cfg.ReadPaths, "/nonexistent/path/xyz")
	if out, err := runEngine(t, cfg); err != nil || !strings.Contains(out, "unveil(/nonexistent/path/xyz, rx)") || !strings.HasSuffix(out, "ok\n") {
		t.Errorf("output %q, error %v", out, err)
	}
}

// exitStatus returns the exit code that err, from runEngine, stands for.
func exitStatus(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return exitCodeOf(exit.ProcessState)
}

// bothWays runs check once with the command replacing the engine and once with
// the engine waiting for it, as it does when there is a timeout.
func bothWays(t *testing.T, check func(t *testing.T, timeoutMs int)) {
	t.Helper()
	t.Run("exec", func(t *testing.T) { check(t, 0) })
	t.Run("supervised", func(t *testing.T) { check(t, 60000) })
}

func TestRun_OpenBSD_BlockFork(t *testing.T) {
	bothWays(t, func(t *testing.T, timeoutMs int) {
		cfg := shell("/bin/echo forked; echo after")
		cfg.TimeoutMs = timeoutMs
		if out, err := runEngine(t, cfg); err != nil || out != "forked\nafter\n" {
			t.Fatalf("without blockFork: %q, %v", out, err)
		}
		cfg.BlockFork = true
		if out, err := runEngine(t, cfg); err == nil || strings.Contains(out, "forked") || strings.Contains(out, "after\n") {
			t.Errorf("with blockFork: %q, %v", out, err)
		}
		// Replacing the program is not forking.
		cfg.Args = []string{"-c", "exec /bin/echo replaced"}
		if out, err := runEngine(t, cfg); err != nil || out != "replaced\n" {
			t.Errorf("exec with blockFork: %q, %v", out, err)
		}
	})
}

func TestRun_OpenBSD_BlockExecAll(t *testing.T) {
	bothWays(t, func(t *testing.T, timeoutMs int) {
		cfg := shell("/bin/echo started; echo builtin")
		cfg.TimeoutMs = timeoutMs
		cfg.BlockExec = []string{"*"}
		cfg.Strict = true
		// The forked shell is aborted when it starts the program, and the
		// first shell carries on.
		if out, err := runEngine(t, cfg); strings.Contains(out, "started\n") || !strings.Contains(out, "builtin\n") {
			t.Errorf("%q, %v", out, err)
		}
		cfg.Args = []string{"-c", "exec /bin/echo replaced"}
		if out, err := runEngine(t, cfg); err == nil || strings.Contains(out, "replaced\n") {
			t.Errorf("exec: %q, %v", out, err)
		}
	})
}

// TestRun_OpenBSD_Refused checks what a program that handles errors sees, and
// that it cannot get a withheld promise back.
func TestRun_OpenBSD_Refused(t *testing.T) {
	const fork = `if (!defined(my $p = fork())) { print "refused\n" } elsif ($p) { waitpid $p, 0; print "forked\n" }`
	const execute = `exec "/bin/echo", "started"; print "refused\n"`
	for name, tc := range map[string]struct {
		set    func(*config.ExecConfig)
		script string
	}{
		"blockFork": {func(c *config.ExecConfig) { c.BlockFork = true }, fork},
		"blockExec": {func(c *config.ExecConfig) { c.BlockExec = []string{"*"} }, execute},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := shell("")
			cfg.Cmd, cfg.Args = "/usr/bin/perl", []string{"-e", tc.script}
			tc.set(&cfg)
			if out, err := runEngine(t, cfg); err != nil || out != "refused\n" {
				t.Errorf("%q, %v", out, err)
			}
			// The program asks for the promise itself.
			cfg.Args = []string{"-MOpenBSD::Pledge", "-e", "pledge(qw(rpath proc exec)); " + tc.script}
			out, err := runEngine(t, cfg)
			if strings.Contains(out, "forked\n") || strings.Contains(out, "started\n") {
				t.Errorf("after pledge: %q, %v", out, err)
			}
		})
	}
}

func TestRun_OpenBSD_BlockExecNames(t *testing.T) {
	cfg := shell("/bin/echo started")
	cfg.BlockExec = []string{"/bin/echo"}
	out, err := runEngine(t, cfg)
	if err != nil || !strings.Contains(out, "not enforced on OpenBSD: blockExec for /bin/echo") || !strings.HasSuffix(out, "started\n") {
		t.Errorf("warning: %q, %v", out, err)
	}
	cfg.Strict = true
	out, err = runEngine(t, cfg)
	if err == nil || !strings.Contains(out, "strict mode: not enforceable on OpenBSD: blockExec for /bin/echo") || strings.Contains(out, "started\n") {
		t.Errorf("strict: %q, %v", out, err)
	}

	// The wrapper adds these to every run.
	own := []string{"/usr/local/bin/safer-exec-rt", "/opt/x/safer-exec-rt-openbsd-arm64", "/usr/local/bin/safer-exec", "safer-exec", "safer-exec-rt"}
	for _, all := range []bool{false, true} {
		cfg := shell("echo ran")
		cfg.Strict = true
		cfg.BlockExec = own
		if all {
			cfg.BlockExec = append(slices.Clone(own), "*", "/bin/echo")
		}
		if out, err := runEngine(t, cfg); err != nil || out != "ran\n" {
			t.Errorf("the wrapper's entries, with \"*\" %v: %q, %v", all, out, err)
		}
	}
}

func TestRun_OpenBSD_MaxMemory(t *testing.T) {
	bothWays(t, func(t *testing.T, timeoutMs int) {
		cfg := shell(`perl -e '$x = "a" x (300 * 1024 * 1024); print "allocated\n"'`)
		cfg.TimeoutMs = timeoutMs
		if out, err := runEngine(t, cfg); err != nil || out != "allocated\n" {
			t.Fatalf("without a limit: %q, %v", out, err)
		}
		cfg.MaxMemoryMB = 128
		cfg.Strict = true
		if out, err := runEngine(t, cfg); err == nil || strings.Contains(out, "allocated\n") {
			t.Errorf("with a limit: %q, %v", out, err)
		}
		// A limit below the engine's own use does not stop the engine from
		// starting the command, and a limit above the user's own is lowered
		// to that one.
		for limit, want := range map[int]string{8: "8192\n", 1 << 30: ""} {
			cfg.Args = []string{"-c", "ulimit -d"}
			cfg.MaxMemoryMB = limit
			if out, err := runEngine(t, cfg); err != nil || want != "" && out != want {
				t.Errorf("maxMemory %d: %q, %v", limit, out, err)
			}
		}
	})
}

func TestRun_OpenBSD_MaxProcesses(t *testing.T) {
	// perl reports a failed fork, where sh retries it for a minute.
	const script = `for (1..60) { my $p = fork(); last unless defined $p; if (!$p) { sleep 60; exit } push @c, $p } kill 9, @c; waitpid $_, 0 for @c; print scalar(@c), "\n"`
	bothWays(t, func(t *testing.T, timeoutMs int) {
		cfg := shell("")
		cfg.Cmd, cfg.Args = "/usr/bin/perl", []string{"-e", script}
		cfg.TimeoutMs = timeoutMs
		if out, err := runEngine(t, cfg); err != nil || out != "60\n" {
			t.Fatalf("without a limit: %q, %v", out, err)
		}
		cfg.MaxProcesses = 5
		if os.Getuid() == 0 {
			out, err := runEngine(t, cfg)
			if err != nil || !strings.Contains(out, "not enforced on OpenBSD: maxProcesses") || !strings.HasSuffix(out, "\n60\n") {
				t.Errorf("root: %q, %v", out, err)
			}
			cfg.Strict = true
			if out, err := runEngine(t, cfg); err == nil || strings.HasSuffix(out, "60\n") {
				t.Errorf("root, strict: %q, %v", out, err)
			}
			return
		}
		cfg.Strict = true
		out, err := runEngine(t, cfg)
		// The limit leaves room for maxProcesses and 10 more; other processes
		// of the user that end during the run add to that.
		if n, convErr := strconv.Atoi(strings.TrimSpace(out)); err != nil || convErr != nil || n < 1 || n > 30 {
			t.Errorf("with a limit: %q, %v", out, err)
		}
	})
}

func TestRun_OpenBSD_ExitCode(t *testing.T) {
	bothWays(t, func(t *testing.T, timeoutMs int) {
		for script, want := range map[string]int{"exit 0": 0, "exit 7": 7, "kill -TERM $$": 143} {
			cfg := shell(script)
			cfg.TimeoutMs = timeoutMs
			_, err := runEngine(t, cfg)
			if got := exitStatus(t, err); got != want {
				t.Errorf("%s: exit code %d, want %d", script, got, want)
			}
		}
	})
}

func TestRun_OpenBSD_CommandInPath(t *testing.T) {
	dir := homeDir(t)
	if err := os.WriteFile(filepath.Join(dir, "planted-command"), []byte("#!/bin/sh\necho planted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bothWays(t, func(t *testing.T, timeoutMs int) {
		cfg := config.ExecConfig{Cmd: "echo", Args: []string{"found"}, ReadPaths: []string{"/bin"}, TimeoutMs: timeoutMs}
		if out, err := runEngine(t, cfg); err != nil || out != "found\n" {
			t.Errorf("%q, %v", out, err)
		}
		// A name that PATH does not hold is not looked for in the working
		// directory.
		cfg = config.ExecConfig{Cmd: "planted-command", WorkingDir: dir, ReadPaths: []string{"/bin", dir}, TimeoutMs: timeoutMs}
		out, err := runEngine(t, cfg)
		if err == nil || strings.Contains(out, "planted\n") || !strings.Contains(out, "finding the command") {
			t.Errorf("planted: %q, %v", out, err)
		}
		// A command in PATH that is not granted does not start.
		cfg = config.ExecConfig{Cmd: "echo", Args: []string{"hidden"}, TimeoutMs: timeoutMs}
		out, err = runEngine(t, cfg)
		if err == nil || !strings.Contains(out, "starting /bin/echo") {
			t.Errorf("not granted: %q, %v", out, err)
		}
	})
}

func TestRun_OpenBSD_WorkingDirectory(t *testing.T) {
	dir := homeDir(t)
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bothWays(t, func(t *testing.T, timeoutMs int) {
		cfg := shell("cat file")
		cfg.TimeoutMs = timeoutMs
		cfg.WorkingDir = dir
		if out, err := runEngine(t, cfg); err == nil || strings.Contains(out, "content\n") {
			t.Errorf("the working directory must not be a grant: %q, %v", out, err)
		}
		cfg.ReadPaths = append(cfg.ReadPaths, dir)
		if out, err := runEngine(t, cfg); err != nil || out != "content\n" {
			t.Errorf("granted: %q, %v", out, err)
		}
		cfg.WorkingDir = filepath.Join(dir, "missing")
		if out, err := runEngine(t, cfg); err == nil || !strings.Contains(out, "working directory") {
			t.Errorf("a missing directory: %q, %v", out, err)
		}
	})
}

func TestRun_OpenBSD_Timeout(t *testing.T) {
	dir := homeDir(t)
	pidFile := filepath.Join(dir, "pid")
	cfg := shell("echo started; sleep 30 & echo $! > " + pidFile + "; wait")
	cfg.WritePaths = []string{dir}
	cfg.TimeoutMs = 1500
	start := time.Now()
	out, err := runEngine(t, cfg)
	if got := exitStatus(t, err); got != 124 || !strings.Contains(out, "started\n") || time.Since(start) > 15*time.Second {
		t.Errorf("exit code %d after %v: %q", got, time.Since(start), out)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if pidAlive(pid) {
		t.Errorf("the command's child %d outlived the timeout", pid)
	}
}

// TestRun_OpenBSD_Signal checks that a signal that ends the engine reaches the
// command.
func TestRun_OpenBSD_Signal(t *testing.T) {
	cfg := shell("trap 'echo terminated; exit 3' TERM; echo ready; while :; do sleep 1; done")
	cfg.TimeoutMs = 60000
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "--init")
	cmd.Env = append(os.Environ(), "SAFER_EXEC_CONFIG="+string(data))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(stdout)
	if line, err := lines.ReadString('\n'); line != "ready\n" {
		t.Fatalf("%q, %v", line, err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if line, err := lines.ReadString('\n'); line != "terminated\n" {
		t.Errorf("%q, %v", line, err)
	}
	if got := exitStatus(t, cmd.Wait()); got != 3 {
		t.Errorf("exit code %d, want 3", got)
	}
}

// TestRun_OpenBSD_Report checks that the engine's messages still travel over
// the report channel with a timeout, and that the command cannot write to it.
func TestRun_OpenBSD_Report(t *testing.T) {
	bothWays(t, func(t *testing.T, timeoutMs int) {
		cfg := shell("echo forged >&3; echo ran")
		cfg.TimeoutMs = timeoutMs
		cfg.EnableAudit = true
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		cmd := exec.Command(os.Args[0], "--init")
		cmd.Env = append(os.Environ(), "SAFER_EXEC_CONFIG="+string(data), "SAFER_EXEC_REPORT_FD=3")
		cmd.ExtraFiles = []*os.File{w}
		out, _ := cmd.CombinedOutput()
		w.Close()
		report, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(report), "not enforced on OpenBSD: audit") || strings.Contains(string(report), "forged") {
			t.Errorf("report %q", report)
		}
		if strings.Contains(string(out), "not enforced") || !strings.Contains(string(out), "ran\n") {
			t.Errorf("output %q", out)
		}
	})
}

// TestRun_OpenBSD_NotRun checks the modes that ask for the command not to run.
func TestRun_OpenBSD_NotRun(t *testing.T) {
	dir := homeDir(t)
	for name, set := range map[string]func(*config.ExecConfig){
		"enableDryRun":    func(c *config.ExecConfig) { c.EnableDryRun = true },
		"dumpProfile":     func(c *config.ExecConfig) { c.DumpProfile = true },
		"validateProfile": func(c *config.ExecConfig) { c.ValidateProfile = true },
	} {
		bothWays(t, func(t *testing.T, timeoutMs int) {
			marker := filepath.Join(dir, name)
			cfg := shell("echo x > " + marker)
			cfg.WritePaths = []string{dir}
			cfg.TimeoutMs = timeoutMs
			set(&cfg)
			out, err := runEngine(t, cfg)
			if err == nil || !strings.Contains(out, "the command was not run") {
				t.Errorf("%s: %q, %v", name, out, err)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Errorf("%s: the command ran", name)
			}
		})
	}
}

// TestRun_OpenBSD_Unenforced checks that each protection the engine cannot give
// is named, and stops a strict run before the command starts.
func TestRun_OpenBSD_Unenforced(t *testing.T) {
	home := homeDir(t)
	t.Setenv("HOME", home)
	writable := func(c *config.ExecConfig) { c.WritePaths = []string{home} }
	for want, set := range map[string]func(*config.ExecConfig){
		"allowHosts":            func(c *config.ExecConfig) { c.AllowHosts = []string{"example.com"} },
		"allowHosts/allowIPs":   func(c *config.ExecConfig) { c.AllowIPs = []string{"192.0.2.1"} },
		"allowPorts":            func(c *config.ExecConfig) { c.AllowPorts = []int{443} },
		"allowListen":           func(c *config.ExecConfig) { c.AllowListen = []string{"127.0.0.1"} },
		"proxyEgress":           func(c *config.ExecConfig) { c.ProxyEgress = true },
		"allowURLRules":         func(c *config.ExecConfig) { c.AllowURLRules = []config.AllowURLRule{{Host: "example.com"}} },
		"maxCPUCores":           func(c *config.ExecConfig) { c.MaxCPUCores = 1 },
		"I/O rate limits":       func(c *config.ExecConfig) { c.MaxReadIOPS = 1 },
		"allowExec":             func(c *config.ExecConfig) { c.AllowExec = []string{"ls"} },
		"blockJIT":              func(c *config.ExecConfig) { c.BlockJIT = true },
		"seccompFilters":        func(c *config.ExecConfig) { c.SeccompFilters = []config.SeccompFilterSpec{{Policy: "x"}} },
		"blockCrypto":           func(c *config.ExecConfig) { c.BlockCryptoEntropy = true },
		"strictFIPS":            func(c *config.ExecConfig) { c.StrictFIPS = true },
		"lockFiles":             func(c *config.ExecConfig) { c.LockFiles = []config.LockFileSpec{{Path: "/tmp/x"}} },
		"privateTmp":            func(c *config.ExecConfig) { c.PrivateTmp = true },
		"protectHome read-only": func(c *config.ExecConfig) { writable(c); c.ProtectHome = "read-only" },
		"protectHome tmpfs":     func(c *config.ExecConfig) { c.ReadPaths = append(c.ReadPaths, home); c.ProtectHome = "tmpfs" },
		"protectSystem strict":  func(c *config.ExecConfig) { c.WritePaths = []string{"/usr/local"}; c.ProtectSystem = "strict" },
		"protectSystem full":    func(c *config.ExecConfig) { writable(c); c.ProtectSystem = "full" },
		"denyPersistenceWrites": func(c *config.ExecConfig) { writable(c); c.DenyPersistenceWrites = true },
		"audit":                 func(c *config.ExecConfig) { c.EnableAudit = true },
		"filesystem diff":       func(c *config.ExecConfig) { c.EnableDiff = true },
		"learning mode":         func(c *config.ExecConfig) { c.EnableLearn = true },
		"traceExec":             func(c *config.ExecConfig) { c.TraceExec = true },
		"traceLibraries":        func(c *config.ExecConfig) { c.TraceLibraries = true },
		"traceHTTPURLs":         func(c *config.ExecConfig) { c.TraceHTTPURLs = true },
		"crypto tracing":        func(c *config.ExecConfig) { c.TraceCrypto = true },
		"allowCiphers":          func(c *config.ExecConfig) { c.AllowCiphers = []string{"x"} },
	} {
		t.Run(want, func(t *testing.T) {
			cfg := shell("echo ran")
			set(&cfg)
			out, err := runEngine(t, cfg)
			if err != nil || !strings.Contains(out, "not enforced on OpenBSD: "+want) || !strings.HasSuffix(out, "ran\n") {
				t.Errorf("%q, %v", out, err)
			}
			cfg.Strict = true
			out, err = runEngine(t, cfg)
			if err == nil || !strings.Contains(out, "strict mode: not enforceable on OpenBSD: "+want) || strings.Contains(out, "ran\n") {
				t.Errorf("strict: %q, %v", out, err)
			}
		})
	}
}

// TestRun_OpenBSD_StrictDefaults checks that a strict run accepts what the
// wrapper sends when the caller asks for nothing more.
func TestRun_OpenBSD_StrictDefaults(t *testing.T) {
	t.Setenv("HOME", homeDir(t))
	cfg := shell("echo ran")
	cfg.Strict = true
	cfg.TimeoutMs = 60000
	cfg.WorkingDir = "/tmp"
	cfg.BlockExec = []string{"safer-exec", "safer-exec-rt"}
	cfg.SetUpDev, cfg.DieWithParent, cfg.NewSession = true, true, true
	cfg.BlockInterpreters, cfg.DenyPersistenceWrites = true, true
	cfg.ProtectHome, cfg.ProtectSystem, cfg.CryptoProbeMode = "off", "off", "tls-only"
	cfg.AllowCrypto = true
	cfg.DisableNetwork = true
	cfg.AllowHosts = []string{"example.com"}
	cfg.AllowPorts = []int{443}
	if out, err := runEngine(t, cfg); err != nil || out != "ran\n" {
		t.Errorf("%q, %v", out, err)
	}

	// "*" names every host, which an open network gives.
	cfg.DisableNetwork, cfg.AllowPorts = false, nil
	cfg.AllowHosts = []string{"*"}
	if out, err := runEngine(t, cfg); err != nil || out != "ran\n" {
		t.Errorf("every host: %q, %v", out, err)
	}
}

func TestRun_OpenBSD_EtcSecrets(t *testing.T) {
	secrets := []string{"/etc/master.passwd", "/etc/spwd.db", "/etc/doas.conf", "/etc/soii.key"}
	for _, pattern := range []string{"/etc/ssh/ssh_host_*_key", "/etc/isakmpd/private/*", "/etc/iked/private/*", "/etc/ssl/private/*"} {
		found, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, found...)
	}
	if os.Getuid() == 0 {
		for _, path := range []string{"/etc/doas.conf", "/etc/ssl/private/safer-exec-test.key"} {
			if _, err := os.Stat(path); os.IsNotExist(err) {
				if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Remove(path) })
				secrets = append(secrets, path)
			}
		}
		if !slices.ContainsFunc(secrets, func(s string) bool { return strings.HasPrefix(s, "/etc/ssh/") }) {
			t.Error("no host key to test with")
		}
	}
	for _, path := range secrets {
		cfg := shell("cat " + path)
		cfg.ReadPaths = []string{"/bin"}
		cfg.TimeoutMs = 10000
		if out, err := runEngine(t, cfg); err == nil || strings.Contains(out, "secret") || strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "root:") {
			t.Errorf("%s was read: %v", path, err)
		}
	}
}

func TestRun_OpenBSD_DevNull(t *testing.T) {
	// The wrapper grants /dev/null as a read path.
	for _, grant := range []bool{false, true} {
		cfg := shell("echo a > /dev/null && echo b >> /dev/null && cat /dev/null && echo c 2>/dev/null")
		cfg.ReadPaths = []string{"/bin"}
		if grant {
			cfg.ReadPaths = append(cfg.ReadPaths, "/dev/null")
		}
		if out, err := runEngine(t, cfg); err != nil || out != "c\n" {
			t.Errorf("granted %v: %q, %v", grant, out, err)
		}
	}
}

// dd asks a character device whether it is a tape drive before it reads it.
func TestRun_OpenBSD_Devices(t *testing.T) {
	bothWays(t, func(t *testing.T, timeoutMs int) {
		for _, device := range []string{"/dev/zero", "/dev/random", "/dev/urandom"} {
			cfg := shell("dd if=" + device + " of=/dev/null bs=4 count=1 && dd if=" + device + " bs=4 count=1 2>/dev/null | wc -c")
			// /dev/random is a link to /dev/urandom.
			cfg.ReadPaths = []string{"/bin", "/usr", device, "/dev/urandom"}
			cfg.TimeoutMs = timeoutMs
			if out, err := runEngine(t, cfg); err != nil || !strings.HasSuffix(strings.TrimSpace(out), "4") {
				t.Errorf("%s: %q, %v", device, out, err)
			}
		}
	})
}
