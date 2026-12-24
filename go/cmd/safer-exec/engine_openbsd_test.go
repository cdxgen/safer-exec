//go:build openbsd

package main

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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

func TestSetResourceLimitsOpenBSD_Memory(t *testing.T) {
	cfg := config.ExecConfig{MaxMemoryMB: 256}
	err := setResourceLimitsOpenBSD(cfg)
	if err != nil {
		t.Logf("setResourceLimitsOpenBSD(memory): %v", err)
	}
}

func TestSetResourceLimitsOpenBSD_Processes(t *testing.T) {
	cfg := config.ExecConfig{MaxProcesses: 50}
	err := setResourceLimitsOpenBSD(cfg)
	if err != nil {
		t.Logf("setResourceLimitsOpenBSD(processes): %v", err)
	}
}

func TestSetResourceLimitsOpenBSD_NoLimits(t *testing.T) {
	err := setResourceLimitsOpenBSD(config.ExecConfig{})
	if err != nil {
		t.Errorf("no-limit should not error: %v", err)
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
	for _, script := range []string{
		"test -r /usr/lib", "test -r /usr/libexec/ld.so", "test -r /usr/share/zoneinfo/UTC",
		"test -r /usr/local/lib", "test -r /var/run/ld.so.hints", "test -r /etc/hosts", "echo x > /tmp/safer-exec-$$ && rm /tmp/safer-exec-$$",
	} {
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
	cfg.ReadPaths = append(cfg.ReadPaths, "/dev/null")
	if _, err := runEngine(t, cfg); err != nil {
		t.Errorf("no connection with the network enabled: %v", err)
	}
	cfg.DisableNetwork = true
	if _, err := runEngine(t, cfg); err == nil {
		t.Error("connected with the network disabled")
	}
}

func TestRunDiagnostics_OpenBSD_Structure(t *testing.T) {
	result := runDiagnostics()

	if result.Platform != "openbsd" {
		t.Errorf("Platform = %q, want 'openbsd'", result.Platform)
	}
	if result.Arch == "" {
		t.Error("Arch should not be empty")
	}
	if result.Kernel == "" {
		t.Error("Kernel should not be empty")
	}
	if result.Release == "" {
		t.Error("Release should not be empty")
	}
	if len(result.Capabilities) == 0 {
		t.Error("Capabilities should not be empty")
	}
	if len(result.Features) == 0 {
		t.Error("Features should not be empty")
	}
}

func TestRunDiagnostics_OpenBSD_Capabilities(t *testing.T) {
	result := runDiagnostics()

	expectedCaps := []string{"unveil", "pledge", "rlimit_as", "rlimit_nproc"}
	for _, name := range expectedCaps {
		cap, ok := result.Capabilities[name]
		if !ok {
			t.Errorf("missing capability: %s", name)
			continue
		}
		if !cap.Available {
			t.Errorf("capability %s should be available on OpenBSD", name)
		}
		if cap.Detail == "" {
			t.Errorf("capability %s has empty detail", name)
		}
	}
}

func TestRunDiagnostics_OpenBSD_Features(t *testing.T) {
	result := runDiagnostics()

	expectedFeatures := []string{
		"network_isolation", "file_read_restriction", "file_write_restriction",
		"memory_limit", "process_limit",
		"exec_control", "fork_control",
		"filesystem_diff", "strict_mode",
	}
	for _, name := range expectedFeatures {
		if _, ok := result.Features[name]; !ok {
			t.Errorf("missing feature: %s", name)
		}
		if !result.Features[name] {
			t.Errorf("feature %s should be true on OpenBSD", name)
		}
	}

	// Features that should be false on OpenBSD
	falseFeatures := []string{
		"landlock_filesystem", "audit_tracing", "trace_libraries",
		"trace_http_urls", "allow_url_rules",
		"apparmor_safer_exec", "proc_hidepid",
	}
	for _, name := range falseFeatures {
		if result.Features[name] {
			t.Errorf("feature %s should be false on OpenBSD", name)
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

func TestRunDiagnostics_OpenBSD_ResourceLimits(t *testing.T) {
	result := runDiagnostics()
	if _, ok := result.Capabilities["rlimit_as"]; !ok {
		t.Error("rlimit_as should be present")
	}
	if _, ok := result.Capabilities["rlimit_nproc"]; !ok {
		t.Error("rlimit_nproc should be present")
	}
}

// TestRunDiagnostics_OpenBSD_FeatureCount verifies the feature count is correct.
func TestRunDiagnostics_OpenBSD_FeatureCount(t *testing.T) {
	result := runDiagnostics()
	enabled := 0
	for _, v := range result.Features {
		if v {
			enabled++
		}
	}
	if enabled < 7 {
		t.Errorf("expected at least 7 features enabled on OpenBSD, got %d", enabled)
	}
	t.Logf("OpenBSD features enabled: %d/%d", enabled, len(result.Features))
}
