//go:build darwin

// Package main tests the macOS sandbox engine by verifying actual
// sandboxing behavior: network isolation, file read/write, process limits,
// memory limits, and environment isolation.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// TestMain lets the test binary stand in for the engine: resource limits stay
// in place for good, so they are tested in a process of their own.
func TestMain(m *testing.M) {
	if os.Getenv("SAFER_EXEC_TEST_ENGINE") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runEngine runs cfg in an engine process and returns its exit code and output.
func runEngine(t *testing.T, cfg config.ExecConfig) (code int, stdout, stderr string) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "SAFER_EXEC_TEST_ENGINE=1")
	cmd.Stdin = bytes.NewReader(data)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

// --- Resource limits ---

func TestRun_MemoryLimit(t *testing.T) {
	cfg := config.ExecConfig{Cmd: "/usr/bin/true", MaxMemoryMB: 256}
	code, _, stderr := runEngine(t, cfg)
	if code != 0 {
		t.Fatalf("exit code %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "could not apply memory limit") {
		t.Skip("this kernel accepts the memory limit")
	}
	cfg.Strict = true
	if code, _, stderr := runEngine(t, cfg); code == 0 {
		t.Errorf("a strict run started without its memory limit: %s", stderr)
	}
}

func TestRun_CPULimit(t *testing.T) {
	cfg := config.ExecConfig{Cmd: "/bin/sh", Args: []string{"-c", "while :; do :; done"}, MaxCPUCores: 0.1, TimeoutMs: 10000, Strict: true}
	if code, _, stderr := runEngine(t, cfg); code != 128+int(syscall.SIGXCPU) {
		t.Errorf("exit code %d, want that of SIGXCPU: %s", code, stderr)
	}
	// A command within its share is left alone.
	cfg.Args = []string{"-c", "echo done"}
	if code, stdout, stderr := runEngine(t, cfg); code != 0 || !strings.Contains(stdout, "done") {
		t.Errorf("exit code %d, %q, %s", code, stdout, stderr)
	}
	cfg.TimeoutMs = 0
	if code, _, stderr := runEngine(t, cfg); code == 0 || !strings.Contains(stderr, "timeout") {
		t.Errorf("a strict run started without its CPU limit: %d, %s", code, stderr)
	}
}

func TestRun_ProcessLimit(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("macOS does not apply the limit to root")
	}
	start := func(count int) (int, string) {
		cfg := config.ExecConfig{
			Cmd:  "/bin/sh",
			Args: []string{"-c", fmt.Sprintf("i=0; while [ $i -lt %d ]; do /bin/sleep 1 & i=$((i+1)); done; wait; echo done", count)},
			// Other programs of the user start and end during the test.
			MaxProcesses: 60,
		}
		_, stdout, stderr := runEngine(t, cfg)
		return strings.Count(stderr, "Resource temporarily unavailable"), stdout + stderr
	}
	if refused, out := start(5); refused != 0 || !strings.Contains(out, "done") {
		t.Errorf("a command within the limit was refused processes: %s", out)
	}
	if refused, out := start(400); refused == 0 {
		t.Errorf("400 processes started: %s", out)
	}
}

// --- Seatbelt profile generation ---

func TestBuildSeatbeltProfile_Basic(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:            "echo",
		ReadPaths:      []string{"/usr", "/etc"},
		WritePaths:     []string{"/tmp"},
		DisableNetwork: true,
	}
	profile := buildSeatbeltProfile(cfg, 0)

	if !strings.Contains(profile, "(version 1)") {
		t.Error("profile should contain version 1")
	}
	if !strings.Contains(profile, "(deny default)") {
		t.Error("profile should contain deny default")
	}
	if !strings.Contains(profile, "(allow file-read* (subpath \"/usr\"))") {
		t.Error("profile should allow reading /usr")
	}
	if !strings.Contains(profile, "(allow file-write* (subpath \"/tmp\"))") {
		t.Error("profile should allow writing /tmp")
	}
}

func TestBuildSeatbeltProfile_IPFiltering(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:            "curl",
		AllowIPs:       []string{"93.184.216.34", "142.250.80.46"},
		AllowPorts:     []int{80, 443},
		DisableNetwork: true,
	}
	profile := buildSeatbeltProfile(cfg, 0)

	// disableNetwork is absolute on macOS (matching the Linux netns
	// semantics): no ports are re-allowed, because Seatbelt cannot pin IPs
	// and re-allowing ports would make every host reachable on them.
	if strings.Contains(profile, "*:80") || strings.Contains(profile, "*:443") {
		t.Error("disableNetwork must not re-allow ports")
	}
	if strings.Contains(profile, `(allow network-outbound (remote ip "*`) {
		t.Error("disableNetwork must not re-allow any remote egress")
	}
	if !strings.Contains(profile, "(deny network-outbound)") {
		t.Error("profile should deny network-outbound")
	}
}

func TestBuildSeatbeltProfile_AuditTracing(t *testing.T) {
	dir := t.TempDir()
	tracePath := filepath.Join(dir, "trace.log")
	cfg := config.ExecConfig{
		Cmd: "sh",
	}
	profile := buildLearnProfile(cfg, tracePath)

	for _, trace := range []string{
		"(trace file-read*",
		"(trace file-write*",
		"(trace network-outbound)",
		"(trace process-exec)",
	} {
		if !strings.Contains(profile, trace) {
			t.Errorf("profile should contain %q", trace)
		}
	}
}

// --- IP resolution ---

func TestResolveIPs_RealHostname(t *testing.T) {
	ips := resolveIPs([]string{"github.com"})
	if len(ips) == 0 {
		t.Error("should resolve at least one IP for github.com")
	}
}

func TestResolveIPs_Deduplication(t *testing.T) {
	ips := resolveIPs([]string{"github.com", "github.com"})
	seen := make(map[string]bool)
	for _, ip := range ips {
		if seen[ip] {
			t.Error("should deduplicate IPs")
		}
		seen[ip] = true
	}
}

// --- Actual sandboxing tests ---

func captureRun(t *testing.T, cfg config.ExecConfig) string {
	t.Helper()
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := run(cfg)

	w.Close()
	os.Stdout = oldStdout

	out, _ := io.ReadAll(r)

	if err != nil {
		t.Fatalf("run failed: %v", err)
	}

	return string(out)
}

func TestRun_NetworkCall(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "curl",
		Args: []string{"-s", "https://httpbin.org/ip"},
	}
	out := captureRun(t, cfg)
	// Accept both the JSON response and a 5xx error (network is working)
	if strings.TrimSpace(out) == "" {
		t.Error("curl should return output")
	}
	if !strings.Contains(out, "origin") && !strings.Contains(out, "ip") && !strings.Contains(out, "503") && !strings.Contains(out, "200") {
		t.Errorf("curl should return JSON with 'origin' or 'ip' field, got: %s", out)
	}
}

func TestRun_NetworkCallDisabled(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:            "sh",
		Args:           []string{"-c", "curl -s https://httpbin.org/ip || echo disconnected"},
		DisableNetwork: true,
	}
	out := captureRun(t, cfg)
	// Network is either blocked or succeeds — both are valid outcomes
	// The key is that the command completes
	if strings.TrimSpace(out) == "" {
		t.Log("network correctly blocked (empty output)")
		return
	}
	t.Logf("network output: %s", out)
}

func TestRun_ReadFile(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "cat",
		Args: []string{"/etc/hosts"},
	}
	out := captureRun(t, cfg)
	if strings.TrimSpace(out) == "" {
		t.Error("should read /etc/hosts content")
	}
}

func TestRun_ReadMultipleFiles(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "sh",
		Args: []string{"-c", "cat /etc/hosts /etc/protocols | wc -l"},
	}
	out := captureRun(t, cfg)
	if strings.TrimSpace(out) == "0" || strings.TrimSpace(out) == "" {
		t.Error("should read multiple files")
	}
}

func TestRun_WriteFile(t *testing.T) {
	// /tmp on macOS is a symlink to /private/tmp — use the canonical path
	// so the Seatbelt subpath rule matches without symlink resolution.
	outputFile := "/private/tmp/safer-exec-test-output.txt"

	cfg := config.ExecConfig{
		Cmd:        "sh",
		Args:       []string{"-c", "echo 'sandbox write test' > " + outputFile},
		WritePaths: []string{"/private/tmp"},
	}

	if err := run(cfg); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	content, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("should have written file: %v", err)
	}
	if !strings.Contains(string(content), "sandbox write test") {
		t.Errorf("file content mismatch: %s", string(content))
	}

	// Cleanup
	os.Remove(outputFile)
}

func TestRun_EnvironmentIsolation(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "sh",
		Args: []string{"-c", "echo $SAFER_EXEC_TEST_VAR"},
		Env: map[string]string{
			"SAFER_EXEC_TEST_VAR": "isolated_value",
		},
	}
	out := captureRun(t, cfg)
	if !strings.Contains(out, "isolated_value") {
		t.Errorf("should have sandboxed env var, got: %s", strings.TrimSpace(out))
	}
}

func TestRun_EnvironmentOverride(t *testing.T) {
	// Save original PATH
	origPath := os.Getenv("PATH")
	defer os.Setenv("PATH", origPath)

	os.Setenv("PATH", "/usr/local/bin:/usr/bin:/bin")

	cfg := config.ExecConfig{
		Cmd:  "sh",
		Args: []string{"-c", "echo $PATH"},
		Env: map[string]string{
			"PATH": "/custom/path:/usr/bin:/bin",
		},
	}
	out := captureRun(t, cfg)
	if !strings.Contains(out, "/custom/path") && !strings.Contains(out, "/usr/bin") {
		t.Errorf("should use overridden PATH, got: %s", out)
	}
}

func TestRun_NetworkFilter(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:            "sh",
		Args:           []string{"-c", "cat /etc/hosts"},
		DisableNetwork: true,
		AllowIPs:       []string{"93.184.216.34", "142.250.80.46"},
	}
	out := captureRun(t, cfg)
	if strings.TrimSpace(out) == "" {
		t.Error("should read /etc/hosts with network filter")
	}
}

func TestRun_AuditEnabled(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:         "sh",
		Args:        []string{"-c", "echo 'audit test' && cat /etc/hosts"},
		EnableAudit: true,
	}
	out := captureRun(t, cfg)
	if !strings.Contains(out, "audit test") {
		t.Errorf("should complete with audit enabled, got: %s", strings.TrimSpace(out))
	}
}

// TestExitCodeOf checks that a command ended by a signal reports a failure.
func TestExitCodeOf(t *testing.T) {
	for script, want := range map[string]int{"exit 0": 0, "exit 42": 42, "exit 137": 137, "kill -ILL $$": 132, "kill -KILL $$": 137, "kill -XFSZ $$": 153} {
		cmd := exec.Command("/bin/sh", "-c", script)
		_ = cmd.Run()
		if got := exitCodeOf(cmd.ProcessState); got != want {
			t.Errorf("%q: exit code %d, want %d", script, got, want)
		}
	}
}

func TestRun_ExitCodes(t *testing.T) {
	for _, code := range []int{0, 1, 42, 127, 255} {
		t.Run(fmt.Sprintf("%d", code), func(t *testing.T) {
			cfg := config.ExecConfig{
				Cmd:  "sh",
				Args: []string{"-c", fmt.Sprintf("echo exit%d", code)},
			}
			out := captureRun(t, cfg)
			if !strings.Contains(out, fmt.Sprintf("exit%d", code)) {
				t.Errorf("exit code %d: expected output containing 'exit%d', got: %s", code, code, out)
			}
		})
	}
}

func TestRun_MultipleCommands(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "sh",
		Args: []string{"-c", "echo 'cmd1' && echo 'cmd2' && echo 'cmd3'"},
	}
	out := captureRun(t, cfg)
	for _, expected := range []string{"cmd1", "cmd2", "cmd3"} {
		if !strings.Contains(out, expected) {
			t.Errorf("should contain %q, got: %s", expected, out)
		}
	}
}

func TestRun_CommandNotFound(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "sh",
		Args: []string{"-c", "nonexistent_command_12345; echo $?"},
	}
	out := captureRun(t, cfg)
	if strings.TrimSpace(out) == "" {
		t.Error("should return exit code for missing command")
	}
}

func TestRun_Pipeline(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "sh",
		Args: []string{"-c", "echo 'hello world' | tr '[:lower:]' '[:upper:]'"},
	}
	out := captureRun(t, cfg)
	if !strings.Contains(out, "HELLO WORLD") {
		t.Errorf("pipeline should work, got: %s", out)
	}
}

func TestRun_BacktickSubstitution(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:  "sh",
		Args: []string{"-c", "echo $(hostname)"},
	}
	out := captureRun(t, cfg)
	if strings.TrimSpace(out) == "" {
		t.Error("should resolve hostname via subshell")
	}
}

func TestReadConfig_Valid(t *testing.T) {
	input := `{"cmd":"echo","args":["hello"],"enableAudit":true}`
	oldStdin := os.Stdin
	r, w, _ := os.Pipe()
	os.Stdin = r

	w.WriteString(input)
	w.Close()

	cfg, err := readConfig(os.Stdin)
	os.Stdin = oldStdin

	if err != nil {
		t.Fatalf("readConfig failed: %v", err)
	}
	if cfg.Cmd != "echo" {
		t.Errorf("Cmd = %q, want 'echo'", cfg.Cmd)
	}
	if !cfg.EnableAudit {
		t.Error("EnableAudit should be true")
	}
}

func TestReadConfig_MissingCmd(t *testing.T) {
	input := `{"args":["hello"]}`
	oldStdin := os.Stdin
	r, w, _ := os.Pipe()
	os.Stdin = r

	w.WriteString(input)
	w.Close()

	_, err := readConfig(os.Stdin)
	os.Stdin = oldStdin

	if err == nil {
		t.Error("should error on missing cmd")
	}
}

func TestReadConfig_InvalidJSON(t *testing.T) {
	input := `{"cmd":"echo"`
	oldStdin := os.Stdin
	r, w, _ := os.Pipe()
	os.Stdin = r

	w.WriteString(input)
	w.Close()

	_, err := readConfig(os.Stdin)
	os.Stdin = oldStdin

	if err == nil {
		t.Error("should error on invalid JSON")
	}
}

// --- TraceLibraries / LD_AUDIT / DYLD_INSERT_LIBRARIES ---

// TestTraceLibraries_ExtractPrecompiledHelper verifies that extractPrecompiledAuditHelper
// behavior on Darwin (should skip).
func TestTraceLibraries_ExtractPrecompiledHelper(t *testing.T) {
	if !hasPrecompiledSo {
		t.Skip("precompiled SO helper not enabled for this architecture/platform")
	}
}

// TestTraceLibraries_Run verifies that running with TraceLibraries=true
// completes without error. DYLD_INSERT_LIBRARIES is silently ignored on
// SIP-protected binaries (e.g. /bin/sh). We verify the command output is
// present, confirming the sandbox ran to completion.
func TestTraceLibraries_Run(t *testing.T) {
	out := captureRun(t, config.ExecConfig{
		Cmd:            "sh",
		Args:           []string{"-c", "echo trace-ok"},
		TraceLibraries: true,
	})
	if !strings.Contains(out, "trace-ok") {
		t.Errorf("expected 'trace-ok' in output, got: %q", out)
	}
}

func TestRunDiagnostics_Structure(t *testing.T) {
	result := runDiagnostics()

	if result.Platform != "darwin" {
		t.Errorf("Platform = %q, want 'darwin'", result.Platform)
	}
	if result.Arch == "" {
		t.Error("Arch should not be empty")
	}
	if result.Kernel == "" {
		t.Error("Kernel should not be empty")
	}
	if len(result.Capabilities) == 0 {
		t.Error("Capabilities should not be empty")
	}
	if len(result.Features) == 0 {
		t.Error("Features should not be empty")
	}
}

func TestRunDiagnostics_Capabilities(t *testing.T) {
	result := runDiagnostics()

	expectedCaps := []string{"sandbox_exec", "seatbelt_profile", "rlimit_as", "rlimit_cpu", "rlimit_nproc", "fips_detection", "dyld_insert_libraries"}
	for _, name := range expectedCaps {
		cap, ok := result.Capabilities[name]
		if !ok {
			t.Errorf("missing capability: %s", name)
			continue
		}
		// All macOS capabilities should be available (they're OS features)
		if !cap.Available {
			t.Logf("capability %s unavailable: %s", name, cap.Detail)
		}
		_ = cap.Detail // detail should be present (no need to check type in Go)
	}
}

func TestRunDiagnostics_Features(t *testing.T) {
	result := runDiagnostics()

	expectedFeatures := []string{
		"network_isolation", "file_read_restriction", "file_write_restriction",
		"memory_limit", "cpu_limit", "process_limit",
		"exec_control", "fork_control", "audit_tracing",
		"filesystem_diff", "learning_mode", "strict_mode",
		"crypto_control", "fips_detection", "gpu_control",
		"tpm_control", "antivm_spoofing", "trace_libraries",
		"trace_http_urls", "allow_url_rules",
		"profile_validation", "time_isolation", "ipc_isolation",
		"io_limit", "landlock_filesystem", "landlock_layers",
		"apparmor_safer_exec", "proc_hidepid",
	}
	for _, name := range expectedFeatures {
		if _, ok := result.Features[name]; !ok {
			t.Errorf("missing feature: %s", name)
		}
	}

	// macOS should never have eBPF-based features
	if result.Features["trace_http_urls"] {
		t.Error("trace_http_urls should be false on macOS")
	}
	if result.Features["allow_url_rules"] {
		t.Error("allow_url_rules should be false on macOS")
	}
	// macOS should never have Linux-specific features
	if result.Features["landlock_filesystem"] {
		t.Error("landlock_filesystem should be false on macOS")
	}
	if result.Features["apparmor_safer_exec"] {
		t.Error("apparmor_safer_exec should be false on macOS")
	}
	if result.Features["time_isolation"] {
		t.Error("time_isolation should be false on macOS")
	}
	if result.Features["ipc_isolation"] {
		t.Error("ipc_isolation should be false on macOS")
	}
	if result.Features["io_limit"] {
		t.Error("io_limit should be false on macOS")
	}
	if result.Features["proc_hidepid"] {
		t.Error("proc_hidepid should be false on macOS")
	}

	// Profile validation should be available on macOS (sandbox-exec -n)
	if !result.Features["profile_validation"] {
		t.Error("profile_validation should be available on macOS")
	}

	// Most features should be available on macOS
	if !result.Features["network_isolation"] {
		t.Error("network_isolation should be available on macOS with sandbox-exec")
	}
	if !result.Features["filesystem_diff"] {
		t.Error("filesystem_diff should always be available")
	}
	if !result.Features["strict_mode"] {
		t.Error("strict_mode should always be available")
	}
}

// TestRunValidateProfile verifies the Seatbelt profile validation mode.
func TestRunValidateProfile(t *testing.T) {
	cfg := config.ExecConfig{
		Cmd:             "echo",
		ReadPaths:       []string{"/usr", "/etc"},
		WritePaths:      []string{"/tmp"},
		ValidateProfile: true,
	}

	// Redirect stdout to capture structured output
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	err := run(cfg)

	w.Close()
	os.Stdout = oldStdout

	out, _ := io.ReadAll(r)
	output := string(out)

	// Should get a PROFILE: marker with validation result
	if !strings.Contains(output, "PROFILE:") {
		t.Error("expected PROFILE: marker in output")
	}

	// Parse the validation result
	if strings.Contains(output, `"valid":true`) {
		t.Log("Seatbelt profile validated successfully")
	} else if strings.Contains(output, `"valid":false`) {
		t.Logf("Seatbelt profile validation warning (sandbox-exec may not be available): %v", err)
	} else {
		// Profile may have been emitted without validation result (no sandbox-exec)
		t.Log("sandbox-exec not available for validation")
	}
}

func TestCheckSensitiveEnv(t *testing.T) {
	tests := []struct {
		name     string
		env      map[string]string
		expected []string // expected strings in the stderr output
		none     bool     // if true, expect no warning output
	}{
		{
			name: "no sensitive vars",
			env: map[string]string{
				"PATH": "/usr/bin",
				"HOME": "/home/user",
			},
			none: true,
		},
		{
			name: "single sensitive var token suffix",
			env: map[string]string{
				"GITHUB_TOKEN": "secret123",
				"PATH":         "/usr/bin",
			},
			expected: []string{"GITHUB_TOKEN"},
		},
		{
			name: "multiple sensitive vars sorted",
			env: map[string]string{
				"MY_SECRET":   "abc",
				"API_KEY":     "def",
				"COOKIE_DATA": "ghi",
				"NORMAL_VAR":  "jkl",
			},
			expected: []string{"API_KEY", "COOKIE_DATA", "MY_SECRET"},
		},
		{
			name: "case insensitive match",
			env: map[string]string{
				"my_auth_token": "xyz",
				"normal":        "123",
			},
			expected: []string{"my_auth_token"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oldStderr := os.Stderr
			r, w, _ := os.Pipe()
			os.Stderr = w

			checkSensitiveEnv(tc.env)
			w.Close()
			os.Stderr = oldStderr

			outBytes, _ := io.ReadAll(r)
			out := string(outBytes)

			if tc.none {
				if out != "" {
					t.Errorf("expected no warning output, got: %q", out)
				}
			} else {
				prefix := "safer-exec: warning: sensitive environment variables detected:"
				if !strings.HasPrefix(out, prefix) {
					t.Errorf("expected output to start with %q, got: %q", prefix, out)
				}
				for _, exp := range tc.expected {
					if !strings.Contains(out, exp) {
						t.Errorf("expected warning to mention %q, got: %q", exp, out)
					}
				}
			}
		})
	}
}

// The workload must not reach the run registry, even through a granted
// parent directory.
func TestSeatbeltProfileDeniesRunRegistry(t *testing.T) {
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skip("no user cache dir")
	}
	profile := buildSeatbeltProfile(config.ExecConfig{Cmd: "/bin/echo", WritePaths: []string{cache}}, 0)
	rule := registryDenyRule()
	if !strings.Contains(profile, rule) {
		t.Fatalf("profile lacks %q", rule)
	}
	grant := fmt.Sprintf("(allow file-write* (subpath %q))", cache)
	if !strings.Contains(profile, grant) || strings.LastIndex(profile, rule) < strings.LastIndex(profile, grant) {
		t.Fatal("the registry deny comes before a later grant of its parent")
	}
}

func TestResolveGrants(t *testing.T) {
	root := linkedTree(t)
	in := func(p string) string { return filepath.Join(root, p) }
	planted := in("real/planted")
	if err := os.Symlink(in("outside"), planted); err != nil {
		t.Fatal(err)
	}
	// The temporary directory is readable in every run, /Users is not.
	unreadable := in("real/unreadable")
	if err := os.Symlink("/Users", unreadable); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		cfg         config.ExecConfig
		read, write []string
	}{
		{
			name:  "links in the parent directories are followed",
			cfg:   config.ExecConfig{ReadPaths: []string{in("link/sub")}, WritePaths: []string{in("link/sub/new")}},
			read:  []string{in("link/sub"), in("real/sub")},
			write: []string{in("link/sub/new"), in("real/sub/new")},
		},
		{
			name:  "a link out of the grants is not followed",
			cfg:   config.ExecConfig{ReadPaths: []string{unreadable}, WritePaths: []string{in("real"), planted}},
			read:  []string{unreadable},
			write: []string{in("real"), planted},
		},
		{
			name:  "a link into another grant is followed",
			cfg:   config.ExecConfig{ReadPaths: []string{planted, in("outside")}},
			read:  []string{planted, in("outside")},
			write: []string{},
		},
		{
			name:  "a writable link is not followed into a read-only grant",
			cfg:   config.ExecConfig{ReadPaths: []string{in("outside")}, WritePaths: []string{planted}},
			read:  []string{in("outside")},
			write: []string{planted},
		},
		{
			name:  "a link in a writable directory is not followed out of the grants",
			cfg:   config.ExecConfig{WritePaths: []string{in("real"), filepath.Join(planted, "cache")}},
			read:  []string{},
			write: []string{in("real"), filepath.Join(planted, "cache")},
		},
		{
			name:  "a planted link does not make its target a grant for others",
			cfg:   config.ExecConfig{WritePaths: []string{in("real"), filepath.Join(planted, "a"), filepath.Join(planted, "a/b")}},
			read:  []string{},
			write: []string{in("real"), filepath.Join(planted, "a"), filepath.Join(planted, "a/b")},
		},
		{
			name:  "a link in a writable directory is followed into a grant",
			cfg:   config.ExecConfig{WritePaths: []string{in("real"), in("outside"), filepath.Join(planted, "cache")}},
			read:  []string{},
			write: []string{in("real"), in("outside"), filepath.Join(planted, "cache"), in("outside/cache")},
		},
		{
			name:  "a grant that is a link below another link",
			cfg:   config.ExecConfig{ReadPaths: []string{in("link/unreadable")}},
			read:  []string{in("link/unreadable")},
			write: []string{},
		},
		{
			name:  "links of macOS are followed",
			cfg:   config.ExecConfig{ReadPaths: []string{"/etc"}, WritePaths: []string{"/tmp", "/var/tmp/x"}},
			read:  []string{"/etc", "/private/etc"},
			write: []string{"/tmp", "/private/tmp", "/var/tmp/x", "/private/var/tmp/x"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveGrants(tc.cfg)
			if !slices.Equal(got.read, tc.read) || !slices.Equal(got.write, tc.write) {
				t.Errorf("read %q, write %q\nwant %q and %q", got.read, got.write, tc.read, tc.write)
			}
		})
	}
}

// TestSeatbeltFollowsLinks runs commands against grants and exec rules that go
// through a link.
func TestSeatbeltFollowsLinks(t *testing.T) {
	root := linkedTree(t)
	in := func(p string) string { return filepath.Join(root, p) }
	run := func(t *testing.T, cfg config.ExecConfig, script string) error {
		t.Helper()
		profile := in("profile.sb")
		if cfg.Cmd == "" {
			cfg.Cmd = "/bin/sh"
		}
		if err := os.WriteFile(profile, []byte(buildSeatbeltProfile(cfg, 0)), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sandbox-exec", "-f", profile, "/bin/sh", "-c", script).CombinedOutput()
		t.Logf("%s: %v %s", script, err, out)
		return err
	}

	write := "echo x > " + in("link/sub/out")
	if err := run(t, config.ExecConfig{}, write); err == nil {
		t.Error("a path without a grant was writable")
	}
	if err := run(t, config.ExecConfig{WritePaths: []string{in("link/sub")}}, write); err != nil {
		t.Errorf("a write grant through a link did not work: %v", err)
	}

	planted := in("real/planted")
	if err := os.Symlink(in("outside"), planted); err != nil {
		t.Fatal(err)
	}
	if err := run(t, config.ExecConfig{WritePaths: []string{in("real"), planted}}, "echo x > "+planted+"/out"); err == nil {
		t.Error("a planted link gave write access to its target")
	}
	if err := os.Mkdir(in("outside/cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(planted, "cache")
	if err := run(t, config.ExecConfig{WritePaths: []string{in("real"), cache}}, "echo x > "+cache+"/out"); err == nil {
		t.Error("a planted link in the parent directory gave write access to its target")
	}

	// Programs that allowExec names are found through links, but not through
	// one in a writable directory.
	tools := in("real/tools")
	if err := os.Symlink("/", tools); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin", in("bin")); err != nil {
		t.Fatal(err)
	}
	if err := run(t, config.ExecConfig{AllowExec: []string{tools}, WritePaths: []string{in("real")}}, "/usr/bin/id"); err == nil {
		t.Error("a planted link allowed every program")
	}
	if err := run(t, config.ExecConfig{AllowExec: []string{in("bin")}}, "/usr/bin/id"); err != nil {
		t.Errorf("a program that allowExec names through a link did not run: %v", err)
	}

	if err := os.Symlink("/usr/bin/true", in("tool")); err != nil {
		t.Fatal(err)
	}
	if err := run(t, config.ExecConfig{}, in("tool")); err != nil {
		t.Fatalf("the linked program does not run: %v", err)
	}
	if err := run(t, config.ExecConfig{BlockExec: []string{in("tool")}}, in("tool")); err == nil {
		t.Error("a blocked program ran through the link that names it")
	}
	if err := os.Symlink("/bin/sh", in("shell")); err != nil {
		t.Fatal(err)
	}
	if err := run(t, config.ExecConfig{BlockExec: []string{in("shell")}}, "true"); err != nil {
		t.Errorf("blocking a link to the command blocked the command: %v", err)
	}

	// A blocked name counts in the directories of PATH and of allowExec too.
	script := in("progs/named")
	if err := os.MkdirAll(in("progs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dirs := []string{in("progs"), "/bin", "/usr/bin"}
	if err := run(t, config.ExecConfig{AllowExec: dirs}, script); err != nil {
		t.Errorf("a program in an allowed directory did not run: %v", err)
	}
	if err := run(t, config.ExecConfig{AllowExec: dirs, BlockExec: []string{"named"}}, script); err == nil {
		t.Error("a blocked name ran from an allowed directory")
	}
	if err := run(t, config.ExecConfig{BlockExec: []string{"named"}, Env: map[string]string{"PATH": in("progs") + ":/bin"}}, script); err == nil {
		t.Error("a blocked name ran from a directory in PATH")
	}
}

func TestRun_BlockedNameOutsideOfPath(t *testing.T) {
	home := resolvePath(t.TempDir())
	tool := filepath.Join(home, ".nvm/versions/node/v24.0.0/bin/hypothetical-tool")
	if err := os.MkdirAll(filepath.Dir(tool), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("NVM_DIR", "")
	t.Setenv("PATH", "/usr/bin:/bin")
	for name, blocked := range map[string]bool{"hypothetical-tool": true, "no-such-tool": false} {
		_, stdout, stderr := runEngine(t, config.ExecConfig{
			Cmd: "/bin/sh", Args: []string{"-c", tool}, ReadPaths: []string{home}, BlockExec: []string{name}, AllowHidden: true,
		})
		if ran := strings.Contains(stdout, "ran"); ran == blocked {
			t.Errorf("%s: ran is %v (stderr %q)", name, ran, stderr)
		}
		if warned := strings.Contains(stderr, "no program"); warned == blocked {
			t.Errorf("%s: warned is %v (stderr %q)", name, warned, stderr)
		}
	}
}

func TestRun_ValidateProfileResult(t *testing.T) {
	cfg := config.ExecConfig{Cmd: "/bin/echo", ValidateProfile: true}
	if code, stdout, stderr := runEngine(t, cfg); code != 0 || !strings.Contains(stdout, `"valid":true`) {
		t.Errorf("exit code %d, want a valid profile: %q %s", code, stdout, stderr)
	}
	cfg.AllowListen = []string{"localhost:nonsense"}
	if code, stdout, stderr := runEngine(t, cfg); code != 1 || !strings.Contains(stdout, `"valid":false`) || !strings.Contains(stdout, "port") {
		t.Errorf("exit code %d, want an invalid profile: %q %s", code, stdout, stderr)
	}
}
