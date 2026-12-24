//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// --- Strict mode and ignored settings ---

func TestRun_UnsupportedSettings(t *testing.T) {
	for name, cfg := range map[string]config.ExecConfig{
		"maxReadIOPS":     {MaxReadIOPS: 10},
		"maxWriteBps":     {MaxWriteBps: 10},
		"blockJIT":        {BlockJIT: true},
		"protectHome":     {ProtectHome: "read-only"},
		"privateTmp":      {PrivateTmp: true},
		"tmpOverlayPaths": {TmpOverlayPaths: []string{"/private/tmp/x"}},
		"allowURLRules":   {AllowURLRules: []config.AllowURLRule{{}}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.Cmd = "/usr/bin/true"
			code, _, stderr := runEngine(t, cfg)
			if code != 0 || !strings.Contains(stderr, "warning:") || !strings.Contains(stderr, "macOS") {
				t.Errorf("exit code %d, want a warning: %s", code, stderr)
			}
			cfg.Strict = true
			if code, _, stderr := runEngine(t, cfg); code != 1 || !strings.Contains(stderr, name) {
				t.Errorf("exit code %d, want a refusal: %s", code, stderr)
			}
		})
	}
	// The wrapper sets these for every run.
	cfg := config.ExecConfig{Cmd: "/usr/bin/true", Strict: true, SetUpDev: true, NewSession: true, DieWithParent: true, ProtectSystem: "off", ProtectHome: "off"}
	if code, _, stderr := runEngine(t, cfg); code != 0 {
		t.Errorf("exit code %d: %s", code, stderr)
	}
}

// Policies name hosts, and a strict run with one works: the ports stay limited.
func TestRun_StrictWithHosts(t *testing.T) {
	cfg := config.ExecConfig{Cmd: "/usr/bin/true", AllowHosts: []string{"example.invalid"}, Strict: true}
	if code, _, stderr := runEngine(t, cfg); code != 0 || !strings.Contains(stderr, "cannot restrict egress to specific") {
		t.Errorf("exit code %d, want a warning: %s", code, stderr)
	}
}

func TestRun_AllowListen(t *testing.T) {
	for entry, want := range map[string]string{
		"127.0.0.1:8080": "localhost:8080", "127.0.0.1": "localhost:*", "[::1]:8080": "localhost:8080", "::1": "localhost:*",
		"localhost:1": "localhost:1", "0.0.0.0:80": "*:80", "*:80": "*:80", "*": "*:*", "8080": "*:8080", "10.0.0.1:80": "*:80",
	} {
		got, exact := seatbeltListenAddress(entry)
		if got != want || exact != (entry != "10.0.0.1:80") {
			t.Errorf("%s: got %s, %v", entry, got, exact)
		}
		cfg := config.ExecConfig{Cmd: "/usr/bin/true", AllowListen: []string{entry}}
		if code, _, stderr := runEngine(t, cfg); code != 0 {
			t.Errorf("%s: exit code %d: %s", entry, code, stderr)
		}
	}
	cfg := config.ExecConfig{Cmd: "/usr/bin/true", AllowListen: []string{"10.0.0.1:80"}, Strict: true}
	if code, _, stderr := runEngine(t, cfg); code != 1 || !strings.Contains(stderr, "10.0.0.1:80") {
		t.Errorf("exit code %d, want a refusal: %s", code, stderr)
	}
}

func TestBuildSeatbeltProfile_UnresolvedHostsStayConfined(t *testing.T) {
	profile := buildSeatbeltProfile(config.ExecConfig{Cmd: "/usr/bin/true", AllowHosts: []string{"example.invalid"}}, 0)
	if strings.Contains(profile, "(allow network-outbound)\n") || !strings.Contains(profile, `(remote ip "*:443")`) {
		t.Errorf("a host that does not resolve widened the egress rules:\n%s", profile)
	}
}

func TestRun_NoProxyWithoutNetwork(t *testing.T) {
	code, stdout, stderr := runEngine(t, config.ExecConfig{
		Cmd:            "/bin/sh",
		Args:           []string{"-c", "echo proxy=$HTTPS_PROXY"},
		AllowHosts:     []string{"example.com"},
		ProxyEgress:    true,
		DisableNetwork: true,
	})
	if code != 0 || strings.TrimSpace(stdout) != "proxy=" || !strings.Contains(stderr, "no effect") {
		t.Errorf("exit code %d, %q, %s", code, stdout, stderr)
	}
}

func TestRun_StrictBlockExecMultiCall(t *testing.T) {
	_, work := scratch(t)
	program, link := filepath.Join(work, "coreutils"), filepath.Join(work, "applet")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(program, link); err != nil {
		t.Fatal(err)
	}
	cfg := config.ExecConfig{Cmd: "/usr/bin/true", BlockExec: []string{link}}
	if code, _, stderr := runEngine(t, cfg); code != 0 || !strings.Contains(stderr, "shares its file") {
		t.Errorf("exit code %d, want a warning: %s", code, stderr)
	}
	cfg.Strict = true
	if code, _, stderr := runEngine(t, cfg); code != 1 || !strings.Contains(stderr, "share their file") {
		t.Errorf("exit code %d, want a refusal: %s", code, stderr)
	}
}

func TestRun_ReportModesApplyLimits(t *testing.T) {
	for _, cfg := range []config.ExecConfig{{EnableLearn: true}, {EnableDryRun: true}} {
		// A CPU limit needs a timeout on macOS.
		cfg.Cmd, cfg.MaxCPUCores, cfg.Strict = "/usr/bin/true", 1, true
		if code, _, stderr := runEngine(t, cfg); code != 1 || !strings.Contains(stderr, "CPU limit") {
			t.Errorf("learn=%v: exit code %d, want a refusal: %s", cfg.EnableLearn, code, stderr)
		}
	}
}
