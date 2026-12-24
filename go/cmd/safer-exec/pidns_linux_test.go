//go:build linux

package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// TestRun_Exit127RunsOnce checks that a command that ends with an exit code
// `unshare` also uses is not run again in reduced isolation.
func TestRun_Exit127RunsOnce(t *testing.T) {
	for script, want := range map[string]int{"exit 126": 126, "exit 127": 127, "no-such-tool-12345": 127} {
		for _, strict := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/strict=%v", script, strict), func(t *testing.T) {
				if strict && isUserNamespaceRestricted() {
					t.Skip("strict mode needs user namespaces")
				}
				stdout, stderr, err := runSandbox(t, config.ExecConfig{
					Cmd: "sh", Args: []string{"-c", "echo ran; " + script},
					Strict: strict, ReadPaths: baseReadPaths(),
				})
				wantExitCode(t, err, want)
				if stdout != "ran\n" || strings.Contains(stderr, "falling back") {
					t.Errorf("the command did not run exactly once: %q, %q", stdout, stderr)
				}
			})
		}
	}
}

// TestRun_FallbackWhenNotStarted has `unshare` look for an engine that does not
// exist, so that the inner process never starts.
func TestRun_FallbackWhenNotStarted(t *testing.T) {
	if isUserNamespaceRestricted() {
		t.Skip("user namespaces are restricted")
	}
	saved := engineExecutable
	defer func() { engineExecutable = saved }()
	engineExecutable = func() (string, error) { return "/nonexistent/engine", nil }

	cfg := config.ExecConfig{Cmd: "true", ReadPaths: baseReadPaths()}
	_, stderr, err := runSandbox(t, cfg)
	// Reduced isolation starts the same missing engine.
	if err == nil || !strings.Contains(err.Error(), "starting reduced sandbox") || !strings.Contains(stderr, "falling back") {
		t.Errorf("no fallback: %v, %q", err, stderr)
	}
	cfg.Strict = true
	_, stderr, err = runSandbox(t, cfg)
	if err == nil || !strings.Contains(err.Error(), "could not run in new namespaces") || strings.Contains(stderr, "falling back") {
		t.Errorf("strict mode did not refuse the run: %v, %q", err, stderr)
	}
}
