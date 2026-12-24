//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// TestFileAndNetworkRules checks the grants and disableNetwork in either mode. In
// reduced isolation only Landlock and seccomp enforce them.
func TestFileAndNetworkRules(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("needs bash")
	}
	dir, err := os.MkdirTemp("/var/tmp", "safer-exec-rules")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	granted, secret := filepath.Join(dir, "granted"), filepath.Join(dir, "secret")
	for _, path := range []string{granted, secret} {
		if err := os.WriteFile(path, []byte("content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`echo more >> %s && echo granted-write
cat %s && echo secret-read
echo x >> %s
(echo x > /dev/udp/127.0.0.1/9) && echo udp
kill -0 %d && echo signal
echo done`, granted, secret, secret, os.Getpid())
	stdout, stderr, err := runSandbox(t, config.ExecConfig{
		Cmd: "/bin/bash", Args: []string{"-c", script}, WorkingDir: "/usr",
		ReadPaths: baseReadPaths(), WritePaths: []string{granted}, DisableNetwork: true,
	})
	if err != nil || !strings.Contains(stdout, "done") {
		t.Fatalf("%v: %s%s", err, stdout, stderr)
	}
	reduced := strings.Contains(stderr, "reduced isolation")
	if !strings.Contains(stdout, "granted-write") {
		t.Error("a file with a write grant is not writable")
	}
	// In full isolation the path can lead to a new file in the sandbox's own
	// root, so only the real file tells whether the write got out.
	content, err := os.ReadFile(secret)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, "secret-read") || string(content) != "content\n" {
		if reduced && landlockABI() == 0 {
			if !strings.Contains(stderr, "does not provide Landlock") {
				t.Error("no warning that the files are not protected")
			}
		} else {
			t.Errorf("a file without a grant was accessible:\n%s", stdout)
		}
	}
	if strings.Contains(stdout, "udp") {
		t.Error("the command could send a datagram with the network disabled")
	}
	if reduced && landlockABI() >= 6 && strings.Contains(stdout, "signal") {
		t.Error("the command could signal a process outside the sandbox")
	}
}
