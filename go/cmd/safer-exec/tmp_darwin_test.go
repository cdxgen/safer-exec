//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

func TestNoDefaultTmp(t *testing.T) {
	project, err := os.MkdirTemp("/tmp", "safer-exec-project-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(project) })
	other := filepath.Join(os.TempDir(), "safer-exec-other-"+filepath.Base(project))
	t.Cleanup(func() { _ = os.Remove(other) })

	const script = `
if echo x > "$1/in-project"; then echo project-written; fi
if echo x > "$2"; then echo other-written; fi
if echo x > "$TMPDIR/own"; then echo tmpdir-written; fi
echo "TMPDIR=$TMPDIR"
`
	cfg := config.ExecConfig{
		Cmd:       "/bin/sh",
		Args:      []string{"-c", script, "sh", project, other},
		ReadPaths: []string{project},
		Env:       map[string]string{"TMPDIR": os.TempDir()},
	}

	_, stdout, stderr := runEngine(t, cfg)
	// $TMPDIR is under /var, a link that its own default rule does not
	// follow, so only what is below /tmp can be written without asking.
	for _, want := range []string{"project-written"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("by default want %q in %q (stderr %q)", want, stdout, stderr)
		}
	}
	_ = os.Remove(filepath.Join(project, "in-project"))
	_ = os.Remove(other)

	cfg.NoDefaultTmp = true
	_, stdout, stderr = runEngine(t, cfg)
	if strings.Contains(stdout, "project-written") || strings.Contains(stdout, "other-written") {
		t.Errorf("a temporary directory stayed writable: %q (stderr %q)", stdout, stderr)
	}
	if !strings.Contains(stdout, "tmpdir-written") {
		t.Errorf("the private TMPDIR is not writable: %q (stderr %q)", stdout, stderr)
	}
	_, dir, _ := strings.Cut(strings.TrimSpace(stdout), "TMPDIR=")
	if !strings.Contains(dir, "safer-exec-tmp-") {
		t.Errorf("TMPDIR = %q", dir)
	} else if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the private TMPDIR was not removed: %v", err)
	}
}

func TestNoDefaultTmpKeepsATMPDIRInAWritePath(t *testing.T) {
	writable := t.TempDir()
	cfg := config.ExecConfig{WritePaths: []string{writable}, Env: map[string]string{"TMPDIR": filepath.Join(writable, "t")}}
	dir, err := privateTmpDir(&cfg)
	if err != nil || dir != "" || cfg.Env["TMPDIR"] != filepath.Join(writable, "t") {
		t.Errorf("privateTmpDir = %q, %v; TMPDIR = %q", dir, err, cfg.Env["TMPDIR"])
	}
}

func TestNoDefaultTmpProfile(t *testing.T) {
	cfg := config.ExecConfig{Cmd: "/bin/sh", NoDefaultTmp: true}
	profile := buildSeatbeltProfile(cfg, 0)
	for _, path := range []string{"/tmp", "/private/tmp", os.TempDir()} {
		if strings.Contains(profile, `(allow file-write* (subpath "`+path+`"))`) {
			t.Errorf("%s is writable in:\n%s", path, profile)
		}
	}
}

// An earlier run may have planted a link in the temporary folder, also when this
// run has no grant for it.
func TestNoDefaultTmpDoesNotFollowPlantedLinks(t *testing.T) {
	planted, err := os.MkdirTemp("/private/tmp", "safer-exec-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(planted)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.Mkdir(secret, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secret, "key"), []byte("content-of-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(planted, "data")); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(planted, "data", "key")
	_, stdout, _ := runEngine(t, config.ExecConfig{Cmd: "/bin/cat", Args: []string{key}, ReadPaths: []string{key}, NoDefaultTmp: true})
	if strings.Contains(stdout, "content-of-key") {
		t.Error("the link was followed")
	}
}
