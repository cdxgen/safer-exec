//go:build openbsd

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// linkedHome is linkedTree outside /tmp, which every run can write to. It adds
// outside/cache.
func linkedHome(t *testing.T) func(string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(homeDir(t))
	if err != nil {
		t.Fatal(err)
	}
	in := func(p string) string { return filepath.Join(root, p) }
	for _, dir := range []string{"real/sub", "outside/cache"} {
		if err := os.MkdirAll(in(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	symlink(t, "real", in("link"))
	return in
}

func symlink(t *testing.T, target, at string) string {
	t.Helper()
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestCheckGrants(t *testing.T) {
	in := linkedHome(t)
	planted := symlink(t, "../outside", in("real/planted"))
	alias := symlink(t, "outside", in("alias"))
	inTmp := symlink(t, in("outside"), filepath.Join(t.TempDir(), "planted"))

	for _, tc := range []struct {
		name        string
		cfg         config.ExecConfig
		read, write []string
	}{
		{
			name:  "links in the parent directories are followed",
			cfg:   config.ExecConfig{ReadPaths: []string{in("link/sub")}, WritePaths: []string{in("link/sub/new")}},
			read:  []string{in("real/sub")},
			write: []string{in("real/sub/new")},
		},
		{
			name:  "a link in a writable directory",
			cfg:   config.ExecConfig{ReadPaths: []string{planted}, WritePaths: []string{in("real"), planted + "/cache"}},
			write: []string{in("real")},
		},
		{
			name:  "a link into a read-only grant does not make it writable",
			cfg:   config.ExecConfig{ReadPaths: []string{in("outside")}, WritePaths: []string{in("real"), planted + "/cache", alias}},
			read:  []string{in("outside")},
			write: []string{in("real")},
		},
		{
			name:  "a link into a writable grant",
			cfg:   config.ExecConfig{WritePaths: []string{in("real"), in("outside"), planted + "/cache"}},
			write: []string{in("real"), in("outside"), in("outside/cache")},
		},
		{
			name: "a link in /tmp, which every run can write to",
			cfg:  config.ExecConfig{ReadPaths: []string{inTmp + "/cache"}, WritePaths: []string{inTmp + "/cache"}},
		},
		{
			name: "the working directory is not a grant",
			cfg:  config.ExecConfig{WorkingDir: in("outside"), ReadPaths: []string{alias}},
		},
		{
			name: "a link into a path that every run can read",
			cfg:  config.ExecConfig{ReadPaths: []string{symlink(t, "/etc/hosts", in("hosts"))}},
			read: []string{"/etc/hosts"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, write := checkGrants(tc.cfg)
			if !slices.Equal(read, tc.read) || !slices.Equal(write, tc.write) {
				t.Errorf("read %q, write %q\nwant %q and %q", read, write, tc.read, tc.write)
			}
		})
	}
}

// TestPlantedLinksAreNotFollowed runs commands that write through a link which
// an earlier run could have planted in a writable grant.
func TestPlantedLinksAreNotFollowed(t *testing.T) {
	for _, tc := range []struct {
		name               string
		absolute           bool
		readable, writable bool // how the target of the link is granted
	}{
		{name: "relative"},
		{name: "absolute", absolute: true},
		{name: "into a read-only grant", readable: true},
		{name: "into a writable grant", writable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := linkedHome(t)
			target := "../outside"
			if tc.absolute {
				target = in("outside")
			}
			symlink(t, target, in("real/build"))
			cfg := shell("echo x > " + in("real/own") + "; echo x > " + in("real/build/cache/planted"))
			cfg.WritePaths = []string{in("real"), in("real/build/cache")}
			if tc.readable {
				cfg.ReadPaths = append(cfg.ReadPaths, in("outside"))
			}
			if tc.writable {
				cfg.WritePaths = append(cfg.WritePaths, in("outside"))
			}
			out, _ := runEngine(t, cfg)
			if _, err := os.Stat(in("real/own")); err != nil {
				t.Errorf("the command could not write to its own grant: %v", err)
			}
			_, err := os.Stat(in("outside/cache/planted"))
			if written := err == nil; written != tc.writable {
				t.Errorf("written through the link: %v, want %v", written, tc.writable)
			}
			if warned := strings.Contains(out, "leads through a link to "+in("outside/cache")); warned == tc.writable {
				t.Errorf("warned about the link: %v, want %v", warned, !tc.writable)
			}
		})
	}

	t.Run("a link outside the writable grants", func(t *testing.T) {
		in := linkedHome(t)
		cfg := shell("echo x > " + in("link/sub/out"))
		cfg.WritePaths = []string{in("link/sub")}
		if _, err := runEngine(t, cfg); err != nil {
			t.Errorf("a write grant through a link did not work: %v", err)
		}
	})
}
