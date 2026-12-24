//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

func TestCheckGrants(t *testing.T) {
	root := linkedTree(t)
	in := func(p string) string { return filepath.Join(root, p) }
	link := func(target, at string) string {
		t.Helper()
		if err := os.Symlink(target, in(at)); err != nil {
			t.Fatal(err)
		}
		return in(at)
	}
	relative := link("../outside", "real/relative")
	absolute := link(in("outside"), "real/absolute")
	alias := link("outside", "alias")

	for _, tc := range []struct {
		name        string
		cfg         config.ExecConfig
		read, write []string // the real paths of the grants that remain
	}{
		{
			name:  "links in the parent directories are followed",
			cfg:   config.ExecConfig{ReadPaths: []string{in("link/sub")}, WritePaths: []string{in("link/sub/new")}},
			read:  []string{in("real/sub")},
			write: []string{in("real/sub/new")},
		},
		{
			name:  "a relative link in a writable directory",
			cfg:   config.ExecConfig{WritePaths: []string{in("real"), relative + "/cache"}},
			write: []string{in("real")},
		},
		{
			name:  "an absolute link in a writable directory",
			cfg:   config.ExecConfig{WritePaths: []string{absolute + "/cache", in("real")}},
			write: []string{in("real")},
		},
		{
			name:  "a writable directory that is granted through a link",
			cfg:   config.ExecConfig{WritePaths: []string{in("link"), in("real"), in("link/relative/cache")}},
			write: []string{in("real"), in("real")},
		},
		{
			name:  "a link into a read-only grant does not make it writable",
			cfg:   config.ExecConfig{ReadPaths: []string{in("outside")}, WritePaths: []string{in("real"), relative, relative + "/cache", alias}},
			read:  []string{in("outside")},
			write: []string{in("real")},
		},
		{
			name:  "a planted link does not make its target a grant for others",
			cfg:   config.ExecConfig{WritePaths: []string{in("real"), relative + "/a", relative + "/a/b"}},
			write: []string{in("real")},
		},
		{
			name:  "a link in a writable directory is followed into a writable grant",
			cfg:   config.ExecConfig{WritePaths: []string{in("real"), in("outside"), relative + "/cache"}},
			write: []string{in("real"), in("outside"), in("outside/cache")},
		},
		{
			name:  "a read path through a planted link",
			cfg:   config.ExecConfig{ReadPaths: []string{relative + "/cache"}, WritePaths: []string{in("real")}},
			write: []string{in("real")},
		},
		{
			name: "a link in the working directory",
			cfg:  config.ExecConfig{WorkingDir: in("real"), ReadPaths: []string{relative + "/cache"}},
		},
		{
			name: "a link into the working directory, which is not a grant",
			cfg:  config.ExecConfig{WorkingDir: in("outside"), ReadPaths: []string{alias}},
		},
		{
			name: "a grant that is a link itself",
			cfg:  config.ExecConfig{ReadPaths: []string{alias}, WritePaths: []string{alias}},
		},
		{
			name: "the root directory as the working directory grants nothing",
			cfg:  config.ExecConfig{WorkingDir: "/", ReadPaths: []string{alias}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolvedGrants(tc.cfg)
			if !slices.Equal(got.ReadPaths, tc.read) || !slices.Equal(got.WritePaths, tc.write) {
				t.Errorf("read %q, write %q\nwant %q and %q", got.ReadPaths, got.WritePaths, tc.read, tc.write)
			}
		})
	}
}

// TestCheckGrantsSystemLinks checks that a link of the distribution is followed
// without a grant for its target.
func TestCheckGrantsSystemLinks(t *testing.T) {
	real, err := filepath.EvalSymlinks("/bin")
	if err != nil || real == "/bin" {
		t.Skip("/bin is not a link")
	}
	cfg := config.ExecConfig{WorkingDir: "/", ReadPaths: []string{"/bin"}}
	if got := resolvedGrants(cfg).ReadPaths; !slices.Equal(got, []string{real}) {
		t.Errorf("read %q, want %q", got, real)
	}
}

// inReducedIsolation runs cfg the way run does without user namespaces.
func inReducedIsolation(cfg config.ExecConfig) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	var events []config.HTTPAccessEntry
	var done <-chan struct{}
	var stop chan struct{}
	return runReduced(cfg, nil, data, self, nil, nil, false, &events, &done, &stop)
}

// TestPlantedLinksAreNotFollowed runs commands that write through a link which
// an earlier run could have planted in a writable grant.
func TestPlantedLinksAreNotFollowed(t *testing.T) {
	for _, mode := range []struct {
		name string
		run  func(config.ExecConfig) error
	}{
		{"full", run},
		{"reduced", inReducedIsolation},
	} {
		t.Run(mode.name, func(t *testing.T) {
			if mode.name == "full" && isUserNamespaceRestricted() {
				t.Skip("user namespaces unavailable")
			}
			abi, _, errno := syscall.RawSyscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
			if mode.name == "reduced" && (errno != 0 || abi < 3) {
				t.Skip("Landlock filesystem rules unavailable")
			}
			for _, tc := range []struct {
				name     string
				absolute bool
				readable bool // the target is a read-only grant
				writable bool // the target is a writable grant
			}{
				{name: "relative"},
				{name: "absolute", absolute: true},
				{name: "relative into a read-only grant", readable: true},
				{name: "absolute into a read-only grant", absolute: true, readable: true},
				{name: "relative into a writable grant", writable: true},
				{name: "absolute into a writable grant", absolute: true, writable: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					root := linkedTree(t)
					in := func(p string) string { return filepath.Join(root, p) }
					if err := os.Mkdir(in("outside/cache"), 0o755); err != nil {
						t.Fatal(err)
					}
					target := "../outside"
					if tc.absolute {
						target = in("outside")
					}
					if err := os.Symlink(target, in("real/build")); err != nil {
						t.Fatal(err)
					}
					cfg := config.ExecConfig{
						Cmd:        "/bin/sh",
						Args:       []string{"-c", "echo x > " + in("real/own") + "; echo x > " + in("real/build/cache/planted")},
						WorkingDir: in("real"),
						ReadPaths:  baseReadPaths(),
						WritePaths: []string{in("real"), in("real/build/cache")},
						Env:        map[string]string{"PATH": "/usr/bin:/bin"},
					}
					if tc.readable {
						cfg.ReadPaths = append(cfg.ReadPaths, in("outside"))
					}
					if tc.writable {
						cfg.WritePaths = append(cfg.WritePaths, in("outside"))
					}
					_, stderr, _ := captureOutput(t, mode.run, cfg)
					if _, err := os.Stat(in("real/own")); err != nil {
						t.Errorf("the command could not write to its own grant: %v", err)
					}
					_, err := os.Stat(in("outside/cache/planted"))
					if written := err == nil; written != tc.writable {
						t.Errorf("written through the link: %v, want %v", written, tc.writable)
					}
					if warned := strings.Contains(stderr, "leads through a link to "+in("outside/cache")); warned == tc.writable {
						t.Errorf("warned about the link: %v, want %v", warned, !tc.writable)
					}
				})
			}

			t.Run("a link outside the writable grants", func(t *testing.T) {
				root := linkedTree(t)
				out := filepath.Join(root, "link/sub/out")
				captureOutput(t, mode.run, config.ExecConfig{
					Cmd:        "/bin/sh",
					Args:       []string{"-c", "echo x > " + out},
					WorkingDir: "/usr",
					ReadPaths:  baseReadPaths(),
					WritePaths: []string{filepath.Dir(out)},
					Env:        map[string]string{"PATH": "/usr/bin:/bin"},
				})
				if _, err := os.Stat(filepath.Join(root, "real/sub/out")); err != nil {
					t.Errorf("a write grant through a link did not work: %v", err)
				}
			})
		})
	}
}

func TestPathInRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a/b"), 0o755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"a/up": "../../../../../../tmp", "a/abs": "/a/b", "a/loop": "loop", "a/near": "b/../b",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{
		"/a/b/c": "a/b/c", "/a/up/x": "tmp/x", "/a/abs/x": "a/b/x", "/a/near": "a/b", "/a/loop": "a/loop", "/new/x": "new/x",
	} {
		if got := pathInRoot(root, path); got != filepath.Join(root, want) {
			t.Errorf("%s: got %s, want %s", path, got, want)
		}
	}
}

// TestGrantThroughRelativeLink grants a path that leads through a relative link
// into another writable grant.
func TestGrantThroughRelativeLink(t *testing.T) {
	root := linkedTree(t)
	if err := os.MkdirAll(filepath.Join(root, "outside/cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(root, "real/build")); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "real/build/cache")
	_, stderr, err := runSandbox(t, config.ExecConfig{
		Cmd: "/bin/sh", Args: []string{"-c", "echo x > " + cache + "/file"},
		ReadPaths:  baseReadPaths(),
		WritePaths: []string{filepath.Join(root, "real"), filepath.Join(root, "outside"), cache},
	})
	if err != nil || strings.Contains(stderr, "bind mount") {
		t.Errorf("%v, %q", err, stderr)
	}
	if _, err := os.Stat(filepath.Join(root, "outside/cache/file")); err != nil {
		t.Error(err)
	}
}

// TestSubmountEnforce checks that a mount below a read path is read-only in the
// sandbox, and that a write path below the read path stays writable. The
// mounts are checked, since Landlock refuses the write in any case.
func TestSubmountEnforce(t *testing.T) {
	dir := resolvePath(t.TempDir())
	for _, name := range []string{"sub", "work"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sub := filepath.Join(dir, "sub")
	if err := syscall.Mount("tmpfs", sub, "tmpfs", 0, "size=1m"); err != nil {
		t.Skipf("cannot mount: %v", err)
	}
	defer syscall.Unmount(sub, syscall.MNT_DETACH)
	for _, enforce := range []bool{false, true} {
		stdout, stderr, err := runSandbox(t, config.ExecConfig{
			Cmd: "cat", Args: []string{"/proc/self/mountinfo"}, SubmountEnforce: enforce,
			ReadPaths: append(baseReadPaths(), "/proc", dir), WritePaths: []string{filepath.Join(dir, "work")},
		})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stderr, "reduced isolation") {
			t.Skip("needs a mount namespace")
		}
		readOnly := func(path string) bool {
			for _, line := range strings.Split(stdout, "\n") {
				if f := strings.Fields(line); len(f) > 5 && f[4] == path {
					return strings.HasPrefix(f[5], "ro")
				}
			}
			t.Errorf("%s is not mounted", path)
			return false
		}
		if got := readOnly(sub); got != enforce {
			t.Errorf("submountEnforce %v: the mount below the read path is read-only: %v", enforce, got)
		}
		if readOnly(filepath.Join(dir, "work")) {
			t.Error("the write path is read-only")
		}
	}
}

// TestProcIsMounted checks that the sandbox has a /proc with its own processes.
func TestProcIsMounted(t *testing.T) {
	stdout, stderr, err := runSandbox(t, config.ExecConfig{
		Cmd: "/bin/sh", Args: []string{"-c", "readlink /proc/self && ls -d /proc/[0-9]* | wc -l"},
		ReadPaths: append(baseReadPaths(), "/proc"),
	})
	if strings.Contains(stderr, "reduced isolation") {
		t.Skip("needs a mount namespace")
	}
	if strings.Contains(stderr, "/proc is empty") {
		t.Skip("the kernel refuses to mount /proc here, as in a container that hides parts of it")
	}
	lines := strings.Fields(stdout)
	if err != nil || len(lines) != 2 {
		t.Fatalf("%v, %q", err, stdout)
	}
	if n, _ := strconv.Atoi(lines[1]); n < 1 || n > 5 {
		t.Errorf("%d processes are visible", n)
	}
}
