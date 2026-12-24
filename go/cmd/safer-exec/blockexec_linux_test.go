//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// TestBlockExecStopsChildren runs a shell that starts a blocked program in
// several ways, and a program that is not blocked.
func TestBlockExecStopsChildren(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/usr/bin/id", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	script := "/usr/bin/id && echo by-path; /bin/id && echo by-other-mount; " + dir + "/link && echo by-link; " +
		"for l in /lib/ld-linux*.so.* /lib64/ld-linux*.so.* /lib/ld-musl*; do test -e $l && $l /usr/bin/id && echo by-loader; done; " +
		"head -n 1 /usr/bin/id >/dev/null && echo readable; :"
	for _, tc := range []struct {
		name    string
		block   []string
		allow   []string
		blocked bool
	}{
		{"nothing", nil, nil, false},
		{"another program", []string{"tail", "no-such-program"}, nil, false},
		{"a name", []string{"id"}, nil, true},
		{"a path", []string{"/usr/bin/id"}, nil, true},
		{"a path through the other mount", []string{"/bin/id"}, nil, true},
		{"a link", []string{filepath.Join(dir, "link")}, nil, true},
		{"a program in an allowed directory", []string{"id"}, []string{"/usr/bin"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, err := runSandbox(t, config.ExecConfig{
				Cmd: "/bin/sh", Args: []string{"-c", script},
				ReadPaths: append(baseReadPaths(), dir), BlockExec: tc.block, AllowExec: tc.allow,
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(stderr, "reduced isolation") {
				if tc.blocked && tc.allow == nil && !strings.Contains(stderr, "blockExec is not enforced") {
					t.Error("no warning in reduced isolation")
				}
				t.Skip("needs a mount namespace")
			}
			if !strings.Contains(stdout, "readable") {
				t.Error("the program is not readable")
			}
			for _, way := range []string{"by-path", "by-other-mount", "by-link", "by-loader"} {
				if ran := strings.Contains(stdout, way); ran == tc.blocked {
					t.Errorf("%s: ran is %v, want %v", way, ran, !tc.blocked)
				}
			}
		})
	}
}

// TestBlockedLastProgram checks that the exit code 126, which a shell returns for
// a blocked program, does not make the engine run the command once more in
// reduced isolation.
func TestBlockedLastProgram(t *testing.T) {
	for _, strict := range []bool{false, true} {
		stdout, stderr, err := runSandbox(t, config.ExecConfig{
			Cmd: "/bin/sh", Args: []string{"-c", "echo started; /usr/bin/id"},
			ReadPaths: baseReadPaths(), BlockExec: []string{"id"}, Strict: strict,
		})
		if strings.Contains(stderr, "reduced isolation") || err != nil && strings.Contains(err.Error(), "unavailable") {
			t.Skip("needs a mount namespace")
		}
		var exit *ExitError
		if !errors.As(err, &exit) || exit.Code != 126 {
			t.Errorf("strict %v: got %v, want exit code 126", strict, err)
		}
		if stdout != "started\n" {
			t.Errorf("strict %v: got output %q", strict, stdout)
		}
	}
}

func TestBlockedPrograms(t *testing.T) {
	root := resolvePath(t.TempDir())
	in := func(p string) string { return filepath.Join(root, p) }
	for _, p := range []string{"bin", "work"} {
		if err := os.Mkdir(in(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"bin/tool", "bin/shell", "bin/busybox", "bin/safer-exec-rt", "work/safer-exec-rt"} {
		if err := os.WriteFile(in(p), []byte("binary"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"bin/alias": "tool", "bin/bsh": "shell", "bin/applet": "busybox"} {
		if err := os.Symlink(target, in(link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name             string
		block            []string
		programs, shared []string
	}{
		{"a name and a link to the same file", []string{"tool", "alias"}, []string{"bin/tool"}, nil},
		{"a directory", []string{in("bin")}, []string{"bin"}, nil},
		{"a missing program", []string{"no-such-program", ""}, nil, nil},
		{"a link to the command", []string{"bsh"}, nil, nil},
		{"one command of a multi-call program", []string{"applet"}, nil, []string{"bin/applet"}},
		{"the multi-call program itself", []string{in("bin/busybox")}, []string{"bin/busybox"}, nil},
		{"the engine", []string{"safer-exec-rt", in("work/safer-exec-rt")}, []string{"bin/safer-exec-rt"}, nil},
		{"everything", []string{"*", "tool"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			programs, shared := blockedPrograms(config.ExecConfig{
				Cmd: in("bin/shell"), BlockExec: tc.block, WorkingDir: in("work"), WritePaths: []string{in("work")},
				Env: map[string]string{"PATH": in("bin")},
			})
			for i := range tc.programs {
				tc.programs[i] = in(tc.programs[i])
			}
			for i := range tc.shared {
				tc.shared[i] = in(tc.shared[i])
			}
			if !slices.Equal(programs, tc.programs) || !slices.Equal(shared, tc.shared) {
				t.Errorf("programs %q, shared %q\nwant %q and %q", programs, shared, tc.programs, tc.shared)
			}
		})
	}
}

func TestParseMounts(t *testing.T) {
	got := parseMounts("36 35 98:0 /usr/bin /with\\040space rw,noatime master:1 - ext3 /dev/root rw\n\nshort line\n")
	if want := (mountTable{{"98:0", "/usr/bin", "/with space"}}); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
