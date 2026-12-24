//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

func TestInterpreters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "script")
	for line, want := range map[string][]string{
		"#!/bin/sh -e\necho":                     {"/bin/sh"},
		"#! /usr/bin/env node\n":                 {"/usr/bin/env", "node"},
		"#!/usr/bin/env -S node --flag\n":        {"/usr/bin/env", "node"},
		"#!/usr/bin/env -Snode --flag\n":         {"/usr/bin/env", "node"},
		"#!/usr/bin/env -i -u HOME A=b python\n": {"/usr/bin/env", "python"},
		"#!/usr/bin/env -u":                      {"/usr/bin/env"},
		"#!/usr/bin/env":                         {"/usr/bin/env"},
		"#!node\n":                               nil,
		"#!\n":                                   nil,
		"echo\n":                                 nil,
		"":                                       nil,
	} {
		if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := interpreters(path); !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}

func TestResolveAllowExec(t *testing.T) {
	root := resolvePath(t.TempDir())
	in := func(p string) string { return filepath.Join(root, p) }
	write := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(in(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(in(p), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		t.Helper()
		if err := os.Symlink(target, in(p)); err != nil {
			t.Fatal(err)
		}
	}
	write("bin/runtime", "binary")
	write("lib/tool.js", "#!"+in("bin/launcher")+"\n")
	write("bin/launcher", "#!"+in("bin/runtime")+"\n")
	link("../lib/tool.js", "bin/tool")
	write("bin/loop", "#!"+in("bin/loop")+"\n")
	write("work/local", "binary")
	link("local", "work/near")
	link(in("bin/runtime"), "work/planted")
	link(in("bin"), "work/plantedbin")
	write("bin/notes", "text")
	if err := os.Chmod(in("bin/notes"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Files that an earlier run may have written.
	write("work/script", "#!"+in("bin/runtime")+"\n")
	write("work/unlock", "#!/\n")
	write("work/chain", "#!"+in("work/local")+"\n")
	if err := syscall.Mkfifo(in("work/pipe"), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		allow       []string
		block       []string
		files, dirs []string
	}{
		{name: "a name is found in PATH, with its target and interpreters", allow: []string{"tool"},
			files: []string{"lib/tool.js", "bin/launcher", "bin/runtime"}},
		{name: "a path", allow: []string{in("bin/runtime")}, files: []string{"bin/runtime"}},
		{name: "a path relative to the working directory", allow: []string{"./local"}, files: []string{"work/local"}},
		{name: "a directory", allow: []string{in("bin")}, dirs: []string{"bin"}},
		{name: "a script that is its own interpreter", allow: []string{"loop"}, files: []string{"bin/loop"}},
		{name: "a missing program", allow: []string{"no-such-program"}},
		{name: "a file that is not executable", allow: []string{"notes"}},
		{name: "a blocked name", allow: []string{"runtime"}, block: []string{"runtime"}},
		{name: "a blocked link target", allow: []string{"tool"}, block: []string{in("lib/tool.js")}},
		{name: "a blocked directory", allow: []string{"runtime"}, block: []string{in("bin")}},
		{name: "a blocked interpreter", allow: []string{"tool"}, block: []string{"runtime"},
			files: []string{"lib/tool.js", "bin/launcher"}},
		{name: "everything blocked", allow: []string{"runtime"}, block: []string{"*"}},
		{name: "a planted link", allow: []string{in("work/planted")}},
		{name: "a planted link to a directory", allow: []string{in("work/plantedbin/runtime")}},
		{name: "a writable link to a writable program", allow: []string{in("work/near")}, files: []string{"work/local"}},
		{name: "a writable script does not allow its interpreter", allow: []string{in("work/script")}, files: []string{"work/script"}},
		{name: "a writable script with a listed interpreter", allow: []string{in("work/script"), "runtime"},
			files: []string{"work/script", "bin/runtime"}},
		{name: "a writable script with a writable interpreter", allow: []string{in("work/chain")}, files: []string{"work/chain", "work/local"}},
		{name: "a directory as the interpreter", allow: []string{in("work/unlock")}, files: []string{"work/unlock"}},
		{name: "a named pipe", allow: []string{in("work/pipe")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.ExecConfig{
				AllowExec:  tc.allow,
				BlockExec:  tc.block,
				WorkingDir: in("work"),
				Env:        map[string]string{"PATH": in("bin") + ":relative"},
				WritePaths: []string{in("work")},
			}
			got := resolveAllowExec(cfg, newLinkFollower(cfg))
			want := func(paths []string) []string {
				var out []string
				for _, p := range paths {
					out = append(out, in(p))
				}
				return out
			}
			if !slices.Equal(got.files, want(tc.files)) || !slices.Equal(got.dirs, want(tc.dirs)) {
				t.Errorf("files %q, dirs %q\nwant %q and %q", got.files, got.dirs, tc.files, tc.dirs)
			}
		})
	}

	t.Run("the command and its interpreters are always allowed", func(t *testing.T) {
		got := resolveAllowExec(config.ExecConfig{Cmd: in("bin/tool"), AllowExec: []string{"no-such-program"}}, &linkFollower{})
		want := []string{in("lib/tool.js"), in("bin/launcher"), in("bin/runtime")}
		if !slices.Equal(got.files, want) {
			t.Errorf("got %q, want %q", got.files, want)
		}
	})
}

// TestAllowedExecutable checks that a link is followed only to a program that
// the run that may have planted the link could have written.
func TestAllowedExecutable(t *testing.T) {
	root := resolvePath(t.TempDir())
	in := func(p string) string { return filepath.Join(root, p) }
	for _, dir := range []string{"proj/nm", "bin"} {
		if err := os.MkdirAll(in(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"proj/nm/deploy": "../deploy", "proj/tool": "deploy", "proj/bin": "../bin", "proj/nm/out": in("bin"),
	} {
		if err := os.Symlink(target, in(link)); err != nil {
			t.Fatal(err)
		}
	}
	// nm/out is a grant that leads out of the grants, and is refused.
	f := newLinkFollower(config.ExecConfig{WritePaths: []string{in("proj/nm"), in("proj/nm/out")}}, in("proj"))
	for path, want := range map[string]bool{
		"proj/tool":      true,  // a link in the working directory to a file there
		"proj/nm/deploy": false, // a link in a writable grant to a file outside it
		"proj/bin/x":     false,
		"proj/nm/out/x":  false,
		"bin/x":          true,
	} {
		if got := f.allowedExecutable(in(path)); (len(got) > 0) != want {
			t.Errorf("%s: %q", path, got)
		}
	}
}

func TestRelativeGrants(t *testing.T) {
	root := resolvePath(t.TempDir())
	t.Chdir(root)
	if err := os.MkdirAll("out", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../victim", "out/build"); err != nil {
		t.Fatal(err)
	}
	f := newLinkFollower(config.ExecConfig{WritePaths: []string{"out"}})
	if real, ok := f.check("write path", "out/build/cache", f.writable); ok {
		t.Errorf("a planted link was followed to %s", real)
	}
}

// contentOf returns the content of the files one after another. The test is
// skipped when one is missing, since a sandbox cannot show it then.
func contentOf(t *testing.T, files ...string) string {
	t.Helper()
	var all strings.Builder
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil || len(data) == 0 {
			t.Skipf("%s has no content here: %v", file, err)
		}
		all.Write(data)
	}
	return all.String()
}

// A short PATH, as an app gets that no shell started, does not hide the programs
// of nvm from blockExec, and does not allow them either.
func TestLookupBlocked_InstalledPrograms(t *testing.T) {
	home := t.TempDir()
	node := filepath.Join(home, ".nvm/versions/node/v24.0.0/bin/node")
	if err := os.MkdirAll(filepath.Dir(node), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(node, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("NVM_DIR", "")
	t.Setenv("PATH", "/usr/bin:/bin")
	cfg := config.ExecConfig{Cmd: "/bin/sh"}
	if got := newBlockedResolver(cfg).lookupBlocked("node"); !slices.Contains(got, node) {
		t.Errorf("%s is not among %q", node, got)
	}
	cfg.AllowExec = []string{"node"}
	if slices.Contains(resolveAllowExec(cfg, newLinkFollower(cfg)).files, resolvePath(node)) {
		t.Error("allowExec looked in the folder of nvm")
	}
}
