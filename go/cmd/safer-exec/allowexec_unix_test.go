//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"slices"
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveAllowExec(config.ExecConfig{
				AllowExec:  tc.allow,
				BlockExec:  tc.block,
				WorkingDir: in("work"),
				Env:        map[string]string{"PATH": in("bin") + ":relative"},
			}, &linkFollower{writeRoots: []string{in("work")}})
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
