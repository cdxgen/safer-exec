//go:build linux || darwin

package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// systemProgramDirs are searched for a program name in addition to PATH.
var systemProgramDirs = []string{"/bin", "/usr/bin", "/usr/local/bin"}

// maxInterpreterDepth bounds the chain of #! lines that is followed. The Linux
// kernel gives up after five.
const maxInterpreterDepth = 5

// allowedPrograms are the programs a run with allowExec may start: single files,
// and directories below which every program is allowed.
type allowedPrograms struct {
	files, dirs []string
}

// hasWildcard checks if a slice contains the "*" wildcard.
func hasWildcard(items []string) bool {
	for _, item := range items {
		if item == "*" {
			return true
		}
	}
	return false
}

// allowExecActive reports whether cfg limits the programs that may start. The
// "*" entry allows every program.
func allowExecActive(cfg config.ExecConfig) bool {
	return len(cfg.AllowExec) > 0 && !hasWildcard(cfg.AllowExec)
}

// programResolver turns the allowExec list of a run into file paths.
type programResolver struct {
	cfg     config.ExecConfig
	links   *linkFollower
	search  []string // directories a program name is looked up in
	allowed allowedPrograms
}

// resolveAllowExec returns the programs cfg allows: the command itself, every
// allowExec entry that blockExec does not name, and the interpreters that the
// #! lines of these programs ask for. A name stands for the programs of that
// name in PATH and in the system's program directories.
func resolveAllowExec(cfg config.ExecConfig, links *linkFollower) allowedPrograms {
	r := newProgramResolver(cfg, links)
	// The command may always start.
	if command := r.command(); command != "" {
		r.addFile(command, 0)
	}
	if hasWildcard(cfg.BlockExec) {
		return r.allowed
	}
	for _, entry := range cfg.AllowExec {
		if entry != "" && !r.add(entry, 0) {
			warnf("allowExec: no program %q was found, or blockExec blocks it; it cannot be started", entry)
		}
	}
	return r.allowed
}

func newProgramResolver(cfg config.ExecConfig, links *linkFollower) *programResolver {
	r := &programResolver{cfg: cfg, links: links}
	path := os.Getenv("PATH")
	if p, ok := cfg.Env["PATH"]; ok {
		path = p
	}
	for _, dir := range slices.Concat(filepath.SplitList(path), systemProgramDirs, platformProgramDirs()) {
		if filepath.IsAbs(dir) {
			r.search = append(r.search, filepath.Clean(dir))
		}
	}
	return r
}

// command returns the real path of the command, found as the engine finds it.
func (r *programResolver) command() string {
	command := r.cfg.Cmd
	if found, err := exec.LookPath(command); err == nil {
		command = found
	}
	if command == "" {
		return ""
	}
	return resolvePath(r.absolute(command))
}

// absolute returns path relative to the directory the command runs in.
func (r *programResolver) absolute(path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	dir := r.cfg.WorkingDir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	return filepath.Join(dir, path)
}

// add allows the programs that a path or a name stands for, and reports whether
// there are any.
func (r *programResolver) add(entry string, depth int) bool {
	if strings.Contains(entry, "/") {
		return r.addPath(r.absolute(entry), depth)
	}
	found := false
	for _, dir := range r.search {
		path := filepath.Join(dir, entry)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			found = r.addPath(path, depth) || found
		}
	}
	return found
}

// allowedExecutable returns path and, where links lead somewhere else, its
// resolved form. A link in a writable grant is followed only to a program that
// is writable as well: an earlier run may have planted it to have another
// program allowed. For any other such link the result is empty.
func (f *linkFollower) allowedExecutable(path string) []string {
	real, planted := f.follow(path)
	if real == filepath.Clean(path) {
		return []string{path}
	}
	if planted && !withinAny(real, f.writeRoots) {
		warnf("allowed executable %s leads through a link in a writable path to %s; it is not followed. Pass the real path to allow it.", path, real)
		return nil
	}
	return []string{path, real}
}

// addPath allows the program at path, or every program below it when it is a
// directory. Seatbelt and Landlock both check the file that links lead to, so
// that is the one listed.
func (r *programResolver) addPath(path string, depth int) bool {
	forms := r.links.allowedExecutable(path)
	if len(forms) == 0 || slices.ContainsFunc(forms, r.blocked) {
		return false
	}
	real := forms[len(forms)-1]
	info, err := os.Lstat(real)
	switch {
	case err != nil:
		return false
	case info.IsDir():
		if !slices.Contains(r.allowed.dirs, real) {
			r.allowed.dirs = append(r.allowed.dirs, real)
		}
		return true
	case info.Mode().IsRegular():
		r.addFile(real, depth)
		return true
	}
	return false
}

// blocked reports whether blockExec names path. It takes precedence over
// allowExec.
func (r *programResolver) blocked(path string) bool {
	return slices.ContainsFunc(r.cfg.BlockExec, func(entry string) bool {
		if filepath.IsAbs(entry) {
			return withinAny(path, []string{filepath.Clean(entry), resolvePath(entry)})
		}
		return entry == filepath.Base(path)
	})
}

// addFile allows one file and what it needs to start.
func (r *programResolver) addFile(path string, depth int) {
	if slices.Contains(r.allowed.files, path) {
		return
	}
	r.allowed.files = append(r.allowed.files, path)
	if depth >= maxInterpreterDepth {
		return
	}
	for _, name := range append(interpreters(path), platformHelpers(path)...) {
		r.add(name, depth+1)
	}
}

// interpreters returns the programs that the #! line of a script names: the
// interpreter and, when that is env, the program env starts.
func interpreters(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	line, err := bufio.NewReader(io.LimitReader(f, 4096)).ReadString('\n')
	if err != nil && err != io.EOF {
		return nil
	}
	rest, ok := strings.CutPrefix(line, "#!")
	fields := strings.Fields(rest)
	if !ok || len(fields) == 0 || !filepath.IsAbs(fields[0]) {
		return nil
	}
	names := fields[:1:1]
	if filepath.Base(fields[0]) != "env" {
		return names
	}
	args := fields[1:]
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if split, ok := strings.CutPrefix(arg, "-S"); ok {
			arg = split
		} else if split, ok := strings.CutPrefix(arg, "--split-string="); ok {
			arg = split
		}
		switch {
		case arg == "-u" || arg == "-C" || arg == "-P":
			// These options take the next word as their value.
			args = args[min(1, len(args)):]
		case arg == "" || strings.HasPrefix(arg, "-") || strings.Contains(arg, "="):
		default:
			return append(names, arg)
		}
	}
	return names
}
