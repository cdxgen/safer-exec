//go:build linux || darwin

package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// systemProgramDirs are searched for a program name in addition to PATH.
var systemProgramDirs = []string{"/bin", "/usr/bin", "/usr/local/bin"}

// multiCallPrograms are single files that hold many commands and pick one by
// the name of the link they are started through.
var multiCallPrograms = []string{"busybox", "busybox.static", "toybox", "coreutils"}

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
	cfg    config.ExecConfig
	links  *linkFollower
	search []string // directories a program name is looked up in
	// installed are directories that only a blocked name is looked up in too.
	installed []string
	allowed   allowedPrograms
	refused   []refusedInterpreter
}

// refusedInterpreter is an interpreter that a script in a writable path names.
type refusedInterpreter struct {
	script, name string
	paths        []string // where the name was found
}

// resolveAllowExec returns the programs cfg allows: the command itself, every
// allowExec entry that blockExec does not name, and the interpreters that the
// #! lines of these programs ask for. An earlier run may have written a script in
// a writable path, so its #! line allows nothing outside the writable paths. A name stands for the programs of that
// name in PATH and in the system's program directories.
func resolveAllowExec(cfg config.ExecConfig, links *linkFollower) allowedPrograms {
	r := newProgramResolver(cfg, links)
	// The command may always start.
	if command := r.command(); command != "" {
		r.addFile(command, 0, true)
	}
	if hasWildcard(cfg.BlockExec) {
		return r.allowed
	}
	for _, entry := range cfg.AllowExec {
		if entry != "" && !r.add(entry) {
			warnf("allowExec: no program %q was found, or blockExec blocks it; it cannot be started", entry)
		}
	}
	for _, i := range r.refused {
		if !slices.ContainsFunc(i.paths, r.isAllowed) {
			warnf("allowExec: %s is in a writable path, and the program %q that it asks for is not. List %q as well to allow it.", i.script, i.name, i.name)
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

// installedProgramDirs returns directories that Homebrew and nvm install
// programs in. An app that was not started from a shell often has none of them
// in PATH, but its command can still start the programs there by their path. Not
// all of them exist.
func installedProgramDirs() []string {
	dirs := []string{"/sbin", "/usr/sbin", "/usr/local/sbin"}
	for _, prefix := range []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"} {
		// A formula that is not linked, such as node@22, is only below opt.
		kegs, _ := os.ReadDir(prefix + "/opt")
		dirs = append(dirs, prefix+"/bin", prefix+"/sbin")
		for _, keg := range kegs {
			dirs = append(dirs, filepath.Join(prefix, "opt", keg.Name(), "bin"))
		}
	}
	nvm := []string{os.Getenv("NVM_DIR")}
	if home, err := os.UserHomeDir(); err == nil {
		nvm = append(nvm, filepath.Join(home, ".nvm"))
	}
	for _, dir := range nvm {
		if !filepath.IsAbs(dir) {
			continue
		}
		versions := filepath.Join(dir, "versions/node")
		entries, _ := os.ReadDir(versions)
		for _, version := range entries {
			dirs = append(dirs, filepath.Join(versions, version.Name(), "bin"))
		}
	}
	return dirs
}

// newBlockedResolver returns a resolver for blockExec entries.
func newBlockedResolver(cfg config.ExecConfig) *programResolver {
	r := newProgramResolver(cfg, nil)
	r.installed = installedProgramDirs()
	return r
}

// lookupBlocked returns the paths that a blockExec entry stands for. A name is
// looked up as for allowExec, in the directories that allowExec lists, and among
// the programs that Homebrew and nvm installed.
func (r *programResolver) lookupBlocked(entry string) []string {
	if strings.Contains(entry, "/") {
		return []string{r.absolute(entry)}
	}
	dirs := slices.Clone(r.search)
	for _, allowed := range r.cfg.AllowExec {
		if strings.Contains(allowed, "/") {
			dirs = append(dirs, r.absolute(allowed))
		}
	}
	var paths []string
	for _, dir := range dirs {
		paths = append(paths, filepath.Join(dir, entry))
	}
	return dedupeStrings(append(paths, present(r.installed, entry)...))
}

// present returns the path of name in each of dirs that has it. There can be
// hundreds, and macOS is slow to answer, so several are asked at a time there. On
// Linux this runs under the memory limit of the command, which the threads would
// count against.
func present(dirs []string, name string) []string {
	workers := 8
	if runtime.GOOS == "linux" {
		workers = 1
	}
	has := make([]bool, len(dirs))
	look := func(first int) {
		for i := first; i < len(dirs); i += workers {
			_, err := os.Lstat(filepath.Join(dirs[i], name))
			has[i] = err == nil
		}
	}
	var wg sync.WaitGroup
	for w := 1; w < workers; w++ {
		wg.Go(func() { look(w) })
	}
	look(0)
	wg.Wait()
	var paths []string
	for i, dir := range dirs {
		if has[i] {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	return paths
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
func (r *programResolver) add(entry string) bool {
	if strings.Contains(entry, "/") {
		return r.addPath(r.absolute(entry))
	}
	found := false
	for _, dir := range r.search {
		path := filepath.Join(dir, entry)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			found = r.addPath(path) || found
		}
	}
	return found
}

// allowedExecutable returns path and, where links lead somewhere else, its
// resolved form. A link that an earlier run may have planted, to have another
// program allowed, is followed only to a program that the same run could have
// written. For any other such link the result is empty.
func (f *linkFollower) allowedExecutable(path string) []string {
	real, planted := f.follow(path)
	if real == filepath.Clean(path) {
		return []string{path}
	}
	if planted && !withinAny(real, f.writableFrom(path)) {
		warnf("allowed executable %s leads through a link in a writable path to %s; it is not followed. Pass the real path to allow it.", path, real)
		return nil
	}
	return []string{path, real}
}

// writableFrom returns the directories that a run could write to when it could
// write to the ones that path leads through.
func (f *linkFollower) writableFrom(path string) []string {
	if _, granted := followLinks(path, f.granted); granted || withinAny(path, f.granted) {
		return f.writable
	}
	return slices.Concat(f.writable, f.plantable)
}

// addPath allows the program at path, or every program below it when it is a
// directory. Seatbelt and Landlock both check the file that links lead to, so
// that is the one listed.
func (r *programResolver) addPath(path string) bool {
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
		r.addFile(real, 0, false)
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

// isAllowed reports whether path may start.
func (r *programResolver) isAllowed(path string) bool {
	return slices.Contains(r.allowed.files, path) || withinAny(path, r.allowed.dirs)
}

// addFile allows one file and what it needs to start. A trusted file is one that
// the caller asked to run, and its #! line is followed wherever it leads.
func (r *programResolver) addFile(path string, depth int, trusted bool) {
	if slices.Contains(r.allowed.files, path) {
		return
	}
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return
	}
	r.allowed.files = append(r.allowed.files, path)
	if depth >= maxInterpreterDepth {
		return
	}
	for _, name := range append(interpreters(path), platformHelpers(path)...) {
		r.addInterpreter(path, name, depth+1, trusted)
	}
}

// addInterpreter allows the program that the file script names as the one that
// runs it.
func (r *programResolver) addInterpreter(script, name string, depth int, trusted bool) {
	candidates := []string{name}
	if !strings.Contains(name, "/") {
		candidates = nil
		for _, dir := range r.search {
			candidates = append(candidates, filepath.Join(dir, name))
		}
	}
	planted := !trusted && withinAny(script, r.links.writeRoots)
	var refused []string
	for _, path := range candidates {
		forms := r.links.allowedExecutable(path)
		if len(forms) == 0 || slices.ContainsFunc(forms, r.blocked) {
			continue
		}
		real := forms[len(forms)-1]
		info, err := os.Stat(real)
		switch {
		case err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0:
		case planted && !withinAny(real, r.links.writableFrom(script)) && !harmlessInterpreter(path, real):
			refused = append(refused, real)
		default:
			r.addFile(real, depth, trusted)
		}
	}
	if len(refused) > 0 {
		r.refused = append(r.refused, refusedInterpreter{script, name, refused})
	}
}

// harmlessInterpreter reports whether any file may ask for the program at path,
// with the real path real: env, which only starts other programs, and the
// dynamic loader of the system. Where env is one command of a multi-call
// program, it would allow the others too.
func harmlessInterpreter(path, real string) bool {
	return path == "/usr/bin/env" && filepath.Base(real) == "env" || isProgramLoader(path)
}

// openProgram opens the program at path for reading. It returns nil for anything
// but a regular file: opening a named pipe would wait for a writer.
func openProgram(path string) *os.File {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil
	}
	return f
}

// interpreters returns the programs that the #! line of a script names: the
// interpreter and, when that is env, the program env starts.
func interpreters(path string) []string {
	f := openProgram(path)
	if f == nil {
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
