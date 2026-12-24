//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// System calls that change mounts, besides mount and pivot_root. They have the
// same numbers on every architecture.
const (
	sysOPEN_TREE     = 428
	sysMOVE_MOUNT    = 429
	sysFSOPEN        = 430
	sysFSPICK        = 433
	sysMOUNT_SETATTR = 442
)

// multiCallPrograms are single files that hold many commands and pick one by
// the name of the link they are started through.
var multiCallPrograms = []string{"busybox", "busybox.static", "toybox", "coreutils"}

// namesEngine reports whether a blockExec entry names safer-exec itself. The
// wrapper adds such entries to every run.
func namesEngine(entry string) bool {
	base := filepath.Base(entry)
	return base == "safer-exec" || strings.HasPrefix(base, "safer-exec-rt")
}

// blockedPrograms returns the files and directories that the blockExec entries
// of cfg stand for, and the entries that cannot be blocked without blocking
// other commands as well. A name stands for the programs of that name in PATH
// and in the system's program directories. Links are resolved, since the file
// they lead to is what has to be blocked.
//
// The result is empty for "*", which the seccomp filter enforces.
func blockedPrograms(cfg config.ExecConfig) (programs, shared []string) {
	if hasWildcard(cfg.BlockExec) {
		return nil, nil
	}
	resolver := newProgramResolver(cfg, nil)
	command := resolver.command()
	writable := grantFollower(cfg).writeRoots
	for _, entry := range cfg.BlockExec {
		if entry == "" {
			continue
		}
		candidates := []string{resolver.absolute(entry)}
		if !strings.Contains(entry, "/") {
			candidates = nil
			for _, dir := range resolver.search {
				candidates = append(candidates, filepath.Join(dir, entry))
			}
		}
		for _, path := range candidates {
			real := resolvePath(path)
			info, err := os.Lstat(real)
			switch {
			case err != nil || !info.IsDir() && !info.Mode().IsRegular():
			case slices.Contains(programs, real) || slices.Contains(shared, path):
			case namesEngine(entry) && withinAny(real, writable):
				// A mount point cannot be removed, so a package manager could
				// not update a copy of safer-exec in the project. A nested
				// engine stays inside this sandbox in any case.
			case real != path && slices.Contains(multiCallPrograms, filepath.Base(real)):
				shared = append(shared, path)
			case real == command:
				warnf("blocked executable %q is a link to the command %q, which stays allowed", path, real)
			default:
				programs = append(programs, real)
			}
		}
	}
	return programs, shared
}

// applyBlockExec makes the programs that blockExec names non-executable in the
// mount namespace of the sandbox. Every program is mounted onto itself with
// noexec, so it stays readable, but neither the kernel nor the dynamic loader
// starts it. It has to run after the new root is in place and before Landlock,
// which refuses changes to the mounts.
func applyBlockExec(cfg config.ExecConfig) error {
	programs, shared := blockedPrograms(cfg)
	var errs []error
	for _, path := range shared {
		errs = append(errs, fmt.Errorf("%s shares its file with other commands", path))
	}
	if len(programs) == 0 {
		return errors.Join(errs...)
	}
	mounts, err := readMounts()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, program := range programs {
		for _, path := range mounts.aliases(program) {
			if err := mountNoexec(path); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", path, err))
			}
		}
	}
	return errors.Join(errs...)
}

// mountNoexec mounts path onto itself without the right to execute, and does the
// same for every mount below it.
func mountNoexec(path string) error {
	if err := syscall.Mount(path, path, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return err
	}
	mounts, err := readMounts()
	if err != nil {
		return err
	}
	for _, m := range mounts {
		if !withinAny(m.point, []string{path}) {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(m.point, &st); err != nil {
			return err
		}
		flags := readOnlyRemountFlags(int64(st.Flags)) | syscall.MS_NOEXEC
		if st.Flags&syscall.MS_RDONLY == 0 {
			flags &^= syscall.MS_RDONLY
		}
		if err := syscall.Mount("", m.point, "", flags, ""); err != nil {
			return err
		}
	}
	return nil
}

// mountEntry is one line of /proc/self/mountinfo.
type mountEntry struct {
	device string // major:minor
	root   string // the directory of the filesystem that is mounted
	point  string // where it is mounted
}

type mountTable []mountEntry

func readMounts() (mountTable, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return parseMounts(string(data)), nil
}

func parseMounts(data string) mountTable {
	var table mountTable
	for _, line := range strings.Split(data, "\n") {
		if fields := strings.Fields(line); len(fields) >= 5 {
			table = append(table, mountEntry{fields[2], unescapeMountField(fields[3]), unescapeMountField(fields[4])})
		}
	}
	return table
}

// aliases returns path and the other paths of the same file. The sandbox mounts
// each grant separately, so with /bin a link to /usr/bin on the host, a program
// is reachable through two mounts.
func (t mountTable) aliases(path string) []string {
	out := []string{path}
	want, err := os.Stat(path)
	if err != nil {
		return out
	}
	// The mount that holds path is the deepest one, and the last of several at
	// the same place.
	var holder mountEntry
	for _, m := range t {
		if withinAny(path, []string{m.point}) && len(m.point) >= len(holder.point) {
			holder = m
		}
	}
	if holder.point == "" {
		return out
	}
	inFilesystem := filepath.Join(holder.root, strings.TrimPrefix(path, strings.TrimSuffix(holder.point, "/")))
	for _, m := range t {
		if m.device != holder.device || !withinAny(inFilesystem, []string{m.root}) {
			continue
		}
		alias := filepath.Join(m.point, strings.TrimPrefix(inFilesystem, strings.TrimSuffix(m.root, "/")))
		if got, err := os.Stat(alias); err == nil && os.SameFile(got, want) && !slices.Contains(out, alias) {
			out = append(out, alias)
		}
	}
	return out
}

// warnUnenforcedBlockExec reports the blockExec entries that reduced isolation
// cannot enforce for the programs that the command starts. Without a mount
// namespace only an allowExec list can keep them from running.
func warnUnenforcedBlockExec(cfg config.ExecConfig) {
	cfg.BlockExec = slices.DeleteFunc(slices.Clone(cfg.BlockExec), namesEngine)
	if len(cfg.BlockExec) == 0 {
		return
	}
	listsDir := slices.ContainsFunc(cfg.AllowExec, func(entry string) bool {
		info, err := os.Stat(entry)
		return strings.Contains(entry, "/") && err == nil && info.IsDir()
	})
	if allowExecActive(cfg) && !listsDir {
		return
	}
	if programs, shared := blockedPrograms(cfg); len(programs)+len(shared) > 0 {
		warnf("blockExec is not enforced for child processes in reduced isolation, they can start: %s. Use allowExec to list the programs that may run.", strings.Join(append(programs, shared...), ", "))
	}
}
