//go:build linux

package main

import (
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// programLoaders match the dynamic loaders of glibc and musl.
var programLoaders = []string{"/lib/ld-linux*.so.*", "/lib64/ld-linux*.so.*", "/lib/ld-musl-*.so.1"}

func platformProgramDirs() []string { return nil }

// platformHelpers returns the dynamic loader of an ELF program. The kernel
// opens it for execution too.
func platformHelpers(path string) []string {
	f, err := elf.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_INTERP {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(prog.Open(), 4096))
		if err != nil {
			return nil
		}
		return []string{strings.TrimRight(string(data), "\x00")}
	}
	return nil
}

// applyLandlockExec limits the programs that this thread and its children can
// start to the ones allowExec permits. It uses a ruleset of its own that covers
// nothing but execution, so the grants for reading and writing do not widen it.
// Landlock checks the program, its #! interpreter and its dynamic loader. It
// does not check libraries, nor a program that the loader is told to read.
func applyLandlockExec(cfg config.ExecConfig) error {
	if !allowExecActive(cfg) {
		return nil
	}
	abi, _, errno := syscall.RawSyscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 || abi < 1 {
		return errors.New("the kernel does not provide Landlock (Linux 5.13 or later, enabled at boot)")
	}

	links := &linkFollower{}
	for _, p := range cfg.WritePaths {
		if p != "" {
			links.writeRoots = append(links.writeRoots, filepath.Clean(p), resolvePath(p))
		}
	}
	allowed := resolveAllowExec(cfg, links)
	if len(allowed.dirs) > 0 {
		for _, pattern := range programLoaders {
			loaders, _ := filepath.Glob(pattern)
			allowed.files = append(allowed.files, loaders...)
		}
	}

	attr := landlockRulesetAttr{HandledAccessFS: landlockAccessFSExecute}
	// Kernels before ABI 4 know only the first field, and accept the longer
	// structure because the rest of it is zero.
	ruleset, _, errno := syscall.RawSyscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("create ruleset: %w", errno)
	}
	defer syscall.Close(int(ruleset))
	for _, p := range append(allowed.files, allowed.dirs...) {
		if err := addLandlockPathBeneath(int(ruleset), landlockAccessFSExecute, p); err != nil {
			warnf("allowExec: %s cannot be started: %v", p, err)
		}
	}
	if _, _, errno := syscall.RawSyscall(sysLandlockRestrictSelf, ruleset, 0, 0); errno != 0 {
		return fmt.Errorf("restrict self: %w", errno)
	}
	return nil
}
