//go:build linux

package main

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// programLoaders match the dynamic loaders of glibc and musl.
var programLoaders = []string{"/lib/ld-linux*.so.*", "/lib64/ld-linux*.so.*", "/lib/ld-musl-*.so.1"}

func platformProgramDirs() []string { return nil }

// isProgramLoader reports whether path is the dynamic loader of the system.
func isProgramLoader(path string) bool {
	return slices.ContainsFunc(programLoaders, func(pattern string) bool {
		match, _ := filepath.Match(pattern, path)
		return match
	})
}

// platformHelpers returns the dynamic loader of an ELF program. The kernel
// opens it for execution too.
func platformHelpers(path string) []string {
	f := openProgram(path)
	if f == nil {
		return nil
	}
	defer f.Close()
	if loader := elfLoader(f); filepath.IsAbs(loader) {
		return []string{loader}
	}
	return nil
}

// elfLoader returns the dynamic loader that an ELF program names, or "". It
// reads the program headers only: an earlier run may have written the program,
// and debug/elf allocates as much memory as the file asks for.
func elfLoader(r io.ReaderAt) string {
	read := func(offset, size uint64) []byte {
		data := make([]byte, size)
		if n, _ := r.ReadAt(data, int64(offset&(1<<63-1))); n < len(data) {
			return nil
		}
		return data
	}
	header := read(0, 52)
	if header == nil || string(header[:4]) != elf.ELFMAG {
		return ""
	}
	var order binary.ByteOrder = binary.LittleEndian
	if elf.Data(header[elf.EI_DATA]) == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	// Where the headers of 32-bit and 64-bit files keep the same fields.
	word := func(b []byte, at int) uint64 { return uint64(order.Uint32(b[at:])) }
	table, sizeAt, offsetAt, lengthAt, entry := uint64(0), 42, 4, 16, uint64(32)
	if elf.Class(header[elf.EI_CLASS]) == elf.ELFCLASS64 {
		if header = read(0, 64); header == nil {
			return ""
		}
		word = func(b []byte, at int) uint64 { return order.Uint64(b[at:]) }
		table, sizeAt, offsetAt, lengthAt, entry = word(header, 32), 54, 8, 32, 56
	} else {
		table = word(header, 28)
	}
	if uint64(order.Uint16(header[sizeAt:])) != entry {
		return ""
	}
	for i := range uint64(order.Uint16(header[sizeAt+2:])) {
		segment := read(table+i*entry, entry)
		if segment == nil {
			return ""
		}
		if elf.ProgType(order.Uint32(segment)) == elf.PT_INTERP {
			name := read(word(segment, offsetAt), min(word(segment, lengthAt), 4096))
			return strings.TrimRight(string(name), "\x00")
		}
	}
	return ""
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

	allowed := resolveAllowExec(cfg, grantFollower(cfg))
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
