package httptrace

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// buildGoProgram builds a Linux program that uses crypto/tls.
func buildGoProgram(t *testing.T, arch string, flags ...string) string {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "main.go")
	program := "package main\n\nimport \"crypto/tls\"\n\nfunc main() {\n\tif c, err := tls.Dial(\"tcp\", \"localhost:1\", nil); err == nil {\n\t\tc.Write(nil)\n\t}\n}\n"
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "program")
	cmd := exec.Command("go", append(append([]string{"build", "-o", out}, flags...), source)...)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	return out
}

func openSymbols(t *testing.T, path string) *programSymbols {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	symbols, err := newProgramSymbols(file)
	if err != nil {
		t.Fatal(err)
	}
	return symbols
}

// TestProgramSymbols compares the offsets with those debug/elf gives. Stripping
// a program does not move its functions.
func TestProgramSymbols(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			t.Parallel()
			path := buildGoProgram(t, arch)
			symbols := openSymbols(t, path)
			file, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			all, err := file.Symbols()
			if err != nil {
				t.Fatal(err)
			}
			want := make(map[string]uint64)
			for _, s := range all {
				if elf.ST_TYPE(s.Info) == elf.STT_FUNC && (s.Name == goTLSWrite || s.Name == "main.main") {
					want[s.Name], _ = symbols.fileOffset(s.Value)
				}
			}
			got := symbols.find("main.main", goTLSWrite, "SSL_write", "main")
			if len(want) != 2 || len(got) != 2 || got["main.main"] != want["main.main"] || got[goTLSWrite] != want[goTLSWrite] {
				t.Errorf("found %#x, want %#x", got, want)
			}

			stripped := openSymbols(t, buildGoProgram(t, arch, "-ldflags=-s -w"))
			if found := stripped.find(goTLSWrite); len(found) != 0 {
				t.Fatalf("the program is not stripped: %#x", found)
			}
			if offset, ok := stripped.findGoTLSWrite(); !ok || offset != want[goTLSWrite] {
				t.Errorf("stripped: found %#x, %v, want %#x", offset, ok, want[goTLSWrite])
			}

			// Without the anchor no address may be trusted.
			stripped.entry++
			if offset, ok := stripped.findGoTLSWrite(); ok {
				t.Errorf("found %#x although the entry point does not match", offset)
			}

			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			checkHostileTables(t, data)
		})
	}
}

// checkHostileTables checks that the sizes a file declares do not decide how
// much is read, and that no offset in it can crash the engine.
func checkHostileTables(t *testing.T, program []byte) {
	t.Helper()
	var before, after runtime.MemStats
	headers := binary.LittleEndian.Uint64(program[40:])
	count := uint64(binary.LittleEndian.Uint16(program[60:]))
	for i := range count {
		for _, field := range []uint64{8, 24, 32, 40} {
			for _, value := range []uint64{0, 1 << 11, 2 << 30, 1 << 40, 1<<64 - 1} {
				hostile := slices.Clone(program[:len(program):len(program)])
				binary.LittleEndian.PutUint64(hostile[headers+i*sectionSize+field:], value)
				runtime.ReadMemStats(&before)
				if symbols, err := newProgramSymbols(sparseFile{hostile}); err == nil {
					symbols.findGoTLSWrite()
					symbols.findStrippedGoTLSWrite()
					symbols.find("SSL_write")
				}
				runtime.ReadMemStats(&after)
				if used := after.TotalAlloc - before.TotalAlloc; used > 8*maxTable {
					t.Fatalf("section %d, field %d = %#x: read %d MB", i, field, value, used>>20)
				}
			}
			if testing.Short() {
				break
			}
		}
	}
}

// sparseFile is a file that goes on with zeros after its data.
type sparseFile struct{ data []byte }

func (f sparseFile) ReadAt(p []byte, at int64) (int, error) {
	clear(p)
	if at < int64(len(f.data)) {
		copy(p, f.data[at:])
	}
	return len(p), nil
}

// FuzzProgramSymbols checks that no file can crash the engine.
func FuzzProgramSymbols(f *testing.F) {
	if own, err := os.ReadFile("/proc/self/exe"); err == nil {
		f.Add(own[:min(len(own), 4096)])
	}
	// A header, a segment and the sections of a stripped Go program.
	const names = "\x00.text\x00.gopclntab\x00.go.buildinfo\x00.shstrtab\x00"
	table := make([]byte, 200)
	binary.LittleEndian.PutUint32(table, goTable120)
	table[7] = 8
	for i, value := range []uint64{1, 0, 0, 72, 0, 0, 0, 110} {
		binary.LittleEndian.PutUint64(table[8+8*i:], value)
	}
	copy(table[73:], goTLSWrite)
	binary.LittleEndian.PutUint32(table[114:], 8)
	binary.LittleEndian.PutUint32(table[122:], 1)
	file := make([]byte, headerSize+segmentSize)
	copy(file, elf.ELFMAG+"\x02\x01\x01")
	binary.LittleEndian.PutUint16(file[16:], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint64(file[32:], headerSize)
	binary.LittleEndian.PutUint16(file[54:], segmentSize)
	binary.LittleEndian.PutUint16(file[56:], 1)
	binary.LittleEndian.PutUint16(file[58:], sectionSize)
	binary.LittleEndian.PutUint16(file[60:], 5)
	binary.LittleEndian.PutUint16(file[62:], 4)
	binary.LittleEndian.PutUint32(file[headerSize:], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(file[headerSize+4:], uint32(elf.PF_X))
	binary.LittleEndian.PutUint64(file[headerSize+32:], 1000)
	at := map[string]uint64{".gopclntab": uint64(len(file)), ".shstrtab": uint64(len(file) + len(table))}
	size := map[string]uint64{".gopclntab": uint64(len(table)), ".shstrtab": uint64(len(names))}
	file = append(append(file, table...), names...)
	binary.LittleEndian.PutUint64(file[40:], uint64(len(file)))
	file = append(file, make([]byte, sectionSize)...)
	for _, name := range []string{".text", ".gopclntab", ".go.buildinfo", ".shstrtab"} {
		header := make([]byte, sectionSize)
		binary.LittleEndian.PutUint32(header, uint32(strings.Index(names, name)))
		binary.LittleEndian.PutUint32(header[4:], uint32(elf.SHT_PROGBITS))
		binary.LittleEndian.PutUint64(header[24:], at[name])
		binary.LittleEndian.PutUint64(header[32:], size[name])
		file = append(file, header...)
	}
	f.Add(file)
	f.Fuzz(func(t *testing.T, data []byte) {
		if symbols, err := newProgramSymbols(bytes.NewReader(data)); err == nil {
			symbols.find(goTLSWrite, "SSL_write")
			symbols.findGoTLSWrite()
			symbols.findStrippedGoTLSWrite()
		}
	})
}

func TestProgramSymbolsOfOtherFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := newProgramSymbols(file); err == nil {
		t.Error("a script was accepted as an executable")
	}
}
