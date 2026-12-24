//go:build linux

package main

import (
	"bytes"
	"debug/elf"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// TestELFLoader compares elfLoader with debug/elf and checks that no value in
// the headers can crash it.
func TestELFLoader(t *testing.T) {
	data, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	want := ""
	for _, prog := range file.Progs {
		if prog.Type == elf.PT_INTERP {
			name, _ := io.ReadAll(prog.Open())
			want = strings.TrimRight(string(name), "\x00")
		}
	}
	if got := elfLoader(bytes.NewReader(data)); got != want || got == "" {
		t.Errorf("loader = %q, want %q", got, want)
	}
	for at := range 64 + 13*56 {
		for _, value := range []byte{0, 1, 2, 0x7f, 0xff} {
			old := data[at]
			data[at] = value
			elfLoader(bytes.NewReader(data))
			elfLoader(bytes.NewReader(data[:at]))
			data[at] = old
		}
	}
}

// TestAllowExecRestrictsPrograms runs a shell that starts one program allowExec
// names and one that it does not.
func TestAllowExecRestrictsPrograms(t *testing.T) {
	script := "/usr/bin/head -n 1 /dev/null && echo allowed; /usr/bin/id && echo unexpected; :"
	base := config.ExecConfig{Cmd: "/bin/sh", Args: []string{"-c", script}, ReadPaths: baseReadPaths()}
	for _, tc := range []struct {
		name       string
		allow      []string
		head, idOK bool
	}{
		{"no list", nil, true, true},
		{"every program", []string{"*"}, true, true},
		{"a name", []string{"head"}, true, false},
		{"another name", []string{"tail"}, false, false},
		{"a directory", []string{"/usr/bin"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.AllowExec = tc.allow
			stdout, stderr, err := runSandbox(t, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(stderr, "allowExec is not enforced") {
				t.Skip("Landlock is not available")
			}
			if got := strings.Contains(stdout, "allowed"); got != tc.head {
				t.Errorf("head ran: %v, want %v", got, tc.head)
			}
			if got := strings.Contains(stdout, "unexpected"); got != tc.idOK {
				t.Errorf("id ran: %v, want %v", got, tc.idOK)
			}
		})
	}
}
