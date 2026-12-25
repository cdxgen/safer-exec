//go:build linux || openbsd

// Where an inner process (--init or --init-reduced) puts the restrictions in
// place, it also writes the isolation record, right before it executes the
// command. The engine passes it what it needs in SAFER_EXEC_INNER, never in the
// config, which therefore cannot ask for a contract. Whether the command was
// started and how it ended reaches the engine on a pipe that the command does
// not inherit: the inner process writes to it before and after the exec, and on
// Linux the supervisor, which the command cannot see, writes the command's exit
// status.

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const envInner = "SAFER_EXEC_INNER"

// fileID names a file on this host.
type fileID struct{ Dev, Ino uint64 }

func identify(path string) (fileID, bool) {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil {
		return fileID{}, false
	}
	return fileID{uint64(st.Dev), uint64(st.Ino)}, true
}

// innerState is what the engine tells the inner process.
type innerState struct {
	Accept   []string `json:"accept,omitempty"`
	Limits   limits   `json:"limits"`
	Missing  []string `json:"missing,omitempty"`
	Notes    []string `json:"notes,omitempty"`
	StatusFd int      `json:"statusFd,omitempty"`
	// Published is set when the engine wrote the isolation record itself.
	Published bool `json:"published,omitempty"`
	// Report is the path of the report file, with what it and its directory
	// are on this host.
	Report    string `json:"report,omitempty"`
	ReportID  fileID `json:"reportId"`
	ReportDir fileID `json:"reportDir"`
}

var (
	// reportPath is the report file of this run, or "".
	reportPath innerState
	// statusFd is the pipe to the engine in an inner process, or -1.
	statusFd = -1
	// innerProcess is set in an inner process of a run under contract 2.
	innerProcess bool
)

// statusPipe carries the fate of the command to the engine.
type statusPipe struct{ r, w *os.File }

// newStatusPipe attaches the inner state and a status pipe to cmd, which starts
// an inner process. It returns nil for a run under contract 1.
//
// The variable is set for every run, because the inner process's environment
// holds variables of the config, and a config must not be able to pass the
// state itself. Of two values of a variable the process gets the last.
func newStatusPipe(cmd *exec.Cmd) (*statusPipe, error) {
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	if !contract2.enabled() {
		cmd.Env = append(cmd.Env, envInner+"=")
		return nil, nil
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("creating status pipe: %w", err)
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, w)
	state := reportPath
	contract2.mu.Lock()
	state.Accept, state.Missing, state.Notes = contract2.accept, slices.Clone(contract2.missing), slices.Clone(contract2.notes)
	state.Published, state.Limits = contract2.published, contract2.limits
	contract2.mu.Unlock()
	state.StatusFd = 2 + len(cmd.ExtraFiles)
	data, err := json.Marshal(state)
	if err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	cmd.Env = append(cmd.Env, envInner+"="+string(data))
	return &statusPipe{r, w}, nil
}

func (p *statusPipe) close() {
	if p != nil {
		p.r.Close()
		p.w.Close()
	}
}

// collect records what the pipe says. It must be called after the process that
// it was attached to has ended.
func (p *statusPipe) collect() {
	if p == nil {
		return
	}
	p.w.Close()
	// A process that the command left behind holds no end of the pipe. The
	// deadline covers the unexpected.
	_ = p.r.SetReadDeadline(time.Now().Add(2 * time.Second))
	var data []byte
	buf := make([]byte, 256)
	for len(data) < 4096 {
		n, err := p.r.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			break
		}
	}
	p.r.Close()

	var ready, failed bool
	signal := 0
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case line == "R":
			ready = true
		case line == "F":
			failed = true
		case strings.HasPrefix(line, "S "):
			signal, _ = strconv.Atoi(line[2:])
		}
	}
	if !ready {
		return
	}
	// The inner process published the isolation record before it said so.
	contract2.mu.Lock()
	contract2.published = true
	contract2.mu.Unlock()
	if failed {
		return
	}
	commandStarted()
	if signal != 0 {
		commandSignal(signal)
	}
}

// adoptInner takes over the state that the engine passed to this inner
// process.
func adoptInner() {
	v := os.Getenv(envInner)
	os.Unsetenv(envInner)
	if v == "" {
		return
	}
	var state innerState
	if json.Unmarshal([]byte(v), &state) != nil {
		return
	}
	contract2.active = true
	innerProcess = true
	contract2.accept, contract2.missing, contract2.notes = state.Accept, state.Missing, state.Notes
	contract2.published, contract2.limits = state.Published, state.Limits
	reportPath = state
	if state.StatusFd > 2 {
		syscall.CloseOnExec(state.StatusFd)
		statusFd = state.StatusFd
	}
}

func writeStatus(fd int, line string) {
	if fd >= 0 {
		_, _ = unix.Write(fd, []byte(line+"\n"))
	}
}
