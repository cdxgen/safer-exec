//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// engineProc is an engine process that runs while the test signals it.
type engineProc struct {
	cmd         *exec.Cmd
	out, errOut bytes.Buffer
	done        chan struct{}
}

// startEngine starts an engine process. With leader set it leads a process
// group of its own, as it does under the Node runner. wrapper, if given, is a
// shell script that starts the engine as "$0".
func startEngine(t *testing.T, cfg config.ExecConfig, leader bool, wrapper ...string) *engineProc {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := &engineProc{done: make(chan struct{})}
	p.cmd = exec.Command(os.Args[0])
	if len(wrapper) > 0 {
		p.cmd = exec.Command("/bin/sh", "-c", wrapper[0], os.Args[0])
	}
	p.cmd.Env = append(os.Environ(), "SAFER_EXEC_TEST_ENGINE=1")
	p.cmd.Stdin = bytes.NewReader(data)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.errOut
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: leader}
	// A command that is left running keeps the output pipes open.
	p.cmd.WaitDelay = 500 * time.Millisecond
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.done
	})
	return p
}

func (p *engineProc) wait(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		t.Fatalf("the engine did not end")
	}
	return p.cmd.ProcessState.ExitCode()
}

// scratch gives the engine a temporary directory of its own and returns it
// together with a writable directory for the command.
func scratch(t *testing.T) (tmp, work string) {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tmp, work = filepath.Join(resolved, "tmp"), filepath.Join(resolved, "work")
	for _, dir := range []string{tmp, work} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", tmp)
	return tmp, work
}

func checkNoTempFiles(t *testing.T, tmp string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(tmp, "safer-exec-*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range left {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			t.Errorf("left behind: %s", filepath.Base(path))
		}
	}
}

// recordedPIDs waits until the command has written count PIDs to file. Whatever
// of them still runs at the end of the test is killed.
func recordedPIDs(t *testing.T, file string, count int) []int {
	t.Helper()
	var pids []int
	t.Cleanup(func() {
		data, _ := os.ReadFile(file)
		for _, field := range strings.Fields(string(data)) {
			if pid, err := strconv.Atoi(field); err == nil && processRuns(pid) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		data, _ := os.ReadFile(file)
		pids = pids[:0]
		for _, field := range strings.Fields(string(data)) {
			pid, err := strconv.Atoi(field)
			if err == nil {
				pids = append(pids, pid)
			}
		}
		if len(pids) >= count && bytes.HasSuffix(data, []byte("\n")) {
			return pids
		}
		if time.Now().After(deadline) {
			t.Fatalf("the command recorded %d of %d processes", len(pids), count)
		}
	}
}

// processRuns reports whether pid is a sleep that has not ended.
func processRuns(pid int) bool {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	const zombie = 5
	return err == nil && int(p.Proc.P_pid) == pid && p.Proc.P_stat != zombie &&
		unix.ByteSliceToString(p.Proc.P_comm[:]) == "sleep"
}

func checkGone(t *testing.T, pids []int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for _, pid := range pids {
		for processRuns(pid) && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if processRuns(pid) {
			t.Errorf("process %d still runs", pid)
		}
	}
}

// sleepers starts a background child, and one whose parent exits at once, then
// waits. Their PIDs go to the file "pids" in work.
func sleepers(work string) config.ExecConfig {
	pids := filepath.Join(work, "pids")
	return config.ExecConfig{
		Cmd: "/bin/sh",
		Args: []string{"-c", "echo x > " + filepath.Join(work, "made") + "; /bin/sleep 30 & echo $! >> " + pids +
			"; (/bin/sleep 30 & echo $! >> " + pids + "); wait"},
		WritePaths: []string{work},
		EnableDiff: true,
	}
}

func TestRun_FailingRunsRemoveTheirFiles(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		timeout      int
		want         int
	}{
		{"failure", "exit 3", 0, 3},
		{"signal", "kill -KILL $$", 0, 137},
		{"timeout", "/bin/sleep 30", 500, 124},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp, _ := scratch(t)
			code, _, stderr := runEngine(t, config.ExecConfig{Cmd: "/bin/sh", Args: []string{"-c", tc.script}, TimeoutMs: tc.timeout})
			if code != tc.want {
				t.Errorf("exit code %d, want %d: %s", code, tc.want, stderr)
			}
			checkNoTempFiles(t, tmp)
		})
	}
}

func TestRun_DiffOfStoppedCommand(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		timeout      int
		diff         bool
	}{
		{"success", "", 0, true},
		{"signal", "; kill -TERM $$", 0, true},
		{"timeout", "; /bin/sleep 30", 1000, true},
		{"failure", "; exit 1", 0, false},
		{"failure with the timeout's code", "; exit 124", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, work := scratch(t)
			_, stdout, stderr := runEngine(t, config.ExecConfig{
				Cmd:        "/bin/sh",
				Args:       []string{"-c", "echo x > " + filepath.Join(work, "made") + tc.script},
				WritePaths: []string{work},
				EnableDiff: true,
				TimeoutMs:  tc.timeout,
			})
			if got := strings.Contains(stdout, "FSDIFF:") && strings.Contains(stdout, "made"); got != tc.diff {
				t.Errorf("diff written: %v, want %v: %q %s", got, tc.diff, stdout, stderr)
			}
		})
	}
}

func TestRun_TimeoutKillsDescendants(t *testing.T) {
	for _, leader := range []bool{true, false} {
		t.Run("leader="+strconv.FormatBool(leader), func(t *testing.T) {
			_, work := scratch(t)
			cfg := sleepers(work)
			count := 2
			if !leader {
				// The child whose parent has exited can only be told apart by
				// the process group of an engine that leads one.
				cfg.Args = []string{"-c", "/bin/sh -c '/bin/sleep 30 & echo $! >> " + filepath.Join(work, "pids") + "; wait' & wait"}
				count = 1
			}
			cfg.TimeoutMs = 1500
			p := startEngine(t, cfg, leader)
			pids := recordedPIDs(t, filepath.Join(work, "pids"), count)
			if code := p.wait(t); code != 124 {
				t.Errorf("exit code %d, want 124: %s", code, p.errOut.String())
			}
			checkGone(t, pids)
		})
	}
}

// The timeout arrives while the command is still starting processes.
func TestRun_TimeoutKillsProcessesForkedMeanwhile(t *testing.T) {
	_, work := scratch(t)
	pids := filepath.Join(work, "pids")
	p := startEngine(t, config.ExecConfig{
		Cmd: "/bin/sh",
		Args: []string{"-c", "i=0; while [ $i -lt 300 ]; do /bin/sh -c '/bin/sleep 30 & echo $! >> " + pids +
			"; wait' & i=$((i+1)); done; wait"},
		WritePaths: []string{work},
		TimeoutMs:  400,
	}, true)
	if code := p.wait(t); code != 124 {
		t.Errorf("exit code %d, want 124: %s", code, p.errOut.String())
	}
	checkGone(t, recordedPIDs(t, pids, 1))
}

// A signal that arrives while the command starts programs leaves none of them,
// also not one that was being forked at that moment.
func TestRun_SignalWhileTheCommandForks(t *testing.T) {
	marker := "31." + strconv.Itoa(os.Getpid())
	t.Cleanup(func() { _ = exec.Command("/usr/bin/pkill", "-9", "-f", "sleep "+marker).Run() })
	_, work := scratch(t)
	for round := range 25 {
		var running sync.WaitGroup
		for i := range 8 {
			started := filepath.Join(work, fmt.Sprintf("%d-%d", round, i))
			p := startEngine(t, config.ExecConfig{
				Cmd: "/bin/sh",
				Args: []string{"-c", ": > " + started + "; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do /bin/sleep " +
					marker + " & done; wait"},
				WritePaths:    []string{work},
				DieWithParent: true,
			}, true)
			running.Go(func() {
				for range 5000 {
					if _, err := os.Stat(started); err == nil {
						break
					}
					time.Sleep(time.Millisecond)
				}
				time.Sleep(time.Duration((round+i)%12) * time.Millisecond)
				_ = p.cmd.Process.Signal(syscall.SIGTERM)
				<-p.done
			})
		}
		running.Wait()
	}
	if out, err := exec.Command("/usr/bin/pgrep", "-f", "sleep "+marker).Output(); err == nil {
		t.Errorf("still running: %s", strings.Fields(string(out)))
	}
}

func TestRun_SignalToTheEngine(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			tmp, work := scratch(t)
			cfg := sleepers(work)
			cfg.DieWithParent = true
			p := startEngine(t, cfg, true)
			pids := recordedPIDs(t, filepath.Join(work, "pids"), 2)
			if err := p.cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if code := p.wait(t); code != 128+int(sig) {
				t.Errorf("exit code %d, want %d: %s", code, 128+int(sig), p.errOut.String())
			}
			checkGone(t, pids)
			checkNoTempFiles(t, tmp)
			if out := p.out.String(); !strings.Contains(out, "FSDIFF:") || !strings.Contains(out, "made") {
				t.Errorf("no diff of the stopped command: %q", out)
			}
		})
	}
}

// A terminal sends Ctrl-C to the whole group. The shell ends, but the children
// it has in the background ignore the signal.
func TestRun_SignalToTheProcessGroup(t *testing.T) {
	tmp, work := scratch(t)
	cfg := sleepers(work)
	cfg.DieWithParent = true
	p := startEngine(t, cfg, true)
	pids := recordedPIDs(t, filepath.Join(work, "pids"), 2)
	if err := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t); code != 130 {
		t.Errorf("exit code %d, want 130: %s", code, p.errOut.String())
	}
	checkGone(t, pids)
	checkNoTempFiles(t, tmp)
}

// The parent takes the reader of the engine's output with it. The engine leads
// a process group, as it does under the Node wrapper.
func TestRun_ParentDies(t *testing.T) {
	tmp, work := scratch(t)
	cfg := sleepers(work)
	cfg.DieWithParent = true
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	parent := exec.Command("/bin/sh", "-c", `set -m; "$0" & wait`, os.Args[0])
	parent.Env = append(os.Environ(), "SAFER_EXEC_TEST_ENGINE=1")
	parent.Stdin = bytes.NewReader(data)
	parent.Stdout, parent.Stderr = writer, writer
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	pids := recordedPIDs(t, filepath.Join(work, "pids"), 2)
	reader.Close()
	_ = parent.Process.Kill()
	_ = parent.Wait()
	checkGone(t, pids)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if left, _ := filepath.Glob(filepath.Join(tmp, "safer-exec-profile-*")); len(left) == 0 {
			break
		}
	}
	checkNoTempFiles(t, tmp)
}

// A command that ends by itself leaves nothing running with dieWithParent.
func TestRun_BackgroundProcessEndsWithTheCommand(t *testing.T) {
	for _, die := range []bool{true, false} {
		_, work := scratch(t)
		file := filepath.Join(work, "pids")
		p := startEngine(t, config.ExecConfig{
			Cmd:           "/bin/sh",
			Args:          []string{"-c", `/bin/sleep 60 >/dev/null 2>&1 & echo $! > "$0"`, file},
			WritePaths:    []string{work},
			DieWithParent: die,
		}, true)
		if code := p.wait(t); code != 0 {
			t.Fatalf("exit code %d: %s", code, p.errOut.String())
		}
		pids := recordedPIDs(t, file, 1)
		if die {
			checkGone(t, pids)
		} else if !processRuns(pids[0]) {
			t.Error("the process was stopped although dieWithParent is off")
		}
	}
}

func TestRun_SignalWithoutDieWithParent(t *testing.T) {
	tmp, work := scratch(t)
	p := startEngine(t, sleepers(work), true)
	pids := recordedPIDs(t, filepath.Join(work, "pids"), 2)
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t); code != 143 {
		t.Errorf("exit code %d, want 143: %s", code, p.errOut.String())
	}
	for _, pid := range pids {
		if !processRuns(pid) {
			t.Errorf("process %d was stopped", pid)
		}
	}
	checkNoTempFiles(t, tmp)
}

func TestRun_IgnoredSignalStaysIgnored(t *testing.T) {
	_, work := scratch(t)
	pids := filepath.Join(work, "pids")
	p := startEngine(t, config.ExecConfig{
		Cmd:           "/bin/sh",
		Args:          []string{"-c", "/bin/sleep 1 & echo $! > " + pids + "; wait"},
		WritePaths:    []string{work},
		DieWithParent: true,
	}, true, `trap "" HUP; exec "$0"`)
	recordedPIDs(t, pids, 1)
	if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t); code != 0 {
		t.Errorf("exit code %d, want 0: %s", code, p.errOut.String())
	}
}

func TestRun_ReportModesStopTheCommand(t *testing.T) {
	for _, mode := range []string{"learn", "dry run"} {
		for _, sig := range []syscall.Signal{0, syscall.SIGTERM} {
			name, want := mode+", timeout", 124
			if sig != 0 {
				name, want = mode+", signal", 128+int(sig)
			}
			t.Run(name, func(t *testing.T) {
				tmp, work := scratch(t)
				pids := filepath.Join(work, "pids")
				cfg := config.ExecConfig{
					Cmd:           "/bin/sh",
					Args:          []string{"-c", "/bin/sleep 30 & echo $! > " + pids + "; wait"},
					WritePaths:    []string{work},
					EnableLearn:   mode == "learn",
					EnableDryRun:  mode == "dry run",
					DieWithParent: true,
					TimeoutMs:     1500,
				}
				// The dry run denies every write, so it cannot record the PID.
				if cfg.EnableDryRun {
					cfg.Args = []string{"-c", "/bin/sleep 30 & wait"}
				}
				if sig != 0 {
					cfg.TimeoutMs = 60000
				}
				started := time.Now()
				p := startEngine(t, cfg, true)
				var children []int
				if cfg.EnableLearn {
					children = recordedPIDs(t, pids, 1)
				} else {
					children = waitForSleep(t, p.cmd.Process.Pid)
				}
				if sig != 0 {
					if err := p.cmd.Process.Signal(sig); err != nil {
						t.Fatal(err)
					}
				}
				if code := p.wait(t); code != want {
					t.Errorf("exit code %d, want %d: %s", code, want, p.errOut.String())
				}
				if took := time.Since(started); took > 15*time.Second {
					t.Errorf("the run took %v", took)
				}
				checkGone(t, children)
				checkNoTempFiles(t, tmp)
			})
		}
	}
}

// waitForSleep returns the sleep processes in the group that engine leads.
func waitForSleep(t *testing.T, engine int) []int {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		procs, err := processTable()
		if err != nil {
			t.Fatal(err)
		}
		var found []int
		for _, p := range procs {
			if pid := int(p.Proc.P_pid); int(p.Eproc.Pgid) == engine && processRuns(pid) {
				found = append(found, pid)
			}
		}
		if len(found) > 0 {
			t.Cleanup(func() {
				for _, pid := range found {
					if processRuns(pid) {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
				}
			})
			return found
		}
	}
	t.Fatal("the command did not start")
	return nil
}

func TestCommandProcesses(t *testing.T) {
	proc := func(pid, ppid, pgid int, start int64) unix.KinfoProc {
		var p unix.KinfoProc
		p.Proc.P_pid, p.Eproc.Ppid, p.Eproc.Pgid = int32(pid), int32(ppid), int32(pgid)
		p.Proc.P_starttime.Sec = start
		return p
	}
	procs := []unix.KinfoProc{
		proc(100, 50, 100, 10), // the engine
		proc(101, 100, 100, 11),
		proc(103, 102, 100, 12), // listed before its parent
		proc(102, 101, 100, 12),
		proc(104, 1, 100, 12),   // an orphan of the command
		proc(105, 104, 105, 13), // its child, in another group
		proc(106, 1, 100, 9),    // older than the engine
		proc(107, 50, 100, 12),  // another program of the pipeline
		proc(108, 1, 108, 12),   // an orphan of someone else
		proc(1, 0, 1, 0),
	}
	got := commandProcesses(procs, 100, 101, nil)
	slices.Sort(got)
	if want := []int{101, 102, 103, 104, 105}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// The command has ended and its PID is reused by another process.
	procs[1] = proc(101, 1, 101, 20)
	if got := commandProcesses(procs, 100, 101, map[int]bool{102: true}); slices.Contains(got, 101) {
		t.Errorf("a process that is not the engine's child was taken for the command: %v", got)
	}
	// An engine that does not lead its group cannot tell the orphans apart.
	procs[0] = proc(100, 50, 50, 10)
	if got := commandProcesses(procs, 100, 999, nil); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}
