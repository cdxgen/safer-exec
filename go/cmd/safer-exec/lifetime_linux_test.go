//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

const envTestEngine = "SAFER_EXEC_TEST_ENGINE"

type testEngineRun struct {
	Config  config.ExecConfig
	Reduced bool
}

// TestHelperEngine turns the test binary into an engine, so that the tests
// below can signal and kill one.
func TestHelperEngine(t *testing.T) {
	raw := os.Getenv(envTestEngine)
	if raw == "" {
		t.Skip("helper for the lifetime tests")
	}
	os.Unsetenv(envTestEngine)
	var r testEngineRun
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	if r.Reduced {
		userNamespacesRestricted = func() bool { return true }
	}
	var exitErr *ExitError
	switch err := run(r.Config); {
	case errors.As(err, &exitErr):
		os.Exit(exitErr.Code)
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

type testEngine struct {
	cmd    *exec.Cmd
	stdout *bufio.Reader
	marker string
}

var markers int

// startEngine starts an engine that runs script with sh, in its own process
// group as the Node wrapper does, and waits until the script prints "ready".
// MARK in the script becomes a duration for `sleep` that is unique to the run,
// by which the processes of the run are found. With a parent, a shell stands
// between the test and the engine.
func startEngine(t *testing.T, r testEngineRun, script string, parent bool) *testEngine {
	t.Helper()
	markers++
	marker := fmt.Sprintf("30.%d%03d", os.Getpid(), markers)
	r.Config.Cmd = "sh"
	r.Config.Args = []string{"-c", strings.ReplaceAll(script, "MARK", marker)}
	r.Config.ReadPaths = baseReadPaths()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{os.Args[0], "-test.run=^TestHelperEngine$"}
	if parent {
		argv = append([]string{"sh", "-c", `"$0" "$@"; true`}, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), envTestEngine+"="+string(data))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, in, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = in, stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	in.Close()
	e := &testEngine{cmd: cmd, stdout: bufio.NewReader(out), marker: marker}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		for _, pid := range processesWith(marker) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		out.Close()
		if t.Failed() {
			data, _ := os.ReadFile(stderr.Name())
			t.Logf("engine stderr: %s", data)
		}
	})
	_ = out.SetReadDeadline(time.Now().Add(20 * time.Second))
	for {
		line, err := e.stdout.ReadString('\n')
		if line == "ready\n" {
			return e
		}
		if err != nil {
			t.Fatalf("the command did not start: %v", err)
		}
	}
}

// exitCode waits for the engine and returns its exit code.
func (e *testEngine) exitCode(t *testing.T) int {
	t.Helper()
	done := make(chan struct{})
	go func() { _ = e.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not end")
	}
	return exitCodeOf(e.cmd.ProcessState)
}

// processesWith returns the running processes that have text in their
// command line.
func processesWith(text string) []int {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	var pids []int
	for _, dir := range dirs {
		data, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		if strings.Contains(strings.ReplaceAll(string(data), "\x00", " "), text) {
			var pid int
			fmt.Sscan(filepath.Base(dir), &pid)
			pids = append(pids, pid)
		}
	}
	return pids
}

func wantGone(t *testing.T, text string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(processesWith(text)) > 0 {
		if time.Now().After(deadline) {
			t.Errorf("processes %v of the run are still alive", processesWith(text))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// lifetimeModes lists the ways a command is run.
func lifetimeModes(t *testing.T, each func(t *testing.T, r testEngineRun)) {
	for _, reduced := range []bool{false, true} {
		for _, reaper := range []bool{false, true} {
			t.Run(fmt.Sprintf("reduced=%v/reaper=%v", reduced, reaper), func(t *testing.T) {
				if !reduced && isUserNamespaceRestricted() {
					t.Skip("user namespaces unavailable")
				}
				each(t, testEngineRun{Reduced: reduced, Config: config.ExecConfig{
					UseReaper: reaper, NewSession: true,
				}})
			})
		}
	}
}

// A command with a child in its own session, and one that left it.
const lifetimeScript = "sleep MARK & setsid sh -c 'echo ready; exec sleep MARK' & wait"

// TestLifetime_DieWithParent ends the engine, or its parent, in each way and
// expects every process of the run to end with it.
func TestLifetime_DieWithParent(t *testing.T) {
	lifetimeModes(t, func(t *testing.T, r testEngineRun) {
		r.Config.DieWithParent = true
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGKILL} {
			t.Run(sig.String(), func(t *testing.T) {
				e := startEngine(t, r, lifetimeScript, false)
				if err := e.cmd.Process.Signal(sig); err != nil {
					t.Fatal(err)
				}
				if code := e.exitCode(t); code != 128+int(sig) {
					t.Errorf("exit code %d, want %d", code, 128+int(sig))
				}
				wantGone(t, e.marker)
			})
		}
		t.Run("group killed", func(t *testing.T) {
			e := startEngine(t, r, lifetimeScript, false)
			if err := syscall.Kill(-e.cmd.Process.Pid, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			e.exitCode(t)
			wantGone(t, e.marker)
		})
		t.Run("group killed without newSession", func(t *testing.T) {
			r := r
			r.Config.NewSession = false
			e := startEngine(t, r, lifetimeScript, false)
			if err := syscall.Kill(-e.cmd.Process.Pid, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			e.exitCode(t)
			wantGone(t, e.marker)
		})
		t.Run("parent killed", func(t *testing.T) {
			e := startEngine(t, r, lifetimeScript, true)
			if err := e.cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			e.exitCode(t)
			wantGone(t, e.marker)
		})
	})
}

// TestLifetime_ParentThreadEnds starts the engine from a thread that ends. The
// kernel sends the parent death signal then too, but the parent still lives.
func TestLifetime_ParentThreadEnds(t *testing.T) {
	r := testEngineRun{Reduced: true, Config: config.ExecConfig{DieWithParent: true, NewSession: true}}
	started := make(chan *testEngine, 1)
	go func() {
		defer close(started)
		runtime.LockOSThread() // never unlocked, so the thread ends with this
		started <- startEngine(t, r, "echo ready; sleep 1; exit 7", false)
	}()
	e := <-started
	if e == nil {
		t.FailNow()
	}
	if code := e.exitCode(t); code != 7 {
		t.Errorf("exit code %d, want 7", code)
	}
}

// TestLifetime_SurvivesWithoutDieWithParent checks that the command outlives
// an engine killed alone, and that the kill of the process group at a timeout
// still reaches a command that has left the group.
func TestLifetime_SurvivesWithoutDieWithParent(t *testing.T) {
	lifetimeModes(t, func(t *testing.T, r testEngineRun) {
		e := startEngine(t, r, lifetimeScript, false)
		if err := e.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		e.exitCode(t)
		time.Sleep(500 * time.Millisecond)
		if len(processesWith("echo ready")) == 0 {
			t.Error("the command ended with the engine")
		}
	})
}

// TestLifetime_TimeoutReachesNewSession kills the engine's process group, as
// the wrapper does at a timeout.
func TestLifetime_TimeoutReachesNewSession(t *testing.T) {
	lifetimeModes(t, func(t *testing.T, r testEngineRun) {
		// exec leaves one process, which is in its own session.
		e := startEngine(t, r, "echo ready; exec sleep MARK", false)
		if err := syscall.Kill(-e.cmd.Process.Pid, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		e.exitCode(t)
		wantGone(t, e.marker)
	})
}

// TestLifetime_StopRunsCleanup checks that a stopped run still reports what
// the command changed, and leaves no file of the engine behind.
func TestLifetime_StopRunsCleanup(t *testing.T) {
	if isUserNamespaceRestricted() {
		t.Skip("the filesystem diff needs full isolation")
	}
	dir, temp := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", temp)
	e := startEngine(t, testEngineRun{Config: config.ExecConfig{
		DieWithParent: true, EnableDiff: true, WritePaths: []string{dir},
	}}, fmt.Sprintf("echo x > %s/made; echo ready; sleep MARK", dir), false)
	_ = e.cmd.Process.Signal(syscall.SIGTERM)
	rest := make(chan string, 1)
	go func() {
		var all strings.Builder
		_, _ = e.stdout.WriteTo(&all)
		rest <- all.String()
	}()
	if code := e.exitCode(t); code != 143 {
		t.Errorf("exit code %d, want 143", code)
	}
	if out := <-rest; !strings.Contains(out, "FSDIFF:") || !strings.Contains(out, "made") {
		t.Errorf("no filesystem diff: %q", out)
	}
	if left, _ := filepath.Glob(filepath.Join(temp, "safer-exec-config-*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// TestLifetime_UnsandboxedRuns covers the commands that learning mode and a
// dry run start.
func TestLifetime_UnsandboxedRuns(t *testing.T) {
	for name, cfg := range map[string]config.ExecConfig{
		"learn":  {EnableLearn: true, DieWithParent: true},
		"dryrun": {EnableDryRun: true, DieWithParent: true},
	} {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
			t.Run(name+"/"+sig.String(), func(t *testing.T) {
				cfg := cfg
				cfg.PolicyFilePath = filepath.Join(t.TempDir(), "policy.json")
				e := startEngine(t, testEngineRun{Config: cfg}, "echo ready; exec sleep MARK", false)
				_ = e.cmd.Process.Signal(sig)
				if code := e.exitCode(t); code != 128+int(sig) {
					t.Errorf("exit code %d, want %d", code, 128+int(sig))
				}
				wantGone(t, e.marker)
				if _, err := os.Stat(cfg.PolicyFilePath); err == nil {
					t.Error("the policy of a stopped run was written")
				}
			})
		}
	}
}

// TestRun_SignalIsNamed checks that both modes say which signal an exit code
// stands for.
func TestRun_SignalIsNamed(t *testing.T) {
	for _, reduced := range []bool{false, true} {
		t.Run(fmt.Sprintf("reduced=%v", reduced), func(t *testing.T) {
			if reduced {
				userNamespacesRestricted = func() bool { return true }
				defer func() { userNamespacesRestricted = isUserNamespaceRestricted }()
			}
			_, stderr, err := runSandbox(t, config.ExecConfig{
				Cmd: "sh", Args: []string{"-c", "sh -c 'kill -KILL $$'; exit $?"}, ReadPaths: baseReadPaths(),
			})
			wantExitCode(t, err, 137)
			if !strings.Contains(stderr, "signal 9 (SIGKILL)") {
				t.Errorf("the signal is not named: %q", stderr)
			}
		})
	}
}
