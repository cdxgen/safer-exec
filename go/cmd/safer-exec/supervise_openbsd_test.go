//go:build openbsd

package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// engine returns the command that runs cfg, for a test that handles its streams.
func engine(t *testing.T, cfg config.ExecConfig) *exec.Cmd {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "--init")
	cmd.Env = append(os.Environ(), "SAFER_EXEC_CONFIG="+string(data))
	return cmd
}

// waitGone fails the test when the process is still there after a moment.
func waitGone(t *testing.T, pid int) {
	t.Helper()
	for range 40 {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("process %d is still running", pid)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func readPid(t *testing.T, line string) int {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// sleeper starts a child, prints its PID and its own, and waits.
const sleeper = "sleep 60 & echo $!; echo $$; wait"

// startSleeper starts the engine with the sleeper script and returns the PIDs of
// the command and of its child.
func startSleeper(t *testing.T, cmd *exec.Cmd) (command, child int) {
	t.Helper()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(stdout)
	first, _ := lines.ReadString('\n')
	second, _ := lines.ReadString('\n')
	child, command = readPid(t, first), readPid(t, second)
	t.Cleanup(func() {
		_ = syscall.Kill(child, syscall.SIGKILL)
		_ = syscall.Kill(command, syscall.SIGKILL)
	})
	return command, child
}

func TestRun_OpenBSD_SignalsStopTheCommand(t *testing.T) {
	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		for _, timeoutMs := range []int{0, 60000} {
			cfg := shell(sleeper)
			cfg.DieWithParent, cfg.TimeoutMs = true, timeoutMs
			cmd := engine(t, cfg)
			command, child := startSleeper(t, cmd)
			if err := cmd.Process.Signal(signal); err != nil {
				t.Fatal(err)
			}
			if got := exitStatus(t, cmd.Wait()); got != 128+int(signal) {
				t.Errorf("%v: exit code %d, want %d", signal, got, 128+int(signal))
			}
			waitGone(t, command)
			waitGone(t, child)
		}
	}
}

func TestRun_OpenBSD_SignalLeavesTheCommand(t *testing.T) {
	cfg := shell(sleeper)
	cfg.TimeoutMs = 60000
	cmd := engine(t, cfg)
	command, _ := startSleeper(t, cmd)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	// Wait would also wait for the pipe, which the command still holds.
	state, err := cmd.Process.Wait()
	if err != nil || state.ExitCode() != 143 {
		t.Errorf("%v, %v", state, err)
	}
	time.Sleep(200 * time.Millisecond)
	if !pidAlive(command) {
		t.Error("the command was stopped without dieWithParent")
	}
}

// TestRun_OpenBSD_ParentDeath ends the process that started the engine.
func TestRun_OpenBSD_ParentDeath(t *testing.T) {
	for _, die := range []bool{true, false} {
		t.Run(strconv.FormatBool(die), func(t *testing.T) {
			dir := homeDir(t)
			pidFile := filepath.Join(dir, "pid")
			cfg := shell("echo $$ > " + pidFile + "; exec sleep 60")
			cfg.WritePaths = []string{dir}
			cfg.DieWithParent, cfg.TimeoutMs = die, 60000
			inner := engine(t, cfg)
			parent := exec.Command("/bin/sh", "-c", `"$0" --init & while [ ! -s "$1" ]; do sleep 0.1; done`, os.Args[0], pidFile)
			parent.Env = inner.Env
			if err := parent.Run(); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(pidFile)
			if err != nil {
				t.Fatal(err)
			}
			pid := readPid(t, string(data))
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			if die {
				waitGone(t, pid)
				return
			}
			time.Sleep(time.Second)
			if !pidAlive(pid) {
				t.Error("the command was stopped without dieWithParent")
			}
		})
	}
}

// TestRun_OpenBSD_Direct checks that the engine stays only when it has to.
func TestRun_OpenBSD_Direct(t *testing.T) {
	for _, tc := range []struct {
		die, network bool
		timeoutMs    int
		direct       bool
	}{
		{direct: true},
		{network: true, direct: true},
		{die: true},
		{timeoutMs: 60000},
	} {
		cfg := shell("echo $PPID")
		cfg.DieWithParent, cfg.DisableNetwork, cfg.TimeoutMs = tc.die, tc.network, tc.timeoutMs
		out, err := runEngine(t, cfg)
		if direct := strings.TrimSpace(out) == strconv.Itoa(os.Getpid()); err != nil || direct != tc.direct {
			t.Errorf("%+v: %q, %v", tc, out, err)
		}
	}
}

// TestRun_OpenBSD_Orphan checks that the timeout also ends a process whose
// parent has exited, when the engine leads its process group as it does under
// the Node runner.
func TestRun_OpenBSD_Orphan(t *testing.T) {
	cfg := shell("(sleep 60 & echo $!); sleep 60")
	cfg.TimeoutMs = 1500
	cmd := engine(t, cfg)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.Output()
	if got := exitStatus(t, err); got != 124 {
		t.Errorf("exit code %d, want 124", got)
	}
	waitGone(t, readPid(t, string(out)))
}

// TestRun_OpenBSD_BrokenPipe checks that the engine stops the command although
// nothing reads its own messages any more.
func TestRun_OpenBSD_BrokenPipe(t *testing.T) {
	cfg := shell(sleeper)
	cfg.DieWithParent = true
	cmd := engine(t, cfg)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	command, child := startSleeper(t, cmd)
	stderr.Close()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	state, err := cmd.Process.Wait()
	if err != nil || state.ExitCode() != 143 {
		t.Errorf("%v, %v", state, err)
	}
	waitGone(t, command)
	waitGone(t, child)
}

// socketRun runs cfg with sockets as its standard streams, which is what a
// Node.js caller passes, and returns the output and the exit code.
func socketRun(t *testing.T, cfg config.ExecConfig, input string) (stdout, stderr string, code int) {
	t.Helper()
	var ours, theirs [3]*os.File
	for i := range ours {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
		ours[i], theirs[i] = os.NewFile(uintptr(fds[0]), "ours"), os.NewFile(uintptr(fds[1]), "theirs")
		defer ours[i].Close()
	}
	cmd := engine(t, cfg)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = theirs[0], theirs[1], theirs[2]
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for _, f := range theirs {
		f.Close()
	}
	go func() {
		_, _ = io.WriteString(ours[0], input)
		_ = syscall.Shutdown(int(ours[0].Fd()), syscall.SHUT_WR)
	}()
	var read [2]chan string
	for i := range read {
		read[i] = make(chan string, 1)
		go func() {
			data, _ := io.ReadAll(ours[i+1])
			read[i] <- string(data)
		}()
	}
	code = exitStatus(t, cmd.Wait())
	for i, out := range []*string{&stdout, &stderr} {
		select {
		case *out = <-read[i]:
		case <-time.After(10 * time.Second):
			t.Fatal("the output stays open")
		}
	}
	return stdout, stderr, code
}

// perl returns the configuration of a run of script without network.
func perl(script string) config.ExecConfig {
	cfg := shell("")
	cfg.Cmd, cfg.Args = "/usr/bin/perl", []string{"-e", script}
	cfg.DisableNetwork = true
	cfg.TimeoutMs = 30000
	return cfg
}

func TestRun_OpenBSD_SocketStreams(t *testing.T) {
	// libuv asks its standard streams for their socket type (SOL_SOCKET,
	// SO_TYPE).
	const script = `getsockopt($_, 0xffff, 0x1008) for *STDIN, *STDOUT, *STDERR; my $in = <STDIN>; print "got $in"; print "x" x 100 x 100000; print STDERR "done\n"; exit 7`
	stdout, stderr, code := socketRun(t, perl(script), "input\n")
	if want := "got input\n" + strings.Repeat("x", 10_000_000); code != 7 || stdout != want || !strings.HasPrefix(stderr, "done\n") {
		t.Errorf("exit code %d, %d bytes of stdout, stderr %q", code, len(stdout), stderr)
	}

	// The same program is killed on the sockets themselves, which it has
	// when the engine does not stay.
	cfg := perl(script)
	cfg.TimeoutMs = 0
	if stdout, _, code := socketRun(t, cfg, "input\n"); code != 128+int(syscall.SIGABRT) || stdout != "" {
		t.Errorf("direct: exit code %d, stdout %q", code, stdout)
	}

	// The network stays cut.
	cfg = perl(`socket(my $s, 2, 1, 0); print "made a socket\n"`)
	if stdout, _, code := socketRun(t, cfg, ""); code == 0 || stdout != "" {
		t.Errorf("socket: exit code %d, stdout %q", code, stdout)
	}
}

// TestRun_OpenBSD_SocketStreamsLeftOpen leaves a process behind that holds the
// output open.
func TestRun_OpenBSD_SocketStreamsLeftOpen(t *testing.T) {
	for name, script := range map[string]string{
		"a child":                `$| = 1; print "started\n"; if (!fork()) { sleep 60 }`,
		"a process that escaped": `$| = 1; print "started\n"; if (!fork()) { require POSIX; POSIX::setsid(); sleep 8; exit } `,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := perl(script)
			cfg.TimeoutMs = 1500
			start := time.Now()
			stdout, _, code := socketRun(t, cfg, "")
			// socketRun also waits for the streams to close, which the
			// escaped process cannot delay: it holds only the pipe.
			if elapsed := time.Since(start); code != 124 || stdout != "started\n" || elapsed > 6*time.Second {
				t.Errorf("exit code %d after %v, stdout %q", code, elapsed, stdout)
			}
		})
	}
}
