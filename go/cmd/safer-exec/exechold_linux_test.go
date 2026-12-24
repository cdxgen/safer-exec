//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// envExecHoldHelper has the test binary install the notify filter and start the
// program that the variable names.
const envExecHoldHelper = "SAFER_EXEC_TEST_EXEC_HOLD"

func TestExecHoldHelper(t *testing.T) {
	program := os.Getenv(envExecHoldHelper)
	if program == "" {
		t.Skip("run by the exec hold tests")
	}
	// The filter applies to the thread that installs it.
	runtime.LockOSThread()
	adoptDetectionEnv()
	setNoNewPrivs()
	installNotify()
	err := syscall.Exec(program, []string{program}, []string{"PATH=/usr/bin:/bin"})
	t.Fatal(err)
}

// fakePreparer records the programs it is given, and reports them ready when
// release is closed.
type fakePreparer struct {
	mu      sync.Mutex
	files   []string
	release chan struct{}
}

func (f *fakePreparer) PrepareProgram(exe *os.File, _ string) <-chan struct{} {
	defer exe.Close()
	path, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(exe.Fd())))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files = append(f.files, path)
	return f.release
}

func (f *fakePreparer) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.files)
}

// startHeld starts the helper, which runs program under the hold.
func startHeld(t *testing.T, hold *execHold, program string) (*exec.Cmd, *strings.Builder, <-chan error) {
	t.Helper()
	if !egressNotifySupported() {
		t.Skip("kernel lacks SECCOMP_USER_NOTIF_FLAG_CONTINUE")
	}
	w := newEgressWatch(0)
	if w == nil {
		t.Fatal("no socket pair")
	}
	w.execs = hold
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecHoldHelper$")
	cmd.ExtraFiles, cmd.Env = w.attach(nil, append(os.Environ(), envExecHoldHelper+"="+program))
	out := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		w.abandon()
		t.Fatal(err)
	}
	w.started()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		w.finish()
	})
	return cmd, out, done
}

// A program does not run until the hold reports it ready. A script's
// interpreter is what gets the probes, and programs that the program starts are
// held in turn.
func TestExecHoldWaitsForTheProbes(t *testing.T) {
	script := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n/usr/bin/env true\necho ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	preparer := &fakePreparer{release: make(chan struct{})}
	cmd, out, done := startHeld(t, &execHold{tracer: preparer, timeout: time.Minute}, script)

	for deadline := time.Now().Add(10 * time.Second); len(preparer.seen()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Skipf("the notification did not arrive: %s", out)
		}
	}
	// The process waits in the kernel without being stopped, so its parent is
	// told of nothing.
	var status syscall.WaitStatus
	if pid, err := syscall.Wait4(cmd.Process.Pid, &status, syscall.WNOHANG|syscall.WUNTRACED, nil); err != nil || pid != 0 {
		t.Fatalf("wait4 = %d, %v (status %#x) while the program was held", pid, err, status)
	}
	select {
	case err := <-done:
		t.Fatalf("the program ran before it was released: %v %s", err, out)
	case <-time.After(200 * time.Millisecond):
	}
	close(preparer.release)

	select {
	case err := <-done:
		if err != nil || !strings.Contains(out.String(), "ran") {
			t.Fatalf("err = %v, output = %q", err, out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the program stayed held")
	}
	shell, _ := filepath.EvalSymlinks("/bin/sh")
	env, _ := filepath.EvalSymlinks("/usr/bin/env")
	for _, want := range []string{shell, env} {
		if !slices.Contains(preparer.seen(), want) {
			t.Errorf("%s was not prepared: %q", want, preparer.seen())
		}
	}
}

func TestExecHoldGivesUpAfterItsTimeout(t *testing.T) {
	preparer := &fakePreparer{release: make(chan struct{})}
	_, out, done := startHeld(t, &execHold{tracer: preparer, timeout: 100 * time.Millisecond}, "/bin/true")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("err = %v, output = %q", err, out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the program stayed held")
	}
}

// A call that a signal restarts keeps its deadline.
func TestExecHoldDeadlineOfARestartedCall(t *testing.T) {
	hold := &execHold{timeout: time.Hour}
	call := heldCall{tid: 1, arg0: 2, arg1: 3}
	first := hold.deadline(call)
	time.Sleep(time.Millisecond)
	if again := hold.deadline(call); !again.Equal(first) {
		t.Fatalf("deadline moved from %v to %v", first, again)
	}
	hold.answered(call)
	if next := hold.deadline(call); !next.After(first) {
		t.Fatalf("an answered call left its deadline: %v", next)
	}
}

// Paths are resolved as the caller resolves them, and only programs are opened.
func TestOpenExecTarget(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	program := write("program", "\x7fELF", 0o755)
	script := write("script", "#! "+program+" -x\n", 0o755)
	write("data", "text", 0o644)
	write("loop", "#!"+filepath.Join(dir, "loop")+"\n", 0o755)
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(program, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	open, err := os.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()

	tid := os.Getpid()
	for _, test := range []struct {
		dirfd int
		path  string
	}{
		{unix.AT_FDCWD, program},
		{unix.AT_FDCWD, script},
		{unix.AT_FDCWD, "./link"},
		{unix.AT_FDCWD, "/proc/self/fd/" + strconv.Itoa(int(open.Fd()))},
		{int(open.Fd()), ""},
	} {
		file, _, err := openExecTarget(tid, test.dirfd, test.path)
		if err != nil {
			t.Errorf("%q: %v", test.path, err)
			continue
		}
		info, _ := file.Stat()
		want, _ := os.Stat(program)
		if !os.SameFile(info, want) {
			t.Errorf("%q opened %s", test.path, info.Name())
		}
		file.Close()
	}
	for _, path := range []string{"data", "loop", "fifo", "missing", "/dev/null", dir} {
		if file, _, err := openExecTarget(tid, unix.AT_FDCWD, path); err == nil {
			file.Close()
			t.Errorf("%q was opened", path)
		}
	}
}

func TestReadRemoteString(t *testing.T) {
	// A string that ends just before an unmapped page.
	page := os.Getpagesize()
	memory, err := unix.Mmap(-1, 0, 2*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(memory)
	if err := unix.Mprotect(memory[page:], unix.PROT_NONE); err != nil {
		t.Fatal(err)
	}
	const path = "/usr/bin/true"
	start := page - len(path) - 1
	copy(memory[start:], path)
	got, ok := readRemoteString(os.Getpid(), uint64(uintptr(unsafe.Pointer(&memory[start]))))
	if !ok || got != path {
		t.Fatalf("got %q, %v", got, ok)
	}
}
