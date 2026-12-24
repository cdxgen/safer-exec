//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/httptrace"
)

// With HTTP tracing, a program that the command starts has to carry the probes
// before it can send anything. The sandbox's execve and execveat calls are
// therefore notified to the engine (seccomp user notification, as for the
// egress watch), which attaches the probes to the file that is about to run and
// only then lets the call continue. The process waits inside the system call:
// it is not stopped, so shells and other parents notice nothing.
//
// A call is never failed and never held longer than execHoldTimeout. If the
// engine dies, the kernel closes the listener and wakes every waiting call, which
// then fails with ENOSYS.

// programPreparer is the part of the tracer that the hold needs.
type programPreparer interface {
	PrepareProgram(exe *os.File, name string) <-chan struct{}
}

// execHoldTimeout bounds how long one execve waits for its probes. Searching
// and attaching takes milliseconds, so only a file that cannot be read, or a
// host that does not get round to the engine, reaches it.
const execHoldTimeout = 5 * time.Second

// maxInterpreters is how many #! lines are followed, as many as the kernel does.
const maxInterpreters = 4

// The variables that tell the inner process what to have notified.
const (
	envNotifyEgress = "SAFER_EXEC_NOTIFY_EGRESS"
	envNotifyExec   = "SAFER_EXEC_NOTIFY_EXEC"
)

// seccompFilterFlagWaitKillableRecv (Linux 5.19) keeps a signal that does not
// kill from interrupting a call that the supervisor has received. Without it a
// handler installed without SA_RESTART would make a held execve fail with EINTR.
const seccompFilterFlagWaitKillableRecv = 1 << 5

// execHold holds the sandbox's execve calls until the tracer is ready.
type execHold struct {
	tracer  programPreparer
	timeout time.Duration
	late    sync.Once

	// mu protects since, which has the time each unanswered call was first
	// notified.
	mu    sync.Mutex
	since map[heldCall]time.Time
}

// heldCall identifies a call across restarts: a signal interrupts the wait, and
// the kernel then notifies the same call of the same thread again.
type heldCall struct {
	tid        uint32
	arg0, arg1 uint64
}

// deadline returns when call has to continue at the latest. It does not move
// when the call is restarted, so signals that arrive more often than the
// timeout, as Go programs send themselves before Linux 5.19, cannot keep a
// program from starting.
func (h *execHold) deadline(call heldCall) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	first, ok := h.since[call]
	// An entry this old is from a call that was not restarted.
	if !ok || now.Sub(first) > 2*h.timeout {
		if h.since == nil {
			h.since = make(map[heldCall]time.Time)
		}
		h.since[call], first = now, now
	}
	return first.Add(h.timeout)
}

// answered forgets a call that got its answer.
func (h *execHold) answered(call heldCall) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.since, call)
}

// holdExecs returns the hold for a traced run: none when there is no tracer,
// when it does not follow the command's processes, or when the kernel cannot let
// a notified call continue (before Linux 5.5).
func holdExecs(tracer httptrace.Tracer, followed bool) []*execHold {
	preparer, ok := tracer.(programPreparer)
	if !ok || !followed || !egressNotifySupported() {
		return nil
	}
	return []*execHold{{tracer: preparer, timeout: execHoldTimeout}}
}

// withExecNotify puts the notification of execve and execveat in front of next,
// which must load what it inspects itself.
func withExecNotify(next []unix.SockFilter) []unix.SockFilter {
	return append([]unix.SockFilter{
		{Code: bpfLoadWordAbsolute, K: seccompDataArchOffset},
		{Code: bpfJmpEq, Jf: 4, K: seccompAuditArch},
		{Code: bpfLoadWordAbsolute, K: seccompDataNROffset},
		{Code: bpfJmpEq, Jt: 1, K: unix.SYS_EXECVE},
		{Code: bpfJmpEq, Jf: 1, K: unix.SYS_EXECVEAT},
		{Code: bpfJmpReturn, K: seccompRetUserNotif},
	}, next...)
}

// notifyProgram returns the filter for what is to be notified.
func notifyProgram(egress, exec bool) []unix.SockFilter {
	program := []unix.SockFilter{{Code: bpfJmpReturn, K: seccompRetAllow}}
	if egress {
		program = egressNotifyProgram()
	}
	if exec {
		program = withExecNotify(program)
	}
	return program
}

// serve answers one notified execve or execveat: it lets the call continue once
// the program it starts has its probes, or when that takes too long, or when the
// run is over.
func (h *execHold) serve(listener int, notif []byte, stop <-chan struct{}) {
	id := binary.LittleEndian.Uint64(notif[0:])
	tid := int(binary.LittleEndian.Uint32(notif[8:]))
	nr := int(int32(binary.LittleEndian.Uint32(notif[16:])))
	arg := func(i int) uint64 { return binary.LittleEndian.Uint64(notif[32+8*i:]) }
	call := heldCall{uint32(tid), arg(0), arg(1)}
	deadline := h.deadline(call)

	// Opening a file can block, as on a network file system, so it happens
	// under the same time limit as the search.
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		dirfd, address, flags := unix.AT_FDCWD, arg(0), uint64(0)
		if nr == unix.SYS_EXECVEAT {
			dirfd, address, flags = int(int32(arg(0))), arg(1), arg(4)
		}
		path, ok := readRemoteString(tid, address)
		if !ok || (path == "" && flags&unix.AT_EMPTY_PATH == 0) {
			return
		}
		exe, name, err := openExecTarget(tid, dirfd, path)
		if err != nil {
			return // execve fails too, or followExecs attaches afterwards
		}
		// The memory and the descriptors read above are the caller's only as
		// long as the call is still waiting.
		idCopy := id
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(listener), seccompIoctlNotifIDValid, uintptr(unsafe.Pointer(&idCopy))); errno != 0 {
			exe.Close()
			return
		}
		<-h.tracer.PrepareProgram(exe, name)
	}()
	timeout := time.NewTimer(time.Until(deadline))
	defer timeout.Stop()
	select {
	case <-ready:
	case <-stop:
	case <-timeout.C:
		h.late.Do(func() {
			warnf("http-trace: a program was started before the probes were in place; requests it sends at once may be missing from the report")
		})
	}
	resp := make([]byte, seccompNotifRespSize)
	binary.LittleEndian.PutUint64(resp[0:], id)
	binary.LittleEndian.PutUint32(resp[20:], seccompUserNotifFlagContinue)
	// The answer is refused when a signal has interrupted the call meanwhile.
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(listener), seccompIoctlNotifSend, uintptr(unsafe.Pointer(&resp[0]))); errno == 0 {
		h.answered(call)
	}
}

// readRemoteString reads the NUL-terminated path at address in tid's memory. It
// reads up to the end of a page at a time, because a read that reaches an
// unmapped page fails as a whole.
func readRemoteString(tid int, address uint64) (string, bool) {
	page := uint64(os.Getpagesize())
	var text []byte
	for address != 0 && len(text) < unix.PathMax {
		chunk := readRemote(tid, address, int(min(page-address%page, 256)))
		if len(chunk) == 0 {
			break
		}
		if end := bytes.IndexByte(chunk, 0); end >= 0 {
			return string(append(text, chunk[:end]...)), true
		}
		text = append(text, chunk...)
		address += uint64(len(chunk))
	}
	return "", false
}

// openExecTarget opens the program that execve would run for path in the thread
// tid: the file itself, or for a script the interpreter its #! line names. The
// path is resolved as the thread resolves it, inside its root directory. An empty
// path is the file that dirfd refers to (AT_EMPTY_PATH).
func openExecTarget(tid, dirfd int, path string) (*os.File, string, error) {
	for range maxInterpreters + 1 {
		file, err := openExecutableOf(tid, dirfd, path)
		if err != nil {
			return nil, "", err
		}
		interpreter, script := interpreterOf(file)
		if !script {
			name := path
			if name == "" {
				name = fmt.Sprintf("descriptor %d of process %d", dirfd, tid)
			}
			return file, name, nil
		}
		file.Close()
		if interpreter == "" {
			break
		}
		dirfd, path = unix.AT_FDCWD, interpreter
	}
	return nil, "", errors.New("no program to run")
}

// interpreterOf returns the interpreter that the #! line of a script names, as
// the kernel reads it.
func interpreterOf(file *os.File) (interpreter string, script bool) {
	head := make([]byte, 256)
	n, _ := file.ReadAt(head, 0)
	line, ok := bytes.CutPrefix(head[:n], []byte("#!"))
	if !ok {
		return "", false
	}
	line, _, _ = bytes.Cut(line, []byte{'\n'})
	fields := strings.FieldsFunc(string(line), func(r rune) bool { return r == ' ' || r == '\t' || r == 0 })
	if len(fields) == 0 {
		return "", true
	}
	return fields[0], true
}

// openExecutableOf opens a regular file with an execute bit for reading.
// Anything else is left alone: the engine is not confined as the command is, and
// opening a FIFO or a device has effects of its own.
func openExecutableOf(tid, dirfd int, path string) (*os.File, error) {
	fd, err := openPathOf(tid, dirfd, path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
		return nil, unix.EACCES
	}
	return os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
}

// openPathOf returns an O_PATH descriptor of path as the thread tid sees it.
func openPathOf(tid, dirfd int, path string) (int, error) {
	proc := fmt.Sprintf("/proc/%d", tid)
	// "self" means the thread, not the engine.
	for _, own := range []struct{ prefix, dir string }{
		{"/proc/self/", ""}, {"/proc/thread-self/", ""}, {"/dev/fd/", "fd/"},
	} {
		if rest, ok := strings.CutPrefix(path, own.prefix); ok {
			return unix.Open(proc+"/"+own.dir+rest, unix.O_PATH|unix.O_CLOEXEC, 0)
		}
	}
	base := proc + "/cwd"
	if dirfd != unix.AT_FDCWD {
		base = fmt.Sprintf("%s/fd/%d", proc, dirfd)
	}
	if path == "" {
		return unix.Open(base, unix.O_PATH|unix.O_CLOEXEC, 0)
	}
	if !filepath.IsAbs(path) {
		dir, err := os.Readlink(base)
		if err != nil {
			return -1, err
		}
		// Not filepath.Join, which would resolve ".." before the links.
		path = dir + "/" + path
	}
	root, err := unix.Open(proc+"/root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(root)
	fd, err := unix.Openat2(root, path, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_IN_ROOT})
	if errors.Is(err, unix.ENOSYS) {
		// Before Linux 5.6, where absolute symbolic links lead out of root.
		return unix.Open(proc+"/root"+path, unix.O_PATH|unix.O_CLOEXEC, 0)
	}
	return fd, err
}
