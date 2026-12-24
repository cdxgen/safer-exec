//go:build linux && (amd64 || arm64)

package httptrace

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// Values of the pid_filter map (ssl_trace.c).
const (
	pidRecord     uint8 = 1
	pidFollowOnly uint8 = 2
)

// The programs that keep pid_filter up to date. New leaves them out of its
// collection, so that a kernel that cannot load them still traces.
const (
	progFollowFork = "follow_fork"
	progFollowExit = "follow_exit"
	progFollowSelf = "follow_self"
	progFollowExec = "follow_exec"
)

// followPrograms are the programs above, followMaps the maps that only they use,
// and sharedMaps those that the other programs use too.
var (
	followPrograms = []string{progFollowFork, progFollowExit, progFollowSelf, progFollowExec}
	followMaps     = []string{"self_level", "exec_events"}
	sharedMaps     = []string{"pid_filter", "lost_events"}
)

// initPIDNamespace is how /proc names the initial PID namespace, whose inode
// number is fixed (PROC_PID_INIT_INO).
const initPIDNamespace = "pid:[4026531836]"

// TraceDescendants attaches the fork, exec and exit tracepoints and registers
// the calling process. From then on every process it starts, and their
// descendants, are recorded from their first instruction; the caller itself is
// not. Every program they start that has a TLS library linked in gets its
// probes, see followExecs. It needs kernel BTF, and leaves the tracer as it was
// when it fails.
func (t *linuxTracer) TraceDescendants() (err error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return fmt.Errorf("parse BPF spec: %w", err)
	}
	for name := range spec.Programs {
		if !slices.Contains(followPrograms, name) {
			delete(spec.Programs, name)
		}
	}
	for name := range spec.Maps {
		if !slices.Contains(sharedMaps, name) && !slices.Contains(followMaps, name) {
			delete(spec.Maps, name)
		}
	}
	// The attached links keep their programs loaded after the collection is
	// closed.
	shared := make(map[string]*ebpf.Map)
	for _, name := range sharedMaps {
		shared[name] = t.coll.Maps[name]
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: shared})
	if err != nil {
		return fmt.Errorf("load fork tracing programs: %w", err)
	}
	defer coll.Close()

	execs, err := ringbuf.NewReader(coll.Maps["exec_events"])
	if err != nil {
		return fmt.Errorf("open exec ring buffer: %w", err)
	}
	var links []link.Link
	defer func() {
		if err != nil {
			execs.Close()
			for _, l := range links {
				l.Close()
			}
		}
	}()
	// The exit program goes first, so that no process is added that could exit
	// unnoticed.
	for _, hook := range []struct{ tracepoint, prog string }{
		{"sched_process_exit", progFollowExit},
		{"task_newtask", progFollowFork},
		{"sched_process_exec", progFollowExec},
	} {
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    hook.tracepoint,
			Program: coll.Programs[hook.prog],
		})
		if err != nil {
			return fmt.Errorf("attach %s: %w", hook.tracepoint, err)
		}
		links = append(links, l)
	}

	if err := t.registerSelf(coll.Programs[progFollowSelf]); err != nil {
		return err
	}

	t.mu.Lock()
	t.links = append(t.links, links...)
	t.mu.Unlock()

	// The engine starts itself again inside the sandbox and makes no requests
	// there.
	if self, err := os.Stat("/proc/self/exe"); err == nil {
		if file := t.claim(self); file != nil {
			close(file.done)
		}
	}
	t.execReader = execs
	t.execDone = make(chan struct{})
	go t.followExecs()
	return nil
}

// maxAttaching bounds how many executables are searched for probe points at the
// same time.
const maxAttaching = 4

// followExecs attaches the probes to the TLS library linked into each program
// the followed processes start. The program is running by then, so this alone
// misses what it sends while the probes are being attached. A caller that can
// hold a process before it starts a program calls PrepareProgram first, and
// then nothing is left to do here.
func (t *linuxTracer) followExecs() {
	defer close(t.execDone)
	defer t.attaching.Wait()
	for {
		record, err := t.execReader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if len(record.RawSample) < 4 {
			continue
		}
		pid := binary.LittleEndian.Uint32(record.RawSample)
		// Opened here, so that the file is found even if the process ends or
		// starts another program meanwhile.
		path := fmt.Sprintf("/proc/%d/exe", pid)
		exe, err := os.Open(path)
		if err != nil {
			continue // the process has ended
		}
		name, err := os.Readlink(path)
		if err != nil {
			name = path
		}
		t.PrepareProgram(exe, name)
	}
}

// PrepareProgram attaches the probes to the TLS library linked into exe, which
// messages call name, and closes exe when it is done with it. The returned
// channel is closed once the probes are in place, also when another call is
// attaching them or has attached them: a program started after that has every
// request recorded. It blocks while maxAttaching executables are being
// searched.
func (t *linuxTracer) PrepareProgram(exe *os.File, name string) <-chan struct{} {
	info, err := exe.Stat()
	if err != nil {
		exe.Close()
		return closedChannel
	}
	file, ready := t.claimProgram(info)
	if file == nil {
		exe.Close()
		return ready
	}
	t.slots <- struct{}{}
	go func() {
		defer t.attaching.Done()
		defer func() { <-t.slots }()
		defer exe.Close()
		t.attachProgram(exe, name, file)
	}()
	return ready
}

// closedChannel is what PrepareProgram returns when there is nothing to wait
// for.
var closedChannel = func() <-chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// claimProgram is claim for PrepareProgram. It returns the entry when the
// caller is the one to attach probes to the file, with t.attaching counting it,
// and the channel that tells when the probes of the file are in place.
func (t *linuxTracer) claimProgram(info os.FileInfo) (*probedFile, <-chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return nil, closedChannel
	}
	if file := t.claimLocked(info); file != nil {
		t.attaching.Add(1)
		return file, file.done
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if file := t.probed[fileID{uint64(st.Dev), st.Ino}]; file != nil {
			return nil, file.done
		}
	}
	return nil, closedChannel
}

// fileID identifies a file whatever path leads to it.
type fileID struct{ dev, ino uint64 }

// probedFile is an executable whose probe points were searched for. Its size
// and change time tell whether it has been written to since.
type probedFile struct {
	size     int64
	changed  syscall.Timespec
	replaced bool
	links    []link.Link
	done     chan struct{} // closed once the probes are attached
}

// claim returns a new entry when the caller is the first to ask for the file,
// and thus the one to attach probes to it: probes attached twice record every
// request twice. A file that was overwritten is a new one. Its old probes are
// removed, because they are at offsets of the previous content.
func (t *linuxTracer) claim(info os.FileInfo) *probedFile {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.claimLocked(info)
}

// claimLocked is claim with t.mu held.
func (t *linuxTracer) claimLocked(info os.FileInfo) *probedFile {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	id := fileID{uint64(st.Dev), st.Ino}
	file := &probedFile{size: st.Size, changed: st.Ctim, done: make(chan struct{})}
	if old := t.probed[id]; old != nil {
		if old.size == file.size && old.changed == file.changed {
			return nil
		}
		old.replaced = true
		for _, l := range old.links {
			l.Close()
		}
		t.links = slices.DeleteFunc(t.links, func(l link.Link) bool { return slices.Contains(old.links, l) })
	}
	t.probed[id] = file
	return file
}

// keep notes that the probe l is one of file.
func (t *linuxTracer) keep(file *probedFile, l link.Link) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if file.replaced {
		l.Close()
		return
	}
	file.links = append(file.links, l)
}

// executable is a link.Executable for an open file.
type executable struct {
	*link.Executable
	descriptor *os.File
}

func (e *executable) close() {
	if e != nil {
		e.descriptor.Close()
	}
}

// openExecutable prepares exe for attaching probes at known offsets. The
// library parses the file that it opens, with a parser that is not made for
// hostile files. It is given the engine's own executable, and the descriptor
// that its path names is then made to refer to exe.
func openExecutable(exe *os.File) (*executable, error) {
	descriptor, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	ex, err := link.OpenExecutable(fmt.Sprintf("/proc/self/fd/%d", descriptor.Fd()))
	if err == nil {
		err = unix.Dup3(int(exe.Fd()), int(descriptor.Fd()), unix.O_CLOEXEC)
	}
	if err != nil {
		descriptor.Close()
		return nil, err
	}
	return &executable{ex, descriptor}, nil
}

// registerSelf adds the calling process to pid_filter as one whose children
// are followed.
func (t *linuxTracer) registerSelf(prog *ebpf.Program) error {
	failed, err := prog.Run(&ebpf.RunOptions{})
	if err == nil {
		if failed != 0 {
			return fmt.Errorf("register process: pid_filter update failed")
		}
		return nil
	}
	// Kernels before 5.10 cannot test-run this program type. The PID the
	// process knows itself by is the right one only outside PID namespaces;
	// inside one it may belong to an unrelated process.
	if ns, nsErr := os.Readlink("/proc/self/ns/pid"); nsErr != nil || ns != initPIDNamespace {
		return fmt.Errorf("find the PID in the initial PID namespace: %w", err)
	}
	return t.coll.Maps["pid_filter"].Put(uint32(os.Getpid()), pidFollowOnly)
}
