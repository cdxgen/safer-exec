//go:build linux && (amd64 || arm64)

package httptrace

import (
	"bytes"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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
)

// initPIDNamespace is how /proc names the initial PID namespace, whose inode
// number is fixed (PROC_PID_INIT_INO).
const initPIDNamespace = "pid:[4026531836]"

// TraceDescendants attaches the fork and exit tracepoints and registers the
// calling process. From then on every process it starts, and their
// descendants, are recorded from their first instruction; the caller itself is
// not. It needs kernel BTF, and leaves the tracer as it was when it fails.
func (t *linuxTracer) TraceDescendants() (err error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return fmt.Errorf("parse BPF spec: %w", err)
	}
	for name := range spec.Programs {
		if name != progFollowFork && name != progFollowExit && name != progFollowSelf {
			delete(spec.Programs, name)
		}
	}
	for name := range spec.Maps {
		if name != "pid_filter" {
			delete(spec.Maps, name)
		}
	}
	// The attached links keep their programs loaded after the collection is
	// closed.
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{"pid_filter": t.coll.Maps["pid_filter"]},
	})
	if err != nil {
		return fmt.Errorf("load fork tracing programs: %w", err)
	}
	defer coll.Close()

	var links []link.Link
	defer func() {
		if err != nil {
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
	return nil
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
