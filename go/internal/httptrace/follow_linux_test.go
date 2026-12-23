//go:build linux && (amd64 || arm64)

package httptrace

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestTraceDescendants_KernelProbes checks with real probes that the processes
// the caller starts are recorded, also those that live very briefly or lose
// their parent, and that the caller and other processes are not.
func TestTraceDescendants_KernelProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load eBPF programs")
	}
	for _, tool := range []string{"sh", "dd"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}

	// Each process reads a ServerHello with its own suite; the read probes
	// record it, and the suite tells afterwards whose read was seen.
	const (
		child      uint16 = 0x1301
		grandchild uint16 = 0x1302
		shortLived uint16 = 0x1303
		orphan     uint16 = 0xc02b
		outsider   uint16 = 0x1304
		self       uint16 = 0xc02f
		control    uint16 = 0xc030
	)
	dir := t.TempDir()
	hello := func(suite uint16) string {
		path := filepath.Join(dir, IANACipherName(mustCipherName(t, suite)))
		if err := os.WriteFile(path, serverHello(suite), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	dd := func(suite uint16) string {
		return "dd if=" + hello(suite) + " of=/dev/null bs=100 2>/dev/null"
	}

	tracer, err := New()
	if err != nil {
		t.Skipf("eBPF tracing unavailable: %v", err)
	}
	defer tracer.Close()
	if err := tracer.EnableCryptoTracing(); err != nil {
		t.Skipf("crypto tracing unavailable: %v", err)
	}

	// Started before the registration, so neither it nor the dd it starts
	// later is a followed process.
	before := exec.Command("sh", "-c", "read go; "+dd(outsider)+"; true")
	release, err := before.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := before.Start(); err != nil {
		t.Fatal(err)
	}

	if err := tracer.TraceDescendants(); err != nil {
		t.Skipf("fork tracing unavailable: %v", err)
	}

	// Threads created after the registration must not be added.
	var threads sync.WaitGroup
	park := make(chan struct{})
	defer close(park)
	for range 8 {
		threads.Add(1)
		go func() {
			runtime.LockOSThread()
			threads.Done()
			<-park
		}()
	}
	threads.Wait()

	done := filepath.Join(dir, "orphan-done")
	for _, script := range []string{
		"exec " + dd(child),
		"sh -c 'sh -c \"" + dd(grandchild) + "; true\"; true'; true",
		"exec " + dd(shortLived),
		// The shell exits at once, so dd runs after its parent is gone.
		"(sleep 0.2; " + dd(orphan) + "; : >" + done + ") >/dev/null 2>&1 &",
	} {
		if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
	}
	if _, err := io.WriteString(release, "\n"); err != nil {
		t.Fatal(err)
	}
	if err := before.Wait(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(done); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the orphaned process did not finish")
		}
	}
	// The orphaned subshell exits just after creating the file.
	time.Sleep(200 * time.Millisecond)

	// The caller reads with read(2) directly, which the syscall tracepoints
	// see. CPU 0 is where every kernel delivers them. The second read, with the
	// filter bypassed, shows that the caller's reads can be seen at all.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var all, first unix.CPUSet
	if err := unix.SchedGetaffinity(0, &all); err != nil {
		t.Fatal(err)
	}
	first.Set(0)
	pinned := unix.SchedSetaffinity(0, &first) == nil
	selfHello, controlHello := hello(self), hello(control)
	read := func(path string) {
		if _, err := os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}
	read(selfHello)

	// Only the caller is left in the filter: exited processes are removed and
	// no thread was added.
	lt := tracer.(*linuxTracer)
	var pid uint32
	var state uint8
	var states []uint8
	for it := lt.objs.PidFilter.Iterate(); it.Next(&pid, &state); {
		states = append(states, state)
	}
	if len(states) != 1 || states[0] != pidFollowOnly {
		t.Errorf("pid_filter states = %v, want only the caller's %d", states, pidFollowOnly)
	}

	if err := tracer.SetTraceAll(true); err != nil {
		t.Fatal(err)
	}
	read(controlHello)
	if pinned {
		_ = unix.SchedSetaffinity(0, &all)
	}
	tracer.Close()

	seen := make(map[uint16]bool)
	for _, cr := range lt.cipherMap {
		seen[cr.IANAID] = true
	}
	for name, suite := range map[string]uint16{
		"child": child, "grandchild": grandchild, "short-lived child": shortLived, "orphaned grandchild": orphan,
	} {
		if !seen[suite] {
			t.Errorf("the %s was not recorded", name)
		}
	}
	if seen[outsider] {
		t.Error("a process that is not a descendant was recorded")
	}
	if seen[self] {
		t.Error("the registering process was recorded")
	}
	if !seen[control] {
		t.Log("the caller's reads are not visible here, so its exclusion was not checked")
	}
}

func mustCipherName(t *testing.T, suite uint16) string {
	t.Helper()
	name, ok := CipherNameByID(suite)
	if !ok {
		t.Fatalf("unknown cipher suite %#04x", suite)
	}
	return name
}
