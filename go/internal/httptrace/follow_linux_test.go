//go:build linux && (amd64 || arm64)

package httptrace

import (
	"crypto/tls"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestTraceDescendants_KernelProbes checks with real probes that the processes
// the caller starts are recorded, also those that live very briefly or lose
// their parent, and that the caller and other processes are not.
func TestTraceDescendants_KernelProbes(t *testing.T) {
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

	tracer := newKernelTracer(t)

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
		skipWithoutEBPF(t, "fork tracing unavailable", err)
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
	var pid uint32
	var state uint8
	var states []uint8
	for it := tracer.coll.Maps["pid_filter"].Iterate(); it.Next(&pid, &state); {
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
	for _, cr := range tracer.Handshakes() {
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

// clientChild names the URL that TestHTTPSClientChild requests.
const clientChild = "SAFER_EXEC_TEST_HTTPS_CLIENT"

// TestHTTPSClientChild is the program that TestChildPrograms_KernelProbes runs.
func TestHTTPSClientChild(t *testing.T) {
	url := os.Getenv(clientChild)
	if url == "" {
		t.Skip("run by TestChildPrograms_KernelProbes")
	}
	delay, err := time.ParseDuration(os.Getenv(clientChild + "_DELAY"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(delay)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
}

// TestChildPrograms_KernelProbes checks with real probes that the requests of a
// program with a TLS library linked in are recorded, each once, when the
// program is not known before a followed process starts it.
func TestChildPrograms_KernelProbes(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	// The tracer leaves its own executable out, so the child is a copy of it.
	client := filepath.Join(t.TempDir(), "client")
	data, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client, data, 0o755); err != nil {
		t.Fatal(err)
	}

	tracer := newKernelTracer(t)
	if err := tracer.TraceDescendants(); err != nil {
		skipWithoutEBPF(t, "fork tracing unavailable", err)
	}
	run := func(path string, delay time.Duration) {
		cmd := exec.Command("sh", "-c", client+" -test.run='^TestHTTPSClientChild$'; true")
		cmd.Env = append(os.Environ(), clientChild+"="+server.URL+path, clientChild+"_DELAY="+delay.String())
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "PASS") {
			t.Fatalf("%s: %v\n%s", path, err, out)
		}
	}
	// The probes are attached while the first process already runs. The second
	// one finds them in place.
	run("/first", time.Second)
	run("/second", 0)
	// Written again, the file is a new program.
	// Some file systems keep a program busy for a moment after it has ended.
	err = os.WriteFile(client, data, 0o755)
	for deadline := time.Now().Add(5 * time.Second); errors.Is(err, unix.ETXTBSY) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
		err = os.WriteFile(client, data, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
	run("/replaced", time.Second)

	got := make(map[string]int)
	for _, ev := range closeAndCollect(tracer) {
		got[ev.Path]++
	}
	if want := map[string]int{"/first": 1, "/second": 1, "/replaced": 1}; !maps.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// Whoever asks for the probes of a file waits until they are attached, also
// when another caller is attaching them.
func TestPrepareProgramWaitsForTheFirstCaller(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(tracer *linuxTracer) <-chan struct{} {
		t.Helper()
		exe, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return tracer.PrepareProgram(exe, path)
	}
	isClosed := func(c <-chan struct{}) bool {
		select {
		case <-c:
			return true
		default:
			return false
		}
	}

	tracer := newLinuxTracer()
	file, _ := tracer.claimProgram(info)
	if file == nil {
		t.Fatal("the first caller got nothing to attach")
	}
	second := prepare(tracer)
	if isClosed(second) {
		t.Fatal("ready before the first caller attached the probes")
	}
	tracer.attaching.Done()
	close(file.done)
	if !isClosed(second) || !isClosed(prepare(tracer)) {
		t.Fatal("not ready after the probes were attached")
	}

	// A file that is not a program has nothing to attach.
	tracer = newLinuxTracer()
	select {
	case <-prepare(tracer):
	case <-time.After(10 * time.Second):
		t.Fatal("never ready")
	}

	// After Close nothing is attached and nothing is waited for.
	tracer = newLinuxTracer()
	tracer.closing = true
	if !isClosed(prepare(tracer)) {
		t.Fatal("waiting for a closed tracer")
	}
}
