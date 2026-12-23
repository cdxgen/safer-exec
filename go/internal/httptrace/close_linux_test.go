//go:build linux && (amd64 || arm64)

package httptrace

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// fakeRing is a ring buffer whose reader has not started on its records when
// the workload exits. As in the real reader, Close discards what is unread and
// Flush lets Read return it first.
type fakeRing struct {
	mu      sync.Mutex
	cond    *sync.Cond
	records [][]byte
	flushed bool
	closed  bool
}

func newFakeRing(records ...[]byte) *fakeRing {
	r := &fakeRing{records: records}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *fakeRing) Read() (ringbuf.Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for !r.flushed && !r.closed {
		r.cond.Wait()
	}
	if r.closed {
		return ringbuf.Record{}, ringbuf.ErrClosed
	}
	if len(r.records) == 0 {
		return ringbuf.Record{}, ringbuf.ErrFlushed
	}
	rec := ringbuf.Record{RawSample: r.records[0]}
	r.records = r.records[1:]
	return rec, nil
}

func (r *fakeRing) set(flag *bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	*flag = true
	r.cond.Broadcast()
	return nil
}

func (r *fakeRing) Flush() error { return r.set(&r.flushed) }
func (r *fakeRing) Close() error { return r.set(&r.closed) }

func makeSSLEventRaw(pid uint32, payload string) []byte {
	raw := make([]byte, 24+len(payload))
	binary.LittleEndian.PutUint32(raw[0:4], pid)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(len(payload)))
	binary.LittleEndian.PutUint64(raw[16:24], testSSLPtr)
	copy(raw[24:], payload)
	return raw
}

func startTestTracer(events, cipherEvents *fakeRing) *linuxTracer {
	tr := newTestTracer()
	tr.cryptoEnabled = true
	tr.reader, tr.cipherReader = events, cipherEvents
	tr.eventsCh = make(chan HTTPEvent, 4)
	tr.readDone, tr.cipherDone, tr.done = make(chan struct{}), make(chan struct{}), make(chan struct{})
	go tr.readLoop()
	go tr.readCipherLoop()
	return tr
}

// TestClose_DeliversPendingEvents checks that Close hands over everything the
// ring buffers held, also when that is more than the event channel takes.
func TestClose_DeliversPendingEvents(t *testing.T) {
	const requests = 100
	var records [][]byte
	for i := range requests {
		records = append(records, makeSSLEventRaw(testPID, fmt.Sprintf("GET /%d HTTP/1.1\r\nHost: example.com\r\n\r\n", i)))
	}
	tr := startTestTracer(newFakeRing(records...), newFakeRing(makeServerHelloRaw(testPID, 0x1302)))

	received := make(chan int)
	go func() {
		n := 0
		for range tr.Events() {
			n++
		}
		received <- n
	}()
	tr.Close()

	if cr, ok := tr.CipherForConnID(testSSLPtr, testPID); !ok || cr.Name != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("CipherForConnID after Close = %+v, %v; want TLS_AES_256_GCM_SHA384", cr, ok)
	}
	if n := <-received; n != requests {
		t.Errorf("received %d HTTP events, want %d", n, requests)
	}
}

// TestClose_WithoutConsumer checks that Close gives up when nobody reads
// Events().
func TestClose_WithoutConsumer(t *testing.T) {
	defer func(d time.Duration) { drainTimeout = d }(drainTimeout)
	drainTimeout = 50 * time.Millisecond
	var records [][]byte
	for range 20 {
		records = append(records, makeSSLEventRaw(testPID, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	}
	tr := startTestTracer(newFakeRing(records...), newFakeRing())
	closed := make(chan struct{})
	go func() {
		tr.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
}

// requireEBPF is set where the kernel tests have to run, so that a failure to
// load or attach the programs fails them instead of skipping them.
const requireEBPF = "SAFER_EXEC_TEST_EBPF"

// skipWithoutEBPF skips a test whose probes the kernel or the test's
// privileges do not allow.
func skipWithoutEBPF(t *testing.T, what string, err error) {
	t.Helper()
	if os.Getenv(requireEBPF) != "" {
		t.Fatalf("%s: %v", what, err)
	}
	t.Skipf("%s: %v", what, err)
}

// newKernelTracer returns a tracer with real probes attached. The test closes
// it to read the results, and it is closed in any case when the test ends.
func newKernelTracer(t *testing.T) *linuxTracer {
	t.Helper()
	tracer, err := New()
	if err != nil {
		skipWithoutEBPF(t, "eBPF tracing unavailable", err)
	}
	t.Cleanup(func() { tracer.Close() })
	if err := tracer.EnableCryptoTracing(); err != nil {
		skipWithoutEBPF(t, "crypto tracing unavailable", err)
	}
	return tracer.(*linuxTracer)
}

// TestClose_KernelRingBuffer checks the same with real probes and ring buffers:
// the last handshake a process read before it exited is known once Close
// returns.
func TestClose_KernelRingBuffer(t *testing.T) {
	dd, err := exec.LookPath("dd")
	if err != nil {
		t.Skip("needs dd")
	}
	tracer := newKernelTracer(t)
	if err := tracer.SetTraceAll(true); err != nil {
		t.Fatal(err)
	}

	// The read(2) probes record any buffer that starts like a ServerHello, and
	// dd reads one per block. The last one chooses a suite that nothing else on
	// the host is likely to negotiate meanwhile.
	hello := serverHello(0x1301)
	data := append(bytes.Repeat(hello, 500), serverHello(0x1304)...)
	in := filepath.Join(t.TempDir(), "hellos")
	if err := os.WriteFile(in, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(dd, "if="+in, "of="+os.DevNull, fmt.Sprintf("bs=%d", len(hello)))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dd: %v\n%s", err, out)
	}
	tracer.Close()

	// The events carry PIDs of the initial namespace, which the test may not be in.
	for _, cr := range tracer.cipherMap {
		if cr.IANAID == 0x1304 {
			return
		}
	}
	t.Error("the last ServerHello that dd read is unknown after Close")
}

// countingRing counts the raw handshake events of one buffer.
type countingRing struct {
	ringReader
	connID uint64
	seen   int // only the event loop writes it, until cipherDone is closed
}

func (r *countingRing) Read() (ringbuf.Record, error) {
	rec, err := r.ringReader.Read()
	if ev := decodeCipherEvent(rec.RawSample); ev != nil && ev.Source == 3 && ev.ConnID == r.connID {
		r.seen++
	}
	return rec, err
}

// TestSyscallTracepoints_OtherCPU checks that the syscall tracepoints capture
// on a CPU other than 0, and record a system call once, not once for every
// perf event that is open for the tracepoint.
func TestSyscallTracepoints_OtherCPU(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		t.Fatal(err)
	}
	cpu := 1
	for cpu < len(allowed)*64 && !allowed.IsSet(cpu) {
		cpu++
	}
	if !allowed.IsSet(cpu) {
		t.Skip("needs a CPU other than 0")
	}

	tracer := newKernelTracer(t)
	if err := tracer.SetTraceAll(true); err != nil {
		t.Fatal(err)
	}

	// The buffer's address is the connection ID, so it must not move with the
	// stack: passing it through a package variable keeps it on the heap.
	heapHello = serverHello(0x1304)
	connID := uint64(uintptr(unsafe.Pointer(&heapHello[0])))

	// Replace the event loop with one that reads through a counter.
	_ = tracer.cipherReader.Close()
	<-tracer.cipherDone
	reader, err := ringbuf.NewReader(tracer.objs.CipherEvents)
	if err != nil {
		t.Fatal(err)
	}
	counter := &countingRing{ringReader: reader, connID: connID}
	tracer.cipherReader, tracer.cipherDone = counter, make(chan struct{})
	go tracer.readCipherLoop()

	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	var pinned unix.CPUSet
	pinned.Set(cpu)
	if err := unix.SchedSetaffinity(0, &pinned); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.SchedSetaffinity(0, &allowed) }()
	if _, err := unix.Write(int(null.Fd()), heapHello); err != nil {
		t.Fatal(err)
	}
	tracer.Close()

	// Close releases the perf events that were held on the other CPUs.
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if target, _ := os.Readlink("/proc/self/fd/" + fd.Name()); target == "anon_inode:[perf_event]" {
			t.Errorf("perf event descriptor %s is still open after Close", fd.Name())
		}
	}

	if cr, ok := tracer.cipherMap[connID]; !ok || cr.IANAID != 0x1304 {
		t.Errorf("cipher of the buffer written on CPU %d = %+v, %v; want suite 0x1304", cpu, cr, ok)
	}
	if counter.seen != 1 {
		t.Errorf("the write on CPU %d was recorded %d times, want once", cpu, counter.seen)
	}
}

var heapHello []byte
