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
	"slices"
	"sync"
	"testing"
	"time"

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
	tr.cryptoEnabled.Store(true)
	tr.reader, tr.cipherReader = events, cipherEvents
	tr.eventsCh = make(chan HTTPEvent, 4)
	tr.cipherDone = make(chan struct{})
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
	if err := tracer.EnableCryptoTracing(false); err != nil {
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
	data := append(bytes.Repeat(hello, 200), serverHello(0x1304)...)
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
	if !hasSuite(tracer, 0x1304) {
		t.Error("the last ServerHello that dd read is unknown after Close")
	}
}

func hasSuite(tracer *linuxTracer, suite uint16) bool {
	return slices.ContainsFunc(tracer.Handshakes(), func(cr CipherResult) bool { return cr.IANAID == suite })
}

// TestLostEvents_Kernel checks that events dropped for a full ring buffer are
// counted.
func TestLostEvents_Kernel(t *testing.T) {
	dd, err := exec.LookPath("dd")
	if err != nil {
		t.Skip("needs dd")
	}
	tracer := newKernelTracer(t)
	if err := tracer.SetTraceAll(true); err != nil {
		t.Fatal(err)
	}
	// Nobody reads the ring buffer, so it fills up.
	_ = tracer.cipherReader.Close()
	<-tracer.cipherDone
	tracer.cipherReader, tracer.cipherDone = nil, nil

	hello := serverHello(0x1304)
	in := filepath.Join(t.TempDir(), "hellos")
	if err := os.WriteFile(in, bytes.Repeat(hello, 4000), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(dd, "if="+in, "of="+os.DevNull, fmt.Sprintf("bs=%d", len(hello)))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dd: %v\n%s", err, out)
	}
	tracer.Close()
	if tracer.LostEvents() == 0 {
		t.Error("LostEvents = 0 after 8000 handshakes into a ring buffer nobody read")
	}
}

// countingRing counts the handshake events of one descriptor.
type countingRing struct {
	ringReader
	connID uint64
	seen   int // only the event loop writes it, until cipherDone is closed
}

func (r *countingRing) Read() (ringbuf.Record, error) {
	rec, err := r.ringReader.Read()
	if ev := decodeCipherEvent(rec.RawSample); ev != nil && ev.Kind == eventHandshake && ev.ConnID == r.connID {
		r.seen++
	}
	return rec, err
}

// TestSyscallTracepoints_OtherCPU checks that the tracepoints capture on a CPU
// other than 0, and record a system call once.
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

	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	connID := uint64(null.Fd())

	// Replace the event loop with one that reads through a counter.
	_ = tracer.cipherReader.Close()
	<-tracer.cipherDone
	reader, err := ringbuf.NewReader(tracer.coll.Maps["cipher_events"])
	if err != nil {
		t.Fatal(err)
	}
	counter := &countingRing{ringReader: reader, connID: connID}
	tracer.cipherReader, tracer.cipherDone = counter, make(chan struct{})
	go tracer.readCipherLoop()

	var pinned unix.CPUSet
	pinned.Set(cpu)
	if err := unix.SchedSetaffinity(0, &pinned); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.SchedSetaffinity(0, &allowed) }()
	if _, err := unix.Write(int(null.Fd()), serverHello(0x1304)); err != nil {
		t.Fatal(err)
	}
	tracer.Close()

	if !hasSuite(tracer, 0x1304) {
		t.Errorf("the ServerHello written on CPU %d is unknown", cpu)
	}
	if counter.seen != 1 {
		t.Errorf("the write on CPU %d was recorded %d times, want once", cpu, counter.seen)
	}
}
