//go:build linux && (amd64 || arm64)

package httptrace

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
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

// TestClose_KernelRingBuffer checks the same with real probes and ring buffers:
// the last handshake a process read before it exited is known once Close
// returns.
func TestClose_KernelRingBuffer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load eBPF programs")
	}
	dd, err := exec.LookPath("dd")
	if err != nil {
		t.Skip("needs dd")
	}
	tracer, err := New()
	if err != nil {
		t.Skipf("eBPF tracing unavailable: %v", err)
	}
	defer tracer.Close()
	if err := tracer.EnableCryptoTracing(); err != nil {
		t.Skipf("crypto tracing unavailable: %v", err)
	}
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
	for _, cr := range tracer.(*linuxTracer).cipherMap {
		if cr.IANAID == 0x1304 {
			return
		}
	}
	t.Error("the last ServerHello that dd read is unknown after Close")
}
