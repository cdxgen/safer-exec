//go:build linux && (amd64 || arm64)

package httptrace

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// helloChild is set in the environment of the test binary when it runs as the
// traced process of TestServerHelloReassembly_Kernel.
const helloChild = "SAFER_EXEC_TEST_HELLO_CHILD"

// longServerHello is a ServerHello record longer than what is collected.
func longServerHello(suite uint16) []byte {
	hello := append(serverHello(suite), make([]byte, 900)...)
	binary.BigEndian.PutUint16(hello[3:5], uint16(len(hello)-5))
	return hello
}

// helloScenarios are the ways a ServerHello passes through a descriptor. The
// scenario with index i negotiates the suite 0xFE00+i.
var helloScenarios = []struct {
	name string
	// incoming is what the peer sends on the descriptor, which the child then
	// receives.
	incoming func(hello []byte) []byte
	run      func(t *testing.T, fd int, hello []byte)
	// unseen is set when the ServerHello must not be reported.
	unseen bool
}{
	{name: "read header and body", run: func(t *testing.T, fd int, hello []byte) {
		readSizes(t, fd, 5, len(hello)-5)
	}},
	{name: "read byte by byte", run: func(t *testing.T, fd int, hello []byte) {
		for range hello {
			readSizes(t, fd, 1)
		}
	}},
	{name: "recvmsg with the header in its own iovec", run: func(t *testing.T, fd int, hello []byte) {
		n, _, _, _, err := unix.RecvmsgBuffers(fd, [][]byte{make([]byte, 5), make([]byte, len(hello)-5)}, nil, 0)
		wantBytes(t, n, err, len(hello))
	}},
	{name: "readv with the header in its own iovec", run: func(t *testing.T, fd int, hello []byte) {
		n, err := unix.Readv(fd, [][]byte{make([]byte, 5), make([]byte, len(hello)-5)})
		wantBytes(t, n, err, len(hello))
	}},
	{name: "read after MSG_PEEK", run: func(t *testing.T, fd int, hello []byte) {
		n, _, err := unix.Recvfrom(fd, make([]byte, 9), unix.MSG_PEEK)
		wantBytes(t, n, err, 9)
		n, _, _, _, err = unix.RecvmsgBuffers(fd, [][]byte{make([]byte, 9)}, nil, unix.MSG_PEEK)
		wantBytes(t, n, err, 9)
		readSizes(t, fd, 5, len(hello)-5)
	}},
	{name: "MSG_PEEK alone", unseen: true, run: func(t *testing.T, fd int, hello []byte) {
		n, _, err := unix.Recvfrom(fd, make([]byte, len(hello)), unix.MSG_PEEK)
		wantBytes(t, n, err, len(hello))
	}},
	{
		name:     "after stale partial bytes",
		incoming: func(hello []byte) []byte { return append([]byte{0x16, 0x03, 0x03}, hello...) },
		run: func(t *testing.T, fd int, hello []byte) {
			readSizes(t, fd, 3, len(hello))
		},
	},
	{
		name:     "after a partial record on a closed descriptor",
		incoming: func(hello []byte) []byte { return append(serverHello(0xFEEE)[:50], hello...) },
		run: func(t *testing.T, fd int, hello []byte) {
			readSizes(t, fd, 50)
			spare, err := unix.Dup(fd)
			if err == nil {
				err = unix.Close(fd)
			}
			if err == nil {
				err = unix.Dup3(spare, fd, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			readSizes(t, fd, 5, len(hello)-5)
		},
	},
	{name: "recvfrom of a long record", incoming: func(hello []byte) []byte { return longServerHello(binary.BigEndian.Uint16(hello[76:78])) },
		run: func(t *testing.T, fd int, hello []byte) {
			n, _, err := unix.Recvfrom(fd, make([]byte, 5), 0)
			wantBytes(t, n, err, 5)
			n, _, err = unix.Recvfrom(fd, make([]byte, 995), 0)
			wantBytes(t, n, err, 995)
		}},
	{name: "write header and body", run: func(t *testing.T, fd int, hello []byte) {
		for _, part := range [][]byte{hello[:5], hello[5:]} {
			n, err := unix.Write(fd, part)
			wantBytes(t, n, err, len(part))
		}
	}},
	{name: "writev", run: func(t *testing.T, fd int, hello []byte) {
		n, err := unix.Writev(fd, [][]byte{hello[:5], hello[5:]})
		wantBytes(t, n, err, len(hello))
	}},
	{name: "sendmsg", run: func(t *testing.T, fd int, hello []byte) {
		n, err := unix.SendmsgBuffers(fd, [][]byte{hello[:5], hello[5:]}, nil, nil, 0)
		wantBytes(t, n, err, len(hello))
	}},
	{name: "sendto", run: func(t *testing.T, fd int, hello []byte) {
		if err := unix.Sendto(fd, hello, 0, nil); err != nil {
			t.Fatal(err)
		}
	}},
}

func wantBytes(t *testing.T, n int, err error, want int) {
	t.Helper()
	if err != nil || n != want {
		t.Fatalf("transferred %d bytes, %v; want %d", n, err, want)
	}
}

// readSizes reads from fd in calls of exactly the given sizes.
func readSizes(t *testing.T, fd int, sizes ...int) {
	t.Helper()
	for _, size := range sizes {
		n, err := unix.Read(fd, make([]byte, size))
		wantBytes(t, n, err, size)
	}
}

// TestHelloChild is the traced process: scenario i uses descriptor 3+i.
func TestHelloChild(t *testing.T) {
	if os.Getenv(helloChild) == "" {
		t.Skip("run by TestServerHelloReassembly_Kernel")
	}
	for i, scenario := range helloScenarios {
		scenario.run(t, 3+i, serverHello(0xFE00+uint16(i)))
	}
}

// blockThreads parks count threads of this process in read(2) until the test
// ends.
func blockThreads(t *testing.T, count int) {
	t.Helper()
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	started, done := make(chan struct{}), make(chan struct{})
	for range count {
		go func() {
			// The thread ends with the goroutine, which stays locked to it.
			runtime.LockOSThread()
			started <- struct{}{}
			_, _ = unix.Read(pipe[0], make([]byte, 1))
			done <- struct{}{}
		}()
		<-started
	}
	t.Cleanup(func() {
		_ = unix.Close(pipe[1])
		for range count {
			<-done
		}
		_ = unix.Close(pipe[0])
	})
}

// TestServerHelloReassembly_Kernel checks with real probes that a ServerHello
// is found however a process receives or sends it, also while more threads of
// other processes are blocked in read than there used to be room for.
func TestServerHelloReassembly_Kernel(t *testing.T) {
	tracer := newKernelTracer(t)
	if err := tracer.TraceDescendants(); err != nil {
		skipWithoutEBPF(t, "fork tracing unavailable", err)
	}
	blockThreads(t, 1100)

	child := exec.Command(os.Args[0], "-test.run=^TestHelloChild$", "-test.v")
	child.Env = append(os.Environ(), helloChild+"=1")
	for i, scenario := range helloScenarios {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		data := serverHello(0xFE00 + uint16(i))
		if scenario.incoming != nil {
			data = scenario.incoming(data)
		}
		n, err := unix.Write(fds[1], data)
		wantBytes(t, n, err, len(data))
		peer := os.NewFile(uintptr(fds[1]), "peer")
		defer peer.Close()
		end := os.NewFile(uintptr(fds[0]), "child")
		defer end.Close()
		child.ExtraFiles = append(child.ExtraFiles, end)
	}
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	tracer.Close()

	for i, scenario := range helloScenarios {
		if seen := hasSuite(tracer, 0xFE00+uint16(i)); seen == scenario.unseen {
			t.Errorf("%s: reported %v, want %v", scenario.name, seen, !scenario.unseen)
		}
	}
	if lost := tracer.LostEvents(); lost != 0 {
		t.Errorf("LostEvents = %d", lost)
	}
}

// traceCommand runs a command under the tracer and returns what it reports.
func traceCommand(t *testing.T, args ...string) (*linuxTracer, []HTTPEvent) {
	t.Helper()
	tracer := newKernelTracer(t)
	if err := tracer.TraceDescendants(); err != nil {
		skipWithoutEBPF(t, "fork tracing unavailable", err)
	}
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", args[0], err, out)
	}
	return tracer, closeAndCollect(tracer)
}

func closeAndCollect(tracer *linuxTracer) []HTTPEvent {
	collected := make(chan []HTTPEvent)
	go func() {
		var events []HTTPEvent
		for ev := range tracer.Events() {
			events = append(events, ev)
		}
		collected <- events
	}()
	tracer.Close()
	return <-collected
}

// TestCurl_Kernel checks a real OpenSSL client: once the tracer is closed, the
// process that made the request has the version and suite that the server
// negotiated, for TLS 1.2 and 1.3.
func TestCurl_Kernel(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("needs curl")
	}
	for name, version := range map[string]uint16{"TLSv1.2": tls.VersionTLS12, "TLSv1.3": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			var suite uint16
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				suite = r.TLS.CipherSuite
			}))
			server.TLS = &tls.Config{MinVersion: version, MaxVersion: version}
			server.StartTLS()
			defer server.Close()

			tracer, events := traceCommand(t, curl, "-ksS", "--http1.1", server.URL+"/traced")
			if len(events) != 1 || events[0].Path != "/traced" {
				t.Fatalf("events = %+v, want one request for /traced", events)
			}
			if cr, _ := tracer.CipherForConnID(0, events[0].PID); cr.IANAID != suite || cr.Protocol != name {
				t.Errorf("curl has %s suite %#04x, want %s suite %#04x", cr.Protocol, cr.IANAID, name, suite)
			}
			if !slices.ContainsFunc(tracer.Handshakes(), func(cr CipherResult) bool {
				return cr.IANAID == suite && cr.Protocol == name
			}) {
				t.Errorf("Handshakes = %+v, want %s %#04x", tracer.Handshakes(), name, suite)
			}
		})
	}
}

// pythonScript returns the command that runs script, which may use OpenSSL
// through ctypes.
func pythonScript(t *testing.T, script string) []string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	return []string{python, "-I", "-c", script}
}

// TestCapture_EndOfMapping_Kernel checks that a request that ends where its
// mapping does is recorded.
func TestCapture_EndOfMapping_Kernel(t *testing.T) {
	script := `
import ctypes, mmap
libc = ctypes.CDLL(None)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
page = mmap.PAGESIZE
base = libc.mmap(None, 2 * page, 3, 0x22, -1, 0)
libc.munmap(base + page, page)
data = b"GET /edge HTTP/1.1\r\nHost: edge.test\r\n\r\n"
ctypes.memmove(base + page - len(data), data, len(data))
ssl, crypto = ctypes.CDLL("libssl.so.3"), ctypes.CDLL("libcrypto.so.3")
pointer = ctypes.c_void_p
for f in ("TLS_method", "SSL_CTX_new", "SSL_new"):
    getattr(ssl, f).restype = pointer
ssl.SSL_CTX_new.argtypes = ssl.SSL_new.argtypes = ssl.SSL_do_handshake.argtypes = [pointer]
ssl.SSL_set_connect_state.argtypes = ssl.SSL_set_accept_state.argtypes = [pointer]
ssl.SSL_CTX_ctrl.argtypes = [pointer, ctypes.c_int, ctypes.c_long, pointer]
ssl.SSL_CTX_set_cipher_list.argtypes = [pointer, ctypes.c_char_p]
ssl.SSL_set_bio.argtypes = [pointer, pointer, pointer]
ssl.SSL_write.argtypes = [pointer, pointer, ctypes.c_int]
# Two connections joined in memory, with a cipher that needs no certificate.
context = ssl.SSL_CTX_new(ssl.TLS_method())
ssl.SSL_CTX_ctrl(context, 124, 0x0303, None) # SSL_CTRL_SET_MAX_PROTO_VERSION
ssl.SSL_CTX_set_cipher_list(context, b"AECDH-AES128-SHA:@SECLEVEL=0")
client, server = ssl.SSL_new(context), ssl.SSL_new(context)
a, b = pointer(), pointer()
crypto.BIO_new_bio_pair(ctypes.byref(a), ctypes.c_size_t(0), ctypes.byref(b), ctypes.c_size_t(0))
ssl.SSL_set_bio(client, a, a)
ssl.SSL_set_bio(server, b, b)
ssl.SSL_set_connect_state(client)
ssl.SSL_set_accept_state(server)
for _ in range(10):
    done = [ssl.SSL_do_handshake(c) for c in (client, server)]
if done != [1, 1]:
    raise SystemExit("no connection: %s" % done)
if ssl.SSL_write(client, base + page - len(data), len(data)) != len(data):
    raise SystemExit("the write failed")
`
	_, events := traceCommand(t, pythonScript(t, script)...)
	if len(events) != 1 || events[0].Path != "/edge" {
		t.Errorf("events = %+v, want the request for /edge", events)
	}
}

// TestOperations_Kernel checks that primitives are counted when asked for, and
// only then.
func TestOperations_Kernel(t *testing.T) {
	const calls = 5000
	command := pythonScript(t, fmt.Sprintf(`
import ctypes
crypto = ctypes.CDLL("libcrypto.so.3")
state = ctypes.create_string_buffer(512)
for _ in range(%d):
    crypto.MD5_Init(state)
`, calls))
	for _, operations := range []bool{true, false} {
		tr, err := New()
		if err != nil {
			skipWithoutEBPF(t, "eBPF tracing unavailable", err)
		}
		tracer := tr.(*linuxTracer)
		defer tracer.Close()
		if err := tracer.EnableCryptoTracing(operations); err != nil {
			skipWithoutEBPF(t, "crypto tracing unavailable", err)
		}
		if err := tracer.TraceDescendants(); err != nil {
			skipWithoutEBPF(t, "fork tracing unavailable", err)
		}
		if out, err := exec.Command(command[0], command[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("python3: %v\n%s", err, out)
		}
		tracer.Close()

		var md5 int
		for _, pid := range tracer.OperationPIDs() {
			for _, op := range tracer.OperationsForPID(pid) {
				if op.Algorithm == "MD5" {
					md5 += op.Count
				}
			}
		}
		if operations && md5 != calls {
			t.Errorf("counted %d MD5_Init calls, want %d", md5, calls)
		}
		if !operations && len(tracer.OperationPIDs()) != 0 {
			t.Errorf("operations counted although not asked for: %v", tracer.OperationPIDs())
		}
	}
}

// TestBPFLayouts checks that the structs the Go side decodes have the size the
// objects were compiled with, and that the objects of the two architectures
// have the same programs and maps.
func TestBPFLayouts(t *testing.T) {
	var names []string
	for _, arch := range []string{"arm64", "amd64"} {
		spec, err := ebpf.LoadCollectionSpec("bpf/ssl_trace_linux_" + arch + ".o")
		if err != nil {
			t.Fatal(err)
		}
		var fn *btf.Func
		if err := spec.Types.TypeByName("init_cipher_event", &fn); err != nil {
			t.Fatal(err)
		}
		event := fn.Type.(*btf.FuncProto).Params[0].Type.(*btf.Pointer).Target.(*btf.Struct)
		offsets := []uint32{}
		for _, m := range event.Members {
			offsets = append(offsets, m.Offset.Bytes())
		}
		if event.Size != cipherEventSize || !slices.Equal(offsets, []uint32{0, 4, 8, 16, 24, 28}) {
			t.Errorf("%s: cipher_event has %d bytes at offsets %v", arch, event.Size, offsets)
		}
		var objects []string
		for name := range spec.Programs {
			objects = append(objects, "program "+name)
		}
		for name, m := range spec.Maps {
			if !strings.HasPrefix(name, ".") {
				objects = append(objects, fmt.Sprintf("map %s %s %d/%d", name, m.Type, m.KeySize, m.ValueSize))
			}
		}
		slices.Sort(objects)
		if names != nil && !slices.Equal(names, objects) {
			t.Errorf("the objects differ:\n%v\n%v", names, objects)
		}
		names = objects
	}
}
