//go:build linux && (amd64 || arm64)

package httptrace

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// opensslWrites sends each request twice at first: before the handshake is
// done OpenSSL refuses the data and the caller has to repeat the call.
const opensslWrites = `
import socket, ssl, sys
context = ssl._create_unverified_context()
connection = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = context.wrap_bio(incoming, outgoing)
refused = 0
for path in ("/first", "/same", "/same"):
    request = ("GET %s HTTP/1.1\r\nHost: test\r\n\r\n" % path).encode()
    while True:
        try:
            tls.write(request)
            break
        except ssl.SSLWantReadError:
            refused += 1
            connection.sendall(outgoing.read())
            incoming.write(connection.recv(65536))
    connection.sendall(outgoing.read())
if not refused:
    sys.exit("no write was refused")
`

// gnutlsWrites fills the socket until GnuTLS keeps the data and asks for the
// call to be repeated, which is done once with the same data and then with
// none.
const gnutlsWrites = `
import ctypes, ctypes.util, select, socket, ssl, sys, threading
try:
    lib = ctypes.CDLL("libgnutls.so.30")
except OSError:
    print("no GnuTLS")
    sys.exit(0)
server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.load_cert_chain(sys.argv[2])
ours, theirs = socket.socketpair()
ours.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
read = threading.Event()
def serve():
    tls = server.wrap_socket(theirs, server_side=True)
    read.wait()
    try:
        while tls.recv(65536):
            pass
    except OSError:
        pass
threading.Thread(target=serve, daemon=True).start()
session, credentials = ctypes.c_void_p(), ctypes.c_void_p()
lib.gnutls_init(ctypes.byref(session), 2)
lib.gnutls_set_default_priority(session)
lib.gnutls_certificate_allocate_credentials(ctypes.byref(credentials))
lib.gnutls_credentials_set(session, 1, credentials)
lib.gnutls_transport_set_int2(session, ours.fileno(), ours.fileno())
if lib.gnutls_handshake(session) != 0:
    sys.exit("the handshake failed")
ours.setblocking(False)
lib.gnutls_record_send.restype = ctypes.c_ssize_t
lib.gnutls_record_send.argtypes = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
queued = 0
for i in range(200):
    request = b"GET /%d HTTP/1.1\r\nHost: test\r\n\r\n" % i
    request += b"x" * (8000 - len(request))
    sent = lib.gnutls_record_send(session, request, len(request))
    if sent == -28:
        # The kernel may have made room meanwhile, which completes the write.
        sent = lib.gnutls_record_send(session, request, len(request))
        if sent == -28:
            queued += 1
            read.set()
        while sent == -28:
            select.select([], [ours], [])
            sent = lib.gnutls_record_send(session, None, 0)
    if sent != len(request):
        sys.exit("sent %d" % sent)
    if queued and i > 2:
        break
if not queued:
    sys.exit("no write was queued")
print(i + 1)
`

// TestRepeatedWrites_KernelProbes checks with real probes that a request is
// recorded once when the TLS library has the caller repeat the write, and that
// two equal requests are recorded twice.
func TestRepeatedWrites_KernelProbes(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	_, port, _ := strings.Cut(strings.TrimPrefix(server.URL, "https://"), ":")
	// OpenSSL reads the key and the certificate from one file.
	key, err := x509.MarshalPKCS8PrivateKey(server.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := filepath.Join(t.TempDir(), "certificate.pem")
	data := slices.Concat(
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
	)
	if err := os.WriteFile(certificate, data, 0o600); err != nil {
		t.Fatal(err)
	}

	for name, script := range map[string]string{"OpenSSL": opensslWrites, "GnuTLS": gnutlsWrites} {
		t.Run(name, func(t *testing.T) {
			tracer := newKernelTracer(t)
			if err := tracer.TraceDescendants(); err != nil {
				skipWithoutEBPF(t, "fork tracing unavailable", err)
			}
			out, err := exec.Command(python, "-c", script, port, certificate).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			want := []string{"/first", "/same", "/same"}
			if name == "GnuTLS" {
				count, err := strconv.Atoi(strings.TrimSpace(string(out)))
				if err != nil {
					t.Skipf("needs GnuTLS: %s", out)
				}
				want = nil
				for i := range count {
					want = append(want, "/"+strconv.Itoa(i))
				}
			}
			var got []string
			for _, ev := range closeAndCollect(tracer) {
				got = append(got, ev.Path)
			}
			if !slices.Equal(got, want) {
				t.Errorf("requests = %v, want %v", got, want)
			}
		})
	}
}
