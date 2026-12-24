//go:build linux && (amd64 || arm64)

// Package httptrace — Linux eBPF implementation.
// Attaches uprobes to TLS write functions to capture plaintext HTTP/1.x
// and HTTP/2 requests before encryption and emits structured events via a
// ring buffer.  HTTP/2 HEADERS frames are decoded using per-connection HPACK
// decoders keyed by the process and the SSL* pointer in the uprobe arguments.
package httptrace

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/tlsobserve"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	flagTraceAll uint8 = 0x01
	maxBufSize         = 4096
)

// sslEvent mirrors the BPF-side struct ssl_event (ssl_trace.c).
// Fields and alignment must match the C struct exactly.
// Layout: PID(4) + Len(4) + Source(1) + Pad(7) + ConnID(8) + Buf(4096)
//
//	offset  0: PID     uint32
//	offset  4: Len     uint32
//	offset  8: Source  uint8
//	offset  9: Pad     [7]uint8
//	offset 16: ConnID  uint64
//	offset 24: Buf     [4096]uint8
type sslEvent struct {
	PID    uint32
	Len    uint32
	Source uint8
	Pad    [7]uint8
	ConnID uint64
	Buf    [maxBufSize]byte
}

// httpPrograms are the programs that record HTTP requests. The others only
// serve crypto tracing.
var httpPrograms = []string{
	"probe_ssl_write_entry", "probe_ssl_write", "probe_ssl_write_ex_entry", "probe_ssl_write_ex",
	"probe_gnutls_send_entry", "probe_gnutls_send", "probe_gnutls_deinit", "probe_go_tls_write",
}

// ringReader is the part of *ringbuf.Reader the event loops use.
type ringReader interface {
	Read() (ringbuf.Record, error)
	// Flush makes Read return the records already in the ring buffer and then
	// ringbuf.ErrFlushed.
	Flush() error
	Close() error
}

// drainTimeout bounds how long Close waits for the events already in the ring
// buffers to be delivered, so that a caller that does not read Events() cannot
// block it for good.
var drainTimeout = 5 * time.Second

// connKey identifies a TLS connection: the SSL* or session pointer is unique
// only within its process.
type connKey struct {
	pid  uint32
	conn uint64
}

// suiteKey identifies a suite a process negotiated.
type suiteKey struct {
	pid   uint32
	suite uint16
}

// sslCipherKey identifies an OpenSSL SSL_CIPHER object of a process.
type sslCipherKey struct {
	pid    uint32
	cipher uint64
}

// sslCipher is what the OpenSSL probes have told about an SSL_CIPHER object.
type sslCipher struct {
	name string
	bits int
	conn uint64 // the connection last seen to use it, zero if none
}

// negotiation is one TLS negotiation, seen either as a ServerHello or through
// the OpenSSL probes. The latter has no Name until OpenSSL was asked for it.
type negotiation struct {
	CipherResult
	fromHello bool
}

// linuxTracer is the Linux eBPF implementation of Tracer.
type linuxTracer struct {
	mu        sync.Mutex
	coll      *ebpf.Collection
	links     []link.Link
	reader    ringReader
	eventsCh  chan HTTPEvent
	readDone  chan struct{} // closed when readLoop has returned
	done      chan struct{} // closed to abandon a drain nobody is reading
	closeOnce sync.Once
	denied    sync.Once              // warns that uprobes are not permitted
	probed    map[fileID]*probedFile // executables searched for probe points, under mu
	detached  bool                   // no probe may be attached any more, under mu
	closing   bool                   // Close was called, under mu
	attaching sync.WaitGroup         // executables being searched by PrepareProgram
	slots     chan struct{}          // holds one value for each of those

	// Set by TraceDescendants.
	execReader ringReader
	execDone   chan struct{} // closed when followExecs has returned

	// h2 is used by readLoop alone.
	h2 map[connKey]*HTTP2Decoder

	// Cipher tracing (opt-in). cryptoEnabled is set while readLoop runs.
	cryptoEnabled atomic.Bool
	cipherReader  ringReader
	cipherDone    chan struct{}
	// cipherMu protects the fields below.
	cipherMu sync.Mutex
	conns    map[connKey]*negotiation   // connections seen by the OpenSSL probes
	ciphers  map[sslCipherKey]sslCipher // SSL_CIPHER objects
	hellos   map[suiteKey]CipherResult  // last ServerHello of each suite
	latest   map[uint32]CipherResult    // last negotiation of each process
	history  []*negotiation             // every negotiation, oldest first
	listed   map[CipherResult]bool      // ServerHellos in history, without ConnID
	opCounts map[uint32]map[uint32]int  // PID → BPF algorithm ID → calls
	lost     uint64                     // set by Close

	// Detected libraries
	detectedLibs []CryptoLibraryInfo
}

func newLinuxTracer() *linuxTracer {
	return &linuxTracer{
		eventsCh: make(chan HTTPEvent, 256),
		readDone: make(chan struct{}),
		done:     make(chan struct{}),
		probed:   make(map[fileID]*probedFile),
		slots:    make(chan struct{}, maxAttaching),
		h2:       make(map[connKey]*HTTP2Decoder),
		conns:    make(map[connKey]*negotiation),
		ciphers:  make(map[sslCipherKey]sslCipher),
		hellos:   make(map[suiteKey]CipherResult),
		latest:   make(map[uint32]CipherResult),
		listed:   make(map[CipherResult]bool),
		opCounts: make(map[uint32]map[uint32]int),
	}
}

// New loads the pre-compiled BPF object, creates the collection, attaches
// uprobes to all discovered TLS libraries, and starts the ring-buffer
// consumer goroutine. A host without such a library is not an error: the
// command may link one statically, which TraceDescendants and AttachProgram
// cover, and crypto tracing sees handshakes without any.
//
// Returns ErrUnsupported when:
//   - the kernel does not support BPF ring buffers (< 5.8)
//   - the process lacks CAP_BPF or CAP_PERFMON (uprobes also need
//     CAP_SYS_ADMIN; without it a warning is printed)
func New() (Tracer, error) {
	// Remove memlock limit for BPF map creation
	if err := rlimit.RemoveMemlock(); err != nil {
		fmt.Fprintf(os.Stderr, "safer-exec: httptrace: warning: failed to remove memlock limit: %v\n", err)
	}

	if len(bpfObject) == 0 {
		return nil, fmt.Errorf("%w: BPF object not embedded (run go generate)", ErrUnsupported)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return nil, fmt.Errorf("%w: parse BPF spec: %v", ErrUnsupported, err)
	}

	// TraceDescendants loads these.
	for _, name := range followPrograms {
		delete(spec.Programs, name)
	}
	for _, name := range followMaps {
		delete(spec.Maps, name)
	}

	for _, prog := range spec.Programs {
		// Kernels that have ring buffers ignore the version. Without one, the
		// library looks it up in /proc/self/mem, which an executable with file
		// capabilities cannot open.
		if prog.Type == ebpf.Kprobe {
			prog.KernelVersion = 1
		}
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		// A kernel's verifier may reject a crypto tracing program. Load the
		// rest, so that HTTP tracing still works.
		fmt.Fprintf(os.Stderr, "safer-exec: httptrace: BPF load failed (%v); retrying without cipher programs\n", err)
		for name := range spec.Programs {
			if !slices.Contains(httpPrograms, name) {
				delete(spec.Programs, name)
			}
		}
		// EnableCryptoTracing reports the missing map.
		delete(spec.Maps, "cipher_events")
		if coll, err = ebpf.NewCollection(spec); err != nil {
			return nil, fmt.Errorf("%w: load BPF objects: %v", ErrUnsupported, err)
		}
	}

	reader, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("%w: open ring buffer reader: %v", ErrUnsupported, err)
	}

	t := newLinuxTracer()
	t.coll, t.reader = coll, reader
	t.attachLibraryProbes()

	go t.readLoop()
	return t, nil
}

// attachLibraryProbes attaches SSL_write, SSL_write_ex and gnutls_record_send
// uprobes to every shared library instance found under standard Linux library
// paths, and records the libraries with their versions.
func (t *linuxTracer) attachLibraryProbes() {
	for _, l := range []struct {
		library, name string
		probes        []probe
	}{
		{"libssl", "OpenSSL", sslWriteProbes},
		{"libgnutls", "GnuTLS", gnutlsProbes},
	} {
		for _, p := range l.probes {
			for _, path := range t.attachLibrary(l.library, p) {
				t.detectedLibs = append(t.detectedLibs, CryptoLibraryInfo{
					Name:    l.name,
					Path:    path,
					Version: extractLibVersion(path, l.name),
					Source:  "ebpf_uprobe",
				})
			}
		}
	}
	// A library has several probes.
	t.detectedLibs = deduplicateLibs(t.detectedLibs)
}

// probe is a program to attach to a function, at its entry or its return.
type probe struct {
	symbol, program string
	ret             bool
}

// attach attaches p to the function of the library at path, and reports whether
// it did.
func (t *linuxTracer) attach(ex *link.Executable, path string, p probe) bool {
	return t.attachAt(ex, path, p, 0) != nil
}

// attachAt is attach for a function whose offset in the file is known. The
// offset 0 has the function looked up by its name. It returns nil when it did not
// attach p.
func (t *linuxTracer) attachAt(ex *link.Executable, path string, p probe, offset uint64) link.Link {
	prog := t.coll.Programs[p.program]
	if prog == nil {
		return nil
	}
	uprobe := ex.Uprobe
	if p.ret {
		uprobe = ex.Uretprobe
	}
	l, err := uprobe(p.symbol, prog, &link.UprobeOptions{Address: offset})
	if err != nil {
		// Any other error means that the file lacks the function.
		if errors.Is(err, os.ErrPermission) {
			t.denied.Do(func() {
				fmt.Fprintln(os.Stderr, "safer-exec: warning: http-trace: the kernel refused the probes on TLS libraries, which need CAP_SYS_ADMIN; HTTPS requests will not be recorded")
			})
		}
		return nil
	}
	fmt.Fprintf(os.Stderr, "safer-exec: httptrace: attached to %s symbol %s (return=%v)\n", path, p.symbol, p.ret)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached {
		l.Close()
		return nil
	}
	t.links = append(t.links, l)
	return l
}

// attachLibrary attaches p to every copy of the library and returns those it
// could be attached to.
func (t *linuxTracer) attachLibrary(library string, p probe) []string {
	var attached []string
	for _, path := range findLibraries(library) {
		if ex, err := link.OpenExecutable(path); err == nil && t.attach(ex, path, p) {
			attached = append(attached, path)
		}
	}
	return attached
}

// libraryDirs are where Linux distributions and source builds put libraries.
var libraryDirs = []string{
	"/usr/lib/x86_64-linux-gnu",
	"/usr/lib/aarch64-linux-gnu",
	"/lib/x86_64-linux-gnu",
	"/lib/aarch64-linux-gnu",
	"/usr/lib64",
	"/lib64",
	"/usr/lib",
	"/lib",
	"/usr/local/lib",
	"/usr/local/lib64",
}

// findLibraries returns the files of the shared library ("libssl"), each once
// however many names lead to it.
func findLibraries(library string) []string {
	var found []string
	for _, dir := range libraryDirs {
		matches, _ := filepath.Glob(filepath.Join(dir, library+".so*"))
		for _, path := range matches {
			if real, err := filepath.EvalSymlinks(path); err == nil {
				path = real
			}
			if !slices.Contains(found, path) {
				found = append(found, path)
			}
		}
	}
	return found
}

// AttachProgram attaches the probes to the TLS library linked into the
// executable at path: OpenSSL as Node.js and some Python builds have it, or
// Go's crypto/tls. A program without one is not an error.
func (t *linuxTracer) AttachProgram(path string) error {
	exe, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open executable: %w", err)
	}
	defer exe.Close()
	info, err := exe.Stat()
	if err != nil {
		return fmt.Errorf("open executable: %w", err)
	}
	if file := t.claim(info); file != nil {
		t.attachProgram(exe, path, file)
	}
	return nil
}

// sslWriteProbes record what is sent through OpenSSL.
var sslWriteProbes = []probe{
	{"SSL_write", "probe_ssl_write_entry", false},
	{"SSL_write", "probe_ssl_write", true},
	{"SSL_write_ex", "probe_ssl_write_ex_entry", false},
	{"SSL_write_ex", "probe_ssl_write_ex", true},
}

// gnutlsProbes record what is sent through GnuTLS.
var gnutlsProbes = []probe{
	{"gnutls_record_send", "probe_gnutls_send_entry", false},
	{"gnutls_record_send", "probe_gnutls_send", true},
	{"gnutls_deinit", "probe_gnutls_deinit", false},
}

// sslCipherProbes follow what OpenSSL says about its connections.
var sslCipherProbes = []probe{
	{"SSL_get_current_cipher", "probe_ssl_cipher_entry", false},
	{"SSL_get_current_cipher", "probe_ssl_cipher", true},
	{"SSL_CIPHER_get_name", "probe_ssl_cipher_name_entry", false},
	{"SSL_CIPHER_get_name", "probe_ssl_cipher_name", true},
	{"SSL_CIPHER_get_bits", "probe_ssl_cipher_bits_entry", false},
	{"SSL_CIPHER_get_bits", "probe_ssl_cipher_bits", true},
	{"SSL_get_version", "probe_ssl_version_entry", false},
	{"SSL_get_version", "probe_ssl_version", true},
}

// attachProgram attaches the probes to exe, for which claim returned file and
// which messages call name. The path of the descriptor leads to the file also
// when name does not, as for a program in the mount namespace of the sandbox.
func (t *linuxTracer) attachProgram(exe *os.File, name string, file *probedFile) {
	defer close(file.done)
	symbols, err := newProgramSymbols(exe)
	if err != nil {
		return // a script, or a program for another architecture
	}
	var target *executable
	defer func() { target.close() }()
	attach := func(p probe, offset uint64) {
		if target == nil {
			if target, err = openExecutable(exe); err != nil {
				fmt.Fprintf(os.Stderr, "safer-exec: warning: http-trace: cannot attach to %s: %v\n", name, err)
				return
			}
		}
		if l := t.attachAt(target.Executable, name, p, offset); l != nil {
			t.keep(file, l)
		}
	}
	if offset, ok := symbols.findGoTLSWrite(); ok {
		attach(probe{goTLSWrite, "probe_go_tls_write", false}, offset)
	}
	// The probes that record requests go first, see followExecs.
	probes := sslWriteProbes
	if t.cryptoEnabled.Load() {
		probes = slices.Concat(sslWriteProbes, sslCipherProbes)
	}
	names := make([]string, len(probes))
	for i, p := range probes {
		names[i] = p.symbol
	}
	offsets := symbols.find(names...)
	if offsets["SSL_write"] == 0 && offsets["SSL_write_ex"] == 0 {
		return
	}
	for _, p := range probes {
		if offset, ok := offsets[p.symbol]; ok {
			attach(p, offset)
		}
	}
}

// AddPID adds a PID to the eBPF pid_filter map.
func (t *linuxTracer) AddPID(pid uint32) error {
	return t.coll.Maps["pid_filter"].Put(pid, pidRecord)
}

// RemovePID removes a PID from the eBPF pid_filter map.
func (t *linuxTracer) RemovePID(pid uint32) error {
	return t.coll.Maps["pid_filter"].Delete(pid)
}

// SetTraceAll sets or clears FLAG_TRACE_ALL in the BPF config map.
func (t *linuxTracer) SetTraceAll(enabled bool) error {
	key := uint32(0)
	val := uint8(0)
	if enabled {
		val = flagTraceAll
	}
	return t.coll.Maps["config_flags"].Put(key, val)
}

// Events returns the channel of parsed HTTPEvents.
func (t *linuxTracer) Events() <-chan HTTPEvent {
	return t.eventsCh
}

// Close detaches the probes, delivers the events they had already recorded and
// releases all eBPF resources. Every event of a process that exited before the
// call is on Events(), and its ciphers are in CipherForConnID, once it returns.
// The operation and lost-event counters are read here.
func (t *linuxTracer) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closing = true
		t.mu.Unlock()
		if t.execReader != nil {
			_ = t.execReader.Close()
			select {
			case <-t.execDone:
			case <-time.After(drainTimeout):
				// Reading a file can block for good, as on a network file system.
				fmt.Fprintln(os.Stderr, "safer-exec: warning: http-trace: a program is still being searched for its TLS library; its requests are missing from the report")
			}
		}
		// Detach first, so that the ring buffers can only shrink.
		t.detach()
		t.drain()
		_ = t.reader.Close()
		if t.cipherReader != nil {
			_ = t.cipherReader.Close()
		}
		t.readCounters()
		t.closeObjects()
	})
	return nil
}

// drain waits until both event loops have processed what is in the ring
// buffers, or until drainTimeout.
func (t *linuxTracer) drain() {
	timeout := time.NewTimer(drainTimeout)
	defer timeout.Stop()
	if t.cipherReader != nil {
		_ = t.cipherReader.Flush()
	}
	_ = t.reader.Flush()
	for _, loop := range []struct {
		name string
		done chan struct{}
	}{{"cipher", t.cipherDone}, {"HTTP", t.readDone}} {
		if loop.done == nil {
			continue // crypto tracing is off
		}
		select {
		case <-loop.done:
		case <-timeout.C:
			fmt.Fprintf(os.Stderr, "safer-exec: httptrace: warning: %s events still pending after %v; the report may be incomplete\n", loop.name, drainTimeout)
			close(t.done)
			return
		}
	}
}

// detach removes every probe.
func (t *linuxTracer) detach() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.detached = true
	for _, l := range t.links {
		l.Close()
	}
	t.links = nil
}

// readCounters copies the counters the programs keep in maps.
func (t *linuxTracer) readCounters() {
	if t.coll == nil {
		return
	}
	t.cipherMu.Lock()
	defer t.cipherMu.Unlock()
	if m := t.coll.Maps["lost_events"]; m != nil {
		if err := m.Lookup(uint32(0), &t.lost); err != nil {
			fmt.Fprintf(os.Stderr, "safer-exec: httptrace: warning: failed to read the lost event count: %v\n", err)
		}
	}
	if m := t.coll.Maps["crypto_ops"]; m != nil {
		var key struct{ PID, Algorithm uint32 }
		var count uint64
		entries := m.Iterate()
		for entries.Next(&key, &count) {
			t.addOperations(key.PID, key.Algorithm, int(count))
		}
		if err := entries.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "safer-exec: httptrace: warning: failed to read the operation counts: %v\n", err)
		}
	}
}

// addOperations counts calls of a primitive. Callers hold cipherMu.
func (t *linuxTracer) addOperations(pid, algorithm uint32, count int) {
	if t.opCounts[pid] == nil {
		t.opCounts[pid] = make(map[uint32]int)
	}
	t.opCounts[pid][algorithm] += count
}

func (t *linuxTracer) closeObjects() {
	if t.coll != nil {
		t.coll.Close()
	}
}

// requests returns the HTTP requests in the plaintext of one TLS write, and the
// body of an HTTP/1.x one.
func (t *linuxTracer) requests(ev *sslEvent) ([]HTTP2Request, string) {
	payload := ev.Buf[:ev.Len]
	key := connKey{ev.PID, ev.ConnID}

	if method, path, query, host, body, ok := ParseHTTPRequest(payload); ok {
		delete(t.h2, key) // the address of an HTTP/2 connection was reused
		return []HTTP2Request{{Method: method, Path: path, Query: query, Host: host}}, body
	}

	// A connection known to speak HTTP/2 gets every write, so that the HPACK
	// state stays complete.
	dec := t.h2[key]
	if dec == nil {
		if !IsHTTP2(payload) {
			return nil, ""
		}
		dec = NewHTTP2Decoder()
		t.h2[key] = dec
	}
	return dec.Requests(payload), ""
}

// readLoop consumes records from the BPF ring buffer, parses each one as an
// ssl_event, attempts HTTP/1.x then HTTP/2 parsing, and delivers events to
// eventsCh. A slow consumer holds it up while the ring buffer absorbs bursts.
func (t *linuxTracer) readLoop() {
	defer close(t.readDone)
	defer close(t.eventsCh)

	for {
		record, err := t.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, ringbuf.ErrFlushed) {
				return
			}
			// Transient read error (e.g. on custom kernels) — retry.
			time.Sleep(10 * time.Millisecond)
			continue
		}

		ev := decodeEvent(record.RawSample)
		if ev == nil {
			continue
		}

		requests, body := t.requests(ev)
		for _, request := range requests {
			select {
			case t.eventsCh <- t.httpEvent(ev, request, body):
			case <-t.done:
				return
			}
		}
	}
}

// httpEvent describes a request written in ev, with the cipher of its
// connection when crypto tracing is on.
func (t *linuxTracer) httpEvent(ev *sslEvent, request HTTP2Request, body string) HTTPEvent {
	event := HTTPEvent{
		PID:      ev.PID,
		Method:   request.Method,
		Path:     request.Path,
		Host:     request.Host,
		Protocol: "https",
		Port:     443,
		Query:    request.Query,
		Body:     body,
		Source:   Source(ev.Source),
	}
	if h, pStr, err := net.SplitHostPort(request.Host); err == nil {
		event.Host = h
		if p, err := strconv.Atoi(pStr); err == nil {
			event.Port = p
		}
	}

	if !t.cryptoEnabled.Load() {
		return event
	}
	if cipher, ok := t.CipherForConnID(ev.ConnID, ev.PID); ok {
		event.CipherName = cipher.Name
		event.CipherSuite = cipher.IANAID
		event.TLSVersion = cipher.Protocol
		event.CipherBits = cipher.Bits
	}
	// Determine crypto library from source
	switch event.Source {
	case SourceSSLWrite:
		event.CryptoLibrary = "OpenSSL"
	case SourceGoTLS:
		event.CryptoLibrary = "Go crypto/tls"
	case SourceGnuTLSSend:
		event.CryptoLibrary = "GnuTLS"
	}
	for _, lib := range t.detectedLibs {
		if lib.Name == event.CryptoLibrary {
			event.CryptoLibraryVersion = lib.Version
			break
		}
	}
	return event
}

// decodeEvent parses raw ring-buffer bytes into an sslEvent using
// little-endian byte order (all supported platforms are LE).
//
// Wire layout (matches ssl_trace.c struct ssl_event):
//
//	[0:4]   PID     uint32 LE
//	[4:8]   Len     uint32 LE
//	[8]     Source  uint8
//	[9:16]  Pad     [7]uint8
//	[16:24] ConnID  uint64 LE
//	[24:]   Buf     [maxBufSize]byte
func decodeEvent(data []byte) *sslEvent {
	const headerSize = 4 + 4 + 1 + 7 + 8 // PID(4)+Len(4)+Source(1)+Pad(7)+ConnID(8) = 24
	if len(data) < headerSize {
		return nil
	}

	ev := &sslEvent{}
	ev.PID = binary.LittleEndian.Uint32(data[0:4])
	ev.Len = binary.LittleEndian.Uint32(data[4:8])
	ev.Source = data[8]
	// data[9:16] = pad, skip
	ev.ConnID = binary.LittleEndian.Uint64(data[16:24])

	if ev.Len > maxBufSize {
		ev.Len = maxBufSize
	}
	const payloadStart = 24
	if len(data) <= payloadStart {
		return nil
	}
	available := uint32(len(data) - payloadStart)
	capLen := ev.Len
	if capLen > available {
		capLen = available
	}
	copy(ev.Buf[:capLen], data[payloadStart:payloadStart+int(capLen)])
	ev.Len = capLen
	return ev
}

// cryptoOps names the primitives the crypto uprobes count, by the BPF
// algorithm ID (see record_crypto_op in ssl_trace.c), and the libcrypto
// function and program that count each.
var cryptoOps = []struct {
	id              uint32
	kind, algorithm string
	probe
}{
	{1, "digest", "MD5", probe{"MD5_Init", "probe_crypto_md5", false}},
	{2, "digest", "SHA-1", probe{"SHA1_Init", "probe_crypto_sha1", false}},
	{3, "digest", "SHA-256", probe{"SHA256_Init", "probe_crypto_sha256", false}},
	{4, "digest", "SHA-512", probe{"SHA512_Init", "probe_crypto_sha512", false}},
	{5, "encrypt", "AES", probe{"AES_set_encrypt_key", "probe_crypto_aes_enc", false}},
	{6, "decrypt", "AES", probe{"AES_set_decrypt_key", "probe_crypto_aes_dec", false}},
	{7, "digest", "SHA-224", probe{"SHA224_Init", "probe_crypto_sha224", false}},
	{8, "digest", "SHA-384", probe{"SHA384_Init", "probe_crypto_sha384", false}},
}

// EnableCryptoTracing attaches the programs that follow TLS negotiations and
// starts the cipher event consumer goroutine. With operations, the digest and
// AES key setup calls are counted too.
func (t *linuxTracer) EnableCryptoTracing(operations bool) error {
	events := t.coll.Maps["cipher_events"]
	if events == nil {
		return errors.New("cipher tracing is not available on this kernel")
	}

	reader, err := ringbuf.NewReader(events)
	if err != nil {
		return fmt.Errorf("open cipher ring buffer: %w", err)
	}

	t.cipherReader = reader
	t.cipherDone = make(chan struct{})
	t.cryptoEnabled.Store(true)

	for _, p := range sslCipherProbes {
		t.attachLibrary("libssl", p)
	}
	if err := t.attachSocketProbes(); err != nil {
		// What programs ask OpenSSL is still recorded.
		fmt.Fprintf(os.Stderr, "safer-exec: warning: crypto-trace: TLS handshakes will be missed: %v\n", err)
	}
	if operations {
		for _, op := range cryptoOps {
			t.attachLibrary("libcrypto", op.probe)
		}
	}

	go t.readCipherLoop()
	return nil
}

// attachSocketProbes attaches the programs that search the data of system calls
// for ServerHello records.
func (t *linuxTracer) attachSocketProbes() error {
	for _, hook := range []struct{ tracepoint, prog string }{
		{"sys_exit", "trace_sys_exit"},
		{"sys_enter", "trace_sys_enter"},
	} {
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    hook.tracepoint,
			Program: t.coll.Programs[hook.prog],
		})
		if err != nil {
			return fmt.Errorf("attach %s: %w", hook.tracepoint, err)
		}
		t.mu.Lock()
		t.links = append(t.links, l)
		t.mu.Unlock()
	}
	return nil
}

// DetectedLibraries returns the list of crypto libraries detected during probing.
func (t *linuxTracer) DetectedLibraries() []CryptoLibraryInfo {
	return t.detectedLibs
}

// CipherForConnID returns the cipher suite negotiated on the given connID of
// the process pid, or else the last one negotiated by that process. A
// connection whose handshake has not been seen to finish has none yet: the
// caller can ask again after Close, when every recorded event has been
// processed.
func (t *linuxTracer) CipherForConnID(connID uint64, pid uint32) (CipherResult, bool) {
	t.cipherMu.Lock()
	defer t.cipherMu.Unlock()
	if n := t.conns[connKey{pid, connID}]; n != nil && n.Name != "" {
		return t.complete(n.CipherResult), true
	}
	if latest, ok := t.latest[pid]; ok {
		return t.complete(latest), true
	}
	return CipherResult{}, false
}

// complete adds what the ServerHello of the same process and suite told and
// OpenSSL was not asked for. Callers hold cipherMu.
func (t *linuxTracer) complete(cr CipherResult) CipherResult {
	hello, ok := t.hellos[suiteKey{cr.PID, cr.IANAID}]
	if !ok || cr.IANAID == 0 {
		return cr
	}
	cr.Protocol = cmp.Or(cr.Protocol, hello.Protocol)
	cr.Bits = cmp.Or(cr.Bits, hello.Bits)
	if cr.Protocol == hello.Protocol {
		cr.Group = cmp.Or(cr.Group, hello.Group)
	}
	return cr
}

// Handshakes returns the distinct negotiations in the order they were first
// seen. One seen only by the OpenSSL probes is left out when a ServerHello of
// the same process has its suite.
func (t *linuxTracer) Handshakes() []CipherResult {
	t.cipherMu.Lock()
	defer t.cipherMu.Unlock()
	type key struct {
		pid            uint32
		suite, group   uint16
		name, protocol string
	}
	seen := make(map[key]bool)
	var result []CipherResult
	for _, n := range t.history {
		if _, ok := t.hellos[suiteKey{n.PID, n.IANAID}]; ok && n.IANAID != 0 && !n.fromHello {
			continue
		}
		k := key{pid: n.PID, suite: n.IANAID, group: n.Group, protocol: n.Protocol}
		if n.IANAID == 0 {
			k.name = n.Name
		}
		if !seen[k] {
			seen[k] = true
			result = append(result, n.CipherResult)
		}
	}
	return result
}

// OperationPIDs returns the processes that called a counted primitive.
func (t *linuxTracer) OperationPIDs() []uint32 {
	t.cipherMu.Lock()
	defer t.cipherMu.Unlock()
	return slices.Sorted(maps.Keys(t.opCounts))
}

// OperationsForPID returns the cryptographic primitives the process called.
func (t *linuxTracer) OperationsForPID(pid uint32) []CryptoOperation {
	t.cipherMu.Lock()
	defer t.cipherMu.Unlock()
	var ops []CryptoOperation
	for _, op := range cryptoOps {
		if n := t.opCounts[pid][op.id]; n > 0 {
			ops = append(ops, CryptoOperation{Type: op.kind, Algorithm: op.algorithm, Count: n})
		}
	}
	return ops
}

// LostEvents returns how many events the kernel dropped.
func (t *linuxTracer) LostEvents() uint64 {
	t.cipherMu.Lock()
	defer t.cipherMu.Unlock()
	return t.lost
}

// extractLibVersion extracts a library version from a shared library path.
//
// Examples:
//
//	"/usr/lib/x86_64-linux-gnu/libssl.so.3"    → "3"
//	"/usr/lib/x86_64-linux-gnu/libssl.so.1.1"  → "1.1"
//	"/usr/lib/libgnutls.so.30.41.1"             → "30.41.1"
func extractLibVersion(path, libName string) string {
	base := filepath.Base(path)

	// Strip known library prefixes
	prefixes := []string{"libssl.so.", "libcrypto.so.", "libgnutls.so.", "libnss3.so.", "libnssutil3.so."}
	for _, prefix := range prefixes {
		if strings.HasPrefix(base, prefix) {
			ver := strings.TrimPrefix(base, prefix)
			if ver != "" && ver != base {
				return ver
			}
		}
	}

	// Generic: try to find a version-like suffix
	ext := filepath.Ext(base)
	if ext != "" && strings.HasPrefix(ext, ".so.") {
		return ext[4:]
	}

	// For version-less symlinks like "libssl.so" → "libssl.so.3",
	// resolve the symlink and try again
	if real, err := filepath.EvalSymlinks(path); err == nil && real != path {
		return extractLibVersion(real, libName)
	}

	return ""
}

// deduplicateLibs removes duplicate crypto library entries (by path).
func deduplicateLibs(libs []CryptoLibraryInfo) []CryptoLibraryInfo {
	seen := make(map[string]bool)
	var result []CryptoLibraryInfo
	for _, lib := range libs {
		if !seen[lib.Path] {
			seen[lib.Path] = true
			result = append(result, lib)
		}
	}
	return result
}

// Values of cipherEvent.Kind (enum cipher_event_kind in ssl_trace.c).
const (
	eventHandshake     uint32 = iota + 1 // ConnID = fd, Value = bytes of Data
	eventCurrentCipher                   // ConnID = SSL*, Cipher = SSL_CIPHER*
	eventCipherName                      // Cipher = SSL_CIPHER*, Data = suite name
	eventCipherBits                      // Cipher = SSL_CIPHER*, Value = secret bits
	eventVersion                         // ConnID = SSL*, Data = version string
)

const maxCipherData = 128

// cipherEvent mirrors the BPF-side struct cipher_event (ssl_trace.c):
//
//	offset  0: PID     uint32
//	offset  4: Kind    uint32
//	offset  8: ConnID  uint64
//	offset 16: Cipher  uint64
//	offset 24: Value   uint32
//	offset 28: Data    [128]byte
//	total: 160 bytes (including trailing alignment padding)
type cipherEvent struct {
	PID    uint32
	Kind   uint32
	ConnID uint64
	Cipher uint64
	Value  uint32
	Data   [maxCipherData]byte
}

const cipherEventSize = 160

func decodeCipherEvent(data []byte) *cipherEvent {
	if len(data) < cipherEventSize {
		return nil
	}
	ev := &cipherEvent{
		PID:    binary.LittleEndian.Uint32(data[0:4]),
		Kind:   binary.LittleEndian.Uint32(data[4:8]),
		ConnID: binary.LittleEndian.Uint64(data[8:16]),
		Cipher: binary.LittleEndian.Uint64(data[16:24]),
		Value:  binary.LittleEndian.Uint32(data[24:28]),
	}
	copy(ev.Data[:], data[28:])
	return ev
}

// readCipherLoop consumes cipher events from the cipher ring buffer.
func (t *linuxTracer) readCipherLoop() {
	defer close(t.cipherDone)

	if t.cipherReader == nil {
		return
	}

	for {
		record, err := t.cipherReader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, ringbuf.ErrFlushed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}

		ev := decodeCipherEvent(record.RawSample)
		if ev == nil {
			continue
		}

		t.handleCipherEvent(ev)
	}
}

// handleCipherEvent folds one cipher event into the state behind
// CipherForConnID and Handshakes. OpenSSL's answers come in the order the
// program asks, so a connection's version may arrive before or after its suite.
func (t *linuxTracer) handleCipherEvent(ev *cipherEvent) {
	t.cipherMu.Lock()
	defer t.cipherMu.Unlock()

	text := func() string {
		s, _, _ := bytes.Cut(ev.Data[:], []byte{0})
		return string(s)
	}
	object := sslCipherKey{ev.PID, ev.Cipher}
	cipher := t.ciphers[object]

	switch ev.Kind {
	case eventHandshake:
		t.handleServerHello(ev)
		return
	case eventVersion:
		t.setVersion(connKey{ev.PID, ev.ConnID}, text())
		return
	case eventCurrentCipher:
		cipher.conn = ev.ConnID
	case eventCipherName:
		cipher.name = text()
	case eventCipherBits:
		cipher.bits = int(ev.Value)
	default:
		return
	}
	t.ciphers[object] = cipher
	if cipher.conn != 0 && cipher.name != "" {
		t.setCipher(connKey{ev.PID, cipher.conn}, cipher)
	}
}

// handleServerHello records the negotiation in a ServerHello record that a
// process read or wrote.
func (t *linuxTracer) handleServerHello(ev *cipherEvent) {
	hello, ok := tlsobserve.ParseServerHello(ev.Data[:min(ev.Value, maxCipherData)])
	if !ok {
		return
	}
	suite := tlsobserve.Suite(hello.CipherSuite)
	name, known := CipherNameByID(hello.CipherSuite)
	if !known {
		name = suite.Name
	}
	cr := CipherResult{
		ConnID:   ev.ConnID,
		PID:      ev.PID,
		Name:     name,
		IANAName: IANACipherName(name),
		IANAID:   hello.CipherSuite,
		Bits:     suite.EncryptionBits,
		Group:    hello.Group,
	}
	if hello.Version != 0 {
		cr.Protocol = tlsobserve.VersionName(hello.Version)
	}
	// A busy process repeats its negotiations without end: each is listed once.
	distinct := cr
	distinct.ConnID = 0
	if !t.listed[distinct] {
		t.listed[distinct] = true
		t.history = append(t.history, &negotiation{CipherResult: cr, fromHello: true})
	}
	t.hellos[suiteKey{ev.PID, cr.IANAID}] = cr
	t.latest[ev.PID] = cr
}

// setVersion records the answer of SSL_get_version for a connection.
func (t *linuxTracer) setVersion(key connKey, version string) {
	if !strings.HasPrefix(version, "TLS") && !strings.HasPrefix(version, "DTLS") {
		return // "unknown"
	}
	n := t.conns[key]
	if n == nil || n.Name != "" && n.Protocol != "" && n.Protocol != version {
		// A first sight of the connection, or a new one at its address.
		n = &negotiation{CipherResult: CipherResult{ConnID: key.conn, PID: key.pid}}
		t.conns[key] = n
	}
	n.Protocol = version
	if n.Name != "" {
		t.latest[key.pid] = n.CipherResult
	}
}

// setCipher records the suite OpenSSL named for a connection.
func (t *linuxTracer) setCipher(key connKey, cipher sslCipher) {
	id, _ := knownIANACipher(cipher.name)
	tls13 := id>>8 == 0x13
	n := t.conns[key]
	if n == nil {
		n = &negotiation{CipherResult: CipherResult{ConnID: key.conn, PID: key.pid}}
		t.conns[key] = n
	} else if n.Name != "" && n.Name != cipher.name {
		// A new connection at the address of an earlier one. It keeps the
		// version only if the suite can belong to it.
		protocol := n.Protocol
		if (protocol == tlsobserve.VersionName(tls.VersionTLS13)) != tls13 {
			protocol = ""
		}
		n = &negotiation{CipherResult: CipherResult{ConnID: key.conn, PID: key.pid, Protocol: protocol}}
		t.conns[key] = n
	}
	if n.Name == "" {
		t.history = append(t.history, n)
	}
	n.Name = cipher.name
	n.IANAName = IANACipherName(cipher.name)
	n.IANAID = id
	if tls13 {
		n.Protocol = tlsobserve.VersionName(tls.VersionTLS13)
	}
	n.Bits = cmp.Or(cipher.bits, n.Bits)
	if n.Bits == 0 && id != 0 {
		n.Bits = tlsobserve.Suite(id).EncryptionBits
	}
	t.latest[key.pid] = n.CipherResult
}

// PidDescendants returns all PIDs that are direct or transitive children of
// rootPID by walking /proc/<pid>/task/<tid>/children.
// Exported so callers in engine_linux.go can use it.
func PidDescendants(rootPID uint32) map[uint32]struct{} {
	result := map[uint32]struct{}{rootPID: {}}
	addChildren(rootPID, result)
	return result
}

func addChildren(pid uint32, result map[uint32]struct{}) {
	path := fmt.Sprintf("/proc/%d/task/%d/children", pid, pid)
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, field := range strings.Fields(string(data)) {
		v, err := strconv.ParseUint(field, 10, 32)
		if err != nil {
			continue
		}
		child := uint32(v)
		if _, seen := result[child]; !seen {
			result[child] = struct{}{}
			addChildren(child, result)
		}
	}
}
