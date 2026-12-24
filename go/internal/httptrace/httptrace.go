// Package httptrace provides HTTP URL and method tracing for sandboxed processes
// via eBPF uprobes on TLS write functions (SSL_write, GnuTLS gnutls_record_send,
// and Go's crypto/tls.(*Conn).Write). Captures plaintext HTTP/1.x and HTTP/2
// requests before TLS encryption, parses the method and URL, and emits
// structured events.
//
// HTTP/2 support:
// HTTP/2 uses HPACK-compressed binary framing (RFC 7540/7541). The tracer
// maintains a per-connection hpack.Decoder (keyed by the process and the SSL*
// pointer) so that the dynamic compression table stays consistent across multiple writes
// on the same TLS connection.
//
// Platform support:
//   - Linux (amd64, arm64): full eBPF implementation; requires kernel >= 5.8,
//     CAP_BPF, CAP_PERFMON and CAP_SYS_ADMIN in the init user namespace.
//   - All other platforms: no-op stub — New() returns ErrUnsupported.
package httptrace

import "errors"

// ErrUnsupported is returned by New() on platforms where eBPF tracing is
// not available (non-Linux, unsupported arch, kernel < 5.8, or missing caps).
var ErrUnsupported = errors.New("httptrace: eBPF HTTP tracing not supported on this platform/kernel")

// Source identifies which TLS library produced an event.
type Source uint8

const (
	SourceSSLWrite   Source = 0 // OpenSSL / BoringSSL SSL_write
	SourceGoTLS      Source = 1 // Go crypto/tls (*Conn).Write
	SourceGnuTLSSend Source = 2 // GnuTLS gnutls_record_send
)

func (s Source) String() string {
	switch s {
	case SourceSSLWrite:
		return "ssl_write_uprobe"
	case SourceGoTLS:
		return "go_tls_uprobe"
	case SourceGnuTLSSend:
		return "gnutls_uprobe"
	default:
		return "unknown"
	}
}

// HTTPEvent is a single HTTP request observed in a TLS write buffer.
type HTTPEvent struct {
	// PID is the host PID of the process that made the TLS write call.
	PID uint32
	// Method is the HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS).
	Method string
	// Path is the request path (e.g. "/v1/packages").
	Path string
	// Host is the value of the Host header (e.g. "registry.npmjs.org").
	Host string
	// Protocol is the protocol used ("http" or "https").
	Protocol string
	// Port is the TCP port of the request.
	Port int
	// Query is the query parameters of the request.
	Query string
	// Body is the request body.
	Body string
	// Source identifies which TLS library was intercepted.
	Source Source

	// CipherSuite is the IANA cipher suite ID (e.g., 0xC02C for ECDHE-RSA-AES256-GCM-SHA384).
	// Populated when crypto tracing is active and the cipher has been resolved for this connection.
	CipherSuite uint16
	// CipherName is the human-readable cipher name (e.g., "ECDHE-RSA-AES256-GCM-SHA384").
	CipherName string
	// TLSVersion is the negotiated TLS version (e.g., "TLSv1.2").
	TLSVersion string
	// CipherBits is the number of secret bits in the cipher.
	CipherBits int
	// CryptoLibrary is the name of the detected crypto library for this connection.
	CryptoLibrary string
	// CryptoLibraryVersion is the version of the detected crypto library.
	CryptoLibraryVersion string
}

// Tracer attaches eBPF uprobes to TLS write functions and emits HTTPEvents
// for every HTTP/1.x request observed in the captured buffers.
type Tracer interface {
	// TraceDescendants records every process the calling process starts from
	// now on, and their descendants, but not the caller itself. The programs
	// they start get the probes AttachProgram attaches. It fails where
	// the kernel cannot follow forks; AddPID is then the way to select
	// processes.
	TraceDescendants() error
	// AddPID adds a PID, as numbered in the initial PID namespace, to the eBPF
	// filter so that traffic from that process is captured. Safe to call
	// concurrently.
	AddPID(pid uint32) error
	// RemovePID removes a PID from the eBPF filter.
	RemovePID(pid uint32) error
	// SetTraceAll bypasses the PID filter and captures from every process
	// that loads a supported TLS library. Use with caution on busy systems.
	SetTraceAll(enabled bool) error
	// Events returns the channel on which HTTPEvents are delivered.
	// The channel is closed when Close is called.
	Events() <-chan HTTPEvent
	// AttachProgram attaches the probes to the TLS library linked into an
	// executable, if it has one. TraceDescendants does so for each program the
	// followed processes start, but only once it is running.
	AttachProgram(path string) error
	// EnableCryptoTracing attaches eBPF uretprobes to cipher negotiation functions
	// (SSL_get_current_cipher, SSL_CIPHER_get_name) and raw tracepoints to the
	// system calls that carry a ServerHello. Cipher info is attached to HTTPEvents via per-connection lookup by ConnID. With operations, the
	// digest and cipher primitives each process calls are counted as well.
	EnableCryptoTracing(operations bool) error
	// DetectedLibraries returns the list of crypto libraries detected during probing.
	DetectedLibraries() []CryptoLibraryInfo
	// CipherForConnID returns the cipher suite negotiated on a connection, or
	// else the last one negotiated by the process. Before Close, a handshake
	// that is still being processed may be missing.
	CipherForConnID(connID uint64, pid uint32) (CipherResult, bool)
	// Handshakes returns every distinct TLS negotiation observed, whether or not
	// an HTTP request was recorded on the connection, ordered by first
	// appearance. Two entries differ in PID, suite, protocol version or group.
	// Call it after Close.
	Handshakes() []CipherResult
	// OperationPIDs returns the processes OperationsForPID has results for, in
	// ascending order.
	OperationPIDs() []uint32
	// OperationsForPID returns the cryptographic primitives a process called.
	OperationsForPID(pid uint32) []CryptoOperation
	// LostEvents returns how many events the kernel dropped because a ring
	// buffer was full. A report with lost events may be incomplete. Call it
	// after Close.
	LostEvents() uint64
	// Close detaches all probes, delivers the events already recorded to
	// Events() and releases eBPF resources. Keep reading Events() until it is
	// closed.
	Close() error
}

// CryptoLibraryInfo describes a detected crypto library with version info.
type CryptoLibraryInfo struct {
	Name    string
	Version string
	Path    string
	Source  string
}

// CryptoOperation is a cryptographic primitive a process called, outside or
// inside a TLS handshake.
type CryptoOperation struct {
	Type      string // "digest", "encrypt" or "decrypt"
	Algorithm string
	Count     int
}

// CipherResult holds the parsed cipher information from a single TLS connection.
// It is produced by the cipher event channel and looked up by ConnID when
// HTTP events are generated.
type CipherResult struct {
	// ConnID is the TLS connection identifier (SSL* / session pointer).
	ConnID uint64
	// Name is the human-readable cipher suite name.
	Name string
	// IANAName is the IANA-registered cipher suite name.
	IANAName string
	// IANAID is the IANA cipher suite ID.
	IANAID uint16
	// Protocol is the TLS version string.
	Protocol string
	// Bits is the secret bits count.
	Bits int
	// Group is the TLS 1.3 key-exchange group from the ServerHello's key_share
	// extension, zero when unknown. TLS 1.2 does not send it there.
	Group uint16
	// PID is the host PID of the process that negotiated this cipher.
	PID uint32
}
