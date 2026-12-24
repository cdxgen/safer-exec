//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/httptrace"
)

// fakeTracer is a tracer that knows its handshakes, and the suite of each
// process, only once it is closed.
type fakeTracer struct {
	httptrace.Tracer
	events     chan httptrace.HTTPEvent
	cipher     httptrace.CipherResult
	handshakes []httptrace.CipherResult
	operations map[uint32][]httptrace.CryptoOperation
	lost       uint64
	closed     bool
}

func (f *fakeTracer) Events() <-chan httptrace.HTTPEvent { return f.events }
func (f *fakeTracer) Close() error                       { f.closed = true; close(f.events); return nil }
func (f *fakeTracer) LostEvents() uint64                 { return f.lost }

func (f *fakeTracer) DetectedLibraries() []httptrace.CryptoLibraryInfo {
	return []httptrace.CryptoLibraryInfo{{Name: "OpenSSL", Version: "3"}}
}

func (f *fakeTracer) CipherForConnID(_ uint64, pid uint32) (httptrace.CipherResult, bool) {
	if !f.closed || pid != f.cipher.PID {
		return httptrace.CipherResult{}, false
	}
	return f.cipher, true
}

func (f *fakeTracer) Handshakes() []httptrace.CipherResult { return f.handshakes }

func (f *fakeTracer) OperationPIDs() []uint32 {
	return slices.Sorted(maps.Keys(f.operations))
}

func (f *fakeTracer) OperationsForPID(pid uint32) []httptrace.CryptoOperation {
	return f.operations[pid]
}

// suite is a handshake as the tracer reports it.
func suite(pid uint32, id uint16, name, protocol string, group uint16) httptrace.CipherResult {
	return httptrace.CipherResult{
		Name: name, IANAName: httptrace.IANACipherName(name), IANAID: id,
		Protocol: protocol, Group: group, Bits: 256, PID: pid,
	}
}

var (
	tls13 = suite(7, 0x1302, "TLS_AES_256_GCM_SHA384", "TLSv1.3", 0x11EC)
	tls12 = suite(7, 0xC02F, "ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 0)
)

// record runs events through the collector and closes the tracer.
func record(tr *fakeTracer, events ...httptrace.HTTPEvent) []config.HTTPAccessEntry {
	tr.events = make(chan httptrace.HTTPEvent, len(events))
	for _, ev := range events {
		tr.events <- ev
	}
	var entries []config.HTTPAccessEntry
	done := collectHTTPEvents(tr, false, &entries)
	tr.Close()
	<-done
	return entries
}

func request(pid uint32, path string) httptrace.HTTPEvent {
	return httptrace.HTTPEvent{
		PID: pid, Method: "GET", Host: "example.com", Path: path, Protocol: "https", Port: 443,
		CryptoLibrary: "OpenSSL", CryptoLibraryVersion: "3",
	}
}

func summaries(ciphers []config.CipherInfo) []string {
	var out []string
	for _, c := range ciphers {
		out = append(out, fmt.Sprintf("%d %s %s [%s] %s", c.PID, c.Name, c.Protocol, c.Group, c.Library))
	}
	return out
}

func expect(t *testing.T, ciphers []config.CipherInfo, want ...string) {
	t.Helper()
	if got := summaries(ciphers); !slices.Equal(got, want) {
		t.Fatalf("ciphers:\n got %q\nwant %q", got, want)
	}
}

// TestCBOMOfRequestSentBeforeHandshake covers a client that hands its request
// to SSL_write before the handshake: the CBOM still names the suite.
func TestCBOMOfRequestSentBeforeHandshake(t *testing.T) {
	tr := &fakeTracer{
		cipher:     suite(7, 0x1302, "TLS_AES_256_GCM_SHA384", "TLSv1.3", 0),
		operations: map[uint32][]httptrace.CryptoOperation{7: {{Type: "digest", Algorithm: "SHA-256", Count: 2}}},
	}
	entries := record(tr, request(7, "/"))

	result := buildCryptoResult(tr, entries, false)
	expect(t, result.Ciphers, "7 TLS_AES_256_GCM_SHA384 TLSv1.3 [] OpenSSL")
	if len(result.Operations) != 0 {
		t.Errorf("operations = %+v, want none in tls-only mode", result.Operations)
	}
	kinds := map[string]bool{}
	for _, c := range buildCBOM(result).Components {
		if c.CryptoProperties != nil {
			kinds[c.CryptoProperties.AssetType] = true
		}
	}
	if !kinds["algorithm"] || !kinds["protocol"] {
		t.Errorf("CBOM asset types = %v, want algorithm and protocol", kinds)
	}

	if ops := buildCryptoResult(tr, entries, true).Operations; len(ops) != 1 || ops[0].Algorithm != "SHA-256" || ops[0].Count != 2 {
		t.Errorf("operations = %+v, want 2 SHA-256 digests", ops)
	}
}

// TestCiphersOfEveryHandshake covers a process with two connections and one
// that never made an HTTP request.
func TestCiphersOfEveryHandshake(t *testing.T) {
	silent := suite(8, 0x1301, "TLS_AES_128_GCM_SHA256", "TLSv1.3", 0x001D)
	tr := &fakeTracer{cipher: tls12, handshakes: []httptrace.CipherResult{tls13, tls12, silent, tls13}}
	entries := record(tr, request(7, "/a"), request(7, "/b"))

	result := buildCryptoResult(tr, entries, false)
	expect(t, result.Ciphers,
		"7 TLS_AES_256_GCM_SHA384 TLSv1.3 [X25519MLKEM768] OpenSSL",
		"7 ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 [] OpenSSL",
		"8 TLS_AES_128_GCM_SHA256 TLSv1.3 [x25519] ",
	)
	pq, classical := result.Ciphers[0], result.Ciphers[1]
	if !pq.PostQuantum || pq.KeyExchange != "ECDHE+ML-KEM" || pq.Encryption != "AES" || pq.EncryptionBits != 256 || pq.Hash != "SHA384" {
		t.Errorf("TLS 1.3 = %+v", pq)
	}
	if classical.PostQuantum || classical.KeyExchange != "ECDHE" || classical.Authentication != "RSA" ||
		classical.IANAName != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" || classical.LibraryVersion != "3" {
		t.Errorf("TLS 1.2 = %+v", classical)
	}
	if third := result.Ciphers[2]; third.KeyExchange != "ECDHE" || third.PostQuantum || third.LibraryVersion != "" {
		t.Errorf("handshake without a request = %+v", third)
	}

	protocols := map[string][]string{}
	for _, c := range buildCBOM(result).Components {
		if p := c.CryptoProperties; p != nil && p.AssetType == "protocol" {
			for _, s := range p.ProtocolProperties.CipherSuites {
				protocols[c.Name] = append(protocols[c.Name], s.Name)
			}
		}
	}
	if len(protocols["TLSv1.3"]) != 2 || len(protocols["TLSv1.2"]) != 1 {
		t.Errorf("CBOM protocol suites = %v", protocols)
	}
}

// TestCiphersKnownFromRequests covers suites no handshake shows, a version
// that only one of the two sources knows, and libraries that disagree.
func TestCiphersKnownFromRequests(t *testing.T) {
	unversioned := tls12
	unversioned.Protocol = ""
	lacking := suite(9, 0x1301, "TLS_AES_128_GCM_SHA256", "", 0)
	tr := &fakeTracer{handshakes: []httptrace.CipherResult{unversioned, lacking}}

	with := func(ev httptrace.HTTPEvent, h httptrace.CipherResult, library string) httptrace.HTTPEvent {
		ev.CipherName, ev.CipherSuite, ev.TLSVersion, ev.CryptoLibrary = h.Name, h.IANAID, h.Protocol, library
		ev.CryptoLibraryVersion = ""
		return ev
	}
	entries := record(tr,
		with(request(7, "/"), tls12, "OpenSSL"),
		with(request(9, "/"), lacking, "GnuTLS"),
		with(request(9, "/go"), tls13, "Go crypto/tls"),
	)

	expect(t, buildCryptoResult(tr, entries, false).Ciphers,
		"9 TLS_AES_128_GCM_SHA256  [] ",
		"7 ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 [] OpenSSL",
		"9 TLS_AES_256_GCM_SHA384 TLSv1.3 [] Go crypto/tls",
	)
}

func TestOperationsOfProcessesWithoutRequests(t *testing.T) {
	tr := &fakeTracer{operations: map[uint32][]httptrace.CryptoOperation{
		3: {{Type: "digest", Algorithm: "MD5", Count: 1}},
		4: {{Type: "encrypt", Algorithm: "AES-128-CBC", Count: 5}},
	}}
	ops := buildCryptoResult(tr, record(tr), true).Operations
	if len(ops) != 2 || ops[0].PID != 3 || ops[1].PID != 4 || ops[1].Count != 5 {
		t.Errorf("operations = %+v, want those of PIDs 3 and 4", ops)
	}
}

// stderrOf returns what f writes to standard error.
func stderrOf(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = saved }()
	f()
	w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWarnTraceGaps(t *testing.T) {
	entries := []config.HTTPAccessEntry{
		{Protocol: "https"},
		{Protocol: "https"},
		{Protocol: "https", Cipher: "TLS_AES_256_GCM_SHA384", TLSVersion: "TLSv1.3"},
	}
	out := stderrOf(t, func() { warnTraceGaps(&fakeTracer{lost: 12}, true, entries) })
	for _, want := range []string{"12 events were lost", "may be incomplete", "2 HTTPS requests were recorded without TLS details"} {
		if strings.Count(out, want) != 1 {
			t.Errorf("warnings %q lack %q", out, want)
		}
	}
	if out := stderrOf(t, func() { warnTraceGaps(&fakeTracer{}, false, entries) }); out != "" {
		t.Errorf("warnings without crypto tracing or lost events: %q", out)
	}
	if out := stderrOf(t, func() { warnTraceGaps(&fakeTracer{}, true, entries[2:]) }); out != "" {
		t.Errorf("warnings for a complete report: %q", out)
	}
}

// TestLearnedPolicyAllowsItsRun covers what a learned policy keeps of the
// requests of a run, and that enforcing it allows the same requests.
func TestLearnedPolicyAllowsItsRun(t *testing.T) {
	get := func(method, host string, port int, path string) httptrace.HTTPEvent {
		return httptrace.HTTPEvent{
			PID: 7, Method: method, Host: host, Port: port, Path: path, Protocol: "https",
			Query: "token=hunter2", Body: "password=hunter2",
		}
	}
	tr := &fakeTracer{handshakes: []httptrace.CipherResult{tls13}, cipher: tls13}
	entries := record(tr,
		get("GET", "example.com", 443, "/v1/a"),
		get("POST", "example.com", 443, "/v1/b"),
		get("GET", "example.com", 8443, "/v1/a"),
		get("OPTIONS", "example.org", 443, "*"),
		get("GET", "::1", 8443, "/"),
		get("GET", "example.com", 443, "/v1/a"),
	)
	// The policy already holds a rule and a request, as a merged file does.
	policy := &config.PolicyFile{
		AllowURLRules: []config.AllowURLRule{{Protocol: "https", Host: "kept.example", Port: 443}},
		HTTPAccess:    []config.HTTPAccessEntry{{Method: "GET", Host: "kept.example", Path: "/", Query: "old=hunter2"}},
	}
	crypto := buildCryptoResult(tr, entries, false)
	addTracedObservations(policy, entries, crypto)

	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "hunter2") {
		t.Errorf("the learned policy holds a query or a body: %s", data)
	}
	var learned config.PolicyFile
	if err := json.Unmarshal(data, &learned); err != nil {
		t.Fatal(err)
	}
	if len(learned.HTTPAccess) != 6 {
		t.Errorf("httpAccess = %+v, want the held request and 5 distinct ones", learned.HTTPAccess)
	}
	if len(learned.CryptoCiphers) != 1 {
		t.Errorf("cryptoCiphers = %+v", learned.CryptoCiphers)
	}
	rules := config.CompileURLRules(learned.AllowURLRules)
	for _, e := range entries {
		if !config.MatchesAny(rules, e.Method, e.Protocol, e.Host, e.Port, e.Path) {
			t.Errorf("%s %s:%d%s is not allowed by %+v", e.Method, e.Host, e.Port, e.Path, learned.AllowURLRules)
		}
	}
	if !config.MatchesAny(rules, "GET", "https", "kept.example", 443, "/") {
		t.Error("the rule the policy held is gone")
	}
	if config.MatchesAny(rules, "GET", "https", "example.com", 9443, "/v1/a") {
		t.Error("the learned rules allow a port the run did not use")
	}
}

// TestReportURLViolations checks which requests are marked as outside the rules.
func TestReportURLViolations(t *testing.T) {
	events := []config.HTTPAccessEntry{
		{Method: "GET", Protocol: "https", Host: "example.com", Port: 443, Path: "/ok"},
		{Method: "GET", Protocol: "https", Host: "evil.example", Port: 443, Path: "/"},
	}
	reportURLViolations(nil, events)
	if events[0].Blocked || events[1].Blocked {
		t.Error("requests were marked without any rule")
	}
	reportURLViolations([]config.AllowURLRule{{Host: "example.com"}}, events)
	if events[0].Blocked || !events[1].Blocked {
		t.Errorf("events = %+v, want only the second marked", events)
	}
}
