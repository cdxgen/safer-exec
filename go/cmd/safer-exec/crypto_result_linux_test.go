//go:build linux

package main

import (
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/httptrace"
)

// fakeTracer is a tracer that reports a request whose handshake it finishes
// processing only when it is closed.
type fakeTracer struct {
	httptrace.Tracer
	events chan httptrace.HTTPEvent
	cipher httptrace.CipherResult
	closed bool
}

func (f *fakeTracer) Events() <-chan httptrace.HTTPEvent { return f.events }
func (f *fakeTracer) Close() error                       { f.closed = true; close(f.events); return nil }

func (f *fakeTracer) DetectedLibraries() []httptrace.CryptoLibraryInfo {
	return []httptrace.CryptoLibraryInfo{{Name: "OpenSSL", Version: "3"}}
}

func (f *fakeTracer) CipherForConnID(_ uint64, pid uint32) (httptrace.CipherResult, bool) {
	return f.cipher, f.closed && pid == f.cipher.PID
}

func (f *fakeTracer) OperationsForPID(uint32) []httptrace.CryptoOperation {
	return []httptrace.CryptoOperation{{Type: "digest", Algorithm: "SHA-256", Count: 2}}
}

// TestCBOMOfRequestSentBeforeHandshake covers a client that hands its request
// to SSL_write before the handshake: the CBOM still names the suite.
func TestCBOMOfRequestSentBeforeHandshake(t *testing.T) {
	tr := &fakeTracer{
		events: make(chan httptrace.HTTPEvent, 1),
		cipher: httptrace.CipherResult{Name: "TLS_AES_256_GCM_SHA384", IANAName: "TLS_AES_256_GCM_SHA384", IANAID: 0x1302, Protocol: "TLSv1.3", Bits: 256, PID: 7},
	}
	tr.events <- httptrace.HTTPEvent{PID: 7, Method: "GET", Host: "example.com", Path: "/", CryptoLibrary: "OpenSSL"}

	var entries []config.HTTPAccessEntry
	done := collectHTTPEvents(tr, false, &entries)
	tr.Close()
	<-done

	result := buildCryptoResult(tr, entries, false)
	if len(result.Ciphers) != 1 || result.Ciphers[0].Name != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("ciphers = %+v, want TLS_AES_256_GCM_SHA384", result.Ciphers)
	}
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
