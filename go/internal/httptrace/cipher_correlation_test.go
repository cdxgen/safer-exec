//go:build linux && (amd64 || arm64)

package httptrace

import (
	"encoding/binary"
	"testing"
)

// newTestTracer returns a minimal linuxTracer with cipher maps initialised,
// suitable for unit-testing readCipherLoop correlation logic without loading BPF.
func newTestTracer() *linuxTracer {
	return &linuxTracer{
		cipherMap:       make(map[uint64]CipherResult),
		cipherNameMap:   make(map[uint32]string),
		cipherPtrToConn: make(map[uint32]uint64),
		opCounts:        make(map[uint32]map[uint32]int),
	}
}

// makeCipherEventRaw encodes a cipher event into the on-wire byte slice,
// matching the actual C struct layout including implicit alignment padding.
// Layout: PID(4)+Source(4)+Pad(4)+[align4]+ConnID(8)+Bits(4)+Name(128) = 160 bytes
func makeCipherEventRaw(pid uint32, source uint32, connID uint64, bits uint32, name string) []byte {
	const size = 4 + 4 + 4 + 4 + 8 + 4 + maxCipherName // = 160 bytes
	buf := make([]byte, size)
	binary.LittleEndian.PutUint32(buf[0:4], pid)
	binary.LittleEndian.PutUint32(buf[4:8], source)
	// buf[8:12]  = explicit pad field (zero)
	// buf[12:16] = implicit alignment padding (zero)
	binary.LittleEndian.PutUint64(buf[16:24], connID)
	binary.LittleEndian.PutUint32(buf[24:28], bits)
	copy(buf[28:], name)
	return buf
}

// simulateCipherEvent decodes a raw event and applies it as readCipherLoop does.
func (t *linuxTracer) simulateCipherEvent(raw []byte) {
	if ev := decodeCipherEvent(raw); ev != nil {
		t.handleCipherEvent(ev)
	}
}

const (
	testSSLPtr    uint64 = 0xABCD_0000_1234_5678 // realistic 64-bit ssl* pointer
	testCipherPtr uint32 = 0xDEAD_BEEF           // realistic 32-bit cipher* pointer
	testPID       uint32 = 9999
)

// TestCipherCorrelation_InOrder verifies the normal case: SSL_get_current_cipher
// fires first (establishing ssl* → cipher* mapping), then SSL_CIPHER_get_name.
func TestCipherCorrelation_InOrder(t *testing.T) {
	tr := newTestTracer()

	// 1. SSL_get_current_cipher uretprobe: conn_id=ssl*, bits=cipher*
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, testSSLPtr, testCipherPtr, ""))

	// 2. SSL_CIPHER_get_name uretprobe: conn_id=lower32(cipher*), name=cipher_name
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(testCipherPtr), 0, "ECDHE-RSA-AES256-GCM-SHA384"))

	cr, ok := tr.CipherForConnID(testSSLPtr, testPID)
	if !ok {
		t.Fatal("CipherForConnID: not found")
	}
	if cr.Name != "ECDHE-RSA-AES256-GCM-SHA384" {
		t.Errorf("Name = %q, want ECDHE-RSA-AES256-GCM-SHA384", cr.Name)
	}
	if cr.IANAID != 0xC030 {
		t.Errorf("IANAID = 0x%04X, want 0xC030", cr.IANAID)
	}
}

// TestCipherCorrelation_OutOfOrder verifies that SSL_CIPHER_get_name arriving
// before SSL_get_current_cipher is handled correctly via cipherNameMap.
func TestCipherCorrelation_OutOfOrder(t *testing.T) {
	tr := newTestTracer()

	// 1. SSL_CIPHER_get_name arrives first
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(testCipherPtr), 0, "ECDHE-RSA-AES256-GCM-SHA384"))

	// Before SSL_get_current_cipher fires there is no ssl* → result yet.
	_, ok := tr.CipherForConnID(testSSLPtr, testPID)
	// May be found via PID fallback — that's also acceptable; what matters is
	// the final state after SSL_get_current_cipher fires.
	_ = ok

	// 2. SSL_get_current_cipher fires — should pick up the already-stored name.
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, testSSLPtr, testCipherPtr, ""))

	cr, ok := tr.CipherForConnID(testSSLPtr, testPID)
	if !ok {
		t.Fatal("CipherForConnID: not found after out-of-order events")
	}
	if cr.Name != "ECDHE-RSA-AES256-GCM-SHA384" {
		t.Errorf("Name = %q, want ECDHE-RSA-AES256-GCM-SHA384", cr.Name)
	}
}

// TestCipherCorrelation_WithBits verifies that SSL_CIPHER_get_bits is correlated
// to the correct connection.
func TestCipherCorrelation_WithBits(t *testing.T) {
	tr := newTestTracer()

	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, testSSLPtr, testCipherPtr, ""))
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(testCipherPtr), 0, "ECDHE-RSA-AES256-GCM-SHA384"))
	// SSL_CIPHER_get_bits: conn_id=lower32(cipher*), bits=256
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(testCipherPtr), 256, ""))

	cr, ok := tr.CipherForConnID(testSSLPtr, testPID)
	if !ok {
		t.Fatal("CipherForConnID: not found")
	}
	if cr.Bits != 256 {
		t.Errorf("Bits = %d, want 256", cr.Bits)
	}
}

// TestCipherCorrelation_TLSVersion verifies that SSL_get_version updates the
// protocol field on the connection's CipherResult.
func TestCipherCorrelation_TLSVersion(t *testing.T) {
	tr := newTestTracer()

	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, testSSLPtr, testCipherPtr, ""))
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(testCipherPtr), 0, "TLS_AES_256_GCM_SHA384"))
	// SSL_get_version: conn_id=ssl*, name=version
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, testSSLPtr, 0, "TLSv1.3"))

	cr, ok := tr.CipherForConnID(testSSLPtr, testPID)
	if !ok {
		t.Fatal("CipherForConnID: not found")
	}
	if cr.Protocol != "TLSv1.3" {
		t.Errorf("Protocol = %q, want TLSv1.3", cr.Protocol)
	}
}

// TestCipherCorrelation_MultipleConnections verifies that two concurrent
// connections with different ssl* pointers are tracked independently.
func TestCipherCorrelation_MultipleConnections(t *testing.T) {
	tr := newTestTracer()

	const (
		sslA    uint64 = 0x1111_0000_AAAA_0001
		sslB    uint64 = 0x2222_0000_BBBB_0002
		cipherA uint32 = 0x1111_AAAA
		cipherB uint32 = 0x2222_BBBB
	)

	// Connection A
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, sslA, cipherA, ""))
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(cipherA), 0, "ECDHE-RSA-AES256-GCM-SHA384"))

	// Connection B
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, sslB, cipherB, ""))
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(cipherB), 0, "ECDHE-ECDSA-AES128-GCM-SHA256"))

	crA, okA := tr.CipherForConnID(sslA, testPID)
	crB, okB := tr.CipherForConnID(sslB, testPID)

	if !okA {
		t.Fatal("connection A not found")
	}
	if !okB {
		t.Fatal("connection B not found")
	}
	if crA.Name != "ECDHE-RSA-AES256-GCM-SHA384" {
		t.Errorf("A.Name = %q, want ECDHE-RSA-AES256-GCM-SHA384", crA.Name)
	}
	if crB.Name != "ECDHE-ECDSA-AES128-GCM-SHA256" {
		t.Errorf("B.Name = %q, want ECDHE-ECDSA-AES128-GCM-SHA256", crB.Name)
	}
}

// serverHello is the start of a TLS record with a ServerHello choosing suite.
func serverHello(suite uint16) []byte {
	hello := make([]byte, 100)
	hello[0], hello[1], hello[2] = 0x16, 0x03, 0x03 // handshake record
	hello[5] = 0x02                                 // ServerHello
	hello[9], hello[10] = 0x03, 0x03                // legacy_version
	hello[43] = 32                                  // session ID length
	binary.BigEndian.PutUint16(hello[76:78], suite)
	return hello
}

// makeServerHelloRaw is the raw-handshake event of serverHello(suite).
func makeServerHelloRaw(pid uint32, suite uint16) []byte {
	hello := serverHello(suite)
	return makeCipherEventRaw(pid, 3, 0x7f00_0000_1000, uint32(len(hello)), string(hello))
}

// TestServerHello_VersionAndKeyBits checks that the TLS version comes from the
// suite or else from legacy_version, and the key size from the suite.
func TestServerHello_VersionAndKeyBits(t *testing.T) {
	for _, tc := range []struct {
		suite, legacy uint16
		version       string
		bits          int
	}{
		{0x1301, 0x0303, "TLSv1.3", 128},
		{0x1302, 0x0303, "TLSv1.3", 256},
		{0x1303, 0x0303, "TLSv1.3", 256}, // ChaCha20
		{0x1304, 0x0303, "TLSv1.3", 128},
		{0x1305, 0x0303, "TLSv1.3", 128},
		{0xC02F, 0x0303, "TLSv1.2", 128},
		{0xC030, 0x0303, "TLSv1.2", 256},
		{0xCCA8, 0x0303, "TLSv1.2", 256},
		{0x003C, 0x0302, "TLSv1.1", 128},
		{0x003D, 0x0301, "TLSv1", 256},
	} {
		hello := serverHello(tc.suite)
		binary.BigEndian.PutUint16(hello[9:11], tc.legacy)
		tr := newTestTracer()
		tr.simulateCipherEvent(makeCipherEventRaw(testPID, 3, testSSLPtr, uint32(len(hello)), string(hello)))
		// The library's name of the same suite has neither detail and must
		// keep both.
		name, _ := CipherNameByID(tc.suite)
		tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, testSSLPtr+1, testCipherPtr, ""))
		tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(testCipherPtr), 0, name))
		for _, connID := range []uint64{testSSLPtr, 0} {
			cr, ok := tr.CipherForConnID(connID, testPID)
			if !ok || cr.Name != name || cr.Protocol != tc.version || cr.Bits != tc.bits {
				t.Errorf("suite 0x%04X, legacy_version 0x%04X: conn %#x = %+v, %v; want %s with %d bits",
					tc.suite, tc.legacy, connID, cr, ok, tc.version, tc.bits)
			}
		}
	}
}

// TestCipherForConnID_ConnectIsNoCipher verifies that a connection still being
// set up has no cipher, and that opening another one keeps the known cipher.
func TestCipherForConnID_ConnectIsNoCipher(t *testing.T) {
	connect := makeCipherEventRaw(testPID, 3, 21, 0xffff, "\x04\x7f\x00\x00\x01\xbb\x01")
	tr := newTestTracer()
	tr.simulateCipherEvent(connect)
	if cr, ok := tr.CipherForConnID(testSSLPtr, testPID); ok {
		t.Fatalf("cipher %+v reported before any handshake", cr)
	}
	tr.simulateCipherEvent(makeServerHelloRaw(testPID, 0x1302))
	tr.simulateCipherEvent(connect)
	if cr, ok := tr.CipherForConnID(testSSLPtr, testPID); !ok || cr.Name != "TLS_AES_256_GCM_SHA384" || cr.IANAID != 0x1302 {
		t.Errorf("CipherForConnID = %+v, %v; want TLS_AES_256_GCM_SHA384", cr, ok)
	}
}

// TestOperationsForPID verifies that the primitives a handshake calls are
// counted without replacing the negotiated suite.
func TestOperationsForPID(t *testing.T) {
	tr := newTestTracer()
	tr.simulateCipherEvent(makeServerHelloRaw(testPID, 0x1302))
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 4, 0, 3, ""))
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 4, 0, 3, ""))
	if cr, ok := tr.CipherForConnID(0, testPID); !ok || cr.Name != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("CipherForConnID = %+v, %v; want TLS_AES_256_GCM_SHA384", cr, ok)
	}
	want := CryptoOperation{Type: "digest", Algorithm: "SHA-256", Count: 2}
	if ops := tr.OperationsForPID(testPID); len(ops) != 1 || ops[0] != want {
		t.Errorf("OperationsForPID = %+v, want [%+v]", ops, want)
	}
	if ops := tr.OperationsForPID(testPID + 1); len(ops) != 0 {
		t.Errorf("OperationsForPID of another process = %+v, want none", ops)
	}
}

// TestCipherForConnID_KeepsVersion verifies that asking OpenSSL for the suite's
// name, which reports no TLS version, keeps the version and key size of the
// ServerHello, whose event has another connection ID.
func TestCipherForConnID_KeepsVersion(t *testing.T) {
	tr := newTestTracer()
	tr.simulateCipherEvent(makeServerHelloRaw(testPID, 0x1302))
	want, _ := tr.CipherForConnID(0, testPID)
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, testSSLPtr, testCipherPtr, ""))
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, 0, uint64(testCipherPtr), 0, "TLS_AES_256_GCM_SHA384"))
	cr, ok := tr.CipherForConnID(0, testPID)
	if !ok || cr.Protocol == "" || cr.Protocol != want.Protocol || cr.Bits != want.Bits {
		t.Errorf("CipherForConnID = %+v, %v; want the version and bits of %+v", cr, ok, want)
	}
}
