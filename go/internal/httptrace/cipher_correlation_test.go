//go:build linux && (amd64 || arm64)

package httptrace

import (
	"encoding/binary"
	"slices"
	"testing"
)

// newTestTracer returns a tracer without BPF objects, for testing how events
// are correlated.
func newTestTracer() *linuxTracer {
	return newLinuxTracer()
}

// makeCipherEventRaw encodes a cipher event as the BPF programs do.
func makeCipherEventRaw(pid, kind uint32, connID, cipher uint64, value uint32, data string) []byte {
	buf := make([]byte, cipherEventSize)
	binary.LittleEndian.PutUint32(buf[0:4], pid)
	binary.LittleEndian.PutUint32(buf[4:8], kind)
	binary.LittleEndian.PutUint64(buf[8:16], connID)
	binary.LittleEndian.PutUint64(buf[16:24], cipher)
	binary.LittleEndian.PutUint32(buf[24:28], value)
	copy(buf[28:28+maxCipherData], data)
	return buf
}

// simulateCipherEvent decodes a raw event and applies it as readCipherLoop does.
func (t *linuxTracer) simulateCipherEvent(raw []byte) {
	if ev := decodeCipherEvent(raw); ev != nil {
		t.handleCipherEvent(ev)
	}
}

// The events of the OpenSSL probes.
func (t *linuxTracer) currentCipher(pid uint32, conn, cipher uint64) {
	t.simulateCipherEvent(makeCipherEventRaw(pid, eventCurrentCipher, conn, cipher, 0, ""))
}

func (t *linuxTracer) cipherName(pid uint32, cipher uint64, name string) {
	t.simulateCipherEvent(makeCipherEventRaw(pid, eventCipherName, 0, cipher, 0, name))
}

func (t *linuxTracer) sslVersion(pid uint32, conn uint64, version string) {
	t.simulateCipherEvent(makeCipherEventRaw(pid, eventVersion, conn, 0, 0, version))
}

const (
	testSSLPtr    uint64 = 0xABCD_0000_1234_5678
	testCipherPtr uint64 = 0x7F00_DEAD_BEE0
	testPID       uint32 = 9999

	suiteRSA256   = "ECDHE-RSA-AES256-GCM-SHA384"
	suiteECDSA128 = "ECDHE-ECDSA-AES128-GCM-SHA256"
)

func checkCipher(t *testing.T, tr *linuxTracer, conn uint64, pid uint32, name, version string) CipherResult {
	t.Helper()
	cr, ok := tr.CipherForConnID(conn, pid)
	if !ok || cr.Name != name || cr.Protocol != version {
		t.Errorf("CipherForConnID(%#x, %d) = %+v, %v; want %s %q", conn, pid, cr, ok, name, version)
	}
	return cr
}

// TestCipherCorrelation_Order checks that the suite is found whichever of the
// cipher and its name OpenSSL is asked for first, and that the key size of
// SSL_CIPHER_get_bits is kept.
func TestCipherCorrelation_Order(t *testing.T) {
	for _, nameFirst := range []bool{false, true} {
		tr := newTestTracer()
		if nameFirst {
			tr.cipherName(testPID, testCipherPtr, suiteRSA256)
		}
		tr.currentCipher(testPID, testSSLPtr, testCipherPtr)
		tr.cipherName(testPID, testCipherPtr, suiteRSA256)
		tr.simulateCipherEvent(makeCipherEventRaw(testPID, eventCipherBits, 0, testCipherPtr, 111, ""))
		cr := checkCipher(t, tr, testSSLPtr, testPID, suiteRSA256, "")
		if cr.IANAID != 0xC030 || cr.Bits != 111 {
			t.Errorf("nameFirst %v: suite %#04x with %d bits, want 0xc030 with 111", nameFirst, cr.IANAID, cr.Bits)
		}
	}
}

// TestCipherCorrelation_VersionFirst checks the order curl asks in: the
// version before the suite.
func TestCipherCorrelation_VersionFirst(t *testing.T) {
	tr := newTestTracer()
	tr.sslVersion(testPID, testSSLPtr, "TLSv1.2")
	tr.currentCipher(testPID, testSSLPtr, testCipherPtr)
	tr.cipherName(testPID, testCipherPtr, suiteRSA256)
	checkCipher(t, tr, testSSLPtr, testPID, suiteRSA256, "TLSv1.2")
	// Asking for the cipher again erases nothing.
	tr.currentCipher(testPID, testSSLPtr, testCipherPtr)
	checkCipher(t, tr, testSSLPtr, testPID, suiteRSA256, "TLSv1.2")
}

// TestCipherCorrelation_TLS13Name checks that a suite of TLS 1.3 known by name
// alone has that version.
func TestCipherCorrelation_TLS13Name(t *testing.T) {
	tr := newTestTracer()
	tr.currentCipher(testPID, testSSLPtr, testCipherPtr)
	tr.cipherName(testPID, testCipherPtr, "TLS_AES_256_GCM_SHA384")
	checkCipher(t, tr, testSSLPtr, testPID, "TLS_AES_256_GCM_SHA384", "TLSv1.3")
}

// TestCipherCorrelation_PointerSize checks that pointers below 4 GB, as the
// heap of a non-PIE executable has them, and pointers that differ only above
// 32 bits are told apart.
func TestCipherCorrelation_PointerSize(t *testing.T) {
	const lowSSL, lowCipher uint64 = 0x0040_1000, 0x0040_2000
	tr := newTestTracer()
	tr.currentCipher(testPID, lowSSL, lowCipher)
	tr.cipherName(testPID, lowCipher, suiteRSA256)
	tr.sslVersion(testPID, lowSSL, "TLSv1.2")
	checkCipher(t, tr, lowSSL, testPID, suiteRSA256, "TLSv1.2")

	tr.currentCipher(testPID, testSSLPtr, lowCipher+1<<32)
	tr.cipherName(testPID, lowCipher+1<<32, suiteECDSA128)
	checkCipher(t, tr, lowSSL, testPID, suiteRSA256, "TLSv1.2")
	checkCipher(t, tr, testSSLPtr, testPID, suiteECDSA128, "")
}

// TestCipherCorrelation_PerProcess checks that processes with connections and
// cipher objects at the same addresses do not share them, also when an address
// is another process's PID.
func TestCipherCorrelation_PerProcess(t *testing.T) {
	const other = testPID + 1
	tr := newTestTracer()
	for pid, name := range map[uint32]string{testPID: suiteRSA256, other: suiteECDSA128} {
		tr.currentCipher(pid, testSSLPtr, testCipherPtr)
		tr.cipherName(pid, testCipherPtr, name)
	}
	checkCipher(t, tr, testSSLPtr, testPID, suiteRSA256, "")
	checkCipher(t, tr, testSSLPtr, other, suiteECDSA128, "")

	tr.currentCipher(other, uint64(testPID), testCipherPtr)
	checkCipher(t, tr, 0, testPID, suiteRSA256, "")
	if cr, ok := tr.CipherForConnID(testSSLPtr, other+1); ok {
		t.Errorf("a process that negotiated nothing has %+v", cr)
	}
}

// TestCipherCorrelation_ReusedConnection checks that a new connection at the
// address of an earlier one does not take over what cannot belong to it, and
// that both negotiations are listed.
func TestCipherCorrelation_ReusedConnection(t *testing.T) {
	tr := newTestTracer()
	tr.currentCipher(testPID, testSSLPtr, testCipherPtr)
	tr.cipherName(testPID, testCipherPtr, "TLS_AES_256_GCM_SHA384")
	tr.currentCipher(testPID, testSSLPtr, testCipherPtr+8)
	tr.cipherName(testPID, testCipherPtr+8, suiteRSA256)
	checkCipher(t, tr, testSSLPtr, testPID, suiteRSA256, "")
	tr.sslVersion(testPID, testSSLPtr, "TLSv1.2")
	tr.sslVersion(testPID, testSSLPtr, "TLSv1.1")
	tr.currentCipher(testPID, testSSLPtr, testCipherPtr+8)
	checkCipher(t, tr, testSSLPtr, testPID, suiteRSA256, "TLSv1.1")
	var got []string
	for _, cr := range tr.Handshakes() {
		got = append(got, cr.Name+" "+cr.Protocol)
	}
	want := []string{"TLS_AES_256_GCM_SHA384 TLSv1.3", suiteRSA256 + " TLSv1.2", suiteRSA256 + " TLSv1.1"}
	if !slices.Equal(got, want) {
		t.Errorf("Handshakes = %q, want %q", got, want)
	}
}

// serverHello is a TLS record with a ServerHello choosing suite.
func serverHello(suite uint16) []byte {
	hello := make([]byte, 100)
	hello[0], hello[1], hello[2] = 0x16, 0x03, 0x03 // handshake record
	binary.BigEndian.PutUint16(hello[3:5], uint16(len(hello)-5))
	hello[5] = 0x02                                                 // ServerHello
	hello[8] = byte(len(hello) - 9)                                 // handshake length
	hello[9], hello[10] = 0x03, 0x03                                // legacy_version
	hello[43] = 32                                                  // session ID length
	binary.BigEndian.PutUint16(hello[76:78], suite)                 // cipher suite
	binary.BigEndian.PutUint16(hello[79:81], uint16(len(hello)-81)) // extensions
	return hello
}

// makeServerHelloRaw is the handshake event of serverHello(suite).
func makeServerHelloRaw(pid uint32, suite uint16) []byte {
	hello := serverHello(suite)
	return makeCipherEventRaw(pid, eventHandshake, 3, 0, uint32(len(hello)), string(hello))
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
		tr.simulateCipherEvent(makeCipherEventRaw(testPID, eventHandshake, 3, 0, uint32(len(hello)), string(hello)))
		// The library's name of the same suite has neither detail and must
		// keep both.
		name, _ := CipherNameByID(tc.suite)
		tr.currentCipher(testPID, testSSLPtr+1, testCipherPtr)
		tr.cipherName(testPID, testCipherPtr, name)
		for _, connID := range []uint64{testSSLPtr + 1, 0} {
			cr := checkCipher(t, tr, connID, testPID, name, tc.version)
			if cr.Bits != tc.bits {
				t.Errorf("suite %#04x: %d bits, want %d", tc.suite, cr.Bits, tc.bits)
			}
		}
		if n := len(tr.Handshakes()); n != 1 {
			t.Errorf("suite %#04x: %d handshakes, want the ServerHello's alone", tc.suite, n)
		}
	}
}

// TestServerHello_ClientHelloIgnored checks that a ClientHello is no
// negotiation and that its server name never becomes a version.
func TestServerHello_ClientHelloIgnored(t *testing.T) {
	hello := serverHello(0x1302)
	hello[5] = 0x01
	tr := newTestTracer()
	tr.simulateCipherEvent(makeCipherEventRaw(testPID, eventHandshake, 3, 0, uint32(len(hello)), string(hello)))
	if cr, ok := tr.CipherForConnID(3, testPID); ok {
		t.Errorf("a ClientHello gave %+v", cr)
	}
	if hs := tr.Handshakes(); len(hs) != 0 {
		t.Errorf("Handshakes = %+v, want none", hs)
	}
}

// TestHandshakes checks that every distinct negotiation is listed once, in the
// order first seen.
func TestHandshakes(t *testing.T) {
	const other = testPID + 1
	tr := newTestTracer()
	tr.sslVersion(testPID, testSSLPtr, "TLSv1.2")
	tr.simulateCipherEvent(makeServerHelloRaw(testPID, 0xC02F))
	tr.simulateCipherEvent(makeServerHelloRaw(testPID, 0x1302))
	tr.simulateCipherEvent(makeServerHelloRaw(testPID, 0xC02F))
	tr.simulateCipherEvent(makeServerHelloRaw(other, 0xC02F))
	// OpenSSL tells of a suite a ServerHello had, and of one none had.
	tr.currentCipher(testPID, testSSLPtr, testCipherPtr)
	tr.cipherName(testPID, testCipherPtr, "ECDHE-RSA-AES128-GCM-SHA256")
	tr.currentCipher(testPID, testSSLPtr+1, testCipherPtr+8)
	tr.cipherName(testPID, testCipherPtr+8, suiteRSA256)

	type negotiated struct {
		pid     uint32
		suite   uint16
		version string
	}
	var got []negotiated
	for _, cr := range tr.Handshakes() {
		got = append(got, negotiated{cr.PID, cr.IANAID, cr.Protocol})
	}
	want := []negotiated{
		{testPID, 0xC02F, "TLSv1.2"},
		{testPID, 0x1302, "TLSv1.3"},
		{other, 0xC02F, "TLSv1.2"},
		{testPID, 0xC030, ""},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Handshakes = %+v, want %+v", got, want)
	}
}

// TestServerHello_UnlistedSuite checks that a suite the OpenSSL name table
// does not have is still reported.
func TestServerHello_UnlistedSuite(t *testing.T) {
	tr := newTestTracer()
	tr.simulateCipherEvent(makeServerHelloRaw(testPID, 0xFE01))
	hs := tr.Handshakes()
	if len(hs) != 1 || hs[0].IANAID != 0xFE01 || hs[0].Name == "" {
		t.Errorf("Handshakes = %+v, want suite 0xfe01 with a name", hs)
	}
}

// TestOperations verifies that counted primitives are listed per process.
func TestOperations(t *testing.T) {
	tr := newTestTracer()
	tr.addOperations(testPID+1, 1, 1)
	tr.addOperations(testPID, 3, 2)
	if pids := tr.OperationPIDs(); !slices.Equal(pids, []uint32{testPID, testPID + 1}) {
		t.Errorf("OperationPIDs = %v", pids)
	}
	want := CryptoOperation{Type: "digest", Algorithm: "SHA-256", Count: 2}
	if ops := tr.OperationsForPID(testPID); len(ops) != 1 || ops[0] != want {
		t.Errorf("OperationsForPID = %+v, want [%+v]", ops, want)
	}
	if ops := tr.OperationsForPID(testPID + 2); len(ops) != 0 {
		t.Errorf("OperationsForPID of another process = %+v, want none", ops)
	}
}

// TestHandshakes_HistoryIsBounded checks that a process that keeps connecting to
// two servers in turn does not make the history grow.
func TestHandshakes_HistoryIsBounded(t *testing.T) {
	tr := newLinuxTracer()
	for i := range 100 {
		hello := serverHello(0x1301)
		if i%2 == 1 {
			hello = serverHello(0x1302)
		}
		ev := &cipherEvent{PID: testPID, Kind: eventHandshake, ConnID: uint64(i), Value: uint32(len(hello))}
		copy(ev.Data[:], hello)
		tr.handleCipherEvent(ev)
	}
	if len(tr.history) != 2 {
		t.Errorf("history has %d entries, want 2", len(tr.history))
	}
}
