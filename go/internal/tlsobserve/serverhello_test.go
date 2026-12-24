package tlsobserve

import (
	"encoding/binary"
	"testing"
)

// serverHelloRecord builds a TLS record holding one ServerHello.
func truncatableServerHello(random []byte, suite uint16, extensions ...byte) []byte {
	body := binary.BigEndian.AppendUint16(nil, 0x0303)
	body = append(body, random...)
	body = append(body, 32)
	body = append(body, make([]byte, 32)...) // session id
	body = binary.BigEndian.AppendUint16(body, suite)
	body = append(body, 0) // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)
	msg := append([]byte{msgServerHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{recordHandshake, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

var (
	versions13 = []byte{0, extSupportedVersions, 0, 2, 3, 4}
	// A key_share whose X25519MLKEM768 key is 1120 bytes long.
	keyShare   = append([]byte{0, extKeyShare, 0x04, 0x64, 0x11, 0xEC, 0x04, 0x60}, make([]byte, 1120)...)
	retryShare = []byte{0, extKeyShare, 0, 2, 0, 0x18}
)

// suiteEnd is the length of a record built above up to the end of the suite.
const suiteEnd = recordHeaderLen + 4 + 2 + 32 + 1 + 32 + 2

func TestParseServerHello(t *testing.T) {
	random := make([]byte, 32)
	tls13 := truncatableServerHello(random, 0x1302, append(append([]byte(nil), versions13...), keyShare...)...)
	// Up to the two bytes of the group: record to suite, compression, the
	// extensions length, supported_versions and the key_share header.
	groupEnd := suiteEnd + 1 + 2 + len(versions13) + 4 + 2

	cases := []struct {
		name    string
		record  []byte
		version uint16
		suite   uint16
		group   uint16
		retry   bool
	}{
		{"whole TLS 1.3", tls13, 0x0304, 0x1302, 0x11EC, false},
		{"cut after the group", tls13[:groupEnd], 0x0304, 0x1302, 0x11EC, false},
		{"cut inside the group", tls13[:groupEnd-1], 0x0304, 0x1302, 0, false},
		{"cut after the suite", tls13[:suiteEnd], 0x0304, 0x1302, 0, false},
		{"TLS 1.2 cut after the suite", truncatableServerHello(random, 0xC02F)[:suiteEnd], 0x0303, 0xC02F, 0, false},
		{"supported_versions alone", truncatableServerHello(random, 0xC0B4, versions13...), 0x0304, 0xC0B4, 0, false},
		{"HelloRetryRequest", truncatableServerHello(helloRetryRandom, 0x1301, append(append([]byte(nil), versions13...), retryShare...)...), 0x0304, 0x1301, 0x0018, true},
	}
	for _, c := range cases {
		hs, ok := ParseServerHello(c.record)
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if hs.Version != c.version || hs.CipherSuite != c.suite || hs.Group != c.group || hs.HelloRetry != c.retry {
			t.Errorf("%s: version %#04x suite %#04x group %#04x retry %v", c.name, hs.Version, hs.CipherSuite, hs.Group, hs.HelloRetry)
		}
	}

	clientHello := append([]byte(nil), tls13...)
	clientHello[recordHeaderLen] = msgClientHello
	shortRecord := append([]byte(nil), tls13...)
	binary.BigEndian.PutUint16(shortRecord[3:5], uint16(suiteEnd-recordHeaderLen-1))
	for name, record := range map[string][]byte{
		"empty":                        nil,
		"cut inside the suite":         tls13[:suiteEnd-1],
		"ClientHello":                  clientHello,
		"application data":             append([]byte{23}, tls13[1:]...),
		"record ends before the suite": shortRecord,
	} {
		if _, ok := ParseServerHello(record); ok {
			t.Errorf("%s: parsed", name)
		}
	}
}

func FuzzParseServerHello(f *testing.F) {
	random := make([]byte, 32)
	f.Add(truncatableServerHello(random, 0x1301, append(append([]byte(nil), versions13...), keyShare...)...))
	f.Add(truncatableServerHello(helloRetryRandom, 0x1302, retryShare...))
	f.Add(truncatableServerHello(random, 0xC02F))
	f.Add([]byte{recordHandshake, 3, 3, 0xff, 0xff, msgServerHello})
	f.Fuzz(func(t *testing.T, record []byte) {
		if hs, ok := ParseServerHello(record); ok && len(record) < recordHeaderLen+4+2+32+1+2 {
			t.Fatalf("parsed %d bytes: %+v", len(record), hs)
		}
	})
}
