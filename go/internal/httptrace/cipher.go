// Package httptrace — cipher name parsing and IANA registry mapping.
// Maps OpenSSL and IANA cipher suite names to decomposed algorithm
// properties for CBOM generation.
package httptrace

import (
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/tlsobserve"
)

// DecomposeCipherName splits a cipher suite name into its algorithms. A suite
// known by its OpenSSL or IANA name is decomposed by tlsobserve.Suite. Any
// other name is read token by token.
//
// Examples:
//
//	"ECDHE-RSA-AES256-GCM-SHA384" → kx=ECDHE, auth=RSA, enc=AES-256-GCM, hash=SHA384
//	"TLS_AES_256_GCM_SHA384"      → enc=AES-256-GCM, hash=SHA384
//	"AES256-SHA"                  → kx=RSA, auth=RSA, enc=AES-256-CBC, hash=SHA1
func DecomposeCipherName(name string) CipherDecomposed {
	d := CipherDecomposed{RawName: name}
	if name == "" {
		return d
	}
	if id, ok := knownIANACipher(name); ok {
		s := tlsobserve.Suite(id)
		d.KeyExchange, d.Authentication = s.KeyExchange, s.Authentication
		d.Encryption, d.EncryptionBits = s.Encryption, s.EncryptionBits
		d.Hash, d.Mode = s.Hash, s.Mode
		if d.KeyExchange == "" { // only TLS 1.3 suites leave it out
			d.Protocol = "TLSv1.3"
			d.KeyExchange, d.Authentication = "inline", "inline"
		}
		return d
	}

	upper := strings.ToUpper(name)

	// IANA spelling: "TLS_<kx>_<auth>_WITH_<cipher>", and without "_WITH_"
	// the TLS 1.3 form "TLS_<cipher>_<hash>".
	if rest, ok := strings.CutPrefix(upper, "TLS_"); ok {
		if kxAuth, cipher, found := strings.Cut(rest, "_WITH_"); found {
			d.KeyExchange, d.Authentication, _ = strings.Cut(kxAuth, "_")
			if d.Authentication == "" && (d.KeyExchange == "RSA" || d.KeyExchange == "PSK") {
				d.Authentication = d.KeyExchange
			}
			parseEncHash(cipher, &d)
			return d
		}
		d.Protocol = "TLSv1.3"
		d.KeyExchange, d.Authentication = "inline", "inline"
		parseEncHash(rest, &d)
		return d
	}

	// Detect key exchange prefix
	for _, kx := range []string{"ECDHE-", "DHE-", "ECDH-", "DH-", "RSA-", "PSK-", "SRP-"} {
		if strings.HasPrefix(upper, kx) {
			d.KeyExchange = strings.TrimSuffix(kx, "-")
			upper = upper[len(kx):]
			break
		}
	}

	// Detect auth after key exchange
	for _, auth := range []string{"ECDSA-", "RSA-", "DSS-", "ED25519-", "ED448-"} {
		if strings.HasPrefix(upper, auth) {
			d.Authentication = strings.TrimSuffix(auth, "-")
			upper = upper[len(auth):]
			break
		}
	}

	// The rest is encryption[_mode][-hash]
	parseRemaining(upper, &d)

	return d
}

func parseRemaining(s string, d *CipherDecomposed) {
	// Remove trailing "-WITH-..." suffix if present
	if idx := strings.Index(s, "-WITH-"); idx >= 0 {
		s = s[:idx]
	}

	parts := strings.Split(s, "-")
	if len(parts) == 0 {
		return
	}

	// Detect encryption algorithm
	encAlgos := map[string]string{
		"AES128": "AES", "AES256": "AES", "AES192": "AES",
		"AES": "AES", "CAMELLIA128": "CAMELLIA", "CAMELLIA256": "CAMELLIA",
		"CAMELLIA": "CAMELLIA", "SEED": "SEED", "ARIA128": "ARIA",
		"ARIA256": "ARIA", "ARIA": "ARIA",
		"DES": "DES", "3DES": "3DES", "IDEA": "IDEA", "RC2": "RC2",
		"RC4": "RC4", "CHACHA20": "CHACHA20",
	}

	for _, p := range parts {
		if algo, ok := encAlgos[p]; ok {
			d.Encryption = algo
			d.EncryptionBits = extractBits(p)
			if d.EncryptionBits == 0 {
				d.EncryptionBits = defaultBitsForAlgo(algo)
			}
			continue
		}
		// Mode detection
		switch p {
		case "GCM", "CCM", "CCM8":
			d.Mode = p
		case "CBC", "CTR", "OFB", "CFB", "XTS", "OCB":
			d.Mode = p
		case "POLY1305":
			d.Mode = "POLY1305"
		default:
			// Hash/MAC detection
			if isHash(p) {
				d.Hash = p
			}
		}
	}
}

func parseEncHash(s string, d *CipherDecomposed) {
	parts := strings.Split(s, "_")

	encAlgos := map[string]struct {
		algo string
		bits int
	}{
		"AES":      {"AES", 0},
		"CAMELLIA": {"CAMELLIA", 0},
		"ARIA":     {"ARIA", 0},
		"SEED":     {"SEED", 128},
		"CHACHA20": {"CHACHA20", 256},
		"DES":      {"DES", 56},
		"3DES":     {"3DES", 112},
		"RC4":      {"RC4", 128},
	}

	for i := 0; i < len(parts); i++ {
		p := parts[i]
		// Check for encryption algorithm
		for prefix, info := range encAlgos {
			if strings.EqualFold(p, prefix) || strings.HasPrefix(p, prefix) {
				d.Encryption = info.algo
				if info.bits > 0 {
					d.EncryptionBits = info.bits
				} else if len(p) > len(prefix) {
					// Has embedded bit size like "AES256"
					d.EncryptionBits = extractBits(p)
				} else if i+1 < len(parts) && isDigits(parts[i+1]) {
					// Next part is the bit size like "256"
					d.EncryptionBits = parseBitsStr(parts[i+1])
				}
				break
			}
		}
		// Check for mode
		switch p {
		case "GCM", "CCM", "CCM8", "CBC", "CTR", "OFB", "CFB", "XTS", "OCB", "POLY1305":
			d.Mode = p
		default:
			if isHash(p) {
				d.Hash = p
			}
		}
	}

	if d.EncryptionBits == 0 && d.Encryption != "" {
		d.EncryptionBits = 128
	}
}

func parseBitsStr(s string) int {
	switch s {
	case "128":
		return 128
	case "192":
		return 192
	case "256":
		return 256
	case "384":
		return 384
	case "512":
		return 512
	case "40":
		return 40
	case "56":
		return 56
	case "112":
		return 112
	case "168":
		return 168
	default:
		return 0
	}
}

func defaultBitsForAlgo(algo string) int {
	known := map[string]int{
		"CHACHA20": 256,
		"AES":      128,
		"CAMELLIA": 128,
		"ARIA":     128,
		"SEED":     128,
		"DES":      56,
		"3DES":     112,
		"IDEA":     128,
		"RC2":      40,
		"RC4":      128,
	}
	if bits, ok := known[algo]; ok {
		return bits
	}
	return 0
}

func isHash(s string) bool {
	hashes := map[string]bool{
		"SHA1": true, "SHA224": true, "SHA256": true, "SHA384": true,
		"SHA512": true, "MD5": true, "SHA": true,
	}
	return hashes[strings.ToUpper(s)]
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

func extractBits(s string) int {
	switch {
	case strings.Contains(s, "256"):
		return 256
	case strings.Contains(s, "384"):
		return 384
	case strings.Contains(s, "192"):
		return 192
	case strings.Contains(s, "128"):
		return 128
	case strings.Contains(s, "40"):
		return 40
	case strings.Contains(s, "56"):
		return 56
	case strings.Contains(s, "112"):
		return 112
	case strings.Contains(s, "168"):
		return 168
	case strings.Contains(s, "512"):
		return 512
	default:
		return 0
	}
}

// CipherDecomposed holds the result of decomposing a cipher suite name into
// its constituent algorithms.
type CipherDecomposed struct {
	RawName        string
	KeyExchange    string
	Authentication string
	Encryption     string
	EncryptionBits int
	Hash           string
	Mode           string
	Protocol       string
}

// IANACipherName converts a cipher suite name to the IANA-registered name
// (e.g. "ECDHE-RSA-AES256-GCM-SHA384" → "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").
// A name that is not in the table is returned unchanged.
func IANACipherName(readable string) string {
	if id, ok := knownIANACipher(readable); ok {
		return tlsobserve.Suite(id).Name
	}
	return readable
}

// CipherNameByID returns the OpenSSL name of the suite with the given IANA ID.
func CipherNameByID(id uint16) (string, bool) {
	name, ok := opensslNames[id]
	return name, ok
}

// knownIANACipher returns the IANA ID of a suite from its OpenSSL or IANA name,
// in any letter case.
func knownIANACipher(name string) (uint16, bool) {
	id, ok := suiteIDs[strings.ToUpper(name)]
	return id, ok
}

// suiteIDs indexes opensslNames by the upper-case form of both spellings.
var suiteIDs = func() map[string]uint16 {
	ids := make(map[string]uint16, 2*len(opensslNames))
	for id, name := range opensslNames {
		ids[strings.ToUpper(name)] = id
		ids[strings.ToUpper(tlsobserve.Suite(id).Name)] = id
	}
	return ids
}()

// opensslNames is the OpenSSL name of every suite OpenSSL 1.1.1 and 3.x can
// negotiate, by IANA ID. tlsobserve.Suite has the IANA names. The test checks
// both against testdata/openssl_suites.txt.
var opensslNames = map[uint16]string{
	0x0001: "NULL-MD5",
	0x0002: "NULL-SHA",
	0x0004: "RC4-MD5",
	0x0005: "RC4-SHA",
	0x0007: "IDEA-CBC-SHA",
	0x000A: "DES-CBC3-SHA",
	0x0013: "DHE-DSS-DES-CBC3-SHA",
	0x0016: "DHE-RSA-DES-CBC3-SHA",
	0x0018: "ADH-RC4-MD5",
	0x001B: "ADH-DES-CBC3-SHA",
	0x002C: "PSK-NULL-SHA",
	0x002D: "DHE-PSK-NULL-SHA",
	0x002E: "RSA-PSK-NULL-SHA",
	0x002F: "AES128-SHA",
	0x0032: "DHE-DSS-AES128-SHA",
	0x0033: "DHE-RSA-AES128-SHA",
	0x0034: "ADH-AES128-SHA",
	0x0035: "AES256-SHA",
	0x0038: "DHE-DSS-AES256-SHA",
	0x0039: "DHE-RSA-AES256-SHA",
	0x003A: "ADH-AES256-SHA",
	0x003B: "NULL-SHA256",
	0x003C: "AES128-SHA256",
	0x003D: "AES256-SHA256",
	0x0040: "DHE-DSS-AES128-SHA256",
	0x0041: "CAMELLIA128-SHA",
	0x0044: "DHE-DSS-CAMELLIA128-SHA",
	0x0045: "DHE-RSA-CAMELLIA128-SHA",
	0x0046: "ADH-CAMELLIA128-SHA",
	0x0067: "DHE-RSA-AES128-SHA256",
	0x006A: "DHE-DSS-AES256-SHA256",
	0x006B: "DHE-RSA-AES256-SHA256",
	0x006C: "ADH-AES128-SHA256",
	0x006D: "ADH-AES256-SHA256",
	0x0084: "CAMELLIA256-SHA",
	0x0087: "DHE-DSS-CAMELLIA256-SHA",
	0x0088: "DHE-RSA-CAMELLIA256-SHA",
	0x0089: "ADH-CAMELLIA256-SHA",
	0x008A: "PSK-RC4-SHA",
	0x008B: "PSK-3DES-EDE-CBC-SHA",
	0x008C: "PSK-AES128-CBC-SHA",
	0x008D: "PSK-AES256-CBC-SHA",
	0x008E: "DHE-PSK-RC4-SHA",
	0x008F: "DHE-PSK-3DES-EDE-CBC-SHA",
	0x0090: "DHE-PSK-AES128-CBC-SHA",
	0x0091: "DHE-PSK-AES256-CBC-SHA",
	0x0092: "RSA-PSK-RC4-SHA",
	0x0093: "RSA-PSK-3DES-EDE-CBC-SHA",
	0x0094: "RSA-PSK-AES128-CBC-SHA",
	0x0095: "RSA-PSK-AES256-CBC-SHA",
	0x0096: "SEED-SHA",
	0x0099: "DHE-DSS-SEED-SHA",
	0x009A: "DHE-RSA-SEED-SHA",
	0x009B: "ADH-SEED-SHA",
	0x009C: "AES128-GCM-SHA256",
	0x009D: "AES256-GCM-SHA384",
	0x009E: "DHE-RSA-AES128-GCM-SHA256",
	0x009F: "DHE-RSA-AES256-GCM-SHA384",
	0x00A2: "DHE-DSS-AES128-GCM-SHA256",
	0x00A3: "DHE-DSS-AES256-GCM-SHA384",
	0x00A6: "ADH-AES128-GCM-SHA256",
	0x00A7: "ADH-AES256-GCM-SHA384",
	0x00A8: "PSK-AES128-GCM-SHA256",
	0x00A9: "PSK-AES256-GCM-SHA384",
	0x00AA: "DHE-PSK-AES128-GCM-SHA256",
	0x00AB: "DHE-PSK-AES256-GCM-SHA384",
	0x00AC: "RSA-PSK-AES128-GCM-SHA256",
	0x00AD: "RSA-PSK-AES256-GCM-SHA384",
	0x00AE: "PSK-AES128-CBC-SHA256",
	0x00AF: "PSK-AES256-CBC-SHA384",
	0x00B0: "PSK-NULL-SHA256",
	0x00B1: "PSK-NULL-SHA384",
	0x00B2: "DHE-PSK-AES128-CBC-SHA256",
	0x00B3: "DHE-PSK-AES256-CBC-SHA384",
	0x00B4: "DHE-PSK-NULL-SHA256",
	0x00B5: "DHE-PSK-NULL-SHA384",
	0x00B6: "RSA-PSK-AES128-CBC-SHA256",
	0x00B7: "RSA-PSK-AES256-CBC-SHA384",
	0x00B8: "RSA-PSK-NULL-SHA256",
	0x00B9: "RSA-PSK-NULL-SHA384",
	0x00BA: "CAMELLIA128-SHA256",
	0x00BD: "DHE-DSS-CAMELLIA128-SHA256",
	0x00BE: "DHE-RSA-CAMELLIA128-SHA256",
	0x00BF: "ADH-CAMELLIA128-SHA256",
	0x00C0: "CAMELLIA256-SHA256",
	0x00C3: "DHE-DSS-CAMELLIA256-SHA256",
	0x00C4: "DHE-RSA-CAMELLIA256-SHA256",
	0x00C5: "ADH-CAMELLIA256-SHA256",
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",
	0xC006: "ECDHE-ECDSA-NULL-SHA",
	0xC007: "ECDHE-ECDSA-RC4-SHA",
	0xC008: "ECDHE-ECDSA-DES-CBC3-SHA",
	0xC009: "ECDHE-ECDSA-AES128-SHA",
	0xC00A: "ECDHE-ECDSA-AES256-SHA",
	0xC010: "ECDHE-RSA-NULL-SHA",
	0xC011: "ECDHE-RSA-RC4-SHA",
	0xC012: "ECDHE-RSA-DES-CBC3-SHA",
	0xC013: "ECDHE-RSA-AES128-SHA",
	0xC014: "ECDHE-RSA-AES256-SHA",
	0xC015: "AECDH-NULL-SHA",
	0xC016: "AECDH-RC4-SHA",
	0xC017: "AECDH-DES-CBC3-SHA",
	0xC018: "AECDH-AES128-SHA",
	0xC019: "AECDH-AES256-SHA",
	0xC01A: "SRP-3DES-EDE-CBC-SHA",
	0xC01B: "SRP-RSA-3DES-EDE-CBC-SHA",
	0xC01C: "SRP-DSS-3DES-EDE-CBC-SHA",
	0xC01D: "SRP-AES-128-CBC-SHA",
	0xC01E: "SRP-RSA-AES-128-CBC-SHA",
	0xC01F: "SRP-DSS-AES-128-CBC-SHA",
	0xC020: "SRP-AES-256-CBC-SHA",
	0xC021: "SRP-RSA-AES-256-CBC-SHA",
	0xC022: "SRP-DSS-AES-256-CBC-SHA",
	0xC023: "ECDHE-ECDSA-AES128-SHA256",
	0xC024: "ECDHE-ECDSA-AES256-SHA384",
	0xC027: "ECDHE-RSA-AES128-SHA256",
	0xC028: "ECDHE-RSA-AES256-SHA384",
	0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
	0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
	0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
	0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
	0xC033: "ECDHE-PSK-RC4-SHA",
	0xC034: "ECDHE-PSK-3DES-EDE-CBC-SHA",
	0xC035: "ECDHE-PSK-AES128-CBC-SHA",
	0xC036: "ECDHE-PSK-AES256-CBC-SHA",
	0xC037: "ECDHE-PSK-AES128-CBC-SHA256",
	0xC038: "ECDHE-PSK-AES256-CBC-SHA384",
	0xC039: "ECDHE-PSK-NULL-SHA",
	0xC03A: "ECDHE-PSK-NULL-SHA256",
	0xC03B: "ECDHE-PSK-NULL-SHA384",
	0xC050: "ARIA128-GCM-SHA256",
	0xC051: "ARIA256-GCM-SHA384",
	0xC052: "DHE-RSA-ARIA128-GCM-SHA256",
	0xC053: "DHE-RSA-ARIA256-GCM-SHA384",
	0xC056: "DHE-DSS-ARIA128-GCM-SHA256",
	0xC057: "DHE-DSS-ARIA256-GCM-SHA384",
	0xC05C: "ECDHE-ECDSA-ARIA128-GCM-SHA256",
	0xC05D: "ECDHE-ECDSA-ARIA256-GCM-SHA384",
	0xC060: "ECDHE-ARIA128-GCM-SHA256",
	0xC061: "ECDHE-ARIA256-GCM-SHA384",
	0xC06A: "PSK-ARIA128-GCM-SHA256",
	0xC06B: "PSK-ARIA256-GCM-SHA384",
	0xC06C: "DHE-PSK-ARIA128-GCM-SHA256",
	0xC06D: "DHE-PSK-ARIA256-GCM-SHA384",
	0xC06E: "RSA-PSK-ARIA128-GCM-SHA256",
	0xC06F: "RSA-PSK-ARIA256-GCM-SHA384",
	0xC072: "ECDHE-ECDSA-CAMELLIA128-SHA256",
	0xC073: "ECDHE-ECDSA-CAMELLIA256-SHA384",
	0xC076: "ECDHE-RSA-CAMELLIA128-SHA256",
	0xC077: "ECDHE-RSA-CAMELLIA256-SHA384",
	0xC094: "PSK-CAMELLIA128-SHA256",
	0xC095: "PSK-CAMELLIA256-SHA384",
	0xC096: "DHE-PSK-CAMELLIA128-SHA256",
	0xC097: "DHE-PSK-CAMELLIA256-SHA384",
	0xC098: "RSA-PSK-CAMELLIA128-SHA256",
	0xC099: "RSA-PSK-CAMELLIA256-SHA384",
	0xC09A: "ECDHE-PSK-CAMELLIA128-SHA256",
	0xC09B: "ECDHE-PSK-CAMELLIA256-SHA384",
	0xC09C: "AES128-CCM",
	0xC09D: "AES256-CCM",
	0xC09E: "DHE-RSA-AES128-CCM",
	0xC09F: "DHE-RSA-AES256-CCM",
	0xC0A0: "AES128-CCM8",
	0xC0A1: "AES256-CCM8",
	0xC0A2: "DHE-RSA-AES128-CCM8",
	0xC0A3: "DHE-RSA-AES256-CCM8",
	0xC0A4: "PSK-AES128-CCM",
	0xC0A5: "PSK-AES256-CCM",
	0xC0A6: "DHE-PSK-AES128-CCM",
	0xC0A7: "DHE-PSK-AES256-CCM",
	0xC0A8: "PSK-AES128-CCM8",
	0xC0A9: "PSK-AES256-CCM8",
	0xC0AA: "DHE-PSK-AES128-CCM8",
	0xC0AB: "DHE-PSK-AES256-CCM8",
	0xC0AC: "ECDHE-ECDSA-AES128-CCM",
	0xC0AD: "ECDHE-ECDSA-AES256-CCM",
	0xC0AE: "ECDHE-ECDSA-AES128-CCM8",
	0xC0AF: "ECDHE-ECDSA-AES256-CCM8",
	0xC0B4: "TLS_SHA256_SHA256",
	0xC0B5: "TLS_SHA384_SHA384",
	0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
	0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
	0xCCAA: "DHE-RSA-CHACHA20-POLY1305",
	0xCCAB: "PSK-CHACHA20-POLY1305",
	0xCCAC: "ECDHE-PSK-CHACHA20-POLY1305",
	0xCCAD: "DHE-PSK-CHACHA20-POLY1305",
	0xCCAE: "RSA-PSK-CHACHA20-POLY1305",
}
