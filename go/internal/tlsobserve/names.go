package tlsobserve

import (
	"fmt"
	"strconv"
	"strings"
)

// VersionName returns the OpenSSL-style name of a protocol version
// ("TLSv1.2"), the form the Linux crypto tracer reports.
func VersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSLv3"
	case 0x0301:
		return "TLSv1"
	case 0x0302:
		return "TLSv1.1"
	case 0x0303:
		return "TLSv1.2"
	case 0x0304:
		return "TLSv1.3"
	}
	return fmt.Sprintf("0x%04X", v)
}

// groups maps TLS supported-group code points to their IANA names.
var groups = map[uint16]string{
	0x0017: "secp256r1",
	0x0018: "secp384r1",
	0x0019: "secp521r1",
	0x001A: "brainpoolP256r1",
	0x001B: "brainpoolP384r1",
	0x001C: "brainpoolP512r1",
	0x001D: "x25519",
	0x001E: "x448",
	0x001F: "brainpoolP256r1tls13",
	0x0020: "brainpoolP384r1tls13",
	0x0021: "brainpoolP512r1tls13",
	0x0029: "curveSM2",
	0x0100: "ffdhe2048",
	0x0101: "ffdhe3072",
	0x0102: "ffdhe4096",
	0x0103: "ffdhe6144",
	0x0104: "ffdhe8192",
	0x0200: "MLKEM512",
	0x0201: "MLKEM768",
	0x0202: "MLKEM1024",
	0x11EB: "SecP256r1MLKEM768",
	0x11EC: "X25519MLKEM768",
	0x11ED: "SecP384r1MLKEM1024",
	0x11EE: "curveSM2MLKEM768",
	0x6399: "X25519Kyber768Draft00",
}

// GroupName returns the IANA name of a key-exchange group, or its code point
// in hex when unknown.
func GroupName(g uint16) string {
	if n, ok := groups[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04X", g)
}

// GroupPostQuantum reports whether a group includes a post-quantum KEM, alone
// or in a hybrid with a classical curve.
func GroupPostQuantum(g uint16) bool {
	n := groups[g]
	return strings.Contains(n, "MLKEM") || strings.Contains(n, "Kyber")
}

// GroupKeyExchange names the key-exchange family of a group, for TLS 1.3
// suites, which do not encode it.
func GroupKeyExchange(g uint16) string {
	n, ok := groups[g]
	switch {
	case !ok:
		return ""
	case strings.HasPrefix(n, "MLKEM"):
		return "ML-KEM"
	case GroupPostQuantum(g):
		return "ECDHE+ML-KEM"
	case strings.HasPrefix(n, "ffdhe"):
		return "DHE"
	}
	return "ECDHE"
}

// GroupPreStandard reports whether g is a pre-standardisation hybrid: the
// draft X25519Kyber768 hybrid that standardized as X25519MLKEM768.
func GroupPreStandard(g uint16) bool {
	return groups[g] == "X25519Kyber768Draft00"
}

// PQOutcome names the result of the post-quantum key-exchange negotiation a
// complete pair of hellos shows:
//
//	"negotiated"      the negotiated group includes a post-quantum KEM
//	"server-declined" the client offered one and the server chose classical
//	"not-offered"     the client offered none
//
// The offer is the supported_groups list of the first ClientHello. TLS 1.2
// and earlier have no post-quantum key exchange, so a connection that
// negotiated one of them is classical even when its group is unknown (an RSA
// key exchange, a finite-field DHE or a resumed session). An empty outcome
// means the observer did not see both hellos, so nothing can be said.
func PQOutcome(h Handshake) string {
	if len(h.OfferedGroups) == 0 {
		return ""
	}
	switch {
	case h.Group != 0 && GroupPostQuantum(h.Group):
		return "negotiated"
	case h.Group != 0, h.Version != 0 && h.Version < 0x0304:
	default:
		return ""
	}
	for _, g := range h.OfferedGroups {
		if GroupPostQuantum(g) {
			return "server-declined"
		}
	}
	return "not-offered"
}

// PQAlgorithm is a post-quantum algorithm as certificates identify it: ML-DSA
// (FIPS 204, RFC 9881), SLH-DSA (FIPS 205, RFC 9909) and ML-KEM (FIPS 203,
// RFC 9935). The same OID names an ML-DSA or SLH-DSA key and its signature.
type PQAlgorithm struct {
	Name, OID string
	// Primitive is "signature" or "kem"; ParameterSet the FIPS parameter set
	// ("65", "SHA2-128s", "768"); NISTLevel the NIST security category.
	Primitive, ParameterSet string
	NISTLevel               int
}

// pqAlgorithms lists every parameter set the three standards define. Names
// come from these OIDs, not from crypto/x509, whose knowledge depends on the
// Go release (1.26 knows none of them, 1.27 ML-DSA only).
var pqAlgorithms = []PQAlgorithm{
	{"ML-DSA-44", "2.16.840.1.101.3.4.3.17", "signature", "44", 2},
	{"ML-DSA-65", "2.16.840.1.101.3.4.3.18", "signature", "65", 3},
	{"ML-DSA-87", "2.16.840.1.101.3.4.3.19", "signature", "87", 5},
	{"SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", "signature", "SHA2-128s", 1},
	{"SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", "signature", "SHA2-128f", 1},
	{"SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22", "signature", "SHA2-192s", 3},
	{"SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", "signature", "SHA2-192f", 3},
	{"SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", "signature", "SHA2-256s", 5},
	{"SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25", "signature", "SHA2-256f", 5},
	{"SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26", "signature", "SHAKE-128s", 1},
	{"SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27", "signature", "SHAKE-128f", 1},
	{"SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.28", "signature", "SHAKE-192s", 3},
	{"SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", "signature", "SHAKE-192f", 3},
	{"SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30", "signature", "SHAKE-256s", 5},
	{"SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31", "signature", "SHAKE-256f", 5},
	{"ML-KEM-512", "2.16.840.1.101.3.4.4.1", "kem", "512", 1},
	{"ML-KEM-768", "2.16.840.1.101.3.4.4.2", "kem", "768", 3},
	{"ML-KEM-1024", "2.16.840.1.101.3.4.4.3", "kem", "1024", 5},
}

// PostQuantumAlgorithm looks a post-quantum algorithm up by name.
func PostQuantumAlgorithm(name string) (PQAlgorithm, bool) {
	for _, a := range pqAlgorithms {
		if a.Name == name {
			return a, true
		}
	}
	return PQAlgorithm{}, false
}

// pqAlgorithmByOID looks a post-quantum algorithm up by dotted OID.
func pqAlgorithmByOID(oid string) (PQAlgorithm, bool) {
	for _, a := range pqAlgorithms {
		if a.OID == oid {
			return a, true
		}
	}
	return PQAlgorithm{}, false
}

// suiteNames is the IANA name of every suite OpenSSL 1.1.1 and 3.x can
// negotiate, which includes every suite crypto/tls implements.
var suiteNames = map[uint16]string{
	0x0001: "TLS_RSA_WITH_NULL_MD5",
	0x0002: "TLS_RSA_WITH_NULL_SHA",
	0x0004: "TLS_RSA_WITH_RC4_128_MD5",
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
	0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA",
	0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
	0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
	0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
	0x002C: "TLS_PSK_WITH_NULL_SHA",
	0x002D: "TLS_DHE_PSK_WITH_NULL_SHA",
	0x002E: "TLS_RSA_PSK_WITH_NULL_SHA",
	0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
	0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
	0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
	0x003B: "TLS_RSA_WITH_NULL_SHA256",
	0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
	0x0040: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
	0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0044: "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
	0x0045: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0046: "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
	0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
	0x006A: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
	0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
	0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
	0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0087: "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
	0x0088: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0089: "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
	0x008A: "TLS_PSK_WITH_RC4_128_SHA",
	0x008B: "TLS_PSK_WITH_3DES_EDE_CBC_SHA",
	0x008C: "TLS_PSK_WITH_AES_128_CBC_SHA",
	0x008D: "TLS_PSK_WITH_AES_256_CBC_SHA",
	0x008E: "TLS_DHE_PSK_WITH_RC4_128_SHA",
	0x008F: "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
	0x0090: "TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
	0x0091: "TLS_DHE_PSK_WITH_AES_256_CBC_SHA",
	0x0092: "TLS_RSA_PSK_WITH_RC4_128_SHA",
	0x0093: "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
	0x0094: "TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
	0x0095: "TLS_RSA_PSK_WITH_AES_256_CBC_SHA",
	0x0096: "TLS_RSA_WITH_SEED_CBC_SHA",
	0x0099: "TLS_DHE_DSS_WITH_SEED_CBC_SHA",
	0x009A: "TLS_DHE_RSA_WITH_SEED_CBC_SHA",
	0x009B: "TLS_DH_anon_WITH_SEED_CBC_SHA",
	0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
	0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	0x00A2: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
	0x00A3: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
	0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
	0x00A7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
	0x00A8: "TLS_PSK_WITH_AES_128_GCM_SHA256",
	0x00A9: "TLS_PSK_WITH_AES_256_GCM_SHA384",
	0x00AA: "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
	0x00AB: "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
	0x00AC: "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
	0x00AD: "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
	0x00AE: "TLS_PSK_WITH_AES_128_CBC_SHA256",
	0x00AF: "TLS_PSK_WITH_AES_256_CBC_SHA384",
	0x00B0: "TLS_PSK_WITH_NULL_SHA256",
	0x00B1: "TLS_PSK_WITH_NULL_SHA384",
	0x00B2: "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
	0x00B3: "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
	0x00B4: "TLS_DHE_PSK_WITH_NULL_SHA256",
	0x00B5: "TLS_DHE_PSK_WITH_NULL_SHA384",
	0x00B6: "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
	0x00B7: "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
	0x00B8: "TLS_RSA_PSK_WITH_NULL_SHA256",
	0x00B9: "TLS_RSA_PSK_WITH_NULL_SHA384",
	0x00BA: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0x00BD: "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256",
	0x00BE: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0x00BF: "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
	0x00C0: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	0x00C3: "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256",
	0x00C4: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
	0x00C5: "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",
	0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
	0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
	0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
	0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
	0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xC015: "TLS_ECDH_anon_WITH_NULL_SHA",
	0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
	0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
	0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
	0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
	0xC01A: "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
	0xC01B: "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
	0xC01C: "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
	0xC01D: "TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
	0xC01E: "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
	0xC01F: "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
	0xC020: "TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
	0xC021: "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
	0xC022: "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
	0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xC033: "TLS_ECDHE_PSK_WITH_RC4_128_SHA",
	0xC034: "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
	0xC035: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
	0xC036: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
	0xC037: "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
	0xC038: "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
	0xC039: "TLS_ECDHE_PSK_WITH_NULL_SHA",
	0xC03A: "TLS_ECDHE_PSK_WITH_NULL_SHA256",
	0xC03B: "TLS_ECDHE_PSK_WITH_NULL_SHA384",
	0xC050: "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
	0xC051: "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
	0xC052: "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
	0xC053: "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
	0xC056: "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256",
	0xC057: "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384",
	0xC05C: "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
	0xC05D: "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
	0xC060: "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
	0xC061: "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
	0xC06A: "TLS_PSK_WITH_ARIA_128_GCM_SHA256",
	0xC06B: "TLS_PSK_WITH_ARIA_256_GCM_SHA384",
	0xC06C: "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256",
	0xC06D: "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384",
	0xC06E: "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256",
	0xC06F: "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384",
	0xC072: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
	0xC073: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
	0xC076: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
	0xC077: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
	0xC094: "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xC095: "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xC096: "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xC097: "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xC098: "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xC099: "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xC09A: "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
	0xC09B: "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
	0xC09C: "TLS_RSA_WITH_AES_128_CCM",
	0xC09D: "TLS_RSA_WITH_AES_256_CCM",
	0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM",
	0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
	0xC0A0: "TLS_RSA_WITH_AES_128_CCM_8",
	0xC0A1: "TLS_RSA_WITH_AES_256_CCM_8",
	0xC0A2: "TLS_DHE_RSA_WITH_AES_128_CCM_8",
	0xC0A3: "TLS_DHE_RSA_WITH_AES_256_CCM_8",
	0xC0A4: "TLS_PSK_WITH_AES_128_CCM",
	0xC0A5: "TLS_PSK_WITH_AES_256_CCM",
	0xC0A6: "TLS_DHE_PSK_WITH_AES_128_CCM",
	0xC0A7: "TLS_DHE_PSK_WITH_AES_256_CCM",
	0xC0A8: "TLS_PSK_WITH_AES_128_CCM_8",
	0xC0A9: "TLS_PSK_WITH_AES_256_CCM_8",
	0xC0AA: "TLS_PSK_DHE_WITH_AES_128_CCM_8",
	0xC0AB: "TLS_PSK_DHE_WITH_AES_256_CCM_8",
	0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
	0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
	0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
	0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
	0xC0B4: "TLS_SHA256_SHA256",
	0xC0B5: "TLS_SHA384_SHA384",
	0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xCCAB: "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
	0xCCAC: "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
	0xCCAD: "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
	0xCCAE: "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
}

// SuiteInfo is a cipher suite decomposed into its algorithms, in the field
// conventions of the Linux crypto tracer.
type SuiteInfo struct {
	// Name is the IANA name, or the code point in hex when unknown.
	Name string
	// Known is false when the suite is not in the registry.
	Known bool
	// KeyExchange and Authentication are empty for TLS 1.3 suites, which
	// negotiate them separately.
	KeyExchange    string
	Authentication string
	Encryption     string
	EncryptionBits int
	Mode           string
	Hash           string
}

// Suite decomposes an IANA cipher suite.
func Suite(id uint16) SuiteInfo {
	name, ok := suiteNames[id]
	if !ok {
		return SuiteInfo{Name: fmt.Sprintf("0x%04X", id)}
	}
	s := SuiteInfo{Name: name, Known: true}
	cipher := strings.TrimPrefix(name, "TLS_")
	if kxAuth, after, found := strings.Cut(cipher, "_WITH_"); found {
		cipher = after
		s.KeyExchange, s.Authentication = keyExchange(kxAuth)
	} else if strings.HasPrefix(cipher, "SHA") {
		s.Encryption = "NULL" // the integrity-only suites of RFC 9150
	}
	toks := strings.Split(cipher, "_")
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t {
		case "AES", "CAMELLIA", "ARIA", "SEED", "IDEA", "RC4":
			s.Encryption = t
			if i+1 < len(toks) {
				if bits, err := strconv.Atoi(toks[i+1]); err == nil {
					s.EncryptionBits = bits
					i++
				}
			}
			if s.EncryptionBits == 0 {
				s.EncryptionBits = 128 // SEED and IDEA name no key size
			}
		case "3DES":
			s.Encryption, s.EncryptionBits = "3DES", 112
		case "CHACHA20":
			s.Encryption, s.EncryptionBits = "CHACHA20", 256
		case "NULL":
			s.Encryption = "NULL"
		case "GCM", "CBC", "POLY1305":
			s.Mode = t
		case "CCM":
			s.Mode = "CCM"
			if i+1 < len(toks) && toks[i+1] == "8" {
				s.Mode = "CCM8"
				i++
			}
		case "SHA":
			s.Hash = "SHA1"
		case "SHA256", "SHA384", "MD5":
			s.Hash = t
		}
	}
	return s
}

// keyExchange splits the part of a suite name before "_WITH_" into its key
// exchange and its authentication.
func keyExchange(s string) (kx, auth string) {
	switch s {
	case "RSA", "PSK":
		return s, s
	case "PSK_DHE": // RFC 6655 spells DHE_PSK this way for CCM_8
		return "DHE", "PSK"
	case "SRP_SHA":
		return "SRP", "SRP"
	}
	if auth, ok := strings.CutPrefix(s, "SRP_SHA_"); ok {
		return "SRP", auth
	}
	kx, auth, _ = strings.Cut(s, "_")
	return kx, auth
}
