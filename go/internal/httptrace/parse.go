package httptrace

import (
	"bytes"
	"encoding/binary"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// httpMethods is the set of valid HTTP/1.x method tokens (RFC 7230 §3.1.1).
var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("PATCH "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

// ParseHTTPRequest attempts to parse an HTTP/1.x request from raw bytes
// captured from a TLS write buffer. Returns (method, path, query, host, body, true) on
// success or ("", "", "", "", "", false) when the buffer doesn't look like HTTP/1.x.
//
// Only the first request line and the Host header are extracted; the body
// and subsequent pipelined requests are ignored.
func ParseHTTPRequest(data []byte) (method, path, query, host, body string, ok bool) {
	if len(data) < 14 { // "GET / HTTP/1.1" is 14 bytes
		return
	}

	// Detect HTTP method at start of buffer.
	var mBytes []byte
	for _, m := range httpMethods {
		if bytes.HasPrefix(data, m) {
			mBytes = m
			break
		}
	}
	if mBytes == nil {
		return
	}
	method = string(bytes.TrimSuffix(mBytes, []byte(" ")))

	// Find the first CRLF (end of request line).
	lineEnd := bytes.IndexByte(data, '\n')
	if lineEnd < 0 {
		lineEnd = len(data)
	}
	requestLine := data[:lineEnd]
	if len(requestLine) > 0 && requestLine[len(requestLine)-1] == '\r' {
		requestLine = requestLine[:len(requestLine)-1]
	}

	// Extract path: between the method prefix and the trailing " HTTP/1.x".
	rest := requestLine[len(mBytes):]
	if httpIdx := bytes.LastIndex(rest, []byte(" HTTP/")); httpIdx >= 0 {
		path = string(rest[:httpIdx])
	} else {
		path = string(rest)
	}
	if path == "" {
		path = "/"
	}

	if idx := strings.Index(path, "?"); idx >= 0 {
		query = path[idx+1:]
		path = path[:idx]
	}

	// Scan headers for "Host:".
	headers := data[lineEnd+1:]
	host = extractHeader(headers, "Host")

	headerEnd := bytes.Index(data, []byte("\r\n\r\n"))
	if headerEnd >= 0 {
		body = string(data[headerEnd+4:])
	} else if headerEnd = bytes.Index(data, []byte("\n\n")); headerEnd >= 0 {
		body = string(data[headerEnd+2:])
	}
	body = strings.TrimSpace(body)
	if len(body) > 1024 {
		body = body[:1024]
	}

	ok = true
	return
}

// http2Preface is the fixed 24-byte client connection preface for HTTP/2 (RFC 7540 §3.5).
var http2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

// http2NonDataFrameTypes is the subset of HTTP/2 frame types (RFC 7540 §6) used
// for binary H2 detection.  DATA (0x0) is excluded because its 3-byte length
// field can collide with TLS record headers (content-type + version bytes).
var http2NonDataFrameTypes = map[byte]bool{
	1: true, // HEADERS
	2: true, // PRIORITY
	3: true, // RST_STREAM
	4: true, // SETTINGS
	5: true, // PUSH_PROMISE
	6: true, // PING
	7: true, // GOAWAY
	8: true, // WINDOW_UPDATE
	9: true, // CONTINUATION
}

// IsHTTP2 returns true when data appears to be HTTP/2 traffic.
// It recognises both the explicit connection preface ("PRI * HTTP/2.0…")
// and bare binary frame headers (3-byte length + 1-byte type + 1-byte flags
// + 4-byte stream ID) as defined in RFC 7540.
//
// A DATA frame (type 0x0) must also have a client's stream ID and only DATA
// flags, because TLS record headers read as type 0. It has to be recognised:
// one write may hold a DATA frame followed by the next request's HEADERS.
func IsHTTP2(data []byte) bool {
	// Explicit HTTP/2 connection preface (cleartext upgrade or direct h2)
	if bytes.HasPrefix(data, http2Preface) {
		return true
	}
	if len(data) < http2FrameHeaderLen {
		return false
	}
	if data[3] == http2FrameTypeData {
		return data[4]&^(http2FlagEndStream|http2FlagPadded) == 0 && clientStream(binary.BigEndian.Uint32(data[5:9]))
	}
	return http2NonDataFrameTypes[data[3]]
}

// clientStream reports whether id is a stream a client opens: odd, with the
// reserved top bit clear.
func clientStream(id uint32) bool {
	return id&0x80000001 == 1
}

// extractHeader returns the trimmed value of the first occurrence of
// headerName (case-insensitive) in the raw HTTP headers section.
func extractHeader(data []byte, headerName string) string {
	prefix := []byte(headerName + ":")
	prefixLower := bytes.ToLower(prefix)

	lines := bytes.SplitN(data, []byte("\n"), 64)
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) < len(prefix) {
			continue
		}
		if bytes.EqualFold(trimmed[:len(prefix)], prefixLower) {
			val := bytes.TrimSpace(trimmed[len(prefix):])
			// Strip trailing \r if present.
			if len(val) > 0 && val[len(val)-1] == '\r' {
				val = val[:len(val)-1]
			}
			return string(val)
		}
	}
	return ""
}

const (
	http2FrameTypeData         = 0x0
	http2FrameTypeHeaders      = 0x1
	http2FrameTypeContinuation = 0x9
	http2FrameHeaderLen        = 9 // 3-byte length + 1-byte type + 1-byte flags + 4-byte stream ID

	http2FlagEndStream  = 0x1
	http2FlagEndHeaders = 0x4
	http2FlagPadded     = 0x8
	http2FlagPriority   = 0x20

	// Bounds on what one connection can make the decoder hold: a header block
	// waiting for its CONTINUATION frames, one decoded string, and the dynamic
	// table a peer may ask for.
	http2MaxHeaderBlock = 64 << 10
	http2MaxString      = 64 << 10
	http2MaxTableSize   = 64 << 10

	// The dynamic table size both sides start with (RFC 7541), and the
	// overhead it counts for each entry.
	hpackTableSize     = 4096
	hpackEntryOverhead = 32
)

// HTTP2Request is one request read from an HTTP/2 connection.
type HTTP2Request struct {
	Method, Path, Query, Host string
}

// HTTP2Decoder reads the requests a client writes on one HTTP/2 connection
// (RFC 7540). It keeps the connection's HPACK state (RFC 7541), so it must be
// given the connection's writes in order.
//
// A write may be captured only in part. Whatever is lost that way may have
// added entries to the peer's dynamic table, so the decoder then forgets the
// entries it has: a header that refers to one of them reads as empty, never as
// another entry's value.
type HTTP2Decoder struct {
	hpack *hpack.Decoder
	block []byte // header block fragments still waiting for END_HEADERS
	// stream is the stream of the open header block, zero when none is open.
	stream uint32
}

// NewHTTP2Decoder returns a decoder for one connection.
func NewHTTP2Decoder() *HTTP2Decoder {
	d := &HTTP2Decoder{}
	d.forget()
	return d
}

// forget drops the open header block and replaces the dynamic table with one
// full of empty entries. New entries push these out from the old end, so the
// indices of everything added from now on match the peer's.
func (d *HTTP2Decoder) forget() {
	d.block, d.stream = nil, 0
	d.hpack = hpack.NewDecoder(hpackTableSize, nil)
	d.hpack.SetAllowedMaxDynamicTableSize(http2MaxTableSize)
	d.hpack.SetMaxStringLength(http2MaxString)
	// A literal with incremental indexing, empty name and empty value.
	empty := bytes.Repeat([]byte{0x40, 0, 0}, hpackTableSize/hpackEntryOverhead)
	// The block is well formed, so this cannot fail.
	_, _ = d.hpack.DecodeFull(empty)
}

// Requests returns the requests in data, the next bytes the client wrote. A
// header block that continues in later writes is returned by the call that
// completes it. Data starting with the connection preface begins a new
// connection.
func (d *HTTP2Decoder) Requests(data []byte) []HTTP2Request {
	if rest, ok := bytes.CutPrefix(data, http2Preface); ok {
		d.forget()
		data = rest
	}

	var requests []HTTP2Request
	for len(data) > 0 {
		if len(data) < http2FrameHeaderLen {
			d.forget() // cut off inside a frame header
			break
		}
		length := int(data[0])<<16 | int(data[1])<<8 | int(data[2])
		frameType, flags := data[3], data[4]
		stream := binary.BigEndian.Uint32(data[5:9])
		if length > len(data)-http2FrameHeaderLen {
			d.forget() // cut off inside a frame
			break
		}
		payload := data[http2FrameHeaderLen : http2FrameHeaderLen+length]
		data = data[http2FrameHeaderLen+length:]

		// Only CONTINUATION frames of the same stream may follow an open
		// header block, and none may come without one.
		switch {
		case d.stream != 0 && frameType == http2FrameTypeContinuation && stream == d.stream:
		case d.stream == 0 && frameType == http2FrameTypeHeaders && clientStream(stream):
			var ok bool
			if payload, ok = headerFragment(payload, flags); !ok {
				d.forget()
				return requests
			}
			d.stream = stream
		case d.stream == 0 && frameType != http2FrameTypeHeaders && frameType != http2FrameTypeContinuation:
			continue
		default:
			d.forget() // not a frame sequence a client sends
			return requests
		}

		if len(d.block)+len(payload) > http2MaxHeaderBlock {
			d.forget()
			return requests
		}
		d.block = append(d.block, payload...)
		if flags&http2FlagEndHeaders == 0 {
			continue
		}

		fields, err := d.hpack.DecodeFull(d.block)
		if err != nil {
			d.forget()
			continue
		}
		d.block, d.stream = nil, 0
		if r, ok := http2Request(fields); ok {
			requests = append(requests, r)
		}
	}
	return requests
}

// headerFragment strips the padding and priority fields from the payload of a
// HEADERS frame.
func headerFragment(payload []byte, flags byte) ([]byte, bool) {
	if flags&http2FlagPadded != 0 {
		if len(payload) == 0 || int(payload[0]) >= len(payload) {
			return nil, false
		}
		payload = payload[1 : len(payload)-int(payload[0])]
	}
	if flags&http2FlagPriority != 0 {
		if len(payload) < 5 {
			return nil, false
		}
		payload = payload[5:]
	}
	return payload, true
}

// http2Request reads the request in a decoded header block. A block without
// :method, such as trailers or a response, is not one.
func http2Request(fields []hpack.HeaderField) (HTTP2Request, bool) {
	var r HTTP2Request
	var host string
	for _, f := range fields {
		switch f.Name {
		case ":method":
			r.Method = f.Value
		case ":path":
			r.Path, r.Query, _ = strings.Cut(f.Value, "?")
		case ":authority":
			r.Host = f.Value
		case "host":
			host = f.Value
		}
	}
	if r.Host == "" {
		r.Host = host
	}
	// CONNECT alone has no :path (RFC 7540 §8.3).
	return r, r.Method != "" && (r.Path != "" || r.Method == "CONNECT")
}
