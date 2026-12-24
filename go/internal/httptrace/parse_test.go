package httptrace

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func TestParseHTTPRequest(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantMethod string
		wantPath   string
		wantQuery  string
		wantHost   string
		wantBody   string
		wantOK     bool
	}{
		{
			name:       "simple GET",
			input:      "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantMethod: "GET",
			wantPath:   "/",
			wantHost:   "example.com",
			wantOK:     true,
		},
		{
			name:       "POST with path",
			input:      "POST /v1/packages HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Type: application/json\r\n\r\n{\"name\":\"lodash\"}",
			wantMethod: "POST",
			wantPath:   "/v1/packages",
			wantHost:   "registry.npmjs.org",
			wantBody:   "{\"name\":\"lodash\"}",
			wantOK:     true,
		},
		{
			name:       "GET with query string",
			input:      "GET /search?q=react&version=18 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
			wantMethod: "GET",
			wantPath:   "/search",
			wantQuery:  "q=react&version=18",
			wantHost:   "api.example.com",
			wantOK:     true,
		},
		{
			name:       "DELETE request",
			input:      "DELETE /api/v2/resource/123 HTTP/1.1\r\nHost: api.service.io\r\n\r\n",
			wantMethod: "DELETE",
			wantPath:   "/api/v2/resource/123",
			wantHost:   "api.service.io",
			wantOK:     true,
		},
		{
			name:       "PATCH request",
			input:      "PATCH /users/42 HTTP/1.1\r\nHost: accounts.example.com\r\n\r\n",
			wantMethod: "PATCH",
			wantPath:   "/users/42",
			wantHost:   "accounts.example.com",
			wantOK:     true,
		},
		{
			name:       "npm registry install",
			input:      "GET /-/npm/v1/security/advisories/bulk HTTP/1.1\r\nHost: registry.npmjs.org\r\nAccept: application/json\r\n\r\n",
			wantMethod: "GET",
			wantPath:   "/-/npm/v1/security/advisories/bulk",
			wantHost:   "registry.npmjs.org",
			wantOK:     true,
		},
		{
			name:       "host header case insensitive",
			input:      "GET /path HTTP/1.1\r\nHOST: upper.example.com\r\n\r\n",
			wantMethod: "GET",
			wantPath:   "/path",
			wantHost:   "upper.example.com",
			wantOK:     true,
		},
		{
			name:   "not HTTP — TLS record",
			input:  "\x16\x03\x01\x00\xf1\x01\x00\x00\xed\x03\x03",
			wantOK: false,
		},
		{
			name:   "not HTTP — binary data",
			input:  "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
			wantOK: false,
		},
		{
			name:   "too short",
			input:  "GET /",
			wantOK: false,
		},
		{
			name:   "empty",
			input:  "",
			wantOK: false,
		},
		{
			name:       "HTTP/1.0",
			input:      "GET /index.html HTTP/1.0\r\nHost: oldsite.com\r\n\r\n",
			wantMethod: "GET",
			wantPath:   "/index.html",
			wantHost:   "oldsite.com",
			wantOK:     true,
		},
		{
			name:       "request without Host header",
			input:      "GET /path HTTP/1.1\r\nAccept: */*\r\n\r\n",
			wantMethod: "GET",
			wantPath:   "/path",
			wantHost:   "",
			wantOK:     true,
		},
		{
			name:       "OPTIONS CORS preflight",
			input:      "OPTIONS /api/data HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://app.example.com\r\n\r\n",
			wantMethod: "OPTIONS",
			wantPath:   "/api/data",
			wantHost:   "api.example.com",
			wantOK:     true,
		},
		{
			name:       "HEAD request",
			input:      "HEAD /healthz HTTP/1.1\r\nHost: service.internal\r\n\r\n",
			wantMethod: "HEAD",
			wantPath:   "/healthz",
			wantHost:   "service.internal",
			wantOK:     true,
		},
		{
			name:       "LF-only line endings (no CRLF)",
			input:      "GET /path HTTP/1.1\nHost: example.com\n\n",
			wantMethod: "GET",
			wantPath:   "/path",
			wantHost:   "example.com",
			wantOK:     true,
		},
		{
			name:       "PUT with deep path",
			input:      "PUT /v2/registry.npmjs.org/npm/-/npm-10.0.0.tgz HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n",
			wantMethod: "PUT",
			wantPath:   "/v2/registry.npmjs.org/npm/-/npm-10.0.0.tgz",
			wantHost:   "registry.npmjs.org",
			wantOK:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			method, path, query, host, body, ok := ParseHTTPRequest([]byte(tc.input))
			if ok != tc.wantOK {
				t.Errorf("ok = %v, want %v (method=%q path=%q host=%q)", ok, tc.wantOK, method, path, host)
				return
			}
			if !ok {
				return
			}
			if method != tc.wantMethod {
				t.Errorf("method = %q, want %q", method, tc.wantMethod)
			}
			if path != tc.wantPath {
				t.Errorf("path = %q, want %q", path, tc.wantPath)
			}
			if query != tc.wantQuery {
				t.Errorf("query = %q, want %q", query, tc.wantQuery)
			}
			if host != tc.wantHost {
				t.Errorf("host = %q, want %q", host, tc.wantHost)
			}
			if body != tc.wantBody {
				t.Errorf("body = %q, want %q", body, tc.wantBody)
			}
		})
	}
}

func TestExtractHeader(t *testing.T) {
	tests := []struct {
		name       string
		data       string
		headerName string
		want       string
	}{
		{
			name:       "content-type",
			data:       "Content-Type: application/json\r\nAccept: */*\r\n",
			headerName: "Content-Type",
			want:       "application/json",
		},
		{
			name:       "host with port",
			data:       "Host: api.example.com:8443\r\nAuthorization: Bearer tok\r\n",
			headerName: "Host",
			want:       "api.example.com:8443",
		},
		{
			name:       "header not present",
			data:       "Content-Length: 42\r\n",
			headerName: "Host",
			want:       "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := extractHeader([]byte(tc.data), tc.headerName)
			if got != tc.want {
				t.Errorf("extractHeader(%q) = %q, want %q", tc.headerName, got, tc.want)
			}
		})
	}
}

func TestSource_String(t *testing.T) {
	cases := []struct {
		s    Source
		want string
	}{
		{SourceSSLWrite, "ssl_write_uprobe"},
		{SourceGoTLS, "go_tls_uprobe"},
		{SourceGnuTLSSend, "gnutls_uprobe"},
		{Source(99), "unknown"},
	}
	for _, c := range cases {
		if got := c.s.String(); got != c.want {
			t.Errorf("Source(%d).String() = %q, want %q", c.s, got, c.want)
		}
	}
}

// buildH2Frame constructs a minimal HTTP/2 frame (RFC 7540 §4.1).
func buildH2Frame(frameType byte, flags byte, streamID uint32, payload []byte) []byte {
	var buf bytes.Buffer
	length := len(payload)
	buf.WriteByte(byte(length >> 16))
	buf.WriteByte(byte(length >> 8))
	buf.WriteByte(byte(length))
	buf.WriteByte(frameType)
	buf.WriteByte(flags)
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], streamID&0x7fffffff)
	buf.Write(sid[:])
	buf.Write(payload)
	return buf.Bytes()
}

// encodeH2Headers builds an HPACK block for the given pseudo-headers using
// the static table only (indexed representations, no dynamic table additions).
func encodeH2Headers(method, path, authority, scheme string) []byte {
	var enc hpack.Encoder
	var buf bytes.Buffer
	enc = *hpack.NewEncoder(&buf)
	enc.WriteField(hpack.HeaderField{Name: ":method", Value: method})
	enc.WriteField(hpack.HeaderField{Name: ":path", Value: path})
	if authority != "" {
		enc.WriteField(hpack.HeaderField{Name: ":authority", Value: authority})
	}
	if scheme != "" {
		enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: scheme})
	}
	return buf.Bytes()
}

func TestIsHTTP2(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{
			name: "connection preface",
			data: []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
			want: true,
		},
		{
			name: "SETTINGS frame (type=4)",
			data: buildH2Frame(0x4, 0x0, 0, []byte{}),
			want: true,
		},
		{
			name: "HEADERS frame (type=1)",
			data: buildH2Frame(0x1, 0x4, 1, []byte{0x82, 0x84}), // :method GET, :path /
			want: true,
		},
		{
			name: "DATA frame before the next request",
			data: append(buildH2Frame(0x0, 0x1, 1, []byte("body")), buildH2Frame(0x1, 0x5, 3, []byte{0x82, 0x84})...),
			want: true,
		},
		{
			name: "zero bytes",
			data: make([]byte, 16),
			want: false,
		},
		{
			name: "HTTP/1.x request",
			data: []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			want: false,
		},
		{
			name: "TLS record",
			data: []byte("\x16\x03\x01\x00\xf1\x01\x00\x00\xed"),
			want: false,
		},
		{
			name: "empty",
			data: []byte{},
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsHTTP2(tc.data); got != tc.want {
				t.Errorf("IsHTTP2() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHTTP2DecoderFrames(t *testing.T) {
	tests := []struct {
		name       string
		buildData  func() []byte
		wantMethod string
		wantPath   string
		wantHost   string
		wantOK     bool
	}{
		{
			name: "simple GET via static table",
			buildData: func() []byte {
				// Static table: :method GET = index 2, :path / = index 4
				block := []byte{0x82, 0x84} // indexed header field repr
				return buildH2Frame(http2FrameTypeHeaders, 0x5 /*END_STREAM|END_HEADERS*/, 1, block)
			},
			wantMethod: "GET",
			wantPath:   "/",
			wantHost:   "",
			wantOK:     true,
		},
		{
			name: "GET with authority via literal headers",
			buildData: func() []byte {
				block := encodeH2Headers("GET", "/api/v1/packages", "registry.npmjs.org", "https")
				return buildH2Frame(http2FrameTypeHeaders, 0x5, 1, block)
			},
			wantMethod: "GET",
			wantPath:   "/api/v1/packages",
			wantHost:   "registry.npmjs.org",
			wantOK:     true,
		},
		{
			name: "POST request",
			buildData: func() []byte {
				block := encodeH2Headers("POST", "/v1/login", "auth.example.com", "https")
				return buildH2Frame(http2FrameTypeHeaders, 0x4 /*END_HEADERS*/, 3, block)
			},
			wantMethod: "POST",
			wantPath:   "/v1/login",
			wantHost:   "auth.example.com",
			wantOK:     true,
		},
		{
			name: "connection preface followed by SETTINGS then HEADERS",
			buildData: func() []byte {
				var buf bytes.Buffer
				buf.Write(http2Preface)
				buf.Write(buildH2Frame(0x4, 0x0, 0, []byte{})) // SETTINGS
				block := encodeH2Headers("GET", "/search", "api.example.com", "https")
				buf.Write(buildH2Frame(http2FrameTypeHeaders, 0x5, 1, block))
				return buf.Bytes()
			},
			wantMethod: "GET",
			wantPath:   "/search",
			wantHost:   "api.example.com",
			wantOK:     true,
		},
		{
			name: "HEADERS with PRIORITY flag",
			buildData: func() []byte {
				block := encodeH2Headers("GET", "/priority", "example.com", "https")
				// Prepend 5-byte priority: exclusive+dep(4) + weight(1)
				priority := []byte{0x00, 0x00, 0x00, 0x01, 0x0f}
				payload := append(priority, block...)
				return buildH2Frame(http2FrameTypeHeaders, 0x24 /*END_HEADERS|PRIORITY*/, 1, payload)
			},
			wantMethod: "GET",
			wantPath:   "/priority",
			wantHost:   "example.com",
			wantOK:     true,
		},
		{
			name: "HEADERS with PADDED flag",
			buildData: func() []byte {
				block := encodeH2Headers("GET", "/padded", "padded.example.com", "https")
				padLen := byte(4)
				payload := append([]byte{padLen}, block...)
				payload = append(payload, make([]byte, int(padLen))...)
				return buildH2Frame(http2FrameTypeHeaders, 0x0c /*END_HEADERS|PADDED*/, 1, payload)
			},
			wantMethod: "GET",
			wantPath:   "/padded",
			wantHost:   "padded.example.com",
			wantOK:     true,
		},
		{
			name: "only DATA frames — no HEADERS",
			buildData: func() []byte {
				return buildH2Frame(0x0 /*DATA*/, 0x1, 1, []byte("hello world"))
			},
			wantOK: false,
		},
		{
			name: "empty buffer",
			buildData: func() []byte {
				return []byte{}
			},
			wantOK: false,
		},
		{
			name: "truncated frame header",
			buildData: func() []byte {
				return []byte{0x00, 0x00} // only 2 bytes — need at least 9
			},
			wantOK: false,
		},
		{
			name: "two requests in one buffer",
			buildData: func() []byte {
				var buf bytes.Buffer
				block1 := encodeH2Headers("GET", "/first", "example.com", "https")
				buf.Write(buildH2Frame(http2FrameTypeHeaders, 0x5, 1, block1))
				block2 := encodeH2Headers("GET", "/second", "example.com", "https")
				buf.Write(buildH2Frame(http2FrameTypeHeaders, 0x5, 3, block2))
				return buf.Bytes()
			},
			wantMethod: "GET",
			wantPath:   "/first",
			wantHost:   "example.com",
			wantOK:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NewHTTP2Decoder().Requests(tc.buildData())
			if !tc.wantOK {
				if len(got) != 0 {
					t.Errorf("unexpected requests %+v", got)
				}
				return
			}
			want := HTTP2Request{Method: tc.wantMethod, Path: tc.wantPath, Host: tc.wantHost}
			if len(got) == 0 || got[0] != want {
				t.Errorf("got %+v, want first %+v", got, want)
			}
		})
	}
}

// h2Client encodes header blocks the way a client does, with one dynamic table
// for the connection.
type h2Client struct {
	buf bytes.Buffer
	enc *hpack.Encoder
}

func newH2Client() *h2Client {
	c := &h2Client{}
	c.enc = hpack.NewEncoder(&c.buf)
	return c
}

// block encodes name, value pairs.
func (c *h2Client) block(pairs ...string) []byte {
	c.buf.Reset()
	for i := 0; i < len(pairs); i += 2 {
		c.enc.WriteField(hpack.HeaderField{Name: pairs[i], Value: pairs[i+1]})
	}
	return append([]byte(nil), c.buf.Bytes()...)
}

func (c *h2Client) get(path string) []byte {
	return c.block(":method", "GET", ":authority", "example.com", ":path", path)
}

func headersFrame(stream uint32, block []byte) []byte {
	return buildH2Frame(http2FrameTypeHeaders, 0x4, stream, block)
}

func checkRequests(t *testing.T, step string, got []HTTP2Request, want ...HTTP2Request) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %+v, want %+v", step, got, want)
	}
}

func getRequest(path, host string) HTTP2Request {
	return HTTP2Request{Method: "GET", Path: path, Host: host}
}

func TestHTTP2DecoderSeveralRequests(t *testing.T) {
	c, d := newH2Client(), NewHTTP2Decoder()
	data := slices.Concat(http2Preface,
		headersFrame(1, c.get("/a?x=1")),
		buildH2Frame(http2FrameTypeData, 0, 1, []byte("body")),
		headersFrame(1, c.block("grpc-status", "0", "x-trailer", "yes")), // trailers
		headersFrame(3, c.get("/b")),
	)
	checkRequests(t, "first write", d.Requests(data),
		HTTP2Request{Method: "GET", Path: "/a", Query: "x=1", Host: "example.com"},
		getRequest("/b", "example.com"))
	// Refers to entries added by the first write, the trailers' among them.
	checkRequests(t, "second write",
		d.Requests(headersFrame(5, c.block(":method", "GET", ":authority", "example.com", ":path", "/b", "x-trailer", "yes"))),
		getRequest("/b", "example.com"))
	checkRequests(t, "CONNECT",
		d.Requests(headersFrame(7, c.block(":method", "CONNECT", ":authority", "proxy:443"))),
		HTTP2Request{Method: "CONNECT", Host: "proxy:443"})
}

func TestHTTP2DecoderContinuation(t *testing.T) {
	c, d := newH2Client(), NewHTTP2Decoder()
	block := c.get("/long")
	first := buildH2Frame(http2FrameTypeHeaders, 0, 1, block[:3])
	second := buildH2Frame(http2FrameTypeContinuation, 0, 1, block[3:5])
	third := buildH2Frame(http2FrameTypeContinuation, 0x4, 1, block[5:])
	checkRequests(t, "HEADERS", d.Requests(first))
	checkRequests(t, "CONTINUATION", d.Requests(second))
	checkRequests(t, "END_HEADERS", d.Requests(third), getRequest("/long", "example.com"))
}

// TestHTTP2DecoderLostData loses the block that added "/lost" to the client's
// table. Later references must never resolve to another entry.
func TestHTTP2DecoderLostData(t *testing.T) {
	for name, lose := range map[string]func(frame []byte) []byte{
		"cut inside the frame":        func(f []byte) []byte { return f[:len(f)-2] },
		"cut inside the frame header": func(f []byte) []byte { return f[:5] },
		"cut after a whole DATA frame": func([]byte) []byte {
			return buildH2Frame(http2FrameTypeData, 0, 1, make([]byte, 100))[:50]
		},
	} {
		c, d := newH2Client(), NewHTTP2Decoder()
		checkRequests(t, name, d.Requests(headersFrame(1, c.get("/old"))), getRequest("/old", "example.com"))
		checkRequests(t, name, d.Requests(lose(headersFrame(3, c.get("/lost")))))
		// The host and "/lost" are references to entries that are gone.
		checkRequests(t, name, d.Requests(headersFrame(5, c.get("/lost"))))
		checkRequests(t, name, d.Requests(headersFrame(7, c.get("/new"))), getRequest("/new", ""))
		checkRequests(t, name, d.Requests(headersFrame(9, c.get("/new"))), getRequest("/new", ""))
		// The preface starts a connection with a table of its own.
		fresh := newH2Client()
		checkRequests(t, name, d.Requests(slices.Concat(http2Preface, headersFrame(1, fresh.get("/again")))),
			getRequest("/again", "example.com"))
		checkRequests(t, name, d.Requests(headersFrame(3, fresh.get("/again"))), getRequest("/again", "example.com"))
	}
}

func TestHTTP2DecoderRejects(t *testing.T) {
	c := newH2Client()
	block := c.get("/x")
	huge := make([]byte, 16<<10)
	oversized := buildH2Frame(http2FrameTypeHeaders, 0, 1, huge)
	for i := 0; i < 8; i++ {
		oversized = append(oversized, buildH2Frame(http2FrameTypeContinuation, 0, 1, huge)...)
	}
	for name, data := range map[string][]byte{
		"even stream":                 headersFrame(2, block),
		"stream zero":                 headersFrame(0, block),
		"lone CONTINUATION":           buildH2Frame(http2FrameTypeContinuation, 0x4, 1, block),
		"padding longer than payload": buildH2Frame(http2FrameTypeHeaders, 0xc, 1, []byte{200, 0x82}),
		"frame inside a header block": slices.Concat(buildH2Frame(http2FrameTypeHeaders, 0, 1, block), buildH2Frame(http2FrameTypeData, 0, 1, nil)),
		"oversized header block":      oversized,
		"bad HPACK":                   headersFrame(1, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}),
	} {
		d := NewHTTP2Decoder()
		checkRequests(t, name, d.Requests(data))
		if len(d.block) > http2MaxHeaderBlock {
			t.Errorf("%s: %d bytes held", name, len(d.block))
		}
		checkRequests(t, name+", next write", d.Requests(headersFrame(1, []byte{0x82, 0x84})), getRequest("/", ""))
	}
}

func FuzzHTTP2Decoder(f *testing.F) {
	c := newH2Client()
	f.Add(slices.Concat(http2Preface, headersFrame(1, c.get("/a"))), headersFrame(3, c.get("/a")))
	f.Add(buildH2Frame(http2FrameTypeHeaders, 0x2c, 1, []byte{2, 0, 0, 0, 0, 9, 0x82, 0x84, 0, 0}), []byte{0, 0})
	f.Fuzz(func(t *testing.T, first, second []byte) {
		d := NewHTTP2Decoder()
		IsHTTP2(first)
		d.Requests(first)
		d.Requests(second)
		if len(d.block) > http2MaxHeaderBlock {
			t.Fatalf("%d bytes held", len(d.block))
		}
	})
}
