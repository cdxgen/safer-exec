package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/tlsobserve"
)

// The matcher must be exact-or-dot-suffix: a bare suffix check would let
// "evil-nuget.org.attacker.com" match "nuget.org" — the published bypass
// class against endsWith()-style allowlists.
func TestEgressProxyHostMatching(t *testing.T) {
	cfg := config.ExecConfig{
		AllowHosts: []string{"registry.npmjs.org", "*.golang.org"},
		AllowIPs:   []string{"10.1.2.3"},
		AllowPorts: []int{443, 8080},
	}
	p, err := startEgressProxy(cfg)
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()

	cases := []struct {
		host    string
		port    int
		allowed bool
	}{
		{"registry.npmjs.org", 443, true},
		{"REGISTRY.NPMJS.org", 443, true},               // case-insensitive
		{"registry.npmjs.org.", 443, true},              // trailing FQDN dot
		{"proxy.golang.org", 443, true},                 // wildcard subdomain
		{"deep.sub.golang.org", 443, true},              // multi-label under wildcard
		{"registry.npmjs.org.attacker.com", 443, false}, // suffix attack
		{"evilregistry.npmjs.org", 443, false},          // prefix attack
		{"nuget.org", 443, false},                       // not in list
		{"registry.npmjs.org", 8080, true},              // allowed port
		{"registry.npmjs.org", 22, false},               // blocked port
		{"10.1.2.3", 443, true},                         // allowed IP literal
		{"10.1.2.4", 443, false},                        // other IP literal
	}
	for _, tc := range cases {
		if got := p.targetAllowed(tc.host, tc.port); got != tc.allowed {
			t.Errorf("targetAllowed(%q, %d) = %v, want %v", tc.host, tc.port, got, tc.allowed)
		}
	}
}

// Port gate default: with no explicit AllowPorts only the standard web ports
// pass even when the host matches.
func TestEgressProxyDefaultPorts(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"example.org"}})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()
	if !p.targetAllowed("example.org", 80) || !p.targetAllowed("example.org", 443) {
		t.Errorf("default port gate must allow 80/443")
	}
	if p.targetAllowed("example.org", 8080) {
		t.Errorf("default port gate must deny non-web ports")
	}
}

// Fail closed: no hosts and no IPs means every target is denied.
func TestEgressProxyFailsClosed(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()
	if p.targetAllowed("anything.example", 443) {
		t.Errorf("empty allowlist must deny every host")
	}
	if p.targetAllowed("127.0.0.1", 80) {
		t.Errorf("empty allowlist must deny IP literals")
	}
}

func TestEgressProxyEnvVars(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"x"}})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()
	env := p.envVars()
	want := fmt.Sprintf("http://127.0.0.1:%d", p.port)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if env[k] != want {
			t.Errorf("%s = %q, want %q", k, env[k], want)
		}
	}
	if !strings.Contains(env["NO_PROXY"], "127.0.0.1") {
		t.Errorf("NO_PROXY must cover loopback: %q", env["NO_PROXY"])
	}
}

// Live CONNECT round trip: an allowed host tunnels to a local test server
// (simulated by mapping the test server's port into AllowPorts and its
// 127.0.0.1 address into AllowIPs), and a denied host gets 403 plus a
// recorded violation.
func TestEgressProxyConnectRoundTrip(t *testing.T) {
	server := httptest.NewServer(nil)
	defer server.Close()
	_, serverPort, _ := net.SplitHostPort(server.Listener.Addr().String())
	port := 0
	fmt.Sscanf(serverPort, "%d", &port)

	cfg := config.ExecConfig{
		AllowIPs:   []string{"127.0.0.1"},
		AllowPorts: []int{port},
	}
	p, err := startEgressProxy(cfg)
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()

	// Allowed: CONNECT to 127.0.0.1:<test server port> and speak raw HTTP.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", port, port)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if !strings.Contains(line, "200") {
		t.Fatalf("expected 200 Connection Established, got %q", line)
	}

	// Denied: CONNECT to a non-allowed host.
	conn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn2, "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
	resp, err := bufio.NewReader(conn2).ReadString('\n')
	if err != nil {
		t.Fatalf("read denial: %v", err)
	}
	if !strings.Contains(resp, "403") {
		t.Fatalf("expected 403 for denied host, got %q", resp)
	}

	var violations, connects []config.AuditEntry
	for _, e := range p.violationsSnapshot() {
		switch e.Type {
		case "proxy-violation":
			violations = append(violations, e)
		case "proxy-connect":
			connects = append(connects, e)
		}
	}
	if len(violations) != 1 {
		t.Fatalf("expected one proxy-violation entry, got %v", violations)
	}
	if !strings.Contains(violations[0].Target, "evil.example.com") {
		t.Fatalf("violation target must name the denied host: %+v", violations[0])
	}
	want := fmt.Sprintf("127.0.0.1:%d", port)
	if len(connects) != 1 || connects[0].Target != want || connects[0].Detail != "connect" {
		t.Fatalf("expected one proxy-connect entry for %s, got %v", want, connects)
	}
}

// Allowed targets are recorded once per host:port, without the request path
// or query, and a denied absolute-form request is logged without its query.
func TestEgressProxyRecordsConnectsAndRedactsQueries(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"registry.example.org"}})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()
	p.recordConnect("registry.example.org:443", "connect")
	p.recordConnect("registry.example.org:443", "connect")
	p.recordConnect("registry.example.org:80", "http")
	if got := redactRequestTarget("http://evil.example.com/p?token=secret#f"); got != "http://evil.example.com/p" {
		t.Fatalf("query not redacted: %q", got)
	}
	entries := p.violationsSnapshot()
	if len(entries) != 2 {
		t.Fatalf("expected two deduplicated proxy-connect entries, got %v", entries)
	}
	for _, e := range entries {
		if e.Type != "proxy-connect" || strings.ContainsAny(e.Target, "/?") {
			t.Fatalf("unexpected entry %+v", e)
		}
	}
}

// A proxied plain-HTTP request must reach the origin complete. The request
// line is rewritten to origin-form, but the headers the client coalesced into
// the same segment are already inside the proxy's bufio buffer; forwarding
// them is what makes the request well-formed. Regression test: tunneling from
// the raw connection instead dropped every header, so the origin blocked
// forever waiting for a request terminator and the client saw a hang.
func TestEgressProxyAbsoluteFormForwardsHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s ua=%s", r.Host, r.Header.Get("User-Agent"))
	}))
	defer srv.Close()

	hostPort := strings.TrimPrefix(srv.URL, "http://")
	_, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatalf("split test server address: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	p, err := startEgressProxy(config.ExecConfig{
		AllowIPs:   []string{"127.0.0.1"},
		AllowPorts: []int{port},
	})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// One write, as a real client does: request line and headers together.
	fmt.Fprintf(conn, "GET http://%s/probe HTTP/1.1\r\nHost: %s\r\nUser-Agent: probe-agent\r\nConnection: close\r\n\r\n",
		hostPort, hostPort)

	body, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read proxied response: %v", err)
	}
	resp := string(body)
	if !strings.Contains(resp, "200 OK") {
		t.Fatalf("expected a 200 from the origin through the proxy, got %q", resp)
	}
	if !strings.Contains(resp, "ua=probe-agent") {
		t.Fatalf("client headers were not forwarded to the origin: %q", resp)
	}
	if !strings.Contains(resp, "host="+hostPort) {
		t.Fatalf("Host header was not preserved: %q", resp)
	}
}

// A client may pipeline its first tunnel payload (typically the TLS
// ClientHello) in the same segment as the CONNECT request. Those bytes land in
// the proxy's read buffer during request parsing, and must still reach the
// upstream. Regression test: they were previously dropped, which stalled the
// TLS handshake and looked like an intermittent network hang.
func TestEgressProxyConnectForwardsPipelinedPayload(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upstream.Close()

	echoed := make(chan string, 1)
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			echoed <- ""
			return
		}
		echoed <- string(buf[:n])
		_, _ = c.Write([]byte("ack"))
	}()

	port := upstream.Addr().(*net.TCPAddr).Port
	p, err := startEgressProxy(config.ExecConfig{
		AllowIPs:   []string{"127.0.0.1"},
		AllowPorts: []int{port},
	})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.port), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// CONNECT and first payload coalesced into a single write.
	fmt.Fprintf(conn, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\nEARLY-PAYLOAD", port, port)

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if !strings.Contains(line, "200") {
		t.Fatalf("expected 200 Connection Established, got %q", line)
	}

	select {
	case got := <-echoed:
		if got != "EARLY-PAYLOAD" {
			t.Fatalf("pipelined payload lost or corrupted: upstream received %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the pipelined payload (dropped read buffer)")
	}
}

// A learning run may reach any public host, but never the engine's own host:
// loopback services and link-local metadata endpoints are refused at dial
// time (403 plus a proxy-violation entry) and are not learned.
func TestLearningProxyRefusesHostLocalTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "local service")
	}))
	defer srv.Close()
	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	p, err := startLearningEgressProxy(config.ExecConfig{})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()

	for _, req := range []string{
		"CONNECT 127.0.0.1:" + portStr + " HTTP/1.1\r\nHost: 127.0.0.1:" + portStr + "\r\n\r\n",
		"GET http://localhost:" + portStr + "/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
	} {
		status := proxyStatusLine(t, p.port, req)
		if !strings.Contains(status, " 403 ") {
			t.Errorf("%q: status %q, want 403", strings.SplitN(req, "\r\n", 2)[0], status)
		}
	}
	if got := p.connectedTargets(); len(got) != 0 {
		t.Errorf("host-local targets were learned: %v", got)
	}
	var refused int
	for _, v := range p.violationsSnapshot() {
		if v.Type == "proxy-violation" && strings.Contains(v.Detail, "host-local") {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("recorded %d host-local refusals, want 2", refused)
	}

	for ip, local := range map[string]bool{
		"127.0.0.1": true, "::1": true, "169.254.169.254": true, "fe80::1": true,
		"0.0.0.0": true, "224.0.0.251": true, "ff02::1": true,
		"10.0.0.1": false, "192.168.1.10": false, "93.184.216.34": false, "2606:4700::1111": false,
	} {
		if got := hostLocalIP(net.ParseIP(ip)); got != local {
			t.Errorf("hostLocalIP(%s) = %v, want %v", ip, got, local)
		}
	}
}

func TestNormalizeProxyHostAndRedaction(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":   "example.com",
		"[::1]":          "::1",
		"2001:DB8:0::1":  "2001:db8::1",
		" registry.org ": "registry.org",
	} {
		if got := normalizeProxyHost(in); got != want {
			t.Errorf("normalizeProxyHost(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"http://user:secret@evil.example/path?token=1": "http://evil.example/path",
		"https://tok@host.example:8443/a#frag":         "https://host.example:8443/a",
		"http://plain.example":                         "http://plain.example",
		"http://a@b@c.example/x":                       "http://c.example/x",
	} {
		if got := redactRequestTarget(in); got != want {
			t.Errorf("redactRequestTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// Absolute-form requests may carry userinfo or a bracketed IPv6 literal with
// no port. The destination is the bare host, and credentials never reach the
// audit log.
func TestEgressProxyAbsoluteFormHostParsing(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{
		AllowIPs:   []string{"::1"},
		AllowPorts: []int{80},
	})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()

	// Allowed: nothing may listen on [::1]:80, so a 502 (or a real answer)
	// proves the target parsed as ::1 port 80; a 403 would mean it did not.
	status := proxyStatusLine(t, p.port, "GET http://[::1]/probe HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n")
	if strings.Contains(status, " 403 ") {
		t.Errorf("bracketed IPv6 target without a port was denied: %q", status)
	}

	status = proxyStatusLine(t, p.port, "GET http://user:hunter2@denied.example/x?k=v HTTP/1.1\r\nHost: denied.example\r\nConnection: close\r\n\r\n")
	if !strings.Contains(status, " 403 ") {
		t.Errorf("denied host: status %q, want 403", status)
	}
	for _, v := range p.violationsSnapshot() {
		if strings.Contains(v.Target, "hunter2") || strings.Contains(v.Target, "user:") {
			t.Errorf("credentials leaked into the audit entry: %+v", v)
		}
	}
}

// proxyStatusLine sends one raw request through the proxy and returns the
// response status line.
func proxyStatusLine(t *testing.T, proxyPort int, request string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write request: %v", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

// With traceCrypto the proxy reads the cleartext handshake of each tunnel
// (version, suite, key-exchange group, and up to TLS 1.2 the server key)
// while forwarding every byte unchanged.
func TestEgressProxyRecordsTLSParameters(t *testing.T) {
	body := strings.Repeat("x", 4<<20)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) })
	tls13 := httptest.NewTLSServer(handler)
	defer tls13.Close()
	tls12 := httptest.NewUnstartedServer(handler)
	tls12.TLS = &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	tls12.StartTLS()
	defer tls12.Close()

	var ports []int
	for _, s := range []*httptest.Server{tls13, tls12} {
		ports = append(ports, s.Listener.Addr().(*net.TCPAddr).Port)
	}
	p, err := startEgressProxy(config.ExecConfig{AllowIPs: []string{"127.0.0.1"}, AllowPorts: ports, TraceCrypto: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p.port))
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "observe.test",
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		},
	}}
	for _, s := range []*httptest.Server{tls13, tls12} {
		resp, err := client.Get(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || len(got) != len(body) {
			t.Fatalf("body through the observed tunnel: %d bytes, %v", len(got), err)
		}
	}

	byHost := map[string]config.CipherInfo{}
	for _, c := range p.cipherSnapshot() {
		byHost[c.Host] = c
	}
	c13 := byHost[fmt.Sprintf("127.0.0.1:%d", ports[0])]
	if c13.Protocol != "TLSv1.3" || c13.Group != "X25519MLKEM768" || !c13.PostQuantum || c13.KeyExchange != "ECDHE+ML-KEM" ||
		c13.ServerName != "observe.test" || c13.Source != "proxy" || c13.IANAName == "" || c13.ServerKey != "" {
		t.Errorf("TLS 1.3 tunnel = %+v", c13)
	}
	c12 := byHost[fmt.Sprintf("127.0.0.1:%d", ports[1])]
	if c12.Protocol != "TLSv1.2" || c12.KeyExchange != "ECDHE" || c12.Group == "" || c12.ServerKey == "" || c12.CertSignature == "" ||
		c12.Encryption != "AES" || c12.Mode != "GCM" {
		t.Errorf("TLS 1.2 tunnel = %+v", c12)
	}
}

// proxyChainPKI builds a three-level PKI and returns the server certificate
// (leaf first) plus the parsed leaf, intermediate and root.
func proxyChainPKI(t *testing.T) (tls.Certificate, *x509.Certificate, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	rootKey, interKey, leafKey := testKey(t), testKey(t), testKey(t)
	root := testCert(t, "proxy-test-root-ca", true, rootKey, nil, nil)
	inter := testCert(t, "proxy-test-intermediate", true, interKey, root, rootKey)
	leaf := testCert(t, "proxy-test-leaf", false, leafKey, inter, interKey)
	server := tls.Certificate{
		Certificate: [][]byte{leaf.Raw, inter.Raw, root.Raw},
		PrivateKey:  leafKey,
	}
	return server, leaf, inter, root
}

// A TLS 1.2 tunnel through the proxy records the whole chain the server
// presented, leaf first, with the SPKI hashes a distrust list keys on.
func TestEgressProxyRecordsCertificateChain(t *testing.T) {
	serverCert, leaf, inter, root := proxyChainPKI(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	p, err := startEgressProxy(config.ExecConfig{
		AllowIPs:    []string{"127.0.0.1"},
		AllowPorts:  []int{port},
		TraceCrypto: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p.port))
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "observe.test"},
	}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()

	var entry *config.CipherInfo
	for _, c := range p.cipherSnapshot() {
		if c.Host == fmt.Sprintf("127.0.0.1:%d", port) {
			e := c
			entry = &e
		}
	}
	if entry == nil {
		t.Fatal("no cipher entry for the tunnel")
	}
	if entry.ServerKey != "ECDSA-P-256" || entry.CertSignature != "ECDSA-SHA256" {
		t.Errorf("leaf fields: %+v", entry)
	}
	want := []*x509.Certificate{leaf, inter, root}
	if len(entry.Chain) != len(want) {
		t.Fatalf("chain = %+v", entry.Chain)
	}
	for i, cert := range want {
		got := entry.Chain[i]
		certSum := sha256.Sum256(cert.Raw)
		spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		if got.CertSha256 != hex.EncodeToString(certSum[:]) || got.SpkiSha256 != hex.EncodeToString(spkiSum[:]) ||
			got.Name != cert.Subject.CommonName || got.Subject != cert.Subject.String() || got.Issuer != cert.Issuer.String() {
			t.Errorf("chain[%d] = %+v (cert %s)", i, got, cert.Subject.CommonName)
		}
		if got.IsCA != cert.IsCA || got.KeyName != "ECDSA-P256" || got.KeyBits != 256 {
			t.Errorf("chain[%d] flags = %+v", i, got)
		}
	}
	if !entry.Chain[2].SelfSigned || entry.Chain[1].SelfSigned || entry.Chain[0].SelfSigned {
		t.Errorf("self-signed flags: %+v", entry.Chain)
	}
}

// The recorded chain is part of the dedup key: the same target presenting a
// different chain under otherwise equal parameters is a new entry, and the
// same chain is recorded once.
func TestEgressProxyChainDistinguishesEqualHandshakes(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	base := tlsobserve.Handshake{Version: 0x0303, CipherSuite: 0xC02F, ServerKey: "ECDSA-P-256"}
	withA, withB := base, base
	withA.Chain = []tlsobserve.ChainCert{{Name: "leaf-a", CertSha256: "aa11", SpkiSha256: "0101"}}
	withB.Chain = []tlsobserve.ChainCert{{Name: "leaf-b", CertSha256: "bb22", SpkiSha256: "0202"}}
	p.recordTLS("same.host:443", withA)
	p.recordTLS("same.host:443", withB)
	p.recordTLS("same.host:443", withA)
	got := p.cipherSnapshot()
	if len(got) != 2 {
		t.Fatalf("recorded %d entries, want 2 (equal parameters, different chains): %+v", len(got), got)
	}
	if got[0].Chain[0].Name == got[1].Chain[0].Name {
		t.Fatalf("entries were not distinguished by chain: %+v", got)
	}
}

// The recorded offer is part of the dedup key: two connections to one target
// that negotiated the same suite but offered different groups stay separate
// entries, and the offer, the retry facts and the outcome reach the record as
// IANA names.
func TestEgressProxyRecordsOfferedGroups(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pq := tlsobserve.Handshake{
		Version:          0x0304,
		CipherSuite:      0x1301,
		Group:            0x11EC,
		OfferedGroups:    []uint16{0x11EC, 0x001D},
		KeyShareGroups:   []uint16{0x11EC, 0x001D},
		ClientHelloBytes: 1800,
	}
	classical := tlsobserve.Handshake{
		Version:          0x0304,
		CipherSuite:      0x1301,
		Group:            0x001D,
		OfferedGroups:    []uint16{0x001D, 0x0017},
		KeyShareGroups:   []uint16{0x001D},
		ClientHelloBytes: 320,
	}
	retried := classical
	retried.HelloRetry = true
	retried.RetryKeyShareGroups = []uint16{0x0018}
	p.recordTLS("offer.host:443", pq)
	p.recordTLS("offer.host:443", classical)
	p.recordTLS("offer.host:443", retried)
	p.recordTLS("offer.host:443", pq) // identical offer: deduplicated
	got := p.cipherSnapshot()
	if len(got) != 3 {
		t.Fatalf("recorded %d entries, want 3 (equal offers deduplicated): %+v", len(got), got)
	}
	byOutcome := map[string]config.CipherInfo{}
	for _, c := range got {
		byOutcome[c.PQOutcome] = c
	}
	negotiated := byOutcome["negotiated"]
	if !slices.Equal(negotiated.OfferedGroups, []string{"X25519MLKEM768", "x25519"}) ||
		!slices.Equal(negotiated.KeyShareGroups, []string{"X25519MLKEM768", "x25519"}) ||
		negotiated.ClientHelloBytes != 1800 || negotiated.HelloRetry || negotiated.Group != "X25519MLKEM768" {
		t.Errorf("negotiated entry = %+v", negotiated)
	}
	declined := byOutcome["not-offered"]
	if !slices.Equal(declined.OfferedGroups, []string{"x25519", "secp256r1"}) ||
		declined.ClientHelloBytes != 320 || declined.Group != "x25519" {
		t.Errorf("not-offered entry = %+v", declined)
	}
	var retriedEntry bool
	for _, c := range got {
		if c.HelloRetry {
			retriedEntry = true
			if !slices.Equal(c.RetryKeyShareGroups, []string{"secp384r1"}) {
				t.Errorf("retry key share groups = %+v", c.RetryKeyShareGroups)
			}
		}
	}
	if !retriedEntry {
		t.Errorf("the retried handshake lost its HelloRetry flag: %+v", got)
	}
	if slices.ContainsFunc(got, func(c config.CipherInfo) bool { return c.PQOutcome == "" }) {
		t.Errorf("an entry says nothing about its outcome: %+v", got)
	}
}

// IP-literal targets must match IP-literal allowlist entries however the
// entry was written: in AllowIPs, in AllowHosts (Node's DNS step resolves
// nothing for a literal, so the literal only ever reaches the engine as a
// host entry), as a bracketed IPv6 literal, in an AllowURLRules host, or as a
// CIDR. A literal that no entry covers stays denied.
func TestEgressProxyIPLiteralAllowlist(t *testing.T) {
	cases := []struct {
		name   string
		cfg    config.ExecConfig
		target string
		port   int
		want   bool
	}{
		{"AllowIPs v4", config.ExecConfig{AllowIPs: []string{"127.0.0.1"}}, "127.0.0.1", 443, true},
		{"AllowIPs v6", config.ExecConfig{AllowIPs: []string{"::1"}}, "::1", 443, true},
		{"AllowIPs bracketed v6", config.ExecConfig{AllowIPs: []string{"[::1]"}}, "::1", 443, true},
		{"AllowHosts v4", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "127.0.0.1", 443, true},
		{"AllowHosts v6", config.ExecConfig{AllowHosts: []string{"::1"}}, "::1", 443, true},
		{"AllowHosts bracketed v6", config.ExecConfig{AllowHosts: []string{"[::1]"}}, "::1", 443, true},
		{"AllowHosts v6 spelled long", config.ExecConfig{AllowHosts: []string{"0:0:0:0:0:0:0:1"}}, "::1", 443, true},
		{"target v6 spelled long", config.ExecConfig{AllowHosts: []string{"::1"}}, "0:0:0:0:0:0:0:1", 443, true},
		{"AllowURLRules host", config.ExecConfig{AllowURLRules: []config.AllowURLRule{{Host: "127.0.0.1"}}}, "127.0.0.1", 443, true},
		{"CIDR v4 in AllowIPs", config.ExecConfig{AllowIPs: []string{"127.0.0.0/8"}}, "127.0.0.5", 443, true},
		{"CIDR v4 in AllowHosts", config.ExecConfig{AllowHosts: []string{"10.1.0.0/16"}}, "10.1.9.9", 443, true},
		{"CIDR v6", config.ExecConfig{AllowIPs: []string{"fd00::/8"}}, "fd12::1", 443, true},
		{"CIDR outside", config.ExecConfig{AllowIPs: []string{"10.1.0.0/16"}}, "10.2.0.1", 443, false},
		{"other v4 literal", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "127.0.0.2", 443, false},
		{"other v6 literal", config.ExecConfig{AllowHosts: []string{"::1"}}, "::2", 443, false},
		{"v4-mapped v6 of allowed v4", config.ExecConfig{AllowIPs: []string{"127.0.0.1"}}, "::ffff:127.0.0.1", 443, true},
		{"v4-mapped v6 of other v4", config.ExecConfig{AllowIPs: []string{"127.0.0.1"}}, "::ffff:127.0.0.2", 443, false},
		{"port gate still applies", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "127.0.0.1", 22, false},
		{"explicit port", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}, AllowPorts: []int{9460}}, "127.0.0.1", 9460, true},
		// Names that only resolve to an address must not match a literal
		// entry, and numeric spellings the resolver would accept must not
		// be treated as the allowed literal.
		{"localhost is not 127.0.0.1", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "localhost", 443, false},
		{"decimal spelling", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "2130706433", 443, false},
		{"hex spelling", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "0x7f000001", 443, false},
		{"octal spelling", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "0177.0.0.1", 443, false},
		{"short spelling", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "127.1", 443, false},
		{"literal does not allow its suffix names", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "x.127.0.0.1", 443, false},
		{"metadata not allowed by loopback entry", config.ExecConfig{AllowHosts: []string{"127.0.0.1"}}, "169.254.169.254", 80, false},
		{"metadata not allowed by wildcard host", config.ExecConfig{AllowHosts: []string{"*.example.com"}}, "169.254.169.254", 80, false},
		{"0.0.0.0/0 does not open metadata", config.ExecConfig{AllowHosts: []string{"0.0.0.0/0"}}, "169.254.169.254", 80, false},
		{"0.0.0.0/0 does not open mapped metadata", config.ExecConfig{AllowIPs: []string{"0.0.0.0/0"}}, "::ffff:169.254.169.254", 80, false},
		{"::/0 does not open link-local v6", config.ExecConfig{AllowIPs: []string{"::/0"}}, "fe80::1", 80, false},
		{"0.0.0.0/0 does not open unspecified", config.ExecConfig{AllowIPs: []string{"0.0.0.0/0"}}, "0.0.0.0", 80, false},
		{"link-local CIDR does not open itself", config.ExecConfig{AllowIPs: []string{"169.254.0.0/16"}}, "169.254.169.254", 80, false},
		{"exact metadata literal still works", config.ExecConfig{AllowIPs: []string{"169.254.169.254"}}, "169.254.169.254", 80, true},
		{"0.0.0.0/0 does not open Alibaba metadata", config.ExecConfig{AllowIPs: []string{"0.0.0.0/0"}}, "100.100.100.200", 80, false},
		{"::/0 does not open AWS IMDS v6", config.ExecConfig{AllowIPs: []string{"::/0"}}, "fd00:ec2::254", 80, false},
		{"::/0 does not open v4-compatible metadata", config.ExecConfig{AllowIPs: []string{"::/0"}}, "::169.254.169.254", 80, false},
		{"::/0 does not open NAT64 metadata", config.ExecConfig{AllowIPs: []string{"::/0"}}, "64:ff9b::169.254.169.254", 80, false},
		{"::/0 does not open NAT64 loopback", config.ExecConfig{AllowIPs: []string{"::/0"}}, "64:ff9b::127.0.0.1", 80, false},
		{"::/0 still allows public v6", config.ExecConfig{AllowIPs: []string{"::/0"}}, "2001:db8::1", 80, true},
		{"exact Alibaba metadata literal still works", config.ExecConfig{AllowIPs: []string{"100.100.100.200"}}, "100.100.100.200", 80, true},
		{"0.0.0.0/0 still allows public literals", config.ExecConfig{AllowIPs: []string{"0.0.0.0/0"}}, "93.184.216.34", 80, true},
		{"unbalanced bracket entry is not an IP", config.ExecConfig{AllowHosts: []string{"[::1"}}, "::1", 80, false},
		{"bare star host does not allow literals", config.ExecConfig{AllowHosts: []string{"*"}}, "127.0.0.1", 443, false},
		{"bare star host does not allow metadata", config.ExecConfig{AllowHosts: []string{"*"}}, "169.254.169.254", 80, false},
		{"bare star still allows names", config.ExecConfig{AllowHosts: []string{"*"}}, "example.org", 443, true},
		{"empty list denies", config.ExecConfig{}, "127.0.0.1", 443, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := startEgressProxy(tc.cfg)
			if err != nil {
				t.Fatalf("start proxy: %v", err)
			}
			defer p.Close()
			if got := p.targetAllowed(tc.target, tc.port); got != tc.want {
				t.Errorf("targetAllowed(%q, %d) = %v, want %v", tc.target, tc.port, got, tc.want)
			}
		})
	}
}

// End to end through the proxy: a CONNECT to an allowed IP literal tunnels,
// both for 127.0.0.1 and ::1, and a literal that is not allowed gets 403.
func TestEgressProxyConnectsToAllowedIPLiterals(t *testing.T) {
	for _, tc := range []struct {
		name, listen, entry, other string
	}{
		{"v4", "127.0.0.1:0", "127.0.0.1", "127.0.0.2"},
		{"v6", "[::1]:0", "::1", "::2"},
		{"cidr v4", "127.0.0.1:0", "127.0.0.0/8", "10.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", tc.listen)
			if err != nil {
				t.Skipf("cannot listen on %s: %v", tc.listen, err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					c.Write([]byte("hello"))
					c.Close()
				}
			}()
			addr := ln.Addr().(*net.TCPAddr)
			p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{tc.entry}, AllowPorts: []int{addr.Port}})
			if err != nil {
				t.Fatalf("start proxy: %v", err)
			}
			defer p.Close()
			target := net.JoinHostPort(addr.IP.String(), strconv.Itoa(addr.Port))
			status := proxyStatusLine(t, p.port, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target))
			if !strings.Contains(status, "200") {
				t.Errorf("CONNECT %s = %q, want 200", target, status)
			}
			denied := net.JoinHostPort(tc.other, strconv.Itoa(addr.Port))
			status = proxyStatusLine(t, p.port, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", denied, denied))
			if !strings.Contains(status, "403") {
				t.Errorf("CONNECT %s = %q, want 403", denied, status)
			}
		})
	}
}

// Every deny that exists today stays: a learning run refuses loopback,
// link-local (cloud metadata) and unspecified literals however they are
// spelled, and the allowlist change must not make them reachable.
func TestLearningProxyStillRefusesHostLocalLiterals(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "::ffff:169.254.169.254"} {
		if !hostLocalIP(net.ParseIP(ip)) {
			t.Errorf("hostLocalIP(%s) = false, want true", ip)
		}
	}
	p, err := startLearningEgressProxy(config.ExecConfig{AllowHosts: []string{"127.0.0.1", "169.254.169.254", "169.254.0.0/16"}})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()
	for _, target := range []string{"127.0.0.1:80", "169.254.169.254:80", "[::1]:80"} {
		status := proxyStatusLine(t, p.port, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target))
		if !strings.Contains(status, "403") {
			t.Errorf("learning CONNECT %s = %q, want 403", target, status)
		}
	}
}

// A bare "*" allows names but never IP literals; a name that resolves to a
// host-local or metadata address (numeric spellings, localhost) is refused
// at dial time, while an exact entry for that name still connects.
func TestEgressProxyWildcardRefusesHostLocalResolution(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"*"}, AllowPorts: []int{port}})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer p.Close()
	for _, host := range []string{"localhost", "2130706433", "0x7f000001", "127.1"} {
		target := net.JoinHostPort(host, strconv.Itoa(port))
		status := proxyStatusLine(t, p.port, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target))
		if strings.Contains(status, "200") {
			t.Errorf("CONNECT %s = %q, want refused", target, status)
		}
		status = proxyStatusLine(t, p.port, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", target, target))
		if strings.Contains(status, "200") {
			t.Errorf("GET http://%s/ = %q, want refused", target, status)
		}
	}
	exact, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"localhost"}, AllowPorts: []int{port}})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer exact.Close()
	target := net.JoinHostPort("localhost", strconv.Itoa(port))
	if status := proxyStatusLine(t, exact.port, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)); !strings.Contains(status, "200") {
		t.Errorf("exact localhost entry: CONNECT %s = %q, want 200", target, status)
	}
}

// waitForEntry collects proxy audit entries until one of type typ arrives or
// the deadline passes. Tunnels record their findings when they close, which
// can trail the client's last read.
func waitForEntry(t *testing.T, p *egressProxy, typ string) []config.AuditEntry {
	t.Helper()
	var all []config.AuditEntry
	deadline := time.Now().Add(5 * time.Second)
	for {
		all = append(all, p.violationsSnapshot()...)
		for _, e := range all {
			if e.Type == typ {
				return all
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s entry; got %+v", typ, all)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A tunnel whose TLS server name differs from its CONNECT host is recorded
// as proxy-sni-mismatch (domain fronting); one whose names agree is not.
func TestEgressProxyRecordsSNIMismatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"localhost"}, AllowIPs: []string{"127.0.0.1"}, AllowPorts: []int{port}, EnableAudit: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p.port))
	get := func(serverName string) {
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: serverName},
		}}
		resp, err := client.Get(fmt.Sprintf("https://localhost:%d/", port))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		client.CloseIdleConnections()
	}
	get("localhost")
	get("fronted.example")
	entries := waitForEntry(t, p, "proxy-sni-mismatch")
	var mismatches []config.AuditEntry
	for _, e := range entries {
		if e.Type == "proxy-sni-mismatch" {
			mismatches = append(mismatches, e)
		}
	}
	want := fmt.Sprintf("CONNECT localhost:%d", port)
	if len(mismatches) != 1 || mismatches[0].Target != want ||
		!strings.Contains(mismatches[0].Detail, `"fronted.example"`) || !strings.Contains(mismatches[0].Detail, "not on the allowlist") {
		t.Fatalf("sni mismatch entries = %+v", mismatches)
	}
}

// A plain-HTTP request carrying a URL for another host in its query or path
// is recorded as proxy-embedded-url, without the URL itself.
func TestEgressProxyRecordsEmbeddedURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	p, err := startEgressProxy(config.ExecConfig{AllowIPs: []string{"127.0.0.1"}, AllowPorts: []int{port}, EnableAudit: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p.port))
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	target := "http://" + hostPort + "/api/secretpath/fetch?callback=https%3A%2F%2Fexfil.example%2Fx%3Ftoken%3Dsecret&self=http://" + hostPort + "/y"
	resp, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	entries := waitForEntry(t, p, "proxy-embedded-url")
	var found []config.AuditEntry
	for _, e := range entries {
		if e.Type == "proxy-embedded-url" {
			found = append(found, e)
		}
		if strings.Contains(e.Target+e.Detail, "secret") || strings.Contains(e.Target+e.Detail, "token") {
			t.Fatalf("entry leaked the query value: %+v", e)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0].Detail, `"callback"`) || !strings.Contains(found[0].Detail, "exfil.example:443") ||
		found[0].Target != "GET "+hostPort {
		t.Fatalf("embedded url entries = %+v", found)
	}
}

func TestEmbeddedURLHosts(t *testing.T) {
	cases := map[string][]string{
		"http://a.example/x?u=https://b.example/p":            {"u=b.example:443"},
		"http://a.example/x?u=%2F%2Fc.example%2Fp":            {"u=c.example:80"},
		"http://a.example/proxy/https://d.example/img.png":    {"path=d.example:443"},
		"http://a.example/x?q=plain+text&n=1":                 nil,
		"http://a.example/x?u=mailto:someone@e.example":       nil,
		"http://a.example/x?u=HTTPS://F.Example.:8443/path":   {"u=f.example:8443"},
		"http://a.example/x?a=1;u=http://g.example/":          {"u=g.example:80"},
		"http://a.example/p/https://user:pw@h.example:9000/x": {"path=h.example:9000"},
	}
	for target, want := range cases {
		var got []string
		for _, e := range embeddedURLHosts(target) {
			got = append(got, fmt.Sprintf("%s=%s:%d", e.where, e.host, e.port))
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("embeddedURLHosts(%q) = %v, want %v", target, got, want)
		}
	}
}

// Detections are audit-only: without audit the proxy records none of them.
func TestEgressProxyDetectionsNeedAudit(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"a.example"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.checkSNI("a.example", 443, "a.example:443", "b.example", false)
	p.checkEmbeddedURLs("GET", "http://a.example/?u=http://c.example/", "a.example", 80)
	p.recordTraffic("a.example:443", 10<<20, 0)
	if v := p.violationsSnapshot(); len(v) != 0 {
		t.Fatalf("entries without audit: %+v", v)
	}
}

// A flood of distinct findings is capped per type with one overflow entry,
// so it cannot crowd out the other type.
func TestEgressProxyFindingCapsArePerType(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"a.example"}, EnableAudit: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for i := 0; i < maxProxyFindings+50; i++ {
		p.checkSNI("a.example", 443, "a.example:443", fmt.Sprintf("junk%d.example", i), false)
	}
	p.checkEmbeddedURLs("GET", "http://a.example/?u=http://real.example/", "a.example", 80)
	counts := map[string]int{}
	overflow := false
	for _, e := range p.violationsSnapshot() {
		counts[e.Type]++
		if e.Target == "proxy" {
			overflow = true
		}
	}
	if counts["proxy-sni-mismatch"] != maxProxyFindings+1 || !overflow || counts["proxy-embedded-url"] != 1 {
		t.Fatalf("counts = %v overflow=%v", counts, overflow)
	}
}

// Splitting an upload across targets that each stay under the threshold is
// still reported for the run as a whole.
func TestEgressProxyRecordsSpreadUploads(t *testing.T) {
	p, err := startEgressProxy(config.ExecConfig{AllowHosts: []string{"*.example"}, EnableAudit: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for i := 0; i < 8; i++ {
		p.recordTraffic(fmt.Sprintf("h%d.example:443", i), uploadHeavyMinBytes/2, 100)
	}
	var found []config.AuditEntry
	for _, e := range p.violationsSnapshot() {
		if e.Type == "proxy-upload-heavy" {
			found = append(found, e)
		}
	}
	if len(found) != 1 || found[0].Target != "8 targets" {
		t.Fatalf("spread upload entries = %+v", found)
	}
}

// A tunnel the server keeps open is counted when the run's entries are
// flushed: the flush closes the proxy and waits for its handlers.
func TestEgressProxyFlushCountsOpenTunnels(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var hold atomic.Bool
	hold.Store(true)
	defer hold.Store(false)
	var received atomic.Int64
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 32<<10)
		for { // read at full speed, ignore EOF, never close: a server holding the tunnel open
			n, err := c.Read(buf)
			received.Add(int64(n))
			if err == io.EOF && hold.Load() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if err != nil {
				return
			}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	p, err := startEgressProxy(config.ExecConfig{AllowIPs: []string{"127.0.0.1"}, AllowPorts: []int{port}, EnableAudit: true})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n", port)
	br := bufio.NewReader(conn)
	if line, _ := br.ReadString('\n'); !strings.Contains(line, "200") {
		t.Fatalf("CONNECT: %q", line)
	}
	br.ReadString('\n')
	if _, err := conn.Write(make([]byte, 2<<20)); err != nil {
		t.Fatal(err)
	}
	// Wait until the proxy has forwarded the whole upload (the server only
	// reads), so the tunnel's up-count is complete when the flush closes it.
	// A fixed sleep guessed how long that takes and varied with the runner.
	for deadline := time.Now().Add(30 * time.Second); received.Load() < 2<<20; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the server received %d of %d bytes", received.Load(), 2<<20)
		}
	}

	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	start := time.Now()
	p.flushViolations()
	// Draining takes milliseconds; a flush that waited on the held-open
	// tunnel would sit at the 2 s cap, so 1.5 s separates the two with room
	// for a loaded runner.
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("flush waited %s for a tunnel the server held open", d)
	}
	w.Close()
	os.Stderr = old
	out, _ := io.ReadAll(r)
	if !strings.Contains(string(out), "proxy-upload-heavy") {
		t.Fatalf("open tunnel not counted: %s", out)
	}
}

// A port spelled with leading zeros is the same target.
func TestEgressProxyNormalizesTargetPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	p, err := startEgressProxy(config.ExecConfig{AllowIPs: []string{"127.0.0.1"}, AllowPorts: []int{port}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.port))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "CONNECT 127.0.0.1:000%d HTTP/1.1\r\n\r\n", port)
	bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	entries := waitForEntry(t, p, "proxy-connect")
	for _, e := range entries {
		if e.Type == "proxy-connect" && e.Target != fmt.Sprintf("127.0.0.1:%d", port) {
			t.Fatalf("target = %q", e.Target)
		}
	}
}

// A client that uploads far more than it downloads through an allowed target
// is recorded as proxy-upload-heavy; ordinary downloads are not.
func TestEgressProxyRecordsUploadHeavyTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	p, err := startEgressProxy(config.ExecConfig{AllowIPs: []string{"127.0.0.1"}, AllowPorts: []int{port}, EnableAudit: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p.port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort, hostPort)
	br := bufio.NewReader(conn)
	if line, _ := br.ReadString('\n'); !strings.Contains(line, "200") {
		t.Fatalf("CONNECT: %q", line)
	}
	for {
		if line, err := br.ReadString('\n'); err != nil || line == "\r\n" {
			break
		}
	}
	body := strings.Repeat("x", 2<<20)
	fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", hostPort, len(body), body)
	io.Copy(io.Discard, br)
	conn.Close()
	entries := waitForEntry(t, p, "proxy-upload-heavy")
	for _, e := range entries {
		if e.Type == "proxy-upload-heavy" && e.Target != hostPort {
			t.Fatalf("upload-heavy target = %q, want %q", e.Target, hostPort)
		}
	}

	p.recordTraffic("cdn.example:443", 4<<10, 50<<20)
	for _, e := range p.violationsSnapshot() {
		if e.Type == "proxy-upload-heavy" {
			t.Fatalf("a download was reported as upload-heavy: %+v", e)
		}
	}
}

// fetchPKI builds a root, an intermediate and a leaf, and returns the server
// certificate presenting leaf and intermediate (the way real servers omit the
// root), plus the parsed certificates.
func fetchPKI(t *testing.T) (tls.Certificate, *x509.Certificate, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	rootKey, interKey, leafKey := testKey(t), testKey(t), testKey(t)
	root := testCert(t, "fetch-test-root", true, rootKey, nil, nil)
	inter := testCert(t, "fetch-test-intermediate", true, interKey, root, rootKey)
	leaf := testCert(t, "fetch-test-leaf", false, leafKey, inter, interKey)
	server := tls.Certificate{
		Certificate: [][]byte{leaf.Raw, inter.Raw},
		PrivateKey:  leafKey,
	}
	return server, leaf, inter, root
}

// fetchProxy returns a proxy configured for chain fetching with the given
// test trust store, plus the config its fetches run under.
func fetchProxy(t *testing.T, root *x509.Certificate, ports []int) (*egressProxy, config.ExecConfig) {
	t.Helper()
	cfg := config.ExecConfig{
		AllowIPs:         []string{"127.0.0.1"},
		AllowPorts:       ports,
		TraceCrypto:      true,
		FetchTLS13Chains: true,
		EnableAudit:      true,
	}
	p, err := startEgressProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	p.rootPool = func() (*x509.CertPool, error) { return roots, nil }
	return p, cfg
}

// tunnelThroughProxy sends one request over a TLS 1.3 tunnel of srv through
// the proxy, as the workload would.
func tunnelThroughProxy(t *testing.T, p *egressProxy, srvURL string) {
	t.Helper()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p.port))
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "observe.test"},
	}}
	resp, err := client.Get(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
}

// A TLS 1.3 tunnel records no chain, so the engine fetches one itself after
// the run, marked fetched, with the root the chain resolves to marked
// resolved-root.
func TestEgressProxyFetchesTLS13Chain(t *testing.T) {
	serverCert, leaf, inter, root := fetchPKI(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, MaxVersion: tls.VersionTLS13, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	done := withReport(t)
	p, cfg := fetchProxy(t, root, []int{port})
	defer p.Close()
	tunnelThroughProxy(t, p, srv.URL)

	// Before the fetch the tunnel entry carries handshake parameters only.
	snapshot := p.cipherSnapshot()
	var observed *config.CipherInfo
	for i := range snapshot {
		if snapshot[i].Host == fmt.Sprintf("127.0.0.1:%d", port) {
			observed = &snapshot[i]
		}
	}
	if observed == nil || observed.Protocol != "TLSv1.3" || len(observed.Chain) != 0 {
		t.Fatalf("observed TLS 1.3 entry = %+v", observed)
	}

	p.fetchMissingChains(cfg)

	var fetched *config.CipherInfo
	for _, c := range p.cipherSnapshot() {
		if c.Source == "proxy-fetch" && c.Host == fmt.Sprintf("127.0.0.1:%d", port) {
			e := c
			fetched = &e
		}
	}
	if fetched == nil {
		t.Fatal("no fetched chain entry")
	}
	if fetched.ChainSource != "fetched" || fetched.Protocol != "TLSv1.3" || fetched.ServerName != "observe.test" {
		t.Errorf("fetched entry header = %+v", fetched)
	}
	want := []*x509.Certificate{leaf, inter, root}
	if len(fetched.Chain) != len(want) {
		t.Fatalf("fetched chain = %+v", fetched.Chain)
	}
	sources := []string{tlsobserve.FetchedSource, tlsobserve.FetchedSource, tlsobserve.ResolvedRootSource}
	for i, cert := range want {
		e := fetched.Chain[i]
		certSum := sha256.Sum256(cert.Raw)
		if e.CertSha256 != hex.EncodeToString(certSum[:]) || e.Name != cert.Subject.CommonName {
			t.Errorf("chain[%d] = %+v (want %s)", i, e, cert.Subject.CommonName)
		}
		if e.Source != sources[i] {
			t.Errorf("chain[%d] source = %q, want %q", i, e.Source, sources[i])
		}
	}

	// Every fetch is listed in the report.
	lines := done()
	var listed bool
	for _, line := range lines {
		var a struct {
			Audit struct {
				Type   string `json:"type"`
				Target string `json:"target"`
			} `json:"audit"`
		}
		if json.Unmarshal([]byte(line), &a) == nil && a.Audit.Type == "tls-fetch" && a.Audit.Target == fmt.Sprintf("127.0.0.1:%d", port) {
			listed = true
		}
	}
	if !listed {
		t.Errorf("no tls-fetch audit entry in %q", lines)
	}
}

// Fetching never touches a target the proxy did not allow, and a run without
// the option fetches nothing.
func TestEgressProxyFetchBounds(t *testing.T) {
	serverCert, _, _, root := fetchPKI(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	// The port is not on the allowlist, so the tunnel is denied and the
	// target never becomes a fetch candidate.
	cfg := config.ExecConfig{AllowIPs: []string{"127.0.0.1"}, AllowPorts: []int{1}, TraceCrypto: true, FetchTLS13Chains: true, EnableAudit: true}
	p, err := startEgressProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p.port))
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "observe.test"},
	}}
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("denied tunnel unexpectedly succeeded")
	}
	done := withReport(t)
	p.fetchMissingChains(cfg)
	if lines := done(); len(lines) != 0 {
		t.Errorf("a denied target was fetched: %q", lines)
	}

	// Learning mode allows every target and must fetch none of them.
	lp, lcfg := fetchProxy(t, root, []int{port})
	defer lp.Close()
	lp.mu.Lock()
	lp.learn = true
	lp.mu.Unlock()
	lp.fetchCandidates[fmt.Sprintf("127.0.0.1:%d", port)] = "observe.test"
	done = withReport(t)
	lp.fetchMissingChains(lcfg)
	if lines := done(); len(lines) != 0 {
		t.Errorf("a learning run fetched chains: %q", lines)
	}

	// Without the option the fetch is a no-op, candidates included.
	wp, _ := fetchProxy(t, root, []int{port})
	defer wp.Close()
	wp.mu.Lock()
	wp.wantFetch = false
	wp.fetchCandidates[fmt.Sprintf("127.0.0.1:%d", port)] = "observe.test"
	wp.mu.Unlock()
	done = withReport(t)
	wp.fetchMissingChains(config.ExecConfig{TraceCrypto: true, EnableAudit: true})
	if lines := done(); len(lines) != 0 {
		t.Errorf("a run without the option fetched chains: %q", lines)
	}
}

// An observed TLS 1.2 chain is resolved against the trust store too: the
// root the server did not send is recorded as resolved-root on the observed
// entry, so a chain whose only relevant key is the root is still reported.
func TestEgressProxyResolvesRootOfObservedChain(t *testing.T) {
	rootKey, interKey, leafKey := testKey(t), testKey(t), testKey(t)
	root := testCert(t, "observed-test-root", true, rootKey, nil, nil)
	inter := testCert(t, "observed-test-intermediate", true, interKey, root, rootKey)
	leaf := testCert(t, "observed-test-leaf", false, leafKey, inter, interKey)
	serverCert := tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: leafKey}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	p, cfg := fetchProxy(t, root, []int{port})
	defer p.Close()
	tunnelThroughProxy(t, p, srv.URL)

	// Root resolution runs after the workload, with the fetch step, never on
	// the tunnel's path: before it the entry carries only what was presented.
	find := func() *config.CipherInfo {
		for _, c := range p.cipherSnapshot() {
			if c.Host == fmt.Sprintf("127.0.0.1:%d", port) {
				e := c
				return &e
			}
		}
		t.Fatal("no observed entry")
		return nil
	}
	if before := find(); len(before.Chain) != 2 {
		t.Fatalf("chain before the post-run step = %+v, want the 2 presented certificates", before.Chain)
	}
	p.fetchMissingChains(cfg)
	entry := find()
	if len(entry.Chain) != 3 {
		t.Fatalf("observed chain = %+v", entry.Chain)
	}
	if got := entry.Chain[2]; got.Name != root.Subject.CommonName || got.Source != tlsobserve.ResolvedRootSource {
		t.Errorf("resolved root = %+v", got)
	}
	if entry.ChainSource != "observed" {
		t.Errorf("chain source = %q", entry.ChainSource)
	}
}

// A target that accepted the workload but refuses the engine's fetch is
// still listed, with its failure.
func TestEgressProxyFetchListsFailures(t *testing.T) {
	serverCert, _, _, root := fetchPKI(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	srv.StartTLS()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	target := fmt.Sprintf("127.0.0.1:%d", port)

	p, cfg := fetchProxy(t, root, []int{port})
	defer p.Close()
	tunnelThroughProxy(t, p, srv.URL)
	srv.Close() // the server goes away before the engine fetches

	done := withReport(t)
	p.fetchMissingChains(cfg)
	lines := done()
	var failure bool
	for _, line := range lines {
		var a struct {
			Audit struct {
				Type    string `json:"type"`
				Target  string `json:"target"`
				Details string `json:"details"`
			} `json:"audit"`
		}
		if json.Unmarshal([]byte(line), &a) == nil && a.Audit.Type == "tls-fetch" && a.Audit.Target == target &&
			(strings.Contains(a.Audit.Details, "dial failed") || strings.Contains(a.Audit.Details, "handshake failed")) {
			failure = true
		}
	}
	if !failure {
		t.Errorf("no failed tls-fetch entry in %q", lines)
	}
}

// Once the fetch's time budget has run out, a target is listed as skipped
// and nothing is dialed: a finished run must not be turned into a timed-out
// one by slow servers.
func TestEgressProxyFetchBudgetSkipsTargets(t *testing.T) {
	_, _, _, root := fetchPKI(t)
	done := withReport(t)
	p, _ := fetchProxy(t, root, []int{443})
	defer p.Close()
	before := len(p.cipherSnapshot())
	p.fetchChain("127.0.0.1:443", "observe.test", time.Now().Add(-time.Second))
	lines := done()
	if len(lines) != 1 || !strings.Contains(lines[0], `"tls-fetch"`) || !strings.Contains(lines[0], "budget ran out") {
		t.Fatalf("report = %q, want one skipped tls-fetch entry", lines)
	}
	if after := len(p.cipherSnapshot()); after != before {
		t.Errorf("cipher entries %d -> %d for a skipped target", before, after)
	}
}
