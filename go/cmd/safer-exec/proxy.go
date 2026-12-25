// Egress proxy — hostname-pinning network allowlist enforcement.
//
// macOS Seatbelt cannot pin egress IPs (its network filters are port-only),
// and Linux Landlock NET rules are likewise port-granular. The proxy closes
// that gap the same way Claude Code's sandbox does: the engine starts an
// HTTP CONNECT + absolute-form proxy on 127.0.0.1 in the parent (which has
// unrestricted network), injects HTTP_PROXY/HTTPS_PROXY/NO_PROXY into the
// sandboxed process, and checks every outbound target against the hostname
// allowlist before dialing. Denied targets get HTTP 403 plus a
// "proxy-violation" audit entry. With no allowlist the proxy denies
// everything (fail closed).
//
// Hostname matching is exact or dot-boundary suffix only — never a bare
// string suffix — so "evil-nuget.org.attacker.com" cannot match "nuget.org"
// (the class of bypass published against endsWith()-style checks).

package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/httptrace"
	"github.com/cdxgen/safer-exec/go/internal/tlsobserve"
)

// egressProxy is a loopback HTTP CONNECT proxy enforcing the config's
// hostname/IP/port allowlist. It runs in the engine (parent) process; the
// sandboxed child reaches it at 127.0.0.1:<port> via the injected
// HTTP(S)_PROXY variables.
type egressProxy struct {
	ln       net.Listener
	port     int
	exact    map[string]bool // lowercase exact hostnames
	suffixes []string        // ".example.com" suffixes from "*.example.com" patterns
	ips      map[string]bool // allowed IP literals (normalized)
	nets     []*net.IPNet    // allowed CIDR ranges
	anyHost  bool            // an empty-host URL rule or bare "*" allows any host
	ports    map[int]bool    // explicit port allowlist; nil/empty means 80/443 only
	hasHosts bool            // whether any host/ip target is allowed at all
	learn    bool            // learning mode: allow every target, record each one
	// observeTLS records the cleartext handshake parameters of each CONNECT
	// tunnel (traceCrypto): version, cipher suite, key-exchange group and, up
	// to TLS 1.2, the server key. The tunnel itself is never altered.
	observeTLS bool
	// wantFetch arms the post-run fetch of TLS 1.3 chains (fetchTLS13Chains):
	// the tunnels it observed negotiating TLS 1.3 hide the server's
	// Certificate message, and the engine fills the gap with handshakes of
	// its own once the workload has exited. Observed chains are resolved
	// against the trust store only when fetching is on, so runs without the
	// option are unchanged.
	wantFetch bool

	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	violations []config.AuditEntry
	connected  map[string]bool // host:port targets already recorded as proxy-connect
	ciphers    []config.CipherInfo
	cipherSeen map[string]bool
	closed     bool
	// fetchCandidates names, per allowed target observed as TLS 1.3 without a
	// chain, the SNI the workload sent; the fetch presents the same name.
	fetchCandidates map[string]string
	// pendingRoots holds, for each observed cipher entry that presented a
	// chain, the DER of that chain until the post-run step resolves its trust
	// anchor. Resolution walks signatures (and on macOS and Windows asks the
	// platform verifier), which must not delay the workload's handshakes.
	pendingRoots []pendingRoot
	// rootPool is where chain resolution takes its trust anchors from; tests
	// swap in their own store.
	rootPool func() (*x509.CertPool, error)
	// traffic tallies the bytes each allowed target sent and received across
	// all of its tunnels, for the upload-heavy finding at flush time.
	traffic map[string]*proxyTraffic
	// findings deduplicates proxy-sni-mismatch and proxy-embedded-url
	// entries; findingCount counts them per type against maxProxyFindings.
	findings     map[string]bool
	findingCount map[string]int
	// detect enables the audit-only detections (sni mismatch, embedded URL,
	// upload heavy); they run only for audited runs.
	detect bool
	// handlers tracks the connection goroutines, so a flush can wait for
	// the tunnels it closed to record their traffic.
	handlers sync.WaitGroup
}

// proxyTraffic is the byte count of one target's tunnels. up is what the
// sandboxed client sent, down what the target returned.
type proxyTraffic struct {
	up, down int64
	conns    int
}

// An allowed target counts as upload-heavy when the client sent at least
// uploadHeavyMinBytes and at least uploadHeavyRatio times what it received.
// Package and API downloads are the other way round; a lopsided upload to a
// host the policy allows for downloads is how data leaves through it.
const (
	uploadHeavyMinBytes = 1 << 20
	uploadHeavyRatio    = 4
)

// maxProxyFindings caps the entries recorded per detection type. A workload
// can produce endless distinct SNIs or URLs, so the cap is per type and its
// first overflow is itself reported.
const maxProxyFindings = 256

// maxProxyConnectEntries caps distinct proxy-connect audit entries so a
// command that fans out to many hosts cannot grow the audit log unbounded.
const maxProxyConnectEntries = 4096

// maxProxyCipherEntries caps the distinct TLS parameter sets recorded.
const maxProxyCipherEntries = 1024

// startEgressProxy binds the proxy to an ephemeral loopback port and compiles
// the allowlist from cfg (AllowHosts, AllowIPs, AllowURLRules hosts,
// AllowPorts).
func startEgressProxy(cfg config.ExecConfig) (*egressProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen egress proxy: %w", err)
	}
	p := &egressProxy{
		ln:    ln,
		port:  ln.Addr().(*net.TCPAddr).Port,
		exact: make(map[string]bool),
		ips:   make(map[string]bool),
		conns: make(map[net.Conn]struct{}),

		connected:       make(map[string]bool),
		cipherSeen:      make(map[string]bool),
		fetchCandidates: make(map[string]string),
		rootPool:        tlsobserve.SystemRoots,
		traffic:         make(map[string]*proxyTraffic),
		findings:        make(map[string]bool),
		findingCount:    make(map[string]int),
		detect:          cfg.EnableAudit,
		observeTLS:      cfg.TraceCrypto || cfg.CBOMOutputPath != "",
		wantFetch:       cfg.FetchTLS13Chains,
	}

	// addIP records an IP literal or CIDR entry. It reports whether the entry
	// was one, so the same spelling is not also kept as a hostname: an IP
	// literal target is matched against these entries only, never against
	// names.
	addIP := func(entry string) bool {
		entry = strings.TrimSpace(entry)
		if strings.HasPrefix(entry, "[") && strings.HasSuffix(entry, "]") {
			entry = entry[1 : len(entry)-1]
		}
		if ip := net.ParseIP(entry); ip != nil {
			p.ips[ip.String()] = true
			return true
		}
		if _, n, err := net.ParseCIDR(entry); err == nil {
			p.nets = append(p.nets, n)
			return true
		}
		return false
	}
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || strings.HasPrefix(h, "~") {
			// Regex patterns cannot be safely honored as CONNECT-time
			// allowlist entries; require an exact or wildcard form.
			return
		}
		if h == "*" {
			p.anyHost = true
			return
		}
		if strings.HasPrefix(h, "*.") {
			p.suffixes = append(p.suffixes, strings.ToLower(h[1:])) // ".example.com"
			return
		}
		// Node's DNS step resolves nothing for an IP literal, so a literal
		// written as an allowed host only ever reaches the engine here.
		if addIP(h) {
			return
		}
		p.exact[h] = true
	}
	for _, h := range cfg.AllowHosts {
		addHost(h)
	}
	for _, r := range cfg.AllowURLRules {
		addHost(r.Host)
	}
	for _, ip := range cfg.AllowIPs {
		addIP(ip)
	}
	if ports := slices.Concat(cfg.AllowPorts, contract2.limits.ProxyPorts); len(ports) > 0 {
		p.ports = make(map[int]bool, len(ports))
		for _, port := range ports {
			if port > 0 {
				p.ports[port] = true
			}
		}
	}
	p.hasHosts = len(p.exact) > 0 || len(p.suffixes) > 0 || p.anyHost

	go p.acceptLoop()
	return p, nil
}

// startLearningEgressProxy starts a proxy that allows every public target and
// records each distinct host:port it forwards (as proxy-connect entries and
// through connectedTargets). Learning runs use it to discover the hostnames a
// command needs; the allowlist fields of cfg are ignored. Addresses that only
// make sense on the engine's own host — loopback, link-local (including cloud
// metadata endpoints), unspecified and multicast — are refused at dial time,
// whatever name resolved to them, so a learning run cannot use the proxy to
// reach host-local services or teach the next run to allow them.
func startLearningEgressProxy(cfg config.ExecConfig) (*egressProxy, error) {
	p, err := startEgressProxy(cfg)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.learn = true
	p.mu.Unlock()
	return p, nil
}

// startLearningProxy starts the recording proxy for a learning run that asks for
// an egress proxy. It returns nil when the run goes on without one.
func startLearningProxy(cfg config.ExecConfig) (*egressProxy, error) {
	if !cfg.ProxyEgress {
		return nil, nil
	}
	if cfg.DisableNetwork {
		warnf("proxy egress has no effect in a learning run with the network disabled; the learned policy will not name any host")
		return nil, nil
	}
	p, err := startLearningEgressProxy(cfg)
	if err != nil {
		if cfg.Strict {
			return nil, fmt.Errorf("egress proxy unavailable: %w", err)
		}
		warnf("egress proxy unavailable (%v); the learned policy will not name the hosts", err)
		return nil, nil
	}
	infof("egress proxy listening on 127.0.0.1:%d; it records the hosts the command connects to and allows every public one", p.port)
	return p, nil
}

// connectedTargets returns the distinct host:port targets the proxy forwarded,
// sorted.
func (p *egressProxy) connectedTargets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.connected))
	for t := range p.connected {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// envVars returns the proxy environment variables to inject into the
// sandboxed process. NO_PROXY covers loopback so local traffic never
// round-trips through the proxy.
func (p *egressProxy) envVars() map[string]string {
	url := fmt.Sprintf("http://127.0.0.1:%d", p.port)
	return map[string]string{
		"HTTP_PROXY":  url,
		"HTTPS_PROXY": url,
		"http_proxy":  url,
		"https_proxy": url,
		"NO_PROXY":    "localhost,127.0.0.1,::1",
		"no_proxy":    "localhost,127.0.0.1,::1",
	}
}

// injectEnv adds the proxy variables to cfg.Env (initializing the map if
// needed). Caller has already sanitized cfg.Env, and these names are neither
// credential-bearing nor loader-control, so they survive the sanitizer.
func (p *egressProxy) injectEnv(cfg *config.ExecConfig) {
	if cfg.Env == nil {
		cfg.Env = make(map[string]string, 6)
	}
	for k, v := range p.envVars() {
		cfg.Env[k] = v
	}
}

func (p *egressProxy) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			conn.Close()
			return
		}
		p.conns[conn] = struct{}{}
		p.handlers.Add(1)
		p.mu.Unlock()
		go func() {
			defer p.handlers.Done()
			defer func() {
				p.mu.Lock()
				delete(p.conns, conn)
				p.mu.Unlock()
				conn.Close()
			}()
			p.handleConn(conn)
		}()
	}
}

// Close stops the listener and tears down live tunnels so the engine can
// exit promptly after the sandboxed command finishes.
// track registers an upstream connection so Close also closes it: a server
// that never closes its side must not keep a tunnel, and its handler, alive
// past the run. It returns the function that closes and forgets it.
func (p *egressProxy) track(c net.Conn) func() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		c.Close()
		return func() {}
	}
	p.conns[c] = struct{}{}
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		delete(p.conns, c)
		p.mu.Unlock()
		c.Close()
	}
}

func (p *egressProxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	p.ln.Close()
	for _, c := range conns {
		c.Close()
	}
}

// cipherSnapshot returns the TLS parameter sets the proxy observed.
func (p *egressProxy) cipherSnapshot() []config.CipherInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]config.CipherInfo(nil), p.ciphers...)
}

// recordTLS records one tunnel's handshake parameters once per distinct set.
// The chain's certificate hashes are part of the key: two servers that agree
// on every negotiated parameter but present different chains stay separate
// entries.
func (p *egressProxy) recordTLS(target string, h tlsobserve.Handshake) {
	info := proxyCipherInfo(target, h, "observed")
	keyParts := []string{info.Host, info.ServerName, info.IANAName, info.Name, info.Protocol, info.Group, info.ServerKey}
	// The client's offer is part of the parameter set: two connections to one
	// target that agree on everything negotiated but offered different groups
	// stay separate entries, so the report shows both offers.
	keyParts = append(keyParts, strings.Join(info.OfferedGroups, ","), strings.Join(info.KeyShareGroups, ","), strconv.FormatBool(info.HelloRetry))
	for _, cc := range info.Chain {
		keyParts = append(keyParts, cc.CertSha256)
	}
	key := strings.Join(keyParts, "|")
	p.mu.Lock()
	defer p.mu.Unlock()
	// A TLS 1.3 tunnel hid its certificate chain; the fetch option fills the
	// gap after the run. Denied targets never get here: only allowed tunnels
	// are observed, so a candidate is always one the proxy forwarded.
	if p.wantFetch && h.Version >= 0x0304 && len(h.Chain) == 0 && p.fetchCandidates[target] == "" {
		p.fetchCandidates[target] = h.ServerName
	}
	if p.cipherSeen[key] || len(p.ciphers) >= maxProxyCipherEntries {
		return
	}
	p.cipherSeen[key] = true
	if p.wantFetch && len(info.Chain) > 0 {
		if raw := h.RawCerts(); len(raw) == len(info.Chain) {
			p.pendingRoots = append(p.pendingRoots, pendingRoot{index: len(p.ciphers), raw: raw})
		}
	}
	p.ciphers = append(p.ciphers, info)
}

// pendingRoot ties an observed cipher entry (by index) to the DER of the chain
// whose anchor is still to be resolved.
type pendingRoot struct {
	index int
	raw   [][]byte
}

// chainSource names how a fetched chain reached the report; tunnels record
// "observed".
func chainSource(fetched bool) string {
	if fetched {
		return "fetched"
	}
	return "observed"
}

// resolveObservedRoots appends, to each observed cipher entry that presented
// a chain, the trust anchor the chain verifies against, so a chain whose only
// post-quantum-relevant key is a root the server never sends is still
// reported. It runs after the workload has exited (chain fetching on), never
// on the tunnel's path.
func (p *egressProxy) resolveObservedRoots() {
	p.mu.Lock()
	pending := p.pendingRoots
	p.pendingRoots = nil
	rootPool := p.rootPool
	p.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	roots, err := rootPool()
	if err != nil || roots == nil {
		return
	}
	for _, pr := range pending {
		certs := make([]*x509.Certificate, 0, len(pr.raw))
		for _, der := range pr.raw {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				certs = nil
				break
			}
			certs = append(certs, cert)
		}
		// A chain the server completed with its own root resolves to itself.
		if len(certs) == 0 || tlsobserve.IsSelfSignedRoot(certs) {
			continue
		}
		root, _ := tlsobserve.ResolveChainRoot(certs, roots)
		if root == nil {
			continue
		}
		entry := config.CertChainEntry(tlsobserve.ChainEntries([]*x509.Certificate{root}, tlsobserve.ResolvedRootSource)[0])
		p.mu.Lock()
		if pr.index < len(p.ciphers) && !slices.ContainsFunc(p.ciphers[pr.index].Chain, func(e config.CertChainEntry) bool { return e.CertSha256 == entry.CertSha256 }) {
			p.ciphers[pr.index].Chain = append(p.ciphers[pr.index].Chain, entry)
		}
		p.mu.Unlock()
	}
}

// certSha256 is the lowercase hex SHA-256 over a DER certificate.
func certSha256(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// proxyCipherInfo describes an observed handshake in the form the Linux
// crypto tracer uses, so both feed the same audit entries and CBOM. chainSource
// says where the chain came from ("observed" tunnel bytes, or "fetched" from
// the engine's own handshake).
func proxyCipherInfo(target string, h tlsobserve.Handshake, chainSource string) config.CipherInfo {
	s := tlsobserve.Suite(h.CipherSuite)
	info := config.CipherInfo{
		Name:           s.Name,
		IANAID:         h.CipherSuite,
		Protocol:       tlsobserve.VersionName(h.Version),
		Bits:           s.EncryptionBits,
		KeyExchange:    s.KeyExchange,
		Authentication: s.Authentication,
		Encryption:     s.Encryption,
		EncryptionBits: s.EncryptionBits,
		Hash:           s.Hash,
		Mode:           s.Mode,
		Host:           target,
		ServerName:     h.ServerName,
		ECH:            h.ECH,
		ServerKey:      h.ServerKey,
		CertSignature:  h.CertSignature,
		ChainSource:    chainSource,
		Source:         "proxy",
	}
	for _, g := range h.OfferedGroups {
		info.OfferedGroups = append(info.OfferedGroups, tlsobserve.GroupName(g))
	}
	for _, g := range h.KeyShareGroups {
		info.KeyShareGroups = append(info.KeyShareGroups, tlsobserve.GroupName(g))
	}
	for _, g := range h.RetryKeyShareGroups {
		info.RetryKeyShareGroups = append(info.RetryKeyShareGroups, tlsobserve.GroupName(g))
	}
	info.ClientHelloBytes = h.ClientHelloBytes
	info.HelloRetry = h.HelloRetry
	info.PQOutcome = tlsobserve.PQOutcome(h)
	for _, cc := range h.Chain {
		info.Chain = append(info.Chain, config.CertChainEntry(cc))
	}
	if len(info.Chain) == 0 {
		info.ChainSource = "" // nothing was recorded, so no source either
	}
	if s.Known {
		info.IANAName = s.Name
	}
	if name, ok := httptrace.CipherNameByID(h.CipherSuite); ok {
		info.Name = name
	}
	switch {
	case h.Group != 0:
		info.Group = tlsobserve.GroupName(h.Group)
		info.PostQuantum = tlsobserve.GroupPostQuantum(h.Group)
		if info.KeyExchange == "" {
			info.KeyExchange = tlsobserve.GroupKeyExchange(h.Group)
		}
	case h.DHBits > 0:
		info.Group = fmt.Sprintf("DH-%d", h.DHBits)
	}
	return info
}

// violationsSnapshot returns and clears recorded audit entries, followed by
// a proxy-upload-heavy entry for each target whose traffic so far qualifies.
func (p *egressProxy) violationsSnapshot() []config.AuditEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.violations
	p.violations = nil
	targets := make([]string, 0, len(p.traffic))
	for target := range p.traffic {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	heavy := false
	var total proxyTraffic
	lopsided := func(t *proxyTraffic) bool {
		return t.up >= uploadHeavyMinBytes && t.up >= uploadHeavyRatio*t.down
	}
	for _, target := range targets {
		t := p.traffic[target]
		total.up += t.up
		total.down += t.down
		total.conns += t.conns
		if !lopsided(t) {
			continue
		}
		heavy = true
		v = append(v, config.AuditEntry{
			Type:   "proxy-upload-heavy",
			Target: target,
			Detail: fmt.Sprintf("sent %d bytes and received %d over %d connection(s); an upload this lopsided to an allowed host can be data leaving through it", t.up, t.down, t.conns),
		})
	}
	// Spreading an upload over many targets keeps each under the threshold;
	// the run as a whole still shows it.
	if !heavy && len(targets) > 1 && lopsided(&total) {
		v = append(v, config.AuditEntry{
			Type:   "proxy-upload-heavy",
			Target: fmt.Sprintf("%d targets", len(targets)),
			Detail: fmt.Sprintf("sent %d bytes and received %d over %d connection(s) to %d allowed targets, none lopsided on its own; an upload spread like this can be data leaving through them", total.up, total.down, total.conns, len(targets)),
		})
	}
	p.traffic = make(map[string]*proxyTraffic)
	return v
}

// recordTraffic adds one finished tunnel's byte counts to its target.
func (p *egressProxy) recordTraffic(target string, up, down int64) {
	if !p.detect {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.traffic[target]
	if t == nil {
		if len(p.traffic) >= maxProxyConnectEntries {
			return
		}
		t = &proxyTraffic{}
		p.traffic[target] = t
	}
	t.up += up
	t.down += down
	t.conns++
}

// recordFinding records a detection entry once per key, within
// maxProxyFindings per type. Unlike proxy-violation, nothing was denied.
func (p *egressProxy) recordFinding(key, typ, target, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.findings[key] || p.findingCount[typ] > maxProxyFindings {
		return
	}
	p.findings[key] = true
	p.findingCount[typ]++
	if p.findingCount[typ] > maxProxyFindings {
		p.violations = append(p.violations, config.AuditEntry{Type: typ, Target: "proxy",
			Detail: fmt.Sprintf("more than %d distinct findings of this type; further ones are not reported", maxProxyFindings)})
		return
	}
	p.violations = append(p.violations, config.AuditEntry{Type: typ, Target: target, Detail: detail})
}

// checkSNI records a proxy-sni-mismatch entry when a tunnel's TLS server
// name differs from the host its CONNECT request named. The proxy dials the
// CONNECT host, so a different SNI asks whatever serves that address (a CDN
// or a shared cloud front end) for another site: domain fronting past the
// hostname allowlist. A tunnel without SNI (IP literal targets, non-TLS
// protocols) is not reported.
func (p *egressProxy) checkSNI(connectHost string, port int, target, serverName string, ech bool) {
	if !p.detect {
		return
	}
	sni := normalizeProxyHost(serverName)
	if sni == "" || sni == normalizeProxyHost(connectHost) {
		return
	}
	detail := fmt.Sprintf("TLS server name %q differs from the CONNECT host; the tunnel can reach a different site behind the same address (domain fronting)", sni)
	if !p.learning() && !p.targetAllowed(sni, port) {
		detail += "; that name is not on the allowlist"
	}
	if ech {
		detail += "; Encrypted Client Hello is on, so this is the outer name and the real server name is hidden"
	}
	p.recordFinding("sni\x00"+target+"\x00"+sni, "proxy-sni-mismatch", "CONNECT "+target, detail)
}

// embeddedURL is one URL found inside a request target: where it was (a
// query parameter name, or "path") and the host and port it names.
type embeddedURL struct {
	where, host string
	port        int
}

// embeddedURLHosts returns each absolute or scheme-relative URL a plain-HTTP
// request target carries in a query parameter or its path. Only the host and
// port are returned, never the value: it can carry credentials. Parameters
// are split on both "&" and ";", so a ";" cannot hide one.
func embeddedURLHosts(target string) []embeddedURL {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	var out []embeddedURL
	add := func(where, v string) {
		v = strings.TrimSpace(v)
		scheme := ""
		if i := strings.Index(v, "://"); i > 0 {
			scheme, v = strings.ToLower(v[:i]), v[i+1:]
		} else if !strings.HasPrefix(v, "//") {
			return
		}
		ref, err := url.Parse(v)
		if err != nil || ref.Hostname() == "" {
			return
		}
		port, _ := strconv.Atoi(ref.Port())
		if port == 0 {
			port = 80
			if scheme == "https" || scheme == "wss" {
				port = 443
			}
		}
		out = append(out, embeddedURL{where: where, host: normalizeProxyHost(ref.Hostname()), port: port})
	}
	for _, pair := range strings.FieldsFunc(u.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(pair, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		add(k, v)
	}
	if i := strings.Index(u.Path, "://"); i > 0 {
		add("path", u.Path[strings.LastIndex(u.Path[:i], "/")+1:])
	}
	return out
}

// checkEmbeddedURLs records a proxy-embedded-url entry for each URL a
// plain-HTTP request carries for a host other than its own. An allowed
// service that fetches a URL it is handed (webhooks, link previews, image
// proxies, metrics endpoints) turns into a route to any host. Only the first
// request of a connection is parsed (later keep-alive requests are tunneled
// as they are), and HTTPS requests are encrypted inside their tunnel, so
// neither can be checked.
func (p *egressProxy) checkEmbeddedURLs(method, target, requestHost string, port int) {
	if !p.detect {
		return
	}
	self := normalizeProxyHost(requestHost)
	// The subject names only the request's authority: the path can carry
	// secrets as well as the query.
	subject := method + " " + net.JoinHostPort(self, strconv.Itoa(port))
	for _, e := range embeddedURLHosts(target) {
		if e.host == self {
			continue
		}
		where := fmt.Sprintf("query parameter %q", e.where)
		if e.where == "path" {
			where = "the request path"
		}
		detail := fmt.Sprintf("%s carries a URL for %s; a service that fetches it would carry the request past the allowlist", where, net.JoinHostPort(e.host, strconv.Itoa(e.port)))
		if !p.learning() && !p.targetAllowed(e.host, e.port) {
			detail += " (that host is not on the allowlist)"
		}
		p.recordFinding("url\x00"+subject+"\x00"+e.host, "proxy-embedded-url", subject, detail)
	}
}

// flushViolations emits the collected proxy-violation and proxy-connect
// audit entries, one JSON object each, over the report channel (or stderr).
//
// It runs once the workload has exited. It first closes the proxy and waits
// briefly for the connection handlers, so tunnels a server kept open are
// counted for proxy-upload-heavy instead of being missed.
func (p *egressProxy) flushViolations() {
	p.Close()
	drained := make(chan struct{})
	go func() {
		p.handlers.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
	}
	noteProxy()
	for _, v := range p.violationsSnapshot() {
		if v.Type == "proxy-violation" {
			addProxyDenial(v.Target)
		}
		entry := map[string]string{
			"type":    v.Type,
			"target":  v.Target,
			"details": v.Detail,
		}
		if data, err := json.Marshal(entry); err == nil {
			emitAuditLine(data, os.Stderr)
		}
	}
}

// targetAllowed applies the hostname, IP, and port allowlists to a CONNECT /
// proxied request target. Fail closed: with no allowed hosts or IPs every
// target is denied.
func (p *egressProxy) targetAllowed(host string, port int) bool {
	host = normalizeProxyHost(host)
	if p.learning() {
		return host != "" && port > 0 && port <= 65535
	}
	if ip := net.ParseIP(host); ip != nil {
		// An IP literal matches IP and CIDR entries only; a bare "*" host or
		// a wildcard suffix never allows one (cloud metadata endpoints are
		// literals).
		if p.ips[ip.String()] || p.inAllowedNet(ip) {
			return portAllowed(p.ports, port)
		}
		return false
	}
	if p.anyHost {
		return portAllowed(p.ports, port)
	}
	if !p.hasHosts {
		return false
	}
	if p.exact[host] {
		return portAllowed(p.ports, port)
	}
	for _, suffix := range p.suffixes {
		if strings.HasSuffix(host, suffix) {
			return portAllowed(p.ports, port)
		}
	}
	return false
}

// inAllowedNet reports whether a CIDR entry covers ip. Link-local (cloud
// metadata at 169.254.169.254), other cloud metadata addresses, multicast and
// unspecified addresses, and IPv6 forms embedding any of them, are never
// covered by a range, so "0.0.0.0/0" or "::/0" cannot open them; they are
// reachable only through an exact IP-literal entry.
func (p *egressProxy) inAllowedNet(ip net.IP) bool {
	if rangeExcluded(ip) {
		return false
	}
	for _, n := range p.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// metadataIPs are cloud metadata endpoints outside link-local space: Alibaba
// Cloud (100.100.100.200) and AWS IMDS over IPv6 (fd00:ec2::254).
var metadataIPs = map[string]bool{
	"100.100.100.200": true,
	"fd00:ec2::254":   true,
}

var nat64Prefix = net.ParseIP("64:ff9b::")

// embeddedIPv4 returns the IPv4 address an IPv6 address carries in its low 32
// bits as an IPv4-compatible (::a.b.c.d) or NAT64 (64:ff9b::a.b.c.d) form,
// which reach that IPv4 host on networks that route them; nil otherwise.
func embeddedIPv4(ip net.IP) net.IP {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return nil
	}
	compatible := true
	for _, b := range ip16[:12] {
		if b != 0 {
			compatible = false
			break
		}
	}
	if compatible || net.IP(ip16[:12]).Equal(net.IP(nat64Prefix[:12])) {
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	}
	return nil
}

// rangeExcluded reports addresses no CIDR or wildcard entry may open.
func rangeExcluded(ip net.IP) bool {
	excluded := func(ip net.IP) bool {
		return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
			ip.IsUnspecified() || metadataIPs[ip.String()]
	}
	if excluded(ip) {
		return true
	}
	if v4 := embeddedIPv4(ip); v4 != nil {
		return excluded(v4) || v4.IsLoopback()
	}
	return false
}

// wildcardOnly reports whether host is allowed only by a bare "*" entry, not
// by an exact or suffix entry naming it.
func (p *egressProxy) wildcardOnly(host string) bool {
	host = normalizeProxyHost(host)
	if !p.anyHost || net.ParseIP(host) != nil || p.exact[host] {
		return false
	}
	for _, suffix := range p.suffixes {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// portAllowed checks the port gate. An empty explicit list means "standard
// web ports only" — a conservative default that also matches the engine's
// Seatbelt behavior when host pinning is requested without ports.
func portAllowed(ports map[int]bool, port int) bool {
	if len(ports) == 0 {
		return port == 80 || port == 443
	}
	return ports[port]
}

// dialTarget dials host:port by name, so the resolver's own failover across
// A/AAAA records and record TTLs both apply. (An earlier version cached one
// pre-resolved address per allowlisted host to shave connect latency; that
// pinned the first address forever and broke CDN failover, and the latency it
// was working around was in fact the dropped-buffer bug fixed in handleConn.)
func (p *egressProxy) dialTarget(host, portStr string) (net.Conn, error) {
	return p.dialTargetWithin(host, portStr, 15*time.Second)
}

// dialTargetWithin is dialTarget with its own connect timeout. The post-run
// chain fetch dials through it so the same address checks apply under a much
// shorter bound.
func (p *egressProxy) dialTargetWithin(host, portStr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	if !p.learning() && p.wildcardOnly(host) {
		// A bare "*" never allows an IP literal, so it must not reach one
		// through a name either: numeric spellings (2130706433, 0x7f000001),
		// rebinding names (127.0.0.1.nip.io) and localhost resolve to
		// host-local or metadata addresses. Checked per resolved address;
		// an exact IP entry still allows its address.
		d.Control = func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(h)
			if ip == nil {
				return errWildcardLocalTarget
			}
			if p.ips[ip.String()] {
				return nil
			}
			if hostLocalIP(ip) || rangeExcluded(ip) {
				return errWildcardLocalTarget
			}
			return nil
		}
	}
	if p.learning() {
		// Checked per attempted address, after resolution, so a public name
		// that resolves to a host-local address is refused too.
		d.Control = func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(h); ip == nil || hostLocalIP(ip) {
				return errHostLocalTarget
			}
			return nil
		}
	}
	return d.Dial("tcp", net.JoinHostPort(host, portStr))
}

// errWildcardLocalTarget marks an enforce-mode dial refused because a name
// allowed only by a bare "*" resolved to a host-local or metadata address.
var errWildcardLocalTarget = errors.New("wildcard host resolved to a host-local or metadata address")

// errHostLocalTarget marks a learning-mode dial refused because the target
// address belongs to the engine's host rather than the network.
var errHostLocalTarget = errors.New("host-local address refused while learning")

// hostLocalIP reports addresses a learning run must not reach through the
// proxy: loopback, link-local (169.254.0.0/16 holds cloud metadata services),
// unspecified and multicast.
func hostLocalIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func (p *egressProxy) learning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.learn
}

// normalizeProxyHost lower-cases a request host, strips IPv6 brackets and a
// trailing root dot, and canonicalizes IP literals, so allowlist checks and
// recorded targets agree on one spelling per host.
func normalizeProxyHost(host string) string {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// dialFailed answers a client whose upstream dial failed: a learning-mode
// refusal of a host-local address is a policy denial (403 plus a
// proxy-violation entry), anything else a 502.
func (p *egressProxy) dialFailed(conn net.Conn, subject string, err error) {
	if errors.Is(err, errWildcardLocalTarget) {
		p.recordViolationDetail(subject, errWildcardLocalTarget.Error())
		fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nX-Safer-Exec: egress-denied\r\n\r\n")
		return
	}
	if errors.Is(err, errHostLocalTarget) {
		p.recordViolationDetail(subject, "host-local address refused while learning")
		fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nX-Safer-Exec: egress-denied\r\n\r\n")
		return
	}
	fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func (p *egressProxy) recordViolation(subject string) {
	p.recordViolationDetail(subject, "egress target denied by proxy allowlist")
}

func (p *egressProxy) recordViolationDetail(subject, detail string) {
	p.mu.Lock()
	p.violations = append(p.violations, config.AuditEntry{
		Type:   "proxy-violation",
		Target: subject,
		Detail: detail,
	})
	p.mu.Unlock()
}

// recordConnect records an allowed egress target once per host:port as a
// "proxy-connect" audit entry. Only the authority is kept: request paths and
// query strings can carry credentials. This is the egress inventory the proxy
// can see on every platform, including macOS where eBPF URL tracing is absent.
func (p *egressProxy) recordConnect(hostPort, kind string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.connected[hostPort] || len(p.connected) >= maxProxyConnectEntries {
		return
	}
	p.connected[hostPort] = true
	p.violations = append(p.violations, config.AuditEntry{
		Type:   "proxy-connect",
		Target: hostPort,
		Detail: kind,
	})
}

// redactRequestTarget drops the query string, fragment and any userinfo
// ("user:password@") from an absolute-form request target before it is
// written to the audit log.
func redactRequestTarget(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if scheme, rest, ok := strings.Cut(target, "://"); ok {
		authority, path, hasPath := strings.Cut(rest, "/")
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			authority = authority[at+1:]
		}
		target = scheme + "://" + authority
		if hasPath {
			target += "/" + path
		}
	}
	return target
}

func (p *egressProxy) deny(conn net.Conn, subject string) {
	p.recordViolation(subject)
	fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nX-Safer-Exec: egress-denied\r\n\r\n")
}

// handleConn serves one proxy client: a CONNECT tunnel request or an
// absolute-form plain-HTTP proxy request. Anything else is closed (the proxy
// speaks only proxy protocol).
func (p *egressProxy) handleConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReaderSize(conn, 8192)
	requestLine, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	requestLine = strings.TrimRight(requestLine, "\r\n")

	parts := strings.Fields(requestLine)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return
	}

	if parts[0] == "CONNECT" {
		host, portStr, splitErr := net.SplitHostPort(parts[1])
		if splitErr != nil {
			p.deny(conn, "CONNECT "+parts[1])
			return
		}
		port, _ := strconv.Atoi(portStr)
		if !p.targetAllowed(host, port) {
			p.deny(conn, "CONNECT "+parts[1])
			return
		}
		// Consume request headers before responding.
		for {
			line, err := reader.ReadString('\n')
			if err != nil || strings.TrimRight(line, "\r\n") == "" {
				break
			}
		}
		upstream, err := p.dialTarget(host, portStr)
		if err != nil {
			p.dialFailed(conn, "CONNECT "+parts[1], err)
			return
		}
		defer p.track(upstream)()
		target := net.JoinHostPort(normalizeProxyHost(host), strconv.Itoa(port))
		p.recordConnect(target, "connect")
		_ = conn.SetDeadline(time.Time{})
		fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		// Tunnel from `reader`, not `conn`: a client that pipelines its first
		// payload (e.g. the TLS ClientHello) in the same segment as the
		// CONNECT request has already had those bytes pulled into the bufio
		// buffer, and reading the raw conn would drop them.
		var clientSrc, serverSrc io.Reader = reader, upstream
		if p.observeTLS {
			obs := tlsobserve.New(func(h tlsobserve.Handshake) { p.recordTLS(target, h) })
			defer obs.Close()
			clientSrc = obs.ClientReader(reader)
			serverSrc = obs.ServerReader(upstream)
		}
		clientSrc = tlsobserve.HelloReader(clientSrc, func(serverName string, ech bool) {
			p.checkSNI(host, port, target, serverName, ech)
		})
		up, down := p.tunnel(conn, clientSrc, upstream, serverSrc)
		p.recordTraffic(target, up, down)
		return
	}

	// Absolute-form proxy request: GET http://host[:port]/path HTTP/1.1
	if strings.HasPrefix(parts[1], "http://") || strings.HasPrefix(parts[1], "https://") {
		rest := strings.SplitN(parts[1], "//", 2)[1]
		slash := strings.Index(rest, "/")
		hostPort := rest
		path := "/"
		if slash >= 0 {
			hostPort = rest[:slash]
			path = rest[slash:]
		}
		// Userinfo is not part of the destination (and must not be logged).
		if at := strings.LastIndex(hostPort, "@"); at >= 0 {
			hostPort = hostPort[at+1:]
		}
		host, portStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			// No port: a bare name or a bracketed IPv6 literal.
			host = strings.TrimSuffix(strings.TrimPrefix(hostPort, "["), "]")
			if strings.HasPrefix(parts[1], "https://") {
				portStr = "443"
			} else {
				portStr = "80"
			}
		}
		port, _ := strconv.Atoi(portStr)
		if !p.targetAllowed(host, port) {
			p.deny(conn, parts[0]+" "+redactRequestTarget(parts[1]))
			return
		}
		upstream, dialErr := p.dialTarget(host, portStr)
		if dialErr != nil {
			p.dialFailed(conn, parts[0]+" "+redactRequestTarget(parts[1]), dialErr)
			return
		}
		defer p.track(upstream)()
		target := net.JoinHostPort(normalizeProxyHost(host), strconv.Itoa(port))
		p.recordConnect(target, "http")
		p.checkEmbeddedURLs(parts[0], parts[1], host, port)
		_ = conn.SetDeadline(time.Time{})
		// Rewrite the request line to origin-form; the headers and body follow
		// untouched (the Host header the client sent is preserved) — they are
		// still unread in `reader`, so tunneling from `reader` forwards them.
		// Reading the raw conn instead would discard every header the client
		// coalesced into the same segment as its request line, leaving the
		// origin waiting forever for a request it can never complete.
		fmt.Fprintf(upstream, "%s %s %s\r\n", parts[0], path, parts[2])
		up, down := p.tunnel(conn, reader, upstream, upstream)
		p.recordTraffic(target, up, down)
		return
	}
}

// tunnel copies bytes bidirectionally after a successful proxy handshake.
// clientSrc is the client-side reader — the buffered reader the request was
// parsed through, so that any bytes already drawn into its buffer are
// forwarded rather than lost. a is the same client connection, used only for
// writes and for the half-close. serverSrc reads from b, possibly through the
// TLS observer. It returns the bytes copied client to server (up) and server
// to client (down).
func (p *egressProxy) tunnel(a net.Conn, clientSrc io.Reader, b net.Conn, serverSrc io.Reader) (up, down int64) {
	done := make(chan struct{}, 2)
	cp := func(dst io.Writer, src io.Reader, n *int64) {
		*n, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(a, serverSrc, &down)
	go cp(b, clientSrc, &up)
	<-done
	// Closing the second direction unblocks the other copy.
	if tc, ok := a.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	if tc, ok := b.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	<-done
	return up, down
}

// Bounds of the post-run chain fetch: at most maxFetchTargets distinct
// targets, at most fetchConcurrency handshakes at a time, one connection per
// target (dial and handshake together) within fetchTimeout, and the whole
// fetch within fetchBudget. The Node runner kills a run that outlives its own
// timeout (60 s by default), and the fetch happens after the workload
// finished, so the budget keeps a slow server from turning a finished run
// into a timed-out one. Targets the budget does not reach are reported as
// skipped.
const (
	maxFetchTargets  = 64
	fetchConcurrency = 4
	fetchTimeout     = 5 * time.Second
	fetchBudget      = 15 * time.Second
)

// fetchMissingChains gives the engine's own view of the certificates a TLS
// 1.3 server presents. TLS 1.3 encrypts the Certificate message, so the
// proxy saw the handshake parameters of those tunnels but no chain; after
// the workload has exited, the engine opens one handshake of its own per
// distinct target it allowed and observed as TLS 1.3 without a chain, reads
// the presented chain, and closes the connection without sending application
// data. The SNI the workload sent is presented again, and the dial runs
// through the same address checks the proxy applies to its tunnels.
//
// Learning mode never fetches: it observes whatever the command reached, and
// the run must not grow a second footprint over it. Every fetch is reported
// as a tls-fetch audit entry, failures included. The fetched chains are
// appended to the proxy's cipher entries, so the next cipher snapshot
// carries them.
func (p *egressProxy) fetchMissingChains(cfg config.ExecConfig) {
	if !cfg.FetchTLS13Chains || !p.observeTLS || p.learning() {
		return
	}
	p.resolveObservedRoots()
	p.mu.Lock()
	targets := make([]string, 0, len(p.fetchCandidates))
	for t := range p.fetchCandidates {
		targets = append(targets, t)
	}
	candidates := p.fetchCandidates
	p.fetchCandidates = make(map[string]string)
	p.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	sort.Strings(targets)
	if len(targets) > maxFetchTargets {
		warnf("fetch-tls13-chains: more than %d distinct TLS 1.3 targets were observed; fetching the chains of %d and skipping the rest", maxFetchTargets, maxFetchTargets)
		targets = targets[:maxFetchTargets]
	}

	deadline := time.Now().Add(fetchBudget)
	work := make(chan string)
	var wg sync.WaitGroup
	wg.Add(fetchConcurrency)
	for range fetchConcurrency {
		go func() {
			defer wg.Done()
			for target := range work {
				p.fetchChain(target, candidates[target], deadline)
			}
		}()
	}
	for _, t := range targets {
		work <- t
	}
	close(work)
	wg.Wait()
}

// fetchChain performs the engine's own handshake to one target and records
// the chain it is presented, with a tls-fetch audit entry naming the outcome.
func (p *egressProxy) fetchChain(target, serverName string, budgetEnd time.Time) {
	// One bound for dial and handshake together, never past the budget.
	limit := time.Now().Add(fetchTimeout)
	if limit.After(budgetEnd) {
		limit = budgetEnd
	}
	remaining := time.Until(limit)
	if remaining <= 0 {
		p.recordFetch(target, serverName, nil, nil, "", "skipped: the fetch time budget ran out")
		return
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		p.recordFetch(target, serverName, nil, nil, "", fmt.Sprintf("target %q has no port", target))
		return
	}
	conn, err := p.dialTargetWithin(host, portStr, remaining)
	if err != nil {
		p.recordFetch(target, serverName, nil, nil, "", fmt.Sprintf("dial failed: %v", err))
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(limit)
	tconn := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	if err := tconn.Handshake(); err != nil {
		p.recordFetch(target, serverName, nil, nil, "", fmt.Sprintf("handshake failed: %v", err))
		return
	}
	certs := tconn.ConnectionState().PeerCertificates
	// The chain the engine's own handshake fetched is resolved against the
	// trust store too, for the anchor the server does not send. It is
	// recorded as resolved, never as something the fetch was shown.
	var resolved *x509.Certificate
	if !tlsobserve.IsSelfSignedRoot(certs) {
		if roots, err := p.rootPool(); err == nil && roots != nil {
			resolved, _ = tlsobserve.ResolveChainRoot(certs, roots)
		}
	}
	protocol := tlsobserve.VersionName(tconn.ConnectionState().Version)
	p.recordFetch(target, serverName, certs, resolved, protocol, fmt.Sprintf("fetched %d certificate(s) over %s", len(certs), protocol))
}

// recordFetch appends one fetched chain as its own cipher entry and lists
// the fetch in the report. The entry carries the target, the SNI and the
// protocol the fetch negotiated; it names no cipher suite, because the
// engine's ClientHello is not the workload's and its suite is nobody's
// observation of the workload.
func (p *egressProxy) recordFetch(target, serverName string, certs []*x509.Certificate, resolved *x509.Certificate, protocol, outcome string) {
	detail := outcome
	if serverName != "" {
		detail = fmt.Sprintf("server name %q: %s", serverName, outcome)
	}
	if data, err := json.Marshal(map[string]string{
		"type":       "tls-fetch",
		"target":     target,
		"serverName": serverName,
		"details":    detail,
	}); err == nil {
		emitAuditLine(data, os.Stderr)
	}
	if len(certs) == 0 {
		return
	}
	raw := tlsobserve.ChainEntries(certs, tlsobserve.FetchedSource)
	if resolved != nil {
		raw = append(raw, tlsobserve.ChainEntries([]*x509.Certificate{resolved}, tlsobserve.ResolvedRootSource)[0])
	}
	entries := make([]config.CertChainEntry, 0, len(raw))
	for _, cc := range raw {
		entries = append(entries, config.CertChainEntry(cc))
	}
	info := config.CipherInfo{
		Host:        target,
		ServerName:  serverName,
		Protocol:    protocol,
		Chain:       entries,
		ChainSource: "fetched",
		// The engine's own handshake fetched this chain; a different
		// ClientHello can be shown a different one.
		Source: "proxy-fetch",
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ciphers = append(p.ciphers, info)
}
