package learner

import (
	"maps"
	"testing"
)

// TestUseProxy checks that connections to the egress proxy are not learned,
// and that those to the same port of another host are.
func TestUseProxy(t *testing.T) {
	l := New()
	l.UseProxy(40123, nil)
	for _, line := range []string{
		`connect(5, {sa_family=AF_INET, sin_port=htons(40123), sin_addr=inet_addr("127.0.0.1")}, 16) = 0`,
		`connect(5, {sa_family=AF_INET6, sin6_port=htons(40123), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::ffff:127.0.0.1", &sin6_addr), sin6_scope_id=0}, 28) = -1 EINPROGRESS`,
		`connect(6, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("192.0.2.1")}, 16) = 0`,
	} {
		l.parseStraceLine(line)
	}
	if !maps.Equal(l.allowIPs, map[string]bool{"192.0.2.1": true}) || !maps.Equal(l.allowPorts, map[int]bool{8443: true}) {
		t.Errorf("learned addresses %v and ports %v", l.allowIPs, l.allowPorts)
	}
}
