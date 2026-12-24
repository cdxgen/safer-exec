//go:build linux || darwin

package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// outsideServer starts an HTTPS server on an address of this host that is not
// host-local, which the learning proxy would refuse, and returns the address.
func outsideServer(t *testing.T) (ip string, port int) {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		network, ok := address.(*net.IPNet)
		if !ok || network.IP.To4() == nil || hostLocalIP(network.IP) {
			continue
		}
		listener, err := net.Listen("tcp", net.JoinHostPort(network.IP.String(), "0"))
		if err != nil {
			continue
		}
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.Listener.Close()
		server.Listener = listener
		server.StartTLS()
		t.Cleanup(server.Close)
		return network.IP.String(), listener.Addr().(*net.TCPAddr).Port
	}
	t.Skip("needs a network interface other than loopback")
	return "", 0
}

// TestLearnThroughProxy checks that a learning run with proxyEgress learns the
// target from the proxy, and neither the proxy itself nor its variables.
func TestLearnThroughProxy(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("needs curl")
	}
	learn := func(t *testing.T, cfg config.ExecConfig) (config.PolicyFile, string) {
		t.Helper()
		cfg.Cmd, cfg.EnableLearn = curl, true
		out := captureRun(t, cfg)
		_, data, ok := strings.Cut(out, "LEARNED:")
		if !ok {
			t.Fatalf("no learned policy: %q", out)
		}
		data, _, _ = strings.Cut(data, "\n")
		var policy config.PolicyFile
		if err := json.Unmarshal([]byte(data), &policy); err != nil {
			t.Fatalf("%v: %s", err, data)
		}
		return policy, out
	}
	check := func(t *testing.T, policy config.PolicyFile, ip string, port int) {
		t.Helper()
		if !slices.Equal(policy.AllowIPs, []string{ip}) || !policy.ProxyEgress {
			t.Errorf("addresses = %v, proxyEgress = %v, want %s through the proxy", policy.AllowIPs, policy.ProxyEgress, ip)
		}
		if !slices.Equal(policy.AllowPorts, []int{port}) {
			t.Errorf("ports = %v, want %d", policy.AllowPorts, port)
		}
		for _, name := range policy.EnvVars {
			if strings.HasSuffix(strings.ToUpper(name), "_PROXY") {
				t.Errorf("the variable %s was learned", name)
			}
		}
	}

	ip, port := outsideServer(t)
	args := []string{"-sk", "https://" + net.JoinHostPort(ip, strconv.Itoa(port))}

	t.Run("records the target", func(t *testing.T) {
		env := map[string]string{"KEEP": "1"}
		policy, out := learn(t, config.ExecConfig{Args: args, Env: env, ProxyEgress: true, TraceCrypto: true})
		check(t, policy, ip, port)
		if len(env) != 1 {
			t.Errorf("the environment of the run was changed: %v", env)
		}
		if !strings.Contains(out, "TLS_") {
			t.Errorf("the TLS parameters the proxy saw are not reported: %q", out)
		}
	})
	t.Run("without strace", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("strace is only used on Linux")
		}
		t.Setenv("PATH", t.TempDir())
		policy, _ := learn(t, config.ExecConfig{Args: args, ProxyEgress: true})
		check(t, policy, ip, port)
	})
	t.Run("merges into a policy file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(`{"allowHosts": ["example.com"]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		learn(t, config.ExecConfig{Args: args, ProxyEgress: true, PolicyFilePath: path})
		policy, err := config.ReadPolicyFile(path)
		if err != nil {
			t.Fatal(err)
		}
		check(t, *policy, ip, port)
		if !slices.Equal(policy.AllowHosts, []string{"example.com"}) {
			t.Errorf("hosts = %v", policy.AllowHosts)
		}
	})
	t.Run("no proxy with the network disabled", func(t *testing.T) {
		if proxy, err := startLearningProxy(config.ExecConfig{ProxyEgress: true, DisableNetwork: true}); proxy != nil || err != nil {
			t.Errorf("proxy = %v, %v", proxy, err)
		}
	})
}
