# Egress control

Network confinement is the hardest dimension of sandboxing because every platform expresses it differently and none of the native primitives speak hostnames. safer-exec layers four mechanisms: deny-all namespaces, port rules, resolved-address pinning, and a local HTTP CONNECT proxy that enforces the hostname allowlist at the moment the application asks for a tunnel. The last one is the only mechanism that is hostname-accurate, and it is the recommended configuration for anything that must reach specific hosts.

## The four layers

```mermaid
flowchart TB
    subgraph L1["Layer 1: no network"]
        N1["disableNetwork: CLONE_NEWNET on Linux,<br>Seatbelt outbound deny on macOS,<br>WFP block on Windows"]
    end
    subgraph L2["Layer 2: port rules"]
        P1["allowPorts: Seatbelt on macOS,<br>Landlock TCP connect/bind on Linux,<br>WFP port filters on Windows"]
    end
    subgraph L3["Layer 3: address pinning"]
        A1["allowHosts resolved by the wrapper,<br>Windows enforces the addresses (WFP),<br>macOS and Linux only the ports"]
    end
    subgraph L4["Layer 4: CONNECT proxy"]
        X1["local proxy on 127.0.0.1,<br>HTTP(S)_PROXY injected,<br>allowlist checked at CONNECT time,<br>native rules confine all egress<br>to the proxy port"]
    end
    L1 --> L2 --> L3 --> L4
```

**Layer 1, disableNetwork.** On Linux the sandbox unshares the network namespace; the target sees no interfaces at all. On macOS Seatbelt denies outbound connections; on Windows the MXC request blocks inbound and outbound.

**Layer 2, port rules.** The only form macOS Seatbelt can express natively. The engine prints the operative limitation on every macOS run with a hostname policy: Seatbelt cannot restrict egress to specific hosts, so with ports alone any host is reachable on the allowed ports. On Linux the rules need kernel 6.7 or later. On an older kernel the engine warns that every host and port is reachable, and `--strict` refuses the run.

**Layer 3, address pinning.** The Node wrapper resolves every allowed hostname through the host resolver before the run and passes the addresses to the engine, which writes native rules for them. Only Windows can pin the addresses, with per-container WFP CIDR rules. Seatbelt and Landlock have no rules for remote addresses, so on macOS and Linux the same policy limits only the ports. Two caveats are inherent. Resolution happens once, at run start, so DNS-based load balancing that rotates addresses mid-run can land on an address outside the pin. And on Windows, pinning an address admits every site that shares it; hostname precision again requires the proxy. The Linux engine auto-allows the well-known ports for resolved destinations when no ports are configured.

**Layer 4, the CONNECT proxy.** With `proxyEgress` the engine starts an HTTP CONNECT proxy bound to 127.0.0.1 on an ephemeral port, injects `HTTP_PROXY`, `HTTPS_PROXY` (and the lowercase and `ALL_PROXY`/`NO_PROXY` variants) into the target's environment, and uses the platform's native rules to make the proxy the only way out: Seatbelt confines all macOS egress to the proxy port; on Linux, Landlock confines connects to the proxy port when the policy names no explicit ports (with explicit ports the native layer would punch holes, so the engine degrades to advisory enforcement and warns); WFP confines the container's egress to the proxy endpoint on Windows, where clients that ignore the proxy variables simply cannot connect.

## CONNECT-time enforcement

The allowlist is compiled once at proxy start. Entries are lowercased and stripped of trailing dots; `*.example.com` becomes a dot-boundary suffix rule; IP literals and CIDRs are kept in separate sets so a literal is never matched by a name rule. Regex host patterns (`~` prefix) are rejected outright, because a CONNECT-time allowlist cannot safely evaluate a regex against a name an attacker controls. The match itself is exact or dot-boundary suffix: `example.com` matches `example.com` and `sub.example.com`, but not `badexample.com` and not `example.com.evil.net`. A refusal answers `HTTP/1.1 403 Forbidden` with an `X-Safer-Exec: egress-denied` header and records a `proxy-violation` audit entry.

Two defenses against allowlist-blind metadata access deserve an analyst's attention. IP literals in the allowlist match only the IP and CIDR sets, never the wildcard, so an entry like `*` does not open `169.254.169.254`. And range matching excludes the standard exfiltration endpoints by construction: link-local, multicast, the unspecified address, AWS's IMDS addresses (IPv4 and the `fd00:ec2::254` IPv6 form), Alibaba's metadata endpoint, and IPv4 embedded in IPv6 (IPv4-compatible and NAT64 spellings). A bare `*` hostname is additionally dial-checked per resolved address at connect time, refusing loopback, host-local and metadata addresses even when a name resolves to them.

The proxy also reads the cleartext TLS handshake through both directions of the tunnel (see [crypto tracing](crypto-tracing.md)), which is where the cipher observation and the client-side SNI callback come from. The client-direction SNI is compared against the CONNECT host, and a mismatch records a `proxy-sni-mismatch` entry: that is domain fronting, tunneling to an allowed host while naming a different one inside TLS. Three more audit-only detectors run on the tunnel content: `proxy-embedded-url` fires when plain-HTTP query parameters or paths carry absolute or scheme-relative URLs naming a different host (the classic "smuggle the real destination in a parameter" pattern), and `proxy-upload-heavy` fires per target when uploads exceed 1 MiB and run at four times the download volume, plus once for a run that is lopsided overall, which is the shape of a data exfiltration. Allowed targets are recorded once as `proxy-connect` entries. After the handshake, the proxy switches to zero-copy passthrough and no longer inspects data.

Under `disableNetwork` the proxy is skipped entirely: no egress means no tunnels to enforce. Learning mode uses the proxy in recording form, because hostnames are only observable at CONNECT time: always on Windows, and with `proxyEgress` on Linux and macOS. The recording proxy allows every public host and still refuses host-local addresses, so a learning run cannot reach a service on the host through it. See [learning mode](observability.md#learning-mode) for what ends up in the policy.

## Listening

Inbound is controlled separately. Listening is blocked by default on every platform; `allowListen` takes IP addresses or `ip:port` strings and becomes bind rules (Seatbelt on macOS, Landlock bind on Linux). Linux limits the TCP port but not the address, so an entry without a port lets the command listen on every port, with a warning, and it needs kernel 6.7 or later. macOS can tell only loopback from all addresses, so another address allows its port on every address with a warning, or an error under strict mode. Windows cannot scope inbound by port: allowing a listener admits private-network inbound generally, and requesting it under strict mode is an error rather than a silent widening. Loopback connections are likewise denied unless allowed with `allowLoopback`, a default that surprises test suites but prevents a compromised target from talking to services on the developer's machine.

## Honest limits

The proxy variables are environment, not law. On macOS and Linux a target that ignores `HTTP(S)_PROXY` and dials directly is still confined by the native rules (all egress to the proxy port only), so the connection fails rather than leaking. On Windows the same holds through WFP. What no layer can do is verify content: an allowed host receives whatever the target sends, and the proxy is not a DLP device. And hostname enforcement is only as honest as the client: the CONNECT hostname and the SNI are both checked, but a client speaking raw TCP to an allowed port on macOS without the proxy hits the port-level wall described above. Detecting the residual signaling channels (timing modulation of CPU and I/O counters, coordination across concurrent runs) is audit-only, reported as entries an analyst judges rather than blocks the engine applies.
