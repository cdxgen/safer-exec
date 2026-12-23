# Crypto tracing and CBOM

Supply chain attacks increasingly hide in cryptographic behavior: a package that negotiates a weak cipher, ships its own crypto library, or phones home over TLS with a pinned key. safer-exec observes cryptography from three directions, TLS handshakes seen at the egress proxy on every platform, eBPF uprobes on the TLS libraries themselves on Linux, and ETW image-load events naming crypto DLLs on Windows, and folds all of it into one result plus a CycloneDX CBOM document. A verified example from a macOS run through the proxy:

```json
{"type":"crypto-cipher","protocol":"TLSv1.3","ianaName":"TLS_CHACHA20_POLY1305_SHA256",
 "ianaId":4867,"keyExchange":"ECDHE","group":"x25519","encryption":"CHACHA20",
 "hash":"SHA256","mode":"POLY1305","bits":256,"serverName":"example.com",
 "offeredGroups":["x25519","secp256r1","secp384r1","secp521r1"],
 "keyShareGroups":["x25519"],"pqOutcome":"not-offered","source":"proxy",
 "clientHelloBytes":316}
```

The same data lands in `result.crypto.ciphers`, and `--cbom-output` writes the CBOM. Both are fed by three collectors, described below in increasing order of platform specificity.

## TLS observation at the proxy

The egress proxy tees both directions of every CONNECT tunnel through passive readers before switching to zero-copy passthrough for the data phase. The parser in `internal/tlsobserve` walks the record layer and the cleartext handshake messages: ClientHello, ServerHello, Certificate (TLS 1.2 and earlier), ServerKeyExchange and ServerHelloDone. Per tunnel it records the server name (the outer name when Encrypted ClientHello is in play), negotiated version and cipher suite, key exchange group, offered groups in offer order, key share groups, the TLS 1.2 finite-field DHE prime size, the server's leaf key and certificate signature, and the full presented certificate chain with DER bytes. Budgets keep a hostile peer from exhausting the parser: 64 KiB of client hello, 256 KiB of server hello, at most ten certificates and 64 KiB of chain bytes. GREASE values are filtered from group lists.

HelloRetryRequest is recognized by its fixed 32-byte random value. A second ClientHello after a retry contributes only its key share groups, and the ChangeCipherSpec that TLS 1.3 sends as a middlebox-compatibility gesture is ignored rather than treated as end-of-cleartext. Post-quantum groups are named from the IANA registry: MLKEM512, MLKEM768 and MLKEM1024, the hybrids SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024 and curveSM2MLKEM768, and the pre-standard X25519Kyber768Draft00. The outcome is classified per connection as `negotiated`, `server-declined` (the client offered post-quantum, the server chose classical) or `not-offered`.

Certificate parsing produces RFC 4514 subject and issuer names, lowercase-hex serials, validity windows, signature algorithm name and OID, SHA-256 fingerprints of the whole certificate and of the SPKI (plus the RFC 7469 base64 pin form), key identity such as RSA-2048, ECDSA-P256, Ed25519 or an ML-DSA/SLH-DSA/ML-KEM name read from the SPKI OID, and self-signed status verified by actually checking the self-signature. Post-quantum certificate algorithm names come from an OID table maintained in the code, never from the local Go release's x509 knowledge, so a chain using a certificate algorithm newer than the build toolchain still names correctly.

Because TLS 1.3 encrypts the server's Certificate message, tunnels negotiated at TLS 1.3 record no chain. With `--fetch-tls13-chains`, the engine fetches one handshake of its own after the run for each allowed TLS 1.3 target: at most 64 targets, four concurrent handshakes, five seconds per target, a 15-second total budget so the fetch cannot outlive the runner's timeout. Learning mode and denied targets never fetch. Every fetch attempt emits a `tls-fetch` audit entry, and fetched chains are recorded with the source `fetched-tls` so an analyst can tell the workload's view from the engine's. Observed chains are additionally resolved against the system trust store: when the server did not present a self-signed root, the engine verifies the chain against an intermediate pool at the midpoint of the chain's common validity window (so expired but intact chains still name their anchor) and appends the anchor with source `resolved-root`.

## eBPF tracing on Linux

The Linux tracer (`internal/httptrace`) attaches uprobes and uretprobes to the TLS libraries found on the host. HTTP capture hooks `SSL_write` and `SSL_write_ex` on OpenSSL and BoringSSL, `gnutls_record_send` on GnuTLS, and `crypto/tls.(*Conn).Write` inside Go binaries, the last found by scanning the target binary for mangled symbol spellings and read through the Go register ABI (receiver in rax, slice data in rbx, length in rcx on amd64). Cipher capture hooks `SSL_get_current_cipher`, `SSL_CIPHER_get_name`, `SSL_CIPHER_get_bits` and `SSL_get_version` on libssl, with entry uprobes stashing arguments into a per-thread hash map so the exit uretprobes never read registers directly, a pattern that keeps the verifier happy on stripped or older runner kernels. A raw fallback path hooks libc `read`, `recv` and their syscall tracepoints and parses ClientHello and ServerHello bytes directly, including SNI extraction, for stacks none of the symbol probes cover. Crypto-operation uprobes on libcrypto (the MD5, SHA family and AES key-setup entry points) feed the `operations` view when `cryptoProbeMode` is `operations`.

Requests and handshakes travel through separate ring buffers, and a client such as Node.js hands its request to `SSL_write` before the handshake has finished, so a live `http-request` audit entry can appear without its cipher. The `crypto-cipher` entries, the crypto result and the CBOM do not depend on that order: after the command exits, the tracer detaches its probes, reads both ring buffers to the end and only then matches each request with the suite its process negotiated.

Events carry the SSL object pointer as the connection id, which keys per-connection HPACK decoders for HTTP/2 and joins the four cipher probe results into one record in userspace. Every program reads a compile-time constant 4096 bytes so the verifier accepts the pointer arithmetic from kernel 5.8 onward, and the loader retries collection without the optional programs if the verifier rejects uretprobe argument reads. Requirements: kernel 5.8 or later, `CAP_BPF` and `CAP_PERFMON` in the initial user namespace. The pre-compiled objects for amd64 and arm64 are embedded in the engine binary.

HTTP reconstruction handles both protocol generations: request-line parsing for HTTP/1.x (method, path, query, host over the first 64 header lines, body capped at 1024 bytes) and HTTP/2 frame walking with a real HPACK decoder per connection, including PADDED and PRIORITY stripping and CONTINUATION continuation. This is the machinery behind `--trace-http-urls` and the Linux `allowUrls` rules, which can match host, port, path prefix or glob, regex, protocol, and method.

## ETW tracing on Windows

`internal/dlltrace` runs a real-time ETW session on Microsoft-Windows-Kernel-Process (keywords 0x10 and 0x40, level 4) and attributes image-load events to the workload's process tree. Attribution models processes as lifetimes so a reused PID does not inherit a traced verdict, sorts events stably because real-time ETW delivers per-CPU buffers out of order, and matches the root by PID and parent PID with a fallback for a lost start event. Loads are reported for the first process that loaded each path, excluding the root's own binary and each process's own image, and kernel object paths are mapped to drive letters through `QueryDosDevice`. Recognized crypto modules, Windows CNG (bcrypt, ncrypt, SymCrypt), Schannel, crypt32, OpenSSL, NSS, GnuTLS, Mbed TLS, wolfSSL, libsodium, Botan and Crypto++ among others, become `crypto-library` records with the version read from the DLL's version resource. The session needs an elevated process; the engine skips tracing gracefully otherwise, and stale sessions from a dead engine are stopped at startup.

## The CBOM document

`--cbom-output` produces a CycloneDX document at spec 1.7 that also validates against 1.6, because it uses only the field set the two schemas share, and the test suite validates it against both vendored schemas. The structure:

- One `application` component for safer-exec in `metadata.tools`.
- `library` components for each crypto library, with the library path as occurrence evidence.
- `cryptographic-asset` components for algorithms (with primitive, parameter set, mode, crypto functions, classical and NIST quantum security levels, and the algorithm OID), for the TLS protocol (with cipher suites referring to algorithms by bom-ref and 0x-prefixed identifiers), for certificates (subject, issuer, validity, the SPKI reference, plus properties for the SPKI hash, the whole-DER fingerprint, the role root, intermediate or leaf, self-signed status, and signature algorithm with OID), and for public keys.
- A `dependencies` section linking each library to the algorithms and protocol it provides, the protocol to the certificates it presented, and each certificate to its public key.

Hybrid key exchanges are split honestly: `X25519MLKEM768` becomes one ML-KEM component and one x25519 component, while the pre-standard `X25519Kyber768Draft00` produces no KEM component (no OID exists for the draft) and instead flags the protocol with a `preStandardHybrid` property. A run of the example above produced exactly this shape: ChaCha20-Poly1305 with OID 1.2.840.113549.1.9.16.3.18, SHA-256, x25519, and a TLS 1.3 protocol component whose single cipher suite references all three by bom-ref.

Bom-refs are built with the same escaping rules cdxgen uses (JavaScript's `encodeURIComponent` re-implemented in Go), so documents from the two tools cross-reference. Occurrence locations are `tls://<host>` for observed chains and `fetched-tls://<host>` for fetched ones, which lets a distrusted key resolve back to the servers that presented it.

## Cipher policy checks

`allowCiphers` is an audit, not a block: by the time a cipher is known the connection has already been made, and the engine says so. The check compares both the OpenSSL-style name and the IANA name against the policy list and emits `cipher-violation` entries for mismatches, so a policy may use either spelling. FIPS detection reads the platform's FIPS indicators and `strictFIPS` turns a detected-FIPS-with-noncompliant-connection combination into a `fips-violation` entry.

One honest limitation of the pointer-based correlation deserves an analyst's attention: the join between `SSL_get_current_cipher` results and their SSL object relies on pointer magnitudes, and two cipher objects whose addresses agree in the lower 32 bits would collide. The raw-handshake fallback keys connections by buffer address, so per-connection identity on that path is approximate. Treat single-connection cipher results as reliable and high-volume aggregated results as statistical.
