# `@cdxgen/safer-exec` Use Cases: Mitigating Supply-Chain Attacks

This document details secure patterns and configurations for using `@cdxgen/safer-exec` to prevent, mitigate, and contain supply-chain attacks when installing or executing dependencies in the **NPM** and **PyPI** ecosystems.

---

## The Threat Landscape: Supply-Chain Vectors

Modern supply-chain attacks target developer environments and build pipelines via compromised or malicious packages. The most common vectors include:

### 1. NPM Lifecycle Scripts (pre/postinstall)

- **Attack Vector**: When `npm install` runs, a dependency specifies a `preinstall`, `install`, or `postinstall` script in its `package.json`. These scripts execute arbitrary shell code.
- **Malicious Behavior**: Reading sensitive host environment variables (e.g. `AWS_ACCESS_KEY_ID`, `NPM_TOKEN`), stealing private keys (`~/.ssh`), writing persistent malware (autostart files), or downloading second-stage executors (e.g. `bun` or custom binaries).
- **Mitigation**: Categorically block execution of arbitrary scripts and enforce zero-leakage policies on the system environment.

### 2. PyPI Malicious setup.py & .pth Imports

- **Attack Vector**: PyPI packages executing via source distributions run `setup.py` (arbitrary Python script) during installation. Additionally, malicious packages can drop `.pth` (Path Configuration) files into Python's `site-packages`, which are executed automatically every time the Python interpreter starts.
- **Malicious Behavior**: Reading secrets, establishing persistence via `.bashrc` modifications, or initiating reverse shells.
- **Mitigation**: Limit package installation to pre-compiled binaries (Wheels only) to prevent compilation-stage script execution, and lock down filesystem write access and socket connections.

### 3. Living-off-the-land Interpreters & In-Memory Shellcode (macOS)

- **Attack Vector**: A postinstall script re-execs a preinstalled, Apple-signed binary that carries a code-signing exemption — `tclsh` (which ships the Ffidl libffi binding plus `http`/`tls`), `wish`, system `perl`/`python3`/`ruby`, `expect`, or the `com.apple.SamplingTools` binaries (`symbols`, `vmmap`, `atos`, ...).
- **Malicious Behavior**: Using `mmap`/`mprotect` to map and execute raw shellcode, or `load`-ing an unsigned dylib (library-validation is exempted), fetched from a remote URL and run **entirely in memory** — invisible to filesystem diffing and to `process-exec` denials, because the interpreter itself is the allowed binary.
- **Mitigation**: `blockInterpreters` denies these binaries (framework-path aware) and starves the Tcl/Tk/Ffidl frameworks of reads; `blockJIT` (Linux) blocks the W^X syscalls outright.

### 4. Loader-Hijack Environment Variables

- **Attack Vector**: A package sets a loader-control variable — `DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`, `DEVELOPER_DIR`, `NODE_OPTIONS`, `PYTHONPATH`, `GIT_SSH_COMMAND` — that the dynamic loader or runtime honors when a later tool starts.
- **Malicious Behavior**: Injecting an attacker dylib/`.so` into an allowed process, or forcing an entitled binary down an insecure external-library fallback path (the CoreSymbolication `DEVELOPER_DIR` chain).
- **Mitigation**: These keys are stripped from the environment by default and only pass through when explicitly named in `allowEnvs`.

### 5. Persistence & Privilege-Escalation Staging

- **Attack Vector**: A confined install writes a payload to an auto-execution location: `~/Library/LaunchAgents`, plugin trees scanned by root daemons, or the world-writable `/usr/local/bin` that system diagnostic tools resolve helpers from.
- **Malicious Behavior**: Surviving the sandbox (login persistence) or having code executed later by a privileged service (local privilege escalation).
- **Mitigation**: `denyPersistenceWrites` makes these locations read-only to the sandboxed process. On Linux the namespace + Landlock allowlist already denies any path not explicitly granted.

---

## Mitigating Supply-Chain Attacks using the CLI

The `@cdxgen/safer-exec` CLI allows wrapping package managers in hardened, platform-native sandboxes.

### Secure NPM / Yarn / PNPM Execution

To safely install npm packages without allowing malicious lifecycle scripts to steal environment credentials, exfiltrate data, or spawn malware:

```bash
# Apply the pre-built npm policy and disable outbound network access after fetching
node npm/src/cli.js --policy=npm --disable-network -- npm install
```

**What this does under the hood:**

- **Filters Environment Variables**: Automatically strips out credentials like `AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, and `NPM_TOKEN` so they cannot be read by dependencies.
- **Blocks Spawning Shells**: Uses `--block-fork` to deny the generation of subprocesses or execution of unauthorized shells.
- **Overrides Configurations**: Automatically sets `npm_config_ignore_scripts=true` to instruct npm directly not to run lifecycle hooks.

---

### Secure PyPI / pip Execution

To install Python dependencies securely:

```bash
# Apply the PyPI policy to enforce Wheel-only downloads and block system-level subprocess forks
node npm/src/cli.js --policy=pypi -- pip install -r requirements.txt
```

**What this does under the hood:**

- **Forces Wheel-Only Installation**: Injects `PIP_ONLY_BINARY=:all:` to prevent downloading source packages (`.tar.gz`) that execute code via `setup.py`.
- **Restricts Workspace Mutations**: Allows writes only to the designated virtual environment directory (`.venv`) and caches, protecting user profiles (`~/.bashrc`, etc.) from persistent edits.
- **Prevents Execution Escapes**: Denies executing arbitrary external utilities (`blockExec: ['*']`) and blocks system forks (`blockFork: true`).

---

## Programmatic Library API Usage

You can embed `@cdxgen/safer-exec` directly in your dev tools, task runners, or automation servers.

### Safe NPM Execution

```javascript
import { SaferExec } from "@cdxgen/safer-exec";

// Execute a clean package installation
const runner = new SaferExec()
  .applyPolicy("npm")
  .disableNetwork() // categorical network block
  .workingDir(process.cwd());

const result = await runner.run("npm", ["install"]);

if (result.exitCode === 0) {
  console.log("Dependencies installed securely.");
} else {
  console.error(
    "Installation aborted or sandbox blocked execution:",
    result.stderr,
  );
}
```

### Safe PyPI/Python Run

```javascript
import { SaferExec } from "@cdxgen/safer-exec";
import { join } from "node:path";

const runner = new SaferExec()
  .applyPolicy("pypi")
  .workingDir(process.cwd())
  // Custom workspace restrictions
  .readPaths(join(process.cwd(), "pyproject.toml"))
  .writePaths(join(process.cwd(), ".venv"));

// Run pip install
const result = await runner.run("pip", ["install", "-r", "requirements.txt"]);

if (result.exitCode !== 0) {
  console.error(
    "pip install failed or was blocked. System integrity preserved!",
  );
}
```

### Advanced Isolation: Zero-Trust Wildcard Execution Control

To guarantee a process can _never_ spawn secondary compilers, curl exfiltrators, or scripting runtimes:

```javascript
import { SaferExec } from "@cdxgen/safer-exec";

const runner = new SaferExec()
  .blockFork() // Block all process forks
  .blockExec("*") // Deny execution of all external programs
  .run("node", ["app.js"]);
```

This forces the process to run entirely within its single initial memory space and denies any `child_process` execution attempts.

### Defense-in-Depth: Block LOLBins, In-Memory Shellcode, and Persistence

Layer the anti-evasion controls on top of exec/fork blocking. This combination
closes the in-memory and living-off-the-land paths that survive a pure
`blockExec`/`blockFork` policy:

```javascript
import { SaferExec } from "@cdxgen/safer-exec";

const result = await new SaferExec()
  .applyPolicy("npm") // already sets blockInterpreters + denyPersistenceWrites
  .blockFork()
  .blockExec("*") // no external programs
  .blockInterpreters() // no tclsh/perl/python/ruby/SamplingTools loading in-memory shellcode (macOS)
  .denyPersistenceWrites() // no LaunchAgents / plugin / /usr/local/bin drops
  .run("npm", ["ci"]);
```

```bash
# CLI equivalent
safer-exec --policy=npm --block-fork --block-interpreters --deny-persistence-writes -- npm ci
```

### Hardening an Untrusted Native Binary (Linux W^X)

For a binary that must run but should never generate executable code at runtime
(no JIT), enforce W^X at the syscall level. `mprotect(PROT_EXEC)`, `mmap` with
`PROT_WRITE|PROT_EXEC`, and `memfd_create` are denied, defeating in-memory
shellcode loaders:

```javascript
import { SaferExec } from "@cdxgen/safer-exec";

const result = await new SaferExec()
  .disableNetwork()
  .blockFork()
  .blockJIT() // Linux W^X; do NOT use for V8/JVM/LuaJIT workloads
  .readPaths("/usr/lib", "/lib")
  .run("/opt/vendor/analyzer", ["--scan", "./src"]);
```

```bash
safer-exec --block-jit --disable-network -- /opt/vendor/analyzer --scan ./src
```

### Allowing a Loader-Control Variable Deliberately

Loader-control variables are stripped by default. When an instrumentation harness
genuinely needs one (e.g. a profiler dylib), name it in `allowEnvs` — the single,
auditable opt-in:

```javascript
import { SaferExec } from "@cdxgen/safer-exec";

const result = await new SaferExec()
  .env("DYLD_INSERT_LIBRARIES", "/opt/profiler/libprofile.dylib")
  .allowEnvs("DYLD_INSERT_LIBRARIES") // without this, the variable is dropped
  .run("/usr/bin/myapp", []);
```

---

## Standalone Binary in CI/CD Pipelines (Zero-Dependency Sandboxing)

In CI/CD environments (like GitHub Actions or Azure Pipelines), you can use the pre-built standalone binaries to execute untrusted scripts or package installers (e.g. `npm install`, `pip install`) with zero dependencies on Node.js or global package installations.

### 1. GitHub Actions Integration

Use this pattern to securely install dependencies during a workflow run:

```yaml
name: Secure Build
on: [push]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Download & Verify safer-exec Standalone Binary
        run: |
          VERSION="0.5.0"
          # Download standalone binary and SHA checksum
          curl -L -O "https://github.com/cdxgen/safer-exec/releases/download/v${VERSION}/safer-exec-linux-amd64"
          curl -L -O "https://github.com/cdxgen/safer-exec/releases/download/v${VERSION}/safer-exec-linux-amd64.sha256"

          # Verify checksum integrity
          sha256sum -c safer-exec-linux-amd64.sha256
          chmod +x safer-exec-linux-amd64
          mv safer-exec-linux-amd64 /usr/local/bin/safer-exec

      - name: Secure dependency installation
        run: |
          # Run npm install using the pre-built npm policy preset
          safer-exec --policy=npm -- npm install
```

### 2. Azure Pipelines Integration

Apply the same protection inside Azure Pipelines:

```yaml
trigger:
  - main

pool:
  vmImage: "ubuntu-latest"

steps:
  - checkout: self

  - script: |
      VERSION="0.5.0"
      curl -L -o safer-exec "https://github.com/cdxgen/safer-exec/releases/download/v$(VERSION)/safer-exec-linux-amd64"
      curl -L -o safer-exec.sha256 "https://github.com/cdxgen/safer-exec/releases/download/v$(VERSION)/safer-exec-linux-amd64.sha256"
      sha256sum -c safer-exec.sha256
      chmod +x safer-exec
      sudo mv safer-exec /usr/local/bin/
    displayName: "Install safer-exec Standalone"

  - script: |
      safer-exec --policy=npm -- npm install
    displayName: "Secure npm install"
```

Using the standalone binary ensures that even if Node.js or other tools are not yet configured on the runner, process sandboxing works out of the box.

Releases from 2.0.0 on also have a smaller file, `safer-exec-linux-amd64-bun`, that is compiled by Bun and starts sooner. See [Standalone SEA Binaries](README.md#standalone-sea-binaries) for the differences.

With a standalone binary of version 1.4.5 or earlier on a Linux runner that several users share, set `CAXA_TEMP_DIR` to a directory that only the job can write to. The README explains [why](README.md#where-a-standalone-binary-unpacks).

---

## Dynamic Library Tracing for SBOM Generation

Software Bill of Materials (SBOM) generation often relies on static analysis, which can miss dynamically loaded libraries (`dlopen`-ed shared objects or platform-specific frameworks). `@cdxgen/safer-exec` supports dynamic library tracing to capture libraries loaded at runtime, enabling more complete and accurate SBOMs.

### How it Works

When `traceLibraries()` is enabled:

1. On **glibc Linux**, `safer-exec` injects a precompiled `rtld-audit` helper using `LD_AUDIT`. The helper intercepts runtime linker actions (specifically `la_objopen`) and reports every loaded `.so` library.
2. On **musl Linux (Alpine)**, `safer-exec` runs an active process maps monitor that periodically scans `/proc/<pid>/maps` of the parent and all spawned subprocesses.
3. On **macOS**, `safer-exec` parses Seatbelt audit logs under the `file-read` event type matching `.dylib` or `.framework` paths.
4. On **Windows**, the engine records image-load events from an ETW session it runs outside the container and reports every DLL (and other loadable image, such as a Node.js addon) the workload's processes load. Each entry's `details` names the first process that loaded it. The session needs an elevated prompt or the Performance Log Users group.

In all cases, library loads are streamed to `stderr` as JSON lines:

```json
{"type":"lib-load","target":"/lib/x86_64-linux-gnu/libc.so.6"}
{"type":"lib-load","target":"/usr/lib/x86_64-linux-gnu/libcrypto.so.3"}
```

### JSON Structure

Each entry consists of:

- `type`: "lib-load" (identifies the event as a dynamic library loading event).
- `target`: Absolute path to the shared library (`.so`, `.dylib`, `.dll`, or framework path).

### CLI Example: Collecting Library Traces

Run the command with dynamic library tracing enabled, directing standard output and audit logs accordingly:

```bash
# Execute node app.js and capture library loads from stderr
node npm/src/cli.js --trace-libraries -- node app.js 2> raw_audit.log
```

You can filter and extract the dynamic libraries using standard tools like `jq`:

```bash
# Filter and extract library paths into a clean JSON list
grep '{"type":"lib-load"' raw_audit.log | jq -s 'map(.target) | unique' > dynamic_libraries.json
```

### Programmatic Example: Generating Dependency Artifacts

You can consume these events programmatically using the Node.js API:

```javascript
import { SaferExec } from "@cdxgen/safer-exec";

const result = await new SaferExec()
  .traceLibraries()
  .enableAudit()
  .run("node", ["app.js"]);

if (result.auditLog) {
  // Filter for dynamic library loads
  const loadedLibraries = result.auditLog
    .filter((event) => event.type === "lib-load")
    .map((event) => event.target);

  console.log("Dynamically loaded libraries detected:", loadedLibraries);
  // Example output: ["/usr/lib/libsqlite3.dylib", "/usr/lib/libz.1.dylib"]

  // These paths can then be translated into SPDX/CycloneDX external references
  // or added as components to the SBOM.
}
```

---

## HTTPS URL Tracing (`--trace-http-urls`)

### Overview

`--trace-http-urls` attaches eBPF uprobes to TLS write functions (`SSL_write` in OpenSSL/BoringSSL, `gnutls_record_send` in GnuTLS, `crypto/tls.(*Conn).Write` in Go binaries) to capture plaintext HTTP/1.x and HTTP/2 request headers **as the program hands them over for encryption**. Unlike a network proxy or MITM approach, this requires no CA certificate and no modification of the target process.

### Prerequisites

| Requirement      | Detail                                                                                                                                        |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| **Linux only**   | eBPF uprobes are a Linux kernel feature. macOS and other platforms gracefully skip this feature.                                              |
| **Kernel ≥ 5.8** | BPF ring buffer (`BPF_MAP_TYPE_RINGBUF`) was introduced in 5.8.                                                                               |
| **Architecture** | `amd64` and `arm64` only. Other architectures fall back gracefully.                                                                           |
| **Privileges**   | `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN` in the init user namespace, or `root`. On most systems this means running with `sudo`.                              |
| **TLS library**  | OpenSSL / BoringSSL (`libssl.so`, or linked into the command), GnuTLS (`libgnutls.so`), or a Go binary with its symbol table.                   |
| **HTTP version** | HTTP/1.x and HTTP/2.                                                                                                                          |

Install `bpftrace` (optional, for independent verification):

```bash
# Ubuntu/Debian
sudo apt-get install -y bpftrace

# Fedora/RHEL
sudo dnf install -y bpftrace
```

### JSON Audit Entry Shape

Each captured HTTP/1.x request emits one JSON line to stderr:

```json
{
  "type": "http-request",
  "method": "GET",
  "host": "registry.npmjs.org",
  "path": "/express",
  "protocol": "https",
  "port": 443,
  "query": "q=react",
  "body": "payload",
  "source": "ssl_write_uprobe",
  "pid": 12345
}
```

| Field      | Type     | Description                                                                                                 |
| ---------- | -------- | ----------------------------------------------------------------------------------------------------------- |
| `type`     | `string` | Always `"http-request"`                                                                                     |
| `method`   | `string` | HTTP verb: `GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`, `CONNECT`, `TRACE`                   |
| `host`     | `string` | Value of the HTTP `Host` header (e.g. `"registry.npmjs.org"`)                                               |
| `path`     | `string` | Request-target path (e.g. `"/express"`, `"/-/npm/v1/security/advisories/bulk"`)                             |
| `protocol` | `string` | The protocol used: `"http"` or `"https"`                                                                    |
| `port`     | `number` | The TCP port of the request (e.g. `443` or parsed from the host header)                                     |
| `query`    | `string` | Optional URL query parameters string (e.g. `"q=react"`)                                                     |
| `body`     | `string` | Optional POST/PUT request body payload (truncated at 1024 bytes)                                            |
| `source`   | `string` | TLS library intercepted: `"ssl_write_uprobe"` (OpenSSL), `"go_tls_uprobe"` (Go), `"gnutls_uprobe"` (GnuTLS) |
| `pid`      | `number` | Host PID of the process that made the request                                                               |

In `--learn` mode the same entries are deduplicated and written to the `httpAccess` array of the generated policy file:

```json
{
  "httpAccess": [
    {
      "method": "GET",
      "host": "registry.npmjs.org",
      "path": "/express",
      "protocol": "https",
      "port": 443,
      "query": "q=react",
      "body": "payload",
      "source": "ssl_write_uprobe"
    },
    {
      "method": "GET",
      "host": "registry.npmjs.org",
      "path": "/lodash",
      "protocol": "https",
      "port": 443,
      "source": "ssl_write_uprobe"
    }
  ]
}
```

### CLI Examples

```bash
# Capture HTTPS URLs made by npm install (HTTP/1.1 forced to bypass HTTP/2)
sudo safer-exec --policy npm --trace-http-urls --audit -- npm install

# Capture URLs and record into a reusable policy file
sudo safer-exec --learn --learn-output policy.json --trace-http-urls -- npm install

# Verify the uprobe fires independently using bpftrace
sudo bpftrace -e 'uprobe:/usr/lib/x86_64-linux-gnu/libssl.so.3:SSL_write {
  printf("SSL_write pid=%d len=%d\n", pid, (int64)arg2);
}'
```

### JavaScript API Examples

```js
import { SaferExec } from "@cdxgen/safer-exec";

// Audit mode: capture all HTTPS requests as structured audit entries
const result = await new SaferExec()
  .applyPolicy("npm")
  .traceHTTPURLs()
  .enableAudit()
  .run("npm", ["install"]);

// Filter http-request entries from the audit log
const httpRequests = result.auditLog.filter((e) => e.type === "http-request");
console.log(httpRequests);
/* Output:
[
  { type: 'http-request', method: 'GET', host: 'registry.npmjs.org',
    path: '/express', protocol: 'https', port: 443, source: 'ssl_write_uprobe', pid: 12345 },
  { type: 'http-request', method: 'GET', host: 'registry.npmjs.org',
    path: '/-/npm/v1/security/advisories/bulk', protocol: 'https', port: 443, source: 'ssl_write_uprobe', pid: 12346 }
]
*/
```

```js
// Learn mode: capture unique URLs into a reusable policy file
const learnResult = await new SaferExec()
  .applyPolicy("npm")
  .traceHTTPURLs()
  .enableLearn()
  .policyFile("./npm-policy.json")
  .run("npm", ["install"]);

// The generated policy.json will contain:
// { "httpAccess": [{ "method": "GET", "host": "registry.npmjs.org", ... }] }
```

### Enforcing Fine-grained URL Access Control

When `traceHTTPURLs()` is enabled on Linux, you can enforce URL-level access control. This applies the observed HTTP requests against a list of allow rules, surfacing any violations in the audit log. Ports declared in URL rules are automatically added to the Landlock network allowlist.

```bash
# Allow only specific URL prefixes and wildcards
sudo safer-exec --trace-http-urls \
  --allow-url="https://registry.npmjs.org/-/npm/v1/" \
  --allow-url="https://*.npmjs.org" \
  --audit -- npm install
```

```javascript
import { SaferExec } from "@cdxgen/safer-exec";

const result = await new SaferExec()
  .traceHTTPURLs()
  .allowUrls("https://registry.npmjs.org/-/npm/v1/", "https://*.npmjs.org", {
    protocol: "https",
    host: "~^api\\\\.github\\\\.com$",
    methods: ["GET"],
  })
  .enableAudit()
  .run("npm", ["install"]);
```

### Troubleshooting

| Symptom                                       | Cause                                                                | Fix                                                                                                       |
| --------------------------------------------- | -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `http-trace: eBPF HTTP tracing not supported` | Missing `CAP_BPF`/`CAP_PERFMON`, kernel < 5.8, or unsupported arch   | Run with `sudo`; upgrade kernel                                                                           |
| Empty `auditLog` despite HTTP activity        | The program contains a TLS library without symbols                   | The TLS version and suite are still reported with `--trace-crypto`; use `--proxy-egress` to record hosts  |
| `pivot_root failed, falling back to chroot`   | `readPaths` includes `/` (entire root bind-mounted over tmpfs)       | Use specific paths via a policy preset instead of `readPaths: ["/"]`                                      |
| `crypto-trace: ... without TLS details`       | The handshake was read through io_uring or another untraced call     | Add `--proxy-egress`, which reads the handshake itself                                                    |
| `http-trace: the kernel refused the probes`   | The engine lacks `CAP_SYS_ADMIN`                                     | Run with `sudo`, or grant it with the `setcap` command in the README                                      |
| Crypto operations missing                     | The program contains its own crypto library                          | Only calls to the system's `libcrypto` are counted, with `--crypto-probe-mode=operations`                 |
