# @cdxgen/safer-exec

OS-level sandboxing with tracing, auditing, and learning mode for arbitrary binaries.

On macOS the Go binary generates Seatbelt profiles and runs commands through `sandbox-exec`. On Linux it uses namespace isolation, bind mounts, `pivot_root`, seccomp-bpf filters, Landlock network and filesystem confinement, and cgroup v2 resource quotas (memory, CPU, PID, IO). On Windows it runs commands inside a [Microsoft eXecution Container (MXC)](https://github.com/microsoft/mxc), which hides every path you have not granted and filters network traffic per container, and applies the resource limits through a Windows job object (see [Windows](#windows-microsoft-execution-container)). OpenBSD support is available via `unveil(2)` and `pledge(2)`.

## Install

```bash
npm install @cdxgen/safer-exec
```

## CLI

The CLI provides terminal access to all sandbox features.

```bash
# Run with a built-in policy
safer-exec --policy=npm -- npm install

# Resource limits
safer-exec --max-memory=512 --max-cpu=1.0 -- npm run build
safer-exec --max-read-iops=1000 --max-write-bps=104857600 -- npm install

# Disable network, enable auditing
safer-exec --disable-network --audit -- cat package.json

# Filesystem diffing
safer-exec --diff --write-path=/tmp -- sh -c "echo hello > /tmp/out.txt"

# Learning mode
safer-exec --learn --learn-output=policy.json -- npm install

# Fork and exec control
safer-exec --allow-exec=node --allow-exec=npx --allow-exec=sh -- npm run build
safer-exec --block-exec=sh -- npm install
safer-exec --block-fork -- npm install
safer-exec --trace-exec -- npm install

# Block Apple-signed scripting engines / sampling tools that can load in-memory
# shellcode or unsigned dylibs (tclsh, wish, perl, system python, ruby, vmmap, ...)
safer-exec --block-interpreters -- npm install

# Deny writes to persistence locations (LaunchAgents, plugin loaders, /usr/local/bin, ...)
safer-exec --deny-persistence-writes -- npm install

# Block W^X / JIT syscalls at the syscall level (Linux; breaks V8/JVM/LuaJIT)
safer-exec --block-jit -- ./run-untrusted-binary

# Pass through specific environment variables from the host (environment is sanitized by default).
# Loader-control vars (DYLD_*, LD_*, NODE_OPTIONS, DEVELOPER_DIR, ...) are stripped unless named here.
safer-exec --allow-envs=VAR1,VAR2 -- npm install

# Give the command the standard input of safer-exec (default: end of file)
producer | safer-exec --stdin --timeout=0 -- ./engine | consumer

# Process lifecycle control (Linux only)
safer-exec --die-with-parent -- npm install
safer-exec --new-session -- npm install

# Ephemeral writable overlays (Linux only)
safer-exec --tmp-overlay=/tmp/cache -- npm install

# Concurrent sandbox coordination
safer-exec --lock-file=/var/run/build.lock -- npm run build

# Stack additional seccomp filters (Linux only)
safer-exec --seccomp-filter=/etc/safer-exec/custom.bpf -- npm install

# Enable fd-based bind mounts for TOCTTOU safety (Linux only)
safer-exec --bind-use-fd -- npm install

# Hostname-pinned egress via the local proxy
safer-exec --proxy-egress --allow-host=registry.npmjs.org -- npm install

# Disable default /dev setup
safer-exec --no-set-up-dev -- npm install

# Validate Seatbelt profile syntax (macOS)
safer-exec --validate-profile -- cat /etc/hosts

# Policy composition — extend a built-in policy
echo '{"extends":"npm","allowHosts":["custom.registry.com"]}' > custom.json
safer-exec --policy-file=custom.json -- npm install

# Diagnostics mode — probe OS capabilities and feature support
safer-exec diagnostics

# Isolate home directory with tmpfs
safer-exec --protect-home=tmpfs -- npm test

# Enable private /tmp
safer-exec --private-tmp --write-path=/tmp -- sh -c "echo test > /tmp/out.txt"

# Use exclusive file locks for serialized installs
safer-exec --lock-file-exclusive=/var/lock/npm-install -- npm install

# Stack a Kafel seccomp policy (opt-in)
safer-exec --seccomp-policy="ALLOW openat, read, write; DEFAULT KILL" -- cat /etc/hostname

# Bind a pre-opened FD into the sandbox
safer-exec --bind-fd=3:/dev/host-tty:ro -- tty
```

Full help: `safer-exec --help`.

## Agentic Harness Hooks (Claude Code, Codex, ZCode, Gemini CLI, Cursor, droid, Copilot CLI, OpenCode)

safer-exec can run as a **pre/post tool hook** inside agentic coding harnesses to
track and audit every tool activity — file IO, network targets, command exec —
and to actually **execute Bash commands inside the OS sandbox** with filesystem
diffing and violation auditing. It also **imports each harness's own permission
config** and converts it into a safer-exec policy, so an existing ruleset keeps
working (and gets _stronger_: token gaps like `sh -c 'curl …'` slipping past
`Bash(curl *)` are closed by the sandbox).

Seven of the eight supported harnesses share the Claude Code hook contract
(JSON on stdin, exit 2 blocks, `permissionDecision` JSON on stdout), so one
hook binary serves all of them. The **Wrap** column says whether the harness
applies `hookSpecificOutput.updatedInput`, which is what lets safer-exec
re-route a Bash command through the OS sandbox; Codex and OpenCode ignore it,
so `--wrap` is a no-op there and the install says so.

| Harness         | Hook events used                          | Config imported                                                                                 | Wrap |
| --------------- | ----------------------------------------- | ----------------------------------------------------------------------------------------------- | ---- |
| claude-code     | `PreToolUse` / `PostToolUse`              | `permissions.allow/ask/deny` tokens, `additionalDirectories`                                    | yes  |
| zcode           | `PreToolUse` / `PostToolUse`              | hooks only (no permission tokens — author rules yourself)                                       | yes  |
| codex           | `PreToolUse` / `PostToolUse` (TOML)       | `sandbox_mode`, `[sandbox_workspace_write]`, beta `[permissions]` profiles, `.codex/rules.json` | no   |
| gemini          | `BeforeTool` / `AfterTool`                | `tools.core` allowlists, `~/.gemini/policies/*.toml` rules                                      | yes  |
| cursor          | `pre-tool-use` / `post-tool-use`          | `permissions` tokens (`Shell(git*)`, `Edit(src/**)`, `WebFetch(domain)`)                        | yes  |
| factory (droid) | `PreToolUse` / `PostToolUse`              | `commandAllowlist` / `commandDenylist` / `commandBlocklist`                                     | yes  |
| copilot         | `preToolUse` / `postToolUse`              | `--allow-tool`-style tokens, `allowedUrls`                                                      | yes  |
| opencode        | plugin shim (`tool.execute.before/after`) | `permission.bash/edit/read/webfetch` patterns                                                   | no   |

### Install the hook

```bash
# Detect which harness configs exist in the current project / $HOME
safer-exec harness list

# Register safer-exec as pre+post tool hook for a harness (project scope)
safer-exec harness install --harness=claude-code

# Audit + actually sandbox Bash commands (rewrites tool input; macOS+Linux)
safer-exec harness install --harness=claude-code --wrap

# Enforce the converted permission rules: deny blocks the tool (exit 2),
# an explicit allow rule answers the permission prompt automatically
safer-exec harness install --harness=claude-code --mode=enforce --wrap

# User scope (every project): --scope=user
safer-exec harness install --harness=zcode --scope=user

# Remove (only safer-exec's entries; existing hooks are preserved)
safer-exec harness uninstall --harness=claude-code
```

The harness id may be positional (`safer-exec harness install zcode`) or a
flag (`--harness=zcode`).

#### Harnesses with no permission config (ZCode)

ZCode has hooks but no permission-token syntax, so there is nothing to import:
`harness import zcode` succeeds but yields `"harnessRules": []`, and enforce
mode with that policy enforces nothing (the install and every hook run say so
loudly). Author the rules yourself and pass them explicitly — an explicit
`--policy-file` is never overwritten by auto-import:

```jsonc
// .safer-exec/policy.json
{
  "name": "my-rules",
  "version": "1",
  "harnessRules": [
    {
      "tool": "Bash",
      "kind": "command",
      "pattern": "curl *",
      "action": "deny",
      "source": "manual",
    },
    {
      "tool": "Bash",
      "kind": "command",
      "pattern": "git push *",
      "action": "ask",
      "source": "manual",
    },
    {
      "tool": "Read",
      "kind": "path",
      "pattern": "./.env",
      "access": "read",
      "action": "deny",
      "source": "manual",
    },
  ],
}
```

```bash
safer-exec harness install zcode --mode=enforce --policy-file=.safer-exec/policy.json --wrap

# watch decisions as they happen
safer-exec hook audit --follow
```

Install writes:

- `<project>/.safer-exec/hook-config.json` — hook runtime config (mode, wrap, policy, audit log). Edit this file (or set `SAFER_EXEC_HOOK_MODE` / `SAFER_EXEC_HOOK_WRAP` env vars) to change behavior without reinstalling.
- `<project>/.safer-exec/harness-policy.json` — your harness permissions converted to a safer-exec policy (when a permission config is found).
- `<project>/.safer-exec/hooks-audit.jsonl` — the audit trail (project-scope installs keep it in the project, not `$HOME`). View it with `safer-exec hook audit [--last=N] [--follow]`, run from the project directory so it picks up the project's hook config.
- Hook entries in the harness's own settings (`.claude/settings.json`, `.zcode/config.json` `hooks.events` with `hooks.enabled: true`, `.codex/config.toml` `[[hooks.PreToolUse]]`, `.gemini/settings.json`, `.cursor/hooks.json`, `.factory/hooks.json`, `.github/hooks/safer-exec.json`, `.opencode/plugin/safer-exec-audit.ts`). A one-time `.safer-exec.bak` backup is kept next to modified files.

### Convert permissions without installing

```bash
# Convert a harness's permission config into a safer-exec policy file
safer-exec harness import --harness=claude-code --out=policy.json
safer-exec harness import --harness=codex --path=~/.codex/config.toml --print

# Then use it anywhere a policy file is accepted
safer-exec --policy-file=policy.json -- npm install
```

Conversion rules: `WebFetch(domain:x)` allow → `allowHosts`; `Read`/`Edit`
allow globs → `readPaths`/`writePaths`; deny rules with a leading executable
→ `blockExec`; Codex `workspace-write` → `writePaths` = cwd + `writable_roots`;
`network_access = false` → `disableNetwork`; Gemini policy-TOML deny prefixes →
deny rules. The full rule set is preserved verbatim in the policy's
`harnessRules` section, which the hook engine evaluates with the source
harness's own semantics (Claude-style first-match deny>ask>allow, OpenCode's
last-match-wins).

### What the hook records

Every tool event is appended as one JSON line:

```json
{
  "ts": "2026-09-20T10:11:12Z",
  "harness": "claude-code",
  "event": "PreToolUse",
  "tool": "Bash",
  "activity": { "type": "exec", "command": "npm install" },
  "sessionId": "…",
  "cwd": "/repo",
  "decision": "allow",
  "reason": "allow rule Bash(npm *) [claude-code]"
}
```

Activity types: `exec` (Bash/Execute/shell), `file-read` (Read/Grep/Glob),
`file-write` (Write/Edit/apply_patch), `network-fetch` (WebFetch — URL + host),
`network-search` (WebSearch), `mcp-call`, `agent`, `signal`. PostToolUse
records add the response summary (`bashEditDiff.changedFiles`, output sizes,
errors, duration).

```bash
# Inspect the trail
safer-exec hook audit --tail=20
safer-exec hook audit --json | jq '.[] | select(.decision=="deny")'
```

### Wrap mode — real OS sandboxing per Bash call

With `--wrap`, the PreToolUse hook rewrites the Bash tool input
(`updatedInput`) to run the command through safer-exec:

```
node …/cli.js --policy-file=.safer-exec/wrap-policy.json --diff --audit --trace-exec \
  --audit-output-file=.safer-exec/hooks-audit.jsonl \
  --env=SAFER_EXEC_WRAPPED_CMD=<base64> -- /bin/bash -c 'eval "$(printf %s "$SAFER_EXEC_WRAPPED_CMD" | base64 -d)"'
```

The original command travels base64-encoded in an env var (no quoting
hazards; every interpolated path is single-quote escaped, so workspace
directory names with shell metacharacters cannot inject into the rewritten
command). The derived wrap policy keeps harness semantics — reads stay open
(audited, not confined), writes cover the workspace + imported write roots,
and `blockExec` / `allowHosts` / `disableNetwork` from the imported
permissions are enforced by the OS sandbox. Filesystem mutations are reported
back to the agent as an fsdiff summary, and sandbox violations + child execs
land in the same audit JSONL.

### Enforcement scope and known gaps

What enforce mode reliably catches:

- File rules match relative (`src/a.js`), dot-segment (`/proj/./a.js`),
  up-level (`/proj/sub/../a.js`), and absolute forms — all are resolved
  against the session cwd before matching — plus the symlink-resolved real
  path when the file exists (a symlink standing in for a denied target does
  not bypass the rule).
- Command rules match each subcommand of compound commands, strip
  `VAR=value` prefixes and wrappers (`timeout`, `nice`, `env`, `nohup`, …),
  reduce path-qualified executables to their basename (`/usr/bin/curl` matches
  `Bash(curl *)`), and inspect command substitution (`echo $(curl …)`),
  backticks, process substitutions, and `sh`/`bash` `-c` payloads.

Residual gaps in command deny rules — use `--wrap` (OS sandbox) as the
backstop when these matter:

- Indirect or obfuscated execution: commands assembled from variables or
  concatenation, decoded on the fly (`eval "$(echo Y3VybA==|base64 -d)"`),
  or run through a renamed/copied binary (`cp /usr/bin/curl ./c; ./c …`).
- Arbitrary interpreters beyond `-c` probing: `python -c`, `node -e`, and
  similar embed their own language; their payloads are not parsed.
- Enforce mode fails open by design (a broken hook must not brick the agent),
  but never silently: a missing, unparsable, or rule-less policy in enforce
  mode emits a loud `WARNING` on stderr and records
  `enforcementWarning` in the audit trail.

Platform note: per-executable `blockExec` denials are enforced for _child_
processes on macOS via Seatbelt `process-exec` rules, and on Linux by mounting
the programs as non-executable. Linux needs user namespaces for this. Without
them the engine warns, and only the top-level command is blocked: pair `--wrap`
with `--mode=enforce` so denied commands are blocked at the hook decision
layer (exit 2) before the sandbox runs. In restricted containers (default
Docker seccomp blocks user namespaces) the engine degrades to reduced
isolation (seccomp + Landlock) and fsdiff is skipped; run containers with
`--security-opt seccomp=unconfined` for full namespace isolation.

### Manual invocation (any harness, CI, homegrown agents)

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm install"},"cwd":"."}' \
  | safer-exec hook pre
```

Exit codes: `0` pass, `2` block (stderr = reason shown to the model). Payload
shapes from all eight harnesses are auto-normalized (`BeforeTool`, kebab-case,
camelCase `toolArgs`, …).

### Library API

```js
import {
  handleHookEvent,
  normalizeHookPayload,
  extractActivity,
} from "@cdxgen/safer-exec/hooks";
import {
  importHarnessPolicy,
  detectHarnesses,
} from "@cdxgen/safer-exec/harnesses";

const { policy, sources } = importHarnessPolicy("codex"); // → PolicyFile JSON + source files
const { exitCode, stdout, record } = handleHookEvent(payload, {
  config: { mode: "enforce", policyFile },
});
```

## Fluent API

```js
import { SaferExec } from "@cdxgen/safer-exec";

const result = await new SaferExec()
  .allowHosts("registry.npmjs.org", "api.github.com")
  .readPaths("/usr", "/etc/ssl/certs")
  .writePaths(process.cwd() + "/node_modules")
  .env("NODE_ENV", "production")
  .maxMemory(512)
  .disableNetwork()
  .run("npm", ["install"]);

console.log(result.exitCode, result.stdout);
```

Every configuration method returns `this` for chaining. The `.run()` method returns a promise that resolves to an `ExecResult` object containing `stdout`, `stderr`, `exitCode`, and optional `auditLog`, `fsDiff`, or `learnedPolicy` fields depending on which features are enabled.

## API Reference

### Constructor

`new SaferExec(options?)`

| Option                   | Type       | Default         | Description                                                                                                                                                                                                                                                                   |
| ------------------------ | ---------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `allowHosts`             | `string[]` | `[]`            | Hostnames to allow network access to                                                                                                                                                                                                                                          |
| `allowURLRules`          | `Object[]` | `[]`            | Fine-grained URL rules — exact, wildcard, regex, path, method (Linux only, requires `traceHTTPURLs`)                                                                                                                                                                          |
| `readPaths`              | `string[]` | `[]`            | Filesystem paths to read from                                                                                                                                                                                                                                                 |
| `writePaths`             | `string[]` | `[]`            | Filesystem paths to write to                                                                                                                                                                                                                                                  |
| `env`                    | `Object`   | `{}`            | Environment variables to set                                                                                                                                                                                                                                                  |
| `disableNetwork`         | `boolean`  | `false`         | Cut all network access                                                                                                                                                                                                                                                        |
| `maxMemoryMB`            | `number`   | `512`           | Memory limit in megabytes (default: 512)                                                                                                                                                                                                                                      |
| `maxCPUCores`            | `number`   | `1.0`           | CPU limit as fractional cores (default: 1.0)                                                                                                                                                                                                                                  |
| `maxProcesses`           | `number`   | `100`           | Max child processes — anti-fork bomb (default: 100)                                                                                                                                                                                                                           |
| `maxReadIOPS`            | `number`   | `0`             | Max read IO operations per second — I/O bomb prevention (Linux only)                                                                                                                                                                                                          |
| `maxWriteIOPS`           | `number`   | `0`             | Max write IO operations per second — I/O bomb prevention (Linux only)                                                                                                                                                                                                         |
| `maxReadBps`             | `number`   | `0`             | Max read bandwidth in bytes per second (Linux only)                                                                                                                                                                                                                           |
| `maxWriteBps`            | `number`   | `0`             | Max write bandwidth in bytes per second (Linux only)                                                                                                                                                                                                                          |
| `timeoutMs`              | `number`   | `60000`         | Hard kill timeout in milliseconds (default: 60000, 0 for none). See [process lifetime](#process-lifetime) |
| `workingDir`             | `string`   | `process.cwd()` | Working directory                                                                                                                                                                                                                                                             |
| `binaryPath`             | `string`   | auto-resolved   | Override Go binary path                                                                                                                                                                                                                                                       |
| `enableAudit`            | `boolean`  | `false`         | Enable violation auditing                                                                                                                                                                                                                                                     |
| `allowPorts`             | `number[]` | `[]`            | TCP ports to allow                                                                                                                                                                                                                                                            |
| `enableDiff`             | `boolean`  | `false`         | Enable filesystem mutation diffing                                                                                                                                                                                                                                            |
| `enableLearn`            | `boolean`  | `false`         | Enable behavioral auto-profiling                                                                                                                                                                                                                                              |
| `validateProfile`        | `boolean`  | `false`         | Validate Seatbelt profile syntax without executing (macOS only)                                                                                                                                                                                                               |
| `allowExec`              | `string[]` | `[]`            | Executables the command is allowed to run, besides itself: names, paths or directories. See [Fork and Exec Control](#fork-and-exec-control) |
| `blockExec`              | `string[]` | `[]`            | Executables to block from running                                                                                                                                                                                                                                             |
| `blockFork`              | `boolean`  | `false`         | Prevent forking new processes                                                                                                                                                                                                                                                 |
| `blockInterpreters`      | `boolean`  | `false`         | Deny Apple-signed scripting engines / sampling tools that can load in-memory shellcode or unsigned dylibs (macOS only)                                                                                                                                                        |
| `denyPersistenceWrites`  | `boolean`  | `false`         | Deny writes to LaunchAgents, plugin loaders, `/usr/local/bin`, preference stores and other persistence locations (enforced on macOS)                                                                                                                                          |
| `noDefaultTmp`           | `boolean`  | `false`         | No default access to the temporary directories (macOS and OpenBSD). See [temporary directories](#temporary-directories).                                                                                                      |
| `allowWritableDylibLoad` | `boolean`  | `false`         | Permit loading `.dylib` from writable/temp dirs under `blockInterpreters` — for native-addon builds (macOS only)                                                                                                                                                              |
| `allowSecurityServices`  | `boolean`  | `false`         | Permit `mach-lookup` to securityd and the user database (macOS only). Widens the sandbox to reach the keychain — TLS validation does **not** need it; .NET does                                                                                                               |
| `blockJIT`               | `boolean`  | `false`         | Block W^X / JIT syscalls (mprotect PROT_EXEC, mmap W+X, memfd_create). Breaks V8/JVM/LuaJIT; opt-in (Linux only)                                                                                                                                                              |
| `traceExec`              | `boolean`  | `false`         | Log every child process spawned                                                                                                                                                                                                                                               |
| `strict`                 | `boolean`  | `false`         | Treat sandbox setup warnings as errors                                                                                                                                                                                                                                        |
| `allowCrypto`            | `boolean`  | `true`          | Permit cryptographic library/device access                                                                                                                                                                                                                                    |
| `blockCrypto`            | `boolean`  | `false`         | Block system crypto libraries access                                                                                                                                                                                                                                          |
| `blockCryptoEntropy`     | `boolean`  | `false`         | Block entropy (/dev/random) device access                                                                                                                                                                                                                                     |
| `detectFIPS`             | `boolean`  | `false`         | Enable FIPS compliance checks/logging                                                                                                                                                                                                                                         |
| `strictFIPS`             | `boolean`  | `false`         | Force strict FIPS validation                                                                                                                                                                                                                                                  |
| `allowGPU`               | `boolean`  | `false`         | Permit process to utilize host GPU nodes                                                                                                                                                                                                                                      |
| `blockTPM`               | `boolean`  | `false`         | Restrict hardware access to TPM device                                                                                                                                                                                                                                        |
| `spoofAntiVM`            | `boolean`  | `false`         | Intercept debugger & virtualization checks                                                                                                                                                                                                                                    |
| `traceLibraries`         | `boolean`  | `false`         | Track dynamic library loading (opt-in)                                                                                                                                                                                                                                        |
| `traceHTTPURLs`          | `boolean`  | `false`         | Capture HTTPS request URLs via eBPF uprobes (Linux only, requires root or `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN`)                                                                                                                                                                                                    |
| `allowEnvs`              | `string[]` | `[]`            | Host env vars to pass through (sanitized by default; also the opt-in for loader-control vars like `DYLD_*`, `LD_*`, `NODE_OPTIONS`, `DEVELOPER_DIR`, which are stripped otherwise)                                                                                            |
| `allowHidden`            | `boolean`  | `false`         | Allow read/write access to hidden files and directories (dotfiles)                                                                                                                                                                                                            |
| `registrySettings`       | `boolean` or `string[]` | follows the policy | The [registry settings](#registry-settings-registry-settings) preset: `false` turns it off, a list selects tool families                                                                                                                                                      |
| `allowListen`            | `string[]` | `[]`            | IP addresses or ip:port strings to allow listening on (blocked by default, even on loopback)                                                                                                                                                                                  |
| `traceCrypto`            | `boolean`  | `false`         | Enable cryptographic tracing. Linux: cipher suites and libraries through eBPF (needs `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN`; the shared eBPF tracer also records `http-request` entries). All platforms: the TLS parameters of each connection through the egress proxy. Windows: crypto DLLs through ETW. |
| `cbomOutputPath`         | `string`   | `""`            | Write a CycloneDX CBOM JSON document to this path when `traceCrypto` is active                                                                                                                                                                                                |
| `fetchTLS13Chains`       | `boolean`  | `false`         | After the run, fetch the TLS 1.3 certificate chains the proxy cannot observe, one handshake per allowed target that negotiated TLS 1.3, and resolve every recorded chain against the system roots (requires `proxyEgress`)                                                       |
| `cryptoProbeMode`        | `string`   | `"tls-only"`    | Crypto probe depth: `"tls-only"` (default) captures TLS ciphers; `"operations"` also counts digest and AES operations (higher overhead)                                                                                                                              |

### Instance Methods

All methods return `this` for chaining except `.run()`, `.runPipe()` and the read-only queries `.filesystemView()`, `.resolveVisiblePath()` and `.isPathVisible()` described under [Filesystem visibility](#filesystem-visibility).

| Method                              | Description                                                                                                                                                                                                               |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.applyPolicy(name)`                | Apply a pre-defined policy. Throws if unknown.                                                                                                                                                                            |
| `.allowHosts(...hosts)`             | Add hostnames to the network allow list                                                                                                                                                                                   |
| `.proxyEgress(enable?)`             | Route egress through the local hostname-pinning proxy (`HTTP(S)_PROXY` injection, CONNECT-time allowlist enforcement, `proxy-violation` and `proxy-connect` audits; macOS confines all egress to the proxy port)          |
| `.allowUrls(...urls)`               | Add fine-grained URL rules — strings or `{host,protocol,path,methods,port}` objects (Linux only)                                                                                                                          |
| `.readPaths(...paths)`              | Add filesystem read paths                                                                                                                                                                                                 |
| `.writePaths(...paths)`             | Add filesystem write paths                                                                                                                                                                                                |
| `.env(key, value)`                  | Set an environment variable                                                                                                                                                                                               |
| `.disableNetwork()`                 | Disable all network access                                                                                                                                                                                                |
| `.maxMemory(mb)`                    | Set memory limit in megabytes                                                                                                                                                                                             |
| `.maxCPUCores(cores)`               | Set CPU limit as fractional cores (e.g. 0.5)                                                                                                                                                                              |
| `.maxProcesses(count)`              | Set maximum child process count                                                                                                                                                                                           |
| `.maxReadIOPS(iops)`                | Set max read IO operations per second (Linux only)                                                                                                                                                                        |
| `.maxWriteIOPS(iops)`               | Set max write IO operations per second (Linux only)                                                                                                                                                                       |
| `.maxReadBps(bps)`                  | Set max read bytes per second (Linux only)                                                                                                                                                                                |
| `.maxWriteBps(bps)`                 | Set max write bytes per second (Linux only)                                                                                                                                                                               |
| `.timeout(ms)`                      | Set hard kill timeout in milliseconds                                                                                                                                                                                     |
| `.binaryPath(path)`                 | Override the Go binary path                                                                                                                                                                                               |
| `.workingDir(dir)`                  | Set the working directory                                                                                                                                                                                                 |
| `.enableAudit()`                    | Enable sandbox violation auditing                                                                                                                                                                                         |
| `.allowPorts(...ports)`             | Set allowed TCP ports                                                                                                                                                                                                     |
| `.enableDiff()`                     | Enable filesystem mutation diffing                                                                                                                                                                                        |
| `.enableLearn()`                    | Enable behavioral auto-profiling                                                                                                                                                                                          |
| `.enableDryRun()`                   | Deny-all run returning a report of attempted operations (`result.dryRun`)                                                                                                                                                 |
| `.validateProfile()`                | Validate Seatbelt profile syntax without executing (macOS)                                                                                                                                                                |
| `.allowExec(...cmds)`               | Restrict which executables can run                                                                                                                                                                                        |
| `.blockExec(...cmds)`               | Block specific executables from running                                                                                                                                                                                   |
| `.blockFork()`                      | Prevent the command from forking new processes                                                                                                                                                                            |
| `.blockInterpreters()`              | Deny Apple-signed scripting engines / sampling tools that can load in-memory shellcode or unsigned dylibs (macOS)                                                                                                         |
| `.denyPersistenceWrites()`          | Deny writes to LaunchAgents, plugin loaders, `/usr/local/bin` and other persistence locations (enforced on macOS)                                                                                                         |
| `.reportDenials()`                  | Report what the sandbox refused in `result.denials`. See [refused operations](#refused-operations). |
| `.noDefaultTmp()`                   | No default read or write access to the temporary directories (macOS, OpenBSD). See [temporary directories](#temporary-directories). |
| `.allowWritableDylibLoad()`         | Permit loading `.dylib` from writable/temp dirs under `.blockInterpreters()` — for native-addon builds (macOS)                                                                                                            |
| `.allowSecurityServices()`          | Permit `mach-lookup` to securityd + the user database (macOS). Only for runtimes that need it (.NET); cert validation goes through trustd, always allowed                                                                 |
| `.blockJIT()`                       | Block W^X / JIT syscalls (mprotect PROT_EXEC, mmap W+X, memfd_create). Breaks V8/JVM/LuaJIT; opt-in (Linux)                                                                                                               |
| `.traceExec()`                      | Log every child process spawned                                                                                                                                                                                           |
| `.strict()`                         | Treat sandbox setup warnings as hard errors                                                                                                                                                                               |
| `.resolveSymlinks()`                | Resolve target command symlink in PATH                                                                                                                                                                                    |
| `.allowCrypto(allow)`               | Allow/disallow cryptographic operations                                                                                                                                                                                   |
| `.blockCrypto()`                    | Restrict system cryptographic libraries                                                                                                                                                                                   |
| `.blockCryptoEntropy()`             | Restrict entropy devices (/dev/random)                                                                                                                                                                                    |
| `.detectFIPS()`                     | Log and watch for FIPS lookups                                                                                                                                                                                            |
| `.strictFIPS()`                     | Restrict runtime to strict FIPS compliant mode                                                                                                                                                                            |
| `.allowGPU(allow)`                  | Allow/disallow access to host GPU nodes                                                                                                                                                                                   |
| `.blockTPM()`                       | Restrict hardware access to TPM device                                                                                                                                                                                    |
| `.spoofAntiVM()`                    | Intercept debugger & virtualization checks                                                                                                                                                                                |
| `.traceLibraries()`                 | Track dynamic library loading (LD_AUDIT on Linux, audit events on macOS, ETW on Windows)                                                                                                                                  |
| `.traceHTTPURLs()`                  | Capture HTTPS request URLs/methods via eBPF TLS uprobes (Linux only)                                                                                                                                                      |
| `.allowEnvs(...keys)`               | Allow specific host environment variables to pass through. Also the opt-in for loader-control vars (`DYLD_*`, `LD_*`, `NODE_OPTIONS`, `DEVELOPER_DIR`), which are stripped otherwise                                      |
| `.registrySettings(setting?)`       | Keep, or with `false` drop, the registry variables and configuration files of package tools                                                                                                                               |
| `.allowHidden(allow)`               | Allow/disallow access to hidden files and directories (dotfiles)                                                                                                                                                          |
| `.allowListen(list)`                | Allow listening/binding on specific IP addresses or ip:port strings (blocked by default, even loopback)                                                                                                                   |
| `.traceCrypto()`                    | Enable TLS cipher suite and crypto library detection: handshakes read with eBPF on Linux (which also records `http-request` entries), handshake parameters read by the egress proxy on every platform, crypto DLLs from ETW on Windows. |
| `.cbom(path)`                       | Set the output path for the CycloneDX CBOM JSON document (requires `.traceCrypto()`)                                                                                                                                      |
| `.fetchTLS13Chains()`               | Fetch the TLS 1.3 chains the egress proxy cannot observe (TLS 1.3 encrypts the Certificate message), after the run, from each allowed target, and record the trust anchors the chains resolve to (requires `.proxyEgress()`)                                                              |
| `.cryptoProbeMode(mode)`            | Set crypto probe depth: `"tls-only"` (default) or `"operations"` (also counts digest and AES operations)                                                                                                                          |
| `.setUpDev(enable)`                 | Enabled by default. Pass `false` to disable minimal `/dev` setup inside sandbox. Linux-only.                                                                                                                              |
| `.dieWithParent()`                  | Enabled by default. End the sandbox with the process that started it. See [process lifetime](#process-lifetime). Pass `false` to disable. |
| `.stdin(mode)`                      | What the command reads: `'ignore'` (default, end of file), `'inherit'` or `'pipe'`. See [standard input](#standard-input). |
| `.newSession()`                     | Enabled by default. Disconnect from controlling terminal via setsid(). Linux-only. Pass `false` to disable.                                                                                                               |
| `.tmpOverlayPaths(...)`             | Create ephemeral writable overlays at paths (overlayfs, Linux only)                                                                                                                                                       |
| `.bindUseFd(use)`                   | Opt-in. Use fd-based bind mounting for TOCTTOU safety. Linux-only.                                                                                                                                                        |
| `.seccompFilters(filters)`          | Stack additional seccomp-bpf filters (base64 encoded or file path, Linux only)                                                                                                                                            |
| `.protectSystem(mode)`              | Opt-in (default `"off"`). Make system directories read-only automatically. Modes: `"strict"`, `"full"`, `"off"`. Linux-only.                                                                                              |
| `.protectHome(mode)`                | Opt-in. Isolate the user's home directory. Modes: `"read-only"`, `"tmpfs"`, `"off"` (default). Linux; on Windows the container hides the profile, and a grant inside it is reported as not enforced.                      |
| `.privateTmp(enable)`               | Replace `/tmp` and `/var/tmp` with fresh tmpfs. Linux; on Windows the container hides `%TEMP%`, and a grant inside it is reported as not enforced.                                                                        |
| `.bindFds(...specs)`                | Bind-mount pre-opened file descriptors into the sandbox. Each spec: `{ fd: number, target: string, readOnly?: boolean }` — Linux-only.                                                                                    |
| `.lockFilesExclusive(...)`          | Acquire exclusive (write) advisory locks. Convenience for serialized coordination.                                                                                                                                        |
| `.seccompPolicy(policy)`            | Stack a Kafel-style seccomp policy using simple syntax. Example: `"ALLOW openat, read, write; DEFAULT KILL"`                                                                                                              |
| `.mapToTargetUid(enable)`           | Map UID 0 inside namespace to the caller's real UID. Linux-only.                                                                                                                                                          |
| `.lockFiles(...specs)`              | accepts `{ path: string, exclusive?: boolean }` objects in addition to plain strings.                                                                                                                                     |
| `.windowsBlockWin32k()`             | Windows-only. Disable all Win32k (GUI) system calls in the container. Breaks programs that load `user32.dll`, such as Node.js; use it for console-only workloads. CLI: `--windows-block-win32k`                           |
| `.windowsAllowDaclMutation(enable)` | Windows-only. Consent to MXC's fallback tier on older Windows builds, which grants access by changing ACLs on the host's files. Never saved into learned policies. CLI: `--windows-allow-dacl-mutation`                   |

### OS & Capability Support Matrix

| API Method                             |  macOS  | Linux | Windows | BSD | Required Capabilities / Permissions                                         | Notes                                                                                                                                                                                                                                                                                                                                                    |
| :------------------------------------- | :-----: | :---: | :-----: | :-: | :-------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.allowHosts(...)`                     |   Yes   |  Yes  |   Yes   | No  | None                                                                        | Linux (kernel 6.7 or later) and macOS limit only the ports, so any host is reachable on them unless `.proxyEgress()` is used. Windows: resolved to addresses and pinned with per-container WFP rules (other sites on the same addresses stay reachable); hostname patterns need `.proxyEgress()`.                                                                                                                            |
| `.allowListen(...)`                    |   Yes   |  Yes  | Partial | No  | None (macOS), Unprivileged User Namespaces (Linux)                          | Blocks loopback port binding by default unless explicitly permitted. Linux (kernel 6.7 or later) limits the TCP port but not the address. An entry without a port therefore opens every port there, with a warning. macOS limits the port and tells only loopback from other addresses (an error under `.strict()` for a specific address). Windows: inbound cannot be scoped by port, so allowing listeners admits private-network inbound (an error under `.strict()`).                                                                                                                                                       |
| `.allowPorts(...)`                     |   Yes   |  Yes  |   Yes   | No  | None                                                                        | Restricts outbound ports. macOS uses Seatbelt; Linux uses Landlock. Windows: WFP TCP port rules.                                                                                                                                                                                                                                                         |
| `.proxyEgress()`                       |   Yes   |  Yes  |   Yes   | No  | None                                                                        | Local CONNECT proxy + `HTTP(S)_PROXY` injection; hostname allowlist enforced at CONNECT time. macOS additionally confines all egress to the proxy port. Windows: WFP confines all container egress to the proxy endpoint; clients that ignore the proxy variables cannot connect.                                                                        |
| `.allowUrls(...)`                      |   No    |  Yes  |   No    | No  | `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`                                   | Requires eBPF tracing engine.                                                                                                                                                                                                                                                                                                                            |
| `.readPaths(...)` / `.writePaths(...)` |   Yes   |  Yes  |   Yes   | No  | None (macOS), Unprivileged User Namespaces (Linux)                          | Restricts filesystem access. macOS uses Seatbelt; Linux uses Mount Namespaces. Windows: BaseContainer grants; everything else is invisible except the read-only Windows directory.                                                                                                                                                                       |
| `.disableNetwork()`                    |   Yes   |  Yes  |   Yes   | No  | None (macOS), Unprivileged User Namespaces (Linux)                          | macOS blocks outbound; Linux unshares Net Namespace. Windows: blocks inbound and outbound traffic.                                                                                                                                                                                                                                                       |
| `.maxMemory(...)`                      | Partial |  Yes  |   Yes   | No  | None (macOS), Cgroups write permission (Linux)                              | macOS: `RLIMIT_AS`, which Apple silicon refuses: a warning, or an error under `--strict`. Linux: cgroups v2 `memory.max`, without swap. Windows: Job-wide committed-memory limit; the workload is terminated (exit 137) when it is exceeded.                                                                                                                                                                                   |
| `.maxCPUCores(...)`                    | Partial |  Yes  |   Yes   | No  | None (macOS), Cgroups write permission (Linux)                              | macOS: `RLIMIT_CPU` at cores multiplied by the timeout, for each process. Linux: cgroups v2 `cpu.max`. Windows: Job CPU rate hard cap.                                                                                                                                                                                                                                                                        |
| `.maxProcesses(...)`                   |   Yes   |  Yes  |   Yes   | No  | None (macOS), Cgroups write permission (Linux)                              | macOS: `RLIMIT_NPROC`, on top of the processes the user already has. Linux: cgroups v2 `pids.max`. Windows: Job active-process limit.                                                                                                                                                                                                                                                                  |
| `.maxReadIOPS(...)` etc.               |   No    |  Yes  |   No    | No  | Cgroups write permission                                                    | Linux cgroups v2 `io.max` throttling, applied to the devices actually backing your write paths (NVMe `259:x`, virtio `254:x`, ...), not a hardcoded SCSI id.                                                                                                                                                                                             |
| `.enableAudit()`                       |   Yes   |  Yes  | Partial | No  | None                                                                        | macOS uses Seatbelt trace; Linux uses Seccomp-BPF trap. Windows: MXC denial capture; reports grant conflicts, not accesses to ungranted paths.                                                                                                                                                                                                           |
| `.enableDiff()`                        |   Yes   |  Yes  |   Yes   | No  | None (macOS), Unprivileged User Namespaces (Linux)                          | macOS: Shadow dir snapshot. Linux: OverlayFS mount. Windows: Snapshot diff of the write paths.                                                                                                                                                                                                                                                           |
| `.enableLearn()`                       |   Yes   |  Yes  | Partial | No  | None (macOS), `SYS_PTRACE` or `ptrace_scope=0` (Linux)                      | Linux uses `strace` or a fallback. macOS learns no files. Both learn hostnames with `.proxyEgress()`. Windows: contained run; hostnames via the recording proxy (host-local addresses refused), files as reported by denial capture.                                                                                                                     |
| `.enableDryRun()`                      |   Yes   |  Yes  | Partial | No  | None (macOS), `strace` (Linux)                                              | Deny-all run with an attempted-operations report (`result.dryRun`). macOS collects kernel sandbox reports via `log show`; Linux traces with `strace`. Windows: Deny-all run reported through MXC denial capture.                                                                                                                                         |
| `.allowExec(...)` / `.blockExec(...)`  |   Yes   |  Yes  | Partial | No  | Linux: Landlock (5.13+) for `allowExec` | Restricts process execution. macOS uses Seatbelt. Linux uses Landlock for `allowExec`, Seccomp for `blockExec("*")`, and non-executable mounts for other `blockExec` entries, which need user namespaces. Windows: enforced when the program is unreachable inside the container (bare names through `PATH`), or by `.blockFork()` on an executable; otherwise reported as not enforced. OpenBSD enforces only `blockExec("*")` and reports the rest as not enforced. |
| `.blockFork()`                         |   Yes   |  Yes  |   Yes   | No  | None                                                                        | macOS uses Seatbelt; Linux uses Seccomp. Windows: job active-process limit. Not enforced for `.bat`/`.cmd` commands, whose two interpreter slots any child can use.                                                                                                                                                                                      |
| `.blockInterpreters()`                 |   Yes   |  n/a  |   n/a   | No  | None                                                                        | macOS-only. Denies tclsh/wish/perl/python/ruby/SamplingTools exec + starves Tcl/Tk/Ffidl reads. No-op elsewhere.                                                                                                                                                                                                                                         |
| `.denyPersistenceWrites()`             |   Yes   |  Yes  |   Yes   | No  | None (macOS), Unprivileged User Namespaces (Linux)                          | macOS: Seatbelt write denies on LaunchAgents/plugins/`/usr/local/bin`. Linux: already deny-by-default via Landlock allowlist. Windows: denies Startup folders, PowerShell profiles, per-user `PATH` directories and shell, git, npm and SSH configuration under broader write grants; locations that do not exist yet cannot be denied and are reported. |
| `.allowWritableDylibLoad()`            |   Yes   |  n/a  |   n/a   | No  | None                                                                        | macOS-only. Relaxes the `.blockInterpreters()` writable-`.dylib` read deny.                                                                                                                                                                                                                                                                              |
| `.allowSecurityServices()`             |   Yes   |  n/a  |   n/a   | No  | None                                                                        | macOS-only relaxation. `com.apple.SecurityServer` is the keychain endpoint, so a granted process can read items an unlocked login keychain hands over without a prompt. Off by default; the `nuget` policy opts in.                                                                                                                                      |
| `.blockJIT()`                          |   No    |  Yes  |   No    | No  | None                                                                        | Linux-only (Seccomp W^X). Denies mprotect PROT_EXEC, mmap W+X, memfd_create. Breaks V8/JVM/LuaJIT — opt-in. On macOS, Seatbelt cannot filter syscalls.                                                                                                                                                                                                   |
| `.traceExec()`                         |   Yes   |  Yes  |   Yes   | No  | None                                                                        | Logs child spawns. macOS: Seatbelt trace. Linux: Seccomp trap. Windows: Job new-process notifications (with `.enableAudit()`).                                                                                                                                                                                                                           |
| `.allowGPU(...)`                       |   No    |  Yes  |   n/a   | No  | Unprivileged User Namespaces                                                | Linux-only. Bind mounts device nodes to sandbox.                                                                                                                                                                                                                                                                                                         |
| `.blockTPM()`                          |   No    |  Yes  |   No    | No  | Unprivileged User Namespaces                                                | Linux-only. Restricts access to `/dev/tpm*`.                                                                                                                                                                                                                                                                                                             |
| `.spoofAntiVM()`                       |   No    |  Yes  |   No    | No  | Unprivileged User Namespaces                                                | Linux-only. Conceals sandbox execution details.                                                                                                                                                                                                                                                                                                          |
| `.traceLibraries()`                    |   Yes   |  Yes  |   Yes   | No  | None (macOS, Linux); an elevated process (Windows)                          | macOS: `DYLD_INSERT_LIBRARIES`. Linux: `LD_AUDIT`. Windows: ETW image-load events, outside the container.                                                                                                                                                                                                                                                |
| `.traceHTTPURLs()`                     |   No    |  Yes  |   No    | No  | `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`                                   | Linux eBPF TLS uprobes.                                                                                                                                                                                                                                                                                                                                  |
| `.traceCrypto()`                       | Partial |  Yes  | Partial | No  | `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` (Linux eBPF); an elevated process for Windows DLLs | Linux: handshakes read from system calls with eBPF. Every platform: TLS version, cipher suite and key-exchange group of each connection through `.proxyEgress()`. Windows: crypto DLLs from ETW.                                                                                                                                                                                        |

### Static Methods

| Method                    | Description                                                                                                                               |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `SaferExec.diagnostics()` | Probe OS capabilities and safer-exec feature support. Returns a promise of `{ platform, arch, kernel, release, capabilities, features }`. |

### `.run(cmd, args?)`

Execute the sandboxed command. Returns `Promise<ExecResult>`:

```ts
interface Entry {
  path: string;
  size: number;
}

interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  timedOut?: boolean;
  /** The engine's own warnings and errors, from the report channel. */
  messages?: Array<{ level: "warning" | "error" | "info"; text: string }>;
  auditLog?: Array<{ type: string; target: string; detail?: string }>;
  denials?: Denial[] | null; // with reportDenials; null when it cannot be told
  denialReport?: { coverage: "logged" | "partial" | "none"; method?: string; note?: string; truncated?: boolean };
  fsDiff?: { added: Entry[]; modified: Entry[]; deleted: Entry[] };
  learnedPolicy?: {
    readPaths: string[];
    writePaths: string[];
    allowIPs: string[];
    allowPorts: number[];
    envVars: string[];
    allowCrypto?: boolean;
    blockCrypto?: boolean;
    blockCryptoEntropy?: boolean;
    detectFIPS?: boolean;
    strictFIPS?: boolean;
    fipsDetected?: boolean;
    cmd: string;
    args: string[];
  };
}
```

`exitCode` is the command's own exit code. When a signal ended the command it is 128 plus the signal number, as in a shell: 132 for SIGILL, 137 for SIGKILL, 153 for SIGXFSZ. On Linux the engine also says so in `messages`, but a command that itself exits with such a code cannot be told apart from one a signal ended, and the message says that too. In full isolation without `useReaper` the command is PID 1 of its namespace, so the kernel ignores signals it sends to itself, such as `kill -TERM $$`, unless it handles them, and `abort()` ends it with another signal than SIGABRT (SIGTRAP on arm64); use `useReaper` when that matters.

On Linux a command that exceeds `maxMemory` is killed with SIGKILL, so 137 is the usual result, but the kernel may pick a child process instead and leave the command to handle that. `messages` then holds a warning such as `memory limit of 512 MB reached: the kernel killed 1 process(es) of the command`, and a similar one when `maxProcesses` stopped the command from starting a process. When a parent cgroup or the host ran out of memory instead, the warning says that the kernel killed the processes for lack of memory. After a timeout `timedOut` is true and the CLI exits with 124.

### `.runPipe(cmd, args?, options?)`

Execute the sandboxed command, streaming stdout and stderr directly in real-time as the command runs. This is the recommended execution method for long-running or interactive commands (like build scripts, test runners, or command-line wrappers) where buffering output is undesirable.

```ts
interface PipeOptions {
  stdout?: NodeJS.WritableStream | null; // Stream to pipe stdout to (defaults to process.stdout, null to suppress)
  stderr?: NodeJS.WritableStream | null; // Stream to pipe stderr to (defaults to process.stderr, null to suppress)
}
```

Returns `Promise<Omit<ExecResult, 'stdout' | 'stderr'>>`. stdout and stderr are forwarded raw; audit entries, engine messages and structured results (filesystem diffs, learned policies, profiles) arrive over the report channel described below, and message records are additionally written to the stderr stream in the shape the engine prints without a channel.

### Standard input

By default the command reads end of file. `stdin: 'inherit'` (`--stdin` in the CLI) gives it the standard input of the calling process, and `stdin: 'pipe'` gives it a stream of its own, which is the `stdin` property of the promise that `.run()` and `.runPipe()` return:

```js
const run = new SaferExec()
  .stdin("pipe")
  .timeout(0)
  .runPipe("engine", ["--ndjson"], { stdout: replies });
run.stdin.write(JSON.stringify(request) + "\n");
run.stdin.end();
const { exitCode } = await run;
```

Use `.runPipe()` for a program that answers while it runs: it passes the output on as it arrives, while `.run()` collects it until the command has ended. The default timeout of 60 seconds applies, so a long-lived program needs `timeout(0)`. `write()` returns `false` while the command is behind, and `drain` follows when it has caught up. End the stream to give the command end of file. Once the command has exited, what is still written is discarded without an error; the exit code tells what happened. A command that closes its standard input and keeps running holds the writer back until it ends.

With `'inherit'` the command gets the descriptor itself. If that is a terminal, the command can read from it, write to it and change its settings, whatever its output streams are redirected to; if it is a file, the command can read it although no read path covers it. Do not read `process.stdin` in the calling process before the run, or the command misses what Node.js has already buffered.

The config then reaches the engine on a descriptor of its own, so none of the command's input passes through the engine or its report channel. An engine older than this package would read the input as its config, so the wrapper asks the engine first (`safer-exec-rt --describe`) and refuses the run when it does not have [contract 2](contract/README.md). Standard input is not a policy setting and cannot be turned on by a policy file. On Windows the engine hands the stream to the MXC executor; whether the container receives it has not been tested.

### Engine contract

The package and the engine talk under contract 2, described in [contract/README.md](contract/README.md) with its schema and test cases. The engine refuses a config that it does not understand in full, says in its report which protections the command really runs with, and ends with 125 when it fails itself. The package still reports such a failure as exit code 1, and a command's own 125 as 125. Two things differ from earlier versions:

- `strict` is refused when any protection that the run asks for is not applied, also one that earlier versions only warned about or left out without a warning, such as limiting which ports a command can listen on before Linux 6.7, or `lockFiles` without `useReaper`. Limits on host filtering, on the listen address and on URL rules are accepted as before.
- On macOS, a command that does not exist ends with exit code 1 instead of 71. On Linux, `timeoutMs` is also enforced by the engine.

A `binaryPath` engine or an engine on `PATH` that is older than the package is refused, and nothing is run.

### Refused operations

A program can meet a refusal, carry on and exit with 0, and the output then lacks what it could not read. `.reportDenials()` (`--report-denials`, or `--denials-output-file=<file>` for a JSON file) asks what the sandbox refused:

```js
const result = await new SaferExec().readPaths(project).reportDenials().run("analyzer", [project]);
if (result.denials === null) {
  console.warn(`cannot tell what was refused: ${result.denialReport.note}`);
} else {
  for (const d of result.denials) {
    console.log(d.operation, d.path ?? `${d.host}:${d.port}`, d.process, d.confidence);
  }
}
```

Each entry has `operation` (`file-read`, `file-write`, `process-exec`, `network-connect`, `network-bind`, or the platform's name of another), `detail` (the platform's own name), `path` or `host` and `port`, `pid` and `process` where known, `confidence` (`reported`: the component that refused it says so), `source` and `count`. Read `denialReport.coverage` before you trust an empty list.

| Platform | Coverage | What is listed | Cost and limits |
| -------- | -------- | -------------- | --------------- |
| macOS | `logged` | Every refusal of the run's Seatbelt profile that the unified log holds, with the process. | About 0.6 s on a quiet machine, more with a busy log; a run stopped by the wrapper's timeout may lose the report. The kernel can drop reports under load, a process that is still running is not covered, and neither are rules of Apple's `system.sb` that do not log. If the log cannot be read, which a user without admin rights may find, the coverage is `none`. |
| Windows | `partial` | What MXC's denial capture records: accesses that conflict with a grant and probes of protected directories. | Not reads or writes outside every grant. Needs a host where MXC captures denials. |
| Linux, OpenBSD | `partial` with `proxyEgress`, else `none` | Connections the egress proxy refused. | Landlock, mounts, seccomp, unveil and pledge do not tell an unprivileged process what they refused. Use a dry run to see what a command tries. |

Programs often try things that they can do without, such as opening `/dev/tty`, so an entry is not by itself a failure. Look for the paths and hosts your run needs. The list holds at most 1000 different entries (`truncated`). The option is not a policy setting, and learning mode and dry runs, which have reports of their own, give coverage `none`.

### Temporary directories

On macOS and OpenBSD every run can read and write the host's `/tmp` without asking. A project below `/tmp` that you pass as a read path only is therefore writable all the same. `.noDefaultTmp()` (`--no-default-tmp`, `"noDefaultTmp": true` in a policy file) drops that grant:

```bash
safer-exec --no-default-tmp --read-path=/tmp/checkout -- ./analyze /tmp/checkout
```

On macOS the command then gets `TMPDIR` pointing to a new directory of its own, which only this run is granted and which is removed when the run ends, after a timeout or a signal too. A `TMPDIR` that you set with `env` and that lies in a write path stays. A program that ignores `TMPDIR` has nowhere temporary to write: Java takes `java.io.tmpdir` from elsewhere, so pass `-Djava.io.tmpdir="$TMPDIR"`, and write paths you list yourself keep working. The folders where macOS keeps the temporary files of every program of the user, `/private/var/folders` and `/private/var/tmp`, cannot be read either, except for what you grant there. OpenBSD creates no directory, so set `TMPDIR` to a write path there.

Linux has no default grant: the command sees the temporary directories only through your read and write paths, and `privateTmp` gives it fresh ones. Windows containers get a temporary directory of their own. The option changes nothing on either.

### Filesystem visibility

A workload can report host paths back to its caller: `lib-load` audit entries, file names in its output, or a symbolic link it leaves in a writable directory. A caller that then reads those paths on the host, for example to hash the libraries a traced program loaded, must not read a file the sandbox hid from the workload. Three read-only methods answer whether the workload could read a host path.

| Method                      | Returns                                                                                          |
| --------------------------- | ------------------------------------------------------------------------------------------------ |
| `.filesystemView()`         | A frozen `FilesystemView` describing what the workload could read.                               |
| `.resolveVisiblePath(path)` | The path with every symbolic link resolved, if the workload could read it; otherwise `null`.     |
| `.isPathVisible(path)`      | `true` when `.resolveVisiblePath(path)` is not `null`.                                           |

```ts
interface FilesystemView {
  platform: string; // process.platform the view describes
  mode: "enforce" | "learn" | "dry-run";
  modeled: boolean; // false where the rules are not modeled; nothing is then readable
  readRoots: readonly string[]; // host paths readable with everything beneath them
  writeRoots: readonly string[];
  deniedRoots: readonly string[]; // subtrees removed from readRoots
  deniedDylibTrees: readonly string[]; // macOS .blockInterpreters(): no .dylib reads beneath
  denyHidden: boolean; // macOS without .allowHidden(): no path component may start with "."
  caseInsensitive: boolean; // Windows
}
```

Once `.run()` or `.runPipe()` has prepared a run, the view is the one recorded for that run before the engine started, so a workload cannot change how the roots resolve. Before the first run it describes the current settings. With several runs on one instance, the most recent run wins. The methods change nothing on disk or in the instance; they only resolve paths.

`.resolveVisiblePath()` requires an absolute path, resolves it on the host, and checks the resolved path against the view, so a link from the project directory to `~/.aws/credentials` is reported as not readable. Open the returned path rather than the one passed in. The answer is conservative: where the model cannot tell, it says the path was not readable.

| Platform | Rules applied                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux    | A path must be readable under both the bind mounts of full isolation (read and write paths, the working directory, `protectSystem`, `protectHome`, without the paths that a link which an earlier run may have planted leads out of the grants, and the tmpfs of `privateTmp` and `protectHome: 'tmpfs'` over `/tmp`, `/var/tmp` and `$HOME`) and the Landlock rules on the read and write paths, so the answer holds in full and reduced isolation alike. Learn mode reads everything; dry-run reads nothing. |
| macOS    | The Seatbelt profile: the system read paths, the temporary directories, the working directory, the command and the read and write paths, minus hidden components (unless `.allowHidden()`), the keychain, cookie and browser stores, `/private/etc/master.passwd` and the other credential denies, the run registry, the device denies, `.blockCrypto()` and `.blockInterpreters()`. Dry-run and learn mode use their own profiles. |
| Windows  | `%SystemRoot%`, the working directory and the read and write grants, compared case-insensitively. A grant on a volume root does not cover its subdirectories. The directory of the program, which the engine finds on `PATH`, is not included. Dry-run keeps only `%SystemRoot%` and the working directory.                                                                                                       |
| Other    | `modeled` is `false` and no path is readable.                                                                                                                                                                                                                                                                                                                                                                  |

```js
const exec = new SaferExec().workingDir(projectDir).traceLibraries();
const result = await exec.run("python3", ["app.py"]);
for (const entry of result.auditLog.filter((e) => e.type === "lib-load")) {
  const file = exec.resolveVisiblePath(entry.target);
  if (file) {
    // The workload could read `file`; it is safe to hash.
  }
}
```

The check covers which file a path names, not what the file contains or how large it is. A visible path can still name a device node, a FIFO or a large sparse file the workload created, so a caller that reads it should also check the file type and bound the read.

## Architecture

The Node.js layer handles policy resolution, DNS lookups, and config serialization. It talks to the engine under [contract 2](contract/README.md), which another program can use directly: it pipes a JSON config to the Go binary over stdin, or over an extra descriptor (`--config-fd=4`) when [stdin belongs to the command](#standard-input). The Go binary reads the config and delegates to a platform-specific engine.

**macOS path:**

1. Generate a Seatbelt profile from the config
2. Apply RLIMIT quotas (memory via `RLIMIT_AS`, CPU via `RLIMIT_CPU`, process count via `RLIMIT_NPROC`)
3. Execute `sandbox-exec -f <profile> <cmd> <args...>`

**Linux path (full isolation):**

1. Probe for user namespace availability; fall back to reduced mode if restricted
2. Fork self with `--init` flag and config via temp file path (`SAFER_EXEC_CONFIG_PATH`) or env var (`SAFER_EXEC_CONFIG`)
3. Unshare namespaces (user, mount, PID, UTS, network)
4. Map UID/GID to root inside the user namespace for mount privileges
5. Create cgroup v2 hierarchy for resource quotas
6. Mount tmpfs root, bind-mount read/write paths, mount proc and sysfs
7. Apply Landlock v2 network confinement rules (well-known ports 1-1024 auto-allowed)
8. Apply seccomp-bpf filter blocking ptrace, kcmp, pidfd_getfd, unshare, mount, pivot_root
9. `pivot_root` to the new filesystem tree (hard error with `--strict`; chroot fallback otherwise)
10. `execve` the target command

**Windows path:**

1. Probe the host with `wxc-exec --probe` and refuse MXC's host-ACL-mutating tier without consent
2. Start the egress proxy when `proxyEgress` (or learning) needs it
3. Translate the `ExecConfig` into an MXC 1.0.0 request (`go/internal/mxc`): grants, WFP egress rules or proxy, environment, quoted command line, denial capture
4. Start `wxc-exec.exe` suspended, assign it to a job object carrying the memory, CPU and process limits, and resume it
5. Forward the workload's output while extracting MXC's stderr protocol (error envelope, denial-report pointer)
6. Emit audit entries, learned policies, dry-run reports and filesystem diffs in the shared formats

**Linux path (reduced isolation — user namespaces unavailable):**

1. Fork self with `--init-reduced` flag (no unshare)
2. Create cgroup v2 hierarchy for resource quotas
3. Apply Landlock v2 network confinement rules
4. Apply seccomp-bpf syscall filter
5. `execve` the target command (host filesystem fully visible)

Results come back over a **report channel**: an extra pipe the Node layer passes as stdio[3] and names in the config's `reportFd`. Each line on it is one JSON object: an audit entry (`{"audit":{"type":"lib-load",...}}`), a structured result (`{"result":"FSDIFF","data":{...}}`, also `LEARNED`, `CRYPTO`, `DRYRUN` and `PROFILE`) or an engine message (`{"message":{"level":"warning","text":"..."}}`, levels `warning`, `error` and `info`). The sandboxed command never inherits it: the engine marks it close-on-exec (POSIX) or non-inheritable (Windows, where libuv hands it over in the C runtime's descriptor table), and the Linux engine also makes itself non-dumpable so its `/proc/<pid>/fd` entries stay closed. The engine's own warnings and errors, from the parent process and from the Linux `--init` child that sets up the sandbox, are message records, so stdout and stderr carry only the command's output: after a run, any `safer-exec:` line found there was written by the command itself, and a consumer that wants the engine's messages reads `result.messages` instead of scanning stderr for a prefix a traced program could print too. Piped runs (the CLI) forward the message records to stderr as they arrive, so interactive output looks as it always did. The `--init` process stays alive as PID 1 when `useReaper` is on, in the workload's PID namespace, so it closes the report channel and the audit pipe before it forks the target, and `pidfd_getfd` is on the seccomp blocklist; the init process's own failures, including a failed strict-mode setup, are message records sent before that point. Under `--dry-run` with `strace` the inner process runs without the channel (the tracer would keep it open) and its messages take the stderr form.

Run by hand without `reportFd`, the engine keeps the older protocol: `FSDIFF:`, `LEARNED:`, `CRYPTO:`, `DRYRUN:` and `PROFILE:` lines on stdout (or in `structuredOutputPath`), audit entries as JSON lines on stderr, and its messages as `safer-exec:` lines there.

## Standalone SEA Binaries

For environments without Node.js, or when you want to execute sandboxed commands directly using a standalone binary, pre-built Single Executable Application (SEA) binaries are published to GitHub Releases.

Each file holds the CLI and the statically compiled Go engine, and comes in two kinds. `safer-exec-<os>-<arch>[-musl]` packs Node.js with the sources of the CLI. `safer-exec-<os>-<arch>[-musl]-bun` holds the CLI compiled ahead of time by [Bun](https://bun.com) 1.5.0 and no Node.js. Both take the same options and use the same engine, and CI compares the Bun file with the CLI under Node.js on every platform. The `-bun` files are part of the releases from 2.0.0 on.

The Bun file is smaller and starts sooner. The table shows files built from the sources of version 1.4.5 with the current packaging, on an Apple M4 Pro with macOS 15. The times are medians of alternating runs on a machine that had other work to do, so compare the columns and not the absolute values.

|                                             | Node.js file | Bun file |
| ------------------------------------------- | ------------ | -------- |
| Size of the file                            | 29 MB        | 24 MB    |
| Size of the unpacked directory              | 99 MB        | 67 MB    |
| `--version`, first run, which unpacks it    | 155 ms       | 91 ms    |
| `--version`, later runs                     | 60 ms        | 15 ms    |
| `--disable-network -- /usr/bin/true`, later | 197 ms       | 160 ms   |

The Linux files without `-musl` in the name that are compiled by Bun need glibc 2.17 or later.

### Supported Platforms and Architectures

- **macOS Intel (`darwin-amd64`)**
- **macOS Apple Silicon (`darwin-arm64`)**
- **Linux GNU (`linux-amd64`, `linux-arm64`)**
- **Linux Musl (`linux-amd64-musl`, `linux-arm64-musl`)**

Windows is available through the npm packages (`@cdxgen/safer-exec` with the `@cdxgen/safer-exec-windows-amd64` / `-arm64` engine and MXC executor), not yet as a standalone binary.

### Download and Verification

You can download and verify the integrity of the standalone binaries using `curl` and `sha256`:

```bash
# Set parameters
OS="linux" # or "darwin"
ARCH="amd64" # or "arm64"
LIBC="" # or "-musl" for alpine/musl distributions
RUNTIME="" # or "-bun" for the file compiled by Bun, from 2.0.0 on
VERSION="2.0.0"

NAME="safer-exec-${OS}-${ARCH}${LIBC}${RUNTIME}"

# Download binary and checksum files
curl -L -O "https://github.com/cdxgen/safer-exec/releases/download/v${VERSION}/$NAME"
curl -L -O "https://github.com/cdxgen/safer-exec/releases/download/v${VERSION}/$NAME.sha256"

# Verify checksum
if [[ "$OS" == "darwin" ]]; then
  shasum -a 256 -c "$NAME.sha256"
else
  sha256sum -c "$NAME.sha256"
fi

# Make binary executable and run
chmod +x "$NAME"
"./$NAME" --version
```

Each `-bun` file also has a CycloneDX SBOM in the release, `safer-exec-<os>-<arch>[-musl]-bun-postbuild.cdx.json`. It is made from the finished file and lists Bun with the libraries built into it, the npm package, and the engine with its Go modules and the version of the Go standard library.

On Alpine Linux both kinds of file need the C++ library of the distribution: `apk add libstdc++`.

### Where a Standalone Binary Unpacks

Before the CLI starts, a standalone binary of either kind unpacks itself to `caxa` in the temporary directory, for example `/tmp/caxa`. Later runs start what is there and do not compare it with the file again, so whoever can write to this directory decides what the next run executes.

> **Releases up to 1.4.5 are affected by [GHSA-w95w-rhvj-hvh5](https://github.com/cdxgen/caxa/security/advisories/GHSA-w95w-rhvj-hvh5).** On a Linux machine that several users share, another local user can put a program into `/tmp/caxa` before the first run of a standalone binary, which then starts it. Use a later release, or set `CAXA_TEMP_DIR` to a private directory as shown below. The npm package is not affected.

Later releases use the default directory only when it is a real directory that belongs to the current user or to root and that nobody else can write to. If `caxa` does not qualify, the binary uses `caxa-<uid>` next to it under the same rules, and if that does not qualify either, it stops with a message that names the directory. Delete such a directory instead of changing its mode, because the files in it may come from someone else.

`CAXA_TEMP_DIR` names another directory. It is used without these checks, so choose one that only the user who runs safer-exec can write to, and set it for every run:

```bash
install -d -m 700 "$HOME/.cache/safer-exec"
export CAXA_TEMP_DIR="$HOME/.cache/safer-exec"
```

The sandboxed command must not be able to change the unpacked files either. safer-exec makes them and the binary read-only for the command, also when a write path covers them. `--learn` restricts nothing, so use it only with commands you trust. Linux in [reduced isolation](#full-isolation-on-ubuntu-2404) cannot take a part out of a write path, so do not grant `/tmp`, or another directory above the unpacked files, for writing there.

An AppArmor profile names the path of the engine, and `sudo safer-exec bootstrap-apparmor` run from a standalone binary uses the path in the unpacked directory. Set `CAXA_TEMP_DIR` to a permanent directory that only root can write to for this command and all later runs, and run the command again after an update, because each version unpacks to a directory of its own. Old versions are not removed.

### Differences of the Bun Files

- The policies for package managers let the command read the Node.js installation. The Bun file has none of its own, so it takes the first `node` in an absolute directory on `PATH`. A shim of a version manager that is a link to another program does not count. Without Node.js on `PATH` the policies work, but grant no such directory.
- `safer-exec diagnostics` prints the version of Bun in place of that of Node.js.
- With `BUN_BE_BUN=1` in its environment the program does not run as safer-exec. It has no Bun command line either, so it ends with an error and starts no command. Unset the variable if another tool has set it.

Agent hooks that `safer-exec harness install` writes from a standalone binary of either kind call the binary by its path. Put it in its permanent place first, and install the hooks again after moving it.

## Prerequisites

**macOS:** Works out of the box using the built-in `sandbox-exec`.

**Linux:**

- **Learning Mode** requires `strace` to be installed (`sudo apt install strace`).
- On most distributions (Debian, Fedora, Arch, Alpine/Musl, Ubuntu ≤ 23.10) safer-exec works out of the box with full namespace isolation.
- On **Ubuntu 24.04+** user namespace creation is restricted by AppArmor by default. safer-exec automatically detects this and falls back to **reduced isolation mode** (seccomp-bpf + Landlock only; no filesystem, PID, or network namespace isolation). A warning is printed. See [Full Isolation on Ubuntu 24.04+](#full-isolation-on-ubuntu-2404) below to restore full isolation with an AppArmor profile.

**Windows:** Windows 11 with the August 2026 servicing update or later, and the `@cdxgen/safer-exec-windows-*` package that carries the MXC executor. See [Windows](#windows-microsoft-execution-container) for the exact builds.

**Linux Resource Limits (Cgroup v2):**
The kernel applies limits only in a cgroup whose parent hands out the controllers, which the cgroup of a login session or a service does not do. When a limit is set and the engine's own cgroup cannot hold it, the engine asks systemd over D-Bus for a scope of its own with delegated controllers (`safer-exec-*.scope`, under the user's service manager, or under the system's for root) and moves there. No root access is needed. It does need a running user manager with a D-Bus socket at `/run/user/<uid>/bus`, which every login session has on current distributions. A user without a login session, such as a CI account, gets one with `sudo loginctl enable-linger <user>`.

systemd decides which controllers a user gets. Memory and PID limits are delegated by default; CPU is missing with older systemd versions, such as the one in Ubuntu 22.04, and IO is usually missing. An administrator can add them:

```bash
sudo mkdir -p /etc/systemd/system/user@.service.d
printf '[Service]\nDelegate=cpu cpuset io memory pids\n' | sudo tee /etc/systemd/system/user@.service.d/delegate.conf
sudo systemctl daemon-reload

# Log out and back in for the change to take effect.
```

The scope is outside the cgroup the engine was started in, so limits that the caller's own service or scope sets no longer cover the command. Set the same limits on the run, or set them on a slice that holds the scope, such as `user-<uid>.slice`. Stopping the caller's service ends the sandbox only through `dieWithParent`, which is on by default (see [process lifetime](#process-lifetime)).

The limits are only as strong as the command's lack of access to `/sys/fs/cgroup`. A write path that covers it or lies in it lets the command raise its limits, so the engine warns about such a grant when a limit is set, and refuses the run under `--strict`.

_Note on Alpine Linux (OpenRC):_ Alpine Linux uses OpenRC as the init system instead of systemd. OpenRC mounts cgroup v2 automatically at `/sys/fs/cgroup`. There is no systemd to ask for a delegated cgroup, and the kernel does not let a cgroup that holds processes hand out controllers such as memory and IO, except the root cgroup. Resource limits therefore need the engine to run as `root` in the root cgroup of the host, with the controllers enabled there.

_Note: Where a limit cannot be applied (for example in an ordinary Docker container, whose `/sys/fs/cgroup` is read-only), `safer-exec` prints a warning and runs the command without that limit; all other sandbox constraints (filesystem, network, syscalls) still hold. With `--strict` it refuses to run the command instead, whichever limit is affected._

A command that is killed at its memory limit ends with exit code 137, and the engine adds a warning that names the limit (see [exit codes](#runcmd-args)).

## Process lifetime

At the timeout the Node wrapper kills the engine and its process group (a Linux, macOS or OpenBSD engine with `dieWithParent` is first asked to stop, so that it cleans up), and the sandboxed command dies with them, even one that started a session of its own. In full isolation every process the command started dies too. In reduced isolation there is no PID namespace: with `dieWithParent` a supervisor outside the group finds and kills all of them (not when `newSession` is off and the engine has a controlling terminal, where it has to stay in the group), and without it processes the command started can stay behind. The run then still returns, without their remaining output.

With `dieWithParent`, the default in the library and the CLI, a run also ends with the process that started it. When Node.js exits, the wrapper ends the runs that are still active, on every POSIX platform. The library installs no signal handlers, so an application that a signal can end should handle it and call `process.exit()`; the CLI does this for SIGINT, SIGTERM and SIGHUP and exits with 128 plus the signal number.

On Linux the engine does not depend on the wrapper for this. It asks the kernel for SIGTERM when its parent dies, and on SIGTERM, SIGINT or SIGHUP it stops the sandbox, does its usual cleanup and exits with 128 plus the signal number (a signal that the caller ignores, as under `nohup`, stays ignored). When the engine is killed with SIGKILL, the supervisor of the command kills it. Learning mode and dry runs are stopped in the same way.

On macOS the engine enforces the timeout itself, and exits with 124 after it has killed the command and the processes it started. With `dieWithParent` it does the same on SIGTERM, SIGINT and SIGHUP and within half a second of the death of its parent, and exits with 128 plus the signal number. When the command ends by itself, `dieWithParent` also stops the processes that it left in the background, as the PID namespace does in full isolation on Linux. A process that started a session of its own and whose parent has exited is not found. Nothing stops the command there when the engine itself is killed with SIGKILL.

The OpenBSD engine does as the macOS engine does, and also stops on SIGQUIT. It has no way to follow a process that started a process group of its own and lost its parent (see [docs/platform-openbsd.md](docs/platform-openbsd.md#timeout-and-lifetime)).

With `dieWithParent: false` (`--no-die-with-parent`) the command outlives the engine and the Node.js process. The timeout still applies while they live.

## Linux Isolation Modes

safer-exec runs in one of two modes on Linux, chosen automatically at startup:

| Mode                   | Filesystem isolation      | PID namespace | Network namespace          | Seccomp | Landlock | Cgroup limits |
| ---------------------- | ------------------------- | ------------- | -------------------------- | ------- | -------- | ------------- |
| **Full** (default)     | ✓ bind-mount + pivot_root | ✓             | ✓ (if `--disable-network`) | ✓       | ✓        | ✓             |
| **Reduced** (fallback) | ✗                         | ✗             | ✗                          | ✓       | ✓        | ✓             |

Full mode requires the ability to create unprivileged user namespaces (`unshare -U`). Reduced mode is used automatically when this is unavailable or the engine cannot be executed in the new namespaces, and a warning is printed to stderr:

```
safer-exec: warning: user namespaces unavailable — running with reduced isolation (seccomp + landlock only; no filesystem, PID, or network namespace isolation). Install the safer-exec AppArmor profile for full isolation.
```

In full mode the command can read the sandbox's own `/proc`, which holds only the processes of the sandbox. In reduced mode `/proc` is the host's and only `/proc/self/maps` of the command is readable; a program that it starts and that needs `/proc`, such as a GraalVM native image, needs `--read-path=/proc`.

In reduced mode, seccomp and Landlock are all that restricts the command. Fork blocking and the syscall restrictions stay the same. How much of the rest is enforced depends on the kernel, and the engine warns about what is not:

- Landlock (Linux 5.13 or later, enabled at boot) limits file access to the configured paths. Without it the command can read and write every file that the user can. Before Linux 6.2 the command can still empty files that the user can write to.
- `disableNetwork` refuses internet sockets. With `allowLoopback` it stops only TCP connections, and only on Linux 6.7 or later.
- Limits on ports need Linux 6.7 or later.
- On Linux 6.12 or later the command cannot send signals to processes outside the sandbox.

Hidden paths, `--diff` and `blockExec` for single programs are not available. `--strict` refuses to run in reduced mode.

## Full Isolation on Ubuntu 24.04+

Ubuntu 24.04 (and later) restricts unprivileged user namespace creation by default via AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`). The restriction is per-binary: you can grant safer-exec permission without changing the system-wide setting.

### Install the AppArmor profile

```bash
sudo tee /etc/apparmor.d/safer-exec > /dev/null << 'EOF'
# AppArmor profile for safer-exec — grants permission to create
# unprivileged user namespaces required for full sandbox isolation.
abi <abi/4.0>,
include <tunables/global>

profile safer-exec /usr/local/bin/safer-exec-rt flags=(unconfined) {
  userns,
}
EOF

sudo apparmor_parser -r /etc/apparmor.d/safer-exec
```

Adjust the path (`/usr/local/bin/safer-exec-rt`) to wherever the binary is installed. When using the npm package, the binary lives inside `node_modules/@cdxgen/safer-exec-linux-*/bin/safer-exec-rt` — you can use a glob pattern:

```bash
sudo tee /etc/apparmor.d/safer-exec > /dev/null << 'EOF'
abi <abi/4.0>,
include <tunables/global>

profile safer-exec <path to>/node_modules/@cdxgen/safer-exec-linux-*/bin/safer-exec-rt {
  # Allow user namespaces
  userns,
  # Add other necessary rules (ix/px for child processes, file r/w, etc.)
}
EOF

sudo apparmor_parser -r /etc/apparmor.d/safer-exec
```

The profile takes effect immediately (no reboot required). Verify with:

```bash
# Should show the profile loaded
sudo aa-status | grep safer-exec
```

### Alternative 1: Elevate ONLY the Go Runtime binary

```
sudo setcap 'cap_sys_resource,cap_bpf,cap_perfmon,cap_sys_ptrace,cap_sys_admin+eip' /usr/local/bin/safer-exec-rt
```

> [!NOTE]
> **Automatic Bootstrapping (CI/Root execution):**
> If the Go runtime binary is missing from `/usr/local/bin/safer-exec-rt` and the process runs under root permissions (UID 0), the npm wrapper automatically copies/bootstraps the binary to `/usr/local/bin/safer-exec-rt` and executes `setcap` internally during the initial run to enable capability-sensitive tracing out of the box.

### Alternative 2: system-wide sysctl (not recommended)

If installing an AppArmor profile is not an option (e.g., in ephemeral CI environments), you can disable the restriction globally:

```bash
# Temporary (lost on reboot)
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0

# Permanent
echo 'kernel.apparmor_restrict_unprivileged_userns=0' | sudo tee /etc/sysctl.d/99-userns.conf
sudo sysctl -p /etc/sysctl.d/99-userns.conf
```

This weakens a system-wide security policy. Prefer the AppArmor profile for production systems.

## Windows (Microsoft eXecution Container)

On Windows the Go engine runs the command through the [Microsoft eXecution Container (MXC)](https://github.com/microsoft/mxc) executor, `wxc-exec.exe`, using MXC's ProcessContainer backend. On current Windows 11 builds that is an OS **BaseContainer** (`CreateProcessSecurityEnvironment`):

- The process sees only the paths it is granted, plus the read-only Windows directory. Program Files, the user profile and the drive root are invisible without a grant.
- Network traffic is filtered per container by the Windows Filtering Platform (WFP). In proxy mode the container can reach nothing but safer-exec's egress proxy.
- Clipboard, input injection, desktop, handle and atom access are restricted through job UI limits.
- `wxc-exec.exe` itself runs inside a safer-exec job object. MXC's own job nests under it, so the memory, CPU and process-count limits cover the whole workload tree, and the tree is killed if safer-exec exits.

### Requirements

| Item         | Requirement                                                                                                                                                                                                                                                                                                                                                    |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Windows      | Windows 11 24H2 build 26100.9278 or later, 25H2 build 26200.9278 or later, or 26H1 build 28000.2804 or later (the August 2026 servicing update) for the BaseContainer tier. Windows Server is not on MXC's supported list. Run `safer-exec diagnostics` to check a machine.                                                                                    |
| MXC executor | `wxc-exec.exe`, shipped next to `safer-exec-rt.exe` in `@cdxgen/safer-exec-windows-amd64` and `-arm64`, together with MXC's license and the list of Rust crates compiled into it. It is built from a pinned MXC commit by `.github/scripts/build-mxc.ps1`. Set `SAFER_EXEC_MXC_EXEC` to an absolute path to use another copy; `PATH` is never searched for it. |
| Session      | An interactive session for programs that load `user32.dll` (Node.js, Java). A container started from session 0 (a Windows service or an SSH logon) cannot open that session's window station, and such programs fail with `STATUS_DLL_INIT_FAILED`. Console-only programs (cmd, curl, Go and Rust binaries, Python) are unaffected.                            |

On older Windows builds MXC can only fall back to an AppContainer tier that grants access by **adding entries to the access control lists of every granted path on the host**. safer-exec refuses that tier unless you consent with `windowsAllowDaclMutation()` or `--windows-allow-dacl-mutation`. On that tier a grant applies to the whole tree below it, so safer-exec also refuses grants on drive roots there. MXC restores the original ACLs when the run ends, and if it is killed first, the next `wxc-exec.exe` start (including the probe safer-exec runs before every command) replays the saved backups. The consent is never written into a learned policy file; set it in a policy file by hand if that is what you want.

### How the policy maps

| safer-exec setting                       | Windows enforcement                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `readPaths` / `writePaths`               | MXC read-only and read-write grants. The working directory and the command's own directory are granted read access automatically; when the command lives directly in a broad directory (the user profile, Desktop, Documents, Downloads or a drive root), only the program file is granted. Paths that do not exist, POSIX paths without a drive (`/etc/ssl/certs`), wildcards and alternate data streams are skipped. Paths spelled with trailing dots or spaces or with 8.3 short names are normalized first. A grant on a drive root (`C:\`) does not extend to its subdirectories. |
| `denyPersistenceWrites`                  | When a broader write grant covers them, denies the Startup folders, the PowerShell profile directories (under the real Documents folder, including a OneDrive-redirected one), `%LOCALAPPDATA%\Microsoft\WindowsApps`, `%APPDATA%\npm`, and `.bashrc`, `.bash_profile`, `.profile`, `.gitconfig`, `.npmrc` and `.ssh` in the profile. A Windows container cannot deny a path that does not exist, so missing locations are reported as not enforced (and fail `strict` runs).                                                                                                          |
| `protectHome` / `privateTmp`             | The container already hides the user profile and the host's temp directory. A grant that reaches into them is reported as not enforced and fails `strict` runs: under `protectHome` a write grant inside the profile (`read-only`) or any grant inside it (`tmpfs`), under `privateTmp` any grant inside or above `%TEMP%` or `%TMP%`. Linux drops or covers such grants; Windows keeps them. `protectSystem` needs nothing, since `%SystemRoot%` is read-only inside the container, and `blockInterpreters` counters a macOS-only exemption.                                          |
| `disableNetwork`                         | Blocks inbound and outbound traffic. DNS resolution fails as well.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `allowHosts` / `allowIPs` / `allowPorts` | Hosts are resolved to their addresses and allowed as `/32` and `/128` WFP rules on the allowed TCP ports (default 80 and 443). Egress is pinned to addresses, unlike Linux and macOS; other sites served from the same addresses (CDNs, shared cloud front ends) are reachable too, so use `proxyEgress` when the hostname itself must be enforced. Wildcard hosts (`*.example.com`) cannot be pinned and need `proxyEgress`. Private-network destinations need Windows' `privateNetworkClientServer` capability, which also admits private-network inbound connections.               |
| `proxyEgress`                            | WFP confines the container to the loopback proxy, which enforces hostnames at CONNECT time. Clients that ignore `HTTP(S)_PROXY` fail rather than connect. The proxy has no package identity, so MXC's identity-less proxy mode is used; MXC documents that mode as its weaker option, but the engine tests verify on Windows 11 25H2 that other loopback services, the host's LAN address and allowed hosts dialed directly all stay unreachable.                                                                                                                                      |
| `allowLoopback`                          | Host loopback for direct-egress policies, on hosts whose container API supports it (`host_loopback` in diagnostics); otherwise it stays blocked with a warning. Windows cannot scope it by port: every loopback service on the host becomes reachable.                                                                                                                                                                                                                                                                                                                                 |
| `allowListen`                            | Admits private-network inbound connections; Windows cannot scope them by address or port.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `maxMemoryMB`                            | Job-wide committed-memory limit, plus a 32 MB allowance for the launcher. When the workload exceeds it, safer-exec terminates it with exit code 137, matching a Linux cgroup OOM kill. Windows on its own would only fail the allocation, which leaves many runtimes hung.                                                                                                                                                                                                                                                                                                             |
| `maxCPUCores`                            | Job CPU-rate hard cap as a share of the machine's logical processors.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `maxProcesses` / `blockFork`             | Job active-process limit. A `.bat` or `.cmd` command (for example `npm.cmd`) is allowed two extra processes for its `cmd.exe` interpreters. Any program the script starts can use those two slots, so `blockFork` on a batch command is reported as not enforced.                                                                                                                                                                                                                                                                                                                      |
| `blockExec` / `allowExec`                | Windows has no per-executable exec filter. An absolute-path entry is enforced when that path is unreachable inside the container (outside every grant and outside `%SystemRoot%`). A bare name such as `curl` means "the program `PATH` finds" and is enforced when no `PATH` directory readable in the container contains it; a copy stored elsewhere can still be started by its full path, as on macOS. With `blockFork` on an executable, the process limit enforces every exec rule. Anything else is reported as not enforced.                                                   |
| `traceExec` (with `enableAudit`)         | `process-exec` audit entries for every process the job starts, including ones that exit before they can be identified.                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `traceLibraries`                         | `lib-load` audit entries for every DLL and other image the workload's processes load (not each process's own executable, not the launcher's or the console host's loads), from a Microsoft-Windows-Kernel-Process ETW session the engine runs outside the container. Windows lets only administrators and members of the Performance Log Users group start such a session; without that right the run continues with a warning, and `strict` refuses it.                                                                                                                               |
| `traceCrypto`                            | Crypto DLLs the workload loads, with their versions, from the same ETW session, and the TLS version, cipher suite and key-exchange group of every connection through `proxyEgress`, read from the handshake by the egress proxy. eBPF crypto and operation tracing are Linux-only.                                                                                                                                                                                                                                                                                                     |
| `enableAudit`                            | MXC denial capture. See the limitations below. Resource-limit hits are reported as `resource-limit` entries.                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `enableLearn`                            | A contained run with denial capture and a recording egress proxy. The proxy forwards to any public host and records it, but refuses loopback, link-local (cloud metadata) and multicast addresses. The learned policy lists the hostnames the proxy forwarded, the grants the run had and the file accesses denial capture reported, minus anything a person would not grant by hand: drive roots, the profile and its AppData roots, Program Files, ProgramData, `%SystemRoot%`, paths spelled through aliases, and write access to persistence locations.                            |
| `enableDryRun`                           | A deny-all run (bootstrap reads only, no network) reported through denial capture.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `enableDiff`                             | Snapshot diff of the write paths.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `lockFiles`                              | `LockFileEx` on a sentinel byte range beyond the file data, so locks are advisory like `flock(2)`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `timeoutMs`                              | MXC process timeout (exit code 124), with a job-termination backstop 30 s later.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `detectFIPS` / `strictFIPS`              | The `FipsAlgorithmPolicy\Enabled` registry value.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `windowsBlockWin32k`                     | Turns on the Win32k system-call disable mitigation (no GUI subsystem at all). Breaks programs that load `user32.dll`, including Node.js. Off by default, so by default the workload can reach the Win32k kernel attack surface; enable it for console-only workloads.                                                                                                                                                                                                                                                                                                                  |
| `strict`                                 | Any requested restriction Windows cannot enforce, or any grant Windows must make broader than requested, becomes an error instead of a warning.                                                                                                                                                                                                                                                                                                                                                                                                                                        |

The environment follows the minimal-inheritance model of the other engines with a Windows baseline (`PATH`, `PATHEXT`, `SystemRoot`, the profile folders, processor variables). Names are matched case-insensitively. Variables that load code into .NET or PowerShell processes (CLR and CoreCLR profilers, `DOTNET_STARTUP_HOOKS`, `DOTNET_ADDITIONAL_DEPS`, `DOTNET_SHARED_STORE`, `DOTNET_DiagnosticPorts`, every `COMPlus_*` setting, `__COMPAT_LAYER` and `PSModulePath`) are removed unless named in `allowEnvs`. `NoDefaultCurrentDirectoryInExePath=1` is set so that batch shims and child processes do not run programs planted in the working directory.

Commands resolve through `PATH` and `PATHEXT` without the implicit current-directory search, and only `.com`, `.exe`, `.bat` and `.cmd` files are started. Arguments are quoted for `CommandLineToArgvW`. Batch files run through an explicit `cmd.exe /d /e:ON /v:OFF /c` whose arguments are quoted for cmd's own parser, so an argument such as `x&calc` or `%PATH%` reaches the script literally (the CVE-2024-24576 "BatBadBut" class). When the command is `cmd.exe` itself, the arguments after `/c`, `/k` or `/r` are joined into one command string and run as `cmd.exe /d /s /c "<command>"`, the way Node's `shell` option does: they are shell syntax, not literal arguments. Pass untrusted values to a `.bat` or `.cmd` script instead.

safer-exec keeps its per-run request and denial-report files in `%TEMP%\safer-exec-mxc`, and every request denies that directory and MXC's own state directory (`%LOCALAPPDATA%\Microsoft\MXC`) to the container whenever a grant would reach them. The workload shares MXC's stderr, so the engine never trusts protocol lines it sees there: the denial report is read only from the run directory, a reported timeout must match the engine's own clock, and audit and diff output are produced even when MXC reports a failure.

Not available on Windows: I/O rate limits, `blockJIT`, seccomp filters, `blockCrypto`, `blockTPM`, eBPF URL tracing and crypto operation tracing, `tmpOverlayPaths` and `bindFds`.

### Known limitations

- **Denial capture coverage.** On BaseContainer hosts MXC's denial capture reports accesses that conflict with a grant (for example a write under a read-only grant) and probes of protected directories, but not reads or writes of paths outside every grant. It is also best-effort: the same attempt is not reported on every run. Audit, learn and dry-run reports are therefore partial, so grant missing paths explicitly and iterate. Enforcement does not depend on capture. MXC's permissive capture mode is not used, because on these hosts it lifts enforcement while recording nothing.
- **Ancestor directories.** Tools that resolve real paths by walking from the drive root fail when an ancestor of a granted path is not readable. Node.js does this for script paths; run it with `NODE_OPTIONS=--preserve-symlinks --preserve-symlinks-main` (and `allowEnvs: ['NODE_OPTIONS']`), or wait for hosts that support MXC's `enumeratePaths` (`enumerate_paths` in diagnostics). `--preserve-symlinks` changes how symlinked packages (pnpm layouts, workspaces) resolve.
- **Built-in policies.** The ecosystem policies (`npm`, `pypi`, `maven` and the rest) name macOS and Linux locations such as `~/.npm` and `/etc/ssl/certs`. On Windows those paths are skipped, so pass the Windows locations (for example `%LOCALAPPDATA%\npm-cache`) as explicit read or write paths or in a policy file.
- **`cmd.exe` builtins.** `del` fails inside a BaseContainer even in a writable grant; programs that delete through the Win32 API (Node, Python, Go, `rmdir /s`) are unaffected.
- **Standalone binary.** Windows is available through the npm packages only, not yet as a standalone binary.

## Pre-built Policies

Apply a hardened profile for common package managers. User-defined settings take precedence over policy defaults when both are present.

```js
const result = await new SaferExec().applyPolicy("npm").run("npm", ["install"]);
```

Available policies: `npm`, `pnpm`, `yarn`, `pypi`, `maven`, `cargo`, `rubygems`, `composer`, `deno`, `gomod`, `bun`, `nuget`, `uv`, `pnpmInstall`, `poku`, `cdxgen`.

Each policy is platform-aware. Paths are resolved at runtime based on the operating system. For example, the npm policy detects the Node binary directory, resolves SSL certificate paths for macOS versus Linux, and sets registry host allow lists for npm, Yarn, and JS CDN endpoints.

Policies that cover JavaScript package managers include `blockFork: true` and `blockExec: ['*']` by default to prevent postinstall scripts from spawning subprocesses.

All built-in policies set `denyPersistenceWrites: true`, so an install can never stage a LaunchAgent, a loader plugin, or a binary in `/usr/local/bin` (enforced on macOS; Linux is already deny-by-default for ungranted paths). The non-interpreter ecosystems (`npm`, `pnpm`, `yarn`, `bun`, `deno`, `maven`, `cargo`, `gomod`, `composer`, `nuget`) additionally set `blockInterpreters: true`, blocking the Apple-signed scripting engines and sampling tools that can load in-memory shellcode. The interpreter-driven ecosystems (`pypi`, `uv`, `rubygems`) deliberately leave `blockInterpreters` off, since their own runtime is one of those engines. `blockJIT` is never enabled by default — every ecosystem runs or can invoke a JIT (V8/Node, the JVM), so enable it only for workloads you know do not JIT.

The `nuget` policy covers the .NET SDK (`dotnet restore/build/publish`). It allowlists the NuGet v3 service index (`api.nuget.org`) **and** the package CDN (`globalcdn.nuget.org` — restore fails with NU1301 if the CDN is blocked), plus `builds.dotnet.microsoft.com` for SDK/runtime downloads (the legacy `dotnetcli.azureedge.net` CDN was retired in January 2025). Because MSBuild spawns worker nodes and the VBCSCompiler build server, the policy keeps `blockFork: false` and an empty `blockExec` list, and pins `DOTNET_CLI_TELEMETRY_OPTOUT=1` / `NUGET_XMLDOC_MODE=skip`.

### Registry settings (`registry-settings`)

A package tool that loses its registry configuration falls back to the public registry, which sends internal package names there and allows dependency confusion. The package-tool policies therefore keep the caller's registry variables and configuration files for their own tool. The preset is on by default.

| Policy | Family | Variables kept | Files granted read-only |
| --- | --- | --- | --- |
| `npm` | npm | `npm_config_` registry, scoped registry, `//host/:` credentials, TLS files, `userconfig`, `globalconfig`; `NODE_EXTRA_CA_CERTS` | user, global and project `.npmrc` |
| `pnpm`, `pnpmInstall` | npm, pnpm | npm's, the same keys as `pnpm_config_`, `XDG_CONFIG_HOME` | npm's, plus `rc`, `auth.ini` and `config.yaml` in the pnpm config directory |
| `yarn` | npm, yarn | npm's, `YARN_NPM_REGISTRY_SERVER`, `YARN_NPM_AUTH_TOKEN`, `YARN_NPM_AUTH_IDENT`, `YARN_NPM_ALWAYS_AUTH`, Yarn's CA, certificate and key file settings, `YARN_ENABLE_STRICT_SSL`, `YARN_UNSAFE_HTTP_WHITELIST` | npm's, plus user and project `.yarnrc` and `.yarnrc.yml` |
| `bun` | bun | `BUN_CONFIG_REGISTRY`, `BUN_CONFIG_TOKEN`, `NPM_CONFIG_REGISTRY`, `NPM_CONFIG_TOKEN`, `NPM_CONFIG_USERCONFIG`, `NODE_EXTRA_CA_CERTS`, `XDG_CONFIG_HOME` | user and project `.npmrc` and `bunfig.toml` |
| `pypi`, `uv` | python | `PIP_` index, find-links, trust, certificate, `PIP_CONFIG_FILE` and timeout settings; `UV_` index, find-links, index credential, TLS and config settings; `POETRY_REPOSITORIES_*`, `POETRY_HTTP_BASIC_*`, `POETRY_CERTIFICATES_*`, `POETRY_CONFIG_DIR`; `PDM_PYPI_*`, `PDM_CONFIG_FILE`, `PDM_IGNORE_STORED_INDEX`; `PIPENV_PYPI_MIRROR`; CA bundle variables, `NETRC`, `XDG_CONFIG_HOME` | `pip.conf`/`pip.ini`, `uv.toml`, Poetry `config.toml` and `auth.toml`, PDM `config.toml`, project `uv.toml`, `poetry.toml`, `pdm.toml`, `.venv/pip.conf` |
| `maven` | maven | `MAVEN_OPTS` and `MAVEN_ARGS` (routing parts), `MVNW_REPOURL`, `MVNW_USERNAME`, `MVNW_PASSWORD` | `~/.m2/settings.xml` and `settings-security.xml`, `$M2_HOME/conf/settings.xml`, project `.mvn/settings.xml` and `maven.config` |
| `maven` | gradle | `GRADLE_OPTS` (routing parts), `GRADLE_USER_HOME`, `ORG_GRADLE_PROJECT_*` ending in `Url`, `Uri`, `User`, `Username`, `Password` or `Token` | `gradle.properties`, `init.gradle(.kts)` and `init.d` in the Gradle user home, project `gradle.properties` |
| `gomod` | go | `GOPROXY`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOSUMDB`, `GOINSECURE`, `GOTOOLCHAIN`, `GOFLAGS`, `GOVCS`, `GOENV`, `GOAUTH` (`netrc` or `off`), `NETRC`, `XDG_CONFIG_HOME` | the `go env -w` file |
| `cargo` | cargo | `CARGO_HOME`, `CARGO_REGISTRY_DEFAULT`, `CARGO_REGISTRIES_*_{INDEX,TOKEN,SECRET_KEY,SECRET_KEY_SUBJECT,PROTOCOL}`, `CARGO_HTTP_` TLS and timeout settings, `CARGO_NET_OFFLINE`, `CARGO_NET_RETRY` | `config.toml` and `credentials.toml` (and their old names) in `CARGO_HOME`, project `.cargo/config.toml` |
| `nuget` | nuget | `NuGetPackageSourceCredentials_*`, `RestoreSources`, `RestoreAdditionalProjectSources`, `RestoreConfigFile`, `NUGET_CERT_REVOCATION_MODE`, `SSL_CERT_FILE` | user, additional and machine-wide `NuGet.Config` locations, project `nuget.config` |
| `rubygems` | rubygems | `BUNDLE_MIRROR__*`, per-host `BUNDLE_<HOST>` credentials, `BUNDLE_SSL_*`, `BUNDLE_CONFIG`, `BUNDLE_USER_CONFIG`, `BUNDLE_USER_HOME`, `BUNDLE_APP_CONFIG`, `GEMRC`, `SSL_CERT_FILE`, `XDG_CONFIG_HOME` | gemrc files, Bundler user and project config |
| `composer` | composer | `COMPOSER_HOME`, `COMPOSER_AUTH`, `SSL_CERT_FILE`, `XDG_CONFIG_HOME` | `config.json` and `auth.json` in `COMPOSER_HOME`, project `auth.json` |

The `cdxgen` policy runs every one of these tools and keeps all of the families. `deno` and `poku` keep none.

```js
new SaferExec().applyPolicy("npm");                                    // on: npm settings only
new SaferExec().applyPolicy("npm").registrySettings(false);            // off
new SaferExec().registrySettings(["python"]).readPaths("/usr");        // chosen families, no policy
new SaferExec({ registrySettings: false }).applyPolicy("cdxgen");
```

On the command line use `--no-registry-settings` or `--registry-settings=npm,python`. A policy file takes `"registrySettings": false` or a list of families, and `extends` carries the base policy's families. An explicit choice wins over the policy whichever is applied first.

**Precedence.** `env()` wins over `allowEnvs()`, which wins over the preset, which wins over a policy's default values. The `gomod` defaults for `GOPROXY`, `GOSUMDB` and `GOFLAGS` apply only when neither the environment nor the `go env -w` file sets them. `MAVEN_OPTS` and `GRADLE_OPTS` are added after the policy's own options, and the composer policy keeps the caller's `COMPOSER_HOME`.

**What is not kept.** Variables are admitted by name, not by prefix. Settings under the same prefixes that run a program or load code are never admitted, among them `npm_config_script_shell`, `npm_config_node_options`, `npm_config_git`, `PIP_PYTHON`, `UV_PYTHON`, `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_TARGET_*_RUNNER`, credential providers, `BUNDLE_BUILD__*`, `BUNDLE_LOCAL__*`, `BUNDLE_GEMFILE`, `GEM_HOME` and `GEM_PATH`. `PIP_KEYRING_PROVIDER` and `UV_KEYRING_PROVIDER` pass only values that start no program. `GOTOOLCHAIN` passes a toolchain name but not a path. `GOFLAGS` keeps `-mod`, `-modcacherw`, `-modfile`, `-trimpath`, `-tags`, `-buildvcs`, `-v`, `-x`, `-p`, `-race`, `-json` and `-count`, so `-toolexec`, `-exec` and `-ldflags` are dropped. `MAVEN_OPTS` and `GRADLE_OPTS` keep proxy, trust store, key store and repository properties and heap sizes, so `-javaagent` is dropped. `MAVEN_ARGS` also keeps `-s`, `-gs` and `-o`. The yarn policy sets `YARN_IGNORE_PATH=1` and the pnpm policy `npm_config_ignore_pnpmfile=true`, because the project configuration they can read may otherwise name code to run. The `cdxgen` policy sets neither.

**Also not covered.** Variables referenced from inside a configuration file (`${NPM_TOKEN}`, `${env.REPO_PASSWORD}`) are not found automatically; name them with `allowEnvs()`. `~/.netrc` holds credentials for any host and is granted only when `NETRC` names it. CA or key files referenced from inside a configuration file must be added with `readPaths()`. A relocated `GRADLE_USER_HOME` or `COMPOSER_HOME` that the tool has to write needs `writePaths()`. Configuration in parent directories of the working directory is not granted.

**Network.** When a policy restricts hosts, hosts named by the caller's registry URL variables (`npm_config_registry`, `PIP_INDEX_URL`, `UV_INDEX_URL`, `GOPROXY`, `CARGO_REGISTRIES_*_INDEX` and the like) are added to the allow list, along with any non-standard port. A host that appears only in a configuration file is never added: name it with `allowHosts()` (`--allow-host`), and its port with `allowPorts()` (`--port`) if it is not 80 or 443. With `proxyEgress` and on Windows, a host that is not allowed is refused. On macOS and Linux without the proxy only ports are restricted (see the threat model). A registry on `localhost` also needs `allowLoopback()`. The preset does not change how a tool combines indexes: with `PIP_EXTRA_INDEX_URL`, pip still asks PyPI as well.

## Egress Proxy — Hostname-Pinned Network Egress (`--proxy-egress`)

macOS Seatbelt cannot pin egress IPs (its network filters are port-only — the engine warns "any host is reachable on those ports"), and Linux Landlock NET rules are likewise port-granular. The egress proxy closes that gap:

```bash
safer-exec --proxy-egress --allow-host=registry.npmjs.org -- npm install
```

```js
const result = await new SaferExec()
  .allowHosts("registry.npmjs.org")
  .proxyEgress()
  .run("npm", ["install"]);
```

How it works:

1. The Go engine starts an HTTP CONNECT + absolute-form proxy on `127.0.0.1:<ephemeral port>` in the parent process (which has unrestricted network) and injects `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` into the sandboxed process.
2. Every `CONNECT host:port` (and plain-HTTP proxy request) is checked against the hostname allowlist (`allowHosts` plus `allowUrls` hosts) and the port allowlist. Matching is **exact or dot-boundary suffix only** — `evil-nuget.org.attacker.com` can never match `nuget.org` (the published bypass class against `endsWith()`-style allowlist checks). An IP-literal target (`127.0.0.1`, `[::1]`) matches only IP-literal or CIDR entries in `allowHosts`/`allowIPs` (compared by address, so `::1` and `0:0:0:0:0:0:0:1` are the same entry); a bare `*` or `*.example.com` entry never allows a literal, a CIDR never covers link-local (including the `169.254.169.254` metadata address), multicast or unspecified addresses (list the exact literal to allow one), and names are never matched against literal entries.
3. Allowed targets are tunneled and recorded once per `host:port` as a `proxy-connect` audit entry (`{"type":"proxy-connect","target":"registry.npmjs.org:443","details":"connect"}`; `details` is `http` for plain-HTTP proxy requests). Request paths and queries are never recorded. Denied targets get `HTTP 403` and a `proxy-violation` audit entry (`{"type":"proxy-violation","target":"CONNECT example.com:443"}`); query strings are stripped from denied absolute-form targets.
4. **Fail closed**: with an empty allowlist every target is denied. Ports default to 80/443 unless `allowPorts` narrows or widens them.

Platform behavior:

- **macOS**: the Seatbelt profile additionally confines **all** outbound traffic to the loopback proxy port (plus the local DNS resolver socket), so hostname enforcement applies to every TCP connection — not just proxy-aware clients. This turns macOS from "port-only confinement" into true hostname-level egress control.
- **Linux**: the proxy port is added to the Landlock connect allowlist. Enforcement here depends on whether you also set `allowPorts`:
  - **No `allowPorts`** (the bundled policies, and the recommended setup): adding the proxy port is what switches Landlock's connect gate on, so the sandboxed process can reach _only_ the proxy — every connection goes through the hostname allowlist.
  - **With `allowPorts`**: Landlock keeps permitting those ports, so a client that ignores `HTTP(S)_PROXY` can connect straight out and the proxy degrades to advisory. The engine prints a warning when it detects this combination. Drop the port allowlist if you want enforcing egress control.

  Either way, raw TCP protocols that ignore the proxy variables are not hostname-filtered on Linux unless the connect gate confines them to the proxy port. The proxy is skipped with a warning when `disableNetwork()` created an isolated network namespace (a sandboxed loopback cannot reach a host-side proxy; netns isolation is the stronger setting there).

Known limitation (shared with every proxy-based design, including Claude Code's sandbox): raw TCP protocols that ignore `HTTP(S)_PROXY` (e.g. SSH) are not hostname-filtered on Linux unless Landlock confines connects to the proxy port; on macOS they are blocked outright by the loopback-only Seatbelt rules.

## Covert-Channel and Egress-Bypass Detection

With auditing on (`--audit` / `.enableAudit()`), the engine also reports activity that suggests a workload is trying to get data past the sandbox. The OpenAI write-up [Securing our frontier model training environment](https://openai.com/index/securing-our-frontier-model-training-environment/) shows agents doing each of these. None of the checks denies anything, and none needs new configuration. They add audit entries, and only to audited runs:

| Entry type               | Platforms              | What it means                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------ | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `proxy-sni-mismatch`     | all (with the proxy)   | A tunnel's TLS server name differs from the host its `CONNECT` named. The proxy dials the `CONNECT` host, so the request reaches whatever else is served from that address (domain fronting through a CDN). The details say when the server name is not on the allowlist, or when Encrypted Client Hello hides the real name. Tunnels without SNI are not reported. Expect an entry for every ECH connection, and for a Unicode `CONNECT` host whose client sends the punycode name. |
| `proxy-embedded-url`     | all (with the proxy)   | A plain-HTTP request carries a URL for another host in a query parameter (split on `&` and `;`) or its path. An allowed service that fetches URLs it is handed (webhooks, link previews, image proxies) would carry the request on. The target is the request's host and port; the details name the parameter and the embedded URL's host and port. Paths and values are never recorded. Only the first request on a connection is parsed, and HTTPS requests cannot be checked. |
| `proxy-upload-heavy`     | all (with the proxy)   | The workload sent at least 1 MiB to an allowed target and at least four times what it received, totalled over all connections to that target. If no single target qualifies but the run as a whole does, one entry with the target `<n> targets` reports the spread. Tunnels still open when the run ends are closed and counted.                                                          |
| `proxy-bypass-attempt`   | Linux (with the proxy) | A process sent UDP, or made a connection, anywhere except the proxy. Landlock does not confine UDP and confines TCP by port only, so DNS lookups, QUIC, or a connection on an open port go around the hostname allowlist. The target is `udp <ip:port>`, `tcp <ip:port>`, `ip <ip:port>` when the socket type could not be read, or `udp socket` for each executable that opened UDP sockets. |
| `timing-channel-suspect` | Linux, Windows         | The sandbox's total CPU time (and, where the counter exists, IO bytes), sampled every 50 ms, switched between idle and a plateau at least 16 times in a 10-second window, with few samples in between. A process can signal another sandbox on the same host by alternating like this, through CPU or storage contention.                                                                |
| `shared-write-path`      | Linux, macOS, Windows  | Another safer-exec run of the same user that is running at the same time can write the same path (or one inside it). The two runs can pass data through files there.                                                                                                                                                                                                                  |
| `shared-lock-file`       | Linux, macOS, Windows  | Another run of the same user holds the same `lockFile`. Taking and releasing a lock is a one-bit signal.                                                                                                                                                                                                                                                                               |

Each type is capped at 256 entries per run (64 for the shared-path types); the first entry past the cap says so.

How each one is collected:

- **`proxy-bypass-attempt`** comes from a seccomp user-notification filter (Linux 5.5+) that the inner process installs before the sandbox's own filter, and hands to the engine over a socket (`SCM_RIGHTS`). It covers `socket(AF_INET/AF_INET6, SOCK_DGRAM)`, `connect`, and `sendto` with a destination. The engine reads the destination address from the process's memory and always lets the call continue; the sandbox's own filter still wins wherever it denies a call. `sendmsg`/`sendmmsg` are not watched (they carry IPC and connected-UDP traffic where a round trip per call would cost too much), so the destination of an unconnected `sendmsg` is not seen, though the UDP socket is. Where the container profile denies `process_vm_readv` or `pidfd_getfd` (Docker's default without `CAP_SYS_PTRACE`), destinations or socket types can be missing, but the workload is unaffected. A host's loopback stub resolver (`127.0.0.53:53` under systemd-resolved) is reported like any other destination. A workload that installs its own seccomp listener (a nested container runtime) gets `EBUSY`, as the kernel allows one per process. HTTP tracing uses the same listener for `execve` (see [Programs that contain their TLS library](docs/crypto-tracing.md#programs-that-contain-their-tls-library)). The watch is only active with `proxyEgress` and `audit` together; `disableNetwork` already cuts off every socket family.
- **`timing-channel-suspect`** samples the run's cgroup on Linux and its job object on Windows. On Linux an audited run gets a cgroup even without resource limits. Where the cgroup cannot be created (no delegation; under systemd, `systemd-run --user --scope -p Delegate=yes` provides it), nothing is sampled. The cgroup is a child of the engine's own, which holds the engine process, so the kernel cannot enable the io controller for it and only CPU is sampled on most hosts. macOS has no per-sandbox counter for this. It is a heuristic: a test runner that starts many short processes in a regular rhythm can trigger it too.
- **`shared-write-path` / `shared-lock-file`**: every run records its write paths and lock files in a per-user registry in the user's cache directory (`~/.cache/safer-exec-runs` on Linux, `~/Library/Caches/safer-exec-runs` on macOS, `%LocalAppData%\safer-exec-runs` on Windows) and removes the record when it ends. Audited runs compare themselves with the other live records when they start and when they finish. The macOS profile denies the workload any access to the registry. On Linux and Windows a policy that grants the cache directory lets the workload plant or delete records, so records are read as untrusted input: links, FIFOs, oversized files and records whose name does not match their content are skipped. Runs started with an older version of safer-exec do not register.

## Dry-Run Mode (`--dry-run`)

Runs the command with **all effects denied** — filesystem writes, network connections, and non-bootstrap reads all fail — and returns a structured report of everything the command attempted. No side effects occur; the exit code is synthetic `0`.

```bash
safer-exec --dry-run --json -- curl -s https://registry.npmjs.org/
```

```js
const result = await new SaferExec().enableDryRun().run("npm", ["install"]);
console.log(result.dryRun.summary); // { fileReads, fileWrites, networkOutbound, execAttempts, ... }
console.log(result.dryRun.events); // [{ type: "file-write", path: "/proj/node_modules/..." }, ...]
```

- **macOS**: bootstrap reads (system libraries, `/dev`, dyld cache) stay allowed so the binary can start and walk its control flow; every denied operation is reported by the kernel to the unified log, which the engine collects via `log show` after the run. Attribution follows the sandboxed process tree.
- **Linux**: the denied run is wrapped in `strace` (when available) so every attempted `openat`/`connect`/`execve` is captured — Landlock denials are silent `EACCES`, so the tracer is what makes them visible. Without `strace` (or ptrace permissions) the report is empty and a warning is emitted.
- A command that aborts on its first denial (instead of handling the error) will only surface that first operation — this is inherent to deny-all dry runs. `--learn` is the permissive counterpart when you need the complete behavior profile.

## Fork and Exec Control

Restrict which executables the sandboxed process can run, block specific binaries, prevent forking, or trace all child processes.

```js
// Allow only specific executables. npm scripts run through sh.
const result = await new SaferExec()
  .allowExec("node", "npx", "sh")
  .run("npm", ["install"]);

// Block specific executables (takes precedence over allow list)
const result = await new SaferExec()
  .blockExec("sh", "bash")
  .run("npm", ["install"]);

// Prevent all forking
const result = await new SaferExec().blockFork().run("npm", ["install"]);

// Log every child process spawned
const result = await new SaferExec().traceExec().run("npm", ["install"]);

console.log(result.auditLog); // process-exec entries with command lines and PIDs
```

`allowExec` limits which programs may start. The command itself is always allowed. A name stands for every program of that name in the command's `PATH`, in `/bin`, `/usr/bin` and `/usr/local/bin`, and on macOS in the active developer directory. A path allows that file, and a directory allows every program below it. For a script, the interpreter on its `#!` line is allowed as well, including the program that `env` starts. A script in a writable path or in the working directory is the exception, because an earlier run may have written it: list its interpreter too, as in `allowExec("eslint", "node")`. The engine warns when one is missing. Everything else has to be listed, such as the `sh` that npm runs scripts with. An entry that matches no program gives a warning, and `"*"` allows every program.

`blockExec` stops the programs it names, for the command and for everything the command starts. A name is looked up as for `allowExec`, in the directories that `allowExec` lists, in `/sbin`, `/usr/sbin` and `/usr/local/sbin`, and among the programs that Homebrew and nvm installed, also when they are not in `PATH`. On macOS the engine warns when it finds no program of that name. A program in any other directory is not found by its name; a link stands for the file it leads to, and a directory for everything below it. A copy under another name still runs, so prefer `allowExec` when you know what a command needs. On OpenBSD only `"*"` works, and the engine warns about other entries. On Linux, `blockExec` needs user namespaces. In reduced isolation the engine warns that child processes are not stopped. A blocked program in a writable path cannot be removed or replaced during the run. One command of a multi-call program such as BusyBox cannot be blocked alone: the engine warns, and a strict run fails.

`blockExec` takes precedence, so `allowExec` adds nothing to a policy with `blockExec: ["*"]`, which most built-in policies have.

On Linux, `allowExec` needs Landlock (kernel 5.13 or later). Where it cannot be enforced, on older Linux kernels, on Windows without `blockFork` and on OpenBSD, the engine warns and a strict run fails.

The list applies to program files, not to what an allowed program does. An allowed interpreter runs any script it can read. On Linux the dynamic loader has to be allowed for programs that use it, and it can start any program that the command can read. A program with several functions, such as BusyBox, is one file: allowing `sh` on Alpine allows all of its commands. Do not list a program in a path that the command can write to, because the command can replace it.

On macOS these map to Seatbelt `process-exec` and `process-fork` rules. Seatbelt sees a command of a multi-call program as the program itself, so `blockExec` cannot stop such a name: the engine warns and a strict run fails. On Linux they add seccomp-bpf filters for `clone`, `fork`, `vfork`, and `execve` syscalls.

## Filesystem Diffing

Track exactly which files a command creates, modifies, or deletes.

```js
const result = await new SaferExec()
  .writePaths(process.cwd())
  .enableDiff()
  .run("npm", ["install"]);

console.log(result.fsDiff.added); // newly created files
console.log(result.fsDiff.modified); // changed files
console.log(result.fsDiff.deleted); // removed files
```

Every engine compares snapshots of the write paths taken before and after the run, using SHA-256 content hashes for regular files up to 64 MiB and size and modification time beyond that. The roots are resolved once, before the command starts: a write path that is a symlink (macOS `/tmp`) is followed then, but if the command later replaces a write path, or a directory above one, with a symlink, the snapshot after the run records the change instead of following it. Files reachable through more than one write path are reported once, and a directory counts as modified only when its permissions change (added and deleted entries already describe the rest). In reduced isolation mode on Linux, diffing is skipped.

## Learning Mode

Run a command in permissive mode and get back a strict minimal policy based on observed behavior.

```js
const result = await new SaferExec().enableLearn().run("npm", ["install"]);

console.log(result.learnedPolicy);
// { readPaths: ["/usr", "/etc"], writePaths: ["./node_modules"],
//   allowIPs: ["93.184.216.34"], allowPorts: [443] }
```

On Linux the learner uses strace to capture file opens, stat calls, and network connects. If strace is not available it falls back to pre/post filesystem snapshots and `/proc/net/tcp` scanning. On macOS it uses Seatbelt trace rules, for which macOS 15 writes no trace, so files are not learned there.

With `--proxy-egress` the run goes through a recording [egress proxy](#egress-proxy--hostname-pinned-network-egress---proxy-egress), and the learned policy names the hosts instead of their addresses:

```bash
safer-exec --learn --proxy-egress --learn-output=policy.json -- npm install
```

The recording proxy allows every public host and refuses loopback, link-local (cloud metadata) and multicast addresses.

### Policy file round-trip

The learned policy file preserves the hardening and isolation controls the learned run was configured with — `blockJIT`, `proxyEgress`, `blockInterpreters`, `denyPersistenceWrites`, `useReaper`, `procHardening`, `submountEnforce`, `setUpDev`, `bindUseFd`, `tmpOverlayPaths`, kafel `seccompFilters` (policy strings only; base64 blobs and host paths are not portable), `allowEnvs`, `protectSystem`/`protectHome`/`privateTmp`/`mapToTargetUid` — and `applyPolicyFile()` applies them all back. Merging (`--learn --policy-file=...`) unions these fields across runs, so iterating on a policy no longer silently drops hardening.

## Audit Mode

Capture sandbox violations and resource accesses as structured log entries.

```js
const result = await new SaferExec()
  .allowHosts("api.github.com")
  .readPaths("/usr", "/etc/ssl/certs")
  .writePaths("/tmp/output")
  .maxMemory(256)
  .enableAudit()
  .run("curl", ["https://api.github.com"]);

console.log(result.auditLog);
```

Each audit entry contains a type (`file-read`, `file-write`, `network-connect`, `syscall`, `process-exec`), the target resource, and optional details.

## Diagnostics

Probe the host machine for OS-level sandboxing capabilities and safer-exec feature support.

```bash
safer-exec diagnostics
```

Sample output on macOS:

```
safer-exec v0.9.0 — Diagnostics
========================================================

  Platform:    darwin (arm64)
  Kernel:      25.5.0
  Release:     macOS 26.5.1
  Node.js:     v24.16.0

OS Capabilities
────────────────────────────────────────────────────────
  ✓ Sandbox Exec              sandbox-exec is in PATH
  ✓ Seatbelt Profile          Seatbelt (Sandbox) profile generation via sandbox-exec
  ✗ Rlimit As                 the kernel refuses a memory limit: invalid argument
  ✓ Rlimit Cpu                max CPU time: 9223372036854775807 seconds
  ✓ Rlimit Nproc              max processes: 9223372036854775807
  ✓ Dyld Insert Libraries     DYLD_INSERT_LIBRARIES supported (SIP-restricted)
  ✓ Fips Detection            defaults read available

SaferExec Features
────────────────────────────────────────────────────────
  ✓ Network Isolation         ✓ Exec Control               ✓ Audit Tracing
  ✓ File Read Restriction     ✓ Fork Control               ✓ Filesystem Diff
  ✓ File Write Restriction    ✗ Memory Limit               ✓ Learning Mode
  ✓ CPU Limit                 ✓ Process Limit              ✓ Strict Mode
  ✓ Crypto Control            ✓ FIPS Detection             ✓ GPU Control
  ✓ TPM Control               ✓ Anti-VM Spoofing           ✓ Library Tracing
  ✗ HTTP URL Tracing          ✗ Allow URL Rules

  Summary: 17/20 features supported
```

Use the API to get structured data:

```js
const diag = await SaferExec.diagnostics();
console.log(diag.platform); // 'darwin'
console.log(diag.capabilities.sandbox_exec.available); // true
console.log(diag.features.network_isolation); // true
```

Capabilities are OS-level primitives (sandbox-exec, namespaces, cgroups, seccomp, etc.). Features are safer-exec capabilities built on top of those primitives (network isolation, file restriction, memory limits, etc.). When a feature shows ✗, its underlying primitive is unavailable on the current platform — for example, `trace_http_urls` and `allow_url_rules` require Linux with eBPF (kernel ≥ 5.8 + CAP_BPF).

## Library Tracing (Dynamic Link Observability)

Enable opt-in dynamic library load tracking to observe which shared libraries a sandboxed process loads at runtime.

```js
const result = await new SaferExec()
  .traceLibraries()
  .enableAudit()
  .run("node", ["myapp.js"]);

// On Linux: auditLog contains {"type":"lib-load","target":"/lib/x86_64-linux-gnu/libc.so.6"} entries
// On macOS: stderr contains trace-libraries diagnostic; .dylib loads appear as file-read audit events
// On Windows: {"type":"lib-load","target":"C:\\Windows\\System32\\ntdll.dll","details":"loaded by node.exe (pid 4242)"}
console.log(result.auditLog.filter((e) => e.type === "lib-load"));
```

**Platform behavior:**

| Platform    | Mechanism                                                           | Scope                                                                                                        |
| ----------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| **Linux**   | `LD_AUDIT` (glibc) or `/proc/<pid>/maps` monitor fallback (musl)    | All ELF shared libraries loaded, including transitive dependencies and `dlopen` calls                        |
| **macOS**   | Seatbelt audit (file-read events for `.dylib` / `.framework` paths) | Library paths as captured by Seatbelt trace; `DYLD_INSERT_LIBRARIES` is blocked by macOS hardened runtime    |
| **Windows** | ETW image-load events (Microsoft-Windows-Kernel-Process)            | Every image the workload's process tree maps, including dependencies, `LoadLibrary` calls and Node.js addons |

On Windows the engine starts a real-time ETW session before it launches the container and attributes each image-load event to the workload by following process starts down from `wxc-exec.exe`, so nothing is injected into the workload. Each process's own executable is left out, as are the launcher's and the console host's loads. Starting the session needs an elevated process, or membership in the Performance Log Users group; `safer-exec diagnostics` reports it as `library_tracing`. Without it the run proceeds with a warning and no `lib-load` entries, and `strict` refuses the run.

On Linux (glibc), `safer-exec` ships with a precompiled C audit helper embedded inside the binary and injects it via `LD_AUDIT`. On Linux systems running `musl` libc (like Alpine Linux) where `LD_AUDIT` is not supported, it automatically falls back to a high-precision recursive `/proc/<pid>/maps` scanner. Each loaded library emits a `{"type":"lib-load","target":"<path>"}` JSON entry to stderr, which `runner.js` parses into `result.auditLog`.

**CLI:**

```bash
# Trace library loads on Linux (works out-of-the-box on both glibc and musl)
safer-exec --trace-libraries -- node myapp.js

# Output dynamic library list directly to a JSON file (automatically enables trace-libraries)
safer-exec --trace-output-file=libs.json -- node myapp.js

# Extract the helper library to a specific directory (implies trace-libraries)
safer-exec --trace-temp-dir=/tmp/custom-temp-dir -- node myapp.js

# Combine with audit output
safer-exec --trace-libraries --audit -- python3 script.py
```

> [!NOTE]
> `--trace-libraries` and `--trace-output-file` work out-of-the-box on Linux (using the embedded precompiled helper library or proc maps fallback), macOS (using the existing Seatbelt audit infrastructure) and Windows (from an elevated prompt). On Linux, the precompiled LD_AUDIT helper is extracted to a temporary folder before execution. The path is automatically negotiated checking common CI temp variables (`RUNNER_TEMP`, `WORKSPACE_TMP`, `CI_PROJECT_DIR`, etc.) or working directories, but you can explicitly specify it via `--trace-temp-dir` (CLI) or `.traceTempDir(dir)` (JS API). No external compiler is required.

## HTTPS URL Tracing (`--trace-http-urls`)

Enable opt-in capture of outbound HTTPS request URLs and methods by attaching eBPF uprobes to TLS write functions. Because the uprobes read the data that the program hands to the library, the plaintext request headers are captured without needing a CA certificate or man-in-the-middle proxy.

Both **HTTP/1.x** and **HTTP/2** are supported:

- HTTP/1.x: request line and `Host` header are parsed directly from the plaintext write buffer.
- HTTP/2: HEADERS frames are decoded using HPACK (RFC 7541). The tracer maintains a per-connection dynamic compression table (keyed by the process and the `SSL*` pointer) so headers compressed with dynamic table references are correctly decoded across successive writes on the same connection.

**Platform requirements:**

- Linux kernel ≥ 5.8 (BPF ring buffer support), `amd64` or `arm64`
- `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN` in the init user namespace (run as root, or grant them to the engine with `setcap`). The kernel requires `CAP_SYS_ADMIN` for the probes on TLS libraries
- Supported TLS libraries: OpenSSL/BoringSSL (`libssl.so`, or inside the program as in Node.js), GnuTLS (`libgnutls.so`), Go's built-in `crypto/tls`. A program that contains its TLS library is covered whether it is the command or is started by it: on kernels 5.5+ and with full isolation, a new program is held in `execve` until its probes are attached; see [Programs that contain their TLS library](docs/crypto-tracing.md#programs-that-contain-their-tls-library) for the limits

When the requirements are not met, the engine prints a warning and the command runs without HTTP tracing.

```bash
# Capture HTTPS URLs during audit mode
safer-exec --trace-http-urls --audit -- node index.js

# Capture HTTPS URLs during learn mode (records into policy file's httpAccess section)
safer-exec --learn --learn-output=policy.json --trace-http-urls -- npm install
```

```js
// JavaScript API
const result = await new SaferExec()
  .traceHTTPURLs()
  .enableAudit()
  .run("node", ["index.js"]);

// result.auditLog entries with type "http-request":
// { type: "http-request", method: "GET", host: "registry.npmjs.org", path: "/-/npm/v1/security/advisories/bulk", protocol: "https", port: 443, query: "version=18", body: "payload", source: "ssl_write_uprobe", pid: 12345 }

// Real-Time Event-Driven Auditing (e.g. for long-running HTTP servers)
const exec = new SaferExec()
  .traceHTTPURLs()
  .enableAudit()
  .suppressLibLoadStderr(); // Suppresses raw logs from printing to process.stderr

exec.on("audit", (entry) => {
  if (entry.type === "http-request") {
    console.log(
      `[Real-time] HTTP ${entry.method} ${entry.protocol}://${entry.host}:${entry.port}${entry.path}${entry.query ? "?" + entry.query : ""}`,
    );
  } else {
    console.log(`[Real-time] ${entry.type}: ${entry.target}`);
  }
});

await exec.run("node", ["index.js"]);
```

Each captured request emits a `{"type":"http-request","method":"...","host":"...","path":"...","protocol":"...","port":...,"query":"...","body":"...","source":"...","pid":...}` JSON line to stderr (audit log). In `--learn` mode, deduplicated entries are also written to the `httpAccess` array in the generated policy file.

On Linux only the requests of the command and of the processes it starts are recorded, not those of other processes on the host. Where the kernel cannot follow forks (no BTF), the engine warns that the report may include other processes' requests; see [Which processes are recorded](docs/crypto-tracing.md#which-processes-are-recorded).

| Source value       | TLS library intercepted                |
| ------------------ | -------------------------------------- |
| `ssl_write_uprobe` | OpenSSL / BoringSSL (`libssl.so`)      |
| `go_tls_uprobe`    | Go built-in `crypto/tls` (Go binaries) |
| `gnutls_uprobe`    | GnuTLS (`libgnutls.so`)                |

## Crypto Tracing (`--trace-crypto`)

Enable opt-in capture of TLS cipher suites and cryptographic library identities by reading the TLS handshakes of the command and of the processes it starts, whatever TLS library they use. On Linux, crypto tracing starts the same eBPF tracer as `--trace-http-urls`, so `http-request` entries are recorded too. It does not turn URL tracing on: macOS and Windows, where URL tracing is unavailable, read TLS parameters through the egress proxy instead and do not warn about URL tracing.

### TLS parameters through the egress proxy (all platforms)

With `.proxyEgress()`, the egress proxy reads the cleartext start of every CONNECT tunnel as it forwards it, without terminating or altering the connection. The hello messages are not encrypted, even in TLS 1.3, so each connection's protocol version, cipher suite and key-exchange group are recorded whatever TLS library the program uses (OpenSSL, Schannel, Go, Rust, Java, Node.js). The group shows post-quantum readiness: a hybrid such as `X25519MLKEM768` is reported with `postQuantum: true`. Up to TLS 1.2 the server's certificate key (`serverKey`, e.g. `RSA-2048`) and signature algorithm are cleartext too; TLS 1.3 encrypts them. Each proxy-observed cipher also records what the client offered (`offeredGroups`, `keyShareGroups`, `retryKeyShareGroups`, the `clientHelloBytes` length of the first hello and `helloRetry`) and one derived `pqOutcome` (`negotiated`, `server-declined` or `not-offered`). Two connections to one target that negotiated the same suite but offered different groups are recorded as separate entries. These entries carry `source: "proxy"` and `host` (the proxy target) and feed `result.crypto`, the `crypto-cipher` audit entries, `allowCiphers` checks and the CBOM. This is the only cipher source on macOS and Windows, and works on Linux without eBPF.

Up to TLS 1.2 the observer also records the full certificate chain the server presented (`chain`, leaf first): each entry carries the subject and issuer names, serial number, validity and signature algorithm, the whole-certificate and SPKI SHA-256 hashes (lowercase hex, plus the base64 `pin-sha256` form of the SPKI digest), the key algorithm and size, and the CA and self-signed flags. Post-quantum keys and signatures (ML-DSA, SLH-DSA, ML-KEM) are named from their OIDs (`ML-DSA-65`, `SLH-DSA-SHA2-128s`, `ML-KEM-768`), so the names do not depend on the Go release the engine was built with, and an algorithm nothing knows is named by its dotted OID. A self-issued certificate whose signature the engine cannot check (an SLH-DSA root, say) still counts as self-signed and is marked `selfSignedUnverified`. An ML-DSA server certificate cannot be used in TLS 1.2, so post-quantum certificates appear in a recorded chain only as the intermediates and roots above a classical server certificate. The SPKI hash is the value SPKI pins and distrust lists key on — Go's CVE-2026-111943 intermediate distrust among them — so the chain answers "does this server present a certificate whose key is on the list". The chain is what the server sent, unverified: no signature is checked. It is bounded to 10 certificates and 64 KiB of certificate bytes; a malformed entry ends the chain where it stands. TLS 1.3 encrypts its Certificate message, so those connections record no chain on their own; with `fetchTLS13Chains` the engine fills the gap with handshakes of its own, described below. The CBOM turns each chain into certificate and public-key components (see [CBOM Output](#cbom-output)).

### Fetching the chains TLS 1.3 hides

TLS 1.3 encrypts the Certificate message, so a server negotiated over TLS 1.3 records handshake parameters but no certificate chain, and with most servers now negotiating TLS 1.3 a traced run's CBOM lists no certificates at all. The opt-in `--fetch-tls13-chains` / `.fetchTLS13Chains()` (config `fetchTLS13Chains`) has the engine make one handshake of its own, after the command has finished, to each distinct target the proxy allowed and observed negotiating TLS 1.3 without a chain, read the presented chain, and close the connection without sending application data. The fetch presents the SNI the workload sent and dials through the same address checks the proxy applies to its tunnels. The bounds are the same as the proxy's promise never to touch the workload's connection: one connection per target (dial and handshake) within five seconds, at most 64 targets per run, the whole fetch within 15 seconds (targets the budget does not reach are listed as skipped, so a slow server cannot turn a finished run into a timed-out one), never a target the proxy denied, and nothing in learning mode, so a run never grows a second footprint over hosts the command did not use. Every fetch is listed in the report as a `tls-fetch` audit entry, failures included.

Because a server can present a different chain to a different ClientHello, the fetched chain carries the `fetched-tls` source instead of `observed-tls`, and its CBOM occurrences point at `fetched-tls://<host>:<port>` rather than the workload's `tls://<host>`. With the option on, every recorded chain, fetched or observed, is also resolved against the system trust store: the signatures are checked within the chain's own validity window, and the trust anchor it chains to is recorded as an extra certificate with the `resolved-root` source. Servers do not send their root, so this is what reports a chain whose only post-quantum-relevant key sits on the root, such as a P-384 intermediate under a P-256 root. Requires `proxyEgress` and `traceCrypto` or `cbomOutputPath`.

On Windows, `traceCrypto` also records crypto DLLs the workload loads (CNG, Schannel, CryptoAPI providers, and bundled OpenSSL, GnuTLS, wolfSSL, libsodium, NSS and others) with their file versions, from the same ETW session as `traceLibraries` (an elevated process is needed). Programs that build their TLS stack in (Node.js, Go, Rust, Java) load no crypto DLL; their connections still appear through the proxy.

### Handshakes read from system calls (Linux)

On Linux, `safer-exec` reads the negotiated parameters from the `ServerHello`, which is not encrypted even in TLS 1.3. eBPF programs on the `read`, `recvfrom`, `readv` and `recvmsg` system calls, and on their sending counterparts, put the start of the record together again when a program reads it in several pieces, as OpenSSL, GnuTLS, Java and Go do. No symbol of the TLS library is needed, so statically linked and stripped programs are covered, and a handshake is reported whether or not an HTTP request was recorded on the connection. A TLS 1.3 handshake also gives the key-exchange group (`group`, `postQuantum`).

If HTTPS requests were recorded but their TLS details are unknown, or if the kernel had to drop events, the engine prints a warning, so that an incomplete CBOM can be told apart from that of a program without TLS. See [crypto tracing](docs/crypto-tracing.md#ebpf-tracing-on-linux) for the cases that are not covered.

### Cryptographic Operations Auditing (beyond TLS)

When `cryptoProbeMode` is set to `"operations"`, `safer-exec` counts the calls each process makes to the digest and AES key setup functions of the system's OpenSSL (`MD5_Init`, `SHA1_Init`, `SHA224_Init`, `SHA256_Init`, `SHA384_Init`, `SHA512_Init`, `AES_set_encrypt_key` and `AES_set_decrypt_key`) and adds them to the crypto result and the CBOM, also for processes that make no network connection. Programs that contain their own crypto library are not covered, and OpenSSL uses other, internal functions for AES on processors with AES instructions.

**Platform requirements:** identical to `--trace-http-urls` (Linux ≥ 5.8, `amd64` or `arm64`, `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN`). Without `CAP_SYS_ADMIN`, handshakes are still read, but HTTPS requests and operations are not recorded.

### CLI

```bash
# Capture cipher suites and emit a CycloneDX CBOM
safer-exec --trace-crypto --cbom-output=cbom.json -- node index.js

# Also count digest and AES operations (higher overhead)
safer-exec --trace-crypto --crypto-probe-mode=operations --cbom-output=cbom.json -- node index.js

# Combine with learn mode to record ciphers in the policy file
safer-exec --learn --learn-output=policy.json --trace-crypto -- npm install

# Fetch the TLS 1.3 chains the proxy cannot see, after the run
safer-exec --proxy-egress --trace-crypto --fetch-tls13-chains --cbom-output=cbom.json -- npm install
```

### JavaScript API

```js
import { SaferExec } from "@cdxgen/safer-exec";

const result = await new SaferExec()
  .traceCrypto() // enable cipher + library tracing
  .cbom("./cbom.json") // write CycloneDX CBOM on exit
  .fetchTLS13Chains() // fetch the TLS 1.3 chains the proxy cannot see
  .cryptoProbeMode("operations") // also count digest and AES operations
  .run("node", ["index.js"]);

// result.crypto — cryptographic observations
// {
//   ciphers: [
//     {
//       name: "ECDHE-RSA-AES256-GCM-SHA384",
//       ianaName: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
//       ianaId: 49200,
//       protocol: "TLSv1.2",
//       keyExchange: "ECDHE",
//       authentication: "RSA",
//       encryption: "AES",
//       encryptionBits: 256,
//       hash: "SHA384",
//       mode: "GCM",
//       library: "OpenSSL",
//       libraryVersion: "3.0.8",
//       pid: 12345
//     }
//   ],
//   libraries: [
//     { name: "OpenSSL", version: "3.0.8", path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", source: "ebpf_uprobe" }
//   ],
//   operations: [],   // populated when cryptoProbeMode is "operations"
//   platform: "linux"
// }
```

### Real-Time Event-Driven Crypto Auditing

When both `.enableAudit()` and `.traceCrypto()` are enabled, the crypto results are emitted as `audit` events on the `SaferExec` instance. On Linux they arrive when the command has ended, whether or not it succeeded, because only then has every handshake been read:

```js
const exec = new SaferExec().traceCrypto().enableAudit();

exec.on("audit", (entry) => {
  if (entry.type === "crypto-cipher") {
    console.log(`Negotiated cipher ${entry.name} via ${entry.library}`);
  } else if (entry.type === "crypto-library") {
    console.log(
      `Loaded crypto library: ${entry.name} version ${entry.version} at ${entry.path}`,
    );
  } else if (entry.type === "crypto-operation") {
    console.log(
      `Crypto operation observed: ${entry.operation} (${entry.algorithm})`,
    );
  }
});

await exec.run("node", ["index.js"]);
```

Additionally, standard `"http-request"` audit events are enriched with cipher, protocol, and cryptographic library details if captured:

```json
{
  "type": "http-request",
  "method": "GET",
  "host": "registry.npmjs.org",
  "path": "/",
  "protocol": "https",
  "port": 443,
  "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
  "cipherIanaName": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
  "cipherIanaId": 49200,
  "tlsVersion": "TLSv1.2",
  "cipherBits": 256,
  "cryptoLibrary": "OpenSSL",
  "cryptoLibraryVersion": "3"
}
```

### Cipher Allowlisting

When `--trace-crypto` / `.traceCrypto()` is active, you can restrict the allowed TLS cipher suites. If a sandboxed command negotiates a TLS connection using a cipher suite not explicitly in the allowlist, a `cipher-violation` audit event is emitted.

**CLI:**

```bash
# Allow only modern TLS v1.3 ciphers, trigger violations for any older negotiations
safer-exec --trace-crypto --allow-cipher=TLS_AES_256_GCM_SHA384 --allow-cipher=TLS_CHACHA20_POLY1305_SHA256 --audit -- curl https://registry.npmjs.org
```

**JavaScript API:**

```js
const result = await new SaferExec()
  .traceCrypto()
  .allowCiphers("TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384")
  .enableAudit()
  .run("curl", ["https://registry.npmjs.org"]);
```

### CBOM Output

When `--cbom-output` / `.cbom(path)` is set, the engine writes a [CycloneDX](https://cyclonedx.org/specification/overview/) CBOM that validates against both the 1.6 and 1.7 schemas (`specVersion` is `1.7`). The engine has no spec-version option, so every field it emits must be one both schemas accept; a field only 1.7 allows, such as `relatedCryptographicAssets` on a certificate, stays out until 1.6 support is dropped (1.7 deprecates `subjectPublicKeyRef`, so that is when the public-key link should move):

- **Crypto libraries** are `library` components (`crypto/library/<name>@<version>`), with the paths they were loaded from as `evidence.occurrences`.
- **Algorithms** are `cryptographic-asset` components named the CycloneDX way (`AES-128-GCM`, `ChaCha20-Poly1305`, `SHA-256`, `x25519`, `ML-KEM-768`, `RSA-2048`) with their `oid`, which is also part of the bom-ref (`crypto/algorithm/AES-128-GCM@2.16.840.1.101.3.4.1.6`). Each negotiated suite contributes its cipher, hash, key-exchange group and server key; traced operations add their algorithm.
- **Hybrid post-quantum groups** have no OID of their own. `X25519MLKEM768` is recorded as `x25519` (`key-agree`) and `ML-KEM-768` (`kem`, `nistQuantumSecurityLevel` 3).
- **Protocols** get one component per TLS version (`crypto/protocol/tls@1.3`). Each cipher suite lists the algorithms it was negotiated with by bom-ref, and its IANA identifier bytes.
- **Certificates** the servers presented (TLS 1.2 and earlier) are `certificate` components (`crypto/certificate/<name>@sha256:<certificate SHA-256>`, the name percent-encoded as JavaScript's `encodeURIComponent` does, so cdxgen names the same certificate the same way). Each has its subject, issuer and validity, a `subjectPublicKeyRef` to its key, the servers as `evidence.occurrences` (`tls://<host>:<port>` for an observed chain, `fetched-tls://<host>:<port>` for one the engine fetched itself, so the CBOM never claims the workload saw a fetched chain), and the `cdx:crypto:` properties `spkiSha256`, `fingerprint`, `certRole` (`root`, `intermediate` or `leaf`), `selfSigned`, `selfSignedUnverified` (when set), `isCA`, `signatureAlgorithm`, `signatureAlgorithmOid` and `sourceType` (`observed-tls`, `fetched-tls` or `resolved-root` for the trust anchor a chain resolves to, recorded only when `fetchTLS13Chains` is on).
- **Public keys** of those certificates are `related-crypto-material` components, one per distinct SPKI (`crypto/public-key/<name>@spki-sha256:<SPKI SHA-256>`, e.g. `ECDSA-P256`), so cross-signed twins share one. They carry `cdx:crypto:spkiSha256` and `cdx:crypto:spkiSha256Base64`, the forms SPKI distrust lists and pins use, `cdx:crypto:publicKeyAlgorithmOid`, and the servers that presented them. A known key algorithm is linked as `algorithmRef`; for ML-DSA, SLH-DSA and ML-KEM that algorithm component carries the OID, parameter set and `nistQuantumSecurityLevel`, so a chain's post-quantum readiness can be read from the CBOM. Matching a deny-list against `spkiSha256` finds both the certificates and, through the occurrences, the servers.
- **Dependencies:** when the Linux tracer saw a library negotiate a suite, the library's dependency entry `provides` those algorithms and the protocol. The egress proxy cannot tell which library made a connection. A TLS protocol component `provides` the certificates and keys presented over it, and each certificate `provides` its key.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "metadata": {
    "timestamp": "...",
    "tools": {
      "components": [
        { "type": "application", "name": "safer-exec", "version": "..." }
      ]
    }
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/algorithm/AES-128-GCM@2.16.840.1.101.3.4.1.6",
      "name": "AES-128-GCM",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "ae",
          "parameterSetIdentifier": "128",
          "mode": "gcm",
          "cryptoFunctions": ["encrypt", "decrypt"],
          "classicalSecurityLevel": 128
        },
        "oid": "2.16.840.1.101.3.4.1.6"
      }
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/protocol/tls@1.3",
      "name": "TLSv1.3",
      "version": "1.3",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {
          "type": "tls",
          "version": "1.3",
          "cipherSuites": [
            {
              "name": "TLS_AES_128_GCM_SHA256",
              "algorithms": [
                "crypto/algorithm/AES-128-GCM@2.16.840.1.101.3.4.1.6",
                "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1",
                "crypto/algorithm/x25519@1.3.101.110",
                "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2"
              ],
              "identifiers": ["0x13", "0x01"]
            }
          ]
        }
      }
    }
  ]
}
```

### `result.crypto` fields

| Field        | Type                | Description                                                                       |
| ------------ | ------------------- | --------------------------------------------------------------------------------- |
| `ciphers`    | `CipherInfo[]`      | Negotiated TLS cipher suites observed during execution                            |
| `libraries`  | `CryptoLibrary[]`   | Detected cryptographic libraries (OpenSSL, GnuTLS, Go crypto/tls, etc.)           |
| `operations` | `CryptoOperation[]` | Crypto operations (digest, encrypt, sign, verify) — only with `"operations"` mode |
| `platform`   | `string`            | OS platform where observations were made                                          |

**`CipherInfo` fields:**

| Field            | Type               | Description                                                         |
| ---------------- | ------------------ | ------------------------------------------------------------------- |
| `name`           | `string`           | OpenSSL-style name (e.g. `"ECDHE-RSA-AES256-GCM-SHA384"`)           |
| `ianaName`       | `string`           | IANA standard name (e.g. `"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"`) |
| `ianaId`         | `number`           | IANA cipher suite ID (e.g. `0xC030`)                                |
| `protocol`       | `string`           | TLS protocol version (`"TLSv1.2"`, `"TLSv1.3"`)                     |
| `keyExchange`    | `string`           | Key exchange algorithm (`"ECDHE"`, `"DHE"`, `"RSA"`)                |
| `authentication` | `string`           | Authentication algorithm (`"RSA"`, `"ECDSA"`)                       |
| `encryption`     | `string`           | Symmetric cipher name (`"AES"`, `"CHACHA20"`)                       |
| `encryptionBits` | `number`           | Cipher key size in bits                                             |
| `hash`           | `string`           | Hash/MAC algorithm (`"SHA256"`, `"SHA384"`)                         |
| `mode`           | `string`           | Cipher mode (`"GCM"`, `"POLY1305"`, `"CBC"`)                        |
| `library`        | `string`           | Crypto library that established the connection                      |
| `libraryVersion` | `string`           | Detected library version                                            |
| `pid`            | `number`           | Host PID of the process that negotiated this cipher                 |
| `group`          | `string`           | Key-exchange group (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`)  |
| `postQuantum`    | `boolean`          | The key exchange includes ML-KEM                                    |
| `host`           | `string`           | Proxy target (`"registry.npmjs.org:443"`), proxy-observed only      |
| `serverName`     | `string`           | SNI the client sent                                                 |
| `serverKey`      | `string`           | Server certificate key (`"RSA-2048"`), TLS 1.2 and earlier          |
| `certSignature`  | `string`           | Server certificate signature algorithm, TLS 1.2 and earlier         |
| `chain`          | `CertChainEntry[]` | Certificates the server presented, leaf first, TLS 1.2 and earlier; for TLS 1.3 the chain `fetchTLS13Chains` fetched after the run |
| `chainSource`    | `string`           | How the chain reached the report: `observed` (tunnel bytes, TLS 1.2 and earlier) or `fetched` (the engine's own handshake) |
| `offeredGroups`  | `string[]`         | Groups the client offered in the first ClientHello (`supported_groups`), IANA names in offer order, GREASE removed; proxy-observed only |
| `keyShareGroups` | `string[]`         | Group of each `key_share` entry of the first ClientHello, in order; the key bytes are not kept |
| `retryKeyShareGroups` | `string[]`    | `key_share` groups of the second ClientHello a HelloRetryRequest produced |
| `clientHelloBytes` | `number`         | Length of the first ClientHello handshake message, header included. A hybrid key share makes it larger than one 1,500-byte packet |
| `helloRetry`     | `boolean`          | The server answered with a HelloRetryRequest                        |
| `pqOutcome`      | `string`           | Post-quantum key-exchange outcome of the handshake: `negotiated`, `server-declined` or `not-offered`; absent when a hello was not seen. A TLS 1.2 or earlier connection always counts as classical. A draft-Kyber negotiation counts as `negotiated` and is marked pre-standard (`preStandardHybrid` in the audit entry and the CBOM) |
| `source`         | `string`           | `"proxy"` for handshakes the egress proxy read                      |

**`CertChainEntry` fields** (one certificate of a presented chain):

| Field                   | Type      | Description                                                                                          |
| ----------------------- | --------- | ---------------------------------------------------------------------------------------------------- |
| `name`                  | `string`  | Subject CN, else the first subject RDN value, else the subject string                                |
| `subject`               | `string`  | Subject name (RFC 4514 string)                                                                       |
| `issuer`                | `string`  | Issuer name (RFC 4514 string)                                                                        |
| `serialNumber`          | `string`  | Serial number, lowercase hex                                                                         |
| `notValidBefore`        | `string`  | Start of validity, RFC 3339 UTC                                                                      |
| `notValidAfter`         | `string`  | End of validity, RFC 3339 UTC                                                                        |
| `version`               | `number`  | X.509 version (`1` or `3`)                                                                           |
| `signatureAlgorithm`    | `string`  | Issuer's signature algorithm (`"SHA256-RSA"`, `"ML-DSA-65"`), or its OID                             |
| `signatureAlgorithmOid` | `string`  | Signature algorithm OID                                                                              |
| `certSha256`            | `string`  | SHA-256 over the whole DER certificate, lowercase hex                                                |
| `source`                | `string`  | How the certificate reached the report: absent for an observed chain, `fetched-tls`, or `resolved-root` |
| `spkiSha256`            | `string`  | SHA-256 over the DER SubjectPublicKeyInfo, lowercase hex                                             |
| `spkiSha256Base64`      | `string`  | The SPKI digest as standard base64 (the RFC 7469 `pin-sha256` form)                                  |
| `keyName`               | `string`  | Public key algorithm and size (`"RSA-2048"`, `"ECDSA-P256"`, `"Ed25519"`, `"ML-DSA-65"`), or its OID |
| `keyBits`               | `number`  | Public key size in bits (absent for post-quantum keys)                                               |
| `keyAlgorithmOid`       | `string`  | SubjectPublicKeyInfo algorithm OID                                                                   |
| `isCA`                  | `boolean` | basicConstraints CA flag                                                                             |
| `selfSigned`            | `boolean` | Subject equals issuer and the self-signature verifies                                                |
| `selfSignedUnverified`  | `boolean` | The signature could not be checked; self-signed because self-issued                                  |

## URL Access-Control Rules (`allowUrls` / `--allow-url`)

When `traceHTTPURLs()` is enabled on Linux, you can layer **URL-level allow rules** on top of the coarser `allowHosts` list. Rules are matched against every HTTPS request captured by the eBPF tracer. Requests that match _at least one_ rule are allowed; anything else is logged as a `url-violation` audit entry.

Ports declared inside URL rules are **automatically added** to the Landlock network allow-list, so you do not need to call `.allowPorts()` separately.

> [!NOTE]
> `allowUrls` is a **Linux-only observational enforcement** feature. On macOS a warning is emitted and the rules are ignored. Enforcement currently surfaces violations as audit log entries; network-level blocking still depends on `allowHosts` / `allowPorts` / `disableNetwork()`.

### Pattern types

Each rule can be a URL **string** (parsed automatically) or a **plain object**. All fields are optional — omitting a field means "match anything".

```ts
interface AllowURLRule {
  host?: string; // hostname pattern (see matching modes below)
  protocol?: string; // "https" | "http"  (default: any)
  port?: number; // TCP port           (default: any)
  path?: string; // path pattern        (default: any)
  methods?: string[]; // HTTP verbs          (default: any)
}
```

#### 1. Exact match

Plain strings match the full hostname or path exactly (case-insensitive).

```js
.allowUrls({ host: 'registry.npmjs.org', protocol: 'https' })
// matches: https://registry.npmjs.org/...
// rejects: https://api.npmjs.org/...
```

#### 2. Wildcard (`*`)

A single `*` matches one label in a hostname (cannot span dots) or any sequence of characters in a path.

```js
// Hostname wildcard — single subdomain level only
.allowUrls({ host: '*.npmjs.org' })
// matches: registry.npmjs.org
// rejects: a.b.npmjs.org        ← * does not span dots

// Path glob
.allowUrls({ host: 'registry.npmjs.org', path: '/-/npm/v1/*' })
// matches: /-/npm/v1/security/advisories/bulk
// rejects: /express              ← wrong prefix
```

You can also pass a full URL string and it will be parsed automatically:

```js
.allowUrls('https://*.npmjs.org/')
.allowUrls('https://registry.npmjs.org/-/npm/v1/*')
```

#### 3. Regex (prefix `~`)

Patterns that start with `~` are treated as regular expressions. The `~` is stripped before compilation.

```js
// Regex hostname
.allowUrls({ host: '~^registry\.npmjs\.org$', protocol: 'https' })

// Regex path
.allowUrls({ host: 'registry.npmjs.org', path: '~^/-/npm/v[0-9]+/' })

// Combined — regex host + regex path
.allowUrls({ host: '~^(registry|api)\.npmjs\.org$', path: '~^/[a-z]' })
```

#### 4. Method-restricted rules

```js
.allowUrls({ host: 'api.github.com', methods: ['GET', 'POST'] })
// allows GET and POST; rejects PUT, DELETE, PATCH ...
```

#### 5. Multiple rules — any match wins

```js
const result = await new SaferExec()
  .traceHTTPURLs()
  .allowHosts("registry.npmjs.org", "api.github.com")
  .allowUrls(
    // exact host + path prefix
    { host: "registry.npmjs.org", protocol: "https", path: "/-/npm/v1/" },
    // wildcard subdomain
    "*.npmjs.org",
    // regex host, GET only
    { host: "~^api\.github\.com$", protocol: "https", methods: ["GET"] },
  )
  .enableAudit()
  .run("npm", ["install"]);

// Violations surface in the audit log:
const violations = result.auditLog.filter((e) => e.type === "url-violation");
console.log(violations);
// [{type:'url-violation', target:'https://telemetry.example.com/', details:'violation detected at ...'}]
```

### CLI equivalent

```bash
# String form — parsed as URL
sudo safer-exec --trace-http-urls \
  --allow-url="https://registry.npmjs.org/-/npm/v1/" \
  --allow-url="https://*.npmjs.org" \
  --allow-url="https://~^api\.github\.com$" \
  --audit -- npm install
```

### Real-time violation streaming

```js
const exec = new SaferExec()
  .traceHTTPURLs()
  .allowUrls({ host: "*.npmjs.org" })
  .enableAudit();

exec.on("audit", (entry) => {
  if (entry.type === "url-violation") {
    console.error("[BLOCKED]", entry.target);
  }
});

await exec.run("npm", ["install"]);
```

### Platform notes

| Platform                      | Behaviour                                                                          |
| ----------------------------- | ---------------------------------------------------------------------------------- |
| **Linux ≥ 5.8, root** (or the capabilities above) | Full enforcement — violations logged, ports auto-allowed in Landlock               |
| **Linux — eBPF unavailable**  | Warning printed (`http-trace: eBPF HTTP tracing not supported`); URL rules ignored |
| **macOS**                     | Warning printed (`http-trace: ... will be ignored on macOS`); URL rules ignored    |

## Environment Variables

### Injected Environment Variables

The sandbox automatically injects the following environment variable into the sandboxed process environment:

- `RUNNING_IN_SAFER_EXEC_SANDBOX=true`: Indication that the command is running inside a secure sandbox (useful for downstream tools to detect the sandboxed environment and suppress warnings or adjust path lookups).

### Sensitive Environment Variable Warning

Prior to executing a command, `safer-exec` scans the environment variables mapping (`env`) case-insensitively for keys containing potentially sensitive strings (such as `TOKEN`, `PASSWORD`, `SECRET`, `API_KEY`, `CLIENT_SECRET`, `SESSION`, `COOKIE`, `AUTH`, and `KEY`).

If any sensitive keys are detected, a consolidated warning is logged to standard error (`stderr`):

```
safer-exec: warning: sensitive environment variables detected: GITHUB_TOKEN, MY_SECRET
```

### FIPS Compliance Confinement

`safer-exec` supports auditing and enforcing FIPS (Federal Information Processing Standards) compliance:

- **Linux**: When `detectFIPS` or `strictFIPS` is enabled, the sandbox checks the host state `/proc/sys/crypto/fips_enabled` and mirrors this virtualized file inside the container. If `strictFIPS` is configured and the host lacks FIPS compliance, execution is blocked and a `fips-violation` is audited.
- **macOS**: On macOS, FIPS state is verified by reading Apple's security preference plist (`FIPSMode`). If `strictFIPS` is active and FIPSMode is disabled on the host, a validation failure is triggered.
- **Auto-Discovery**: During learn mode, if a process attempts to query the FIPS status or dynamic FIPS module providers (e.g. `fips.so` or `fips.dylib`), the generated policy automatically sets `fipsDetected: true`.

### New since v0.12.0: Hardened Defaults

Three defense-in-depth features are now **enabled by default** (Linux-only, fall back gracefully):

- **Minimal /dev** — Essential device nodes from a fresh tmpfs (safer than inheriting host /dev)
- **Die-with-parent** — Sandbox stopped when the engine or its parent ends (parent death signal and a pipe to a supervisor, prevents orphaned processes)
- **New session** — Terminal disconnected via setsid() to block SIGHUP/SIGINT injection

Additional opt-in hardening features:

- **ProtectSystem** — `--protect-system=strict|full` auto-makes system dirs read-only
- **ProtectHome** — `--protect-home=read-only|tmpfs` isolates $HOME
- **PrivateTmp** — `--private-tmp` replaces /tmp and /var/tmp with fresh tmpfs
- **Bind-use-fd** — `--bind-use-fd` enables TOCTTOU-safe fd-based bind mounting
- **Protect system** — Simply use `--protect-system=strict` to proactively harden further

## Linux-Specific Features

### AppArmor Profile

On Ubuntu 24.04+ and other distributions that restrict unprivileged user namespaces, `safer-exec` falls back to reduced isolation mode (seccomp + Landlock only, no filesystem isolation). To enable full sandbox isolation, install the bundled AppArmor profile:

```bash
sudo cp apparmor/safer-exec /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/safer-exec
```

Verify the profile is loaded with `safer-exec diagnostics` — look for "AppArmor Profile" under SaferExec Features.

### Landlock Filesystem Rules

In addition to Landlock network confinement, Landlock filesystem access rules are used as a defense-in-depth layer. Read and write paths declared in the policy are enforced at the kernel level, catching symlink escapes and missed bind-mount paths. Requires Landlock ABI v3 (Linux 6.2 or later). In [reduced isolation](#linux-isolation-modes), where nothing else protects the files, the rules are used from ABI v1 (Linux 5.13).

### Cgroup v2 IO Limiting

Prevent I/O bomb scenarios by limiting read/write IOPS and bandwidth:

```bash
safer-exec --max-read-iops=1000 --max-write-iops=1000 \
           --max-read-bps=104857600 --max-write-bps=104857600 \
           -- npm install
```

### Policy Composition

Policy files can extend built-in policies using the `extends` field. The base policy is loaded first, then the file's rules are overlaid on top:

```json
{
  "extends": "npm",
  "allowHosts": ["custom.internal.registry.com"],
  "readPaths": ["/usr/local/custom-certs"],
  "maxMemoryMB": 2048
}
```

## Platform Support

| Platform | Sandbox Mechanism                        | Status       |
| -------- | ---------------------------------------- | ------------ |
| macOS    | Seatbelt profiles + `sandbox-exec`       | Production   |
| Linux    | Namespaces + seccomp + Landlock + cgroup | Production   |
| OpenBSD  | `unveil(2)` + `pledge(2)`                | Experimental |
| Windows  | MXC process container + job objects      | Preview      |

OpenBSD restricts paths, cuts the network with `disableNetwork`, limits memory and processes, blocks fork and `blockExec("*")`, enforces the timeout and ends the run with its caller under `dieWithParent`. It cannot restrict hosts or ports and observes nothing, so such options, `allowHosts` among them, give a warning and fail a strict run. See [docs/platform-openbsd.md](docs/platform-openbsd.md).

## Development

### Build

```bash
cd go
go build -o bin/safer-exec ./cmd/safer-exec/
```

### Tests

```bash
npm run test:unit         # Unit tests
npm run test:integration  # Integration tests
npm run test:security     # Security boundary tests
npm run test:benchmark    # Performance benchmarks
```

## License

MIT
