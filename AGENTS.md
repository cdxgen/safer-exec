# AGENTS.md — Guidelines for AI agents working on @cdxgen/safer-exec

## Project Overview

`@cdxgen/safer-exec` is a zero-dependency Node.js library that provides OS-level sandboxing for process execution. It consists of:

- **Go engine** (`go/`) — a statically compiled binary that enforces native sandboxing
- **Node.js wrapper** (`npm/src/`) — resolves policies, performs DNS lookups, and orchestrates the Go binary
- **CLI** (`npm/src/cli.js`) — terminal interface to all sandbox features
- **Tests** (`tests/` and `npm/src/*.test.js`) — unit, integration, security, and exhaustion tests

### Architecture at a Glance

```
Node.js (policy + DNS) --[JSON on stdin]--> Go binary --[sandbox]--> target command
                                                              |
                                                    stdout/stderr back to Node.js
```

The Go engine binary is named **`safer-exec-rt`** (runtime). The name `safer-exec` (without `-rt`) is reserved for the standalone caxa-bundled executables distributed on GitHub Releases.

`.github/scripts/build-standalone.sh` builds two kinds of them. The default packs Node.js with `npm/src`. `STANDALONE_RUNTIME=bun` compiles `npm/src/cli.js` ahead of time with the Bun that `.github/scripts/bun.json` pins, and `binary-builds.yml` publishes that file with the suffix `-bun`. In a compiled CLI `process.execPath` is the CLI and not Node.js, `import.meta.url` is in a virtual file system, and the engine lies next to the program in the directory that caxa unpacks to. Code that needs any of these uses `npm/src/standalone.js`.

**macOS**: Generates Seatbelt profiles → applies RLIMIT quotas → runs via `sandbox-exec`

**Windows**: Probes the host (`wxc-exec --probe`) → starts the egress proxy if needed → translates the config into an MXC 1.0.0 request (`internal/mxc`) → starts an ETW session for `traceLibraries` (`internal/dlltrace`) → starts `wxc-exec.exe` suspended inside a job object carrying the resource limits (`internal/winjob`) → resumes it → filters MXC's stderr protocol → emits audit/learn/dry-run/diff, `lib-load` and crypto output (DLLs from ETW, TLS parameters from the proxy)

**Linux**: Moves to a delegated systemd scope if a limit needs one (`cgroup_linux.go`) → runs itself through `unshare` with `--spawn-init`, which starts `--init` as PID 1 of a new PID namespace and passes on its exit code (`pidns_linux.go`) → sets MS_SLAVE on root → mounts tmpfs → creates cgroup v2 → bind-mounts paths (fd-based with TOCTTOU check) → enforces submount read-only flags → double pivot_root → sets up /proc (hidepid=2 + dangerous entry hardening) → sets up minimal /dev → applies Landlock network rules → applies Landlock filesystem rules → applies seccomp-bpf (base + stackable filters) → acquires file locks → seals the report channel and audit pipe in the reaper → forks PID 1 reaper → child closes leaked fds → child sets PR_SET_PDEATHSIG / setsid → child execves target

---

## Directory Structure

```
contract/                     : The engine contract: README, config schema, test cases and reports
go/                           — Go engine (platform-specific sandboxing)
  cmd/safer-exec/             — Entry point + platform engines
    main.go                   — Reads JSON config from stdin, dispatches
    contract2*.go             : Contract 2: --describe, --config-file, --check-config, the isolation
                                and exit records, the status pipe of the inner processes
    report.go                 — Report channel to the Node runner (audit entries, structured results)
    proxy.go                  — Egress proxy (hostname allowlist; TLS handshake observation for traceCrypto;
                                SNI-mismatch, embedded-URL and upload-heavy detections)
    covert.go                 — Audit-only covert-channel detections shared by all platforms: on/off keying
                                in sampled CPU/IO counters, and the per-user registry of concurrent runs
                                (covert_unix.go / covert_windows.go: pid liveness, registry dir checks)
    detect_linux.go           — Linux detection wiring: cgroup CPU/IO sampler and the seccomp user-notification
                                egress watch (UDP / direct TCP outside the proxy; always continues the call)
    crypto_report.go, cbom.go — Crypto results, crypto audit entries and the CycloneDX CBOM (all platforms)
    exechold_linux.go         (Linux) holds execve of traced programs until their TLS probes are attached
    links.go                  — Links in path grants, shared by macOS, Linux and OpenBSD (linkFollower)
    engine_darwin.go          — macOS: Seatbelt + RLIMIT engine
    supervise_darwin.go       — macOS: timeout, signals and killing the command's process tree
    engine_linux.go           — Linux: namespaces + seccomp + Landlock (net + fs) + cgroup
    cgroup_linux.go           (Linux) delegated systemd scope for resource limits, report of limits that were hit
    pidns_linux.go            (Linux) --spawn-init, the supervisor of the command (PID namespace, exit code, killing descendants)
    lifetime_linux.go         (Linux) dieWithParent: stops a run on signals and when the engine or its parent dies
    engine_openbsd.go         — OpenBSD: unveil(2) + pledge(2) engine
    supervise_openbsd.go      — OpenBSD: timeout, dieWithParent and stream relay in a parent process
    engine_windows.go         — Windows: MXC ProcessContainer (wxc-exec.exe) + job objects
    allowexec_unix.go         — allowExec: names, paths and #! interpreters to program files (Linux, macOS);
                                allowexec_linux.go holds the Landlock ruleset, allowexec_darwin.go the
                                macOS program directories
    blockexec_linux.go        — blockExec names: noexec mounts over the blocked programs
    nnp_nonlinux.go           — no-op no_new_privs stub for non-Linux builds
    engine_linux_amd64.go     — x86_64 syscall numbers
    engine_linux_arm64.go     — arm64 syscall numbers
    engine_linux_*_syscall.go — Architecture-specific syscall constants
    engine_darwin_test.go     — macOS engine tests
    engine_linux_test.go      — Linux engine tests
    engine_windows_test.go    — Windows engine tests (re-exec the test binary as engine and workload)
   internal/
    config/                   — ExecConfig JSON contract (shared by all layers)
    contract/                 : Contract 2: strict reading of the config, what the engine adds, report records
    learner/                  — Linux strace-based behavioral learner
    learnermac/               — macOS Seatbelt trace parser (learning mode)
    fsdiff/                   — Filesystem snapshot + SHA-256 diff utilities
    httptrace/                — eBPF HTTP URL + crypto tracing (Linux-only)
      bpf/                    — BPF C source + pre-compiled objects
      cipher.go               — Cipher name parser + IANA registry mapping
      cipher_test.go          — Cipher decomposition tests
    mxc/                      — ExecConfig → MXC request translation (host-independent,
                                Windows path rules, argv/batch quoting, env, denial reports,
                                stderr protocol); unit-tested on every platform
    winjob/                   — Windows job objects (limits, suspended start, notifications)
    tlsobserve/               — passive reader of TLS handshakes in egress-proxy tunnels (version,
                                suite, key-exchange group, TLS ≤1.2 server key and certificate chain) for traceCrypto
    dlltrace/                 — Windows DLL load tracing: an ETW session on Microsoft-Windows-Kernel-Process
                                (session_windows.go) and the portable attribution of image loads to the
                                workload's process tree and kernel-to-Win32 path mapping (dlltrace.go)
apparmor/                     — AppArmor profile for unprivileged user namespace creation
  safer-exec                  — Bundled AppArmor profile
npm/
  package.json                — npm package definition (@cdxgen/safer-exec)
  src/
    index.js                  — SaferExec class (fluent API, public interface)
    cli.js                    — CLI entry point (shebang, argument parsing, hook/harness subcommands)
    runner.js                 — Go binary spawner, I/O piping, output parsing
    standalone.js             : What differs in a standalone binary: engine path, own files,
                                command for hooks, Node.js on PATH
    net.js                    — DNS resolution (hostname → IP)
    hooks.js                  — Agentic-harness hook engine (payload normalization,
                                activity audit JSONL, enforce decisions, Bash wrapping)
    harnesses/                — Harness adapters (config discovery + permission import)
      index.js                — Registry: detectHarnesses, importHarnessPolicy,
                                installHarnessHooks, uninstallHarnessHooks
      rules.js                — Unified permission-rule model + evaluation engine
      common.js               — Shared conversion (unified rules → PolicyFile)
      toml.js                 — Zero-dependency TOML parser/serializer (Codex, Gemini)
      claude-code.js, zcode.js, codex.js, gemini.js, cursor.js,
      factory.js, copilot.js, opencode.js — Per-harness adapters
    policies/                 — Pre-built hardened policies per ecosystem
      npm.js, pnpm.js, yarn.js, pypi.js, maven.js, cargo.js,
      rubygems.js, composer.js, deno.js, gomod.js, bun.js
      sslhelper.js            — Platform-specific SSL cert paths
tests/
  integration.test.js         — Full pipeline tests (policy → DNS → Go → sandbox)
  security.test.js            — Boundary tests (isolation, env leakage, limits)
  exhaustion.test.js          — Resource exhaustion tests (memory bombs, fork bombs)
  hooks.test.js               — Harness hook integration (install → audit/enforce/wrap → uninstall)
  standalone.test.js          : Compares a binary compiled by Bun with the Node.js CLI
  benchmark.js                — Performance benchmarks vs child_process.exec
```

---

## Build and Run

### Prerequisites

- **Go 1.22+** (for building the engine)
- **Node.js 20+** (for running the wrapper and tests)

### Build the Go Binary

```bash
cd go
go build -trimpath -ldflags="-s -w" -o bin/safer-exec-rt ./cmd/safer-exec/
```

Cross-compile for other platforms:

```bash
GOOS=darwin GOARCH=arm64 go build -o bin/safer-exec-rt-darwin-arm64 ./cmd/safer-exec/
GOOS=linux GOARCH=amd64 go build -o bin/safer-exec-rt-linux-amd64 ./cmd/safer-exec/
GOOS=windows GOARCH=amd64 go build -o bin/safer-exec-rt-windows-amd64.exe ./cmd/safer-exec/
```

The Windows engine needs the MXC executor `wxc-exec.exe` next to `safer-exec-rt.exe`
(or `SAFER_EXEC_MXC_EXEC=<absolute path>`). Build it from the pinned MXC commit with
`pwsh .github/scripts/build-mxc.ps1 -Arch x64|arm64` (Rust toolchain + MSVC required).
Windows integration tests (`engine_windows_test.go`, `npm/src/windows.test.js`) skip
themselves unless the probe reports MXC's BaseContainer tier: no executor, no
BaseContainer API (older builds, Windows Server), or a host where MXC would fall back
to modifying file ACLs. Programs that load `user32.dll` (Node.js) need an interactive
session; over SSH (session 0) run such checks through a scheduled task with `/it`.
Most Node suites use POSIX tools and paths, so the Windows CI job runs an explicit list
of portable suites plus `windows.test.js`. ETW tests (`internal/dlltrace`, the
`traceLibraries` engine and Node tests) need an elevated process and skip otherwise; an
interactive session for Node with an elevated token comes from `schtasks /it /rl HIGHEST`.

### Run Tests

```bash
# From the npm/ directory (requires Go binary built first)
npm run test:unit         # Node.js unit tests (npm/src/*.test.js)
npm run test:integration  # Integration tests (tests/integration.test.js)
npm run test:security     # Security boundary tests (tests/security.test.js)
npm run test:exhaustion   # Resource exhaustion tests (tests/exhaustion.test.js)
npm run test:benchmark    # Performance benchmarks (tests/benchmark.js)
npm run test:all          # All tests

# A standalone binary compiled by Bun (run from the repository root)
STANDALONE_RUNTIME=bun STANDALONE_BUN="$(node .github/scripts/setup-bun.mjs /tmp/bun)" \
  OUTPUT_BINARY=safer-exec-bun bash .github/scripts/build-standalone.sh
SAFER_EXEC_STANDALONE=safer-exec-bun node --test tests/standalone.test.js

# Go tests (run from go/)
cd go
go test -v -race ./...
```

### Use the CLI

```bash
node npm/src/cli.js --help
node npm/src/cli.js --policy=npm -- npm install
node npm/src/cli.js --max-memory=512 -- npm run build
node npm/src/cli.js --diff --write-path=/tmp -- npm install
node npm/src/cli.js --learn -- npm install
node npm/src/cli.js --trace-crypto --cbom-output=cbom.json -- npm install
node npm/src/cli.js diagnostics
node npm/src/cli.js harness list
node npm/src/cli.js harness install --harness=claude-code --wrap
node npm/src/cli.js harness import --harness=codex --print
```

---

## Key Design Decisions

### Config Contract (`go/internal/config/config.go`)

The `ExecConfig` struct holds every setting of a run. The package and the engine talk under contract 2 (`contract/README.md`, `go/internal/contract`), which refuses what it does not know; contract 1, the plain `ExecConfig`, keeps the behavior it had and is not to be changed. A new feature that a client asks for by a new field keeps the number 2, because an older engine refuses the field. Anything else, such as another default or a new rule about what the engine adds, needs a new number. What a platform cannot apply has to be recorded with `contract2.miss`, so that the isolation record stays true. When adding a new feature:

1. Add the field to `ExecConfig` in `config.go` and to `contract/config.schema.json`, with cases in `contract/cases/`
2. Update the Node.js `SaferExec` class in `index.js`
3. Update the platform engines (`engine_darwin.go`, `engine_linux.go`, and the Windows translation in `internal/mxc/translate.go`)
4. Update the CLI argument parser in `cli.js`
5. Add tests for both platforms
6. **Update documentation** (update README.md to describe the new configuration settings, CLI flags, and API methods)

### Platform-Specific Engines

- **macOS** uses Go build tags (`//go:build darwin`) — Seatbelt profiles + RLIMIT
- **Linux** uses Go build tags (`//go:build linux`) — namespaces + seccomp + Landlock (net + fs) + cgroup v2
- **OpenBSD** uses Go build tags (`//go:build openbsd`) — unveil(2) + pledge(2)
- **Windows** uses Go build tags (`//go:build windows`) — MXC ProcessContainer via `wxc-exec.exe`, job objects; the config translation lives in the portable `internal/mxc` package so it is tested on every platform
- Architecture-specific syscall numbers use build tags (`linux && amd64`, `linux && arm64`)
- The `run()` function signature is the same across platforms — the implementation differs

### Linux Engine: Enhanced Isolation Flow

The Linux engine has been hardened with multiple layered defenses:

1. **Mount propagation control**: `MS_SLAVE` is set on root to prevent sandbox mounts from propagating to the host.
2. **FD-based bind mounting**: Source paths are opened via `O_PATH` and mounted through `/proc/self/fd/N`. Post-mount, `fstat(fd)` is compared against `lstat(target)` to detect TOCTTOU races.
3. **Submount read-only enforcement**: After each read-only bind mount, `/proc/self/mountinfo` is parsed to discover submounts, which are individually remounted read-only. Closes the kernel `MS_REC` loophole.
4. **`/proc` hardening**: Dangerous writable entries (`/proc/sys`, `/proc/sysrq-trigger`, `/proc/irq`, `/proc/bus`) are covered with read-only bind mounts.
5. **Minimal `/dev` setup**: A fresh tmpfs is mounted on `/dev` with only essential device nodes (`null`, `zero`, `full`, `random`, `urandom`, `tty`), stdio symlinks, and `/dev/shm`.
6. **PID 1 reaper**: A guardian process runs as PID 1 in the PID namespace, reaping orphaned zombies and correctly propagating exit codes.
7. **Exit code propagation**: `initMain()` and `initReducedMain()` now check for `ExitError` and use its code instead of always exiting with `1`.

### Report Channel

The engine sends audit entries and structured results to Node.js over a dedicated pipe,
not over stdout/stderr, which the sandboxed command shares and could forge lines on.
`runner.js` spawns the engine with `stdio[3]` as a pipe and sets `reportFd: 3`
(`cmd/safer-exec/report*.go` adopts it: close-on-exec on POSIX, non-inheritable and found
through libuv's CRT descriptor table on Windows). One JSON object per line:

- `{"audit": {"type": "lib-load", "target": "..."}}` — an audit entry (`emitAuditLine`)
- `{"result": "FSDIFF", "data": {...}}` — a structured result (`writeStructured`):
  `FSDIFF`, `LEARNED`, `CRYPTO`, `DRYRUN`, `PROFILE` (text)
- `{"message": {"level": "warning", "text": "..."}}` — an engine message
  (`warnf` / `infof` / `errorf`); the runner returns these as `result.messages`

Never let a process that shares a PID namespace with the workload (the PID 1 reaper)
keep the report channel or the audit pipe: `sealReport` / `sealAuditFd` close them before
the fork, and messages after that are dropped, not printed. Write every new audit entry with `emitAuditLine` (or a platform helper built on it) and
every result with `writeStructured`; never print either to stdout or stderr directly.
Route engine warnings and informational lines through `warnf` / `infof` / `errorf`
instead of `fmt.Fprintf(os.Stderr, "safer-exec: ...")`: with a report channel the
message becomes a record, and without one the fallback prints the same stderr text the
engine has always printed. The shared streams carry only the workload's output, so a
consumer never has to pick engine lines out of stderr by prefix. Without `reportFd`
(the engine run by hand or by Go tests) they fall back to stderr lines and
`FSDIFF:`-style stdout markers. On Linux the inner `--init*` processes write to an
internal audit pipe they mark close-on-exec, receive the report channel from the outer
engine under `SAFER_EXEC_REPORT_FD` (`adoptReportFd`, also close-on-exec, so the target
execs without it), and the `LD_AUDIT` helper (which runs inside the workload) writes to
a separate pipe whose lines the engine re-validates as `lib-load` entries only.

### JSON Status Protocol

A JSON-lines status protocol is available for external lifecycle monitoring (Linux reaper only; the Node.js runner does not set it). When `JsonStatusFd` names an inherited fd, the engine writes:

```json
{"child-pid": 12345, "type": "sandbox-start"}
{"exit-code": 0, "type": "sandbox-exit"}
```

### Policy System

Policies are plain JavaScript functions that return config objects. They are platform-aware (detecting OS for SSL paths, Node binary paths, etc.). When adding a new policy:

1. Create `npm/src/policies/<name>.js`
2. Export a function that returns `{ allowHosts, readPaths, writePaths, env }`
3. Register in `POLICIES` map in `index.js`
4. Add test in `npm/src/policies.test.js`

### New Security Features since v0.12.0

The following features were added as hardening measures. Some are now enabled by default; all fall back gracefully on platforms or kernels that lack the required support.

#### Filesystem Isolation

| Feature              | Config Field           | Description                                                                                                                   |
| -------------------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| ProtectSystem        | `protectSystem`        | Auto-make `/usr`, `/boot`, `/etc`, `/lib` read-only. Modes: "strict", "full", "off". Mirrors systemd's ProtectSystem. Opt-in. |
| ProtectHome          | `protectHome`          | Isolate `$HOME`. Modes: "read-only" (bind-mount ro), "tmpfs" (blank tmpfs), "off".                                            |
| PrivateTmp           | `privateTmp`           | Replace `/tmp` and `/var/tmp` with fresh tmpfs mounts. Prevents temp file leakage.                                            |
| Cross-ns FD Binding  | `bindFds`              | Bind-mount pre-opened file descriptors into the sandbox. Enables privileged parent → sandbox FD handoff.                      |
| Exclusive File Locks | `lockFiles` (enhanced) | LockFileSpec now supports `exclusive: true` for `LOCK_EX` semantics. `lockFilesExclusive()` convenience method added.         |
| setUpDev             | `setUpDev`             | Minimal `/dev` setup inside sandbox (null, zero, random, urandom, tty). Enabled by default.                                   |
| dieWithParent        | `dieWithParent`        | Stop the sandbox when the engine or its parent ends. Enabled by default.                                              |
| newSession           | `newSession`           | Disconnect from controlling terminal (setsid). Enabled by default.                                                            |
| bindUseFd            | `bindUseFd`            | FD-based bind mounts with TOCTTOU safety checks. Opt-in.                                                                      |

#### Seccomp Hardening

| Feature               | Config Field              | Description                                                                                                                                                                                                 |
| --------------------- | ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Enhanced Blocklist    | N/A (always on)           | Added 18 syscalls to default blocklist: personality, lookup*dcookie, fanotify_init, inotify*_, io*uring*_, process*vm*\*, delete_module, init_module, finit_module, quotactl, swapoff, swapon, request_key. |
| Kafel Policy Language | `seccompFilters[].policy` | Compile seccomp filters from a simple policy language: "ALLOW syscall1, syscall2; DEFAULT KILL".                                                                                                            |

#### Resource Limits

| Feature            | Config Field    | Description                                                                                                                |
| ------------------ | --------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Cgroup v1 Fallback | N/A (automatic) | Falls back to cgroup v1 controllers when `/sys/fs/cgroup/cgroup.controllers` is absent. Supports memory, cpu, pids, blkio. |

#### Landlock Enhancements (Linux 6.7+)

| Feature                | Description                                                              |
| ---------------------- | ------------------------------------------------------------------------ |
| IOCTL Control (ABI v4) | Restrict ioctl operations on devices via `LANDLOCK_ACCESS_FS_IOCTL_DEV`  |
| UDP Rules (ABI v5)     | Add `LANDLOCK_ACCESS_NET_BIND_UDP` and `LANDLOCK_ACCESS_NET_CONNECT_UDP` |
| Scoped Rules (ABI v5)  | IPC restrictions: prevent signaling/ptrace outside the sandbox           |

#### Namespace Hardening

| Feature           | Config Field     | Description                                                                                |
| ----------------- | ---------------- | ------------------------------------------------------------------------------------------ |
| Multi-UID Mapping | `mapToTargetUid` | Map UID 0 inside namespace to caller's real UID. Reduces root-in-namespace attack surface. |

#### Network Egress, Dry-Run & Round-trip (since v0.16.0)

| Feature           | Config Field            | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------- | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Egress Proxy      | `proxyEgress`           | Local HTTP CONNECT proxy on 127.0.0.1 + `HTTP(S)_PROXY` injection; hostname allowlist enforced at CONNECT time (exact or dot-boundary suffix — no `endsWith` bypass). Fail-closed; `proxy-violation` audit entries. macOS: Seatbelt confines ALL egress to the proxy port. Linux: enforcing only when `allowPorts` is unset (Landlock then confines connects to the proxy port); with explicit ports it degrades to advisory and the engine warns. Skipped under `disableNetwork` netns. |
| Dry-Run (macOS)   | `enableDryRun`          | Deny-all run collecting attempted operations from the kernel's unified sandbox reports (`log show`) — file reads/writes, network targets, exec attempts — into `result.dryRun`.                                                                                                                                                                                                                                                                                                          |
| Dry-Run (Linux)   | `enableDryRun`          | Same report on Linux by tracing the denied run with `strace` (Landlock denials are silent EACCES). Empty report + warning when strace is unavailable.                                                                                                                                                                                                                                                                                                                                    |
| Dynamic io.max    | N/A                     | cgroup v2/v1 IOPS/bps limits target the real `major:minor` devices backing the write paths (NVMe/virtio) instead of hardcoded `8:0`.                                                                                                                                                                                                                                                                                                                                                     |
| NuGet policy      | `--policy=nuget`        | .NET SDK policy: api.nuget.org + globalcdn.nuget.org + builds.dotnet.microsoft.com (post-azureedge retirement), MSBuild-worker-friendly fork/exec, telemetry off.                                                                                                                                                                                                                                                                                                                        |
| Security services | `allowSecurityServices` | macOS opt-in `mach-lookup` to securityd (`com.apple.SecurityServer`) + opendirectoryd/memberd. NOT in the baseline profile: securityd is the keychain endpoint. Cert validation uses trustd, which is always allowed. The `nuget` policy opts in (.NET SslStream + getpwuid).                                                                                                                                                                                                            |
| Policy round-trip | PolicyFile              | Learn output + `applyPolicyFile()` preserve `blockJIT`, `proxyEgress`, `useReaper`, `procHardening`, `submountEnforce`, `setUpDev`, `bindUseFd`, `allowUserns`, `tmpOverlayPaths`, kafel `seccompFilters`, `allowEnvs`, and isolation modes.                                                                                                                                                                                                                                             |

### Agentic Harness Hooks (feat/harness-hooks)

`safer-exec` acts as a **pre/post tool hook** in agentic harnesses
(claude-code, zcode, codex, gemini, cursor, factory droid, copilot, opencode)
to audit every tool activity and optionally enforce converted permissions or
run Bash commands inside the real OS sandbox.

| Feature           | CLI                                                                           | Description                                                                                                                                                                                                                                                                                                                                                                                           |
| ----------------- | ----------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hook engine       | `safer-exec hook pre\|post`                                                   | Reads the harness payload from stdin (all eight shapes auto-normalized), appends an audit JSONL record (activity type: exec / file-read / file-write / network-fetch / network-search / mcp-call / agent), exit 2 blocks.                                                                                                                                                                             |
| Enforce mode      | `--mode=enforce` / env                                                        | Evaluates the converted `harnessRules` with the source harness's semantics (Claude first-match deny>ask>allow; OpenCode last-match-wins). deny → exit 2; allow → `permissionDecision: allow` JSON; ask → `ask`.                                                                                                                                                                                       |
| Wrap mode         | `--wrap`                                                                      | PreToolUse rewrites Bash `tool_input.command` via `updatedInput` to execute inside safer-exec (`--diff --audit --trace-exec`), original command base64-transported in `SAFER_EXEC_WRAPPED_CMD` (single-quote-escaped argv; bash with /bin/sh fallback); derived wrap policy at `.safer-exec/wrap-policy.json` (reads open, writes = workspace + imported write roots, blockExec/allowHosts enforced). |
| Harness install   | `safer-exec harness install <id> [--scope=project\|user] [--policy-file=<f>]` | Registers hooks in the harness's own settings (claude `.claude/settings.json`; zcode `.zcode/config.json` `hooks.events` + `enabled: true`; codex TOML `[[hooks.*]]`; gemini `BeforeTool/AfterTool` ms timeouts; cursor kebab events; droid `.factory/hooks.json`; copilot `.github/hooks/`; opencode plugin shim). Idempotent; preserves existing hooks; one-time `.safer-exec.bak` backup.          |
| Permission import | `safer-exec harness import --harness=<id> [--path] [--out]`                   | Converts harness permissions to a PolicyFile: `WebFetch(domain:)` → allowHosts, Read/Edit globs → read/writePaths, bare-executable deny rules (`Bash(npm *)`) → blockExec (subcommand denies stay hook-enforced), codex workspace-write → writePaths, `network_access=false` → disableNetwork, gemini policy TOML → rules. Original rules preserved in `harnessRules`.                                |
| Audit viewer      | `safer-exec hook audit [--tail=N] [--json]`                                   | Reads the JSONL trail (`.safer-exec/hooks-audit.jsonl`).                                                                                                                                                                                                                                                                                                                                              |

Key files: `npm/src/hooks.js` (engine), `npm/src/harnesses/` (adapters + TOML
subset parser + unified rule model). Runtime config: `.safer-exec/hook-config.json`,
env overrides `SAFER_EXEC_HOOK_{CONFIG,MODE,WRAP,POLICY,AUDIT_LOG,HARNESS}`.
Tests: `npm/src/hooks.test.js`, `npm/src/harness.test.js`, `tests/hooks.test.js`.

---

## Coding Conventions

### Go Code

- Use `//go:build` tags for platform-specific files
- Engine functions follow the pattern: `run(cfg)`, `runInit(cfg)`, `runLearn(cfg)`
- Syscall numbers should be defined in architecture-specific files, not in the main engine
- Use the `warnf` / `infof` / `errorf` helpers for engine messages (report-channel records with a stderr fallback)
- Tests use Go's `testing` package with `t.TempDir()` for temp directories
- Post-fork child processes must only use raw syscalls — no Go runtime functions

### JavaScript Code

- ES modules only (`"type": "module"` in package.json)
- JSDoc annotations on all exported functions and classes
- Use `node:test` and `node:assert/strict` for testing (no external test frameworks)
- Fluent API: all config methods return `this` for chaining (except `.run()` which returns `Promise<ExecResult>`)
- Error messages prefixed with `safer-exec:` for identification

### Binary Resolution

The `resolveBinaryPath()` function in `runner.js` locates the Go engine binary. It searches in this priority order:

1. `go/bin/safer-exec-rt-{platform}-{arch}` (platform-specific local build; `.exe` and `windows` on Windows)
2. `go/bin/safer-exec-rt` (generic local build)
3. Platform-specific npm optional dependencies in `node_modules`
4. `/usr/local/bin/safer-exec-rt` (system-wide install; auto-bootstraps from node_modules if running as root)
5. Bare string `'safer-exec-rt'` (PATH resolution fallback)

On Windows, steps 4 and 5 are replaced by a search of the absolute `PATH` entries for
`safer-exec-rt.exe` (`findOnWindowsPath`): Windows searches the current directory
before `PATH` for a bare name, which would run a binary planted in the scanned project.
If nothing is found, `run()` fails with an error naming the missing package.

### Testing

- Unit tests live alongside source files (`src/*.test.js`)
- Integration and security tests live in `tests/`
- Go tests live alongside engine files (`engine_*_test.go`)
- Tests should verify actual sandbox behavior, not just config serialization
- Limit tests skip themselves where no cgroup with the controllers is available. `SAFER_EXEC_TEST_LIMITS=1` makes them fail instead; it needs a systemd user manager (`loginctl enable-linger`)
- Exhaustion tests should use `.timeout()` to prevent hanging
- **NEVER use `sudo` to run tests or execute command verification.** If a test requires special capabilities, configure appropriate setcap or file permissions instead of using superuser privileges.

---

## Common Tasks

### Adding a New Sandbox Feature

1. Add field to `ExecConfig` in `go/internal/config/config.go`
2. Implement in `engine_darwin.go` (Seatbelt rule or RLIMIT)
3. Implement in `engine_linux.go` (namespace, seccomp, Landlock, or cgroup)
4. Map it in `internal/mxc/translate.go` for Windows, or list it in `Plan.Unenforced` (restrictions Windows cannot enforce), `Plan.Broadened` (grants Windows must widen) or `Plan.Warnings` (observability) so strict mode fails closed
5. Add method to `SaferExec` class in `npm/src/index.js`
6. If the feature has user-facing config, add the field to `PolicyFile` in `config.go` and the `applyPolicyFile` method in `index.js`
7. Add CLI flag in `npm/src/cli.js`
8. **Add test fixtures** — Create unit tests in `npm/src/` and integration tests in `tests/`.
9. Add tests to every platform's engine test file and to the Node.js tests
10. **Update documentation** (update README.md to describe the new configuration settings, CLI flags, and API methods)

### Adding a New Ecosystem Policy

1. Create `npm/src/policies/<ecosystem>.js`
2. Export `<ecosystem>Policy()` function returning policy config
3. Import and register in `POLICIES` map in `npm/src/index.js`
4. Add test in `npm/src/policies.test.js`

### Crypto Tracing & CBOM Generation

The `--trace-crypto` feature captures TLS cipher suites and cryptographic library
identities on Linux by reading ServerHello records from system calls with eBPF.

**How it works:**

1. **Library detection**: `attachLibraryProbes()` in `httptrace_linux.go` parses
   library paths (`libssl.so.3` → OpenSSL 3.x) and extracts versions. Detected
   libraries are returned via `Tracer.DetectedLibraries()`.

2. **Cipher detection**: raw tracepoints on `sys_enter` and `sys_exit`
   collect the first 128 bytes of each TLS record that may hold a ServerHello,
   per process, descriptor and direction, because most TLS libraries read the
   5-byte record header on its own. `tlsobserve.ParseServerHello` reads the
   suite, version and group, and `Tracer.Handshakes()` returns every distinct
   negotiation, with or without an HTTP request. Uretprobes on
   `SSL_get_current_cipher`, `SSL_CIPHER_get_name`, `SSL_CIPHER_get_bits` and
   `SSL_get_version` add what programs ask OpenSSL for and tie it to a
   connection by its SSL\* pointer (`ConnID`).

3. **CBOM output**: `buildCBOM()` in `cbom.go` (all platforms) produces a
   CycloneDX document valid against both 1.6 and 1.7: crypto libraries as
   `library` components, algorithms with bom-refs and OIDs (`algorithmOIDs`),
   hybrid groups split into their curve and ML-KEM, TLS protocols whose
   suites refer to algorithms by bom-ref, and the certificates and public keys
   of presented TLS ≤ 1.2 chains (bom-refs as cdxgen builds them, so keep
   `encodeURIComponent` in step with JavaScript's). Post-quantum certificate
   algorithms are named from `pqAlgorithms` in `internal/tlsobserve/names.go`
   by OID, never from `crypto/x509`, whose coverage varies by Go release;
   extend that table (and `testdata/pqc/gen.sh`) when a new one is
   standardised. `cbom_test.go` validates it against
   the schemas vendored in `cmd/safer-exec/testdata/cyclonedx`; keep it
   passing when adding fields, and add an OID for any new algorithm name.

4. **Cipher name parsing**: `DecomposeCipherName()` in `cipher.go` parses
   OpenSSL-style names into constituent algorithms (key exchange,
   authentication, encryption, hash, mode) for CBOM metadata.

**TLS 1.3 chains (fetchTLS13Chains):** the proxy observes tunnel handshakes
passively; TLS 1.3 encrypts the Certificate message, so those tunnels record no chain.
With the option on (`--fetch-tls13-chains`, `fetchTLS13Chains()`), the engine fetches
one handshake of its own after the run for each allowed TLS 1.3 target
(`egressProxy.fetchMissingChains`), records the chain with the `fetched-tls` source and
its CBOM occurrences at `fetched-tls://`, resolves recorded chains against the system
trust store, and records the anchor as `resolved-root`. Learning mode and denied
targets never fetch; every fetch emits a `tls-fetch` audit entry. The fetch has a
hard budget (`fetchBudget`, 15 s; 5 s per target) so it cannot outlive the Node runner's
timeout, and root resolution of observed chains runs in that post-run step
(`resolveObservedRoots`), never in the tunnel observer.

**Adding or maintaining a BPF probe:**

1. Modify/add probes in `go/internal/httptrace/bpf/ssl_trace.c`. When capturing parameters, avoid reading registers directly in exit `uretprobe` return handlers (which is blocked by the verifier on stripped/older runner kernels). Instead, implement a dual hook:
   - Save function parameters in a BPF hash map keyed by `tgid_tid` (`bpf_get_current_pid_tgid()`) during the entry `uprobe`.
   - Retrieve the arguments from the map and read the return value (`PT_REGS_RC(ctx)`) during the exit `uretprobe`.
   - Add the stack pointer to the key when calls can be nested in a thread, as the writes of TLS inside TLS are (`write_enter`).
   - Record what a call did, not that it was made: a write on a non-blocking connection is repeated until it succeeds. Never put a `uretprobe` on a Go function, as it breaks Go's movable stacks.
2. Add it to the probe lists in `httptrace_linux.go`: `attachLibraryProbes()` and `EnableCryptoTracing()` attach them to the libraries, and `attachProgram()` to a program that contains its TLS library. The programs that the command starts are found by `followExecs()`; what it does has to be quick, because the program is already running.
3. Give a new event its own `kind` in `struct cipher_event` and handle it in `handleCipherEvent()`. Both ring buffers are small and shared: do not send an event per call of a function that programs call in a loop; count in a map instead.
4. Return early from entry programs for untraced processes: the probes fire for every process on the host.
5. Use raw tracepoints, not `link.Tracepoint`: the latter needs tracefs, which most containers do not mount, and a program that bypasses libc, such as a Go binary, is then missed.
6. Check the change with the kernels, privileges and programs that users have, not only as root on the newest kernel. Verifiers as old as 5.15's reject bounds that newer ones accept (see `cap_size`). Run `SAFER_EXEC_TEST_EBPF=1` with the capabilities CI sets with `setcap`, in a container without tracefs, and trace a Go, a Java and a GnuTLS client as well as an OpenSSL one, both as the command and started by a shell: each reads its handshake differently. Compare the number of requests with what the client sent. `go test` strips the programs it runs, so a test client built by it has no symbol table.
7. The engine reads the executables that the command starts, and the command decides what is in them. Read them only through `newProgramSymbols()`, which limits every size; `debug/elf`, `debug/gosym` and `link.OpenExecutable` do not (see `openExecutable()`). Run `FuzzProgramSymbols` after a change to the parser.
8. Never let a probe fail in silence. If a report can lack something, the engine has to warn about it.
9. Rebuild BPF objects: run `cd go/internal/httptrace/bpf && bash compile.sh` to compile BPF bytecode targeting multiple architectures inside Docker containers. Because the Docker mount points to the host directory, make sure you compile BPF changes locally without container virtualization directory translation issues, and stage the updated `.o` binary objects (`ssl_trace_linux_amd64.o` and `ssl_trace_linux_arm64.o`) into git.

**Lessons from the platforms:**

- Seatbelt compares rules with the real path of a file and never resolves links in a rule. Pass every path in a rule that denies through `resolvePath`/`withResolved`, and every path in a rule that allows through `linkFollower` in `links.go`: an earlier run can plant a link in any directory it may write to, also in the middle of a path. `linkFollower` in `npm/src/visibility.js` mirrors it and has to change with it.
- Landlock, `mount` and unveil follow the links in the path they are given, so on Linux and OpenBSD too no grant may reach them before `checkGrants`. An `Lstat` of the path only sees a link in its last component.
- On OpenBSD, a program that asks about a socket it holds is killed without the `inet` or `unix` promise, and Node.js callers pass sockets as standard streams. Do not add `unix`: the parent engine relays the streams through pipes instead.
- On OpenBSD, `execve` drops pledge and unveil unless execpromises are set. Test a restriction from inside the command, in a process of its own (`runEngine` in `engine_openbsd_test.go`): a call that succeeds in the engine proves nothing about the command.
- MXC's denial report merges entries of all processes and adds the write check of every program start. Decide with the counts in the verbose report (`ReadWriteChecks`), not with the file name alone.
- A learning run must not learn the engine's own footprint: `learner.UseProxy` leaves out the egress proxy's port and variables.
- Take limit numbers and namespace flags from `golang.org/x/sys/unix` or the manual of the platform, and test that a limit stops a command: a wrong `RLIMIT_*` number or `unshare` flag fails without a visible sign. `RLIMIT_NPROC` counts all processes of the user, not those of the command.
- In cgroupfs, writing a file that does not exist fails with "permission denied", not "not found". A cgroup limit needs its controller enabled in the parent, and `memory.max` does not cover swap. Check that a limit stops a command, not that it was written.

### Debugging Sandbox Issues

- Run with `--audit` to see resource accesses
- Run with `--learn` to discover what a command actually needs
- Engine messages arrive as `result.messages` from the report channel (stderr fallback: `safer-exec:` prefixed lines)
- On macOS, inspect generated Seatbelt profiles (temp `.sb` files)
- On Linux, check `/proc/self/ns/` for namespace state
- Run `safer-exec diagnostics` or `SaferExec.diagnostics()` to verify platform readiness and detect sandbox configuration issues
- On Ubuntu 24.04+, the binary at `/usr/local/bin/safer-exec-rt` may need an AppArmor profile to create user namespaces; use `safer-exec bootstrap-apparmor`

### Policy Files in Agentic Workflows

AI agents working with `safer-exec` can leverage policy files (`--policy-file`) to dynamically build and refine permissions:

1. **Discover**: Execute commands with `--learn` and `--learn-output=policy.json` to observe necessary file and network access paths.
2. **Refine**: Inspect the output policy JSON. Prune unnecessary paths or narrow broad directories to specific sub-paths (avoid blanket rules).
3. **Iterate**: Run subsequent workflow steps with `--learn --policy-file=policy.json` to merge new operations into the existing policy.
4. **Deploy**: Enforce the generated policy in production using `--policy-file=policy.json` (CLI) or `applyPolicyFile(path)` (Node.js API).

---

## Threat Model

See `THREAT-MODEL.md` for the complete threat model covering sandbox guarantees, attack surfaces, and failure modes.

Key guarantees:

- **macOS**: Seatbelt `(deny default)` + `system.sb` import
- **Linux**: User namespace + mount namespace (MS_SLAVE propagation control) + seccomp-bpf blocking escape syscalls + Landlock network/filesystem confinement + submount read-only enforcement + `/proc` dangerous entry hardening + minimal `/dev` setup + fd-based TOCTTOU-safe bind mounts + PID 1 reaper with zombie reaping
- **Windows**: MXC BaseContainer (deny-by-default filesystem grants, per-container WFP egress) inside a job object; the engine treats MXC's shared stderr as untrusted and denies its own run and state directories to every container
- All three enforce memory, CPU and process-count quotas; Linux also limits I/O
