# Architecture

safer-exec is two processes and one contract. A Node.js wrapper (`npm/src`) resolves policy and DNS, serializes a JSON configuration, and spawns a statically compiled Go engine (`go/cmd/safer-exec`) that does the platform-specific work. The split is deliberate: JavaScript handles the parts that need npm-ecosystem awareness (policies per package manager, harness settings parsing), Go handles everything that must not be subverted by the process it confines.

```text
+-------------------------------+        +--------------------------------------+
| Node.js wrapper               |        | Go engine (safer-exec-rt)            |
|                               |        |                                      |
| SaferExec class / CLI         |        | main.go: read stdin, adopt fd        |
|   policy resolution           | stdin  |   SanitizeEnv, dispatch by platform  |
|   DNS resolution of hosts     | -----> |   engine_darwin / _linux / _windows  |
|   env sanitization            |        |     / _openbsd                       |
|   config assembly             | fd 3   |   proxy.go: egress CONNECT proxy     |
|   report parser               | <----- |   tracers: eBPF, ETW, Seatbelt logs  |
|   audit event emission        |        |   report.go: audit/results/messages  |
+-------------------------------+        +--------------------------------------+
          |                                            |
          v                                            v
   ExecResult object                          target command, confined
   (stdout, stderr, exitCode,                 and observed
   auditLog, fsDiff, dryRun,
   learnedPolicy, crypto, messages)
```

## The configuration contract

`ExecConfig` in `go/internal/config/config.go` holds the settings of a run. Everything a run can do is a field on it: command and arguments, environment, working directory, the filesystem allow sets (`ReadPaths`, `WritePaths`, `TmpOverlayPaths`, `LockFiles`, `BindFds`), the network sets (`AllowHosts`, `AllowIPs`, `AllowPorts`, `AllowListen`, `AllowURLRules`, `DisableNetwork`, `ProxyEgress`), the quotas (`MaxMemoryMB`, `MaxCPUCores`, `MaxProcesses`, the four I/O limits), the observability switches (`EnableAudit`, `EnableDiff`, `EnableLearn`, `EnableDryRun`, `TraceLibraries`, `TraceHTTPURLs`, `TraceCrypto`, `CBOMOutputPath`), the exec controls (`AllowExec`, `BlockExec`, `BlockFork`, `BlockInterpreters`, `DenyPersistenceWrites`, `BlockJIT`), the Linux hardening flags (`UseReaper`, `DieWithParent`, `NewSession`, `SetUpDev`, `ProcHardening`, `SubmountEnforce`, `BindUseFd`, `SeccompFilters`, `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `MapToTargetUid`), and the platform opt-ins (`AllowSecurityServices`, `WindowsAllowDaclMutation`, `WindowsBlockWin32k`). The wrapper builds it in `_buildConfig`, which performs the pre-spawn work: DNS resolution of allowed hosts (with unresolvable hosts warned, never fatal), making paths absolute, adding the Node.js runtime folders, and environment assembly (`allowEnvs` pulls named host variables in).

The engine accepts two contracts, described in [contract/README.md](../contract/README.md). Contract 1 is the plain `ExecConfig`, read as it always was. Contract 2 (`"contract": 2`, `go/internal/contract`) is what the wrapper sends: it is read strictly, and the engine itself adds the working directory and the system's base paths, leaves out missing and hidden grants, blocks itself and `safer-exec`, filters the environment and sets `RUNNING_IN_SAFER_EXEC_SANDBOX=true`. Its report says what the run was given (`isolation`) and how it ended (`exit`).

The inner `--init` processes of Linux and OpenBSD take their config as before and ignore a `contract` field in it. What they need of contract 2 comes from the engine in `SAFER_EXEC_INNER`. The inner process writes the isolation record right before it executes the command, after checking from inside the sandbox that the report file cannot be written or replaced. A status pipe, which the command does not inherit, tells the engine whether the command was started and which signal ended it.

Adding a feature means touching the contract in five places, which the repository's AGENTS.md prescribes: the config struct, the wrapper class, each platform engine, the CLI flags, and the tests on every platform.

## Standard input

The config normally arrives on the engine's stdin, and the command then reads end of file. With `stdin: 'inherit'` or `'pipe'` the runner starts the engine with `--config-fd=4`, writes the config to `stdio[4]` and leaves `stdio[0]` to the command. The engine reads the descriptor to its end and closes it before it starts anything, then passes its own stdin down to the command unread, so there is no copy or buffer of its own in between. The engine sets `inheritStdin` in the config it hands to its inner processes; a value from the caller is ignored. `--features` lists `config-fd` for an engine that can do this; contract 2 asks for it with `"stdin": "inherit"`.

## The report channel

Everything the engine wants to say travels over a dedicated pipe, not over the streams the workload shares. The runner spawns the engine with `stdio[3]` as a pipe and names it in the config as `reportFd: 3`. Four line shapes, one JSON object per line:

```json
{"report":1}
{"audit":{"type":"proxy-connect","target":"example.com:443","details":"connect"}}
{"result":"FSDIFF","data":{"added":[{"path":"/tmp/demo/x.txt","mode":420,"size":12}]}}
{"message":{"level":"warning","text":"macOS Seatbelt cannot restrict egress to specific IPs/hosts"}}
```

The opener line marks the channel as opened. Structured results use the tags `FSDIFF`, `LEARNED`, `CRYPTO`, `DRYRUN` and `PROFILE` (the last carrying the profile text as a JSON string), and the last occurrence of each wins during parsing. The channel is close-on-exec on POSIX and non-inheritable on Windows (where libuv hands descriptors over in the CRT table and the engine clears the inherit flag after recovering the handle). On Linux the engine also sets `PR_SET_DUMPABLE 0` so its `/proc/<pid>/fd` entries are root-only, and seals the channel before forking the PID 1 reaper. Audit lines are validated (`json.Valid` at the emitter, a type-plus-identifier check at the parser) and malformed lines are dropped, so neither a chatty workload nor a compromised helper can inject entries.

Without a report fd, when the engine is run by hand or by Go tests, the legacy protocol still works: `FSDIFF:`, `LEARNED:`, `CRYPTO:`, `DRYRUN:` and `PROFILE:` markers on stdout, audit entries as JSON lines on stderr, and engine messages as `safer-exec:` lines there. A runner that sees no opener line treats its engine accordingly and says so in a warning message.

The stdout and stderr of a run carry only the workload's output. That property is the reason `result.messages` exists: an engine warning is a record, and a `safer-exec:` line found on stderr was written by the target itself, possibly deliberately, to imitate the engine.

## Process model per platform

The engines differ structurally, which is why capabilities differ per platform:

- **macOS**: the engine generates the Seatbelt profile text, applies `setrlimit` quotas, and launches `sandbox-exec -f profile cmd`. `sandbox-exec` execs in place, so the target keeps the launcher PID; attribution of log entries uses `pid >= rootPID`.
- **Linux**: the engine re-executes itself through the system `unshare` binary into user, mount, PID, UTS (and where supported, time and IPC) namespaces; the inner `--init` process builds the cgroup, filesystem tree, Landlock ruleset and seccomp filter, then either execs the target directly or forks a PID 1 reaper that does. Reduced mode (`--init-reduced`) skips the namespace and mount work when user namespaces are unavailable.
- **Windows**: the engine probes the host with `wxc-exec --probe`, translates the config into an MXC 1.0.0 request, starts `wxc-exec.exe` suspended inside a job object carrying the quotas, resumes it, and filters MXC's shared stderr for the error-envelope and denial-report protocol.
- **OpenBSD**: the engine applies unveil and pledge in-process and execs the target directly. With a timeout or `dieWithParent`, a parent engine process stays with it.

## Binary resolution

`resolveBinaryPath` in `npm/src/runner.js` searches, in order: a locally built `go/bin/safer-exec-rt-<platform>-<arch>`, a generic `go/bin/safer-exec-rt`, the platform optional-dependency package (`@cdxgen/safer-exec-darwin-arm64` and peers, chmodded executable on POSIX), then `/usr/local/bin/safer-exec-rt` and the bare name on PATH. On Windows the PATH search touches only absolute entries, never the current directory, closing the binary-planting vector. An explicit `binaryPath` starting with `.` or `..` resolves against the package root, not the caller's cwd.

## Spawning, timeouts and results

The spawn is `detached: true` on POSIX, giving the engine its own process group so a timeout can `kill(-pid, SIGKILL)` the whole tree; on Windows the job object's kill-on-close does the equivalent. A Linux, macOS or OpenBSD engine with `dieWithParent` is sent SIGTERM first, so that it cleans up. A second later the runner kills the group if it still exists and closes the output pipes, which a process that left the group may still hold, so the run always settles. With `dieWithParent` a single `exit` listener ends the engines of the runs still active when Node.js exits. The configured timeout gets 2000 ms of slack before the runner's timer fires, and a timed-out run surfaces as `timedOut: true` with exit code 124 at the CLI. The report stream is drained to its end before the result is assembled, so no late audit entry is lost.

The result object is additive: fields appear only when their mode is on (`fsDiff` only under `--diff`, `dryRun` only under `--dry-run`, and so on), and `messages` appears only when the engine had something to say. Consumers therefore distinguish "nothing happened" from "was not observed".

## Diagnostics and the AppArmor profile

`SaferExec.diagnostics()` and `safer-exec diagnostics` run the engine with `--diagnostics` and merge the platform probe with the Node version. The result distinguishes OS capabilities (`sandbox_exec`, `rlimit_as`, cgroup support) from feature support (network isolation, filesystem diff, crypto tracing), which is what makes the [capability matrix](platform-matrix.md) mechanically checkable. On Linux the `apparmor_safer_exec` capability reports whether the bundled profile (complain mode, `userns` granted to the engine binary) is loaded; without it, Ubuntu 24.04+ hosts restrict unprivileged user namespace creation and the engine degrades to reduced isolation with a pointed warning.

## Versioning and distribution

The npm package and the engine share a version (2.0.0 at the time of writing). Platform binaries ship as optional dependencies so a single `npm install @cdxgen/safer-exec` works on darwin, linux and windows for arm64 and amd64; standalone SEA binaries are also published on GitHub Releases with checksum files for verification. One kind packs Node.js with the CLI, the other, with the suffix `-bun`, holds the CLI compiled ahead of time by Bun and has an SBOM. Both unpack to a directory before they start; the README describes [where, and who may write to it](https://github.com/cdxgen/safer-exec#where-a-standalone-binary-unpacks). The BPF objects for amd64 and arm64 are pre-compiled and embedded in the engine so Linux crypto tracing needs no clang or kernel headers at run time.

## Start-up time

The table has the median time of 15 runs (11 on Windows) of a program that ends at once, in milliseconds. It was measured in December 2026 with the first engine that has contract 2, and includes the program itself. `tests/benchmark.js` measures other cases.

| Platform | Program alone | Engine, network off | Engine, `proxyEgress` | npm command, network off | npm command, `proxyEgress` |
| --- | --- | --- | --- | --- | --- |
| macOS 15, Apple silicon | 1 | 108 | 110 | 151 | 201 |
| Linux arm64, container, reduced isolation | below 1 | 4 | 5 | 33 | 37 |
| Windows 11 arm64, virtual machine | 17 | 154 | 196 | 447 | 1626 |

A client that starts the engine itself, under the [contract](../contract/README.md), saves the difference between the engine and the npm command: the start of Node.js (23 ms on this Mac, 111 ms in the Windows machine), reading the policy, and resolving the allowed hosts. On macOS `enableAudit` adds about 3.6 seconds and `reportDenials` about 0.6 seconds, because both read the system log. The hosts that the proxy refused are reported without either.
