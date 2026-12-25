# Sandboxing on Windows

Windows has no namespaces, no Landlock and no Seatbelt. The engine builds confinement from three Windows-native pieces: the MXC ProcessContainer (an external executor, `wxc-exec.exe`, that creates a container with deny-by-default filesystem grants and per-container Windows Filtering Platform egress rules), a job object for resource quotas and tree teardown, and an ETW session for observability. The configuration translation lives in the host-independent `internal/mxc` package, so it is unit-tested on every platform and its behavior does not depend on the OS running the tests.

```mermaid
flowchart TB
    C["ExecConfig JSON"] --> T["internal/mxc translation"]
    T --> R["MXC 1.0.0 request"]
    P["host probe"] --> T
    T -->|"denials, warnings"| Plan["Plan: Unenforced, Broadened, Warnings"]
    R --> X["wxc-exec.exe started suspended"]
    J["outer job object: memory, CPU rate, process count"] --> X
    X -->|resume| W["workload inside container"]
    E["ETW session"] -->|image loads| A["attribution to process tree"]
    W -->|stderr| F["stderr protocol filter"]
    F --> D["denial reports, audit entries"]
```

## The tier probe

Before anything runs, `wxc-exec --probe` reports what the host can do. The `base-container` tier is the real thing: the OS's `CreateProcessSecurityEnvironment` containment, deny-by-default grants, and per-container WFP filters owned by the OS for the container's lifetime. Two AppContainer-based fallbacks exist for older builds and Windows Server: a brokered tier without ACL changes, and a tier that augments host ACLs. The engine refuses the ACL-modifying tier unless the caller explicitly consents with `windowsAllowDaclMutation`, because that tier changes host ACLs for the duration of each run. Integration tests skip themselves when no executor is present or the host lacks the BaseContainer API. Programs that load `user32.dll`, Node.js among them, need an interactive session; over SSH the checks run through a scheduled task with `/it`.

## Windows Server and CI runners

Windows Server has no BaseContainer API, and MXC does not list it as supported. The engine refuses to run a command there, with exit code 125 and an error, unless the caller consents to changed ACLs with `windowsAllowDaclMutation`. It never runs the command without a sandbox. A strict run is no different in this.

The CI of this repository runs on both kinds of GitHub-hosted runner. On `windows-11-arm` the probe finds the `base-container` tier and the engine's tests run commands in containers. On `windows-2025`, which is Windows Server, the probe finds only the tier that changes ACLs, and those tests are skipped; what is tested there is the translation, the contract and the refusal. A project that has to sandbox commands in GitHub Actions on Windows can use `windows-11-arm`. `safer-exec diagnostics` shows which tier a machine has.

## The request

The translation produces an MXC 1.0.0 request: a `process` block with the command line, working directory and an explicit environment (inheritance from MXC's default is always off, so the workload never sees the launching user's full profile environment), a `filesystem` block of read-write, read-only and denied paths, a `network` block with exactly one of three shapes (blocked: egress deny and ingress deny; proxy-only: egress deny with the proxy URL in `runtimeConfig`; direct: numeric CIDR peers with TCP port rules), a `ui` block, `telemetry` disabled, and `processContainer.captureDenials` set to enforce, learn or dry-run.

Learning on Windows uses deny-and-record rather than MXC's permissive mode on purpose: on BaseContainer hosts the permissive mode lifts enforcement but records no filesystem accesses, which would produce a learned policy with no file content.

## Path discipline

Windows path handling is where sandbox bypasses breed, and the translation is defensive about it. Paths are normalized (trailing dots and spaces trimmed per component, 8.3 spellings expanded through `GetLongPathName` when the path exists), NTFS alternate data streams and device paths are rejected, wildcards are rejected, and relative paths join the cwd. Grants on paths that do not exist are skipped and recorded, because the container API refuses them; denied paths, by contrast, must exist, so persistence locations that do not exist yet become `Unenforced` entries rather than silent gaps. An identical read-only and read-write request resolves to read-only inside MXC, so the read entry is dropped when a write grant exists. Volume-root grants do not cascade in a BaseContainer, which the translator warns about (and treats as a hard error on the ACL tier). Denied paths carry the persistence set: Startup folders, PowerShell profiles, per-user PATH directories, shell, git, npm and SSH configuration.

## Command line construction

The argv-to-command-line translation implements the documented `CommandLineToArgvW` algorithm, always quoting the program token so CreateProcess cannot split an executable path containing spaces, and rejecting quotes, NULs or trailing backslashes outright. Explicit `cmd.exe` invocations get `/D` (no AutoRun) and `/S` injected. Batch scripts are launched as `cmd.exe /d /e:ON /v:OFF /c` with each `%` in an argument rewritten to `%%cd:~,` (a zero-length substring of the always-defined `%cd%`), which defuses the batch variable-expansion injection class that the Rust ecosystem fixed as CVE-2024-24576. `LookPath` searches only absolute PATH entries, restricted to launchable extensions, and never the current directory, closing the executable-planting vector.

## Environment

The child environment is assembled, not inherited: a fixed Windows baseline (`PATH`, `PATHEXT`, `SYSTEMROOT`, `COMSPEC` and peers, with `SYSTEMROOT` and `LOCALAPPDATA` mandatory, missing ones abort translation), overlaid with the sanitized config map. Windows code-injection variables are stripped unless explicitly allowed: CLR and CoreCLR profilers, `DOTNET_STARTUP_HOOKS`, `DOTNET_ADDITIONAL_DEPS`, `DOTNET_SHARED_STORE`, `DOTNET_DIAGNOSTICPORTS`, `__COMPAT_LAYER`, `PSMODULEPATH`. `NoDefaultCurrentDirectoryInExePath=1` is set, and in proxy mode the proxy variables are deleted and re-injected so the engine owns them.

## Job objects

The outer job object carries `KILL_ON_JOB_CLOSE` and `DIE_ON_UNHANDLED_EXCEPTION` always, plus active-process and committed-memory limits when configured. CPU rate is a hard cap through `JobObjectCpuRateControlInformation`, computed as a fraction of total machine CPU and applied only when the requested cores are fewer than the machine has. Memory gets launcher headroom of 32 MiB over the workload limit; process counts add slots for the launcher and, for batch commands, two cmd.exe shim slots. MXC's own job nests under the engine's, so the limits cover the whole tree. The launcher is created suspended, assigned to the job, then resumed; a completion port pumps notifications (new process, exit, memory limit, active-process-zero and the rest) into a bounded queue, and `TerminateExcept` can tear down everything but the launcher, re-checking job membership before each kill so PID reuse cannot cause a wrong kill.

## The stderr protocol

MXC shares stderr with the workload, which makes it untrusted input carrying two trusted markers: error envelopes (`{"error":{"code":...}}` with codes `policy_validation` and `backend_error`) and capture-denial pointers. The filter matches markers anywhere in the stream because the workload may leave a line unterminated; when a glued line fails to parse as a whole, the suffix after the last marker that starts a well-formed object is consumed and the workload's prefix forwarded. A suspected line can buffer up to 1 MiB before being forwarded. Denial-report paths arriving in the envelope are consumed but never surfaced: the engine locates the report in its own run directory rather than trusting the container's path, and denial pointers from the shared stderr are treated exactly as what they are, output from inside a sandbox.

## Denial reports and learning

The denial report lists resources with type (file, ui, network, capability), access type and PID. Baseline noise, the constants of every console process in a BaseContainer (the `ConvertToGui` UI denial, registry console reads, write-intent opens of `%SystemRoot%`), is filtered. The start of a program also causes one refused write check per process, which MXC reports as a write to a system DLL such as `KERNEL32.DLL`, or adds to an entry for a DLL the program did try to write. The number of refused write checks in the verbose report tells them apart: with at most one in every process, the entry is dropped; with more, it is kept, and carries a `detail` that it may be the start of the program unless it is the only file named. Denials map to the shared audit vocabulary. The learner that runs on deny-and-record output strips aliased spellings (UNC, device, ADS, short names), broad roots, ancestor-probing reads and PATH scans, excludes loopback and link-local destinations, and forces `proxyEgress` on whenever it learned any host or IP, because hostnames on Windows are only enforced at CONNECT time through the proxy.

## Honest limits

The `Plan` structure names what Windows cannot do so strict mode can refuse the run: I/O rate limits, `blockJIT`, seccomp filters, crypto blocking, TPM blocking, and exec allow or block lists beyond what fork blocking plus the process limit achieves are `Unenforced`. Things Windows must widen are listed as `Broadened`: private-network destinations require the bidirectional private-network capability, `allowListen` cannot be scoped by port, host loopback cannot be scoped by port. Audit reports grant conflicts, not accesses to ungranted paths; a denial tells you a rule conflicted, not that something tried to leave the container.

## Refused operations

`reportDenials` turns MXC's denial capture on and lists what it holds, with coverage `partial`: it records conflicts with a grant and probes of protected directories, not accesses outside every grant.
