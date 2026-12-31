# Security model

safer-exec confines a process with mechanisms owned by the kernel, not by the process being confined. That is the load-bearing property: a target that ignores its environment, forges output, or intercepts signals cannot undo a Seatbelt profile, a Landlock ruleset or a job object. This page states what the confinement guarantees, what it explicitly does not, and which assumptions the whole design rests on. The repository's `THREAT-MODEL.md` carries the full vector-by-vector analysis; this page is the summary an analyst needs before trusting a run.

## The guarantees, per platform

| Platform | Deny-by-default base | Filesystem | Network | Resources | Observation |
| --- | --- | --- | --- | --- | --- |
| macOS | Seatbelt `(deny default)` plus `system.sb` | Per-path subpath allow rules, per-path writes, persistence writes denied | All egress via rules; with `proxyEgress` confined to the local proxy port | `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NPROC` | Unified-log dry-run, Seatbelt violation audit, fsdiff |
| Linux | New mount tree, deny-by-construction (only mounted paths exist) | tmpfs root, fd-based bind mounts, submount read-only enforcement, hardened /proc and /dev | Landlock TCP rules, optional netns, proxy confinement with `proxyEgress` | cgroup v2 (or v1): memory, CPU, pids, io | Landlock and seccomp violation audit, strace dry-run, fsdiff |
| Windows | MXC BaseContainer deny-by-default grants | Ungranted paths inaccessible, `%SystemRoot%` read-only, explicit deny grants for persistence paths | Per-container WFP filters by CIDR, protocol and port; proxy-only egress | Outer job object: committed memory, CPU rate, active process count, UI limits | ETW DLL load tracing, fsdiff, MXC denial reports |
| OpenBSD | pledge promise set | unveil path rules | pledge `inet` withheld unless allowed | `RLIMIT_*` | unveil violation audit |

All platforms enforce memory, CPU and process-count quotas; Linux adds I/O rate limits through cgroup `io.max` targeting the real backing devices.

## Design rules that make the guarantees hold

**The report channel never reaches the target.** Audit entries and results travel over a dedicated pipe (fd 3 from Node's side) that is close-on-exec on POSIX and non-inheritable on Windows. stdout and stderr carry only the target's output, so a consumer never has to pattern-match engine lines out of untrusted streams: anything with an `safer-exec:` prefix on stderr was printed by the target itself, and a sandboxed process could forge such lines deliberately. Structured results are validated before they are recorded; an audit entry needs a type and a target field, and malformed report lines are dropped.

**The PID 1 reaper is untrusted.** On Linux the init process shares the workload's PID namespace and could, in principle, adopt the workload's privileges and steal file descriptors. Before forking the reaper, the engine seals the report channel and the audit pipe so the reaper inherits neither, and `pidfd_getfd` sits on the seccomp blocklist so the reaper cannot reopen descriptors by pid. The engine also makes itself non-dumpable so its `/proc/<pid>/fd` entries stay closed to inspection, and the command runs in a Landlock domain below the reaper's, so it cannot read the reaper's memory or environment through `/proc`.

**Mount tree over rule lists.** On Linux the filesystem view is built by mounting only the permitted paths into a fresh tmpfs root and pivoting. Denial does not depend on a check that could regress; a path that was never mounted does not exist. The mount source is pinned by `O_PATH` file descriptor and the mount result is compared (`fstat` against `lstat`) to catch swap-of-target races between the open and the mount. Submounts discovered in `/proc/self/mountinfo` are remounted read-only individually, closing the kernel's recursive-remount loophole.

**Propagation is stopped before the first mount.** The root mount is flipped to `MS_SLAVE` before the sandbox builds its tree, so no mount inside the namespace can propagate back to the host.

**Fail closed, degrade loudly.** Every optional mechanism has a fallback, and every fallback produces a visible warning: a host where `RLIMIT_AS` cannot be applied tells you so in `result.messages`; a kernel without Landlock ABI v4 skips TCP confinement and says so; strict mode (`--strict`) turns those warnings into hard failures for production runs. The dry-run and learn modes exist precisely so you can measure what a strict run would deny before enforcing it.

**Environment as an attack surface is closed by default.** The child environment is built, not inherited. Loader-control variables (`DYLD_*`, `LD_*`, `NODE_OPTIONS`, `BASH_ENV`, `PYTHONSTARTUP`, `RUBYOPT`, `CLASSPATH`, `GIT_SSH` and peers, matched case-insensitively) are stripped unless they are explicitly named in `allowEnvs`. The Go engine repeats the same filtering as a backstop, and `RUNNING_IN_SAFER_EXEC_SANDBOX=true` is injected so a process can tell where it runs.

**Self-blocking.** The resolved engine binary path plus any `safer-exec-rt` found on PATH is added to the block list, so a sandboxed command cannot spawn a second engine and hand it a wider configuration. Linux enforces this in full isolation, except for a copy in a writable path. A nested engine that does start inherits the restrictions of the first and cannot lift them.

## What is not guaranteed

**Honest DNS is assumed.** Hostname allowlists are resolved by the Node wrapper before the run, and the engine enforces the resolved addresses. A hostile resolver that answers the same name with a different address for the target than for the wrapper can defeat hostname pinning unless `proxyEgress` is used, where enforcement happens at CONNECT time against the hostname the application itself requested.

**The kernel must be honest.** Landlock, seccomp, namespaces and WFP are trusted to do what the kernel documents. On Linux, a kernel without user namespaces degrades to reduced isolation: no mount tree, seccomp and Landlock only, with the host filesystem visible. The engine prints which mode it got; treat reduced mode as advisory confinement, not isolation.

**Textual command analysis has limits.** The hook engine splits compound commands, strips wrappers and extracts nested substitutions, but a payload assembled from variables or built at run time evades the matcher. Wrap mode is the backstop: the command still executes inside the OS sandbox even when the analysis missed it.

**macOS egress is port-level, not host-level.** Seatbelt cannot express destination-host rules for outbound traffic. Without the proxy, hostname policies on macOS confine egress to the allowed ports and any host is reachable on them; the engine prints this warning on every such run. Hostname enforcement on macOS requires `--proxy-egress`.

**Learning is permissive by construction.** A learned policy covers what a single run used, not what it could have used. Prune learned output before enforcing it, and prefer iterating learn-then-apply over enforcing the first output.

**No protection against the user.** safer-exec confines the child, not the caller. Anything the invoking user may read or write stays within their privileges, and the sandbox is not a security boundary against the person running it.

## Covert channel detection

Because egress control is a common target, the engine audits for the standard on-off signaling tricks rather than claiming they are impossible. Sampled CPU and I/O counters can reveal modulation of resource consumption keyed to secret bits, and a per-user registry of concurrent runs records coordinated timing across processes. These detections are audit-only: they surface as entries in the trail for an analyst to judge, they do not block the run.

## Assumptions

The engine binary is not tampered with (it is statically compiled and shipped with the package). A standalone binary runs the copy it unpacked before. It checks who can write to the default directory, but not to one that `CAXA_TEMP_DIR` names, so only the user who runs it may be able to write there. The host provides working namespace, mount and cgroup support on Linux, `sandbox-exec` on macOS, and the BaseContainer API plus the pinned MXC executor on Windows. DNS returns correct results during the execution window. On Windows, consenting to the ACL-modifying fallback tier (`windowsAllowDaclMutation`) means accepting that host ACLs change for the duration of each run; without consent the engine refuses that tier.

For production runs: set explicit resource limits (the defaults are unlimited), prefer `--strict` so degradation cannot pass silently, and on Ubuntu 24.04 or later install the bundled AppArmor profile so the engine can create user namespaces without weakening the system-wide sysctl.
