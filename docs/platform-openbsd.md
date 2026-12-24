# Sandboxing on OpenBSD

The OpenBSD engine is the smallest of the four and uses the platform's native primitives directly: unveil(2) for the filesystem, pledge(2) for the syscall surface, setrlimit for quotas. There is no wrapper binary and no re-exec dance; the engine applies unveil and pledge in order and then `execve`s the target in place, because OpenBSD keeps both restrictions across `execve` when pledge is given execpromises.

## Filesystem with unveil

Paths are declared before the lock, in this order: a fixed set of system paths (`/usr/lib`, `/usr/libexec`, `/usr/share`, `/usr/local/lib`, `/etc`, `/tmp`) gets `rx` (read and execute) when it exists, every configured read path gets `rx`, and `/tmp` and every write path get `rwcx`. A later call for the same path replaces the permissions of an earlier one, which is why the write paths come last. The list is then locked with `unveil(nil, nil)`, after which no path can be added and nothing outside the list is visible. Because unveil is deny-by-construction once locked, an analyst should note two things: the implicit `/tmp` write grant is part of the baseline, so a strict no-temp-write run needs an explicit policy, and read paths get `x`, which is generous but keeps dynamically linked programs working. Nothing else is implied: a policy has to grant `/bin`, `/usr/bin` and, for the many programs that open it, `/dev/null`. `allowExec` is not enforced on OpenBSD, since every read path is executable: the engine warns, and a strict run fails.

**Links are followed in grants, with one exception.** `unveil` follows every link in a path and unveils what it leads to. An earlier run may have planted a link to widen the grants of the next one, so the engine resolves the links itself first (`checkGrants` in `engine_openbsd.go`, with the link follower that macOS and Linux use in `links.go`). A grant that is a link itself, or that leads through a link inside a writable path or `/tmp`, is followed only into another granted path or, for a read path, one of the system paths. A writable grant is followed only into a writable one. The engine leaves out any other such grant and warns; pass the real path to allow it.

## Syscall surface with pledge

The promise set is built from `stdio rpath wpath cpath fattr flock dpath tty getpw proc exec prot_exec`, plus `inet dns` unless `disableNetwork` is set. That is a permissive promise set compared to what a hardened daemon would pledge: `proc`, `exec` and `prot_exec` stay because the target is an arbitrary program that may fork and load shared objects, and the network pair is the only config-driven switch. A violation of a promise kills the process with `SIGABRT` (pledge's enforcement), so the failure mode is loud rather than reportable. The same promises are passed as execpromises. Without them `execve` would drop pledge and unveil, and the target would run unrestricted. `blockFork` leaves `proc` out of the execpromises, and `blockExec: ["*"]` leaves out `exec`; a command that forks or starts a program then is aborted. Pledge knows no program names, so for any other `blockExec` entry the engine warns, and a strict run fails. The target can still pledge itself more strictly, but a program that calls unveil itself, such as `nc`, is aborted because the set has no `unveil` promise.

## Quotas

`RLIMIT_DATA` caps the memory of each process when `maxMemory` is set. `RLIMIT_NPROC` counts all processes of the user, so the process limit is set to the number that exist when the run starts, plus `maxProcesses`, plus 10. CPU time is deliberately not applied (the diagnostics matrix reports `cpu_limit: false`), and there are no I/O controls, since OpenBSD offers no cgroup equivalent here.

## Feature honesty

The diagnostics result for `openbsd` is worth reading as a statement of scope: network isolation, file read and write restriction, memory and process limits, exec and fork control and filesystem diff report as supported. Audit tracing, learning mode, library and crypto tracing, FIPS detection, GPU and TPM control, anti-VM spoofing and URL rules report as unsupported, and learning mode prints a warning when requested. The platform exposes no unified-log equivalent to Seatbelt reports in the way the engine consumes it on macOS, and no strace-based learner has been written for it. If your analysis depends on the observability modes, OpenBSD is the confinement-only platform.

## When to use it

The OpenBSD engine suits single-purpose confinement: run a command, bound to explicit paths and a bounded syscall surface, with quotas. It is also the clearest code in the repository, about 240 lines, and a good first read for understanding the engine interface (`run(cfg)`, `runInit`, `runInitReduced`, `runDiagnostics`) that the bigger engines implement.
