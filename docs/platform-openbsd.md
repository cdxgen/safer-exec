# Sandboxing on OpenBSD

The OpenBSD engine is the smallest of the four and uses the platform's native primitives directly: unveil(2) for the filesystem, pledge(2) for the syscall surface and setrlimit(2) for limits. There is no wrapper binary. The engine applies unveil and pledge and then `execve`s the command in place; OpenBSD keeps both restrictions across `execve` when pledge is given execpromises. It has been tested on OpenBSD 8.0.

## Filesystem with unveil

Paths are declared before the lock, in this order: a fixed set of system paths (`/usr/lib`, `/usr/libexec`, `/usr/share`, `/usr/local/lib`, `/var/run/ld.so.hints`, `/etc`) gets `rx` (read and execute) when it exists, every configured read path gets `rx`, and `/tmp` and every write path get `rwcx`. A later call for the same path replaces the permissions of an earlier one, which is why the write paths come last. The list is then locked with `unveil(nil, nil)`, after which nothing outside it is visible. The `/tmp` write grant is part of every run, and read paths get `x`, which is generous but keeps dynamically linked programs working. Nothing else is implied: a policy has to grant `/bin`, `/usr/bin`, the directory of the command and, for the many programs that open it, `/dev/null`. A command in a path that is not granted does not start. The working directory is not a grant either, and a command name is looked up in `PATH` before the lock.

`/tmp` gets `rwcx` in every run. `noDefaultTmp` leaves it out, both of these and of the system paths; the engine creates no other directory, so set `TMPDIR` to a write path.

**Links are followed in grants, with one exception.** `unveil` follows every link in a path and unveils what it leads to. An earlier run may have planted a link to widen the grants of the next one, so the engine resolves the links itself first (`checkGrants` in `engine_openbsd.go`, with the link follower that macOS and Linux use in `links.go`). A grant that is a link itself, or that leads through a link inside a writable path or `/tmp`, is followed only into another granted path or, for a read path, one of the system paths. A writable grant is followed only into a writable one. The engine leaves out any other such grant and warns; pass the real path to allow it. The check happens before `unveil`, so a run that is still active can swap a directory for a link in between.

## Syscall surface with pledge

The promise set is built from `stdio rpath wpath cpath fattr flock dpath tty getpw proc exec prot_exec`, plus `inet dns` unless `disableNetwork` is set. The same promises are passed as execpromises; without them `execve` would drop pledge and unveil, and the command would run unrestricted. A violation normally kills the process with `SIGABRT`.

`blockFork` leaves `proc` out of the execpromises, and `blockExec: ["*"]` leaves out `exec`. Many programs, `sh` and Node.js among them, call pledge themselves and ask for `proc exec`, which would fail once one of the two is withheld. In these two cases the engine therefore adds the `error` promise, which makes the kernel ignore a request for more promises and lets a refused call return an error. A program that then pledges itself, as `sh` does, gives up the `error` promise again and is killed when it forks or starts a program.

Pledge knows no program names and no network destinations. `disableNetwork` also has a side effect: a program that asks about a socket it holds is killed, because that needs `inet` or `unix`, and `unix` would let the command connect to any Unix socket in a granted path or in `/tmp`. Node.js and other programs that use libuv do this with their pipes to child processes, and with their own standard streams when the caller passes sockets, as Node.js callers do. Such programs cannot run with `disableNetwork`.

## Limits and timeout

`RLIMIT_DATA` caps the memory of each process when `maxMemory` is set. Runtimes reserve much address space up front, which counts too: Node.js needs more than 256 MB. `RLIMIT_NPROC` counts all processes of the user, so the process limit is the number that exist when the run starts, plus `maxProcesses`, plus 10. The kernel does not apply it to root. Both limits are lowered to the user's own limits where those are smaller.

With `timeoutMs` set, which the Node.js runner always does, the engine stays as the parent of a second engine process that applies the restrictions and starts the command. When the time is up it kills the command and exits with code 124. Without a controlling terminal the command has its own process group and the whole group is killed; with one, only the command is. The parent passes `SIGTERM` and `SIGHUP` on, but a `SIGKILL` of the engine leaves the command running. The command runs as the same user, so a hostile one can escape the timeout by killing the parent or leaving the process group.

## What the engine reports

A protection that the configuration asks for and OpenBSD cannot give is named in a warning, `not enforced on OpenBSD: ...`, and fails a strict run. This covers `allowHosts`, `allowIPs`, `allowPorts`, `allowListen`, `allowURLRules` and `proxyEgress` (unless `disableNetwork` cuts the network anyway), `maxCPUCores`, `maxProcesses` as root, I/O limits, `allowExec`, `blockExec` entries other than `"*"` (the entries that name safer-exec itself are ignored), `blockJIT`, `seccompFilters`, `blockCrypto`, `strictFIPS`, `lockFiles`, `privateTmp`, `protectHome`, `protectSystem` and `denyPersistenceWrites` where a grant reaches into what they protect, and the observation options: audit, filesystem diff, learning mode and every kind of tracing. A dry run, and a request to print or validate a profile, fail without running the command.

Since `allowHosts` cannot be enforced, the built-in package manager policies run with an open network and fail under `strict`.

The diagnostics report network isolation, file read and write restriction, memory limit, process limit (not for root), fork control and strict mode as supported. Exec control is reported as unsupported because only `blockExec: ["*"]` works.

## When to use it

The OpenBSD engine suits single-purpose confinement: run a command bound to explicit paths, with or without network, with limits and a timeout. It has no observation modes.
