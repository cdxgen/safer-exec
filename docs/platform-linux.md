# Sandboxing on Linux

Linux offers the richest confinement primitives, and the engine uses nearly all of them in layers: a user namespace for identity, a mount namespace with a rebuilt filesystem tree for visibility, PID, UTS, time and IPC namespaces for process-tree isolation, cgroups for quotas, Landlock for filesystem and TCP rules enforced by the kernel's LSM, seccomp-bpf for the syscall surface, and a PID 1 reaper for lifecycle hygiene. Each layer assumes the previous one can fail, and every fallback is loud. What follows follows the code path in order.

```mermaid
flowchart TB
    O["outer engine (Node spawns safer-exec-rt)"] -->|"unshare -U -m --fork -u -r (t, i, n) -- self --spawn-init"| P["--spawn-init: creates the PID namespace, waits"]
    P --> I["inner: --init process"]
    I --> S1["lock OS thread, adopt fds (audit, lib pipe, notify, report)"]
    S1 --> S2["cgroup: cpu.max, memory.max, pids.max, io.max"]
    S2 --> S3["filesystem: MS_SLAVE root, tmpfs new root, fd-based bind mounts"]
    S3 --> S4["pivot_root, private /tmp, hardened /proc, minimal /dev"]
    S4 --> S5["PR_SET_NO_NEW_PRIVS"]
    S5 --> S6["Landlock: network (ABI 4+), filesystem (ABI 3+)"]
    S6 --> S7["seccomp-bpf base filter + stacked filters"]
    S7 --> S8["seal report and audit fds, fork reaper as PID 1"]
    S8 --> T["execveat target command"]
```

## Outer process: getting into namespaces

The outer engine never unshares directly. It re-executes itself through the system `unshare` binary with `-U -m --fork -u -r`, adding `-T` and `-i` (time and IPC namespaces) when the kernel and the installed `unshare` support them, and `-n` when `disableNetwork` is set. The process that `unshare` starts (`--spawn-init`) then starts the inner process as the first one in a new PID namespace, waits for it and passes on its exit code, as 128 plus the signal number when a signal ended it. It stays outside the PID namespace, so the workload cannot see it. `unshare --fork -p` could take its place, but it exits with 1 when PID 1 is killed with SIGKILL, which would hide a kill at the memory limit. The config travels to the inner process through a 0600 temp file named in `SAFER_EXEC_CONFIG_PATH` and deleted immediately after reading, so secrets never sit in `/proc/<pid>/environ`.

Both helpers, `unshare` and `ip`, are resolved only from `/usr/bin`, `/bin`, `/usr/sbin` and `/sbin`, must be regular files after symlink resolution, and must not be group- or world-writable. A planted PATH binary cannot run before the sandbox exists. If the host restricts unprivileged user namespaces (a probe runs `unshare -U -r /bin/true`), the engine falls back to reduced isolation (`--init-reduced`: cgroups, Landlock and seccomp, but the host filesystem stays visible), and `--strict` turns that fallback into a hard failure. On Ubuntu 24.04 and later, where AppArmor restricts unprivileged userns creation, the bundled AppArmor profile restores full isolation for the engine binary; `safer-exec bootstrap-apparmor` installs it without loosening the system-wide sysctl.

## The inner sequence

The inner process pins itself to one OS thread with `runtime.LockOSThread()`, because Landlock's `restrict_self` and seccomp without TSYNC apply per thread, and everything up to the final exec must stay on that thread. It adopts the extra file descriptors (the audit pipe on fd 3, the LD_AUDIT library-load pipe on fd 4, the egress-watch socket on fd 5, the report channel next), unsets the corresponding environment variables and marks each close-on-exec. Then, in order:

**Cgroups.** A sub-cgroup named `safer-exec-<pid>` (made unique with a nanosecond suffix when needed) is created under the directory read from `/proc/self/cgroup`, provided that directory hands out the controllers the limits need (`cgroup.subtree_control`). The kernel does not allow that for a cgroup that holds processes itself, so in a login session or a service the outer engine first asks systemd over D-Bus (`busctl`, `StartTransientUnit`) to move it to a new scope with `Delegate=yes`, moves on to a child cgroup of that scope, `engine`, and enables the controllers on the scope. The sandbox's cgroup becomes a sibling of `engine`. The request is not made when the process behind the D-Bus socket is in another PID namespace, because systemd would then move an unrelated process. The inner PID is written to `cgroup.procs`. Limits are plain file writes: `cpu.max` (quota over a 100000-period), `memory.max` with `memory.swap.max` at zero (swap would otherwise extend the limit), `pids.max`, and `io.max` with per-device lines where the devices are the real `major:minor` numbers backing the write paths (NVMe, virtio and friends), with a partition replaced by its disk because the kernel accepts only whole disks. When the host runs cgroup v1, the equivalents go to `memory.limit_in_bytes` and `memory.memsw.limit_in_bytes`, `cpu.cfs_quota_us`, `pids.max` and `blkio.throttle.*` with the pid added to each controller's `cgroup.procs`. When the process cannot join its cgroup or the kernel refuses a limit, the engine warns and continues without it. In strict mode it refuses the run instead. After the run the outer engine reads `memory.events` and `pids.events` and warns when the workload was killed at its memory limit or refused a process.

**Filesystem.** The root mount flips to `MS_SLAVE|MS_REC` first, so no mount made inside the namespace can propagate back to the host. A tmpfs root (`MS_NODEV|MS_NOEXEC|MS_NOSUID`, 64 MiB) becomes the new root skeleton with `/tmp` and, under `privateTmp`, `/var/tmp` inside it. Every read path is then bind-mounted from its real path: links resolved under the rule below, target created inside the new root (mkdir or empty file as needed), bind mount, then `MS_REMOUNT|MS_BIND|MS_RDONLY`. Write paths bind read-write.

**Links are followed in grants, with one exception.** A grant may lead through a link, such as `/data/cache` where `/data` is a link to `/mnt/data`, and then gives access to the real path. An earlier run may have planted a link to widen the grants of the next one, though. A grant that is a link itself, or that leads through a link inside a writable path or the working directory, is therefore followed only into another granted path, and a writable grant only into a writable one. With `writePaths: ["/w/proj", "/w/proj/build/cache"]`, a link at `/w/proj/build` that points to `../victim` gives no access to `/w/victim/cache`, and with `/w/victim` as a read path it does not make that path writable. The engine leaves such a grant out and warns; pass the real path to allow it. Links that distributions ship are followed wherever they lead: `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/etc/resolv.conf` and `/etc/nsswitch.conf`. The rule is the same in full isolation, where it decides what is mounted, and in reduced isolation, where it decides which Landlock rules exist (`checkGrants` in `engine_linux.go`, with the link follower that macOS uses in `links.go`).

The fd-based variant (`bindUseFd`) is the TOCTTOU defense worth studying:

```go
fd, err := syscall.Open(source, oPathFlag|syscall.O_CLOEXEC, 0)
fdPath := fmt.Sprintf("/proc/self/fd/%d", fd)
syscall.Mount(fdPath, target, "", syscall.MS_BIND|syscall.MS_REC, "")
var fdStat, targetStat syscall.Stat_t
syscall.Fstat(fd, &fdStat)
syscall.Lstat(target, &targetStat)
if fdStat.Ino != targetStat.Ino || fdStat.Dev != targetStat.Dev {
    syscall.Unmount(target, syscall.MNT_DETACH)
    return fmt.Errorf("path %s swapped between open and mount", source)
}
```

The source is pinned by `O_PATH` descriptor before the mount and compared afterward; a swap between open and mount is detected and the mount is lazily detached. `submountEnforce` closes the kernel's recursive-remount loophole: `/proc/self/mountinfo` is parsed (with the octal escape decoding) and every submount discovered under a read-only mount is individually remounted read-only.

**pivot_root.** `PivotRoot(newRoot, putOld)` swaps the filesystem view; the old root is flipped `MS_PRIVATE`, lazily unmounted and removed. A `pivot_root` failure fails closed by default. The escapable `chroot` fallback exists but only under the explicit `allowChrootFallback` opt-in, and the warning says so. `privateTmp` then mounts fresh tmpfs on `/tmp` and `/var/tmp`, and `protectHome: tmpfs` gives `$HOME` a blank 16 MiB tmpfs.

**/proc and /dev.** The proc mount is replaced with `hidepid=2,subset=pid`, so the workload sees only its own processes. `procHardening` covers `/proc/sys`, `/proc/sysrq-trigger`, `/proc/irq` and `/proc/bus` with read-only self-binds. The minimal `/dev` is assembled from host bind mounts, never `mknod`, so no device node can be forged: null, zero, full, random, urandom and tty as present on the host, plus stdio symlinks through `/proc/self/fd/0..2`, an `fd` symlink and a `shm` directory. The staging-then-`MS_MOVE` ordering exists because mounting tmpfs on `/dev` first hides the host nodes and every bind fails; the code documents the bug it avoided.

**Landlock.** Network rules require kernel ABI 4 (6.7+): `LANDLOCK_ACCESS_NET_BIND_TCP` is handled unless listening is allowed, `LANDLOCK_ACCESS_NET_CONNECT_TCP` whenever addresses, ports, URL rules or network denial are set, with connect ports defaulting to 80 and 443 and `LANDLOCK_RULE_NET_PORT` entries carrying each allowed port. Filesystem rules require ABI 3, and the handled set is bits 0..14 plus `IOCTL_DEV` on ABI 5, split by inode type so a rule against a directory does not silently drop for asking file-only rights (the kernel returns EINVAL for masks mixing inapplicable rights). `/dev/null` always gets read, write and truncate so `2>/dev/null` survives confinement. After `restrict_self`, the engine reads `/proc/self/attr/landlock/layers` and warns when fewer than 3 of the 16 stacked layers remain, because a host service may already have consumed layers. Landlock runs inside the mount namespace as defense in depth: it catches symlink escapes and any missed bind even if the mount tree were wrong.

**Allowed programs.** With `allowExec`, a second Landlock ruleset that covers only the execute right is stacked on the first. It grants that right to the command, the listed programs, the interpreters on their `#!` lines and the dynamic loader each of them names, since the kernel opens all of these for execution. Landlock keys its rules on the file, so a copy or a renamed program is refused, and a hard link to an allowed one is not. This needs Landlock ABI 1 (kernel 5.13); without it the engine warns, and a strict run fails.

**Seccomp.** The filter pins `seccomp_data.arch` to `AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64` and kills the process on any other architecture or on an x86_64 syscall carrying the x32 bit, closing the arch-confusion bypass. `clone3` is answered with `ENOSYS`, which forces libc to fall back to plain `clone()` where the flags are inspectable. Unless `allowUserns` is set, any clone with `CLONE_NEWUSER` or `CLONE_NEWNS` gets EPERM: nested namespaces are the entry point for a family of unprivileged kernel exploits. The default blocklist returns EPERM (runtimes degrade gracefully rather than dying) for a long list: `ptrace`, `kcmp`, `pidfd_getfd`, `unshare`, `mount`, `pivot_root`, `personality`, the setuid family, `capset`, the xattr family, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, `fanotify_init`, the inotify family, the io_uring family, `process_vm_readv` and `process_vm_writev`, the module-loading family, `quotactl`, swap control, `request_key`, the clock-setting family, `syslog`, `ioperm`, `iopl`, `acct`, `reboot`, `kexec_load` and `chroot`. `blockFork` adds fork, vfork and clone (via flag inspection: clone without `CLONE_THREAD` is a fork). `blockJIT` denies `mprotect` and `pkey_mprotect` with `PROT_EXEC`, `mmap` with write plus exec, and `memfd_create`: the W^X triple that breaks V8, the JVM and LuaJIT. Raw AF_UNIX and AF_NETLINK raw sockets get EACCES. Audited runs turn fork violations into `SECCOMP_RET_TRAP` with the syscall number encoded in the signal, so `process-fork` audit entries exist.

Stacked filters load last-in-first-out after the base filter: each `seccompFilters` entry is a raw BPF file, a base64 program, or a Kafel-style policy string (`ALLOW openat, read; DEFAULT KILL`) compiled by a small in-Go compiler rather than the real kafel library, with syscall names resolved through a per-architecture table.

## The PID 1 reaper

With `useReaper`, the inner process seals the report channel and the audit pipe (closes both and refuses to emit afterward), then `clone`s. The child closes every descriptor from 3 to 4096 except the LD_AUDIT pipe, changes directory, optionally sets `PR_SET_PDEATHSIG` to SIGKILL and calls `setsid`, then `execveat`s the target with raw syscalls only, as the coding rules require post-fork. The parent becomes PID 1 in the workload's PID namespace and loops `wait4(-1)`, reaping every orphan, propagating the target's exit code exactly (128+signal for signal deaths). The sealing order is the security point: the reaper lives in the workload's namespace, and a workload that could reach PID 1's descriptors through `/proc/1/fd` or `pidfd_getfd` could forge audit records; it inherits neither, and `pidfd_getfd` is on the blocklist. The engine also dropped its own dumpable flag at startup, so `/proc/<engine>/fd` is root-only.

## The egress watch and covert-channel sampler

Two Linux-only watchers observe without controlling. The seccomp user-notification watch (kernel 5.5+) intercepts `socket(AF_INET/AF_INET6, SOCK_DGRAM)`, `connect` and `sendto` notifications through a `SECCOMP_FILTER_FLAG_NEW_LISTENER` filter whose listener fd travels to the engine over a socket pair, chosen because Docker's default profile denies `pidfd_getfd`. Every notification is answered `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: the watch never denies anything. For each event it reads the destination `sockaddr` out of target memory with `process_vm_readv`, re-validates the notification id afterward so PID reuse cannot attribute another process's bytes, classifies the socket as UDP or TCP by duplicating it with `pidfd_getfd` (or the `/proc/net` inode tables when denied), and emits `proxy-bypass-attempt` entries at run end for each destination. UDP matters specifically: Landlock cannot confine UDP and confines TCP by port only, so direct UDP outside the proxy is exactly the gap this watcher documents.

The cgroup sampler reads `cpu.stat` and `io.stat` on 50 ms ticks and feeds the on-off keying detector described in [the security model](security-model.md): a timing channel modulating CPU or I/O to signal out of an otherwise confined process shows up as `timing-channel-suspect` audit entries with transition counts and duty cycles.

## Musl and library tracing

`LD_AUDIT` covers glibc workloads for library-load tracing. Musl lacks `LD_AUDIT`, so the engine falls back to polling `/proc/<pid>/maps` every 50 ms and emitting `lib-load` entries from what maps appear. On every platform the entries are rebuilt from their target field before relay, so a helper library inside the workload cannot write arbitrary audit content into the trail.
