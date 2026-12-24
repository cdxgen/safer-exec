# Capability matrix by platform

Every safer-exec feature has a different enforcement mechanism per platform, and a few features are honest no-ops where the OS cannot express them. This page is the compatibility reference: what each capability uses on each operating system, and what privileges it needs. Run `safer-exec diagnostics` on a host to see which of these are actually available there; it probes `sandbox-exec`, RLIMIT ranges, cgroup controllers, namespace support and the tracing engines, and prints one check per feature.

## Enforcement mechanisms at a glance

```mermaid
flowchart TB
    subgraph macOS["macOS (Seatbelt + RLIMIT)"]
        A1["Generated .sb profile"] --> A2["(deny default) + per-path rules"]
        A3["RLIMIT_AS / CPU / NPROC"]
    end
    subgraph Linux["Linux (namespaces + LSM + eBPF)"]
        L1["user, mount, PID, UTS, net namespaces"] --> L2["tmpfs root + fd bind mounts"]
        L3["Landlock net + fs"] --> L4["seccomp-bpf + stackable filters"]
        L5["cgroup v2 or v1 quotas"] --> L6["PID 1 reaper"]
    end
    subgraph Windows["Windows (MXC + job objects)"]
        W1["BaseContainer deny-by-default grants"] --> W2["per-container WFP egress"]
        W3["outer job object limits"] --> W4["ETW image-load tracing"]
    end
    subgraph OpenBSD["OpenBSD"]
        O1["unveil path rules"] --> O2["pledge promise set"]
    end
```

## Filesystem

| Capability | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Read restriction | Seatbelt per-path subpath rules | Mount namespace: only mounted paths exist | BaseContainer grants; ungranted paths invisible |
| Write restriction | Seatbelt per-path write rules | tmpfs root, bind mounts, submount read-only remounts | BaseContainer grants, explicit deny grants |
| Persistence-write denial | LaunchAgents, plugin loaders, /usr/local/bin denied | Deny by construction (allowlist only) | Startup folders, PowerShell profiles, per-user PATH, shell, git, npm, SSH config denied |
| Private tmp / tmpfs home | Seatbelt per-path rules | Fresh tmpfs mounts | Deny-grant composition |
| Hidden-file policy | Seatbelt rules | Path filtering | Grant filtering |
| System privileges | none | unprivileged user namespaces | none |

On Linux the "deny list" is an illusion: the sandbox builds a new mount tree containing only what the policy allows, so denial needs no check at the time of access. On Windows the container starts from nothing and grants are added; a location that does not exist yet cannot be denied by grant and is reported as such. On macOS the profile lists every permitted subpath explicitly.

## Network

| Capability | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Disable all network | Seatbelt outbound denies | `CLONE_NEWNET` namespace | WFP block inbound and outbound |
| Host allowlist | resolved to Seatbelt rules, port-level only | DNS resolved to IPs, Landlock rules | Resolved to CIDRs, pinned by WFP; same-address sites stay reachable |
| Hostname enforcement | only via the local CONNECT proxy | Landlock on resolved IPs, or proxy at CONNECT time | WFP on resolved addresses, or proxy at CONNECT time |
| Port restriction | Seatbelt | Landlock TCP connect and bind | WFP TCP port filters |
| URL rules (path, method) | not expressible | eBPF HTTP tracing, needs `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN` | not expressible |
| Listen control | Seatbelt bind rules | Landlock bind rules | inbound cannot be scoped by port; allowing listeners admits private-network inbound (error under strict mode) |
| Proxy-only egress | Seatbelt confines all egress to the proxy port | Landlock confines connects to the proxy port when no explicit ports are set | WFP confines all container egress to the proxy endpoint |

The macOS line is the one analysts most often get wrong: Seatbelt has no destination-host condition for outbound connections, so `allowHosts` on macOS is advisory at the port level. The engine prints a warning on every run where this matters, and `proxyEgress` is the hostname-accurate answer on every platform.

## Resources and lifecycle

| Capability | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Memory limit | `RLIMIT_AS`, refused by Apple silicon (warning, error under strict mode) | cgroup `memory.max`, command killed (exit 137) on breach | Job committed-memory limit, workload killed with exit 137 on breach |
| CPU limit | `RLIMIT_CPU` per process, from cores and timeout | cgroup `cpu.max` | Job CPU rate hard cap |
| Process count | `RLIMIT_NPROC` | cgroup `pids.max` | Job active-process limit |
| I/O rate limits | no | cgroup `io.max` on the real backing devices | no |
| Fork blocking | Seatbelt process rules | seccomp | job limit; not enforced for `.bat`/`.cmd`, whose two interpreter slots any child can use |
| Exec allow/block | Seatbelt | Landlock for `allowExec`, `noexec` mounts for `blockExec` names (full isolation only), seccomp for `blockExec: ["*"]` | enforced when the binary is unreachable inside the container or via fork block; otherwise reported as not enforced |
| Die with parent | no | `PR_SET_PDEATHSIG` | job teardown on close |
| Orphan reaping | no | PID 1 reaper in the PID namespace | job object |

## Observation

| Capability | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Violation audit | Seatbelt trace from unified logs | seccomp `SIGSYS` traps; Landlock denials via strace | MXC denial reports (grant conflicts, not ungranted-path touches) |
| Filesystem diff | shadow-directory snapshot | Overlayfs mount inside the sandbox | snapshot of write paths before and after |
| Library load tracing | `DYLD_INSERT_LIBRARIES` helper | `LD_AUDIT` helper inside the workload | ETW image-load events, session outside the container, needs an elevated process |
| Exec tracing | Seatbelt trace | seccomp trap on `execve` | job new-process notifications |
| Dry run | deny-all profile plus `log show` collection | deny-all plus strace of the denied run | deny-all run through MXC denial capture |
| Learning | Seatbelt trace log parsing into a policy | strace parsing, with ptrace prerequisites | contained run: hostnames via the recording proxy, files via denial capture |
| HTTP URL tracing | no | eBPF TLS uprobes | no |
| Crypto tracing | TLS handshakes observed at the proxy | handshakes read from system calls with eBPF, plus proxy observation | proxy observation, plus crypto DLL identity from ETW |

## Exec and hardening extras

| Capability | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Block living-off-the-land interpreters | yes: tclsh, wish, perl, system python, ruby and sampling tools denied; Tcl/Tk/Ffidl reads starved | not applicable (deny is by allowlist already) | not applicable |
| Block W^X / JIT syscalls | not expressible in Seatbelt | seccomp denies `mprotect PROT_EXEC`, W+X mmap, `memfd_create`; breaks V8, JVM, LuaJIT | opt-in `windowsBlockWin32k` removes the Win32k GUI syscall surface instead |
| Allow writable dylib load relaxation | yes, macOS only | n/a | n/a |
| securityd opt-in | yes, macOS only; grants keychain reach, so off by default | n/a | n/a |
| GPU device allow, TPM block, anti-VM spoofing | no | bind-mount decisions on device nodes | no |
| Kafel and custom seccomp stacking | no | yes | no |
| FIPS mode detection | yes | yes | yes |

## OpenBSD

The OpenBSD engine confines a command and observes nothing. An option it cannot enforce gives a warning and fails a strict run; [Sandboxing on OpenBSD](platform-openbsd.md) lists them.

| Capability | OpenBSD |
| --- | --- |
| Read and write restriction | `unveil(2)`; `/tmp` is writable unless `noDefaultTmp` is set |
| Disable all network | no `inet` or `dns` pledge promise |
| Host and port allowlists, listen control, proxy egress | no |
| Memory limit | `RLIMIT_DATA` for each process |
| Process count | `RLIMIT_NPROC`, over all processes of the user; not applied to root |
| CPU and I/O limits | no |
| Fork blocking | no `proc` pledge promise for the command |
| Exec allow/block | `blockExec: ["*"]` only |
| Timeout | the engine kills the command and exits with 124 |
| End with the caller (`dieWithParent`) | the engine watches its parent and stops on SIGTERM, SIGINT, SIGHUP and SIGQUIT |
| Audit, diff, tracing, learning, dry run | no; a dry run fails without running the command |
