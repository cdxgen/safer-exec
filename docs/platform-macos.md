# Sandboxing on macOS

The macOS engine enforces confinement with Seatbelt, Apple's sandbox policy compiler exposed through `sandbox-exec`, plus `setrlimit` quotas. Everything is policy text: the engine translates the JSON ExecConfig into a Seatbelt profile at run time, writes it to a temp file, and launches the target under `sandbox-exec -f <profile>`. Nothing installs kernel extensions, needs root, or modifies the host.

## Profile structure

Every generated profile starts from deny default and imports Apple's base system rules, then layers the run's grants and hardening denies on top. This is a real profile captured from `safer-exec --json --validate-profile --disable-network -- cat sample.txt` on macOS 27.2:

```lisp
(version 1)
(deny default)
(import "system.sb")
(allow signal)
(allow mach-lookup (global-name "com.apple.trustd"))
(allow mach-lookup (global-name "com.apple.trustd.agent"))
(allow mach-lookup (global-name "com.apple.SystemConfiguration.configd"))
(allow process-fork)
(allow process-exec)
(deny process-exec (literal "/Users/me/work/cdxgen/safer-exec/go/bin/safer-exec-rt"))
(deny process-exec (literal "/bin/safer-exec")) ...
(allow file-read* (subpath "/System"))
(allow file-read* (subpath "/usr/lib"))
(allow file-read* (subpath "/bin")) ...
(allow file-read* (subpath "/private/tmp/demo"))
(allow file-write* (subpath "/tmp"))
(allow user-preference-read)
(allow file-read-metadata)
(deny file-read* (regex #"/\.[^/]+"))
(deny file-write* (regex #"/\.[^/]+"))
(deny file-read* file-write* (subpath "/Users/me/Library/Keychains")) ...
(deny network-outbound)
```

Several properties of this text are worth reading closely.

**Deny default is the base.** An operation with no matching allow rule fails. The profile never contains a blanket file or network allow; every readable path appears as its own subpath rule, which is what makes `readPaths` per-path rather than advisory.

**Other processes are out of reach.** The command can signal and inspect the processes of its own sandbox only. The profile allows `signal` and `process-info*` for `(target same-sandbox)` and denies the sysctls `kern.procargs*`, which would show the environment of every process of the same user. A tool that looks at or stops a process started outside the run, such as a debugger that attaches to one, does not work in the sandbox.

**Temporary directories.** By default the profile grants reading and writing `/private/tmp` and `/tmp`, and names the engine's `$TMPDIR` in the same way (below `/var`, which is a link, that rule does not match the real files, so writing to the usual `$TMPDIR` needs a write path). `noDefaultTmp` leaves these rules out, also when a link leads into `/tmp`, and denies reading `/private/var/folders` and `/private/var/tmp` outside your grants. The engine then creates a directory with `os.MkdirTemp`, grants it, sets `TMPDIR` to it and removes it after the run, unless the command's `TMPDIR` already lies in a write path. The directory is no part of the filesystem diff or of a learned policy.

**Links are followed in grants.** Seatbelt compares a rule with the real path of a file and does not resolve links in the rule. The engine therefore adds the real path of every path you grant and of every executable in `blockExec` and `allowExec`, so a grant through a link works and a blocked program cannot be started through one. There are two exceptions, because an earlier run may have planted a link to widen the grants of the next one. A grant that is a link itself, or that leads through a link inside a writable path, is followed only into another granted path, and a writable grant only into a writable one. An executable in `allowExec` is followed through a link inside a writable path only to a program that is writable too, and the same holds for the interpreter that a script in a writable path names. The engine warns about each link that it does not follow; pass the real path to allow it. The default temporary directory is not resolved: `$TMPDIR` lies below `/var`, a link to `/private/var`, and is writable only when it is granted.

**The engine denies itself.** The resolved binary path, plus any `safer-exec-rt` found on PATH, is denied for exec, so a sandboxed process cannot start a second engine with a different configuration. Linux does the same in full isolation, except for a copy in a writable path, which has to stay replaceable for package managers. A nested engine there stays inside the sandbox of the first one.

**Metadata travels with subpaths.** For each granted directory the profile adds `file-read-metadata` rules for the parent chain (`/`, `/private`, `/private/tmp`), because path resolution fails without the ability to stat the ancestors. Hidden files are denied by regex (`/\.[^/]+`) unless `allowHidden` is set, so a broad `/tmp` grant still hides dotfiles. Rules after it open the paths of `hiddenReadPaths` and what lies below the folders of `allowHiddenBelow` again, and rules after those close `readOnlyPaths` and `deniedPaths`; the last rule that matches decides ([contract](../contract/README.md)).

**Sensitive locations are denied explicitly.** Even inside an allowed subpath, Keychains, the TCC database, browser profiles, cookies, `master.passwd`, sudo state and the directory service database get explicit read and write denies. The persistence-write option denies LaunchAgents, plugin loaders and `/usr/local/bin` the same way.

**One named semaphore is allowed.** Programs built with GraalVM native-image open the semaphore `/cSunMiscSignal-<pid>` at startup and end with `CSunMiscSignal.open() failed` without it. The profile allows `ipc-posix-sem` for names of that form only; [the threat model](../THREAT-MODEL.md) says what that gives a sandboxed program. Any other named semaphore is refused.

**Trustd is allowed, securityd is not.** The baseline permits `mach-lookup` to `com.apple.trustd`, the certificate trust endpoint that TLS validation needs, but not `com.apple.SecurityServer`, the keychain endpoint. The opt-in `allowSecurityServices` adds securityd and the directory service lookups; the nuget policy is the only built-in that sets it, because .NET's TLS stack talks to securityd.

**Network is rule-expressed.** `deny network-outbound` appears with `disableNetwork`. Port grants become `(allow network-outbound (remote ip "*:PORT"))` rules. Seatbelt cannot name a remote host, so with `allowHosts` or `allowIPs` alone every host is reachable on the allowed ports, in a strict run too, and the engine warns about it. Under `proxyEgress` the profile confines all egress to the proxy's loopback port alone.

## Resource limits

Three `setrlimit` calls apply the quotas, and the command inherits them. A limit that the kernel does not accept is reported in `result.messages`, and under `--strict` the run is refused.

- `maxMemory` uses `RLIMIT_AS`. The kernel refuses a value below the address space that a process already has, which is hundreds of gigabytes on Apple silicon, so memory is not capped there. macOS has no other limit that would do it.
- `maxCPUCores` uses `RLIMIT_CPU`, which limits the CPU time of each process and not its share of the CPU. The engine sets it to the cores multiplied by the timeout, so it never stops a process that stays within its share. It needs a timeout.
- `maxProcesses` uses `RLIMIT_NPROC`. The kernel compares it with all processes of the user, so the engine sets it to the number that exist when the run starts, plus `maxProcesses`, plus 10 for its own helpers. Processes that the user starts elsewhere during the run count as well, which makes a small limit approximate. It does not apply to root.

Seatbelt cannot filter system calls, so the Linux-only `blockJIT` option has no macOS counterpart, and process control beyond exec rules is not available.

## Timeouts and signals

When `timeoutMs` passes, the engine kills the command and everything it started, and exits with 124. It finds the processes by their parent PID, and stops all of them before it kills any, so that none is lost by being reparented and none forks unseen. A process whose parent had already exited belongs to PID 1. The engine finds it by its process group when the engine leads that group, as it does under the Node wrapper and when it is run as a command of its own in a shell. A process that left the group with `setsid` and lost its parent is not found. Nor is one found in the group of an engine that a script started without job control.

On SIGTERM, SIGINT or SIGHUP the engine exits with 128 plus the signal number, after removing its temporary files. With `dieWithParent`, which the wrapper sets unless you turn it off, it first kills the command in the same way, and it does all of this too when its parent dies, which it checks four times a second. Without it the command is left running, as on Linux, although a terminal sends Ctrl-C to the command too. A signal that was ignored when the engine started, as SIGHUP is under `nohup`, stays ignored. An engine killed with SIGKILL can do none of this: the Node wrapper kills the whole process group, which takes the command with it, but a `kill -9` of the engine alone leaves the command and the profile file behind.

A filesystem diff is written for a command that succeeded and for one that a signal or the timeout stopped, but not for one that failed by itself. Learning mode and dry-run follow the same timeout and signal rules.

## Settings that macOS cannot apply

The I/O limits, `blockJIT`, `seccompFilters`, `protectSystem`, `protectHome`, `privateTmp`, `procHardening`, `submountEnforce`, `tmpOverlayPaths`, `lockFiles` and `bindFds` are ignored with a warning. `--strict` refuses a run that asks for one of them, or for `allowUrls`. A strict run is also refused when an `allowListen` entry names an address other than a loopback or wildcard one, because Seatbelt can limit listening only to `localhost` or to a port, when a `blockExec` name is one command of a multi-call program, and when the egress proxy cannot start. `useReaper`, `spoofAntiVM`, `mapToTargetUid`, `allowUserns`, `allowChrootFallback` and `jsonStatusFd` restrict nothing and only warn. `setUpDev` and `newSession`, which the wrapper sets for every run, are ignored silently. With `disableNetwork` the egress proxy is not started.

## Violation auditing and dry-run

With `--audit` the engine collects Seatbelt denial reports from the unified log: it queries `log show` from the run's start time with a predicate on sandbox messages and parses lines of the form `Sandbox: <name>(<pid>) deny(<n>) <op> <detail>`. Only deny verbs count, and noisy operation classes (mach-lookup, sysctl-read, user-preference-read, ipc, iokit, system-socket) are dropped. Because `sandbox-exec` execs in place, the launcher PID is the target's PID and attribution uses `pid >= rootPID`, so child attempts are captured too.

With `reportDenials` every deny rule carries `(with message "safer-exec-denial-<random>")`, and the engine reads the reports by that message with `log show --style ndjson` and `processID == 0`, as described in [observability](observability.md#refused-operations).

`--dry-run` builds a deny-all variant of the profile and collects the same reports, producing the attempted-operations list documented in [observability](observability.md). `--validate-profile` writes the profile to disk and has `sandbox-exec` compile it for `/usr/bin/true`, returning `{valid, profile, errors}`: the profile text in the result is the exact text that would run.

## Learning mode

Learning runs the target under a permissive profile whose interesting rules are `(trace file-read*)`, `(trace file-write*)`, `(trace network-outbound)` and `(trace process-exec)`. The trace parser extracts paths, `IP:PORT` targets from `network-outbound to "..."` lines, and bind targets into listen permissions, then synthesizes the policy. macOS 15 writes no trace for these rules, so the learned policy names no files. With `--proxy-egress` the recording proxy supplies the hosts and ports. The hardening flags of the learning run (dieWithParent, setUpDev and peers) are preserved into the learned policy so a learn-then-enforce transition does not silently drop them.

## What macOS cannot express

Seatbelt is a policy compiler, not a syscall filter. It has no destination-host condition for outbound traffic (hence the proxy for hostname enforcement), no W^X filtering (hence no `blockJIT`), and no mount-namespace-style filesystem replacement (denial depends on the profile, so a path both allowed by one rule and denied by a more specific rule resolves by Seatbelt's own precedence, which the generator avoids producing). Interpreters and sampling tools that can execute in-memory payload are handled at the exec-policy layer: `blockInterpreters` denies tclsh, wish, perl, the system python, ruby and the sampling tools outright and starves their Tcl/Tk/Ffidl library reads, with `allowWritableDylibLoad` as the documented relaxation for loading dylibs from writable directories.
