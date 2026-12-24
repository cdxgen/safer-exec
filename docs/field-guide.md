# Field guide for analysts

This page teaches working technique: how to take an unknown command, run it under safer-exec, and read the evidence. It assumes you have read the [architecture](architecture.md) and the platform pages, and it collects the tricks that only show up when you actually work with the tool.

## Choosing the mode

Four run modes exist and they answer different questions. Dry-run answers "what does it want" (denying everything, zero side effects). Learning answers "what did it use" (permitting everything, recording). Enforce with audit and diff answers "what happens under my policy" (denying what you did not allow). Default runs answer "does my pipeline work" and are the mode you should distrust. The investigation order is dry-run, learn, prune, enforce-with-observation; skipping to enforce wastes time diagnosing denials you could have enumerated first.

On Linux the dry-run mode needs `strace` installed or its report comes back empty with a warning; Landlock denials are silent EACCES and the tracer is the only thing that sees them. On macOS the dry-run report comes from the unified log, and the collection has a 1.2 s retry because the log flushes late; if a report looks truncated, wait and re-run rather than concluding the command did nothing.

## Reading a Seatbelt profile

Get the exact text with `--json --validate-profile`, which returns `{valid, profile, errors}` where `profile` is the literal text the engine would run. Read it in this order, because Seatbelt is last-match-wins and meaning depends on order:

1. The head: `(deny default)` and the `system.sb` import. Everything after this is grant or denial on top of deny.
2. The exec rules near the end: interpreter denies, self-denies, `blockExec` literals. These come after the allows on purpose.
3. The regex denies: hidden files (`/\.[^/]+`), writable-directory dylibs, each anchored per tree because `(subpath X)` and `(regex Y)` do not conjoin on current macOS; a deny that needs both is written as one anchored regex.
4. The sensitive denies: Keychains, TCC, browser profiles, `master.passwd`. These hold even inside allowed subpaths.
5. The network rules: a `(deny network-outbound)` means isolation; `(allow network-outbound (remote tcp-socket ...))` lines enumerate endpoints; a single `(allow network-outbound (remote ip "localhost:<port>"))` means proxy-only egress.

Three practical warnings. A symlinked command path enforces against its real path, and the engine tells you so; pass real paths. Host rules do not exist on macOS: if you see port allows without the proxy, any host on those ports is reachable. And `validate-profile` validation failing on a host usually means the validation invocation itself could not read the temp profile; the profile text in the result is still the authoritative artifact.

## Reading the audit trail

Entries are typed records, and the type tells you which mechanism observed the event, which is exactly what you need when judging confidence. `proxy-connect` means the proxy saw and allowed a CONNECT. `proxy-violation` means the proxy refused one; the run was not necessarily malicious, a hardcoded analytics endpoint does this too. `proxy-sni-mismatch` means the TLS ClientHello named a different host than the CONNECT line, which is domain fronting and deserves scrutiny regardless of the run's job. `process-fork` under Linux auditing means a seccomp trap fired: the attempt was blocked and recorded. `lib-load` entries name libraries the workload loaded at run time; on Linux they come from an `LD_AUDIT` helper inside the workload, on Windows from ETW, on macOS from the audit helper.

Two habits when reading trails. First, correlate types with their mechanism's blind spots: Windows denials report grant conflicts, not touches of ungranted paths, so the absence of a Windows `file-read` entry is weak evidence that nothing was read; the Linux and macOS trails say more. Second, treat stderr as untrusted entirely: a `safer-exec:`-prefixed line on stderr was printed by the workload, and a workload that wants to fake engine output will try exactly that. Engine truth lives in `result.messages` and the report channel.

## Forensics with the diff

The fsdiff is evidence of change, sorted and deduplicated, with mode and size (and hashes under the 64 MiB cap). Three uses recur. Supply-chain triage: diff an install command and grep the added list for paths outside the project and its caches; a package that writes `~/.profile`, a `LaunchAgents` plist or `/usr/local/bin` is answering the question directly. Long-run change tracking: run the same build weekly and diff the diffs; newly added write targets are drift. Root-swap detection: the differ re-verifies every root against its pinned inode before and after the walk, so a `modified` entry that shows a mode flip on a directory you never granted is worth reading as an attempted redirect.

Watch the honest gap: files over 64 MiB compare by size, mode and mtime, so a large file rewritten to the same size shows no diff unless mtime moved. For high-value paths, keep the runs short enough that this does not matter.

## What an evasive target tries, and where it lands

An analyst auditing safer-exec should know the standard moves and where each one shows up:

- **PATH planting**: run a different `unshare`, `curl` or `npm` than intended. The engine resolves Linux helpers only from absolute system directories with permission checks; the wrapper resolves its own binary without touching the current directory on Windows; `LookPath` inside the MXC translation likewise searches only absolute PATH entries.
- **Loader injection**: `DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`-family, `NODE_OPTIONS`, CLR profilers. The environment is built, not inherited, and the deny list covers both Unix loader variables and the Windows profiler family, matched case-insensitively, with `allowEnvs` as the explicit, audited opt-in.
- **Second sandbox**: exec `safer-exec-rt` again with a wide-open config. The engine adds itself to the block list.
- **Namespace rebirth**: `unshare(CLONE_NEWUSER)` from inside to reset privileges. Seccomp answers EPERM for `CLONE_NEWUSER` and `CLONE_NEWNS` clones unless `allowUserns` is set; `clone3` gets ENOSYS so libc falls back to inspectable `clone`.
- **Arch confusion and x32**: issue syscalls with a forged `seccomp_data.arch` or the x32 bit. The filter pins the arch and kills the process on mismatch.
- **Descriptor theft**: reach the report channel through `/proc/1/fd` or `pidfd_getfd`. The channel is sealed before the reaper forks, `pidfd_getfd` is on the blocklist, and the engine is non-dumpable.
- **Hostname games**: CONNECT to an allowed host, name another in SNI; or dial a metadata IP through a wildcard host entry. The first is `proxy-sni-mismatch`; the second is closed by construction (IP literals never match wildcards, and metadata ranges are excluded from every range match).
- **UDP around the proxy**: send datagrams directly, since Landlock cannot confine UDP. On Linux the user-notification watch records `proxy-bypass-attempt` for every UDP destination; the entry documents the bypass rather than preventing it, which is the honest state of UDP confinement.
- **Timing exfiltration**: modulate CPU or I/O to signal a secret bit. The cgroup and job-object samplers classify the on-off pattern and emit `timing-channel-suspect`; audit-only, so judgment stays with you.
- **Batch file trickery** (Windows): `%VAR%` expansion injection in `.bat` arguments. The translator neutralizes `%` with the zero-length-substring trick from the Rust CVE-2024-24576 fix and launches batches through a controlled `cmd.exe /d /e:ON /v:OFF` line.

## Interpreting exit codes and degradations

Exit code 2 from the hook engine is a permission deny, not a crash. Exit 124 is the runner timeout. Exit 137 on Windows means the job memory limit killed the tree, on Linux it usually means the kernel killed the command at its cgroup memory limit, which a warning in `result.messages` confirms. Any other code above 128 is usually 128 plus the number of the signal that ended the command (132 SIGILL, 153 SIGXFSZ); a command can also exit with such a code itself. Under `--strict`, every degraded mechanism (no Landlock ABI, no user namespaces, a cgroup limit that cannot be written, unenforceable Windows restrictions, chroot fallback) aborts the run instead of warning. Read `result.messages` on every run you did not write yourself: a graceful degradation you did not notice is the most common misreading of a "successful" run, and the memory-limit warning about `RLIMIT_AS` on hosts that refuse it is the canonical example.

## Reproducing a finding

When a trail shows something worth reporting, reproduce it minimally: same mode flags, a fixed working directory, `--json` for a machine-readable result, and `--validate-profile` to capture the profile alongside. Keep the audit output file (`--audit-output-file`) separate from the hook trail; the former is per-run evidence, the latter is a long-lived per-machine stream. For cross-machine claims, capture `diagnostics` output too, because a mechanism that degrades on one kernel may enforce cleanly on another, and the comparison is only honest when both sides' capability sets are on the record.
