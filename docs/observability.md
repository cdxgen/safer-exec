# Observability: audit, diff, dry-run and learning

Confinement answers "what could it do". These four modes answer "what did it actually do", and one of them, learning, turns the answer into a policy. All four produce data in shared formats across platforms, so a consumer written once handles runs from any OS.

## The audit trail

`--audit` records every policy-relevant event the engine observes. Entries arrive on the report channel as one JSON object per line and are validated before recording (an entry needs a type plus at least one identifying field such as `target`, `host`, `name` or `algorithm`), so a sandboxed process cannot forge entries by writing to streams it controls. Entry types include:

- `file-read`, `file-write`, `file-access` with `target` paths, from violation reports.
- `network-outbound`, `network-bind`, `proxy-connect`, `proxy-violation` with `target` host:port.
- `process-exec`, `process-fork` from exec tracing.
- `lib-load` with `target` naming a library the workload loaded at run time.
- `crypto-cipher`, `crypto-library`, `crypto-operation` from the crypto collectors.
- `cipher-violation`, `fips-violation`, `url-violation` from policy checks.
- `tls-fetch` for post-run chain fetches, and `timing-channel-suspect`, `proxy-bypass-attempt` from the covert-channel watchers.

The enforcement mechanisms differ per platform (Seatbelt reports from the unified log on macOS, seccomp `SIGSYS` traps on Linux, MXC denial capture on Windows), but the entry shapes are shared. With `--audit-output-file`, entries are appended live as they arrive through the CLI's `audit` event, so a long run can be watched in real time.

## Filesystem diffing

`--diff` snapshots the write-relevant filesystem before the run and compares after. The differ takes a set of pinned roots: each root is resolved through symlinks once at creation, and every comparison re-verifies that the given path still resolves to the pinned target before and after the walk. A workload that swaps a root (or an ancestor of a nested root) for a symlink mid-run cannot redirect the second walk; the redirected root is recorded as a single entry and its earlier contents count as deleted, which is the honest reading of "the tree changed".

Each entry records path, mode, size and, for regular files, a SHA-256 of the contents with a 64 MiB hashing cap. Files over the cap or unreadable are compared by size, mode and mtime. Symlinks are recorded, never followed, so a diff cannot be walked into a loop or outside the roots. Directory comparison deliberately ignores mtime and size, because those track entry churn on APFS, tmpfs and ext4 alike and would flag every parent directory of an added file. The result is `fsDiff: {added: [], modified: [], deleted: []}`, each list sorted by path, with mode as a decimal integer (420 is 0644):

```json
"fsDiff": {"added": [{"path": "/tmp/demo/created.txt", "mode": 420, "size": 12}]}
```

The mechanism is platform native: a shadow-directory snapshot on macOS, an Overlayfs mount inside the Linux sandbox, a before-and-after snapshot of the write paths on Windows.

## Refused operations

`reportDenials` answers one question, whether the sandbox refused something, with a result that also says when it cannot. The audit trail on macOS takes the log entries of every process with a PID at or above the command's, which includes other programs on a busy machine. The denial report does not: each deny rule of the profile carries a message that is new for the run, the kernel adds it to its report, and only reports from the kernel that carry it are read. The message also ties duplicate reports, which the kernel sums up as "N duplicate reports", to their count. Before reading, the engine has a process of its own refused and waits for that report, so that an unreadable or late log gives coverage `none` and not an empty list. The README lists the [coverage and cost per platform](../README.md#refused-operations).

## Dry run

`--dry-run` runs the command with everything denied and reports what it attempted, so you can measure the gap between "what the command wants" and "what your policy allows" before enforcing anything. The report is `{exitCode, events[], summary}` with the exit code forced to 0 and events deduplicated on type, path, target and port. On Windows, a program that starts looks like a refused write to a system DLL; the engine removes that entry when nothing else was refused, and otherwise keeps it with a `detail` that says it may come from the start of the program. The summary counts file reads, writes, metadata operations, outbound connections, binds, exec and fork attempts.

On macOS the engine builds a deny-default Seatbelt profile and collects the kernel's unified sandbox reports through `log show` with a predicate on sandbox messages, retrying once if the log has not flushed. Only deny verbs count, and noisy operation classes such as mach-lookups and sysctl reads are dropped. On Linux the denied run executes under `strace` tracing file, network and process calls, because Landlock denials are silent EACCES with no kernel report; the tracer is the only observation channel, and without it the report comes back empty with a warning. On Windows the deny-all run reports through MXC's denial capture, with baseline noise (console UI denials, registry console reads, write-intent opens of the Windows directory) filtered out.

A real run on macOS of a script that reads a file, fetches a URL and writes output shows the mode working: every operation fails with EPERM inside the sandbox and the report lists the attempts. The stderr of the run is the target's own error output, which is itself useful: it shows exactly how the program reacts to denial.

## Learning mode

`--learn` inverts the relationship: the command runs with permissive access and the engine records what it used, producing a policy that covers exactly those accesses. On Linux the command runs under `strace -f` tracing `openat`, `connect`, `bind`, `exec`-adjacent and stat calls; paths get write intent from `O_WRONLY`, `O_RDWR`, `O_CREAT` and `O_TRUNC` flags, `connect` targets yield IPs and ports, `bind` targets become listen permissions. On macOS the engine runs the target under a permissive profile containing `(trace file-read*)`, `(trace file-write*)`, `(trace network-outbound)` and `(trace process-exec)`; macOS 15 writes no trace for these rules, so files are not learned there. On Windows, learning runs inside the container in deny-and-record mode, deliberately not MXC's permissive mode, because on BaseContainer hosts the permissive mode lifts enforcement while recording no filesystem accesses; hostnames come from the recording proxy and files from denial capture.

With `--proxy-egress`, learning on Linux and macOS uses the same recording proxy. The command gets the proxy variables, and the proxy forwards to any public host, refuses host-local addresses (loopback, link-local and cloud metadata, multicast) and names the hosts in the learned policy. Connections that ignore the proxy variables still work in a learning run. On Linux they are learned from `strace` as addresses and ports. Neither the connections to the proxy nor its variables are learned. On Linux the ports are left out of the policy when it lists none and every host was reached on 80 or 443, the ports allowed by default: a Linux run lets the command connect to its allowed ports directly, so the hostnames only bind it when none are listed.

Synthesis is intentionally conservative about detail: read and write paths are truncated to four path segments and deduplicated, so a learned policy grants directories rather than individual files. Derived controls come from substrings: a read of `libcrypto` or an ssl path sets `allowCrypto`, `fips_enabled` sets FIPS detection, `nvidia` or `/dev/dri` sets `allowGPU`, `/dev/tpm` sets `blockTPM`, `dmi/id` or `hypervisor` sets anti-VM spoofing. With `--policy-file` present the learned result merges into the file on disk and is rewritten atomically, which is what makes the iterate workflow (learn, prune, learn again) practical.

Treat learned output as a starting point, never as a final policy. Learning covers what one run used, not what it could have used; a command whose behavior depends on input, time of day or network state learns only one path through itself. The [policies page](policies.md) describes the prune-and-iterate workflow.

## Reading the modes together

The four modes compose with the sandbox rather than replacing it. A typical investigation sequence for an untrusted build step:

1. `--dry-run` to see what it attempts with nothing granted.
2. `--learn --policy-file=policy.json` to capture the full surface while it succeeds.
3. Prune the learned policy, then run with `--policy-file=policy.json --audit --diff` to enforce, observe violations and record filesystem changes.
4. Compare the dry-run report against the enforced run's audit trail: any attempt that appears in the dry run but produces no audit entry under enforcement is either satisfied by the policy or silently swallowed by a mechanism gap, and the difference between those two cases is the analyst's judgment call.
