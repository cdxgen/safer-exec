# safer-exec documentation

safer-exec confines arbitrary commands with the operating system's own sandboxing primitives and, at the same time, records what they tried to do. One command line wraps any program: a package manager installing dependencies, a build step from an untrusted repository, a model-generated shell one-liner from an agentic coding harness. The wrapper resolves a policy, serializes it as JSON, and hands it to a statically compiled Go engine that enforces the confinement with the mechanisms native to the platform: Seatbelt profiles on macOS, user and mount namespaces with Landlock and seccomp on Linux, MXC containers with job objects on Windows, and unveil with pledge on OpenBSD.

Confinement alone hides what happened. safer-exec pairs it with observation: an audit trail of sandbox violations and library loads, a filesystem diff of what changed, a dry-run mode that denies everything and reports what the command would have attempted, a learning mode that synthesizes a policy from observed behavior, and TLS-level crypto tracing that produces a CycloneDX CBOM. The Node.js layer (`@cdxgen/safer-exec`) is a zero-dependency wrapper that handles policies, DNS resolution and output parsing; a CLI exposes the same features to shells and harnesses.

```text
                    +---------------------+
   CLI or API  -->  | Node.js wrapper     |  policies, DNS, JSON config
                    +---------------------+
                              |  stdin, or fd 4: ExecConfig (one JSON document)
                              |  fd 3 : report channel (audit, results, messages)
                              v
                    +---------------------+
                    | Go engine           |  safer-exec-rt
                    +---------------------+
                        |         |        |
              +---------+    +----+    +---+
              v              v         v
        platform engine   egress    tracers
        Seatbelt /        proxy     eBPF, ETW,
        ns+Landlock+      CONNECT   strace,
        seccomp / MXC     allowlist Seatbelt logs
              |
              v
        target command, confined and observed
```

## Quick start

Build the engine and run a command inside the sandbox:

```bash
cd go && go build -trimpath -ldflags="-s -w" -o bin/safer-exec-rt ./cmd/safer-exec/

node npm/src/cli.js --policy=npm -- npm install
node npm/src/cli.js --disable-network --audit -- curl https://example.com
node npm/src/cli.js --diff --trace-exec -- npm run build
node npm/src/cli.js --learn --learn-output=policy.json -- npm install
node npm/src/cli.js --dry-run -- ./untrusted-install.sh
node npm/src/cli.js diagnostics
```

With `--json`, the CLI prints one result object: `stdout`, `stderr`, `exitCode`, `auditLog`, `timedOut`, and, when the corresponding mode is on, `messages`, `fsDiff`, `learnedPolicy`, `crypto`, `dryRun` and the generated Seatbelt profile. Fields are absent when their feature is off, so a consumer can tell "nothing observed" from "not observed".

## What is in these docs

The [architecture page](architecture.md) explains the two-process design, the JSON configuration contract, and the report channel protocol. Four pages document the sandboxing engines per platform, [Linux](platform-linux.md), [macOS](platform-macos.md), [Windows](platform-windows.md) and [OpenBSD](platform-openbsd.md), with the capability matrix in a [separate page](platform-matrix.md). [Egress control](egress-control.md) covers network confinement and the CONNECT proxy. [Observability](observability.md) covers the audit trail, filesystem diffing, dry-run and learning modes. [Crypto tracing](crypto-tracing.md) documents TLS observation, the eBPF HTTP tracer and CBOM generation. [Agentic harness hooks](agentic-hooks.md) describes the hook engine that audits, enforces and wraps tool calls from eight coding harnesses. [Policies](policies.md) lists the built-in ecosystem policies and the learn-refine-deploy workflow. The [security model](security-model.md) states what the sandbox guarantees and what it does not, and the [field guide](field-guide.md) teaches analysts and reverse engineers how to read a run: profiles, audit entries, dry-run reports and the tricks a target may attempt.

## Installation

```bash
npm install @cdxgen/safer-exec
```

The npm package ships platform-specific optional dependencies containing the prebuilt engine binary for darwin, linux and windows on arm64 and amd64. The wrapper resolves the binary first from a local `go/bin` build, then from the optional dependency, then from a system-wide install. Prerequisites for building from source are Go 1.22 or later and Node.js 20 or later. On Ubuntu 24.04 and later, an AppArmor profile may be needed for unprivileged user namespace creation; `safer-exec bootstrap-apparmor` installs one for the engine binary.
