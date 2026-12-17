# safer-exec

> OS-level sandboxing, tracing and crypto observability for untrusted commands

- Seatbelt on macOS, namespaces + Landlock + seccomp on Linux, MXC containers on Windows, unveil + pledge on OpenBSD
- Egress control with a local CONNECT proxy, filesystem diffing, dry-run and learning modes
- TLS and cryptographic observability with CycloneDX CBOM output
- Hook engine for agentic harnesses: audit, enforce and wrap every Bash call

[Getting started](README.md)
[Architecture](architecture.md)
[Threat model](security-model.md)
