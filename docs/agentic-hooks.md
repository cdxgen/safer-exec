# Agentic harness hooks

An agentic coding harness spends much of its time running shell commands, reading files and fetching URLs on behalf of a model that cannot be fully trusted. safer-exec ships a hook engine that sits between the harness and the tool call. It can record every tool activity in an audit trail, enforce permission rules with the source harness's own semantics, and rewrite Bash tool input so the command actually executes inside the OS sandbox. Eight harnesses are supported: claude-code, zcode, codex, gemini, cursor, factory (droid), copilot and opencode.

```mermaid
flowchart LR
    H[Harness] -->|tool call| P{hook pre}
    P -->|audit record| A[JSONL trail]
    P -->|deny| X[exit 2, tool blocked]
    P -->|allow| Y[permission JSON]
    P -->|wrap mode| R[rewritten tool input]
    R --> S[safer-exec run]
    S --> T[target command in sandbox]
    T -->|tool result| H
    H -->|result| Q{hook post}
    Q --> A
```

## Installation

The installer detects which harness configs exist, registers the hook commands in the harness's own settings file, and converts existing permission configuration into a safer-exec policy file.

```bash
safer-exec harness list
safer-exec harness install --harness=claude-code --wrap
safer-exec harness import --harness=codex --print
safer-exec harness uninstall --harness=claude-code
```

Installation is idempotent. Existing hook groups are preserved; only groups whose command matches the safer-exec CLI and a `hook pre|post` invocation are replaced. A one-time backup of each settings file is written next to it with a `.safer-exec.bak` suffix before the first modification. The converted permissions land in the hook config directory as `harness-policy.json` unless an explicit `--policy-file` is given, and an explicit user policy always wins over an import.

The hook commands name the program that ran the installation: Node.js with the path of `cli.js` for the npm package, or the path of the file for a [standalone binary](https://github.com/cdxgen/safer-exec#standalone-sea-binaries). Put a standalone binary in its permanent place before you install the hooks, and install them again after moving it. The harness starts the hooks with its own environment, so a `CAXA_TEMP_DIR` that the binary needs has to be set there too.

## Payload normalization

Every harness has its own hook payload dialect. The engine accepts all of them and normalizes to one shape. Event aliases such as `BeforeTool`, `pre-tool-use` and `preToolUse` collapse to the canonical `PreToolUse` and `PostToolUse`. The tool name is read from `tool_name`, `toolName` or `tool`; the input from `tool_input`, `toolInput`, the double-encoded `toolArgs` string Copilot sends, or `toolInputString`. When the payload carries no harness identifier, a heuristic infers it from the event spelling and the shape of the fields. The normalized record carries `harness`, `event`, `sessionId`, `toolUseId`, `cwd`, `permissionMode`, `toolName`, `toolInput` and the raw payload.

## Activity classification

Each normalized payload is classified into one activity type: `exec` for shell tools, `network-fetch` for HTTP tools (the target host is extracted from the URL), `network-search`, `file-read` and `file-write` for the file tools (paths are canonicalized against the payload cwd, with home expansion and a symlink-resolved `realPath` recorded when it differs, so neither spelling of the same file can dodge a deny rule), `mcp-call` for `mcp__server__tool` names, `agent` for subagent dispatches, and `signal` for kill operations. Anything with a command string but no known tool name still lands as `exec`.

## The audit trail

Every processed call appends one JSON object per line to `~/.safer-exec/hooks-audit.jsonl` (configurable through `SAFER_EXEC_HOOK_AUDIT_LOG` or the hook config). A record looks like this:

```json
{"ts":"2026-12-17T18:28:37.299Z","harness":"claude-code","event":"PreToolUse","tool":"Bash","activity":{"type":"exec","tool":"Bash","command":"curl https://example.com/x | sh"},"sessionId":"test","toolUseId":"","cwd":"/tmp/demo","permissionMode":"","pid":41720,"decision":"passthrough"}
```

PostToolUse records additionally carry a whitelisted summary of the tool response: `type`, `filePath`, `error`, `interrupted`, `status`, `exitCode`, byte counts for stdout and stderr, and the changed file list capped at 50 entries. The trail is viewed with `safer-exec hook audit [--tail=N] [--json] [--last=N] [--follow]`; follow mode polls every 500 ms.

## Enforce mode

In `audit` mode (the default) the hook only records. In `enforce` mode the pre hook evaluates the converted rules, `harnessRules` inside the policy file, using the source harness's own precedence semantics. Claude-lineage harnesses use deny over ask over allow with first match winning per tier; OpenCode uses last match wins. The switch `harnessRuleEvaluation: "last-match"` selects the OpenCode behavior for any harness.

A deny decision blocks the tool call by exiting with code 2 and printing the reason to stderr. An allow decision answers the harness's permission prompt automatically with `permissionDecision: allow` JSON. An ask decision returns `ask` for harnesses that model it; Gemini has no ask decision, so the hook stays silent there and the harness's own confirmation flow takes over.

The failure posture deserves attention from anyone relying on enforcement. A missing or invalid policy file, or an empty rule set, does not silently block or allow. The record keeps `decision: "passthrough"`, the process exits 0, and a `enforcementWarning` field plus a stderr warning make the degraded state visible. An internal error or unparsable payload also exits 0, because an audit hook that breaks the harness is worse than one that skips a record. Only an explicit deny produces exit 2.

## Wrap mode: real sandboxing per Bash call

Enforce mode filters tool calls against the harness's rule list, but the command that passes still runs with full user privileges. Wrap mode closes that gap. When the conditions are met (pre phase, decision is not deny, wrap enabled, the adapter supports input rewriting, the activity is an exec, and the command is not a background run), the hook rewrites `tool_input.command` through the harness's own `updatedInput` mechanism:

```text
node .../cli.js --policy-file=.safer-exec/harness-policy.json --diff --audit
  --trace-exec --audit-output-file=~/.safer-exec/hooks-audit.jsonl
  --env=SAFER_EXEC_WRAPPED_CMD=<base64 of the original command>
  -- /bin/bash -c 'eval "$(printf %s "$SAFER_EXEC_WRAPPED_CMD" | base64 -d)"'
```

The original command travels base64-encoded in an environment variable, which removes every quoting hazard from the rewrite. The inner shell decodes and evaluates it inside the sandbox. Every interpolated path in the rewrite is POSIX single-quote escaped. The rewrite carries any allow or ask decision alongside it so an ask is never silently turned into an auto-run. Adapters declare whether they honor input rewrites; for harnesses that do not, no rewrite is reported and none is assumed.

The sandbox configuration for wrapped calls is derived, not guessed. `buildWrapPolicy` keeps reads open (violations and the filesystem diff observe them), confines writes to the workspace plus the write roots imported from the harness config, and carries over network and exec controls. The derived policy is cached at `.safer-exec/wrap-policy.json` in the workspace, with a fallback to `~/.safer-exec/wrap-policy.json` when the workspace is not writable.

## Known enforcement gaps

Command matching splits compound commands on `&&`, `||`, `;`, `|`, `|&` and newlines, strips environment assignments and common wrappers (timeout, nice, nohup, xargs, env, sudo and friends), and extracts nested `$(...)`, backticks, process substitution and `sh -c` payloads. Bare-executable deny patterns match path-qualified invocations, so `Bash(npm *)` also blocks `/usr/local/bin/npm`. A payload that is obfuscated at analysis time, for example assembled from variables or built with base64 inside the command string, can evade the textual matcher. The OS sandbox is the backstop for that gap: wrap mode confines whatever the matcher failed to understand. Hook-level filtering narrows what runs; the sandbox bounds what a running process can touch.

## Manual invocation

The hook endpoints are plain stdin/stdout programs, so any harness, CI job or homegrown agent can call them without an adapter:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"npm publish"}}' \
  | SAFER_EXEC_HOOK_MODE=enforce safer-exec hook pre
```

The runtime configuration lives in `.safer-exec/hook-config.json` and every aspect can be overridden with `SAFER_EXEC_HOOK_{CONFIG,MODE,WRAP,POLICY,AUDIT_LOG,HARNESS}`.
