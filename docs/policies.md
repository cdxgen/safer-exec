# Policies

A policy is a named bundle of sandbox configuration: the hosts a package manager may reach, the paths it may read and write, the environment it runs with, and the execution controls applied to it. Policies exist because the interesting question for an analyst is rarely "can this process write to disk" but "why does installing a package need to touch my shell startup files". safer-exec ships sixteen built-in policies, accepts user policy files, and can learn a policy from observed behavior.

## Built-in ecosystem policies

Apply one with `--policy=<name>` or `applyPolicy("npm")`. Every built-in policy denies writes to persistence locations (LaunchAgents, plugin loaders, `/usr/local/bin` and peers) and blocks the Apple-signed scripting engines that can execute in-memory payload on macOS, except where noted. SSL trust stores and the Node installation directories are added to the read set automatically through the platform SSL helper.

The execution posture is deliberately hostile toward install scripts. Most policies set `blockFork: true` (the command may not spawn children) and `blockExec: ['*']` (no other executable may run), with narrow exceptions. npm instead blocks compilers and linkers by name (`gcc`, `clang`, `ld`, `as`, `make`, `cmake`, `ninja`) because native builds are legitimate, while still blocking everything else. pypi blocks every shell so `setup.py` steps cannot spawn one, and forces wheels with `PIP_ONLY_BINARY=':all:'`. Composer sets `COMPOSER_DISABLE_SCRIPTS=1`, yarn sets `YARN_ENABLE_SCRIPTS=false`. MSBuild is the reason the nuget policy allows forks and child processes; MSBuild worker processes are how .NET builds parallelize.

| Policy | Allowed hosts | Notable write paths | Execution posture |
| --- | --- | --- | --- |
| npm | registry.npmjs.org, registry.yarnpkg.com | node_modules, lockfiles, ~/.npm, ~/.yarn | blockFork, compilers blocked by name |
| yarn | registry.npmjs.org, registry.yarnpkg.com | node_modules, .yarn, lockfile, caches | blockFork, blockExec all |
| pnpm | registry.npmjs.org | node_modules, ~/.pnpm-store, pnpm dirs | blockFork, blockExec all, symlink resolution on |
| pnpmInstall | pnpm's set plus cwd | pnpm's set plus cwd | forks and exec allowed |
| bun | registry.npmjs.org, jsr.io | node_modules, bun.lockb, ~/.bun | blockFork, blockExec all |
| pypi | pypi.org, files.pythonhosted.org | .venv, __pycache__, build, dist, pip cache | blockFork, shells blocked, wheels only |
| uv | pypi.org, files.pythonhosted.org, github.com | .venv, uv.lock, ~/.cache/uv | blockFork, blockExec all |
| maven | Maven Central, services.gradle.org | target, build, .gradle, ~/.m2 | blockFork, blockExec all, daemon disabled |
| cargo | crates.io, static and index hosts, github.com | target, cargo registry, rustup toolchains | blockFork, blockExec all |
| rubygems | rubygems.org and CDN hosts | vendor, .bundle, Gemfile.lock | blockFork, blockExec all |
| composer | packagist.org, api.github.com, codeload.github.com | vendor, composer cache | blockFork, blockExec all, scripts disabled |
| gomod | proxy.golang.org, sum.golang.org | GOPATH pkg/mod, bin | blockFork, blockExec all, CGO off |
| deno | jsr.io, deno.land, registry.npmjs.org | ~/.cache/deno, node_modules | blockFork, blockExec all |
| nuget | api.nuget.org, globalcdn.nuget.org, builds.dotnet.microsoft.com | obj, bin, artifacts, ~/.nuget | forks allowed, hidden files allowed, securityd opt-in |
| poku | none, loopback allowed | test workspace paths | forks and exec allowed for local test servers |
| cdxgen | the registries of five ecosystems | cwd and package-manager caches | forks and exec allowed, loopback allowed |

Two design choices recur and are worth naming. First, install scripts never run with the ability to start arbitrary programs: the package managers themselves are the allowed executables, and their script hooks are disabled through environment variables where the manager supports it. Second, the nuget policy is the only one that opts into `allowSecurityServices` on macOS, because .NET's TLS stack talks to securityd; cert validation through trustd needs no such grant, which is why the others do not carry it.

## Registry settings

The package-tool policies keep the caller's registry variables and configuration files for their own tool, so that a sandboxed install reaches the same private registry as an unsandboxed one instead of the public default. The files are read-only, only routing variables are admitted, and each policy receives only its own family. The preset is on by default and can carry registry credentials into the sandbox. Turn it off with `--no-registry-settings`, `registrySettings(false)` or `"registrySettings": false` in a policy file. The [README](https://github.com/cdxgen/safer-exec#registry-settings-registry-settings) lists the variables and files per tool, and the [threat model](https://github.com/cdxgen/safer-exec/blob/main/THREAT-MODEL.md) lists the credentials exposed.

## Policy files

A policy file is JSON with the same fields the fluent API accepts. `extends` names a built-in policy as the base; your fields are merged over it with set-union for lists, object merge for environment variables, and positive-boolean OR for flags, so an explicit user choice wins over the preset. A flag such as `noDefaultTmp` (no default access to `/tmp` on macOS and OpenBSD) is therefore on when either the file or the preset sets it. Paths expand `~`, `$HOME`, `$PWD`, `$CWD`, `$TMPDIR` and `$TEMP` before use.

```json
{
  "extends": "npm",
  "allowHosts": ["internal-registry.example.com"],
  "writePaths": ["/workspaces/app"],
  "blockExec": ["npm", "npx", "node"],
  "envVars": ["HTTP_PROXY"]
}
```

`envVars` lists variable names only. Values are taken from the host environment at run time when set, which keeps secrets out of the policy file. `lockFiles` entries are strings or `{path, exclusive}` objects for the serialized-install case, and `seccompFilters` carries extra Linux filters (base64 programs or Kafel policies). Learned policies round-trip through the same format: the fields `blockJIT`, `proxyEgress`, `useReaper`, `procHardening`, `submountEnforce`, `setUpDev`, `bindUseFd`, `allowUserns`, `tmpOverlayPaths`, kafel `seccompFilters`, `allowEnvs` and the isolation modes all survive a learn-then-apply cycle.

## The learn and refine workflow

Policy files earn their keep in agentic workflows, where you do not know up front what a build step needs:

1. Run once with `--learn --learn-output=policy.json`. The engine runs the command with permissive access, records every file read, write, metadata operation and network target, and emits a policy covering exactly what was used.
2. Read the output and prune it. Learning is permissive by construction, so the raw output tends to over-grant. Narrow broad directories to the subpaths actually touched and drop hosts that were contacted once for telemetry.
3. Iterate with `--learn --policy-file=policy.json`, which merges newly observed operations into the existing policy. This handles the second build step and the conditional paths.
4. Deploy the refined file in production with `--policy-file=policy.json`.

## Merging semantics

`applyPolicy` and `applyPolicyFile` compose rather than replace. Lists union, so `--policy=npm --allow-host=my-registry` grants both the npm hosts and yours. Environment maps merge per key. Flags OR only in the positive direction: `--policy=npm --block-fork` cannot unset the preset's choices, and `--policy=pypi` followed by `blockFork(false)` on the fluent API stays off only where the preset did not set it. When you need a stricter combined run, prefer `strict` mode, which turns sandbox setup warnings into errors, over editing policies.
