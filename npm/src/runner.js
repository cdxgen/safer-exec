/**
 * Go binary runner — spawns the Go binary, pipes JSON config via stdin,
 * and captures stdout/stderr/exitCode with timeout support, audit log parsing,
 * filesystem diff output, and learned policy output.
 *
 * ## Report channel
 *
 * The sandboxed command writes to the same stdout and stderr as the engine,
 * so nothing parsed from those streams can be trusted: a command could print
 * a line that looks like an audit entry or a `FSDIFF:` result. The engine
 * therefore sends its audit entries, structured results (fsDiff, learnedPolicy,
 * crypto, dryRun, profile) and its own messages over a separate pipe, stdio[3],
 * named in `config.reportFd`, which the command never inherits. Each line on
 * it is one JSON object: `{"audit": {...}}`, `{"result": "FSDIFF", "data": ...}`
 * or `{"message": {"level": "warning", "text": "..."}}`. stdout and stderr
 * carry only the command's output and are passed through untouched: any
 * `safer-exec:` line found there after a run was written by the command.
 *
 * `parseStructuredOutput`, `readStructuredFile` and `parseAuditLog` read the
 * older stdout/stderr/file protocol, which the engine still uses when it is
 * run without a report channel (by hand, or from its own tests).
 *
 * @module runner
 */

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { basename, dirname, join, win32 } from 'node:path';
import { readFileSync, existsSync, chmodSync, realpathSync } from 'node:fs';
import { arch, constants, platform } from 'node:os';
import { createRequire } from 'node:module';
import { standalone } from './standalone.js';

/**
 * Validate that an object looks like an audit log entry.
 * Supports standard violations/calls as well as crypto ciphers, libraries, and operations.
 *
 * @param {Object} entry - The parsed JSON entry
 * @returns {boolean} True if it is a valid audit entry
 */
export function isValidAuditEntry(entry) {
  return !!(entry && entry.type && (
    entry.target ||
    entry.host ||
    entry.name ||
    entry.algorithm ||
    entry.cipher ||
    entry.operation
  ));
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

/**
 * Resolve the path to the Go binary for the current platform/arch.
 *
 * Tries the following in order:
 * 1. A locally compiled binary in the go/bin directory
 * 2. Platform-specific optional dependency package
 * 3. The 'safer-exec' command in PATH
 *
 * @returns {string} The absolute path to the Go binary
 * @throws {Error} If no binary can be found for the current platform
 */
export function resolveBinaryPath() {
  // A standalone binary uses the engine that it was packed with and looks
  // nowhere else: the other places can belong to the project that is being
  // scanned.
  const packed = standalone();
  if (packed) {
    if (!existsSync(packed.engine)) {
      throw new Error(
        `safer-exec: the engine of this standalone binary is missing at ${packed.engine}. ` +
          'Delete the directory that holds it and start safer-exec again.',
      );
    }
    return packed.engine;
  }

  const currentPlatform = platform();
  const currentArch = arch();
  const localArch = currentArch === 'x64' ? 'amd64' : currentArch;
  const isWindows = currentPlatform === 'win32';
  // Go names the platform "windows"; executables need the .exe suffix.
  const goPlatform = isWindows ? 'windows' : currentPlatform;
  const exeSuffix = isWindows ? '.exe' : '';

  // Try platform-arch specific locally compiled binary first
  const platformArchBinary = join(__dirname, '..', '..', 'go', 'bin', `safer-exec-rt-${goPlatform}-${localArch}${exeSuffix}`);
  if (existsSync(platformArchBinary)) {
    return platformArchBinary;
  }

  // Try standard locally compiled binary
  const localBinary = join(__dirname, '..', '..', 'go', 'bin', `safer-exec-rt${exeSuffix}`);
  if (existsSync(localBinary)) {
    return localBinary;
  }

  // Try to resolve from platform-specific optional dependencies
  let pkgName = "";

  if (currentPlatform === "darwin") {
    if (currentArch === "arm64") {
      pkgName = "@cdxgen/safer-exec-darwin-arm64";
    } else if (currentArch === "x64") {
      pkgName = "@cdxgen/safer-exec-darwin-amd64";
    }
  } else if (currentPlatform === "linux") {
    if (currentArch === "x64") {
      pkgName = "@cdxgen/safer-exec-linux-amd64";
    } else if (currentArch === "arm64") {
      pkgName = "@cdxgen/safer-exec-linux-arm64";
    }
  } else if (isWindows) {
    // The Windows packages also ship the MXC executor (wxc-exec.exe) next to
    // the engine, which is where the engine looks for it.
    if (currentArch === "x64") {
      pkgName = "@cdxgen/safer-exec-windows-amd64";
    } else if (currentArch === "arm64") {
      pkgName = "@cdxgen/safer-exec-windows-arm64";
    }
  }

  if (!pkgName) {
    return undefined;
  }

  try {
    const require = createRequire(import.meta.url);
    const mainPkgPath = require.resolve("@cdxgen/safer-exec");

    // Resolve standard pnpm, npm, and yarn physical locations of node_modules relative to resolved package file
    const searchDirs = [];
    let curDir = dirname(mainPkgPath);
    while (curDir && curDir !== dirname(curDir)) {
      if (basename(curDir) === "node_modules") {
        searchDirs.push(curDir);
      }
      const nodeModulesSub = join(curDir, "node_modules");
      if (existsSync(nodeModulesSub)) {
        searchDirs.push(nodeModulesSub);
      }
      curDir = dirname(curDir);
    }

    for (const modulesDir of searchDirs) {
      // Direct structure under node_modules
      const directPath = join(modulesDir, pkgName, "bin", `safer-exec-rt${exeSuffix}`);
      let realDirectPath;
      try {
        realDirectPath = realpathSync(directPath);
      } catch (_err) {
        realDirectPath = directPath;
      }
      if (existsSync(realDirectPath)) {
        if (!isWindows) {
          try {
            chmodSync(realDirectPath, 0o755);
          } catch (_err) {
            // ignore
          }
        }
        return realDirectPath;
      }
    }
  } catch (err) {
    console.log(
      "error resolving safer-exec package path:",
      err.message,
    );
  }
  if (isWindows) {
    // Never hand Windows a bare name: CreateProcess searches the current
    // directory before PATH, so a safer-exec-rt.exe planted in the project
    // being scanned would run unsandboxed. Search absolute PATH entries only.
    return findOnWindowsPath('safer-exec-rt.exe');
  }
  // Try PATH
  const defaultGlobalPath = '/usr/local/bin/safer-exec-rt';
  try {
    if (existsSync(defaultGlobalPath)) {
      return defaultGlobalPath;
    }
  } catch {}
  return 'safer-exec-rt';
}

/**
 * Finds an executable in the absolute directories of PATH (Windows spells the
 * variable in any case). Relative and empty entries are skipped because they
 * resolve against the current directory.
 *
 * @param {string} name - File name including its extension
 * @param {object} [env=process.env] - Environment to read PATH from
 * @returns {string|undefined} The absolute path, or undefined when not found
 */
export function findOnWindowsPath(name, env = process.env) {
  const key = Object.keys(env).find((k) => k.toUpperCase() === 'PATH');
  for (const dir of (key ? env[key] : '').split(';')) {
    const entry = dir.trim().replace(/^"(.*)"$/, '$1');
    if (!entry || !win32.isAbsolute(entry) || /^[\\/](?![\\/])/.test(entry)) {
      continue;
    }
    const candidate = win32.join(entry, name);
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

/**
 * Resolves the engine binary or fails with an actionable message.
 *
 * @param {string} [override] - Explicit binary path from the caller
 * @returns {string} The engine path
 * @throws {Error} When no engine is available for this platform
 */
function requireBinaryPath(override) {
  const binaryPath = override || resolveBinaryPath();
  if (!binaryPath) {
    throw new Error(
      `safer-exec: no engine binary for ${platform()}-${arch()}. Install the matching ` +
        '@cdxgen/safer-exec-<platform>-<arch> package or put safer-exec-rt on PATH.',
    );
  }
  return binaryPath;
}

/**
 * Options for spawning the engine. On POSIX the engine leads its own process
 * group so a timeout can kill the whole tree. On Windows "detached" would
 * give it a separate console instead; the engine's job object already ties
 * the sandboxed tree to the engine's lifetime.
 *
 * @returns {import('node:child_process').SpawnOptions}
 */
export function engineSpawnOptions(stdin) {
  // stdio[3] is the report channel (see the module comment). With stdin for the
  // command, stdio[0] is that stream and the config goes through stdio[4].
  const stdio = [stdin === 'inherit' ? 'inherit' : 'pipe', 'pipe', 'pipe', 'pipe'];
  if (stdin) {
    stdio.push('pipe');
  }
  if (platform() === 'win32') {
    return { stdio, windowsHide: true };
  }
  return { stdio, detached: true };
}

/** File descriptor of the report channel in the engine (stdio[3]). */
export const REPORT_FD = 3;

/** File descriptor of the config when stdin is the command's (stdio[4]). */
export const CONFIG_FD = 4;

/** The contract under which this package talks to the engine. */
export const ENGINE_CONTRACT = 2;

/**
 * The limits of a platform that a strict run goes ahead with, as it did before
 * the engine could name them.
 */
const ACCEPTED_REDUCTIONS = ['host-filtering', 'listen-address', 'url-rules'];

/** The engine's exit code for a failure of its own. */
const ENGINE_FAILURE_CODE = 125;

/** The engines that said that they have the contract. */
const contractEngines = new Set();

/**
 * Fails unless the engine has contract 2. An older engine ignores what it does
 * not know in a config, and takes the command's input for the config when it
 * cannot read that from a descriptor of its own, so nothing is sent to it.
 *
 * @param {string} binaryPath - The engine
 */
async function requireContract(binaryPath) {
  if (contractEngines.has(binaryPath)) {
    return;
  }
  const description = await new Promise((resolve, reject) => {
    const probe = spawn(binaryPath, ['--describe'], {
      stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000, windowsHide: true,
    });
    let out = '';
    probe.stdout.on('data', (chunk) => { out += chunk; });
    probe.on('error', reject);
    probe.on('close', (code, signal) => {
      if (signal) {
        reject(new Error(`safer-exec: ${binaryPath} did not say which contracts it has (${signal}), so nothing was run`));
        return;
      }
      try {
        resolve(code === 0 ? JSON.parse(out) : null);
      } catch {
        resolve(null);
      }
    });
  });
  if (!Array.isArray(description?.contracts) || !description.contracts.includes(ENGINE_CONTRACT)) {
    throw new Error(`safer-exec: ${binaryPath} is older than this package: it lacks contract ${ENGINE_CONTRACT} ` +
      'and cannot pass stdin to the command the way this package asks, so nothing was run');
  }
  contractEngines.add(binaryPath);
}

/**
 * The text of the config that is sent to the engine. Contract 2 refuses a null,
 * so a setting that holds none is left out, and a variable without a value is
 * empty.
 *
 * @param {object} config - The exec config
 * @param {'inherit'|'pipe'|undefined} stdin - The runner's stdin option
 * @returns {string} JSON
 */
export function engineConfigText(config, stdin) {
  const env = config.env && Object.fromEntries(
    Object.entries(config.env).map(([name, value]) => [name, value === null ? '' : value]),
  );
  const wire = {
    ...config,
    ...(env && { env }),
    contract: ENGINE_CONTRACT,
    reportFd: REPORT_FD,
    acceptReduced: ACCEPTED_REDUCTIONS,
    ...(stdin && { stdin: 'inherit' }),
  };
  return JSON.stringify(wire, function dropNull(_key, value) {
    return value === null && !Array.isArray(this) ? undefined : value;
  });
}

/**
 * Starts the engine and hands it the config.
 *
 * @param {string} binaryPath - The engine
 * @param {object} config - The exec config
 * @param {object} options - Runner options: stdin and stdinStream
 * @returns {import('node:child_process').ChildProcess}
 */
function spawnEngine(binaryPath, config, options) {
  const { stdin } = options;
  const child = spawn(binaryPath, stdin ? [`--config-fd=${CONFIG_FD}`] : [], engineSpawnOptions(stdin));
  const target = stdin ? child.stdio[CONFIG_FD] : child.stdin;
  // An engine that ends early closes the pipes; its exit code tells why.
  target.on('error', () => {});
  target.end(engineConfigText(config, stdin));
  if (stdin === 'pipe') {
    const source = options.stdinStream;
    child.stdin.on('error', () => {});
    source.pipe(child.stdin);
    // What the command no longer reads is discarded, so that the writer is
    // not left waiting.
    const discard = () => {
      source.unpipe(child.stdin);
      source.resume();
    };
    child.on('exit', discard);
    child.on('error', discard);
  }
  return child;
}

/**
 * Reads the engine's report channel: newline-delimited JSON objects that are
 * an audit entry (`{"audit": {...}}`), a structured result
 * (`{"result": "FSDIFF", "data": ...}`) or an engine message
 * (`{"message": {"level": "warning", "text": "..."}}`), or how the run ended
 * (`{"exit": {...}}`). Malformed and unknown lines are ignored, as is what
 * follows the exit record; when a result arrives more than once the last one wins.
 *
 * @param {(entry: object) => void} [onAudit] - Called for each audit entry
 * @param {{ onMessage?: (message: { level: string, text: string }) => void }} [handlers] - Optional message callback
 * @returns {{ push: (chunk: Buffer|string) => void, end: () => void, results: { fsDiff: object|null, learnedPolicy: object|null, crypto: object|null, dryRun: object|null, profile: string|null, denialReport: object|null, messages: {level: string, text: string}[] } }}
 */
export function createReportParser(onAudit, handlers = {}) {
  const results = { fsDiff: null, learnedPolicy: null, crypto: null, dryRun: null, profile: null, denialReport: null, messages: [] };
  const state = { opened: false, exit: null };
  const keys = { FSDIFF: 'fsDiff', LEARNED: 'learnedPolicy', CRYPTO: 'crypto', DRYRUN: 'dryRun', DENIALS: 'denialReport' };
  let buffer = '';
  const handle = (line) => {
    if (!line.trim()) {
      return;
    }
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    if (!msg || typeof msg !== 'object' || state.exit) {
      return;
    }
    if (msg.exit !== undefined && typeof msg.exit === 'object' && msg.exit !== null) {
      state.exit = msg.exit;
    } else if (msg.report !== undefined) {
      state.opened = true;
    } else if (msg.audit !== undefined) {
      if (isValidAuditEntry(msg.audit)) {
        onAudit(msg.audit);
      }
    } else if (msg.message !== undefined && typeof msg.message === 'object' &&
               typeof msg.message.level === 'string' && typeof msg.message.text === 'string') {
      const message = { level: msg.message.level, text: msg.message.text };
      results.messages.push(message);
      if (handlers.onMessage) {
        handlers.onMessage(message);
      }
    } else if (msg.result === 'PROFILE') {
      results.profile = typeof msg.data === 'string' ? msg.data : JSON.stringify(msg.data);
    } else if (keys[msg.result]) {
      results[keys[msg.result]] = msg.data ?? null;
    }
  };
  return {
    push(chunk) {
      buffer += chunk.toString('utf-8');
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        handle(line);
      }
    },
    end() {
      handle(buffer);
      buffer = '';
    },
    results,
    /** Whether the engine opened the channel (its first line). */
    get opened() {
      return state.opened;
    },
    /** How the engine said that the run ended, or null. */
    get exit() {
      return state.exit;
    },
  };
}

/**
 * The warning shown when the engine never opened the report channel: an
 * engine binary older than this package prints its results to stdout and
 * stderr, where they are no longer read.
 */
const REPORT_MISSING = {
  level: 'warning',
  text: 'the engine did not open its report channel, so audit entries and results are unavailable; ' +
    'is safer-exec-rt older than @cdxgen/safer-exec?',
};

/**
 * Renders one engine message in the shape the engine prints when no report
 * channel carries it, so piped (CLI) runs show the same text they always did.
 *
 * @param {{ level: string, text: string }} message - A message record
 * @returns {string} The line to display, newline included
 */
export function messageText(message) {
  if (message.level === 'warning') {
    return `safer-exec: warning: ${message.text}\n`;
  }
  return `safer-exec: ${message.text}\n`;
}

/**
 * The `denials` and `denialReport` fields of a result. `denials` is null when
 * the run's refusals are not known: an empty list then would look like "nothing
 * was refused".
 *
 * @param {object} config - The exec config of the run
 * @param {object|null} report - What the engine sent
 * @returns {object} The fields to add, none when the run did not ask
 */
function denialFields(config, report) {
  if (!config.reportDenials) {
    return {};
  }
  const { denials = [], ...about } = report ?? {
    coverage: 'none',
    note: 'The engine sent no report: it ended early, or it is older than this package.',
  };
  const known = about.coverage !== 'none' || denials.length > 0;
  return { denials: known ? denials : null, denialReport: about };
}

/**
 * Resolves once the report channel has been read to its end, or right away
 * when the engine has none.
 *
 * @param {import('node:stream').Readable|undefined} stream
 * @param {ReturnType<typeof createReportParser>} parser
 * @returns {Promise<void>}
 */
function readReport(stream, parser) {
  if (!stream) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    stream.on('data', (chunk) => parser.push(chunk));
    stream.on('error', () => {});
    stream.on('close', () => {
      parser.end();
      resolve();
    });
  });
}

/**
 * Kill the engine after a timeout: the whole process group on POSIX, and on
 * Windows the engine itself, whose job object then terminates the sandbox.
 *
 * @param {import('node:child_process').ChildProcess} child
 */
export function killEngine(child) {
  if (platform() !== 'win32') {
    try {
      // Kill the entire process group, not just the unshare parent
      process.kill(-child.pid, 'SIGKILL');
      return;
    } catch {}
  }
  child.kill('SIGKILL');
}

/** Engines of runs that are to end with this process. */
const activeEngines = new Map();
let exitListening = false;

/**
 * The exit code of the macOS and OpenBSD engines when they enforced the
 * config's timeout, which is a little shorter than the runner's own. A command
 * can exit with it too, but not later than that timeout.
 */
const ENGINE_TIMEOUT_CODE = 124;

/** How long the output pipes of a run may stay open after its timeout kill. */
const RELEASE_AFTER_KILL_MS = 1000;

/**
 * Whether the engine of a run stops the sandbox and cleans up on SIGTERM.
 *
 * @param {object} config - The exec config of the run
 * @returns {boolean}
 */
function stopsOnSigterm(config) {
  return ['linux', 'darwin', 'openbsd'].includes(platform()) && !!config.dieWithParent;
}

/**
 * Ends the engines of the runs that are still active. The engine leads a
 * process group of its own, so nothing else tells it that this process is
 * gone (the Linux, macOS and OpenBSD engines also watch for it).
 */
function endActiveEngines() {
  for (const [child, config] of activeEngines) {
    if (stopsOnSigterm(config) && child.exitCode === null && child.signalCode === null) {
      child.kill('SIGTERM');
    } else {
      killEngine(child);
    }
  }
}

/**
 * Has a run end with this process, unless it was asked not to
 * (`dieWithParent: false`). All runs share one 'exit' listener. Signals are
 * left to the application: one that ends this process without an 'exit' event
 * does not reach the listener.
 *
 * @param {import('node:child_process').ChildProcess} child - The engine
 * @param {object} config - The exec config of the run
 */
function trackEngine(child, config) {
  // The engine's job object does this on Windows.
  if (platform() === 'win32' || config.dieWithParent === false) {
    return;
  }
  if (!exitListening) {
    exitListening = true;
    process.on('exit', endActiveEngines);
  }
  activeEngines.set(child, config);
  child.once('close', () => activeEngines.delete(child));
}

/**
 * Starts the timeout of a run. At the timeout the engine is killed, and a
 * moment later the output pipes are closed, which a process that left the
 * engine's process group would otherwise hold open. A Linux, macOS or OpenBSD engine
 * with dieWithParent is first asked to stop, so that it removes its cgroup and
 * temporary files, and is killed that moment later if it has not ended.
 *
 * @param {import('node:child_process').ChildProcess} child - The engine
 * @param {object} config - The exec config of the run
 * @param {number} timeout - Milliseconds, 0 for none
 * @param {() => void} [onRelease] - Called when the pipes had to be closed
 * @returns {{ expired: (code: number|null) => boolean, clear: () => void }}
 */
function startTimeout(child, config, timeout, onRelease) {
  const started = Date.now();
  let expired = false;
  let release;
  const timer = timeout > 0 ? setTimeout(() => {
    expired = true;
    if (stopsOnSigterm(config)) {
      child.kill('SIGTERM');
    } else {
      killEngine(child);
    }
    release = setTimeout(() => {
      killEngine(child);
      onRelease?.();
      for (const stream of child.stdio.slice(1)) {
        stream?.destroy();
      }
    }, RELEASE_AFTER_KILL_MS);
  }, timeout) : undefined;
  return {
    /** Whether the run was timed out, given the engine's exit code. */
    expired(code) {
      return expired || (code === ENGINE_TIMEOUT_CODE && config.timeoutMs > 0 &&
        Date.now() - started >= config.timeoutMs);
    },
    clear() {
      clearTimeout(timer);
      clearTimeout(release);
    },
  };
}

/**
 * The exit code of a run. The engine passes on the command's exit code, as 128
 * plus the signal number when a signal ended the command. An engine that was
 * itself killed by a signal is reported the same way, except after the
 * runner's own timeout, which is reported as 1 together with `timedOut`,
 * also when the engine ended itself on the runner's SIGTERM or enforced
 * the timeout itself.
 *
 * @param {number|null} code - The engine's exit code, null when a signal ended it
 * @param {string|null} signal - The name of that signal
 * @param {boolean} timedOut - Whether the runner killed the engine
 * @returns {number} The exit code
 */
export function engineExitCode(code, signal, timedOut) {
  if (code !== null) {
    return timedOut && (code === 128 + constants.signals.SIGTERM || code === ENGINE_TIMEOUT_CODE) ? 1 : code;
  }
  const number = constants.signals[signal];
  return timedOut || !number ? 1 : 128 + number;
}

/**
 * A failure of the engine is exit code 1 to callers of this package, and 125 in
 * contract 2. The report tells it from a command that exits with 125.
 *
 * @param {number} code - The exit code of the run
 * @param {ReturnType<typeof createReportParser>} report - The run's report
 * @returns {number} The exit code to report
 */
function publicExitCode(code, report) {
  const engineFailed = report.exit ? report.exit.by === 'engine' : !report.opened;
  return code === ENGINE_FAILURE_CODE && engineFailed ? 1 : code;
}

/**
 * Run a command through the Go binary with the given config.
 *
 * @param {object} config - The exec config (ExecConfig)
 * @param {object} [options] - Runner options
 * @param {string} [options.binaryPath] - Override the default binary path
 * @param {number} [options.timeout=60000] - Timeout in milliseconds, 0 for none
 * @param {boolean} [options.enableAudit=false] - Collect audit entries from the report channel
 * @param {boolean} [options.pipeStdout=false] - Pipe stdout/stderr directly (for CLI)
 * @param {'inherit'|'pipe'} [options.stdin] - Give the command this process's stdin, or what is written to options.stdinStream
 * @param {import('node:stream').Readable} [options.stdinStream] - The command's input with stdin 'pipe'
 * @returns {Promise<ExecResult>} The execution result
 */
export async function run(config, options = {}) {
  const binaryPath = requireBinaryPath(options.binaryPath);
  const timeout = options.timeout ?? 60000;

  await requireContract(binaryPath);
  const child = spawnEngine(binaryPath, config, options);
  trackEngine(child, config);

  let timedOut = false;
  const deadline = startTimeout(child, config, timeout);

  const chunks = { stdout: [], stderr: [] };
  const auditLog = [];
  const report = createReportParser((entry) => {
    if (!options.enableAudit) {
      return;
    }
    auditLog.push(entry);
    if (options.onAudit) {
      options.onAudit(entry);
    }
    // Audit entries are shown among the stderr output, as the engine used to
    // print them there, unless the caller collects them on its own.
    if (!options.suppressLibLoadStderr) {
      chunks.stderr.push(Buffer.from(JSON.stringify(entry) + '\n'));
    }
  });
  const reportDone = readReport(child.stdio[REPORT_FD], report);

  const status = await new Promise((resolve, reject) => {
    child.stdout.on('data', (chunk) => chunks.stdout.push(chunk));
    child.stderr.on('data', (chunk) => chunks.stderr.push(chunk));
    child.on('error', (err) => {
      deadline.clear();
      reject(err);
    });
    child.on('close', (code, signal) => {
      deadline.clear();
      resolve(engineExitCode(code, signal, timedOut = deadline.expired(code)));
    });
  });
  await reportDone;
  if (!report.opened) {
    // A message record, not a stderr line: stderr carries only the command's output.
    report.results.messages.push({ ...REPORT_MISSING });
  }

  const { fsDiff, learnedPolicy, crypto, dryRun, profile, messages } = report.results;
  return {
    ...denialFields(config, report.results.denialReport),
    stdout: Buffer.concat(chunks.stdout).toString('utf-8'),
    stderr: Buffer.concat(chunks.stderr).toString('utf-8'),
    exitCode: publicExitCode(status, report),
    auditLog: options.enableAudit ? auditLog : null,
    timedOut,
    // The engine's own warnings and errors. The command can print look-alike
    // `safer-exec:` lines to stderr; these records are the trusted ones.
    ...(messages.length > 0 && { messages }),
    ...(fsDiff !== null && { fsDiff }),
    ...(learnedPolicy !== null && { learnedPolicy }),
    ...(crypto !== null && { crypto }),
    ...(dryRun !== null && { dryRun }),
    ...(profile !== null && { profile }),
  };
}

/**
 * Parse structured output lines (FSDIFF:..., LEARNED:..., CRYPTO:..., PROFILE:...) from stdout.
 *
 * The Go binary prefixes special output with markers:
 * - "FSDIFF:" followed by JSON for filesystem diff
 * - "LEARNED:" followed by JSON for learned policy
 * - "CRYPTO:" followed by JSON for cryptographic observations
 * - "PROFILE:" followed by the generated Seatbelt profile text
 *
 * @param {string} stdout - Raw stdout from the Go binary
 * @returns {{ fsDiff: object|null, learnedPolicy: object|null, crypto: object|null, dryRun: object|null, profile: string|null, cleanStdout: string }}
 */
export function parseStructuredOutput(stdout) {
  let fsDiff = null;
  let learnedPolicy = null;
  let crypto = null;
  let dryRun = null;
  let profile = null;
  const lines = stdout.split('\n');
  const cleanLines = [];

  for (const line of lines) {
    let foundMarker = false;
    for (const marker of ['FSDIFF:', 'LEARNED:', 'CRYPTO:', 'DRYRUN:', 'PROFILE:']) {
      const idx = line.indexOf(marker);
      if (idx !== -1) {
        foundMarker = true;
        const prefix = line.slice(0, idx);
        if (prefix) {
          cleanLines.push(prefix);
        }
        const value = line.slice(idx + marker.length);
        if (marker === 'FSDIFF:') {
          try {
            fsDiff = JSON.parse(value);
          } catch {
            cleanLines.push(line);
          }
        } else if (marker === 'LEARNED:') {
          try {
            learnedPolicy = JSON.parse(value);
          } catch {
            cleanLines.push(line);
          }
        } else if (marker === 'CRYPTO:') {
          try {
            crypto = JSON.parse(value);
          } catch {
            cleanLines.push(line);
          }
        } else if (marker === 'DRYRUN:') {
          try {
            dryRun = JSON.parse(value);
          } catch {
            cleanLines.push(line);
          }
        } else if (marker === 'PROFILE:') {
          profile = value;
        }
        break;
      }
    }
    if (!foundMarker) {
      if (profile !== null) {
        // Continue collecting profile lines after PROFILE: prefix
        profile = profile + '\n' + line;
      } else {
        cleanLines.push(line);
      }
    }
  }

  return {
    fsDiff,
    learnedPolicy,
    crypto,
    dryRun,
    profile,
    cleanStdout: cleanLines.join('\n'),
  };
}

/**
 * Parse audit log entries from stderr output.
 *
 * The Go binary writes audit entries as JSON lines to stderr when
 * audit mode is enabled. Each line is a JSON object with at least:
 * - type: "file_read" | "file_write" | "network" | "syscall"
 * - target: the resource being accessed
 * - timestamp: ISO 8601 timestamp
 * - details: additional context-specific fields
 *
 * @param {string} stderr - The stderr output from the Go binary
 * @returns {Array<Object>} Array of parsed audit log entries
 */
export function parseAuditLog(stderr) {
  const entries = [];
  const lines = stderr.split('\n');

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    try {
      const entry = JSON.parse(trimmed);

      // Validate it looks like an audit entry.
      // http-request entries use "host" instead of "target".
      if (isValidAuditEntry(entry)) {
        entries.push(entry);
      }
    } catch {
      // Not JSON, skip
    }
  }

  return entries;
}

/**
 * Read and parse structured output markers from a file.
 *
 * @param {string} filePath - Path to the structured output file
 * @returns {{ fsDiff: object|null, learnedPolicy: object|null, profile: string|null }}
 */
export function readStructuredFile(filePath) {
  let fsDiff = null;
  let learnedPolicy = null;
  let crypto = null;
  let dryRun = null;
  let profile = null;

  if (!existsSync(filePath)) {
    return { fsDiff, learnedPolicy, crypto, dryRun, profile };
  }

  try {
    const content = readFileSync(filePath, 'utf-8');
    const lines = content.split('\n');

    for (const line of lines) {
      if (line.startsWith('FSDIFF:')) {
        try {
          fsDiff = JSON.parse(line.slice(7));
        } catch {}
      } else if (line.startsWith('LEARNED:')) {
        try {
          learnedPolicy = JSON.parse(line.slice(8));
        } catch {}
      } else if (line.startsWith('CRYPTO:')) {
        try {
          crypto = JSON.parse(line.slice(7));
        } catch {}
      } else if (line.startsWith('DRYRUN:')) {
        try {
          dryRun = JSON.parse(line.slice(7));
        } catch {}
      } else if (line.startsWith('PROFILE:')) {
        profile = line.slice(8);
      } else if (profile !== null && line) {
        profile = profile + '\n' + line;
      }
    }
  } catch (err) {
    // Silently ignore file read errors, return whatever we parsed
  }

  return { fsDiff, learnedPolicy, crypto, dryRun, profile };
}

/**
 * Run a command through the Go binary, piping stdout/stderr directly
 * to the parent process in real-time. Used by the CLI for live output.
 *
 * stdout and stderr are forwarded raw as they arrive. Audit entries, engine
 * messages and structured results come over the report channel; audit entries
 * are also written to the stderr stream unless `suppressLibLoadStderr` is set,
 * and messages as the `safer-exec:` lines the engine printed there before the
 * report channel carried them.
 *
 * @param {object} config - The exec config (ExecConfig)
 * @param {object} [options] - Runner options
 * @param {string} [options.binaryPath] - Override the default binary path
 * @param {number} [options.timeout=60000] - Timeout in milliseconds, 0 for none
 * @param {NodeJS.WritableStream} [options.stdout=process.stdout] - Stream to pipe stdout to
 * @param {NodeJS.WritableStream} [options.stderr=process.stderr] - Stream to pipe stderr to
 * @param {boolean} [options.enableAudit=false] - Collect audit entries
 * @param {boolean} [options.suppressLibLoadStderr=false] - Keep audit entries out of the stderr stream
 * @param {(entry: object) => void} [options.onAudit] - Called for each audit entry as it arrives
 * @returns {Promise<{ exitCode: number, timedOut: boolean, fsDiff: object|null, learnedPolicy: object|null, crypto: object|null, dryRun: object|null, profile: string|null, messages: {level: string, text: string}[], auditLog: object[]|null }>}
 */
export async function runPipe(config, options = {}) {
  const binaryPath = requireBinaryPath(options.binaryPath);
  const timeout = options.timeout ?? 60000;
  const outStream = options.stdout === null ? null : (options.stdout ?? process.stdout);
  const errStream = options.stderr === null ? null : (options.stderr ?? process.stderr);

  await requireContract(binaryPath);
  const child = spawnEngine(binaryPath, config, options);
  trackEngine(child, config);

  // Forward stdout and stderr streams directly in real-time
  if (outStream) {
    if (typeof outStream.write === 'function' && typeof outStream.on !== 'function') {
      child.stdout.on('data', (chunk) => outStream.write(chunk));
    } else {
      child.stdout.pipe(outStream);
    }
  } else {
    child.stdout.resume();
  }
  if (errStream) {
    child.stderr.on('data', (chunk) => errStream.write(chunk));
  } else {
    child.stderr.resume();
  }

  const auditLog = [];
  const report = createReportParser((entry) => {
    if (!options.enableAudit) {
      return;
    }
    auditLog.push(entry);
    if (options.onAudit) {
      options.onAudit(entry);
    }
    if (!options.suppressLibLoadStderr && errStream) {
      errStream.write(JSON.stringify(entry) + '\n');
    }
  }, {
    onMessage: (message) => {
      if (errStream) {
        errStream.write(messageText(message));
      }
    },
  });
  const reportDone = readReport(child.stdio[REPORT_FD], report);

  // A piped stream is ended with its source, which a closed pipe does not do.
  let timedOut = false;
  const deadline = startTimeout(child, config, timeout, () => {
    if (outStream && typeof outStream.on === 'function' && outStream !== process.stdout &&
        outStream !== process.stderr && !child.stdout.readableEnded) {
      child.stdout.unpipe(outStream);
      outStream.end();
    }
  });

  const code = await new Promise((resolve, reject) => {
    child.on('error', (err) => {
      deadline.clear();
      reject(err);
    });
    child.on('close', (exitCode, signal) => {
      deadline.clear();
      resolve(engineExitCode(exitCode, signal, timedOut = deadline.expired(exitCode)));
    });
  });
  await reportDone;
  if (!report.opened) {
    report.results.messages.push({ ...REPORT_MISSING });
  }
  if (!report.opened && errStream) {
    errStream.write(messageText(REPORT_MISSING));
  }

  const { fsDiff, learnedPolicy, crypto, dryRun, profile, messages } = report.results;
  return {
    ...denialFields(config, report.results.denialReport),
    exitCode: publicExitCode(code, report),
    timedOut,
    fsDiff,
    learnedPolicy,
    crypto,
    dryRun,
    profile,
    messages,
    auditLog: options.enableAudit ? auditLog : null,
  };
}
