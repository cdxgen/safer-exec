/**
 * What differs when safer-exec runs as a standalone binary.
 *
 * A standalone binary is one file that caxa unpacks to a directory before it
 * starts the CLI. There are two kinds: one packs Node.js with the sources, the
 * other holds the CLI compiled by Bun. In the second, `import.meta.url` is in
 * a virtual file system, and `process.execPath` is the CLI, not Node.js.
 *
 * Programs that embed safer-exec as a library can be packed in the same ways.
 * They bring their own engine and commands, so nothing here applies to them:
 * only the CLI calls {@link declareCli}.
 *
 * @module standalone
 */

import { accessSync, constants, existsSync, realpathSync, statSync } from 'node:fs';
import { basename, delimiter, dirname, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// The root of a Bun executable, on POSIX and on Windows.
const EMBEDDED_URL = /^file:\/\/\/(?:\$bunfs|[a-z](?::|%3a)\/(?:~|%7e)bun)\//i;

const CLI_PATH = fileURLToPath(new URL('./cli.js', import.meta.url));

let isCli = false;

/** Tells this module that the running program is the CLI of safer-exec. */
export function declareCli() {
  isCli = true;
}

/**
 * The file that caxa unpacked into `appDir`. Every program that a caxa
 * application starts inherits CAXA_EXECUTABLE, so it is believed only when
 * CAXA_APP_DIR, which is set with it, is the directory in question.
 *
 * @param {string} appDir - A directory with its links resolved
 * @param {Object<string,string>} env
 * @returns {string|undefined}
 */
function caxaFile(appDir, env) {
  if (!env.CAXA_APP_DIR || !env.CAXA_EXECUTABLE) {
    return undefined;
  }
  try {
    return realpathSync(env.CAXA_APP_DIR) === appDir ? env.CAXA_EXECUTABLE : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Describe the standalone binary that a CLI runs from.
 *
 * @param {Object} context
 * @param {string} context.moduleUrl - The URL of a module of the CLI
 * @param {string} context.cliPath - The path of cli.js
 * @param {string} context.execPath - The running executable
 * @param {Object<string,string>} context.env
 * @returns {{ runtime: 'bun'|'node', file: string, engine: string, ownPaths: string[] }|undefined}
 *   `file` is the file that the user has, `engine` the packed engine, whether
 *   it exists or not, and `ownPaths` what a sandboxed command must not change.
 *   Undefined when the CLI does not run from a standalone binary.
 */
export function describeStandalone({ moduleUrl, cliPath, execPath, env }) {
  const embedded = EMBEDDED_URL.test(moduleUrl);
  let program;
  try {
    program = realpathSync(embedded ? execPath : cliPath);
  } catch {
    return undefined;
  }
  // The program is <app>/app/main or <app>/npm/src/cli.js.
  const appDir = embedded ? dirname(dirname(program)) : dirname(dirname(dirname(program)));
  const file = caxaFile(appDir, env);
  if (!embedded && !file) {
    return undefined;
  }
  // caxa unpacks to <root>/apps/<id>/<attempt>, and takes the next attempt
  // when the one before has an entry in <root>/locks/<id>.
  const versions = dirname(appDir);
  const ownPaths = file
    ? [versions, join(dirname(dirname(versions)), 'locks', basename(versions)), file]
    : [dirname(program)];
  return {
    runtime: embedded ? 'bun' : 'node',
    file: file ?? program,
    engine: embedded
      ? join(dirname(program), 'safer-exec-rt')
      : join(appDir, 'go', 'bin', 'safer-exec-rt'),
    ownPaths: ownPaths.filter((path) => existsSync(path)),
  };
}

/**
 * The standalone binary that this process runs from, if the program is the
 * CLI of safer-exec and is packed.
 *
 * @returns {ReturnType<typeof describeStandalone>}
 */
export function standalone() {
  return isCli
    ? describeStandalone({
      moduleUrl: import.meta.url, cliPath: CLI_PATH, execPath: process.execPath, env: process.env,
    })
    : undefined;
}

/**
 * The command that starts this CLI again, for the settings of other programs.
 *
 * @param {ReturnType<typeof describeStandalone>} [packed]
 * @returns {string[]} The program and its first arguments
 */
export function cliCommand(packed = standalone()) {
  return packed ? [packed.file] : [process.execPath, CLI_PATH];
}

/**
 * Look up Node.js on PATH. Only absolute entries count, and only a file that
 * is called node when its links are resolved: its directory becomes readable
 * in the sandbox, and a link in a project could point to any other place.
 *
 * @param {Object<string,string>} [env]
 * @returns {string|undefined} The path with its links resolved
 */
export function findNodeOnPath(env = process.env) {
  const suffix = process.platform === 'win32' ? '.exe' : '';
  for (const dir of (env.PATH || '').split(delimiter)) {
    if (!isAbsolute(dir)) {
      continue;
    }
    try {
      const file = realpathSync(join(dir, `node${suffix}`));
      accessSync(file, constants.X_OK);
      if (['node', 'nodejs'].includes(basename(file, suffix)) && statSync(file).isFile()) {
        return file;
      }
    } catch {}
  }
  return undefined;
}

/**
 * The Node.js executable whose installation the sandbox may read: the running
 * one, or the first on PATH when this program is the CLI compiled by Bun.
 *
 * @returns {string|undefined}
 */
export function nodeExecutable() {
  return standalone()?.runtime === 'bun' ? findNodeOnPath() : process.execPath;
}

/**
 * The folders of the Node.js installation that the policies grant.
 *
 * @param {string} [node] - The Node.js executable
 * @returns {string[]} The folder of the executable and that of the global
 *   packages, or nothing without Node.js
 */
export function nodeReadPaths(node = nodeExecutable()) {
  if (!node) {
    return [];
  }
  const bin = dirname(node);
  return [bin, join(bin.replace(/bin$/, 'lib'), 'node_modules')];
}
