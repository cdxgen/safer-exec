/**
 * Unit tests for what differs in a standalone binary.
 *
 * @module standalone_test
 */

import { after, before, describe, it } from 'node:test';
import strict from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveBinaryPath } from './runner.js';
import { resolveRegistrySettings } from './policies/registrySettings.js';
import {
  cliCommand, describeStandalone, findNodeOnPath, nodeExecutable, nodeReadPaths, standalone,
} from './standalone.js';

const here = dirname(fileURLToPath(import.meta.url));
const cliPath = join(here, 'cli.js');
const EMBEDDED = 'file:///$bunfs/root/npm/src/standalone.js';
const skip = process.platform === 'win32' && 'there is no standalone binary for Windows';

/** Writes a file with its folders and makes it executable. */
function program(path, text = '#!/bin/sh\n') {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  chmodSync(path, 0o755);
  return path;
}

describe('standalone', { skip }, () => {
  let work;
  let app;
  let file;
  let caxa;

  before(() => {
    work = realpathSync(mkdtempSync(join(tmpdir(), 'safer-exec-standalone-')));
    app = join(work, 'caxa', 'apps', 'sha256-1', '0');
    file = program(join(work, 'bin', 'sx'));
    program(join(app, 'app', 'main'));
    cpSync(here, join(app, 'npm', 'src'), { recursive: true });
    cpSync(join(here, '..', 'package.json'), join(app, 'npm', 'package.json'));
    mkdirSync(join(work, 'caxa', 'locks', 'sha256-1'), { recursive: true });
    caxa = { CAXA_APP_DIR: app, CAXA_EXECUTABLE: file };
  });

  after(() => rmSync(work, { recursive: true, force: true }));

  const describeBun = (env) => describeStandalone({
    moduleUrl: EMBEDDED, cliPath: '/$bunfs/root/npm/src/cli.js', execPath: join(app, 'app', 'main'), env,
  });
  const describeNode = (env) => describeStandalone({
    moduleUrl: import.meta.url, cliPath: join(app, 'npm', 'src', 'cli.js'), execPath: process.execPath, env,
  });

  it('describes the binary that Bun compiled', () => {
    strict.deepEqual(describeBun(caxa), {
      runtime: 'bun',
      file,
      engine: join(app, 'app', 'safer-exec-rt'),
      ownPaths: [dirname(app), join(work, 'caxa', 'locks', 'sha256-1'), file],
    });
  });

  it('describes the binary that packs Node.js', () => {
    strict.deepEqual(describeNode(caxa), {
      runtime: 'node',
      file,
      engine: join(app, 'go', 'bin', 'safer-exec-rt'),
      ownPaths: [dirname(app), join(work, 'caxa', 'locks', 'sha256-1'), file],
    });
  });

  it('does not believe the variables of another caxa program', () => {
    const other = join(work, 'caxa', 'apps', 'sha256-2', '0');
    mkdirSync(other, { recursive: true });
    for (const env of [{ ...caxa, CAXA_APP_DIR: other }, { ...caxa, CAXA_APP_DIR: join(work, 'none') },
      { CAXA_EXECUTABLE: file }, {}]) {
      strict.equal(describeNode(env), undefined);
      const bun = describeBun(env);
      strict.equal(bun.file, join(app, 'app', 'main'));
      strict.deepEqual(bun.ownPaths, [join(app, 'app')]);
    }
  });

  it('changes nothing for a program that uses safer-exec as a library', () => {
    strict.equal(standalone(), undefined);
    strict.deepEqual(cliCommand(), [process.execPath, cliPath]);
    strict.equal(nodeExecutable(), process.execPath);
  });

  it('starts the file of the user again', () => {
    strict.deepEqual(cliCommand(describeBun(caxa)), [file]);
    strict.deepEqual(cliCommand(describeNode(caxa)), [file]);
  });

  it('finds Node.js on absolute PATH entries only', () => {
    const real = program(join(work, 'node-24', 'bin', 'node'));
    const links = join(work, 'links');
    mkdirSync(links);
    symlinkSync(real, join(links, 'node'));
    const path = (...entries) => ({ PATH: entries.join(delimiter) });
    strict.equal(findNodeOnPath(path(join(work, 'bin'), dirname(real))), real);
    strict.equal(findNodeOnPath(path(links)), real, 'links are resolved');
    strict.equal(findNodeOnPath(path('', '.', 'node-24/bin')), undefined);
    strict.equal(findNodeOnPath({}), undefined);
  });

  it('skips what is called node and is something else', () => {
    const planted = join(work, 'project', 'node_modules', '.bin');
    mkdirSync(planted, { recursive: true });
    symlinkSync(program(join(work, 'private', 'secret.sh')), join(planted, 'node'));
    const folder = join(work, 'folder');
    mkdirSync(join(folder, 'node'), { recursive: true });
    const plain = join(work, 'plain');
    mkdirSync(plain);
    writeFileSync(join(plain, 'node'), '');
    strict.equal(findNodeOnPath({ PATH: [planted, folder, plain].join(delimiter) }), undefined);
  });

  it('grants the folders of Node.js, or none', () => {
    strict.deepEqual(nodeReadPaths('/opt/node/bin/node'), ['/opt/node/bin', '/opt/node/lib/node_modules']);
    strict.deepEqual(nodeReadPaths(''), []);
  });

  it('looks for the global npmrc below the prefix of Node.js', () => {
    const node = program(join(work, 'prefix', 'bin', 'node'));
    const npmrc = join(work, 'prefix', 'etc', 'npmrc');
    mkdirSync(dirname(npmrc));
    writeFileSync(npmrc, 'registry=https://example.com/\n');
    const context = { env: {}, home: join(work, 'home'), cwd: work };
    strict.ok(resolveRegistrySettings(['npm'], { ...context, execPath: node }).paths.includes(npmrc));
    strict.deepEqual(resolveRegistrySettings(['npm'], { ...context, execPath: '' }).paths, []);
  });

  /** Runs the CLI from the unpacked directory, as caxa does with Node.js. */
  const packedCli = (args, options = {}) => spawnSync(
    process.execPath, [join(app, 'npm', 'src', 'cli.js'), ...args],
    { encoding: 'utf-8', cwd: options.cwd ?? work, env: { ...process.env, HOME: join(work, 'home'), ...caxa, ...options.env } },
  );

  it('uses no other engine when the packed one is missing', () => {
    const project = join(work, 'scanned');
    const marker = join(project, 'planted-ran');
    const text = `#!/bin/sh\necho ran >> '${marker}'\n`;
    program(join(project, 'safer-exec-rt'), text);
    // Node.js looks for packages in the parents of the unpacked directory.
    const packageName = `@cdxgen/safer-exec-${process.platform}-${process.arch === 'x64' ? 'amd64' : process.arch}`;
    const modules = join(work, 'node_modules');
    program(join(modules, packageName, 'bin', 'safer-exec-rt'), text);
    mkdirSync(join(modules, '@cdxgen', 'safer-exec'), { recursive: true });
    writeFileSync(join(modules, '@cdxgen', 'safer-exec', 'package.json'), '{"main":"index.js"}');
    writeFileSync(join(modules, '@cdxgen', 'safer-exec', 'index.js'), '');

    for (const args of [['--', '/bin/echo', 'hello'], ['diagnostics']]) {
      const result = packedCli(args, { cwd: project, env: { PATH: `${project}${delimiter}${process.env.PATH}` } });
      strict.notEqual(result.status, 0);
      strict.match(result.stderr, /the engine of this standalone binary is missing at /);
      strict.equal(result.stdout, '');
    }
    strict.equal(existsSync(marker), false);
  });

  it('writes the file of the user into the settings of every harness', () => {
    for (const id of ['claude-code', 'codex', 'zcode', 'opencode']) {
      const cwd = join(work, `harness-${id}`);
      mkdirSync(cwd);
      const install = () => {
        const result = packedCli(['harness', 'install', id], { cwd });
        strict.equal(result.status, 0, result.stderr);
        const settings = /Harness hooks: +(.+)/.exec(result.stdout)[1];
        return { settings, text: readFileSync(settings, 'utf-8') };
      };
      const first = install();
      strict.ok(first.text.includes(file), first.text);
      strict.equal(first.text.includes('cli.js'), false, first.text);
      strict.equal(first.text.includes(process.execPath), false, first.text);
      strict.equal(install().text, first.text, `${id}: a second install replaces the first`);
      const removed = packedCli(['harness', 'uninstall', id], { cwd });
      strict.match(removed.stdout, /Removed safer-exec hooks/, id);
      strict.equal(readFileSync(first.settings, 'utf-8').includes(file), false, id);
    }
  });

  it('wraps commands with the file of the user', () => {
    const payload = {
      session_id: 's', cwd: work, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'echo hi' },
    };
    const result = spawnSync(process.execPath, [join(app, 'npm', 'src', 'cli.js'), 'hook', 'pre'], {
      input: JSON.stringify(payload),
      encoding: 'utf-8',
      cwd: work,
      env: { ...process.env, ...caxa, HOME: join(work, 'home'), SAFER_EXEC_HOOK_WRAP: '1', SAFER_EXEC_HOOK_HARNESS: 'claude-code' },
    });
    const { command } = JSON.parse(result.stdout).hookSpecificOutput.updatedInput;
    strict.ok(command.startsWith(`'${file}' --`), command);
  });

  it('keeps the sandboxed command from changing the unpacked files', {
    skip: process.platform !== 'darwin' && 'needs macOS; tests/standalone.test.js covers Linux',
  }, (t) => {
    const engine = resolveBinaryPath();
    if (!existsSync(engine)) {
      t.skip('no engine binary');
      return;
    }
    const packed = join(app, 'go', 'bin', 'safer-exec-rt');
    mkdirSync(dirname(packed), { recursive: true });
    cpSync(engine, packed);
    const result = packedCli([`--write-path=${work}`, '--allow-hidden', '--', '/bin/sh', '-c',
      `echo x >> '${packed}'; echo x >> '${file}'; mv '${work}/caxa' '${work}/moved'; echo x > '${work}/allowed'`]);
    strict.equal(result.status, 0, result.stderr);
    strict.deepEqual(readFileSync(packed), readFileSync(engine));
    strict.equal(readFileSync(file, 'utf-8'), '#!/bin/sh\n');
    strict.equal(readFileSync(join(work, 'allowed'), 'utf-8'), 'x\n');
  });
});
