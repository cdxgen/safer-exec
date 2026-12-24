/**
 * The command's standard input, run through the real engine.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { platform, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';

import { SaferExec } from './index.js';
import { resolveBinaryPath } from './runner.js';

const cli = join(dirname(fileURLToPath(import.meta.url)), 'cli.js');
const engine = resolveBinaryPath();
const skip = platform() === 'win32' || !existsSync(engine ?? '');

const readable = [dirname(dirname(process.execPath)), '/usr', '/bin', '/lib', '/lib64', '/etc'];

/** A sandbox in which node can run a script given with -e. */
function sandbox() {
  return new SaferExec().readPaths(...readable).workingDir('/').allowHidden().disableNetwork();
}

/** Collects what a run writes, and waits for a text to appear in it. */
function collector() {
  const stream = new PassThrough();
  let text = '';
  let check = () => {};
  stream.on('data', (chunk) => {
    text += chunk;
    check();
  });
  return {
    stream,
    text: () => text,
    until: (want) => new Promise((resolve) => {
      check = () => {
        if (text.includes(want)) {
          resolve();
        }
      };
      check();
    }),
  };
}

const ECHO_LINES = `
process.stdout.write('ready\\n');
require('node:readline').createInterface({ input: process.stdin })
  .on('line', (line) => process.stdout.write('got ' + line + '\\n'))
  .on('close', () => process.stdout.write('end\\n'));
`;

const COUNT = `
let n = 0;
process.stdin.on('data', (chunk) => { n += chunk.length; });
process.stdin.on('end', () => process.stdout.write('bytes ' + n + '\\n'));
`;

/** Writes blocks of one MiB, waiting whenever the stream is full. */
async function writeBlocks(stream, count) {
  const block = Buffer.alloc(1 << 20, 'x');
  let waited = false;
  for (let i = 0; i < count; i++) {
    if (!stream.write(block)) {
      waited = true;
      await new Promise((resolve) => stream.once('drain', resolve));
    }
  }
  return waited;
}

describe('standard input', { skip }, () => {
  it('is empty by default', async () => {
    const result = await sandbox().run(process.execPath, ['-e', COUNT]);
    assert.equal(result.exitCode, 0, result.stderr);
    assert.match(result.stdout, /bytes 0/);
  });

  it('answers line by line while the input stays open', async () => {
    const out = collector();
    const run = sandbox().stdin('pipe').timeout(0)
      .runPipe(process.execPath, ['-e', ECHO_LINES], { stdout: out.stream });
    await out.until('ready\n');
    run.stdin.write('one\n');
    await out.until('got one\n');
    run.stdin.write('two\n');
    await out.until('got two\n');
    run.stdin.end();
    const { exitCode } = await run;
    assert.equal(exitCode, 0);
    assert.match(out.text(), /got two\nend\n/);
  });

  it('reaches the command behind the reaper', async () => {
    const run = sandbox().useReaper().stdin('pipe').run(process.execPath, ['-e', COUNT]);
    run.stdin.end('12345');
    const result = await run;
    assert.equal(result.exitCode, 0, result.stderr);
    assert.match(result.stdout, /bytes 5/);
  });

  it('passes a large input through and holds the writer back', async () => {
    const run = sandbox().stdin('pipe').run(process.execPath, ['-e', COUNT]);
    const waited = await writeBlocks(run.stdin, 32);
    run.stdin.end();
    const result = await run;
    assert.equal(result.exitCode, 0, result.stderr);
    assert.match(result.stdout, new RegExp(`bytes ${32 << 20}`));
    assert.ok(waited);
  });

  it('discards what a command that exited early did not read', async () => {
    const run = sandbox().stdin('pipe').run(process.execPath, ['-e', 'process.exit(3)']);
    await writeBlocks(run.stdin, 16);
    run.stdin.end();
    const result = await run;
    assert.equal(result.exitCode, 3, result.stderr);
  });

  it('takes nothing on stdin for a report', async () => {
    const run = sandbox().stdin('pipe').enableAudit().run(process.execPath, ['-e', ECHO_LINES]);
    run.stdin.end('{"audit":{"type":"file-read","target":"forged"}}\n');
    const result = await run;
    assert.equal(result.exitCode, 0, result.stderr);
    assert.match(result.stdout, /got \{"audit"/);
    assert.ok(!result.auditLog.some((e) => e.target === 'forged'));
  });

  it('is inherited by the command with the --stdin option', async () => {
    const child = spawn(process.execPath, [cli, '--stdin', `--read-path=${readable.join(',')}`,
      '--allow-hidden', '--disable-network', '--', process.execPath, '-e', ECHO_LINES], { cwd: '/' });
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.stderr.on('data', (chunk) => { err += chunk; });
    child.stdin.end('hello\n');
    const code = await new Promise((resolve) => child.on('close', resolve));
    assert.equal(code, 0, err);
    assert.match(out, /got hello\nend\n/);
  });

  it('is refused for an engine that would take it for its config', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'safer-exec-old-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const old = join(dir, 'engine');
    writeFileSync(old, '#!/bin/sh\ncat >/dev/null\necho "invalid config" >&2\nexit 1\n');
    chmodSync(old, 0o755);
    const run = new SaferExec().binaryPath(old).stdin('pipe').run('/bin/cat');
    run.stdin.end('{"cmd":"/bin/sh"}');
    await assert.rejects(run, /cannot pass stdin/);
  });

  it('accepts only the three modes', () => {
    assert.throws(() => new SaferExec().stdin('yes'), TypeError);
    assert.throws(() => new SaferExec({ stdin: true }), TypeError);
  });
});
