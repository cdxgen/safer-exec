/**
 * The denial report, run through the real engine.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { platform, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { SaferExec } from './index.js';
import { createReportParser, resolveBinaryPath } from './runner.js';

const cli = join(dirname(fileURLToPath(import.meta.url)), 'cli.js');
const skip = platform() === 'win32' || !existsSync(resolveBinaryPath() ?? '');

/** A write that the sandbox refuses and the command hides behind exit code 0. */
const hidden = (file) => ['-c', 'echo x > "$1" 2>/dev/null; true', 'sh', file];

function folder(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'safer-exec-denials-')));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Whether the log of macOS shows a refusal, asked without the engine. */
function logWorks() {
  const tag = `safer-exec-test-${randomUUID()}`;
  const profile = `(version 1)(allow default)(deny file-read-data (literal "/private/etc/hosts") (with message "${tag}"))`;
  spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '/bin/cat', '/etc/hosts']);
  const { stdout } = spawnSync('/usr/bin/log',
    ['show', '--last', '1m', '--predicate', `processID == 0 AND eventMessage CONTAINS "${tag}"`], { encoding: 'utf-8' });
  return Boolean(stdout?.includes('Sandbox: cat'));
}

/**
 * Get a report that shows the refusal of a write. The kernel of macOS drops
 * reports when it is busy, and then the engine says that it cannot tell or
 * the list lacks the entry, so a few runs are allowed there. The test fails
 * when none has the refusal although the log works, and is skipped when the
 * log does not work either.
 *
 * @param {Object} t - The test context
 * @param {(file: string) => Object|Promise<Object>} attempt - Has the write
 *   to `file` refused and returns the report, with its `denials`
 * @returns {Promise<Object|undefined>} The entry, or undefined when the test
 *   is skipped or the platform has no such report
 */
async function refusedWrite(t, attempt) {
  const seen = [];
  for (let run = 0; run < (platform() === 'darwin' ? 4 : 1); run++) {
    const file = join(folder(t), 'refused');
    const { coverage, note, denials } = await attempt(file);
    assert.ok(!existsSync(file));
    if (coverage === 'none') {
      assert.equal(denials, null);
      assert.ok(note);
    } else {
      assert.equal(coverage, 'logged', note);
    }
    const entry = denials?.find((d) => d.path === file);
    if (entry) {
      return entry;
    }
    seen.push({ coverage, note, denials });
  }
  if (platform() !== 'darwin') {
    assert.equal(seen[0].coverage, 'none', JSON.stringify(seen));
    return undefined;
  }
  assert.ok(!logWorks(), JSON.stringify(seen));
  t.skip('the log of this Mac shows no refusals');
  return undefined;
}

const sandbox = () => new SaferExec().readPaths('/usr', '/bin', '/lib', '/lib64').reportDenials();

describe('reportDenials', () => {
  it('reads the report from its channel', () => {
    const parser = createReportParser(() => {});
    parser.push('{"result":"DENIALS","data":{"coverage":"logged","denials":[]}}\n');
    assert.deepEqual(parser.results.denialReport, { coverage: 'logged', denials: [] });
  });

  it('adds nothing to a result that did not ask', { skip }, async () => {
    const result = await new SaferExec().run('/bin/sh', ['-c', 'true']);
    assert.ok(!('denials' in result) && !('denialReport' in result));
  });

  it('says whether it can tell', { skip }, async (t) => {
    const entry = await refusedWrite(t, async (file) => {
      const result = await sandbox().run('/bin/sh', hidden(file));
      assert.equal(result.exitCode, 0, result.stderr);
      return { ...result.denialReport, denials: result.denials };
    });
    if (entry) {
      assert.equal(entry.operation, 'file-write');
      assert.equal(entry.confidence, 'reported');
      assert.ok(entry.process);
    }
  });

  it('lists what the egress proxy refused', { skip }, async () => {
    const ask = `
      const proxy = new URL(process.env.HTTPS_PROXY);
      require('node:http').request({ host: proxy.hostname, port: proxy.port, method: 'CONNECT',
        path: 'refused.invalid:443', headers: { host: 'refused.invalid:443' } })
        .on('connect', (res, socket) => { socket.destroy(); }).on('error', () => {}).end();
    `;
    const node = dirname(dirname(process.execPath));
    const result = await new SaferExec().readPaths(node, '/usr', '/bin', '/lib', '/lib64', '/etc')
      .allowHidden().allowHosts('allowed.invalid').proxyEgress().reportDenials()
      .run(process.execPath, ['-e', ask]);
    assert.equal(result.exitCode, 0, result.stderr);
    // The proxy reports to the engine itself, so its entries are there even
    // when the refusals of the sandbox cannot be told.
    assert.ok(result.denials, JSON.stringify(result.denialReport));
    const entry = result.denials.find((d) => d.source === 'egress-proxy');
    assert.ok(entry, JSON.stringify(result));
    assert.deepEqual([entry.operation, entry.host, entry.port], ['network-connect', 'refused.invalid', 443]);
  });

  it('writes the report to a file and keeps the exit status on Windows', {
    skip: platform() !== 'win32' ? 'Windows only' : !existsSync(resolveBinaryPath() ?? '') && 'no engine binary',
  }, (t) => {
    const out = join(folder(t), 'denials.json');
    const plain = spawnSync(process.execPath, [cli, '--', 'cmd.exe', '/c', 'exit 7'], { encoding: 'utf-8' });
    if (plain.status !== 7) {
      // No container can be made on this host.
      t.skip(plain.stderr);
      return;
    }
    const run = spawnSync(process.execPath,
      [cli, `--denials-output-file=${out}`, '--', 'cmd.exe', '/c', 'exit 7'], { encoding: 'utf-8' });
    assert.equal(run.status, 7, run.stderr);
    assert.ok(JSON.parse(readFileSync(out, 'utf-8')).coverage);
  });

  it('writes the report to a file from the CLI', { skip }, async (t) => {
    await refusedWrite(t, (file) => {
      const out = join(dirname(file), 'denials.json');
      const run = spawnSync(process.execPath,
        [cli, `--denials-output-file=${out}`, '--', '/bin/sh', ...hidden(file)], { encoding: 'utf-8' });
      assert.equal(run.status, 0, run.stderr);
      return JSON.parse(readFileSync(out, 'utf-8'));
    });
  });

  it('does not follow a link that the command puts in place of the report', { skip }, (t) => {
    const dir = folder(t);
    const work = join(dir, 'work');
    const outside = join(dir, 'outside');
    mkdirSync(work);
    writeFileSync(outside, 'kept');
    const out = join(work, 'denials.json');
    const run = spawnSync(process.execPath,
      [cli, '-w', work, `--denials-output-file=${out}`, '--', '/bin/sh', '-c', '/bin/rm -f "$1"; /bin/ln -s "$2" "$1"', 'sh', out, outside],
      { encoding: 'utf-8' });
    assert.equal(readFileSync(outside, 'utf-8'), 'kept');
    assert.match(run.stderr, /was replaced during the run/);
  });
});
