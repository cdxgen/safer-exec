/**
 * The denial report, run through the real engine.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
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
    const file = join(folder(t), 'refused');
    const result = await sandbox().run('/bin/sh', hidden(file));
    assert.equal(result.exitCode, 0, result.stderr);
    assert.ok(!existsSync(file));
    const { coverage, note } = result.denialReport;
    if (coverage === 'none') {
      assert.equal(result.denials, null);
      assert.ok(note);
      return;
    }
    assert.equal(coverage, 'logged', note);
    const entry = result.denials.find((d) => d.path === file);
    assert.ok(entry, JSON.stringify(result.denials));
    assert.equal(entry.operation, 'file-write');
    assert.equal(entry.confidence, 'reported');
    assert.ok(entry.process);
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
    assert.notEqual(result.denialReport.coverage, 'none');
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

  it('writes the report to a file from the CLI', { skip }, (t) => {
    const dir = folder(t);
    const out = join(dir, 'denials.json');
    const run = spawnSync(process.execPath,
      [cli, `--denials-output-file=${out}`, '--', '/bin/sh', ...hidden(join(dir, 'refused'))], { encoding: 'utf-8' });
    assert.equal(run.status, 0, run.stderr);
    const report = JSON.parse(readFileSync(out, 'utf-8'));
    assert.equal(report.coverage, platform() === 'darwin' ? 'logged' : 'none', report.note);
    assert.equal(report.denials === null, report.coverage === 'none');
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
