/**
 * The contract with the engine: the cases and reports of the contract folder,
 * and what the runner makes of the engine's answers.
 *
 * @module contract_test
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { noEngine } from './effective-config.testing.js';
import { SaferExec } from './index.js';
import { createReportParser, engineConfigText, resolveBinaryPath, run } from './runner.js';

const packageRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const contractDir = join(packageRoot, '..', 'contract');
const goPlatform = process.platform === 'win32' ? 'windows' : process.platform;

/** A directory outside the temporary one, which a run can write. */
function folder(t) {
  const dir = mkdtempSync(join(packageRoot, 'contract-run-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** `text` with the placeholders of a case, escaped for a JSON string. */
function expand(text, places) {
  return text.replace(/\$\{(dir|work)\}/g, (_, name) => JSON.stringify(places[name]).slice(1, -1));
}

/** Whether `got` has what `want` asks for, as the README of the cases says. */
function holds(got, want) {
  if (Array.isArray(want)) {
    return Array.isArray(got) && (want.length > 0 || got.length === 0) &&
      want.every((value) => got.some((element) => holds(element, value)));
  }
  if (want !== null && typeof want === 'object') {
    return got !== null && typeof got === 'object' &&
      Object.entries(want).every(([name, value]) => holds(got[name], value));
  }
  return got === want;
}

describe('contract cases', { skip: noEngine }, () => {
  const cases = join(contractDir, 'cases');
  for (const file of readdirSync(cases).filter((name) => name.endsWith('.json'))) {
    const source = readFileSync(join(cases, file), 'utf-8');
    const { name, platform } = JSON.parse(source);
    it(name, { skip: platform !== 'any' && platform !== goPlatform && `for ${platform}` }, (t) => {
      const dir = folder(t);
      const work = join(dir, 'work');
      for (const sub of ['private', 'work', 'out']) {
        mkdirSync(join(dir, sub), { mode: 0o700 });
      }
      for (const [path, content] of [['file', 'x'], ['.hidden', 'x'], ['report', ''], ['out/report', '']]) {
        writeFileSync(join(dir, path), content, { mode: 0o600 });
      }
      const places = { dir, work };
      const entry = JSON.parse(expand(source, places));
      const config = join(dir, 'private', 'config.json');
      writeFileSync(config, JSON.parse(source).configText === undefined
        ? JSON.stringify(entry.config)
        : expand(JSON.parse(source).configText, places), { mode: 0o600 });
      const result = spawnSync(resolveBinaryPath(), ['--check-config', `--config-file=${config}`],
        { cwd: work, encoding: 'utf-8' });
      if (entry.error) {
        assert.equal(result.status, 125, result.stderr);
        assert.equal(result.stdout, '');
        assert.ok(result.stderr.includes('invalid config'), result.stderr);
        if (entry.error.field) {
          assert.ok(result.stderr.includes(`field "${entry.error.field}"`), result.stderr);
        }
        return;
      }
      assert.equal(result.status, 0, result.stderr);
      const got = JSON.parse(result.stdout);
      for (const [field, want] of Object.entries(entry.effective ?? {})) {
        assert.ok(holds(got[field], want), `${field} = ${JSON.stringify(got[field])}`);
      }
      for (const [field, values] of Object.entries(entry.lacks ?? {})) {
        for (const value of values) {
          const present = Array.isArray(got[field]) ? got[field].includes(value) : value in (got[field] ?? {});
          assert.ok(!present, `${field} holds ${value}`);
        }
      }
    });
  }
});

describe('contract reports', () => {
  const reports = join(contractDir, 'reports');
  for (const file of readdirSync(reports).filter((name) => name.endsWith('.jsonl'))) {
    const want = JSON.parse(readFileSync(join(reports, file.slice(0, -1)), 'utf-8'));
    // The runner reads how a run ended. It does not judge a report as a whole.
    it(want.description, { skip: want.error && 'a report that a client refuses' }, () => {
      const parser = createReportParser(() => {});
      parser.push(readFileSync(join(reports, file)));
      assert.deepEqual(parser.exit, want.exit);
    });
  }
});

describe('the config sent to the engine', () => {
  it('asks for contract 2 and holds no null', () => {
    const wire = JSON.parse(engineConfigText(
      { cmd: 'x', policyFilePath: null, env: { A: null, B: 'b' }, lockFiles: [{ path: '/a', exclusive: undefined }] },
      'pipe',
    ));
    assert.equal(wire.contract, 2);
    assert.equal(wire.stdin, 'inherit');
    assert.ok(!('policyFilePath' in wire));
    assert.deepEqual(wire.env, { A: '', B: 'b' });
  });

  it('sends the grants as they were given, and the Node.js folders', async () => {
    const { config } = await new SaferExec()
      .readPaths('missing-folder')
      .blockExec('./tool', 'sh')
      ._buildConfig('./run', []);
    const cwd = process.cwd();
    assert.ok(config.readPaths.includes(join(cwd, 'missing-folder')));
    assert.ok(config.readPaths.includes(dirname(process.execPath)));
    assert.equal(config.cmd, join(cwd, 'run'));
    assert.deepEqual(config.blockExec.slice(0, 2), [join(cwd, 'tool'), 'sh']);
    assert.ok(!('RUNNING_IN_SAFER_EXEC_SANDBOX' in config.env));
  });
});

describe('the exit status of a run', { skip: noEngine || (process.platform === 'win32' && 'uses sh') }, () => {
  const sandbox = () => new SaferExec().readPaths('/bin', '/usr', '/lib', '/lib64');

  it('keeps the 125 of the command', async () => {
    const result = await sandbox().run('/bin/sh', ['-c', 'exit 125']);
    assert.equal(result.exitCode, 125, result.stderr);
  });

  it('is 1 when the command cannot be started', async () => {
    const result = await sandbox().run('safer-exec-no-such-command');
    assert.equal(result.exitCode, 1, result.stderr);
    assert.ok(result.messages.some((m) => m.level === 'error'), JSON.stringify(result.messages));
  });

  it('is 1 when the engine refuses the config', async () => {
    const result = await run({ cmd: 'sh', readPaths: ['relative'] });
    assert.equal(result.exitCode, 1);
    assert.match(result.messages.map((m) => m.text).join('\n'), /invalid config: field "readPaths\[0\]"/);
  });
});

describe('an engine without contract 2', { skip: process.platform === 'win32' && 'uses sh' }, () => {
  for (const [what, script] of [
    ['that reads every argument as nothing', '#!/bin/sh\ncat >/dev/null\nexit 1\n'],
    ['that lists only contract 1', '#!/bin/sh\necho \'{"contracts":[1]}\'\n'],
  ]) {
    it(`is given no config: one ${what}`, async (t) => {
      const dir = folder(t);
      const engine = join(dir, 'engine');
      writeFileSync(engine, script);
      chmodSync(engine, 0o755);
      await assert.rejects(run({ cmd: 'true' }, { binaryPath: engine }), /older than this package/);
    });
  }
});
