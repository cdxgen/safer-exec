/**
 * The noDefaultTmp option, run through the real engine on macOS.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { platform, tmpdir } from 'node:os';
import { join } from 'node:path';

import { SaferExec } from './index.js';

const skip = platform() !== 'darwin';

const SCRIPT = 'echo x > "$1/out" && echo written; echo x > "$TMPDIR/own" && echo tmpdir; echo "$TMPDIR"';

/** A project below /tmp that the sandbox may only read. */
function project(t) {
  const dir = mkdtempSync('/tmp/safer-exec-project-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

describe('noDefaultTmp', () => {
  it('is in the config only when asked for', async () => {
    const plain = await new SaferExec()._buildConfig('true', []);
    assert.equal(plain.config.noDefaultTmp, false);
    const set = await new SaferExec({ noDefaultTmp: true })._buildConfig('true', []);
    assert.equal(set.config.noDefaultTmp, true);
  });

  it('is applied from a policy file', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'safer-exec-policy-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const file = join(dir, 'policy.json');
    writeFileSync(file, JSON.stringify({ noDefaultTmp: true }));
    const { config } = await new SaferExec().applyPolicyFile(file)._buildConfig('true', []);
    assert.equal(config.noDefaultTmp, true);
  });

  it('keeps a project below /tmp read-only', { skip }, async (t) => {
    const dir = project(t);
    const exec = () => new SaferExec().readPaths(dir);
    const before = await exec().run('/bin/sh', ['-c', SCRIPT, 'sh', dir]);
    assert.match(before.stdout, /^written$/m);
    rmSync(join(dir, 'out'));

    const result = await exec().noDefaultTmp().run('/bin/sh', ['-c', SCRIPT, 'sh', dir]);
    assert.doesNotMatch(result.stdout, /^written$/m, result.stderr);
    assert.match(result.stdout, /^tmpdir$/m, result.stderr);
    assert.ok(!existsSync(join(dir, 'out')));
    const own = result.stdout.trim().split('\n').at(-1);
    assert.match(own, /safer-exec-tmp-/);
    assert.ok(!existsSync(own), 'the private TMPDIR was left behind');
  });

  it('is modeled by the filesystem view', { skip }, (t) => {
    const dir = project(t);
    const exec = new SaferExec().readPaths(dir);
    assert.ok(exec.filesystemView().writeRoots.includes('/private/tmp'));
    const without = exec.noDefaultTmp().filesystemView();
    assert.ok(!without.writeRoots.includes('/private/tmp'));
    assert.ok(exec.isPathVisible(dir));
  });
});
