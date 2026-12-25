import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openOutput, writeOutput } from './outputs.js';

function folder(t) {
  const dir = mkdtempSync(join(tmpdir(), 'safer-exec-outputs-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

describe('report files of the CLI', () => {
  it('replaces the content, on Windows too', (t) => {
    const path = join(folder(t), 'report.json');
    writeFileSync(path, 'an earlier report, which is longer');
    const file = openOutput(path);
    try {
      assert.equal(readFileSync(path, 'utf-8'), 'an earlier report, which is longer');
      assert.equal(writeOutput(file, 'first, longer'), true);
      assert.equal(writeOutput(file, 'second'), true);
      assert.equal(readFileSync(path, 'utf-8'), 'second');
    } finally {
      closeSync(file.fd);
    }
  });

  it('makes a missing file', (t) => {
    const path = join(folder(t), 'report.json');
    closeSync(openOutput(path).fd);
    assert.equal(readFileSync(path, 'utf-8'), '');
  });

  it('reports a failed write without throwing', (t) => {
    const path = join(folder(t), 'report.json');
    writeFileSync(path, 'kept');
    const file = { path, fd: openSync(path, 'r') };
    const warnings = [];
    t.mock.method(process.stderr, 'write', (text) => warnings.push(text));
    try {
      assert.equal(writeOutput(file, 'new'), false);
    } finally {
      closeSync(file.fd);
    }
    assert.match(warnings.join(''), /could not be written/);
  });
});
