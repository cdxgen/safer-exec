/**
 * How long a run lasts: the timeout, and the end of the calling process.
 *
 * @module lifetime_test
 */

import { describe, it, before, after } from 'node:test';
import strict from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { PassThrough } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { SaferExec } from './index.js';
import { run, runPipe } from './runner.js';

const here = dirname(fileURLToPath(import.meta.url));
const runnerUrl = new URL('./runner.js', import.meta.url).href;
const cliPath = join(here, 'cli.js');
const posix = process.platform !== 'win32';
const readPaths = process.platform === 'darwin'
  ? ['/bin', '/usr', '/System', '/dev', '/private']
  : ['/bin', '/usr', '/lib', '/lib64', '/dev'];

/** What a fake engine answers when it is asked for its contracts. */
const describeAnswer = `if (process.argv[2] === '--describe') {
  console.log(JSON.stringify({ contracts: [1, 2] }));
  process.exit(0);
}`;

let dir;
let fakeEngine;
let markers = 0;

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'safer-exec-lifetime-'));
  // Stands in for an engine whose command left its process group: the process
  // it starts holds the output pipes and is not reached by the group kill.
  fakeEngine = join(dir, 'engine.mjs');
  writeFileSync(fakeEngine, `#!${process.execPath}
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
${describeAnswer}
const config = JSON.parse(readFileSync(0, 'utf-8'));
const held = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 20000)', config.marker],
  { detached: true, stdio: ['ignore', 'inherit', 'inherit', 'inherit'] });
held.unref();
process.stdout.write('partial\\n');
setTimeout(() => {}, 20000);
`);
  chmodSync(fakeEngine, 0o755);
});

after(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** A text that is unique to one run and names a duration for `sleep`. */
function newMarker() {
  markers += 1;
  return `30.${process.pid}${markers}`;
}

/** The running processes that have `text` in their command line. */
function processesWith(text) {
  if (existsSync('/proc/self/cmdline')) {
    return readdirSync('/proc').filter((pid) => {
      if (!/^\d+$/.test(pid)) {
        return false;
      }
      try {
        return readFileSync(`/proc/${pid}/cmdline`, 'utf-8').replaceAll('\0', ' ').includes(text);
      } catch {
        return false;
      }
    }).map(Number);
  }
  return execFileSync('ps', ['-axww', '-o', 'pid=,command='], { encoding: 'utf-8' })
    .split('\n').filter((line) => line.includes(text)).map((line) => parseInt(line, 10));
}

function killAll(text) {
  for (const pid of processesWith(text)) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {}
  }
}

async function until(condition, what) {
  const deadline = Date.now() + 15000;
  while (!condition()) {
    strict.ok(Date.now() < deadline, `timed out waiting until ${what}`);
    await sleep(50);
  }
}

describe('timeout', { skip: !posix }, () => {
  it('settles run() when a process outside the group holds the pipes', async () => {
    const marker = newMarker();
    try {
      const start = Date.now();
      const result = await run({ marker }, { binaryPath: fakeEngine, timeout: 1500 });
      strict.ok(Date.now() - start < 8000, 'run() did not settle after the timeout');
      strict.equal(result.timedOut, true);
      strict.equal(result.stdout, 'partial\n');
    } finally {
      killAll(marker);
    }
  });

  it('settles runPipe() and ends the stream it pipes to', async () => {
    const marker = newMarker();
    const stdout = new PassThrough();
    let text = '';
    stdout.on('data', (chunk) => { text += chunk; });
    const ended = once(stdout, 'end');
    try {
      const start = Date.now();
      const result = await runPipe({ marker }, { binaryPath: fakeEngine, timeout: 1500, stdout, stderr: null });
      await ended;
      strict.ok(Date.now() - start < 8000, 'runPipe() did not settle after the timeout');
      strict.equal(result.timedOut, true);
      strict.equal(text, 'partial\n');
    } finally {
      killAll(marker);
    }
  });

  it('settles a real run whose command has its own session', async () => {
    const marker = newMarker();
    try {
      const start = Date.now();
      const result = await new SaferExec()
        .readPaths(...readPaths)
        .newSession()
        .dieWithParent(false)
        .timeout(1500)
        .run('sh', ['-c', `sleep ${marker}; true`]);
      strict.ok(Date.now() - start < 10000, 'run() did not settle after the timeout');
      strict.equal(result.timedOut, true);
      strict.equal(result.exitCode, 1);
    } finally {
      killAll(marker);
    }
  });

  it('tells an exit code of 124 from a timeout', async () => {
    const result = await new SaferExec().readPaths(...readPaths).run('sh', ['-c', 'exit 124']);
    strict.equal(result.timedOut, false);
    strict.equal(result.exitCode, 124);
  });

  it('asks the engine to stop before killing it', { skip: !['linux', 'darwin', 'openbsd'].includes(process.platform) }, async () => {
    const engine = join(dir, 'stops.mjs');
    writeFileSync(engine, `#!${process.execPath}
${describeAnswer}
process.on('SIGTERM', () => { process.stdout.write('cleaned up\\n'); process.exit(143); });
setTimeout(() => {}, 20000);
`);
    chmodSync(engine, 0o755);
    const result = await run({ dieWithParent: true }, { binaryPath: engine, timeout: 1500 });
    strict.equal(result.stdout, 'cleaned up\n');
    strict.equal(result.timedOut, true);
    strict.equal(result.exitCode, 1);
  });

  it('treats 0 as no timeout', async () => {
    const result = await new SaferExec().readPaths(...readPaths).timeout(0).run('sleep', ['2.5']);
    strict.equal(result.timedOut, false);
    strict.equal(result.exitCode, 0, result.stderr);
  });
});

describe('exit of the calling process', { skip: !posix }, () => {
  /** Starts a run in a Node.js process of its own, which exits when told to. */
  async function runThenExit(config, options) {
    const call = `run(${JSON.stringify(config)}, ${JSON.stringify(options)});`;
    // One line, so that `ps` lists this process on one line too.
    const script = [
      `import { run } from ${JSON.stringify(runnerUrl)};`, call, call,
      `process.stdin.once('data', () => {`,
      `process.stdout.write(String(process.listenerCount('exit'))); process.exit(0); });`,
    ].join(' ');
    const node = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['pipe', 'pipe', 'inherit'] });
    let listeners = '';
    node.stdout.on('data', (chunk) => { listeners += chunk; });
    const exit = async () => {
      node.stdin.write('go\n');
      await once(node, 'close');
      strict.equal(listeners, config.dieWithParent === false ? '0' : '1', 'exit listeners of two runs');
    };
    // The command line of this process holds the marker and the engine's path.
    const others = (text) => processesWith(text).filter((pid) => pid !== node.pid);
    return { exit, others };
  }

  for (const dieWithParent of [true, false]) {
    it(`${dieWithParent ? 'ends' : 'leaves'} the engine with dieWithParent ${dieWithParent}`, async () => {
      const marker = newMarker();
      try {
        const { exit, others } = await runThenExit({ marker, dieWithParent }, { binaryPath: fakeEngine });
        const engines = () => others(fakeEngine).length;
        await until(() => engines() === 2 && others(marker).length === 2, 'the engines run');
        await exit();
        if (dieWithParent) {
          await until(() => engines() === 0, 'the engines have ended');
        } else {
          await sleep(500);
          strict.equal(engines(), 2);
        }
      } finally {
        killAll(marker);
        killAll(fakeEngine);
      }
    });
  }

  it('ends the command of a real run', async () => {
    const marker = newMarker();
    try {
      const config = {
        cmd: 'sh', args: ['-c', `sleep ${marker}; true`], readPaths, env: {},
        dieWithParent: true, newSession: true,
      };
      const { exit, others } = await runThenExit(config, {});
      await until(() => others(`sleep ${marker}`).length >= 2, 'the commands run');
      await exit();
      await until(() => processesWith(marker).length === 0, 'the commands have ended');
    } finally {
      killAll(marker);
    }
  });

  for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]]) {
    it(`ends the run of the CLI on ${signal}`, async () => {
      const marker = newMarker();
      const reads = readPaths.flatMap((path) => ['-r', path]);
      const cli = spawn(process.execPath, [cliPath, ...reads, '--', 'sh', '-c', `sleep ${marker}; true`],
        { stdio: 'ignore' });
      try {
        // The command line of the CLI holds the marker as well.
        const others = () => processesWith(`sleep ${marker}`).filter((pid) => pid !== cli.pid);
        await until(() => others().length >= 2, 'the command runs');
        const exited = once(cli, 'exit');
        cli.kill(signal);
        const [status] = await exited;
        strict.equal(status, code);
        await until(() => others().length === 0, 'the command has ended');
      } finally {
        cli.kill('SIGKILL');
        killAll(marker);
      }
    });
  }
});
