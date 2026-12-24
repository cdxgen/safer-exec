/**
 * Unit tests for the runner module (runner.js).
 *
 * @module runner_test
 */

import { describe, it } from 'node:test';
import strict from 'node:assert/strict';
import { dirname } from 'node:path';
import { resolveBinaryPath, run, runPipe, readStructuredFile, createReportParser, engineExitCode, engineSpawnOptions, messageText, REPORT_FD } from './runner.js';

const baseReadPaths = process.platform === 'darwin'
  ? ['/bin', '/usr', '/System', '/dev', '/private', dirname(process.execPath)]
  : ['/bin', '/usr', '/lib', '/lib64', dirname(process.execPath)];

function createConfig(overrides) {
  return {
    env: {},
    readPaths: baseReadPaths,
    writePaths: [],
    allowHosts: [],
    allowIPs: [],
    disableNetwork: false,
    maxMemoryMB: 0,
    workingDir: '',
    ...overrides
  };
}

describe('run', () => {
  it('should execute a simple echo command', async () => {
    const result = await run(createConfig({ cmd: 'echo', args: ['hello from test'] }));
    strict.equal(result.exitCode, 0, `should exit with code 0. STDERR: ${result.stderr}`);
    strict.ok(result.stdout.includes('hello from test'));
  });

  it('should capture stderr', async () => {
    const result = await run(createConfig({ cmd: 'sh', args: ['-c', 'echo "stderr message" >&2'] }));
    strict.equal(result.exitCode, 0);
    strict.ok(result.stderr.includes('stderr message'));
  });

  it('should return non-zero exit code for failing command', async () => {
    const result = await run(createConfig({ cmd: 'sh', args: ['-c', 'exit 42'] }));
    strict.equal(result.exitCode, 42);
  });

  // 132, 137 and 153 are SIGILL, SIGKILL and SIGXFSZ.
  for (const [signal, code] of [['ILL', 132], ['KILL', 137], ['XFSZ', 153], ['TERM', 143]]) {
    it(`should report a command killed by SIG${signal} as ${code}`, async () => {
      // The command is PID 1 of its namespace on Linux, so it kills a child.
      const args = ['-c', `sh -c 'kill -${signal} $$'; exit $?`];
      const result = await run(createConfig({ cmd: 'sh', args }));
      strict.equal(result.exitCode, code, `STDERR: ${result.stderr}`);
      strict.equal(result.timedOut, false);
      const piped = await runPipe(createConfig({ cmd: 'sh', args }), { stdout: null, stderr: null });
      strict.equal(piped.exitCode, code);
    });
  }

  // `unshare` uses 126 and 127 for a program it cannot run.
  for (const code of [126, 127]) {
    it(`should run a command that exits with ${code} only once`, async () => {
      const result = await run(createConfig({ cmd: 'sh', args: ['-c', `echo ran; exit ${code}`] }));
      strict.equal(result.exitCode, code, `STDERR: ${result.stderr}`);
      strict.equal(result.stdout, 'ran\n');
    });
  }

  it('should report an engine that was killed itself as a failure', () => {
    strict.equal(engineExitCode(0, null, false), 0);
    strict.equal(engineExitCode(137, null, false), 137);
    strict.equal(engineExitCode(null, 'SIGKILL', false), 137);
    strict.equal(engineExitCode(null, 'SIGKILL', true), 1);
    strict.equal(engineExitCode(143, null, true), 1);
    strict.equal(engineExitCode(143, null, false), 143);
  });

  it('should pass environment variables', async () => {
    const result = await run(createConfig({ cmd: 'sh', args: ['-c', 'echo $TEST_VAR'], env: { TEST_VAR: 'sandboxed_value' } }));
    strict.equal(result.exitCode, 0);
    strict.ok(result.stdout.includes('sandboxed_value'));
  });
});

describe('runPipe', () => {
  it('should stream real-time stdout and exit correctly', async () => {
    let output = '';
    const stdoutMock = {
      write(chunk) {
        output += chunk.toString();
      }
    };
    const result = await runPipe(
      createConfig({ cmd: 'echo', args: ['pipe test line'] }),
      { stdout: stdoutMock }
    );
    strict.equal(result.exitCode, 0);
    strict.ok(output.includes('pipe test line'));
  });
});
describe('report channel', () => {
  it('splits audit entries and results across chunk boundaries', () => {
    const audits = [];
    const parser = createReportParser((e) => audits.push(e));
    const lines = [
      '{"report":1}',
      '{"audit":{"type":"lib-load","target":"/lib/libc.so.6"}}',
      '{"audit":{"type":"nothing"}}',
      'not json',
      '{"result":"FSDIFF","data":{"added":[{"path":"/tmp/a"}]}}',
      '{"result":"PROFILE","data":"(version 1)\\n(deny default)"}',
      '{"result":"CRYPTO","data":{"ciphers":[]}}',
      '{"result":"UNKNOWN","data":1}',
    ].join('\n');
    for (let i = 0; i < lines.length; i += 7) {
      parser.push(Buffer.from(lines.slice(i, i + 7)));
    }
    parser.end();
    strict.equal(parser.opened, true);
    strict.deepEqual(audits, [{ type: 'lib-load', target: '/lib/libc.so.6' }]);
    strict.deepEqual(parser.results.fsDiff, { added: [{ path: '/tmp/a' }] });
    strict.equal(parser.results.profile, '(version 1)\n(deny default)');
    strict.deepEqual(parser.results.crypto, { ciphers: [] });
    strict.equal(parser.results.learnedPolicy, null);
  });

  it('notices an engine that never opened the channel', () => {
    const parser = createReportParser(() => {});
    parser.push('{"audit":{"type":"lib-load","target":"/x"}}\n');
    parser.end();
    strict.equal(parser.opened, false);
  });

  it('passes the channel to the engine as stdio[3]', () => {
    strict.equal(REPORT_FD, 3);
    strict.equal(engineSpawnOptions().stdio[REPORT_FD], 'pipe');
  });
});

describe('engine messages', () => {
  it('parses message records and ignores malformed ones', () => {
    const parser = createReportParser(() => {});
    parser.push([
      '{"report":1}',
      '{"message":{"level":"warning","text":"could not apply memory limit (RLIMIT_AS)"}}',
      '{"message":{"level":"error","text":"sandbox setup failed"}}',
      '{"message":{"level":"info","text":"egress proxy listening on 127.0.0.1:43125"}}',
      '{"message":{"level":"warning"}}',
      '{"message":{"text":"no level"}}',
      '{"message":"broken"}',
      'safer-exec: warning: spoofed by the command itself',
    ].join('\n') + '\n');
    parser.end();
    strict.deepEqual(parser.results.messages, [
      { level: 'warning', text: 'could not apply memory limit (RLIMIT_AS)' },
      { level: 'error', text: 'sandbox setup failed' },
      { level: 'info', text: 'egress proxy listening on 127.0.0.1:43125' },
    ]);
  });

  it('renders message records as the stderr lines the engine printed before the report channel', () => {
    strict.equal(messageText({ level: 'warning', text: 'low memory' }), 'safer-exec: warning: low memory\n');
    strict.equal(messageText({ level: 'info', text: 'listening' }), 'safer-exec: listening\n');
    strict.equal(messageText({ level: 'error', text: 'setup failed' }), 'safer-exec: setup failed\n');
  });

  it('returns engine warnings in result.messages while a spoofed stderr line stays in stderr', async () => {
    const result = await run(createConfig({
      cmd: 'sh',
      args: ['-c', 'echo "safer-exec: warning: spoofed line" >&2; echo "safer-exec: sandbox setup failed: spoofed" >&2'],
      env: { NPM_TOKEN: 'not-a-real-token' },
      allowEnvs: ['NPM_TOKEN'],
    }));
    strict.equal(result.exitCode, 0);
    strict.ok(result.stderr.includes('safer-exec: warning: spoofed line'), 'spoofed line stays in stderr');
    strict.ok(!result.stderr.includes('sensitive environment variables'), 'engine warnings stay off stderr');
    strict.ok(
      Array.isArray(result.messages) &&
        result.messages.some((m) => m.level === 'warning' && m.text.includes('sensitive environment variables detected: NPM_TOKEN')),
      `expected the sensitive-env warning, got: ${JSON.stringify(result.messages)}`
    );
    strict.ok(
      !result.messages.some((m) => m.text.includes('spoofed')),
      'the command cannot forge a message record'
    );
  });

  it('forwards messages to the stderr stream as they arrive on the channel', async () => {
    const chunks = [];
    const stderrMock = { write(chunk) { chunks.push(chunk.toString()); } };
    const result = await runPipe(createConfig({ cmd: 'true', maxMemoryMB: 512 }), { stderr: stderrMock });
    strict.equal(result.exitCode, 0);
    const joined = chunks.join('');
    if (process.platform === 'darwin') {
      // macOS cannot apply RLIMIT_AS; the engine's warning is forwarded.
      strict.ok(joined.includes('safer-exec: warning: could not apply memory limit (RLIMIT_AS)'), `expected forwarded warning, got: ${joined}`);
      strict.ok(Array.isArray(result.messages) && result.messages.some((m) => m.level === 'warning'));
    }
    // Either platform: nothing the command wrote to stderr is mistaken for an engine message.
    strict.ok(!result.messages.some((m) => m.text.includes('spoofed')));
  });
});
