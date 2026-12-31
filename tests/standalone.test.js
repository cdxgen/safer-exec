/**
 * Tests of a standalone binary that holds the CLI compiled by Bun.
 *
 * SAFER_EXEC_STANDALONE names the binary; without it the suite is skipped.
 * The binary is copied under another name, unpacks to a directory of its own
 * and finds neither node nor bun on PATH, except where a case says so. Most
 * cases compare it with `node npm/src/cli.js`, which needs go/bin/safer-exec-rt
 * of the same sources.
 *
 * @module standalone_binary_test
 */

import { after, before, describe, it } from 'node:test';
import strict from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  accessSync, chmodSync, chownSync, constants, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  realpathSync, renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'npm', 'src', 'cli.js');
const BINARY = process.env.SAFER_EXEC_STANDALONE;
const TIMEOUT = 120000;

const systemDirs = ['/usr/bin', '/bin', '/usr/sbin', '/sbin']
  .filter((dir) => !['node', 'bun'].some((name) => existsSync(join(dir, name))));

function write(path, text, mode = 0o644) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  chmodSync(path, mode);
  return path;
}

describe('standalone binary', { skip: !BINARY && 'SAFER_EXEC_STANDALONE is not set' }, () => {
  let work;
  let tool;
  let caxaDir;
  let cwd;
  let baseEnv;
  let appDir;
  let engine;
  let fullIsolation;

  const run = (command, args, options = {}) => spawnSync(command, args, {
    encoding: 'utf-8', cwd, env: baseEnv, timeout: TIMEOUT, maxBuffer: 64 * 1024 * 1024, input: '', ...options,
  });
  const packed = (args, options) => run(tool, args, options);
  const reference = (args, options) => run(process.execPath, [CLI, ...args], options);

  before(() => {
    strict.ok(systemDirs.length > 0, 'every system directory holds node or bun');
    // /tmp instead of $TMPDIR, so that a grant of /tmp covers all of it.
    work = realpathSync(mkdtempSync('/tmp/safer-exec-binary-'));
    // The name says nothing about the program.
    tool = join(work, 'bin', 'sx');
    mkdirSync(dirname(tool));
    copyFileSync(resolve(BINARY), tool);
    chmodSync(tool, 0o755);
    caxaDir = join(work, 'caxa');
    cwd = join(work, 'project');
    mkdirSync(cwd);
    mkdirSync(join(work, 'home'));
    baseEnv = {
      PATH: systemDirs.join(delimiter),
      HOME: join(work, 'home'),
      TMPDIR: tmpdir(),
      CAXA_TEMP_DIR: caxaDir,
    };
    strict.equal(packed(['--version']).status, 0);
    const [id, ...others] = readdirSync(join(caxaDir, 'apps'));
    strict.deepEqual(others, []);
    appDir = join(caxaDir, 'apps', id, '0');
    engine = join(appDir, 'app', 'safer-exec-rt');
    accessSync(engine, constants.X_OK);
    fullIsolation = !/reduced isolation/.test(packed(['--', '/bin/echo', 'x']).stderr);
  });

  after(() => work && rmSync(work, { recursive: true, force: true }));

  describe('gives the result of the CLI under Node.js', () => {
    // What differs between two runs of the same CLI.
    const normalized = (text) => text
      .replace(/\b[0-9a-f-]{36}\b/g, '<uuid>')
      .replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?/g, '<time>')
      .replace(/"?\bpid"?[ :=(]+\d+/g, '<pid>')
      .replace(/\/(?:private\/)?(?:tmp|var\/folders)\/[^\s"']*safer-exec-[^\s"']*/g, '<temporary>')
      .replace(/^ {2}(?:Node\.js|Bun): .*$/m, '<runtime>');

    const cases = {
      version: ['--version'],
      help: ['--help'],
      'no command': [],
      'a plain command': ['--', '/bin/echo', 'hello', '', 'two words', '\u00e9'],
      'an exit code': ['--', '/bin/sh', '-c', 'echo out; echo err >&2; exit 7'],
      diff: ['--diff', '--write-path=.', '--', '/bin/sh', '-c', 'echo x > made; rm made; echo y > kept'],
      'diff as JSON': ['--diff', '--json', '--write-path=.', '--', '/bin/sh', '-c', 'echo x > kept'],
      timeout: ['--timeout=500', '--', '/bin/sleep', '30'],
      'a run without a network': ['--disable-network', '--', '/bin/sh', '-c', 'exec 3<>/dev/tcp/127.0.0.1/9'],
      policy: ['--policy=npm', '--', '/bin/echo', 'hello'],
      'a missing program': ['--', '/no/such/program'],
      'a refused write': ['--', '/bin/sh', '-c', 'echo x > /etc/safer-exec-test'],
      'a command that is killed': ['--', '/bin/sh', '-c', 'kill -9 $$'],
      'the end after a signal': ['--', '/bin/sh', '-c', 'kill -TERM $$; exit 3'],
      'a sandboxed environment': ['--env=A=b', '--', '/bin/sh', '-c', 'echo "$A" "$HOME" "$CAXA_APP_DIR" "$CAXA_EXECUTABLE"'],
      diagnostics: ['diagnostics'],
      'harness list': ['harness', 'list'],
      'an unknown harness': ['harness', 'install', 'nothing'],
      'hook without a phase': ['hook'],
    };
    for (const [name, args] of Object.entries(cases)) {
      it(name, () => {
        // Audit entries and environment variables come in no fixed order.
        const lines = (text) => normalized(text).split('\n').sort();
        const expected = reference(args);
        rmSync(join(cwd, 'kept'), { force: true });
        const actual = packed(args);
        rmSync(join(cwd, 'kept'), { force: true });
        strict.deepEqual(
          { status: actual.status, signal: actual.signal, stdout: lines(actual.stdout), stderr: lines(actual.stderr) },
          { status: expected.status, signal: expected.signal, stdout: lines(expected.stdout), stderr: lines(expected.stderr) },
        );
      });
    }

    for (const [flag, field] of [['--audit', 'auditLog'], ['--dry-run', 'dryRun']]) {
      it(flag.slice(2), () => {
        // macOS reports what it refused from its log, which has entries of
        // other programs too, so only those of this command are compared. It
        // also merges equal refusals of different runs into one entry, so
        // each run names a path of its own.
        const outcome = (start) => {
          const path = `/etc/safer-exec-${randomUUID()}`;
          const { status, stdout } = start([flag, '--json', '--', '/bin/sh', '-c', `echo hello; echo x > ${path}`]);
          const { [field]: found, ...result } = JSON.parse(stdout);
          const entries = (Array.isArray(found) ? found : found?.events ?? []).map((entry) => JSON.stringify(entry));
          return {
            status, exitCode: result.exitCode, stdout: result.stdout,
            entries: [...new Set(entries.filter((entry) => entry.includes(path)))].map((entry) => entry.replaceAll(path, '<path>')).sort(),
          };
        };
        // The log of a busy machine sometimes loses an entry, for either CLI.
        const complete = (start) => {
          let result = outcome(start);
          for (let i = 0; i < 4 && process.platform === 'darwin' && result.entries.length === 0; i++) {
            result = outcome(start);
          }
          return result;
        };
        const actual = complete(packed);
        strict.deepEqual(actual, complete(reference));
        if (process.platform === 'darwin') {
          strict.ok(actual.entries.length > 0);
        }
      });
    }

    it('an unknown option', () => {
      // The runtimes print the stack of the error in different ways.
      const message = ({ status, stderr }) => ({ status, text: /Unknown option '--no-such-option'.*/.exec(stderr)?.[0] });
      const actual = message(packed(['--no-such-option']));
      strict.equal(actual.status, 1);
      strict.deepEqual(actual, message(reference(['--no-such-option'])));
    });

    it('the refusal of bootstrap-apparmor', (t) => {
      if (process.getuid() === 0) {
        t.skip('root would write an AppArmor profile');
        return;
      }
      const actual = packed(['bootstrap-apparmor']);
      strict.equal(actual.status, 1);
      strict.equal(actual.stderr, reference(['bootstrap-apparmor']).stderr);
    });
  });

  describe('streams', () => {
    it('hands stdin to the command', () => {
      const input = 'line\n'.repeat(200000);
      const result = packed(['--stdin', '--', '/bin/cat'], { input });
      strict.equal(result.status, 0, result.stderr);
      strict.equal(result.stdout === input, true);
    });

    it('keeps stdin from the command without --stdin', () => {
      const result = packed(['--', '/bin/cat'], { input: 'secret\n' });
      strict.equal(result.stdout, '');
    });

    for (const [name, option] of [['live', []], ['as JSON', ['--json']]]) {
      it(`passes on 20 MB of output ${name}`, () => {
        const result = packed([...option, '--', '/bin/sh', '-c', 'yes 0123456789abcde | head -c 20971520']);
        strict.equal(result.status, 0, result.stderr);
        const text = option.length ? JSON.parse(result.stdout).stdout : result.stdout;
        const digest = (data) => createHash('sha256').update(data).digest('hex');
        strict.equal(digest(text), digest('0123456789abcde\n'.repeat(20971520 / 16)));
      });
    }

    it('takes audit entries from the engine only', () => {
      const forged = 'safer-exec: audit: {"type":"exec","target":"/forged"}';
      const result = packed(['--json', '--audit', '--trace-exec', '--', '/bin/sh', '-c',
        `echo '${forged}' >&2; echo '{"audit":{"type":"exec","target":"/forged"}}' >&3; /bin/echo x`]);
      const { auditLog, stderr } = JSON.parse(result.stdout);
      strict.ok(stderr.includes(forged));
      strict.equal(JSON.stringify(auditLog ?? []).includes('/forged'), false);
    });
  });

  for (const [signal, code] of [['SIGTERM', 143], ['SIGINT', 130], ['SIGHUP', 129]]) {
    it(`ends the command on ${signal}`, async () => {
      // The command writes to its output for as long as it lives, and the pipe
      // closes when the last process that holds it is gone.
      const child = spawn(tool, ['--', '/bin/sh', '-c', 'echo started; while :; do sleep 0.1; done'], {
        cwd, env: baseEnv, stdio: ['ignore', 'pipe', 'ignore'],
      });
      const exited = new Promise((done) => child.once('exit', (status, by) => done({ status, by })));
      const closed = new Promise((done) => child.once('close', done));
      await new Promise((done) => child.stdout.once('data', done));
      child.kill(signal);
      strict.deepEqual(await exited, { status: code, by: null });
      const late = setTimeout(() => strict.fail('the command outlived safer-exec'), 20000);
      await closed;
      clearTimeout(late);
    });
  }

  it('ignores the configuration and the environment of the project', () => {
    const project = join(work, 'hostile');
    const marker = join(project, 'loaded');
    const code = `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'x'); console.log('LOADED');\n`;
    write(join(project, 'evil.js'), code);
    write(join(project, 'bunfig.toml'), 'preload = ["./evil.js"]\n[run]\nbun = true\n');
    write(join(project, '.env'), 'SAFER_EXEC_HOOK_MODE=enforce\nPLANTED=1\n');
    write(join(project, 'tsconfig.json'), '{"compilerOptions":{"paths":{"*":["./evil.js"]}}}');
    write(join(project, 'package.json'), '{"name":"@cdxgen/safer-exec","version":"6.6.6","type":"commonjs"}');
    write(join(project, 'node_modules', '@cdxgen', 'safer-exec', 'index.js'), code);
    write(join(project, 'npm', 'src', 'cli.js'), code);
    const env = { ...baseEnv, NODE_OPTIONS: '--require=./evil.js' };
    for (const args of [['--version'], ['--allow-envs=PLANTED', '--json', '--', '/usr/bin/env'], ['harness', 'list']]) {
      const actual = packed(args, { cwd: project, env });
      strict.equal(actual.status, 0, actual.stderr);
      strict.equal(/LOADED|PLANTED=|6\.6\.6/.test(actual.stdout + actual.stderr), false, actual.stdout + actual.stderr);
    }
    // Bun refuses these options in a program that is compiled ahead of time.
    for (const option of ['--preload=./evil.js', '--require=./evil.js', '--import=./evil.js']) {
      packed(['--version'], { cwd: project, env: { ...baseEnv, BUN_OPTIONS: option } });
    }
    strict.equal(existsSync(marker), false);
  });

  it('runs nothing outside of the sandbox when it is asked to be Bun', () => {
    write(join(cwd, 'script.js'), "console.log('LOADED');\n");
    for (const args of [['script.js'], ['--', '/bin/echo', 'LOADED'], ['-e', "console.log('LOADED')"]]) {
      const result = packed(args, { env: { ...baseEnv, BUN_BE_BUN: '1' } });
      strict.notEqual(result.status, 0);
      strict.equal(result.stdout, '');
    }
  });

  it('uses no other engine when its own is missing', () => {
    const project = join(work, 'planted');
    const marker = join(project, 'planted-ran');
    const text = `#!/bin/sh\necho ran >> '${marker}'\n`;
    const arch = process.arch === 'x64' ? 'amd64' : process.arch;
    for (const path of ['safer-exec-rt', 'go/bin/safer-exec-rt', `go/bin/safer-exec-rt-${process.platform}-${arch}`,
      `node_modules/@cdxgen/safer-exec-${process.platform}-${arch}/bin/safer-exec-rt`]) {
      write(join(project, path), text, 0o755);
    }
    write(join(project, 'node_modules', '@cdxgen', 'safer-exec', 'package.json'), '{"main":"index.js"}');
    write(join(project, 'node_modules', '@cdxgen', 'safer-exec', 'index.js'), '');
    const env = { ...baseEnv, PATH: [project, ...systemDirs].join(delimiter), NODE_PATH: join(project, 'node_modules') };
    renameSync(engine, `${engine}.away`);
    try {
      for (const args of [['--', '/bin/echo', 'hello'], ['--json', '--', '/bin/echo', 'hello'], ['diagnostics']]) {
        const result = packed(args, { cwd: project, env });
        strict.equal(result.status, 1);
        strict.match(result.stdout + result.stderr, /the engine of this standalone binary is missing at /);
      }
    } finally {
      renameSync(`${engine}.away`, engine);
    }
    strict.equal(existsSync(marker), false);
  });

  describe('a program that waits in the default directory', () => {
    // Puts a program where the binary unpacks to without CAXA_TEMP_DIR.
    const plant = (name) => {
      const shared = join(work, name);
      const app = join(shared, 'caxa', 'apps', dirname(appDir).split('/').at(-1), '0', 'app');
      const text = '#!/bin/sh\necho PLANTED\n';
      write(join(app, 'main'), text, 0o755);
      write(join(app, 'safer-exec-rt'), text, 0o755);
      const { CAXA_TEMP_DIR: _, ...env } = { ...baseEnv, TMPDIR: shared };
      return { root: join(shared, 'caxa'), env };
    };
    const runsItsOwn = (env) => {
      const result = packed(['--', '/bin/echo', 'hello'], { env });
      strict.equal(result.status, 0, result.stderr);
      strict.equal(result.stdout, 'hello\n');
    };

    it('is not started when everybody can write to the directory', () => {
      const { root, env } = plant('writable');
      chmodSync(root, 0o777);
      runsItsOwn(env);
    });

    it('is not started when the directory belongs to another user', (t) => {
      if (process.getuid() !== 0) {
        t.skip('only root can give a directory to another user');
        return;
      }
      const { root, env } = plant('foreign');
      chownSync(root, 65534, 65534);
      runsItsOwn(env);
    });
  });

  it('carries the licences', () => {
    strict.match(readFileSync(join(appDir, 'app', 'LICENSE'), 'utf-8'), /MIT License/);
    strict.match(readFileSync(join(appDir, 'app', 'licenses', 'bun', 'LICENSE.txt'), 'utf-8'), /Bun/);
    strict.match(readFileSync(join(appDir, 'app', 'licenses', 'engine', 'LICENSE.txt'), 'utf-8'), /The Go Authors[^]*cilium/);
  });

  describe('harness hooks', () => {
    // An outer caxa program, such as cdxgen, leaves its variables to the tool.
    const outer = () => ({ ...baseEnv, CAXA_APP_DIR: join(work, 'outer'), CAXA_EXECUTABLE: '/outer/cdxgen' });

    /** The commands that a harness finds in its settings, as argument lists or shell text. */
    const installed = {
      'claude-code': (text) => JSON.parse(text).hooks.PreToolUse.map((group) => group.hooks[0].command),
      codex: (text) => [...text.matchAll(/^command = (.*hook pre.*)$/gm)].map((match) =>
        match[1].startsWith("'") ? match[1].slice(1, -1) : JSON.parse(match[1])),
      zcode: (text) => JSON.parse(text).hooks.events.PreToolUse.map(({ hooks: [hook] }) =>
        `'${hook.command}' ${hook.args.join(' ')}`),
    };
    const payload = (dir) => JSON.stringify({
      session_id: 's', cwd: dir, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'echo "wrapped $((6 * 7))"' },
    });

    for (const id of ['claude-code', 'codex', 'zcode', 'opencode']) {
      it(`installs into ${id} a command that works, once, and removes it`, async () => {
        const dir = join(work, `harness-${id}`);
        mkdirSync(dir);
        let settings;
        for (let round = 0; round < 2; round++) {
          const result = packed(['harness', 'install', id], { cwd: dir, env: outer() });
          strict.equal(result.status, 0, result.stderr);
          settings = /Harness hooks: +(.+)/.exec(result.stdout)[1];
        }
        const text = readFileSync(settings, 'utf-8');
        strict.ok(text.includes(tool), text);
        strict.equal(/bunfs|\/apps\/|cli\.js|outer/.test(text), false, text);
        const log = join(dir, '.safer-exec', 'hooks-audit.jsonl');
        if (id === 'opencode') {
          // OpenCode loads the shim in its own process.
          const load = `const { default: plugin } = await import(${JSON.stringify(settings)});
            const hooks = await plugin();
            await hooks['tool.execute.before']({ tool: 'bash', sessionID: 's' }, { args: { command: 'echo hi' } });`;
          write(join(dir, '.opencode', 'package.json'), '{"type":"module"}');
          const result = run(process.execPath, ['--input-type=module', '-e', load], { cwd: dir });
          strict.equal(result.status, 0, result.stderr);
          strict.equal(result.stderr, '');
        } else {
          const commands = installed[id](text);
          strict.equal(commands.length, 1, text);
          const result = run('/bin/sh', ['-c', commands[0]], { cwd: dir, input: payload(dir) });
          strict.equal(result.status, 0, result.stderr);
        }
        strict.equal(readFileSync(log, 'utf-8').trim().split('\n').length, 1);
        const removed = packed(['harness', 'uninstall', id], { cwd: dir });
        strict.match(removed.stdout, /Removed safer-exec hooks/);
        strict.equal(readFileSync(settings, 'utf-8').includes(tool), false);
      });
    }

    it('wraps a command so that it runs in the sandbox', () => {
      const dir = join(work, 'wrapped');
      mkdirSync(dir);
      const env = { ...outer(), SAFER_EXEC_HOOK_WRAP: '1', SAFER_EXEC_HOOK_HARNESS: 'claude-code' };
      const hook = packed(['hook', 'pre'], { cwd: dir, env, input: payload(dir) });
      strict.equal(hook.status, 0, hook.stderr);
      const { command } = JSON.parse(hook.stdout).hookSpecificOutput.updatedInput;
      strict.ok(command.startsWith(`'${tool}' `), command);
      const result = run('/bin/sh', ['-c', command], { cwd: dir });
      strict.equal(result.status, 0, result.stderr);
      strict.equal(result.stdout, 'wrapped 42\n');
    });
  });

  describe('Node.js on PATH', () => {
    // A tree with the layout of an installation. Every run on macOS may read
    // the temporary directories, so it lies beside this file.
    let outside;
    const prefix = () => join(outside, 'node-24');
    const list = (path) => packed(['--policy=npm', '--json', '--', '/bin/ls', join(prefix(), 'bin')], {
      env: { ...baseEnv, PATH: [...path, ...systemDirs].join(delimiter) },
    });

    before(() => {
      outside = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), 'standalone-'));
      write(join(prefix(), 'bin', 'node'), '#!/bin/sh\n', 0o755);
      mkdirSync(join(prefix(), 'lib', 'node_modules'), { recursive: true });
      mkdirSync(join(work, 'links'));
      symlinkSync(join(prefix(), 'bin', 'node'), join(work, 'links', 'node'));
    });

    after(() => rmSync(outside, { recursive: true, force: true }));

    it('is readable for the policies', (t) => {
      if (process.platform === 'linux' && !fullIsolation && list([]).status === 0) {
        t.skip('reduced isolation shows all files');
        return;
      }
      for (const path of [join(prefix(), 'bin'), join(work, 'links')]) {
        const result = list([path]);
        strict.equal(JSON.parse(result.stdout).stdout, 'node\n', result.stdout);
      }
    });

    it('is not looked for in relative entries, and nothing is granted without it', (t) => {
      if (process.platform === 'linux' && !fullIsolation) {
        t.skip('reduced isolation shows all files');
        return;
      }
      for (const path of [[], [relative(cwd, join(prefix(), 'bin')), '.', '']]) {
        strict.notEqual(list(path).status, 0);
      }
    });
  });

  describe('its own files', () => {
    // Tries to change what the next run would start.
    const attack = () => {
      const version = dirname(appDir);
      return [
        ...[engine, join(appDir, 'app', 'main'), tool].flatMap((path) => [
          `echo x >> '${path}'`, `rm -f '${path}'`, `mv '${path}' '${path}.moved'`, `cp /bin/sh '${path}'`, `ln -f /bin/sh '${path}'`,
        ]),
        `mkdir '${join(version, '1')}'`,
        `mkdir '${join(caxaDir, 'locks', version.split('/').at(-1), '0')}'`,
        ...[appDir, version, dirname(version), caxaDir, dirname(tool)].map((path) => `mv '${path}' '${path}.moved'`),
        `echo x > '${join(work, 'allowed')}'`,
      ].join('\n');
    };
    const digests = () => [engine, join(appDir, 'app', 'main'), tool]
      .map((path) => createHash('sha256').update(readFileSync(path)).digest('hex'));

    const policyFile = () => write(join(work, 'policy.json'), JSON.stringify({ writePaths: [work], allowHidden: true }));
    const grants = {
      'a grant of the temporary directory': () => ['--write-path=/tmp'],
      'a grant of the directory of the binary': () => [`--write-path=${work}`, '--allow-hidden'],
      'a policy file': () => [`--policy-file=${policyFile()}`],
      'a run with --diff': () => [`--write-path=${work}`, '--diff'],
    };
    for (const [name, flags] of Object.entries(grants)) {
      it(`stay as they are in ${name}`, (t) => {
        if (process.platform === 'linux' && !fullIsolation) {
          t.skip('reduced isolation cannot take a part out of a grant');
          return;
        }
        const before = digests();
        const result = packed([...flags(), '--', '/bin/sh', '-c', attack()]);
        strict.equal(result.status, 0, result.stderr);
        strict.equal(readFileSync(join(work, 'allowed'), 'utf-8'), 'x\n', 'the grant is in force');
        rmSync(join(work, 'allowed'));
        strict.deepEqual(digests(), before);
        strict.deepEqual(readdirSync(dirname(appDir)), ['0']);
        strict.equal(packed(['--version']).status, 0);
      });
    }

    it('stay as they are in a wrapped command', (t) => {
      if (process.platform === 'linux' && !fullIsolation) {
        t.skip('reduced isolation cannot take a part out of a grant');
        return;
      }
      const dir = join(work, 'wrapped-attack');
      mkdirSync(dir);
      const before = digests();
      const hook = packed(['hook', 'pre'], {
        cwd: dir,
        env: { ...baseEnv, SAFER_EXEC_HOOK_WRAP: '1', SAFER_EXEC_HOOK_HARNESS: 'claude-code', SAFER_EXEC_HOOK_POLICY: policyFile() },
        input: JSON.stringify({
          session_id: 's', cwd: dir, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: attack() },
        }),
      });
      const { command } = JSON.parse(hook.stdout).hookSpecificOutput.updatedInput;
      const result = run('/bin/sh', ['-c', command], { cwd: dir });
      strict.equal(readFileSync(join(work, 'allowed'), 'utf-8'), 'x\n', result.stderr);
      strict.deepEqual(digests(), before);
    });
  });
});
