/**
 * Integration tests for the full SaferExec pipeline.
 *
 * Tests the complete flow: policy → DNS resolution → Go binary → sandboxed
 * execution. Uses test fixtures (mock directories, config files) to verify
 * that sandboxed commands work correctly in realistic scenarios.
 *
 * @module integration_test
 */

import { describe, it, before } from 'node:test';
import strict from 'node:assert/strict';
import { mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SaferExec } from '../npm/src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Test fixture directory
const FIXTURE_DIR = join(__dirname, 'fixtures');
const FIXTURE_OUTPUT = join(FIXTURE_DIR, 'output');
// A checkout below a hidden directory, such as a git worktree, is out of reach
// of the sandbox by default.
const IN_HIDDEN_DIR = /[\\/]\.[^\\/]/.test(FIXTURE_DIR);

/**
 * Set up test fixtures: create directories and files needed for tests.
 */
function setupFixtures() {
  // Create fixture directories
  mkdirSync(FIXTURE_DIR, { recursive: true });
  mkdirSync(FIXTURE_OUTPUT, { recursive: true });

  // Create a mock package.json for NPM tests
  writeFileSync(
    join(FIXTURE_DIR, 'package.json'),
    JSON.stringify({
      name: 'test-pkg',
      version: '1.0.0',
      dependencies: {
        chalk: '^5.0.0',
      },
    })
  );

  // Create a mock requirements.txt for Python tests
  writeFileSync(
    join(FIXTURE_DIR, 'requirements.txt'),
    'requests>=2.28\n'
  );

  // Create a mock pom.xml for Maven tests
  writeFileSync(
    join(FIXTURE_DIR, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
    <project>
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.test</groupId>
      <artifactId>test-project</artifactId>
      <version>1.0-SNAPSHOT</version>
    </project>`
  );

  // Create a mock Cargo.toml for Rust tests
  writeFileSync(
    join(FIXTURE_DIR, 'Cargo.toml'),
    `[package]
name = "test-project"
version = "0.1.0"
edition = "2021"

[dependencies]`
  );
}

/**
 * Clean up test fixtures.
 */
function cleanupFixtures() {
  rmSync(FIXTURE_DIR, { recursive: true, force: true });
}

describe('Integration Tests', () => {
  before(() => {
    setupFixtures();
  });

  describe('Basic sandboxed execution', () => {
    it('should run echo with sandbox', async () => {
      const result = await new SaferExec()
        .run('echo', ['sandboxed output']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('sandboxed output'),
        'should capture stdout'
      );
    });

    it('should run multiple commands in sequence', async () => {
      const results = await Promise.all([
        new SaferExec().run('echo', ['cmd1']),
        new SaferExec().run('echo', ['cmd2']),
        new SaferExec().run('echo', ['cmd3']),
      ]);

      for (const result of results) {
        strict.equal(result.exitCode, 0, 'each command should succeed');
      }
    });

    it('should run shell commands', async () => {
      const result = await new SaferExec()
        .run('sh', ['-c', 'echo "shell output" && date']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('shell output'),
        'should capture shell output'
      );
    });
  });

  describe('Device nodes', () => {
    it('should allow writing and redirecting to /dev/null', async () => {
      const result = await new SaferExec()
        .disableNetwork()
        .run('/bin/sh', ['-c', 'echo x > /dev/null && echo y >> /dev/null && echo z 2>/dev/null && dd if=/dev/zero bs=4 count=1 2>/dev/null | wc -c']);
      strict.equal(result.exitCode, 0, `stderr: ${result.stderr}`);
      strict.ok(result.stdout.includes('z'), `stdout: ${result.stdout}`);
      strict.ok(result.stdout.trim().endsWith('4'), `expected 4 bytes from /dev/zero, got: ${result.stdout}`);
    });
  });

  describe('Environment isolation', () => {
    it('should pass environment variables to sandbox', async () => {
      const result = await new SaferExec()
        .env('SANDBOX_TEST', 'hello_from_sandbox')
        .run('sh', ['-c', 'echo $SANDBOX_TEST']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('hello_from_sandbox'),
        'should have access to environment variable'
      );
    });

    it('should override environment variables', async () => {
      const result = await new SaferExec()
        .env('CUSTOM_PATH', '/custom/path')
        .run('sh', ['-c', 'echo $CUSTOM_PATH']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('/custom/path'),
        'should use overridden variable'
      );
    });

    it('should not leak environment variables', async () => {
      // Set a variable in the parent process
      process.env.SECRET_KEY = 'super_secret';

      const result = await new SaferExec()
        .allowEnvs('SECRET_KEY')
        .env('SECRET_KEY', 'sandboxed_secret')
        .run('sh', ['-c', 'echo $SECRET_KEY']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('sandboxed_secret'),
        'should use sandboxed value, not parent value'
      );

      delete process.env.SECRET_KEY;
    });
  });

  describe('Policy integration', () => {
    it('should apply npm policy and run echo', async () => {
      const result = await new SaferExec()
        .applyPolicy('npm')
        .run('echo', ['npm policy applied']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('npm policy applied'),
        'should capture output'
      );
    });

    it('should apply pypi policy and run echo', async () => {
      const result = await new SaferExec()
        .applyPolicy('pypi')
        .run('echo', ['pypi policy applied']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
    });

    it('should apply maven policy and run echo', async () => {
      const result = await new SaferExec()
        .applyPolicy('maven')
        .run('echo', ['maven policy applied']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
    });

    it('should apply cargo policy and run echo', async () => {
      const result = await new SaferExec()
        .applyPolicy('cargo')
        .run('echo', ['cargo policy applied']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
    });

    it('should merge policy with user overrides', async () => {
      const result = await new SaferExec()
        .applyPolicy('npm')
        .env('CUSTOM_VAR', 'custom_value')
        .run('printenv', ['CUSTOM_VAR']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('custom_value'),
        'should have user override'
      );
    });
  });

  describe('File operations', () => {
    it('should write to allowed paths', async () => {
      const outputPath = join(FIXTURE_OUTPUT, 'test.txt');

      const result = await new SaferExec()
        .writePaths(FIXTURE_OUTPUT)
        .allowHidden(IN_HIDDEN_DIR)
        .run('sh', ['-c', `echo "written content" > ${outputPath}`]);

      strict.equal(result.exitCode, 0, 'should exit with code 0');

      const content = readFileSync(outputPath, 'utf-8');
      strict.ok(
        content.includes('written content'),
        'should write to allowed path'
      );
    });

    it('should read from allowed paths', async () => {
      const inputPath = join(FIXTURE_DIR, 'package.json');

      const result = await new SaferExec()
        .readPaths(FIXTURE_DIR)
        .allowHidden(IN_HIDDEN_DIR)
        .run('sh', ['-c', `cat ${inputPath}`]);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.includes('test-pkg'),
        'should read from allowed path'
      );
    });
  });

  describe('Network resolution', () => {
    it('should resolve hosts before execution', async () => {
      const result = await new SaferExec()
        .allowHosts('github.com', 'google.com')
        .run('echo', ['hosts resolved']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
    });

    it('should handle unresolvable hosts gracefully', async () => {
      const result = await new SaferExec()
        .allowHosts('nonexistent-host-example.local')
        .run('echo', ['hosts resolved']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
    });
  });

  describe('Working directory', () => {
    it('should execute in specified working directory', async () => {
      const result = await new SaferExec()
        .workingDir('/')
        .run('sh', ['-c', 'pwd']);

      strict.equal(result.exitCode, 0, 'should exit with code 0');
      strict.ok(
        result.stdout.trim() === '/',
        'should be in root directory'
      );
    });
  });

  describe('TraceLibraries (LD_AUDIT / DYLD observability)', () => {
    it('should complete successfully with traceLibraries enabled', async () => {
      const result = await new SaferExec()
        .traceLibraries()
        .run('sh', ['-c', 'echo trace-test-ok']);

      strict.equal(result.exitCode, 0, 'should exit with 0 when trace-libraries is on');
      strict.ok(
        result.stdout.includes('trace-test-ok'),
        `expected command output, got: ${result.stdout}`
      );
    });

    const untraced = process.platform === 'openbsd' && 'the OpenBSD engine traces nothing';
    it('should report the trace-libraries diagnostic as an engine message', { skip: untraced }, async () => {
      const result = await new SaferExec()
        .traceLibraries()
        .run('sh', ['-c', 'echo trace-diag-check']);

      strict.equal(result.exitCode, 0);
      // Engine messages travel on the report channel; the command's forged
      // "safer-exec:" lines would stay in stderr.
      strict.ok(
        Array.isArray(result.messages) &&
          result.messages.some((m) => m.level === 'info' && m.text.includes('trace-libraries')),
        `expected a trace-libraries message, got: ${JSON.stringify(result.messages)}`
      );
    });

    it('should capture lib-load events from LD_AUDIT on Linux', async () => {
      if (process.platform !== 'linux') {
        return; // LD_AUDIT is Linux-only; macOS uses Seatbelt audit
      }
      const result = await new SaferExec()
        .traceLibraries()
        .enableAudit()
        .workingDir(FIXTURE_DIR)
        .readPaths([FIXTURE_DIR])
        .allowHidden(IN_HIDDEN_DIR)
        .run('node', ['trace_fixture.js']);

      strict.equal(result.exitCode, 0);
      strict.ok(result.stdout.includes('trace-fixture-run'), `expected fixture output, got: ${result.stdout}`);

      // With precompiled SO support, LD_AUDIT must emit lib-load JSON events.
      strict.ok(
        result.auditLog && result.auditLog.length > 0,
        'expected auditLog to be populated'
      );

      const libLoads = result.auditLog.filter(e => e.type === 'lib-load');
      strict.ok(
        libLoads.length > 0,
        `expected lib-load entries in auditLog, got types: ${JSON.stringify(result.auditLog.map(e => e.type))}`
      );

      // Verify that libc or similar system libraries were tracked
      const hasLibc = libLoads.some(entry => entry.target && (entry.target.includes('libc.so') || entry.target.includes('musl')));
      strict.ok(
        hasLibc,
        `expected libc.so or musl to be in the tracked library loads, got: ${JSON.stringify(libLoads.map(e => e.target))}`
      );
    });

    it('should keep lib-load events out of a redirected stderr and still capture them', async () => {
      if (process.platform !== 'linux') {
        return; // LD_AUDIT is Linux-only
      }
      const outFile = join(FIXTURE_OUTPUT, 'redirected-stderr.txt');
      rmSync(outFile, { force: true });
      const result = await new SaferExec()
        .traceLibraries()
        .suppressLibLoadStderr(true)
        .enableAudit()
        .writePaths([FIXTURE_OUTPUT])
        .allowHidden(IN_HIDDEN_DIR)
        .run('/bin/sh', ['-c', `ls /safer-exec-no-such-path > ${outFile} 2>&1`]);

      const redirected = readFileSync(outFile, 'utf-8');
      strict.ok(!redirected.includes('lib-load'), `lib-load events leaked into the program's stderr: ${redirected}`);
      strict.ok(redirected.includes('safer-exec-no-such-path'), `expected the ls error in the file, got: ${redirected}`);
      // ls runs after the shell redirected fd 2; its loads must still arrive.
      const libLoads = (result.auditLog || []).filter(e => e.type === 'lib-load');
      strict.ok(
        libLoads.some(e => e.target && e.target.includes('libc.so')),
        `expected libc.so lib-load events, got: ${JSON.stringify(libLoads.map(e => e.target))}`
      );
    });

    it('should support chaining traceLibraries with other options', async () => {
      const exec = new SaferExec()
        .traceLibraries()
        .maxMemory(256)
        .enableAudit();

      const result = await exec.run('sh', ['-c', 'echo chained']);

      strict.equal(result.exitCode, 0);
      strict.ok(result.stdout.includes('chained'));
    });
  });
});
