/**
 * Tests for the registry-settings preset.
 *
 * Every test runs against a temporary HOME and a replaced environment, so no
 * configuration of the person running the tests is read.
 *
 * @module registry_settings_test
 */

import { after, afterEach, beforeEach, describe, it } from 'node:test';
import strict from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SaferExec } from './index.js';
import {
  REGISTRY_FAMILIES,
  parseRegistrySetting,
  resolveRegistrySettings,
} from './policies/registrySettings.js';

const skipSandbox = process.platform === 'win32' ? 'needs POSIX tools' : false;
const here = dirname(fileURLToPath(import.meta.url));
const hostEnv = { ...process.env };
const hostCwd = process.cwd();

// Outside the temporary directories and without a hidden component, so that
// only the sandbox's grants decide what is readable.
const base = mkdtempSync(join(here, '..', 'registry-test-'));
const home = join(base, 'home');
const project = join(base, 'project');

function write(path, content = 'content\n') {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
  return path;
}

/** Replace the environment with PATH, HOME and the given variables. */
function setEnv(vars = {}) {
  for (const key of Object.keys(process.env)) {
    delete process.env[key];
  }
  Object.assign(process.env, { PATH: hostEnv.PATH, HOME: home, USERPROFILE: home }, vars);
}

function sandbox(policy) {
  const exec = new SaferExec().workingDir(project).timeout(20000);
  return policy ? exec.applyPolicy(policy) : exec;
}

/** The environment a real child process receives. */
async function childEnv(exec) {
  const result = await exec.run('/usr/bin/env', []);
  strict.equal(result.exitCode, 0, result.stderr);
  return Object.fromEntries(result.stdout.split('\n').filter(Boolean).map((line) => {
    const eq = line.indexOf('=');
    return [line.slice(0, eq), line.slice(eq + 1)];
  }));
}

const url = (name) => `https://${name}.corp.invalid/`;

const CASES = [
  {
    family: 'npm',
    policy: 'npm',
    vars: {
      npm_config_registry: url('npm'),
      'npm_config_@acme:registry': url('npm'),
      'npm_config_//npm.corp.invalid/:_authToken': 'npm-token',
      NPM_CONFIG_STRICT_SSL: 'true',
    },
  },
  {
    family: 'pnpm',
    policy: 'pnpm',
    vars: { npm_config_registry: url('pnpm'), 'pnpm_config_@acme:registry': url('pnpm') },
  },
  {
    family: 'yarn',
    policy: 'yarn',
    vars: { YARN_NPM_REGISTRY_SERVER: url('yarn'), YARN_NPM_AUTH_TOKEN: 'yarn-token' },
  },
  {
    family: 'bun',
    policy: 'bun',
    vars: { BUN_CONFIG_REGISTRY: url('bun'), BUN_CONFIG_TOKEN: 'bun-token' },
  },
  {
    family: 'python (pip)',
    policy: 'pypi',
    vars: {
      PIP_INDEX_URL: 'https://user:secret@pip.corp.invalid/simple',
      PIP_EXTRA_INDEX_URL: url('pip-extra'),
      PIP_TRUSTED_HOST: 'pip.corp.invalid',
    },
  },
  {
    family: 'python (uv, Poetry, PDM, Pipenv)',
    policy: 'uv',
    vars: {
      UV_DEFAULT_INDEX: url('uv'),
      UV_INDEX_CORP_PASSWORD: 'uv-password',
      POETRY_REPOSITORIES_CORP_URL: url('poetry'),
      POETRY_HTTP_BASIC_CORP_PASSWORD: 'poetry-password',
      PDM_PYPI_URL: url('pdm'),
      PIPENV_PYPI_MIRROR: url('pipenv'),
    },
  },
  {
    family: 'maven',
    policy: 'maven',
    vars: {
      MAVEN_OPTS: '-Dhttps.proxyHost=proxy.corp.invalid',
      MVNW_REPOURL: url('maven'),
      MVNW_PASSWORD: 'maven-password',
    },
    appended: ['MAVEN_OPTS'],
  },
  {
    family: 'gradle',
    policy: 'maven',
    vars: {
      GRADLE_OPTS: '-Dhttps.proxyHost=proxy.corp.invalid',
      ORG_GRADLE_PROJECT_corpRepoUrl: url('gradle'),
      ORG_GRADLE_PROJECT_corpPassword: 'gradle-password',
    },
    appended: ['GRADLE_OPTS'],
  },
  {
    family: 'go',
    policy: 'gomod',
    vars: {
      GOPROXY: url('go'),
      GOPRIVATE: 'git.example.invalid/*',
      GONOPROXY: 'git.corp.invalid/*',
      GONOSUMDB: 'git.corp.invalid/*',
      GOSUMDB: 'off',
      GOINSECURE: 'git.corp.invalid/*',
      GOTOOLCHAIN: 'local',
      GOFLAGS: '-mod=vendor -trimpath',
    },
  },
  {
    family: 'cargo',
    policy: 'cargo',
    vars: {
      CARGO_REGISTRIES_CORP_INDEX: `sparse+${url('cargo')}`,
      CARGO_REGISTRIES_CORP_TOKEN: 'cargo-token',
      CARGO_REGISTRY_DEFAULT: 'corp',
    },
  },
  {
    family: 'nuget',
    policy: 'nuget',
    vars: {
      NuGetPackageSourceCredentials_corp: 'Username=user;Password=secret',
      RestoreSources: `${url('nuget')}v3/index.json`,
    },
  },
  {
    family: 'rubygems',
    policy: 'rubygems',
    vars: {
      BUNDLE_GEMS__CORP__INVALID: 'user:secret',
      'BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/': url('gems'),
    },
  },
  {
    family: 'composer',
    policy: 'composer',
    vars: { COMPOSER_AUTH: '{"http-basic":{"composer.corp.invalid":{"username":"u","password":"p"}}}' },
  },
];

/** Settings that run a program, load code or are not about registries. */
const DANGEROUS = {
  npm_config_script_shell: '/bin/evil',
  npm_config_node_options: '--require=evil',
  npm_config_git: '/bin/evil',
  npm_config_shell: '/bin/evil',
  npm_config_ignore_scripts: 'false',
  NPM_CONFIG_SCRIPT_SHELL: '/bin/evil',
  YARN_YARN_PATH: '/bin/evil',
  YARN_PLUGINS: 'evil',
  YARN_ENABLE_SCRIPTS: 'true',
  PIP_PYTHON: '/bin/evil',
  PIP_KEYRING_PROVIDER: 'subprocess',
  UV_PYTHON: '/bin/evil',
  UV_KEYRING_PROVIDER: 'subprocess',
  CARGO_BUILD_RUSTC_WRAPPER: '/bin/evil',
  CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER: '/bin/evil',
  CARGO_REGISTRIES_CORP_CREDENTIAL_PROVIDER: '/bin/evil',
  RUSTC_WRAPPER: '/bin/evil',
  MAVEN_OPTS: '-javaagent:/tmp/evil.jar',
  GRADLE_OPTS: '-javaagent:/tmp/evil.jar',
  MAVEN_ARGS: 'exec:exec -Dmaven.ext.class.path=/tmp/evil.jar',
  ORG_GRADLE_PROJECT_buildScript: 'evil',
  GOFLAGS: '-toolexec=/bin/evil -exec=/bin/evil -ldflags=-extld=/bin/evil',
  GOAUTH: 'sh -c evil',
  GOTOOLCHAIN: '/bin/evil',
  BUNDLE_BUILD__NOKOGIRI: '--with-cc=/bin/evil',
  BUNDLE_LOCAL__RACK: '/tmp/evil',
  BUNDLE_GEMFILE: '/tmp/evil',
  BUNDLE_PATH__SYSTEM: 'true',
  GEM_HOME: '/tmp/evil',
  GEM_PATH_EVIL: '/tmp/evil',
  COMPOSER_BINARY: '/bin/evil',
  NUGET_PLUGIN_PATHS: '/bin/evil',
  NUGET_CREDENTIALPROVIDERS_PATH: '/bin/evil',
  NODE_OPTIONS: '--require=evil',
  LD_PRELOAD: '/tmp/evil.so',
  DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
  PYTHONPATH: '/tmp/evil',
  RUBYOPT: '-revil',
  GIT_SSH_COMMAND: '/bin/evil',
};

const UNRELATED = {
  AWS_SECRET_ACCESS_KEY: 'aws-secret',
  GITHUB_TOKEN: 'github-token',
  NPM_TOKEN: 'npm-token',
  DATABASE_URL: 'postgres://db.corp.invalid',
};

beforeEach(() => {
  rmSync(home, { recursive: true, force: true });
  rmSync(project, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  process.chdir(project);
  setEnv();
});

afterEach(() => {
  process.chdir(hostCwd);
  setEnv(hostEnv);
});

after(() => rmSync(base, { recursive: true, force: true }));

describe('registry settings reach a sandboxed child', { skip: skipSandbox }, () => {
  for (const { family, policy, vars, appended = [] } of CASES) {
    it(`${family}: settings arrive with the preset on`, async () => {
      setEnv(vars);
      const env = await childEnv(sandbox(policy));
      for (const [name, value] of Object.entries(vars)) {
        if (appended.includes(name)) {
          strict.ok(env[name]?.endsWith(value), `${name} should end with the caller's options, got ${env[name]}`);
        } else {
          strict.equal(env[name], value, name);
        }
      }
    });

    it(`${family}: settings do not arrive with the preset off`, async () => {
      setEnv(vars);
      const env = await childEnv(sandbox(policy).registrySettings(false));
      for (const [name, value] of Object.entries(vars)) {
        strict.ok(!env[name]?.includes(value), `${name} should not arrive`);
      }
    });
  }

  it('gives each policy only its own family and no unrelated secrets', async () => {
    const all = Object.assign({}, ...CASES.map((c) => c.vars));
    setEnv({ ...all, ...UNRELATED });
    const own = (...families) => Object.keys(Object.assign({}, ...CASES
      .filter((c) => families.includes(c.family)).map((c) => c.vars)));
    const expectations = {
      npm: own('npm', 'pnpm').filter((n) => !n.startsWith('pnpm_')),
      pypi: own('python (pip)', 'python (uv, Poetry, PDM, Pipenv)'),
      maven: own('maven', 'gradle'),
      cargo: own('cargo'),
      gomod: own('go'),
      composer: own('composer'),
    };
    for (const [policy, expected] of Object.entries(expectations)) {
      const env = await childEnv(sandbox(policy));
      for (const name of Object.keys({ ...all, ...UNRELATED })) {
        const arrived = env[name] !== undefined && env[name].includes(all[name] ?? UNRELATED[name]);
        strict.equal(arrived, expected.includes(name), `${policy} policy: ${name}`);
      }
    }
  });

  it('never re-admits code-running settings, even under the cdxgen policy', async () => {
    // The dynamic loader would act on its own variables in the test process's
    // children, so those are checked against the preset alone below.
    const settable = Object.fromEntries(Object.entries({ ...DANGEROUS, ...UNRELATED })
      .filter(([name]) => !/^(?:LD|DYLD)_/.test(name)));
    setEnv(settable);
    const env = await childEnv(sandbox('cdxgen'));
    for (const [name, value] of Object.entries(settable)) {
      strict.ok(!env[name]?.includes(value), `${name} must not arrive, got ${env[name]}`);
    }
  });

  it('keeps the routing parts of mixed variables', async () => {
    setEnv({
      MAVEN_OPTS: '-javaagent:/tmp/evil.jar -Dhttp.proxyHost=proxy.corp.invalid -XX:OnOutOfMemoryError=evil',
      GRADLE_OPTS: '-Dorg.gradle.daemon=true -Djavax.net.ssl.trustStorePassword=changeit',
      GOFLAGS: '-toolexec=/bin/evil -mod=vendor "-tags=a b"',
    });
    const maven = await childEnv(sandbox('maven'));
    strict.equal(maven.MAVEN_OPTS, '-Xmx512m -Dhttp.proxyHost=proxy.corp.invalid');
    strict.equal(
      maven.GRADLE_OPTS,
      '-Xmx512m -Dorg.gradle.daemon=false -Dorg.gradle.welcome=never -Djavax.net.ssl.trustStorePassword=changeit',
    );
    const go = await childEnv(sandbox('gomod'));
    strict.equal(go.GOFLAGS, "-mod=vendor '-tags=a b'");
  });
});

describe('project configuration that names code', { skip: skipSandbox }, () => {
  it('is left out by the yarn and pnpm policies only', async () => {
    strict.equal((await childEnv(sandbox('yarn'))).YARN_IGNORE_PATH, '1');
    strict.equal((await childEnv(sandbox('pnpm'))).npm_config_ignore_pnpmfile, 'true');
    const all = await childEnv(sandbox('cdxgen'));
    strict.equal(all.YARN_IGNORE_PATH, undefined);
    strict.equal(all.npm_config_ignore_pnpmfile, undefined);
  });
});

describe('Go settings', { skip: skipSandbox }, () => {
  it('uses the policy defaults when the caller sets nothing', async () => {
    const env = await childEnv(sandbox('gomod'));
    strict.equal(env.GOPROXY, 'https://proxy.golang.org,direct');
    strict.equal(env.GOSUMDB, 'sum.golang.org');
    strict.equal(env.GOFLAGS, '-mod=mod');
  });

  it('keeps GOPRIVATE and a private GOPROXY unchanged', async () => {
    setEnv({ GOPRIVATE: 'git.example.invalid/*', GOPROXY: 'https://goproxy.corp.invalid,off' });
    const env = await childEnv(sandbox('gomod'));
    strict.equal(env.GOPRIVATE, 'git.example.invalid/*');
    strict.equal(env.GOPROXY, 'https://goproxy.corp.invalid,off');
    strict.equal(env.GOSUMDB, 'sum.golang.org');
  });

  it('does not override what go env -w wrote', async () => {
    const goenv = join(home, 'goenv');
    write(goenv, 'GOPROXY=https://goproxy.corp.invalid\nGOFLAGS=-mod=vendor\n');
    setEnv({ GOENV: goenv });
    const env = await childEnv(sandbox('gomod'));
    strict.equal(env.GOPROXY, undefined);
    strict.equal(env.GOFLAGS, undefined);
    strict.equal(env.GOSUMDB, 'sum.golang.org');
    strict.equal(env.GOENV, goenv);
  });

  it('lets env() and allowEnvs() win over the defaults', async () => {
    setEnv({ GOPROXY: url('caller'), GOSUMDB: 'off' });
    const explicit = await childEnv(sandbox('gomod').env('GOPROXY', url('explicit')));
    strict.equal(explicit.GOPROXY, url('explicit'));
    const allowed = await childEnv(sandbox('gomod').registrySettings(false).allowEnvs('GOPROXY'));
    strict.equal(allowed.GOPROXY, url('caller'));
    strict.equal(allowed.GOSUMDB, 'sum.golang.org');
  });
});

/** One user configuration file per family, relative to HOME. */
const USER_FILES = {
  npm: '.npmrc',
  pnpm: '.config/pnpm/rc',
  yarn: '.yarnrc.yml',
  bun: '.bunfig.toml',
  pypi: '.config/pip/pip.conf',
  uv: '.config/uv/uv.toml',
  maven: '.m2/settings.xml',
  cargo: '.cargo/config.toml',
  gomod: process.platform === 'darwin' ? 'Library/Application Support/go/env' : '.config/go/env',
  // The nuget policy already grants ~/.nuget, so use the other location.
  nuget: '.config/NuGet/NuGet.Config',
  rubygems: '.bundle/config',
  composer: '.composer/auth.json',
};

async function canRead(exec, path) {
  const result = await exec.run('/bin/cat', [path]);
  return result.exitCode === 0 && result.stdout === 'content\n';
}

describe('registry configuration files', { skip: skipSandbox }, () => {
  for (const [policy, relative] of Object.entries(USER_FILES)) {
    it(`${policy}: ${relative} is readable, not writable, and its neighbour stays unreadable`, async () => {
      const file = write(join(home, relative));
      const neighbour = write(join(dirname(file), '.neighbour-secret'));

      strict.equal(await canRead(sandbox(policy), file), true, 'readable');
      strict.equal(await canRead(sandbox(policy).registrySettings(false), file), false, 'preset off');
      strict.equal(await canRead(sandbox(policy), neighbour), false, 'neighbour');

      const written = await sandbox(policy).run('/bin/sh', ['-c', 'echo changed >> "$1"', 'sh', file]);
      strict.notEqual(written.exitCode, 0, 'writable');
      strict.equal(readFileSync(file, 'utf-8'), 'content\n');
    });
  }

  // Reduced isolation on Linux (Landlock only) cannot narrow a write grant.
  const noNarrowing = process.platform !== 'darwin' && 'Seatbelt behaviour';
  it('keeps a settings file read-only inside a write grant', { skip: noNarrowing }, async () => {
    const file = write(join(home, '.gradle', 'gradle.properties'));
    const script = 'echo changed >> "$1"';
    const exec = sandbox('maven').allowHidden().writePaths(join(home, '.gradle'));
    const result = await exec.run('/bin/sh', ['-c', script, 'sh', file]);
    strict.notEqual(result.exitCode, 0);
    strict.equal(readFileSync(file, 'utf-8'), 'content\n');
  });

  it('grants a named directory such as init.d', async () => {
    const file = write(join(home, '.gradle', 'init.d', 'repos.gradle'));
    strict.equal(await canRead(sandbox('maven'), file), true);
  });

  it('grants the project file and a symlinked user file', async () => {
    const projectFile = write(join(project, '.npmrc'));
    const target = write(join(home, 'dotfiles', 'npmrc'));
    symlinkSync(target, join(home, '.npmrc'));
    strict.equal(await canRead(sandbox('npm'), projectFile), true);
    strict.equal(await canRead(sandbox('npm'), join(home, '.npmrc')), true);
  });

  it('follows a file that the caller relocated', async () => {
    const file = write(join(home, 'elsewhere', '.npm-settings'));
    setEnv({ NPM_CONFIG_USERCONFIG: file });
    strict.equal(await canRead(sandbox('npm'), file), true);
  });
});

describe('resolveRegistrySettings', () => {
  const resolve = (families, env = {}, extra = {}) => resolveRegistrySettings(families, {
    env, home, cwd: project, platform: process.platform, execPath: '', ...extra,
  });

  it('rejects unknown families and accepts a comma-separated string', () => {
    strict.throws(() => parseRegistrySetting(['npmm']), /unknown registry settings family/);
    strict.throws(() => parseRegistrySetting(5), /registrySettings/);
    strict.deepEqual(parseRegistrySetting('npm, python'), ['npm', 'python']);
  });

  it('admits no dangerous variable in any family', () => {
    for (const platform of ['linux', 'darwin', 'win32']) {
      const { env } = resolveRegistrySettings(REGISTRY_FAMILIES, {
        env: DANGEROUS, home, cwd: project, platform, execPath: '',
      });
      strict.deepEqual(env, {});
    }
  });

  it('skips files that do not exist', () => {
    strict.deepEqual(resolve(['npm', 'maven', 'cargo']).paths, []);
  });

  it('refuses a project file that links outside the project', () => {
    const secret = write(join(home, '.ssh', 'id_ed25519'));
    symlinkSync(secret, join(project, '.npmrc'));
    strict.deepEqual(resolve(['npm']).paths, []);
  });

  it('applies the project rule to a file a variable names inside the project', () => {
    const secret = write(join(home, '.ssh', 'id_ed25519'));
    symlinkSync(secret, join(project, 'ca.pem'));
    for (const value of ['ca.pem', join(project, 'ca.pem')]) {
      strict.deepEqual(resolve(['npm'], { NODE_EXTRA_CA_CERTS: value }).paths, []);
    }
  });

  it('refuses a user link that the workload could have planted', () => {
    const secret = write(join(home, '.ssh', 'id_ed25519'));
    mkdirSync(join(home, '.cargo'));
    symlinkSync(secret, join(home, '.cargo', 'config.toml'));
    strict.deepEqual(resolve(['cargo'], {}, { writePaths: [join(home, '.cargo')] }).paths, []);
  });

  it('never grants a directory for a file, or the home directory', () => {
    const { paths } = resolve(['npm'], { npm_config_userconfig: home, npm_config_cafile: '/' });
    strict.deepEqual(paths, []);
  });

  it('uses the XDG location of a configuration file on Linux', { skip: skipSandbox }, () => {
    const file = write(join(home, 'xdg', 'pip', 'pip.conf'));
    const { paths } = resolve(['python'], { XDG_CONFIG_HOME: join(home, 'xdg') }, { platform: 'linux' });
    strict.ok(paths.includes(file));
  });
});

describe('registry hosts and the allow list', () => {
  const build = async (exec) => (await exec._buildConfig('true', [])).config;

  it("allows the host and port of the caller's registry variables only", async () => {
    write(join(home, '.npmrc'), 'registry=https://file-only.corp.invalid/\n');
    setEnv({ npm_config_registry: 'https://npm.corp.invalid:8443/repo/' });
    const config = await build(sandbox('npm'));
    strict.ok(config.allowHosts.includes('npm.corp.invalid'));
    strict.ok(!config.allowHosts.includes('file-only.corp.invalid'));
    strict.deepEqual(config.allowPorts, [80, 443, 8443]);
  });

  it('adds nothing when the preset is off, the network is off or nothing is restricted', async () => {
    setEnv({ npm_config_registry: url('npm') });
    for (const exec of [
      sandbox('npm').registrySettings(false),
      sandbox('npm').disableNetwork(),
      sandbox().registrySettings(['npm']),
    ]) {
      strict.ok(!(await build(exec)).allowHosts.includes('npm.corp.invalid'));
    }
  });

  it('leaves ports to the egress proxy and never adds loopback', async () => {
    setEnv({ npm_config_registry: 'http://localhost:4873/', PIP_INDEX_URL: url('pip') });
    strict.ok(!(await build(sandbox('npm'))).allowHosts.includes('localhost'));
    setEnv({ npm_config_registry: 'https://npm.corp.invalid:8443/' });
    strict.deepEqual((await build(sandbox('npm').proxyEgress())).allowPorts, []);
  });

  it('does not print a host taken from a variable', async (t) => {
    const warn = t.mock.method(console, 'warn', () => {});
    setEnv({ npm_config_registry: url('unprinted') });
    await build(sandbox('npm'));
    const printed = warn.mock.calls.flatMap((c) => c.arguments).join(' ');
    strict.ok(!printed.includes('unprinted'));
  });
});

describe('configuration', { skip: skipSandbox }, () => {
  it('passes preset names to the engine apart from allowEnvs', async () => {
    setEnv({ npm_config_registry: url('npm') });
    const { config } = await sandbox('npm')._buildConfig('true', []);
    strict.deepEqual(config.settingsEnvs, ['npm_config_registry']);
    strict.deepEqual(config.allowEnvs, []);
  });

  it('lets an explicit setting override the policy in either order', async () => {
    setEnv({ npm_config_registry: url('npm') });
    const before = sandbox().registrySettings(false).applyPolicy('npm');
    strict.equal((await childEnv(before)).npm_config_registry, undefined);
    const constructed = new SaferExec({ registrySettings: ['npm'] }).workingDir(project);
    strict.equal((await childEnv(constructed)).npm_config_registry, url('npm'));
  });

  it('reads registrySettings and extends from a policy file', async () => {
    setEnv({ npm_config_registry: url('npm') });
    const file = join(base, 'policy.json');
    writeFileSync(file, JSON.stringify({ extends: 'npm' }));
    strict.equal((await childEnv(sandbox().applyPolicyFile(file))).npm_config_registry, url('npm'));
    writeFileSync(file, JSON.stringify({ extends: 'npm', registrySettings: false }));
    strict.equal((await childEnv(sandbox().applyPolicyFile(file))).npm_config_registry, undefined);
  });

  it('is controlled by the CLI flags', () => {
    const cli = (...flags) => {
      const result = spawnSync(process.execPath, [join(here, 'cli.js'), ...flags, '--', '/usr/bin/env'], {
        cwd: project,
        env: { PATH: hostEnv.PATH, HOME: home, npm_config_registry: url('npm') },
        encoding: 'utf-8',
      });
      strict.equal(result.status, 0, result.stderr);
      return result.stdout.includes(`npm_config_registry=${url('npm')}`);
    };
    strict.equal(cli('--policy=npm'), true);
    strict.equal(cli('--policy=npm', '--no-registry-settings'), false);
    strict.equal(cli('--registry-settings=npm'), true);
    strict.equal(cli('--policy=npm', '--registry-settings=python'), false);
  });

  it('keeps values out of the audit log', async () => {
    setEnv({ 'npm_config_//npm.corp.invalid/:_authToken': 'audit-canary-token' });
    write(join(home, '.npmrc'));
    const result = await sandbox('npm').enableAudit().run('/usr/bin/true', []);
    strict.ok(!JSON.stringify([result.auditLog, result.messages]).includes('audit-canary-token'));
  });

  const unmodeled = !['linux', 'darwin', 'win32'].includes(process.platform)
    && 'the filesystem view is not modeled on this platform';
  it('shows granted settings files in the filesystem view', { skip: unmodeled }, () => {
    const file = write(join(home, '.npmrc'));
    if (existsSync(file)) {
      strict.ok(sandbox('npm').isPathVisible(file));
      strict.ok(!sandbox('npm').registrySettings(false).isPathVisible(file));
    }
  });
});
