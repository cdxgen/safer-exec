/**
 * The `registry-settings` preset: the environment variables and configuration
 * files that route package names to a registry, per tool family.
 *
 * Without them a sandboxed package tool falls back to its public default
 * registry, which sends internal package names outside the organisation and
 * allows dependency confusion.
 *
 * Every variable is named explicitly, or by an explicit pattern for names that
 * carry a registry or scope. Nothing is admitted by a bare prefix such as
 * `NPM_CONFIG_*`, because the same prefixes hold settings that run programs or
 * change which code is loaded (`npm_config_script_shell`,
 * `CARGO_BUILD_RUSTC_WRAPPER`, `BUNDLE_BUILD__*`, `PIP_PYTHON`). Variables
 * that mix routing with such settings (`GOFLAGS`, `MAVEN_OPTS`, `GRADLE_OPTS`,
 * `MAVEN_ARGS`) keep only their recognised routing parts.
 *
 * Values are never logged. Only names leave this module for diagnostics.
 *
 * @module policies/registrySettings
 */

import { existsSync, lstatSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { posix, win32 } from 'node:path';
import { isDangerousEnv } from '../env.js';
import { nodeExecutable } from '../standalone.js';

/** Characters that can never appear in a JVM option that is passed on. */
const JVM_UNSAFE = /[\s"'`$;&<>]/;
const JVM_UNSAFE_WINDOWS = /[\s"'`$;&<>|^%]/;

/** `-D` system properties that route or secure repository traffic. */
const JVM_ROUTING_PROPERTY =
  /^-D(?:(?:https?|ftp)\.(?:proxyHost|proxyPort|proxyUser|proxyPassword|nonProxyHosts)|socksProxy(?:Host|Port)|javax\.net\.ssl\.(?:trustStore|trustStorePassword|trustStoreType|keyStore|keyStorePassword|keyStoreType)|jdk\.http\.auth\.(?:tunneling|proxying)\.disabledSchemes|maven\.wagon\.http\.ssl\.(?:insecure|allowall)|maven\.resolver\.transport|org\.gradle\.project\.[A-Za-z0-9_.]*(?:[Uu]rl|[Uu]ri|[Uu]ser|[Uu]sername|[Pp]assword|[Tt]oken))(?:=.*)?$/;

/** JVM memory sizing, which the routing variables commonly carry as well. */
const JVM_MEMORY = /^-X(?:mx|ms|ss)\d+[kKmMgG]?$/;

function isSafeJvmOption(token, platform) {
  const unsafe = platform === 'win32' ? JVM_UNSAFE_WINDOWS : JVM_UNSAFE;
  return !unsafe.test(token) && (JVM_ROUTING_PROPERTY.test(token) || JVM_MEMORY.test(token));
}

function filterJvmOptions(value, { platform }) {
  return value.split(/\s+/).filter((t) => t && isSafeJvmOption(t, platform)).join(' ');
}

const MAVEN_SETTINGS_FLAGS = new Set(['-s', '--settings', '-gs', '--global-settings']);

/**
 * Keep the settings-file, offline and routing property arguments of
 * `MAVEN_ARGS`. Goals, `-f`, `-X` and every other property are dropped.
 */
function parseMavenArgs(value, { platform }) {
  const unsafe = platform === 'win32' ? JVM_UNSAFE_WINDOWS : JVM_UNSAFE;
  const tokens = value.split(/\s+/).filter(Boolean);
  const kept = [];
  const files = [];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    const eq = token.indexOf('=');
    const flag = eq > 0 ? token.slice(0, eq) : token;
    if (MAVEN_SETTINGS_FLAGS.has(flag)) {
      const file = eq > 0 ? token.slice(eq + 1) : tokens[++i];
      if (file && !file.startsWith('-') && !unsafe.test(file)) {
        kept.push(...(eq > 0 ? [token] : [token, file]));
        files.push(file);
      }
    } else if (token === '-o' || token === '--offline' || isSafeJvmOption(token, platform)) {
      kept.push(token);
    }
  }
  return { value: kept.join(' '), files };
}

/**
 * Split a `GOFLAGS` value the way the go command does (cmd/internal/quoted):
 * fields are separated by white space, and a field may be quoted as a whole.
 */
function splitGoFlags(value) {
  const fields = [];
  let rest = value;
  for (;;) {
    rest = rest.replace(/^\s+/, '');
    if (!rest) {
      return fields;
    }
    if (rest[0] === '"' || rest[0] === "'") {
      const end = rest.indexOf(rest[0], 1);
      if (end < 0) {
        return fields;
      }
      fields.push(rest.slice(1, end));
      rest = rest.slice(end + 1);
    } else {
      const space = rest.search(/\s/);
      fields.push(space < 0 ? rest : rest.slice(0, space));
      rest = space < 0 ? '' : rest.slice(space);
    }
  }
}

/** Module and reporting flags. None of them names a program to run. */
const GO_SAFE_FLAG = /^--?(?:mod|modcacherw|modfile|trimpath|tags|buildvcs|v|x|p|race|json|count)(?:=|$)/;

function filterGoFlags(value) {
  return splitGoFlags(value)
    .filter((flag) => GO_SAFE_FLAG.test(flag))
    .map((flag) => {
      if (!/[\s"']/.test(flag)) {
        return flag;
      }
      return flag.includes("'") ? `"${flag}"` : `'${flag}'`;
    })
    .join(' ');
}

const onlyValues = (...allowed) => (value) => (allowed.includes(value) ? value : '');

/**
 * The preset itself. For each family:
 *
 * - `names` and `patterns` are the admitted variables.
 * - `filters` restrict the value of a variable; an empty result drops it.
 * - `fileVars` name variables whose value is a file the tool must read.
 * - `hostVars` name variables whose value holds registry URLs.
 *
 * Configuration files are listed by {@link familyFiles}.
 */
export const REGISTRY_SETTINGS = {
  npm: {
    anyCase: true,
    patterns: [
      /^npm_config_(?:registry|cafile|ca|cert|key|strict[-_]ssl|always[-_]auth|replace[-_]registry[-_]host|userconfig|globalconfig|_auth|_authtoken)$/,
      /^npm_config_@[^:=]+:registry$/,
      /^npm_config_\/\/[^=]+\/:(?:_authToken|_auth|username|_password|certfile|keyfile|email)$/,
    ],
    names: ['NODE_EXTRA_CA_CERTS'],
    fileVars: [/^npm_config_cafile$/, /^npm_config_\/\/.*:(?:certfile|keyfile)$/, /^NODE_EXTRA_CA_CERTS$/],
    hostVars: [/^npm_config_(?:@[^:=]+:)?registry$/],
  },
  pnpm: {
    include: 'npm',
    anyCase: true,
    patterns: [
      /^pnpm_config_(?:registry|cafile|ca|cert|key|strict[-_]ssl|always[-_]auth|userconfig|globalconfig|_auth|_authtoken)$/,
      /^pnpm_config_@[^:=]+:registry$/,
      /^pnpm_config_\/\/[^=]+\/:(?:_authToken|_auth|username|_password|certfile|keyfile|email)$/,
    ],
    names: ['XDG_CONFIG_HOME'],
    fileVars: [/^pnpm_config_cafile$/],
    hostVars: [/^pnpm_config_(?:@[^:=]+:)?registry$/],
  },
  yarn: {
    include: 'npm',
    names: [
      'YARN_NPM_REGISTRY_SERVER', 'YARN_NPM_AUTH_TOKEN', 'YARN_NPM_AUTH_IDENT',
      'YARN_NPM_ALWAYS_AUTH', 'YARN_CA_FILE_PATH', 'YARN_HTTPS_CA_FILE_PATH',
      'YARN_HTTPS_CERT_FILE_PATH', 'YARN_HTTPS_KEY_FILE_PATH',
      'YARN_ENABLE_STRICT_SSL', 'YARN_UNSAFE_HTTP_WHITELIST',
    ],
    fileVars: [/^YARN_(?:CA|HTTPS_CA|HTTPS_CERT|HTTPS_KEY)_FILE_PATH$/],
    hostVars: [/^YARN_NPM_REGISTRY_SERVER$/],
  },
  bun: {
    patterns: [/^npm_config_(?:registry|token|userconfig)$/i],
    names: ['BUN_CONFIG_REGISTRY', 'BUN_CONFIG_TOKEN', 'NODE_EXTRA_CA_CERTS', 'XDG_CONFIG_HOME'],
    fileVars: [/^NODE_EXTRA_CA_CERTS$/],
    hostVars: [/^BUN_CONFIG_REGISTRY$/, /^npm_config_registry$/i],
  },
  python: {
    patterns: [
      /^PIP_(?:INDEX_URL|EXTRA_INDEX_URL|TRUSTED_HOST|FIND_LINKS|NO_INDEX|CERT|CLIENT_CERT|CONFIG_FILE|KEYRING_PROVIDER|RETRIES|TIMEOUT|DEFAULT_TIMEOUT)$/,
      /^UV_(?:INDEX_URL|EXTRA_INDEX_URL|DEFAULT_INDEX|INDEX|FIND_LINKS|NO_INDEX|INDEX_STRATEGY|KEYRING_PROVIDER|NATIVE_TLS|SYSTEM_CERTS|INSECURE_HOST|CONFIG_FILE|NO_CONFIG|OFFLINE)$/,
      /^UV_INDEX_[A-Z0-9_]+_(?:USERNAME|PASSWORD)$/,
      /^POETRY_REPOSITORIES_[A-Z0-9_]+_URL$/,
      /^POETRY_HTTP_BASIC_[A-Z0-9_]+_(?:USERNAME|PASSWORD)$/,
      /^POETRY_CERTIFICATES_[A-Z0-9_]+_(?:CERT|CLIENT_CERT)$/,
      /^PDM_PYPI_(?:URL|USERNAME|PASSWORD|VERIFY_SSL|JSON_API)$/,
    ],
    names: [
      'POETRY_CONFIG_DIR', 'PDM_CONFIG_FILE', 'PDM_IGNORE_STORED_INDEX',
      'PIPENV_PYPI_MIRROR', 'NETRC', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE',
      'SSL_CERT_FILE', 'XDG_CONFIG_HOME',
    ],
    // "subprocess" and "auto" run a keyring program found on PATH.
    filters: {
      PIP_KEYRING_PROVIDER: onlyValues('disabled', 'import'),
      UV_KEYRING_PROVIDER: onlyValues('disabled'),
    },
    fileVars: [
      /^PIP_(?:CERT|CLIENT_CERT)$/, /^POETRY_CERTIFICATES_.*_(?:CERT|CLIENT_CERT)$/,
      /^(?:NETRC|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|SSL_CERT_FILE)$/,
    ],
    hostVars: [
      /^PIP_(?:INDEX_URL|EXTRA_INDEX_URL|FIND_LINKS)$/,
      /^UV_(?:INDEX_URL|EXTRA_INDEX_URL|DEFAULT_INDEX|INDEX|FIND_LINKS)$/,
      /^POETRY_REPOSITORIES_.*_URL$/, /^PDM_PYPI_URL$/, /^PIPENV_PYPI_MIRROR$/,
    ],
  },
  maven: {
    names: ['MAVEN_OPTS', 'MAVEN_ARGS', 'MVNW_REPOURL', 'MVNW_USERNAME', 'MVNW_PASSWORD'],
    filters: {
      MAVEN_OPTS: filterJvmOptions,
      MAVEN_ARGS: (value, ctx) => parseMavenArgs(value, ctx).value,
    },
    hostVars: [/^MVNW_REPOURL$/],
  },
  gradle: {
    names: ['GRADLE_OPTS', 'GRADLE_USER_HOME'],
    // Project properties have free names; only repository settings pass.
    patterns: [/^ORG_GRADLE_PROJECT_[A-Za-z0-9_.]*(?:[Uu][Rr][LlIi]|[Uu][Ss][Ee][Rr](?:[Nn][Aa][Mm][Ee])?|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Tt][Oo][Kk][Ee][Nn])$/],
    filters: { GRADLE_OPTS: filterJvmOptions },
    hostVars: [/^ORG_GRADLE_PROJECT_.*[Uu][Rr][LlIi]$/],
  },
  go: {
    names: [
      'GOPROXY', 'GOPRIVATE', 'GONOPROXY', 'GONOSUMDB', 'GOSUMDB', 'GOINSECURE',
      'GOTOOLCHAIN', 'GOFLAGS', 'GOVCS', 'GOENV', 'GOAUTH', 'NETRC', 'XDG_CONFIG_HOME',
    ],
    filters: {
      GOFLAGS: filterGoFlags,
      // A path would choose the go binary itself.
      GOTOOLCHAIN: (value) => (/^[A-Za-z0-9.+_-]+$/.test(value) ? value : ''),
      // Every other GOAUTH form is a command line.
      GOAUTH: onlyValues('netrc', 'off'),
    },
    fileVars: [/^NETRC$/],
    hostVars: [/^GOPROXY$/],
  },
  cargo: {
    names: ['CARGO_HOME', 'CARGO_REGISTRY_DEFAULT'],
    patterns: [
      /^CARGO_REGISTRIES_[A-Z0-9_]+_(?:INDEX|TOKEN|SECRET_KEY|SECRET_KEY_SUBJECT|PROTOCOL)$/,
      /^CARGO_HTTP_(?:CAINFO|CHECK_REVOKE|SSL_VERSION|TIMEOUT|LOW_SPEED_LIMIT|MULTIPLEXING)$/,
      /^CARGO_NET_(?:OFFLINE|RETRY)$/,
    ],
    fileVars: [/^CARGO_HTTP_CAINFO$/],
    hostVars: [/^CARGO_REGISTRIES_.*_INDEX$/],
  },
  nuget: {
    anyCase: true,
    names: [
      'RestoreSources', 'RestoreAdditionalProjectSources', 'RestoreConfigFile',
      'NUGET_CERT_REVOCATION_MODE', 'SSL_CERT_FILE',
    ],
    patterns: [/^NuGetPackageSourceCredentials_[^=]+$/],
    fileVars: [/^RestoreConfigFile$/, /^SSL_CERT_FILE$/],
    hostVars: [/^Restore(?:AdditionalProject)?Sources$/],
  },
  rubygems: {
    names: [
      'BUNDLE_CONFIG', 'BUNDLE_USER_CONFIG', 'BUNDLE_USER_HOME', 'BUNDLE_APP_CONFIG',
      'BUNDLE_SSL_CA_CERT', 'BUNDLE_SSL_CLIENT_CERT', 'BUNDLE_SSL_VERIFY_MODE',
      'GEMRC', 'SSL_CERT_FILE', 'XDG_CONFIG_HOME',
    ],
    patterns: [
      /^BUNDLE_MIRROR__[^=]+$/,
      // Credentials are keyed by host, with "." written as "__". The
      // exclusions are Bundler settings that share that shape.
      /^BUNDLE_(?!BUILD__|LOCAL__|PATH__|MIRROR__|GIT__ALLOW_INSECURE$|GEM__(?:PUSH_KEY|CHANGELOG|COC|MIT|BUNDLE|CI|LINTER|RUBOCOP|TEST|GITHUB_USERNAME)$)[A-Z0-9_]+__[A-Z0-9_]+(?::\d+)?$/,
    ],
    fileVars: [/^BUNDLE_SSL_(?:CA|CLIENT)_CERT$/, /^SSL_CERT_FILE$/],
    hostVars: [/^BUNDLE_MIRROR__/],
  },
  composer: {
    names: ['COMPOSER_HOME', 'COMPOSER_AUTH', 'SSL_CERT_FILE', 'XDG_CONFIG_HOME'],
    fileVars: [/^SSL_CERT_FILE$/],
    hostVars: [],
  },
};

/** The names accepted wherever a list of families is given. */
export const REGISTRY_FAMILIES = Object.freeze(Object.keys(REGISTRY_SETTINGS));

/** Variables whose routing parts are added after a policy's own value. */
export const APPENDED_SETTINGS = new Set(['MAVEN_OPTS', 'GRADLE_OPTS']);

/**
 * Normalise a `registrySettings` setting.
 *
 * @param {boolean|string|string[]|undefined} setting
 * @returns {boolean|string[]|undefined}
 * @throws {Error} On an unknown family or an unsupported type.
 */
export function parseRegistrySetting(setting) {
  if (setting === undefined || typeof setting === 'boolean') {
    return setting;
  }
  const list = typeof setting === 'string' ? setting.split(',').map((s) => s.trim()).filter(Boolean) : setting;
  if (!Array.isArray(list)) {
    throw new Error('safer-exec: registrySettings takes true, false or a list of families');
  }
  const unknown = list.filter((f) => !REGISTRY_FAMILIES.includes(f));
  if (unknown.length > 0) {
    throw new Error(`safer-exec: unknown registry settings family: ${unknown.join(', ')}. Available: ${REGISTRY_FAMILIES.join(', ')}`);
  }
  return [...list];
}

function expandFamilies(families) {
  const out = new Set();
  const add = (f) => {
    const def = REGISTRY_SETTINGS[f];
    if (!def || out.has(f)) {
      return;
    }
    if (def.include) {
      add(def.include);
    }
    out.add(f);
  };
  families.forEach(add);
  return [...out];
}

function nameMatcher(def, platform) {
  const fold = def.anyCase || platform === 'win32';
  const names = new Set((def.names || []).map((n) => (fold ? n.toUpperCase() : n)));
  const patterns = (def.patterns || []).map((p) => (fold && !p.flags.includes('i') ? new RegExp(p.source, 'i') : p));
  return (name) => names.has(fold ? name.toUpperCase() : name) || patterns.some((p) => p.test(name));
}

function matchesAny(patterns, name, anyCase) {
  return (patterns || []).some((p) => (anyCase && !p.flags.includes('i') ? new RegExp(p.source, 'i') : p).test(name));
}

/**
 * Look up a variable by name, ignoring case on Windows.
 */
function envReader(env, platform) {
  return (name) => {
    if (env[name] !== undefined) {
      return env[name];
    }
    if (platform !== 'win32') {
      return undefined;
    }
    const upper = name.toUpperCase();
    const key = Object.keys(env).find((k) => k.toUpperCase() === upper);
    return key === undefined ? undefined : env[key];
  };
}

/**
 * The configuration files of one family.
 *
 * @returns {{user: string[], userDirs: string[], project: string[]}} `user`
 *   holds files the operator owns, `userDirs` whole configuration
 *   directories, and `project` files inside the working directory.
 */
function familyFiles(family, { get, home, cwd, platform, execPath }) {
  const path = platform === 'win32' ? win32 : posix;
  const join = (base, ...parts) => (base ? path.join(base, ...parts) : undefined);
  const mac = platform === 'darwin';
  const win = platform === 'win32';
  const appData = get('APPDATA') || join(home, 'AppData', 'Roaming');
  const localAppData = get('LOCALAPPDATA') || join(home, 'AppData', 'Local');
  const programData = get('PROGRAMDATA') || 'C:\\ProgramData';
  const xdg = get('XDG_CONFIG_HOME') || join(home, '.config');
  // Where tools built on platformdirs keep user configuration.
  const appSupport = (name, winBase = appData) => {
    if (win) {
      return join(winBase, name);
    }
    return mac ? join(home, 'Library', 'Application Support', name) : join(xdg, name);
  };
  const project = (...parts) => join(cwd, ...parts);
  const out = { user: [], userDirs: [], project: [] };

  switch (family) {
    case 'npm': {
      out.user.push(get('npm_config_userconfig') || get('NPM_CONFIG_USERCONFIG') || join(home, '.npmrc'));
      const global = get('npm_config_globalconfig') || get('NPM_CONFIG_GLOBALCONFIG');
      if (global) {
        out.user.push(global);
      } else if (win) {
        out.user.push(join(appData, 'npm', 'etc', 'npmrc'));
      } else if (execPath) {
        out.user.push(path.join(path.dirname(path.dirname(execPath)), 'etc', 'npmrc'));
      }
      out.project.push(project('.npmrc'));
      break;
    }
    case 'pnpm': {
      const dirs = [join(xdg, 'pnpm')];
      if (mac) {
        dirs.push(join(home, 'Library', 'Preferences', 'pnpm'));
      }
      if (win) {
        dirs.push(join(localAppData, 'pnpm', 'config'));
      }
      for (const dir of dirs) {
        out.user.push(join(dir, 'rc'), join(dir, 'auth.ini'), join(dir, 'config.yaml'));
      }
      break;
    }
    case 'yarn':
      out.user.push(join(home, '.yarnrc'), join(home, '.yarnrc.yml'));
      out.project.push(project('.yarnrc'), project('.yarnrc.yml'));
      break;
    case 'bun':
      out.user.push(
        get('NPM_CONFIG_USERCONFIG') || get('npm_config_userconfig') || join(home, '.npmrc'),
        join(xdg, '.npmrc'), join(home, '.bunfig.toml'), join(xdg, '.bunfig.toml'),
      );
      out.project.push(project('.npmrc'), project('bunfig.toml'));
      break;
    case 'python': {
      const ini = win ? 'pip.ini' : 'pip.conf';
      out.user.push(get('PIP_CONFIG_FILE'), join(home, win ? 'pip' : '.pip', ini), join(appSupport('pip'), ini));
      if (mac) {
        out.user.push(join(xdg, 'pip', ini), '/Library/Application Support/pip/pip.conf', '/etc/pip.conf');
      } else if (win) {
        out.user.push(join(programData, 'pip', ini));
      } else {
        out.user.push('/etc/pip.conf', '/etc/xdg/pip/pip.conf');
      }
      out.user.push(get('UV_CONFIG_FILE') || join(win ? appData : xdg, 'uv', 'uv.toml'));
      if (!win) {
        out.user.push('/etc/uv/uv.toml');
      }
      const poetryDir = get('POETRY_CONFIG_DIR') || appSupport('pypoetry');
      out.user.push(join(poetryDir, 'config.toml'), join(poetryDir, 'auth.toml'));
      out.user.push(get('PDM_CONFIG_FILE')
        || (win ? join(localAppData, 'pdm', 'pdm', 'config.toml') : join(appSupport('pdm'), 'config.toml')));
      out.project.push(project('uv.toml'), project('poetry.toml'), project('pdm.toml'), project('.venv', ini));
      break;
    }
    case 'maven': {
      out.user.push(join(home, '.m2', 'settings.xml'), join(home, '.m2', 'settings-security.xml'));
      for (const base of [get('M2_HOME'), get('MAVEN_HOME')]) {
        out.user.push(join(base, 'conf', 'settings.xml'));
      }
      const args = get('MAVEN_ARGS');
      if (args) {
        out.user.push(...parseMavenArgs(args, { platform }).files.map((f) => path.resolve(cwd, f)));
      }
      out.project.push(project('.mvn', 'settings.xml'), project('.mvn', 'maven.config'));
      break;
    }
    case 'gradle': {
      const gradleHome = get('GRADLE_USER_HOME') || join(home, '.gradle');
      out.user.push(join(gradleHome, 'gradle.properties'), join(gradleHome, 'init.gradle'), join(gradleHome, 'init.gradle.kts'));
      out.userDirs.push(join(gradleHome, 'init.d'));
      out.project.push(project('gradle.properties'));
      break;
    }
    case 'go': {
      const goenv = get('GOENV');
      if (goenv !== 'off') {
        out.user.push(goenv || join(appSupport('go'), 'env'));
      }
      break;
    }
    case 'cargo': {
      const cargoHome = get('CARGO_HOME') || join(home, '.cargo');
      for (const name of ['config.toml', 'config', 'credentials.toml', 'credentials']) {
        out.user.push(join(cargoHome, name));
      }
      out.project.push(project('.cargo', 'config.toml'), project('.cargo', 'config'));
      break;
    }
    case 'nuget': {
      if (win) {
        out.user.push(join(appData, 'NuGet', 'NuGet.Config'));
        out.userDirs.push(join(appData, 'NuGet', 'config'));
        out.userDirs.push(join(get('PROGRAMFILES(X86)') || 'C:\\Program Files (x86)', 'NuGet', 'Config'));
      } else {
        out.user.push(join(home, '.nuget', 'NuGet', 'NuGet.Config'), join(home, '.config', 'NuGet', 'NuGet.Config'));
        out.userDirs.push(join(home, '.nuget', 'config'), join(home, '.config', 'NuGet', 'config'));
        out.userDirs.push(mac ? '/Library/Application Support/NuGet/Config' : '/etc/opt/NuGet/Config');
      }
      out.user.push(get('RestoreConfigFile'));
      out.project.push(project('nuget.config'), project('NuGet.config'), project('NuGet.Config'));
      break;
    }
    case 'rubygems': {
      out.user.push(join(home, '.gemrc'), join(xdg, 'gem', 'gemrc'));
      out.user.push(...(get('GEMRC') || '').split(path.delimiter));
      const userHome = get('BUNDLE_USER_HOME');
      out.user.push(get('BUNDLE_CONFIG') || get('BUNDLE_USER_CONFIG')
        || (userHome ? join(userHome, 'config') : join(home, '.bundle', 'config')));
      const appConfig = get('BUNDLE_APP_CONFIG');
      if (appConfig) {
        out.user.push(path.resolve(cwd, appConfig, 'config'));
      } else {
        out.project.push(project('.bundle', 'config'));
      }
      break;
    }
    case 'composer': {
      const composerHome = composerHomeDir({ get, home, platform });
      out.user.push(join(composerHome, 'config.json'), join(composerHome, 'auth.json'));
      out.project.push(project('auth.json'));
      break;
    }
    default:
      break;
  }
  return out;
}

/**
 * The directory Composer reads its global configuration from, following
 * `Composer\Factory::getHomeDir`.
 */
function composerHomeDir({ get, home, platform }) {
  const path = platform === 'win32' ? win32 : posix;
  if (get('COMPOSER_HOME')) {
    return get('COMPOSER_HOME');
  }
  if (platform === 'win32') {
    return path.join(get('APPDATA') || path.join(home, 'AppData', 'Roaming'), 'Composer');
  }
  const xdgDir = path.join(get('XDG_CONFIG_HOME') || path.join(home, '.config'), 'composer');
  const legacy = path.join(home, '.composer');
  const useXdg = platform === 'linux' || Boolean(get('XDG_CONFIG_HOME'));
  const candidates = useXdg ? [xdgDir, legacy] : [legacy];
  return candidates.find((d) => existsSync(d)) || candidates[0];
}

function isWithin(path, child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

/**
 * Return the paths to grant for one candidate file: the path itself and, when
 * it differs, the path it resolves to. Missing entries and entries of the
 * wrong kind give nothing.
 *
 * A path inside the working directory, however it was named, must resolve
 * inside it, so that a project cannot point a configuration name at another
 * file. A user file elsewhere may be a
 * symbolic link anywhere, unless the workload can write the directory that
 * holds the link.
 */
function grantPaths(candidate, { directory, isProject, cwd, writePaths, path }) {
  if (!candidate || !path.isAbsolute(candidate)) {
    return [];
  }
  const file = path.resolve(candidate);
  const inProject = isProject || isWithin(path, file, path.resolve(cwd));
  let real;
  let linked;
  try {
    const stat = statSync(file);
    if (directory ? !stat.isDirectory() : !stat.isFile()) {
      return [];
    }
    real = realpathSync(file);
    linked = lstatSync(file).isSymbolicLink();
    if (inProject && !isWithin(path, real, realpathSync(cwd))) {
      return [];
    }
  } catch {
    return [];
  }
  if (!inProject && linked && writePaths.some((w) => isWithin(path, file, w))) {
    return [];
  }
  return real === file ? [file] : [file, real];
}

/** Variable names a `go env -w` file sets. Values are not kept. */
function goEnvFileKeys(files) {
  const keys = new Set();
  for (const file of files) {
    try {
      for (const line of readFileSync(file, 'utf-8').split('\n')) {
        const match = /^([A-Z0-9_]+)=./.exec(line);
        if (match) {
          keys.add(match[1]);
        }
      }
    } catch {}
  }
  return keys;
}

function registryUrls(value) {
  const urls = [];
  for (const part of value.split(/[\s,;|]+/)) {
    // Covers "sparse+https://..." (Cargo) and "name=https://..." (uv).
    const match = /https?:\/\/.*$/i.exec(part);
    if (match) {
      try {
        urls.push(new URL(match[0]));
      } catch {}
    }
  }
  return urls;
}

const LOOPBACK = /^(?:localhost|.*\.localhost|127\.\d+\.\d+\.\d+|::1)$/i;

/**
 * Collect the registry settings of the given families.
 *
 * @param {string[]} families - Family names from {@link REGISTRY_FAMILIES}.
 * @param {Object} [context]
 * @param {Object<string,string>} [context.env] - The caller's environment.
 * @param {string} [context.home] - The caller's home directory.
 * @param {string} [context.cwd] - The directory the tool runs in.
 * @param {string} [context.platform] - A `process.platform` value.
 * @param {string} [context.execPath] - The Node.js executable, if there is one.
 * @param {string[]} [context.writePaths] - Paths the workload may write.
 * @returns {{
 *   env: Object<string,string>,
 *   paths: string[],
 *   hosts: string[],
 *   ports: number[],
 *   fileDefined: string[]
 * }} `env` holds admitted caller variables,
 *   `paths` files and directories to grant read-only, `hosts` and `ports`
 *   the registries named by the caller's variables, and `fileDefined` names
 *   a tool reads from its own configuration file, which a policy must not
 *   override.
 */
export function resolveRegistrySettings(families, context = {}) {
  const {
    env = process.env,
    platform = process.platform,
    cwd = process.cwd(),
    execPath = nodeExecutable(),
    writePaths = [],
  } = context;
  const path = platform === 'win32' ? win32 : posix;
  const get = envReader(env, platform);
  const home = context.home ?? (get('HOME') || get('USERPROFILE') || '');
  const result = { env: {}, paths: [], hosts: [], ports: [], fileDefined: [] };
  const paths = new Set();
  const hosts = new Set();
  const ports = new Set();
  const addPath = (candidate, options = {}) => {
    const granted = grantPaths(candidate, { ...options, cwd, writePaths, path });
    granted.forEach((p) => paths.add(p));
    return granted;
  };

  for (const family of expandFamilies(families)) {
    const def = REGISTRY_SETTINGS[family];
    const admitted = nameMatcher(def, platform);
    const anyCase = def.anyCase || platform === 'win32';

    for (const [name, raw] of Object.entries(env)) {
      if (raw === undefined || raw === '' || !admitted(name) || isDangerousEnv(name)) {
        continue;
      }
      const filterName = Object.keys(def.filters || {}).find((k) => (anyCase ? k === name.toUpperCase() : k === name));
      const value = filterName ? def.filters[filterName](String(raw), { platform }) : String(raw);
      if (!value) {
        continue;
      }
      result.env[name] = value;

      if (matchesAny(def.fileVars, name, anyCase)) {
        addPath(path.resolve(cwd, value));
      }
      for (const option of value.split(/\s+/)) {
        const store = /^-Djavax\.net\.ssl\.(?:trustStore|keyStore)=(.+)$/.exec(option);
        if (store && (family === 'maven' || family === 'gradle')) {
          addPath(path.resolve(cwd, store[1]));
        }
      }
      if (matchesAny(def.hostVars, name, anyCase)) {
        for (const url of registryUrls(value)) {
          const host = url.hostname.replace(/^\[|\]$/g, '');
          if (!host || host.includes('*') || LOOPBACK.test(host)) {
            continue;
          }
          hosts.add(host);
          if (url.port) {
            ports.add(Number(url.port));
          }
        }
      }
    }

    const files = familyFiles(family, { get, home, cwd, platform, execPath });
    const granted = files.user.flatMap((f) => addPath(f));
    files.userDirs.forEach((d) => addPath(d, { directory: true }));
    files.project.forEach((f) => addPath(f, { isProject: true }));

    if (family === 'go') {
      result.fileDefined.push(...goEnvFileKeys(granted));
    }
    if (family === 'composer') {
      // The composer policy relocates COMPOSER_HOME; keep the caller's.
      const composerHome = composerHomeDir({ get, home, platform });
      if (existsSync(composerHome)) {
        result.env.COMPOSER_HOME = composerHome;
      }
    }
  }

  result.paths = [...paths];
  result.hosts = [...hosts];
  result.ports = [...ports];
  return result;
}

export default { REGISTRY_SETTINGS, REGISTRY_FAMILIES, resolveRegistrySettings, parseRegistrySetting };
