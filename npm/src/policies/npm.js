/**
 * NPM / Yarn / PNPM ecosystem policy.
 *
 * Hardened profile for running JavaScript package managers. Covers:
 * - NPM registry hosts
 * - Yarn registry hosts
 * - PNPM registry hosts
 * - Node binary detection
 * - SSL certificate paths
 * - Cache directory isolation
 *
 * @module policies/npm
 */

import { join } from 'node:path';
import { existsSync } from 'node:fs';
import { nodeReadPaths } from '../standalone.js';
import { getSslPaths } from './sslhelper.js';

export function npmPolicy() {
  const home = process.env.HOME || process.env.USERPROFILE || '';
  const cwd = process.cwd();

  return {
    // Caller and file settings that route packages to a registry.
    registrySettings: ['npm'],

    allowHosts: [
      'registry.npmjs.org',
      'registry.yarnpkg.com',
    ],

    readPaths: [
      ...nodeReadPaths(),
      ...getSslPaths(),
      join(cwd, 'package.json'),
      join(cwd, 'package-lock.json'),
      join(cwd, 'yarn.lock'),
      join(cwd, 'pnpm-lock.yaml'),
      join(cwd, '.npmrc'),
    ],

    writePaths: [
      join(cwd, 'node_modules'),
      join(cwd, 'package-lock.json'),
      join(cwd, 'yarn.lock'),
      join(cwd, 'pnpm-lock.yaml'),
      join(home, '.npm'),
      join(home, '.yarn'),
      join(home, '.pnpm-store'),
    ],

    env: {
      npm_config_loglevel: 'warn',
      npm_config_ignore_scripts: 'true',
      npm_config_audit: 'false',
      npm_config_fund: 'false',
      npm_config_update_notifier: 'false',
      npm_config_telemetry: 'false',
    },

    blockFork: true,

    denyPersistenceWrites: true,

    blockInterpreters: true,
    blockExec: ['*', 'gcc', 'g++', 'clang', 'clang++', 'cc', 'c++', 'ld', 'as', 'make', 'cmake', 'ninja'],
  };
}

export default npmPolicy;