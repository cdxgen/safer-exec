/**
 * CDXGEN SCA scanner policy.
 *
 * Hardened policy specifically designed for running cdxgen (Software Bill
 * of Materials generator) under the sandbox. Allows necessary package manager
 * executions, caches, and loopback connectivity.
 *
 * @module policies/cdxgen
 */

import { join } from 'node:path';
import { realpathSync } from 'node:fs';
import { nodeExecutable, nodeReadPaths } from '../standalone.js';
import { getSslPaths } from './sslhelper.js';
import { getPnpmPaths } from './pnpm.js';

/** The folders of the Node.js installation, with the links resolved. */
function getNodePaths() {
  const node = nodeExecutable();
  try {
    return nodeReadPaths(node && realpathSync(node));
  } catch {
    return nodeReadPaths(node);
  }
}

/**
 * Return the CDXGEN policy configuration.
 *
 * @returns {Object} The policy configuration
 */
export function cdxgenPolicy() {
  const home = process.env.HOME || process.env.USERPROFILE || '';
  const cwd = process.cwd();

  return {
    // Caller and file settings that route packages to a registry.
    registrySettings: ['npm', 'pnpm', 'yarn', 'bun', 'python', 'maven', 'gradle', 'go', 'cargo', 'nuget', 'rubygems', 'composer'],

    // 1. NETWORK RESTRICTIONS
    allowHosts: [
      'registry.npmjs.org',
      'registry.yarnpkg.com',
      'pypi.org',
      'files.pythonhosted.org',
      'repo.maven.apache.org',
      'crates.io',
      'proxy.golang.org',
      'goproxy.io',
    ],
    allowLoopback: true,

    // 2. READ PATHS
    readPaths: [
      ...getNodePaths(),
      ...getSslPaths(),
      cwd,
      join(home, 'go', 'pkg', 'mod'),
      join(home, '.m2'),
      join(home, '.gradle'),
      join(home, '.cargo'),
      join(home, '.npm'),
      join(home, '.config', 'pnpm'),
      ...getPnpmPaths(),
    ],

    // 3. WRITE PATHS
    writePaths: [
      cwd,
      join(home, '.npm'),
      join(home, '.gradle'),
      join(home, '.cargo'),
      join(home, '.cache', 'pip'),
      join(home, '.cache', 'ms-playwright'),
    ],

    // 4. ENVIRONMENT CONTROLS
    env: {
      PATH: process.env.PATH || '',
    },

    // 5. EXECUTION CONTROLS
    blockFork: false,
    denyPersistenceWrites: true,
    blockInterpreters: true,
    blockExec: [],
  };
}

export default cdxgenPolicy;
