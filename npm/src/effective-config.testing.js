/**
 * For tests: what the engine makes of the config that the runner would send,
 * asked with `--check-config`.
 *
 * @module effective-config
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { engineConfigText, resolveBinaryPath } from './runner.js';

/** Whether there is no engine to ask. */
export const noEngine = !existsSync(resolveBinaryPath() ?? '') && 'no engine binary';

const packageRoot = dirname(dirname(fileURLToPath(import.meta.url)));

/**
 * @param {import('./index.js').SaferExec} exec - The sandbox
 * @param {string} cmd - The command
 * @param {string[]} [args=[]] - Its arguments
 * @returns {Promise<object>} The config with what the engine adds applied
 */
export async function effectiveConfig(exec, cmd, args = []) {
  const { config } = await exec._buildConfig(cmd, args);
  // Not in the temporary directory, which the command of the run can write.
  const dir = mkdtempSync(join(packageRoot, 'effective-config-'));
  try {
    const { reportFd: _, ...wire } = JSON.parse(engineConfigText(config));
    const file = join(dir, 'config.json');
    writeFileSync(file, JSON.stringify(wire));
    return JSON.parse(execFileSync(resolveBinaryPath(), ['--check-config', `--config-file=${file}`],
      { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'] }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
