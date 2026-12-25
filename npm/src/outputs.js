/**
 * The files that the CLI writes its reports to.
 *
 * @module outputs
 */

import { constants, fstatSync, ftruncateSync, openSync, statSync, writeSync } from 'node:fs';

/**
 * Opens a report file whose content is replaced once the run has ended. The
 * file is made when it is missing and keeps its content until then. It is not
 * opened for appending: Windows then lacks the right to shorten it.
 *
 * @param {string} path - The file
 * @returns {{ path: string, fd: number }} The open file
 */
export function openOutput(path) {
  return { path, fd: openSync(path, constants.O_WRONLY | constants.O_CREAT, 0o666) };
}

/**
 * Replaces the content of an open output file. A failure is reported as a
 * warning, so that the exit status of the command is not lost with it.
 *
 * @param {{ path: string, fd: number }} file - The file from {@link openOutput}
 * @param {string} text - The new content
 * @returns {boolean} Whether the file was written
 */
export function writeOutput(file, text) {
  try {
    const opened = fstatSync(file.fd);
    const data = Buffer.from(text);
    if (opened.isFile()) {
      ftruncateSync(file.fd);
    }
    // A pipe or a terminal has no positions.
    for (let done = 0; done < data.length;) {
      done += writeSync(file.fd, data, done, data.length - done, opened.isFile() ? done : null);
    }
    const named = statSync(file.path, { throwIfNoEntry: false });
    if (opened.isFile() && (named?.ino !== opened.ino || named?.dev !== opened.dev)) {
      process.stderr.write(`[safer-exec] Warning: ${file.path} was replaced during the run and is not the report\n`);
    }
    return true;
  } catch (err) {
    process.stderr.write(`[safer-exec] Warning: ${file.path} could not be written: ${err.message}\n`);
    return false;
  }
}
