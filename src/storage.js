import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { LedgerError } from './crypto.js';

/**
 * Atomically write JSON to disk using temp file + fsync + rename so a crash
 * can never leave partial or unreadable JSON.
 *
 * @param {string} filePath
 * @param {unknown} data
 * @param {{ mode?: number }} [options]
 */
export function writeJsonAtomic(filePath, data, { mode } = {}) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmpPath = `${resolved}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  const fd = fs.openSync(tmpPath, 'wx', mode ?? 0o666);
  try {
    fs.writeFileSync(fd, payload, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (mode !== undefined) {
    fs.chmodSync(tmpPath, mode);
  }
  fs.renameSync(tmpPath, resolved);
  if (mode !== undefined) {
    fs.chmodSync(resolved, mode);
  }
}

/**
 * Write JSON exclusively (`wx`), refusing to overwrite an existing file.
 *
 * @param {string} filePath
 * @param {unknown} data
 * @param {{ mode?: number, label?: string }} [options]
 */
export function writeJsonExclusive(filePath, data, { mode = 0o600, label = 'file' } = {}) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  let fd;
  try {
    fd = fs.openSync(resolved, 'wx', mode);
  } catch (err) {
    if (err?.code === 'EEXIST') {
      throw new LedgerError(
        'FILE_EXISTS',
        `Refusing to overwrite existing ${label} "${resolved}". Choose a different path.`,
      );
    }
    throw err;
  }
  try {
    fs.writeFileSync(fd, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(resolved, mode);
}

/**
 * Ensure no two configured file paths resolve to the same target.
 *
 * @param {Array<{ name: string, filePath: string | null | undefined }>} entries
 */
export function assertDistinctPaths(entries) {
  /** @type {Map<string, string>} */
  const seen = new Map();
  for (const { name, filePath } of entries) {
    if (!filePath) continue;
    const resolved = path.resolve(filePath);
    const existing = seen.get(resolved);
    if (existing) {
      throw new LedgerError(
        'PATH_CONFLICT',
        `Conflicting storage paths: ${existing} and ${name} both resolve to "${resolved}"`,
      );
    }
    seen.set(resolved, name);
  }
}

/**
 * Acquire an exclusive advisory lockfile (`${targetPath}.lock`) using atomic `wx` open.
 * Returns a release function that removes the lockfile.
 *
 * @param {string} targetPath
 * @param {{ timeoutMs?: number, retryIntervalMs?: number }} [options]
 * @returns {() => void} release
 */
export function acquireFileLock(targetPath, { timeoutMs = 5_000, retryIntervalMs = 20 } = {}) {
  const resolved = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const lockPath = `${resolved}.lock`;
  const deadline = Date.now() + timeoutMs;
  const sleepBuf = new Int32Array(new SharedArrayBuffer(4));

  while (true) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      try {
        fs.writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, acquiredAt: new Date().toISOString() }),
          'utf8',
        );
      } finally {
        fs.closeSync(fd);
      }
      let released = false;
      return () => {
        if (released) return;
        released = true;
        try {
          fs.unlinkSync(lockPath);
        } catch {
          // Lock already removed
        }
      };
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      if (Date.now() >= deadline) {
        throw new LedgerError(
          'FILE_LOCKED',
          `Timed out waiting for lock on "${resolved}" (${lockPath}). Another process may be using it.`,
        );
      }
      Atomics.wait(sleepBuf, 0, 0, retryIntervalMs);
    }
  }
}

/**
 * Run a synchronous function while holding an exclusive file lock on `targetPath`.
 *
 * @template T
 * @param {string} targetPath
 * @param {() => T} fn
 * @param {{ timeoutMs?: number }} [options]
 * @returns {T}
 */
export function withFileLock(targetPath, fn, options = {}) {
  const release = acquireFileLock(targetPath, options);
  try {
    return fn();
  } finally {
    release();
  }
}
