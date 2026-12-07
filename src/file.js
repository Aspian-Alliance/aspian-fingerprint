import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open, stat } from 'node:fs/promises';
import { FingerprintError, toFingerprint } from './fingerprint.js';

const CHUNK = 1024 * 1024;

/**
 * Lower-case hex SHA-256 of a regular file, read in 1 MiB chunks so a large file is never held in memory.
 * @param {string} path
 * @param {string} [displayPath]
 * @param {import('node:fs').Stats} [expected]
 */
export async function hashRegularFile(path, displayPath = path, expected) {
  // O_NONBLOCK keeps open() from hanging if a FIFO was swapped in after the caller's lstat; fstat then refuses it.
  const handle = await open(path, constants.O_RDONLY | (process.platform === 'win32' ? 0 : constants.O_NONBLOCK)).catch((error) => {
    throw notFound(error, displayPath);
  });
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new FingerprintError('NOT_A_FILE', `${displayPath} is not a regular file`);
    if (expected && (info.ino !== expected.ino || info.dev !== expected.dev)) {
      throw new FingerprintError('CHANGED_DURING_READ', `${displayPath} was replaced while it was being fingerprinted`);
    }
    const hash = createHash('sha256');
    const buffer = Buffer.allocUnsafe(CHUNK);
    let size = 0;
    for (;;) {
      const { bytesRead } = await handle.read(buffer, 0, CHUNK, null);
      if (bytesRead === 0) break;
      hash.update(buffer.subarray(0, bytesRead));
      size += bytesRead;
    }
    return { hex: hash.digest('hex'), size };
  } finally {
    await handle.close();
  }
}

/**
 * `sha256:<hex>` of a file's bytes. Refuses directories, devices, FIFOs and sockets.
 * @param {string} path
 */
export async function fingerprintFile(path) {
  const info = await stat(path).catch((error) => {
    throw notFound(error, path);
  });
  if (!info.isFile()) {
    throw new FingerprintError(
      'NOT_A_FILE',
      `${path} is not a regular file${info.isDirectory() ? ' (it is a directory: use the dir type)' : ''}`,
    );
  }
  const { hex, size } = await hashRegularFile(path, path, info);
  return { kind: 'FILE', fingerprint: toFingerprint(hex), size };
}

/**
 * @param {any} error
 * @param {string} path
 */
export function notFound(error, path) {
  const code = error?.code;
  if (code === 'ENOENT' || code === 'ENOTDIR') return new FingerprintError('NOT_FOUND', `${path} does not exist`);
  return error;
}
