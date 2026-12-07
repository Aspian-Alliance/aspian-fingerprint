/*
 * aspian-dir-v1: a canonical tree hash that gives the same fingerprint for the same tree on Windows, Linux and
 * macOS. The algorithm is specified in README.md; test/vectors.json holds published vectors that an independent
 * Python implementation reproduced from that text. Change nothing here without a new version label.
 */
import { lstat, readdir, readlink, realpath, stat } from 'node:fs/promises';
import { join, posix, resolve, sep } from 'node:path';
import { hashRegularFile, notFound } from './file.js';
import { FingerprintError, sha256Hex, toFingerprint } from './fingerprint.js';

export const DIR_ALGORITHM = 'aspian-dir-v1';
const DOMAIN_PREFIX = `${DIR_ALGORITHM}\n`;
export const DEFAULT_EXCLUDES = Object.freeze(['.git']);

const fatalUtf8 = new TextDecoder('utf-8', { fatal: true });
// C0 controls and DEL. A newline in a name could otherwise forge a manifest line.
const CONTROL = /[\u0000-\u001f\u007f]/;

/**
 * @param {Buffer} a
 * @param {Buffer} b
 */
function byteCompare(a, b) {
  return Buffer.compare(a, b);
}

/**
 * @param {string} name
 * @param {string} where
 */
function checkName(name, where) {
  if (name.includes('\\')) {
    throw new FingerprintError(
      'INVALID_NAME',
      `${where} contains a backslash, which is a separator on Windows, so the tree would not hash the same there`,
    );
  }
  if (CONTROL.test(name)) {
    throw new FingerprintError('INVALID_NAME', `${JSON.stringify(where)} contains a control character, which aspian-dir-v1 refuses`);
  }
}

/** Validates and NFC-normalises a relative POSIX path for the manifest. */
function canonicalPath(path) {
  const nfc = path.normalize('NFC');
  const segments = nfc.split('/');
  if (!nfc || segments.some((s) => s === '' || s === '.' || s === '..')) {
    throw new FingerprintError('INVALID_NAME', `${JSON.stringify(path)} is not a relative path in canonical form`);
  }
  for (const segment of segments) checkName(segment, nfc);
  return nfc;
}

/**
 * Builds the canonical manifest and fingerprint from entry lines without touching a file system.
 * @param {readonly { path: string; type: 'f' | 'l'; executable: boolean; sha256: string }[]} entries
 */
export function canonicalDirManifest(entries) {
  const lines = entries.map((entry) => {
    const path = canonicalPath(entry.path);
    if (!/^[0-9a-f]{64}$/.test(entry.sha256)) {
      throw new FingerprintError('INVALID_OPTION', `entry ${path} has an invalid sha256`);
    }
    if (entry.type !== 'f' && entry.type !== 'l') {
      throw new FingerprintError('INVALID_OPTION', `entry ${path} has an invalid type`);
    }
    const mode = entry.type === 'f' && entry.executable ? 'x' : '-';
    return { key: Buffer.from(path, 'utf8'), path, line: `${entry.type} ${mode} ${entry.sha256} ${path}\n` };
  });
  lines.sort((a, b) => byteCompare(a.key, b.key));
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].path === lines[i - 1].path) {
      throw new FingerprintError('DUPLICATE_PATH', `two entries have the same path after NFC normalisation: ${lines[i].path}`);
    }
  }
  const manifest = DOMAIN_PREFIX + lines.map((l) => l.line).join('');
  return { manifest, fingerprint: toFingerprint(sha256Hex(Buffer.from(manifest, 'utf8'))) };
}

/**
 * Whether a link at `relPath` (POSIX, relative to the root) with this target leaves the root, judged on strings alone.
 * @param {string} relPath
 * @param {string} target
 */
export function symlinkEscapesRoot(relPath, target) {
  const t = target.replaceAll('\\', '/');
  if (t.startsWith('/') || /^[A-Za-z]:/.test(t)) return true;
  const joined = posix.normalize(posix.join(posix.dirname(relPath), t));
  return joined === '..' || joined.startsWith('../') || joined.startsWith('/');
}

function normaliseRelative(input, what) {
  let p = input.replaceAll('\\', '/').normalize('NFC');
  while (p.startsWith('./')) p = p.slice(2);
  p = p.replace(/\/+$/, '');
  if (!p || p.startsWith('/') || /^[A-Za-z]:/.test(p)) {
    throw new FingerprintError('INVALID_OPTION', `${what} ${JSON.stringify(input)} must be a non-empty path relative to the root`);
  }
  if (p.split('/').some((s) => s === '' || s === '.' || s === '..')) {
    throw new FingerprintError('INVALID_OPTION', `${what} ${JSON.stringify(input)} must not contain empty, . or .. segments`);
  }
  return p;
}

function decodeName(raw, where) {
  try {
    return fatalUtf8.decode(raw);
  } catch {
    throw new FingerprintError(
      'INVALID_NAME',
      `a name in ${where || 'the root'} is not valid UTF-8 (bytes ${raw.toString('hex')}); aspian-dir-v1 hashes UTF-8 names only`,
    );
  }
}

function within(child, parent) {
  const c = process.platform === 'win32' ? child.toLowerCase() : child;
  const p = process.platform === 'win32' ? parent.toLowerCase() : parent;
  return c === p || c.startsWith(p.endsWith(sep) ? p : p + sep);
}

function specialKind(info) {
  if (info.isFIFO()) return 'FIFO';
  if (info.isSocket()) return 'socket';
  if (info.isCharacterDevice()) return 'character device';
  if (info.isBlockDevice()) return 'block device';
  return 'unknown type';
}

/**
 * The aspian-dir-v1 fingerprint of a directory tree.
 * @param {string} path
 * @param {{ exclude?: readonly string[]; defaultExcludes?: boolean; executable?: 'detect' | 'ignore' | readonly string[]; allowExternalSymlinks?: boolean }} [options={}]
 */
export async function fingerprintDir(path, options = {}) {
  const excludes = [
    ...new Set([
      ...(options.defaultExcludes === false ? [] : DEFAULT_EXCLUDES),
      ...(options.exclude ?? []).map((e) => normaliseRelative(e, 'exclude')),
    ]),
  ].sort((a, b) => byteCompare(Buffer.from(a), Buffer.from(b)));

  const nameExcludes = new Set(excludes.filter((e) => !e.includes('/')));
  const pathExcludes = excludes.filter((e) => e.includes('/'));
  const isExcluded = (rel, name) => nameExcludes.has(name) || pathExcludes.some((p) => rel === p || rel.startsWith(`${p}/`));

  const mode = options.executable ?? 'detect';
  const listed = Array.isArray(mode) ? new Set(mode.map((p) => normaliseRelative(p, 'executable'))) : null;
  const detect = mode === 'detect' && process.platform !== 'win32';

  const root = resolve(path);
  const rootInfo = await stat(root).catch((error) => {
    throw notFound(error, path);
  });
  if (!rootInfo.isDirectory()) {
    throw new FingerprintError(
      'NOT_A_DIRECTORY',
      `${path} is not a directory${rootInfo.isFile() ? ' (it is a file: use the file type)' : ''}`,
    );
  }
  const realRoot = await realpath(root);

  const entries = [];
  const walk = async (absDir, relDir) => {
    const names = await readdir(absDir, { encoding: 'buffer' });
    for (const raw of names) {
      const name = decodeName(raw, relDir);
      const nfc = name.normalize('NFC');
      const rel = relDir ? `${relDir}/${nfc}` : nfc;
      if (isExcluded(rel, nfc)) continue;
      checkName(name, rel);
      const abs = join(absDir, name);
      const info = await lstat(abs);
      if (info.isSymbolicLink()) {
        const rawTarget = await readlink(abs, { encoding: 'buffer' });
        let target = decodeName(rawTarget, `the target of ${rel}`);
        if (process.platform === 'win32') target = target.replaceAll('\\', '/');
        target = target.normalize('NFC');
        if (!options.allowExternalSymlinks) {
          let escapes = symlinkEscapesRoot(rel, target);
          if (!escapes) {
            const landed = await realpath(abs).catch((error) => {
              const code = error?.code;
              if (code === 'ENOENT' || code === 'ELOOP' || code === 'ENOTDIR') return null;
              throw error;
            });
            escapes = landed !== null && !within(landed, realRoot);
          }
          if (escapes) {
            throw new FingerprintError(
              'SYMLINK_OUTSIDE_ROOT',
              `symlink ${rel} points outside the root (target ${JSON.stringify(target)}); links are never followed, and one out of the tree is refused. Exclude it, or pass allowExternalSymlinks to hash it as a link.`,
            );
          }
        }
        entries.push({ path: rel, type: 'l', executable: false, sha256: sha256Hex(Buffer.from(target, 'utf8')) });
      } else if (info.isDirectory()) {
        await walk(abs, rel);
      } else if (info.isFile()) {
        const { hex } = await hashRegularFile(abs, rel, info);
        const executable = listed ? listed.has(rel) : detect && (info.mode & 0o111) !== 0;
        entries.push({ path: rel, type: 'f', executable, sha256: hex });
      } else {
        throw new FingerprintError(
          'SPECIAL_FILE',
          `special file (${specialKind(info)}) refused: ${rel}. Only regular files and symlinks can be fingerprinted; exclude it.`,
        );
      }
    }
  };
  await walk(root, '');

  if (listed) {
    const files = new Set(entries.filter((e) => e.type === 'f').map((e) => e.path));
    const unknown = [...listed].filter((p) => !files.has(p));
    if (unknown.length) {
      throw new FingerprintError('INVALID_OPTION', `executable paths are not regular files in the tree: ${unknown.join(', ')}`);
    }
  }

  const { manifest, fingerprint } = canonicalDirManifest(entries);
  return { kind: 'DIR', algorithm: DIR_ALGORITHM, fingerprint, manifest, entries: entries.length, excludes };
}
