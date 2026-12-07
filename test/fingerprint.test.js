import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, readFile, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  FingerprintError,
  canonicalDirManifest,
  fingerprintDir,
  fingerprintFile,
  fingerprintOciImage,
  isFingerprint,
  parseFingerprint,
  sha256Hex,
  symlinkEscapesRoot,
} from '../src/index.js';

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'aspian-fingerprint.mjs');
const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

const temps = [];
async function tempDir(prefix = 'aspian-fp-test-') {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  temps.push(dir);
  return dir;
}

after(async () => {
  await Promise.all(temps.map((d) => rm(d, { recursive: true, force: true })));
});

function contentBytes(spec) {
  if ('utf8' in spec) return Buffer.from(spec.utf8, 'utf8');
  if ('hex' in spec) return Buffer.from(spec.hex, 'hex');
  if ('repeat' in spec) {
    const unit = Buffer.from(spec.repeat.hex, 'hex');
    const buf = Buffer.allocUnsafe(unit.length * spec.repeat.count);
    for (let i = 0; i < spec.repeat.count; i++) unit.copy(buf, i * unit.length);
    return buf;
  }
  throw new Error('unknown content spec');
}

async function canSymlink() {
  const dir = await tempDir('aspian-fp-sym-');
  try {
    await writeFile(join(dir, 'a'), 'a');
    await symlink('a', join(dir, 'b'));
    return true;
  } catch {
    return false;
  }
}

async function materialise(root, entries) {
  for (const e of entries) {
    const target = join(root, ...e.path.split('/'));
    await mkdir(dirname(target), { recursive: true });
    if (e.type === 'f') {
      await writeFile(target, contentBytes(e.content));
      if (e.executable && process.platform !== 'win32') await chmod(target, 0o755);
    } else {
      await symlink(e.target, target);
    }
  }
}

const symlinksWork = await canSymlink();

describe('parseFingerprint & isFingerprint', () => {
  it('accepts valid sha256 digests and rejects uppercase, whitespace, or other algorithms', () => {
    const valid = `sha256:${'a'.repeat(64)}`;
    assert.equal(isFingerprint(valid), true);
    assert.deepEqual(parseFingerprint(valid), { algorithm: 'sha256', hex: 'a'.repeat(64), fingerprint: valid });

    for (const bad of [`sha256:${'A'.repeat(64)}`, `sha512:${'a'.repeat(128)}`, ` ${valid}`, 'not-a-hash', 123]) {
      assert.equal(isFingerprint(bad), false);
      assert.throws(() => parseFingerprint(bad), (err) => err instanceof FingerprintError && err.code === 'INVALID_FINGERPRINT');
    }
  });
});

describe('published test vectors (test/vectors.json)', () => {
  for (const vector of vectors.file) {
    it(`file vector: ${vector.name}`, async () => {
      const dir = await tempDir();
      const file = join(dir, 'f');
      await writeFile(file, contentBytes(vector.content));
      const res = await fingerprintFile(file);
      assert.equal(res.fingerprint, vector.fingerprint);
    });
  }

  for (const vector of vectors.dir) {
    it(`dir vector (canonical manifest): ${vector.name}`, () => {
      const result = canonicalDirManifest(
        vector.entries.map((e) =>
          e.type === 'f'
            ? { path: e.path, type: 'f', executable: e.executable, sha256: sha256Hex(contentBytes(e.content)) }
            : { path: e.path, type: 'l', executable: false, sha256: sha256Hex(Buffer.from(e.target.normalize('NFC'), 'utf8')) },
        ),
      );
      assert.equal(result.manifest, vector.manifest);
      assert.equal(result.fingerprint, vector.fingerprint);
    });

    const needsSymlinks = vector.entries.some((e) => e.type === 'l');
    it(`dir vector (on disk): ${vector.name}`, { skip: needsSymlinks && !symlinksWork }, async () => {
      const root = await tempDir();
      await materialise(root, vector.entries);
      const execPaths = vector.entries.filter((e) => e.type === 'f' && e.executable).map((e) => e.path);
      const result = await fingerprintDir(root, { executable: execPaths });
      assert.equal(result.manifest, vector.manifest);
      assert.equal(result.fingerprint, vector.fingerprint);
    });
  }
});

describe('fingerprintDir security & portability', () => {
  it('excludes .git by default, respects explicit excludes, and ignores .gitignore', async () => {
    const root = await tempDir();
    await materialise(root, [
      { path: 'README.md', type: 'f', executable: false, content: { utf8: 'hi\n' } },
      { path: '.git/HEAD', type: 'f', executable: false, content: { utf8: 'ref: refs/heads/main\n' } },
      { path: '.gitignore', type: 'f', executable: false, content: { utf8: 'secret.txt\n' } },
      { path: 'secret.txt', type: 'f', executable: false, content: { utf8: 'tracked\n' } },
      { path: 'node_modules/pkg/index.js', type: 'f', executable: false, content: { utf8: '1' } },
    ]);

    const res = await fingerprintDir(root, { exclude: ['node_modules'] });
    assert.ok(!res.manifest.includes('.git/HEAD'));
    assert.ok(!res.manifest.includes('node_modules'));
    assert.ok(res.manifest.includes('secret.txt'));
    assert.deepEqual(res.excludes, ['.git', 'node_modules']);
  });

  it('detects lexical symlink escapes', () => {
    assert.equal(symlinkEscapesRoot('link', 'a.txt'), false);
    assert.equal(symlinkEscapesRoot('sub/up', '../a.txt'), false);
    assert.equal(symlinkEscapesRoot('link', '../outside'), true);
    assert.equal(symlinkEscapesRoot('link', '/etc/passwd'), true);
    assert.equal(symlinkEscapesRoot('link', 'C:/Windows'), true);
  });

  it('changes fingerprint when a file is renamed', async () => {
    const root = await tempDir();
    await materialise(root, [{ path: 'a.txt', type: 'f', executable: false, content: { utf8: 'same' } }]);
    const before = await fingerprintDir(root);
    await rename(join(root, 'a.txt'), join(root, 'b.txt'));
    const afterRename = await fingerprintDir(root);
    assert.notEqual(afterRename.fingerprint, before.fingerprint);
  });
});

describe('fingerprintOciImage (local layout & pinned references)', () => {
  const digestOf = (bytes) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
  const MANIFEST = 'application/vnd.oci.image.manifest.v1+json';
  const INDEX = 'application/vnd.oci.image.index.v1+json';

  async function buildSingleImageLayout() {
    const dir = await tempDir('aspian-fp-oci-');
    await mkdir(join(dir, 'blobs', 'sha256'), { recursive: true });
    await writeFile(join(dir, 'oci-layout'), JSON.stringify({ imageLayoutVersion: '1.0.0' }));
    const put = async (bytes) => {
      const digest = digestOf(bytes);
      await writeFile(join(dir, 'blobs', 'sha256', digest.slice('sha256:'.length)), bytes);
      return digest;
    };
    const layerBytes = Buffer.from('synthetic layer one');
    const layer = await put(layerBytes);
    const configBytes = Buffer.from(JSON.stringify({ architecture: 'amd64', os: 'linux', rootfs: { type: 'layers', diff_ids: [layer] } }));
    const config = await put(configBytes);
    const manifestBytes = Buffer.from(
      JSON.stringify({
        schemaVersion: 2,
        mediaType: MANIFEST,
        config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: config, size: configBytes.length },
        layers: [{ mediaType: 'application/vnd.oci.image.layer.v1.tar', digest: layer, size: layerBytes.length }],
      }),
    );
    const manifest = await put(manifestBytes);
    await writeFile(join(dir, 'index.json'), JSON.stringify({ schemaVersion: 2, mediaType: INDEX, manifests: [{ mediaType: MANIFEST, digest: manifest, size: manifestBytes.length }] }));
    return { dir, manifest, layer };
  }

  it('verifies a local OCI layout and catches tampered layer blobs', async () => {
    const { dir, manifest, layer } = await buildSingleImageLayout();
    const res = await fingerprintOciImage(dir);
    assert.equal(res.fingerprint, manifest);
    assert.equal(res.verified, true);
    assert.equal(res.blobsVerified, 3);

    // Tamper with layer
    await writeFile(join(dir, 'blobs', 'sha256', layer.slice('sha256:'.length)), 'tampered layer');
    await assert.rejects(() => fingerprintOciImage(dir), (err) => err instanceof FingerprintError && err.code === 'OCI_DIGEST_MISMATCH');

    // Manifest-only mode skips layers
    const shallow = await fingerprintOciImage(dir, { verify: 'manifest' });
    assert.equal(shallow.fingerprint, manifest);
    assert.equal(shallow.blobsVerified, 1);
  });

  it('accepts digest-pinned references as unverified and refuses mutable tags', async () => {
    const hex = 'a'.repeat(64);
    const ref = await fingerprintOciImage(`registry.example/app@sha256:${hex}`);
    assert.equal(ref.verified, false);
    assert.equal(ref.fingerprint, `sha256:${hex}`);

    await assert.rejects(() => fingerprintOciImage('registry.example/app:latest'), (err) => err instanceof FingerprintError && err.code === 'OCI_NOT_AN_IDENTITY');
    await assert.rejects(() => fingerprintOciImage(`registry.example/app:1.0@sha256:${hex}`), (err) => err instanceof FingerprintError && err.code === 'OCI_NOT_AN_IDENTITY');
  });
});

describe('aspian-fingerprint CLI', () => {
  it('fingerprints files and directories via CLI with --json and --manifest', async () => {
    const root = await tempDir('aspian-fp-cli-');
    await materialise(root, [{ path: 'hello.txt', type: 'f', executable: false, content: { utf8: 'hello\n' } }]);

    const dirRun = spawnSync(process.execPath, [CLI, root], { encoding: 'utf8' });
    assert.equal(dirRun.status, 0, dirRun.stderr);
    assert.equal(dirRun.stdout.trim(), 'sha256:5543ad947d702b99799d5e54e66ba0242b9c3fc83d1b7fe7f13192ab3b574335');

    const manifestRun = spawnSync(process.execPath, [CLI, root, '--manifest'], { encoding: 'utf8' });
    assert.equal(manifestRun.status, 0);
    assert.equal(manifestRun.stdout, 'aspian-dir-v1\nf - 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03 hello.txt\n');

    const fileRun = spawnSync(process.execPath, [CLI, join(root, 'hello.txt'), '--json'], { encoding: 'utf8' });
    assert.equal(fileRun.status, 0);
    const parsed = JSON.parse(fileRun.stdout);
    assert.equal(parsed.kind, 'FILE');
    assert.equal(parsed.fingerprint, 'sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03');
  });
});
