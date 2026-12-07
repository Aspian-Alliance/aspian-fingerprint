/*
 * OCI image identity: the manifest digest (https://github.com/opencontainers/image-spec/blob/main/image-layout.md).
 * From a local image layout the digest is verified, not trusted: the manifest blob is re-hashed, and by default
 * every blob it reaches (config, layers, child manifests of an index) is re-hashed and size-checked too.
 */
import { readFile, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { hashRegularFile, notFound } from './file.js';
import { FINGERPRINT_PATTERN, FingerprintError } from './fingerprint.js';

const MANIFEST_TYPES = new Set([
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
]);
const INDEX_TYPES = new Set([
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
]);
const REF_NAME = 'org.opencontainers.image.ref.name';
const MAX_JSON = 4 * 1024 * 1024;

function invalid(message) {
  return new FingerprintError('OCI_INVALID_LAYOUT', message);
}

function checkDescriptor(d, where) {
  if (!d || typeof d !== 'object') throw invalid(`${where} is not a descriptor`);
  const { digest, size, mediaType, annotations } = d;
  if (typeof digest !== 'string') throw invalid(`${where} has no digest`);
  if (!digest.startsWith('sha256:')) {
    throw new FingerprintError(
      'OCI_UNSUPPORTED_DIGEST',
      `${where} uses ${JSON.stringify(digest.split(':')[0])}; only sha256 digests are accepted`,
    );
  }
  if (!FINGERPRINT_PATTERN.test(digest)) {
    throw new FingerprintError('OCI_UNSUPPORTED_DIGEST', `${where} has a malformed digest ${JSON.stringify(digest)}`);
  }
  if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) throw invalid(`${where} has no valid size`);
  return {
    digest,
    size,
    mediaType: typeof mediaType === 'string' ? mediaType : undefined,
    annotations: annotations && typeof annotations === 'object' ? annotations : {},
  };
}

async function readJson(path, what) {
  const info = await stat(path).catch((error) => {
    throw notFound(error, path);
  });
  if (!info.isFile()) throw invalid(`${what} is not a regular file`);
  if (info.size > MAX_JSON) throw invalid(`${what} is larger than ${MAX_JSON} bytes`);
  try {
    return JSON.parse(await readFile(path, 'utf8'));
  } catch {
    throw invalid(`${what} is not valid JSON`);
  }
}

async function fromLayout(dir, options) {
  const root = resolve(dir);
  const layout = await readJson(join(root, 'oci-layout'), 'oci-layout').catch((error) => {
    if (error instanceof FingerprintError && error.code === 'NOT_FOUND') {
      throw invalid(`${dir} is not an OCI image layout: it has no oci-layout file`);
    }
    throw error;
  });
  if (typeof layout?.imageLayoutVersion !== 'string') throw invalid(`${dir}/oci-layout has no imageLayoutVersion`);
  const index = await readJson(join(root, 'index.json'), 'index.json');
  if (!Array.isArray(index?.manifests)) throw invalid(`${dir}/index.json has no manifests array`);
  const descriptors = index.manifests.map((d, i) => checkDescriptor(d, `index.json manifests[${i}]`));

  let chosen = descriptors[0];
  if (options.select !== undefined) {
    const select = options.select;
    const matches = descriptors.filter((d) =>
      FINGERPRINT_PATTERN.test(select) ? d.digest === select : d.annotations[REF_NAME] === select,
    );
    if (matches.length === 0) throw new FingerprintError('OCI_AMBIGUOUS', `no manifest in index.json matches ${JSON.stringify(select)}`);
    if (new Set(matches.map((m) => m.digest)).size > 1) {
      throw new FingerprintError('OCI_AMBIGUOUS', `${matches.length} manifests in index.json match ${JSON.stringify(select)}`);
    }
    chosen = matches[0];
  } else if (descriptors.length !== 1) {
    const listing = descriptors
      .map((d) => `  ${d.digest}${typeof d.annotations[REF_NAME] === 'string' ? `  ${d.annotations[REF_NAME]}` : ''}`)
      .join('\n');
    throw new FingerprintError('OCI_AMBIGUOUS', `index.json lists ${descriptors.length} manifests; select one by digest or ref name:\n${listing}`);
  }
  if (!chosen) throw invalid(`${dir}/index.json lists no manifests`);

  let blobsVerified = 0;
  const verifyBlob = async (d, what) => {
    const path = join(root, 'blobs', 'sha256', d.digest.slice('sha256:'.length));
    const info = await stat(path).catch((error) => {
      throw notFound(error, path);
    });
    if (!info.isFile()) throw new FingerprintError('OCI_MISSING_BLOB', `missing blob for ${what} ${d.digest}`);
    const { hex, size } = await hashRegularFile(path, path, info);
    if (`sha256:${hex}` !== d.digest) {
      throw new FingerprintError('OCI_DIGEST_MISMATCH', `digest mismatch for ${what}: expected ${d.digest}, the blob hashes to sha256:${hex}`);
    }
    if (size !== d.size) {
      throw new FingerprintError(
        'OCI_SIZE_MISMATCH',
        `size mismatch for ${what} ${d.digest}: descriptor says ${d.size}, the blob has ${size} bytes`,
      );
    }
    blobsVerified++;
    return path;
  };
  const verifyBlobOrMissing = (d, what) =>
    verifyBlob(d, what).catch((error) => {
      if (error instanceof FingerprintError && error.code === 'NOT_FOUND') {
        throw new FingerprintError('OCI_MISSING_BLOB', `missing blob for ${what} ${d.digest}`);
      }
      throw error;
    });

  const seen = new Set();
  const walk = async (d, what, depth) => {
    const path = await verifyBlobOrMissing(d, what);
    const doc = await readJson(path, `${what} ${d.digest}`);
    const mediaType = typeof doc?.mediaType === 'string' ? doc.mediaType : d.mediaType;
    if (!mediaType || (!MANIFEST_TYPES.has(mediaType) && !INDEX_TYPES.has(mediaType))) {
      throw invalid(`${what} ${d.digest} is not an image manifest or index (mediaType ${JSON.stringify(mediaType)})`);
    }
    if (options.verify === 'manifest' || seen.has(d.digest)) return mediaType;
    seen.add(d.digest);
    if (INDEX_TYPES.has(mediaType)) {
      if (depth > 8) throw invalid(`image index nesting is deeper than 8 at ${d.digest}`);
      if (!Array.isArray(doc?.manifests)) throw invalid(`index ${d.digest} has no manifests array`);
      for (const [i, child] of doc.manifests.entries()) {
        await walk(checkDescriptor(child, `${d.digest} manifests[${i}]`), 'child manifest', depth + 1);
      }
    } else {
      await verifyBlobOrMissing(checkDescriptor(doc?.config, `${d.digest} config`), 'config');
      if (!Array.isArray(doc?.layers)) throw invalid(`manifest ${d.digest} has no layers array`);
      for (const [i, layer] of doc.layers.entries()) {
        await verifyBlobOrMissing(checkDescriptor(layer, `${d.digest} layers[${i}]`), `layer ${i}`);
      }
    }
    return mediaType;
  };
  const mediaType = await walk(chosen, 'manifest', 0);
  const refName = chosen.annotations[REF_NAME];
  return {
    kind: 'OCI_IMAGE',
    fingerprint: chosen.digest,
    source: 'oci-layout',
    verified: true,
    mediaType,
    ...(typeof refName === 'string' ? { refName } : {}),
    blobsVerified,
  };
}

const REPOSITORY = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/i;

function fromReference(ref) {
  const at = ref.lastIndexOf('@');
  if (at <= 0) {
    throw new FingerprintError(
      'OCI_NOT_AN_IDENTITY',
      `${JSON.stringify(ref)} is a name or tag, which is not an identity: a tag can be moved to other content. Pin it by digest (name@sha256:…) or fingerprint a local OCI layout. Resolving tags from a registry is not supported here, because it needs network access.`,
    );
  }
  const repository = ref.slice(0, at);
  const digest = ref.slice(at + 1);
  if (!digest.startsWith('sha256:')) {
    throw new FingerprintError('OCI_UNSUPPORTED_DIGEST', `only sha256 digests are accepted, not ${JSON.stringify(digest)}`);
  }
  if (!FINGERPRINT_PATTERN.test(digest)) {
    throw new FingerprintError('OCI_UNSUPPORTED_DIGEST', `malformed digest ${JSON.stringify(digest)}`);
  }
  const lastSegment = repository.slice(repository.lastIndexOf('/') + 1);
  if (lastSegment.includes(':')) {
    throw new FingerprintError(
      'OCI_NOT_AN_IDENTITY',
      `${JSON.stringify(ref)} has a tag as well as a digest; drop the tag so nobody mistakes it for the identity`,
    );
  }
  if (!REPOSITORY.test(repository)) {
    throw new FingerprintError('OCI_NOT_AN_IDENTITY', `${JSON.stringify(repository)} is not a valid repository name`);
  }
  return { kind: 'OCI_IMAGE', fingerprint: digest, source: 'reference', verified: false, repository };
}

/**
 * The manifest digest of an OCI image layout directory or digest-pinned registry reference.
 * @param {string} ref
 * @param {{ verify?: 'all' | 'manifest'; select?: string }} [options={}]
 */
export async function fingerprintOciImage(ref, options = {}) {
  if (ref.startsWith('oci:')) return fromLayout(ref.slice('oci:'.length), options);
  const local = await stat(ref).then(
    (s) => s.isDirectory(),
    () => false,
  );
  if (local) return fromLayout(ref, options);
  if (/^(?:\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(ref) || ref.includes('\\')) {
    throw new FingerprintError('NOT_FOUND', `${ref} is not a directory`);
  }
  return fromReference(ref);
}
