import { createHash } from 'node:crypto';

/** The only fingerprint form: `sha256:` and 64 lower-case hex characters. The same shape as an OCI digest. */
export const FINGERPRINT_PATTERN = /^sha256:[0-9a-f]{64}$/;

/** Every refusal from this package. `code` is stable for callers; the message says what to do about it. */
export class FingerprintError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'FingerprintError';
    this.code = code;
  }
}

/**
 * @param {unknown} value
 * @returns {value is string}
 */
export function isFingerprint(value) {
  return typeof value === 'string' && FINGERPRINT_PATTERN.test(value);
}

/**
 * Strict: no upper case, no whitespace, no other algorithm. Throws `INVALID_FINGERPRINT` otherwise.
 * @param {unknown} value
 */
export function parseFingerprint(value) {
  if (!isFingerprint(value)) {
    const shown =
      typeof value === 'string'
        ? JSON.stringify(value.length > 80 ? `${value.slice(0, 80)}…` : value)
        : typeof value;
    throw new FingerprintError(
      'INVALID_FINGERPRINT',
      `not a fingerprint: ${shown}; expected sha256: followed by 64 lower-case hex characters`,
    );
  }
  return { algorithm: 'sha256', hex: value.slice('sha256:'.length), fingerprint: value };
}

/**
 * @param {Uint8Array | string} data
 * @returns {string}
 */
export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * @param {string} hex
 * @returns {string}
 */
export function toFingerprint(hex) {
  return parseFingerprint(`sha256:${hex}`).fingerprint;
}
