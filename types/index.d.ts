export type ArtifactKind = 'FILE' | 'DIR' | 'OCI_IMAGE';

export type FingerprintErrorCode =
  | 'INVALID_FINGERPRINT'
  | 'NOT_FOUND'
  | 'NOT_A_FILE'
  | 'NOT_A_DIRECTORY'
  | 'SPECIAL_FILE'
  | 'SYMLINK_OUTSIDE_ROOT'
  | 'INVALID_NAME'
  | 'DUPLICATE_PATH'
  | 'INVALID_OPTION'
  | 'CHANGED_DURING_READ'
  | 'OCI_INVALID_LAYOUT'
  | 'OCI_UNSUPPORTED_DIGEST'
  | 'OCI_MISSING_BLOB'
  | 'OCI_DIGEST_MISMATCH'
  | 'OCI_SIZE_MISMATCH'
  | 'OCI_AMBIGUOUS'
  | 'OCI_NOT_AN_IDENTITY';

export declare const FINGERPRINT_PATTERN: RegExp;
export declare const DIR_ALGORITHM: 'aspian-dir-v1';
export declare const DEFAULT_EXCLUDES: readonly string[];

export declare class FingerprintError extends Error {
  readonly code: FingerprintErrorCode;
  constructor(code: FingerprintErrorCode, message: string);
}

export interface ParsedFingerprint {
  algorithm: 'sha256';
  hex: string;
  fingerprint: string;
}

export declare function isFingerprint(value: unknown): value is string;
export declare function parseFingerprint(value: unknown): ParsedFingerprint;
export declare function sha256Hex(data: Uint8Array | string): string;

export interface FileFingerprint {
  kind: 'FILE';
  fingerprint: string;
  size: number;
}

export declare function fingerprintFile(path: string): Promise<FileFingerprint>;

export interface DirEntryLine {
  path: string;
  type: 'f' | 'l';
  executable: boolean;
  sha256: string;
}

export interface DirFingerprintOptions {
  exclude?: readonly string[];
  defaultExcludes?: boolean;
  executable?: 'detect' | 'ignore' | readonly string[];
  allowExternalSymlinks?: boolean;
}

export interface DirFingerprint {
  kind: 'DIR';
  algorithm: 'aspian-dir-v1';
  fingerprint: string;
  manifest: string;
  entries: number;
  excludes: string[];
}

export declare function canonicalDirManifest(entries: readonly DirEntryLine[]): { manifest: string; fingerprint: string };
export declare function symlinkEscapesRoot(relPath: string, target: string): boolean;
export declare function fingerprintDir(path: string, options?: DirFingerprintOptions): Promise<DirFingerprint>;

export interface OciFingerprintOptions {
  verify?: 'all' | 'manifest';
  select?: string;
}

export interface OciLayoutFingerprint {
  kind: 'OCI_IMAGE';
  fingerprint: string;
  source: 'oci-layout';
  verified: true;
  mediaType: string;
  refName?: string;
  blobsVerified: number;
}

export interface OciReferenceFingerprint {
  kind: 'OCI_IMAGE';
  fingerprint: string;
  source: 'reference';
  verified: false;
  repository: string;
}

export type OciFingerprint = OciLayoutFingerprint | OciReferenceFingerprint;

export declare function fingerprintOciImage(ref: string, options?: OciFingerprintOptions): Promise<OciFingerprint>;
