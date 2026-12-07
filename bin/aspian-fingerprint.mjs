#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs';
import { stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  fingerprintDir,
  fingerprintFile,
  fingerprintOciImage,
} from '../src/index.js';

const pkgPath = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
const PKG_VERSION = JSON.parse(readFileSync(pkgPath, 'utf8')).version;

function printHelp() {
  console.log(`aspian-fingerprint v${PKG_VERSION}
Zero-dependency deterministic artifact fingerprinting for files, cross-platform
directories (aspian-dir-v1), and local OCI image layouts.

Usage:
  aspian-fingerprint <target> [options]

Options:
  --type <file|dir|oci>        Force artifact type (auto-detected by default)
  --exclude <name-or-path>     Exclude name/path from directory tree (repeatable)
  --no-default-excludes        Include .git in directory fingerprints
  --executable <path>          Mark path executable (repeatable; cross-platform)
  --ignore-executable          Hash every file with '-' mode
  --allow-external-symlinks    Hash symlinks escaping root as link strings
  --verify <all|manifest>      OCI layout verification depth (default: all)
  --select <digest-or-ref>     Select manifest when OCI index.json has multiple
  --manifest                   Print the exact canonical aspian-dir-v1 manifest
  --json                       Print structured JSON output
  --version                    Print version
  --help                       Print help

Examples:
  npx aspian-fingerprint ./dist
  npx aspian-fingerprint ./dist --exclude node_modules --json
  npx aspian-fingerprint ./dist --manifest
  npx aspian-fingerprint ./release.tar.gz
  npx aspian-fingerprint ./oci-image-dir
`);
}

function parseArgs(argv) {
  /** @type {{ exclude: string[]; executable: string[]; flags: Record<string, string | boolean>; positional: string[] }} */
  const out = { exclude: [], executable: [], flags: {}, positional: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--exclude') {
      out.exclude.push(argv[++i] ?? '');
    } else if (token.startsWith('--exclude=')) {
      out.exclude.push(token.slice('--exclude='.length));
    } else if (token === '--executable') {
      out.executable.push(argv[++i] ?? '');
    } else if (token.startsWith('--executable=')) {
      out.executable.push(token.slice('--executable='.length));
    } else if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        out.flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const valueFlags = new Set(['type', 'verify', 'select']);
        if (valueFlags.has(key) && argv[i + 1] !== undefined) {
          out.flags[key] = argv[++i];
        } else {
          out.flags[key] = true;
        }
      }
    } else {
      out.positional.push(token);
    }
  }
  return out;
}

const parsed = parseArgs(process.argv.slice(2));
if (parsed.flags.version) {
  console.log(PKG_VERSION);
  process.exit(0);
}
if (parsed.flags.help || parsed.positional.length === 0) {
  printHelp();
  process.exit(0);
}

const target = parsed.positional[0];
const forcedType = typeof parsed.flags.type === 'string' ? parsed.flags.type.toLowerCase() : null;

async function detectKind(input) {
  if (forcedType) return forcedType;
  if (input.startsWith('oci:')) return 'oci';
  const info = await stat(input).catch(() => null);
  if (info?.isFile()) return 'file';
  if (info?.isDirectory()) {
    return existsSync(join(input, 'oci-layout')) ? 'oci' : 'dir';
  }
  if (input.includes('@sha256:')) return 'oci';
  return 'file';
}

try {
  const kind = await detectKind(target);
  let result;
  if (kind === 'file') {
    result = await fingerprintFile(target);
  } else if (kind === 'dir') {
    const executable = parsed.flags['ignore-executable']
      ? 'ignore'
      : parsed.executable.length > 0
        ? parsed.executable
        : 'detect';
    result = await fingerprintDir(target, {
      exclude: parsed.exclude,
      defaultExcludes: !parsed.flags['no-default-excludes'],
      executable,
      allowExternalSymlinks: Boolean(parsed.flags['allow-external-symlinks']),
    });
  } else if (kind === 'oci') {
    result = await fingerprintOciImage(target, {
      verify: parsed.flags.verify === 'manifest' ? 'manifest' : 'all',
      select: typeof parsed.flags.select === 'string' ? parsed.flags.select : undefined,
    });
  } else {
    throw new Error(`Unknown --type "${kind}". Expected file, dir, or oci.`);
  }

  if (parsed.flags.manifest) {
    if (result.kind !== 'DIR') {
      console.error('--manifest is only valid for directory fingerprints.');
      process.exit(1);
    }
    process.stdout.write(result.manifest);
  } else if (parsed.flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(result.fingerprint);
  }
} catch (err) {
  console.error(`Error${err.code ? ` [${err.code}]` : ''}: ${err.message}`);
  process.exit(1);
}
