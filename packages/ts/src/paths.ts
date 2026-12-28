import { lstatSync, readlinkSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, normalize, parse, posix as posixPath, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveRecoveryHint } from './recovery.js';

export type PathDenyReason =
  | 'null_byte'
  | 'outside_allow_roots'
  | 'denied_glob'
  | 'excluded_project'
  | 'symlink_loop'
  | 'invalid_uri'
  | 'max_depth_exceeded'
  | 'path_too_long';

export interface PathPolicyOptions {
  /** Allowed root directories. When provided and non-empty, resolved paths must stay strictly inside at least one root. */
  allowRoots?: string[];
  /** Additional glob patterns to deny. */
  denyGlobs?: string[];
  /** Whether to include DEFAULT_DENY_GLOBS (.env, .ssh, .aws, .gnupg, .git/config, *.pem, *.key, id_rsa*, id_ed25519*). Defaults to true. */
  useDefaultDenyGlobs?: boolean;
  /** Whether deny globs match case-sensitively. Defaults to false (case-insensitive for cross-platform safety on macOS/Windows). */
  caseSensitiveGlobs?: boolean;
  /** Exact case-insensitive path-segment or basename-stem project names to block (e.g. ['corp'] blocks 'work/corp/a.md' and 'corp.md' but NOT 'memory/incorporate.md'). */
  excludeProjects?: string[];
  /** Base directory for resolving relative paths. Defaults to process.cwd(). */
  baseDir?: string;
  /** Maximum recursion depth for inspectValuePaths. Defaults to 64 (fails closed if exceeded). */
  maxDepth?: number;
  /** Maximum path length (checked both raw and post-NFKC). Defaults to 4096. */
  maxPathLength?: number;
}

export interface PathCheckResult {
  allowed: boolean;
  reason?: PathDenyReason;
  ruleId?: string;
  resolvedPath?: string;
  recoveryHint?: string;
}

export interface PathViolationFinding {
  fieldPath: string;
  reason: PathDenyReason;
  ruleId: string;
  recoveryHint?: string;
}

export class SymlinkLoopError extends Error {
  public readonly code = 'ELOOP';

  constructor(message = 'Maximum symlink depth exceeded or symlink loop detected') {
    super(message);
    this.name = 'SymlinkLoopError';
  }
}

export const DEFAULT_DENY_GLOBS: readonly string[] = [
  '**/.env',
  '**/.env.*',
  '**/.ssh/**',
  '**/.aws/**',
  '**/.gnupg/**',
  '**/.git/config',
  '**/*.pem',
  '**/*.key',
  '**/id_rsa*',
  '**/id_ed25519*',
];

const PATH_LIKE_KEYS = new Set([
  'path',
  'paths',
  'file',
  'files',
  'filepath',
  'file_path',
  'filename',
  'file_name',
  'dir',
  'dirs',
  'directory',
  'folder',
  'root',
  'roots',
  'cwd',
  'uri',
  'uris',
  'url',
  'urls',
  'location',
  'target',
  'source',
  'src',
  'dest',
  'destination',
  'input',
  'inputpath',
  'input_path',
  'output',
  'outputpath',
  'output_path',
]);

const PATH_KEY_SUFFIX_RE =
  /(?:path|paths|file|files|dir|dirs|directory|folder|uri|uris|url|urls|root|roots|cwd|location)$/i;

const MAX_SYMLINK_DEPTH = 40;
const DEFAULT_MAX_INSPECT_DEPTH = 64;
const MAX_URI_DECODE_PASSES = 5;
export const DEFAULT_MAX_PATH_LENGTH = 4096;

const IIS_UNICODE_ESCAPE_RE = /%(?:25)*u[0-9a-fA-F]{4}/i;
const DOUBLE_PERCENT_SMUGGLE_RE = /%%[0-9a-fA-F]{2}/;
const MULTI_PERCENT_RUN_RE = /(?:%[0-9a-fA-F]{2}){2,}/g;
const ASCII_PERCENT_RE = /%([0-7][0-9a-fA-F])/g;
const ENCODED_TRAVERSAL_OR_SEP_RE =
  /%(?:25)*(?:2e%(?:25)*2e|2f|5c|00)|\.%(?:25)*2e|%(?:25)*2e\./i;
const UNICODE_DANGEROUS_NORMALIZED_RE = /[\/\\.<>\x00-\x1f\x7f]/;
const UNICODE_EXTRA_LOOKALIKE_RE = /[\u3002\uff61\u2215\u2216\u29f5]/;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

function decodeMultiBytePercentRunsStrictUtf8(input: string): string | null {
  let failed = false;
  let decoded = input.replace(MULTI_PERCENT_RUN_RE, (run) => {
    if (failed) return run;
    const byteLen = run.length / 3;
    const bytes = new Uint8Array(byteLen);
    for (let i = 0; i < byteLen; i++) {
      bytes[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    }
    try {
      return UTF8_FATAL_DECODER.decode(bytes);
    } catch {
      failed = true;
      return run;
    }
  });
  if (failed) return null;
  // Also decode single ASCII percent-escapes (e.g. %25 -> % for nested %25c0%25af detection)
  // without misinterpreting literal `%` + word like `cpu_90%capacity.txt` (%ca = 0xCA >= 0x80).
  decoded = decoded.replace(ASCII_PERCENT_RE, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16))
  );
  return decoded;
}

function hasInvalidPathPercentEncoding(input: string): boolean {
  if (!input.includes('%')) {
    return false;
  }
  if (IIS_UNICODE_ESCAPE_RE.test(input) || DOUBLE_PERCENT_SMUGGLE_RE.test(input)) {
    return true;
  }
  let current = input;
  for (let pass = 0; pass < MAX_URI_DECODE_PASSES; pass++) {
    const decoded = decodeMultiBytePercentRunsStrictUtf8(current);
    if (decoded === null) {
      return true;
    }
    if (
      decoded.includes('\0') ||
      IIS_UNICODE_ESCAPE_RE.test(decoded) ||
      DOUBLE_PERCENT_SMUGGLE_RE.test(decoded)
    ) {
      return true;
    }
    if (decoded === current) {
      break;
    }
    current = decoded;
  }
  return false;
}

function hasUnicodeCompatibilitySpoof(input: string): boolean {
  if (UNICODE_EXTRA_LOOKALIKE_RE.test(input)) {
    return true;
  }
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const ch = String.fromCodePoint(cp);
    i += ch.length;
    if (cp < 0x80) continue;
    const nfkc = ch.normalize('NFKC');
    const nfkd = ch.normalize('NFKD');
    if (nfkc !== ch || nfkd !== ch) {
      if (
        UNICODE_DANGEROUS_NORMALIZED_RE.test(nfkc) ||
        UNICODE_DANGEROUS_NORMALIZED_RE.test(nfkd)
      ) {
        return true;
      }
    }
  }
  return false;
}

function isPathLikeKey(key: string): boolean {
  return PATH_LIKE_KEYS.has(key.toLowerCase()) || PATH_KEY_SUFFIX_RE.test(key);
}

function toPosixPath(p: string): string {
  return p.replace(/\\/g, '/');
}

function trimAsciiWhitespaceAndControls(input: string): string {
  return input.replace(/^[\x01-\x20]+|[\x01-\x20]+$/g, '');
}

function stripUrlTabAndNewlines(input: string): string {
  return input.replace(/[\t\r\n]/g, '');
}

function hasAsciiControlChar(input: string): boolean {
  return /[\x01-\x1f]/.test(input);
}

function isWindowsDrivePath(value: string): boolean {
  return /^[A-Za-z]:[\\/]/.test(value);
}

/**
 * Compiles a simple POSIX glob pattern into a ReDoS-safe RegExp.
 * Supports `**` (cross-segment), `*` (single segment), and `?` (single non-slash char).
 * Case-insensitive by default so deny globs cannot be bypassed on case-insensitive filesystems (macOS/Windows).
 */
export function globToRegExp(glob: string, caseSensitive = false): RegExp {
  let normalized = toPosixPath(glob);
  // Collapse consecutive wildcards to avoid exponential backtracking on adversarial globs.
  normalized = normalized.replace(/\*{3,}/g, '**');
  normalized = normalized.replace(/(?:\*\*\/)+\*\*/g, '**');
  normalized = normalized.replace(/(?:\*\*\/)+/g, '**/');

  let regexStr = '^';
  let i = 0;

  while (i < normalized.length) {
    const ch = normalized[i]!;

    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          // '**/': zero or more path segments
          regexStr += '(?:.*/)?';
          i += 3;
          continue;
        }
        if (i + 2 === normalized.length && i > 1 && normalized[i - 1] === '/') {
          // Trailing '/**' after a non-empty prefix: matches directory itself or anything underneath it
          if (regexStr.endsWith('/')) {
            regexStr = regexStr.slice(0, -1) + '(?:/.*)?';
          } else {
            regexStr += '.*';
          }
          i += 2;
          continue;
        }
        regexStr += '.*';
        i += 2;
        continue;
      }
      regexStr += '[^/]*';
      i += 1;
      continue;
    }

    if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
      continue;
    }

    // Escape regex metacharacters
    if (/[.+^${}()|[\]\\]/.test(ch)) {
      regexStr += '\\' + ch;
    } else {
      regexStr += ch;
    }
    i += 1;
  }

  regexStr += '$';
  return new RegExp(regexStr, caseSensitive ? '' : 'i');
}

type FileUriParseResult =
  | { kind: 'not_file_uri' }
  | { kind: 'ok'; path: string }
  | { kind: 'error'; reason: 'invalid_uri' | 'null_byte' };

/**
 * Strictly parses a `file:` URI into a local filesystem path.
 * Fails closed on remote/UNC hosts, encoded slashes (`%2f`/`%5c`), malformed percent escapes (`%ZZ`),
 * or unexpected query/fragment components.
 */
function parseFileUri(input: string): FileUriParseResult {
  const trimmed = trimAsciiWhitespaceAndControls(input);
  const stripped = stripUrlTabAndNewlines(trimmed);
  if (!/^file:/i.test(stripped)) {
    return { kind: 'not_file_uri' };
  }

  // Fail closed if ASCII control characters (\x01-\x1f, including embedded \t/\r/\n)
  // appear anywhere in a file: URI candidate, because WHATWG URL silently strips them.
  if (hasAsciiControlChar(input)) {
    return { kind: 'error', reason: 'invalid_uri' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { kind: 'error', reason: 'invalid_uri' };
  }

  // Reject unexpected query/fragment on file: URIs so ?x=1 or #frag cannot smuggle past deny globs.
  if (parsed.search !== '' || parsed.hash !== '') {
    return { kind: 'error', reason: 'invalid_uri' };
  }

  // Reject encoded path separators, double-encoded traversals, and malformed percent escapes explicitly.
  if (/%2f|%5c|%(?:25)+(?:2f|5c|2e|00)/i.test(parsed.pathname)) {
    return { kind: 'error', reason: 'invalid_uri' };
  }

  try {
    const decodedPathname = decodeURIComponent(parsed.pathname);
    if (decodedPathname.includes('\0')) {
      return { kind: 'error', reason: 'null_byte' };
    }
    if (sep !== '\\' && (parsed.pathname.includes('\\') || decodedPathname.includes('\\'))) {
      return { kind: 'error', reason: 'invalid_uri' };
    }
  } catch {
    return { kind: 'error', reason: 'invalid_uri' };
  }

  try {
    const fsPath = fileURLToPath(parsed);
    if (fsPath.includes('\0')) {
      return { kind: 'error', reason: 'null_byte' };
    }
    return { kind: 'ok', path: fsPath };
  } catch {
    return { kind: 'error', reason: 'invalid_uri' };
  }
}

/**
 * Detects non-file URI schemes like `https://`, `notes://`, `notes:/...`, or opaque `notes:...`.
 * Strips WHATWG-ignored ASCII tabs/newlines before scheme detection and excludes Windows drive letters.
 */
function hasNonFileUriScheme(input: string): boolean {
  const normalized = stripUrlTabAndNewlines(trimAsciiWhitespaceAndControls(input));
  // Avoid confusing Windows drive letters like C:\foo or C:/foo with URI schemes.
  if (isWindowsDrivePath(normalized)) {
    return false;
  }
  return /^[a-zA-Z][a-zA-Z0-9+.-]+:/.test(normalized) && !/^file:/i.test(normalized);
}

function hasHierarchicalNonFileUriScheme(input: string): boolean {
  const normalized = stripUrlTabAndNewlines(trimAsciiWhitespaceAndControls(input));
  if (isWindowsDrivePath(normalized)) {
    return false;
  }
  return /^[a-zA-Z][a-zA-Z0-9+.-]+:\/\//.test(normalized) && !/^file:/i.test(normalized);
}

function decodeUriRepeatedly(input: string, requireStable = false): string {
  let current = input;
  let stabilized = false;
  for (let i = 0; i < MAX_URI_DECODE_PASSES; i++) {
    const decoded = decodeURIComponent(current);
    if (decoded === current) {
      stabilized = true;
      break;
    }
    current = decoded;
  }
  if (!stabilized && requireStable) {
    if (decodeURIComponent(current) !== current) {
      throw new Error('URI percent-encoding depth exceeded');
    }
  }
  return current;
}

function splitPathRootAndSegments(inputPath: string): {
  root: string;
  segments: string[];
} {
  const { root } = parse(inputPath);
  const remainder = root ? inputPath.slice(root.length) : inputPath;
  const splitRe = sep === '\\' ? /[\\/]+/ : /\/+/;
  const segments = remainder.split(splitRe).filter((s) => s.length > 0);
  return { root, segments };
}

/**
 * Resolves a path following symlinks component-by-component BEFORE collapsing `..`,
 * matching POSIX `open(2)` / `realpath(3)` semantics even when the final target
 * (or intermediate directories) does not yet exist on disk, and also follows
 * dangling symlinks so neither `symlink/..` nor dangling symlinks can bypass confinement.
 * Throws `SymlinkLoopError` if a symlink loop or depth limit is exceeded.
 */
export function resolvePathSymlinkSafe(
  targetPath: string,
  baseDir: string = process.cwd()
): string {
  let resolved: string;
  const queue: string[] = [];

  if (isAbsolute(targetPath)) {
    const parts = splitPathRootAndSegments(targetPath);
    resolved = parts.root || sep;
    queue.push(...parts.segments);
  } else {
    const absBase = isAbsolute(baseDir) ? baseDir : resolve(baseDir);
    const baseParts = splitPathRootAndSegments(absBase);
    const targetParts = splitPathRootAndSegments(targetPath);
    resolved = baseParts.root || sep;
    queue.push(...baseParts.segments, ...targetParts.segments);
  }

  let symlinkCount = 0;
  let steps = 0;
  const maxSteps = 4096;

  while (queue.length > 0) {
    steps++;
    if (steps > maxSteps) {
      throw new SymlinkLoopError();
    }

    const seg = queue.shift()!;
    if (seg === '' || seg === '.') {
      continue;
    }
    if (seg === '..') {
      resolved = dirname(resolved);
      continue;
    }

    const candidate = resolved.endsWith(sep)
      ? `${resolved}${seg}`
      : `${resolved}${sep}${seg}`;

    let statResult: ReturnType<typeof lstatSync> | undefined;
    try {
      statResult = lstatSync(candidate);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') {
        throw new SymlinkLoopError();
      }
      statResult = undefined;
    }

    if (statResult?.isSymbolicLink()) {
      symlinkCount++;
      if (symlinkCount > MAX_SYMLINK_DEPTH) {
        throw new SymlinkLoopError();
      }
      const linkTarget = readlinkSync(candidate);
      const linkParts = splitPathRootAndSegments(linkTarget);
      if (isAbsolute(linkTarget)) {
        resolved = linkParts.root || sep;
      }
      if (linkParts.segments.length > 0) {
        queue.unshift(...linkParts.segments);
      }
      continue;
    }

    if (statResult) {
      try {
        resolved = realpathSync.native(candidate);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') {
          throw new SymlinkLoopError();
        }
        resolved = candidate;
      }
    } else {
      resolved = candidate;
    }
  }

  return resolved;
}

function isInsideRoot(candidatePath: string, rootPath: string): boolean {
  if (candidatePath === rootPath) {
    return true;
  }
  const rootWithSep = rootPath.endsWith(sep) ? rootPath : rootPath + sep;
  return candidatePath.startsWith(rootWithSep);
}

function matchesExcludedProject(
  pathStr: string,
  excludeProjects: string[]
): string | undefined {
  if (excludeProjects.length === 0) {
    return undefined;
  }

  const normalizedExcluded = excludeProjects
    .map((p) => p.trim().toLowerCase())
    .filter((p) => p.length > 0);

  if (normalizedExcluded.length === 0) {
    return undefined;
  }

  const segments = toPosixPath(pathStr)
    .split('/')
    .filter((s) => s.length > 0);

  for (const segment of segments) {
    const segLower = segment.toLowerCase();
    for (const proj of normalizedExcluded) {
      if (segLower === proj || segLower.startsWith(`${proj}.`)) {
        return proj;
      }
    }
  }

  return undefined;
}

function matchesAnyGlob(
  pathStr: string,
  globs: readonly string[],
  caseSensitive = false
): string | undefined {
  const posix = toPosixPath(pathStr);
  // Ensure leading slash variant also matches `**/` patterns cleanly for relative paths.
  const withLeadingSlash = posix.startsWith('/') ? posix : `/${posix}`;

  for (const glob of globs) {
    const re = globToRegExp(glob, caseSensitive);
    if (re.test(posix) || re.test(withLeadingSlash)) {
      return glob;
    }
  }
  return undefined;
}

/**
 * Evaluates a single path or file:/non-file URI against confinement, deny globs, and excluded projects.
 */
export function checkPath(
  inputPath: string,
  options?: PathPolicyOptions
): PathCheckResult {
  const res = checkPathCore(inputPath, options);
  if (!res.allowed && res.recoveryHint === undefined) {
    return {
      ...res,
      recoveryHint: resolveRecoveryHint({
        category: res.reason === 'excluded_project' ? 'project' : 'path',
        reason: res.reason,
        ruleId: res.ruleId,
      }),
    };
  }
  return res;
}

function checkPathCore(
  inputPath: string,
  options?: PathPolicyOptions
): PathCheckResult {
  // 1. Immediate null-byte rejection (raw and percent-encoded)
  if (inputPath.includes('\0') || /%(?:25)*00/i.test(inputPath)) {
    return {
      allowed: false,
      reason: 'null_byte',
      ruleId: 'path_null_byte',
    };
  }

  // 1b. Enforce path length bounds (raw and post-NFKC)
  const maxPathLength = options?.maxPathLength ?? DEFAULT_MAX_PATH_LENGTH;
  if (
    typeof maxPathLength !== 'number' ||
    !Number.isFinite(maxPathLength) ||
    maxPathLength < 0 ||
    inputPath.length > maxPathLength ||
    inputPath.normalize('NFKC').length > maxPathLength
  ) {
    return {
      allowed: false,
      reason: 'path_too_long',
      ruleId: 'path_too_long',
    };
  }

  const baseDir = options?.baseDir ?? process.cwd();
  const excludeProjects = options?.excludeProjects ?? [];
  const useDefaults = options?.useDefaultDenyGlobs ?? true;
  const caseSensitive = options?.caseSensitiveGlobs ?? false;
  const denyGlobs: string[] = [
    ...(useDefaults ? DEFAULT_DENY_GLOBS : []),
    ...(options?.denyGlobs ?? []),
  ];

  // 1c. Reject overlong UTF-8 percent escapes, 16-bit %uXXXX escapes, and malformed %%XX smuggling
  if (hasInvalidPathPercentEncoding(inputPath)) {
    return {
      allowed: false,
      reason: 'invalid_uri',
      ruleId: 'path_invalid_encoding',
    };
  }

  // 1d. Reject Unicode NFKC/NFKD compatibility spoofs (／, ＼, ．．, ‥, ＜/＞, \uff0eenv)
  if (hasUnicodeCompatibilitySpoof(inputPath)) {
    const nfkc = inputPath.normalize('NFKC');
    if (nfkc.includes('\0')) {
      return {
        allowed: false,
        reason: 'null_byte',
        ruleId: 'path_null_byte',
      };
    }
    const nfkcProj = matchesExcludedProject(nfkc, excludeProjects);
    if (nfkcProj) {
      return {
        allowed: false,
        reason: 'excluded_project',
        ruleId: `excluded_project:${nfkcProj}`,
      };
    }
    const nfkcGlob = matchesAnyGlob(nfkc, denyGlobs, caseSensitive);
    if (nfkcGlob) {
      return {
        allowed: false,
        reason: 'denied_glob',
        ruleId: `denied_glob:${nfkcGlob}`,
      };
    }
    return {
      allowed: false,
      reason: 'invalid_uri',
      ruleId: 'path_unicode_compatibility',
    };
  }

  const trimmedInput = trimAsciiWhitespaceAndControls(inputPath);

  // 2. Handle non-file URI schemes (e.g. custom MCP resource URIs like `notes://corp/file.md` or `notes:/app/.env`)
  if (hasNonFileUriScheme(inputPath)) {
    if (hasAsciiControlChar(inputPath)) {
      return {
        allowed: false,
        reason: 'invalid_uri',
        ruleId: 'path_invalid_uri',
      };
    }
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(trimmedInput);
    } catch {
      return {
        allowed: false,
        reason: 'invalid_uri',
        ruleId: 'path_invalid_uri',
      };
    }

    const rawUriPath = `${parsedUrl.hostname}${parsedUrl.pathname}`;
    let decodedUriPath: string;
    const candidateTargets: string[] = [rawUriPath];

    try {
      decodedUriPath = decodeUriRepeatedly(rawUriPath, true);
      candidateTargets.push(decodedUriPath);
      candidateTargets.push(posixPath.normalize(toPosixPath(decodedUriPath)));

      if (parsedUrl.search) {
        // Validate raw search string percent-encoding (including keyless queries like `?../../.env`)
        const rawQuery = parsedUrl.search.startsWith('?')
          ? parsedUrl.search.slice(1)
          : parsedUrl.search;
        const decodedSearch = decodeUriRepeatedly(rawQuery, true);
        if (decodedSearch.includes('\0')) {
          return {
            allowed: false,
            reason: 'null_byte',
            ruleId: 'path_null_byte',
          };
        }
        candidateTargets.push(decodedSearch);
        candidateTargets.push(posixPath.normalize(toPosixPath(decodedSearch)));
        for (const [key, val] of parsedUrl.searchParams.entries()) {
          for (const part of [key, val]) {
            if (!part) continue;
            const decodedPart = decodeUriRepeatedly(part, true);
            candidateTargets.push(decodedPart);
            candidateTargets.push(posixPath.normalize(toPosixPath(decodedPart)));
          }
        }
      }

      if (parsedUrl.hash && parsedUrl.hash.length > 1) {
        const decodedHash = decodeUriRepeatedly(parsedUrl.hash.slice(1), true);
        candidateTargets.push(decodedHash);
        candidateTargets.push(posixPath.normalize(toPosixPath(decodedHash)));
      }
    } catch {
      // Fail closed on malformed/un-decodable or over-nested (>5x) percent escapes.
      return {
        allowed: false,
        reason: 'invalid_uri',
        ruleId: 'path_invalid_uri',
      };
    }

    for (const candidate of candidateTargets) {
      if (candidate.includes('\0')) {
        return {
          allowed: false,
          reason: 'null_byte',
          ruleId: 'path_null_byte',
        };
      }
      if (hasUnicodeCompatibilitySpoof(candidate)) {
        const nfkcCand = candidate.normalize('NFKC');
        const matchedProj = matchesExcludedProject(nfkcCand, excludeProjects);
        if (matchedProj) {
          return {
            allowed: false,
            reason: 'excluded_project',
            ruleId: `excluded_project:${matchedProj}`,
          };
        }
        const matchedGlob = matchesAnyGlob(nfkcCand, denyGlobs, caseSensitive);
        if (matchedGlob) {
          return {
            allowed: false,
            reason: 'denied_glob',
            ruleId: `denied_glob:${matchedGlob}`,
          };
        }
        return {
          allowed: false,
          reason: 'invalid_uri',
          ruleId: 'path_unicode_compatibility',
        };
      }
      const matchedProject = matchesExcludedProject(candidate, excludeProjects);
      if (matchedProject) {
        return {
          allowed: false,
          reason: 'excluded_project',
          ruleId: `excluded_project:${matchedProject}`,
        };
      }
      const matchedGlob = matchesAnyGlob(candidate, denyGlobs, caseSensitive);
      if (matchedGlob) {
        return {
          allowed: false,
          reason: 'denied_glob',
          ruleId: `denied_glob:${matchedGlob}`,
        };
      }
    }

    if (hasHierarchicalNonFileUriScheme(inputPath)) {
      return { allowed: true };
    }

    // Opaque colon strings without `://` (e.g. `notes:../../etc/passwd`,
    // `foo:bar/../../outside/secret.txt`) must not short-circuit allowRoots / symlink checks.
    if (options?.allowRoots && options.allowRoots.length > 0) {
      const normUriPath = posixPath.normalize(toPosixPath(decodedUriPath));
      if (normUriPath === '..' || normUriPath.startsWith('../')) {
        return {
          allowed: false,
          reason: 'outside_allow_roots',
          ruleId: 'path_outside_allow_roots',
        };
      }
    }
  }

  // 3. Strictly decode `file:` URI if present (fails closed on malformed/remote/query/control-char URIs)
  const fileUriRes = parseFileUri(inputPath);
  if (fileUriRes.kind === 'error') {
    return {
      allowed: false,
      reason: fileUriRes.reason,
      ruleId:
        fileUriRes.reason === 'null_byte' ? 'path_null_byte' : 'path_invalid_uri',
    };
  }

  const rawFsPath = fileUriRes.kind === 'ok' ? fileUriRes.path : inputPath;
  if (rawFsPath.includes('\0')) {
    return {
      allowed: false,
      reason: 'null_byte',
      ruleId: 'path_null_byte',
    };
  }
  if (hasInvalidPathPercentEncoding(rawFsPath)) {
    return {
      allowed: false,
      reason: 'invalid_uri',
      ruleId: 'path_invalid_encoding',
    };
  }
  if (hasUnicodeCompatibilitySpoof(rawFsPath)) {
    const nfkcFs = rawFsPath.normalize('NFKC');
    const matchedProj = matchesExcludedProject(nfkcFs, excludeProjects);
    if (matchedProj) {
      return {
        allowed: false,
        reason: 'excluded_project',
        ruleId: `excluded_project:${matchedProj}`,
      };
    }
    const matchedGlob = matchesAnyGlob(nfkcFs, denyGlobs, caseSensitive);
    if (matchedGlob) {
      return {
        allowed: false,
        reason: 'denied_glob',
        ruleId: `denied_glob:${matchedGlob}`,
      };
    }
    return {
      allowed: false,
      reason: 'invalid_uri',
      ruleId: 'path_unicode_compatibility',
    };
  }

  // 3b. Single- or multi-encoded traversal/separators (%2e%2e / %252e%252e / %2f / %5c / %2500)
  // NEVER skipped for `file:` URIs either — always decoded with stability check and failed closed.
  if (ENCODED_TRAVERSAL_OR_SEP_RE.test(rawFsPath)) {
    let decodedRaw: string;
    try {
      decodedRaw = decodeUriRepeatedly(rawFsPath, true);
    } catch {
      return {
        allowed: false,
        reason: 'invalid_uri',
        ruleId: 'path_invalid_uri',
      };
    }
    if (ENCODED_TRAVERSAL_OR_SEP_RE.test(decodedRaw)) {
      return {
        allowed: false,
        reason: 'invalid_uri',
        ruleId: 'path_invalid_uri',
      };
    }
    if (decodedRaw !== rawFsPath) {
      const decodedCheck = checkPath(decodedRaw, options);
      if (!decodedCheck.allowed) {
        return decodedCheck;
      }
      const posixDecoded = toPosixPath(decodedRaw);
      if (posixDecoded !== decodedRaw) {
        const posixCheck = checkPath(posixDecoded, options);
        if (!posixCheck.allowed) {
          return posixCheck;
        }
      }
    }
    // Fail closed on any encoded traversal or separator even if decoded path stays inside allowRoots.
    return {
      allowed: false,
      reason: 'invalid_uri',
      ruleId: 'path_encoded_traversal',
    };
  }

  // 3c. On POSIX, also inspect backslash-normalized form to prevent `..\outside\secret.txt` traversal.
  if (sep !== '\\' && rawFsPath.includes('\\')) {
    const posixPathCandidate = toPosixPath(rawFsPath);
    if (posixPathCandidate !== rawFsPath) {
      const posixCheck = checkPath(posixPathCandidate, options);
      if (!posixCheck.allowed) {
        return posixCheck;
      }
    }
  }

  // 4. Symlink-safe resolution (fails closed on symlink loops / depth exhaustion)
  const normalizedLexical = isAbsolute(rawFsPath)
    ? normalize(rawFsPath)
    : resolve(baseDir, rawFsPath);

  let resolvedPath: string;
  try {
    resolvedPath = resolvePathSymlinkSafe(rawFsPath, baseDir);
  } catch (err) {
    if (
      err instanceof SymlinkLoopError ||
      (err as NodeJS.ErrnoException)?.code === 'ELOOP'
    ) {
      return {
        allowed: false,
        reason: 'symlink_loop',
        ruleId: 'path_symlink_loop',
      };
    }
    throw err;
  }

  // 5. Exclude projects check (exact segment / basename-stem on both lexical and resolved paths)
  const excludedMatch =
    matchesExcludedProject(rawFsPath, excludeProjects) ??
    matchesExcludedProject(normalizedLexical, excludeProjects) ??
    matchesExcludedProject(resolvedPath, excludeProjects);
  if (excludedMatch) {
    return {
      allowed: false,
      reason: 'excluded_project',
      ruleId: `excluded_project:${excludedMatch}`,
      resolvedPath,
    };
  }

  // 6. Deny globs check (on both lexical and symlink-resolved paths)
  const globMatch =
    matchesAnyGlob(rawFsPath, denyGlobs, caseSensitive) ??
    matchesAnyGlob(normalizedLexical, denyGlobs, caseSensitive) ??
    matchesAnyGlob(resolvedPath, denyGlobs, caseSensitive);
  if (globMatch) {
    return {
      allowed: false,
      reason: 'denied_glob',
      ruleId: `denied_glob:${globMatch}`,
      resolvedPath,
    };
  }

  // 7. allowRoots confinement check
  if (options?.allowRoots && options.allowRoots.length > 0) {
    let resolvedRoots: string[];
    try {
      resolvedRoots = options.allowRoots.map((r) =>
        resolvePathSymlinkSafe(r, baseDir)
      );
    } catch (err) {
      if (
        err instanceof SymlinkLoopError ||
        (err as NodeJS.ErrnoException)?.code === 'ELOOP'
      ) {
        return {
          allowed: false,
          reason: 'symlink_loop',
          ruleId: 'path_symlink_loop',
        };
      }
      throw err;
    }
    const inside = resolvedRoots.some((root) => isInsideRoot(resolvedPath, root));
    if (!inside) {
      return {
        allowed: false,
        reason: 'outside_allow_roots',
        ruleId: 'path_outside_allow_roots',
        resolvedPath,
      };
    }
  }

  return {
    allowed: true,
    resolvedPath,
  };
}

function hasPathTraversalPattern(value: string): boolean {
  const trimmed = trimAsciiWhitespaceAndControls(value);
  const stripped = stripUrlTabAndNewlines(trimmed);
  if (
    value === '..' ||
    /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(value) ||
    /(?:^|[\\/]|%(?:25)*2f|%(?:25)*5c)%(?:25)*2e%(?:25)*2e(?:[\\/]|%(?:25)*2f|%(?:25)*5c|$)/i.test(
      value
    ) ||
    IIS_UNICODE_ESCAPE_RE.test(value) ||
    DOUBLE_PERCENT_SMUGGLE_RE.test(value) ||
    /%(?:25)*(?:c0|c1|e0%(?:25)*80)/i.test(value) ||
    value.includes('\0') ||
    /%(?:25)*00/i.test(value) ||
    /^file:/i.test(stripped)
  ) {
    return true;
  }
  if (hasUnicodeCompatibilitySpoof(value)) {
    const nfkc = value.normalize('NFKC');
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(nfkc) || /[\\/]/.test(nfkc)) {
      return true;
    }
  }
  return false;
}

/**
 * Recursively inspects tool arguments for path policy violations.
 * Checks values under path-like keys (`path`, `file`, `sourcePath`, `resourceUri`, `location`, etc.)
 * as well as any string/array value starting with `file:` or containing path traversal / null-byte patterns.
 */
export function inspectValuePaths(
  value: unknown,
  options?: PathPolicyOptions
): PathViolationFinding[] {
  const findings: PathViolationFinding[] = [];
  const seen = new WeakSet<object>();
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_INSPECT_DEPTH;

  function inspectCandidateString(str: string, fieldPath: string): void {
    const result = checkPath(str, options);
    if (!result.allowed && result.reason && result.ruleId) {
      findings.push({
        fieldPath,
        reason: result.reason,
        ruleId: result.ruleId,
        recoveryHint:
          result.recoveryHint ??
          resolveRecoveryHint({
            category: result.reason === 'excluded_project' ? 'project' : 'path',
            reason: result.reason,
            ruleId: result.ruleId,
          }),
      });
    }
  }

  function walk(
    node: unknown,
    fieldPath: string,
    underPathKey: boolean,
    depth: number
  ): void {
    if (typeof node === 'string') {
      if (underPathKey || hasPathTraversalPattern(node)) {
        inspectCandidateString(node, fieldPath);
      }
      return;
    }

    if (node === null || typeof node !== 'object') {
      return;
    }

    if (depth > maxDepth) {
      findings.push({
        fieldPath,
        reason: 'max_depth_exceeded',
        ruleId: 'path_max_depth_exceeded',
        recoveryHint: resolveRecoveryHint({
          category: 'path',
          reason: 'max_depth_exceeded',
          ruleId: 'path_max_depth_exceeded',
        }),
      });
      return;
    }

    if (seen.has(node)) {
      return;
    }
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        const childPath = fieldPath ? `${fieldPath}[${i}]` : `[${i}]`;
        walk(node[i], childPath, underPathKey, depth + 1);
      }
      return;
    }

    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      const childPath = fieldPath ? `${fieldPath}.${key}` : key;
      const keyIsPathLike = underPathKey || isPathLikeKey(key);
      walk(val, childPath, keyIsPathLike, depth + 1);
    }
  }

  walk(value, '', false, 0);
  return findings;
}

export function hasActivePathPolicy(options?: PathPolicyOptions): boolean {
  if (!options) {
    return false;
  }
  const useDefaults = options.useDefaultDenyGlobs ?? true;
  return Boolean(
    useDefaults ||
      (options.allowRoots && options.allowRoots.length > 0) ||
      (options.denyGlobs && options.denyGlobs.length > 0) ||
      (options.excludeProjects && options.excludeProjects.length > 0)
  );
}
