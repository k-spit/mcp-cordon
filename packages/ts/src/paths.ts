import { lstatSync, readlinkSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, normalize, posix as posixPath, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export type PathDenyReason =
  | 'null_byte'
  | 'outside_allow_roots'
  | 'denied_glob'
  | 'excluded_project'
  | 'symlink_loop'
  | 'invalid_uri'
  | 'max_depth_exceeded';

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
}

export interface PathCheckResult {
  allowed: boolean;
  reason?: PathDenyReason;
  ruleId?: string;
  resolvedPath?: string;
}

export interface PathViolationFinding {
  fieldPath: string;
  reason: PathDenyReason;
  ruleId: string;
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

  // Reject encoded path separators and malformed percent escapes explicitly.
  if (/%2f|%5c/i.test(parsed.pathname)) {
    return { kind: 'error', reason: 'invalid_uri' };
  }

  try {
    const decodedPathname = decodeURIComponent(parsed.pathname);
    if (decodedPathname.includes('\0')) {
      return { kind: 'error', reason: 'null_byte' };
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
 * Detects non-file URI schemes like `https://`, `notes://`, or single-slash `notes:/...`.
 * Strips WHATWG-ignored ASCII tabs/newlines before scheme detection and excludes Windows drive letters.
 */
function hasNonFileUriScheme(input: string): boolean {
  const normalized = stripUrlTabAndNewlines(trimAsciiWhitespaceAndControls(input));
  // Avoid confusing Windows drive letters like C:\foo or C:/foo with URI schemes.
  if (isWindowsDrivePath(normalized)) {
    return false;
  }
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\//.test(normalized) && !/^file:/i.test(normalized);
}

function decodeUriRepeatedly(input: string): string {
  let current = input;
  for (let i = 0; i < MAX_URI_DECODE_PASSES; i++) {
    const decoded = decodeURIComponent(current);
    if (decoded === current) {
      break;
    }
    current = decoded;
  }
  return current;
}

/**
 * Resolves a path following symlinks safely, even when the final target
 * (or intermediate directories) does not yet exist on disk, and also follows
 * dangling symlinks so they cannot bypass root confinement.
 * Throws `SymlinkLoopError` if a symlink loop or depth limit is exceeded.
 */
export function resolvePathSymlinkSafe(
  targetPath: string,
  baseDir: string = process.cwd()
): string {
  let current = isAbsolute(targetPath)
    ? normalize(targetPath)
    : resolve(baseDir, targetPath);

  for (let depth = 0; depth < MAX_SYMLINK_DEPTH; depth++) {
    try {
      return realpathSync(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') {
        throw new SymlinkLoopError();
      }
      // Walk up until we find an existing path or symlink.
    }

    const trailing: string[] = [];
    let probe = current;
    let followedDanglingSymlink = false;

    while (true) {
      let statResult: ReturnType<typeof lstatSync> | undefined;
      try {
        statResult = lstatSync(probe);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') {
          throw new SymlinkLoopError();
        }
        statResult = undefined;
      }

      if (statResult) {
        if (statResult.isSymbolicLink()) {
          // Canonicalize parent directory first so relative `../` targets cannot cancel symlinked dirs.
          const linkTarget = readlinkSync(probe);
          let resolvedLink: string;
          if (isAbsolute(linkTarget)) {
            resolvedLink = normalize(linkTarget);
          } else {
            let realParent: string;
            try {
              realParent = realpathSync(dirname(probe));
            } catch (err) {
              if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') {
                throw new SymlinkLoopError();
              }
              throw err;
            }
            resolvedLink = resolve(realParent, linkTarget);
          }
          current =
            trailing.length > 0
              ? resolve(resolvedLink, ...trailing.reverse())
              : resolvedLink;
          followedDanglingSymlink = true;
          break;
        }

        // Existing non-symlink ancestor: canonicalize it and re-attach trailing segments.
        let realAncestor: string;
        try {
          realAncestor = realpathSync(probe);
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code === 'ELOOP') {
            throw new SymlinkLoopError();
          }
          throw err;
        }
        return trailing.length > 0
          ? resolve(realAncestor, ...trailing.reverse())
          : realAncestor;
      }

      const parent = dirname(probe);
      if (parent === probe) {
        // Reached filesystem root without finding an existing entry.
        return trailing.length > 0
          ? resolve(probe, ...trailing.reverse())
          : probe;
      }

      const baseName = probe.slice(
        parent.endsWith(sep) ? parent.length : parent.length + 1
      );
      trailing.push(baseName);
      probe = parent;
    }

    if (!followedDanglingSymlink) {
      break;
    }
  }

  // Symlink loop or chain exceeded MAX_SYMLINK_DEPTH: fail closed.
  throw new SymlinkLoopError();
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
  // 1. Immediate null-byte rejection (raw and percent-encoded)
  if (inputPath.includes('\0') || /%00/i.test(inputPath)) {
    return {
      allowed: false,
      reason: 'null_byte',
      ruleId: 'path_null_byte',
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
      decodedUriPath = decodeUriRepeatedly(rawUriPath);
      candidateTargets.push(decodedUriPath);
      candidateTargets.push(posixPath.normalize(toPosixPath(decodedUriPath)));

      if (parsedUrl.search) {
        // Validate raw search string percent-encoding as well
        const decodedSearch = decodeUriRepeatedly(parsedUrl.search);
        if (decodedSearch.includes('\0')) {
          return {
            allowed: false,
            reason: 'null_byte',
            ruleId: 'path_null_byte',
          };
        }
        for (const val of parsedUrl.searchParams.values()) {
          const decodedVal = decodeUriRepeatedly(val);
          candidateTargets.push(decodedVal);
          candidateTargets.push(posixPath.normalize(toPosixPath(decodedVal)));
        }
      }

      if (parsedUrl.hash && parsedUrl.hash.length > 1) {
        const decodedHash = decodeUriRepeatedly(parsedUrl.hash.slice(1));
        candidateTargets.push(decodedHash);
        candidateTargets.push(posixPath.normalize(toPosixPath(decodedHash)));
      }
    } catch {
      // Fail closed on malformed/un-decodable percent escapes (e.g. %ZZ).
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

    return { allowed: true };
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

  // 3b. If a non-URI path contains single- or multi-encoded traversal/separators (%2e%2e / %252e%252e / %2f / %5c / %2500),
  // also check the decoded form so URL-decoding downstream handlers cannot be bypassed.
  const ENCODED_TRAVERSAL_RE = /%(?:25)*(?:2e%(?:25)*2e|2f|5c|00)/i;
  if (fileUriRes.kind === 'not_file_uri' && ENCODED_TRAVERSAL_RE.test(rawFsPath)) {
    let decodedRaw: string;
    try {
      decodedRaw = decodeUriRepeatedly(rawFsPath);
    } catch {
      return {
        allowed: false,
        reason: 'invalid_uri',
        ruleId: 'path_invalid_uri',
      };
    }
    if (ENCODED_TRAVERSAL_RE.test(decodedRaw)) {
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
  return (
    value === '..' ||
    /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(value) ||
    /(?:^|[\\/]|%(?:25)*2f|%(?:25)*5c)%(?:25)*2e%(?:25)*2e(?:[\\/]|%(?:25)*2f|%(?:25)*5c|$)/i.test(
      value
    ) ||
    value.includes('\0') ||
    /%(?:25)*00/i.test(value) ||
    /^file:/i.test(stripped)
  );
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
