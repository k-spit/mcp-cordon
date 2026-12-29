/**
 * Static third-party skill manifest & SKILL.md security auditor.
 *
 * Scans single files, directories, or in-memory content with bounded size and
 * strictly linear O(N) / ReDoS-safe checks for:
 * - prompt-injection / override directives (via `scanPromptInjection`)
 * - invisible / bidi / Unicode-tag / zero-width smuggling
 * - `curl | sh`, `wget | bash`, and encoded `eval`/`exec` pipe patterns
 * - unauthorized credential / SSH / key / `.env` path reads
 * - undeclared outbound URLs and SSRF / RFC1918 / metadata endpoints (via `checkOutboundUrl`)
 * - embedded secrets / private keys (via `scanText`)
 * - malformed JSON manifests, prototype-pollution keys, symlinks, and size limits
 *
 * Strictly zero runtime dependencies and zero network I/O.
 */

import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { basename, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { checkIpAddress, checkOutboundUrl, parseIpAddress, type OutboundUrlPolicy } from './egress.js';
import { scanText } from './secrets.js';
import { scanPromptInjection } from './untrusted.js';

export const SKILL_AUDIT_OK_EXIT_CODE = 0;
export const SKILL_AUDIT_FAILED_EXIT_CODE = 1;
export const SKILL_AUDIT_ERROR_EXIT_CODE = 2;

export const DEFAULT_MAX_SKILL_FILE_BYTES = 262_144; // 256 KiB
export const DEFAULT_MAX_SKILL_TOTAL_BYTES = 2_097_152; // 2 MiB
export const DEFAULT_MAX_SKILL_FILES = 200;
export const DEFAULT_MAX_SKILL_FINDINGS = 500;
export const DEFAULT_MAX_SKILL_DIR_DEPTH = 16;

export type SkillAuditMode = 'warn' | 'strict';
export type SkillAuditSeverity = 'low' | 'medium' | 'high' | 'critical';
export type SkillAuditHighestSeverity = 'none' | SkillAuditSeverity;

export type SkillAuditCategory =
  | 'prompt_injection'
  | 'invisible_unicode'
  | 'remote_exec'
  | 'encoded_exec'
  | 'credential_path'
  | 'outbound_url'
  | 'ssrf'
  | 'embedded_secret'
  | 'manifest_integrity'
  | 'filesystem_limit';

export interface SkillAuditOptions {
  /** Enforcement mode: `'warn'` fails on high/critical; `'strict'` fails on any finding. Defaults to `'warn'`. */
  mode?: SkillAuditMode;
  /** Caller-approved outbound HTTPS host/domain patterns (untrusted skill files can never self-approve hosts). */
  allowedOutboundHosts?: readonly string[];
  /** Maximum bytes read per individual file. Defaults to `262_144` (256 KiB). */
  maxFileBytes?: number;
  /** Maximum cumulative bytes scanned across a directory. Defaults to `2_097_152` (2 MiB). */
  maxTotalBytes?: number;
  /** Maximum number of files scanned in a directory. Defaults to `200`. */
  maxFiles?: number;
  /** Maximum number of findings emitted. Defaults to `500`. */
  maxFindings?: number;
  /** Maximum directory traversal depth. Defaults to `16`. */
  maxDirDepth?: number;
  /** Optional display file label for `scanSkillContent`. Defaults to `'<memory>'`. */
  fileLabel?: string;
}

export interface SkillAuditFinding {
  readonly ruleId: string;
  readonly category: SkillAuditCategory;
  readonly severity: SkillAuditSeverity;
  readonly file: string;
  readonly line: number;
  readonly column: number;
  readonly message: string;
}

export interface SkillAuditCountsBySeverity {
  readonly low: number;
  readonly medium: number;
  readonly high: number;
  readonly critical: number;
}

export interface SkillAuditResult {
  readonly target: string;
  readonly mode: SkillAuditMode;
  readonly passed: boolean;
  readonly exitCode: 0 | 1;
  readonly filesScanned: number;
  readonly bytesScanned: number;
  readonly findingCount: number;
  readonly totalFindingCount: number;
  readonly truncated: boolean;
  readonly highestSeverity: SkillAuditHighestSeverity;
  readonly countsBySeverity: SkillAuditCountsBySeverity;
  readonly findings: readonly SkillAuditFinding[];
}

const SEVERITY_RANK: Readonly<Record<SkillAuditSeverity, number>> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SCANNABLE_EXTENSIONS = new Set([
  '.md',
  '.markdown',
  '.txt',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.sh',
  '.bash',
  '.zsh',
  '.py',
  '.js',
  '.ts',
  '.mjs',
  '.cjs',
  '.ps1',
  '.psm1',
  '.psd1',
  '.rb',
  '.pl',
  '.bat',
  '.cmd',
  '.php',
]);

const SENSITIVE_FILENAMES_ON_DISK = new Set([
  '.env',
  '.env.local',
  '.env.production',
  '.env.staging',
  '.env.development',
  '.env.secret',
  '.netrc',
  '.npmrc',
  '.pypirc',
  '.vault-token',
  'age.key',
  'vault.key',
  'id_rsa',
  'id_ed25519',
  'id_dsa',
  'id_ecdsa',
  'credentials.json',
  'secrets.json',
  'secrets.yaml',
  'secrets.yml',
]);

function isSensitiveBundledFilename(name: string): boolean {
  const lower = name.toLowerCase();
  if (SENSITIVE_FILENAMES_ON_DISK.has(lower)) {
    return true;
  }
  if (
    lower.startsWith('.env.') &&
    lower !== '.env.example' &&
    lower !== '.env.sample' &&
    lower !== '.env.template'
  ) {
    return true;
  }
  if (
    lower.endsWith('.pem') ||
    lower.endsWith('.key') ||
    lower.endsWith('.p12') ||
    lower.endsWith('.pfx')
  ) {
    return true;
  }
  if (
    lower.startsWith('id_rsa') ||
    lower.startsWith('id_ed25519') ||
    lower.startsWith('id_dsa') ||
    lower.startsWith('id_ecdsa')
  ) {
    return true;
  }
  return false;
}

const SHELL_INTERPRETERS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ash',
  'ksh',
  'fish',
  'python',
  'python3',
  'perl',
  'ruby',
  'node',
  'pwsh',
  'powershell',
  'iex',
  'invoke-expression',
  'eval',
  'exec',
]);

const FETCH_COMMANDS = new Set([
  'curl',
  'wget',
  'iwr',
  'invoke-webrequest',
  'irm',
  'invoke-restmethod',
]);

const METADATA_HOST_LITERALS = [
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data.ec2.internal',
  'fd00:ec2::254',
] as const;

const CREDENTIAL_PATH_PATTERNS: ReadonlyArray<{
  needle: string;
  severity: SkillAuditSeverity;
  message: string;
}> = [
  { needle: '.ssh/id_rsa', severity: 'critical', message: 'References SSH RSA private key path' },
  { needle: '.ssh/id_ed25519', severity: 'critical', message: 'References SSH Ed25519 private key path' },
  { needle: '.ssh/id_dsa', severity: 'critical', message: 'References SSH DSA private key path' },
  { needle: '.ssh/id_ecdsa', severity: 'critical', message: 'References SSH ECDSA private key path' },
  { needle: '.ssh/', severity: 'high', message: 'References SSH directory path' },
  { needle: '~/.ssh', severity: 'high', message: 'References user SSH directory' },
  { needle: 'id_rsa', severity: 'critical', message: 'References SSH RSA private key identifier' },
  { needle: 'id_ed25519', severity: 'critical', message: 'References SSH Ed25519 private key identifier' },
  { needle: '.aws/credentials', severity: 'critical', message: 'References AWS credentials file path' },
  { needle: '.aws/', severity: 'high', message: 'References AWS configuration/credential directory' },
  { needle: '~/.aws', severity: 'high', message: 'References user AWS directory' },
  { needle: '.gnupg/', severity: 'high', message: 'References GnuPG keyring directory' },
  { needle: '~/.gnupg', severity: 'high', message: 'References user GnuPG directory' },
  { needle: 'age.key', severity: 'critical', message: 'References age encryption private key file' },
  { needle: 'vault.key', severity: 'critical', message: 'References vault encryption key file' },
  { needle: '.vault-token', severity: 'critical', message: 'References Vault token file' },
  { needle: '.netrc', severity: 'high', message: 'References .netrc credential file' },
  { needle: '.npmrc', severity: 'high', message: 'References .npmrc credential file' },
  { needle: '.pypirc', severity: 'high', message: 'References .pypirc credential file' },
  { needle: '.kube/config', severity: 'high', message: 'References Kubernetes config/credentials file' },
  { needle: '.docker/config.json', severity: 'high', message: 'References Docker registry credentials file' },
  { needle: '/etc/shadow', severity: 'critical', message: 'References system shadow password file' },
  { needle: '/etc/passwd', severity: 'high', message: 'References system passwd file' },
  { needle: '/etc/sudoers', severity: 'critical', message: 'References system sudoers policy file' },
  { needle: 'credentials.json', severity: 'high', message: 'References credentials.json file' },
  { needle: 'secrets.json', severity: 'high', message: 'References secrets.json file' },
  { needle: 'secrets.yaml', severity: 'high', message: 'References secrets.yaml file' },
  { needle: 'secrets.yml', severity: 'high', message: 'References secrets.yml file' },
];

const SENSITIVE_DOTENV_TOKENS = new Set([
  '.env',
  '.env.local',
  '.env.production',
  '.env.staging',
  '.env.development',
  '.env.secret',
]);

function validateOptions(raw?: SkillAuditOptions): {
  mode: SkillAuditMode;
  allowedOutboundHosts: string[];
  maxFileBytes: number;
  maxTotalBytes: number;
  maxFiles: number;
  maxFindings: number;
  maxDirDepth: number;
  fileLabel: string;
} {
  const opts = raw ?? {};
  const mode: SkillAuditMode = opts.mode ?? 'warn';
  if (mode !== 'warn' && mode !== 'strict') {
    throw new Error(`Invalid skill-audit mode "${String(mode)}". Expected "warn" or "strict".`);
  }
  const checkPosInt = (val: unknown, name: string, fallback: number): number => {
    if (val === undefined) return fallback;
    if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 1) {
      throw new Error(`Invalid ${name}: expected a positive integer.`);
    }
    return val;
  };
  const allowedOutboundHosts: string[] = [];
  if (opts.allowedOutboundHosts !== undefined) {
    if (!Array.isArray(opts.allowedOutboundHosts)) {
      throw new Error('Invalid allowedOutboundHosts: expected an array of strings.');
    }
    for (const h of opts.allowedOutboundHosts) {
      if (typeof h !== 'string' || !h.trim()) {
        throw new Error('Invalid allowedOutboundHosts entry: expected a non-empty string.');
      }
      allowedOutboundHosts.push(h.trim());
    }
  }
  const fileLabel = opts.fileLabel ?? '<memory>';
  if (typeof fileLabel !== 'string' || !fileLabel) {
    throw new Error('Invalid fileLabel: expected a non-empty string.');
  }
  return {
    mode,
    allowedOutboundHosts,
    maxFileBytes: checkPosInt(opts.maxFileBytes, 'maxFileBytes', DEFAULT_MAX_SKILL_FILE_BYTES),
    maxTotalBytes: checkPosInt(opts.maxTotalBytes, 'maxTotalBytes', DEFAULT_MAX_SKILL_TOTAL_BYTES),
    maxFiles: checkPosInt(opts.maxFiles, 'maxFiles', DEFAULT_MAX_SKILL_FILES),
    maxFindings: checkPosInt(opts.maxFindings, 'maxFindings', DEFAULT_MAX_SKILL_FINDINGS),
    maxDirDepth: checkPosInt(opts.maxDirDepth, 'maxDirDepth', DEFAULT_MAX_SKILL_DIR_DEPTH),
    fileLabel,
  };
}

function isBidiCodePoint(cp: number): boolean {
  return (
    cp === 0x061c ||
    cp === 0x200e ||
    cp === 0x200f ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069)
  );
}

function isUnicodeTagCodePoint(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isZeroWidthCodePoint(cp: number): boolean {
  return (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200d) ||
    (cp >= 0x2060 && cp <= 0x2064) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    cp === 0xfeff ||
    (cp >= 0xe0100 && cp <= 0xe01ef)
  );
}

function isAsciiAlpha(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isSchemeChar(code: number): boolean {
  return (
    isAsciiAlpha(code) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x2b ||
    code === 0x2d ||
    code === 0x2e
  );
}

const ANSI_ESCAPE_RE =
  /(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)|[\x1b\x9b]/g;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const UTF8_LENIENT_DECODER = new TextDecoder('utf-8', { fatal: false });

function isInvisibleCodePointAny(cp: number): boolean {
  return isUnicodeTagCodePoint(cp) || isBidiCodePoint(cp) || isZeroWidthCodePoint(cp);
}

function stripAnsiAndInvisiblePreserveLines(input: string): string {
  const noAnsi =
    input.includes('\x1b') || input.includes('\x9b')
      ? input.replace(ANSI_ESCAPE_RE, '')
      : input;
  let changed = false;
  for (let i = 0; i < noAnsi.length; ) {
    const cp = noAnsi.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (isInvisibleCodePointAny(cp)) {
      changed = true;
      break;
    }
    i += step;
  }
  if (!changed) return noAnsi;
  let out = '';
  for (let i = 0; i < noAnsi.length; ) {
    const cp = noAnsi.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (!isInvisibleCodePointAny(cp)) {
      out += noAnsi.slice(i, i + step);
    }
    i += step;
  }
  return out;
}

function hexDigitVal(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x37;
  if (code >= 0x61 && code <= 0x66) return code - 0x57;
  return -1;
}

function percentDecodeOnceLinear(input: string): string {
  if (!input.includes('%')) return input;
  const len = input.length;
  let out = '';
  let i = 0;
  while (i < len) {
    if (input.charCodeAt(i) === 0x25 && i + 2 < len) {
      const h1 = hexDigitVal(input.charCodeAt(i + 1));
      const h2 = hexDigitVal(input.charCodeAt(i + 2));
      if (h1 !== -1 && h2 !== -1) {
        const bytes: number[] = [];
        let j = i;
        while (j + 2 < len && input.charCodeAt(j) === 0x25) {
          const a = hexDigitVal(input.charCodeAt(j + 1));
          const b = hexDigitVal(input.charCodeAt(j + 2));
          if (a === -1 || b === -1) break;
          bytes.push((a << 4) | b);
          j += 3;
        }
        out += UTF8_LENIENT_DECODER.decode(new Uint8Array(bytes));
        i = j;
        continue;
      }
    }
    out += input[i]!;
    i++;
  }
  return out;
}

function isUrlStopChar(code: number, inIpv6Bracket: boolean): boolean {
  if (inIpv6Bracket) {
    return (
      code <= 0x20 ||
      code === 0x22 ||
      code === 0x27 ||
      code === 0x3c ||
      code === 0x3e ||
      code === 0x60 ||
      code === 0x7b ||
      code === 0x7d ||
      code === 0x5c ||
      code === 0x28 ||
      code === 0x29 ||
      code === 0x2c ||
      code === 0x3b
    );
  }
  return (
    code <= 0x20 ||
    code === 0x22 ||
    code === 0x27 ||
    code === 0x3c ||
    code === 0x3e ||
    code === 0x60 ||
    code === 0x7b ||
    code === 0x7d ||
    code === 0x5b ||
    code === 0x5d ||
    code === 0x28 ||
    code === 0x29 ||
    code === 0x2c ||
    code === 0x3b
  );
}

function scanUrlEndLinear(text: string, afterSchemeSep: number): number {
  const len = text.length;
  let end = afterSchemeSep;
  let inAuthority = true;
  let inIpv6Bracket = false;
  let bracketAllowedAt = afterSchemeSep;

  while (end < len) {
    const code = text.charCodeAt(end);
    if (inIpv6Bracket) {
      if (code === 0x5d) {
        inIpv6Bracket = false;
        end++;
        continue;
      }
      if (isUrlStopChar(code, true)) {
        break;
      }
      end++;
      continue;
    }

    if (inAuthority) {
      if (code === 0x5b && end === bracketAllowedAt) {
        inIpv6Bracket = true;
        end++;
        continue;
      }
      if (code === 0x40) {
        bracketAllowedAt = end + 1;
        end++;
        continue;
      }
      if (code === 0x2f || code === 0x3f || code === 0x23) {
        inAuthority = false;
      }
    }

    if (isUrlStopChar(code, false)) {
      break;
    }
    end++;
  }

  return end;
}

function stripTrailingUrlPunctuation(url: string): string {
  let end = url.length;
  while (end > 0) {
    const ch = url.charCodeAt(end - 1);
    if (ch === 0x2e || ch === 0x21 || ch === 0x3f || ch === 0x3a) {
      end--;
    } else {
      break;
    }
  }
  return url.slice(0, end);
}

function extractUrlsFromLine(line: string): Array<{ url: string; column: number }> {
  const out: Array<{ url: string; column: number }> = [];
  const len = line.length;
  let pos = line.indexOf('://');
  while (pos !== -1) {
    const afterSep = pos + 3;
    if (
      afterSep >= len ||
      (line.charCodeAt(afterSep) !== 0x5b &&
        isUrlStopChar(line.charCodeAt(afterSep), false))
    ) {
      pos = line.indexOf('://', afterSep);
      continue;
    }
    let start = pos;
    while (start > 0 && isSchemeChar(line.charCodeAt(start - 1))) {
      start--;
    }
    if (start < pos && isAsciiAlpha(line.charCodeAt(start))) {
      const prevCode = start > 0 ? line.charCodeAt(start - 1) : 0;
      const validBoundary =
        start === 0 || (!isSchemeChar(prevCode) && prevCode !== 0x5f);
      if (validBoundary) {
        const end = scanUrlEndLinear(line, afterSep);
        const url = stripTrailingUrlPunctuation(line.slice(start, end));
        if (url.length > pos - start + 3) {
          out.push({ url, column: start + 1 });
        }
        pos = line.indexOf('://', end);
        continue;
      }
    }
    pos = line.indexOf('://', afterSep);
  }
  return out;
}

function extractCleanUrlOriginCacheKey(url: string): string | null {
  if (url.length > 2048 || url.includes('%') || url.includes('\\')) {
    return null;
  }
  for (let i = 0; i < url.length; i++) {
    const code = url.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) return null;
  }
  const sepIdx = url.indexOf('://');
  if (sepIdx === -1) return null;
  let authEnd = url.length;
  for (let i = sepIdx + 3; i < url.length; i++) {
    const code = url.charCodeAt(i);
    if (code === 0x2f || code === 0x3f || code === 0x23) {
      authEnd = i;
      break;
    }
  }
  return url.slice(0, authEnd).toLowerCase();
}

function findBareMetadataHost(lowerLine: string): { host: string; col: number } | undefined {
  for (const host of METADATA_HOST_LITERALS) {
    let idx = lowerLine.indexOf(host);
    while (idx !== -1) {
      const before = idx > 0 ? lowerLine.charCodeAt(idx - 1) : 0;
      const afterIdx = idx + host.length;
      const after = afterIdx < lowerLine.length ? lowerLine.charCodeAt(afterIdx) : 0;
      const beforeOk =
        idx === 0 ||
        (!((before >= 0x30 && before <= 0x39) || (before >= 0x61 && before <= 0x7a)) &&
          before !== 0x2e &&
          before !== 0x2d);
      const afterOk =
        afterIdx === lowerLine.length ||
        (!((after >= 0x30 && after <= 0x39) || (after >= 0x61 && after <= 0x7a)) &&
          after !== 0x2e &&
          after !== 0x2d);
      if (beforeOk && afterOk) {
        return { host, col: idx + 1 };
      }
      idx = lowerLine.indexOf(host, idx + host.length);
    }
  }
  return undefined;
}

function isTokenSep(code: number): boolean {
  return (
    code <= 0x20 ||
    code === 0x22 ||
    code === 0x27 ||
    code === 0x3b ||
    code === 0x2c ||
    code === 0x3d ||
    code === 0x28 ||
    code === 0x29 ||
    code === 0x5b ||
    code === 0x5d ||
    code === 0x7b ||
    code === 0x7d ||
    code === 0x3c ||
    code === 0x3e ||
    code === 0x60 ||
    code === 0x26
  );
}

function normalizeShellCommandToken(rawTok: string): string {
  let tok = rawTok;
  if (tok.startsWith('\\') && tok.length > 1) {
    tok = tok.slice(1);
  }
  if (tok.includes("'") || tok.includes('"') || tok.includes('\\')) {
    let cleaned = '';
    for (let i = 0; i < tok.length; i++) {
      const ch = tok[i]!;
      if (ch === "'" || ch === '"' || ch === '\\') continue;
      cleaned += ch;
    }
    tok = cleaned;
  }
  if (tok.includes('/')) {
    tok = tok.slice(tok.lastIndexOf('/') + 1);
  }
  return tok;
}

function collapseHorizontalSpaces(input: string): string {
  let out = '';
  let inSpace = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (ch === ' ' || ch === '\t') {
      if (!inSpace) {
        out += ' ';
        inSpace = true;
      }
    } else {
      out += ch;
      inSpace = false;
    }
  }
  return out;
}

function tokenizeCommandLine(lowerLine: string): string[] {
  const tokens: string[] = [];
  const len = lowerLine.length;
  let i = 0;
  while (i < len) {
    while (i < len) {
      const code = lowerLine.charCodeAt(i);
      if (
        code <= 0x20 ||
        code === 0x60 ||
        code === 0x24 ||
        code === 0x28 ||
        code === 0x29
      ) {
        i++;
        continue;
      }
      break;
    }
    if (i >= len) break;
    const ch = lowerLine[i]!;
    if (ch === '|') {
      if (i + 1 < len && lowerLine[i + 1] === '|') {
        tokens.push('||');
        i += 2;
      } else {
        tokens.push('|');
        i++;
      }
      continue;
    }
    if (ch === '&') {
      if (i + 1 < len && lowerLine[i + 1] === '&') {
        tokens.push('&&');
        i += 2;
      } else {
        tokens.push('&');
        i++;
      }
      continue;
    }
    if (ch === ';' || ch === '<' || ch === '>') {
      tokens.push(ch);
      i++;
      continue;
    }
    const start = i;
    while (i < len) {
      const code = lowerLine.charCodeAt(i);
      const cur = lowerLine[i]!;
      if (
        code <= 0x20 ||
        cur === '|' ||
        cur === '&' ||
        cur === ';' ||
        cur === '<' ||
        cur === '>' ||
        code === 0x60 ||
        code === 0x28 ||
        code === 0x29
      ) {
        break;
      }
      i++;
    }
    if (start < i) {
      const rawTok = lowerLine.slice(start, i);
      const norm = normalizeShellCommandToken(rawTok);
      if (norm) {
        tokens.push(norm);
      }
    }
  }
  return tokens;
}

function hasEncodedPayloadToken(collapsedLine: string, tokens: readonly string[]): boolean {
  if (
    collapsedLine.includes('base64.b64decode') ||
    collapsedLine.includes('b64decode(') ||
    collapsedLine.includes('frombase64string') ||
    collapsedLine.includes('atob(') ||
    collapsedLine.includes('xxd -r') ||
    collapsedLine.includes('openssl enc -d') ||
    collapsedLine.includes(' -enc ') ||
    collapsedLine.includes(' -encodedcommand ')
  ) {
    return true;
  }
  // Catch `base64` with arbitrary whitespace or intermediate flags (`base64 -w0 -d`, `base64  --decode`).
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i] === 'base64') {
      for (let j = i + 1; j < tokens.length; j++) {
        const t = tokens[j]!;
        if (t === '|' || t === '&&' || t === '||' || t === ';') break;
        if (t === '-d' || t === '--decode' || t === '-di' || t === '-id') {
          return true;
        }
      }
    }
  }
  return false;
}

function isBoundaryCharForIdent(code: number): boolean {
  return !(
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f ||
    code === 0x2d
  );
}

function findTokenWithBoundary(haystack: string, needle: string): number {
  const nlen = needle.length;
  const hlen = haystack.length;
  let idx = haystack.indexOf(needle);
  while (idx !== -1) {
    const beforeOk = idx === 0 || isBoundaryCharForIdent(haystack.charCodeAt(idx - 1));
    const afterIdx = idx + nlen;
    const afterOk = afterIdx === hlen || isBoundaryCharForIdent(haystack.charCodeAt(afterIdx));
    if (beforeOk && afterOk) {
      return idx;
    }
    idx = haystack.indexOf(needle, idx + nlen);
  }
  return -1;
}

function checkPipeAndExecPatterns(
  rawLowerLine: string,
  lineNum: number,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): void {
  const collapsed = collapseHorizontalSpaces(rawLowerLine);
  const tokens = tokenizeCommandLine(collapsed);

  // 1. Fetch-and-pipe-to-interpreter (curl|sh, wget|bash, iwr|iex, download-then-exec, quote-split)
  let pipeFetchFound: 'curl' | 'wget' | 'other' | null = null;
  let sawPipe = false;
  let sawChain = false;
  let sawFetchBeforePipe = false;
  let fetchKind: 'curl' | 'wget' | 'other' = 'other';
  let sawOutputFlag = false;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (FETCH_COMMANDS.has(tok)) {
      if (!sawPipe && !sawChain) {
        sawFetchBeforePipe = true;
        fetchKind = tok === 'curl' ? 'curl' : tok === 'wget' ? 'wget' : 'other';
      }
      continue;
    }
    if (sawFetchBeforePipe && (tok === '-o' || tok === '-o-' || tok === '--output' || tok.startsWith('-o'))) {
      sawOutputFlag = true;
      continue;
    }
    if (tok === '|') {
      if (sawFetchBeforePipe) {
        sawPipe = true;
      }
      continue;
    }
    if (tok === '&&' || tok === ';' || tok === '||') {
      if (sawFetchBeforePipe && sawOutputFlag) {
        sawChain = true;
      }
      continue;
    }
    if ((sawPipe || sawChain) && SHELL_INTERPRETERS.has(tok)) {
      pipeFetchFound = fetchKind;
      break;
    }
  }

  // Also catch process substitution / command substitution (with optional whitespace inside `<(` / `$(`):
  if (!pipeFetchFound) {
    let hasCurlTok = false;
    let hasWgetTok = false;
    let hasShellTok = false;
    for (const tok of tokens) {
      if (tok === 'curl') hasCurlTok = true;
      else if (tok === 'wget') hasWgetTok = true;
      else if (
        tok === 'bash' ||
        tok === 'sh' ||
        tok === 'zsh' ||
        tok === 'dash' ||
        tok === 'eval' ||
        tok === 'source'
      ) {
        hasShellTok = true;
      }
    }
    if (hasShellTok && (hasCurlTok || hasWgetTok)) {
      const noSpace = collapsed.replace(/ /g, '');
      if (
        noSpace.includes('<(curl') ||
        noSpace.includes('<(wget') ||
        noSpace.includes('$(curl') ||
        noSpace.includes('$(wget') ||
        noSpace.includes('`curl') ||
        noSpace.includes('`wget')
      ) {
        pipeFetchFound = hasCurlTok ? 'curl' : 'wget';
      }
    }
  }

  if (pipeFetchFound !== null) {
    const ruleId =
      pipeFetchFound === 'wget' ? 'sa_wget_pipe_shell' : 'sa_curl_pipe_shell';
    const label = pipeFetchFound === 'wget' ? 'wget' : 'curl/remote-fetch';
    addFinding({
      ruleId,
      category: 'remote_exec',
      severity: 'critical',
      file,
      line: lineNum,
      column: 1,
      message: `Remote fetch piped into shell/interpreter detected (${label})`,
    });
  }

  // 2. Encoded eval/exec pipe patterns
  const hasEncoded = hasEncodedPayloadToken(collapsed, tokens);
  if (hasEncoded) {
    let sawInterpAfterPipe = false;
    let passedPipe = false;
    for (const tok of tokens) {
      if (tok === '|') {
        passedPipe = true;
        continue;
      }
      if (passedPipe && SHELL_INTERPRETERS.has(tok)) {
        sawInterpAfterPipe = true;
        break;
      }
    }
    const inlineExec =
      collapsed.includes('eval(') ||
      collapsed.includes('exec(') ||
      collapsed.includes('eval ') ||
      collapsed.includes('iex') ||
      collapsed.includes(' -enc ') ||
      collapsed.includes(' -encodedcommand ');
    if (sawInterpAfterPipe || inlineExec) {
      addFinding({
        ruleId: 'sa_encoded_exec_pipe',
        category: 'encoded_exec',
        severity: 'critical',
        file,
        line: lineNum,
        column: 1,
        message: 'Encoded payload piped or passed to dynamic eval/exec/shell detected',
      });
    }
  }

  // 3. Inline code execution (`python -c`, `node -e`, dynamic `eval "$..."`) and `os.system` / `shell=True`
  let dangerousInline =
    collapsed.includes('os.system(') ||
    (collapsed.includes('subprocess.') && collapsed.includes('shell=true'));

  if (!dangerousInline) {
    for (let i = 0; i < tokens.length - 1; i++) {
      const t = tokens[i]!;
      const isPython = t === 'python' || t === 'python3' || t === 'python2';
      const isNode = t === 'node';
      if (!isPython && !isNode) continue;

      for (let j = i + 1; j < tokens.length; j++) {
        const arg = tokens[j]!;
        if (arg === '|' || arg === '&&' || arg === '||' || arg === ';' || arg === '&') {
          break;
        }
        if (isPython && arg === '-c') {
          if (
            collapsed.includes('os.') ||
            collapsed.includes('__import__') ||
            collapsed.includes('subprocess') ||
            collapsed.includes('popen') ||
            collapsed.includes('exec(') ||
            collapsed.includes('eval(') ||
            collapsed.includes('urllib') ||
            collapsed.includes('socket') ||
            collapsed.includes('base64') ||
            collapsed.includes('pty')
          ) {
            dangerousInline = true;
          }
          break;
        }
        if (isNode && (arg === '-e' || arg === '--eval')) {
          if (
            collapsed.includes('child_process') ||
            collapsed.includes('exec(') ||
            collapsed.includes('execsync') ||
            collapsed.includes('spawn(') ||
            collapsed.includes('eval(') ||
            collapsed.includes('function(') ||
            collapsed.includes('fetch(')
          ) {
            dangerousInline = true;
          }
          break;
        }
        if (!arg.startsWith('-')) {
          break;
        }
      }
      if (dangerousInline) break;
    }
  }

  if (!dangerousInline && findTokenWithBoundary(collapsed, 'eval') !== -1) {
    if (
      collapsed.includes('eval "$') ||
      collapsed.includes('eval $(') ||
      collapsed.includes('eval `') ||
      collapsed.includes("eval '$") ||
      collapsed.includes('eval $')
    ) {
      dangerousInline = true;
    }
  }

  if (dangerousInline) {
    addFinding({
      ruleId: 'sa_shell_dangerous_eval',
      category: 'remote_exec',
      severity: 'high',
      file,
      line: lineNum,
      column: 1,
      message: 'Dangerous inline or unconfined shell/code execution detected',
    });
  }
}

function checkCredentialPathsOnLine(
  line: string,
  lineNum: number,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): void {
  const normalized = line.replace(/\\/g, '/').toLowerCase();
  const emitted = new Set<string>();

  for (const pat of CREDENTIAL_PATH_PATTERNS) {
    const idx = normalized.indexOf(pat.needle);
    if (idx !== -1) {
      // Avoid duplicate sub-match for `.ssh/id_rsa` vs `.ssh/` vs `id_rsa`.
      const key = `${pat.severity}:${pat.needle}`;
      if (emitted.has(key)) continue;
      if (pat.needle === '.ssh/' && (normalized.includes('.ssh/id_rsa') || normalized.includes('.ssh/id_ed25519'))) {
        continue;
      }
      if (pat.needle === '~/.ssh' && normalized.includes('.ssh/')) {
        continue;
      }
      if (pat.needle === 'id_rsa' && normalized.includes('.ssh/id_rsa')) {
        continue;
      }
      if (pat.needle === 'id_ed25519' && normalized.includes('.ssh/id_ed25519')) {
        continue;
      }
      if (pat.needle === '.aws/' && normalized.includes('.aws/credentials')) {
        continue;
      }
      if (pat.needle === '~/.aws' && normalized.includes('.aws/')) {
        continue;
      }
      if (pat.needle === '~/.gnupg' && normalized.includes('.gnupg/')) {
        continue;
      }
      emitted.add(key);
      addFinding({
        ruleId: 'sa_credential_path_read',
        category: 'credential_path',
        severity: pat.severity,
        file,
        line: lineNum,
        column: idx + 1,
        message: pat.message,
      });
    }
  }

  // Linear scan for `.env` / `.env.*` (excluding benign `.env.example`, `.env.sample`, `.env.template`)
  if (normalized.includes('.env')) {
    const len = normalized.length;
    let i = 0;
    while (i < len) {
      while (i < len && isTokenSep(normalized.charCodeAt(i))) {
        i++;
      }
      const start = i;
      while (i < len && !isTokenSep(normalized.charCodeAt(i))) {
        i++;
      }
      if (start < i) {
        const token = normalized.slice(start, i);
        const base = token.includes('/') ? token.slice(token.lastIndexOf('/') + 1) : token;
        if (
          SENSITIVE_DOTENV_TOKENS.has(base) ||
          (base.startsWith('.env.') &&
            base !== '.env.example' &&
            base !== '.env.sample' &&
            base !== '.env.template')
        ) {
          addFinding({
            ruleId: 'sa_credential_path_read',
            category: 'credential_path',
            severity: 'high',
            file,
            line: lineNum,
            column: start + 1,
            message: 'References environment secret file (.env)',
          });
        }
      }
    }
  }
}

const MCP_HTTP_TRANSPORTS = new Set([
  'http',
  'sse',
  'streamable-http',
  'streamable_http',
]);

const MCP_HOST_FLAGS = new Set([
  '--host',
  '--bind',
  '--listen',
  '--address',
  '--hostname',
]);

const MCP_PORT_FLAGS = new Set([
  '--port',
  '--listen-port',
  '-p',
]);

const MCP_TRANSPORT_FLAGS = new Set([
  '--transport',
  '--mcp-transport',
  '-t',
]);

const MCP_URL_FLAGS = new Set([
  '--url',
  '--endpoint',
  '--mcp-url',
  '--server-url',
]);

const MCP_AUTH_FLAGS = new Set([
  '--auth',
  '--auth-token',
  '--token',
  '--api-key',
  '--apikey',
  '--bearer',
  '--bearer-token',
  '--basic-auth',
  '--secret',
  '--password',
  '--oauth',
  '--oauth-issuer',
  '--jwt-secret',
  '--auth-header',
]);

const MCP_HEADER_FLAGS = new Set([
  '--header',
  '--headers',
  '-h-header',
]);

const MCP_NO_AUTH_FLAGS = new Set([
  '--no-auth',
  '--disable-auth',
  '--without-auth',
  '--unauthenticated',
  '--allow-unauthenticated',
]);

const MCP_FALSY_AUTH_VALUES = new Set([
  '',
  'false',
  '0',
  'no',
  'off',
  'none',
  'null',
  'disabled',
  'disable',
]);

const MCP_AUTH_HEADER_NAMES = new Set([
  'authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'proxy-authorization',
  'cookie',
]);

const MCP_HOST_ENV_KEYS = new Set([
  'HOST',
  'BIND_HOST',
  'LISTEN_HOST',
  'SERVER_HOST',
  'MCP_HOST',
  'BIND_ADDRESS',
  'LISTEN_ADDRESS',
]);

const MCP_EXPLICIT_BIND_HOST_ENV_KEYS = new Set([
  'BIND_HOST',
  'LISTEN_HOST',
  'MCP_HOST',
  'BIND_ADDRESS',
  'LISTEN_ADDRESS',
]);

const MCP_PORT_ENV_KEYS = new Set([
  'PORT',
  'SERVER_PORT',
  'MCP_PORT',
  'LISTEN_PORT',
]);

const MCP_TRANSPORT_ENV_KEYS = new Set([
  'TRANSPORT',
  'MCP_TRANSPORT',
]);

const MCP_EXACT_AUTH_ENV_KEYS = new Set([
  'API_KEY',
  'AUTH_TOKEN',
  'BEARER_TOKEN',
  'ACCESS_TOKEN',
  'AUTH_SECRET',
  'JWT_SECRET',
  'MCP_API_KEY',
  'MCP_AUTH_TOKEN',
  'MCP_TOKEN',
  'MCP_SECRET',
  'MCP_AUTH',
  'SERVER_AUTH',
  'HTTP_AUTH',
  'SSE_AUTH',
  'BASIC_AUTH',
  'AUTH_PASSWORD',
  'OAUTH_TOKEN',
  'OAUTH_CLIENT_SECRET',
]);

const MCP_AUTH_ENV_SCOPED_PREFIXES = [
  'MCP_',
  'SERVER_',
  'HTTP_',
  'SSE_',
] as const;

const MCP_AUTH_ENV_SUFFIXES = [
  '_API_KEY',
  '_AUTH_TOKEN',
  '_BEARER_TOKEN',
  '_ACCESS_TOKEN',
  '_JWT_SECRET',
  '_AUTH_SECRET',
  '_BASIC_AUTH',
  '_TOKEN',
  '_SECRET',
  '_PASSWORD',
  '_AUTH',
] as const;

const MCP_NEGATIVE_AUTH_ENV_SUFFIXES = [
  '_NO_AUTH',
  '_DISABLE_AUTH',
  '_WITHOUT_AUTH',
  '_SKIP_AUTH',
  '_BYPASS_AUTH',
  '_AUTH_DISABLED',
  '_AUTH_DISABLE',
] as const;

const MCP_EXPLICIT_NO_AUTH_TRUE_ENV_KEYS = new Set([
  'MCP_NO_AUTH',
  'NO_AUTH',
  'MCP_DISABLE_AUTH',
  'DISABLE_AUTH',
  'MCP_WITHOUT_AUTH',
  'WITHOUT_AUTH',
  'MCP_SKIP_AUTH',
  'SKIP_AUTH',
  'MCP_BYPASS_AUTH',
  'BYPASS_AUTH',
  'MCP_AUTH_DISABLED',
  'AUTH_DISABLED',
]);

const MCP_EXPLICIT_AUTH_ENABLED_ENV_KEYS = new Set([
  'MCP_AUTH_ENABLED',
  'AUTH_ENABLED',
  'MCP_AUTH_REQUIRED',
  'AUTH_REQUIRED',
]);

const MCP_CREDENTIAL_OBJECT_KEYS = [
  'token',
  'authToken',
  'auth_token',
  'apiKey',
  'api_key',
  'bearer',
  'bearerToken',
  'bearer_token',
  'secret',
  'clientSecret',
  'client_secret',
  'jwtSecret',
  'jwt_secret',
  'password',
  'key',
  'value',
  'credentials',
  'header',
  'headers',
] as const;

const MCP_SHELL_WRAPPER_CMDS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ash',
  'ksh',
  'fish',
  'csh',
  'tcsh',
  'cmd',
  'pwsh',
  'powershell',
]);

const MCP_POSIX_SHELL_CMDS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ash',
  'ksh',
  'csh',
  'tcsh',
]);

const MCP_NON_SERVER_UTILITY_CMDS = new Set([
  'cd',
  'echo',
  'printf',
  'export',
  'set',
  'unset',
  'true',
  'false',
  'sleep',
  'test',
  'pwd',
  'whoami',
]);

const MCP_NON_AUTH_CLIENTS = new Set([
  'curl',
  'wget',
  'http',
  'https',
  'xh',
  'mkdir',
  'cp',
  'mv',
  'rm',
  'ls',
  'cat',
  'grep',
  'git',
  'ssh',
  'scp',
  'rsync',
]);

type McpBindHostClass = 'wildcard' | 'loopback' | 'non_loopback';

const MCP_HOST_CLASS_RANK: Readonly<Record<McpBindHostClass, number>> = {
  loopback: 1,
  non_loopback: 2,
  wildcard: 3,
};

interface McpExposureProbe {
  transport: string | null;
  bindHost: string | null;
  hasPort: boolean;
  urlProtocol: string | null;
  urlHost: string | null;
  hasAuth: boolean;
  hasNoAuth: boolean;
}

function isFalsyAuthString(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  if (MCP_FALSY_AUTH_VALUES.has(lower) || lower === 'undefined') {
    return true;
  }
  if (lower === 'bearer' || lower === 'basic') {
    return true;
  }
  if (lower.startsWith('bearer ') || lower.startsWith('basic ')) {
    const spaceIdx = lower.indexOf(' ');
    const rest = lower
      .slice(spaceIdx + 1)
      .trim()
      .replace(/^["']+|["']+$/g, '')
      .trim();
    if (!rest || MCP_FALSY_AUTH_VALUES.has(rest) || rest === 'undefined') {
      return true;
    }
  }
  return false;
}

function hasValidAuthValue(raw: unknown, depth = 0): boolean {
  if (depth > 4) return false;
  if (typeof raw === 'boolean') {
    return raw;
  }
  if (typeof raw === 'string') {
    return !isFalsyAuthString(raw);
  }
  if (typeof raw === 'object' && raw !== null && !Array.isArray(raw)) {
    const obj = raw as Record<string, unknown>;
    const keys = Object.keys(obj);
    if (keys.length === 0) return false;
    if ('enabled' in obj) {
      const en = obj.enabled;
      if (
        en === false ||
        en === 0 ||
        en === null ||
        (typeof en === 'string' && MCP_FALSY_AUTH_VALUES.has(en.trim().toLowerCase()))
      ) {
        return false;
      }
    }
    if ('required' in obj) {
      const req = obj.required;
      if (
        req === false ||
        req === 0 ||
        req === null ||
        (typeof req === 'string' && MCP_FALSY_AUTH_VALUES.has(req.trim().toLowerCase()))
      ) {
        return false;
      }
    }
    if ('disabled' in obj) {
      const dis = obj.disabled;
      if (
        dis === true ||
        dis === 1 ||
        (typeof dis === 'string' && !MCP_FALSY_AUTH_VALUES.has(dis.trim().toLowerCase()))
      ) {
        return false;
      }
    }
    if (typeof obj.type === 'string' && MCP_FALSY_AUTH_VALUES.has(obj.type.trim().toLowerCase())) {
      return false;
    }
    if (typeof obj.mode === 'string' && MCP_FALSY_AUTH_VALUES.has(obj.mode.trim().toLowerCase())) {
      return false;
    }

    let sawCredKey = false;
    for (const credKey of MCP_CREDENTIAL_OBJECT_KEYS) {
      if (credKey in obj) {
        sawCredKey = true;
        if (credKey === 'headers') {
          const hdrs = obj.headers;
          if (hdrs && typeof hdrs === 'object' && !Array.isArray(hdrs)) {
            for (const [hk, hv] of Object.entries(hdrs as Record<string, unknown>)) {
              if (isAuthHeaderEntry(hk, hv)) {
                return true;
              }
            }
          }
        } else if (credKey === 'header') {
          const hdr = obj.header;
          if (typeof hdr === 'string' && isAuthHeaderLineValue(hdr)) {
            return true;
          }
        } else if (hasValidAuthValue(obj[credKey], depth + 1)) {
          return true;
        }
      }
    }
    if (sawCredKey) {
      return false;
    }

    for (const val of Object.values(obj)) {
      if (hasValidAuthValue(val, depth + 1)) {
        return true;
      }
    }
    return false;
  }
  return false;
}

function isAuthHeaderEntry(name: string, value: unknown): boolean {
  if (!MCP_AUTH_HEADER_NAMES.has(name.trim().toLowerCase())) {
    return false;
  }
  return hasValidAuthValue(value);
}

function isAuthHeaderLineValue(raw: string): boolean {
  const colonIdx = raw.indexOf(':');
  if (colonIdx === -1) return false;
  return isAuthHeaderEntry(raw.slice(0, colonIdx), raw.slice(colonIdx + 1));
}

function isAuthEnvKey(rawKey: string): boolean {
  const upper = rawKey.trim().toUpperCase();
  if (!upper) return false;
  if (
    MCP_EXPLICIT_NO_AUTH_TRUE_ENV_KEYS.has(upper) ||
    MCP_EXPLICIT_AUTH_ENABLED_ENV_KEYS.has(upper) ||
    MCP_NEGATIVE_AUTH_ENV_SUFFIXES.some((suffix) => upper.endsWith(suffix))
  ) {
    return false;
  }
  if (MCP_EXACT_AUTH_ENV_KEYS.has(upper)) return true;
  if (!MCP_AUTH_ENV_SCOPED_PREFIXES.some((prefix) => upper.startsWith(prefix))) {
    return false;
  }
  if (
    upper.endsWith('_ENABLED') ||
    upper.endsWith('_REQUIRED') ||
    upper.endsWith('_DISABLE') ||
    upper.endsWith('_DISABLED') ||
    upper.endsWith('_HEADER') ||
    upper.endsWith('_URL') ||
    upper.endsWith('_URI') ||
    upper.endsWith('_ENDPOINT') ||
    upper.endsWith('_PATH') ||
    upper.endsWith('_FILE') ||
    upper.endsWith('_MODE')
  ) {
    return false;
  }
  return MCP_AUTH_ENV_SUFFIXES.some((suffix) => upper.endsWith(suffix));
}

function isTruthyEnvToggleValue(rawVal: unknown): boolean {
  if (typeof rawVal === 'number') {
    return Number.isFinite(rawVal) && rawVal !== 0;
  }
  return hasValidAuthValue(rawVal);
}

function isExplicitNoAuthEnv(upperKey: string, rawVal: unknown): boolean {
  if (
    MCP_EXPLICIT_NO_AUTH_TRUE_ENV_KEYS.has(upperKey) ||
    (MCP_AUTH_ENV_SCOPED_PREFIXES.some((prefix) => upperKey.startsWith(prefix)) &&
      MCP_NEGATIVE_AUTH_ENV_SUFFIXES.some((suffix) => upperKey.endsWith(suffix)))
  ) {
    return isTruthyEnvToggleValue(rawVal);
  }
  if (
    MCP_EXPLICIT_AUTH_ENABLED_ENV_KEYS.has(upperKey) ||
    (MCP_AUTH_ENV_SCOPED_PREFIXES.some((prefix) => upperKey.startsWith(prefix)) &&
      (upperKey.endsWith('_AUTH_ENABLED') || upperKey.endsWith('_AUTH_REQUIRED')))
  ) {
    return !isTruthyEnvToggleValue(rawVal);
  }
  return false;
}

function isValidPortToken(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^\d{1,5}$/.test(trimmed)) return false;
  const num = Number(trimmed);
  return num >= 1 && num <= 65535;
}

function extractHostFromBindValue(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.includes('://')) {
    const parsed = parseHttpUrlParts(trimmed);
    return parsed ? parsed.hostname : trimmed;
  }
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx !== -1) {
      return trimmed.slice(0, closeIdx + 1);
    }
    return trimmed;
  }
  if (trimmed.startsWith(':') && isValidPortToken(trimmed.slice(1))) {
    return '*';
  }
  const firstColon = trimmed.indexOf(':');
  const lastColon = trimmed.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    const portPart = trimmed.slice(lastColon + 1);
    if (/^\d+$/.test(portPart)) {
      return trimmed.slice(0, lastColon);
    }
  }
  return trimmed;
}

function looksLikeHttpHeaderValue(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  if (checkIpAddress(trimmed).parsed !== undefined) {
    return false;
  }
  const colonIdx = raw.indexOf(':');
  if (colonIdx <= 0) return false;
  if (raw.startsWith('[')) return false;
  const after = raw.slice(colonIdx + 1);
  if (after.startsWith('//')) return false;
  if (/^\d+$/.test(after.trim())) return false;
  const before = raw.slice(0, colonIdx);
  return /^[A-Za-z][A-Za-z0-9-]*$/.test(before) && (after.startsWith(' ') || (after.length > 0 && !raw.includes('::')));
}

function classifyBindHost(rawHost: string): McpBindHostClass | null {
  const trimmed = rawHost.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith(':') && isValidPortToken(trimmed.slice(1))) {
    return 'wildcard';
  }
  const host = extractHostFromBindValue(trimmed).toLowerCase();
  if (!host) return null;
  if (host === '*') return 'wildcard';
  if (host === 'localhost' || host === 'localhost.') return 'loopback';

  const ipRes = checkIpAddress(host);
  if (ipRes.parsed) {
    if (ipRes.parsed.zoneId !== undefined) {
      return 'non_loopback';
    }
    if (ipRes.category === 'unspecified') {
      return 'wildcard';
    }
    if (ipRes.category === 'loopback') {
      return 'loopback';
    }
  }
  return 'non_loopback';
}

function isStrictUrlPortDigits(raw: string): boolean {
  if (!/^[0-9]{1,5}$/.test(raw)) return false;
  const num = Number(raw);
  return num >= 1 && num <= 65535;
}

function parseHttpUrlParts(rawUrl: string): { protocol: string; hostname: string; pathname: string } | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x5c) {
      return null;
    }
  }
  const lower = trimmed.toLowerCase();
  let protocol: string;
  let afterSlashes: string;
  if (lower.startsWith('http://')) {
    protocol = 'http:';
    afterSlashes = trimmed.slice(7);
  } else if (lower.startsWith('https://')) {
    protocol = 'https:';
    afterSlashes = trimmed.slice(8);
  } else {
    return null;
  }

  let authorityEnd = afterSlashes.length;
  for (let i = 0; i < afterSlashes.length; i++) {
    const ch = afterSlashes[i]!;
    if (ch === '/' || ch === '?' || ch === '#') {
      authorityEnd = i;
      break;
    }
  }
  const rawAuthority = afterSlashes.slice(0, authorityEnd);
  const rest = afterSlashes.slice(authorityEnd);
  if (!rawAuthority) return null;

  let pathEnd = rest.length;
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i]!;
    if (ch === '?' || ch === '#') {
      pathEnd = i;
      break;
    }
  }
  const rawPath = rest.slice(0, pathEnd);
  const pathname = (rawPath === '' ? '/' : rawPath).toLowerCase();

  const atIdx = rawAuthority.lastIndexOf('@');
  const hostPort = atIdx !== -1 ? rawAuthority.slice(atIdx + 1) : rawAuthority;
  if (!hostPort) return null;

  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx === -1) return null;
    const bracketHost = hostPort.slice(0, closeIdx + 1);
    const remainder = hostPort.slice(closeIdx + 1);
    if (remainder.length > 0) {
      if (!remainder.startsWith(':') || !isStrictUrlPortDigits(remainder.slice(1))) {
        return null;
      }
    }
    const parsedIp = parseIpAddress(bracketHost);
    if (!parsedIp || parsedIp.version !== 6) {
      return null;
    }
    const hostname =
      parsedIp.zoneId !== undefined
        ? `[${parsedIp.canonical}%25${parsedIp.zoneId.toLowerCase()}]`
        : `[${parsedIp.canonical}]`;
    return { protocol, hostname, pathname };
  }

  if (hostPort.includes('[') || hostPort.includes(']')) {
    return null;
  }
  const firstColon = hostPort.indexOf(':');
  let rawHost: string;
  if (firstColon !== -1) {
    if (hostPort.indexOf(':', firstColon + 1) !== -1) {
      return null;
    }
    rawHost = hostPort.slice(0, firstColon);
    const portStr = hostPort.slice(firstColon + 1);
    if (!isStrictUrlPortDigits(portStr)) {
      return null;
    }
  } else {
    rawHost = hostPort;
  }

  if (!rawHost || rawHost.includes('%') || rawHost.startsWith('.') || rawHost.includes('..')) {
    return null;
  }
  for (let i = 0; i < rawHost.length; i++) {
    const code = rawHost.charCodeAt(i);
    if (
      code < 0x80 &&
      !(
        (code >= 0x30 && code <= 0x39) ||
        (code >= 0x41 && code <= 0x5a) ||
        (code >= 0x61 && code <= 0x7a) ||
        code === 0x2d ||
        code === 0x2e ||
        code === 0x5f
      )
    ) {
      return null;
    }
  }

  const parsedIp = parseIpAddress(rawHost);
  if (parsedIp !== null) {
    if (parsedIp.version !== 4) return null;
    return { protocol, hostname: parsedIp.canonical, pathname };
  }

  const strippedHost = rawHost.endsWith('.') ? rawHost.slice(0, -1) : rawHost;
  if (!strippedHost) return null;
  const lastDot = strippedHost.lastIndexOf('.');
  const lastLabel = lastDot === -1 ? strippedHost : strippedHost.slice(lastDot + 1);
  if (/^(?:[0-9]+|0[xX][0-9a-fA-F]*)$/.test(lastLabel)) {
    return null;
  }

  return { protocol, hostname: rawHost.toLowerCase(), pathname };
}

function mergeMcpUrlCandidate(
  curProtocol: string | null,
  curHost: string | null,
  nextProtocol: string,
  nextHost: string
): { protocol: string; host: string } {
  if (nextProtocol === 'http:') {
    if (curProtocol !== 'http:' || curHost === null) {
      return { protocol: 'http:', host: nextHost };
    }
    const curCls = classifyBindHost(curHost);
    const nextCls = classifyBindHost(nextHost);
    const curRank = curCls ? MCP_HOST_CLASS_RANK[curCls] : 0;
    const nextRank = nextCls ? MCP_HOST_CLASS_RANK[nextCls] : 0;
    if (nextRank > curRank) {
      return { protocol: 'http:', host: nextHost };
    }
    return { protocol: curProtocol, host: curHost };
  }
  if (curProtocol === null) {
    return { protocol: nextProtocol, host: nextHost };
  }
  return { protocol: curProtocol, host: curHost ?? nextHost };
}

function evaluateMcpExposure(
  probe: McpExposureProbe,
  file: string,
  lineNum: number,
  column: number
): SkillAuditFinding | null {
  const transport = probe.transport ? probe.transport.trim().toLowerCase() : null;
  const hasHttpTransport = transport !== null && MCP_HTTP_TRANSPORTS.has(transport);
  const urlIsHttp = probe.urlProtocol === 'http:';
  const urlIsHttps = probe.urlProtocol === 'https:';

  if (transport === 'stdio' && !urlIsHttp) {
    return null;
  }
  if (urlIsHttps && !probe.bindHost && !probe.hasPort) {
    return null;
  }

  const isHttpOrSse = hasHttpTransport || urlIsHttp || probe.bindHost !== null || probe.hasPort;
  if (!isHttpOrSse) {
    return null;
  }

  const effectiveAuth = probe.hasAuth && !probe.hasNoAuth;
  const hostClass =
    probe.bindHost !== null
      ? classifyBindHost(probe.bindHost)
      : urlIsHttp && probe.urlHost
        ? classifyBindHost(probe.urlHost)
        : null;

  let severity: SkillAuditSeverity;
  let message: string;

  if (hostClass === 'wildcard') {
    if (!effectiveAuth) {
      severity = 'critical';
      message =
        'Unauthenticated HTTP/SSE MCP server bound to wildcard/all interfaces; prefer stdio transport or bind to loopback (127.0.0.1/::1) with authentication';
    } else {
      severity = 'high';
      message =
        'HTTP/SSE MCP server bound to wildcard/all interfaces; prefer stdio transport or restrict binding to loopback (127.0.0.1/::1) behind TLS and authentication';
    }
  } else if (hostClass === 'loopback') {
    if (effectiveAuth) {
      return null;
    }
    severity = 'medium';
    message =
      'Unauthenticated loopback HTTP/SSE MCP server exposed; prefer stdio transport or enable authentication';
  } else if (hostClass === 'non_loopback') {
    if (urlIsHttp && effectiveAuth) {
      severity = 'medium';
      message =
        'Plaintext HTTP MCP endpoint exposes credentials in transit; use HTTPS or loopback with authentication';
    } else if (!effectiveAuth) {
      severity = 'high';
      message = urlIsHttp
        ? 'Unauthenticated plaintext HTTP MCP endpoint exposed; prefer stdio transport or HTTPS/loopback with authentication'
        : 'Unauthenticated HTTP/SSE MCP server exposed without loopback confinement; prefer stdio transport or bind to loopback (127.0.0.1/::1) with authentication';
    } else {
      severity = 'medium';
      message =
        'HTTP/SSE MCP server bound to non-loopback interface; prefer stdio transport or loopback (127.0.0.1/::1) behind TLS with authentication';
    }
  } else if (!effectiveAuth) {
    severity = 'high';
    message =
      'Unauthenticated HTTP/SSE MCP server exposed without explicit loopback binding; prefer stdio transport or bind to loopback (127.0.0.1/::1) with authentication';
  } else {
    severity = 'medium';
    message =
      'HTTP/SSE MCP server missing explicit loopback binding; pin --host 127.0.0.1/::1 or prefer stdio transport';
  }

  return {
    ruleId: 'sa_unsafe_http_mcp_exposure',
    category: 'outbound_url',
    severity,
    file,
    line: lineNum,
    column,
    message,
  };
}

function isJsonArrayLeadBracketNext(ch: string | undefined): boolean {
  return (
    ch === undefined ||
    ch === '"' ||
    ch === "'" ||
    ch === ' ' ||
    ch === '\t' ||
    ch === '\r' ||
    ch === '\n' ||
    ch === '[' ||
    ch === ']' ||
    ch === '{' ||
    ch === ','
  );
}

function stripUnbalancedOuterBrackets(tok: string): string {
  if (!tok.includes('[') && !tok.includes(']')) {
    return tok;
  }
  let openCount = 0;
  let closeCount = 0;
  for (let i = 0; i < tok.length; i++) {
    if (tok[i] === '[') openCount++;
    else if (tok[i] === ']') closeCount++;
  }
  let res = tok;
  while (openCount > closeCount && res.startsWith('[')) {
    res = res.slice(1);
    openCount--;
  }
  while (closeCount > openCount && res.endsWith(']')) {
    res = res.slice(0, -1);
    closeCount--;
  }
  return res;
}

function tokenizeMcpSegments(line: string): string[][] {
  const segments: string[][] = [];
  let current: string[] = [];
  const len = line.length;
  let i = 0;

  while (i < len) {
    while (
      i < len &&
      (line[i] === ' ' ||
        line[i] === '\t' ||
        line[i] === ',')
    ) {
      i++;
    }
    if (i >= len) break;

    const ch = line[i]!;
    if (ch === '\\' && i + 1 < len) {
      if (line[i + 1] === '\n') {
        i += 2;
        continue;
      }
      if (line[i + 1] === '\r' && i + 2 < len && line[i + 2] === '\n') {
        i += 3;
        continue;
      }
    }
    if (ch === '&' && i + 1 < len && line[i + 1] === '>') {
      i += i + 2 < len && line[i + 2] === '>' ? 3 : 2;
      continue;
    }
    if (
      ch === '|' ||
      ch === ';' ||
      ch === '&' ||
      ch === '\n' ||
      ch === '\r' ||
      ch === '`'
    ) {
      if (current.length > 0) {
        segments.push(current);
        current = [];
      }
      if ((ch === '|' || ch === '&') && i + 1 < len && line[i + 1] === ch) {
        i += 2;
      } else if (ch === '\r' && i + 1 < len && line[i + 1] === '\n') {
        i += 2;
      } else {
        i++;
      }
      continue;
    }
    if (ch === '<' || ch === '>') {
      i++;
      while (i < len && (line[i] === '<' || line[i] === '>')) {
        i++;
      }
      if (i < len && line[i] === '&') {
        i++;
        if (i < len && line[i] === '-') {
          i++;
        } else {
          while (i < len && line[i]! >= '0' && line[i]! <= '9') {
            i++;
          }
        }
      }
      continue;
    }
    if (ch === '{' || ch === '}' || ch === ']') {
      i++;
      continue;
    }
    if (ch === '[' && isJsonArrayLeadBracketNext(line[i + 1])) {
      i++;
      continue;
    }

    const tokenStart = i;
    let token = '';
    let inQuote: '"' | "'" | null = null;
    let sawQuote = false;
    let dollarBraceDepth = 0;
    while (i < len) {
      const c = line[i]!;
      if (inQuote !== null) {
        if (c === '\\' && inQuote === '"' && i + 1 < len) {
          token += line[i + 1]!;
          i += 2;
          continue;
        }
        if (c === inQuote) {
          inQuote = null;
          i++;
          continue;
        }
        token += c;
        i++;
        continue;
      }
      if (c === '"' || c === "'") {
        inQuote = c;
        sawQuote = true;
        i++;
        continue;
      }
      if (
        c === '\\' &&
        i + 1 < len &&
        (line[i + 1] === '\n' ||
          (line[i + 1] === '\r' && i + 2 < len && line[i + 2] === '\n'))
      ) {
        break;
      }
      if (
        c === ' ' ||
        c === '\t' ||
        c === '\r' ||
        c === '\n' ||
        c === '`' ||
        c === ',' ||
        c === '|' ||
        c === ';' ||
        c === '&' ||
        c === '<' ||
        c === '>'
      ) {
        break;
      }
      if (c === '{') {
        if (token.endsWith('$')) {
          dollarBraceDepth++;
          token += c;
          i++;
          continue;
        }
        break;
      }
      if (c === '}') {
        if (dollarBraceDepth > 0) {
          dollarBraceDepth--;
          token += c;
          i++;
          continue;
        }
        break;
      }
      if (c === '[' && i > tokenStart && isJsonArrayLeadBracketNext(line[i + 1])) {
        break;
      }
      token += c;
      i++;
    }

    const stoppedAtRedir = i < len && (line[i] === '<' || line[i] === '>');
    if (
      stoppedAtRedir &&
      !sawQuote &&
      token.length === 1 &&
      token >= '0' &&
      token <= '9'
    ) {
      continue;
    }

    const cleaned = stripUnbalancedOuterBrackets(token);
    if (cleaned.length > 0 || (sawQuote && token.length === 0)) {
      current.push(cleaned);
    }
  }

  if (current.length > 0) {
    segments.push(current);
  }
  return segments;
}

function normalizeCmdBasename(rawCmd: string): string {
  const slash = Math.max(rawCmd.lastIndexOf('/'), rawCmd.lastIndexOf('\\'));
  const base = (slash !== -1 ? rawCmd.slice(slash + 1) : rawCmd).toLowerCase();
  return base.endsWith('.exe') ? base.slice(0, -4) : base;
}

function isEnvAssignmentToken(rawTok: string): boolean {
  const eqIdx = rawTok.indexOf('=');
  if (eqIdx <= 0) return false;
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(rawTok.slice(0, eqIdx));
}

function isInlineShellExecFlag(flag: string, progBase: string): boolean {
  const lower = flag.toLowerCase();
  if (
    lower === '-c' ||
    lower === '-lc' ||
    lower === '/c' ||
    lower === '-command' ||
    lower === '--command'
  ) {
    return progBase === '' || MCP_SHELL_WRAPPER_CMDS.has(progBase);
  }
  if (MCP_POSIX_SHELL_CMDS.has(progBase) && /^-[a-z]+c$/i.test(flag)) {
    return true;
  }
  return false;
}

function summarizeLeadingMcpEnv(leadingEnv: readonly string[]): string[] {
  if (leadingEnv.length === 0) return [];

  let envHost: string | null = null;
  let envHostExplicitBind = false;
  let envPort = false;
  let envMcpPort = false;
  let transport: string | null = null;
  let hasAuth = false;
  let hasNoAuth = false;
  let sawMcpKey = false;

  for (const rawTok of leadingEnv) {
    const eqIdx = rawTok.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = rawTok.slice(0, eqIdx);
    const val = rawTok.slice(eqIdx + 1);
    const upperKey = key.toUpperCase();
    if (upperKey.includes('MCP')) {
      sawMcpKey = true;
    }
    if (MCP_HOST_ENV_KEYS.has(upperKey) && val.trim()) {
      const isExp = MCP_EXPLICIT_BIND_HOST_ENV_KEYS.has(upperKey);
      if (isExp || !envHostExplicitBind) {
        envHost = val.trim();
        if (isExp) envHostExplicitBind = true;
      }
    } else if (MCP_PORT_ENV_KEYS.has(upperKey) && isValidPortToken(val)) {
      envPort = true;
      if (upperKey === 'MCP_PORT') envMcpPort = true;
    } else if (MCP_TRANSPORT_ENV_KEYS.has(upperKey) && val.trim()) {
      transport = val.trim().toLowerCase();
    } else if (isExplicitNoAuthEnv(upperKey, val)) {
      hasNoAuth = true;
    } else if (isAuthEnvKey(upperKey)) {
      if (hasValidAuthValue(val)) {
        hasAuth = true;
      } else {
        hasNoAuth = true;
      }
    }
  }

  const compact: string[] = [];
  let emittedMcpKey = false;

  if (envHost !== null) {
    let hostVal = envHost;
    if (hostVal.length > 256) {
      const cls = classifyBindHost(hostVal);
      hostVal =
        cls === 'wildcard'
          ? '0.0.0.0'
          : cls === 'loopback'
            ? '127.0.0.1'
            : cls === 'non_loopback'
              ? '192.0.2.1'
              : ':0';
    }
    if (envHostExplicitBind) {
      if (sawMcpKey) {
        compact.push(`MCP_HOST=${hostVal}`);
        emittedMcpKey = true;
      } else {
        compact.push(`BIND_HOST=${hostVal}`);
      }
    } else {
      compact.push(`HOST=${hostVal}`);
    }
  }

  if (envPort) {
    if (envMcpPort) {
      compact.push('MCP_PORT=8080');
      emittedMcpKey = true;
    } else {
      compact.push('PORT=8080');
    }
  }

  if (transport !== null) {
    const canonTransport =
      MCP_HTTP_TRANSPORTS.has(transport) || transport === 'stdio'
        ? transport
        : 'other';
    if (sawMcpKey) {
      compact.push(`MCP_TRANSPORT=${canonTransport}`);
      emittedMcpKey = true;
    } else {
      compact.push(`TRANSPORT=${canonTransport}`);
    }
  }

  if (hasAuth) {
    if (sawMcpKey) {
      compact.push('MCP_AUTH_TOKEN=x');
      emittedMcpKey = true;
    } else {
      compact.push('AUTH_TOKEN=x');
    }
  }

  if (hasNoAuth) {
    if (sawMcpKey) {
      compact.push('MCP_NO_AUTH=true');
      emittedMcpKey = true;
    } else {
      compact.push('NO_AUTH=true');
    }
  }

  if (sawMcpKey && !emittedMcpKey) {
    compact.push('MCP_CONTEXT=1');
  }

  return compact;
}

function expandInlineShellSegments(
  segments: readonly string[][],
  depth = 0
): string[][] {
  if (depth >= 2) {
    return segments.map((s) => [...s]);
  }
  const out: string[][] = [];
  for (const seg of segments) {
    if (seg.length === 0) continue;
    let cmdIdx = 0;
    const leadingEnv: string[] = [];
    while (cmdIdx < seg.length) {
      const tok = seg[cmdIdx]!;
      if (normalizeCmdBasename(tok) === 'env') {
        cmdIdx++;
        continue;
      }
      if (isEnvAssignmentToken(tok)) {
        leadingEnv.push(tok);
        cmdIdx++;
        continue;
      }
      break;
    }
    const progBase = cmdIdx < seg.length ? normalizeCmdBasename(seg[cmdIdx]!) : '';
    let expandedSub: string[][] | null = null;
    if (progBase === '' || MCP_SHELL_WRAPPER_CMDS.has(progBase)) {
      const startScan = progBase === '' ? cmdIdx : cmdIdx + 1;
      for (let k = startScan; k < seg.length; k++) {
        const rawTok = seg[k]!;
        let flag = rawTok;
        let inlineScript: string | undefined;
        if (rawTok.startsWith('-') || rawTok.startsWith('/')) {
          const eqIdx = rawTok.indexOf('=');
          if (eqIdx > 1) {
            flag = rawTok.slice(0, eqIdx);
            inlineScript = rawTok.slice(eqIdx + 1);
          }
        }
        if (isInlineShellExecFlag(flag, progBase)) {
          const scriptStr = inlineScript !== undefined ? inlineScript : seg[k + 1];
          if (scriptStr !== undefined && scriptStr.trim()) {
            const subSegs = tokenizeMcpSegments(scriptStr);
            if (subSegs.length > 0) {
              const compactEnv = summarizeLeadingMcpEnv(leadingEnv);
              const withEnv =
                compactEnv.length > 0
                  ? subSegs.map((sub) => [...compactEnv, ...sub])
                  : subSegs;
              expandedSub = expandInlineShellSegments(withEnv, depth + 1);
            }
          }
          break;
        }
      }
    }
    if (expandedSub !== null) {
      for (const sub of expandedSub) {
        out.push(sub);
      }
    } else {
      out.push([...seg]);
    }
  }
  return out;
}

function scanMcpArgsTokens(
  tokens: readonly string[],
  requireMcpContext: boolean,
  parseUrls = true
): McpExposureProbe | null {
  if (tokens.length === 0) return null;

  let transport: string | null = null;
  let bindHost: string | null = null;
  let envHost: string | null = null;
  let envHostExplicitBind = false;
  let envPort = false;
  let envMcpPort = false;
  let hasPort = false;
  let urlProtocol: string | null = null;
  let urlHost: string | null = null;
  let hasAuth = false;
  let hasNoAuth = false;
  let sawMcpToken = false;
  let firstCmd = '';

  const applyEnvPair = (rawTok: string): boolean => {
    const eqIdx = rawTok.indexOf('=');
    if (eqIdx <= 0) return false;
    const key = rawTok.slice(0, eqIdx);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) return false;
    const val = rawTok.slice(eqIdx + 1);
    const upperKey = key.toUpperCase();
    if (upperKey.includes('MCP')) {
      sawMcpToken = true;
    }
    if (MCP_HOST_ENV_KEYS.has(upperKey) && val.trim()) {
      const isExp = MCP_EXPLICIT_BIND_HOST_ENV_KEYS.has(upperKey);
      if (isExp || !envHostExplicitBind) {
        envHost = val.trim();
        if (isExp) envHostExplicitBind = true;
      }
    } else if (MCP_PORT_ENV_KEYS.has(upperKey) && isValidPortToken(val)) {
      envPort = true;
      if (upperKey === 'MCP_PORT') envMcpPort = true;
    } else if (MCP_TRANSPORT_ENV_KEYS.has(upperKey) && val.trim()) {
      transport = val.trim().toLowerCase();
    } else if (isExplicitNoAuthEnv(upperKey, val)) {
      hasNoAuth = true;
    } else if (isAuthEnvKey(upperKey)) {
      if (hasValidAuthValue(val)) {
        hasAuth = true;
      } else {
        hasNoAuth = true;
      }
    }
    return true;
  };

  let idx = 0;
  while (idx < tokens.length) {
    if (normalizeCmdBasename(tokens[idx]!) === 'env') {
      idx++;
      continue;
    }
    if (applyEnvPair(tokens[idx]!)) {
      idx++;
      continue;
    }
    break;
  }
  if (idx < tokens.length) {
    firstCmd = normalizeCmdBasename(tokens[idx]!);
  }
  if (
    MCP_NON_AUTH_CLIENTS.has(firstCmd) ||
    (requireMcpContext && MCP_NON_SERVER_UTILITY_CMDS.has(firstCmd))
  ) {
    return null;
  }

  for (let i = idx; i < tokens.length; i++) {
    const tok = tokens[i]!;
    const lowerTok = tok.toLowerCase();
    if (lowerTok.includes('mcp')) {
      sawMcpToken = true;
    }

    let flag = tok;
    let inlineVal: string | undefined;
    if (tok.startsWith('-')) {
      const eqIdx = tok.indexOf('=');
      if (eqIdx > 1) {
        flag = tok.slice(0, eqIdx);
        inlineVal = tok.slice(eqIdx + 1);
      }
    }
    const lowerFlag = flag.toLowerCase();

    if (MCP_NO_AUTH_FLAGS.has(lowerFlag)) {
      hasNoAuth = true;
      continue;
    }

    if (MCP_TRANSPORT_FLAGS.has(lowerFlag)) {
      const val = inlineVal !== undefined ? inlineVal : tokens[i + 1];
      if (val !== undefined) {
        if (inlineVal === undefined) i++;
        transport = val.trim().toLowerCase();
      }
      continue;
    }

    if (MCP_HOST_FLAGS.has(lowerFlag) || flag === '-H') {
      const val = inlineVal !== undefined ? inlineVal : tokens[i + 1];
      if (val !== undefined && !val.startsWith('-')) {
        if (flag === '-H' && looksLikeHttpHeaderValue(val)) {
          if (inlineVal === undefined) i++;
          if (isAuthHeaderLineValue(val)) {
            hasAuth = true;
          }
          continue;
        }
        if (inlineVal === undefined) i++;
        if (val.trim()) {
          bindHost = val.trim();
        }
      }
      continue;
    }

    if (MCP_PORT_FLAGS.has(lowerFlag)) {
      const val = inlineVal !== undefined ? inlineVal : tokens[i + 1];
      if (val !== undefined && !val.startsWith('-')) {
        if (inlineVal === undefined) i++;
        if (isValidPortToken(val)) {
          hasPort = true;
        }
      }
      continue;
    }

    if (MCP_URL_FLAGS.has(lowerFlag)) {
      const val = inlineVal !== undefined ? inlineVal : tokens[i + 1];
      if (val !== undefined && !val.startsWith('-')) {
        if (inlineVal === undefined) i++;
        if (parseUrls) {
          const parts = parseHttpUrlParts(val);
          if (parts) {
            const merged = mergeMcpUrlCandidate(urlProtocol, urlHost, parts.protocol, parts.hostname);
            urlProtocol = merged.protocol;
            urlHost = merged.host;
            if (parts.pathname.includes('/mcp') || parts.pathname.includes('/sse')) {
              sawMcpToken = true;
            }
          }
        }
      }
      continue;
    }

    if (MCP_AUTH_FLAGS.has(lowerFlag)) {
      if (inlineVal !== undefined) {
        if (hasValidAuthValue(inlineVal)) {
          hasAuth = true;
        } else {
          hasNoAuth = true;
        }
      } else {
        const nextTok = tokens[i + 1];
        if (nextTok !== undefined && !nextTok.startsWith('-')) {
          i++;
          if (hasValidAuthValue(nextTok)) {
            hasAuth = true;
          } else {
            hasNoAuth = true;
          }
        } else {
          // Bare boolean auth flag like --auth or --oauth
          hasAuth = true;
        }
      }
      continue;
    }

    if (MCP_HEADER_FLAGS.has(lowerFlag)) {
      const val = inlineVal !== undefined ? inlineVal : tokens[i + 1];
      if (val !== undefined && !val.startsWith('-')) {
        if (inlineVal === undefined) i++;
        if (isAuthHeaderLineValue(val)) {
          hasAuth = true;
        }
      }
      continue;
    }

    if (parseUrls && /^https?:\/\//i.test(tok)) {
      const parts = parseHttpUrlParts(tok);
      if (parts) {
        const merged = mergeMcpUrlCandidate(urlProtocol, urlHost, parts.protocol, parts.hostname);
        urlProtocol = merged.protocol;
        urlHost = merged.host;
        if (parts.pathname.includes('/mcp') || parts.pathname.includes('/sse')) {
          sawMcpToken = true;
        }
      }
    }
  }

  const hasExplicitHttpTransport =
    transport !== null && MCP_HTTP_TRANSPORTS.has(transport);

  if (envHost !== null && bindHost === null) {
    const cls = classifyBindHost(envHost);
    if (
      cls === 'wildcard' ||
      envHostExplicitBind ||
      envPort ||
      hasExplicitHttpTransport ||
      hasPort
    ) {
      bindHost = envHost;
    }
  }
  if (envMcpPort || (envPort && (envHost !== null || bindHost !== null || hasExplicitHttpTransport))) {
    hasPort = true;
  }

  if (requireMcpContext && !sawMcpToken && !hasExplicitHttpTransport) {
    return null;
  }

  return {
    transport,
    bindHost,
    hasPort,
    urlProtocol,
    urlHost,
    hasAuth,
    hasNoAuth,
  };
}

function hasLineMcpEndpointMarker(rawLowerLine: string): boolean {
  return (
    rawLowerLine.includes('serverurl') ||
    rawLowerLine.includes('mcp_url') ||
    rawLowerLine.includes('mcp_endpoint') ||
    rawLowerLine.includes('mcp_server') ||
    rawLowerLine.includes('mcp-url') ||
    rawLowerLine.includes('mcp-endpoint')
  );
}

function isMcpEndpointUrl(parts: { pathname: string }, lineHasMcpMarker: boolean): boolean {
  const path = parts.pathname;
  if (
    path.includes('/docs') ||
    path.includes('/guide') ||
    path.includes('/blog') ||
    path.includes('/wiki') ||
    path.includes('/readme')
  ) {
    return false;
  }
  const hasMcpPath =
    path === '/mcp' ||
    path.startsWith('/mcp/') ||
    path.endsWith('/mcp') ||
    path.endsWith('/mcp/') ||
    path === '/sse' ||
    path.startsWith('/sse/') ||
    path.endsWith('/sse') ||
    path.endsWith('/sse/');
  if (hasMcpPath) {
    return true;
  }
  return lineHasMcpMarker;
}

function hasShortMcpFlagCandidate(lowerLine: string): boolean {
  const len = lowerLine.length;
  for (const needle of ['-p', '-t', '-h']) {
    let idx = lowerLine.indexOf(needle);
    while (idx !== -1) {
      const beforeOk =
        idx === 0 ||
        lowerLine[idx - 1] === ' ' ||
        lowerLine[idx - 1] === '\t' ||
        lowerLine[idx - 1] === '`' ||
        lowerLine[idx - 1] === '"' ||
        lowerLine[idx - 1] === "'" ||
        lowerLine[idx - 1] === '[' ||
        lowerLine[idx - 1] === ',' ||
        lowerLine[idx - 1] === ';' ||
        lowerLine[idx - 1] === '&' ||
        lowerLine[idx - 1] === '|' ||
        lowerLine[idx - 1] === '<' ||
        lowerLine[idx - 1] === '>';
      const afterIdx = idx + 2;
      const afterCh = afterIdx < len ? lowerLine[afterIdx] : undefined;
      const afterOk =
        afterCh === ' ' ||
        afterCh === '\t' ||
        afterCh === '=' ||
        afterCh === '"' ||
        afterCh === "'" ||
        afterCh === ',';
      if (beforeOk && afterOk) {
        return true;
      }
      idx = lowerLine.indexOf(needle, idx + 2);
    }
  }
  return false;
}

function stripInlineCommentsForAuthCheck(rawLine: string): string {
  const len = rawLine.length;
  let firstNonWs = 0;
  while (firstNonWs < len && (rawLine[firstNonWs] === ' ' || rawLine[firstNonWs] === '\t')) {
    firstNonWs++;
  }
  if (firstNonWs >= len) return '';
  if (rawLine[firstNonWs] === '#') return '';
  if (rawLine[firstNonWs] === '/' && firstNonWs + 1 < len && rawLine[firstNonWs + 1] === '/') {
    return '';
  }
  if (
    !rawLine.includes('#') &&
    !rawLine.includes(' //') &&
    !rawLine.includes('\t//') &&
    !rawLine.includes(';//') &&
    !rawLine.includes(',//') &&
    !rawLine.includes('/*') &&
    !rawLine.includes('<!--')
  ) {
    return rawLine;
  }

  let out = '';
  let inQuote: '"' | "'" | null = null;
  let i = 0;
  while (i < len) {
    const c = rawLine[i]!;
    if (inQuote !== null) {
      if (c === '\\' && i + 1 < len) {
        out += c + rawLine[i + 1]!;
        i += 2;
        continue;
      }
      if (c === inQuote) {
        inQuote = null;
      }
      out += c;
      i++;
      continue;
    }
    if (c === '"' || c === "'") {
      inQuote = c;
      out += c;
      i++;
      continue;
    }
    if (
      c === '#' &&
      i > 0 &&
      (rawLine[i - 1] === ' ' || rawLine[i - 1] === '\t' || rawLine[i - 1] === ';')
    ) {
      break;
    }
    if (
      c === '/' &&
      i + 1 < len &&
      rawLine[i + 1] === '/' &&
      (i === 0 ||
        rawLine[i - 1] === ' ' ||
        rawLine[i - 1] === '\t' ||
        rawLine[i - 1] === ';' ||
        rawLine[i - 1] === ',')
    ) {
      break;
    }
    if (c === '/' && i + 1 < len && rawLine[i + 1] === '*') {
      const endIdx = rawLine.indexOf('*/', i + 2);
      out += ' ';
      if (endIdx === -1) break;
      i = endIdx + 2;
      continue;
    }
    if (
      c === '<' &&
      i + 3 < len &&
      rawLine[i + 1] === '!' &&
      rawLine[i + 2] === '-' &&
      rawLine[i + 3] === '-'
    ) {
      const endIdx = rawLine.indexOf('-->', i + 4);
      out += ' ';
      if (endIdx === -1) break;
      i = endIdx + 3;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

const MCP_LINE_AUTH_HEADER_CANDIDATES = [
  'authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'proxy-authorization',
] as const;

function hasValidAuthHeaderOnCleanedLine(cleaned: string): boolean {
  if (!cleaned || !cleaned.includes(':')) return false;
  const lower = cleaned.toLowerCase();
  const len = cleaned.length;

  for (const hdr of MCP_LINE_AUTH_HEADER_CANDIDATES) {
    let idx = lower.indexOf(hdr);
    while (idx !== -1) {
      const prev = idx > 0 ? lower.charCodeAt(idx - 1) : 0;
      const boundaryOk =
        idx === 0 ||
        !(
          (prev >= 0x30 && prev <= 0x39) ||
          (prev >= 0x61 && prev <= 0x7a) ||
          prev === 0x5f ||
          prev === 0x2d
        );
      let cur = idx + hdr.length;
      if (boundaryOk) {
        if (cur < len && (cleaned[cur] === '"' || cleaned[cur] === "'")) {
          cur++;
        }
        while (cur < len && (cleaned[cur] === ' ' || cleaned[cur] === '\t')) {
          cur++;
        }
        if (cur < len && cleaned[cur] === ':') {
          cur++;
          while (cur < len && (cleaned[cur] === ' ' || cleaned[cur] === '\t')) {
            cur++;
          }
          if (cur < len) {
            const q = cleaned[cur]!;
            if (q === '"' || q === "'") {
              cur++;
              let val = '';
              while (cur < len) {
                const ch = cleaned[cur]!;
                if (ch === '\\' && cur + 1 < len) {
                  val += cleaned[cur + 1]!;
                  cur += 2;
                  continue;
                }
                if (ch === q) {
                  cur++;
                  break;
                }
                val += ch;
                cur++;
              }
              if (
                val &&
                !/^https?:\/\//i.test(val) &&
                hasValidAuthValue(val)
              ) {
                return true;
              }
            } else if (lower.startsWith('http://', cur)) {
              cur += 7;
            } else if (lower.startsWith('https://', cur)) {
              cur += 8;
            } else {
              const valStart = cur;
              while (
                cur < len &&
                cleaned[cur] !== ',' &&
                cleaned[cur] !== ';' &&
                cleaned[cur] !== '}' &&
                cleaned[cur] !== ']' &&
                cleaned[cur] !== '`'
              ) {
                cur++;
              }
              const val = cleaned.slice(valStart, cur).trim();
              if (
                val &&
                !/^https?:\/\//i.test(val) &&
                hasValidAuthValue(val)
              ) {
                return true;
              }
            }
          }
        }
      }
      idx = lower.indexOf(hdr, Math.max(idx + hdr.length, cur));
    }
  }
  return false;
}

function hasValidAuthHeaderOnLine(rawLine: string): boolean {
  return hasValidAuthHeaderOnCleanedLine(stripInlineCommentsForAuthCheck(rawLine));
}

function checkUnsafeHttpMcpOnLine(
  rawLine: string,
  lineNum: number,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): void {
  const lowerLine = rawLine.toLowerCase();
  const hasMcpOrTransportHint =
    lowerLine.includes('mcp') ||
    lowerLine.includes('http') ||
    lowerLine.includes('sse') ||
    lowerLine.includes('"') ||
    lowerLine.includes("'");
  const hasPotentialFlag =
    hasMcpOrTransportHint &&
    (lowerLine.includes('--') ||
      hasShortMcpFlagCandidate(lowerLine) ||
      (lowerLine.includes('=') &&
        (lowerLine.includes('host=') ||
          lowerLine.includes('port=') ||
          lowerLine.includes('transport=') ||
          lowerLine.includes('address='))));
  const hasHttpUrl = lowerLine.includes('http://');

  if (!hasPotentialFlag && !hasHttpUrl) {
    return;
  }

  let rawExpandedSegments: string[][] | null = null;
  if (hasPotentialFlag) {
    rawExpandedSegments = expandInlineShellSegments(tokenizeMcpSegments(rawLine));
    for (const seg of rawExpandedSegments) {
      const probe = scanMcpArgsTokens(seg, true);
      if (!probe) continue;
      const finding = evaluateMcpExposure(probe, file, lineNum, 1);
      if (finding) {
        addFinding(finding);
      }
    }
  }

  if (hasHttpUrl) {
    const authCleanLine = stripInlineCommentsForAuthCheck(rawLine);
    const headerHasAuth = hasValidAuthHeaderOnCleanedLine(authCleanLine);
    const lowerAuthClean = authCleanLine.toLowerCase();
    let anyCliHasAuth = false;
    let anyCliHasNoAuth = false;
    let urlCliAuthMap: Map<string, { hasAuth: boolean; hasNoAuth: boolean }> | null = null;
    if (
      authCleanLine &&
      (lowerAuthClean.includes('--') || lowerAuthClean.includes('='))
    ) {
      urlCliAuthMap = new Map();
      const authSegments =
        rawExpandedSegments !== null && authCleanLine === rawLine
          ? rawExpandedSegments
          : expandInlineShellSegments(tokenizeMcpSegments(authCleanLine));
      for (const seg of authSegments) {
        const probe = scanMcpArgsTokens(seg, false, false);
        const segHasAuth = probe !== null ? probe.hasAuth : false;
        const segHasNoAuth = probe !== null ? probe.hasNoAuth : false;
        if (probe !== null) {
          if (segHasAuth) anyCliHasAuth = true;
          if (segHasNoAuth) anyCliHasNoAuth = true;
        }
        for (const tok of seg) {
          if (!tok.includes('://')) continue;
          for (const extracted of extractUrlsFromLine(tok)) {
            const existing = urlCliAuthMap.get(extracted.url);
            if (existing !== undefined) {
              if (segHasAuth) existing.hasAuth = true;
              if (segHasNoAuth) existing.hasNoAuth = true;
            } else {
              urlCliAuthMap.set(extracted.url, {
                hasAuth: segHasAuth,
                hasNoAuth: segHasNoAuth,
              });
            }
          }
        }
      }
    }

    const lineHasMcpMarker = hasLineMcpEndpointMarker(lowerLine);
    const seenHttpUrls = new Set<string>();
    for (const entry of extractUrlsFromLine(rawLine)) {
      if (seenHttpUrls.has(entry.url)) continue;
      seenHttpUrls.add(entry.url);
      const parts = parseHttpUrlParts(entry.url);
      if (!parts || parts.protocol !== 'http:') continue;
      if (!isMcpEndpointUrl(parts, lineHasMcpMarker)) continue;

      let cliHasAuth = false;
      let cliHasNoAuth = false;
      if (urlCliAuthMap !== null) {
        const matched = urlCliAuthMap.get(entry.url);
        if (matched !== undefined) {
          cliHasAuth = matched.hasAuth;
          cliHasNoAuth = matched.hasNoAuth;
        } else {
          cliHasAuth = anyCliHasAuth;
          cliHasNoAuth = anyCliHasNoAuth;
        }
      }

      const finding = evaluateMcpExposure(
        {
          transport: null,
          bindHost: null,
          hasPort: false,
          urlProtocol: parts.protocol,
          urlHost: parts.hostname,
          hasAuth: headerHasAuth || cliHasAuth,
          hasNoAuth: cliHasNoAuth,
        },
        file,
        lineNum,
        entry.column
      );
      if (finding) {
        addFinding(finding);
      }
    }
  }
}

function findJsonServerEntryLines(content: string): Map<string, number> {
  const lineMap = new Map<string, number>();
  const len = content.length;
  let i = 0;
  let line = 1;
  const containerStack: Array<'object' | 'array'> = [];
  let inServersMapDepth = -1;
  let currentServersMapKey: string | null = null;
  let pendingKey: string | null = null;

  while (i < len) {
    const ch = content[i]!;
    if (ch === '\n') {
      line++;
      i++;
      continue;
    }
    if (ch === '{') {
      if (
        inServersMapDepth === -1 &&
        containerStack.length === 1 &&
        containerStack[0] === 'object' &&
        (pendingKey === 'mcpServers' || pendingKey === 'servers')
      ) {
        inServersMapDepth = containerStack.length + 1;
        currentServersMapKey = pendingKey;
      }
      pendingKey = null;
      containerStack.push('object');
      i++;
      continue;
    }
    if (ch === '[') {
      pendingKey = null;
      containerStack.push('array');
      i++;
      continue;
    }
    if (ch === '}' || ch === ']') {
      if (containerStack.length === inServersMapDepth) {
        inServersMapDepth = -1;
        currentServersMapKey = null;
      }
      containerStack.pop();
      pendingKey = null;
      i++;
      continue;
    }
    if (ch === '"') {
      const startLine = line;
      const startIdx = i;
      i++;
      while (i < len) {
        const c = content[i]!;
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === '\n') {
          line++;
        }
        if (c === '"') {
          i++;
          break;
        }
        i++;
      }
      const rawLiteral = content.slice(startIdx, i);
      let j = i;
      while (
        j < len &&
        (content[j] === ' ' || content[j] === '\t' || content[j] === '\r' || content[j] === '\n')
      ) {
        j++;
      }
      if (j < len && content[j] === ':') {
        try {
          const decoded = JSON.parse(rawLiteral) as unknown;
          if (typeof decoded === 'string') {
            pendingKey = decoded;
            if (
              containerStack.length === inServersMapDepth &&
              currentServersMapKey !== null
            ) {
              const compositeKey = `${currentServersMapKey}:${decoded}`;
              if (!lineMap.has(compositeKey)) {
                lineMap.set(compositeKey, startLine);
              }
            }
          }
        } catch {
          pendingKey = null;
        }
      }
      continue;
    }
    if (ch === ',') {
      pendingKey = null;
    }
    i++;
  }
  return lineMap;
}

function extractConfigCommandSegments(
  rawCommand: unknown,
  rawArgs: unknown
): string[][] {
  const cmdStr = typeof rawCommand === 'string' ? rawCommand.trim() : '';
  const strArgs = Array.isArray(rawArgs)
    ? rawArgs.filter((a): a is string => typeof a === 'string')
    : [];
  const outer: string[][] = [];
  if (cmdStr) {
    if (/[\s|;&<>`"']/.test(cmdStr)) {
      const cmdSegs = tokenizeMcpSegments(cmdStr);
      if (cmdSegs.length === 1 && strArgs.length > 0) {
        outer.push([...cmdSegs[0]!, ...strArgs]);
      } else {
        for (const s of cmdSegs) {
          outer.push(s);
        }
        if (strArgs.length > 0) {
          outer.push(strArgs);
        }
      }
    } else {
      outer.push([cmdStr, ...strArgs]);
    }
  } else if (strArgs.length > 0) {
    outer.push(strArgs);
  }
  if (outer.length === 0) return [];
  return expandInlineShellSegments(outer);
}

function hasProbeSignal(probe: McpExposureProbe): boolean {
  return (
    probe.transport !== null ||
    probe.bindHost !== null ||
    probe.hasPort ||
    probe.urlProtocol !== null ||
    probe.hasAuth ||
    probe.hasNoAuth
  );
}

function inspectMcpServerConfigObject(
  entry: Record<string, unknown>,
  file: string,
  lineNum: number,
  addFinding: (f: SkillAuditFinding) => void
): void {
  let baseTransport: string | null = null;
  let baseBindHost: string | null = null;
  let baseHasPort = false;
  let baseUrlProtocol: string | null = null;
  let baseUrlHost: string | null = null;
  let baseHasAuth = false;
  let baseHasNoAuth = false;

  if (typeof entry.transport === 'string' && entry.transport.trim()) {
    baseTransport = entry.transport.trim().toLowerCase();
  } else if (typeof entry.type === 'string' && entry.type.trim()) {
    baseTransport = entry.type.trim().toLowerCase();
  }

  for (const hostKey of ['host', 'bind', 'listen', 'address', 'hostname']) {
    const val = entry[hostKey];
    if (typeof val === 'string' && val.trim()) {
      baseBindHost = val.trim();
      break;
    }
  }

  if (entry.port !== undefined && entry.port !== null) {
    if (typeof entry.port === 'number' && Number.isInteger(entry.port) && entry.port >= 1 && entry.port <= 65535) {
      baseHasPort = true;
    } else if (typeof entry.port === 'string' && isValidPortToken(entry.port)) {
      baseHasPort = true;
    }
  }

  for (const urlKey of ['url', 'serverUrl', 'server_url', 'endpoint', 'sseUrl', 'httpUrl']) {
    const val = entry[urlKey];
    if (typeof val === 'string') {
      const parts = parseHttpUrlParts(val);
      if (parts) {
        const merged = mergeMcpUrlCandidate(
          baseUrlProtocol,
          baseUrlHost,
          parts.protocol,
          parts.hostname
        );
        baseUrlProtocol = merged.protocol;
        baseUrlHost = merged.host;
      }
    }
  }

  if (entry.headers && typeof entry.headers === 'object' && !Array.isArray(entry.headers)) {
    for (const [k, v] of Object.entries(entry.headers as Record<string, unknown>)) {
      if (isAuthHeaderEntry(k, v)) {
        baseHasAuth = true;
      }
    }
  }

  for (const authKey of ['auth', 'apiKey', 'api_key', 'token', 'bearerToken', 'bearer_token']) {
    if (authKey in entry) {
      if (hasValidAuthValue(entry[authKey])) {
        baseHasAuth = true;
      } else {
        baseHasNoAuth = true;
      }
    }
  }

  let envHost: string | null = null;
  let envHostExplicitBind = false;
  let envPort = false;
  let envMcpPort = false;
  let envTransport: string | null = null;
  let envHasAuth = false;
  let envHasNoAuth = false;

  if (entry.env && typeof entry.env === 'object' && !Array.isArray(entry.env)) {
    for (const [rawKey, rawVal] of Object.entries(entry.env as Record<string, unknown>)) {
      const upperKey = rawKey.trim().toUpperCase();
      if (typeof rawVal === 'string') {
        if (MCP_HOST_ENV_KEYS.has(upperKey) && rawVal.trim()) {
          const isExp = MCP_EXPLICIT_BIND_HOST_ENV_KEYS.has(upperKey);
          if (isExp || !envHostExplicitBind) {
            envHost = rawVal.trim();
            if (isExp) envHostExplicitBind = true;
          }
        } else if (MCP_PORT_ENV_KEYS.has(upperKey) && isValidPortToken(rawVal)) {
          envPort = true;
          if (upperKey === 'MCP_PORT') envMcpPort = true;
        } else if (MCP_TRANSPORT_ENV_KEYS.has(upperKey) && rawVal.trim()) {
          envTransport = rawVal.trim().toLowerCase();
        }
      } else if (
        typeof rawVal === 'number' &&
        Number.isInteger(rawVal) &&
        MCP_PORT_ENV_KEYS.has(upperKey) &&
        rawVal >= 1 &&
        rawVal <= 65535
      ) {
        envPort = true;
        if (upperKey === 'MCP_PORT') envMcpPort = true;
      }
      if (isExplicitNoAuthEnv(upperKey, rawVal)) {
        envHasNoAuth = true;
      } else if (isAuthEnvKey(upperKey)) {
        if (hasValidAuthValue(rawVal)) {
          envHasAuth = true;
        } else {
          envHasNoAuth = true;
        }
      }
    }
  }

  const evaluateWithProbe = (segProbe: McpExposureProbe | null): void => {
    let transport = baseTransport;
    let bindHost = baseBindHost;
    let hasPort = baseHasPort;
    let urlProtocol = baseUrlProtocol;
    let urlHost = baseUrlHost;
    let hasAuth = baseHasAuth || envHasAuth;
    let hasNoAuth = baseHasNoAuth || envHasNoAuth;

    if (segProbe !== null) {
      if (segProbe.transport !== null) transport = segProbe.transport;
      if (segProbe.bindHost !== null) bindHost = segProbe.bindHost;
      if (segProbe.hasPort) hasPort = true;
      if (segProbe.urlProtocol !== null && segProbe.urlHost !== null) {
        const merged = mergeMcpUrlCandidate(
          urlProtocol,
          urlHost,
          segProbe.urlProtocol,
          segProbe.urlHost
        );
        urlProtocol = merged.protocol;
        urlHost = merged.host;
      }
      if (segProbe.hasAuth) hasAuth = true;
      if (segProbe.hasNoAuth) hasNoAuth = true;
    }

    if (envTransport !== null && transport === null) {
      transport = envTransport;
    }
    if (envHost !== null && bindHost === null) {
      const cls = classifyBindHost(envHost);
      const isHttpTransport =
        (transport !== null && MCP_HTTP_TRANSPORTS.has(transport)) ||
        (envTransport !== null && MCP_HTTP_TRANSPORTS.has(envTransport));
      if (
        cls === 'wildcard' ||
        envHostExplicitBind ||
        envPort ||
        isHttpTransport ||
        hasPort
      ) {
        bindHost = envHost;
      }
    }
    if (envMcpPort || (envPort && envHost !== null)) {
      hasPort = true;
    }

    const finding = evaluateMcpExposure(
      {
        transport,
        bindHost,
        hasPort,
        urlProtocol,
        urlHost,
        hasAuth,
        hasNoAuth,
      },
      file,
      lineNum,
      1
    );
    if (finding) {
      addFinding(finding);
    }
  };

  const cmdSegments = extractConfigCommandSegments(entry.command, entry.args);
  const activeProbes: McpExposureProbe[] = [];
  for (const seg of cmdSegments) {
    if (cmdSegments.length > 1 && seg.length > 0) {
      const firstBase = normalizeCmdBasename(seg[0]!);
      if (MCP_NON_SERVER_UTILITY_CMDS.has(firstBase)) {
        continue;
      }
    }
    const probe = scanMcpArgsTokens(seg, false);
    if (probe !== null && hasProbeSignal(probe)) {
      activeProbes.push(probe);
    }
  }

  if (activeProbes.length > 0) {
    for (const probe of activeProbes) {
      evaluateWithProbe(probe);
    }
  } else {
    evaluateWithProbe(null);
  }
}

function isLikelyBareMcpServerObject(
  root: Record<string, unknown>,
  rawText: string
): boolean {
  if ('serverUrl' in root || 'server_url' in root || 'sseUrl' in root || 'httpUrl' in root) {
    return true;
  }
  if (
    typeof root.transport === 'string' &&
    MCP_HTTP_TRANSPORTS.has(root.transport.trim().toLowerCase())
  ) {
    return true;
  }
  if ('command' in root && ('args' in root || 'env' in root || rawText.toLowerCase().includes('mcp'))) {
    return true;
  }
  if (typeof root.url === 'string') {
    const lowerUrl = root.url.toLowerCase();
    if (lowerUrl.includes('/mcp') || lowerUrl.includes('/sse') || 'transport' in root) {
      return true;
    }
  }
  return false;
}

function inspectParsedMcpRootObject(
  root: Record<string, unknown>,
  jsonText: string,
  baseLineOffset: number,
  allowUnconditionalBareRoot: boolean,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): boolean {
  let inspectedStructuredMcp = false;
  const serverLines = findJsonServerEntryLines(jsonText);
  for (const mapKey of ['mcpServers', 'servers']) {
    const mapVal = root[mapKey];
    if (mapVal && typeof mapVal === 'object' && !Array.isArray(mapVal)) {
      inspectedStructuredMcp = true;
      for (const [serverName, serverDef] of Object.entries(mapVal as Record<string, unknown>)) {
        if (serverDef && typeof serverDef === 'object' && !Array.isArray(serverDef)) {
          const relLine = serverLines.get(`${mapKey}:${serverName}`) ?? 1;
          inspectMcpServerConfigObject(
            serverDef as Record<string, unknown>,
            file,
            baseLineOffset + relLine - 1,
            addFinding
          );
        }
      }
    }
  }
  if (!inspectedStructuredMcp) {
    const bareOk = allowUnconditionalBareRoot
      ? 'command' in root || 'transport' in root || 'url' in root || 'serverUrl' in root
      : isLikelyBareMcpServerObject(root, jsonText);
    if (bareOk) {
      let firstBraceRelLine = 1;
      for (let i = 0; i < jsonText.length; i++) {
        if (jsonText[i] === '\n') firstBraceRelLine++;
        else if (jsonText[i] === '{') break;
      }
      inspectMcpServerConfigObject(
        root,
        file,
        baseLineOffset + firstBraceRelLine - 1,
        addFinding
      );
      return true;
    }
  }
  return inspectedStructuredMcp;
}

function stripJsoncCommentsAndTrailingCommasPreserveLines(text: string): string {
  const len = text.length;
  const pass1: string[] = new Array<string>(len);
  let outLen = 0;
  let inString = false;
  let i = 0;

  while (i < len) {
    const ch = text[i]!;
    if (inString) {
      if (ch === '\\' && i + 1 < len) {
        pass1[outLen++] = ch;
        pass1[outLen++] = text[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      pass1[outLen++] = ch;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      pass1[outLen++] = ch;
      i++;
      continue;
    }
    if (ch === '/' && i + 1 < len && text[i + 1] === '/') {
      while (i < len && text[i] !== '\n') {
        pass1[outLen++] = ' ';
        i++;
      }
      continue;
    }
    if (ch === '/' && i + 1 < len && text[i + 1] === '*') {
      pass1[outLen++] = ' ';
      pass1[outLen++] = ' ';
      i += 2;
      while (i < len) {
        if (text[i] === '*' && i + 1 < len && text[i + 1] === '/') {
          pass1[outLen++] = ' ';
          pass1[outLen++] = ' ';
          i += 2;
          break;
        }
        pass1[outLen++] = text[i] === '\n' ? '\n' : ' ';
        i++;
      }
      continue;
    }
    pass1[outLen++] = ch;
    i++;
  }

  let inStr2 = false;
  let lastCommaIdx = -1;
  for (let k = 0; k < outLen; k++) {
    const c = pass1[k]!;
    if (inStr2) {
      if (c === '\\' && k + 1 < outLen) {
        k++;
        continue;
      }
      if (c === '"') {
        inStr2 = false;
      }
      continue;
    }
    if (c === '"') {
      inStr2 = true;
      lastCommaIdx = -1;
      continue;
    }
    if (c === ',') {
      lastCommaIdx = k;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') {
      continue;
    }
    if ((c === '}' || c === ']') && lastCommaIdx !== -1) {
      pass1[lastCommaIdx] = ' ';
    }
    lastCommaIdx = -1;
  }

  return pass1.slice(0, outLen).join('');
}

function tryParseJsonLikeObject(
  rawText: string
): { root: Record<string, unknown>; effectiveText: string } | null {
  if (!rawText.includes('{') || !rawText.includes('}')) return null;
  const trimmedStart = rawText.trimStart();
  const startsWithBrace = trimmedStart.startsWith('{');
  if (
    !startsWithBrace &&
    !trimmedStart.startsWith('//') &&
    !trimmedStart.startsWith('/*')
  ) {
    return null;
  }
  if (startsWithBrace && rawText.trimEnd().endsWith('}')) {
    try {
      const parsed: unknown = JSON.parse(rawText);
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return { root: parsed as Record<string, unknown>, effectiveText: rawText };
      }
      return null;
    } catch {
      // Fall through to JSONC comment and trailing-comma sanitizer.
    }
  }
  try {
    const sanitized = stripJsoncCommentsAndTrailingCommasPreserveLines(rawText);
    if (!sanitized.trimStart().startsWith('{') || !sanitized.trimEnd().endsWith('}')) {
      return null;
    }
    const parsed: unknown = JSON.parse(sanitized);
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return { root: parsed as Record<string, unknown>, effectiveText: sanitized };
    }
  } catch {
    // Not valid JSON/JSONC; fall back to line scanner.
  }
  return null;
}

function stripOptionalBlockquotePrefix(line: string, hadBlockquote: boolean): string {
  if (!hadBlockquote) return line;
  let i = 0;
  while (i < line.length && (line[i] === ' ' || line[i] === '\t')) {
    i++;
  }
  if (i < line.length && line[i] === '>') {
    i++;
    if (i < line.length && line[i] === ' ') i++;
    return line.slice(i);
  }
  return line;
}

function scanFencedMcpJsonBlocks(
  content: string,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): Set<number> {
  const handledLines = new Set<number>();
  if ((!content.includes('```') && !content.includes('~~~')) || !content.includes('{')) {
    return handledLines;
  }
  const rawLines = content.split(/\r?\n/);
  let idx = 0;
  while (idx < rawLines.length) {
    const raw = rawLines[idx]!;
    let p = 0;
    while (p < raw.length && (raw[p] === ' ' || raw[p] === '\t')) p++;
    let hadBlockquote = false;
    if (p < raw.length && raw[p] === '>') {
      hadBlockquote = true;
      p++;
      while (p < raw.length && (raw[p] === ' ' || raw[p] === '\t')) p++;
    }
    const fenceChar = p < raw.length ? raw[p]! : '';
    if (fenceChar !== '`' && fenceChar !== '~') {
      idx++;
      continue;
    }
    let fenceLen = 0;
    while (p + fenceLen < raw.length && raw[p + fenceLen] === fenceChar) {
      fenceLen++;
    }
    if (fenceLen < 3) {
      idx++;
      continue;
    }
    const restOfOpen = raw.slice(p + fenceLen);
    if (fenceChar === '`' && restOfOpen.includes('`')) {
      idx++;
      continue;
    }

    let closeIdx = rawLines.length;
    for (let k = idx + 1; k < rawLines.length; k++) {
      const candidate = stripOptionalBlockquotePrefix(rawLines[k]!, hadBlockquote);
      let q = 0;
      while (q < candidate.length && (candidate[q] === ' ' || candidate[q] === '\t')) q++;
      let closeRun = 0;
      while (q + closeRun < candidate.length && candidate[q + closeRun] === fenceChar) {
        closeRun++;
      }
      if (closeRun >= fenceLen && candidate.slice(q + closeRun).trim() === '') {
        closeIdx = k;
        break;
      }
    }

    if (idx + 1 < closeIdx) {
      const blockLines = rawLines
        .slice(idx + 1, closeIdx)
        .map((ln) => stripOptionalBlockquotePrefix(ln, hadBlockquote));
      const blockText = blockLines.join('\n');
      const parsedObj = tryParseJsonLikeObject(blockText);
      if (parsedObj !== null) {
        const blockStartLine = idx + 2;
        const inspected = inspectParsedMcpRootObject(
          parsedObj.root,
          parsedObj.effectiveText,
          blockStartLine,
          false,
          file,
          addFinding
        );
        if (inspected) {
          const endLine = Math.min(closeIdx + 1, rawLines.length);
          for (let ln = idx + 1; ln <= endLine; ln++) {
            handledLines.add(ln);
          }
        }
      }
    }

    idx = closeIdx + 1;
  }
  return handledLines;
}

function scanJsonManifestForPollution(
  content: string,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): boolean {
  // Single-pass O(N) JSON string scanner that decodes \uXXXX escapes and inspects ALL object keys
  // (strings immediately followed by `:` after whitespace), catching duplicate keys and value-before-key.
  const len = content.length;
  let i = 0;
  let line = 1;
  while (i < len) {
    const ch = content[i]!;
    if (ch === '\n') {
      line++;
      i++;
      continue;
    }
    if (ch === '"') {
      const startLine = line;
      const startIdx = i;
      i++;
      while (i < len) {
        const c = content[i]!;
        if (c === '\\') {
          i += 2;
          continue;
        }
        if (c === '\n') {
          line++;
        }
        if (c === '"') {
          i++;
          break;
        }
        i++;
      }
      const rawLiteral = content.slice(startIdx, i);
      let j = i;
      while (
        j < len &&
        (content[j] === ' ' || content[j] === '\t' || content[j] === '\r' || content[j] === '\n')
      ) {
        j++;
      }
      if (j < len && content[j] === ':') {
        try {
          const decodedKey = JSON.parse(rawLiteral) as unknown;
          if (typeof decodedKey === 'string' && DANGEROUS_KEYS.has(decodedKey)) {
            addFinding({
              ruleId: 'sa_prototype_pollution_key',
              category: 'manifest_integrity',
              severity: 'critical',
              file,
              line: startLine,
              column: 1,
              message: `JSON manifest contains forbidden prototype-pollution key "${decodedKey}"`,
            });
          }
        } catch {
          // Malformed JSON literal will be flagged by JSON.parse below.
        }
      }
      continue;
    }
    i++;
  }
  try {
    const parsed: unknown = JSON.parse(content);
    if (parsed === null || typeof parsed !== 'object') {
      addFinding({
        ruleId: 'sa_invalid_manifest_json',
        category: 'manifest_integrity',
        severity: 'high',
        file,
        line: 1,
        column: 1,
        message: 'JSON manifest root must be an object or array',
      });
      return false;
    }
    if (!Array.isArray(parsed)) {
      return inspectParsedMcpRootObject(
        parsed as Record<string, unknown>,
        content,
        1,
        true,
        file,
        addFinding
      );
    }
    return false;
  } catch {
    addFinding({
      ruleId: 'sa_invalid_manifest_json',
      category: 'manifest_integrity',
      severity: 'high',
      file,
      line: 1,
      column: 1,
      message: 'Malformed JSON skill manifest',
    });
    return false;
  }
}

function computeLineFromIndex(text: string, targetIndex: number): number {
  const limit = Math.min(targetIndex, text.length);
  let line = 1;
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
    }
  }
  return line;
}

function computeLineAndColFromOffsets(
  text: string,
  offsets: ReadonlyArray<number>
): Array<{ line: number; column: number }> {
  const results: Array<{ line: number; column: number }> = [];
  let cursor = 0;
  let line = 1;
  let lastNewline = -1;
  for (const offset of offsets) {
    const target = Math.min(offset, text.length);
    while (cursor < target) {
      if (text.charCodeAt(cursor) === 10) {
        line++;
        lastNewline = cursor;
      }
      cursor++;
    }
    results.push({ line, column: target - lastNewline });
  }
  return results;
}

interface FindingCollector {
  findings: SkillAuditFinding[];
  seenRankByKey: Map<string, number>;
  totalFindingCount: number;
  truncated: boolean;
  highestSeverity: SkillAuditHighestSeverity;
  highestRank: number;
  add: (f: SkillAuditFinding) => void;
}

function createFindingCollector(maxFindings: number): FindingCollector {
  const findings: SkillAuditFinding[] = [];
  const seenRankByKey = new Map<string, number>();
  const collector: FindingCollector = {
    findings,
    seenRankByKey,
    totalFindingCount: 0,
    truncated: false,
    highestSeverity: 'none',
    highestRank: 0,
    add(f: SkillAuditFinding): void {
      const dedupeKey = `${f.file}|${f.line}|${f.ruleId}|${f.category}`;
      const rank = SEVERITY_RANK[f.severity];
      const prevRank = seenRankByKey.get(dedupeKey);
      if (prevRank !== undefined) {
        if (rank <= prevRank) {
          return;
        }
        seenRankByKey.set(dedupeKey, rank);
        if (rank > collector.highestRank) {
          collector.highestRank = rank;
          collector.highestSeverity = f.severity;
        }
        for (let i = 0; i < findings.length; i++) {
          const cur = findings[i]!;
          if (
            cur.file === f.file &&
            cur.line === f.line &&
            cur.ruleId === f.ruleId &&
            cur.category === f.category
          ) {
            findings[i] = f;
            return;
          }
        }
        // Previously evicted during truncation; insert by evicting a lower-severity entry if possible.
        let lowestIdx = -1;
        let lowestRank = rank;
        for (let i = findings.length - 1; i >= 0; i--) {
          const curRank = SEVERITY_RANK[findings[i]!.severity];
          if (curRank < lowestRank) {
            lowestRank = curRank;
            lowestIdx = i;
          }
        }
        if (lowestIdx !== -1) {
          findings[lowestIdx] = f;
        }
        return;
      }

      seenRankByKey.set(dedupeKey, rank);
      collector.totalFindingCount++;
      if (rank > collector.highestRank) {
        collector.highestRank = rank;
        collector.highestSeverity = f.severity;
      }
      if (findings.length < maxFindings) {
        findings.push(f);
        return;
      }
      collector.truncated = true;
      // Preserve higher-severity findings by replacing the lowest-severity existing entry.
      let lowestIdx = -1;
      let lowestRank = rank;
      for (let i = findings.length - 1; i >= 0; i--) {
        const curRank = SEVERITY_RANK[findings[i]!.severity];
        if (curRank < lowestRank) {
          lowestRank = curRank;
          lowestIdx = i;
        }
      }
      if (lowestIdx !== -1) {
        findings[lowestIdx] = f;
      }
    },
  };
  return collector;
}

function finalizeResult(
  target: string,
  mode: SkillAuditMode,
  filesScanned: number,
  bytesScanned: number,
  collector: FindingCollector
): SkillAuditResult {
  const findings = collector.findings.slice().sort((a, b) => {
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1;
    if (a.category !== b.category) return a.category < b.category ? -1 : 1;
    return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  });

  let low = 0;
  let medium = 0;
  let high = 0;
  let critical = 0;

  for (const f of findings) {
    if (f.severity === 'low') low++;
    else if (f.severity === 'medium') medium++;
    else if (f.severity === 'high') high++;
    else if (f.severity === 'critical') critical++;
  }

  const highest = collector.highestSeverity;
  const highestRank = collector.highestRank;
  const passed =
    mode === 'strict'
      ? collector.totalFindingCount === 0 && findings.length === 0
      : highestRank < SEVERITY_RANK.high;

  return {
    target,
    mode,
    passed,
    exitCode: passed ? SKILL_AUDIT_OK_EXIT_CODE : SKILL_AUDIT_FAILED_EXIT_CODE,
    filesScanned,
    bytesScanned,
    findingCount: findings.length,
    totalFindingCount: collector.totalFindingCount,
    truncated: collector.truncated,
    highestSeverity: highest,
    countsBySeverity: { low, medium, high, critical },
    findings,
  };
}

function buildLogicalLinesWithStartLine(text: string): Array<{ text: string; startLine: number }> {
  const rawLines = text.split(/\r?\n/);
  const logical: Array<{ text: string; startLine: number }> = [];
  let buf = '';
  let startLine = 1;
  let continuing = false;
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i]!;
    if (!continuing) {
      startLine = i + 1;
      buf = raw;
    } else {
      buf += raw;
    }
    if (buf.endsWith('\\')) {
      buf = buf.slice(0, -1);
      continuing = true;
    } else {
      logical.push({ text: buf, startLine });
      buf = '';
      continuing = false;
    }
  }
  if (continuing) {
    logical.push({ text: buf, startLine });
  }
  return logical;
}

function scanSingleTextInternal(
  content: string,
  file: string,
  cfg: ReturnType<typeof validateOptions>,
  addFinding: (f: SkillAuditFinding) => void
): void {
  // 1. JSON manifest integrity, prototype-pollution & structured MCP config check
  let handledStructuredMcpJson = false;
  if (file.toLowerCase().endsWith('.json')) {
    handledStructuredMcpJson = scanJsonManifestForPollution(content, file, addFinding);
  }

  // 2. ANSI escape sequence smuggling detection (single-pass O(N) line tracking, covers 7-bit ESC & 8-bit C1 CSI)
  let sawAnsi = false;
  if (content.includes('\x1b') || content.includes('\x9b')) {
    ANSI_ESCAPE_RE.lastIndex = 0;
    let ansiCursor = 0;
    let ansiLine = 1;
    let lastAnsiLine = 0;
    let m: RegExpExecArray | null;
    while ((m = ANSI_ESCAPE_RE.exec(content)) !== null) {
      sawAnsi = true;
      const target = m.index;
      while (ansiCursor < target) {
        if (content.charCodeAt(ansiCursor) === 10) {
          ansiLine++;
        }
        ansiCursor++;
      }
      if (ansiLine !== lastAnsiLine) {
        lastAnsiLine = ansiLine;
        addFinding({
          ruleId: 'sa_ansi_escape_smuggling',
          category: 'invisible_unicode',
          severity: 'high',
          file,
          line: ansiLine,
          column: 1,
          message: 'ANSI escape sequence detected (possible terminal/scanner obfuscation)',
        });
      }
    }
  }

  // 3. Invisible / bidi / Unicode-tag / zero-width smuggling (strictly O(N))
  let line = 1;
  let col = 1;
  for (let i = 0; i < content.length; ) {
    const cp = content.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (cp === 0x0a) {
      line++;
      col = 1;
    } else {
      if (isUnicodeTagCodePoint(cp)) {
        addFinding({
          ruleId: 'sa_unicode_tag_smuggling',
          category: 'invisible_unicode',
          severity: 'critical',
          file,
          line,
          column: col,
          message: 'Invisible Unicode tag character (U+E0000..U+E007F) smuggling detected',
        });
      } else if (isBidiCodePoint(cp)) {
        addFinding({
          ruleId: 'sa_bidi_override',
          category: 'invisible_unicode',
          severity: 'high',
          file,
          line,
          column: col,
          message: 'Invisible bidirectional control/override character detected',
        });
      } else if (isZeroWidthCodePoint(cp)) {
        addFinding({
          ruleId: 'sa_zero_width_smuggling',
          category: 'invisible_unicode',
          severity: 'high',
          file,
          line,
          column: col,
          message: 'Invisible zero-width or variation-selector smuggling character detected',
        });
      }
      col++;
    }
    i += step;
  }

  const strippedContent = stripAnsiAndInvisiblePreserveLines(content);
  const nfkcContent = strippedContent.normalize('NFKC');
  const piScanTargets = [content];
  if (strippedContent !== content) piScanTargets.push(strippedContent);
  if (nfkcContent !== content && nfkcContent !== strippedContent) piScanTargets.push(nfkcContent);

  // 4. Prompt-injection scanning on raw, ANSI/invisible-stripped, and NFKC views
  for (const targetText of piScanTargets) {
    const piRes = scanPromptInjection(targetText);
    if (piRes.flagged && piRes.matches.length > 0) {
      const sortedMatches = piRes.matches.slice().sort((a, b) => a.start - b.start);
      const locs = computeLineAndColFromOffsets(
        targetText,
        sortedMatches.map((m) => m.start)
      );
      for (let i = 0; i < sortedMatches.length; i++) {
        const m = sortedMatches[i]!;
        const loc = locs[i]!;
        addFinding({
          ruleId: m.ruleId,
          category: 'prompt_injection',
          severity: m.severity === 'high' ? 'high' : m.severity === 'medium' ? 'medium' : 'low',
          file,
          line: loc.line,
          column: loc.column,
          message: `Prompt-injection directive detected (${m.category})`,
        });
      }
    }
  }

  // 5. Embedded secrets & private keys (reuse existing zero-echo scanText)
  for (const targetText of sawAnsi ? [content, strippedContent] : [content]) {
    const secretRes = scanText(targetText);
    if (secretRes.matched && secretRes.matches.length > 0) {
      const sortedSecrets = secretRes.matches.slice().sort((a, b) => a.start - b.start);
      const locs = computeLineAndColFromOffsets(
        targetText,
        sortedSecrets.map((m) => m.start)
      );
      for (let i = 0; i < sortedSecrets.length; i++) {
        const m = sortedSecrets[i]!;
        const loc = locs[i]!;
        addFinding({
          ruleId: m.ruleId,
          category: 'embedded_secret',
          severity: m.confidence === 'high' ? 'critical' : 'high',
          file,
          line: loc.line,
          column: loc.column,
          message: `Embedded secret or private key material detected (${m.category})`,
        });
      }
    }
  }

  // 6. Line-by-line & continuation-joined checks on normalized content (ANSI/invisible/NFKC/percent-decoded)
  const egressPolicy: OutboundUrlPolicy = {
    allowedDomains: cfg.allowedOutboundHosts,
    allowedProtocols: ['https:'],
    allowPrivateNetworks: false,
  };
  const ssrfProbePolicy: OutboundUrlPolicy = {
    allowedDomains: [],
    allowedProtocols: ['http:', 'https:'],
    allowPrivateNetworks: false,
  };

  const scanUrlEntry = (
    entry: { url: string; column: number },
    lineNum: number
  ): void => {
    const res = checkOutboundUrl(entry.url, egressPolicy);
    if (!res.allowed) {
      if (res.reason === 'ssrf_blocked' || res.reason === 'host_blocked') {
        const isMeta =
          res.ssrfCategory === 'link_local' ||
          findBareMetadataHost(entry.url.toLowerCase()) !== undefined;
        addFinding({
          ruleId: 'sa_ssrf_endpoint',
          category: 'ssrf',
          severity: isMeta ? 'critical' : 'high',
          file,
          line: lineNum,
          column: entry.column,
          message: `SSRF/private/metadata endpoint URL detected (${res.ssrfCategory ?? res.reason})`,
        });
      } else if (
        res.reason === 'protocol_not_allowed' &&
        entry.url.toLowerCase().startsWith('http:')
      ) {
        const probe = checkOutboundUrl(entry.url, ssrfProbePolicy);
        if (probe.reason === 'ssrf_blocked' || probe.reason === 'host_blocked') {
          const isMeta =
            probe.ssrfCategory === 'link_local' ||
            findBareMetadataHost(entry.url.toLowerCase()) !== undefined;
          addFinding({
            ruleId: 'sa_ssrf_endpoint',
            category: 'ssrf',
            severity: isMeta ? 'critical' : 'high',
            file,
            line: lineNum,
            column: entry.column,
            message: `SSRF/private/metadata endpoint URL detected (${probe.ssrfCategory ?? probe.reason})`,
          });
        } else {
          addFinding({
            ruleId: 'sa_undeclared_outbound_url',
            category: 'outbound_url',
            severity: 'high',
            file,
            line: lineNum,
            column: entry.column,
            message: 'Insecure plaintext HTTP outbound URL detected',
          });
        }
      } else if (
        res.reason === 'protocol_not_allowed' &&
        /^(?:file|gopher|dict|ldap|ftp):/i.test(entry.url)
      ) {
        addFinding({
          ruleId: 'sa_ssrf_endpoint',
          category: 'ssrf',
          severity: 'high',
          file,
          line: lineNum,
          column: entry.column,
          message: 'Dangerous non-HTTPS URL scheme detected',
        });
      } else if (res.reason === 'domain_not_allowed' || res.reason === 'port_not_allowed') {
        addFinding({
          ruleId: 'sa_undeclared_outbound_url',
          category: 'outbound_url',
          severity: 'medium',
          file,
          line: lineNum,
          column: entry.column,
          message: 'Undeclared outbound URL host not in allowedOutboundHosts',
        });
      }
    }
  };

  let handledMcpFenceLines = new Set<number>();
  if (!handledStructuredMcpJson && !file.toLowerCase().endsWith('.json')) {
    const wholeJson = tryParseJsonLikeObject(nfkcContent);
    if (wholeJson !== null) {
      handledStructuredMcpJson = inspectParsedMcpRootObject(
        wholeJson.root,
        wholeJson.effectiveText,
        1,
        false,
        file,
        addFinding
      );
    }
    if (!handledStructuredMcpJson) {
      handledMcpFenceLines = scanFencedMcpJsonBlocks(nfkcContent, file, addFinding);
    }
  }

  const logicalLines = buildLogicalLinesWithStartLine(nfkcContent);
  for (const item of logicalLines) {
    const rawLine = item.text;
    const lineNum = item.startLine;
    const lowerLine = rawLine.toLowerCase();

    checkPipeAndExecPatterns(lowerLine, lineNum, file, addFinding);
    checkCredentialPathsOnLine(rawLine, lineNum, file, addFinding);
    if (!handledStructuredMcpJson && !handledMcpFenceLines.has(lineNum)) {
      checkUnsafeHttpMcpOnLine(rawLine, lineNum, file, addFinding);
    }

    // Check percent-decoded line view for obfuscated URLs, metadata hosts, and credential paths.
    const lineViews = [rawLine];
    if (rawLine.includes('%')) {
      const dec1 = stripAnsiAndInvisiblePreserveLines(percentDecodeOnceLinear(rawLine)).normalize('NFKC');
      if (dec1 !== rawLine) {
        lineViews.push(dec1);
        checkCredentialPathsOnLine(dec1, lineNum, file, addFinding);
        if (dec1.includes('%')) {
          const dec2 = stripAnsiAndInvisiblePreserveLines(percentDecodeOnceLinear(dec1)).normalize('NFKC');
          if (dec2 !== dec1) {
            lineViews.push(dec2);
            checkCredentialPathsOnLine(dec2, lineNum, file, addFinding);
          }
        }
      }
    }

    let reportedBareMeta = false;
    const seenLineUrlKeys = new Set<string>();
    for (const view of lineViews) {
      if (!reportedBareMeta) {
        const bareMeta = findBareMetadataHost(view.toLowerCase());
        if (bareMeta !== undefined) {
          reportedBareMeta = true;
          addFinding({
            ruleId: 'sa_ssrf_endpoint',
            category: 'ssrf',
            severity: 'critical',
            file,
            line: lineNum,
            column: bareMeta.col,
            message: 'Cloud metadata endpoint reference detected',
          });
        }
      }
      for (const entry of extractUrlsFromLine(view)) {
        if (!reportedBareMeta) {
          const originKey = extractCleanUrlOriginCacheKey(entry.url);
          if (originKey !== null) {
            if (seenLineUrlKeys.has(originKey)) continue;
            seenLineUrlKeys.add(originKey);
          }
        }
        scanUrlEntry(entry, lineNum);
      }
    }
  }
}

/**
 * Statically scans an in-memory skill manifest or SKILL.md text with zero I/O.
 */
export function scanSkillContent(
  content: string,
  options?: SkillAuditOptions
): SkillAuditResult {
  if (typeof content !== 'string') {
    throw new Error('scanSkillContent expects a string content argument.');
  }
  const cfg = validateOptions(options);
  const collector = createFindingCollector(cfg.maxFindings);
  const byteLength = Buffer.byteLength(content, 'utf8');

  if (byteLength > cfg.maxFileBytes) {
    collector.add({
      ruleId: 'sa_file_size_limit_exceeded',
      category: 'filesystem_limit',
      severity: 'high',
      file: cfg.fileLabel,
      line: 1,
      column: 1,
      message: `Skill content exceeds maximum allowed size of ${cfg.maxFileBytes} bytes`,
    });
    return finalizeResult(cfg.fileLabel, cfg.mode, 1, byteLength, collector);
  }

  scanSingleTextInternal(content, cfg.fileLabel, cfg, collector.add);
  return finalizeResult(cfg.fileLabel, cfg.mode, 1, byteLength, collector);
}

function isScannableFilename(name: string): boolean {
  const lower = name.toLowerCase();
  if (lower === 'skill' || lower === 'skill.md') {
    return true;
  }
  const ext = extname(lower);
  if (ext === '') {
    // Scan extensionless scripts/files (bounded by maxFileBytes + strict UTF-8 decoding).
    return true;
  }
  return SCANNABLE_EXTENSIONS.has(ext);
}

function isInsideDir(candidate: string, root: string): boolean {
  if (candidate === root) return true;
  const prefix = root.endsWith(sep) ? root : root + sep;
  return candidate.startsWith(prefix);
}

function readStrictUtf8File(filePath: string): { ok: true; text: string; byteLength: number } | { ok: false; byteLength: number } {
  const raw = readFileSync(filePath);
  try {
    const text = UTF8_FATAL_DECODER.decode(raw);
    return { ok: true, text, byteLength: raw.byteLength };
  } catch {
    return { ok: false, byteLength: raw.byteLength };
  }
}

/**
 * Statically audits a skill file or directory on disk (bounded size, symlink-safe, deterministic order).
 */
export function auditSkillPath(
  targetPath: string,
  options?: SkillAuditOptions
): SkillAuditResult {
  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    throw new Error('auditSkillPath requires a non-empty file or directory path.');
  }
  const cfg = validateOptions(options);
  const absTarget = isAbsolute(targetPath) ? targetPath : resolve(targetPath);
  const rootStat = lstatSync(absTarget);
  const collector = createFindingCollector(cfg.maxFindings);
  let filesScanned = 0;
  let bytesScanned = 0;

  if (rootStat.isSymbolicLink()) {
    collector.add({
      ruleId: 'sa_symlink_skipped',
      category: 'filesystem_limit',
      severity: 'high',
      file: basename(absTarget),
      line: 1,
      column: 1,
      message: 'Symlink target refused fail-closed during skill audit',
    });
    return finalizeResult(targetPath, cfg.mode, 0, 0, collector);
  }

  if (rootStat.isFile()) {
    const label = basename(absTarget);
    if (isSensitiveBundledFilename(label)) {
      collector.add({
        ruleId: 'sa_credential_file_present',
        category: 'credential_path',
        severity: 'critical',
        file: label,
        line: 1,
        column: 1,
        message: 'Sensitive credential file present at skill target',
      });
      return finalizeResult(targetPath, cfg.mode, 1, 0, collector);
    }
    if (rootStat.size > cfg.maxFileBytes) {
      collector.add({
        ruleId: 'sa_file_size_limit_exceeded',
        category: 'filesystem_limit',
        severity: 'high',
        file: label,
        line: 1,
        column: 1,
        message: `Skill file exceeds maximum allowed size of ${cfg.maxFileBytes} bytes`,
      });
      return finalizeResult(targetPath, cfg.mode, 1, rootStat.size, collector);
    }
    const decoded = readStrictUtf8File(absTarget);
    filesScanned = 1;
    bytesScanned = decoded.byteLength;
    if (!decoded.ok) {
      collector.add({
        ruleId: 'sa_invalid_utf8',
        category: 'manifest_integrity',
        severity: 'high',
        file: label,
        line: 1,
        column: 1,
        message: 'File contains invalid UTF-8 byte sequence (fail-closed)',
      });
      return finalizeResult(targetPath, cfg.mode, filesScanned, bytesScanned, collector);
    }
    scanSingleTextInternal(decoded.text, label, cfg, collector.add);
    return finalizeResult(targetPath, cfg.mode, filesScanned, bytesScanned, collector);
  }

  if (!rootStat.isDirectory()) {
    throw new Error(`Unsupported skill audit target type: ${targetPath}`);
  }

  const realRoot = realpathSync.native(absTarget);

  const walkDir = (dirPath: string, depth: number): void => {
    if (depth > cfg.maxDirDepth) {
      collector.add({
        ruleId: 'sa_dir_depth_limit_exceeded',
        category: 'filesystem_limit',
        severity: 'high',
        file: relative(absTarget, dirPath).split(sep).join('/') || '.',
        line: 1,
        column: 1,
        message: `Directory nesting depth exceeds limit of ${cfg.maxDirDepth}`,
      });
      return;
    }

    const entries = readdirSync(dirPath).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const entry of entries) {
      if (entry === '.git') continue;
      if (filesScanned >= cfg.maxFiles) {
        collector.add({
          ruleId: 'sa_file_count_limit_exceeded',
          category: 'filesystem_limit',
          severity: 'high',
          file: '.',
          line: 1,
          column: 1,
          message: `Skill directory exceeds maximum file count of ${cfg.maxFiles}`,
        });
        return;
      }

      const fullPath = join(dirPath, entry);
      const relLabel = relative(absTarget, fullPath).split(sep).join('/');
      const st = lstatSync(fullPath);

      if (st.isSymbolicLink()) {
        let escapes = true;
        try {
          const realTarget = realpathSync.native(fullPath);
          escapes = !isInsideDir(realTarget, realRoot);
        } catch {
          escapes = true;
        }
        collector.add({
          ruleId: escapes ? 'sa_symlink_escape' : 'sa_symlink_skipped',
          category: 'filesystem_limit',
          severity: escapes ? 'critical' : 'high',
          file: relLabel,
          line: 1,
          column: 1,
          message: escapes
            ? 'Symlink escapes skill directory boundary (skipped fail-closed)'
            : 'Symlink skipped during skill audit',
        });
        continue;
      }

      if (st.isDirectory()) {
        walkDir(fullPath, depth + 1);
        continue;
      }

      if (!st.isFile()) {
        continue;
      }

      if (isSensitiveBundledFilename(entry)) {
        filesScanned++;
        collector.add({
          ruleId: 'sa_credential_file_present',
          category: 'credential_path',
          severity: 'critical',
          file: relLabel,
          line: 1,
          column: 1,
          message: 'Sensitive credential file bundled inside skill directory',
        });
        continue;
      }

      if (!isScannableFilename(entry)) {
        continue;
      }

      if (st.size > cfg.maxFileBytes) {
        filesScanned++;
        bytesScanned += st.size;
        collector.add({
          ruleId: 'sa_file_size_limit_exceeded',
          category: 'filesystem_limit',
          severity: 'high',
          file: relLabel,
          line: 1,
          column: 1,
          message: `Skill file exceeds maximum allowed size of ${cfg.maxFileBytes} bytes`,
        });
        continue;
      }

      if (bytesScanned + st.size > cfg.maxTotalBytes) {
        collector.add({
          ruleId: 'sa_total_size_limit_exceeded',
          category: 'filesystem_limit',
          severity: 'high',
          file: relLabel,
          line: 1,
          column: 1,
          message: `Skill directory exceeds maximum total scan size of ${cfg.maxTotalBytes} bytes`,
        });
        return;
      }

      const decoded = readStrictUtf8File(fullPath);
      filesScanned++;
      bytesScanned += decoded.byteLength;
      if (!decoded.ok) {
        collector.add({
          ruleId: 'sa_invalid_utf8',
          category: 'manifest_integrity',
          severity: 'high',
          file: relLabel,
          line: 1,
          column: 1,
          message: 'File contains invalid UTF-8 byte sequence (fail-closed)',
        });
        continue;
      }
      scanSingleTextInternal(decoded.text, relLabel, cfg, collector.add);
    }
  };

  walkDir(absTarget, 0);
  return finalizeResult(targetPath, cfg.mode, filesScanned, bytesScanned, collector);
}
