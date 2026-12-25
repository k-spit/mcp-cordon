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
import { checkOutboundUrl, type OutboundUrlPolicy } from './egress.js';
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
]);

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

function isUrlStopChar(code: number): boolean {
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
    let start = pos;
    while (start > 0 && isSchemeChar(line.charCodeAt(start - 1))) {
      start--;
    }
    if (start < pos && isAsciiAlpha(line.charCodeAt(start))) {
      const prevCode = start > 0 ? line.charCodeAt(start - 1) : 0;
      const validBoundary =
        start === 0 || (!isSchemeChar(prevCode) && prevCode !== 0x5f);
      if (validBoundary) {
        let end = pos + 3;
        while (end < len && !isUrlStopChar(line.charCodeAt(end))) {
          end++;
        }
        const url = stripTrailingUrlPunctuation(line.slice(start, end));
        if (url.length > pos - start + 3) {
          out.push({ url, column: start + 1 });
        }
        pos = line.indexOf('://', end);
        continue;
      }
    }
    pos = line.indexOf('://', pos + 3);
  }
  return out;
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

function tokenizeCommandLine(lowerLine: string): string[] {
  const tokens: string[] = [];
  const len = lowerLine.length;
  let i = 0;
  while (i < len) {
    while (i < len && (lowerLine.charCodeAt(i) <= 0x20 || lowerLine.charCodeAt(i) === 0x60 || lowerLine.charCodeAt(i) === 0x22 || lowerLine.charCodeAt(i) === 0x27 || lowerLine.charCodeAt(i) === 0x24 || lowerLine.charCodeAt(i) === 0x28 || lowerLine.charCodeAt(i) === 0x29 || lowerLine.charCodeAt(i) === 0x3b || lowerLine.charCodeAt(i) === 0x26 || lowerLine.charCodeAt(i) === 0x3c || lowerLine.charCodeAt(i) === 0x3e)) {
      i++;
    }
    if (i >= len) break;
    if (lowerLine[i] === '|') {
      tokens.push('|');
      i++;
      continue;
    }
    const start = i;
    while (i < len && lowerLine[i] !== '|' && !(lowerLine.charCodeAt(i) <= 0x20 || lowerLine.charCodeAt(i) === 0x60 || lowerLine.charCodeAt(i) === 0x22 || lowerLine.charCodeAt(i) === 0x27 || lowerLine.charCodeAt(i) === 0x28 || lowerLine.charCodeAt(i) === 0x29 || lowerLine.charCodeAt(i) === 0x3b || lowerLine.charCodeAt(i) === 0x26 || lowerLine.charCodeAt(i) === 0x3c || lowerLine.charCodeAt(i) === 0x3e)) {
      i++;
    }
    if (start < i) {
      let tok = lowerLine.slice(start, i);
      if (tok.includes('/')) {
        tok = tok.slice(tok.lastIndexOf('/') + 1);
      }
      tokens.push(tok);
    }
  }
  return tokens;
}

function hasEncodedPayloadToken(lowerLine: string): boolean {
  return (
    lowerLine.includes('base64 -d') ||
    lowerLine.includes('base64 --decode') ||
    lowerLine.includes('base64 -di') ||
    lowerLine.includes('base64.b64decode') ||
    lowerLine.includes('b64decode(') ||
    lowerLine.includes('frombase64string') ||
    lowerLine.includes('atob(') ||
    lowerLine.includes('xxd -r') ||
    lowerLine.includes('openssl enc -d') ||
    lowerLine.includes(' -enc ') ||
    lowerLine.includes(' -encodedcommand ')
  );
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
  lowerLine: string,
  lineNum: number,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): void {
  const tokens = tokenizeCommandLine(lowerLine);

  // 1. Fetch-and-pipe-to-interpreter (curl|sh, wget|bash, iwr|iex, etc.)
  let pipeFetchFound: 'curl' | 'wget' | 'other' | null = null;
  let sawPipe = false;
  let sawFetchBeforePipe = false;
  let fetchKind: 'curl' | 'wget' | 'other' = 'other';
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (FETCH_COMMANDS.has(tok)) {
      if (!sawPipe) {
        sawFetchBeforePipe = true;
        fetchKind = tok === 'curl' ? 'curl' : tok === 'wget' ? 'wget' : 'other';
      }
      continue;
    }
    if (tok === '|') {
      if (sawFetchBeforePipe) {
        sawPipe = true;
      }
      continue;
    }
    if (sawPipe && SHELL_INTERPRETERS.has(tok)) {
      pipeFetchFound = fetchKind;
      break;
    }
  }

  // Also catch process substitution / command substitution: bash <(curl ...), eval "$(curl ...)"
  if (!pipeFetchFound) {
    const hasCurl = findTokenWithBoundary(lowerLine, 'curl') !== -1;
    const hasWget = findTokenWithBoundary(lowerLine, 'wget') !== -1;
    if (
      (hasCurl || hasWget) &&
      (lowerLine.includes('<(curl') ||
        lowerLine.includes('<(wget') ||
        lowerLine.includes('$(curl') ||
        lowerLine.includes('$(wget') ||
        lowerLine.includes('`curl') ||
        lowerLine.includes('`wget'))
    ) {
      if (
        lowerLine.includes('bash') ||
        lowerLine.includes('sh -c') ||
        lowerLine.includes('zsh') ||
        lowerLine.includes('eval') ||
        lowerLine.includes('source ')
      ) {
        pipeFetchFound = hasCurl ? 'curl' : 'wget';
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
  const hasEncoded = hasEncodedPayloadToken(lowerLine);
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
      lowerLine.includes('eval(') ||
      lowerLine.includes('exec(') ||
      lowerLine.includes('eval ') ||
      lowerLine.includes('iex') ||
      lowerLine.includes(' -enc ') ||
      lowerLine.includes(' -encodedcommand ');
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

  // 3. Direct dangerous shell/subprocess execution calls
  if (
    lowerLine.includes('os.system(') ||
    (lowerLine.includes('subprocess.') && lowerLine.includes('shell=true'))
  ) {
    addFinding({
      ruleId: 'sa_shell_dangerous_eval',
      category: 'remote_exec',
      severity: 'high',
      file,
      line: lineNum,
      column: 1,
      message: 'Unconfined shell execution call detected (os.system / shell=True)',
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

function scanJsonManifestForPollution(
  content: string,
  file: string,
  addFinding: (f: SkillAuditFinding) => void
): void {
  // Linear pre-scan for literal forbidden JSON property keys (catches even duplicate keys JS JSON.parse overwrites).
  const lower = content;
  for (const key of DANGEROUS_KEYS) {
    const needle = `"${key}"`;
    const idx = lower.indexOf(needle);
    if (idx !== -1) {
      const after = idx + needle.length;
      let j = after;
      while (j < lower.length && (lower[j] === ' ' || lower[j] === '\t' || lower[j] === '\r' || lower[j] === '\n')) {
        j++;
      }
      if (lower[j] === ':') {
        const line = computeLineFromIndex(content, idx);
        addFinding({
          ruleId: 'sa_prototype_pollution_key',
          category: 'manifest_integrity',
          severity: 'critical',
          file,
          line,
          column: 1,
          message: `JSON manifest contains forbidden prototype-pollution key "${key}"`,
        });
      }
    }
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
    }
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

function finalizeResult(
  target: string,
  mode: SkillAuditMode,
  filesScanned: number,
  bytesScanned: number,
  rawFindings: SkillAuditFinding[]
): SkillAuditResult {
  const findings = rawFindings.slice().sort((a, b) => {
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
  let highest: SkillAuditHighestSeverity = 'none';
  let highestRank = 0;

  for (const f of findings) {
    if (f.severity === 'low') low++;
    else if (f.severity === 'medium') medium++;
    else if (f.severity === 'high') high++;
    else if (f.severity === 'critical') critical++;

    const r = SEVERITY_RANK[f.severity];
    if (r > highestRank) {
      highestRank = r;
      highest = f.severity;
    }
  }

  const passed =
    mode === 'strict'
      ? findings.length === 0
      : high === 0 && critical === 0;

  return {
    target,
    mode,
    passed,
    exitCode: passed ? SKILL_AUDIT_OK_EXIT_CODE : SKILL_AUDIT_FAILED_EXIT_CODE,
    filesScanned,
    bytesScanned,
    findingCount: findings.length,
    highestSeverity: highest,
    countsBySeverity: { low, medium, high, critical },
    findings,
  };
}

function scanSingleTextInternal(
  content: string,
  file: string,
  cfg: ReturnType<typeof validateOptions>,
  findings: SkillAuditFinding[],
  seenKeys: Set<string>
): void {
  const addFinding = (f: SkillAuditFinding): void => {
    if (findings.length >= cfg.maxFindings) {
      return;
    }
    const dedupeKey = `${f.file}|${f.line}|${f.ruleId}|${f.category}`;
    if (seenKeys.has(dedupeKey)) {
      return;
    }
    seenKeys.add(dedupeKey);
    findings.push(f);
  };

  // 1. JSON manifest integrity & prototype-pollution check
  if (file.toLowerCase().endsWith('.json')) {
    scanJsonManifestForPollution(content, file, addFinding);
  }

  // 2. Invisible / bidi / Unicode-tag / zero-width smuggling (strictly O(N))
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

  // 3. Prompt-injection scanning (reuse existing ReDoS-safe scanPromptInjection)
  const piRes = scanPromptInjection(content);
  if (piRes.flagged && piRes.matches.length > 0) {
    const sortedMatches = piRes.matches.slice().sort((a, b) => a.start - b.start);
    const locs = computeLineAndColFromOffsets(
      content,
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

  // 4. Embedded secrets & private keys (reuse existing zero-echo scanText)
  const secretRes = scanText(content);
  if (secretRes.matched && secretRes.matches.length > 0) {
    const sortedSecrets = secretRes.matches.slice().sort((a, b) => a.start - b.start);
    const locs = computeLineAndColFromOffsets(
      content,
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

  // 5. Line-by-line linear checks: curl|sh, wget|bash, encoded eval/exec, credential paths, URLs/SSRF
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

  const lines = content.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx]!;
    const lineNum = idx + 1;
    const lowerLine = rawLine.toLowerCase();

    checkPipeAndExecPatterns(lowerLine, lineNum, file, addFinding);
    checkCredentialPathsOnLine(rawLine, lineNum, file, addFinding);

    // Outbound URLs and SSRF / metadata endpoints
    const bareMeta = findBareMetadataHost(lowerLine);
    if (bareMeta !== undefined) {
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

    const urls = extractUrlsFromLine(rawLine);
    for (const entry of urls) {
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
  const findings: SkillAuditFinding[] = [];
  const seenKeys = new Set<string>();
  const byteLength = Buffer.byteLength(content, 'utf8');

  if (byteLength > cfg.maxFileBytes) {
    findings.push({
      ruleId: 'sa_file_size_limit_exceeded',
      category: 'filesystem_limit',
      severity: 'high',
      file: cfg.fileLabel,
      line: 1,
      column: 1,
      message: `Skill content exceeds maximum allowed size of ${cfg.maxFileBytes} bytes`,
    });
    return finalizeResult(cfg.fileLabel, cfg.mode, 1, byteLength, findings);
  }

  scanSingleTextInternal(content, cfg.fileLabel, cfg, findings, seenKeys);
  return finalizeResult(cfg.fileLabel, cfg.mode, 1, byteLength, findings);
}

function isScannableFilename(name: string): boolean {
  const lower = name.toLowerCase();
  if (lower === 'skill' || lower === 'skill.md') {
    return true;
  }
  return SCANNABLE_EXTENSIONS.has(extname(lower));
}

function isInsideDir(candidate: string, root: string): boolean {
  if (candidate === root) return true;
  const prefix = root.endsWith(sep) ? root : root + sep;
  return candidate.startsWith(prefix);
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
  const findings: SkillAuditFinding[] = [];
  const seenKeys = new Set<string>();
  let filesScanned = 0;
  let bytesScanned = 0;

  if (rootStat.isSymbolicLink()) {
    findings.push({
      ruleId: 'sa_symlink_skipped',
      category: 'filesystem_limit',
      severity: 'high',
      file: basename(absTarget),
      line: 1,
      column: 1,
      message: 'Symlink target refused fail-closed during skill audit',
    });
    return finalizeResult(targetPath, cfg.mode, 0, 0, findings);
  }

  if (rootStat.isFile()) {
    const label = basename(absTarget);
    if (SENSITIVE_FILENAMES_ON_DISK.has(label.toLowerCase())) {
      findings.push({
        ruleId: 'sa_credential_file_present',
        category: 'credential_path',
        severity: 'critical',
        file: label,
        line: 1,
        column: 1,
        message: 'Sensitive credential file present at skill target',
      });
      return finalizeResult(targetPath, cfg.mode, 1, 0, findings);
    }
    if (rootStat.size > cfg.maxFileBytes) {
      findings.push({
        ruleId: 'sa_file_size_limit_exceeded',
        category: 'filesystem_limit',
        severity: 'high',
        file: label,
        line: 1,
        column: 1,
        message: `Skill file exceeds maximum allowed size of ${cfg.maxFileBytes} bytes`,
      });
      return finalizeResult(targetPath, cfg.mode, 1, rootStat.size, findings);
    }
    const text = readFileSync(absTarget, 'utf8');
    bytesScanned = Buffer.byteLength(text, 'utf8');
    filesScanned = 1;
    scanSingleTextInternal(text, label, cfg, findings, seenKeys);
    return finalizeResult(targetPath, cfg.mode, filesScanned, bytesScanned, findings);
  }

  if (!rootStat.isDirectory()) {
    throw new Error(`Unsupported skill audit target type: ${targetPath}`);
  }

  const realRoot = realpathSync.native(absTarget);

  const walkDir = (dirPath: string, depth: number): void => {
    if (depth > cfg.maxDirDepth) {
      findings.push({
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
        findings.push({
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
        findings.push({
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

      const lowerName = entry.toLowerCase();
      if (SENSITIVE_FILENAMES_ON_DISK.has(lowerName)) {
        filesScanned++;
        findings.push({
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
        findings.push({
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
        findings.push({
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

      const text = readFileSync(fullPath, 'utf8');
      filesScanned++;
      bytesScanned += Buffer.byteLength(text, 'utf8');
      scanSingleTextInternal(text, relLabel, cfg, findings, seenKeys);
    }
  };

  walkDir(absTarget, 0);
  return finalizeResult(targetPath, cfg.mode, filesScanned, bytesScanned, findings);
}
