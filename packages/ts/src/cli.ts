import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { constants as osConstants } from 'node:os';
import { StringDecoder } from 'node:string_decoder';
import {
  AUDIT_VERIFY_FAILED_EXIT_CODE,
  AUDIT_VERIFY_OK_EXIT_CODE,
  AuditLedgerSink,
  resolveAuditHmacKeyFromEnv,
  verifyAuditLedger,
} from './audit.js';
import { parseCidr, type OutboundUrlPolicy } from './egress.js';
import {
  checkLaneIsolation,
  MCP_CORDON_LANE_DENIED_EXIT_CODE,
  type LaneCheckInput,
  type LaneIsolationPolicyOptions,
} from './lanes.js';
import {
  createBlockedJsonRpcError,
  type GuardOptions,
  type UntrustedGuardOptions,
} from './policy.js';
import {
  redactText,
  redactTextWithUnderscoreBoundaries,
  scanText,
  type SecretActionMode,
  type SecretMatch,
  type SecretScanOptions,
} from './secrets.js';
import {
  auditSkillPath,
  SKILL_AUDIT_FAILED_EXIT_CODE,
  SKILL_AUDIT_OK_EXIT_CODE,
} from './skill-audit.js';
import {
  createMessageGuard,
  type JsonRpcMessageLike,
  type JsonRpcPayload,
} from './transport.js';

declare const __MCP_CORDON_VERSION__: string | undefined;

const VERSION =
  typeof __MCP_CORDON_VERSION__ === 'string' ? __MCP_CORDON_VERSION__ : '0.1.0';

const SAFE_CLI_OPTION_RE = /^(?:-[a-z0-9]|--[a-z0-9][a-z0-9-]{0,39})$/i;
const SAFE_CLI_TOKEN_RE = /^[a-z0-9_-]{1,32}$/i;
const CLI_CONTROL_OR_INVISIBLE_RE =
  /[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\ufe00-\ufe0f\ufeff\ufff9-\ufffb]|\p{Cf}/gu;

function hasNonSpaceAscii(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) !== 0x20) {
      return true;
    }
  }
  return false;
}

function sanitizeCliErrorMessage(raw: string): string {
  const noInvisible = raw.replace(CLI_CONTROL_OR_INVISIBLE_RE, '');
  return redactTextWithUnderscoreBoundaries(noInvisible).text;
}

function sanitizeCliArgForError(
  raw: string,
  kind: 'option' | 'positional' | 'command'
): string {
  const placeholder =
    kind === 'option'
      ? '<invalid-option>'
      : kind === 'command'
        ? '<invalid-command>'
        : '<unexpected-arg>';
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 256) {
    return placeholder;
  }
  if (kind === 'option') {
    const eqIdx = raw.indexOf('=');
    const head = eqIdx !== -1 ? raw.slice(0, eqIdx) : raw;
    if (
      SAFE_CLI_OPTION_RE.test(head) &&
      redactTextWithUnderscoreBoundaries(head).text === head
    ) {
      return head;
    }
    return placeholder;
  }
  if (
    SAFE_CLI_TOKEN_RE.test(raw) &&
    redactTextWithUnderscoreBoundaries(raw).text === raw
  ) {
    return raw;
  }
  return placeholder;
}

const DEFAULT_MAX_LINE_BYTES = 16 * 1024 * 1024; // 16 MiB

function printHelp(): void {
  const help = `mcp-cordon v${VERSION} - Fail-closed security middleware & stdio guard for MCP servers

Usage:
  mcp-cordon wrap [options] -- <command> [args...]
  mcp-cordon check [options] [--] [file | -]
  mcp-cordon check-lane --sink <name> [options]
  mcp-cordon verify-audit [--hmac-key-env <ENV_VAR>] [--json] <ledger.jsonl>
  mcp-cordon skill-audit <path> [--strict] [--json] [--allow-domain <domain>] [--max-bytes <n>] [--max-files <n>]

Wrap options:
  --mode <redact|block|audit>     Secret handling mode (default: redact)
  --allow-root <dir>              Allowed filesystem root (repeatable)
  --deny-glob <glob>              Additional denied path glob (repeatable)
  --exclude-project <name>        Exclude exact project path segment (repeatable)
  --allow-tool <glob>             Allow tool name/glob (repeatable)
  --deny-tool <glob>              Deny tool name/glob (repeatable; overrides allow)
  --allow-domain <domain>         Allow outbound URL domain/pattern (repeatable; enables deny-by-default egress)
  --block-host <host>             Block outbound URL host/pattern (repeatable; requires --allow-domain or config allowedDomains to permit URLs)
  --block-cidr <cidr>             Block outbound IPv4/IPv6 CIDR range (repeatable; requires --allow-domain or config allowedDomains to permit URLs)
  --frame-untrusted               Wrap outbound tool/resource text in untrusted data envelopes
  --trusted-tool <glob>           Exempt matching tool name/glob when untrusted framing/blocking is enabled (repeatable)
  --block-high-injection          Block outbound responses with high-risk prompt injection (-32001) and frame lower-risk output
  --max-response-bytes <n>        Cap outbound result payload size in UTF-8 bytes
  --max-line-bytes <n>            Cap NDJSON line buffer in UTF-8 bytes (default: ${DEFAULT_MAX_LINE_BYTES})
  --on-oversize <truncate|block>  Oversize response action (default: truncate)
  --sink <name>                   Target sink identifier for fail-closed lane isolation
  --lane-policy <file>            Immutable lane policy JSON/YAML file
  --stack-yaml <file>             External lane/repo inventory YAML/JSON file
  --restricted-sink <name>        Restricted sink identifier (repeatable)
  --deny-lane-root <dir>          Immutable denied lane root prefix (repeatable)
  --deny-lane <name>              Immutable denied lane name (repeatable)
  --allow-lane-root <dir>         Explicitly allowed lane root prefix (repeatable)
  --allow-lane <name>             Explicitly allowed lane name (repeatable)
  --deny-remote <pattern>         Immutable denied git remote URL/glob (repeatable)
  --allow-remote <pattern>        Explicitly allowed git remote URL/glob (repeatable)
  --audit-log <path>              Append tamper-evident zero-echo JSONL audit records (0600)
  --audit-hmac-key-env <ENV_VAR>  Sign audit records with HMAC-SHA256 key from <ENV_VAR>
  --config <file.json>            Load GuardOptions from a JSON config file

Check options:
  --redact                        Print redacted text to stdout and exit 0 (mutually exclusive with --json)
  --json                          Emit machine-readable JSON findings (never raw secrets)
  --config <file.json>            Load secret rule options from a JSON config file

Check-lane options:
  --sink <name>                   Target sink identifier (required)
  --path <path>                   Candidate path or file:// URI to validate (repeatable)
  --cwd <dir>                     Working directory context
  --repo-path <dir>               Repository root path context (alias: --repo)
  --lane <name>                   Explicit lane label to validate
  --policy <file>                 Immutable lane policy JSON/YAML file
  --stack-yaml <file>             External lane/repo inventory YAML/JSON file (alias: --stack-config)
  --restricted-sink <name>        Restricted sink identifier (repeatable)
  --deny-root <dir>               Immutable denied lane root prefix (repeatable; alias: --deny-lane-root)
  --deny-lane <name>              Immutable denied lane name (repeatable)
  --allow-root <dir>              Explicitly allowed lane root prefix (repeatable; alias: --allow-lane-root)
  --allow-lane <name>             Explicitly allowed lane name (repeatable)
  --deny-remote <pattern>         Immutable denied git remote URL/glob (repeatable)
  --allow-remote <pattern>        Explicitly allowed git remote URL/glob (repeatable)
  --payload <json|text>           Inline JSON or text payload to scan for embedded paths
  --payload-file <file|->         Read JSON or text payload from file or stdin (-)
  --no-env                        Ignore MCP_CORDON_* environment variables
  --json                          Emit structured JSON result (exit 0 on ALLOW, exit ${MCP_CORDON_LANE_DENIED_EXIT_CODE} on DENY)

Verify-audit options:
  --hmac-key-env <ENV_VAR>        Verify HMAC-SHA256 record signatures using key from <ENV_VAR>
  --allow-empty                   Treat a 0-byte empty ledger file as intact (0 records)
  --json                          Emit machine-readable JSON verification report (exit 0 intact, exit 1 tampered/truncated/bad-HMAC, exit 2 usage/IO error)

Skill-audit options:
  --strict                        Fail on any finding (including low/medium warnings)
  --allow-domain <domain>         Caller-approved outbound HTTPS domain/pattern (repeatable)
  --max-bytes <n>                 Maximum bytes scanned per individual file
  --max-files <n>                 Maximum number of files scanned in a directory
  --json                          Emit machine-readable JSON audit report (exit 0 pass, exit 1 findings, exit 2 usage/IO error)

General options:
  -h, --help                      Show this help message
  -v, --version                   Show version
`;
  process.stdout.write(help);
}

function loadConfigFile(configPath: string): GuardOptions {
  const raw = readFileSync(configPath, 'utf8');
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid config JSON in ${configPath}: expected an object.`);
  }
  return parsed as GuardOptions;
}

function readAllStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on('data', (chunk: Buffer | string) => {
      chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
    });
    process.stdin.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    process.stdin.on('error', reject);
  });
}

interface EnrichedMatch {
  ruleId: string;
  category: string;
  confidence: string;
  start: number;
  end: number;
  line: number;
  column: number;
}

/**
 * Computes 1-based line and column offsets for all sorted matches in a single O(N) pass.
 */
function enrichMatchesWithLineCol(
  text: string,
  matches: SecretMatch[]
): EnrichedMatch[] {
  const out: EnrichedMatch[] = [];
  let cursor = 0;
  let line = 1;
  let lastNewline = -1;

  for (const m of matches) {
    const target = Math.min(m.start, text.length);
    while (cursor < target) {
      if (text.charCodeAt(cursor) === 10) {
        line++;
        lastNewline = cursor;
      }
      cursor++;
    }
    out.push({
      ruleId: m.ruleId,
      category: m.category,
      confidence: m.confidence,
      start: m.start,
      end: m.end,
      line,
      column: m.start - lastNewline,
    });
  }

  return out;
}

function parseStrictPositiveInt(raw: string, flagName: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid ${flagName}: expected a positive integer.`);
  }
  const val = Number(raw);
  if (!Number.isSafeInteger(val) || val <= 0) {
    throw new Error(`Invalid ${flagName}: expected a positive integer.`);
  }
  return val;
}

/**
 * Splits `--flag=value` into `{ flag, inlineValue }`, leaving `--flag` with `inlineValue: undefined`.
 */
function splitLongFlag(arg: string): { flag: string; inlineValue?: string } {
  if (arg.startsWith('--')) {
    const eqIdx = arg.indexOf('=');
    if (eqIdx !== -1) {
      return {
        flag: arg.slice(0, eqIdx),
        inlineValue: arg.slice(eqIdx + 1),
      };
    }
  }
  return { flag: arg };
}

function consumeOptionValue(
  argv: string[],
  index: number,
  flag: string,
  inlineValue?: string
): { value: string; nextIndex: number } {
  if (inlineValue !== undefined) {
    return { value: inlineValue, nextIndex: index };
  }
  const val = argv[index + 1];
  if (val === undefined) {
    throw new Error(`Missing value for ${flag}`);
  }
  return { value: val, nextIndex: index + 1 };
}

type ParsedWrapResult =
  | { help: true }
  | {
      help: false;
      options: GuardOptions;
      maxLineBytes: number;
      auditLogPath?: string;
      auditHmacKeyEnv?: string;
      command: string;
      commandArgs: string[];
    };

function parseWrapArgs(argv: string[]): ParsedWrapResult {
  const separatorIdx = argv.indexOf('--');
  const flagArgs = separatorIdx === -1 ? argv : argv.slice(0, separatorIdx);
  const cmdPart = separatorIdx === -1 ? [] : argv.slice(separatorIdx + 1);

  let configPath: string | undefined;
  let mode: SecretActionMode | undefined;
  const allowRoots: string[] = [];
  const denyGlobs: string[] = [];
  const excludeProjects: string[] = [];
  const allowTools: string[] = [];
  const denyTools: string[] = [];
  const allowDomains: string[] = [];
  const blockHosts: string[] = [];
  const blockCidrs: string[] = [];
  let frameUntrusted = false;
  const trustedTools: string[] = [];
  let blockHighInjection = false;
  let maxResponseBytes: number | undefined;
  let maxLineBytes = DEFAULT_MAX_LINE_BYTES;
  let onOversize: 'truncate' | 'block' | undefined;
  let laneSink: string | undefined;
  let lanePolicyFilePath: string | undefined;
  let stackConfigPath: string | undefined;
  const restrictedSinks: string[] = [];
  const denyLaneRoots: string[] = [];
  const denyLanes: string[] = [];
  const allowLaneRoots: string[] = [];
  const allowLanes: string[] = [];
  const denyRemotes: string[] = [];
  const allowRemotes: string[] = [];
  let auditLogPath: string | undefined;
  let auditHmacKeyEnv: string | undefined;

  for (let i = 0; i < flagArgs.length; i++) {
    const rawArg = flagArgs[i]!;
    const { flag, inlineValue } = splitLongFlag(rawArg);

    switch (flag) {
      case '--config': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        configPath = res.value;
        i = res.nextIndex;
        break;
      }
      case '--mode': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        if (res.value !== 'redact' && res.value !== 'block' && res.value !== 'audit') {
          throw new Error(`Invalid --mode "${res.value}". Expected redact, block, or audit.`);
        }
        mode = res.value;
        i = res.nextIndex;
        break;
      }
      case '--allow-root': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        allowRoots.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-glob': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        denyGlobs.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--exclude-project': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        excludeProjects.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-tool': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        allowTools.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-tool': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        denyTools.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-domain': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        allowDomains.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--block-host': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        blockHosts.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--block-cidr': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        parseCidr(res.value);
        blockCidrs.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--frame-untrusted': {
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        frameUntrusted = true;
        break;
      }
      case '--trusted-tool': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        trustedTools.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--block-high-injection': {
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        blockHighInjection = true;
        break;
      }
      case '--max-response-bytes': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        maxResponseBytes = parseStrictPositiveInt(res.value, '--max-response-bytes');
        i = res.nextIndex;
        break;
      }
      case '--max-line-bytes': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        maxLineBytes = parseStrictPositiveInt(res.value, '--max-line-bytes');
        i = res.nextIndex;
        break;
      }
      case '--on-oversize': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        if (res.value !== 'truncate' && res.value !== 'block') {
          throw new Error(`Invalid --on-oversize "${res.value}". Expected truncate or block.`);
        }
        onOversize = res.value;
        i = res.nextIndex;
        break;
      }
      case '--sink': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        laneSink = res.value;
        i = res.nextIndex;
        break;
      }
      case '--lane-policy': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        lanePolicyFilePath = res.value;
        i = res.nextIndex;
        break;
      }
      case '--stack-yaml':
      case '--stack-config': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        stackConfigPath = res.value;
        i = res.nextIndex;
        break;
      }
      case '--restricted-sink': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        restrictedSinks.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-lane-root': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        denyLaneRoots.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-lane': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        denyLanes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-lane-root': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        allowLaneRoots.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-lane': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        allowLanes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-remote': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        denyRemotes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-remote': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        allowRemotes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--audit-log': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        if (!res.value.trim()) {
          throw new Error('Invalid --audit-log: path must not be empty.');
        }
        auditLogPath = res.value;
        i = res.nextIndex;
        break;
      }
      case '--audit-hmac-key-env': {
        const res = consumeOptionValue(flagArgs, i, flag, inlineValue);
        if (!res.value.trim()) {
          throw new Error('Invalid --audit-hmac-key-env: environment variable name must not be empty.');
        }
        auditHmacKeyEnv = res.value.trim();
        i = res.nextIndex;
        break;
      }
      case '-h':
      case '--help':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        return { help: true };
      default:
        throw new Error(`Unknown wrap option: ${sanitizeCliArgForError(rawArg, 'option')}`);
    }
  }

  if (auditHmacKeyEnv !== undefined && auditLogPath === undefined) {
    throw new Error('Option --audit-hmac-key-env requires --audit-log <path>.');
  }

  if (cmdPart.length === 0) {
    throw new Error(
      'Missing child command. Usage: mcp-cordon wrap [options] -- <cmd> [args...]'
    );
  }

  const baseConfig: GuardOptions = configPath ? loadConfigFile(configPath) : {};

  const mergedSecrets: GuardOptions['secrets'] =
    baseConfig.secrets === false && !mode
      ? false
      : {
          ...(baseConfig.secrets && typeof baseConfig.secrets === 'object'
            ? baseConfig.secrets
            : {}),
          ...(mode ? { mode } : {}),
        };

  const basePaths =
    baseConfig.paths && typeof baseConfig.paths === 'object'
      ? baseConfig.paths
      : undefined;

  const hasCliPaths =
    allowRoots.length > 0 || denyGlobs.length > 0 || excludeProjects.length > 0;

  let mergedPaths: GuardOptions['paths'];
  let topLevelExcludeProjects: string[] | undefined;

  if (baseConfig.paths === false && !hasCliPaths) {
    mergedPaths = false;
    // Preserve top-level baseConfig.excludeProjects so resolveEffectivePathOptions honors it.
    if (baseConfig.excludeProjects && baseConfig.excludeProjects.length > 0) {
      topLevelExcludeProjects = [...baseConfig.excludeProjects];
    }
  } else {
    const combinedExclude = [
      ...(basePaths?.excludeProjects ?? []),
      ...(baseConfig.excludeProjects ?? []),
      ...excludeProjects,
    ];
    mergedPaths = {
      useDefaultDenyGlobs: baseConfig.paths === false ? false : true,
      ...(basePaths ?? {}),
      ...(allowRoots.length > 0
        ? { allowRoots: [...(basePaths?.allowRoots ?? []), ...allowRoots] }
        : {}),
      ...(denyGlobs.length > 0
        ? { denyGlobs: [...(basePaths?.denyGlobs ?? []), ...denyGlobs] }
        : {}),
      ...(combinedExclude.length > 0 ? { excludeProjects: combinedExclude } : {}),
    };
  }

  const mergedTools: GuardOptions['tools'] = {
    ...(baseConfig.tools ?? {}),
    ...(allowTools.length > 0
      ? { allow: [...(baseConfig.tools?.allow ?? []), ...allowTools] }
      : {}),
    ...(denyTools.length > 0
      ? { deny: [...(baseConfig.tools?.deny ?? []), ...denyTools] }
      : {}),
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
    ...(onOversize !== undefined ? { onOversize } : {}),
  };

  const hasCliLanes =
    laneSink !== undefined ||
    lanePolicyFilePath !== undefined ||
    stackConfigPath !== undefined ||
    restrictedSinks.length > 0 ||
    denyLaneRoots.length > 0 ||
    denyLanes.length > 0 ||
    allowLaneRoots.length > 0 ||
    allowLanes.length > 0 ||
    denyRemotes.length > 0 ||
    allowRemotes.length > 0;

  const mergedLanes: LaneIsolationPolicyOptions | undefined =
    baseConfig.lanes || hasCliLanes
      ? {
          ...(baseConfig.lanes ?? {}),
          ...(laneSink !== undefined ? { sink: laneSink } : {}),
          ...(lanePolicyFilePath !== undefined ? { policyFilePath: lanePolicyFilePath } : {}),
          ...(stackConfigPath !== undefined ? { stackConfigPath } : {}),
          ...(restrictedSinks.length > 0
            ? {
                restrictedSinks: [
                  ...(baseConfig.lanes?.restrictedSinks ?? []),
                  ...restrictedSinks,
                ],
              }
            : {}),
          ...(denyLaneRoots.length > 0
            ? {
                deniedLaneRoots: [
                  ...(baseConfig.lanes?.deniedLaneRoots ?? []),
                  ...denyLaneRoots,
                ],
              }
            : {}),
          ...(denyLanes.length > 0
            ? {
                deniedLanes: [...(baseConfig.lanes?.deniedLanes ?? []), ...denyLanes],
              }
            : {}),
          ...(allowLaneRoots.length > 0
            ? {
                allowedLaneRoots: [
                  ...(baseConfig.lanes?.allowedLaneRoots ?? []),
                  ...allowLaneRoots,
                ],
              }
            : {}),
          ...(allowLanes.length > 0
            ? {
                allowedLanes: [...(baseConfig.lanes?.allowedLanes ?? []), ...allowLanes],
              }
            : {}),
          ...(denyRemotes.length > 0
            ? {
                deniedRemotes: [
                  ...(baseConfig.lanes?.deniedRemotes ?? []),
                  ...denyRemotes,
                ],
              }
            : {}),
          ...(allowRemotes.length > 0
            ? {
                allowedRemotes: [
                  ...(baseConfig.lanes?.allowedRemotes ?? []),
                  ...allowRemotes,
                ],
              }
            : {}),
        }
      : undefined;

  const hasCliEgress =
    allowDomains.length > 0 || blockHosts.length > 0 || blockCidrs.length > 0;
  const baseEgress =
    baseConfig.egress && typeof baseConfig.egress === 'object'
      ? baseConfig.egress
      : undefined;

  let mergedEgress: GuardOptions['egress'];
  if (baseConfig.egress === false && !hasCliEgress) {
    mergedEgress = false;
  } else if (baseEgress || hasCliEgress) {
    mergedEgress = {
      ...(baseEgress ?? {}),
      ...(allowDomains.length > 0
        ? {
            allowedDomains: [
              ...(baseEgress?.allowedDomains ?? []),
              ...allowDomains,
            ],
          }
        : {}),
      ...(blockHosts.length > 0
        ? {
            blockedHosts: [...(baseEgress?.blockedHosts ?? []), ...blockHosts],
          }
        : {}),
      ...(blockCidrs.length > 0
        ? {
            blockedCidrs: [...(baseEgress?.blockedCidrs ?? []), ...blockCidrs],
          }
        : {}),
    } as OutboundUrlPolicy;
  }

  const hasCliUntrustedEnable = frameUntrusted || blockHighInjection;
  const baseUntrusted =
    baseConfig.untrusted && typeof baseConfig.untrusted === 'object'
      ? baseConfig.untrusted
      : undefined;

  let mergedUntrusted: GuardOptions['untrusted'];
  if (baseConfig.untrusted === false && !hasCliUntrustedEnable) {
    mergedUntrusted = false;
  } else if (baseUntrusted || hasCliUntrustedEnable) {
    const resolvedMode: UntrustedGuardOptions['mode'] = blockHighInjection
      ? 'block-high'
      : frameUntrusted
        ? 'frame'
        : (baseUntrusted?.mode ?? 'frame');
    mergedUntrusted = {
      ...(baseUntrusted ?? {}),
      ...(hasCliUntrustedEnable ? { enabled: true, mode: resolvedMode } : {}),
      ...(trustedTools.length > 0
        ? {
            trustedTools: [
              ...(baseUntrusted?.trustedTools ?? []),
              ...trustedTools,
            ],
          }
        : {}),
    };
  }

  return {
    help: false,
    options: {
      secrets: mergedSecrets,
      paths: mergedPaths,
      ...(topLevelExcludeProjects ? { excludeProjects: topLevelExcludeProjects } : {}),
      tools: mergedTools,
      ...(mergedEgress !== undefined ? { egress: mergedEgress } : {}),
      ...(mergedUntrusted !== undefined ? { untrusted: mergedUntrusted } : {}),
      ...(mergedLanes ? { lanes: mergedLanes } : {}),
    },
    maxLineBytes,
    ...(auditLogPath !== undefined ? { auditLogPath } : {}),
    ...(auditHmacKeyEnv !== undefined ? { auditHmacKeyEnv } : {}),
    command: cmdPart[0]!,
    commandArgs: cmdPart.slice(1),
  };
}

interface LineSplitterOptions {
  maxLineBytes?: number;
  onOversizeLine?: () => void;
}

/**
 * UTF-8 streaming NDJSON line splitter using StringDecoder to avoid corrupting
 * multi-byte UTF-8 sequences split across chunks, and enforcing `maxLineBytes`
 * to prevent unbounded buffer OOM DoS.
 */
function createLineSplitter(
  onLine: (line: string) => void,
  opts?: LineSplitterOptions
): {
  push: (chunk: Buffer | string) => void;
  flush: () => void;
} {
  const maxLineBytes = opts?.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES;
  const decoder = new StringDecoder('utf8');
  let buffer = '';
  let bufferedBytes = 0;
  let droppingOversize = false;

  function emitLine(raw: string): void {
    let line = raw;
    if (line.endsWith('\r')) {
      line = line.slice(0, -1);
    }
    onLine(line);
  }

  function processDecodedText(text: string): void {
    if (!text) return;

    let offset = 0;
    while (offset < text.length) {
      const nlIdx = text.indexOf('\n', offset);
      if (nlIdx === -1) {
        const tail = text.slice(offset);
        if (!droppingOversize) {
          const tailBytes = Buffer.byteLength(tail, 'utf8');
          if (bufferedBytes + tailBytes > maxLineBytes) {
            buffer = '';
            bufferedBytes = 0;
            droppingOversize = true;
            opts?.onOversizeLine?.();
          } else {
            buffer += tail;
            bufferedBytes += tailBytes;
          }
        }
        return;
      }

      const segment = text.slice(offset, nlIdx);
      offset = nlIdx + 1;

      if (droppingOversize) {
        // Oversize line terminated; resume clean framing on the next line.
        droppingOversize = false;
        buffer = '';
        bufferedBytes = 0;
        continue;
      }

      const segBytes = Buffer.byteLength(segment, 'utf8');
      if (bufferedBytes + segBytes > maxLineBytes) {
        buffer = '';
        bufferedBytes = 0;
        opts?.onOversizeLine?.();
        continue;
      }

      const completeLine = buffer + segment;
      buffer = '';
      bufferedBytes = 0;
      emitLine(completeLine);
    }
  }

  return {
    push(chunk: Buffer | string) {
      const text = typeof chunk === 'string' ? chunk : decoder.write(chunk);
      processDecodedText(text);
    },
    flush() {
      const trailing = decoder.end();
      if (trailing) {
        processDecodedText(trailing);
      }
      if (!droppingOversize && buffer.length > 0) {
        const remaining = buffer;
        buffer = '';
        bufferedBytes = 0;
        emitLine(remaining);
      } else {
        buffer = '';
        bufferedBytes = 0;
        droppingOversize = false;
      }
    },
  };
}

function signalToExitCode(signal: NodeJS.Signals): number {
  const signalsMap = osConstants.signals as Record<string, number | undefined>;
  const sigNum = signalsMap[signal];
  return typeof sigNum === 'number' ? 128 + sigNum : 128;
}

async function runWrap(argv: string[]): Promise<number> {
  const parsedArgs = parseWrapArgs(argv);
  if (parsedArgs.help) {
    printHelp();
    return 0;
  }

  const { options, maxLineBytes, auditLogPath, auditHmacKeyEnv, command, commandArgs } =
    parsedArgs;

  let auditSink: AuditLedgerSink | undefined;
  let effectiveOptions: GuardOptions = options;
  if (auditLogPath !== undefined) {
    const hmacKey =
      auditHmacKeyEnv !== undefined
        ? resolveAuditHmacKeyFromEnv(auditHmacKeyEnv)
        : undefined;
    auditSink = new AuditLedgerSink({
      filePath: auditLogPath,
      ...(hmacKey !== undefined ? { hmacKey } : {}),
      policy: options,
    });
    const prevOnViolation = options.onViolation;
    const sinkRef = auditSink;
    effectiveOptions = {
      ...options,
      onViolation: (ev) => {
        sinkRef.append(ev);
        if (prevOnViolation) {
          prevOnViolation(ev);
        }
      },
    };
  }

  let engine;
  try {
    engine = createMessageGuard(effectiveOptions);
  } catch (err) {
    auditSink?.close();
    throw err;
  }
  const secretOpts: SecretScanOptions | undefined =
    effectiveOptions.secrets === false
      ? undefined
      : { mode: 'redact', ...(effectiveOptions.secrets ?? {}) };

  let child;
  try {
    child = spawn(command, commandArgs, {
      stdio: ['pipe', 'pipe', 'inherit'],
    });
  } catch (err) {
    auditSink?.close();
    throw err;
  }

  if (!child.stdin || !child.stdout) {
    auditSink?.close();
    throw new Error('Failed to attach stdio pipes to child process.');
  }

  const childStdin = child.stdin;
  const childStdout = child.stdout;

  // Handle EPIPE / stream teardown cleanly if child closes stdin or exits early.
  childStdin.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EPIPE' || err.code === 'ERR_STREAM_DESTROYED') {
      return;
    }
    process.stderr.write(`mcp-cordon child stdin error: ${err.message}\n`);
  });

  const safeWriteChild = (payload: string): void => {
    if (!childStdin.destroyed && childStdin.writable) {
      childStdin.write(payload);
    }
  };

  // Forward termination signals cleanly to the child process.
  const forwardSignal = (signal: NodeJS.Signals) => {
    if (!child.killed) {
      child.kill(signal);
    }
  };
  const onSigInt = () => forwardSignal('SIGINT');
  const onSigTerm = () => forwardSignal('SIGTERM');
  process.on('SIGINT', onSigInt);
  process.on('SIGTERM', onSigTerm);

  const MAX_PENDING_MIXED_BATCHES = 1000;
  const pendingMixedBatches: Array<{
    expectedIds: Set<string | number>;
    blockedErrors: JsonRpcMessageLike[];
  }> = [];

  const inboundSplitter = createLineSplitter(
    (line) => {
      if (!line.trim()) {
        return;
      }
      let parsed: JsonRpcPayload;
      try {
        parsed = JSON.parse(line) as JsonRpcPayload;
      } catch {
        // Fail closed on malformed non-JSON inbound lines instead of forwarding raw input.
        const parseErr = {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: 'Parse error: invalid JSON',
          },
        };
        process.stdout.write(`${JSON.stringify(parseErr)}\n`);
        return;
      }

      const decision = engine.inspectInbound(parsed);
      if (
        decision.action === 'forward' &&
        Array.isArray(decision.message) &&
        Array.isArray(decision.errorResponse) &&
        decision.errorResponse.length > 0
      ) {
        const expectedIds = new Set<string | number>();
        for (const item of decision.message) {
          if (
            item &&
            typeof item === 'object' &&
            (typeof item.id === 'string' ||
              (typeof item.id === 'number' && Number.isFinite(item.id)))
          ) {
            expectedIds.add(item.id);
          }
        }
        if (expectedIds.size > 0) {
          if (pendingMixedBatches.length >= MAX_PENDING_MIXED_BATCHES) {
            const oldest = pendingMixedBatches.shift();
            if (oldest) {
              process.stdout.write(`${JSON.stringify(oldest.blockedErrors)}\n`);
            }
          }
          pendingMixedBatches.push({
            expectedIds,
            blockedErrors: decision.errorResponse,
          });
          safeWriteChild(`${JSON.stringify(decision.message)}\n`);
          return;
        }
      }

      if (decision.errorResponse) {
        process.stdout.write(`${JSON.stringify(decision.errorResponse)}\n`);
      }
      if (decision.action === 'block' || decision.action === 'drop') {
        return;
      }
      safeWriteChild(`${JSON.stringify(decision.message ?? parsed)}\n`);
    },
    {
      maxLineBytes,
      onOversizeLine: () => {
        if (auditSink) {
          try {
            auditSink.append({
              ruleId: 'max_line_bytes',
              category: 'size',
              direction: 'inbound',
              action: 'blocked',
            });
          } catch {
            // Never bypass oversize blocking
          }
        }
        const oversizeErr = {
          jsonrpc: '2.0',
          id: null,
          error: createBlockedJsonRpcError('max_line_bytes', undefined, 'size'),
        };
        process.stdout.write(`${JSON.stringify(oversizeErr)}\n`);
      },
    }
  );

  const outboundSplitter = createLineSplitter(
    (line) => {
      if (!line.trim()) {
        return;
      }
      let parsed: JsonRpcPayload;
      try {
        parsed = JSON.parse(line) as JsonRpcPayload;
      } catch {
        // Non-JSON line on child stdout: scrub secrets before emitting.
        if (secretOpts) {
          const redactedRes = redactText(line, secretOpts);
          if (auditSink && redactedRes.matches.length > 0) {
            const seenRules = new Set<string>();
            for (const m of redactedRes.matches) {
              if (!seenRules.has(m.ruleId)) {
                seenRules.add(m.ruleId);
                try {
                  auditSink.append({
                    ruleId: m.ruleId,
                    category: 'secret',
                    direction: 'outbound',
                    action: 'redacted',
                  });
                } catch {
                  // Ignore audit write failure on raw line
                }
              }
            }
          }
          process.stdout.write(`${redactedRes.text}\n`);
        } else {
          process.stdout.write(`${line}\n`);
        }
        return;
      }

      const inspected = engine.inspectOutbound(parsed);
      if (Array.isArray(inspected) && pendingMixedBatches.length > 0) {
        const matchIdx = pendingMixedBatches.findIndex((entry) =>
          inspected.some(
            (item) =>
              item &&
              typeof item === 'object' &&
              (typeof item.id === 'string' || typeof item.id === 'number') &&
              entry.expectedIds.has(item.id)
          )
        );
        if (matchIdx !== -1) {
          const [matched] = pendingMixedBatches.splice(matchIdx, 1);
          process.stdout.write(
            `${JSON.stringify([...inspected, ...matched!.blockedErrors])}\n`
          );
          return;
        }
      }
      process.stdout.write(`${JSON.stringify(inspected)}\n`);
    },
    {
      maxLineBytes,
      onOversizeLine: () => {
        if (auditSink) {
          try {
            auditSink.append({
              ruleId: 'max_line_bytes',
              category: 'size',
              direction: 'outbound',
              action: 'blocked',
            });
          } catch {
            // Never bypass oversize blocking
          }
        }
        const oversizeErr = {
          jsonrpc: '2.0',
          id: null,
          error: createBlockedJsonRpcError('max_line_bytes', undefined, 'size'),
        };
        process.stdout.write(`${JSON.stringify(oversizeErr)}\n`);
      },
    }
  );

  const onStdinData = (chunk: Buffer) => {
    inboundSplitter.push(chunk);
  };
  const onStdinEnd = () => {
    inboundSplitter.flush();
    if (!childStdin.destroyed) {
      childStdin.end();
    }
  };

  process.stdin.on('data', onStdinData);
  process.stdin.on('end', onStdinEnd);

  childStdout.on('data', (chunk: Buffer) => {
    outboundSplitter.push(chunk);
  });
  childStdout.on('end', () => {
    outboundSplitter.flush();
  });

  const cleanup = () => {
    auditSink?.close();
    process.off('SIGINT', onSigInt);
    process.off('SIGTERM', onSigTerm);
    process.stdin.off('data', onStdinData);
    process.stdin.off('end', onStdinEnd);
    process.stdin.pause();
    const stdinWithUnref = process.stdin as NodeJS.ReadStream & {
      unref?: () => void;
    };
    if (typeof stdinWithUnref.unref === 'function') {
      stdinWithUnref.unref();
    }
  };

  return new Promise<number>((resolve, reject) => {
    child.on('error', (err) => {
      cleanup();
      reject(err);
    });

    child.on('close', (code, signal) => {
      outboundSplitter.flush();
      while (pendingMixedBatches.length > 0) {
        const remaining = pendingMixedBatches.shift()!;
        process.stdout.write(`${JSON.stringify(remaining.blockedErrors)}\n`);
      }
      cleanup();
      if (code !== null) {
        resolve(code);
      } else if (signal) {
        resolve(signalToExitCode(signal));
      } else {
        resolve(0);
      }
    });
  });
}

async function runCheck(argv: string[]): Promise<number> {
  let redactMode = false;
  let jsonMode = false;
  let configPath: string | undefined;
  let targetFile: string | undefined;
  let positionalOnly = false;

  for (let i = 0; i < argv.length; i++) {
    const rawArg = argv[i]!;

    if (positionalOnly) {
      if (targetFile !== undefined) {
        throw new Error(`Unexpected extra positional argument: ${sanitizeCliArgForError(rawArg, 'positional')}`);
      }
      targetFile = rawArg;
      continue;
    }

    if (rawArg === '--') {
      positionalOnly = true;
      continue;
    }

    if (rawArg === '-') {
      if (targetFile !== undefined) {
        throw new Error(`Unexpected extra positional argument: ${sanitizeCliArgForError(rawArg, 'positional')}`);
      }
      targetFile = '-';
      continue;
    }

    const { flag, inlineValue } = splitLongFlag(rawArg);

    switch (flag) {
      case '--redact':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        redactMode = true;
        break;
      case '--json':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        jsonMode = true;
        break;
      case '--config': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        configPath = res.value;
        i = res.nextIndex;
        break;
      }
      case '-h':
      case '--help':
        printHelp();
        return 0;
      default:
        if (rawArg.startsWith('-')) {
          throw new Error(`Unknown check option: ${sanitizeCliArgForError(rawArg, 'option')}`);
        }
        if (targetFile !== undefined) {
          throw new Error(`Unexpected extra positional argument: ${sanitizeCliArgForError(rawArg, 'positional')}`);
        }
        targetFile = rawArg;
        break;
    }
  }

  if (redactMode && jsonMode) {
    throw new Error('Options --redact and --json are mutually exclusive.');
  }

  let secretOptions: SecretScanOptions | undefined;
  if (configPath) {
    const cfg = loadConfigFile(configPath);
    if (cfg.secrets && typeof cfg.secrets === 'object') {
      secretOptions = cfg.secrets;
    }
  }

  const sourceLabel = !targetFile || targetFile === '-' ? 'stdin' : targetFile;
  const inputText =
    !targetFile || targetFile === '-'
      ? await readAllStdin()
      : readFileSync(targetFile, 'utf8');

  if (redactMode) {
    const res = redactText(inputText, secretOptions);
    process.stdout.write(res.text);
    return 0;
  }

  const scanRes = scanText(inputText, secretOptions);
  const enrichedMatches = enrichMatchesWithLineCol(inputText, scanRes.matches);

  if (jsonMode) {
    process.stdout.write(
      `${JSON.stringify(
        {
          source: sourceLabel,
          matched: scanRes.matched,
          matchCount: enrichedMatches.length,
          matches: enrichedMatches,
        },
        null,
        2
      )}\n`
    );
  } else if (!scanRes.matched) {
    process.stdout.write(`OK: no secrets detected (${sourceLabel}).\n`);
  } else {
    process.stdout.write(
      `FOUND ${enrichedMatches.length} secret(s) in ${sourceLabel}:\n`
    );
    for (const m of enrichedMatches) {
      process.stdout.write(
        `  ${m.line}:${m.column} [${m.confidence}] ${m.ruleId} (${m.category})\n`
      );
    }
  }

  return scanRes.matched ? 1 : 0;
}

function parsePayloadText(rawText: string): unknown {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed) as unknown;
    } catch {
      // Fall back to scanning raw text as a string payload
      return rawText;
    }
  }
  return rawText;
}

async function runCheckLane(argv: string[]): Promise<number> {
  let sink: string | undefined;
  const paths: string[] = [];
  let cwd: string | undefined;
  let repoPath: string | undefined;
  let lane: string | undefined;
  let policyFilePath: string | undefined;
  let stackConfigPath: string | undefined;
  const restrictedSinks: string[] = [];
  const deniedLaneRoots: string[] = [];
  const deniedLanes: string[] = [];
  const allowedLaneRoots: string[] = [];
  const allowedLanes: string[] = [];
  const deniedRemotes: string[] = [];
  const allowedRemotes: string[] = [];
  let inlinePayload: string | undefined;
  let payloadFile: string | undefined;
  let useEnv = true;
  let jsonMode = false;

  for (let i = 0; i < argv.length; i++) {
    const rawArg = argv[i]!;
    const { flag, inlineValue } = splitLongFlag(rawArg);

    switch (flag) {
      case '--sink': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        sink = res.value;
        i = res.nextIndex;
        break;
      }
      case '--path': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        paths.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--cwd': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        cwd = res.value;
        i = res.nextIndex;
        break;
      }
      case '--repo-path':
      case '--repo': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        repoPath = res.value;
        i = res.nextIndex;
        break;
      }
      case '--lane': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        lane = res.value;
        i = res.nextIndex;
        break;
      }
      case '--policy': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        policyFilePath = res.value;
        i = res.nextIndex;
        break;
      }
      case '--stack-yaml':
      case '--stack-config': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        stackConfigPath = res.value;
        i = res.nextIndex;
        break;
      }
      case '--restricted-sink': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        restrictedSinks.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-root':
      case '--deny-lane-root': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        deniedLaneRoots.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-lane': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        deniedLanes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-root':
      case '--allow-lane-root': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        allowedLaneRoots.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-lane': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        allowedLanes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--deny-remote': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        deniedRemotes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--allow-remote': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        allowedRemotes.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--payload': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        inlinePayload = res.value;
        i = res.nextIndex;
        break;
      }
      case '--payload-file': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        payloadFile = res.value;
        i = res.nextIndex;
        break;
      }
      case '--no-env':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        useEnv = false;
        break;
      case '--json':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        jsonMode = true;
        break;
      case '-h':
      case '--help':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        printHelp();
        return 0;
      default:
        throw new Error(
          `Unknown check-lane option: ${sanitizeCliArgForError(rawArg, 'option')}`
        );
    }
  }

  if (inlinePayload !== undefined && payloadFile !== undefined) {
    throw new Error('Options --payload and --payload-file are mutually exclusive.');
  }

  const hasEnvPolicyFile = useEnv && Boolean(process.env.MCP_CORDON_LANE_POLICY_FILE?.trim());
  if ((!sink || !hasNonSpaceAscii(sink)) && !policyFilePath && !hasEnvPolicyFile) {
    throw new Error('Missing required option --sink <name>.');
  }

  let payload: unknown;
  if (inlinePayload !== undefined) {
    payload = parsePayloadText(inlinePayload);
  } else if (payloadFile !== undefined) {
    const rawText =
      payloadFile === '-'
        ? await readAllStdin()
        : readFileSync(payloadFile, 'utf8');
    payload = parsePayloadText(rawText);
  }

  const input: LaneCheckInput = {
    ...(sink !== undefined ? { sink } : {}),
    ...(cwd !== undefined ? { cwd } : {}),
    ...(repoPath !== undefined ? { repoPath } : {}),
    ...(lane !== undefined ? { lane } : {}),
    ...(paths.length > 0 ? { paths } : {}),
    ...(payload !== undefined ? { payload } : {}),
  };

  const policy: LaneIsolationPolicyOptions = {
    ...(sink !== undefined ? { sink } : {}),
    useEnv,
    ...(policyFilePath !== undefined ? { policyFilePath } : {}),
    ...(stackConfigPath !== undefined ? { stackConfigPath } : {}),
    ...(restrictedSinks.length > 0 ? { restrictedSinks } : {}),
    ...(deniedLaneRoots.length > 0 ? { deniedLaneRoots } : {}),
    ...(deniedLanes.length > 0 ? { deniedLanes } : {}),
    ...(allowedLaneRoots.length > 0 ? { allowedLaneRoots } : {}),
    ...(allowedLanes.length > 0 ? { allowedLanes } : {}),
    ...(deniedRemotes.length > 0 ? { deniedRemotes } : {}),
    ...(allowedRemotes.length > 0 ? { allowedRemotes } : {}),
  };

  const result = checkLaneIsolation(input, policy);

  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else if (result.allowed) {
    const laneSuffix = result.resolvedLane ? ` (lane: ${result.resolvedLane})` : '';
    const restrictionNote = result.restrictedSink ? '' : ' [non-restricted sink]';
    process.stdout.write(`ALLOW: sink=${result.sink}${laneSuffix}${restrictionNote}\n`);
  } else {
    const pathSuffix = result.matchedPath ? ` (matchedPath: ${result.matchedPath})` : '';
    const hintSuffix = result.recoveryHint ? `. Recovery hint: ${result.recoveryHint}` : '';
    process.stderr.write(
      `DENY [${result.code ?? 'LANE_ISOLATION_DENIED'}]: sink=${result.sink} - ${result.reason ?? 'Policy denied'}${pathSuffix}${hintSuffix}\n`
    );
  }

  return result.allowed ? 0 : MCP_CORDON_LANE_DENIED_EXIT_CODE;
}

async function runVerifyAudit(argv: string[]): Promise<number> {
  let hmacKeyEnv: string | undefined;
  let allowEmpty = false;
  let jsonMode = false;
  let targetFile: string | undefined;
  let positionalOnly = false;

  for (let i = 0; i < argv.length; i++) {
    const rawArg = argv[i]!;

    if (positionalOnly) {
      if (targetFile !== undefined) {
        throw new Error(`Unexpected extra positional argument: ${sanitizeCliArgForError(rawArg, 'positional')}`);
      }
      targetFile = rawArg;
      continue;
    }

    if (rawArg === '--') {
      positionalOnly = true;
      continue;
    }

    const { flag, inlineValue } = splitLongFlag(rawArg);

    switch (flag) {
      case '--hmac-key-env': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        if (!res.value.trim()) {
          throw new Error(
            'Invalid --hmac-key-env: environment variable name must not be empty.'
          );
        }
        hmacKeyEnv = res.value.trim();
        i = res.nextIndex;
        break;
      }
      case '--allow-empty':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        allowEmpty = true;
        break;
      case '--json':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        jsonMode = true;
        break;
      case '-h':
      case '--help':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        printHelp();
        return 0;
      default:
        if (rawArg.startsWith('-')) {
          throw new Error(`Unknown verify-audit option: ${sanitizeCliArgForError(rawArg, 'option')}`);
        }
        if (targetFile !== undefined) {
          throw new Error(`Unexpected extra positional argument: ${sanitizeCliArgForError(rawArg, 'positional')}`);
        }
        targetFile = rawArg;
        break;
    }
  }

  if (!targetFile || !targetFile.trim()) {
    throw new Error(
      'Missing required <ledger.jsonl> path. Usage: mcp-cordon verify-audit [--hmac-key-env <ENV_VAR>] [--json] <ledger.jsonl>'
    );
  }

  const hmacKey =
    hmacKeyEnv !== undefined ? resolveAuditHmacKeyFromEnv(hmacKeyEnv) : undefined;

  const verifyResult = verifyAuditLedger(targetFile, {
    ...(hmacKey !== undefined ? { hmacKey } : {}),
    allowEmpty,
  });

  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(verifyResult, null, 2)}\n`);
  } else if (verifyResult.valid) {
    const hmacSuffix = verifyResult.hmacVerified ? ', hmac=verified' : '';
    process.stdout.write(
      `OK: audit ledger intact (${verifyResult.recordCount} record(s), headHash=${verifyResult.headHash ?? 'none'}${hmacSuffix}).\n`
    );
  } else {
    const locSuffix =
      verifyResult.failedAtLine !== undefined
        ? ` (line ${verifyResult.failedAtLine})`
        : '';
    process.stderr.write(
      `INVALID [${verifyResult.code ?? 'TAMPERED'}]${locSuffix}: ${verifyResult.reason ?? 'Audit ledger verification failed.'}\n`
    );
  }

  return verifyResult.valid
    ? AUDIT_VERIFY_OK_EXIT_CODE
    : AUDIT_VERIFY_FAILED_EXIT_CODE;
}

async function runSkillAudit(argv: string[]): Promise<number> {
  let strict = false;
  let jsonMode = false;
  let targetPath: string | undefined;
  let maxFileBytes: number | undefined;
  let maxFiles: number | undefined;
  const allowedOutboundHosts: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const rawArg = argv[i]!;
    const { flag, inlineValue } = splitLongFlag(rawArg);

    switch (flag) {
      case '--strict':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        strict = true;
        break;
      case '--json':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        jsonMode = true;
        break;
      case '--allow-domain': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        allowedOutboundHosts.push(res.value);
        i = res.nextIndex;
        break;
      }
      case '--max-bytes': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        maxFileBytes = parseStrictPositiveInt(res.value, '--max-bytes');
        i = res.nextIndex;
        break;
      }
      case '--max-files': {
        const res = consumeOptionValue(argv, i, flag, inlineValue);
        maxFiles = parseStrictPositiveInt(res.value, '--max-files');
        i = res.nextIndex;
        break;
      }
      case '-h':
      case '--help':
        if (inlineValue !== undefined) {
          throw new Error(`Option ${flag} does not accept a value.`);
        }
        printHelp();
        return 0;
      default:
        if (rawArg.startsWith('-')) {
          throw new Error(`Unknown skill-audit option: ${sanitizeCliArgForError(rawArg, 'option')}`);
        }
        if (targetPath !== undefined) {
          throw new Error(`Unexpected extra positional argument: ${sanitizeCliArgForError(rawArg, 'positional')}`);
        }
        targetPath = rawArg;
        break;
    }
  }

  if (!targetPath || !targetPath.trim()) {
    throw new Error(
      'Missing required <path>. Usage: mcp-cordon skill-audit <path> [--strict] [--json]'
    );
  }

  const result = auditSkillPath(targetPath, {
    mode: strict ? 'strict' : 'warn',
    ...(allowedOutboundHosts.length > 0 ? { allowedOutboundHosts } : {}),
    ...(maxFileBytes !== undefined ? { maxFileBytes } : {}),
    ...(maxFiles !== undefined ? { maxFiles } : {}),
  });

  if (jsonMode) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else if (result.passed) {
    const warnSuffix =
      result.findingCount > 0 ? ` (${result.findingCount} warning(s))` : '';
    process.stdout.write(
      `OK: skill audit passed (${result.filesScanned} file(s), mode=${result.mode})${warnSuffix}.\n`
    );
    for (const f of result.findings) {
      process.stdout.write(
        `  [${f.severity}] ${f.file}:${f.line}:${f.column} ${f.ruleId}: ${f.message}\n`
      );
    }
  } else {
    process.stderr.write(
      `FAIL: skill audit found ${result.findingCount} finding(s) (highest=${result.highestSeverity}, mode=${result.mode}).\n`
    );
    for (const f of result.findings) {
      process.stderr.write(
        `  [${f.severity}] ${f.file}:${f.line}:${f.column} ${f.ruleId}: ${f.message}\n`
      );
    }
  }

  return result.passed ? SKILL_AUDIT_OK_EXIT_CODE : SKILL_AUDIT_FAILED_EXIT_CODE;
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const [command, ...rest] = argv;

  if (!command || command === '-h' || command === '--help') {
    printHelp();
    return 0;
  }

  if (command === '-v' || command === '--version') {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  if (command === 'wrap') {
    return runWrap(rest);
  }

  if (command === 'check') {
    return runCheck(rest);
  }

  if (command === 'check-lane') {
    return runCheckLane(rest);
  }

  if (command === 'verify-audit') {
    return runVerifyAudit(rest);
  }

  if (command === 'skill-audit') {
    return runSkillAudit(rest);
  }

  throw new Error(
    `Unknown command "${sanitizeCliArgForError(command, 'command')}". Run "mcp-cordon --help" for usage.`
  );
}

main()
  .then((exitCode) => {
    process.exitCode = exitCode;
  })
  .catch((err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`mcp-cordon error: ${sanitizeCliErrorMessage(msg)}\n`);
    process.exitCode = 2;
  });
