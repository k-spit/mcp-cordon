import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export type RuleConfidence = 'high' | 'medium' | 'low';

export interface SecretRuleSpec {
  id: string;
  category: string;
  description: string;
  pattern: string;
  flags: string;
  confidence: RuleConfidence;
  captureGroup?: number;
  minEntropy?: number;
  maskHint?: string;
}

export interface AllowlistRuleSpec {
  id: string;
  description: string;
  pattern: string;
  flags: string;
  scope?: 'all' | 'contextual';
}

export interface RulesSpecV1 {
  schemaVersion: 1;
  description?: string;
  rules: SecretRuleSpec[];
  allowlist: AllowlistRuleSpec[];
}

export interface CompiledSecretRule extends SecretRuleSpec {
  regex: RegExp;
  contextual: boolean;
}

export interface CompiledAllowlistRule extends AllowlistRuleSpec {
  regex: RegExp;
  scope: 'all' | 'contextual';
}

declare const __BUNDLED_RULES_V1__: RulesSpecV1 | undefined;

let cachedSpec: RulesSpecV1 | undefined;

function ensureFlags(flags: string, required: string): string {
  let out = flags;
  for (const ch of required) {
    if (!out.includes(ch)) {
      out += ch;
    }
  }
  return out;
}

function resolveSpecFromDisk(): RulesSpecV1 {
  const currentDir =
    typeof __dirname === 'string'
      ? __dirname
      : dirname(fileURLToPath(import.meta.url));

  const candidates = [
    resolve(currentDir, './rules.v1.json'),
    resolve(currentDir, '../dist/rules.v1.json'),
    resolve(currentDir, '../../../spec/rules.v1.json'),
    resolve(process.cwd(), 'spec/rules.v1.json'),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      const parsed = JSON.parse(readFileSync(candidate, 'utf8')) as RulesSpecV1;
      validateRulesSpec(parsed);
      return parsed;
    }
  }

  throw new Error(
    'mcp-cordon: unable to locate bundled rules.v1.json specification.'
  );
}

export function validateRulesSpec(spec: unknown): asserts spec is RulesSpecV1 {
  if (!spec || typeof spec !== 'object') {
    throw new Error('mcp-cordon: rules specification must be an object.');
  }
  const obj = spec as Record<string, unknown>;
  if (obj.schemaVersion !== 1) {
    throw new Error(
      `mcp-cordon: unsupported rules schemaVersion: ${String(obj.schemaVersion)}`
    );
  }
  if (!Array.isArray(obj.rules) || !Array.isArray(obj.allowlist)) {
    throw new Error('mcp-cordon: rules spec must contain rules and allowlist arrays.');
  }
}

/**
 * Loads the canonical v1 secret detection ruleset without external runtime dependencies.
 * In built npm artifacts the ruleset is inlined at build time; in repo dev/test mode it reads spec/rules.v1.json directly.
 */
export function loadBuiltinRulesSpec(): RulesSpecV1 {
  if (cachedSpec) {
    return cachedSpec;
  }
  if (typeof __BUNDLED_RULES_V1__ !== 'undefined') {
    validateRulesSpec(__BUNDLED_RULES_V1__);
    cachedSpec = __BUNDLED_RULES_V1__;
    return cachedSpec;
  }
  cachedSpec = resolveSpecFromDisk();
  return cachedSpec;
}

export function compileSecretRule(rule: SecretRuleSpec): CompiledSecretRule {
  // 'g' for iterative matching, 'd' (hasIndices, Node >= 16) for exact capture group offsets.
  const flags = ensureFlags(rule.flags || '', 'gd');
  return {
    ...rule,
    regex: new RegExp(rule.pattern, flags),
    contextual: rule.confidence !== 'high',
  };
}

export function compileAllowlistRule(
  rule: AllowlistRuleSpec
): CompiledAllowlistRule {
  const flags = (rule.flags || '').replace(/[gy]/g, '');
  return {
    ...rule,
    regex: new RegExp(rule.pattern, flags),
    scope: rule.scope ?? 'contextual',
  };
}
