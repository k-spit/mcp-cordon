import {
  compileAllowlistRule,
  compileSecretRule,
  loadBuiltinRulesSpec,
  type CompiledAllowlistRule,
  type CompiledSecretRule,
  type RuleConfidence,
  type SecretRuleSpec,
} from './rules.js';

export type SecretActionMode = 'redact' | 'block' | 'audit';

export interface SecretMatch {
  ruleId: string;
  category: string;
  start: number;
  end: number;
  confidence: RuleConfidence;
}

export interface ScanTextResult {
  matched: boolean;
  matches: SecretMatch[];
}

export interface RedactTextResult {
  text: string;
  matched: boolean;
  matches: SecretMatch[];
}

export interface SecretScanOptions {
  /** Action mode when used with scanValue / transport / tool guards. Defaults to 'redact'. */
  mode?: SecretActionMode;
  /** Additional custom secret rules to append to the built-in ruleset. */
  extraRules?: SecretRuleSpec[];
  /** Built-in rule IDs to disable. */
  disableRules?: string[];
  /** Extra allowlist regexes (or pattern strings) that suppress matches when matching the candidate token. */
  allowPatterns?: Array<RegExp | string>;
  /** Maximum recursion depth for scanValue. Defaults to 64 (fails closed if exceeded). */
  maxDepth?: number;
}

export interface ValueSecretFinding {
  fieldPath: string;
  matches: SecretMatch[];
}

export interface ScanValueResult<T = unknown> {
  value: T;
  matched: boolean;
  findings: ValueSecretFinding[];
  totalMatches: number;
}

interface CompiledRuleSet {
  rules: CompiledSecretRule[];
  allowlist: CompiledAllowlistRule[];
  extraAllow: RegExp[];
}

let defaultCompiled: CompiledRuleSet | undefined;
let defaultUnderscoreCompiled: CompiledRuleSet | undefined;

function getDefaultCompiled(): CompiledRuleSet {
  if (!defaultCompiled) {
    const spec = loadBuiltinRulesSpec();
    defaultCompiled = {
      rules: spec.rules.map(compileSecretRule),
      allowlist: spec.allowlist.map(compileAllowlistRule),
      extraAllow: [],
    };
  }
  return defaultCompiled;
}

function toUnderscoreBoundaryRule(rule: CompiledSecretRule): CompiledSecretRule | null {
  let pat = rule.pattern;
  let changed = false;
  if (pat.startsWith('\\b')) {
    pat = `(?<![A-Za-z0-9])${pat.slice(2)}`;
    changed = true;
  }
  if (pat.endsWith('\\b')) {
    pat = `${pat.slice(0, -2)}(?![A-Za-z0-9])`;
    changed = true;
  }
  if (!changed) {
    return null;
  }
  return compileSecretRule({
    id: rule.id,
    category: rule.category,
    description: rule.description,
    pattern: pat,
    flags: rule.flags,
    confidence: rule.confidence,
    ...(rule.captureGroup !== undefined ? { captureGroup: rule.captureGroup } : {}),
    ...(rule.minEntropy !== undefined ? { minEntropy: rule.minEntropy } : {}),
    ...(rule.maskHint !== undefined ? { maskHint: rule.maskHint } : {}),
  });
}

function buildUnderscoreRuleSet(
  baseRuleSet: CompiledRuleSet,
  isDefault: boolean
): CompiledRuleSet {
  if (isDefault) {
    if (!defaultUnderscoreCompiled) {
      const rules: CompiledSecretRule[] = [];
      for (const r of baseRuleSet.rules) {
        const converted = toUnderscoreBoundaryRule(r);
        if (converted) {
          rules.push(converted);
        }
      }
      defaultUnderscoreCompiled = {
        rules,
        allowlist: baseRuleSet.allowlist,
        extraAllow: baseRuleSet.extraAllow,
      };
    }
    return defaultUnderscoreCompiled;
  }

  const rules: CompiledSecretRule[] = [];
  for (const r of baseRuleSet.rules) {
    const converted = toUnderscoreBoundaryRule(r);
    if (converted) {
      rules.push(converted);
    }
  }
  return {
    rules,
    allowlist: baseRuleSet.allowlist,
    extraAllow: baseRuleSet.extraAllow,
  };
}

function buildRuleSet(options?: SecretScanOptions): CompiledRuleSet {
  const base = getDefaultCompiled();
  const hasCustom =
    Boolean(options?.extraRules?.length) ||
    Boolean(options?.disableRules?.length) ||
    Boolean(options?.allowPatterns?.length);

  if (!hasCustom) {
    return base;
  }

  const disabled = new Set(options?.disableRules ?? []);
  const rules: CompiledSecretRule[] = base.rules.filter(
    (r) => !disabled.has(r.id)
  );

  if (options?.extraRules) {
    for (const extra of options.extraRules) {
      if (!disabled.has(extra.id)) {
        rules.push(compileSecretRule(extra));
      }
    }
  }

  const extraAllow: RegExp[] = [];
  if (options?.allowPatterns) {
    for (const pattern of options.allowPatterns) {
      if (pattern instanceof RegExp) {
        extraAllow.push(
          new RegExp(pattern.source, pattern.flags.replace(/[gy]/g, ''))
        );
      } else {
        extraAllow.push(new RegExp(pattern));
      }
    }
  }

  return {
    rules,
    allowlist: base.allowlist,
    extraAllow,
  };
}

/**
 * Computes Shannon entropy (bits per character) of a string.
 */
export function shannonEntropy(input: string): number {
  const len = input.length;
  if (len === 0) return 0;

  const counts = new Map<string, number>();
  for (let i = 0; i < len; i++) {
    const ch = input[i]!;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isAllowlisted(
  candidate: string,
  rule: CompiledSecretRule,
  ruleset: CompiledRuleSet
): boolean {
  for (const allow of ruleset.allowlist) {
    if (allow.scope === 'contextual' && !rule.contextual) {
      continue;
    }
    if (allow.regex.test(candidate)) {
      return true;
    }
  }
  for (const extra of ruleset.extraAllow) {
    if (extra.test(candidate)) {
      return true;
    }
  }
  return false;
}

function confidenceRank(c: RuleConfidence): number {
  switch (c) {
    case 'high':
      return 3;
    case 'medium':
      return 2;
    case 'low':
      return 1;
  }
}

/**
 * Resolves overlapping matches deterministically:
 * - Prefer earlier start offset
 * - On equal start, prefer higher confidence, then longer match, then lexical ruleId
 * - Merge any overlapping span into the union [prev.start, max(prev.end, match.end)]
 *   so trailing secret characters can never leak, promoting higher-confidence rule metadata.
 */
function resolveOverlaps(rawMatches: SecretMatch[]): SecretMatch[] {
  if (rawMatches.length <= 1) {
    return rawMatches;
  }

  const sorted = [...rawMatches].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const confDiff = confidenceRank(b.confidence) - confidenceRank(a.confidence);
    if (confDiff !== 0) return confDiff;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const accepted: SecretMatch[] = [];
  for (const match of sorted) {
    const prev = accepted[accepted.length - 1];
    if (!prev || match.start >= prev.end) {
      accepted.push({ ...match });
    } else {
      if (match.end > prev.end) {
        prev.end = match.end;
      }
      if (confidenceRank(match.confidence) > confidenceRank(prev.confidence)) {
        prev.ruleId = match.ruleId;
        prev.category = match.category;
        prev.confidence = match.confidence;
      }
    }
  }

  return accepted;
}

function scanTextWithRuleSet(
  text: string,
  ruleset: CompiledRuleSet
): ScanTextResult {
  if (!text) {
    return { matched: false, matches: [] };
  }

  const rawMatches: SecretMatch[] = [];

  for (const rule of ruleset.rules) {
    // Always reset lastIndex on shared regex instances before executing.
    rule.regex.lastIndex = 0;
    let execMatch: RegExpExecArray | null;

    while ((execMatch = rule.regex.exec(text)) !== null) {
      if (execMatch[0].length === 0) {
        rule.regex.lastIndex++;
        continue;
      }

      let start = execMatch.index;
      let end = start + execMatch[0].length;
      let candidate = execMatch[0];

      if (rule.captureGroup !== undefined && rule.captureGroup > 0) {
        const groupText = execMatch[rule.captureGroup];
        const groupIndices = execMatch.indices?.[rule.captureGroup];
        if (groupText === undefined || !groupIndices) {
          continue;
        }
        candidate = groupText;
        start = groupIndices[0];
        end = groupIndices[1];
      }

      if (
        rule.minEntropy !== undefined &&
        shannonEntropy(candidate) < rule.minEntropy
      ) {
        continue;
      }

      if (isAllowlisted(candidate, rule, ruleset)) {
        continue;
      }

      rawMatches.push({
        ruleId: rule.id,
        category: rule.category,
        start,
        end,
        confidence: rule.confidence,
      });
    }
  }

  const matches = resolveOverlaps(rawMatches);
  return {
    matched: matches.length > 0,
    matches,
  };
}

function redactTextWithRuleSet(
  text: string,
  ruleset: CompiledRuleSet
): RedactTextResult {
  const { matched, matches } = scanTextWithRuleSet(text, ruleset);
  if (!matched) {
    return { text, matched: false, matches: [] };
  }

  let out = '';
  let cursor = 0;
  for (const match of matches) {
    if (match.start > cursor) {
      out += text.slice(cursor, match.start);
    }
    out += `[REDACTED:${match.ruleId}]`;
    cursor = match.end;
  }
  if (cursor < text.length) {
    out += text.slice(cursor);
  }

  return {
    text: out,
    matched: true,
    matches,
  };
}

/**
 * Scans a string for secrets. Never returns the raw secret value in the match metadata.
 */
export function scanText(
  text: string,
  options?: SecretScanOptions
): ScanTextResult {
  if (!text) {
    return { matched: false, matches: [] };
  }
  return scanTextWithRuleSet(text, buildRuleSet(options));
}

/**
 * Replaces detected secrets in a string with `[REDACTED:<ruleId>]`.
 * Surrounding text is preserved cleanly and overlapping matches are handled deterministically.
 */
export function redactText(
  text: string,
  options?: SecretScanOptions
): RedactTextResult {
  if (!text) {
    return { text, matched: false, matches: [] };
  }
  return redactTextWithRuleSet(text, buildRuleSet(options));
}

/**
 * Linear-time O(N) two-pass secret redaction that also catches tokens immediately bounded
 * by `_` (e.g. `tool_ghp_...` or `leak_ghp_..._v2.txt`) where `\b` does not trigger because
 * `_` is a regex word character. Never runs per-`_` loops.
 */
export function redactTextWithUnderscoreBoundaries(
  text: string,
  options?: SecretScanOptions
): RedactTextResult {
  if (!text) {
    return { text, matched: false, matches: [] };
  }
  const hasCustom =
    Boolean(options?.extraRules?.length) ||
    Boolean(options?.disableRules?.length) ||
    Boolean(options?.allowPatterns?.length);
  const baseRuleSet = buildRuleSet(options);
  const pass1 = scanTextWithRuleSet(text, baseRuleSet);

  let mergedMatches = pass1.matches;
  if (text.includes('_')) {
    const underscoreRuleSet = buildUnderscoreRuleSet(baseRuleSet, !hasCustom);
    const pass2 = scanTextWithRuleSet(text, underscoreRuleSet);
    if (pass2.matched) {
      mergedMatches = resolveOverlaps([...pass1.matches, ...pass2.matches]);
    }
  }

  if (mergedMatches.length === 0) {
    return { text, matched: false, matches: [] };
  }

  let out = '';
  let cursor = 0;
  for (const match of mergedMatches) {
    if (match.start > cursor) {
      out += text.slice(cursor, match.start);
    }
    out += `[REDACTED:${match.ruleId}]`;
    cursor = match.end;
  }
  if (cursor < text.length) {
    out += text.slice(cursor);
  }

  return {
    text: out,
    matched: true,
    matches: mergedMatches,
  };
}

const DEFAULT_MAX_SCAN_DEPTH = 64;

function defineSafeProperty(
  target: object,
  key: string,
  value: unknown
): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function defineNonEnumerableProperty(
  target: object,
  key: string,
  value: unknown
): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: false,
    configurable: true,
  });
}

function safeGetProperty(obj: object, key: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: (obj as Record<string, unknown>)[key] };
  } catch {
    return { ok: false };
  }
}

/**
 * Cycle-safe, depth-bounded recursive walker that scans or redacts secrets across strings,
 * object keys, arrays, plain objects, Maps, Sets, URLs, Buffers/Uint8Arrays, and Error/AggregateError instances.
 *
 * - `'redact'`: returns a cloned structure with detected secret substrings replaced by `[REDACTED:<ruleId>]`.
 * - `'block'` / `'audit'`: returns the original value untouched along with findings (without raw secret values).
 */
export function scanValue<T>(
  value: T,
  options?: SecretScanOptions
): ScanValueResult<T> {
  const mode: SecretActionMode = options?.mode ?? 'redact';
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_SCAN_DEPTH;
  const ruleset = buildRuleSet(options);
  const findings: ValueSecretFinding[] = [];
  let totalMatches = 0;

  // For 'redact', map original object references to cloned copies to preserve cycles safely.
  // For 'block' / 'audit', track visited objects in a WeakSet.
  const seenAudit = new WeakSet<object>();
  const clonedRefs = new WeakMap<object, unknown>();

  function scanKeyLabel(
    key: string,
    parentPath: string
  ): { safeLabel: string; outKey: string } {
    const keyRes = redactTextWithRuleSet(key, ruleset);
    const safeLabel = keyRes.matched ? keyRes.text : key;
    if (keyRes.matched) {
      findings.push({
        fieldPath: parentPath ? `${parentPath}.${safeLabel}` : safeLabel,
        matches: keyRes.matches,
      });
      totalMatches += keyRes.matches.length;
    }
    return {
      safeLabel,
      outKey: mode === 'redact' ? safeLabel : key,
    };
  }

  function walk(node: unknown, fieldPath: string, depth: number): unknown {
    if (typeof node === 'string') {
      if (mode === 'redact') {
        const res = redactTextWithRuleSet(node, ruleset);
        if (res.matched) {
          findings.push({ fieldPath, matches: res.matches });
          totalMatches += res.matches.length;
        }
        return res.text;
      } else {
        const res = scanTextWithRuleSet(node, ruleset);
        if (res.matched) {
          findings.push({ fieldPath, matches: res.matches });
          totalMatches += res.matches.length;
        }
        return node;
      }
    }

    if (node === null || typeof node !== 'object') {
      return node;
    }

    if (depth > maxDepth) {
      findings.push({
        fieldPath,
        matches: [
          {
            ruleId: 'max_scan_depth_exceeded',
            category: 'generic',
            start: 0,
            end: 0,
            confidence: 'high',
          },
        ],
      });
      totalMatches += 1;
      return mode === 'redact' ? '[REDACTED:max_scan_depth_exceeded]' : node;
    }

    if (mode === 'redact') {
      if (clonedRefs.has(node)) {
        return clonedRefs.get(node);
      }
    } else {
      if (seenAudit.has(node)) {
        return node;
      }
      seenAudit.add(node);
    }

    if (
      node instanceof Date ||
      node instanceof RegExp ||
      (typeof AbortSignal !== 'undefined' && node instanceof AbortSignal)
    ) {
      return node;
    }

    if (node instanceof URL) {
      const hrefRes =
        mode === 'redact'
          ? redactTextWithRuleSet(node.href, ruleset)
          : scanTextWithRuleSet(node.href, ruleset);
      if (hrefRes.matched) {
        findings.push({ fieldPath, matches: hrefRes.matches });
        totalMatches += hrefRes.matches.length;
        if (mode === 'redact') {
          const redactedHref = (hrefRes as RedactTextResult).text;
          try {
            return new URL(redactedHref);
          } catch {
            return redactedHref;
          }
        }
      }
      return node;
    }

    if (Buffer.isBuffer(node) || node instanceof Uint8Array) {
      const decoded = Buffer.from(
        node.buffer,
        node.byteOffset,
        node.byteLength
      ).toString('utf8');
      if (mode === 'redact') {
        const res = redactTextWithRuleSet(decoded, ruleset);
        if (res.matched) {
          findings.push({ fieldPath, matches: res.matches });
          totalMatches += res.matches.length;
          return Buffer.isBuffer(node)
            ? Buffer.from(res.text, 'utf8')
            : new TextEncoder().encode(res.text);
        }
        return node;
      } else {
        const res = scanTextWithRuleSet(decoded, ruleset);
        if (res.matched) {
          findings.push({ fieldPath, matches: res.matches });
          totalMatches += res.matches.length;
        }
        return node;
      }
    }

    if (node instanceof Map) {
      if (mode === 'redact') {
        const outMap = new Map<unknown, unknown>();
        clonedRefs.set(node, outMap);
        let idx = 0;
        for (const [k, v] of node.entries()) {
          const keyPath = fieldPath ? `${fieldPath}.<key:${idx}>` : `<key:${idx}>`;
          const valPath = fieldPath ? `${fieldPath}.<val:${idx}>` : `<val:${idx}>`;
          const walkedKey = walk(k, keyPath, depth + 1);
          const walkedVal = walk(v, valPath, depth + 1);
          outMap.set(walkedKey, walkedVal);
          idx++;
        }
        return outMap;
      } else {
        let idx = 0;
        for (const [k, v] of node.entries()) {
          const keyPath = fieldPath ? `${fieldPath}.<key:${idx}>` : `<key:${idx}>`;
          const valPath = fieldPath ? `${fieldPath}.<val:${idx}>` : `<val:${idx}>`;
          walk(k, keyPath, depth + 1);
          walk(v, valPath, depth + 1);
          idx++;
        }
        return node;
      }
    }

    if (node instanceof Set) {
      if (mode === 'redact') {
        const outSet = new Set<unknown>();
        clonedRefs.set(node, outSet);
        let idx = 0;
        for (const item of node.values()) {
          const itemPath = fieldPath ? `${fieldPath}[${idx}]` : `[${idx}]`;
          outSet.add(walk(item, itemPath, depth + 1));
          idx++;
        }
        return outSet;
      } else {
        let idx = 0;
        for (const item of node.values()) {
          const itemPath = fieldPath ? `${fieldPath}[${idx}]` : `[${idx}]`;
          walk(item, itemPath, depth + 1);
          idx++;
        }
        return node;
      }
    }

    if (node instanceof Error) {
      const nameProp = safeGetProperty(node, 'name');
      const msgProp = safeGetProperty(node, 'message');
      const stackProp = safeGetProperty(node, 'stack');
      const rawName = nameProp.ok && typeof nameProp.value === 'string' ? nameProp.value : 'Error';
      const rawMessage = msgProp.ok && typeof msgProp.value === 'string' ? msgProp.value : '';
      const rawStack = stackProp.ok && typeof stackProp.value === 'string' ? stackProp.value : undefined;
      const isAggregate =
        typeof AggregateError !== 'undefined' && node instanceof AggregateError;

      if (mode === 'redact') {
        const nameRes = redactTextWithRuleSet(rawName, ruleset);
        if (nameRes.matched) {
          findings.push({
            fieldPath: fieldPath ? `${fieldPath}.name` : 'name',
            matches: nameRes.matches,
          });
          totalMatches += nameRes.matches.length;
        }

        const msgRes = redactTextWithRuleSet(rawMessage, ruleset);
        if (msgRes.matched) {
          findings.push({
            fieldPath: fieldPath ? `${fieldPath}.message` : 'message',
            matches: msgRes.matches,
          });
          totalMatches += msgRes.matches.length;
        }

        const clonedErr: Error = isAggregate
          ? new AggregateError([], msgRes.text)
          : new Error(msgRes.text);
        const proto = Object.getPrototypeOf(node);
        if (proto && proto !== Object.getPrototypeOf(clonedErr)) {
          try {
            Object.setPrototypeOf(clonedErr, proto);
          } catch {
            // Ignore non-extensible prototype issues.
          }
        }
        defineNonEnumerableProperty(clonedErr, 'name', nameRes.text);
        clonedRefs.set(node, clonedErr);

        if (rawStack !== undefined) {
          const stackRes = redactTextWithRuleSet(rawStack, ruleset);
          if (stackRes.matched) {
            findings.push({
              fieldPath: fieldPath ? `${fieldPath}.stack` : 'stack',
              matches: stackRes.matches,
            });
            totalMatches += stackRes.matches.length;
          }
          defineNonEnumerableProperty(clonedErr, 'stack', stackRes.text);
        }

        const errorsProp = isAggregate ? safeGetProperty(node, 'errors') : undefined;
        if (errorsProp?.ok && Array.isArray(errorsProp.value)) {
          const aggErrors = errorsProp.value;
          defineNonEnumerableProperty(
            clonedErr,
            'errors',
            aggErrors.map((sub, i) =>
              walk(
                sub,
                fieldPath ? `${fieldPath}.errors[${i}]` : `errors[${i}]`,
                depth + 1
              )
            )
          );
        }

        const causeProp = safeGetProperty(node, 'cause');
        if (causeProp.ok && causeProp.value !== undefined) {
          defineNonEnumerableProperty(
            clonedErr,
            'cause',
            walk(
              causeProp.value,
              fieldPath ? `${fieldPath}.cause` : 'cause',
              depth + 1
            )
          );
        }

        for (const key of Object.keys(node)) {
          if (key === 'name' || key === 'message' || key === 'stack' || key === 'cause' || key === 'errors') {
            continue;
          }
          const prop = safeGetProperty(node, key);
          if (!prop.ok) continue;
          const { safeLabel, outKey } = scanKeyLabel(key, fieldPath);
          const childPath = fieldPath ? `${fieldPath}.${safeLabel}` : safeLabel;
          defineSafeProperty(clonedErr, outKey, walk(prop.value, childPath, depth + 1));
        }

        return clonedErr;
      } else {
        walk(rawName, fieldPath ? `${fieldPath}.name` : 'name', depth + 1);
        walk(rawMessage, fieldPath ? `${fieldPath}.message` : 'message', depth + 1);
        if (rawStack !== undefined) {
          walk(rawStack, fieldPath ? `${fieldPath}.stack` : 'stack', depth + 1);
        }
        if (isAggregate && Array.isArray((node as AggregateError).errors)) {
          const aggErrors = (node as AggregateError).errors;
          for (let i = 0; i < aggErrors.length; i++) {
            walk(
              aggErrors[i],
              fieldPath ? `${fieldPath}.errors[${i}]` : `errors[${i}]`,
              depth + 1
            );
          }
        }
        const causeProp = safeGetProperty(node, 'cause');
        if (causeProp.ok && causeProp.value !== undefined) {
          walk(
            causeProp.value,
            fieldPath ? `${fieldPath}.cause` : 'cause',
            depth + 1
          );
        }
        for (const key of Object.keys(node)) {
          if (key === 'name' || key === 'message' || key === 'stack' || key === 'cause' || key === 'errors') {
            continue;
          }
          const prop = safeGetProperty(node, key);
          if (!prop.ok) continue;
          const { safeLabel } = scanKeyLabel(key, fieldPath);
          const childPath = fieldPath ? `${fieldPath}.${safeLabel}` : safeLabel;
          walk(prop.value, childPath, depth + 1);
        }
        return node;
      }
    }

    if (Array.isArray(node)) {
      if (mode === 'redact') {
        const out: unknown[] = new Array(node.length);
        clonedRefs.set(node, out);
        for (let i = 0; i < node.length; i++) {
          const childPath = fieldPath ? `${fieldPath}[${i}]` : `[${i}]`;
          out[i] = walk(node[i], childPath, depth + 1);
        }
        return out;
      } else {
        for (let i = 0; i < node.length; i++) {
          const childPath = fieldPath ? `${fieldPath}[${i}]` : `[${i}]`;
          walk(node[i], childPath, depth + 1);
        }
        return node;
      }
    }

    const keys = Object.keys(node);
    if (mode === 'redact') {
      const out: Record<string, unknown> = {};
      clonedRefs.set(node, out);
      for (const key of keys) {
        const prop = safeGetProperty(node, key);
        if (!prop.ok) continue;
        const { safeLabel, outKey } = scanKeyLabel(key, fieldPath);
        const childPath = fieldPath ? `${fieldPath}.${safeLabel}` : safeLabel;
        defineSafeProperty(out, outKey, walk(prop.value, childPath, depth + 1));
      }
      return out;
    } else {
      for (const key of keys) {
        const prop = safeGetProperty(node, key);
        if (!prop.ok) continue;
        const { safeLabel } = scanKeyLabel(key, fieldPath);
        const childPath = fieldPath ? `${fieldPath}.${safeLabel}` : safeLabel;
        walk(prop.value, childPath, depth + 1);
      }
      return node;
    }
  }

  const outValue = walk(value, '', 0) as T;
  return {
    value: mode === 'redact' ? outValue : value,
    matched: totalMatches > 0,
    findings,
    totalMatches,
  };
}
