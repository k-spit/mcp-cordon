import type { LaneIsolationPolicyOptions } from './lanes.js';
import type { PathPolicyOptions } from './paths.js';
import type { SecretScanOptions } from './secrets.js';

export const MCP_CORDON_BLOCKED_CODE = -32001;

export type ViolationCategory =
  | 'secret'
  | 'path'
  | 'project'
  | 'tool'
  | 'size'
  | 'egress'
  | 'download'
  | 'injection'
  | 'lane';
export type ViolationDirection = 'inbound' | 'outbound' | 'error';
export type ViolationAction = 'blocked' | 'redacted' | 'truncated' | 'audited';

/**
 * Zero-secret telemetry event emitted whenever mcp-cordon detects or enforces a policy rule.
 * Strictly never contains raw secret strings or matched credential material.
 */
export interface ViolationEvent {
  ruleId: string;
  category: ViolationCategory;
  direction: ViolationDirection;
  action: ViolationAction;
  method?: string;
  toolName?: string;
  fieldPath?: string;
  matchCount: number;
  timestamp: string;
}

export interface ToolPolicyOptions {
  /** Allowlist of permitted tool names or glob patterns (e.g. ['read_*', 'search']). */
  allow?: string[];
  /** Denylist of blocked tool names or glob patterns (e.g. ['delete_*', 'exec']). Always takes precedence over allow. */
  deny?: string[];
  /** Maximum serialized UTF-8 byte length of outbound tool/resource result payloads. */
  maxResponseBytes?: number;
  /** Action to take when a response exceeds maxResponseBytes. Defaults to 'truncate'. */
  onOversize?: 'truncate' | 'block';
}

export interface GuardOptions {
  /** Secret scanning & redaction configuration. Defaults to `{ mode: 'redact' }`. Set `false` to disable. */
  secrets?: SecretScanOptions | false;
  /** Path confinement, deny globs, and excluded projects. Defaults to `{ useDefaultDenyGlobs: true }`. Set `false` to disable. */
  paths?: PathPolicyOptions | false;
  /** Shorthand for `paths.excludeProjects` (merged if both are provided). */
  excludeProjects?: string[];
  /** Tool allow/deny and outbound response size caps. */
  tools?: ToolPolicyOptions;
  /** Fail-closed repo-lane & sink isolation policy. */
  lanes?: LaneIsolationPolicyOptions;
  /** Telemetry callback invoked on every security finding or enforcement action. */
  onViolation?: (event: ViolationEvent) => void;
}

export interface ToolPolicyCheckResult {
  allowed: boolean;
  ruleId?: string;
}

export interface OversizeCheckResult<T = unknown> {
  exceeded: boolean;
  action?: 'truncated' | 'blocked';
  byteLength: number;
  payload: T;
}

/**
 * Compiles a tool-name glob (supporting `*` and `?`) into a ReDoS-safe RegExp.
 */
export function toolGlobToRegExp(pattern: string): RegExp {
  // Collapse consecutive `*` wildcards to prevent exponential backtracking.
  const collapsed = pattern.replace(/\*+/g, '*');
  let regex = '^';
  for (let i = 0; i < collapsed.length; i++) {
    const ch = collapsed[i]!;
    if (ch === '*') {
      regex += '.*';
    } else if (ch === '?') {
      regex += '.';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regex += '\\' + ch;
    } else {
      regex += ch;
    }
  }
  regex += '$';
  return new RegExp(regex);
}

/**
 * Checks whether a tool name is permitted by the configured allow/deny policy.
 * `deny` always takes precedence over `allow`.
 */
export function checkToolPolicy(
  toolName: string,
  policy?: ToolPolicyOptions
): ToolPolicyCheckResult {
  if (!policy) {
    return { allowed: true };
  }

  if (policy.deny && policy.deny.length > 0) {
    for (const pattern of policy.deny) {
      if (toolGlobToRegExp(pattern).test(toolName)) {
        return {
          allowed: false,
          ruleId: `tool_denied:${pattern}`,
        };
      }
    }
  }

  if (policy.allow && policy.allow.length > 0) {
    const allowed = policy.allow.some((pattern) =>
      toolGlobToRegExp(pattern).test(toolName)
    );
    if (!allowed) {
      return {
        allowed: false,
        ruleId: 'tool_not_in_allowlist',
      };
    }
  }

  return { allowed: true };
}

export function createViolationEvent(
  event: Omit<ViolationEvent, 'timestamp'>
): ViolationEvent {
  return {
    ...event,
    timestamp: new Date().toISOString(),
  };
}

export function emitViolation(
  options: GuardOptions | undefined,
  event: Omit<ViolationEvent, 'timestamp'>
): ViolationEvent {
  const fullEvent = createViolationEvent(event);
  if (options?.onViolation) {
    try {
      options.onViolation(fullEvent);
    } catch {
      // Never let a user telemetry callback crash or bypass enforcement.
    }
  }
  return fullEvent;
}

export function createBlockedJsonRpcError(
  ruleId: string,
  data?: unknown
): {
  code: number;
  message: string;
  data?: unknown;
} {
  return data !== undefined
    ? {
        code: MCP_CORDON_BLOCKED_CODE,
        message: `Blocked by mcp-cordon policy (rule: ${ruleId})`,
        data,
      }
    : {
        code: MCP_CORDON_BLOCKED_CODE,
        message: `Blocked by mcp-cordon policy (rule: ${ruleId})`,
      };
}

export function resolveEffectivePathOptions(
  options?: GuardOptions
): PathPolicyOptions | undefined {
  if (options?.paths === false) {
    if (options.excludeProjects && options.excludeProjects.length > 0) {
      return {
        useDefaultDenyGlobs: false,
        excludeProjects: [...options.excludeProjects],
      };
    }
    return undefined;
  }

  const base: PathPolicyOptions = options?.paths
    ? { ...options.paths }
    : { useDefaultDenyGlobs: true };

  if (options?.excludeProjects && options.excludeProjects.length > 0) {
    base.excludeProjects = [
      ...(base.excludeProjects ?? []),
      ...options.excludeProjects,
    ];
  }

  return base;
}

export function resolveEffectiveSecretOptions(
  options?: GuardOptions
): SecretScanOptions | undefined {
  if (options?.secrets === false) {
    return undefined;
  }
  return {
    mode: 'redact',
    ...(options?.secrets ?? {}),
  };
}

function sliceSafeSurrogate(str: string, len: number): string {
  if (len <= 0) return '';
  let sliced = str.slice(0, len);
  const lastCode = sliced.charCodeAt(sliced.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    sliced = sliced.slice(0, -1);
  }
  return sliced;
}

function safeJsonByteLength(value: unknown): number {
  try {
    const serialized = JSON.stringify(value);
    return serialized ? Buffer.byteLength(serialized, 'utf8') : 0;
  } catch {
    return Number.MAX_SAFE_INTEGER;
  }
}

/**
 * Binary-searches the longest UTF-8 / surrogate-safe prefix of `sourceText`
 * such that `safeJsonByteLength(buildPayload(prefix)) <= maxBytes`.
 * Returns `null` if even the empty prefix exceeds `maxBytes`.
 */
function fitPrefixToJsonBytes(
  sourceText: string,
  maxBytes: number,
  buildPayload: (prefix: string) => unknown
): string | null {
  if (safeJsonByteLength(buildPayload('')) > maxBytes) {
    return null;
  }
  if (safeJsonByteLength(buildPayload(sourceText)) <= maxBytes) {
    return sourceText;
  }

  let low = 0;
  let high = sourceText.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    const candidate = sliceSafeSurrogate(sourceText, mid);
    if (safeJsonByteLength(buildPayload(candidate)) <= maxBytes) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return sliceSafeSurrogate(sourceText, low);
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Checks outbound response payload size against `maxResponseBytes` (measured as serialized UTF-8 JSON bytes)
 * and either signals a block or cleanly truncates MCP tool, resource, or prompt result payloads.
 * Fails over to `action: 'blocked'` when the payload shape cannot fit validly under `maxResponseBytes`.
 */
export function enforceResponseSize<T>(
  payload: T,
  maxResponseBytes: number | undefined,
  onOversize: 'truncate' | 'block' = 'truncate'
): OversizeCheckResult<T> {
  if (maxResponseBytes === undefined || maxResponseBytes <= 0) {
    return {
      exceeded: false,
      byteLength: 0,
      payload,
    };
  }

  const byteLength = safeJsonByteLength(payload);
  if (byteLength <= maxResponseBytes) {
    return {
      exceeded: false,
      byteLength,
      payload,
    };
  }

  if (onOversize === 'block') {
    return {
      exceeded: true,
      action: 'blocked',
      byteLength,
      payload,
    };
  }

  const notice = `\n[TRUNCATED by mcp-cordon: response exceeded ${maxResponseBytes} bytes]`;
  const shortNotice = '[TRUNCATED by mcp-cordon]';

  // Case 1: MCP CallToolResult-shaped object with `content: [...]`
  if (isPlainRecord(payload) && Array.isArray(payload.content)) {
    const obj = payload;
    const items = obj.content as unknown[];

    const minimalBase: Record<string, unknown> =
      typeof obj.isError === 'boolean' ? { isError: obj.isError, content: [] } : { content: [] };
    let base: Record<string, unknown> = { ...obj, content: [] };
    delete base.structuredContent;

    // Pick marker and drop oversized top-level metadata (`_meta`, extra keys) if needed to fit.
    let marker = notice;
    if (
      safeJsonByteLength({ ...base, content: [{ type: 'text', text: notice.trimStart() }] }) >
      maxResponseBytes
    ) {
      if (
        safeJsonByteLength({ ...minimalBase, content: [{ type: 'text', text: notice.trimStart() }] }) <=
        maxResponseBytes
      ) {
        base = minimalBase;
      } else if (
        safeJsonByteLength({ ...base, content: [{ type: 'text', text: shortNotice }] }) <=
        maxResponseBytes
      ) {
        marker = shortNotice;
      } else if (
        safeJsonByteLength({ ...minimalBase, content: [{ type: 'text', text: shortNotice }] }) <=
        maxResponseBytes
      ) {
        base = minimalBase;
        marker = shortNotice;
      } else {
        return {
          exceeded: true,
          action: 'blocked',
          byteLength,
          payload,
        };
      }
    }

    const noticeItem = { type: 'text', text: marker.trimStart() };
    const truncatedContent: unknown[] = [];
    let appendedNotice = false;

    for (let idx = 0; idx < items.length; idx++) {
      const item = items[idx];
      const hasMore = idx < items.length - 1;

      if (isPlainRecord(item) && item.type === 'text' && typeof item.text === 'string') {
        const withFullAndRoom = hasMore
          ? { ...base, content: [...truncatedContent, item, noticeItem] }
          : { ...base, content: [...truncatedContent, item] };
        if (safeJsonByteLength(withFullAndRoom) <= maxResponseBytes) {
          truncatedContent.push({ ...item });
          continue;
        }

        // Try truncating text keeping item fields first, then stripping annotations/_meta if needed.
        const candidateBases: Array<Record<string, unknown>> = [
          { ...item },
          { type: 'text', text: '' },
        ];
        let fittedItem: Record<string, unknown> | null = null;
        for (const itemBase of candidateBases) {
          const prefix = fitPrefixToJsonBytes(
            item.text,
            maxResponseBytes,
            (p) => ({
              ...base,
              content: [...truncatedContent, { ...itemBase, text: `${p}${marker}` }],
            })
          );
          if (prefix !== null) {
            fittedItem = { ...itemBase, text: `${prefix}${marker}` };
            break;
          }
        }

        if (fittedItem) {
          truncatedContent.push(fittedItem);
          appendedNotice = true;
        } else if (
          safeJsonByteLength({ ...base, content: [...truncatedContent, noticeItem] }) <=
          maxResponseBytes
        ) {
          truncatedContent.push(noticeItem);
          appendedNotice = true;
        }
        break;
      } else {
        const withItemAndNotice = {
          ...base,
          content: [...truncatedContent, item, noticeItem],
        };
        if (safeJsonByteLength(withItemAndNotice) <= maxResponseBytes) {
          truncatedContent.push(item);
        } else {
          if (
            safeJsonByteLength({ ...base, content: [...truncatedContent, noticeItem] }) <=
            maxResponseBytes
          ) {
            truncatedContent.push(noticeItem);
            appendedNotice = true;
          }
          break;
        }
      }
    }

    if (!appendedNotice) {
      while (
        truncatedContent.length > 0 &&
        safeJsonByteLength({ ...base, content: [...truncatedContent, noticeItem] }) >
          maxResponseBytes
      ) {
        truncatedContent.pop();
      }
      truncatedContent.push(noticeItem);
    }

    const resultObj: Record<string, unknown> = {
      ...base,
      content: truncatedContent,
    };

    if (safeJsonByteLength(resultObj) > maxResponseBytes) {
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    return {
      exceeded: true,
      action: 'truncated',
      byteLength,
      payload: resultObj as T,
    };
  }

  // Case 2: MCP ReadResourceResult-shaped object with `contents: [...]`
  if (isPlainRecord(payload) && Array.isArray(payload.contents)) {
    const obj = payload;
    const items = obj.contents as unknown[];

    const minimalBase: Record<string, unknown> = { contents: [] };
    let base: Record<string, unknown> = { ...obj, contents: [] };
    if (safeJsonByteLength(base) + Buffer.byteLength(shortNotice, 'utf8') + 32 > maxResponseBytes) {
      base = minimalBase;
    }

    const chooseMarker = (buildWithMarker: (m: string) => unknown): string | null => {
      if (safeJsonByteLength(buildWithMarker(notice)) <= maxResponseBytes) {
        return notice;
      }
      if (safeJsonByteLength(buildWithMarker(shortNotice)) <= maxResponseBytes) {
        return shortNotice;
      }
      return null;
    };

    const truncatedContents: unknown[] = [];

    for (let idx = 0; idx < items.length; idx++) {
      const item = items[idx];
      const hasMore = idx < items.length - 1;

      if (isPlainRecord(item) && typeof item.text === 'string') {
        const probeSize = safeJsonByteLength({
          ...base,
          contents: [...truncatedContents, item],
        });
        if (!hasMore && probeSize <= maxResponseBytes) {
          truncatedContents.push({ ...item });
          continue;
        }
        if (hasMore && probeSize + Buffer.byteLength(shortNotice, 'utf8') + 64 <= maxResponseBytes) {
          truncatedContents.push({ ...item });
          continue;
        }

        const cleanMinimalItem: Record<string, unknown> = {
          ...(typeof item.uri === 'string' ? { uri: item.uri } : {}),
          ...(typeof item.mimeType === 'string' ? { mimeType: item.mimeType } : {}),
          text: '',
        };
        const candidateBases: Array<Record<string, unknown>> = [
          { ...item },
          cleanMinimalItem,
        ];

        let fitted: Record<string, unknown> | null = null;
        for (const itemBase of candidateBases) {
          const chosenMarker = chooseMarker((m) => ({
            ...base,
            contents: [...truncatedContents, { ...itemBase, text: m }],
          }));
          if (!chosenMarker) continue;
          const prefix = fitPrefixToJsonBytes(
            item.text,
            maxResponseBytes,
            (p) => ({
              ...base,
              contents: [...truncatedContents, { ...itemBase, text: `${p}${chosenMarker}` }],
            })
          );
          if (prefix !== null) {
            fitted = { ...itemBase, text: `${prefix}${chosenMarker}` };
            break;
          }
        }
        if (fitted) {
          truncatedContents.push(fitted);
        }
        break;
      } else if (isPlainRecord(item) && typeof item.blob === 'string') {
        // Emit valid TextResourceContents (omit `blob` rather than mixing `blob` + `text`).
        const makeTextReplacement = (m: string): Record<string, unknown> => {
          const out: Record<string, unknown> = {};
          if (typeof item.uri === 'string') {
            out.uri = item.uri;
          }
          if (typeof item.mimeType === 'string') {
            out.mimeType = 'text/plain';
          }
          out.text = m.trimStart();
          return out;
        };
        const chosenMarker = chooseMarker((m) => ({
          ...base,
          contents: [...truncatedContents, makeTextReplacement(m)],
        }));
        if (chosenMarker) {
          truncatedContents.push(makeTextReplacement(chosenMarker));
        }
        break;
      } else {
        // Track exact JSON byte size for any other content item so we never overflow.
        if (
          safeJsonByteLength({ ...base, contents: [...truncatedContents, item] }) <=
          maxResponseBytes
        ) {
          truncatedContents.push(item);
        } else {
          break;
        }
      }
    }

    const resultObj: Record<string, unknown> = {
      ...base,
      contents: truncatedContents,
    };

    if (
      (items.length > 0 && truncatedContents.length === 0) ||
      safeJsonByteLength(resultObj) > maxResponseBytes
    ) {
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    return {
      exceeded: true,
      action: 'truncated',
      byteLength,
      payload: resultObj as T,
    };
  }

  // Case 3: MCP GetPromptResult-shaped object with `messages: [...]`
  if (isPlainRecord(payload) && Array.isArray(payload.messages)) {
    const obj = payload;
    const items = obj.messages as unknown[];

    const minimalBase: Record<string, unknown> = { messages: [] };
    let base: Record<string, unknown> = {
      ...(typeof obj.description === 'string' ? { description: obj.description } : {}),
      messages: [],
    };
    if (
      safeJsonByteLength({
        ...base,
        messages: [{ role: 'assistant', content: { type: 'text', text: shortNotice } }],
      }) > maxResponseBytes
    ) {
      base = minimalBase;
    }

    const truncatedMessages: unknown[] = [];

    for (let idx = 0; idx < items.length; idx++) {
      const msg = items[idx];
      const hasMore = idx < items.length - 1;

      const probeSize = safeJsonByteLength({
        ...base,
        messages: [...truncatedMessages, msg],
      });
      if (hasMore && probeSize + Buffer.byteLength(shortNotice, 'utf8') + 64 <= maxResponseBytes) {
        truncatedMessages.push(msg);
        continue;
      }

      const role = isPlainRecord(msg) && typeof msg.role === 'string' ? msg.role : 'assistant';
      if (
        isPlainRecord(msg) &&
        isPlainRecord(msg.content) &&
        msg.content.type === 'text' &&
        typeof msg.content.text === 'string'
      ) {
        const chosenMarker =
          safeJsonByteLength({
            ...base,
            messages: [...truncatedMessages, { role, content: { type: 'text', text: notice } }],
          }) <= maxResponseBytes
            ? notice
            : safeJsonByteLength({
                  ...base,
                  messages: [
                    ...truncatedMessages,
                    { role, content: { type: 'text', text: shortNotice } },
                  ],
                }) <= maxResponseBytes
              ? shortNotice
              : null;

        if (chosenMarker) {
          const prefix = fitPrefixToJsonBytes(
            msg.content.text,
            maxResponseBytes,
            (p) => ({
              ...base,
              messages: [
                ...truncatedMessages,
                { role, content: { type: 'text', text: `${p}${chosenMarker}` } },
              ],
            })
          );
          if (prefix !== null) {
            truncatedMessages.push({
              role,
              content: { type: 'text', text: `${prefix}${chosenMarker}` },
            });
          }
        }
        break;
      } else {
        const fallbackMsg = {
          role,
          content: { type: 'text', text: shortNotice },
        };
        if (
          safeJsonByteLength({ ...base, messages: [...truncatedMessages, fallbackMsg] }) <=
          maxResponseBytes
        ) {
          truncatedMessages.push(fallbackMsg);
        }
        break;
      }
    }

    const resultObj: Record<string, unknown> = {
      ...base,
      messages: truncatedMessages,
    };

    if (
      (items.length > 0 && truncatedMessages.length === 0) ||
      safeJsonByteLength(resultObj) > maxResponseBytes
    ) {
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    return {
      exceeded: true,
      action: 'truncated',
      byteLength,
      payload: resultObj as T,
    };
  }

  // Case 4: Plain string
  if (typeof payload === 'string') {
    for (const marker of [notice, shortNotice]) {
      const prefix = fitPrefixToJsonBytes(
        payload,
        maxResponseBytes,
        (p) => `${p}${marker}`
      );
      if (prefix !== null) {
        return {
          exceeded: true,
          action: 'truncated',
          byteLength,
          payload: `${prefix}${marker}` as T,
        };
      }
    }
    return {
      exceeded: true,
      action: 'blocked',
      byteLength,
      payload,
    };
  }

  // Case 5: Unknown / non-truncatable MCP payload shape (e.g. completion/complete) -> fail over to block
  return {
    exceeded: true,
    action: 'blocked',
    byteLength,
    payload,
  };
}
