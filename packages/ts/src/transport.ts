import {
  checkOutboundUrl,
  inspectValueUrls,
  isHttpUrlString,
} from './egress.js';
import {
  buildLaneCheckInputFromMcp,
  checkLaneIsolation,
  resolveRequestSink,
} from './lanes.js';
import {
  checkPath,
  hasActivePathPolicy,
  inspectValuePaths,
} from './paths.js';
import {
  applyUntrustedOutputPolicy,
  checkAllowedArgKeys,
  checkToolPolicy,
  createBlockedJsonRpcError,
  emitViolation,
  enforceResponseSize,
  resolveEffectiveEgressOptions,
  resolveEffectiveEgressOptionsForTool,
  resolveEffectivePathOptions,
  resolveEffectivePathOptionsForTool,
  resolveEffectiveSecretOptions,
  resolveEffectiveUntrustedOptions,
  resolveEffectiveUntrustedOptionsForTool,
  resolveToolContract,
  type GuardOptions,
  type ViolationCategory,
} from './policy.js';
import { resolveRecoveryHint, sanitizePublicRuleId } from './recovery.js';
import { scanValue, type ValueSecretFinding } from './secrets.js';

export type JsonRpcId = string | number;

export interface JsonRpcMessageLike {
  jsonrpc?: string;
  id?: JsonRpcId | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
  [key: string]: unknown;
}

export type JsonRpcPayload = JsonRpcMessageLike | JsonRpcMessageLike[];

/**
 * Minimal structural contract matching `@modelcontextprotocol/sdk`'s `Transport` interface
 * without requiring any runtime import of `@modelcontextprotocol/sdk`.
 */
export interface McpTransportLike<TMessage = JsonRpcMessageLike> {
  start(): Promise<void>;
  send(message: TMessage, options?: any): Promise<void>;
  close(): Promise<void>;
  onclose?: (() => void) | undefined;
  onerror?: ((error: Error) => void) | undefined;
  onmessage?: ((message: TMessage, extra?: any) => void) | undefined;
  sessionId?: string | undefined;
  setProtocolVersion?: ((version: string) => void) | undefined;
}

interface PendingRequestInfo {
  method: string;
  toolName?: string;
  resourceUri?: string;
}

export interface InboundDecision {
  action: 'forward' | 'block' | 'drop';
  message?: JsonRpcPayload;
  errorResponse?: JsonRpcPayload;
}

export interface MessageGuardEngine {
  inspectInbound(message: JsonRpcPayload): InboundDecision;
  inspectOutbound<T extends JsonRpcPayload>(message: T): T;
  scrubError(error: Error): Error;
  scrubUnknownError(error: unknown): Error;
}

const MAX_PENDING_REQUESTS = 10_000;
const MAX_BATCH_SIZE = 100;

const PROTOCOL_EXEMPT_SIZE_METHODS = new Set([
  'initialize',
  'ping',
  'tools/list',
  'resources/list',
  'resources/templates/list',
  'prompts/list',
]);

const PROTOCOL_EXEMPT_LANE_METHODS = new Set([
  'initialize',
  'notifications/initialized',
  'ping',
  'tools/list',
  'resources/list',
  'resources/templates/list',
  'prompts/list',
  'notifications/cancelled',
  'logging/setLevel',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasValidRequestId(id: unknown): id is JsonRpcId {
  return typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id));
}

function firstSecretRuleId(findings: ValueSecretFinding[]): string {
  for (const f of findings) {
    if (f.matches.length > 0 && f.matches[0]) {
      return f.matches[0].ruleId;
    }
  }
  return 'secret_detected';
}

function emitSecretFindings(
  options: GuardOptions | undefined,
  findings: ValueSecretFinding[],
  direction: 'inbound' | 'outbound' | 'error',
  action: 'blocked' | 'redacted' | 'audited',
  context: { method?: string; toolName?: string }
): void {
  if (!options?.onViolation) {
    return;
  }
  for (const finding of findings) {
    // Group matches by ruleId per fieldPath so telemetry stays concise and zero-secret.
    const countsByRule = new Map<string, number>();
    for (const m of finding.matches) {
      countsByRule.set(m.ruleId, (countsByRule.get(m.ruleId) ?? 0) + 1);
    }
    for (const [ruleId, matchCount] of countsByRule.entries()) {
      emitViolation(options, {
        ruleId,
        category: 'secret',
        direction,
        action,
        method: context.method,
        toolName: context.toolName,
        fieldPath: finding.fieldPath || undefined,
        matchCount,
      });
    }
  }
}

function safeFormatValueForError(value: unknown): string {
  if (typeof value === 'string') {
    return value;
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/**
 * Creates a stateful JSON-RPC message inspection engine shared by `guardTransport` and the stdio CLI proxy.
 */
export function createMessageGuard(options?: GuardOptions): MessageGuardEngine {
  const pendingRequests = new Map<JsonRpcId, PendingRequestInfo>();
  const pathOptions = resolveEffectivePathOptions(options);
  const pathPolicyActive = hasActivePathPolicy(pathOptions);
  const secretOptions = resolveEffectiveSecretOptions(options);
  const egressOptions = resolveEffectiveEgressOptions(options);
  const untrustedOptions = resolveEffectiveUntrustedOptions(options);
  const hasToolContracts = Boolean(
    options?.tools?.contracts && Object.keys(options.tools.contracts).length > 0
  );

  function rememberPending(id: JsonRpcId, info: PendingRequestInfo): void {
    if (pendingRequests.size >= MAX_PENDING_REQUESTS) {
      const oldestKey = pendingRequests.keys().next().value;
      if (oldestKey !== undefined) {
        pendingRequests.delete(oldestKey);
      }
    }
    pendingRequests.set(id, info);
  }

  function blockInbound(
    message: JsonRpcMessageLike,
    ruleId: string,
    data?: unknown,
    category?: ViolationCategory
  ): InboundDecision {
    if (hasValidRequestId(message.id)) {
      return {
        action: 'block',
        errorResponse: {
          jsonrpc: '2.0',
          id: message.id,
          error: createBlockedJsonRpcError(ruleId, data, category),
        },
      };
    }
    return { action: 'drop' };
  }

  function enforceInboundLaneIsolation(
    msg: JsonRpcMessageLike,
    method: string,
    toolName: string | undefined,
    params: Record<string, unknown> | undefined
  ): InboundDecision | undefined {
    const lanePolicy = options?.lanes;
    if (!lanePolicy || PROTOCOL_EXEMPT_LANE_METHODS.has(method)) {
      return undefined;
    }

    const resolvedSink = resolveRequestSink(lanePolicy, { method, toolName, params });
    const hasEnvLanePolicyFile =
      (lanePolicy.useEnv ?? true) &&
      Boolean((lanePolicy.env ?? process.env).MCP_CORDON_LANE_POLICY_FILE?.trim());
    if (
      resolvedSink === undefined &&
      ((method === 'tools/call' && toolName !== undefined && lanePolicy.toolSinkMap !== undefined) ||
        lanePolicy.resolveSink !== undefined) &&
      lanePolicy.sink === undefined &&
      lanePolicy.policyFilePath === undefined &&
      !hasEnvLanePolicyFile
    ) {
      // Dynamic/per-tool sink mapping did not map this request to a sink.
      return undefined;
    }

    const laneInput = buildLaneCheckInputFromMcp(resolvedSink, method, params);
    const laneRes = checkLaneIsolation(laneInput, lanePolicy);
    if (!laneRes.allowed) {
      const ruleId = laneRes.code ?? 'LANE_ISOLATION_DENIED';
      emitViolation(options, {
        ruleId,
        category: 'lane',
        direction: 'inbound',
        action: 'blocked',
        method,
        toolName,
        matchCount: 1,
      });
      return blockInbound(msg, ruleId, {
        allowed: false,
        code: ruleId,
        reason: laneRes.reason,
        sink: laneRes.sink,
        ...(laneRes.matchedPath ? { matchedPath: laneRes.matchedPath } : {}),
      }, 'lane');
    }

    return undefined;
  }

  function inspectSingleInbound(message: unknown): InboundDecision {
    if (!isRecord(message)) {
      emitViolation(options, {
        ruleId: 'invalid_message',
        category: 'tool',
        direction: 'inbound',
        action: 'blocked',
        matchCount: 1,
      });
      return {
        action: 'block',
        errorResponse: {
          jsonrpc: '2.0',
          id: null,
          error: createBlockedJsonRpcError('invalid_message', undefined, 'tool'),
        },
      };
    }

    const msg = message as JsonRpcMessageLike;
    if (typeof msg.method !== 'string') {
      // B8: Enforce fail-closed repo-lane isolation on inbound method-less JSON-RPC responses
      // (e.g., client replies to server-initiated sampling/createMessage or elicitation/create)
      // before forwarding any payload to a restricted sink.
      if (options?.lanes) {
        const responseParams: Record<string, unknown> = {};
        if ('result' in msg && msg.result !== undefined) {
          responseParams.result = msg.result;
        }
        if ('error' in msg && msg.error !== undefined) {
          responseParams.error = msg.error;
        }
        if ('params' in msg && msg.params !== undefined) {
          responseParams.params = msg.params;
        }
        const laneDecision = enforceInboundLaneIsolation(
          msg,
          'jsonrpc/response',
          undefined,
          responseParams
        );
        if (laneDecision) {
          return { action: 'drop' };
        }
      }

      if (!secretOptions) {
        return { action: 'forward', message: msg };
      }

      const mode = secretOptions.mode ?? 'redact';
      let updatedMsg: JsonRpcMessageLike | undefined;

      // Inspect inbound client->server JSON-RPC error/result responses (e.g. replies to
      // sampling/createMessage or elicitation/create) and any unexpected params field.
      if ('error' in msg && msg.error !== undefined) {
        const errScan = scanValue(msg.error, secretOptions);
        if (errScan.matched) {
          if (mode === 'block') {
            emitSecretFindings(options, errScan.findings, 'inbound', 'blocked', {});
            return { action: 'drop' };
          }
          if (mode === 'redact') {
            emitSecretFindings(options, errScan.findings, 'inbound', 'redacted', {});
            updatedMsg = {
              ...(updatedMsg ?? msg),
              error: errScan.value as JsonRpcMessageLike['error'],
            };
          } else {
            emitSecretFindings(options, errScan.findings, 'inbound', 'audited', {});
          }
        }
      }

      if ('result' in msg && msg.result !== undefined) {
        const resScan = scanValue(msg.result, secretOptions);
        if (resScan.matched) {
          if (mode === 'block') {
            emitSecretFindings(options, resScan.findings, 'inbound', 'blocked', {});
            return { action: 'drop' };
          }
          if (mode === 'redact') {
            emitSecretFindings(options, resScan.findings, 'inbound', 'redacted', {});
            updatedMsg = {
              ...(updatedMsg ?? msg),
              result: resScan.value,
            };
          } else {
            emitSecretFindings(options, resScan.findings, 'inbound', 'audited', {});
          }
        }
      }

      if ('params' in msg && msg.params !== undefined) {
        const paramsScan = scanValue(msg.params, secretOptions);
        if (paramsScan.matched) {
          if (mode === 'block') {
            emitSecretFindings(options, paramsScan.findings, 'inbound', 'blocked', {});
            return { action: 'drop' };
          }
          if (mode === 'redact') {
            emitSecretFindings(options, paramsScan.findings, 'inbound', 'redacted', {});
            updatedMsg = {
              ...(updatedMsg ?? msg),
              params: paramsScan.value as Record<string, unknown>,
            };
          } else {
            emitSecretFindings(options, paramsScan.findings, 'inbound', 'audited', {});
          }
        }
      }

      return { action: 'forward', message: updatedMsg ?? msg };
    }

    const method = msg.method;
    const params = isRecord(msg.params) ? msg.params : undefined;
    const rawToolName =
      method === 'tools/call' && params && typeof params.name === 'string'
        ? params.name
        : undefined;
    const toolName =
      rawToolName !== undefined && rawToolName.length > 0 ? rawToolName : undefined;
    let laneChecked = false;

    // 1. tools/call enforcement
    if (method === 'tools/call') {
      if (rawToolName !== undefined && rawToolName.length > 0) {
        const toolCheck = checkToolPolicy(rawToolName, options?.tools);
        if (!toolCheck.allowed) {
          const ruleId = toolCheck.ruleId ?? 'tool_denied';
          emitViolation(options, {
            ruleId,
            category: 'tool',
            direction: 'inbound',
            action: 'blocked',
            method,
            toolName,
            matchCount: 1,
          });
          return blockInbound(msg, ruleId, undefined, 'tool');
        }
      } else {
        if (rawToolName === '') {
          const emptyCheck = checkToolPolicy('', options?.tools);
          if (!emptyCheck.allowed) {
            const ruleId = emptyCheck.ruleId ?? 'tool_denied';
            emitViolation(options, {
              ruleId,
              category: 'tool',
              direction: 'inbound',
              action: 'blocked',
              method,
              matchCount: 1,
            });
            return blockInbound(msg, ruleId, undefined, 'tool');
          }
        }
        const hasAllow = Boolean(options?.tools?.allow && options.tools.allow.length > 0);
        const hasDeny = Boolean(options?.tools?.deny && options.tools.deny.length > 0);
        if (hasAllow || hasDeny || hasToolContracts) {
          // Fail closed when tools.allow, tools.deny, or tools.contracts is configured and params.name is missing/empty/non-string.
          const ruleId = hasAllow ? 'tool_not_in_allowlist' : 'tool_invalid_name';
          emitViolation(options, {
            ruleId,
            category: 'tool',
            direction: 'inbound',
            action: 'blocked',
            method,
            matchCount: 1,
          });
          return blockInbound(msg, ruleId, undefined, 'tool');
        }
      }

      const args = params?.arguments;
      const toolContract =
        hasToolContracts && toolName !== undefined
          ? resolveToolContract(toolName, options?.tools)
          : undefined;

      // 1a-0. Per-tool contract allowedArgKeys check (fail closed on unknown keys or non-object args)
      if (toolContract?.allowedArgKeys !== undefined) {
        const keyCheck = checkAllowedArgKeys(args, toolContract.allowedArgKeys);
        if (!keyCheck.allowed) {
          if (keyCheck.unknownKeys.length > 0) {
            for (const unknownKey of keyCheck.unknownKeys) {
              emitViolation(options, {
                ruleId: 'unknown_arg_key',
                category: 'tool',
                direction: 'inbound',
                action: 'blocked',
                method,
                toolName,
                fieldPath: unknownKey,
                matchCount: 1,
              });
            }
          } else {
            emitViolation(options, {
              ruleId: 'unknown_arg_key',
              category: 'tool',
              direction: 'inbound',
              action: 'blocked',
              method,
              toolName,
              matchCount: 1,
            });
          }
          return blockInbound(msg, 'unknown_arg_key', undefined, 'tool');
        }
      }

      // 1a. Fail-closed repo-lane & sink isolation check (before forwarding / handler execution)
      laneChecked = true;
      const laneDecision = enforceInboundLaneIsolation(msg, method, toolName, params);
      if (laneDecision) {
        return laneDecision;
      }

      // 1b. Opt-in outbound URL / SSRF egress checks on arguments (contract overrides global)
      const effectiveToolEgress = toolContract
        ? resolveEffectiveEgressOptionsForTool(toolContract, egressOptions)
        : egressOptions;
      if (effectiveToolEgress && args !== undefined) {
        const urlFindings = inspectValueUrls(args, effectiveToolEgress);
        if (urlFindings.length > 0) {
          for (const f of urlFindings) {
            emitViolation(options, {
              ruleId: f.ruleId,
              category: 'egress',
              direction: 'inbound',
              action: 'blocked',
              method,
              toolName,
              fieldPath: f.fieldPath || undefined,
              matchCount: 1,
            });
          }
          return blockInbound(msg, urlFindings[0]!.ruleId, undefined, 'egress');
        }
      }

      // 1c. Path confinement & excluded project checks on arguments (contract overrides global)
      const effectiveToolPaths = toolContract
        ? resolveEffectivePathOptionsForTool(options, toolContract, pathOptions)
        : pathOptions;
      const effectiveToolPathActive = toolContract
        ? hasActivePathPolicy(effectiveToolPaths)
        : pathPolicyActive;
      if (effectiveToolPathActive && args !== undefined) {
        const pathFindings = inspectValuePaths(args, effectiveToolPaths);
        if (pathFindings.length > 0) {
          for (const f of pathFindings) {
            emitViolation(options, {
              ruleId: f.ruleId,
              category: f.reason === 'excluded_project' ? 'project' : 'path',
              direction: 'inbound',
              action: 'blocked',
              method,
              toolName,
              fieldPath: f.fieldPath || undefined,
              matchCount: 1,
            });
          }
          const firstPath = pathFindings[0]!;
          return blockInbound(
            msg,
            firstPath.ruleId,
            undefined,
            firstPath.reason === 'excluded_project' ? 'project' : 'path'
          );
        }
      }

      // 1d. Secret scanning on inbound tool arguments
      if (secretOptions && args !== undefined) {
        const mode = secretOptions.mode ?? 'redact';
        const scanRes = scanValue(args, secretOptions);
        if (scanRes.matched) {
          if (mode === 'block') {
            emitSecretFindings(options, scanRes.findings, 'inbound', 'blocked', {
              method,
              toolName,
            });
            return blockInbound(msg, firstSecretRuleId(scanRes.findings), undefined, 'secret');
          }
          if (mode === 'redact') {
            emitSecretFindings(options, scanRes.findings, 'inbound', 'redacted', {
              method,
              toolName,
            });
            if (hasValidRequestId(msg.id)) {
              rememberPending(msg.id, { method, toolName });
            }
            return {
              action: 'forward',
              message: {
                ...msg,
                params: {
                  ...params,
                  arguments: scanRes.value,
                },
              },
            };
          }
          // audit mode
          emitSecretFindings(options, scanRes.findings, 'inbound', 'audited', {
            method,
            toolName,
          });
        }
      }
    }

    // 2. resources/read, resources/subscribe, and resources/unsubscribe enforcement
    if (
      (method === 'resources/read' ||
        method === 'resources/subscribe' ||
        method === 'resources/unsubscribe') &&
      params &&
      typeof params.uri === 'string'
    ) {
      laneChecked = true;
      const laneDecision = enforceInboundLaneIsolation(msg, method, undefined, params);
      if (laneDecision) {
        return laneDecision;
      }

      const uriStr = params.uri;
      const uriIsHttp = isHttpUrlString(uriStr);
      const uriIsFile = /^file:/i.test(uriStr.replace(/[\x00-\x20]+/g, ''));

      // Opt-in egress validation for http(s):// URIs (closes paths.ts https:// pass-through)
      if (egressOptions && uriIsHttp) {
        const urlCheck = checkOutboundUrl(uriStr, egressOptions);
        if (!urlCheck.allowed) {
          const ruleId = urlCheck.ruleId ?? 'egress_denied';
          emitViolation(options, {
            ruleId,
            category: 'egress',
            direction: 'inbound',
            action: 'blocked',
            method,
            fieldPath: 'uri',
            matchCount: 1,
          });
          return blockInbound(msg, ruleId, undefined, 'egress');
        }
      }

      if (pathPolicyActive) {
        const check = checkPath(uriStr, pathOptions);
        if (!check.allowed) {
          const ruleId = check.ruleId ?? 'path_denied';
          const pathCategory = check.reason === 'excluded_project' ? 'project' : 'path';
          emitViolation(options, {
            ruleId,
            category: pathCategory,
            direction: 'inbound',
            action: 'blocked',
            method,
            fieldPath: 'uri',
            matchCount: 1,
          });
          return blockInbound(msg, ruleId, undefined, pathCategory);
        }
      }

      // Non-http(s) URIs also fail closed under egress unless handled as local file: by paths
      if (egressOptions && !uriIsHttp && !(pathPolicyActive && uriIsFile)) {
        const urlCheck = checkOutboundUrl(uriStr, egressOptions);
        if (!urlCheck.allowed) {
          const ruleId = urlCheck.ruleId ?? 'egress_denied';
          emitViolation(options, {
            ruleId,
            category: 'egress',
            direction: 'inbound',
            action: 'blocked',
            method,
            fieldPath: 'uri',
            matchCount: 1,
          });
          return blockInbound(msg, ruleId, undefined, 'egress');
        }
      }

      if (secretOptions) {
        const mode = secretOptions.mode ?? 'redact';
        const scanRes = scanValue(uriStr, secretOptions);
        if (scanRes.matched) {
          if (mode === 'block') {
            emitSecretFindings(options, scanRes.findings, 'inbound', 'blocked', {
              method,
            });
            return blockInbound(msg, firstSecretRuleId(scanRes.findings), undefined, 'secret');
          }
          if (mode === 'redact') {
            emitSecretFindings(options, scanRes.findings, 'inbound', 'redacted', {
              method,
            });
            if (hasValidRequestId(msg.id)) {
              rememberPending(msg.id, {
                method,
                resourceUri: typeof scanRes.value === 'string' ? scanRes.value : uriStr,
              });
            }
            return {
              action: 'forward',
              message: {
                ...msg,
                params: {
                  ...params,
                  uri: scanRes.value,
                },
              },
            };
          }
          emitSecretFindings(options, scanRes.findings, 'inbound', 'audited', {
            method,
          });
        }
      }
    }

    // 3. prompts/get argument enforcement
    if (method === 'prompts/get' && params && params.arguments !== undefined) {
      laneChecked = true;
      const laneDecision = enforceInboundLaneIsolation(msg, method, undefined, params);
      if (laneDecision) {
        return laneDecision;
      }

      const promptArgs = params.arguments;
      if (egressOptions) {
        const urlFindings = inspectValueUrls(promptArgs, egressOptions);
        if (urlFindings.length > 0) {
          for (const f of urlFindings) {
            emitViolation(options, {
              ruleId: f.ruleId,
              category: 'egress',
              direction: 'inbound',
              action: 'blocked',
              method,
              fieldPath: f.fieldPath || undefined,
              matchCount: 1,
            });
          }
          return blockInbound(msg, urlFindings[0]!.ruleId, undefined, 'egress');
        }
      }

      if (pathPolicyActive) {
        const pathFindings = inspectValuePaths(promptArgs, pathOptions);
        if (pathFindings.length > 0) {
          for (const f of pathFindings) {
            emitViolation(options, {
              ruleId: f.ruleId,
              category: f.reason === 'excluded_project' ? 'project' : 'path',
              direction: 'inbound',
              action: 'blocked',
              method,
              fieldPath: f.fieldPath || undefined,
              matchCount: 1,
            });
          }
          const firstPromptPath = pathFindings[0]!;
          return blockInbound(
            msg,
            firstPromptPath.ruleId,
            undefined,
            firstPromptPath.reason === 'excluded_project' ? 'project' : 'path'
          );
        }
      }

      if (secretOptions) {
        const mode = secretOptions.mode ?? 'redact';
        const scanRes = scanValue(promptArgs, secretOptions);
        if (scanRes.matched) {
          if (mode === 'block') {
            emitSecretFindings(options, scanRes.findings, 'inbound', 'blocked', {
              method,
            });
            return blockInbound(msg, firstSecretRuleId(scanRes.findings), undefined, 'secret');
          }
          if (mode === 'redact') {
            emitSecretFindings(options, scanRes.findings, 'inbound', 'redacted', {
              method,
            });
            if (hasValidRequestId(msg.id)) {
              rememberPending(msg.id, { method });
            }
            return {
              action: 'forward',
              message: {
                ...msg,
                params: {
                  ...params,
                  arguments: scanRes.value,
                },
              },
            };
          }
          emitSecretFindings(options, scanRes.findings, 'inbound', 'audited', {
            method,
          });
        }
      }
    }

    // 4. Fail-closed repo-lane isolation for any other non-exempt inbound method
    // (including prompts/get without arguments, resources/read without uri, completion/complete, etc.)
    if (!laneChecked) {
      const laneDecision = enforceInboundLaneIsolation(msg, method, toolName, params);
      if (laneDecision) {
        return laneDecision;
      }
    }

    // Track pending request ID so outbound response/error carries method, toolName, & resourceUri context.
    if (hasValidRequestId(msg.id)) {
      const resourceUri =
        method === 'resources/read' && params && typeof params.uri === 'string'
          ? params.uri
          : undefined;
      rememberPending(msg.id, {
        method,
        toolName,
        ...(resourceUri !== undefined ? { resourceUri } : {}),
      });
    }

    return { action: 'forward', message: msg };
  }

  function inspectInbound(message: JsonRpcPayload): InboundDecision {
    if (Array.isArray(message)) {
      if (message.length === 0 || message.length > MAX_BATCH_SIZE) {
        emitViolation(options, {
          ruleId: 'invalid_batch',
          category: 'tool',
          direction: 'inbound',
          action: 'blocked',
          matchCount: 1,
        });
        return {
          action: 'block',
          errorResponse: {
            jsonrpc: '2.0',
            id: null,
            error: createBlockedJsonRpcError('invalid_batch', undefined, 'tool'),
          },
        };
      }

      const forwarded: JsonRpcMessageLike[] = [];
      const errors: JsonRpcMessageLike[] = [];

      for (const item of message) {
        const decision = inspectSingleInbound(item);
        if (decision.action === 'forward' && decision.message && !Array.isArray(decision.message)) {
          forwarded.push(decision.message);
        } else if (
          decision.action === 'block' &&
          decision.errorResponse &&
          !Array.isArray(decision.errorResponse)
        ) {
          errors.push(decision.errorResponse);
        }
      }

      if (forwarded.length === 0) {
        if (errors.length > 0) {
          return { action: 'block', errorResponse: errors };
        }
        return { action: 'drop' };
      }

      if (errors.length > 0) {
        return {
          action: 'forward',
          message: forwarded,
          errorResponse: errors,
        };
      }

      return { action: 'forward', message: forwarded };
    }

    return inspectSingleInbound(message);
  }

  function inspectSingleOutbound(message: unknown): JsonRpcMessageLike {
    if (!isRecord(message)) {
      emitViolation(options, {
        ruleId: 'invalid_message',
        category: 'tool',
        direction: 'outbound',
        action: 'blocked',
        matchCount: 1,
      });
      return {
        jsonrpc: '2.0',
        id: null,
        error: createBlockedJsonRpcError('invalid_message', undefined, 'tool'),
      };
    }

    const msg = message as JsonRpcMessageLike;
    const hasResponseField = 'result' in msg || 'error' in msg;
    const isServerRequestOrNotif = typeof msg.method === 'string';

    // Only correlate pendingRequests on outbound JSON-RPC responses, never on
    // outbound server-initiated requests (which share the ID namespace independently).
    let pending: PendingRequestInfo | undefined;
    if (hasResponseField && !isServerRequestOrNotif && hasValidRequestId(msg.id)) {
      pending = pendingRequests.get(msg.id);
      pendingRequests.delete(msg.id);
    }

    const context = {
      method: pending?.method ?? (isServerRequestOrNotif ? msg.method : undefined),
      toolName: pending?.toolName,
    };

    let currentMsg: JsonRpcMessageLike = msg;

    // 1. Outbound JSON-RPC error payload (record or non-record): ALWAYS scrub secrets when
    // secret scanning is enabled so stack traces and upstream error messages never leak credentials.
    if ('error' in currentMsg && currentMsg.error !== undefined) {
      if (secretOptions) {
        const scrubRes = scanValue(currentMsg.error, {
          ...secretOptions,
          mode: 'redact',
        });
        if (scrubRes.matched) {
          emitSecretFindings(options, scrubRes.findings, 'error', 'redacted', context);
          currentMsg = {
            ...currentMsg,
            error: scrubRes.value as JsonRpcMessageLike['error'],
          };
        }
      }
    }

    // 2. Outbound JSON-RPC result payload
    if ('result' in currentMsg && currentMsg.result !== undefined) {
      let currentResult = currentMsg.result;
      const isToolErrorResult =
        isRecord(currentResult) && currentResult.isError === true;

      if (secretOptions) {
        const mode = secretOptions.mode ?? 'redact';
        const direction = isToolErrorResult ? 'error' : 'outbound';
        // Align isError tool error results with JSON-RPC error payloads and thrown Errors:
        // always scrub secrets on error results even when configured in audit mode.
        const effectiveScanMode =
          isToolErrorResult && mode === 'audit' ? 'redact' : mode;
        const scanRes = scanValue(currentResult, {
          ...secretOptions,
          mode: effectiveScanMode,
        });

        if (scanRes.matched) {
          if (effectiveScanMode === 'block') {
            emitSecretFindings(options, scanRes.findings, direction, 'blocked', context);
            const ruleId = firstSecretRuleId(scanRes.findings);
            if (hasValidRequestId(currentMsg.id)) {
              return {
                jsonrpc: '2.0',
                id: currentMsg.id,
                error: createBlockedJsonRpcError(ruleId, undefined, 'secret'),
              };
            }
            const recoveryHint = resolveRecoveryHint({
              category: 'secret',
              ruleId,
            });
            currentResult = {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `Blocked by mcp-cordon policy (rule: ${sanitizePublicRuleId(ruleId)}). Recovery hint: ${recoveryHint}`,
                },
              ],
            };
          } else if (effectiveScanMode === 'redact') {
            emitSecretFindings(options, scanRes.findings, direction, 'redacted', context);
            currentResult = scanRes.value;
          } else {
            emitSecretFindings(options, scanRes.findings, direction, 'audited', context);
          }
        }
      }

      // Resolve per-tool contract only when contracts are configured and toolName is known (zero overhead otherwise).
      const outboundContract =
        hasToolContracts && pending?.toolName !== undefined
          ? resolveToolContract(pending.toolName, options?.tools)
          : undefined;

      // 2a-untrusted. Opt-in outbound untrusted content framing / prompt-injection scanning / block-high
      let activeBoundaryTag: string | undefined;
      if (untrustedOptions || outboundContract?.untrustedOutput !== undefined) {
        const effectiveUntrusted =
          pending?.method === 'resources/read'
            ? untrustedOptions
            : resolveEffectiveUntrustedOptionsForTool(
                context.toolName,
                options,
                outboundContract,
                untrustedOptions
              );

        if (effectiveUntrusted) {
          const effectiveMode = effectiveUntrusted.mode ?? 'frame';
          if (effectiveMode === 'frame' || effectiveMode === 'block-high') {
            activeBoundaryTag = effectiveUntrusted.boundaryTag ?? 'untrusted_data';
          }
          const untrustedRes = applyUntrustedOutputPolicy(
            currentResult,
            effectiveUntrusted,
            options,
            secretOptions,
            {
              method: pending?.method,
              toolName: context.toolName,
              resourceUri: pending?.resourceUri,
            }
          );
          if (untrustedRes.blocked) {
            const ruleId = untrustedRes.ruleId ?? 'pi_high_risk_injection';
            const blockCategory = untrustedRes.blockCategory ?? 'injection';
            if (hasValidRequestId(currentMsg.id)) {
              return {
                jsonrpc: '2.0',
                id: currentMsg.id,
                error: createBlockedJsonRpcError(ruleId, undefined, blockCategory),
              };
            }
            const recoveryHint = resolveRecoveryHint({
              category: blockCategory,
              ruleId,
            });
            currentResult = {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `Blocked by mcp-cordon policy (rule: ${sanitizePublicRuleId(ruleId)}). Recovery hint: ${recoveryHint}`,
                },
              ],
            };
          } else if (untrustedRes.modified) {
            currentResult = untrustedRes.payload;
          }
        }
      }

      // 2b. Enforce maxResponseBytes on non-handshake/discovery result payloads (contract overrides global)
      const maxBytes =
        outboundContract?.maxResponseBytes ?? options?.tools?.maxResponseBytes;
      const shouldCheckSize =
        maxBytes !== undefined &&
        maxBytes > 0 &&
        (!pending?.method || !PROTOCOL_EXEMPT_SIZE_METHODS.has(pending.method));

      if (shouldCheckSize) {
        const onOversize =
          outboundContract?.onOversize ?? options?.tools?.onOversize ?? 'truncate';
        const sizeRes = enforceResponseSize(
          currentResult,
          maxBytes,
          onOversize,
          activeBoundaryTag
        );
        if (sizeRes.exceeded) {
          if (sizeRes.action === 'blocked') {
            emitViolation(options, {
              ruleId: 'max_response_bytes',
              category: 'size',
              direction: 'outbound',
              action: 'blocked',
              method: context.method,
              toolName: context.toolName,
              matchCount: 1,
            });
            if (hasValidRequestId(currentMsg.id)) {
              return {
                jsonrpc: '2.0',
                id: currentMsg.id,
                error: createBlockedJsonRpcError('max_response_bytes', undefined, 'size'),
              };
            }
            const sizeHint = resolveRecoveryHint({
              category: 'size',
              ruleId: 'max_response_bytes',
            });
            currentResult = {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `Blocked by mcp-cordon policy (rule: max_response_bytes). Recovery hint: ${sizeHint}`,
                },
              ],
            };
          } else {
            emitViolation(options, {
              ruleId: 'max_response_bytes',
              category: 'size',
              direction: 'outbound',
              action: 'truncated',
              method: context.method,
              toolName: context.toolName,
              matchCount: 1,
            });
            currentResult = sizeRes.payload;
          }
        }
      }

      if (currentResult !== currentMsg.result) {
        currentMsg = {
          ...currentMsg,
          result: currentResult,
        };
      }
    }

    // 3. Outbound server->client notifications, requests, or malformed dual-field messages carrying `params`
    // (e.g., notifications/message, notifications/resources/updated, sampling/createMessage, elicitation/create)
    if (secretOptions && 'params' in currentMsg && currentMsg.params !== undefined) {
      const mode = secretOptions.mode ?? 'redact';
      const notifContext = {
        method: typeof currentMsg.method === 'string' ? currentMsg.method : context.method,
        toolName: context.toolName,
      };
      const scanRes = scanValue(currentMsg.params, secretOptions);
      if (scanRes.matched) {
        if (mode === 'block') {
          emitSecretFindings(options, scanRes.findings, 'outbound', 'blocked', notifContext);
          const ruleId = firstSecretRuleId(scanRes.findings);
          const recoveryHint = resolveRecoveryHint({
            category: 'secret',
            ruleId,
          });
          const notice = `Blocked by mcp-cordon policy (rule: ${sanitizePublicRuleId(ruleId)}). Recovery hint: ${recoveryHint}`;
          if (currentMsg.method === 'notifications/message') {
            const level =
              isRecord(currentMsg.params) && typeof currentMsg.params.level === 'string'
                ? currentMsg.params.level
                : 'error';
            currentMsg = {
              ...currentMsg,
              params: {
                level,
                data: notice,
              },
            };
          } else {
            currentMsg = {
              ...currentMsg,
              params: {
                blocked: true,
                message: notice,
              },
            };
          }
        } else if (mode === 'redact') {
          emitSecretFindings(options, scanRes.findings, 'outbound', 'redacted', notifContext);
          currentMsg = {
            ...currentMsg,
            params: scanRes.value as Record<string, unknown>,
          };
        } else {
          emitSecretFindings(options, scanRes.findings, 'outbound', 'audited', notifContext);
        }
      }
    }

    return currentMsg;
  }

  function inspectOutbound<T extends JsonRpcPayload>(message: T): T {
    if (Array.isArray(message)) {
      if (message.length === 0 || message.length > MAX_BATCH_SIZE) {
        emitViolation(options, {
          ruleId: 'invalid_batch',
          category: 'tool',
          direction: 'outbound',
          action: 'blocked',
          matchCount: 1,
        });
        return {
          jsonrpc: '2.0',
          id: null,
          error: createBlockedJsonRpcError('invalid_batch', undefined, 'tool'),
        } as unknown as T;
      }
      return message.map((item) => inspectSingleOutbound(item)) as unknown as T;
    }

    return inspectSingleOutbound(message) as unknown as T;
  }

  function scrubError(error: Error): Error {
    if (!secretOptions) {
      return error;
    }
    const res = scanValue(error, { ...secretOptions, mode: 'redact' });
    if (res.matched) {
      emitSecretFindings(options, res.findings, 'error', 'redacted', {});
      return res.value;
    }
    return error;
  }

  function scrubUnknownError(error: unknown): Error {
    if (error instanceof Error) {
      return scrubError(error);
    }
    if (!secretOptions) {
      return new Error(safeFormatValueForError(error));
    }
    const res = scanValue(error, { ...secretOptions, mode: 'redact' });
    if (res.matched) {
      emitSecretFindings(options, res.findings, 'error', 'redacted', {});
      return new Error(safeFormatValueForError(res.value));
    }
    return new Error(safeFormatValueForError(error));
  }

  return {
    inspectInbound,
    inspectOutbound,
    scrubError,
    scrubUnknownError,
  };
}

/**
 * Wraps any MCP `Transport` (e.g. `StdioServerTransport`, `InMemoryTransport`, Streamable HTTP/SSE transports)
 * with fail-closed inbound and outbound policy enforcement.
 *
 * Uses a `Proxy` so transport-specific methods (such as `handleRequest` and `handlePostMessage`)
 * remain accessible and properly bound to the underlying transport.
 * Dynamically forwards `onmessage`, `onerror`, and `onclose` whether attached before or after `start()`.
 */
export function guardTransport<T extends McpTransportLike<any>>(
  transport: T,
  options?: GuardOptions
): T {
  const engine = createMessageGuard(options);

  let userOnMessage: ((message: any, extra?: unknown) => void) | undefined;
  let userOnError: ((error: Error) => void) | undefined;
  let userOnClose: (() => void) | undefined;

  const wireInnerHandlers = (): void => {
    transport.onmessage = (message: JsonRpcPayload, extra?: unknown) => {
      const decision = engine.inspectInbound(message);
      if (decision.errorResponse) {
        Promise.resolve(transport.send(decision.errorResponse as any)).catch((err) => {
          userOnError?.(engine.scrubUnknownError(err));
        });
      }
      if (decision.action === 'block' || decision.action === 'drop') {
        return;
      }
      userOnMessage?.(decision.message ?? message, extra);
    };

    transport.onerror = (error: Error) => {
      userOnError?.(engine.scrubUnknownError(error));
    };

    transport.onclose = () => {
      userOnClose?.();
    };
  };

  // Wire immediately so handlers attached before or after start() always go through the guard.
  wireInnerHandlers();

  const startFn = async (): Promise<void> => {
    wireInnerHandlers();
    return transport.start();
  };

  const sendFn = async (
    message: JsonRpcPayload,
    sendOptions?: Record<string, unknown>
  ): Promise<void> => {
    const inspected = engine.inspectOutbound(message);
    return transport.send(inspected as any, sendOptions);
  };

  const closeFn = async (): Promise<void> => {
    return transport.close();
  };

  return new Proxy(transport, {
    get(target, prop) {
      if (prop === 'start') return startFn;
      if (prop === 'send') return sendFn;
      if (prop === 'close') return closeFn;
      if (prop === 'onmessage') return userOnMessage;
      if (prop === 'onerror') return userOnError;
      if (prop === 'onclose') return userOnClose;

      const value = Reflect.get(target, prop, target);
      if (typeof value === 'function') {
        return value.bind(target);
      }
      return value;
    },
    set(target, prop, value) {
      if (prop === 'onmessage') {
        userOnMessage = value;
        return true;
      }
      if (prop === 'onerror') {
        userOnError = value;
        return true;
      }
      if (prop === 'onclose') {
        userOnClose = value;
        return true;
      }
      return Reflect.set(target, prop, value, target);
    },
  });
}
