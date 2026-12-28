import { inspectValueUrls } from './egress.js';
import {
  buildLaneCheckInputFromMcp,
  checkLaneIsolation,
  resolveRequestSink,
} from './lanes.js';
import { hasActivePathPolicy, inspectValuePaths } from './paths.js';
import {
  applyUntrustedOutputPolicy,
  checkAllowedArgKeys,
  checkToolPolicy,
  emitViolation,
  enforceResponseSize,
  MCP_CORDON_BLOCKED_CODE,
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

export interface GuardToolOptions extends GuardOptions {
  /**
   * Behavior when a tool call or response is blocked by policy.
   * - `'throw'` (default): throws `McpCordonError` (code -32001). Inside `McpServer.tool()`, the SDK converts this to an `isError: true` MCP tool result.
   * - `'mcp-error'`: returns an MCP `CallToolResult` with `{ isError: true, content: [{ type: 'text', text: ... }] }` without throwing.
   */
  onBlock?: 'throw' | 'mcp-error';
}

export class McpCordonError extends Error {
  public readonly code: number = MCP_CORDON_BLOCKED_CODE;
  public readonly ruleId: string;
  public readonly category: ViolationCategory;
  public readonly recoveryHint: string;
  public readonly details?: Record<string, unknown>;

  constructor(
    ruleId: string,
    category: ViolationCategory,
    details?: Record<string, unknown>,
    recoveryHint?: string
  ) {
    super(`Blocked by mcp-cordon policy (rule: ${sanitizePublicRuleId(ruleId)})`);
    this.name = 'McpCordonError';
    this.ruleId = ruleId;
    this.category = category;
    this.recoveryHint =
      recoveryHint ?? resolveRecoveryHint({ category, ruleId });
    if (details !== undefined) {
      this.details = details;
    }
  }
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
  toolName: string
): void {
  if (!options?.onViolation) {
    return;
  }
  for (const finding of findings) {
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
        method: 'tools/call',
        toolName,
        fieldPath: finding.fieldPath || undefined,
        matchCount,
      });
    }
  }
}

function isRequestHandlerExtra(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const rec = value as Record<string, unknown>;
  const hasAbortSignal =
    typeof AbortSignal !== 'undefined' && rec.signal instanceof AbortSignal;
  return (
    hasAbortSignal &&
    (typeof rec.sendNotification === 'function' ||
      typeof rec.sendRequest === 'function')
  );
}

/**
 * Higher-order wrapper for MCP tool handlers (`McpServer.tool(...)` / `server.registerTool(...)`).
 *
 * Enforces tool allow/deny, path confinement, excluded projects, inbound/outbound secret
 * scanning/redaction, `maxResponseBytes`, and sanitizes any thrown value (Errors, plain objects, strings) before rethrowing.
 */
export function guardTool<TArgs extends unknown[], TResult>(
  name: string,
  handler: (...args: TArgs) => Promise<TResult> | TResult,
  options?: GuardToolOptions
): (...args: TArgs) => Promise<TResult> {
  const toolContract = resolveToolContract(name, options?.tools);
  const globalPathOptions = resolveEffectivePathOptions(options);
  const pathOptions = resolveEffectivePathOptionsForTool(
    options,
    toolContract,
    globalPathOptions
  );
  const pathPolicyActive = hasActivePathPolicy(pathOptions);
  const globalEgressOptions = resolveEffectiveEgressOptions(options);
  const egressOptions = resolveEffectiveEgressOptionsForTool(
    toolContract,
    globalEgressOptions
  );
  const globalUntrustedOptions = resolveEffectiveUntrustedOptions(options);
  const untrustedOptions = resolveEffectiveUntrustedOptionsForTool(
    name,
    options,
    toolContract,
    globalUntrustedOptions
  );
  const secretOptions = resolveEffectiveSecretOptions(options);
  const onBlock = options?.onBlock ?? 'throw';

  function handleBlock(
    ruleId: string,
    category: ViolationCategory,
    details?: Record<string, unknown>
  ): TResult {
    const recoveryHint = resolveRecoveryHint({ category, ruleId });
    if (onBlock === 'mcp-error') {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: `Blocked by mcp-cordon policy (rule: ${sanitizePublicRuleId(ruleId)}). Recovery hint: ${recoveryHint}`,
          },
        ],
      } as TResult;
    }
    throw new McpCordonError(ruleId, category, details, recoveryHint);
  }

  return async (...callArgs: TArgs): Promise<TResult> => {
    // 1. Tool allow/deny policy check
    const toolCheck = checkToolPolicy(name, options?.tools);
    if (!toolCheck.allowed) {
      const ruleId = toolCheck.ruleId ?? 'tool_denied';
      emitViolation(options, {
        ruleId,
        category: 'tool',
        direction: 'inbound',
        action: 'blocked',
        method: 'tools/call',
        toolName: name,
        matchCount: 1,
      });
      return handleBlock(ruleId, 'tool');
    }

    const forwardArgs = [...callArgs] as TArgs;
    // For 0-schema McpServer.tool(name, desc, (extra) => ...), callArgs[0] is RequestHandlerExtra
    // (carrying AbortSignal, sendNotification, sendRequest), not user arguments — avoid cloning/mutating it.
    const nonExtraArgs = callArgs.filter(
      (arg) => arg !== undefined && !isRequestHandlerExtra(arg)
    );
    const isZeroSchemaExtra =
      callArgs.length === 1 && isRequestHandlerExtra(callArgs[0]);
    const hasToolInput =
      callArgs.length > 0 && callArgs[0] !== undefined && !isZeroSchemaExtra;

    // 1a. Per-tool contract allowedArgKeys check (fail closed on unknown keys, non-object args, or unexpected extra positional args)
    if (toolContract?.allowedArgKeys !== undefined && nonExtraArgs.length > 0) {
      if (nonExtraArgs.length > 1) {
        emitViolation(options, {
          ruleId: 'unknown_arg_key',
          category: 'tool',
          direction: 'inbound',
          action: 'blocked',
          method: 'tools/call',
          toolName: name,
          matchCount: 1,
        });
        return handleBlock('unknown_arg_key', 'tool');
      }
      const keyCheck = checkAllowedArgKeys(
        nonExtraArgs[0],
        toolContract.allowedArgKeys
      );
      if (!keyCheck.allowed) {
        if (keyCheck.unknownKeys.length > 0) {
          for (const unknownKey of keyCheck.unknownKeys) {
            emitViolation(options, {
              ruleId: 'unknown_arg_key',
              category: 'tool',
              direction: 'inbound',
              action: 'blocked',
              method: 'tools/call',
              toolName: name,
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
            method: 'tools/call',
            toolName: name,
            matchCount: 1,
          });
        }
        return handleBlock('unknown_arg_key', 'tool');
      }
    }

    // 1b. Fail-closed repo-lane & sink isolation check (before handler execution)
    // NB5: Inspect ALL non-RequestHandlerExtra arguments (not only callArgs[0]).
    if (options?.lanes) {
      const lanePolicy = options.lanes;
      const laneInspectArgs = callArgs.filter(
        (arg) => arg !== undefined && !isRequestHandlerExtra(arg)
      );
      let combinedArgs: unknown;
      if (laneInspectArgs.length === 0) {
        combinedArgs = undefined;
      } else if (laneInspectArgs.length === 1) {
        combinedArgs = laneInspectArgs[0];
      } else if (
        laneInspectArgs[0] !== null &&
        typeof laneInspectArgs[0] === 'object' &&
        !Array.isArray(laneInspectArgs[0])
      ) {
        combinedArgs = {
          ...(laneInspectArgs[0] as Record<string, unknown>),
          __extraArgs: laneInspectArgs.slice(1),
        };
      } else {
        combinedArgs = laneInspectArgs;
      }

      const resolvedSink = resolveRequestSink(lanePolicy, {
        method: 'tools/call',
        toolName: name,
        params: combinedArgs !== undefined ? { name, arguments: combinedArgs } : { name },
      });
      const hasEnvLanePolicyFile =
        (lanePolicy.useEnv ?? true) &&
        Boolean((lanePolicy.env ?? process.env).MCP_CORDON_LANE_POLICY_FILE?.trim());
      const skipUnmapped =
        resolvedSink === undefined &&
        (lanePolicy.toolSinkMap !== undefined || lanePolicy.resolveSink !== undefined) &&
        lanePolicy.sink === undefined &&
        lanePolicy.policyFilePath === undefined &&
        !hasEnvLanePolicyFile;

      if (!skipUnmapped) {
        const laneInput = buildLaneCheckInputFromMcp(
          resolvedSink,
          'tools/call',
          undefined,
          combinedArgs
        );
        const laneRes = checkLaneIsolation(laneInput, lanePolicy);
        if (!laneRes.allowed) {
          const ruleId = laneRes.code ?? 'LANE_ISOLATION_DENIED';
          emitViolation(options, {
            ruleId,
            category: 'lane',
            direction: 'inbound',
            action: 'blocked',
            method: 'tools/call',
            toolName: name,
            matchCount: 1,
          });
          return handleBlock(ruleId, 'lane', {
            allowed: false,
            code: ruleId,
            reason: laneRes.reason,
            sink: laneRes.sink,
            ...(laneRes.matchedPath ? { matchedPath: laneRes.matchedPath } : {}),
          });
        }
      }
    }

    // 2a. Inbound opt-in egress URL / SSRF checks across all non-RequestHandlerExtra arguments
    if (egressOptions && nonExtraArgs.length > 0) {
      for (const arg of nonExtraArgs) {
        const urlFindings = inspectValueUrls(arg, egressOptions);
        if (urlFindings.length > 0) {
          for (const f of urlFindings) {
            emitViolation(options, {
              ruleId: f.ruleId,
              category: 'egress',
              direction: 'inbound',
              action: 'blocked',
              method: 'tools/call',
              toolName: name,
              fieldPath: f.fieldPath || undefined,
              matchCount: 1,
            });
          }
          return handleBlock(urlFindings[0]!.ruleId, 'egress');
        }
      }
    }

    // 2b. Inbound path & excluded project checks across all non-RequestHandlerExtra arguments
    if (pathPolicyActive && nonExtraArgs.length > 0) {
      for (const arg of nonExtraArgs) {
        const pathFindings = inspectValuePaths(arg, pathOptions);
        if (pathFindings.length > 0) {
          for (const f of pathFindings) {
            emitViolation(options, {
              ruleId: f.ruleId,
              category: f.reason === 'excluded_project' ? 'project' : 'path',
              direction: 'inbound',
              action: 'blocked',
              method: 'tools/call',
              toolName: name,
              fieldPath: f.fieldPath || undefined,
              matchCount: 1,
            });
          }
          const first = pathFindings[0]!;
          return handleBlock(
            first.ruleId,
            first.reason === 'excluded_project' ? 'project' : 'path'
          );
        }
      }
    }

    // 3. Inbound secret checks on tool arguments
    if (secretOptions && hasToolInput) {
      const mode = secretOptions.mode ?? 'redact';
      const scanRes = scanValue(callArgs[0], secretOptions);
      if (scanRes.matched) {
        if (mode === 'block') {
          emitSecretFindings(options, scanRes.findings, 'inbound', 'blocked', name);
          return handleBlock(firstSecretRuleId(scanRes.findings), 'secret');
        }
        if (mode === 'redact') {
          emitSecretFindings(options, scanRes.findings, 'inbound', 'redacted', name);
          forwardArgs[0] = scanRes.value;
        } else {
          emitSecretFindings(options, scanRes.findings, 'inbound', 'audited', name);
        }
      }
    }

    // 4. Execute handler & catch/scrub any thrown value (Errors, plain objects, strings, arrays)
    let result: TResult;
    try {
      result = await handler(...forwardArgs);
    } catch (err) {
      if (secretOptions) {
        const scrubRes = scanValue(err, { ...secretOptions, mode: 'redact' });
        if (scrubRes.matched) {
          emitSecretFindings(options, scrubRes.findings, 'error', 'redacted', name);
          throw scrubRes.value;
        }
      }
      throw err;
    }

    // 5. Outbound secret checks on handler return value
    if (secretOptions && result !== undefined) {
      const mode = secretOptions.mode ?? 'redact';
      const isToolErrorResult =
        result !== null &&
        typeof result === 'object' &&
        (result as Record<string, unknown>).isError === true;
      const direction = isToolErrorResult ? 'error' : 'outbound';
      // Align isError tool error results with thrown errors and JSON-RPC error payloads:
      // always scrub secrets on error results even when configured in audit mode.
      const effectiveScanMode =
        isToolErrorResult && mode === 'audit' ? 'redact' : mode;
      const scanRes = scanValue(result, {
        ...secretOptions,
        mode: effectiveScanMode,
      });
      if (scanRes.matched) {
        if (effectiveScanMode === 'block') {
          emitSecretFindings(options, scanRes.findings, direction, 'blocked', name);
          return handleBlock(firstSecretRuleId(scanRes.findings), 'secret');
        }
        if (effectiveScanMode === 'redact') {
          emitSecretFindings(options, scanRes.findings, direction, 'redacted', name);
          result = scanRes.value;
        } else {
          emitSecretFindings(options, scanRes.findings, direction, 'audited', name);
        }
      }
    }

    // 5b. Outbound opt-in untrusted framing / injection scanning / block-high
    let activeBoundaryTag: string | undefined;
    if (untrustedOptions && result !== undefined) {
      const effectiveMode = untrustedOptions.mode ?? 'frame';
      if (effectiveMode === 'frame' || effectiveMode === 'block-high') {
        activeBoundaryTag = untrustedOptions.boundaryTag ?? 'untrusted_data';
      }
      const untrustedRes = applyUntrustedOutputPolicy(
        result,
        untrustedOptions,
        options,
        secretOptions,
        {
          method: 'tools/call',
          toolName: name,
          allowPlainString: true,
        }
      );
      if (untrustedRes.blocked) {
        return handleBlock(
          untrustedRes.ruleId ?? 'pi_high_risk_injection',
          untrustedRes.blockCategory ?? 'injection'
        );
      }
      if (untrustedRes.modified) {
        result = untrustedRes.payload;
      }
    }

    // 6. Outbound maxResponseBytes enforcement (contract overrides global; preserves intact envelopes)
    const maxBytes =
      toolContract?.maxResponseBytes ?? options?.tools?.maxResponseBytes;
    if (maxBytes !== undefined && maxBytes > 0 && result !== undefined) {
      const onOversize =
        toolContract?.onOversize ?? options?.tools?.onOversize ?? 'truncate';
      const sizeRes = enforceResponseSize(
        result,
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
            method: 'tools/call',
            toolName: name,
            matchCount: 1,
          });
          return handleBlock('max_response_bytes', 'size');
        }
        emitViolation(options, {
          ruleId: 'max_response_bytes',
          category: 'size',
          direction: 'outbound',
          action: 'truncated',
          method: 'tools/call',
          toolName: name,
          matchCount: 1,
        });
        result = sizeRes.payload;
      }
    }

    return result;
  };
}
