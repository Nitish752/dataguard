import {
  isRoleAuthorized,
  safeLog,
  SlidingWindowRateLimiter,
  verifyJwt,
  type RbacAction,
} from './security.ts';
import {
  evaluateSqlDeterministically,
  explainQuerySafely,
  type AiExplanationResponse,
} from './sqlPolicyEngine.ts';
import { ConflictError, GoneError } from './store.ts';
import type { ControlPlaneRepository } from './db/index.ts';
import type { AgentGateway } from './agentEngine.ts';
import type {
  ApprovalRecord,
  AuthSession,
  DbTarget,
  PolicyRules,
  QueryExecutionResult,
  QueryRequest,
  RiskLevel,
  SqlEvaluationResult,
} from './types.ts';
import type { DataGuardTelemetry, TraceContext } from './telemetry.ts';

export type GovernanceChannel = 'rest' | 'mcp';

export interface ControlPlaneServices {
  repository: ControlPlaneRepository;
  gateway: AgentGateway;
  evaluateRateLimiter: SlidingWindowRateLimiter;
  telemetry?: DataGuardTelemetry;
}

export type BearerAuthResult =
  | { ok: true; session: AuthSession }
  | {
      ok: false;
      status: 401;
      code: 'UNAUTHORIZED' | 'INVALID_TOKEN' | 'TOKEN_REVOKED' | 'MEMBERSHIP_REVOKED';
      error: string;
    };

/**
 * Shared fail-closed Bearer JWT authenticator used by BOTH REST API (`requireAuth`)
 * and Governed MCP Server (`requireMcpAuth`) (T-0701):
 * 1. Verifies HS256 signature, header `alg`/`typ`, `iss`, `aud`, `jti`, `iat`, `exp`.
 * 2. Checks persistent `revoked_tokens` table for revoked `jti`.
 * 3. Re-verifies active tenant membership in the Control Plane DB and refreshes live `role`
 *    so membership removal or role downgrade takes effect immediately without waiting for JWT expiry.
 */
export async function authenticateBearerSession(
  repository: ControlPlaneRepository,
  authHeader: string | undefined
): Promise<BearerAuthResult> {
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return {
      ok: false,
      status: 401,
      code: 'UNAUTHORIZED',
      error: 'Authentication required. Provide Authorization: Bearer <token>.',
    };
  }
  const token = authHeader.slice('Bearer '.length).trim();
  const parsed = verifyJwt(token);
  if (!parsed || !parsed.jti) {
    return {
      ok: false,
      status: 401,
      code: 'INVALID_TOKEN',
      error: 'Invalid or expired bearer token.',
    };
  }

  const revoked = await repository.isTokenRevoked(parsed.org_id, parsed.jti);
  if (revoked) {
    return {
      ok: false,
      status: 401,
      code: 'TOKEN_REVOKED',
      error: 'Bearer token has been revoked. Sign in again.',
    };
  }

  const liveMembership = await repository.getMembershipForUser(parsed.user_id, parsed.org_id);
  if (!liveMembership) {
    return {
      ok: false,
      status: 401,
      code: 'MEMBERSHIP_REVOKED',
      error: 'Tenant membership is no longer active.',
    };
  }

  return {
    ok: true,
    session: {
      ...parsed,
      email: liveMembership.email,
      full_name: liveMembership.full_name,
      org_name: liveMembership.org_name,
      role: liveMembership.role,
    },
  };
}

export class GovernanceServiceError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'GovernanceServiceError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export async function recordSecurityDenial(
  repository: ControlPlaneRepository,
  orgId: string | null | undefined,
  params: {
    actor_id: string;
    actor_email: string;
    target_id?: string | null;
    target_name?: string | null;
    event_type: string;
    sql_normalized?: string | null;
    risk_level?: RiskLevel | null;
    outcome: string;
    metadata?: Record<string, unknown>;
  }
): Promise<void> {
  if (!orgId) return;
  try {
    await repository.appendAuditEvent(orgId, {
      actor_id: params.actor_id,
      actor_email: params.actor_email,
      target_id: params.target_id ?? null,
      target_name: params.target_name ?? null,
      event_type: params.event_type,
      sql_normalized: params.sql_normalized ?? null,
      risk_level: params.risk_level ?? null,
      outcome: params.outcome,
      rows_affected: 0,
      metadata: params.metadata ?? {},
    });
  } catch (err) {
    safeLog('warn', 'security_denial_audit_failed', {
      event_type: params.event_type,
      reason: err instanceof Error ? err.message : 'unknown',
    });
  }
}

async function assertRoleOrDeny(
  services: ControlPlaneServices,
  session: AuthSession,
  action: RbacAction,
  channel: GovernanceChannel,
  contextMeta?: Record<string, unknown>
): Promise<void> {
  if (isRoleAuthorized(session.role, action)) return;
  await recordSecurityDenial(services.repository, session.org_id, {
    actor_id: session.user_id,
    actor_email: session.email,
    event_type: 'RBAC_DENIED',
    outcome: 'FORBIDDEN',
    metadata: {
      action,
      role: session.role,
      channel,
      ...(contextMeta ?? {}),
    },
  });
  throw new GovernanceServiceError(
    403,
    'RBAC_FORBIDDEN',
    `Role '${session.role}' is not authorized for action '${action}'.`
  );
}

export interface SanitizedTargetSummary {
  id: string;
  workspace_id: string;
  agent_id: string;
  name: string;
  engine: DbTarget['engine'];
  host_label: string;
  read_role_ref: string;
  write_role_ref: string;
  tls_mode: DbTarget['tls_mode'];
  agent_status: 'HEALTHY' | 'OFFLINE' | 'REVOKED' | 'PENDING' | 'DEGRADED';
  agent_connected: boolean;
}

export async function listTargetsForActor(
  services: ControlPlaneServices,
  session: AuthSession,
  workspaceId?: string
): Promise<SanitizedTargetSummary[]> {
  const [targets, agents] = await Promise.all([
    services.repository.listTargets(session.org_id, workspaceId),
    services.repository.listAgents(session.org_id, workspaceId),
  ]);
  const agentMap = new Map(agents.map((a) => [a.id, a]));
  const liveIds = new Set(services.gateway.getLiveAgentIds());

  return targets.map((t) => {
    const agent = agentMap.get(t.agent_id);
    const connected = liveIds.has(t.agent_id) && agent?.status !== 'REVOKED';
    const agentStatus =
      agent?.status === 'REVOKED'
        ? 'REVOKED'
        : connected
          ? 'HEALTHY'
          : agent?.status ?? 'OFFLINE';

    return {
      id: t.id,
      workspace_id: t.workspace_id,
      agent_id: t.agent_id,
      name: t.name,
      engine: t.engine,
      host_label: t.host_label,
      read_role_ref: t.read_role_ref,
      write_role_ref: t.write_role_ref,
      tls_mode: t.tls_mode,
      agent_status: agentStatus,
      agent_connected: connected,
    };
  });
}

export interface EvaluateSqlServiceResult {
  evaluation: SqlEvaluationResult;
  explanation?: AiExplanationResponse;
  target?: DbTarget;
}

export async function evaluateSqlForActor(
  services: ControlPlaneServices,
  session: AuthSession,
  input: {
    sql: string;
    target_id?: string;
    dialect?: 'postgres' | 'mysql';
    workspace_id?: string;
    include_explanation?: boolean;
    channel: GovernanceChannel;
    request_id?: string;
    trace_context?: TraceContext;
  }
): Promise<EvaluateSqlServiceResult> {
  const endpoint = input.channel === 'mcp' ? 'mcp:evaluate_sql' : '/api/v1/queries/evaluate';
  const rate = services.evaluateRateLimiter.check(`${session.org_id}:${session.user_id}`);
  if (!rate.allowed) {
    services.telemetry?.recordRateLimitDenial(endpoint);
    await recordSecurityDenial(services.repository, session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: input.target_id ?? null,
      event_type: 'RATE_LIMIT_DENIED',
      outcome: 'TOO_MANY_REQUESTS',
      metadata: {
        channel: input.channel,
        endpoint,
        retry_after_sec: rate.retryAfterSec,
        ...(input.request_id ? { request_id: input.request_id } : {}),
      },
    });
    throw new GovernanceServiceError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Rate limit exceeded for SQL policy evaluation.',
      { retry_after_sec: rate.retryAfterSec }
    );
  }

  let target: DbTarget | undefined;
  let workspaceId = input.workspace_id;
  let dialect: 'postgres' | 'mysql' = input.dialect ?? 'postgres';

  if (input.target_id) {
    const found = await services.repository.getTarget(session.org_id, input.target_id);
    if (!found) {
      throw new GovernanceServiceError(
        404,
        'TARGET_NOT_FOUND',
        'Target database not found in active tenant.'
      );
    }
    target = found;
    workspaceId = found.workspace_id;
    dialect = found.engine === 'mysql' ? 'mysql' : 'postgres';
  }

  const policy = workspaceId
    ? await services.repository.getActivePolicyForWorkspace(session.org_id, workspaceId)
    : undefined;

  const evalStart = performance.now();
  const evalStartWall = Date.now();
  const evaluation = evaluateSqlDeterministically(input.sql, dialect, policy);
  services.telemetry?.recordPolicyDecision(evaluation.risk_level, evaluation.decision, input.channel);
  services.telemetry?.recordSpan({
    name: 'sql.policy.evaluate',
    traceContext: input.trace_context,
    requestId: input.request_id,
    startTimeMs: evalStartWall,
    durationMs: performance.now() - evalStart,
    status: 'OK',
    attributes: {
      channel: input.channel,
      dialect,
      risk_level: evaluation.risk_level,
      decision: evaluation.decision,
    },
  });

  const explanation = input.include_explanation
    ? explainQuerySafely(
        input.sql,
        target ? `target=${target.name} engine=${target.engine}` : undefined,
        dialect
      )
    : undefined;

  if (input.channel === 'mcp') {
    await services.repository.appendAuditEvent(session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: target?.id ?? null,
      target_name: target?.name ?? null,
      event_type: 'MCP_SQL_EVALUATED',
      sql_normalized: evaluation.sql_normalized,
      risk_level: evaluation.risk_level,
      outcome: evaluation.decision,
      rows_affected: 0,
      metadata: {
        channel: 'mcp',
        ast_hash: evaluation.ast_hash,
        risk_category: evaluation.risk_category,
        ...(input.request_id ? { request_id: input.request_id } : {}),
      },
    });
  }

  return { evaluation, explanation, target };
}

export interface SubmitQueryServiceResult {
  httpStatus: 200 | 202 | 403;
  evaluation: SqlEvaluationResult;
  request: QueryRequest;
  execution?: QueryExecutionResult;
  message?: string;
}

export async function submitQueryRequestForActor(
  services: ControlPlaneServices,
  session: AuthSession,
  input: {
    target_id: string;
    sql: string;
    justification?: string;
    ticket_ref?: string;
    max_rows_override?: number;
    channel: GovernanceChannel;
    request_id?: string;
    trace_context?: TraceContext;
  }
): Promise<SubmitQueryServiceResult> {
  await assertRoleOrDeny(services, session, 'submit_query', input.channel, {
    target_id: input.target_id,
    ...(input.request_id ? { correlation_request_id: input.request_id } : {}),
  });

  const target = await services.repository.getTarget(session.org_id, input.target_id);
  if (!target) {
    throw new GovernanceServiceError(
      404,
      'TARGET_NOT_FOUND',
      'Target database not found in active tenant.'
    );
  }

  const basePolicy = await services.repository.getActivePolicyForWorkspace(
    session.org_id,
    target.workspace_id
  );
  // Allow MCP callers to tighten (never relax) row limits
  const effectivePolicy: PolicyRules =
    input.max_rows_override !== undefined
      ? {
          ...basePolicy,
          max_rows: Math.max(1, Math.min(basePolicy.max_rows, input.max_rows_override)),
        }
      : basePolicy;

  const dialect = target.engine === 'mysql' ? 'mysql' : 'postgres';
  const evalResult = evaluateSqlDeterministically(input.sql, dialect, effectivePolicy);
  services.telemetry?.recordPolicyDecision(evalResult.risk_level, evalResult.decision, input.channel);

  // 1. BLOCKED -> record blocked request + immutable audit event
  if (evalResult.decision === 'BLOCK') {
    const blockedReq = await services.repository.createQueryRequest(session.org_id, {
      workspace_id: target.workspace_id,
      target_id: target.id,
      requester_id: session.user_id,
      sql_text: input.sql,
      sql_normalized: evalResult.sql_normalized,
      ast_hash: evalResult.ast_hash,
      risk_level: evalResult.risk_level,
      risk_category: evalResult.risk_category,
      policy_decision: 'BLOCK',
      required_approvals: 0,
      status: 'blocked',
      justification: input.justification ?? '',
      ticket_ref: input.ticket_ref ?? null,
      ttl_minutes: effectivePolicy.lease_ttl_minutes,
    });
    await services.repository.appendAuditEvent(session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: target.id,
      target_name: target.name,
      event_type: 'POLICY_BLOCKED',
      sql_normalized: evalResult.sql_normalized,
      risk_level: evalResult.risk_level,
      outcome: `BLOCKED_${evalResult.risk_category}`,
      rows_affected: 0,
      metadata: {
        channel: input.channel,
        request_id: blockedReq.id,
        ...(input.request_id ? { correlation_id: input.request_id } : {}),
        reasons: evalResult.reasons,
      },
    });
    return {
      httpStatus: 403,
      evaluation: evalResult,
      request: blockedReq,
      message: evalResult.reasons[0] ?? 'Query blocked by deterministic SQL policy engine.',
    };
  }

  // 2. ALLOW (LOW / READ) -> issue short-lived single-use read lease, execute via authenticated outbound agent under dg_read
  if (evalResult.decision === 'ALLOW') {
    if (!services.gateway.isAgentConnected(target.agent_id, session.org_id)) {
      throw new GovernanceServiceError(
        503,
        'AGENT_OFFLINE',
        'Target edge agent is offline or not authenticated over WebSocket.',
        { evaluation: evalResult }
      );
    }

    const allowReq = await services.repository.createQueryRequest(session.org_id, {
      workspace_id: target.workspace_id,
      target_id: target.id,
      requester_id: session.user_id,
      sql_text: input.sql,
      sql_normalized: evalResult.sql_normalized,
      ast_hash: evalResult.ast_hash,
      risk_level: evalResult.risk_level,
      risk_category: evalResult.risk_category,
      policy_decision: 'ALLOW',
      required_approvals: 0,
      status: 'approved',
      justification: input.justification ?? 'Read-only operational query',
      ticket_ref: input.ticket_ref ?? null,
      ttl_minutes: 5,
    });

    const signedLease = await services.repository.issueReadLease(
      session.org_id,
      allowReq.id,
      session.user_id,
      target,
      input.sql,
      evalResult.ast_hash,
      effectivePolicy
    );
    await services.repository.consumeExecutionLease(session.org_id, signedLease.payload.lease_id);
    const dispatchStart = performance.now();
    const dispatchWall = Date.now();
    const execResult = await services.gateway.dispatchLease(
      target.agent_id,
      signedLease,
      input.request_id
    );
    services.telemetry?.recordLeaseExecution(
      execResult.ok ? 'success' : execResult.error_code ?? 'error',
      execResult.role_used,
      input.channel
    );
    services.telemetry?.recordSpan({
      name: 'lease.dispatch',
      traceContext: input.trace_context,
      requestId: input.request_id,
      startTimeMs: dispatchWall,
      durationMs: performance.now() - dispatchStart,
      status: execResult.ok ? 'OK' : 'ERROR',
      attributes: {
        channel: input.channel,
        role_used: execResult.role_used,
        row_count: execResult.row_count,
        ok: execResult.ok,
      },
    });
    if (execResult.error_code === 'AGENT_OFFLINE' || execResult.error_code === 'AGENT_REVOKED') {
      throw new GovernanceServiceError(
        503,
        execResult.error_code,
        execResult.error ?? 'Target edge agent is offline.',
        { evaluation: evalResult, execution: execResult }
      );
    }
    const updatedReq = await services.repository.markRequestExecuted(
      session.org_id,
      allowReq.id,
      execResult
    );

    await services.repository.appendAuditEvent(session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: target.id,
      target_name: target.name,
      event_type: 'QUERY_EXECUTED',
      sql_normalized: evalResult.sql_normalized,
      risk_level: evalResult.risk_level,
      outcome: execResult.ok
        ? 'ALLOW_EXECUTED'
        : `EXEC_ERROR_${execResult.error_code ?? 'UNKNOWN'}`,
      rows_affected: execResult.row_count,
      metadata: {
        channel: input.channel,
        request_id: updatedReq.id,
        ...(input.request_id ? { correlation_id: input.request_id } : {}),
        role_used: execResult.role_used,
        duration_ms: execResult.duration_ms,
        truncated: execResult.truncated,
        execution_mode: execResult.execution_mode ?? 'DEMO_SANDBOX',
      },
    });

    return {
      httpStatus: 200,
      evaluation: evalResult,
      request: updatedReq,
      execution: execResult,
    };
  }

  // 3. REQUIRE_APPROVAL -> create pending request awaiting independent human approver (requester != approver)
  const pendingReq = await services.repository.createQueryRequest(session.org_id, {
    workspace_id: target.workspace_id,
    target_id: target.id,
    requester_id: session.user_id,
    sql_text: input.sql,
    sql_normalized: evalResult.sql_normalized,
    ast_hash: evalResult.ast_hash,
    risk_level: evalResult.risk_level,
    risk_category: evalResult.risk_category,
    policy_decision: 'REQUIRE_APPROVAL',
    required_approvals: evalResult.required_approvals,
    status: 'pending',
    justification: input.justification ?? '',
    ticket_ref: input.ticket_ref ?? null,
    ttl_minutes: 60,
  });

  await services.repository.appendAuditEvent(session.org_id, {
    actor_id: session.user_id,
    actor_email: session.email,
    target_id: target.id,
    target_name: target.name,
    event_type: 'APPROVAL_REQUESTED',
    sql_normalized: evalResult.sql_normalized,
    risk_level: evalResult.risk_level,
    outcome: 'PENDING_APPROVAL',
    rows_affected: 0,
    metadata: {
      channel: input.channel,
      request_id: pendingReq.id,
      ...(input.request_id ? { correlation_id: input.request_id } : {}),
      ticket_ref: pendingReq.ticket_ref,
      required_approvals: evalResult.required_approvals,
    },
  });

  return {
    httpStatus: 202,
    evaluation: evalResult,
    request: pendingReq,
    message: 'Query queued for human-in-the-loop approval.',
  };
}

export async function getRequestStatusForActor(
  services: ControlPlaneServices,
  session: AuthSession,
  requestId: string
): Promise<{ request: QueryRequest; approvals: ApprovalRecord[] }> {
  const request = await services.repository.getQueryRequest(session.org_id, requestId);
  if (!request) {
    throw new GovernanceServiceError(404, 'NOT_FOUND', 'Query request not found in active tenant.');
  }
  const approvals = await services.repository.listApprovalsForRequest(session.org_id, requestId);
  return { request, approvals };
}

export async function executeApprovedLeaseForActor(
  services: ControlPlaneServices,
  session: AuthSession,
  input: {
    request_id: string;
    channel: GovernanceChannel;
    correlation_id?: string;
    trace_context?: TraceContext;
  }
): Promise<{
  request: QueryRequest;
  lease_id: string;
  execution: QueryExecutionResult;
}> {
  await assertRoleOrDeny(services, session, 'submit_query', input.channel, {
    request_id: input.request_id,
  });

  const queryReq = await services.repository.getQueryRequest(session.org_id, input.request_id);
  if (!queryReq) {
    throw new GovernanceServiceError(404, 'NOT_FOUND', 'Query request not found.');
  }

  // Bind execution authority strictly to original requester, admin, or owner (T-0104)
  const isAuthorizedExecutor =
    queryReq.requester_id === session.user_id ||
    session.role === 'owner' ||
    session.role === 'admin';
  if (!isAuthorizedExecutor) {
    await recordSecurityDenial(services.repository, session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: queryReq.target_id,
      target_name: queryReq.target_name ?? null,
      event_type: 'EXECUTOR_DENIED',
      sql_normalized: queryReq.sql_normalized,
      risk_level: queryReq.risk_level,
      outcome: 'FORBIDDEN',
      metadata: {
        channel: input.channel,
        request_id: queryReq.id,
        requester_id: queryReq.requester_id,
        attempted_executor_role: session.role,
      },
    });
    throw new GovernanceServiceError(
      403,
      'EXECUTOR_FORBIDDEN',
      'Only the original requester, admin, or owner may execute an approved lease.'
    );
  }

  if (queryReq.status === 'revoked') {
    await recordSecurityDenial(services.repository, session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: queryReq.target_id,
      target_name: queryReq.target_name ?? null,
      event_type: 'LEASE_EXECUTION_DENIED',
      sql_normalized: queryReq.sql_normalized,
      risk_level: queryReq.risk_level,
      outcome: 'APPROVAL_REVOKED',
      metadata: {
        channel: input.channel,
        request_id: queryReq.id,
        lease_id: queryReq.lease_id ?? null,
      },
    });
    throw new GovernanceServiceError(
      409,
      'APPROVAL_REVOKED',
      'Approval for this query request has been revoked.'
    );
  }

  if (!queryReq.lease_id) {
    await recordSecurityDenial(services.repository, session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: queryReq.target_id,
      target_name: queryReq.target_name ?? null,
      event_type: 'LEASE_EXECUTION_DENIED',
      sql_normalized: queryReq.sql_normalized,
      risk_level: queryReq.risk_level,
      outcome: 'LEASE_MISSING',
      metadata: {
        channel: input.channel,
        request_id: queryReq.id,
        status: queryReq.status,
      },
    });
    throw new GovernanceServiceError(
      409,
      'LEASE_INVALID',
      'No approved execution lease exists for this request.'
    );
  }

  const target = await services.repository.getTarget(session.org_id, queryReq.target_id);
  if (!target) {
    throw new GovernanceServiceError(404, 'NOT_FOUND', 'Database target not found.');
  }

  // Fail closed BEFORE consuming single-use lease if target edge agent is disconnected (T-0102)
  if (!services.gateway.isAgentConnected(target.agent_id, session.org_id)) {
    throw new GovernanceServiceError(
      503,
      'AGENT_OFFLINE',
      'Target edge agent is offline or not authenticated over WebSocket.'
    );
  }

  try {
    const signedLease = await services.repository.consumeExecutionLease(
      session.org_id,
      queryReq.lease_id
    );
    const dispatchStart = performance.now();
    const dispatchWall = Date.now();
    const execResult = await services.gateway.dispatchLease(
      target.agent_id,
      signedLease,
      input.correlation_id
    );
    services.telemetry?.recordLeaseExecution(
      execResult.ok ? 'success' : execResult.error_code ?? 'error',
      execResult.role_used,
      input.channel
    );
    services.telemetry?.recordSpan({
      name: 'lease.dispatch',
      traceContext: input.trace_context,
      requestId: input.correlation_id,
      startTimeMs: dispatchWall,
      durationMs: performance.now() - dispatchStart,
      status: execResult.ok ? 'OK' : 'ERROR',
      attributes: {
        channel: input.channel,
        role_used: execResult.role_used,
        rows_affected: execResult.rows_affected,
        ok: execResult.ok,
      },
    });
    if (execResult.error_code === 'AGENT_OFFLINE' || execResult.error_code === 'AGENT_REVOKED') {
      throw new GovernanceServiceError(
        503,
        execResult.error_code,
        execResult.error ?? 'Target edge agent disconnected during dispatch.',
        { execution: execResult }
      );
    }
    const updatedReq = await services.repository.markRequestExecuted(
      session.org_id,
      queryReq.id,
      execResult
    );

    await services.repository.appendAuditEvent(session.org_id, {
      actor_id: session.user_id,
      actor_email: session.email,
      target_id: target.id,
      target_name: target.name,
      event_type: 'APPROVED_QUERY_EXECUTED',
      sql_normalized: queryReq.sql_normalized,
      risk_level: queryReq.risk_level,
      outcome: execResult.ok
        ? 'EXECUTED'
        : `EXEC_ERROR_${execResult.error_code ?? 'UNKNOWN'}`,
      rows_affected: execResult.rows_affected || execResult.row_count,
      metadata: {
        channel: input.channel,
        request_id: queryReq.id,
        ...(input.correlation_id ? { correlation_id: input.correlation_id } : {}),
        lease_id: signedLease.payload.lease_id,
        role_used: execResult.role_used,
        duration_ms: execResult.duration_ms,
        execution_mode: execResult.execution_mode ?? 'DEMO_SANDBOX',
      },
    });

    return {
      request: updatedReq,
      lease_id: signedLease.payload.lease_id,
      execution: execResult,
    };
  } catch (err) {
    if (err instanceof GovernanceServiceError) throw err;
    if (err instanceof GoneError) {
      await recordSecurityDenial(services.repository, session.org_id, {
        actor_id: session.user_id,
        actor_email: session.email,
        target_id: queryReq.target_id,
        target_name: queryReq.target_name ?? null,
        event_type: 'LEASE_EXECUTION_DENIED',
        sql_normalized: queryReq.sql_normalized,
        risk_level: queryReq.risk_level,
        outcome: err.code,
        metadata: {
          channel: input.channel,
          request_id: queryReq.id,
          lease_id: queryReq.lease_id,
        },
      });
      throw new GovernanceServiceError(410, err.code, err.message);
    }
    if (err instanceof ConflictError) {
      await recordSecurityDenial(services.repository, session.org_id, {
        actor_id: session.user_id,
        actor_email: session.email,
        target_id: queryReq.target_id,
        target_name: queryReq.target_name ?? null,
        event_type: 'LEASE_EXECUTION_DENIED',
        sql_normalized: queryReq.sql_normalized,
        risk_level: queryReq.risk_level,
        outcome: err.code,
        metadata: {
          channel: input.channel,
          request_id: queryReq.id,
          lease_id: queryReq.lease_id,
        },
      });
      throw new GovernanceServiceError(409, err.code, err.message);
    }
    throw new GovernanceServiceError(500, 'INTERNAL_ERROR', 'Execution failed.');
  }
}
