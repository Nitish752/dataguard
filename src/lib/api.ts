import type {
  Agent,
  ApprovalRecord,
  AuditEvent,
  AuthSession,
  DbEngine,
  DbTarget,
  Organization,
  PlanCode,
  Policy,
  PolicyRules,
  PostureFinding,
  PostureScanMode,
  QueryExecutionResult,
  QueryRequest,
  Role,
  SqlEvaluationResult,
  Subscription,
  Workspace,
} from '../server/types.ts';
import type { AiExplanationResponse } from '../server/sqlPolicyEngine.ts';

// Strictly in-memory Bearer token (never localStorage or sessionStorage)
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly data: Record<string, unknown>;

  constructor(status: number, message: string, code = 'API_ERROR', data: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (inMemoryToken) {
    headers['Authorization'] = `Bearer ${inMemoryToken}`;
  }
  const res = await fetch(url, { ...init, headers });
  const text = await res.text();
  let parsed: Record<string, unknown> = {};
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    parsed = { error: text };
  }
  if (!res.ok) {
    throw new ApiError(
      res.status,
      String(parsed.error ?? `Request failed (${res.status})`),
      String(parsed.code ?? 'API_ERROR'),
      parsed
    );
  }
  return parsed as T;
}

export interface DevPersona {
  user_id: string;
  email: string;
  full_name: string;
  org_id: string;
  org_name: string;
  role: Role;
}

export interface AgentWithWs extends Agent {
  ws_connected: boolean;
}

export interface MeResponse {
  session: AuthSession;
  organization: Organization;
  subscription: Subscription;
  workspaces: Workspace[];
  team: Array<{
    membership_id: string;
    user_id: string;
    email: string;
    full_name: string;
    role: Role;
    created_at: string;
  }>;
}

export const api = {
  getDevPersonas: () => requestJson<{ personas: DevPersona[] }>('/api/v1/auth/dev-personas'),

  createDevSession: async (user_id: string, org_id: string) => {
    const res = await requestJson<{ token: string; session: AuthSession }>('/api/v1/auth/dev-session', {
      method: 'POST',
      body: JSON.stringify({ user_id, org_id }),
    });
    setAuthToken(res.token);
    return res;
  },

  register: async (payload: { email: string; full_name: string; password: string; org_name: string }) => {
    const res = await requestJson<{ token: string; session: AuthSession; workspace: Workspace }>(
      '/api/v1/auth/register',
      { method: 'POST', body: JSON.stringify(payload) }
    );
    setAuthToken(res.token);
    return res;
  },

  login: async (payload: { email: string; password: string }) => {
    const res = await requestJson<{ token: string; session: AuthSession }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setAuthToken(res.token);
    return res;
  },

  logout: async () => {
    try {
      await requestJson<{ revoked: boolean; jti: string | null }>('/api/v1/auth/logout', {
        method: 'POST',
      });
    } finally {
      setAuthToken(null);
    }
  },

  getMe: () => requestJson<MeResponse>('/api/v1/auth/me'),

  getAgents: (workspaceId?: string) =>
    requestJson<{ agents: AgentWithWs[] }>(
      `/api/v1/agents${workspaceId ? `?workspace_id=${encodeURIComponent(workspaceId)}` : ''}`
    ),

  createPairingToken: (payload: { workspace_id: string; agent_name: string; ttl_minutes?: number }) =>
    requestJson<{
      token: string;
      token_id: string;
      expires_at: string;
      agent_name: string;
      docker_command: string;
    }>('/api/v1/agents/pairing-tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  pairAgent: (pairing_token: string) =>
    requestJson<{ agent: Agent; status: string }>('/api/v1/agents/pair', {
      method: 'POST',
      body: JSON.stringify({ pairing_token, version: '1.0.0' }),
    }),

  revokeAgent: (agentId: string) =>
    requestJson<{ agent: AgentWithWs; ws_disconnected: boolean }>(
      `/api/v1/agents/${encodeURIComponent(agentId)}/revoke`,
      { method: 'POST' }
    ),

  getTargets: (workspaceId?: string) =>
    requestJson<{ targets: DbTarget[] }>(
      `/api/v1/targets${workspaceId ? `?workspace_id=${encodeURIComponent(workspaceId)}` : ''}`
    ),

  createTarget: (payload: {
    workspace_id: string;
    agent_id: string;
    name: string;
    engine: DbEngine;
    host_label: string;
    read_role_ref: string;
    write_role_ref: string;
    tls_mode: DbTarget['tls_mode'];
  }) =>
    requestJson<{ target: DbTarget }>('/api/v1/targets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getPolicies: (workspaceId?: string) =>
    requestJson<{ policies: Policy[] }>(
      `/api/v1/policies${workspaceId ? `?workspace_id=${encodeURIComponent(workspaceId)}` : ''}`
    ),

  updatePolicy: (policyId: string, rules: PolicyRules) =>
    requestJson<{ policy: Policy }>(`/api/v1/policies/${encodeURIComponent(policyId)}`, {
      method: 'PUT',
      body: JSON.stringify(rules),
    }),

  evaluateSql: (payload: { sql: string; dialect?: 'postgres' | 'mysql'; workspace_id?: string }) =>
    requestJson<{ evaluation: SqlEvaluationResult }>('/api/v1/queries/evaluate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  explainSql: (payload: { sql: string; metadata_context?: string; dialect?: 'postgres' | 'mysql' }) =>
    requestJson<{ explanation: AiExplanationResponse }>('/api/v1/ai/explain-query', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getQueryRequests: (status?: string) =>
    requestJson<{ requests: QueryRequest[] }>(
      `/api/v1/queries/requests${status && status !== 'all' ? `?status=${encodeURIComponent(status)}` : ''}`
    ),

  submitQueryRequest: (payload: {
    target_id: string;
    sql: string;
    justification?: string;
    ticket_ref?: string;
  }) =>
    requestJson<{
      evaluation: SqlEvaluationResult;
      request: QueryRequest;
      execution?: QueryExecutionResult;
      message?: string;
    }>('/api/v1/queries/requests', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getApprovalsForRequest: (requestId: string) =>
    requestJson<{ approvals: ApprovalRecord[] }>(
      `/api/v1/queries/requests/${encodeURIComponent(requestId)}/approvals`
    ),

  decideRequest: (requestId: string, decision: 'approved' | 'rejected', comment: string) =>
    requestJson<{
      request: QueryRequest;
      approval: ApprovalRecord;
      lease_id: string | null;
      lease_expires_at: string | null;
    }>(`/api/v1/approvals/${encodeURIComponent(requestId)}/decide`, {
      method: 'POST',
      body: JSON.stringify({ decision, comment }),
    }),

  revokeApproval: (requestId: string, reason?: string) =>
    requestJson<{ request: QueryRequest; lease_revoked: boolean }>(
      `/api/v1/approvals/${encodeURIComponent(requestId)}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify(reason ? { reason } : {}),
      }
    ),

  executeApprovedRequest: (requestId: string) =>
    requestJson<{ request: QueryRequest; execution: QueryExecutionResult }>(
      `/api/v1/queries/requests/${encodeURIComponent(requestId)}/execute`,
      { method: 'POST' }
    ),

  getAuditEvents: (eventType?: string) =>
    requestJson<{ scope: string; events: AuditEvent[] }>(
      `/api/v1/audit/events${eventType && eventType !== 'all' ? `?event_type=${encodeURIComponent(eventType)}` : ''}`
    ),

  verifyAuditChain: () =>
    requestJson<{
      valid: boolean;
      checked_count: number;
      broken_at_seq: number | null;
      reason?: string;
      head_hash: string | null;
    }>('/api/v1/audit/verify'),

  exportAudit: async (format: 'json' | 'csv') => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (inMemoryToken) headers['Authorization'] = `Bearer ${inMemoryToken}`;
    const res = await fetch('/api/v1/audit/export', {
      method: 'POST',
      headers,
      body: JSON.stringify({ format }),
    });
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { error?: string; code?: string };
      throw new ApiError(res.status, err.error ?? 'Export failed', err.code ?? 'EXPORT_ERROR');
    }
    return res.text();
  },

  getPostureFindings: (targetId?: string) =>
    requestJson<{ findings: PostureFinding[] }>(
      `/api/v1/posture/findings${targetId ? `?target_id=${encodeURIComponent(targetId)}` : ''}`
    ),

  runPostureScan: (targetId: string) =>
    requestJson<{
      target: DbTarget;
      scan_mode: PostureScanMode;
      scan_note: string;
      findings: PostureFinding[];
    }>(`/api/v1/posture/scan/${encodeURIComponent(targetId)}`, { method: 'POST' }),

  getBilling: () =>
    requestJson<{
      subscription: Subscription;
      usage: { connections_used: number; users_used: number };
      plans: Record<
        PlanCode,
        { label: string; priceMonthly: number; maxConnections: number; maxUsers: number; retentionDays: number }
      >;
    }>('/api/v1/billing/subscription'),

  checkoutPlan: (plan_code: PlanCode) =>
    requestJson<{ mode: string; stripe_event_id: string; subscription: Subscription }>(
      '/api/v1/billing/checkout',
      { method: 'POST', body: JSON.stringify({ plan_code }) }
    ),

  getMcpConfig: () => requestJson<McpConfigResponse>('/api/v1/mcp/config'),
};

export interface McpConfigResponse {
  server_name: string;
  server_version: string;
  org_id: string;
  org_name: string;
  actor_role: Role;
  transports: {
    streamable_http: {
      endpoint_path: string;
      auth_header: string;
      mode: string;
    };
    stdio: {
      command: string;
      env_var: string;
    };
  };
  guardrails: {
    default_max_rows: number;
    hard_max_rows: number;
    max_response_bytes: number;
    untrusted_data_envelope: boolean;
    secret_scrubbing: boolean;
    audit_channel: string;
  };
  tools: Array<{
    name: string;
    title: string;
    description: string;
    rbac_action: string;
    policy_behavior: string;
  }>;
}
