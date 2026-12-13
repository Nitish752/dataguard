import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDataGuardApp, type DataGuardAppContext } from '../src/server/app.ts';
import { startLocalOutboundAgent } from '../src/server/agentEngine.ts';
import { signJwt } from '../src/server/security.ts';
import { SEED_IDS } from '../src/server/store.ts';
import type { Role } from '../src/server/types.ts';

const ALL_ROLES: Role[] = ['owner', 'admin', 'approver', 'operator', 'auditor'];

function tokenFor(
  userId: string,
  orgId: string,
  role: Role,
  email: string,
  fullName: string,
  orgName: string
): string {
  return signJwt({
    user_id: userId,
    org_id: orgId,
    role,
    email,
    full_name: fullName,
    org_name: orgName,
  });
}

const ROLE_TOKENS: Record<Role, () => string> = {
  owner: () =>
    tokenFor(
      SEED_IDS.USER_OWNER,
      SEED_IDS.ORG_ACME,
      'owner',
      'maya.chen@acmefintech.io',
      'Maya Chen',
      'Acme FinTech'
    ),
  admin: () =>
    tokenFor(
      SEED_IDS.USER_ADMIN,
      SEED_IDS.ORG_ACME,
      'admin',
      'liam.patel@acmefintech.io',
      'Liam Patel',
      'Acme FinTech'
    ),
  approver: () =>
    tokenFor(
      SEED_IDS.USER_APPROVER,
      SEED_IDS.ORG_ACME,
      'approver',
      'elena.rossi@acmefintech.io',
      'Elena Rossi',
      'Acme FinTech'
    ),
  operator: () =>
    tokenFor(
      SEED_IDS.USER_OPERATOR,
      SEED_IDS.ORG_ACME,
      'operator',
      'marcus.vance@acmefintech.io',
      'Marcus Vance',
      'Acme FinTech'
    ),
  auditor: () =>
    tokenFor(
      SEED_IDS.USER_AUDITOR,
      SEED_IDS.ORG_ACME,
      'auditor',
      'priya.nair@acmefintech.io',
      'Priya Nair',
      'Acme FinTech'
    ),
};

const meridianOwnerToken = () =>
  tokenFor(
    SEED_IDS.USER_MERIDIAN_OWNER,
    SEED_IDS.ORG_MERIDIAN,
    'owner',
    'david.kim@meridianhealth.org',
    'David Kim',
    'Meridian Health'
  );

async function apiFetch(baseUrl: string, path: string, init?: RequestInit & { token?: string }) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (init?.token) headers['Authorization'] = `Bearer ${init.token}`;
  const res = await fetch(`${baseUrl}${path}`, { ...init, headers });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json, text };
}

describe('Phase 7 — Exhaustive Endpoint-to-Role RBAC Authorization Matrix (T-0702)', () => {
  let ctx: DataGuardAppContext;
  let server: http.Server;
  let baseUrl: string;
  const activeAgents: Array<{ close: () => void }> = [];
  let acmePolicyId: string;
  let acmePendingRequestId: string;

  beforeAll(async () => {
    ctx = createDataGuardApp({
      nodeEnv: 'test',
      allowSandboxSqlite: true,
      enableDevPersonas: false,
      requestRateLimitMax: 200,
    });
    server = http.createServer(ctx.app);
    ctx.gateway.attach(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;
    const wsUrl = `ws://127.0.0.1:${port}/api/v1/agent/ws`;

    const acmeAgent = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_ACME_PROD,
      ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_ACME_PROD)!,
      SEED_IDS.ORG_ACME,
      ctx.adapterRegistry,
      10
    );
    activeAgents.push(acmeAgent);
    await acmeAgent.ready;

    const policies = await ctx.repository.listPolicies(SEED_IDS.ORG_ACME);
    acmePolicyId = policies[0].id;
    const pendingReqs = await ctx.repository.listQueryRequests(SEED_IDS.ORG_ACME, 'pending');
    acmePendingRequestId = pendingReqs[0].id;
  });

  afterAll(async () => {
    for (const a of activeAgents) a.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await ctx.repository.close();
  });

  it('RBAC-MATRIX-01: Unauthenticated and revoked tokens are rejected (401) across all protected REST endpoints', async () => {
    const revokedToken = ROLE_TOKENS.owner();
    const logoutRes = await apiFetch(baseUrl, '/api/v1/auth/logout', {
      method: 'POST',
      token: revokedToken,
    });
    expect(logoutRes.status).toBe(200);

    const protectedEndpoints: Array<{ method: string; path: string; body?: unknown }> = [
      { method: 'GET', path: '/api/v1/auth/me' },
      { method: 'POST', path: '/api/v1/auth/logout' },
      { method: 'GET', path: '/api/v1/orgs/current' },
      { method: 'GET', path: '/api/v1/workspaces' },
      { method: 'POST', path: '/api/v1/workspaces', body: { name: 'unauth', environment_type: 'dev' } },
      { method: 'GET', path: '/api/v1/agents' },
      { method: 'POST', path: '/api/v1/agents/pairing-tokens', body: {} },
      { method: 'POST', path: `/api/v1/agents/${SEED_IDS.AGENT_ACME_PROD}/revoke` },
      { method: 'GET', path: '/api/v1/targets' },
      { method: 'POST', path: '/api/v1/targets', body: {} },
      { method: 'GET', path: '/api/v1/policies' },
      { method: 'PUT', path: `/api/v1/policies/${acmePolicyId}`, body: {} },
      { method: 'POST', path: '/api/v1/queries/evaluate', body: { sql: 'SELECT 1' } },
      { method: 'GET', path: '/api/v1/queries/requests' },
      { method: 'POST', path: '/api/v1/queries/requests', body: {} },
      { method: 'POST', path: `/api/v1/approvals/${acmePendingRequestId}/decide`, body: {} },
      { method: 'POST', path: `/api/v1/approvals/${acmePendingRequestId}/revoke`, body: {} },
      { method: 'POST', path: `/api/v1/queries/requests/${acmePendingRequestId}/execute` },
      { method: 'GET', path: '/api/v1/audit/events' },
      { method: 'GET', path: '/api/v1/audit/verify' },
      { method: 'POST', path: '/api/v1/audit/export', body: { format: 'json' } },
      { method: 'GET', path: '/api/v1/posture/findings' },
      { method: 'GET', path: `/api/v1/posture/targets/${SEED_IDS.TARGET_ACME_PG_PROD}` },
      { method: 'POST', path: `/api/v1/posture/scan/${SEED_IDS.TARGET_ACME_PG_PROD}` },
      { method: 'POST', path: '/api/v1/ai/explain-query', body: { sql: 'SELECT 1' } },
      { method: 'GET', path: '/api/v1/billing/subscription' },
      { method: 'POST', path: '/api/v1/billing/checkout', body: { plan_code: 'starter' } },
      { method: 'GET', path: '/api/v1/mcp/config' },
    ];

    for (const ep of protectedEndpoints) {
      const noAuth = await apiFetch(baseUrl, ep.path, {
        method: ep.method,
        body: ep.body ? JSON.stringify(ep.body) : undefined,
      });
      expect(noAuth.status, `Unauth ${ep.method} ${ep.path}`).toBe(401);
      expect(noAuth.json.code).toBe('UNAUTHORIZED');

      const withRevoked = await apiFetch(baseUrl, ep.path, {
        method: ep.method,
        token: revokedToken,
        body: ep.body ? JSON.stringify(ep.body) : undefined,
      });
      expect(withRevoked.status, `Revoked ${ep.method} ${ep.path}`).toBe(401);
      expect(withRevoked.json.code).toBe('TOKEN_REVOKED');
    }
  });

  it('RBAC-MATRIX-02: Shared read & evaluation endpoints succeed (200) for all 5 authenticated roles', async () => {
    const readPaths = [
      '/api/v1/auth/me',
      '/api/v1/orgs/current',
      '/api/v1/workspaces',
      '/api/v1/agents',
      '/api/v1/targets',
      '/api/v1/policies',
      '/api/v1/queries/requests',
      '/api/v1/audit/verify',
      '/api/v1/posture/findings',
      `/api/v1/posture/targets/${SEED_IDS.TARGET_ACME_PG_PROD}`,
      '/api/v1/billing/subscription',
      '/api/v1/mcp/config',
    ];

    for (const role of ALL_ROLES) {
      const token = ROLE_TOKENS[role]();
      for (const path of readPaths) {
        const res = await apiFetch(baseUrl, path, { token });
        expect(res.status, `${role} GET ${path}`).toBe(200);
      }

      const evalRes = await apiFetch(baseUrl, '/api/v1/queries/evaluate', {
        method: 'POST',
        token,
        body: JSON.stringify({ sql: 'SELECT 1;' }),
      });
      expect(evalRes.status, `${role} POST /queries/evaluate`).toBe(200);

      const explainRes = await apiFetch(baseUrl, '/api/v1/ai/explain-query', {
        method: 'POST',
        token,
        body: JSON.stringify({ sql: 'SELECT 1;' }),
      });
      expect(explainRes.status, `${role} POST /ai/explain-query`).toBe(200);
    }
  });

  it('RBAC-MATRIX-03: manage_org_and_policies (POST /workspaces, PUT /policies/:id) strictly owner & admin only', async () => {
    const allowed = new Set<Role>(['owner', 'admin']);
    const validRules = {
      allow_read: true,
      require_approval_bounded_write: true,
      require_approval_ddl_privilege: true,
      block_destructive: true,
      allow_destructive_two_person_override: false,
      max_rows: 500,
      statement_timeout_ms: 5000,
      lock_timeout_ms: 2000,
      lease_ttl_minutes: 15,
    };

    for (const role of ALL_ROLES) {
      const token = ROLE_TOKENS[role]();
      const wsRes = await apiFetch(baseUrl, '/api/v1/workspaces', {
        method: 'POST',
        token,
        body: JSON.stringify({ name: `ws-${role}-matrix`, environment_type: 'dev' }),
      });
      const polRes = await apiFetch(baseUrl, `/api/v1/policies/${acmePolicyId}`, {
        method: 'PUT',
        token,
        body: JSON.stringify(validRules),
      });

      if (allowed.has(role)) {
        expect(wsRes.status, `${role} POST /workspaces`).toBe(201);
        expect(polRes.status, `${role} PUT /policies`).toBe(200);
      } else {
        expect(wsRes.status, `${role} POST /workspaces`).toBe(403);
        expect(wsRes.json.code).toBe('RBAC_FORBIDDEN');
        expect(polRes.status, `${role} PUT /policies`).toBe(403);
        expect(polRes.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-04: manage_agents_and_targets (pairing-tokens, revoke agent, create target) strictly owner & admin only', async () => {
    const allowed = new Set<Role>(['owner', 'admin']);

    for (const role of ALL_ROLES) {
      const token = ROLE_TOKENS[role]();

      const pairTok = await apiFetch(baseUrl, '/api/v1/agents/pairing-tokens', {
        method: 'POST',
        token,
        body: JSON.stringify({
          workspace_id: SEED_IDS.WS_ACME_PROD,
          agent_name: `rbac-agent-${role}`,
          ttl_minutes: 5,
        }),
      });

      const targetCreate = await apiFetch(baseUrl, '/api/v1/targets', {
        method: 'POST',
        token,
        body: JSON.stringify({
          workspace_id: SEED_IDS.WS_ACME_PROD,
          agent_id: SEED_IDS.AGENT_ACME_PROD,
          name: `rbac-target-${role}`,
          engine: 'postgres',
          host_label: `rbac-${role}.vpc.internal`,
          read_role_ref: 'DG_READ',
          write_role_ref: 'DG_WRITE',
          tls_mode: 'verify-full',
        }),
      });

      // Use a non-existent UUID for agent revoke so RBAC runs before 404 without disconnecting live seeded agent
      const revokeAttempt = await apiFetch(
        baseUrl,
        '/api/v1/agents/00000000-0000-4000-8000-999999999999/revoke',
        { method: 'POST', token }
      );

      if (allowed.has(role)) {
        expect(pairTok.status, `${role} POST /pairing-tokens`).toBe(201);
        expect(targetCreate.status, `${role} POST /targets`).toBe(201);
        expect(revokeAttempt.status, `${role} POST /agents/:id/revoke`).toBe(404);
      } else {
        expect(pairTok.status, `${role} POST /pairing-tokens`).toBe(403);
        expect(pairTok.json.code).toBe('RBAC_FORBIDDEN');
        expect(targetCreate.status, `${role} POST /targets`).toBe(403);
        expect(targetCreate.json.code).toBe('RBAC_FORBIDDEN');
        expect(revokeAttempt.status, `${role} POST /agents/:id/revoke`).toBe(403);
        expect(revokeAttempt.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-05: submit_query (POST /api/v1/queries/requests) allowed for owner/admin/approver/operator, denied for auditor', async () => {
    const allowed = new Set<Role>(['owner', 'admin', 'approver', 'operator']);

    for (const role of ALL_ROLES) {
      const res = await apiFetch(baseUrl, '/api/v1/queries/requests', {
        method: 'POST',
        token: ROLE_TOKENS[role](),
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_ACME_PG_PROD,
          sql: 'SELECT id, company_name FROM customers LIMIT 1;',
          justification: `RBAC matrix submit test (${role})`,
        }),
      });
      if (allowed.has(role)) {
        expect(res.status, `${role} POST /queries/requests`).toBe(200);
      } else {
        expect(res.status, `${role} POST /queries/requests`).toBe(403);
        expect(res.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-06: approve_query (POST /approvals/:id/decide & /revoke) strictly owner/admin/approver only', async () => {
    const allowed = new Set<Role>(['owner', 'admin', 'approver']);

    // Test decide against fresh pending requests submitted by operator
    for (const role of ALL_ROLES) {
      const sub = await apiFetch(baseUrl, '/api/v1/queries/requests', {
        method: 'POST',
        token: ROLE_TOKENS.operator(),
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_ACME_PG_PROD,
          sql: "UPDATE customers SET tier = 'enterprise' WHERE id = 1;",
          justification: `Pending for ${role} decide test`,
        }),
      });
      expect(sub.status).toBe(202);
      const reqId = (sub.json.request as { id: string }).id;

      const decideRes = await apiFetch(baseUrl, `/api/v1/approvals/${reqId}/decide`, {
        method: 'POST',
        token: ROLE_TOKENS[role](),
        body: JSON.stringify({ decision: 'approved', comment: `Decided by ${role}` }),
      });

      const revokeRes = await apiFetch(baseUrl, `/api/v1/approvals/${reqId}/revoke`, {
        method: 'POST',
        token: ROLE_TOKENS[role](),
        body: JSON.stringify({ reason: `Revoke test by ${role}` }),
      });

      if (allowed.has(role)) {
        expect(decideRes.status, `${role} decide`).toBe(200);
        expect(revokeRes.status, `${role} revoke`).toBe(200);
      } else {
        expect(decideRes.status, `${role} decide`).toBe(403);
        expect(decideRes.json.code).toBe('RBAC_FORBIDDEN');
        expect(revokeRes.status, `${role} revoke`).toBe(403);
        expect(revokeRes.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-07: executeApprovedRequest (POST /queries/requests/:id/execute) enforces submit_query RBAC + requester/admin ownership', async () => {
    const allowed = new Set<Role>(['owner', 'admin', 'approver', 'operator']);

    for (const role of ALL_ROLES) {
      // Requester submits their own bounded write (or operator submits for auditor test)
      const submitterRole: Role = role === 'auditor' ? 'operator' : role;
      const approverRole: Role = submitterRole === 'approver' ? 'admin' : 'approver';

      const sub = await apiFetch(baseUrl, '/api/v1/queries/requests', {
        method: 'POST',
        token: ROLE_TOKENS[submitterRole](),
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_ACME_PG_PROD,
          sql: "UPDATE customers SET tier = 'enterprise' WHERE id = 2;",
          justification: `Execute test (${role})`,
        }),
      });
      const reqId = (sub.json.request as { id: string }).id;

      const appRes = await apiFetch(baseUrl, `/api/v1/approvals/${reqId}/decide`, {
        method: 'POST',
        token: ROLE_TOKENS[approverRole](),
        body: JSON.stringify({ decision: 'approved', comment: 'Approved for execute test' }),
      });
      expect(appRes.status).toBe(200);

      const execRes = await apiFetch(baseUrl, `/api/v1/queries/requests/${reqId}/execute`, {
        method: 'POST',
        token: ROLE_TOKENS[role](),
      });

      if (allowed.has(role)) {
        expect(execRes.status, `${role} execute`).toBe(200);
      } else {
        expect(execRes.status, `${role} execute`).toBe(403);
        expect(execRes.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-08: GET /api/v1/audit/events scopes operator strictly to own events while owner/admin/approver/auditor view organization_wide scope', async () => {
    for (const role of ALL_ROLES) {
      const res = await apiFetch(baseUrl, '/api/v1/audit/events', {
        token: ROLE_TOKENS[role](),
      });
      expect(res.status).toBe(200);
      if (role === 'operator') {
        expect(res.json.scope).toBe('own_events_only');
        const events = res.json.events as Array<{ actor_id: string }>;
        expect(events.every((e) => e.actor_id === SEED_IDS.USER_OPERATOR)).toBe(true);
      } else {
        expect(res.json.scope).toBe('organization_wide');
      }
    }
  });

  it('RBAC-MATRIX-09: export_audit (POST /api/v1/audit/export) allowed for owner/admin/approver/auditor, denied for operator', async () => {
    const allowed = new Set<Role>(['owner', 'admin', 'approver', 'auditor']);

    for (const role of ALL_ROLES) {
      const res = await apiFetch(baseUrl, '/api/v1/audit/export', {
        method: 'POST',
        token: ROLE_TOKENS[role](),
        body: JSON.stringify({ format: 'json' }),
      });
      if (allowed.has(role)) {
        expect(res.status, `${role} export audit`).toBe(200);
      } else {
        expect(res.status, `${role} export audit`).toBe(403);
        expect(res.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-10: run_posture_scan (POST /api/v1/posture/scan/:target_id) strictly owner & admin only', async () => {
    const allowed = new Set<Role>(['owner', 'admin']);

    for (const role of ALL_ROLES) {
      const res = await apiFetch(
        baseUrl,
        `/api/v1/posture/scan/${SEED_IDS.TARGET_ACME_PG_PROD}`,
        { method: 'POST', token: ROLE_TOKENS[role]() }
      );
      if (allowed.has(role)) {
        expect(res.status, `${role} posture scan`).toBe(200);
      } else {
        expect(res.status, `${role} posture scan`).toBe(403);
        expect(res.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-11: manage_billing (POST /api/v1/billing/checkout) strictly owner ONLY', async () => {
    for (const role of ALL_ROLES) {
      const res = await apiFetch(baseUrl, '/api/v1/billing/checkout', {
        method: 'POST',
        token: ROLE_TOKENS[role](),
        body: JSON.stringify({ plan_code: 'business' }),
      });
      if (role === 'owner') {
        expect(res.status, `${role} billing checkout`).toBe(200);
      } else {
        expect(res.status, `${role} billing checkout`).toBe(403);
        expect(res.json.code).toBe('RBAC_FORBIDDEN');
      }
    }
  });

  it('RBAC-MATRIX-12: Cross-tenant isolation prevents Meridian owner from reading/mutating Acme resources & RBAC denials are audited', async () => {
    const mToken = meridianOwnerToken();

    // Cross-tenant target read & posture scan
    const targetRead = await apiFetch(
      baseUrl,
      `/api/v1/posture/targets/${SEED_IDS.TARGET_ACME_PG_PROD}`,
      { token: mToken }
    );
    expect(targetRead.status).toBe(404);

    const targetScan = await apiFetch(
      baseUrl,
      `/api/v1/posture/scan/${SEED_IDS.TARGET_ACME_PG_PROD}`,
      { method: 'POST', token: mToken }
    );
    expect(targetScan.status).toBe(404);

    // Cross-tenant policy update
    const polUpdate = await apiFetch(baseUrl, `/api/v1/policies/${acmePolicyId}`, {
      method: 'PUT',
      token: mToken,
      body: JSON.stringify({
        allow_read: true,
        require_approval_bounded_write: false,
        require_approval_ddl_privilege: false,
        block_destructive: false,
        allow_destructive_two_person_override: false,
        max_rows: 500,
        statement_timeout_ms: 5000,
        lock_timeout_ms: 2000,
        lease_ttl_minutes: 15,
      }),
    });
    expect(polUpdate.status).toBe(404);

    // Cross-tenant agent revoke
    const agentRevoke = await apiFetch(
      baseUrl,
      `/api/v1/agents/${SEED_IDS.AGENT_ACME_PROD}/revoke`,
      { method: 'POST', token: mToken }
    );
    expect(agentRevoke.status).toBe(404);

    // Cross-tenant approval decide & execute
    const crossDecide = await apiFetch(
      baseUrl,
      `/api/v1/approvals/${acmePendingRequestId}/decide`,
      {
        method: 'POST',
        token: mToken,
        body: JSON.stringify({ decision: 'approved', comment: 'Cross-tenant hijack attempt' }),
      }
    );
    expect([403, 404]).toContain(crossDecide.status);

    // Verify RBAC_DENIED events were recorded in Acme audit chain and chain remains intact
    const deniedEvents = await ctx.repository.listAuditEvents(SEED_IDS.ORG_ACME, {
      eventType: 'RBAC_DENIED',
    });
    expect(deniedEvents.length).toBeGreaterThanOrEqual(5);

    const chainCheck = await ctx.repository.verifyAuditChain(SEED_IDS.ORG_ACME);
    expect(chainCheck.valid).toBe(true);
  });
});
