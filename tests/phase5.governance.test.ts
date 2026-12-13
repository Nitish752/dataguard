import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { createDataGuardApp, type DataGuardAppContext } from '../src/server/app.ts';
import { startLocalOutboundAgent } from '../src/server/agentEngine.ts';
import {
  canonicalizeAuditMetadata,
  computeCanonicalAuditHash,
  escapeCsvCell,
  signExecutionLease,
} from '../src/server/security.ts';
import { DataGuardStore, SEED_IDS } from '../src/server/store.ts';
import type { ExecutionLeasePayload } from '../src/server/types.ts';

async function apiReq(
  baseUrl: string,
  path: string,
  opts: { method?: string; token?: string; body?: unknown; headers?: Record<string, string> } = {}
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(opts.headers ?? {}),
  };
  if (opts.token) {
    headers['Authorization'] = `Bearer ${opts.token}`;
  }
  const res = await fetch(`${baseUrl}${path}`, {
    method: opts.method ?? 'GET',
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = { raw: text };
  }
  return { status: res.status, text, json, headers: res.headers };
}

describe('Phase 5 — Approval & Execution Governance (T-0501..T-0504)', () => {
  let ctx: DataGuardAppContext;
  let server: http.Server;
  let baseUrl: string;
  let wsUrl: string;
  const localAgents: Array<{ close: () => void; ready: Promise<void> }> = [];

  let ownerToken: string;
  let approverToken: string;
  let operatorToken: string;
  let auditorToken: string;
  let meridianOwnerToken: string;

  beforeAll(async () => {
    ctx = createDataGuardApp({
      nodeEnv: 'development',
      enableDevPersonas: true,
      allowSandboxSqlite: true,
      evaluateRateLimitMax: 2,
      evaluateRateLimitWindowMs: 60_000,
      stripeWebhookSecret: 'whsec_phase5_governance_test_secret_123456',
    });
    server = http.createServer(ctx.app);
    ctx.gateway.attach(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Failed to bind test server');
    baseUrl = `http://127.0.0.1:${addr.port}`;
    wsUrl = `ws://127.0.0.1:${addr.port}/api/v1/agent/ws`;

    // Connect seeded Acme Prod outbound edge agent
    const acmeProdSecret = ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_ACME_PROD)!;
    const prodAgent = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_ACME_PROD,
      acmeProdSecret,
      SEED_IDS.ORG_ACME,
      ctx.adapterRegistry,
      0
    );
    localAgents.push(prodAgent);
    await prodAgent.ready;

    // Issue JWTs for all roles
    const issue = async (userId: string, orgId: string) => {
      const r = await apiReq(baseUrl, '/api/v1/auth/dev-session', {
        method: 'POST',
        body: { user_id: userId, org_id: orgId },
      });
      expect(r.status).toBe(200);
      return String(r.json.token);
    };

    ownerToken = await issue(SEED_IDS.USER_OWNER, SEED_IDS.ORG_ACME);
    approverToken = await issue(SEED_IDS.USER_APPROVER, SEED_IDS.ORG_ACME);
    operatorToken = await issue(SEED_IDS.USER_OPERATOR, SEED_IDS.ORG_ACME);
    auditorToken = await issue(SEED_IDS.USER_AUDITOR, SEED_IDS.ORG_ACME);
    meridianOwnerToken = await issue(SEED_IDS.USER_MERIDIAN_OWNER, SEED_IDS.ORG_MERIDIAN);
  });

  afterAll(async () => {
    for (const agent of localAgents) agent.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await ctx.repository.close();
  });

  it('GOV-REV-01: revokes an approved query request and blocks lease execution with 409 APPROVAL_REVOKED', async () => {
    // 1. Operator submits bounded write -> queued pending
    const submitRes = await apiReq(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: operatorToken,
      body: {
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: "UPDATE invoices SET status = 'revocation_test' WHERE id = 1004",
        justification: 'Phase 5 revocation test',
        ticket_ref: 'GOV-501',
      },
    });
    expect(submitRes.status).toBe(202);
    const requestId = String((submitRes.json.request as { id: string }).id);

    // 2. Approver approves -> lease issued
    const approveRes = await apiReq(baseUrl, `/api/v1/approvals/${requestId}/decide`, {
      method: 'POST',
      token: approverToken,
      body: { decision: 'approved', comment: 'Approved initially' },
    });
    expect(approveRes.status).toBe(200);
    expect(approveRes.json.lease_id).toBeTruthy();

    // 3. Unauthorized operator cannot revoke -> 403 RBAC_FORBIDDEN
    const opRevoke = await apiReq(baseUrl, `/api/v1/approvals/${requestId}/revoke`, {
      method: 'POST',
      token: operatorToken,
      body: { reason: 'Operator attempt' },
    });
    expect(opRevoke.status).toBe(403);
    expect(opRevoke.json.code).toBe('RBAC_FORBIDDEN');

    // 4. Cross-tenant Meridian owner cannot revoke Acme request -> 404 NOT_FOUND
    const crossRevoke = await apiReq(baseUrl, `/api/v1/approvals/${requestId}/revoke`, {
      method: 'POST',
      token: meridianOwnerToken,
      body: { reason: 'Cross-tenant attempt' },
    });
    expect(crossRevoke.status).toBe(404);

    // 5. Approver revokes approved request before execution -> 200 & lease_revoked: true
    const revokeRes = await apiReq(baseUrl, `/api/v1/approvals/${requestId}/revoke`, {
      method: 'POST',
      token: approverToken,
      body: { reason: 'Incident freeze enacted before execution' },
    });
    expect(revokeRes.status).toBe(200);
    expect((revokeRes.json.request as { status: string }).status).toBe('revoked');
    expect(revokeRes.json.lease_revoked).toBe(true);

    // 6. Operator attempts to execute revoked lease -> 409 APPROVAL_REVOKED
    const execRes = await apiReq(baseUrl, `/api/v1/queries/requests/${requestId}/execute`, {
      method: 'POST',
      token: operatorToken,
    });
    expect(execRes.status).toBe(409);
    expect(execRes.json.code).toBe('APPROVAL_REVOKED');

    // 7. Re-revoking already revoked request -> 409 REQUEST_NOT_REVOCABLE
    const doubleRevoke = await apiReq(baseUrl, `/api/v1/approvals/${requestId}/revoke`, {
      method: 'POST',
      token: approverToken,
    });
    expect(doubleRevoke.status).toBe(409);
    expect(doubleRevoke.json.code).toBe('REQUEST_NOT_REVOCABLE');

    // 8. Verify database row was never mutated
    const checkAdapter = ctx.adapterRegistry.getAdapter(
      SEED_IDS.ORG_ACME,
      SEED_IDS.TARGET_ACME_PG_PROD
    );
    const readBack = await checkAdapter.executeRawWithRole(
      'SELECT status FROM invoices WHERE id = 1004',
      'read',
      5000,
      10
    );
    expect(readBack.ok).toBe(true);
    expect(readBack.rows[0]?.status).toBe('overdue');
  });

  it('GOV-REV-02: revoking a live edge agent immediately disconnects WS (4001) and blocks reconnects', async () => {
    // 1. Issue pairing token as Owner
    const tokRes = await apiReq(baseUrl, '/api/v1/agents/pairing-tokens', {
      method: 'POST',
      token: ownerToken,
      body: {
        workspace_id: SEED_IDS.WS_ACME_PROD,
        agent_name: 'edge-phase5-revoke-target',
        ttl_minutes: 10,
      },
    });
    expect(tokRes.status).toBe(201);
    const pairingToken = String(tokRes.json.token);

    // 2. Pair outbound over real WebSocket
    const ws = new WebSocket(wsUrl);
    let pairedAgentId = '';
    let pairedSecret = '';
    const closePromise = new Promise<{ code: number; reason: string }>((resolve) => {
      ws.on('close', (code, reasonBuf) => {
        resolve({ code, reason: reasonBuf.toString('utf8') });
      });
    });

    await new Promise<void>((resolve, reject) => {
      ws.on('open', () => {
        ws.send(JSON.stringify({ type: 'pair', pairing_token: pairingToken, version: '1.0.0' }));
      });
      ws.on('message', (raw) => {
        const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (msg.type === 'paired') {
          pairedAgentId = String(msg.agent_id);
          pairedSecret = String(msg.agent_secret);
          resolve();
        }
      });
      ws.on('error', reject);
    });

    expect(ctx.gateway.isAgentConnected(pairedAgentId, SEED_IDS.ORG_ACME)).toBe(true);

    // 3. Unauthorized operator cannot revoke agent -> 403
    const opRevoke = await apiReq(baseUrl, `/api/v1/agents/${pairedAgentId}/revoke`, {
      method: 'POST',
      token: operatorToken,
    });
    expect(opRevoke.status).toBe(403);
    expect(opRevoke.json.code).toBe('RBAC_FORBIDDEN');

    // 4. Cross-tenant Meridian owner cannot revoke Acme agent -> 404
    const crossRevoke = await apiReq(baseUrl, `/api/v1/agents/${pairedAgentId}/revoke`, {
      method: 'POST',
      token: meridianOwnerToken,
    });
    expect(crossRevoke.status).toBe(404);

    // 5. Owner revokes agent -> immediate WS close (4001) + REVOKED status
    const revokeRes = await apiReq(baseUrl, `/api/v1/agents/${pairedAgentId}/revoke`, {
      method: 'POST',
      token: ownerToken,
    });
    expect(revokeRes.status).toBe(200);
    expect((revokeRes.json.agent as { status: string }).status).toBe('REVOKED');
    expect(revokeRes.json.ws_disconnected).toBe(true);

    const closed = await closePromise;
    expect(closed.code).toBe(4001);
    expect(ctx.gateway.isAgentConnected(pairedAgentId, SEED_IDS.ORG_ACME)).toBe(false);

    // 6. Reconnect attempt with previously valid agent_secret is rejected with 4001
    const reconnectWs = new WebSocket(wsUrl);
    const reconnectResult = await new Promise<{ errorCode: string | null; closeCode: number }>(
      (resolve, reject) => {
        let errorCode: string | null = null;
        reconnectWs.on('open', () => {
          reconnectWs.send(
            JSON.stringify({
              type: 'auth',
              agent_id: pairedAgentId,
              agent_secret: pairedSecret,
              version: '1.0.0',
            })
          );
        });
        reconnectWs.on('message', (raw) => {
          const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
          if (msg.type === 'error') errorCode = String(msg.code ?? '');
        });
        reconnectWs.on('close', (code) => resolve({ errorCode, closeCode: code }));
        reconnectWs.on('error', reject);
      }
    );
    expect(reconnectResult.errorCode).toBe('AGENT_AUTH_FAILED');
    expect(reconnectResult.closeCode).toBe(4001);
  });

  it('GOV-LEASE-01: 10-way concurrent execute race yields strictly 1 execution (200) and 9 conflicts (409)', async () => {
    const adapter = ctx.adapterRegistry.getAdapter(
      SEED_IDS.ORG_ACME,
      SEED_IDS.TARGET_ACME_PG_PROD
    );
    const before = await adapter.executeRawWithRole(
      'SELECT amount_cents FROM invoices WHERE id = 1001',
      'read',
      5000,
      10
    );
    const initialAmount = Number(before.rows[0]?.amount_cents);

    // Submit & approve bounded increment
    const submitRes = await apiReq(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: operatorToken,
      body: {
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: 'UPDATE invoices SET amount_cents = amount_cents + 100 WHERE id = 1001',
        justification: 'Concurrent lease race verification',
        ticket_ref: 'GOV-502',
      },
    });
    expect(submitRes.status).toBe(202);
    const requestId = String((submitRes.json.request as { id: string }).id);

    const approveRes = await apiReq(baseUrl, `/api/v1/approvals/${requestId}/decide`, {
      method: 'POST',
      token: approverToken,
      body: { decision: 'approved', comment: 'Approved for concurrency test' },
    });
    expect(approveRes.status).toBe(200);

    // Launch 10 concurrent execute requests simultaneously
    const responses = await Promise.all(
      Array.from({ length: 10 }, () =>
        apiReq(baseUrl, `/api/v1/queries/requests/${requestId}/execute`, {
          method: 'POST',
          token: operatorToken,
        })
      )
    );

    const successes = responses.filter((r) => r.status === 200);
    const conflicts = responses.filter((r) => r.status === 409);
    expect(successes).toHaveLength(1);
    expect(conflicts).toHaveLength(9);
    for (const c of conflicts) {
      expect(c.json.code).toBe('LEASE_INVALID');
    }

    // Verify mutation occurred strictly ONCE (+100, never +1000)
    const after = await adapter.executeRawWithRole(
      'SELECT amount_cents FROM invoices WHERE id = 1001',
      'read',
      5000,
      10
    );
    expect(Number(after.rows[0]?.amount_cents)).toBe(initialAmount + 100);
  });

  it('GOV-LEASE-02: rejects expired execution lease with HTTP 410 LEASE_EXPIRED', async () => {
    const submitRes = await apiReq(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: operatorToken,
      body: {
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: "UPDATE invoices SET status = 'expired_lease_test' WHERE id = 1005",
        justification: 'Expired lease TTL test',
        ticket_ref: 'GOV-503',
      },
    });
    expect(submitRes.status).toBe(202);
    const requestId = String((submitRes.json.request as { id: string }).id);

    const approveRes = await apiReq(baseUrl, `/api/v1/approvals/${requestId}/decide`, {
      method: 'POST',
      token: approverToken,
      body: { decision: 'approved', comment: 'Approve then expire' },
    });
    expect(approveRes.status).toBe(200);
    const leaseId = String(approveRes.json.lease_id);

    // Backdate lease payload expires_at & re-sign with valid HMAC so ONLY expiry triggers
    const leaseRecord = await ctx.repository.getSignedLease(SEED_IDS.ORG_ACME, leaseId);
    expect(leaseRecord).not.toBeNull();
    const expiredAt = new Date(Date.now() - 60_000).toISOString();
    const expiredPayload: ExecutionLeasePayload = {
      ...leaseRecord!.lease.payload,
      expires_at: expiredAt,
    };
    const validExpiredSig = signExecutionLease(expiredPayload);
    ctx.store.db
      .prepare(
        `UPDATE execution_leases SET payload_json = ?, signature = ?, expires_at = ? WHERE lease_id = ?`
      )
      .run(JSON.stringify(expiredPayload), validExpiredSig, expiredAt, leaseId);

    const execRes = await apiReq(baseUrl, `/api/v1/queries/requests/${requestId}/execute`, {
      method: 'POST',
      token: operatorToken,
    });
    expect(execRes.status).toBe(410);
    expect(execRes.json.code).toBe('LEASE_EXPIRED');
  });

  it('AUDIT-01..05: detects tampering on target_id, risk_level, rows_affected, and metadata_json + handles concurrent appends', async () => {
    // Verify canonical metadata ordering (ensures PG JSONB key reordering never breaks verification)
    const metaA = { z_key: 1, a_key: { d: 4, b: 2 } };
    const metaB = { a_key: { b: 2, d: 4 }, z_key: 1 };
    expect(canonicalizeAuditMetadata(metaA)).toBe(canonicalizeAuditMetadata(metaB));
    const hashInputBase = {
      prev_hash: 'GENESIS_00000000000000000000000000000000',
      org_id: SEED_IDS.ORG_ACME,
      seq_num: 1,
      actor_id: SEED_IDS.USER_OWNER,
      target_id: SEED_IDS.TARGET_ACME_PG_PROD,
      event_type: 'QUERY_EXECUTED',
      sql_normalized: 'SELECT 1',
      risk_level: 'LOW',
      outcome: 'ALLOW_EXECUTED',
      rows_affected: 5,
      created_at: '2026-12-12T00:00:00.000Z',
    };
    expect(computeCanonicalAuditHash({ ...hashInputBase, metadata_json: metaA })).toBe(
      computeCanonicalAuditHash({ ...hashInputBase, metadata_json: metaB })
    );

    // Helper: create isolated store, append target event, verify clean, drop trigger (simulating superuser tamper), mutate 1 column, assert broken_at_seq
    const testTamperColumn = (column: string, tamperedValue: unknown) => {
      const isolated = new DataGuardStore(':memory:');
      const appended = isolated.appendAuditEvent(SEED_IDS.ORG_ACME, {
        actor_id: SEED_IDS.USER_OPERATOR,
        actor_email: 'marcus.vance@acmefintech.io',
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        target_name: 'pg-prod-payments',
        event_type: 'QUERY_EXECUTED',
        sql_normalized: 'SELECT * FROM invoices LIMIT $1',
        risk_level: 'LOW',
        outcome: 'ALLOW_EXECUTED',
        rows_affected: 42,
        metadata: { ticket: 'SEC-999', role_used: 'dg_read' },
      });

      expect(isolated.verifyAuditChain(SEED_IDS.ORG_ACME).valid).toBe(true);

      // Simulate direct low-level DB compromise bypassing append-only trigger
      isolated.db.exec('DROP TRIGGER trg_audit_events_no_update;');
      isolated.db
        .prepare(`UPDATE audit_events SET ${column} = ? WHERE id = ?`)
        .run(tamperedValue as string | number | null, appended.id);

      const check = isolated.verifyAuditChain(SEED_IDS.ORG_ACME);
      expect(check.valid).toBe(false);
      expect(check.broken_at_seq).toBe(appended.seq_num);
      isolated.db.close();
    };

    testTamperColumn('target_id', SEED_IDS.TARGET_ACME_MYSQL_PROD);
    testTamperColumn('risk_level', 'CRITICAL');
    testTamperColumn('rows_affected', 9999);
    testTamperColumn('metadata_json', '{"role_used":"dg_read","ticket":"TAMPERED"}');

    // Concurrent burst of 20 appends produces gap-free sequential seq_num and valid chain
    const burst = await Promise.all(
      Array.from({ length: 20 }, (_, idx) =>
        ctx.repository.appendAuditEvent(SEED_IDS.ORG_ACME, {
          actor_id: SEED_IDS.USER_OWNER,
          actor_email: 'maya.chen@acmefintech.io',
          target_id: SEED_IDS.TARGET_ACME_PG_PROD,
          target_name: 'pg-prod-payments',
          event_type: 'CONCURRENCY_TEST_EVENT',
          sql_normalized: `SELECT ${idx}`,
          risk_level: 'LOW',
          outcome: 'OK',
          rows_affected: idx,
          metadata: { burst_index: idx },
        })
      )
    );
    const seqNums = burst.map((e) => e.seq_num).sort((a, b) => a - b);
    for (let i = 1; i < seqNums.length; i++) {
      expect(seqNums[i]).toBe(seqNums[i - 1] + 1);
    }

    const verifyRes = await apiReq(baseUrl, '/api/v1/audit/verify', { token: auditorToken });
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.json.valid).toBe(true);
    expect(verifyRes.json.broken_at_seq).toBeNull();
  });

  it('AUDIT-06: persists security denial audit events across auth, RBAC, SoD, executor, rate limit, and webhooks', async () => {
    // 1. Register user then trigger failed password login -> AUTH_LOGIN_FAILED
    const regRes = await apiReq(baseUrl, '/api/v1/auth/register', {
      method: 'POST',
      body: {
        email: 'denial.audit@phase5test.io',
        full_name: 'Denial Audit User',
        password: 'CorrectPassword123!',
        org_name: 'Phase5 Denial Org',
      },
    });
    expect(regRes.status).toBe(201);
    const newOrgToken = String(regRes.json.token);

    const badLogin = await apiReq(baseUrl, '/api/v1/auth/login', {
      method: 'POST',
      body: { email: 'denial.audit@phase5test.io', password: 'WrongPassword!' },
    });
    expect(badLogin.status).toBe(401);

    const newOrgAudit = await apiReq(baseUrl, '/api/v1/audit/events?event_type=AUTH_LOGIN_FAILED', {
      token: newOrgToken,
    });
    expect(newOrgAudit.status).toBe(200);
    expect((newOrgAudit.json.events as unknown[]).length).toBeGreaterThanOrEqual(1);

    // 2. RBAC denial (operator calling billing checkout) -> RBAC_DENIED
    const rbacDeny = await apiReq(baseUrl, '/api/v1/billing/checkout', {
      method: 'POST',
      token: operatorToken,
      body: { plan_code: 'enterprise' },
    });
    expect(rbacDeny.status).toBe(403);

    // 3. Self-approval SoD denial (owner submits then tries to approve own request) -> SOD_VIOLATION_BLOCKED
    const ownerSubmit = await apiReq(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: ownerToken,
      body: {
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: "UPDATE invoices SET status = 'sod_test' WHERE id = 1003",
        justification: 'SoD denial audit check',
      },
    });
    expect(ownerSubmit.status).toBe(202);
    const ownerReqId = String((ownerSubmit.json.request as { id: string }).id);

    const sodDeny = await apiReq(baseUrl, `/api/v1/approvals/${ownerReqId}/decide`, {
      method: 'POST',
      token: ownerToken,
      body: { decision: 'approved', comment: 'Self-approve attempt' },
    });
    expect(sodDeny.status).toBe(403);
    expect(sodDeny.json.code).toBe('SELF_APPROVAL_FORBIDDEN');

    // 4. Unauthorized executor denial (approver tries to execute operator's approved request) -> EXECUTOR_DENIED
    const opSub = await apiReq(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: operatorToken,
      body: {
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: "UPDATE invoices SET status = 'exec_deny_test' WHERE id = 1003",
        justification: 'Executor denial check',
      },
    });
    const opReqId = String((opSub.json.request as { id: string }).id);
    await apiReq(baseUrl, `/api/v1/approvals/${opReqId}/decide`, {
      method: 'POST',
      token: approverToken,
      body: { decision: 'approved', comment: 'Approved' },
    });
    const execDeny = await apiReq(baseUrl, `/api/v1/queries/requests/${opReqId}/execute`, {
      method: 'POST',
      token: approverToken,
    });
    expect(execDeny.status).toBe(403);
    expect(execDeny.json.code).toBe('EXECUTOR_FORBIDDEN');

    // 5. Rate limit breach (evaluateRateLimitMax = 2) -> RATE_LIMIT_DENIED
    await apiReq(baseUrl, '/api/v1/queries/evaluate', {
      method: 'POST',
      token: auditorToken,
      body: { sql: 'SELECT 1' },
    });
    await apiReq(baseUrl, '/api/v1/queries/evaluate', {
      method: 'POST',
      token: auditorToken,
      body: { sql: 'SELECT 2' },
    });
    const rateLimited = await apiReq(baseUrl, '/api/v1/queries/evaluate', {
      method: 'POST',
      token: auditorToken,
      body: { sql: 'SELECT 3' },
    });
    expect(rateLimited.status).toBe(429);

    // 6. Invalid Stripe webhook signature targeting Acme org -> WEBHOOK_SIGNATURE_REJECTED
    const badWebhook = await apiReq(baseUrl, '/api/v1/billing/webhooks/stripe', {
      method: 'POST',
      headers: { 'stripe-signature': 't=1700000000,v1=0000000000000000000000000000000000000000000000000000000000000000' },
      body: {
        id: 'evt_forged_phase5',
        type: 'customer.subscription.updated',
        data: { org_id: SEED_IDS.ORG_ACME, plan_code: 'enterprise' },
      },
    });
    expect(badWebhook.status).toBe(401);

    // Verify all denial event types were persisted in Acme's audit ledger & chain remains valid
    const auditRes = await apiReq(baseUrl, '/api/v1/audit/events?limit=200', { token: auditorToken });
    expect(auditRes.status).toBe(200);
    const eventTypes = new Set(
      (auditRes.json.events as Array<{ event_type: string }>).map((e) => e.event_type)
    );
    expect(eventTypes.has('RBAC_DENIED')).toBe(true);
    expect(eventTypes.has('SOD_VIOLATION_BLOCKED')).toBe(true);
    expect(eventTypes.has('EXECUTOR_DENIED')).toBe(true);
    expect(eventTypes.has('LEASE_EXECUTION_DENIED')).toBe(true);
    expect(eventTypes.has('RATE_LIMIT_DENIED')).toBe(true);
    expect(eventTypes.has('WEBHOOK_SIGNATURE_REJECTED')).toBe(true);
    expect(eventTypes.has('APPROVAL_REVOKED')).toBe(true);
    expect(eventTypes.has('AGENT_REVOKED')).toBe(true);

    const verifyRes = await apiReq(baseUrl, '/api/v1/audit/verify', { token: auditorToken });
    expect(verifyRes.json.valid).toBe(true);
  });

  it('AUDIT-07: neutralizes CSV formula injection payloads (=, +, -, @, tab, CR) in audit export', async () => {
    // Unit-level verification of escapeCsvCell
    expect(escapeCsvCell("=cmd|' /C calc'!A0")).toBe("'=cmd|' /C calc'!A0");
    expect(escapeCsvCell('+SUM(1,2)')).toBe('"\'+SUM(1,2)"');
    expect(escapeCsvCell('-2+3')).toBe("'-2+3");
    expect(escapeCsvCell('@SUM(A1:A2)')).toBe("'@SUM(A1:A2)");
    expect(escapeCsvCell('\t=1+1')).toBe("'\t=1+1");
    expect(escapeCsvCell('\r=1+1')).toBe('"\'\r=1+1"');
    expect(escapeCsvCell('normal_value')).toBe('normal_value');
    expect(escapeCsvCell('contains "quotes", commas')).toBe('"contains ""quotes"", commas"');

    // Integration-level verification through POST /api/v1/audit/export
    const payloads = [
      "=cmd|' /C calc'!A0",
      '+SUM(1,2)',
      '-2+3',
      '@SUM(A1:A2)',
    ];
    for (const p of payloads) {
      await ctx.repository.appendAuditEvent(SEED_IDS.ORG_ACME, {
        actor_id: SEED_IDS.USER_OPERATOR,
        actor_email: 'marcus.vance@acmefintech.io',
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        target_name: 'pg-prod-payments',
        event_type: 'CSV_INJECTION_TEST',
        sql_normalized: p,
        risk_level: 'LOW',
        outcome: p,
        rows_affected: 0,
      });
    }

    const exportRes = await apiReq(baseUrl, '/api/v1/audit/export', {
      method: 'POST',
      token: auditorToken,
      body: { format: 'csv' },
    });
    expect(exportRes.status).toBe(200);
    expect(exportRes.headers.get('content-type')).toContain('text/csv');

    const lines = exportRes.text.split('\n');
    const injectionLines = lines.filter((l) => l.includes('CSV_INJECTION_TEST'));
    expect(injectionLines).toHaveLength(payloads.length);

    // Ensure every formula cell is prefixed with single quote and never begins raw with =, +, -, @
    expect(exportRes.text).toContain("'=cmd|' /C calc'!A0");
    expect(exportRes.text).toContain('"\'+SUM(1,2)"');
    expect(exportRes.text).toContain("'-2+3");
    expect(exportRes.text).toContain("'@SUM(A1:A2)");
    for (const line of injectionLines) {
      expect(line).not.toMatch(/,[=+\-@]/);
      expect(line).not.toMatch(/,"[=+\-@]/);
    }
  });
});
