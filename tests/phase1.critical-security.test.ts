import http from 'node:http';
import { WebSocket } from 'ws';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDataGuardApp, type DataGuardAppContext } from '../src/server/app.ts';
import { CustomerTargetAdapter, startLocalOutboundAgent } from '../src/server/agentEngine.ts';
import {
  sha256Hex,
  signExecutionLease,
  signJwt,
  signStripeWebhookPayload,
  verifyExecutionLease,
} from '../src/server/security.ts';
import { SEED_IDS } from '../src/server/store.ts';
import type { ExecutionLeasePayload, Role, SignedExecutionLease } from '../src/server/types.ts';

const WEBHOOK_SECRET = 'whsec_phase1_critical_security_test_secret';

let ctx: DataGuardAppContext;
let server: http.Server;
let baseUrl: string;
let wsUrl: string;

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

const TOKENS = {
  acmeOwner: () =>
    tokenFor(SEED_IDS.USER_OWNER, SEED_IDS.ORG_ACME, 'owner', 'maya.chen@acmefintech.io', 'Maya Chen', 'Acme FinTech'),
  acmeAdmin: () =>
    tokenFor(SEED_IDS.USER_ADMIN, SEED_IDS.ORG_ACME, 'admin', 'liam.patel@acmefintech.io', 'Liam Patel', 'Acme FinTech'),
  acmeApprover: () =>
    tokenFor(SEED_IDS.USER_APPROVER, SEED_IDS.ORG_ACME, 'approver', 'elena.rossi@acmefintech.io', 'Elena Rossi', 'Acme FinTech'),
  acmeOperator: () =>
    tokenFor(SEED_IDS.USER_OPERATOR, SEED_IDS.ORG_ACME, 'operator', 'marcus.vance@acmefintech.io', 'Marcus Vance', 'Acme FinTech'),
  acmeAuditor: () =>
    tokenFor(SEED_IDS.USER_AUDITOR, SEED_IDS.ORG_ACME, 'auditor', 'priya.nair@acmefintech.io', 'Priya Nair', 'Acme FinTech'),
  meridianOwner: () =>
    tokenFor(SEED_IDS.USER_MERIDIAN_OWNER, SEED_IDS.ORG_MERIDIAN, 'owner', 'david.kim@meridianhealth.org', 'David Kim', 'Meridian Health'),
};

async function apiFetch(
  urlBase: string,
  path: string,
  init?: RequestInit & { token?: string }
) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (init?.token) headers['Authorization'] = `Bearer ${init.token}`;
  const res = await fetch(`${urlBase}${path}`, { ...init, headers });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json, text };
}

function connectWs(url: string): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.once('open', () => resolve(ws));
    ws.once('error', reject);
  });
}

function nextMessageAndClose(ws: WebSocket): Promise<{ message: Record<string, unknown> | null; closeCode: number }> {
  return new Promise((resolve) => {
    let message: Record<string, unknown> | null = null;
    ws.on('message', (raw) => {
      if (!message) {
        try {
          message = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        } catch {
          message = { raw: raw.toString('utf8') };
        }
      }
    });
    ws.once('close', (code) => resolve({ message, closeCode: code }));
  });
}

function nextMessage(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    ws.once('message', (raw) => {
      try {
        resolve(JSON.parse(raw.toString('utf8')) as Record<string, unknown>);
      } catch (err) {
        reject(err);
      }
    });
    ws.once('error', reject);
  });
}

beforeAll(async () => {
  ctx = createDataGuardApp({
    stripeWebhookSecret: WEBHOOK_SECRET,
  });
  server = http.createServer(ctx.app);
  ctx.gateway.attach(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind Phase 1 test server');
  baseUrl = `http://127.0.0.1:${addr.port}`;
  wsUrl = `ws://127.0.0.1:${addr.port}/api/v1/agent/ws`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('EPIC-101 (FND-001): WebSocket Agent Authentication, Result Binding & Fail-Closed Offline', () => {
  it('SEC-TEST-WS-01: Rejects unauthenticated register_existing and unauthenticated heartbeat with WS 4001', async () => {
    const ws1 = await connectWs(wsUrl);
    const res1Promise = nextMessageAndClose(ws1);
    ws1.send(JSON.stringify({ type: 'register_existing', agent_id: SEED_IDS.AGENT_ACME_PROD }));
    const res1 = await res1Promise;
    expect(res1.closeCode).toBe(4001);
    expect(res1.message?.code).toBe('AGENT_AUTH_REQUIRED');
    expect(ctx.gateway.isAgentConnected(SEED_IDS.AGENT_ACME_PROD)).toBe(false);

    const ws2 = await connectWs(wsUrl);
    const res2Promise = nextMessageAndClose(ws2);
    ws2.send(JSON.stringify({ type: 'heartbeat', agent_id: SEED_IDS.AGENT_ACME_PROD }));
    const res2 = await res2Promise;
    expect(res2.closeCode).toBe(4001);
    expect(res2.message?.code).toBe('AGENT_AUTH_REQUIRED');
  });

  it('SEC-TEST-WS-02: Rejects invalid agent_secret with 4001; valid pair mints agent_secret for authenticated reconnect', async () => {
    // Wrong secret rejected
    const badWs = await connectWs(wsUrl);
    const badPromise = nextMessageAndClose(badWs);
    badWs.send(
      JSON.stringify({
        type: 'auth',
        agent_id: SEED_IDS.AGENT_ACME_PROD,
        agent_secret: 'dg_agent_forged_secret_123456',
      })
    );
    const badRes = await badPromise;
    expect(badRes.closeCode).toBe(4001);
    expect(badRes.message?.code).toBe('AGENT_AUTH_FAILED');

    // Pair new agent over WS -> receives agent_secret -> reconnects via auth
    const pairTokenRes = await apiFetch(baseUrl, '/api/v1/agents/pairing-tokens', {
      method: 'POST',
      token: TOKENS.acmeAdmin(),
      body: JSON.stringify({ workspace_id: SEED_IDS.WS_ACME_PROD, agent_name: 'edge-ws-pair-auth-test' }),
    });
    expect(pairTokenRes.status).toBe(201);
    const pairingToken = String(pairTokenRes.json.token);

    const pairWs = await connectWs(wsUrl);
    const pairedPromise = nextMessage(pairWs);
    pairWs.send(JSON.stringify({ type: 'pair', pairing_token: pairingToken, version: '1.0.0' }));
    const pairedFrame = await pairedPromise;
    expect(pairedFrame.type).toBe('paired');
    expect(typeof pairedFrame.agent_id).toBe('string');
    expect(typeof pairedFrame.agent_secret).toBe('string');
    const newAgentId = String(pairedFrame.agent_id);
    const newAgentSecret = String(pairedFrame.agent_secret);
    pairWs.close();

    // Authenticated reconnect with minted secret succeeds
    const authWs = await connectWs(wsUrl);
    const authPromise = nextMessage(authWs);
    authWs.send(JSON.stringify({ type: 'auth', agent_id: newAgentId, agent_secret: newAgentSecret }));
    const authFrame = await authPromise;
    expect(authFrame.type).toBe('authenticated');
    expect(authFrame.agent_id).toBe(newAgentId);
    expect(ctx.gateway.isAgentConnected(newAgentId, SEED_IDS.ORG_ACME)).toBe(true);
    authWs.close();
  });

  it('SEC-TEST-WS-03: Cross-agent forged execution_result is rejected and cannot hijack pending lease dispatch', async () => {
    // Authenticate Agent A (Acme) manually so we hold the in-flight lease briefly
    const agentAWs = await connectWs(wsUrl);
    const authAPromise = nextMessage(agentAWs);
    agentAWs.send(
      JSON.stringify({
        type: 'auth',
        agent_id: SEED_IDS.AGENT_ACME_PROD,
        agent_secret: ctx.store.getSeededAgentCredential(SEED_IDS.AGENT_ACME_PROD),
      })
    );
    expect((await authAPromise).type).toBe('authenticated');

    // Authenticate Agent B (Meridian) as a separate tenant agent
    const agentBWs = await connectWs(wsUrl);
    const authBPromise = nextMessage(agentBWs);
    agentBWs.send(
      JSON.stringify({
        type: 'auth',
        agent_id: SEED_IDS.AGENT_MERIDIAN_PROD,
        agent_secret: ctx.store.getSeededAgentCredential(SEED_IDS.AGENT_MERIDIAN_PROD),
      })
    );
    expect((await authBPromise).type).toBe('authenticated');

    // Prepare lease for Agent A
    const sql = 'SELECT id FROM invoices LIMIT 1';
    const leasePayload: ExecutionLeasePayload = {
      schema_version: '2',
      key_id: 'k1',
      lease_id: '99999999-1111-4111-8111-999999999901',
      nonce: 'aabbccdd11223344556677889900aabb',
      org_id: SEED_IDS.ORG_ACME,
      agent_id: SEED_IDS.AGENT_ACME_PROD,
      request_id: '99999999-1111-4111-8111-999999999902',
      target_id: SEED_IDS.TARGET_ACME_PG_PROD,
      target_name: 'pg-prod-payments',
      requester_id: SEED_IDS.USER_OPERATOR,
      approver_ids: [],
      dialect: 'postgres',
      role_type: 'read',
      sql,
      sql_sha256: sha256Hex(sql),
      ast_hash: sha256Hex('postgres:SELECT id FROM invoices LIMIT $1'),
      timeout_ms: 2000,
      max_rows: 10,
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    };
    const signedLease: SignedExecutionLease = {
      payload: leasePayload,
      signature: signExecutionLease(leasePayload),
    };

    const agentARecv = nextMessage(agentAWs);
    const dispatchPromise = ctx.gateway.dispatchLease(SEED_IDS.AGENT_ACME_PROD, signedLease);
    const dispatchedFrame = await agentARecv;
    expect(dispatchedFrame.type).toBe('execute_lease');

    // Agent B tries to spoof execution_result for Agent A's lease_id!
    const agentBErrorPromise = nextMessage(agentBWs);
    agentBWs.send(
      JSON.stringify({
        type: 'execution_result',
        lease_id: leasePayload.lease_id,
        result: {
          ok: true,
          role_used: 'dg_read',
          columns: ['spoofed'],
          rows: [{ spoofed: 'FORGED_BY_MERIDIAN' }],
          row_count: 1,
          rows_affected: 0,
          truncated: false,
          duration_ms: 1,
        },
      })
    );
    const bError = await agentBErrorPromise;
    expect(bError.code).toBe('FORGED_EXECUTION_RESULT');

    // Now legitimate Agent A sends the genuine execution result
    agentAWs.send(
      JSON.stringify({
        type: 'execution_result',
        lease_id: leasePayload.lease_id,
        result: {
          ok: true,
          role_used: 'dg_read',
          columns: ['id'],
          rows: [{ id: 1001 }],
          row_count: 1,
          rows_affected: 0,
          truncated: false,
          duration_ms: 2,
          execution_mode: 'DEMO_SANDBOX',
        },
      })
    );

    const finalResult = await dispatchPromise;
    expect(finalResult.ok).toBe(true);
    expect(finalResult.rows).toEqual([{ id: 1001 }]);

    agentAWs.close();
    agentBWs.close();
    await new Promise((r) => setTimeout(r, 30));
  });

  it('SEC-TEST-WS-04: Disconnected target agent fails closed with 503 AGENT_OFFLINE (zero silent local fallback) and preserves approved lease', async () => {
    // Ensure Acme staging agent is offline
    expect(ctx.gateway.isAgentConnected(SEED_IDS.AGENT_ACME_STAGING)).toBe(false);

    // 1. Safe ALLOW read fails closed with 503 AGENT_OFFLINE
    const offlineRead = await apiFetch(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: TOKENS.acmeOperator(),
      body: JSON.stringify({
        target_id: SEED_IDS.TARGET_ACME_PG_STAGING,
        sql: 'SELECT id FROM invoices LIMIT 2',
      }),
    });
    expect(offlineRead.status).toBe(503);
    expect(offlineRead.json.code).toBe('AGENT_OFFLINE');

    // 2. Approved write request fails closed with 503 while offline, without burning the lease
    const submit = await apiFetch(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: TOKENS.acmeOperator(),
      body: JSON.stringify({
        target_id: SEED_IDS.TARGET_ACME_PG_STAGING,
        sql: "UPDATE invoices SET status = 'settled' WHERE id = 1002",
        justification: 'Offline resilience test',
      }),
    });
    expect(submit.status).toBe(202);
    const reqId = String((submit.json.request as { id: string }).id);

    const approve = await apiFetch(baseUrl, `/api/v1/approvals/${reqId}/decide`, {
      method: 'POST',
      token: TOKENS.acmeApprover(),
      body: JSON.stringify({ decision: 'approved', comment: 'Approved for staging' }),
    });
    expect(approve.status).toBe(200);

    const execOffline = await apiFetch(baseUrl, `/api/v1/queries/requests/${reqId}/execute`, {
      method: 'POST',
      token: TOKENS.acmeOperator(),
    });
    expect(execOffline.status).toBe(503);
    expect(execOffline.json.code).toBe('AGENT_OFFLINE');

    // Now connect authenticated staging agent -> previously preserved lease executes cleanly!
    const stgAgent = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_ACME_STAGING,
      ctx.store.getSeededAgentCredential(SEED_IDS.AGENT_ACME_STAGING)!,
      SEED_IDS.ORG_ACME,
      ctx.adapterRegistry,
      0
    );
    await stgAgent.ready;

    const execOnline = await apiFetch(baseUrl, `/api/v1/queries/requests/${reqId}/execute`, {
      method: 'POST',
      token: TOKENS.acmeOperator(),
    });
    expect(execOnline.status).toBe(200);
    expect((execOnline.json.execution as { ok: boolean; execution_mode: string }).ok).toBe(true);
    expect((execOnline.json.execution as { execution_mode: string }).execution_mode).toBe('DEMO_SANDBOX');

    stgAgent.close();
  });
});

describe('EPIC-102 (FND-002): Execution Lease v2 Cryptographic SQL Integrity & Executor Binding', () => {
  function makeSignedLease(overrides?: Partial<ExecutionLeasePayload>): SignedExecutionLease {
    const sql = "UPDATE invoices SET status = 'settled' WHERE id = 1004";
    const payload: ExecutionLeasePayload = {
      schema_version: '2',
      key_id: 'k1',
      lease_id: '88888888-1111-4111-8111-888888888801',
      nonce: '0123456789abcdef0123456789abcdef',
      org_id: SEED_IDS.ORG_ACME,
      agent_id: SEED_IDS.AGENT_ACME_PROD,
      request_id: '88888888-1111-4111-8111-888888888802',
      target_id: SEED_IDS.TARGET_ACME_PG_PROD,
      target_name: 'pg-prod-payments',
      requester_id: SEED_IDS.USER_OPERATOR,
      approver_ids: [SEED_IDS.USER_APPROVER],
      dialect: 'postgres',
      role_type: 'write',
      sql,
      sql_sha256: sha256Hex(sql),
      ast_hash: sha256Hex('postgres:UPDATE invoices SET status = $1 WHERE id = $2'),
      timeout_ms: 5000,
      max_rows: 500,
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 300_000).toISOString(),
      ...overrides,
    };
    return { payload, signature: signExecutionLease(payload) };
  }

  it('SEC-TEST-LEASE-01: Literal substitution in payload.sql (identical ast_hash) fails verification and agent rejects execution', async () => {
    const adapter = new CustomerTargetAdapter();
    const consumed = new Set<string>();
    const valid = makeSignedLease();

    // Tamper ONLY the literal (1004 -> 1001) while keeping ast_hash and original signature unchanged!
    const tampered: SignedExecutionLease = {
      payload: {
        ...valid.payload,
        sql: "UPDATE invoices SET status = 'settled' WHERE id = 1001",
      },
      signature: valid.signature,
    };

    expect(verifyExecutionLease(tampered.payload, tampered.signature)).toBe(false);
    const res = await adapter.executeSignedLease(tampered, consumed, {
      org_id: SEED_IDS.ORG_ACME,
      agent_id: SEED_IDS.AGENT_ACME_PROD,
    });
    expect(res.ok).toBe(false);
    expect(res.error_code).toBe('LEASE_INVALID');
  });

  it('SEC-TEST-LEASE-02 & SEC-TEST-LEASE-03: Field tampering, wrong agent binding, and expired TTL are rejected', async () => {
    const adapter = new CustomerTargetAdapter();
    const consumed = new Set<string>();
    const valid = makeSignedLease();

    // Tamper role_type / max_rows / nonce without re-signing
    expect(
      verifyExecutionLease({ ...valid.payload, max_rows: 999999 }, valid.signature)
    ).toBe(false);
    expect(
      verifyExecutionLease({ ...valid.payload, nonce: 'ffffffffffffffffffffffffffffffff' }, valid.signature)
    ).toBe(false);

    // Wrong agent binding rejected even with valid signature
    expect(
      verifyExecutionLease(valid.payload, valid.signature, {
        org_id: SEED_IDS.ORG_ACME,
        agent_id: SEED_IDS.AGENT_ACME_STAGING,
      })
    ).toBe(false);

    // Expired lease rejected
    const expired = makeSignedLease({
      issued_at: new Date(Date.now() - 120_000).toISOString(),
      expires_at: new Date(Date.now() - 10_000).toISOString(),
    });
    expect(verifyExecutionLease(expired.payload, expired.signature)).toBe(false);
    const expiredRes = await adapter.executeSignedLease(expired, consumed);
    expect(expiredRes.ok).toBe(false);
    expect(expiredRes.error_code).toBe('LEASE_INVALID');
  });

  it('SEC-TEST-LEASE-04: Replay by lease_id OR reused nonce is blocked by edge agent', async () => {
    const adapter = new CustomerTargetAdapter();
    const consumed = new Set<string>();
    const lease1 = makeSignedLease();

    const first = await adapter.executeSignedLease(lease1, consumed, {
      org_id: SEED_IDS.ORG_ACME,
      agent_id: SEED_IDS.AGENT_ACME_PROD,
    });
    expect(first.ok).toBe(true);

    // Same lease_id replay
    const replayLeaseId = await adapter.executeSignedLease(lease1, consumed);
    expect(replayLeaseId.ok).toBe(false);
    expect(replayLeaseId.error_code).toBe('LEASE_INVALID');

    // Different lease_id but identical nonce replay
    const replayNonce = makeSignedLease({
      lease_id: '88888888-1111-4111-8111-888888888899',
      nonce: lease1.payload.nonce,
    });
    const replayNonceRes = await adapter.executeSignedLease(replayNonce, consumed);
    expect(replayNonceRes.ok).toBe(false);
    expect(replayNonceRes.error_code).toBe('LEASE_INVALID');
  });

  it('SEC-TEST-LEASE-05: Unauthorized executor (non-requester approver or auditor) cannot execute another user approved lease', async () => {
    const submit = await apiFetch(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token: TOKENS.acmeOperator(),
      body: JSON.stringify({
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: "UPDATE invoices SET status = 'settled' WHERE id = 1005",
        justification: 'Executor binding check',
      }),
    });
    expect(submit.status).toBe(202);
    const reqId = String((submit.json.request as { id: string }).id);

    const approve = await apiFetch(baseUrl, `/api/v1/approvals/${reqId}/decide`, {
      method: 'POST',
      token: TOKENS.acmeApprover(),
      body: JSON.stringify({ decision: 'approved', comment: 'Approved' }),
    });
    expect(approve.status).toBe(200);

    // Approver is not the original requester and not owner/admin -> 403 EXECUTOR_FORBIDDEN
    const approverExec = await apiFetch(baseUrl, `/api/v1/queries/requests/${reqId}/execute`, {
      method: 'POST',
      token: TOKENS.acmeApprover(),
    });
    expect(approverExec.status).toBe(403);
    expect(approverExec.json.code).toBe('EXECUTOR_FORBIDDEN');

    // Auditor -> 403 RBAC_FORBIDDEN
    const auditorExec = await apiFetch(baseUrl, `/api/v1/queries/requests/${reqId}/execute`, {
      method: 'POST',
      token: TOKENS.acmeAuditor(),
    });
    expect(auditorExec.status).toBe(403);
  });
});

describe('EPIC-103 (FND-003 & FND-005): Fail-Closed Production Auth & Stripe Webhook HMAC Security', () => {
  it('SEC-TEST-AUTH-01 & SEC-TEST-AUTH-02: Dev personas disabled by default and ALWAYS disabled when NODE_ENV=production', async () => {
    // Default app (no enableDevPersonas) -> 403 DEV_MODE_DISABLED
    const r1 = await apiFetch(baseUrl, '/api/v1/auth/dev-personas');
    expect(r1.status).toBe(403);
    expect(r1.json.code).toBe('DEV_MODE_DISABLED');

    const r2 = await apiFetch(baseUrl, '/api/v1/auth/dev-session', {
      method: 'POST',
      body: JSON.stringify({ user_id: SEED_IDS.USER_OWNER, org_id: SEED_IDS.ORG_ACME }),
    });
    expect(r2.status).toBe(403);
    expect(r2.json.code).toBe('DEV_MODE_DISABLED');

    // Production app with explicit enableDevPersonas: true STILL fails closed (403)
    const prodCtx = createDataGuardApp({
      nodeEnv: 'production',
      enableDevPersonas: true,
      allowSandboxSqlite: true,
    });
    const prodServer = http.createServer(prodCtx.app);
    await new Promise<void>((resolve) => prodServer.listen(0, '127.0.0.1', () => resolve()));
    const prodAddr = prodServer.address();
    const prodUrl = `http://127.0.0.1:${typeof prodAddr === 'object' && prodAddr ? prodAddr.port : 0}`;
    try {
      const prodRes = await apiFetch(prodUrl, '/api/v1/auth/dev-personas');
      expect(prodRes.status).toBe(403);
      expect(prodRes.json.code).toBe('DEV_MODE_DISABLED');

      // Real /auth/register and /auth/login work cleanly in production mode
      const reg = await apiFetch(prodUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          email: 'prod-owner@securesaas.io',
          full_name: 'Prod Owner',
          org_name: 'SecureSaaS Corp',
          password: 'StrongPassword#2026',
        }),
      });
      expect(reg.status).toBe(201);
      expect(typeof reg.json.token).toBe('string');

      const login = await apiFetch(prodUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: 'prod-owner@securesaas.io',
          password: 'StrongPassword#2026',
        }),
      });
      expect(login.status).toBe(200);
      expect(typeof login.json.token).toBe('string');
    } finally {
      await new Promise<void>((resolve) => prodServer.close(() => resolve()));
    }
  });

  it('SEC-TEST-STRIPE-01, SEC-TEST-STRIPE-02, SEC-TEST-STRIPE-03: Fail-closed webhook secret, reject unsigned/tampered/stale, accept valid HMAC', async () => {
    const payload = {
      id: 'evt_phase1_sec_001',
      type: 'customer.subscription.updated',
      data: {
        org_id: SEED_IDS.ORG_ACME,
        plan_code: 'enterprise',
        stripe_subscription_id: 'sub_phase1_001',
        status: 'active',
      },
    };
    const rawBody = JSON.stringify(payload);

    // 1. Unconfigured webhook secret -> 503 WEBHOOK_SECRET_NOT_CONFIGURED
    const unconfCtx = createDataGuardApp({
      stripeWebhookSecret: '',
      allowSandboxSqlite: true,
    });
    const unconfServer = http.createServer(unconfCtx.app);
    await new Promise<void>((resolve) => unconfServer.listen(0, '127.0.0.1', () => resolve()));
    const unconfAddr = unconfServer.address();
    const unconfUrl = `http://127.0.0.1:${typeof unconfAddr === 'object' && unconfAddr ? unconfAddr.port : 0}`;
    try {
      const noSecret = await apiFetch(unconfUrl, '/api/v1/billing/webhooks/stripe', {
        method: 'POST',
        body: rawBody,
      });
      expect(noSecret.status).toBe(503);
      expect(noSecret.json.code).toBe('WEBHOOK_SECRET_NOT_CONFIGURED');
    } finally {
      await new Promise<void>((resolve) => unconfServer.close(() => resolve()));
    }

    // 2. Missing Stripe-Signature -> 401
    const unsigned = await apiFetch(baseUrl, '/api/v1/billing/webhooks/stripe', {
      method: 'POST',
      body: rawBody,
    });
    expect(unsigned.status).toBe(401);
    expect(unsigned.json.code).toBe('INVALID_STRIPE_SIGNATURE');

    // 3. Wrong secret / tampered body -> 401
    const wrongSig = signStripeWebhookPayload(rawBody, 'whsec_wrong_attacker_secret');
    const badSigRes = await apiFetch(baseUrl, '/api/v1/billing/webhooks/stripe', {
      method: 'POST',
      headers: { 'Stripe-Signature': wrongSig },
      body: rawBody,
    });
    expect(badSigRes.status).toBe(401);
    expect(badSigRes.json.code).toBe('INVALID_STRIPE_SIGNATURE');

    const validSigForOriginal = signStripeWebhookPayload(rawBody, WEBHOOK_SECRET);
    const tamperedBody = rawBody.replace('enterprise', 'free');
    const tamperedRes = await apiFetch(baseUrl, '/api/v1/billing/webhooks/stripe', {
      method: 'POST',
      headers: { 'Stripe-Signature': validSigForOriginal },
      body: tamperedBody,
    });
    expect(tamperedRes.status).toBe(401);
    expect(tamperedRes.json.code).toBe('INVALID_STRIPE_SIGNATURE');

    // 4. Stale timestamp (> 300s old) -> 401
    const staleSig = signStripeWebhookPayload(
      rawBody,
      WEBHOOK_SECRET,
      Math.floor(Date.now() / 1000) - 600
    );
    const staleRes = await apiFetch(baseUrl, '/api/v1/billing/webhooks/stripe', {
      method: 'POST',
      headers: { 'Stripe-Signature': staleSig },
      body: rawBody,
    });
    expect(staleRes.status).toBe(401);
    expect(staleRes.json.code).toBe('INVALID_STRIPE_SIGNATURE');

    // 5. Valid HMAC signature -> 200 & idempotent replay
    const validRes = await apiFetch(baseUrl, '/api/v1/billing/webhooks/stripe', {
      method: 'POST',
      headers: { 'Stripe-Signature': validSigForOriginal },
      body: rawBody,
    });
    expect(validRes.status).toBe(200);
    expect(validRes.json.received).toBe(true);
    expect(validRes.json.duplicate).toBe(false);

    const replayRes = await apiFetch(baseUrl, '/api/v1/billing/webhooks/stripe', {
      method: 'POST',
      headers: { 'Stripe-Signature': validSigForOriginal },
      body: rawBody,
    });
    expect(replayRes.status).toBe(200);
    expect(replayRes.json.duplicate).toBe(true);
  });
});

describe('EPIC-104 (FND-004): Per-Tenant Data-Plane Target Isolation', () => {
  it('SEC-TEST-TENANT-04: Tenant A write mutation has zero effect on Tenant B target database rows', async () => {
    const acmeAgent = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_ACME_PROD,
      ctx.store.getSeededAgentCredential(SEED_IDS.AGENT_ACME_PROD)!,
      SEED_IDS.ORG_ACME,
      ctx.adapterRegistry,
      0
    );
    const meridianAgent = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_MERIDIAN_PROD,
      ctx.store.getSeededAgentCredential(SEED_IDS.AGENT_MERIDIAN_PROD)!,
      SEED_IDS.ORG_MERIDIAN,
      ctx.adapterRegistry,
      0
    );
    await Promise.all([acmeAgent.ready, meridianAgent.ready]);

    try {
      // Tenant A (Acme) submits, approves, and executes an UPDATE on invoice 1001
      const submitA = await apiFetch(baseUrl, '/api/v1/queries/requests', {
        method: 'POST',
        token: TOKENS.acmeOperator(),
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_ACME_PG_PROD,
          sql: "UPDATE invoices SET status = 'acme_isolated_mutation' WHERE id = 1001",
          justification: 'Tenant isolation verification',
        }),
      });
      expect(submitA.status).toBe(202);
      const reqId = String((submitA.json.request as { id: string }).id);

      const approveA = await apiFetch(baseUrl, `/api/v1/approvals/${reqId}/decide`, {
        method: 'POST',
        token: TOKENS.acmeApprover(),
        body: JSON.stringify({ decision: 'approved', comment: 'Approved' }),
      });
      expect(approveA.status).toBe(200);

      const execA = await apiFetch(baseUrl, `/api/v1/queries/requests/${reqId}/execute`, {
        method: 'POST',
        token: TOKENS.acmeOperator(),
      });
      expect(execA.status).toBe(200);
      expect((execA.json.execution as { ok: boolean }).ok).toBe(true);

      // Verify Acme sees its own mutation
      const readA = await apiFetch(baseUrl, '/api/v1/queries/requests', {
        method: 'POST',
        token: TOKENS.acmeOperator(),
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_ACME_PG_PROD,
          sql: 'SELECT id, status FROM invoices WHERE id = 1001',
        }),
      });
      expect(readA.status).toBe(200);
      expect((readA.json.execution as { rows: Array<{ status: string }> }).rows[0].status).toBe(
        'acme_isolated_mutation'
      );

      // Verify Tenant B (Meridian) still sees pristine 'settled' — ZERO cross-tenant mutation!
      const readB = await apiFetch(baseUrl, '/api/v1/queries/requests', {
        method: 'POST',
        token: TOKENS.meridianOwner(),
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_MERIDIAN_PG,
          sql: 'SELECT id, status FROM invoices WHERE id = 1001',
        }),
      });
      expect(readB.status).toBe(200);
      expect((readB.json.execution as { rows: Array<{ status: string }> }).rows[0].status).toBe(
        'settled'
      );
    } finally {
      acmeAgent.close();
      meridianAgent.close();
    }
  });
});
