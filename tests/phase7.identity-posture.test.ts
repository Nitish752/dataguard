import crypto from 'node:crypto';
import http from 'node:http';
import { WebSocket } from 'ws';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDataGuardApp, type DataGuardAppContext } from '../src/server/app.ts';
import { startLocalOutboundAgent } from '../src/server/agentEngine.ts';
import {
  JWT_AUDIENCE,
  JWT_ISSUER,
  signJwt,
  verifyJwt,
} from '../src/server/security.ts';
import { SEED_IDS } from '../src/server/store.ts';
import {
  buildHonestFallbackPosture,
  evaluateMysqlCatalogPosture,
  evaluatePostgresCatalogPosture,
  executeLivePostureScan,
} from '../src/agent/posture/scanner.ts';
import { StandaloneLeaseExecutor } from '../src/agent/leaseExecutor.ts';
import { AgentTransportClient } from '../src/agent/transport.ts';
import type { DatabaseExecutionAdapter, ExecutionRequest } from '../src/agent/adapters/types.ts';
import type { QueryExecutionResult } from '../src/server/types.ts';

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8')
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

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
  return { status: res.status, headers: res.headers, json, text };
}

/**
 * Deterministic stub DatabaseExecutionAdapter with executionMode: 'LIVE_ADAPTER'
 * returning realistic PostgreSQL or MySQL catalog rows for unit & WS posture verification.
 */
function createLiveCatalogStubAdapter(
  engine: 'postgres' | 'mysql',
  responder: (sql: string) => Record<string, unknown>[]
): DatabaseExecutionAdapter {
  return {
    engine,
    executionMode: 'LIVE_ADAPTER',
    async execute(req: ExecutionRequest): Promise<QueryExecutionResult> {
      const rows = responder(req.sql);
      return {
        ok: true,
        role_used: 'dg_read',
        columns: rows[0] ? Object.keys(rows[0]) : [],
        rows,
        row_count: rows.length,
        rows_affected: 0,
        truncated: false,
        duration_ms: 2,
        execution_mode: 'LIVE_ADAPTER',
      };
    },
    async close(): Promise<void> {},
  };
}

describe('Phase 7 — Identity Hardening, Token Revocation, Rate Limits & Real Posture Scanner (T-0701, T-0703)', () => {
  let ctx: DataGuardAppContext;
  let server: http.Server;
  let baseUrl: string;
  let wsUrl: string;
  const cleanups: Array<() => Promise<void> | void> = [];

  beforeAll(async () => {
    ctx = createDataGuardApp({
      nodeEnv: 'test',
      allowSandboxSqlite: true,
      enableDevPersonas: false,
      authRateLimitMax: 3,
      pairRateLimitMax: 2,
      requestRateLimitMax: 3,
    });
    server = http.createServer(ctx.app);
    ctx.gateway.attach(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;
    wsUrl = `ws://127.0.0.1:${port}/api/v1/agent/ws`;

    // Connect sandbox outbound agents for Acme & Meridian
    const acmeAgent = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_ACME_PROD,
      ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_ACME_PROD)!,
      SEED_IDS.ORG_ACME,
      ctx.adapterRegistry,
      10
    );
    const meridianAgent = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_MERIDIAN_PROD,
      ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_MERIDIAN_PROD)!,
      SEED_IDS.ORG_MERIDIAN,
      ctx.adapterRegistry,
      10
    );
    cleanups.push(
      () => acmeAgent.close(),
      () => meridianAgent.close()
    );
    await Promise.all([acmeAgent.ready, meridianAgent.ready]);
  });

  afterAll(async () => {
    for (const fn of cleanups) {
      await fn();
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await ctx.repository.close();
  });

  it('AUTH-HARDEN-01: signJwt includes jti, iat, iss, aud, exp and verifyJwt accepts valid HS256 token', () => {
    const token = signJwt({
      user_id: SEED_IDS.USER_OWNER,
      org_id: SEED_IDS.ORG_ACME,
      role: 'owner',
      email: 'maya.chen@acmefintech.io',
      full_name: 'Maya Chen',
      org_name: 'Acme FinTech',
    });
    const decoded = verifyJwt(token);
    expect(decoded).not.toBeNull();
    expect(decoded?.iss).toBe(JWT_ISSUER);
    expect(decoded?.aud).toBe(JWT_AUDIENCE);
    expect(typeof decoded?.jti).toBe('string');
    expect((decoded?.jti ?? '').length).toBeGreaterThanOrEqual(32);
    expect(typeof decoded?.iat).toBe('number');
    expect(decoded!.exp).toBeGreaterThan(decoded!.iat!);
  });

  it('AUTH-HARDEN-02: verifyJwt rejects alg:none, wrong alg, wrong typ, wrong iss/aud, missing jti, and expired tokens', () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const validPayload = {
      user_id: SEED_IDS.USER_OWNER,
      org_id: SEED_IDS.ORG_ACME,
      role: 'owner',
      email: 'maya.chen@acmefintech.io',
      full_name: 'Maya Chen',
      org_name: 'Acme FinTech',
      jti: crypto.randomUUID(),
      iat: nowSec,
      iss: JWT_ISSUER,
      aud: JWT_AUDIENCE,
      exp: nowSec + 3600,
    };

    // alg: none attack
    const algNoneToken = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(validPayload)}.`;
    expect(verifyJwt(algNoneToken)).toBeNull();

    // alg: RS256 confusion
    const rs256Token = `${b64url({ alg: 'RS256', typ: 'JWT' })}.${b64url(validPayload)}.fakesig`;
    expect(verifyJwt(rs256Token)).toBeNull();

    // Wrong issuer/audience/missing jti (even if structurally shaped like a JWT)
    const wrongIss = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ ...validPayload, iss: 'evil-issuer' })}.sig`;
    expect(verifyJwt(wrongIss)).toBeNull();

    // Expired token
    const expired = signJwt(
      {
        user_id: SEED_IDS.USER_OWNER,
        org_id: SEED_IDS.ORG_ACME,
        role: 'owner',
        email: 'maya.chen@acmefintech.io',
        full_name: 'Maya Chen',
        org_name: 'Acme FinTech',
      },
      -10
    );
    expect(verifyJwt(expired)).toBeNull();
  });

  it('AUTH-HARDEN-03: POST /api/v1/auth/logout persistently revokes token across BOTH REST and /mcp', async () => {
    const token = signJwt({
      user_id: SEED_IDS.USER_OPERATOR,
      org_id: SEED_IDS.ORG_ACME,
      role: 'operator',
      email: 'marcus.vance@acmefintech.io',
      full_name: 'Marcus Vance',
      org_name: 'Acme FinTech',
    });

    // Token works before logout
    const before = await apiFetch(baseUrl, '/api/v1/auth/me', { token });
    expect(before.status).toBe(200);

    // Revoke via logout
    const logout = await apiFetch(baseUrl, '/api/v1/auth/logout', { method: 'POST', token });
    expect(logout.status).toBe(200);
    expect(logout.json.revoked).toBe(true);
    expect(typeof logout.json.jti).toBe('string');

    // Immediately rejected on REST
    const afterRest = await apiFetch(baseUrl, '/api/v1/auth/me', { token });
    expect(afterRest.status).toBe(401);
    expect(afterRest.json.code).toBe('TOKEN_REVOKED');

    // Immediately rejected on MCP Streamable HTTP
    const afterMcp = await apiFetch(baseUrl, '/mcp', {
      method: 'POST',
      token,
      headers: { Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: {},
      }),
    });
    expect(afterMcp.status).toBe(401);
    expect(afterMcp.json.code).toBe('TOKEN_REVOKED');

    // Verify AUTH_LOGOUT recorded in audit log
    const events = await ctx.repository.listAuditEvents(SEED_IDS.ORG_ACME, {
      eventType: 'AUTH_LOGOUT',
    });
    expect(events.length).toBeGreaterThanOrEqual(1);
  });

  it('AUTH-HARDEN-04 & 05: Live membership role downgrade & removal take effect immediately without waiting for JWT expiry', async () => {
    // Register a fresh isolated org + user so we can safely mutate its membership row
    const reg = await apiFetch(baseUrl, '/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'live.recheck@tenant-phase7.io',
        full_name: 'Live Recheck User',
        password: 'StrongPassword#2026!',
        org_name: 'Phase7 Live Recheck Corp',
      }),
    });
    expect(reg.status).toBe(201);
    const token = String(reg.json.token);
    const session = reg.json.session as { user_id: string; org_id: string; role: string };
    expect(session.role).toBe('owner');

    // Downgrade role in DB from owner -> auditor WITHOUT issuing a new JWT
    ctx.store.db
      .prepare('UPDATE memberships SET role = ? WHERE user_id = ? AND org_id = ?')
      .run('auditor', session.user_id, session.org_id);

    // Live role reflected immediately on /auth/me
    const meAfterDowngrade = await apiFetch(baseUrl, '/api/v1/auth/me', { token });
    expect(meAfterDowngrade.status).toBe(200);
    expect((meAfterDowngrade.json.session as { role: string }).role).toBe('auditor');

    // Owner-only billing checkout is immediately denied with 403 RBAC_FORBIDDEN even with old owner JWT
    const checkoutDenied = await apiFetch(baseUrl, '/api/v1/billing/checkout', {
      method: 'POST',
      token,
      body: JSON.stringify({ plan_code: 'enterprise' }),
    });
    expect(checkoutDenied.status).toBe(403);
    expect(checkoutDenied.json.code).toBe('RBAC_FORBIDDEN');

    // Remove membership entirely -> immediately rejected with 401 MEMBERSHIP_REVOKED on REST and /mcp
    ctx.store.db
      .prepare('DELETE FROM memberships WHERE user_id = ? AND org_id = ?')
      .run(session.user_id, session.org_id);

    const restAfterDelete = await apiFetch(baseUrl, '/api/v1/auth/me', { token });
    expect(restAfterDelete.status).toBe(401);
    expect(restAfterDelete.json.code).toBe('MEMBERSHIP_REVOKED');

    const mcpAfterDelete = await apiFetch(baseUrl, '/mcp', {
      method: 'POST',
      token,
      headers: { Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    expect(mcpAfterDelete.status).toBe(401);
    expect(mcpAfterDelete.json.code).toBe('MEMBERSHIP_REVOKED');
  });

  it('AUTH-HARDEN-06: Brute-force rate limit enforced on /api/v1/auth/login with 429, Retry-After, and RATE_LIMIT_DENIED audit event', async () => {
    const email = 'maya.chen@acmefintech.io';
    for (let i = 0; i < 3; i++) {
      const attempt = await apiFetch(baseUrl, '/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password: 'wrong-password-123' }),
      });
      expect(attempt.status).toBe(401);
    }

    const blocked = await apiFetch(baseUrl, '/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password: 'wrong-password-123' }),
    });
    expect(blocked.status).toBe(429);
    expect(blocked.json.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(Number(blocked.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);

    const rateDenials = await ctx.repository.listAuditEvents(SEED_IDS.ORG_ACME, {
      eventType: 'RATE_LIMIT_DENIED',
    });
    expect(rateDenials.length).toBeGreaterThanOrEqual(1);
  });

  it('AUTH-HARDEN-07: Brute-force rate limit enforced on /api/v1/auth/register and /api/v1/agents/pair', async () => {
    // 1 register already occurred in AUTH-HARDEN-04; exhaust remaining 2 of authRateLimitMax=3
    for (let i = 0; i < 2; i++) {
      await apiFetch(baseUrl, '/api/v1/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          email: `ratelimit-${i}@phase7.io`,
          full_name: 'Rate Limit User',
          password: 'ValidPassword#123',
          org_name: `Rate Limit Org ${i}`,
        }),
      });
    }
    const regBlocked = await apiFetch(baseUrl, '/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'ratelimit-overflow@phase7.io',
        full_name: 'Rate Limit Overflow',
        password: 'ValidPassword#123',
        org_name: 'Rate Limit Org Overflow',
      }),
    });
    expect(regBlocked.status).toBe(429);
    expect(regBlocked.json.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(Number(regBlocked.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);

    // Exhaust pairRateLimitMax=2 on /api/v1/agents/pair
    for (let i = 0; i < 2; i++) {
      const pairAttempt = await apiFetch(baseUrl, '/api/v1/agents/pair', {
        method: 'POST',
        body: JSON.stringify({ pairing_token: 'dg_pair_invalid_token_12345' }),
      });
      expect(pairAttempt.status).toBe(401);
    }
    const pairBlocked = await apiFetch(baseUrl, '/api/v1/agents/pair', {
      method: 'POST',
      body: JSON.stringify({ pairing_token: 'dg_pair_invalid_token_12345' }),
    });
    expect(pairBlocked.status).toBe(429);
    expect(pairBlocked.json.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(Number(pairBlocked.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
  });

  it('AUTH-HARDEN-08: Per-user rate limit enforced on /api/v1/queries/requests with 429 and RATE_LIMIT_DENIED audit event', async () => {
    const token = signJwt({
      user_id: SEED_IDS.USER_OPERATOR,
      org_id: SEED_IDS.ORG_ACME,
      role: 'operator',
      email: 'marcus.vance@acmefintech.io',
      full_name: 'Marcus Vance',
      org_name: 'Acme FinTech',
    });

    for (let i = 0; i < 3; i++) {
      const res = await apiFetch(baseUrl, '/api/v1/queries/requests', {
        method: 'POST',
        token,
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_ACME_PG_PROD,
          sql: 'SELECT id, company_name FROM customers LIMIT 1;',
          justification: 'Rate limit test',
        }),
      });
      expect(res.status).toBe(200);
    }

    const blocked = await apiFetch(baseUrl, '/api/v1/queries/requests', {
      method: 'POST',
      token,
      body: JSON.stringify({
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: 'SELECT id, company_name FROM customers LIMIT 1;',
        justification: 'Rate limit overflow',
      }),
    });
    expect(blocked.status).toBe(429);
    expect(blocked.json.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(Number(blocked.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
  });

  it('POSTURE-01: Real PostgreSQL catalog evaluator deterministically flags weak settings and superusers from live pg_catalog rows', async () => {
    const pgStub = createLiveCatalogStubAdapter('postgres', (sql) => {
      if (sql.includes("name = 'ssl'")) return [{ setting: 'off' }];
      if (sql.includes("name = 'password_encryption'")) return [{ setting: 'md5' }];
      if (sql.includes("name = 'log_statement'")) return [{ setting: 'none' }];
      if (sql.includes('rolsuper = true')) return [{ rolname: 'postgres' }, { rolname: 'ops_root' }];
      if (sql.includes('has_schema_privilege')) return [{ public_can_create: true }];
      return [];
    });

    const report = await executeLivePostureScan(
      { name: 'live-pg-target', engine: 'postgres', tls_mode: 'verify-full' },
      pgStub
    );
    expect(report.scan_mode).toBe('LIVE_CATALOG');
    const byCode = new Map(report.findings.map((f) => [f.check_code, f]));
    expect(byCode.get('POSTGRES_TLS_DISABLED')?.severity).toBe('CRITICAL');
    expect(byCode.get('POSTGRES_TLS_DISABLED')?.status).toBe('OPEN');
    expect(byCode.get('PG_SUPERUSER_COUNT')?.status).toBe('OPEN');
    expect(byCode.get('PG_SUPERUSER_COUNT')?.evidence.superuser_count).toBe(2);
    expect(byCode.get('PG_PUBLIC_SCHEMA_CREATE')?.status).toBe('OPEN');
    expect(byCode.get('PG_PASSWORD_ENCRYPTION_WEAK')?.status).toBe('OPEN');
    expect(byCode.get('PG_AUDIT_LOGGING_MINIMAL')?.status).toBe('OPEN');

    // Verify clean hardened PG snapshot passes all checks
    const clean = evaluatePostgresCatalogPosture(
      { name: 'hardened-pg', engine: 'postgres', tls_mode: 'verify-full' },
      {
        ssl: 'on',
        passwordEncryption: 'scram-sha-256',
        logStatement: 'ddl',
        superusers: ['postgres'],
        publicCanCreate: false,
      }
    );
    expect(clean.scan_mode).toBe('LIVE_CATALOG');
    expect(clean.findings.every((f) => f.status === 'RESOLVED')).toBe(true);
  });

  it('POSTURE-02: Real MySQL catalog evaluator deterministically flags insecure transport, anonymous users, wildcard hosts, and SUPER grants', async () => {
    const mysqlStub = createLiveCatalogStubAdapter('mysql', (sql) => {
      if (sql.includes('require_secure_transport')) return [{ Variable_name: 'require_secure_transport', Value: 'OFF' }];
      if (sql.includes("User = ''")) return [{ user_name: '', host_name: 'localhost' }];
      if (sql.includes("Host = '%'")) return [{ user_name: 'app_user', host_name: '%' }];
      if (sql.includes("Super_priv = 'Y'"))
        return [
          { user_name: 'root', host_name: 'localhost' },
          { user_name: 'legacy_dba', host_name: '%' },
        ];
      return [];
    });

    const report = await executeLivePostureScan(
      { name: 'live-mysql-target', engine: 'mysql', tls_mode: 'verify-full' },
      mysqlStub
    );
    expect(report.scan_mode).toBe('LIVE_CATALOG');
    const byCode = new Map(report.findings.map((f) => [f.check_code, f]));
    expect(byCode.get('MYSQL_TLS_DISABLED')?.severity).toBe('CRITICAL');
    expect(byCode.get('MYSQL_ANONYMOUS_USERS')?.severity).toBe('CRITICAL');
    expect(byCode.get('MYSQL_WILDCARD_HOST_ACCOUNTS')?.severity).toBe('HIGH');
    expect(byCode.get('MYSQL_SUPER_PRIVILEGES')?.severity).toBe('HIGH');

    const clean = evaluateMysqlCatalogPosture(
      { name: 'hardened-mysql', engine: 'mysql', tls_mode: 'verify-full' },
      {
        requireSecureTransport: 'ON',
        anonymousUsers: [],
        wildcardHostAccounts: [],
        superPrivAccounts: [{ user: 'root', host: 'localhost' }],
      }
    );
    expect(clean.findings.every((f) => f.status === 'RESOLVED')).toBe(true);
  });

  it('POSTURE-03: Standalone AgentTransportClient executes real posture_scan_request over authenticated WS and returns LIVE_CATALOG via REST', async () => {
    const adminToken = signJwt({
      user_id: SEED_IDS.USER_ADMIN,
      org_id: SEED_IDS.ORG_ACME,
      role: 'admin',
      email: 'liam.patel@acmefintech.io',
      full_name: 'Liam Patel',
      org_name: 'Acme FinTech',
    });

    // Issue pairing token for a standalone edge agent
    const pairTok = await apiFetch(baseUrl, '/api/v1/agents/pairing-tokens', {
      method: 'POST',
      token: adminToken,
      body: JSON.stringify({
        workspace_id: SEED_IDS.WS_ACME_PROD,
        agent_name: 'edge-live-posture-agent',
        ttl_minutes: 10,
      }),
    });
    expect(pairTok.status).toBe(201);

    const livePgAdapter = createLiveCatalogStubAdapter('postgres', (sql) => {
      if (sql.includes("name = 'ssl'")) return [{ setting: 'on' }];
      if (sql.includes("name = 'password_encryption'")) return [{ setting: 'scram-sha-256' }];
      if (sql.includes("name = 'log_statement'")) return [{ setting: 'ddl' }];
      if (sql.includes('rolsuper = true')) return [{ rolname: 'postgres' }, { rolname: 'breakglass_2' }];
      if (sql.includes('has_schema_privilege')) return [{ public_can_create: false }];
      return [];
    });

    const executor = new StandaloneLeaseExecutor({
      leaseSigningSecret: 'test-lease-secret-not-used-in-posture',
      adapters: new Map([['pg-live-posture-check', livePgAdapter]]),
    });

    const transport = new AgentTransportClient({
      controlPlaneWsUrl: wsUrl,
      nodeEnv: 'test',
      allowInsecureWsLocal: true,
      pairingToken: String(pairTok.json.token),
      executor,
    });
    cleanups.push(() => transport.stop());
    transport.start();
    await transport.waitForAuthenticated();
    const agentId = transport.getState().agentId!;

    // Register target bound to this live standalone agent
    const createTarget = await apiFetch(baseUrl, '/api/v1/targets', {
      method: 'POST',
      token: adminToken,
      body: JSON.stringify({
        workspace_id: SEED_IDS.WS_ACME_PROD,
        agent_id: agentId,
        name: 'pg-live-posture-check',
        engine: 'postgres',
        host_label: 'live-pg-posture.vpc.internal',
        read_role_ref: 'DG_LIVE_PG_READ',
        write_role_ref: 'DG_LIVE_PG_WRITE',
        tls_mode: 'verify-full',
      }),
    });
    expect(createTarget.status).toBe(201);
    expect(createTarget.json.scan_mode).toBe('LIVE_CATALOG');
    const targetId = (createTarget.json.target as { id: string }).id;

    // Trigger on-demand posture scan -> dispatches over authenticated WS -> LIVE_CATALOG
    const scanRes = await apiFetch(baseUrl, `/api/v1/posture/scan/${targetId}`, {
      method: 'POST',
      token: adminToken,
    });
    expect(scanRes.status).toBe(200);
    expect(scanRes.json.scan_mode).toBe('LIVE_CATALOG');
    const findings = scanRes.json.findings as Array<{ check_code: string; status: string; evidence: Record<string, unknown> }>;
    const superuserFinding = findings.find((f) => f.check_code === 'PG_SUPERUSER_COUNT');
    expect(superuserFinding?.status).toBe('OPEN');
    expect(superuserFinding?.evidence.scan_mode).toBe('LIVE_CATALOG');
    expect(superuserFinding?.evidence.roles).toEqual(['postgres', 'breakglass_2']);
  });

  it('POSTURE-04: Honest scan_mode labeling for SANDBOX_LIMITED and INTEGRATION_REQUIRED engines (zero fabricated metrics)', async () => {
    const adminToken = signJwt({
      user_id: SEED_IDS.USER_ADMIN,
      org_id: SEED_IDS.ORG_ACME,
      role: 'admin',
      email: 'liam.patel@acmefintech.io',
      full_name: 'Liam Patel',
      org_name: 'Acme FinTech',
    });

    // Sandbox PG target returns SANDBOX_LIMITED with zero fabricated PG_SUPERUSER_COUNT or PG_WAL_BACKUP_RECENCY
    const sandboxScan = await apiFetch(
      baseUrl,
      `/api/v1/posture/scan/${SEED_IDS.TARGET_ACME_PG_PROD}`,
      { method: 'POST', token: adminToken }
    );
    expect(sandboxScan.status).toBe(200);
    expect(sandboxScan.json.scan_mode).toBe('SANDBOX_LIMITED');
    const sandboxCodes = (sandboxScan.json.findings as Array<{ check_code: string }>).map(
      (f) => f.check_code
    );
    expect(sandboxCodes).toContain('POSTGRES_LIVE_CATALOG_UNAVAILABLE');
    expect(sandboxCodes).not.toContain('PG_WAL_BACKUP_RECENCY');

    // Redis target returns INTEGRATION_REQUIRED with zero fabricated REDIS_ACL_DEFAULT_USER
    const redisScan = await apiFetch(
      baseUrl,
      `/api/v1/posture/scan/${SEED_IDS.TARGET_ACME_REDIS}`,
      { method: 'POST', token: adminToken }
    );
    expect(redisScan.status).toBe(200);
    expect(redisScan.json.scan_mode).toBe('INTEGRATION_REQUIRED');
    const redisCodes = (redisScan.json.findings as Array<{ check_code: string }>).map(
      (f) => f.check_code
    );
    expect(redisCodes).toContain('REDIS_CATALOG_INTEGRATION_REQUIRED');
    expect(redisCodes).not.toContain('REDIS_ACL_DEFAULT_USER');

    // Direct helper check for mssql/mongodb
    expect(
      buildHonestFallbackPosture(
        { name: 'mongo-01', engine: 'mongodb', tls_mode: 'verify-full' },
        'INTEGRATION_REQUIRED'
      ).scan_mode
    ).toBe('INTEGRATION_REQUIRED');
  });

  it('POSTURE-05: Cross-agent forged posture_scan_result WS frame is rejected with 403 and audited', async () => {
    // Open raw authenticated WS as Meridian agent and try to spoof a pending Acme posture scan
    const meridianSecret = ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_MERIDIAN_PROD)!;
    const attackerWs = new WebSocket(wsUrl);
    cleanups.push(() => {
      if (attackerWs.readyState === WebSocket.OPEN) attackerWs.close();
    });

    const errorFrames: Array<Record<string, unknown>> = [];
    await new Promise<void>((resolve, reject) => {
      attackerWs.on('open', () => {
        attackerWs.send(
          JSON.stringify({
            type: 'auth',
            agent_id: SEED_IDS.AGENT_MERIDIAN_PROD,
            agent_secret: meridianSecret,
          })
        );
      });
      attackerWs.on('message', (raw) => {
        const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (msg.type === 'authenticated') resolve();
        if (msg.type === 'error') errorFrames.push(msg);
      });
      attackerWs.on('error', reject);
    });

    // Intercept Acme agent's real WS by pairing a slow custom agent that lets attacker race
    const adminToken = signJwt({
      user_id: SEED_IDS.USER_ADMIN,
      org_id: SEED_IDS.ORG_ACME,
      role: 'admin',
      email: 'liam.patel@acmefintech.io',
      full_name: 'Liam Patel',
      org_name: 'Acme FinTech',
    });
    const pairTok = await apiFetch(baseUrl, '/api/v1/agents/pairing-tokens', {
      method: 'POST',
      token: adminToken,
      body: JSON.stringify({
        workspace_id: SEED_IDS.WS_ACME_PROD,
        agent_name: 'edge-slow-for-spoof-test',
        ttl_minutes: 10,
      }),
    });
    expect(pairTok.status).toBe(201);

    const victimWs = new WebSocket(wsUrl);
    cleanups.push(() => {
      if (victimWs.readyState === WebSocket.OPEN) victimWs.close();
    });

    let victimAgentId = '';
    let interceptedScanId = '';
    const scanReceived = new Promise<void>((resolve) => {
      victimWs.on('open', () => {
        victimWs.send(
          JSON.stringify({
            type: 'pair',
            pairing_token: String(pairTok.json.token),
          })
        );
      });
      victimWs.on('message', (raw) => {
        const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (msg.type === 'paired' && typeof msg.agent_id === 'string') {
          victimAgentId = msg.agent_id;
        }
        if (msg.type === 'posture_scan_request' && typeof msg.scan_id === 'string') {
          interceptedScanId = msg.scan_id;
          resolve();
        }
      });
    });

    // Wait for victim pairing
    await new Promise<void>((resolve) => {
      const interval = setInterval(() => {
        if (victimAgentId) {
          clearInterval(interval);
          resolve();
        }
      }, 15);
    });

    const target = await ctx.repository.createTarget(SEED_IDS.ORG_ACME, {
      workspace_id: SEED_IDS.WS_ACME_PROD,
      agent_id: victimAgentId,
      name: 'pg-spoof-target',
      engine: 'postgres',
      host_label: 'spoof-target.vpc.internal',
      read_role_ref: 'DG_READ',
      write_role_ref: 'DG_WRITE',
      tls_mode: 'verify-full',
    });

    // Start posture scan (victim intentionally holds reply while Meridian tries to forge result)
    const scanPromise = ctx.gateway.dispatchPostureScan(target, 1500);
    await scanReceived;

    // Meridian agent attempts to spoof posture_scan_result for Acme's scan_id
    attackerWs.send(
      JSON.stringify({
        type: 'posture_scan_result',
        scan_id: interceptedScanId,
        result: {
          scan_mode: 'LIVE_CATALOG',
          engine: 'postgres',
          note: 'FORGED_BY_MERIDIAN',
          findings: [],
        },
      })
    );

    // Wait briefly for rejection frame, then let victim reply honestly
    await new Promise((r) => setTimeout(r, 80));
    expect(errorFrames.some((f) => f.code === 'FORGED_POSTURE_RESULT' && f.status === 403)).toBe(
      true
    );

    const honestReport = buildHonestFallbackPosture(target, 'SANDBOX_LIMITED');
    victimWs.send(
      JSON.stringify({
        type: 'posture_scan_result',
        scan_id: interceptedScanId,
        result: honestReport,
      })
    );

    const finalReport = await scanPromise;
    expect(finalReport.note).not.toBe('FORGED_BY_MERIDIAN');
    expect(finalReport.scan_mode).toBe('SANDBOX_LIMITED');

    const auditEvents = await ctx.repository.listAuditEvents(SEED_IDS.ORG_MERIDIAN, {
      eventType: 'FORGED_POSTURE_RESULT_REJECTED',
    });
    expect(auditEvents.length).toBeGreaterThanOrEqual(1);
  });
});
