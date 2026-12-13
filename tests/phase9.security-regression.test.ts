import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createDataGuardApp, type DataGuardAppContext } from '../src/server/app.ts';
import { BoundedReplayCache } from '../src/agent/leaseExecutor.ts';
import { SEED_IDS } from '../src/server/store.ts';
import { signJwt, SlidingWindowRateLimiter } from '../src/server/security.ts';
import { normalizeRouteLabel } from '../src/server/telemetry.ts';

async function startTestServer(ctx: DataGuardAppContext): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = http.createServer(ctx.app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind ephemeral HTTP test server.');
  }
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: async () => {
      await ctx.gateway.close();
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
      await ctx.repository.close();
    },
  };
}

describe('Phase 9: Consolidated Security Regression & Cache Stability Suite (T-0901 / PERF-03)', () => {
  let activeClose: (() => Promise<void>) | null = null;

  afterEach(async () => {
    if (activeClose) {
      await activeClose();
      activeClose = null;
    }
  });

  it('QA-SEC-01: Malformed JSON returns 400 INVALID_JSON without stack traces or 500 errors', async () => {
    const ctx = createDataGuardApp({ nodeEnv: 'production', allowSandboxSqlite: true });
    const srv = await startTestServer(ctx);
    activeClose = srv.close;

    const member = await ctx.repository.getMembershipForUser(
      SEED_IDS.USER_OPERATOR,
      SEED_IDS.ORG_ACME
    );
    expect(member).toBeTruthy();
    const token = signJwt(member!);

    const res = await fetch(`${srv.baseUrl}/api/v1/queries/evaluate`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: '{"sql": "SELECT 1", broken_json',
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { code: string; error: string };
    expect(body.code).toBe('INVALID_JSON');
    expect(JSON.stringify(body)).not.toMatch(/SyntaxError|node_modules|at\s+\w+\s+\(/);
  });

  it('QA-SEC-02: Oversized JSON payloads (>512 KB) are rejected with 413 PAYLOAD_TOO_LARGE', async () => {
    const ctx = createDataGuardApp({ nodeEnv: 'production', allowSandboxSqlite: true });
    const srv = await startTestServer(ctx);
    activeClose = srv.close;

    const member = await ctx.repository.getMembershipForUser(
      SEED_IDS.USER_OPERATOR,
      SEED_IDS.ORG_ACME
    );
    const token = signJwt(member!);

    const oversizedPayload = JSON.stringify({
      sql: 'SELECT 1',
      padding: 'A'.repeat(600 * 1024),
    });

    const res = await fetch(`${srv.baseUrl}/api/v1/queries/evaluate`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: oversizedPayload,
    });

    expect(res.status).toBe(413);
    const body = (await res.json()) as { code: string };
    expect(body.code).toBe('PAYLOAD_TOO_LARGE');
  });

  it('QA-SEC-03: Untrusted cross-origin API & MCP requests are rejected fail-closed with 403 and no wildcard CORS', async () => {
    const ctx = createDataGuardApp({ nodeEnv: 'production', allowSandboxSqlite: true });
    const srv = await startTestServer(ctx);
    activeClose = srv.close;

    const member = await ctx.repository.getMembershipForUser(
      SEED_IDS.USER_OPERATOR,
      SEED_IDS.ORG_ACME
    );
    const token = signJwt(member!);

    // Cross-origin request to REST API must be rejected
    const crossApi = await fetch(`${srv.baseUrl}/api/v1/targets`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: 'https://evil-attacker.example',
      },
    });
    expect(crossApi.status).toBe(403);
    expect(crossApi.headers.get('access-control-allow-origin')).toBeNull();
    expect(crossApi.headers.get('vary')).toContain('Origin');
    const crossBody = (await crossApi.json()) as { code: string };
    expect(crossBody.code).toBe('CORS_ORIGIN_FORBIDDEN');

    // Cross-origin preflight to /mcp must also be rejected
    const crossMcp = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://evil-attacker.example',
      },
    });
    expect(crossMcp.status).toBe(403);
    expect(crossMcp.headers.get('access-control-allow-origin')).toBeNull();

    // Same-origin request passes normally
    const sameOrigin = await fetch(`${srv.baseUrl}/api/v1/targets`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: srv.baseUrl,
      },
    });
    expect(sameOrigin.status).toBe(200);
    expect(sameOrigin.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('QA-SEC-04: Prometheus /metrics route labels collapse unknown paths and never reflect secrets or DSNs', async () => {
    const ctx = createDataGuardApp({ nodeEnv: 'production', allowSandboxSqlite: true });
    const srv = await startTestServer(ctx);
    activeClose = srv.close;

    // Unit-check route label normalization directly
    expect(normalizeRouteLabel('/api/v1/agents/not-a-uuid-secret-token/revoke')).toBe(
      '/api/v1/agents/:id/revoke'
    );
    expect(
      normalizeRouteLabel('/api/v1/unknown/postgres://admin:SuperSecretPass@db.internal/prod')
    ).toBe('/__unmatched__');

    // Probe server with secret-bearing garbage paths
    const leakToken = 'dg_agent_super_secret_probe_99999999';
    await fetch(`${srv.baseUrl}/api/v1/nonexistent/${leakToken}`);
    await fetch(`${srv.baseUrl}/api/v1/policies/${leakToken}`);

    const metricsRes = await fetch(`${srv.baseUrl}/metrics`);
    expect(metricsRes.status).toBe(200);
    const metricsBody = await metricsRes.text();
    expect(metricsBody).not.toContain(leakToken);
    expect(metricsBody).not.toContain('SuperSecretPass');
    expect(metricsBody).toContain('route="/__unmatched__"');
  });

  it('QA-SEC-05 (PERF-03): Bounded rate-limiter and replay cache remain strictly capped over 10,000+ cycles', () => {
    const limiter = new SlidingWindowRateLimiter(5, 1_000, 250);
    const replayCache = new BoundedReplayCache(250);
    const startMs = 1_700_000_000_000;

    for (let i = 0; i < 12_000; i++) {
      const now = startMs + i * 2;
      limiter.check(`tenant-ip-${i}`, now);
      replayCache.add(`lease-${i}`, now + 500, now);
    }

    expect(limiter.size()).toBeLessThanOrEqual(250);
    expect(replayCache.size()).toBeLessThanOrEqual(250);

    // Advance past TTL and confirm expired keys prune cleanly to 0
    const farFuture = startMs + 500_000;
    limiter.prune(farFuture);
    replayCache.prune(farFuture);
    expect(limiter.size()).toBe(0);
    expect(replayCache.size()).toBe(0);
  });

  it('QA-SEC-06: API metadata endpoints never expose password hashes, raw agent secrets, or DSNs', async () => {
    const ctx = createDataGuardApp({ nodeEnv: 'production', allowSandboxSqlite: true });
    const srv = await startTestServer(ctx);
    activeClose = srv.close;

    const owner = await ctx.repository.getMembershipForUser(
      SEED_IDS.USER_OWNER,
      SEED_IDS.ORG_ACME
    );
    const token = signJwt(owner!);

    const endpoints = [
      '/health',
      '/api/v1/auth/me',
      '/api/v1/agents',
      '/api/v1/targets',
      '/api/v1/mcp/config',
      '/api/v1/audit/events',
    ];

    for (const ep of endpoints) {
      const res = await fetch(`${srv.baseUrl}${ep}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(res.status).toBe(200);
      const raw = await res.text();
      expect(raw).not.toContain('scrypt$');
      expect(raw).not.toContain('password_hash');
      expect(raw).not.toContain('secret_hash');
      expect(raw).not.toContain('postgres://');
      expect(raw).not.toContain('mysql://');
      expect(raw).not.toContain(token);
    }
  });

  it('QA-CI-01: GitHub Actions CI defines exact database env vars consumed by live PG 16 RLS and PG/MySQL adapter suites', () => {
    const repoRoot = process.cwd();
    const ciYaml = fs.readFileSync(path.join(repoRoot, '.github/workflows/ci.yml'), 'utf8');
    const pgRlsTest = fs.readFileSync(path.join(repoRoot, 'tests/pg.rls.test.ts'), 'utf8');
    const adapterTest = fs.readFileSync(path.join(repoRoot, 'tests/agent.adapters.test.ts'), 'utf8');

    const extractEnvVars = (source: string): string[] => {
      const matches = Array.from(source.matchAll(/process\.env\.([A-Z0-9_]+)/g), (m) => m[1]);
      return Array.from(new Set(matches));
    };

    const requiredVars = [
      ...extractEnvVars(pgRlsTest),
      ...extractEnvVars(adapterTest),
    ];

    expect(requiredVars).toEqual([
      'DATABASE_ADMIN_URL',
      'DATABASE_URL',
      'DG_TEST_PG_READ_DSN',
      'DG_TEST_PG_WRITE_DSN',
      'DG_TEST_MYSQL_READ_DSN',
      'DG_TEST_MYSQL_WRITE_DSN',
    ]);

    const runStepMarker = '- name: Run Live PostgreSQL 16 FORCE RLS & Live Adapter Suites';
    const stepIdx = ciYaml.indexOf(runStepMarker);
    expect(stepIdx).toBeGreaterThan(-1);
    const runStepBlock = ciYaml.slice(stepIdx);

    for (const envVar of requiredVars) {
      expect(runStepBlock, `.github/workflows/ci.yml must define ${envVar}`).toMatch(
        new RegExp(`\\b${envVar}:`)
      );
    }

    // Stale mismatched names must never reappear as standalone keys
    for (const staleVar of [
      'TEST_PG_ADMIN_URL',
      'TEST_PG_APP_URL',
      'TEST_MYSQL_READ_DSN',
      'TEST_MYSQL_WRITE_DSN',
    ]) {
      expect(ciYaml).not.toMatch(new RegExp(`(^|[^A-Z0-9_])${staleVar}:`));
    }

    // Adapter tests in CI must connect via least-privilege dg_read / dg_write rather than root
    expect(runStepBlock).toContain('DG_TEST_PG_READ_DSN: postgresql://dg_read:');
    expect(runStepBlock).toContain('DG_TEST_PG_WRITE_DSN: postgresql://dg_write:');
    expect(runStepBlock).toContain('DG_TEST_MYSQL_READ_DSN: mysql://dg_read:');
    expect(runStepBlock).toContain('DG_TEST_MYSQL_WRITE_DSN: mysql://dg_write:');
    expect(runStepBlock).not.toContain('DG_TEST_MYSQL_READ_DSN: mysql://root:');
  });
});
