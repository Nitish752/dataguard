import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { createDataGuardApp, type DataGuardAppContext } from '../src/server/app.ts';
import { startLocalOutboundAgent } from '../src/server/agentEngine.ts';
import { signJwt, SlidingWindowRateLimiter } from '../src/server/security.ts';
import { SEED_IDS } from '../src/server/store.ts';
import { DataGuardTelemetry, parseOrCreateTraceContext, sanitizeRequestId } from '../src/server/telemetry.ts';

async function startTestServer(options?: Parameters<typeof createDataGuardApp>[0]) {
  const ctx = createDataGuardApp({
    nodeEnv: 'production',
    allowSandboxSqlite: true,
    enableDevPersonas: false,
    ...options,
  });
  const server = http.createServer(ctx.app);
  ctx.gateway.attach(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    ctx,
    server,
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    wsUrl: `ws://127.0.0.1:${port}/api/v1/agent/ws`,
  };
}

async function mintTokenForMember(
  ctx: DataGuardAppContext,
  userId: string,
  orgId: string
): Promise<string> {
  const member = await ctx.repository.getMembershipForUser(userId, orgId);
  if (!member) {
    throw new Error(`Seeded membership missing for ${userId} / ${orgId}`);
  }
  return signJwt(member);
}

describe('Phase 8 — Reliability, Security Headers & Observability (T-0801..T-0803)', () => {
  let ctx: DataGuardAppContext;
  let server: http.Server;
  let baseUrl: string;
  let wsUrl: string;
  let acmeAgentHandle: { close: () => void; ready: Promise<void> };
  let operatorToken: string;

  beforeAll(async () => {
    const started = await startTestServer({
      nodeEnv: 'production',
      allowSandboxSqlite: true,
      heartbeatTimeoutMs: 60_000,
    });
    ctx = started.ctx;
    server = started.server;
    baseUrl = started.baseUrl;
    wsUrl = started.wsUrl;

    const secret = ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_ACME_PROD)!;
    acmeAgentHandle = startLocalOutboundAgent(
      wsUrl,
      SEED_IDS.AGENT_ACME_PROD,
      secret,
      SEED_IDS.ORG_ACME,
      ctx.adapterRegistry,
      0
    );
    await acmeAgentHandle.ready;
    operatorToken = await mintTokenForMember(ctx, SEED_IDS.USER_OPERATOR, SEED_IDS.ORG_ACME);
  });

  afterAll(async () => {
    acmeAgentHandle?.close();
    await ctx.gateway.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await ctx.repository.close();
  });

  it('OPS-BUILD-02: emits strict HTTP security headers including CSP, X-Frame-Options, Permissions-Policy, and HSTS in production', async () => {
    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(200);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('strict-origin-when-cross-origin');
    expect(res.headers.get('permissions-policy')).toContain('camera=()');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('strict-transport-security')).toContain('max-age=31536000');
  });

  it('OPS-REL-01: bounds SlidingWindowRateLimiter map size strictly under 12,000-key brute-force flood and prunes expired windows', () => {
    const limiter = new SlidingWindowRateLimiter(5, 10_000, 500);
    const startMs = 1_700_000_000_000;

    for (let i = 0; i < 12_000; i++) {
      limiter.check(`flood-ip-${i}`, startMs);
    }
    expect(limiter.size()).toBeLessThanOrEqual(500);

    // Advance past window and prune -> all stale entries removed
    limiter.prune(startMs + 20_000);
    expect(limiter.size()).toBe(0);
  });

  it('OPS-REL-02: heartbeat timeout sweep evicts silent edge agent, closes WS with 4008, marks OFFLINE, and increments metric', async () => {
    const isolated = await startTestServer({
      nodeEnv: 'production',
      allowSandboxSqlite: true,
      heartbeatTimeoutMs: 1_500,
      heartbeatSweepIntervalMs: 60_000, // manual deterministic sweep
    });

    try {
      const secret = isolated.ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_ACME_STAGING)!;
      const ws = new WebSocket(isolated.wsUrl);
      let closeCode = 0;

      await new Promise<void>((resolve, reject) => {
        ws.on('open', () => {
          ws.send(
            JSON.stringify({
              type: 'auth',
              agent_id: SEED_IDS.AGENT_ACME_STAGING,
              agent_secret: secret,
            })
          );
        });
        ws.on('message', (raw) => {
          const msg = JSON.parse(raw.toString('utf8')) as { type: string };
          if (msg.type === 'authenticated') resolve();
        });
        ws.on('error', reject);
      });

      const closedPromise = new Promise<void>((resolve) => {
        ws.on('close', (code) => {
          closeCode = code;
          resolve();
        });
      });

      expect(isolated.ctx.gateway.isAgentConnected(SEED_IDS.AGENT_ACME_STAGING, SEED_IDS.ORG_ACME)).toBe(true);

      // Simulate time passing beyond heartbeatTimeoutMs without a heartbeat frame
      const evicted = await isolated.ctx.gateway.sweepStaleAgents(Date.now() + 5_000);
      await closedPromise;

      expect(evicted).toContain(SEED_IDS.AGENT_ACME_STAGING);
      expect(closeCode).toBe(4008);
      expect(isolated.ctx.gateway.isAgentConnected(SEED_IDS.AGENT_ACME_STAGING, SEED_IDS.ORG_ACME)).toBe(false);

      const agents = await isolated.ctx.repository.listAgents(SEED_IDS.ORG_ACME);
      const staging = agents.find((a) => a.id === SEED_IDS.AGENT_ACME_STAGING);
      expect(staging?.status).toBe('OFFLINE');

      const metricsText = isolated.ctx.telemetry.renderPrometheusMetrics();
      expect(metricsText).toContain('dataguard_agent_heartbeat_timeouts_total 1');
    } finally {
      await isolated.ctx.gateway.close();
      await new Promise<void>((resolve) => isolated.server.close(() => resolve()));
      await isolated.ctx.repository.close();
    }
  });

  it('OPS-REL-03: graceful gateway.close() drains active agents, clears timers, and closes cleanly', async () => {
    const isolated = await startTestServer({
      nodeEnv: 'production',
      allowSandboxSqlite: true,
    });
    const secret = isolated.ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_MERIDIAN_PROD)!;
    const localAgent = startLocalOutboundAgent(
      isolated.wsUrl,
      SEED_IDS.AGENT_MERIDIAN_PROD,
      secret,
      SEED_IDS.ORG_MERIDIAN,
      isolated.ctx.adapterRegistry,
      0
    );
    await localAgent.ready;
    expect(isolated.ctx.gateway.getLiveAgentIds()).toContain(SEED_IDS.AGENT_MERIDIAN_PROD);

    localAgent.close();
    await isolated.ctx.gateway.close();
    expect(isolated.ctx.gateway.getLiveAgentIds()).toHaveLength(0);
    expect(isolated.ctx.gateway.getPendingCounts()).toEqual({ dispatches: 0, postureScans: 0 });

    await new Promise<void>((resolve) => isolated.server.close(() => resolve()));
    await isolated.ctx.repository.close();
  });

  it('OPS-OBS-01: GET /metrics returns Prometheus 0.0.4 text format with HTTP, policy, lease, and gauge series (zero secret leakage)', async () => {
    // Trigger policy evaluation & read query execution to populate counters
    const evalRes = await fetch(`${baseUrl}/api/v1/queries/evaluate`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${operatorToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sql: 'SELECT id, company_name FROM customers LIMIT 2',
        dialect: 'postgres',
      }),
    });
    expect(evalRes.status).toBe(200);

    const execRes = await fetch(`${baseUrl}/api/v1/queries/requests`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${operatorToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        target_id: SEED_IDS.TARGET_ACME_PG_PROD,
        sql: 'SELECT id, company_name FROM customers LIMIT 2',
      }),
    });
    expect(execRes.status).toBe(200);

    const metricsRes = await fetch(`${baseUrl}/metrics`);
    expect(metricsRes.status).toBe(200);
    expect(metricsRes.headers.get('content-type')).toContain('text/plain; version=0.0.4');
    const body = await metricsRes.text();

    expect(body).toContain('# TYPE dataguard_http_requests_total counter');
    expect(body).toContain('# TYPE dataguard_http_request_duration_ms histogram');
    expect(body).toContain('dataguard_http_request_duration_ms_bucket{le="+Inf"}');
    expect(body).toContain('dataguard_sql_policy_decisions_total{channel="rest",decision="ALLOW",risk_level="LOW"}');
    expect(body).toContain('dataguard_lease_executions_total{channel="rest",outcome="success",role_used="dg_read"}');
    expect(body).toContain('dataguard_live_agents 1');
    expect(body).toContain('dataguard_process_heap_used_bytes');
    // Must never leak JWTs, emails, or raw SQL
    expect(body).not.toContain('omar@acme.io');
    expect(body).not.toContain('company_name');
    expect(body).not.toContain(operatorToken);
  });

  it('OPS-OBS-02: correlates X-Request-Id and W3C traceparent across HTTP headers, WS execute_lease frame, and audit metadata while sanitizing unsafe headers', async () => {
    const customCorrelationId = 'req-p8-trace-9901';
    const inboundTraceId = '4bf92f3577b34da6a3ce929d0e0e4736';
    const inboundTraceparent = `00-${inboundTraceId}-00f067aa0ba902b7-01`;

    // Verify unsafe CRLF/script X-Request-Id is replaced with a fresh UUID
    const sanitized = sanitizeRequestId('bad\r\nX-Injected: 1');
    expect(sanitized).toMatch(/^[0-9a-f-]{36}$/i);

    // Connect a spy WS agent for Meridian to verify request_id arrives on execute_lease frame
    const meridianSecret = ctx.repository.getSeededAgentCredential(SEED_IDS.AGENT_MERIDIAN_PROD)!;
    const meridianOwnerToken = await mintTokenForMember(
      ctx,
      SEED_IDS.USER_MERIDIAN_OWNER,
      SEED_IDS.ORG_MERIDIAN
    );
    const spyWs = new WebSocket(wsUrl);
    let observedWsRequestId: string | undefined;

    await new Promise<void>((resolve, reject) => {
      spyWs.on('open', () => {
        spyWs.send(
          JSON.stringify({
            type: 'auth',
            agent_id: SEED_IDS.AGENT_MERIDIAN_PROD,
            agent_secret: meridianSecret,
          })
        );
      });
      spyWs.on('message', async (raw) => {
        const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (msg.type === 'authenticated') {
          resolve();
        } else if (msg.type === 'execute_lease' && msg.lease) {
          observedWsRequestId = typeof msg.request_id === 'string' ? msg.request_id : undefined;
          const lease = msg.lease as { payload: { lease_id: string } };
          spyWs.send(
            JSON.stringify({
              type: 'execution_result',
              lease_id: lease.payload.lease_id,
              result: {
                ok: true,
                role_used: 'dg_read',
                columns: ['ok'],
                rows: [{ ok: 1 }],
                row_count: 1,
                rows_affected: 0,
                truncated: false,
                duration_ms: 3,
                execution_mode: 'DEMO_SANDBOX',
              },
            })
          );
        }
      });
      spyWs.on('error', reject);
    });

    try {
      const res = await fetch(`${baseUrl}/api/v1/queries/requests`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${meridianOwnerToken}`,
          'Content-Type': 'application/json',
          'X-Request-Id': customCorrelationId,
          traceparent: inboundTraceparent,
        },
        body: JSON.stringify({
          target_id: SEED_IDS.TARGET_MERIDIAN_PG,
          sql: 'SELECT 1 AS ok',
        }),
      });
      expect(res.status).toBe(200);
      expect(res.headers.get('x-request-id')).toBe(customCorrelationId);
      expect(res.headers.get('traceparent')).toMatch(new RegExp(`^00-${inboundTraceId}-[0-9a-f]{16}-01$`));
      expect(observedWsRequestId).toBe(customCorrelationId);

      // Verify correlation_id persisted in immutable audit metadata
      const auditEvents = await ctx.repository.listAuditEvents(SEED_IDS.ORG_MERIDIAN, { limit: 10 });
      const matchingEvent = auditEvents.find((e) => {
        if (e.event_type !== 'QUERY_EXECUTED') return false;
        const parsedMeta = JSON.parse(e.metadata_json || '{}') as Record<string, unknown>;
        return parsedMeta.correlation_id === customCorrelationId;
      });
      expect(matchingEvent).toBeDefined();
    } finally {
      spyWs.close();
    }
  });

  it('OPS-OBS-03: records bounded telemetry spans with scrubbed attributes and zero credential leakage', () => {
    const telemetry = new DataGuardTelemetry({ maxSpans: 50 });
    const trace = parseOrCreateTraceContext(null);

    for (let i = 0; i < 80; i++) {
      telemetry.recordSpan({
        name: 'test.op',
        traceContext: trace,
        requestId: `req-${i}`,
        startTimeMs: Date.now(),
        durationMs: 2.5,
        attributes: {
          dsn_attempt: 'postgresql://admin:SuperSecret99@db.internal:5432/prod',
          bearer_attempt: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiMSJ9.signature123456',
          idx: i,
        },
      });
    }

    const spans = telemetry.getRecentSpans(100);
    expect(spans).toHaveLength(50);
    const latest = spans[spans.length - 1];
    expect(latest.attributes.dsn_attempt).toBe('[REDACTED_DSN]');
    expect(latest.attributes.bearer_attempt).toBe('Bearer [REDACTED_TOKEN]');
    expect(JSON.stringify(latest)).not.toContain('SuperSecret99');
  });
});
