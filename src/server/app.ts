import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import {
  escapeCsvCell,
  isRoleAuthorized,
  safeLog,
  signJwt,
  SlidingWindowRateLimiter,
  validateTargetHostLabel,
  verifyStripeWebhookSignature,
  type RbacAction,
} from './security.ts';
import {
  evaluateSqlDeterministically,
  explainQuerySafely,
} from './sqlPolicyEngine.ts';
import {
  ConflictError,
  DataGuardStore,
  ForbiddenError,
  PLAN_LIMITS,
  SEED_IDS,
  TenantIsolationError,
} from './store.ts';
import {
  createControlPlaneRepository,
  SqliteControlPlaneRepository,
  type ControlPlaneRepository,
  type StorageMode,
} from './db/index.ts';
import {
  AgentGateway,
  CustomerTargetAdapter,
  TenantAdapterRegistry,
} from './agentEngine.ts';
import {
  authenticateBearerSession,
  evaluateSqlForActor,
  executeApprovedLeaseForActor,
  GovernanceServiceError,
  recordSecurityDenial as recordSecurityDenialForRepo,
  submitQueryRequestForActor,
  type ControlPlaneServices,
} from './queryService.ts';
import { createMcpHttpRouter } from '../mcp/server.ts';
import {
  MCP_DEFAULT_MAX_ROWS,
  MCP_HARD_MAX_ROWS,
  MCP_MAX_RESPONSE_BYTES,
  MCP_TOOL_CATALOG,
} from '../mcp/tools.ts';
import type { AuthSession, PlanCode, PolicyRules, RiskLevel } from './types.ts';
import {
  DataGuardTelemetry,
  parseOrCreateTraceContext,
  sanitizeRequestId,
  type TraceContext,
} from './telemetry.ts';

export interface AuthedRequest extends Request {
  session?: AuthSession;
  rawBody?: string;
  requestId?: string;
  traceContext?: TraceContext;
}

export interface DataGuardAppContext {
  app: express.Express;
  repository: ControlPlaneRepository;
  storageMode: StorageMode;
  /**
   * Direct handle to the underlying SQLite sandbox store (only available when storageMode === 'sqlite_sandbox').
   * All Express routes and AgentGateway use the storage-agnostic async `repository`.
   */
  readonly store: DataGuardStore;
  adapter: CustomerTargetAdapter;
  adapterRegistry: TenantAdapterRegistry;
  gateway: AgentGateway;
  evaluateRateLimiter: SlidingWindowRateLimiter;
  telemetry: DataGuardTelemetry;
}

const asyncHandler =
  (fn: (req: AuthedRequest, res: Response, next: NextFunction) => Promise<void>) =>
  (req: AuthedRequest, res: Response, next: NextFunction) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };

export function createDataGuardApp(options?: {
  evaluateRateLimitMax?: number;
  evaluateRateLimitWindowMs?: number;
  authRateLimitMax?: number;
  authRateLimitWindowMs?: number;
  pairRateLimitMax?: number;
  pairRateLimitWindowMs?: number;
  requestRateLimitMax?: number;
  requestRateLimitWindowMs?: number;
  rateLimitMaxKeys?: number;
  heartbeatTimeoutMs?: number;
  heartbeatSweepIntervalMs?: number;
  nodeEnv?: string;
  enableDevPersonas?: boolean;
  stripeWebhookSecret?: string;
  databaseUrl?: string;
  allowSandboxSqlite?: boolean;
  repository?: ControlPlaneRepository;
  telemetry?: DataGuardTelemetry;
}): DataGuardAppContext {
  const app = express();

  // Fail-closed production auth mode (FND-005 / T-0105):
  // Dev personas are disabled by default and NEVER enabled when NODE_ENV === 'production'.
  const nodeEnv = options?.nodeEnv ?? process.env.NODE_ENV ?? 'production';
  const enableDevFlag =
    options?.enableDevPersonas !== undefined
      ? options.enableDevPersonas
      : process.env.ENABLE_DEV_PERSONAS === 'true';
  const devPersonasEnabled = nodeEnv !== 'production' && enableDevFlag;
  const stripeWebhookSecret = options?.stripeWebhookSecret ?? process.env.STRIPE_WEBHOOK_SECRET;

  // Canonical repository resolution (ADR-002 / T-0201):
  // Uses PostgreSQL 16 when DATABASE_URL is configured; fails fast in production without DATABASE_URL
  // unless allowSandboxSqlite / ALLOW_SANDBOX_SQLITE=true is explicitly set.
  const repository =
    options?.repository ??
    createControlPlaneRepository({
      databaseUrl: options?.databaseUrl,
      nodeEnv,
      allowSandboxSqlite: options?.allowSandboxSqlite,
    });
  const storageMode = repository.storageMode;

  const telemetry = options?.telemetry ?? new DataGuardTelemetry();
  const adapterRegistry = new TenantAdapterRegistry();
  const adapter = adapterRegistry.getAdapter(SEED_IDS.ORG_ACME, SEED_IDS.TARGET_ACME_PG_PROD);
  const gateway = new AgentGateway(repository, adapterRegistry, {
    heartbeatTimeoutMs: options?.heartbeatTimeoutMs,
    heartbeatSweepIntervalMs: options?.heartbeatSweepIntervalMs,
    telemetry,
  });

  telemetry.bindGaugeProviders({
    getLiveAgentsCount: () => gateway.getLiveAgentIds().length,
    getPendingDispatchesCount: () => gateway.getPendingCounts().dispatches,
    getPendingPostureScansCount: () => gateway.getPendingCounts().postureScans,
  });

  const maxRateKeys = options?.rateLimitMaxKeys ?? 10_000;
  const evaluateRateLimiter = new SlidingWindowRateLimiter(
    options?.evaluateRateLimitMax ?? 60,
    options?.evaluateRateLimitWindowMs ?? 60_000,
    maxRateKeys
  );
  const loginRateLimiter = new SlidingWindowRateLimiter(
    options?.authRateLimitMax ?? 20,
    options?.authRateLimitWindowMs ?? 60_000,
    maxRateKeys
  );
  const registerRateLimiter = new SlidingWindowRateLimiter(
    options?.authRateLimitMax ?? 20,
    options?.authRateLimitWindowMs ?? 60_000,
    maxRateKeys
  );
  const pairRateLimiter = new SlidingWindowRateLimiter(
    options?.pairRateLimitMax ?? 20,
    options?.pairRateLimitWindowMs ?? 60_000,
    maxRateKeys
  );
  const requestRateLimiter = new SlidingWindowRateLimiter(
    options?.requestRateLimitMax ?? 40,
    options?.requestRateLimitWindowMs ?? 60_000,
    maxRateKeys
  );

  const getClientIpKey = (req: Request): string =>
    req.ip || req.socket.remoteAddress || 'unknown';

  const services: ControlPlaneServices = {
    repository,
    gateway,
    evaluateRateLimiter,
    telemetry,
  };

  app.use(
    express.json({
      limit: '512kb',
      verify: (req, _res, buf) => {
        (req as AuthedRequest).rawBody = buf.toString('utf8');
      },
    })
  );

  // Request correlation (X-Request-Id + W3C traceparent), Prometheus HTTP metrics & span recording (T-0803)
  app.use((req: AuthedRequest, res, next) => {
    const startPerf = performance.now();
    const startWall = Date.now();
    const requestId = sanitizeRequestId(req.header('x-request-id'));
    const traceContext = parseOrCreateTraceContext(req.header('traceparent'));

    req.requestId = requestId;
    req.traceContext = traceContext;
    res.setHeader('X-Request-Id', requestId);
    res.setHeader('traceparent', traceContext.traceparent);

    res.on('finish', () => {
      const durationMs = performance.now() - startPerf;
      const routePath = req.path || req.originalUrl || '/';
      telemetry.recordHttpRequest(req.method, routePath, res.statusCode, durationMs);
      if (routePath !== '/metrics') {
        telemetry.recordSpan({
          name: `http.${req.method.toLowerCase()}`,
          traceContext,
          requestId,
          startTimeMs: startWall,
          durationMs,
          status: res.statusCode >= 500 ? 'ERROR' : 'OK',
          attributes: {
            'http.method': req.method,
            'http.route': routePath,
            'http.status_code': res.statusCode,
          },
        });
      }
    });
    next();
  });

  // Security headers middleware (T-0801 / OPS-BUILD-02)
  // Rejects wildcard CORS, applies strict CSP / Permissions-Policy / X-Content-Type-Options / Referrer-Policy,
  // enforces X-Frame-Options: DENY on API/metrics/health/MCP and all production routes, and HSTS in production/HTTPS.
  app.use((req, res, next) => {
    const isApiOrServiceRoute =
      req.path.startsWith('/api/') ||
      req.path === '/health' ||
      req.path === '/metrics' ||
      req.path === '/mcp' ||
      req.path.startsWith('/mcp/');

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

    if (isApiOrServiceRoute) {
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    } else if (nodeEnv === 'production') {
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
      );
    } else {
      // Development preview CSP keeps iframe preview & Vite SPA scripts functional while preventing object/base injection
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; base-uri 'self'; object-src 'none'"
      );
    }

    const forwardedProto = String(req.headers['x-forwarded-proto'] ?? '').toLowerCase();
    if (nodeEnv === 'production' || req.secure || forwardedProto === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    // Fail-closed cross-origin enforcement on API and MCP routes (never wildcard CORS)
    if (req.path.startsWith('/api/') || req.path === '/mcp' || req.path.startsWith('/mcp/')) {
      res.setHeader('Vary', 'Origin');
      const originHeader = req.header('origin');
      if (originHeader) {
        const allowedOrigins = (process.env.CORS_ALLOWED_ORIGINS ?? '')
          .split(',')
          .map((o) => o.trim())
          .filter(Boolean);
        const hostHeader = String(req.header('x-forwarded-host') || req.header('host') || '')
          .split(',')[0]
          .trim()
          .toLowerCase();
        let originHost = '';
        try {
          originHost = new URL(originHeader).host.toLowerCase();
        } catch {
          originHost = '';
        }
        const isSameOrigin = Boolean(originHost && hostHeader && originHost === hostHeader);
        const isExplicitlyAllowed = allowedOrigins.includes(originHeader);

        if (!isSameOrigin && !isExplicitlyAllowed) {
          res.status(403).json({
            error: 'Cross-origin request rejected by DataGuard origin policy.',
            code: 'CORS_ORIGIN_FORBIDDEN',
          });
          return;
        }
        if (isExplicitlyAllowed) {
          res.setHeader('Access-Control-Allow-Origin', originHeader);
          res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-Request-Id, traceparent');
          res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
        }
        if (req.method === 'OPTIONS') {
          res.status(204).end();
          return;
        }
      }
    }

    next();
  });

  // Auth middleware: extracts verified JWT, checks persistent revocation, and verifies live DB membership/role (T-0701)
  const requireAuth = asyncHandler(async (req: AuthedRequest, res: Response, next: NextFunction) => {
    const auth = await authenticateBearerSession(repository, req.headers.authorization);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, code: auth.code });
      return;
    }
    req.session = auth.session;
    next();
  });

  // Best-effort immutable audit recording for security denials (T-0504, shared with MCP)
  const recordSecurityDenial = (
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
  ): Promise<void> => recordSecurityDenialForRepo(repository, orgId, params);

  const requireRole =
    (action: RbacAction) =>
    asyncHandler(async (req: AuthedRequest, res: Response, next: NextFunction) => {
      if (!req.session) {
        res.status(401).json({ error: 'Authentication required.', code: 'UNAUTHORIZED' });
        return;
      }
      if (!isRoleAuthorized(req.session.role, action)) {
        await recordSecurityDenial(req.session.org_id, {
          actor_id: req.session.user_id,
          actor_email: req.session.email,
          event_type: 'RBAC_DENIED',
          outcome: 'FORBIDDEN',
          metadata: {
            action,
            role: req.session.role,
            method: req.method,
            path: req.path,
          },
        });
        res.status(403).json({
          error: `Role '${req.session.role}' is not authorized for action '${action}'.`,
          code: 'RBAC_FORBIDDEN',
        });
        return;
      }
      next();
    });

  // --- Health & Prometheus Metrics Endpoints (PHASE-000, TEST-001, T-0201, T-0803) ---
  app.get(
    '/health',
    asyncHandler(async (_req, res) => {
      try {
        const ok = await repository.ping();
        res.status(ok ? 200 : 503).json({
          status: ok ? 'ok' : 'degraded',
          service: 'dataguard-control-plane',
          db: ok ? 'connected' : 'error',
          storage: storageMode,
          live_agents: gateway.getLiveAgentIds().length,
          timestamp: new Date().toISOString(),
        });
      } catch {
        res.status(503).json({ status: 'degraded', db: 'unreachable', storage: storageMode });
      }
    })
  );

  app.get('/metrics', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).end(telemetry.renderPrometheusMetrics());
  });

  // --- Auth Endpoints (PHASE-001, fail-closed FND-005 / T-0105) ---
  app.get(
    '/api/v1/auth/dev-personas',
    asyncHandler(async (_req, res) => {
      if (!devPersonasEnabled) {
        res.status(403).json({
          error:
            'Dev persona mode is disabled. Authenticate with /api/v1/auth/login or /api/v1/auth/register.',
          code: 'DEV_MODE_DISABLED',
        });
        return;
      }
      res.json({ personas: await repository.listDevPersonas() });
    })
  );

  app.post(
    '/api/v1/auth/dev-session',
    asyncHandler(async (req, res) => {
      if (!devPersonasEnabled) {
        res.status(403).json({
          error:
            'Dev persona mode is disabled. Authenticate with /api/v1/auth/login or /api/v1/auth/register.',
          code: 'DEV_MODE_DISABLED',
        });
        return;
      }
      const parsed = z
        .object({
          user_id: z.string().uuid(),
          org_id: z.string().uuid(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid user_id or org_id.', code: 'VALIDATION_ERROR' });
        return;
      }
      const member = await repository.getMembershipForUser(parsed.data.user_id, parsed.data.org_id);
      if (!member) {
        res.status(404).json({ error: 'Membership not found.', code: 'NOT_FOUND' });
        return;
      }
      const token = signJwt(member);
      res.json({ token, session: member });
    })
  );

  app.post(
    '/api/v1/auth/register',
    asyncHandler(async (req, res) => {
      const rate = registerRateLimiter.check(`register:${getClientIpKey(req)}`);
      if (!rate.allowed) {
        telemetry.recordRateLimitDenial('/api/v1/auth/register');
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({
          error: 'Too many registration attempts. Please retry later.',
          code: 'RATE_LIMIT_EXCEEDED',
          retry_after_sec: rate.retryAfterSec,
        });
        return;
      }
      const parsed = z
        .object({
          email: z.string().email(),
          full_name: z.string().min(2).max(100),
          password: z.string().min(8).max(128),
          org_name: z.string().min(2).max(100),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: 'Invalid registration details (password min 8 chars).',
          code: 'VALIDATION_ERROR',
        });
        return;
      }
      try {
        const created = await repository.registerUserAndOrg(parsed.data);
        const session = {
          user_id: created.user.id,
          email: created.user.email,
          full_name: created.user.full_name,
          org_id: created.org.id,
          org_name: created.org.name,
          role: created.role,
        };
        const token = signJwt(session);
        res.status(201).json({ token, session, workspace: created.workspace });
      } catch (err) {
        if (err instanceof ConflictError) {
          res.status(409).json({ error: err.message, code: err.code });
          return;
        }
        safeLog('error', 'register_failed', {
          reason: err instanceof Error ? err.message : 'unknown',
        });
        res.status(500).json({ error: 'Registration failed.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  app.post(
    '/api/v1/auth/login',
    asyncHandler(async (req, res) => {
      const parsed = z
        .object({
          email: z.string().email(),
          password: z.string().min(1),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Email and password are required.', code: 'VALIDATION_ERROR' });
        return;
      }
      const emailKey = parsed.data.email.trim().toLowerCase();
      const rate = loginRateLimiter.check(`login:${getClientIpKey(req)}:${emailKey}`);
      if (!rate.allowed) {
        telemetry.recordRateLimitDenial('/api/v1/auth/login');
        const knownUser = await repository.lookupUserByEmailForAudit(emailKey);
        if (knownUser) {
          await recordSecurityDenial(knownUser.org_id, {
            actor_id: knownUser.user_id,
            actor_email: knownUser.email,
            event_type: 'RATE_LIMIT_DENIED',
            outcome: 'RATE_LIMITED',
            metadata: {
              endpoint: '/api/v1/auth/login',
              retry_after_sec: rate.retryAfterSec,
            },
          });
        }
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({
          error: 'Too many login attempts. Please retry later.',
          code: 'RATE_LIMIT_EXCEEDED',
          retry_after_sec: rate.retryAfterSec,
        });
        return;
      }
      const auth = await repository.authenticatePasswordUser(
        parsed.data.email,
        parsed.data.password
      );
      if (!auth) {
        const knownUser = await repository.lookupUserByEmailForAudit(parsed.data.email);
        if (knownUser) {
          await recordSecurityDenial(knownUser.org_id, {
            actor_id: knownUser.user_id,
            actor_email: knownUser.email,
            event_type: 'AUTH_LOGIN_FAILED',
            outcome: 'UNAUTHORIZED',
            metadata: { reason: 'INVALID_CREDENTIALS' },
          });
        } else {
          safeLog('warn', 'auth_login_failed_unknown_email', {
            email_domain: parsed.data.email.split('@')[1] ?? 'unknown',
          });
        }
        res.status(401).json({ error: 'Invalid email or password.', code: 'INVALID_CREDENTIALS' });
        return;
      }
      const token = signJwt(auth);
      res.json({ token, session: auth });
    })
  );

  // Persistent JWT revocation on logout (T-0701)
  app.post(
    '/api/v1/auth/logout',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      if (s.jti) {
        const expiresAt = new Date(s.exp * 1000).toISOString();
        await repository.revokeToken(s.org_id, s.jti, s.user_id, expiresAt);
      }
      await repository.appendAuditEvent(s.org_id, {
        actor_id: s.user_id,
        actor_email: s.email,
        target_id: null,
        target_name: null,
        event_type: 'AUTH_LOGOUT',
        sql_normalized: null,
        risk_level: null,
        outcome: 'REVOKED',
        rows_affected: 0,
        metadata: { jti: s.jti ?? null },
      });
      res.json({ revoked: true, jti: s.jti ?? null });
    })
  );

  app.get(
    '/api/v1/auth/me',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      const [organization, subscription, workspaces, team] = await Promise.all([
        repository.getOrganization(s.org_id),
        repository.getSubscription(s.org_id),
        repository.listWorkspaces(s.org_id),
        repository.listTeamMembers(s.org_id),
      ]);
      res.json({ session: s, organization, subscription, workspaces, team });
    })
  );

  // --- Organizations & Workspaces (PHASE-001) ---
  app.get(
    '/api/v1/orgs/current',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      const [organization, subscription, team] = await Promise.all([
        repository.getOrganization(s.org_id),
        repository.getSubscription(s.org_id),
        repository.listTeamMembers(s.org_id),
      ]);
      res.json({ organization, subscription, team, plan_catalog: PLAN_LIMITS });
    })
  );

  app.get(
    '/api/v1/workspaces',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      res.json({ workspaces: await repository.listWorkspaces(req.session!.org_id) });
    })
  );

  app.post(
    '/api/v1/workspaces',
    requireAuth,
    requireRole('manage_org_and_policies'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          name: z.string().min(2).max(64),
          environment_type: z.enum(['prod', 'staging', 'dev']),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid workspace payload.', code: 'VALIDATION_ERROR' });
        return;
      }
      const ws = await repository.createWorkspace(
        req.session!.org_id,
        parsed.data.name,
        parsed.data.environment_type
      );
      await repository.appendAuditEvent(req.session!.org_id, {
        actor_id: req.session!.user_id,
        actor_email: req.session!.email,
        target_id: null,
        target_name: null,
        event_type: 'WORKSPACE_CREATED',
        sql_normalized: null,
        risk_level: null,
        outcome: 'SUCCESS',
        rows_affected: 0,
        metadata: { workspace_id: ws.id, name: ws.name, env: ws.environment_type },
      });
      res.status(201).json({ workspace: ws });
    })
  );

  // --- Outbound Edge Agents & Pairing Tokens (PHASE-003) ---
  app.get(
    '/api/v1/agents',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const workspaceId =
        typeof req.query.workspace_id === 'string' ? req.query.workspace_id : undefined;
      const liveIds = new Set(gateway.getLiveAgentIds());
      const list = await repository.listAgents(req.session!.org_id, workspaceId);
      const agents = list.map((a) => ({
        ...a,
        ws_connected: liveIds.has(a.id),
      }));
      res.json({ agents });
    })
  );

  app.post(
    '/api/v1/agents/pairing-tokens',
    requireAuth,
    requireRole('manage_agents_and_targets'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          workspace_id: z.string().uuid(),
          agent_name: z.string().min(2).max(64),
          ttl_minutes: z.number().int().min(1).max(60).optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid pairing token parameters.', code: 'VALIDATION_ERROR' });
        return;
      }
      try {
        const issued = await repository.createPairingToken(
          req.session!.org_id,
          parsed.data.workspace_id,
          parsed.data.agent_name,
          req.session!.user_id,
          parsed.data.ttl_minutes ?? 15
        );
        await repository.appendAuditEvent(req.session!.org_id, {
          actor_id: req.session!.user_id,
          actor_email: req.session!.email,
          target_id: null,
          target_name: null,
          event_type: 'AGENT_PAIRING_TOKEN_ISSUED',
          sql_normalized: null,
          risk_level: null,
          outcome: 'SUCCESS',
          rows_affected: 0,
          metadata: { agent_name: issued.agent_name, expires_at: issued.expires_at },
        });
        res.status(201).json({
          ...issued,
          docker_command: `docker run -d --name dataguard-agent -e DG_AGENT_PAIRING_TOKEN="${issued.token}" -e DG_AGENT_CONTROL_PLANE_WS="wss://agent.dataguard.io/v1/ws" -e DG_TARGET_PRIMARY_READ_DSN="\$LOCAL_READ_DSN" ghcr.io/dataguard/agent:1.0.0`,
        });
      } catch (err) {
        if (err instanceof ForbiddenError) {
          res.status(403).json({ error: err.message, code: err.code });
          return;
        }
        res.status(500).json({ error: 'Failed to create pairing token.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // HTTP pairing exchange endpoint (mirrors WSS pair handshake for automated testing & quick pairing)
  app.post(
    '/api/v1/agents/pair',
    asyncHandler(async (req, res) => {
      const rate = pairRateLimiter.check(`pair:${getClientIpKey(req)}`);
      if (!rate.allowed) {
        telemetry.recordRateLimitDenial('/api/v1/agents/pair');
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({
          error: 'Too many agent pairing attempts. Please retry later.',
          code: 'RATE_LIMIT_EXCEEDED',
          retry_after_sec: rate.retryAfterSec,
        });
        return;
      }
      const parsed = z
        .object({
          pairing_token: z.string().min(10),
          version: z.string().max(32).optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'pairing_token is required.', code: 'VALIDATION_ERROR' });
        return;
      }
      const result = await repository.consumePairingTokenAndPairAgent(
        parsed.data.pairing_token,
        parsed.data.version ?? '1.0.0'
      );
      if (!result) {
        res.status(401).json({
          error: 'Pairing token is invalid, expired, or has already been consumed.',
          code: 'PAIRING_TOKEN_INVALID',
        });
        return;
      }
      await repository.appendAuditEvent(result.agent.org_id, {
        actor_id: result.agent.id,
        actor_email: `agent:${result.agent.name}`,
        target_id: null,
        target_name: null,
        event_type: 'AGENT_PAIRED',
        sql_normalized: null,
        risk_level: null,
        outcome: 'SUCCESS',
        rows_affected: 0,
        metadata: {
          agent_id: result.agent.id,
          agent_name: result.agent.name,
          version: result.agent.version,
        },
      });
      res.status(201).json({
        agent: result.agent,
        status: 'HEALTHY',
      });
    })
  );

  // Revoke an edge agent, invalidate its credentials, and terminate active WS session (T-0501)
  app.post(
    '/api/v1/agents/:id/revoke',
    requireAuth,
    requireRole('manage_agents_and_targets'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      const agentId = String(req.params.id);
      try {
        const revokedAgent = await repository.revokeAgent(s.org_id, agentId);
        const wsDisconnected = gateway.disconnectAgent(
          revokedAgent.id,
          4001,
          'Agent revoked by administrator'
        );
        await repository.appendAuditEvent(s.org_id, {
          actor_id: s.user_id,
          actor_email: s.email,
          target_id: null,
          target_name: null,
          event_type: 'AGENT_REVOKED',
          sql_normalized: null,
          risk_level: 'HIGH',
          outcome: 'REVOKED',
          rows_affected: 0,
          metadata: {
            agent_id: revokedAgent.id,
            agent_name: revokedAgent.name,
            ws_disconnected: wsDisconnected,
          },
        });
        res.json({
          agent: { ...revokedAgent, ws_connected: false },
          ws_disconnected: wsDisconnected,
        });
      } catch (err) {
        if (err instanceof ForbiddenError && err.code === 'AGENT_NOT_FOUND') {
          res.status(404).json({ error: err.message, code: 'NOT_FOUND' });
          return;
        }
        if (err instanceof ForbiddenError) {
          res.status(403).json({ error: err.message, code: err.code });
          return;
        }
        res.status(500).json({ error: 'Failed to revoke edge agent.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // --- Database Targets (PHASE-002, SEC-011 SSRF Prevention) ---
  app.get(
    '/api/v1/targets',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const workspaceId =
        typeof req.query.workspace_id === 'string' ? req.query.workspace_id : undefined;
      res.json({ targets: await repository.listTargets(req.session!.org_id, workspaceId) });
    })
  );

  app.post(
    '/api/v1/targets',
    requireAuth,
    requireRole('manage_agents_and_targets'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          workspace_id: z.string().uuid(),
          agent_id: z.string().uuid(),
          name: z.string().min(2).max(64),
          engine: z.enum(['postgres', 'mysql', 'mssql', 'mongodb', 'redis']),
          host_label: z.string().min(2).max(128),
          read_role_ref: z.string().min(2).max(128),
          write_role_ref: z.string().min(2).max(128),
          tls_mode: z.enum(['verify-full', 'verify-ca', 'require', 'disable']),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid target definition.', code: 'VALIDATION_ERROR' });
        return;
      }

      // SEC-011 & SEC-004: Reject metadata/private IPs & raw DSNs; control plane never dials targets directly
      const hostCheck = validateTargetHostLabel(parsed.data.host_label);
      if (!hostCheck.ok) {
        res.status(400).json({ error: hostCheck.reason, code: 'SSRF_OR_CREDENTIAL_BLOCKED' });
        return;
      }

      try {
        const target = await repository.createTarget(req.session!.org_id, parsed.data);
        const postureReport = await gateway.dispatchPostureScan(target);
        await repository.upsertPostureFindings(
          req.session!.org_id,
          target.id,
          postureReport.findings
        );

        await repository.appendAuditEvent(req.session!.org_id, {
          actor_id: req.session!.user_id,
          actor_email: req.session!.email,
          target_id: target.id,
          target_name: target.name,
          event_type: 'TARGET_REGISTERED',
          sql_normalized: null,
          risk_level: null,
          outcome: 'SUCCESS',
          rows_affected: 0,
          metadata: {
            engine: target.engine,
            tls_mode: target.tls_mode,
            host_label: target.host_label,
            initial_posture_scan_mode: postureReport.scan_mode,
          },
        });
        res.status(201).json({ target, scan_mode: postureReport.scan_mode });
      } catch (err) {
        if (err instanceof ForbiddenError) {
          res.status(403).json({ error: err.message, code: err.code });
          return;
        }
        res.status(500).json({ error: 'Failed to create target.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // --- Policies (PHASE-005) ---
  app.get(
    '/api/v1/policies',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const workspaceId =
        typeof req.query.workspace_id === 'string' ? req.query.workspace_id : undefined;
      res.json({ policies: await repository.listPolicies(req.session!.org_id, workspaceId) });
    })
  );

  app.put(
    '/api/v1/policies/:id',
    requireAuth,
    requireRole('manage_org_and_policies'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          allow_read: z.boolean(),
          require_approval_bounded_write: z.boolean(),
          require_approval_ddl_privilege: z.boolean(),
          block_destructive: z.boolean(),
          allow_destructive_two_person_override: z.boolean(),
          max_rows: z.number().int().min(10).max(5000),
          statement_timeout_ms: z.number().int().min(500).max(60000),
          lock_timeout_ms: z.number().int().min(200).max(30000),
          lease_ttl_minutes: z.number().int().min(5).max(60),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid policy rules.', code: 'VALIDATION_ERROR' });
        return;
      }
      const updated = await repository.updatePolicyRules(
        req.session!.org_id,
        String(req.params.id),
        parsed.data as PolicyRules
      );
      if (!updated) {
        res.status(404).json({ error: 'Policy not found.', code: 'NOT_FOUND' });
        return;
      }
      await repository.appendAuditEvent(req.session!.org_id, {
        actor_id: req.session!.user_id,
        actor_email: req.session!.email,
        target_id: null,
        target_name: null,
        event_type: 'POLICY_UPDATED',
        sql_normalized: null,
        risk_level: null,
        outcome: 'SUCCESS',
        rows_affected: 0,
        metadata: { policy_id: updated.id, name: updated.name },
      });
      res.json({ policy: updated });
    })
  );

  // --- Deterministic SQL Risk Evaluation (PHASE-005, SEC-003, SEC-012 Rate Limit, shared with MCP) ---
  app.post(
    '/api/v1/queries/evaluate',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          sql: z.string().max(25_000),
          dialect: z.enum(['postgres', 'mysql']).optional(),
          workspace_id: z.string().uuid().optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid evaluate payload.', code: 'VALIDATION_ERROR' });
        return;
      }

      try {
        const result = await evaluateSqlForActor(services, req.session!, {
          sql: parsed.data.sql,
          dialect: parsed.data.dialect,
          workspace_id: parsed.data.workspace_id,
          channel: 'rest',
          request_id: req.requestId,
          trace_context: req.traceContext,
        });
        res.json({ evaluation: result.evaluation });
      } catch (err) {
        if (err instanceof GovernanceServiceError) {
          if (err.status === 429 && typeof err.details?.retry_after_sec === 'number') {
            res.setHeader('Retry-After', String(err.details.retry_after_sec));
          }
          res.status(err.status).json({
            error: err.message,
            code: err.code,
            ...(err.details ?? {}),
          });
          return;
        }
        res.status(500).json({ error: 'SQL evaluation failed.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // --- Query Requests & Controlled Execution (PHASE-006) ---
  app.get(
    '/api/v1/queries/requests',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const statusFilter = typeof req.query.status === 'string' ? req.query.status : undefined;
      res.json({
        requests: await repository.listQueryRequests(req.session!.org_id, statusFilter),
      });
    })
  );

  app.get(
    '/api/v1/queries/requests/:id/approvals',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      res.json({
        approvals: await repository.listApprovalsForRequest(
          req.session!.org_id,
          String(req.params.id)
        ),
      });
    })
  );

  app.post(
    '/api/v1/queries/requests',
    requireAuth,
    requireRole('submit_query'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      const rate = requestRateLimiter.check(`requests:${s.org_id}:${s.user_id}`);
      if (!rate.allowed) {
        telemetry.recordRateLimitDenial('/api/v1/queries/requests');
        await recordSecurityDenial(s.org_id, {
          actor_id: s.user_id,
          actor_email: s.email,
          event_type: 'RATE_LIMIT_DENIED',
          outcome: 'RATE_LIMITED',
          metadata: {
            endpoint: '/api/v1/queries/requests',
            retry_after_sec: rate.retryAfterSec,
            ...(req.requestId ? { correlation_id: req.requestId } : {}),
          },
        });
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({
          error: 'Query submission rate limit exceeded. Please retry later.',
          code: 'RATE_LIMIT_EXCEEDED',
          retry_after_sec: rate.retryAfterSec,
        });
        return;
      }
      const parsed = z
        .object({
          target_id: z.string().uuid(),
          sql: z.string().min(1).max(25_000),
          justification: z.string().max(1000).optional(),
          ticket_ref: z.string().max(64).optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid query request payload.', code: 'VALIDATION_ERROR' });
        return;
      }

      try {
        const result = await submitQueryRequestForActor(services, req.session!, {
          target_id: parsed.data.target_id,
          sql: parsed.data.sql,
          justification: parsed.data.justification,
          ticket_ref: parsed.data.ticket_ref,
          channel: 'rest',
          request_id: req.requestId,
          trace_context: req.traceContext,
        });

        if (result.httpStatus === 403) {
          res.status(403).json({
            error: result.message ?? 'Query blocked by deterministic SQL policy engine.',
            code: 'POLICY_BLOCKED',
            evaluation: result.evaluation,
            request: result.request,
          });
          return;
        }
        if (result.httpStatus === 200) {
          res.status(200).json({
            evaluation: result.evaluation,
            request: result.request,
            execution: result.execution,
          });
          return;
        }
        res.status(202).json({
          evaluation: result.evaluation,
          request: result.request,
          message: result.message ?? 'Query queued for human-in-the-loop approval.',
        });
      } catch (err) {
        if (err instanceof GovernanceServiceError) {
          res.status(err.status).json({
            error: err.message,
            code: err.code,
            ...(err.details ?? {}),
          });
          return;
        }
        res.status(500).json({ error: 'Failed to submit query request.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // --- Human-in-the-Loop Approvals (PHASE-006, SEC-005) ---
  app.post(
    '/api/v1/approvals/:request_id/decide',
    requireAuth,
    requireRole('approve_query'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          decision: z.enum(['approved', 'rejected']),
          comment: z.string().max(500).optional(),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid approval decision.', code: 'VALIDATION_ERROR' });
        return;
      }

      const s = req.session!;
      try {
        const result = await repository.decideQueryRequest(
          s.org_id,
          String(req.params.request_id),
          s.user_id,
          parsed.data.decision,
          parsed.data.comment ?? ''
        );
        await repository.appendAuditEvent(s.org_id, {
          actor_id: s.user_id,
          actor_email: s.email,
          target_id: result.request.target_id,
          target_name: result.request.target_name ?? null,
          event_type: parsed.data.decision === 'approved' ? 'QUERY_APPROVED' : 'QUERY_REJECTED',
          sql_normalized: result.request.sql_normalized,
          risk_level: result.request.risk_level,
          outcome: parsed.data.decision.toUpperCase(),
          rows_affected: 0,
          metadata: {
            request_id: result.request.id,
            lease_issued: Boolean(result.lease),
            lease_id: result.lease?.payload.lease_id ?? null,
          },
        });
        res.json({
          request: result.request,
          approval: result.approval,
          lease_id: result.lease?.payload.lease_id ?? null,
          lease_expires_at: result.lease?.payload.expires_at ?? null,
        });
      } catch (err) {
        if (err instanceof ForbiddenError) {
          if (err.code === 'SELF_APPROVAL_FORBIDDEN') {
            await recordSecurityDenial(s.org_id, {
              actor_id: s.user_id,
              actor_email: s.email,
              event_type: 'SOD_VIOLATION_BLOCKED',
              risk_level: 'HIGH',
              outcome: 'FORBIDDEN',
              metadata: {
                request_id: String(req.params.request_id),
                decision: parsed.data.decision,
              },
            });
          }
          res.status(403).json({ error: err.message, code: err.code });
          return;
        }
        if (err instanceof ConflictError) {
          res.status(409).json({ error: err.message, code: err.code });
          return;
        }
        if (err instanceof Error && err.message.includes('SELF_APPROVAL_FORBIDDEN')) {
          await recordSecurityDenial(s.org_id, {
            actor_id: s.user_id,
            actor_email: s.email,
            event_type: 'SOD_VIOLATION_BLOCKED',
            risk_level: 'HIGH',
            outcome: 'FORBIDDEN',
            metadata: {
              request_id: String(req.params.request_id),
              decision: parsed.data.decision,
              enforced_by: 'db_trigger',
            },
          });
          res.status(403).json({
            error: 'Separation of duties violation enforced by database trigger.',
            code: 'SELF_APPROVAL_FORBIDDEN',
          });
          return;
        }
        res.status(500).json({ error: 'Failed to process decision.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // Revoke a pending or approved query request and invalidate any unconsumed execution lease (T-0501)
  app.post(
    '/api/v1/approvals/:request_id/revoke',
    requireAuth,
    requireRole('approve_query'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          reason: z.string().max(500).optional(),
        })
        .safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid revocation payload.', code: 'VALIDATION_ERROR' });
        return;
      }

      const s = req.session!;
      const reason = parsed.data.reason?.trim() || 'Revoked prior to execution';
      try {
        const result = await repository.revokeQueryRequest(
          s.org_id,
          String(req.params.request_id),
          s.user_id,
          reason
        );
        await repository.appendAuditEvent(s.org_id, {
          actor_id: s.user_id,
          actor_email: s.email,
          target_id: result.request.target_id,
          target_name: result.request.target_name ?? null,
          event_type: 'APPROVAL_REVOKED',
          sql_normalized: result.request.sql_normalized,
          risk_level: result.request.risk_level,
          outcome: 'REVOKED',
          rows_affected: 0,
          metadata: {
            request_id: result.request.id,
            lease_id: result.request.lease_id ?? null,
            lease_revoked: result.lease_revoked,
            reason,
          },
        });
        res.json({
          request: result.request,
          lease_revoked: result.lease_revoked,
        });
      } catch (err) {
        if (err instanceof ForbiddenError && err.code === 'REQUEST_NOT_FOUND') {
          res.status(404).json({ error: err.message, code: 'NOT_FOUND' });
          return;
        }
        if (err instanceof ForbiddenError) {
          res.status(403).json({ error: err.message, code: err.code });
          return;
        }
        if (err instanceof ConflictError) {
          res.status(409).json({ error: err.message, code: err.code });
          return;
        }
        res.status(500).json({ error: 'Failed to revoke approval.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // Execute an approved query request via single-use signed lease (SEC-006, TEST-013, TEST-015, T-0502, shared with MCP)
  app.post(
    '/api/v1/queries/requests/:id/execute',
    requireAuth,
    requireRole('submit_query'),
    asyncHandler(async (req: AuthedRequest, res) => {
      try {
        const result = await executeApprovedLeaseForActor(services, req.session!, {
          request_id: String(req.params.id),
          channel: 'rest',
          correlation_id: req.requestId,
          trace_context: req.traceContext,
        });
        res.json({ request: result.request, execution: result.execution });
      } catch (err) {
        if (err instanceof GovernanceServiceError) {
          res.status(err.status).json({
            error: err.message,
            code: err.code,
            ...(err.details ?? {}),
          });
          return;
        }
        res.status(500).json({ error: 'Execution failed.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // --- Immutable Hash-Chained Audit Ledger (PHASE-004, REQ-007, SEC-007) ---
  app.get(
    '/api/v1/audit/events',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      const eventType = typeof req.query.event_type === 'string' ? req.query.event_type : undefined;
      const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 100;
      const actorIdOnly = isRoleAuthorized(s.role, 'view_all_audit') ? undefined : s.user_id;

      res.json({
        scope: actorIdOnly ? 'own_events_only' : 'organization_wide',
        events: await repository.listAuditEvents(s.org_id, { actorIdOnly, eventType, limit }),
      });
    })
  );

  app.get(
    '/api/v1/audit/verify',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const result = await repository.verifyAuditChain(req.session!.org_id);
      res.json(result);
    })
  );

  app.post(
    '/api/v1/audit/export',
    requireAuth,
    requireRole('export_audit'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          format: z.enum(['json', 'csv']).default('json'),
        })
        .safeParse(req.body ?? {});
      const format = parsed.success ? parsed.data.format : 'json';
      const events = await repository.listAuditEvents(req.session!.org_id, { limit: 500 });

      if (format === 'csv') {
        const headers = [
          'seq_num',
          'created_at',
          'actor_email',
          'event_type',
          'target_name',
          'risk_level',
          'outcome',
          'rows_affected',
          'sql_normalized',
          'prev_hash',
          'event_hash',
        ];
        const lines = [
          headers.join(','),
          ...events.map((e) =>
            [
              e.seq_num,
              e.created_at,
              e.actor_email,
              e.event_type,
              e.target_name ?? '',
              e.risk_level ?? '',
              e.outcome,
              e.rows_affected,
              e.sql_normalized ?? '',
              e.prev_hash,
              e.event_hash,
            ]
              .map(escapeCsvCell)
              .join(',')
          ),
        ];
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.send(lines.join('\n'));
        return;
      }

      res.json({
        exported_at: new Date().toISOString(),
        org_id: req.session!.org_id,
        chain_verification: await repository.verifyAuditChain(req.session!.org_id),
        events,
      });
    })
  );

  // --- Security Posture Scanner (PHASE-007, REQ-011) ---
  app.get(
    '/api/v1/posture/findings',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const targetId = typeof req.query.target_id === 'string' ? req.query.target_id : undefined;
      res.json({ findings: await repository.listPostureFindings(req.session!.org_id, targetId) });
    })
  );

  app.get(
    '/api/v1/posture/targets/:target_id',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const target = await repository.getTarget(req.session!.org_id, String(req.params.target_id));
      if (!target) {
        res.status(404).json({ error: 'Target not found.', code: 'NOT_FOUND' });
        return;
      }
      res.json({
        target,
        findings: await repository.listPostureFindings(req.session!.org_id, target.id),
      });
    })
  );

  app.post(
    '/api/v1/posture/scan/:target_id',
    requireAuth,
    requireRole('run_posture_scan'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      const target = await repository.getTarget(s.org_id, String(req.params.target_id));
      if (!target) {
        res.status(404).json({ error: 'Target not found.', code: 'NOT_FOUND' });
        return;
      }
      const report = await gateway.dispatchPostureScan(target, 8_000, req.requestId);
      const saved = await repository.upsertPostureFindings(s.org_id, target.id, report.findings);
      await repository.appendAuditEvent(s.org_id, {
        actor_id: s.user_id,
        actor_email: s.email,
        target_id: target.id,
        target_name: target.name,
        event_type: 'POSTURE_SCAN_COMPLETED',
        sql_normalized: null,
        risk_level: null,
        outcome: `FINDINGS_${saved.filter((f) => f.status === 'OPEN').length}_OPEN`,
        rows_affected: saved.length,
        metadata: { engine: target.engine, scan_mode: report.scan_mode },
      });
      res.json({
        target,
        scan_mode: report.scan_mode,
        scan_note: report.note,
        findings: saved,
      });
    })
  );

  // --- Phase 08: Read-Only AI Query Explainer (REQ-012, SEC-013, TEST-024) ---
  app.post('/api/v1/ai/explain-query', requireAuth, (req: AuthedRequest, res) => {
    const parsed = z
      .object({
        sql: z.string().min(1).max(25_000),
        metadata_context: z.string().max(2000).optional(),
        dialect: z.enum(['postgres', 'mysql']).optional(),
      })
      .safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid explain request.', code: 'VALIDATION_ERROR' });
      return;
    }
    const explanation = explainQuerySafely(
      parsed.data.sql,
      parsed.data.metadata_context,
      parsed.data.dialect ?? 'postgres'
    );
    res.json({ explanation });
  });

  // --- Phase 10: Billing, Subscriptions & Idempotent Stripe Webhooks (REQ-010, TEST-022) ---
  app.get(
    '/api/v1/billing/subscription',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      const [subscription, targets, team] = await Promise.all([
        repository.getSubscription(s.org_id),
        repository.listTargets(s.org_id),
        repository.listTeamMembers(s.org_id),
      ]);
      res.json({
        subscription,
        usage: {
          connections_used: targets.length,
          users_used: team.length,
        },
        plans: PLAN_LIMITS,
      });
    })
  );

  app.post(
    '/api/v1/billing/checkout',
    requireAuth,
    requireRole('manage_billing'),
    asyncHandler(async (req: AuthedRequest, res) => {
      const parsed = z
        .object({
          plan_code: z.enum(['free', 'starter', 'business', 'enterprise']),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid plan_code.', code: 'VALIDATION_ERROR' });
        return;
      }

      const s = req.session!;
      const eventId = `evt_sandbox_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      const processed = await repository.processStripeWebhookIdempotently({
        stripe_event_id: eventId,
        org_id: s.org_id,
        event_type: 'checkout.session.completed',
        plan_code: parsed.data.plan_code as PlanCode,
        stripe_subscription_id: `sub_sandbox_${parsed.data.plan_code}`,
        status: 'active',
      });

      await repository.appendAuditEvent(s.org_id, {
        actor_id: s.user_id,
        actor_email: s.email,
        target_id: null,
        target_name: null,
        event_type: 'SUBSCRIPTION_UPDATED',
        sql_normalized: null,
        risk_level: null,
        outcome: `PLAN_${parsed.data.plan_code.toUpperCase()}`,
        rows_affected: 0,
        metadata: { stripe_event_id: eventId, mode: 'sandbox' },
      });

      res.json({
        mode: 'sandbox_adapter',
        stripe_event_id: eventId,
        subscription: processed.subscription,
      });
    })
  );

  app.post(
    '/api/v1/billing/webhooks/stripe',
    asyncHandler(async (req: AuthedRequest, res) => {
      // Raw-body Stripe-Signature HMAC-SHA256 verification (FND-003 / T-0106)
      const sigHeader = req.header('stripe-signature');
      const sigCheck = verifyStripeWebhookSignature(req.rawBody, sigHeader, stripeWebhookSecret);
      if (!sigCheck.ok) {
        safeLog('warn', 'stripe_webhook_signature_rejected', {
          code: sigCheck.code,
          reason: sigCheck.reason,
        });
        const candidateOrgId =
          typeof req.body?.data?.org_id === 'string' ? req.body.data.org_id : null;
        if (candidateOrgId) {
          const existingOrg = await repository.getOrganization(candidateOrgId);
          if (existingOrg) {
            await recordSecurityDenial(existingOrg.id, {
              actor_id: '00000000-0000-0000-0000-000000000000',
              actor_email: 'webhook:stripe',
              event_type: 'WEBHOOK_SIGNATURE_REJECTED',
              risk_level: 'HIGH',
              outcome: sigCheck.code ?? 'INVALID_STRIPE_SIGNATURE',
              metadata: { reason: sigCheck.reason ?? 'Invalid signature' },
            });
          }
        }
        const statusCode = sigCheck.code === 'WEBHOOK_SECRET_NOT_CONFIGURED' ? 503 : 401;
        res.status(statusCode).json({
          error: sigCheck.reason ?? 'Invalid Stripe webhook signature.',
          code: sigCheck.code ?? 'INVALID_STRIPE_SIGNATURE',
        });
        return;
      }

      const parsed = z
        .object({
          id: z.string().min(4),
          type: z.string().min(3),
          data: z.object({
            org_id: z.string().uuid(),
            plan_code: z.enum(['free', 'starter', 'business', 'enterprise']),
            stripe_subscription_id: z.string().optional(),
            status: z.enum(['active', 'trialing', 'past_due', 'canceled']).optional(),
          }),
        })
        .safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid Stripe webhook payload.', code: 'VALIDATION_ERROR' });
        return;
      }

      try {
        const result = await repository.processStripeWebhookIdempotently({
          stripe_event_id: parsed.data.id,
          org_id: parsed.data.data.org_id,
          event_type: parsed.data.type,
          plan_code: parsed.data.data.plan_code,
          stripe_subscription_id: parsed.data.data.stripe_subscription_id,
          status: parsed.data.data.status,
        });
        res
          .status(200)
          .json({ received: true, duplicate: result.duplicate, subscription: result.subscription });
      } catch (err) {
        if (err instanceof TenantIsolationError) {
          res.status(400).json({ error: err.message, code: err.code });
          return;
        }
        res.status(500).json({ error: 'Webhook processing failed.', code: 'INTERNAL_ERROR' });
      }
    })
  );

  // --- Governed Model Context Protocol (MCP) Server (Phase 6 / ADR-005 / T-0601, T-0602) ---
  app.use('/mcp', createMcpHttpRouter(services));

  app.get(
    '/api/v1/mcp/config',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const s = req.session!;
      res.json({
        server_name: 'dataguard-mcp',
        server_version: '1.0.0',
        org_id: s.org_id,
        org_name: s.org_name,
        actor_role: s.role,
        transports: {
          streamable_http: {
            endpoint_path: '/mcp',
            auth_header: 'Authorization: Bearer <DATAGUARD_MCP_TOKEN>',
            mode: 'stateless_per_request',
          },
          stdio: {
            command: 'npm run mcp:stdio',
            env_var: 'DATAGUARD_MCP_TOKEN',
          },
        },
        guardrails: {
          default_max_rows: MCP_DEFAULT_MAX_ROWS,
          hard_max_rows: MCP_HARD_MAX_ROWS,
          max_response_bytes: MCP_MAX_RESPONSE_BYTES,
          untrusted_data_envelope: true,
          secret_scrubbing: true,
          audit_channel: 'mcp',
        },
        tools: MCP_TOOL_CATALOG,
      });
    })
  );

  // Centralized error safety net (never leak stack traces or internal DB details)
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const httpErr = err as { status?: number; statusCode?: number; type?: string; message?: string };
    if (httpErr?.type === 'entity.too.large' || httpErr?.status === 413 || httpErr?.statusCode === 413) {
      if (!res.headersSent) {
        res.status(413).json({
          error: 'Request JSON payload exceeds the 512 KB maximum size limit.',
          code: 'PAYLOAD_TOO_LARGE',
        });
      }
      return;
    }
    if (
      err instanceof SyntaxError &&
      (httpErr?.type === 'entity.parse.failed' || httpErr?.status === 400 || httpErr?.statusCode === 400)
    ) {
      if (!res.headersSent) {
        res.status(400).json({
          error: 'Malformed JSON request body.',
          code: 'INVALID_JSON',
        });
      }
      return;
    }
    safeLog('error', 'unhandled_api_error', {
      error: err instanceof Error ? err.message : String(err),
    });
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error.', code: 'INTERNAL_ERROR' });
    }
  });

  const ctx: DataGuardAppContext = {
    app,
    repository,
    storageMode,
    get store(): DataGuardStore {
      if (repository instanceof SqliteControlPlaneRepository) {
        return repository.sqliteStore;
      }
      throw new Error(
        'Direct SQLite store handle is unavailable when storageMode === "postgres". Use ctx.repository.'
      );
    },
    adapter,
    adapterRegistry,
    gateway,
    evaluateRateLimiter,
    telemetry,
  };

  return ctx;
}
