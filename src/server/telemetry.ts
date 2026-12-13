import crypto from 'node:crypto';
import { safeLog, scrubSensitiveText } from './security.ts';

const SAFE_REQUEST_ID_PATTERN = /^[A-Za-z0-9._-]{4,64}$/;
const W3C_TRACEPARENT_PATTERN = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;

export interface TraceContext {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  traceFlags: string;
  traceparent: string;
}

export interface TelemetrySpan {
  trace_id: string;
  span_id: string;
  parent_span_id?: string;
  request_id?: string;
  name: string;
  start_time_ms: number;
  duration_ms: number;
  status: 'OK' | 'ERROR';
  attributes: Record<string, string | number | boolean>;
}

/**
 * Validates an inbound X-Request-Id header against strict alphanumeric/dot/hyphen rules
 * to prevent log forging or CRLF header injection; generates a CSPRNG UUIDv4 otherwise.
 */
export function sanitizeRequestId(raw: string | undefined | null): string {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (SAFE_REQUEST_ID_PATTERN.test(trimmed)) {
      return trimmed;
    }
  }
  return crypto.randomUUID();
}

/**
 * Parses an inbound W3C `traceparent` header or mints a fresh trace/span pair.
 */
export function parseOrCreateTraceContext(traceparentHeader: string | undefined | null): TraceContext {
  const newSpanId = crypto.randomBytes(8).toString('hex');
  if (typeof traceparentHeader === 'string') {
    const match = traceparentHeader.trim().match(W3C_TRACEPARENT_PATTERN);
    if (match) {
      const traceId = match[2].toLowerCase();
      const parentSpanId = match[3].toLowerCase();
      const traceFlags = match[4].toLowerCase();
      if (!/^0+$/.test(traceId) && !/^0+$/.test(parentSpanId)) {
        return {
          traceId,
          spanId: newSpanId,
          parentSpanId,
          traceFlags,
          traceparent: `00-${traceId}-${newSpanId}-${traceFlags}`,
        };
      }
    }
  }
  const traceId = crypto.randomBytes(16).toString('hex');
  const traceFlags = '01';
  return {
    traceId,
    spanId: newSpanId,
    traceFlags,
    traceparent: `00-${traceId}-${newSpanId}-${traceFlags}`,
  };
}

const KNOWN_STATIC_ROUTES = new Set<string>([
  '/',
  '/health',
  '/metrics',
  '/mcp',
  '/api/v1/auth/dev-personas',
  '/api/v1/auth/dev-session',
  '/api/v1/auth/register',
  '/api/v1/auth/login',
  '/api/v1/auth/logout',
  '/api/v1/auth/me',
  '/api/v1/orgs/current',
  '/api/v1/workspaces',
  '/api/v1/agents',
  '/api/v1/agents/pairing-tokens',
  '/api/v1/agents/pair',
  '/api/v1/targets',
  '/api/v1/policies',
  '/api/v1/queries/evaluate',
  '/api/v1/queries/requests',
  '/api/v1/audit/events',
  '/api/v1/audit/verify',
  '/api/v1/audit/export',
  '/api/v1/posture/findings',
  '/api/v1/ai/explain-query',
  '/api/v1/billing/subscription',
  '/api/v1/billing/checkout',
  '/api/v1/billing/webhooks/stripe',
  '/api/v1/mcp/config',
]);

const KNOWN_DYNAMIC_ROUTE_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /^\/api\/v1\/agents\/[^/]+\/revoke$/, label: '/api/v1/agents/:id/revoke' },
  { pattern: /^\/api\/v1\/policies\/[^/]+$/, label: '/api/v1/policies/:id' },
  { pattern: /^\/api\/v1\/queries\/requests\/[^/]+\/approvals$/, label: '/api/v1/queries/requests/:id/approvals' },
  { pattern: /^\/api\/v1\/queries\/requests\/[^/]+\/execute$/, label: '/api/v1/queries/requests/:id/execute' },
  { pattern: /^\/api\/v1\/approvals\/[^/]+\/decide$/, label: '/api/v1/approvals/:request_id/decide' },
  { pattern: /^\/api\/v1\/approvals\/[^/]+\/revoke$/, label: '/api/v1/approvals/:request_id/revoke' },
  { pattern: /^\/api\/v1\/posture\/targets\/[^/]+$/, label: '/api/v1/posture/targets/:target_id' },
  { pattern: /^\/api\/v1\/posture\/scan\/[^/]+$/, label: '/api/v1/posture/scan/:target_id' },
];

/**
 * Normalizes route paths onto a bounded allowlist of canonical labels so Prometheus
 * metrics stay strictly low-cardinality and never reflect untrusted path input or secrets.
 */
export function normalizeRouteLabel(rawPath: string): string {
  const pathOnly = (rawPath.split('?')[0] || '/').replace(/\/+$/, '') || '/';
  if (KNOWN_STATIC_ROUTES.has(pathOnly)) {
    return pathOnly;
  }
  for (const entry of KNOWN_DYNAMIC_ROUTE_PATTERNS) {
    if (entry.pattern.test(pathOnly)) {
      return entry.label;
    }
  }
  if (pathOnly.startsWith('/assets/')) {
    return '/assets/:asset';
  }
  return '/__unmatched__';
}

function escapePromLabel(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');
}

function formatPromLabels(labels: Record<string, string>): string {
  const keys = Object.keys(labels).sort();
  if (keys.length === 0) return '';
  return `{${keys.map((k) => `${k}="${escapePromLabel(labels[k])}"`).join(',')}}`;
}

function sanitizeSpanAttributes(
  attrs?: Record<string, string | number | boolean | null | undefined>
): Record<string, string | number | boolean> {
  const clean: Record<string, string | number | boolean> = {};
  if (!attrs) return clean;
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (typeof v === 'string') {
      clean[k] = scrubSensitiveText(v).slice(0, 256);
    } else if (typeof v === 'number' && Number.isFinite(v)) {
      clean[k] = v;
    } else if (typeof v === 'boolean') {
      clean[k] = v;
    }
  }
  return clean;
}

const HTTP_DURATION_BUCKETS_MS = [5, 10, 25, 50, 100, 250, 500, 1000, 5000] as const;

interface GaugeProviders {
  getLiveAgentsCount?: () => number;
  getPendingDispatchesCount?: () => number;
  getPendingPostureScansCount?: () => number;
}

/**
 * Zero-dependency Prometheus 0.0.4 metrics registry + bounded OpenTelemetry-compatible
 * span recorder with optional env-driven OTLP JSON export (disabled by default).
 */
export class DataGuardTelemetry {
  private readonly startTimeMs = Date.now();
  private readonly httpRequests = new Map<string, { labels: Record<string, string>; value: number }>();
  private readonly policyDecisions = new Map<string, { labels: Record<string, string>; value: number }>();
  private readonly leaseExecutions = new Map<string, { labels: Record<string, string>; value: number }>();
  private readonly rateLimitDenials = new Map<string, { labels: Record<string, string>; value: number }>();
  private heartbeatTimeoutsTotal = 0;

  private readonly durationBucketCounts = new Array<number>(HTTP_DURATION_BUCKETS_MS.length).fill(0);
  private durationCount = 0;
  private durationSumMs = 0;

  private readonly recentSpans: TelemetrySpan[] = [];
  private readonly maxSpans: number;
  private readonly maxLabelSeries = 500;
  private readonly otlpEndpoint: string | null;
  private gaugeProviders: GaugeProviders = {};

  constructor(options?: { maxSpans?: number; otlpEndpoint?: string }) {
    this.maxSpans = Math.max(50, options?.maxSpans ?? 500);
    const rawEndpoint = (options?.otlpEndpoint ?? process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? '').trim();
    this.otlpEndpoint = this.validateOtlpEndpoint(rawEndpoint);
  }

  private validateOtlpEndpoint(raw: string): string | null {
    if (!raw) return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        safeLog('warn', 'otel_invalid_endpoint_protocol', { protocol: parsed.protocol });
        return null;
      }
      return parsed.toString();
    } catch {
      safeLog('warn', 'otel_invalid_endpoint_url', {});
      return null;
    }
  }

  public bindGaugeProviders(providers: GaugeProviders): void {
    this.gaugeProviders = { ...this.gaugeProviders, ...providers };
  }

  private incrementCounter(
    store: Map<string, { labels: Record<string, string>; value: number }>,
    labels: Record<string, string>
  ): void {
    const key = formatPromLabels(labels);
    const existing = store.get(key);
    if (existing) {
      existing.value += 1;
      return;
    }
    if (store.size >= this.maxLabelSeries) {
      const fallbackLabels = { ...labels, route: '__other__' };
      const fallbackKey = formatPromLabels(fallbackLabels);
      const fb = store.get(fallbackKey);
      if (fb) {
        fb.value += 1;
      } else {
        store.set(fallbackKey, { labels: fallbackLabels, value: 1 });
      }
      return;
    }
    store.set(key, { labels, value: 1 });
  }

  public recordHttpRequest(method: string, routePath: string, statusCode: number, durationMs: number): void {
    const statusClass = `${Math.floor(statusCode / 100)}xx`;
    const route = normalizeRouteLabel(routePath);
    this.incrementCounter(this.httpRequests, {
      method: method.toUpperCase(),
      route,
      status_class: statusClass,
    });

    const safeDuration = Number.isFinite(durationMs) && durationMs >= 0 ? durationMs : 0;
    this.durationCount += 1;
    this.durationSumMs += safeDuration;
    for (let i = 0; i < HTTP_DURATION_BUCKETS_MS.length; i++) {
      if (safeDuration <= HTTP_DURATION_BUCKETS_MS[i]) {
        this.durationBucketCounts[i] += 1;
      }
    }
  }

  public recordPolicyDecision(riskLevel: string, decision: string, channel: string): void {
    this.incrementCounter(this.policyDecisions, {
      risk_level: riskLevel,
      decision,
      channel,
    });
  }

  public recordLeaseExecution(outcome: string, roleUsed: string, channel: string): void {
    this.incrementCounter(this.leaseExecutions, {
      outcome,
      role_used: roleUsed,
      channel,
    });
  }

  public recordRateLimitDenial(endpoint: string): void {
    this.incrementCounter(this.rateLimitDenials, {
      endpoint: normalizeRouteLabel(endpoint),
    });
  }

  public recordHeartbeatTimeout(): void {
    this.heartbeatTimeoutsTotal += 1;
  }

  public recordSpan(params: {
    name: string;
    traceContext?: TraceContext;
    requestId?: string;
    startTimeMs: number;
    durationMs: number;
    status?: 'OK' | 'ERROR';
    attributes?: Record<string, string | number | boolean | null | undefined>;
  }): TelemetrySpan {
    const ctx = params.traceContext ?? parseOrCreateTraceContext(null);
    const span: TelemetrySpan = {
      trace_id: ctx.traceId,
      span_id: ctx.spanId,
      ...(ctx.parentSpanId ? { parent_span_id: ctx.parentSpanId } : {}),
      ...(params.requestId ? { request_id: params.requestId } : {}),
      name: params.name,
      start_time_ms: params.startTimeMs,
      duration_ms: Math.max(0, Math.round(params.durationMs * 100) / 100),
      status: params.status ?? 'OK',
      attributes: sanitizeSpanAttributes(params.attributes),
    };

    if (this.recentSpans.length >= this.maxSpans) {
      this.recentSpans.shift();
    }
    this.recentSpans.push(span);

    if (this.otlpEndpoint) {
      this.exportSpanOtlpBestEffort(span);
    }

    return span;
  }

  private exportSpanOtlpBestEffort(span: TelemetrySpan): void {
    if (!this.otlpEndpoint) return;
    const endpoint = this.otlpEndpoint.endsWith('/v1/traces')
      ? this.otlpEndpoint
      : `${this.otlpEndpoint.replace(/\/+$/, '')}/v1/traces`;

    const payload = {
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'dataguard-control-plane' } },
            ],
          },
          scopeSpans: [
            {
              scope: { name: 'dataguard.telemetry', version: '1.0.0' },
              spans: [
                {
                  traceId: span.trace_id,
                  spanId: span.span_id,
                  parentSpanId: span.parent_span_id ?? '',
                  name: span.name,
                  startTimeUnixNano: String(Math.round(span.start_time_ms * 1_000_000)),
                  endTimeUnixNano: String(Math.round((span.start_time_ms + span.duration_ms) * 1_000_000)),
                  status: { code: span.status === 'OK' ? 1 : 2 },
                  attributes: Object.entries(span.attributes).map(([key, val]) => ({
                    key,
                    value:
                      typeof val === 'number'
                        ? { doubleValue: val }
                        : typeof val === 'boolean'
                          ? { boolValue: val }
                          : { stringValue: val },
                  })),
                },
              ],
            },
          ],
        },
      ],
    };

    // Non-blocking fire-and-forget; never blocks request path or crashes process
    void fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(1500),
    }).catch(() => {
      // Suppress transient OTLP exporter connectivity errors
    });
  }

  public getRecentSpans(limit = 50): TelemetrySpan[] {
    return this.recentSpans.slice(-Math.max(1, limit));
  }

  public renderPrometheusMetrics(): string {
    const lines: string[] = [];

    lines.push('# HELP dataguard_http_requests_total Total HTTP requests handled by the Control Plane.');
    lines.push('# TYPE dataguard_http_requests_total counter');
    for (const entry of this.httpRequests.values()) {
      lines.push(`dataguard_http_requests_total${formatPromLabels(entry.labels)} ${entry.value}`);
    }

    lines.push('# HELP dataguard_http_request_duration_ms HTTP request duration in milliseconds.');
    lines.push('# TYPE dataguard_http_request_duration_ms histogram');
    for (let i = 0; i < HTTP_DURATION_BUCKETS_MS.length; i++) {
      lines.push(
        `dataguard_http_request_duration_ms_bucket{le="${HTTP_DURATION_BUCKETS_MS[i]}"} ${this.durationBucketCounts[i]}`
      );
    }
    lines.push(`dataguard_http_request_duration_ms_bucket{le="+Inf"} ${this.durationCount}`);
    lines.push(`dataguard_http_request_duration_ms_sum ${Math.round(this.durationSumMs * 100) / 100}`);
    lines.push(`dataguard_http_request_duration_ms_count ${this.durationCount}`);

    lines.push('# HELP dataguard_sql_policy_decisions_total Deterministic SQL policy decisions.');
    lines.push('# TYPE dataguard_sql_policy_decisions_total counter');
    for (const entry of this.policyDecisions.values()) {
      lines.push(`dataguard_sql_policy_decisions_total${formatPromLabels(entry.labels)} ${entry.value}`);
    }

    lines.push('# HELP dataguard_lease_executions_total Execution lease dispatch outcomes.');
    lines.push('# TYPE dataguard_lease_executions_total counter');
    for (const entry of this.leaseExecutions.values()) {
      lines.push(`dataguard_lease_executions_total${formatPromLabels(entry.labels)} ${entry.value}`);
    }

    lines.push('# HELP dataguard_rate_limit_denials_total Rate-limit 429 denials by endpoint.');
    lines.push('# TYPE dataguard_rate_limit_denials_total counter');
    for (const entry of this.rateLimitDenials.values()) {
      lines.push(`dataguard_rate_limit_denials_total${formatPromLabels(entry.labels)} ${entry.value}`);
    }

    lines.push('# HELP dataguard_agent_heartbeat_timeouts_total Connected edge agents evicted due to missed heartbeats.');
    lines.push('# TYPE dataguard_agent_heartbeat_timeouts_total counter');
    lines.push(`dataguard_agent_heartbeat_timeouts_total ${this.heartbeatTimeoutsTotal}`);

    const liveAgents = this.gaugeProviders.getLiveAgentsCount?.() ?? 0;
    const pendingDispatches = this.gaugeProviders.getPendingDispatchesCount?.() ?? 0;
    const pendingPostureScans = this.gaugeProviders.getPendingPostureScansCount?.() ?? 0;
    const uptimeSec = Math.max(0, Math.round((Date.now() - this.startTimeMs) / 1000));
    const heapUsedBytes = process.memoryUsage().heapUsed;

    lines.push('# HELP dataguard_live_agents Currently authenticated WebSocket edge agents.');
    lines.push('# TYPE dataguard_live_agents gauge');
    lines.push(`dataguard_live_agents ${liveAgents}`);

    lines.push('# HELP dataguard_pending_lease_dispatches Currently in-flight lease dispatches.');
    lines.push('# TYPE dataguard_pending_lease_dispatches gauge');
    lines.push(`dataguard_pending_lease_dispatches ${pendingDispatches}`);

    lines.push('# HELP dataguard_pending_posture_scans Currently in-flight agent posture scans.');
    lines.push('# TYPE dataguard_pending_posture_scans gauge');
    lines.push(`dataguard_pending_posture_scans ${pendingPostureScans}`);

    lines.push('# HELP dataguard_process_uptime_seconds Control Plane process uptime in seconds.');
    lines.push('# TYPE dataguard_process_uptime_seconds gauge');
    lines.push(`dataguard_process_uptime_seconds ${uptimeSec}`);

    lines.push('# HELP dataguard_process_heap_used_bytes Node.js V8 heap used in bytes.');
    lines.push('# TYPE dataguard_process_heap_used_bytes gauge');
    lines.push(`dataguard_process_heap_used_bytes ${heapUsedBytes}`);

    return `${lines.join('\n')}\n`;
  }
}
