import { scrubSensitiveText } from '../server/security.ts';

export type AgentTargetEngine = 'postgres' | 'mysql';

export interface TargetDsnConfig {
  alias: string;
  engine: AgentTargetEngine;
  readDsn?: string;
  writeDsn?: string;
}

export interface AgentConfig {
  controlPlaneWsUrl: string;
  nodeEnv: string;
  allowInsecureWsLocal: boolean;
  agentId?: string;
  orgId?: string;
  agentSecret?: string;
  pairingToken?: string;
  leaseSigningSecret: string;
  version: string;
  heartbeatIntervalMs: number;
  reconnectBaseMs: number;
  reconnectMaxMs: number;
  defaultLockTimeoutMs: number;
  targets: Map<string, TargetDsnConfig>;
  secretValues: string[];
}

export interface WsUrlValidationResult {
  ok: boolean;
  url?: URL;
  reason?: string;
}

/**
 * Normalizes a target ID or logical target name to an env-var-safe uppercase alias.
 * Example: "prod-core" -> "PROD_CORE", "tgt_acme_prod_pg" -> "TGT_ACME_PROD_PG"
 */
export function normalizeTargetAlias(nameOrId: string): string {
  return nameOrId
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

/**
 * Validates Control Plane WebSocket URL and enforces wss:// in production (FND-015 / AGENT-TRANS-01).
 */
export function validateControlPlaneWsUrl(
  wsUrl: string,
  nodeEnv = process.env.NODE_ENV ?? 'development',
  allowInsecureWsLocal = process.env.ALLOW_INSECURE_WS_LOCAL === 'true'
): WsUrlValidationResult {
  const trimmed = wsUrl.trim();
  if (!trimmed) {
    return { ok: false, reason: 'DG_AGENT_CONTROL_PLANE_WS is required.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'DG_AGENT_CONTROL_PLANE_WS is not a valid URL.' };
  }

  if (parsed.protocol !== 'wss:' && parsed.protocol !== 'ws:') {
    return {
      ok: false,
      reason: `Unsupported WebSocket scheme "${parsed.protocol}". Only wss:// (or ws:// in local dev) is allowed.`,
    };
  }

  const isProd = nodeEnv.toLowerCase() === 'production';
  if (isProd && parsed.protocol !== 'wss:' && !allowInsecureWsLocal) {
    return {
      ok: false,
      reason:
        'Plaintext ws:// transport is prohibited in production (NODE_ENV=production). Configure wss:// or explicitly set ALLOW_INSECURE_WS_LOCAL=true for local containerized testing.',
    };
  }

  return { ok: true, url: parsed };
}

function inferEngineFromDsn(dsn: string | undefined, explicitEngine?: string): AgentTargetEngine {
  const normalizedExplicit = explicitEngine?.trim().toLowerCase();
  if (normalizedExplicit === 'postgres' || normalizedExplicit === 'postgresql') return 'postgres';
  if (normalizedExplicit === 'mysql' || normalizedExplicit === 'mariadb') return 'mysql';
  if (dsn && /^mysql2?:\/\//i.test(dsn.trim())) return 'mysql';
  return 'postgres';
}

function parsePositiveInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

/**
 * Scrubs both standard secret patterns and exact configured runtime secret/DSN values.
 */
export function scrubAgentSecrets(text: string, extraSecrets: readonly string[] = []): string {
  let scrubbed = scrubSensitiveText(text);
  for (const secret of extraSecrets) {
    if (!secret || secret.length < 4) continue;
    if (scrubbed.includes(secret)) {
      scrubbed = scrubbed.split(secret).join('[REDACTED_SECRET]');
    }
    // Also scrub URL-decoded credentials or password fragments from DSNs
    try {
      if (/^[a-z0-9+.-]+:\/\//i.test(secret)) {
        const parsed = new URL(secret);
        if (parsed.password && parsed.password.length >= 4) {
          scrubbed = scrubbed.split(parsed.password).join('[REDACTED]');
          const decoded = decodeURIComponent(parsed.password);
          if (decoded && decoded !== parsed.password && decoded.length >= 4) {
            scrubbed = scrubbed.split(decoded).join('[REDACTED]');
          }
        }
      }
    } catch {
      // Ignore non-URL secret strings
    }
  }
  return scrubbed;
}

/**
 * Loads standalone dataguard-agent configuration strictly from local process environment.
 * Target database DSNs are NEVER transmitted to the Control Plane (SEC-004).
 */
export function loadAgentConfig(env: NodeJS.ProcessEnv = process.env): AgentConfig {
  const nodeEnv = env.NODE_ENV ?? 'development';
  const allowInsecureWsLocal = env.ALLOW_INSECURE_WS_LOCAL === 'true';
  const rawWsUrl = env.DG_AGENT_CONTROL_PLANE_WS ?? 'ws://127.0.0.1:3000/api/v1/agent/ws';

  const wsCheck = validateControlPlaneWsUrl(rawWsUrl, nodeEnv, allowInsecureWsLocal);
  if (!wsCheck.ok) {
    throw new Error(wsCheck.reason ?? 'Invalid DG_AGENT_CONTROL_PLANE_WS');
  }

  const agentId = env.DG_AGENT_ID?.trim() || undefined;
  const orgId = env.DG_AGENT_ORG_ID?.trim() || undefined;
  const agentSecret = env.DG_AGENT_SECRET?.trim() || undefined;
  const pairingToken = env.DG_AGENT_PAIRING_TOKEN?.trim() || undefined;

  if (!pairingToken && !(agentId && agentSecret)) {
    throw new Error(
      'Agent authentication credentials missing: provide either DG_AGENT_PAIRING_TOKEN or both DG_AGENT_ID and DG_AGENT_SECRET.'
    );
  }

  const leaseSigningSecret = (env.DG_LEASE_SIGNING_SECRET ?? env.LEASE_SIGNING_SECRET ?? '').trim();
  if (leaseSigningSecret.length < 16) {
    throw new Error(
      'DG_LEASE_SIGNING_SECRET (or LEASE_SIGNING_SECRET) must be configured with at least 16 characters to verify Execution Lease v2 signatures.'
    );
  }

  const targets = new Map<string, TargetDsnConfig>();
  const rawBuckets = new Map<string, { readDsn?: string; writeDsn?: string; engine?: string }>();

  for (const [key, value] of Object.entries(env)) {
    if (!value || !value.trim()) continue;
    const match = /^DG_TARGET_([A-Z0-9_]+)_(READ_DSN|WRITE_DSN|ENGINE)$/.exec(key);
    if (!match) continue;
    const alias = match[1];
    const kind = match[2];
    const entry = rawBuckets.get(alias) ?? {};
    if (kind === 'READ_DSN') entry.readDsn = value.trim();
    else if (kind === 'WRITE_DSN') entry.writeDsn = value.trim();
    else if (kind === 'ENGINE') entry.engine = value.trim();
    rawBuckets.set(alias, entry);
  }

  const secretValues: string[] = [leaseSigningSecret];
  if (agentSecret) secretValues.push(agentSecret);
  if (pairingToken) secretValues.push(pairingToken);

  for (const [alias, entry] of rawBuckets.entries()) {
    if (!entry.readDsn && !entry.writeDsn) continue;
    const engine = inferEngineFromDsn(entry.readDsn ?? entry.writeDsn, entry.engine);
    targets.set(alias, {
      alias,
      engine,
      readDsn: entry.readDsn,
      writeDsn: entry.writeDsn,
    });
    if (entry.readDsn) secretValues.push(entry.readDsn);
    if (entry.writeDsn) secretValues.push(entry.writeDsn);
  }

  return {
    controlPlaneWsUrl: rawWsUrl.trim(),
    nodeEnv,
    allowInsecureWsLocal,
    agentId,
    orgId,
    agentSecret,
    pairingToken,
    leaseSigningSecret,
    version: env.DG_AGENT_VERSION?.trim() || '1.0.0',
    heartbeatIntervalMs: parsePositiveInt(env.DG_AGENT_HEARTBEAT_MS, 15_000, 1_000, 120_000),
    reconnectBaseMs: parsePositiveInt(env.DG_AGENT_RECONNECT_BASE_MS, 500, 100, 10_000),
    reconnectMaxMs: parsePositiveInt(env.DG_AGENT_RECONNECT_MAX_MS, 30_000, 1_000, 300_000),
    defaultLockTimeoutMs: parsePositiveInt(env.DG_AGENT_LOCK_TIMEOUT_MS, 5_000, 100, 30_000),
    targets,
    secretValues,
  };
}
