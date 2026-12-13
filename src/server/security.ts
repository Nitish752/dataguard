import crypto from 'node:crypto';
import type { AuthSession, ExecutionLeasePayload, Role } from './types.ts';

// Process-scoped signing keys read from process.env with CSPRNG in-memory fallback (never hardcoded)
const JWT_SECRET =
  process.env.JWT_SECRET && process.env.JWT_SECRET.trim().length >= 16
    ? process.env.JWT_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const LEASE_SECRET =
  process.env.LEASE_SIGNING_SECRET && process.env.LEASE_SIGNING_SECRET.trim().length >= 16
    ? process.env.LEASE_SIGNING_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const LEASE_KEY_ID =
  process.env.LEASE_KEY_ID && process.env.LEASE_KEY_ID.trim().length > 0
    ? process.env.LEASE_KEY_ID.trim()
    : 'k1';

export function getActiveLeaseKeyId(): string {
  return LEASE_KEY_ID;
}

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function verifySecretHash(rawSecret: string, expectedSha256Hex: string): boolean {
  if (!rawSecret || !expectedSha256Hex) return false;
  return timingSafeEqualString(sha256Hex(rawSecret), expectedSha256Hex);
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64UrlDecode(input: string): string {
  const pad = (4 - (input.length % 4)) % 4;
  const base64 = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
  return Buffer.from(base64, 'base64').toString('utf8');
}

export const JWT_ISSUER = 'dataguard-control-plane';
export const JWT_AUDIENCE = 'dataguard-api';

export function signJwt(
  session: Omit<AuthSession, 'exp' | 'iat' | 'iss' | 'aud' | 'jti'> & { jti?: string },
  ttlSeconds = 3600 * 8
): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload: AuthSession = {
    ...session,
    jti: session.jti ?? crypto.randomUUID(),
    iat: nowSec,
    iss: JWT_ISSUER,
    aud: JWT_AUDIENCE,
    exp: nowSec + ttlSeconds,
  };
  const body = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest();
  return `${header}.${body}.${base64UrlEncode(sig)}`;
}

export function verifyJwt(token: string): AuthSession | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    if (!header || !body || !sig) return null;

    // Strictly validate JWT header before signature verification (reject alg: "none", RS256, etc.)
    const parsedHeader = JSON.parse(base64UrlDecode(header)) as { alg?: unknown; typ?: unknown };
    if (parsedHeader.alg !== 'HS256' || parsedHeader.typ !== 'JWT') {
      return null;
    }

    const expectedSig = base64UrlEncode(
      crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest()
    );
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    const parsed = JSON.parse(base64UrlDecode(body)) as AuthSession;
    const nowSec = Math.floor(Date.now() / 1000);

    if (
      parsed.iss !== JWT_ISSUER ||
      parsed.aud !== JWT_AUDIENCE ||
      typeof parsed.jti !== 'string' ||
      parsed.jti.length < 8 ||
      typeof parsed.iat !== 'number' ||
      !Number.isFinite(parsed.iat) ||
      parsed.iat > nowSec + 60 ||
      typeof parsed.exp !== 'number' ||
      !Number.isFinite(parsed.exp) ||
      parsed.exp <= nowSec ||
      typeof parsed.user_id !== 'string' ||
      typeof parsed.org_id !== 'string' ||
      typeof parsed.role !== 'string'
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function signExecutionLease(payload: ExecutionLeasePayload): string {
  const canonical = JSON.stringify({
    schema_version: payload.schema_version,
    key_id: payload.key_id,
    lease_id: payload.lease_id,
    nonce: payload.nonce,
    org_id: payload.org_id,
    agent_id: payload.agent_id,
    request_id: payload.request_id,
    target_id: payload.target_id,
    requester_id: payload.requester_id,
    approver_ids: [...payload.approver_ids].sort(),
    dialect: payload.dialect,
    role_type: payload.role_type,
    sql_sha256: payload.sql_sha256,
    ast_hash: payload.ast_hash,
    timeout_ms: payload.timeout_ms,
    max_rows: payload.max_rows,
    issued_at: payload.issued_at,
    expires_at: payload.expires_at,
  });
  return crypto.createHmac('sha256', LEASE_SECRET).update(canonical).digest('hex');
}

export function verifyExecutionLease(
  payload: ExecutionLeasePayload,
  signature: string,
  expectedBinding?: { org_id?: string; agent_id?: string }
): boolean {
  if (!payload || payload.schema_version !== '2') return false;
  if (!payload.key_id || !payload.nonce || !payload.sql_sha256 || typeof payload.sql !== 'string') {
    return false;
  }

  // Recompute exact raw SQL SHA-256 to prevent literal substitution attacks (FND-002 / ADR-003)
  const actualSqlHash = sha256Hex(payload.sql);
  if (!timingSafeEqualString(actualSqlHash, payload.sql_sha256)) {
    return false;
  }

  if (expectedBinding?.org_id && payload.org_id !== expectedBinding.org_id) {
    return false;
  }
  if (expectedBinding?.agent_id && payload.agent_id !== expectedBinding.agent_id) {
    return false;
  }

  const expected = signExecutionLease(payload);
  if (!timingSafeEqualString(signature, expected)) return false;

  const issuedMs = new Date(payload.issued_at).getTime();
  const expiresMs = new Date(payload.expires_at).getTime();
  const now = Date.now();
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) return false;
  if (issuedMs > now + 60_000) return false;
  if (expiresMs <= now) return false;
  return true;
}

export function signStripeWebhookPayload(
  rawBody: string,
  secret: string,
  timestampSec = Math.floor(Date.now() / 1000)
): string {
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${timestampSec}.${rawBody}`, 'utf8')
    .digest('hex');
  return `t=${timestampSec},v1=${sig}`;
}

export function verifyStripeWebhookSignature(
  rawBody: string | undefined,
  signatureHeader: string | undefined,
  secret: string | undefined,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000)
): {
  ok: boolean;
  code?: 'WEBHOOK_SECRET_NOT_CONFIGURED' | 'INVALID_STRIPE_SIGNATURE';
  reason?: string;
} {
  if (!secret || secret.trim().length < 8) {
    return {
      ok: false,
      code: 'WEBHOOK_SECRET_NOT_CONFIGURED',
      reason: 'Stripe webhook signing secret is not configured (fail closed).',
    };
  }
  if (!rawBody || !signatureHeader) {
    return {
      ok: false,
      code: 'INVALID_STRIPE_SIGNATURE',
      reason: 'Missing Stripe-Signature header or raw payload.',
    };
  }

  const parts = signatureHeader.split(',').map((p) => p.trim());
  let timestampStr: string | null = null;
  const v1Signatures: string[] = [];

  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key === 't') timestampStr = val;
    if (key === 'v1' && /^[a-fA-F0-9]{64}$/.test(val)) v1Signatures.push(val.toLowerCase());
  }

  if (!timestampStr || !/^\d+$/.test(timestampStr) || v1Signatures.length === 0) {
    return {
      ok: false,
      code: 'INVALID_STRIPE_SIGNATURE',
      reason: 'Malformed Stripe-Signature header.',
    };
  }

  const timestampSec = Number(timestampStr);
  if (!Number.isFinite(timestampSec) || Math.abs(nowSec - timestampSec) > toleranceSec) {
    return {
      ok: false,
      code: 'INVALID_STRIPE_SIGNATURE',
      reason: 'Stripe webhook timestamp outside replay tolerance window.',
    };
  }

  const expectedSig = crypto
    .createHmac('sha256', secret.trim())
    .update(`${timestampStr}.${rawBody}`, 'utf8')
    .digest('hex')
    .toLowerCase();

  const matched = v1Signatures.some((sig) => timingSafeEqualString(sig, expectedSig));
  if (!matched) {
    return {
      ok: false,
      code: 'INVALID_STRIPE_SIGNATURE',
      reason: 'Stripe webhook HMAC signature verification failed.',
    };
  }

  return { ok: true };
}

// Deterministic RBAC Matrix (REQ-002, SEC-002, ARC-006)
export type RbacAction =
  | 'manage_billing'
  | 'manage_org_and_policies'
  | 'manage_agents_and_targets'
  | 'submit_query'
  | 'approve_query'
  | 'view_all_audit'
  | 'view_own_audit'
  | 'export_audit'
  | 'view_posture'
  | 'run_posture_scan';

const RBAC_MATRIX: Record<RbacAction, ReadonlySet<Role>> = {
  manage_billing: new Set<Role>(['owner']),
  manage_org_and_policies: new Set<Role>(['owner', 'admin']),
  manage_agents_and_targets: new Set<Role>(['owner', 'admin']),
  submit_query: new Set<Role>(['owner', 'admin', 'approver', 'operator']),
  approve_query: new Set<Role>(['owner', 'admin', 'approver']),
  view_all_audit: new Set<Role>(['owner', 'admin', 'approver', 'auditor']),
  view_own_audit: new Set<Role>(['owner', 'admin', 'approver', 'operator', 'auditor']),
  export_audit: new Set<Role>(['owner', 'admin', 'approver', 'auditor']),
  view_posture: new Set<Role>(['owner', 'admin', 'approver', 'operator', 'auditor']),
  run_posture_scan: new Set<Role>(['owner', 'admin']),
};

export function isRoleAuthorized(role: Role, action: RbacAction): boolean {
  return RBAC_MATRIX[action].has(role);
}

// SSRF & Raw Credential Rejection Guard (SEC-004, SEC-011, TEST-019)
const BLOCKED_HOST_PATTERNS: RegExp[] = [
  /^169\.254\.\d{1,3}\.\d{1,3}$/i, // Cloud metadata link-local
  /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/i, // Loopback IPv4
  /^0\.0\.0\.0$/i,
  /^localhost(\.localdomain)?$/i,
  /^::1$/i,
  /^\[::1\]$/i,
  /^fc00:/i,
  /^fd[0-9a-f]{2}:/i,
  /^fe80:/i,
  /^metadata\.google\.internal$/i,
  /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/i,
  /^172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/i,
  /^192\.168\.\d{1,3}\.\d{1,3}$/i,
];

const RAW_DSN_PATTERN = /(postgres(ql)?|mysql|mssql|mongodb(\+srv)?|rediss?):\/\/[^\s]+/i;

export function validateTargetHostLabel(hostLabel: string): { ok: boolean; reason?: string } {
  const trimmed = hostLabel.trim();
  if (!trimmed || trimmed.length > 128) {
    return { ok: false, reason: 'Host label must be between 1 and 128 characters.' };
  }
  if (RAW_DSN_PATTERN.test(trimmed) || trimmed.includes('@') || /password=/i.test(trimmed)) {
    return {
      ok: false,
      reason:
        'Raw database DSNs or credentials are prohibited in the Control Plane. Store credentials inside the customer agent environment (SEC-004).',
    };
  }
  const hostOnly = trimmed.split(':')[0].toLowerCase();
  for (const pattern of BLOCKED_HOST_PATTERNS) {
    if (pattern.test(hostOnly)) {
      return {
        ok: false,
        reason:
          'Blocked internal/metadata IP or loopback target label (SSRF prevention SEC-011). Use a logical label resolved locally by dataguard-agent.',
      };
    }
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,126}$/.test(trimmed)) {
    return {
      ok: false,
      reason: 'Host label may only contain alphanumeric characters, dots, hyphens, and underscores.',
    };
  }
  return { ok: true };
}

// Structured Log Secret & PII Scrubber (SEC-010, TEST-018)
export function scrubSensitiveText(input: string): string {
  return input
    .replace(
      /\b(postgres(?:ql)?|mysql|mssql|mongodb(?:\+srv)?|rediss?):\/\/[^\s'"`]+/gi,
      '[REDACTED_DSN]'
    )
    .replace(/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/\b(sk_(?:live|test)_[A-Za-z0-9]{8,}|dg_pair_[A-Za-z0-9_-]{8,}|dg_agent_[A-Za-z0-9_-]{8,})\b/g, '[REDACTED_SECRET]')
    .replace(/(password|passwd|pwd|secret|api_key|token)\s*[:=]\s*(['"]?)[^\s,'";}]+\2/gi, '$1=[REDACTED]');
}

export function safeLog(level: 'info' | 'warn' | 'error', event: string, meta?: Record<string, unknown>): void {
  const sanitized = meta
    ? JSON.parse(scrubSensitiveText(JSON.stringify(meta)))
    : undefined;
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    event,
    ...(sanitized ? { meta: sanitized } : {}),
  });
  if (level === 'error') {
    console.error(scrubSensitiveText(line));
  } else {
    console.log(scrubSensitiveText(line));
  }
}

// Memory-Bounded Sliding-Window Rate Limiter (SEC-012, TEST-020, T-0802 / DEF-010)
export class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();
  private readonly windowMs: number;
  private readonly maxRequests: number;
  private readonly maxKeys: number;

  constructor(maxRequests: number, windowMs: number, maxKeys = 10_000) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.maxKeys = Math.max(100, maxKeys);
  }

  public prune(now = Date.now()): void {
    const cutoff = now - this.windowMs;
    for (const [key, timestamps] of this.hits.entries()) {
      const active = timestamps.filter((ts) => ts > cutoff);
      if (active.length === 0) {
        this.hits.delete(key);
      } else if (active.length !== timestamps.length) {
        this.hits.set(key, active);
      }
    }
  }

  private enforceKeyBound(now: number, incomingKey: string): void {
    if (this.hits.has(incomingKey) || this.hits.size < this.maxKeys) return;
    this.prune(now);
    while (this.hits.size >= this.maxKeys) {
      const oldestKey = this.hits.keys().next().value;
      if (oldestKey === undefined) break;
      this.hits.delete(oldestKey);
    }
  }

  public check(key: string, now = Date.now()): { allowed: boolean; remaining: number; retryAfterSec: number } {
    this.enforceKeyBound(now, key);
    const cutoff = now - this.windowMs;
    const list = (this.hits.get(key) ?? []).filter((ts) => ts > cutoff);
    if (list.length >= this.maxRequests) {
      const oldest = list[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      // Refresh LRU insertion order for active hot keys
      this.hits.delete(key);
      this.hits.set(key, list);
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    list.push(now);
    this.hits.delete(key);
    this.hits.set(key, list);
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - list.length),
      retryAfterSec: 0,
    };
  }

  public size(): number {
    return this.hits.size;
  }

  public reset(): void {
    this.hits.clear();
  }
}

// --- Tamper-Evident Audit Hash Preimage (T-0503 / FND-010) ---
export const AUDIT_GENESIS_HASH = 'GENESIS_00000000000000000000000000000000';

/**
 * Produces deterministic, sorted-key JSON serialization so SQLite TEXT and
 * PostgreSQL JSONB compute identical SHA-256 preimages on write and read-back.
 */
export function canonicalizeAuditMetadata(
  input: string | Record<string, unknown> | null | undefined
): string {
  if (input === null || input === undefined) return '{}';
  let parsed: unknown = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) return '{}';
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return trimmed;
    }
  }
  const sortRecursive = (val: unknown): unknown => {
    if (Array.isArray(val)) return val.map(sortRecursive);
    if (val !== null && typeof val === 'object') {
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(val as Record<string, unknown>).sort()) {
        sorted[key] = sortRecursive((val as Record<string, unknown>)[key]);
      }
      return sorted;
    }
    return val;
  };
  return JSON.stringify(sortRecursive(parsed));
}

export interface AuditHashPreimageInput {
  prev_hash: string;
  org_id: string;
  seq_num: number;
  actor_id: string;
  target_id: string | null;
  event_type: string;
  sql_normalized: string | null;
  risk_level: string | null;
  outcome: string;
  rows_affected: number;
  metadata_json: string | Record<string, unknown> | null | undefined;
  created_at: string;
}

/**
 * Computes canonical SHA-256 hash covering ALL security-critical audit columns:
 * prev_hash, org_id, seq_num, actor_id, target_id, event_type, sql_normalized,
 * risk_level, outcome, rows_affected, canonical metadata_json, and created_at.
 */
export function computeCanonicalAuditHash(params: AuditHashPreimageInput): string {
  const preimage = [
    params.prev_hash,
    params.org_id,
    String(params.seq_num),
    params.actor_id,
    params.target_id ?? '',
    params.event_type,
    params.sql_normalized ?? '',
    params.risk_level ?? '',
    params.outcome,
    String(params.rows_affected ?? 0),
    canonicalizeAuditMetadata(params.metadata_json),
    params.created_at,
  ].join('|');
  return sha256Hex(preimage);
}

/**
 * Escapes CSV cell values per RFC-4180 and neutralizes spreadsheet formula injection
 * by prefixing values starting with =, +, -, @, tab, or CR with a single quote (T-0504 / FND-015).
 */
export function escapeCsvCell(value: unknown): string {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

