import crypto from 'node:crypto';
import { sha256Hex, timingSafeEqualString } from '../server/security.ts';
import type {
  DbEngine,
  DbTarget,
  ExecutionLeasePayload,
  PostureScanReport,
  QueryExecutionResult,
  SignedExecutionLease,
} from '../server/types.ts';
import { normalizeTargetAlias, scrubAgentSecrets } from './config.ts';
import type { DatabaseExecutionAdapter } from './adapters/types.ts';
import { executeLivePostureScan } from './posture/scanner.ts';

/**
 * Memory-bounded replay defense cache storing consumed (lease_id, nonce) keys
 * until their TTL expiry (SEC-006). Prevents unbounded heap growth on long-lived agents.
 */
export class BoundedReplayCache {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;

  constructor(maxEntries = 10_000) {
    this.maxEntries = Math.max(100, maxEntries);
  }

  public prune(now = Date.now()): void {
    for (const [key, expiresAtMs] of this.entries.entries()) {
      if (expiresAtMs <= now) {
        this.entries.delete(key);
      }
    }
  }

  public has(key: string, now = Date.now()): boolean {
    const expiresAtMs = this.entries.get(key);
    if (expiresAtMs === undefined) return false;
    if (expiresAtMs <= now) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  public add(key: string, expiresAtMs: number, now = Date.now()): void {
    if (this.entries.size >= this.maxEntries) {
      this.prune(now);
    }
    while (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.entries.delete(oldestKey);
    }
    // Keep at least 60s retention beyond expiry to absorb clock skew
    const retentionUntil = Math.max(expiresAtMs + 60_000, now + 60_000);
    this.entries.set(key, retentionUntil);
  }

  public size(): number {
    return this.entries.size;
  }
}

/**
 * Computes canonical Execution Lease v2 HMAC-SHA256 using an explicit secret.
 * Matches `src/server/security.ts#signExecutionLease` byte-for-byte.
 */
export function computeLeaseV2Signature(
  payload: ExecutionLeasePayload,
  leaseSigningSecret: string
): string {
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
  return crypto.createHmac('sha256', leaseSigningSecret).update(canonical).digest('hex');
}

export interface LeaseVerificationResult {
  ok: boolean;
  reason?: string;
}

/**
 * Standalone Execution Lease v2 verifier run inside the customer-side dataguard-agent.
 * Checks schema_version === '2', exact raw SQL SHA-256, HMAC-SHA256 signature,
 * (org_id, agent_id) binding, and issued_at/expires_at clock window.
 */
export function verifyStandaloneLease(
  payload: ExecutionLeasePayload,
  signature: string,
  leaseSigningSecret: string,
  expectedBinding?: { org_id?: string; agent_id?: string },
  now = Date.now()
): LeaseVerificationResult {
  if (!payload || payload.schema_version !== '2') {
    return { ok: false, reason: 'Unsupported lease schema version (v2 required).' };
  }
  if (
    !payload.key_id ||
    !payload.lease_id ||
    !payload.nonce ||
    !payload.sql_sha256 ||
    typeof payload.sql !== 'string' ||
    !signature
  ) {
    return { ok: false, reason: 'Incomplete execution lease payload or missing signature.' };
  }

  // Recompute exact raw SQL SHA-256 to defeat literal substitution (FND-002 / ADR-003)
  const actualSqlHash = sha256Hex(payload.sql);
  if (!timingSafeEqualString(actualSqlHash, payload.sql_sha256)) {
    return { ok: false, reason: 'Execution lease SQL SHA-256 mismatch (tampered SQL detected).' };
  }

  if (expectedBinding?.org_id && payload.org_id !== expectedBinding.org_id) {
    return { ok: false, reason: 'Execution lease org_id binding mismatch.' };
  }
  if (expectedBinding?.agent_id && payload.agent_id !== expectedBinding.agent_id) {
    return { ok: false, reason: 'Execution lease agent_id binding mismatch.' };
  }

  const expectedSig = computeLeaseV2Signature(payload, leaseSigningSecret);
  if (!timingSafeEqualString(signature, expectedSig)) {
    return { ok: false, reason: 'Execution lease HMAC-SHA256 signature verification failed.' };
  }

  const issuedMs = new Date(payload.issued_at).getTime();
  const expiresMs = new Date(payload.expires_at).getTime();
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    return { ok: false, reason: 'Malformed lease timestamps.' };
  }
  if (issuedMs > now + 60_000) {
    return { ok: false, reason: 'Execution lease issued_at is too far in the future.' };
  }
  if (expiresMs <= now) {
    return { ok: false, reason: 'Execution lease TTL expired.' };
  }

  return { ok: true };
}

export interface StandaloneLeaseExecutorOptions {
  leaseSigningSecret: string;
  adapters: Map<string, DatabaseExecutionAdapter>;
  defaultLockTimeoutMs?: number;
  secretValues?: string[];
  replayCache?: BoundedReplayCache;
}

/**
 * Verifies signed Execution Leases locally inside dataguard-agent and dispatches
 * exclusively to the mapped local DatabaseExecutionAdapter (never sends DSNs upstream).
 */
export class StandaloneLeaseExecutor {
  private readonly leaseSigningSecret: string;
  private readonly adapters: Map<string, DatabaseExecutionAdapter>;
  private readonly defaultLockTimeoutMs: number;
  private readonly secretValues: string[];
  private readonly replayCache: BoundedReplayCache;

  constructor(options: StandaloneLeaseExecutorOptions) {
    this.leaseSigningSecret = options.leaseSigningSecret;
    this.adapters = new Map();
    for (const [alias, adapter] of options.adapters.entries()) {
      this.adapters.set(normalizeTargetAlias(alias), adapter);
    }
    this.defaultLockTimeoutMs = options.defaultLockTimeoutMs ?? 5_000;
    this.secretValues = options.secretValues ?? [];
    this.replayCache = options.replayCache ?? new BoundedReplayCache(10_000);
  }

  public addSecretToScrubber(secret: string): void {
    if (secret && !this.secretValues.includes(secret)) {
      this.secretValues.push(secret);
    }
  }

  public resolveAdapter(targetId: string, targetName?: string): DatabaseExecutionAdapter | null {
    const byId = this.adapters.get(normalizeTargetAlias(targetId));
    if (byId) return byId;
    if (targetName) {
      const byName = this.adapters.get(normalizeTargetAlias(targetName));
      if (byName) return byName;
    }
    return null;
  }

  public async executeLease(
    signedLease: SignedExecutionLease,
    expectedBinding?: { org_id?: string; agent_id?: string }
  ): Promise<QueryExecutionResult> {
    const start = performance.now();
    const payload = signedLease?.payload;
    const signature = signedLease?.signature;
    const roleUsed: 'dg_read' | 'dg_write' =
      payload?.role_type === 'write' ? 'dg_write' : 'dg_read';

    const verification = verifyStandaloneLease(
      payload,
      signature,
      this.leaseSigningSecret,
      expectedBinding
    );
    if (!verification.ok) {
      return {
        ok: false,
        role_used: roleUsed,
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
        error: verification.reason ?? 'Invalid execution lease (SEC-006).',
        error_code: 'LEASE_INVALID',
      };
    }

    const now = Date.now();
    const leaseKey = `lease:${payload.lease_id}`;
    const nonceKey = `nonce:${payload.nonce}`;
    if (this.replayCache.has(leaseKey, now) || this.replayCache.has(nonceKey, now)) {
      return {
        ok: false,
        role_used: roleUsed,
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
        error: 'Execution lease replay rejected by standalone dataguard-agent (SEC-006).',
        error_code: 'LEASE_REPLAYED',
      };
    }

    const adapter = this.resolveAdapter(payload.target_id, payload.target_name);
    if (!adapter) {
      return {
        ok: false,
        role_used: roleUsed,
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
        error: `No local database DSN adapter configured for target "${payload.target_name || payload.target_id}". Configure DG_TARGET_${normalizeTargetAlias(payload.target_name || payload.target_id)}_${payload.role_type === 'read' ? 'READ' : 'WRITE'}_DSN in the agent environment.`,
        error_code: 'TARGET_NOT_CONFIGURED',
      };
    }

    // Consume lease_id and nonce before execution so concurrent duplicate frames cannot race
    const expiresMs = new Date(payload.expires_at).getTime();
    this.replayCache.add(leaseKey, expiresMs, now);
    this.replayCache.add(nonceKey, expiresMs, now);

    try {
      const result = await adapter.execute({
        sql: payload.sql,
        dialect: payload.dialect,
        roleType: payload.role_type,
        timeoutMs: payload.timeout_ms,
        lockTimeoutMs: this.defaultLockTimeoutMs,
        maxRows: payload.max_rows,
      });

      if (result.error) {
        return {
          ...result,
          error: scrubAgentSecrets(result.error, this.secretValues),
        };
      }
      return result;
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        role_used: roleUsed,
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: adapter.executionMode,
        error: scrubAgentSecrets(rawMsg, this.secretValues),
        error_code: 'SQL_EXECUTION_ERROR',
      };
    }
  }

  /**
   * Runs read-only real database catalog posture checks against the local adapter
   * for the specified target (T-0703). Never exposes DSNs or credentials upstream.
   */
  public async runPostureScan(target: {
    id: string;
    name: string;
    engine: DbEngine;
    tls_mode: DbTarget['tls_mode'];
  }): Promise<PostureScanReport> {
    const adapter = this.resolveAdapter(target.id, target.name);
    const report = await executeLivePostureScan(target, adapter);
    return {
      ...report,
      note: scrubAgentSecrets(report.note, this.secretValues),
      findings: report.findings.map((f) => ({
        ...f,
        title: scrubAgentSecrets(f.title, this.secretValues),
        remediation: scrubAgentSecrets(f.remediation, this.secretValues),
      })),
    };
  }

  public async closeAllAdapters(): Promise<void> {
    const unique = new Set<DatabaseExecutionAdapter>(this.adapters.values());
    await Promise.allSettled(Array.from(unique).map((adapter) => adapter.close()));
  }
}
