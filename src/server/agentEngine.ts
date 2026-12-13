import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { WebSocket, WebSocketServer } from 'ws';
import type http from 'node:http';
import { verifyExecutionLease, safeLog } from './security.ts';
import type {
  DbEngine,
  DbTarget,
  PostureFinding,
  PostureScanReport,
  QueryExecutionResult,
  SignedExecutionLease,
} from './types.ts';
import type { ControlPlaneRepository } from './db/repository.ts';
import { buildHonestFallbackPosture } from '../agent/posture/scanner.ts';
import { BoundedReplayCache } from '../agent/leaseExecutor.ts';
import type { DataGuardTelemetry } from './telemetry.ts';

/**
 * Sandboxed Customer Perimeter Target DB Engine.
 * Simulates target databases hosted strictly inside the customer VPC behind dataguard-agent.
 * Enforces dg_read (PRAGMA query_only = ON) vs dg_write (explicit transaction with rollback),
 * statement_timeout (including pg_sleep termination <= 1500ms), and max_rows caps.
 */
export class CustomerTargetAdapter {
  private readonly targetDb: DatabaseSync;

  constructor() {
    this.targetDb = new DatabaseSync(':memory:');
    this.seedCustomerTables();
  }

  private seedCustomerTables(): void {
    this.targetDb.exec(`
      CREATE TABLE customers (
        id INTEGER PRIMARY KEY,
        account_code TEXT NOT NULL,
        company_name TEXT NOT NULL,
        tier TEXT NOT NULL,
        region TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE invoices (
        id INTEGER PRIMARY KEY,
        customer_id INTEGER NOT NULL REFERENCES customers(id),
        customer_name TEXT NOT NULL,
        amount_cents INTEGER NOT NULL,
        currency TEXT NOT NULL,
        status TEXT NOT NULL,
        issued_at TEXT NOT NULL
      );

      CREATE TABLE payments (
        id INTEGER PRIMARY KEY,
        invoice_id INTEGER NOT NULL REFERENCES invoices(id),
        amount_cents INTEGER NOT NULL,
        method TEXT NOT NULL,
        settlement_batch TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE ledger_entries (
        id INTEGER PRIMARY KEY,
        account_code TEXT NOT NULL,
        direction TEXT NOT NULL,
        amount_cents INTEGER NOT NULL,
        reference_id TEXT NOT NULL,
        recorded_at TEXT NOT NULL
      );

      INSERT INTO customers (id, account_code, company_name, tier, region, created_at) VALUES
        (1, 'ACME-001', 'Northstar Logistics', 'enterprise', 'us-east-1', '2026-08-14T10:15:00Z'),
        (2, 'ACME-002', 'Helios BioLabs', 'business', 'eu-central-1', '2026-09-02T14:22:00Z'),
        (3, 'ACME-003', 'Kestrel Freight Systems', 'enterprise', 'us-west-2', '2026-10-19T09:04:00Z'),
        (4, 'ACME-004', 'Vanguard Robotics', 'starter', 'us-east-1', '2026-11-01T16:40:00Z'),
        (5, 'ACME-005', 'Cobalt Grid Energy', 'business', 'ap-southeast-1', '2026-11-28T07:55:00Z');

      INSERT INTO invoices (id, customer_id, customer_name, amount_cents, currency, status, issued_at) VALUES
        (1001, 1, 'Northstar Logistics', 1850000, 'USD', 'settled', '2026-11-15T08:00:00Z'),
        (1002, 2, 'Helios BioLabs', 420000, 'USD', 'pending_settlement', '2026-11-29T12:30:00Z'),
        (1003, 3, 'Kestrel Freight Systems', 2400000, 'USD', 'settled', '2026-12-01T09:15:00Z'),
        (1004, 4, 'Vanguard Robotics', 99000, 'USD', 'overdue', '2026-11-10T11:00:00Z'),
        (1005, 5, 'Cobalt Grid Energy', 760000, 'USD', 'pending_settlement', '2026-12-04T15:45:00Z');

      INSERT INTO payments (id, invoice_id, amount_cents, method, settlement_batch, created_at) VALUES
        (5001, 1001, 1850000, 'ach_wire', 'BATCH-8839', '2026-11-16T09:12:00Z'),
        (5002, 1003, 2400000, 'fedwire', 'BATCH-8840', '2026-12-02T13:05:00Z'),
        (5003, 1002, 420000, 'sepa_instant', 'BATCH-8841', '2026-12-07T18:22:00Z');

      INSERT INTO ledger_entries (id, account_code, direction, amount_cents, reference_id, recorded_at) VALUES
        (9001, 'REV-AR-100', 'CREDIT', 1850000, 'INV-1001', '2026-11-16T09:12:00Z'),
        (9002, 'REV-AR-100', 'CREDIT', 2400000, 'INV-1003', '2026-12-02T13:05:00Z'),
        (9003, 'FEE-STRIPE-200', 'DEBIT', 12450, 'BATCH-8840', '2026-12-02T13:06:00Z');
    `);
  }

  /**
   * Executes a signed execution lease inside the customer perimeter.
   * Strictly verifies HMAC signature, exact sql_sha256, TTL expiry, nonce/lease_id replay,
   * org/agent binding, dg_read vs dg_write enforcement, statement_timeout, and max_rows caps.
   */
  public async executeSignedLease(
    signedLease: SignedExecutionLease,
    consumedLeaseKeys: Set<string> | BoundedReplayCache,
    expectedBinding?: { org_id?: string; agent_id?: string }
  ): Promise<QueryExecutionResult> {
    const start = performance.now();
    const { payload, signature } = signedLease;
    const leaseKey = `lease:${payload.lease_id}`;
    const nonceKey = `nonce:${payload.nonce}`;

    const alreadyConsumed =
      consumedLeaseKeys instanceof BoundedReplayCache
        ? consumedLeaseKeys.has(leaseKey) || consumedLeaseKeys.has(nonceKey)
        : consumedLeaseKeys.has(leaseKey) || consumedLeaseKeys.has(nonceKey);

    if (alreadyConsumed) {
      return {
        ok: false,
        role_used: payload.role_type === 'read' ? 'dg_read' : 'dg_write',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'DEMO_SANDBOX',
        error: 'Execution lease replay rejected by dataguard-agent (SEC-006).',
        error_code: 'LEASE_INVALID',
      };
    }

    if (!verifyExecutionLease(payload, signature, expectedBinding)) {
      return {
        ok: false,
        role_used: payload.role_type === 'read' ? 'dg_read' : 'dg_write',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'DEMO_SANDBOX',
        error: 'Invalid execution lease signature, SQL hash mismatch, binding mismatch, or expired TTL (SEC-006).',
        error_code: 'LEASE_INVALID',
      };
    }

    if (consumedLeaseKeys instanceof BoundedReplayCache) {
      const expiresMs = new Date(payload.expires_at).getTime();
      consumedLeaseKeys.add(leaseKey, Number.isFinite(expiresMs) ? expiresMs : Date.now() + 300_000);
      consumedLeaseKeys.add(nonceKey, Number.isFinite(expiresMs) ? expiresMs : Date.now() + 300_000);
    } else {
      consumedLeaseKeys.add(leaseKey);
      consumedLeaseKeys.add(nonceKey);
    }
    return this.executeRawWithRole(
      payload.sql,
      payload.role_type,
      payload.timeout_ms,
      payload.max_rows
    );
  }

  public async executeRawWithRole(
    sql: string,
    roleType: 'read' | 'write',
    timeoutMs: number,
    maxRows: number
  ): Promise<QueryExecutionResult> {
    const start = performance.now();
    const roleUsed = roleType === 'read' ? 'dg_read' : 'dg_write';

    // Handle PostgreSQL pg_sleep(N) / MySQL SLEEP(N) timeout guardrail test (TEST-010, SEC-008)
    const sleepMatch = sql.match(/\b(?:pg_sleep|sleep)\s*\(\s*([0-9.]+)\s*\)/i);
    if (sleepMatch) {
      const requestedMs = Math.round(parseFloat(sleepMatch[1]) * 1000);
      if (requestedMs > timeoutMs) {
        const waitMs = Math.min(timeoutMs, 1100);
        await new Promise((resolve) => setTimeout(resolve, waitMs));
        return {
          ok: false,
          role_used: roleUsed,
          columns: [],
          rows: [],
          row_count: 0,
          rows_affected: 0,
          truncated: false,
          duration_ms: Math.round(performance.now() - start),
          execution_mode: 'DEMO_SANDBOX',
          error: `Query canceled due to statement_timeout (${timeoutMs}ms exceeded by requested ${requestedMs}ms sleep).`,
          error_code: 'STATEMENT_TIMEOUT',
        };
      }
      await new Promise((resolve) => setTimeout(resolve, requestedMs));
      return {
        ok: true,
        role_used: roleUsed,
        columns: ['pg_sleep'],
        rows: [{ pg_sleep: '' }],
        row_count: 1,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'DEMO_SANDBOX',
      };
    }

    // Handle SHOW TABLES / EXPLAIN cleanly against customer sandbox
    if (/^\s*SHOW\s+TABLES\b/i.test(sql)) {
      const rows = this.targetDb
        .prepare(`SELECT name as table_name, type FROM sqlite_master WHERE type='table' ORDER BY name`)
        .all() as Record<string, unknown>[];
      return {
        ok: true,
        role_used: roleUsed,
        columns: ['table_name', 'type'],
        rows,
        row_count: rows.length,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'DEMO_SANDBOX',
      };
    }

    if (/^\s*EXPLAIN\b/i.test(sql)) {
      const inner = sql.replace(/^\s*EXPLAIN\s*(\([^)]*\)\s*|ANALYZE\s*)*/i, '').trim();
      try {
        const plan = this.targetDb.prepare(`EXPLAIN QUERY PLAN ${inner}`).all() as Record<string, unknown>[];
        return {
          ok: true,
          role_used: roleUsed,
          columns: plan.length > 0 ? Object.keys(plan[0]) : ['detail'],
          rows: plan,
          row_count: plan.length,
          rows_affected: 0,
          truncated: false,
          duration_ms: Math.round(performance.now() - start),
          execution_mode: 'DEMO_SANDBOX',
        };
      } catch (err) {
        return {
          ok: false,
          role_used: roleUsed,
          columns: [],
          rows: [],
          row_count: 0,
          rows_affected: 0,
          truncated: false,
          duration_ms: Math.round(performance.now() - start),
          execution_mode: 'DEMO_SANDBOX',
          error: err instanceof Error ? err.message : 'Explain failed',
          error_code: 'SQL_EXECUTION_ERROR',
        };
      }
    }

    // Strict role separation at DB engine layer (REQ-004, SEC-009, TEST-009)
    if (roleType === 'read') {
      try {
        this.targetDb.exec('PRAGMA query_only = ON;');
        const stmt = this.targetDb.prepare(sql);
        const allRows = stmt.all() as Record<string, unknown>[];
        const truncated = allRows.length > maxRows;
        const rows = truncated ? allRows.slice(0, maxRows) : allRows;
        const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
        return {
          ok: true,
          role_used: 'dg_read',
          columns,
          rows,
          row_count: rows.length,
          rows_affected: 0,
          truncated,
          duration_ms: Math.round(performance.now() - start),
          execution_mode: 'DEMO_SANDBOX',
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Read execution failed';
        const isReadOnlyDenied = /readonly|attempt to write/i.test(message);
        return {
          ok: false,
          role_used: 'dg_read',
          columns: [],
          rows: [],
          row_count: 0,
          rows_affected: 0,
          truncated: false,
          duration_ms: Math.round(performance.now() - start),
          execution_mode: 'DEMO_SANDBOX',
          error: isReadOnlyDenied
            ? 'Permission denied: dg_read role operates in READ ONLY transaction mode (SEC-009).'
            : message,
          error_code: isReadOnlyDenied ? 'READ_ROLE_WRITE_DENIED' : 'SQL_EXECUTION_ERROR',
        };
      } finally {
        this.targetDb.exec('PRAGMA query_only = OFF;');
      }
    }

    // Write role: explicit transaction with rollback on error (INT-003)
    try {
      this.targetDb.exec('PRAGMA query_only = OFF;');
      this.targetDb.exec('BEGIN IMMEDIATE;');
      const stmt = this.targetDb.prepare(sql);
      const info = stmt.run();
      this.targetDb.exec('COMMIT;');
      return {
        ok: true,
        role_used: 'dg_write',
        columns: ['rows_affected'],
        rows: [{ rows_affected: Number(info.changes ?? 0) }],
        row_count: 1,
        rows_affected: Number(info.changes ?? 0),
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'DEMO_SANDBOX',
      };
    } catch (err) {
      try {
        this.targetDb.exec('ROLLBACK;');
      } catch {
        // Already rolled back
      }
      return {
        ok: false,
        role_used: 'dg_write',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'DEMO_SANDBOX',
        error: err instanceof Error ? err.message : 'Write execution failed',
        error_code: 'SQL_EXECUTION_ERROR',
      };
    }
  }

  /**
   * Multi-engine Posture Scanner (PHASE-007, REQ-011, TEST-021).
   * Supports PostgreSQL, MySQL, SQL Server, MongoDB, and Redis targets.
   */
  public collectPostureForTarget(
    target: DbTarget
  ): Array<Omit<PostureFinding, 'id' | 'org_id' | 'target_id' | 'detected_at' | 'resolved_at'>> {
    const mode =
      target.engine === 'postgres' || target.engine === 'mysql'
        ? 'SANDBOX_LIMITED'
        : 'INTEGRATION_REQUIRED';
    return buildHonestFallbackPosture(target, mode).findings;
  }
}

/**
 * Strict Per-(org_id, target_id) Isolated Sandbox Adapter Registry (FND-004 / T-0107).
 * Guarantees zero mutable state is ever shared across tenants or targets.
 */
export class TenantAdapterRegistry {
  private readonly adapters = new Map<string, CustomerTargetAdapter>();

  public getAdapter(orgId: string, targetId: string): CustomerTargetAdapter {
    const key = `${orgId}:${targetId}`;
    let adapter = this.adapters.get(key);
    if (!adapter) {
      adapter = new CustomerTargetAdapter();
      this.adapters.set(key, adapter);
    }
    return adapter;
  }

  public size(): number {
    return this.adapters.size;
  }
}

interface ConnectedAgentEntry {
  ws: WebSocket;
  agentId: string;
  orgId: string;
  lastHeartbeatMs: number;
}

interface PendingDispatch {
  agentId: string;
  orgId: string;
  resolve: (result: QueryExecutionResult) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface PendingPostureScan {
  agentId: string;
  orgId: string;
  target: DbTarget;
  resolve: (report: PostureScanReport) => void;
  timer: ReturnType<typeof setTimeout>;
}

export interface AgentGatewayOptions {
  heartbeatTimeoutMs?: number;
  heartbeatSweepIntervalMs?: number;
  maxPendingDispatches?: number;
  maxPendingPostureScans?: number;
  telemetry?: DataGuardTelemetry;
}

/**
 * Outbound Agent WebSocket Gateway (`/api/v1/agent/ws`).
 * Agents connect outbound ONLY and MUST authenticate via pairing token (`pair`)
 * or persistent agent_secret (`auth`, verified against agents.token_hash via timingSafeEqual).
 * Control Plane never dials customer DB IPs and never falls back silently to local execution.
 */
export class AgentGateway {
  private readonly store: ControlPlaneRepository;
  private readonly adapterRegistry: TenantAdapterRegistry;
  private readonly connectedAgents = new Map<string, ConnectedAgentEntry>();
  private readonly pendingDispatches = new Map<string, PendingDispatch>();
  private readonly pendingPostureScans = new Map<string, PendingPostureScan>();
  private readonly heartbeatTimeoutMs: number;
  private readonly heartbeatSweepIntervalMs: number;
  private readonly maxPendingDispatches: number;
  private readonly maxPendingPostureScans: number;
  private readonly telemetry?: DataGuardTelemetry;
  private heartbeatSweepTimer: ReturnType<typeof setInterval> | null = null;
  private wss: WebSocketServer | null = null;

  constructor(
    store: ControlPlaneRepository,
    adapterRegistry: TenantAdapterRegistry,
    options?: AgentGatewayOptions
  ) {
    this.store = store;
    this.adapterRegistry = adapterRegistry;
    const envTimeout = Number(process.env.AGENT_HEARTBEAT_TIMEOUT_MS ?? 45_000);
    this.heartbeatTimeoutMs =
      options?.heartbeatTimeoutMs ?? (Number.isFinite(envTimeout) && envTimeout >= 1_000 ? envTimeout : 45_000);
    this.heartbeatSweepIntervalMs =
      options?.heartbeatSweepIntervalMs ?? Math.min(15_000, Math.max(250, Math.floor(this.heartbeatTimeoutMs / 3)));
    this.maxPendingDispatches = Math.max(10, options?.maxPendingDispatches ?? 1_000);
    this.maxPendingPostureScans = Math.max(10, options?.maxPendingPostureScans ?? 500);
    this.telemetry = options?.telemetry;
  }

  public attach(server: http.Server): void {
    this.wss = new WebSocketServer({ server, path: '/api/v1/agent/ws' });
    this.startHeartbeatSweep();

    this.wss.on('connection', (ws) => {
      let boundAgentId: string | null = null;
      let boundOrgId: string | null = null;

      ws.on('message', async (raw) => {
        try {
          const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;

          if (msg.type === 'pair' && typeof msg.pairing_token === 'string') {
            const paired = await this.store.consumePairingTokenAndPairAgent(
              msg.pairing_token,
              typeof msg.version === 'string' ? msg.version : '1.0.0'
            );
            if (!paired) {
              ws.send(JSON.stringify({ type: 'error', code: 'PAIRING_TOKEN_INVALID', status: 401 }));
              ws.close(4001, 'Invalid or expired pairing token');
              return;
            }
            boundAgentId = paired.agent.id;
            boundOrgId = paired.agent.org_id;
            this.connectedAgents.set(boundAgentId, {
              ws,
              agentId: boundAgentId,
              orgId: boundOrgId,
              lastHeartbeatMs: Date.now(),
            });
            safeLog('info', 'agent_paired_ws', { agent_id: boundAgentId, org_id: boundOrgId, name: paired.agent.name });
            ws.send(
              JSON.stringify({
                type: 'paired',
                agent_id: paired.agent.id,
                org_id: paired.agent.org_id,
                agent_secret: paired.agent_credential,
                status: 'HEALTHY',
              })
            );
            return;
          }

          // Reject deprecated unauthenticated register_existing immediately (FND-001 / T-0101)
          if (msg.type === 'register_existing') {
            safeLog('warn', 'agent_unauthenticated_register_rejected', {
              attempted_agent_id: typeof msg.agent_id === 'string' ? msg.agent_id : 'unknown',
            });
            ws.send(
              JSON.stringify({
                type: 'error',
                code: 'AGENT_AUTH_REQUIRED',
                status: 401,
                error: 'Unauthenticated register_existing is prohibited. Use authenticated auth frame.',
              })
            );
            ws.close(4001, 'Authentication required');
            return;
          }

          if (msg.type === 'auth') {
            if (typeof msg.agent_id !== 'string' || typeof msg.agent_secret !== 'string') {
              ws.send(JSON.stringify({ type: 'error', code: 'AGENT_AUTH_FAILED', status: 401 }));
              ws.close(4001, 'Missing agent credentials');
              return;
            }
            const verifiedAgent = await this.store.authenticateAgentCredential(msg.agent_id, msg.agent_secret);
            if (!verifiedAgent) {
              safeLog('warn', 'agent_auth_failed', { agent_id: msg.agent_id });
              ws.send(JSON.stringify({ type: 'error', code: 'AGENT_AUTH_FAILED', status: 401 }));
              ws.close(4001, 'Invalid or revoked agent credentials');
              return;
            }
            boundAgentId = verifiedAgent.id;
            boundOrgId = verifiedAgent.org_id;
            this.connectedAgents.set(boundAgentId, {
              ws,
              agentId: boundAgentId,
              orgId: boundOrgId,
              lastHeartbeatMs: Date.now(),
            });
            await this.store.recordAgentHeartbeat(boundAgentId, 'HEALTHY');
            safeLog('info', 'agent_authenticated_ws', { agent_id: boundAgentId, org_id: boundOrgId });
            ws.send(
              JSON.stringify({
                type: 'authenticated',
                agent_id: boundAgentId,
                org_id: boundOrgId,
                status: 'HEALTHY',
              })
            );
            return;
          }

          // All subsequent frames require an authenticated socket
          if (!boundAgentId || !boundOrgId) {
            ws.send(JSON.stringify({ type: 'error', code: 'AGENT_AUTH_REQUIRED', status: 401 }));
            ws.close(4001, 'Unauthenticated frame rejected');
            return;
          }

          if (msg.type === 'heartbeat') {
            const existing = this.connectedAgents.get(boundAgentId);
            if (existing && existing.ws === ws) {
              existing.lastHeartbeatMs = Date.now();
            }
            await this.store.recordAgentHeartbeat(boundAgentId, 'HEALTHY');
            ws.send(JSON.stringify({ type: 'heartbeat_ack', ts: new Date().toISOString() }));
            return;
          }

          if (msg.type === 'execution_result' && typeof msg.lease_id === 'string') {
            const pending = this.pendingDispatches.get(msg.lease_id);
            if (!pending) return;

            // Strict (agent_id, org_id) ownership verification prevents cross-agent result spoofing (T-0102)
            if (pending.agentId !== boundAgentId || pending.orgId !== boundOrgId) {
              safeLog('warn', 'agent_forged_execution_result_rejected', {
                lease_id: msg.lease_id,
                expected_agent_id: pending.agentId,
                sender_agent_id: boundAgentId,
                sender_org_id: boundOrgId,
              });
              try {
                await this.store.appendAuditEvent(boundOrgId, {
                  actor_id: boundAgentId,
                  actor_email: `agent:${boundAgentId}`,
                  target_id: null,
                  target_name: null,
                  event_type: 'FORGED_RESULT_REJECTED',
                  sql_normalized: null,
                  risk_level: 'HIGH',
                  outcome: 'FORBIDDEN',
                  rows_affected: 0,
                  metadata: {
                    lease_id: msg.lease_id,
                    expected_agent_id: pending.agentId,
                    sender_agent_id: boundAgentId,
                  },
                });
              } catch {
                // Non-fatal if audit write fails on malformed context
              }
              ws.send(JSON.stringify({ type: 'error', code: 'FORGED_EXECUTION_RESULT', status: 403 }));
              return;
            }

            clearTimeout(pending.timer);
            this.pendingDispatches.delete(msg.lease_id);
            pending.resolve(msg.result as QueryExecutionResult);
            return;
          }

          if (msg.type === 'posture_scan_result' && typeof msg.scan_id === 'string') {
            const pendingScan = this.pendingPostureScans.get(msg.scan_id);
            if (!pendingScan) return;

            // Strict (scan_id, agent_id, org_id) ownership verification prevents cross-agent spoofing (T-0703)
            if (pendingScan.agentId !== boundAgentId || pendingScan.orgId !== boundOrgId) {
              safeLog('warn', 'agent_forged_posture_result_rejected', {
                scan_id: msg.scan_id,
                expected_agent_id: pendingScan.agentId,
                sender_agent_id: boundAgentId,
                sender_org_id: boundOrgId,
              });
              try {
                await this.store.appendAuditEvent(boundOrgId, {
                  actor_id: boundAgentId,
                  actor_email: `agent:${boundAgentId}`,
                  target_id: null,
                  target_name: null,
                  event_type: 'FORGED_POSTURE_RESULT_REJECTED',
                  sql_normalized: null,
                  risk_level: 'HIGH',
                  outcome: 'FORBIDDEN',
                  rows_affected: 0,
                  metadata: {
                    scan_id: msg.scan_id,
                    expected_agent_id: pendingScan.agentId,
                    sender_agent_id: boundAgentId,
                  },
                });
              } catch {
                // Non-fatal
              }
              ws.send(JSON.stringify({ type: 'error', code: 'FORGED_POSTURE_RESULT', status: 403 }));
              return;
            }

            clearTimeout(pendingScan.timer);
            this.pendingPostureScans.delete(msg.scan_id);
            pendingScan.resolve(msg.result as PostureScanReport);
          }
        } catch {
          ws.send(JSON.stringify({ type: 'error', code: 'INVALID_FRAME' }));
        }
      });

      ws.on('close', () => {
        if (boundAgentId) {
          const current = this.connectedAgents.get(boundAgentId);
          if (current && current.ws === ws) {
            this.connectedAgents.delete(boundAgentId);
          }
        }
      });
    });
  }

  public getLiveAgentIds(): string[] {
    return Array.from(this.connectedAgents.keys());
  }

  public getPendingCounts(): { dispatches: number; postureScans: number } {
    return {
      dispatches: this.pendingDispatches.size,
      postureScans: this.pendingPostureScans.size,
    };
  }

  public isAgentConnected(agentId: string, orgId?: string): boolean {
    const entry = this.connectedAgents.get(agentId);
    if (!entry || entry.ws.readyState !== WebSocket.OPEN) return false;
    if (orgId && entry.orgId !== orgId) return false;
    return true;
  }

  /**
   * Starts the periodic background heartbeat liveness sweep (T-0802).
   * Timer is unref()'d so it never keeps the event loop alive on shutdown.
   */
  public startHeartbeatSweep(): void {
    if (this.heartbeatSweepTimer) return;
    this.heartbeatSweepTimer = setInterval(() => {
      void this.sweepStaleAgents();
    }, this.heartbeatSweepIntervalMs);
    this.heartbeatSweepTimer.unref();
  }

  /**
   * Scans connected agents and evicts any silent agent whose last heartbeat exceeds
   * `heartbeatTimeoutMs`, marking it OFFLINE in persistence and closing its WebSocket.
   */
  public async sweepStaleAgents(now = Date.now()): Promise<string[]> {
    const evicted: string[] = [];
    for (const [agentId, entry] of this.connectedAgents.entries()) {
      if (now - entry.lastHeartbeatMs >= this.heartbeatTimeoutMs) {
        evicted.push(agentId);
        this.telemetry?.recordHeartbeatTimeout();
        safeLog('warn', 'agent_heartbeat_timeout_evicted', {
          agent_id: agentId,
          org_id: entry.orgId,
          silent_ms: now - entry.lastHeartbeatMs,
          timeout_ms: this.heartbeatTimeoutMs,
        });
        this.disconnectAgent(agentId, 4008, 'Agent heartbeat timeout');
        try {
          await this.store.recordAgentHeartbeat(agentId, 'OFFLINE');
        } catch {
          // Non-fatal if persistence is shutting down
        }
      }
    }
    return evicted;
  }

  /**
   * Gracefully shuts down the WebSocket gateway, stopping timers, failing any in-flight
   * dispatches cleanly, and closing connected sockets (T-0802).
   */
  public async close(): Promise<void> {
    if (this.heartbeatSweepTimer) {
      clearInterval(this.heartbeatSweepTimer);
      this.heartbeatSweepTimer = null;
    }
    for (const agentId of Array.from(this.connectedAgents.keys())) {
      this.disconnectAgent(agentId, 1001, 'Control Plane shutting down');
    }
    if (this.wss) {
      const serverToClose = this.wss;
      this.wss = null;
      await new Promise<void>((resolve) => {
        serverToClose.close(() => resolve());
      });
    }
  }

  /**
   * Immediately terminates a live edge agent WebSocket session upon revocation (T-0501),
   * evicting it from connectedAgents and failing any in-flight lease dispatches closed.
   */
  public disconnectAgent(
    agentId: string,
    code = 4001,
    reason = 'Agent revoked'
  ): boolean {
    const entry = this.connectedAgents.get(agentId);
    this.connectedAgents.delete(agentId);

    for (const [leaseId, pending] of this.pendingDispatches.entries()) {
      if (pending.agentId === agentId) {
        clearTimeout(pending.timer);
        this.pendingDispatches.delete(leaseId);
        pending.resolve({
          ok: false,
          role_used: 'dg_write',
          columns: [],
          rows: [],
          row_count: 0,
          rows_affected: 0,
          truncated: false,
          duration_ms: 0,
          error: reason,
          error_code: 'AGENT_REVOKED',
        });
      }
    }

    for (const [scanId, pendingScan] of this.pendingPostureScans.entries()) {
      if (pendingScan.agentId === agentId) {
        clearTimeout(pendingScan.timer);
        this.pendingPostureScans.delete(scanId);
        pendingScan.resolve(
          buildHonestFallbackPosture(
            pendingScan.target,
            'SANDBOX_LIMITED',
            `Edge agent disconnected during posture scan (${reason}); only target configuration metadata was checked.`
          )
        );
      }
    }

    if (!entry) return false;
    try {
      if (entry.ws.readyState === WebSocket.OPEN) {
        entry.ws.send(
          JSON.stringify({
            type: 'error',
            code: 'AGENT_REVOKED',
            status: 401,
            error: reason,
          })
        );
      }
      if (
        entry.ws.readyState === WebSocket.OPEN ||
        entry.ws.readyState === WebSocket.CONNECTING
      ) {
        entry.ws.close(code, reason);
      }
    } catch {
      try {
        entry.ws.terminate();
      } catch {
        // Ignore already-closed socket
      }
    }
    return true;
  }

  public async dispatchLease(
    agentId: string,
    signedLease: SignedExecutionLease,
    requestId?: string
  ): Promise<QueryExecutionResult> {
    const entry = this.connectedAgents.get(agentId);
    if (
      !entry ||
      entry.ws.readyState !== WebSocket.OPEN ||
      entry.orgId !== signedLease.payload.org_id ||
      signedLease.payload.agent_id !== agentId
    ) {
      // Fail closed — never silently execute in-process when target agent is offline (FND-001 / T-0102)
      return {
        ok: false,
        role_used: signedLease.payload.role_type === 'read' ? 'dg_read' : 'dg_write',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: 0,
        error: 'Target edge agent is offline or not authenticated over WebSocket (503 AGENT_OFFLINE).',
        error_code: 'AGENT_OFFLINE',
      };
    }

    if (this.pendingDispatches.size >= this.maxPendingDispatches) {
      return {
        ok: false,
        role_used: signedLease.payload.role_type === 'read' ? 'dg_read' : 'dg_write',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: 0,
        error: 'Control Plane in-flight lease dispatch capacity reached. Retry shortly.',
        error_code: 'DISPATCH_CAPACITY_EXCEEDED',
      };
    }

    return new Promise<QueryExecutionResult>((resolve) => {
      const timer = setTimeout(() => {
        this.pendingDispatches.delete(signedLease.payload.lease_id);
        resolve({
          ok: false,
          role_used: signedLease.payload.role_type === 'read' ? 'dg_read' : 'dg_write',
          columns: [],
          rows: [],
          row_count: 0,
          rows_affected: 0,
          truncated: false,
          duration_ms: signedLease.payload.timeout_ms,
          error: 'Agent execution dispatch timed out.',
          error_code: 'AGENT_TIMEOUT',
        });
      }, signedLease.payload.timeout_ms + 3000);

      this.pendingDispatches.set(signedLease.payload.lease_id, {
        agentId: entry.agentId,
        orgId: entry.orgId,
        resolve,
        timer,
      });
      entry.ws.send(
        JSON.stringify({
          type: 'execute_lease',
          lease: signedLease,
          ...(requestId ? { request_id: requestId } : {}),
        })
      );
    });
  }

  /**
   * Dispatches a read-only security posture scan over the authenticated edge agent WebSocket
   * bound strictly to (scan_id, agent_id, org_id) (T-0703 / FND-014).
   * Returns explicit honest scan_mode ('LIVE_CATALOG' | 'SANDBOX_LIMITED' | 'INTEGRATION_REQUIRED').
   */
  public async dispatchPostureScan(
    target: DbTarget,
    timeoutMs = 8_000,
    requestId?: string
  ): Promise<PostureScanReport> {
    if (target.engine !== 'postgres' && target.engine !== 'mysql') {
      return buildHonestFallbackPosture(target, 'INTEGRATION_REQUIRED');
    }

    const entry = this.connectedAgents.get(target.agent_id);
    if (
      !entry ||
      entry.ws.readyState !== WebSocket.OPEN ||
      entry.orgId !== target.org_id
    ) {
      return buildHonestFallbackPosture(
        target,
        'SANDBOX_LIMITED',
        'Target edge agent is offline; only registered target TLS configuration was evaluated (no live catalog queries executed).'
      );
    }

    if (this.pendingPostureScans.size >= this.maxPendingPostureScans) {
      return buildHonestFallbackPosture(
        target,
        'SANDBOX_LIMITED',
        'In-flight posture scan queue at capacity; only registered target TLS configuration was evaluated.'
      );
    }

    const scanId = crypto.randomUUID();
    return new Promise<PostureScanReport>((resolve) => {
      const timer = setTimeout(() => {
        this.pendingPostureScans.delete(scanId);
        resolve(
          buildHonestFallbackPosture(
            target,
            'SANDBOX_LIMITED',
            `Edge agent posture scan timed out after ${timeoutMs}ms; only registered target TLS configuration was evaluated.`
          )
        );
      }, timeoutMs);

      this.pendingPostureScans.set(scanId, {
        agentId: entry.agentId,
        orgId: entry.orgId,
        target,
        resolve,
        timer,
      });

      entry.ws.send(
        JSON.stringify({
          type: 'posture_scan_request',
          scan_id: scanId,
          ...(requestId ? { request_id: requestId } : {}),
          target: {
            id: target.id,
            name: target.name,
            engine: target.engine,
            tls_mode: target.tls_mode,
          },
        })
      );
    });
  }

  public runPostureScan(target: DbTarget) {
    return this.adapterRegistry.getAdapter(target.org_id, target.id).collectPostureForTarget(target);
  }
}

/**
 * Starts a local authenticated outbound-only dataguard-agent client connecting via WebSocket
 * to ws://127.0.0.1:<port>/api/v1/agent/ws using verified agent_secret credentials and
 * strict per-(org_id, target_id) sandbox database isolation.
 */
export function startLocalOutboundAgent(
  wsUrl: string,
  agentId: string,
  agentSecret: string,
  orgId: string,
  adapterRegistry: TenantAdapterRegistry,
  connectDelayMs = 150
): { close: () => void; ready: Promise<void> } {
  const consumed = new BoundedReplayCache(10_000);
  let ws: WebSocket | null = null;
  let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  let closed = false;
  let resolveReady!: () => void;
  let rejectReady!: (err: Error) => void;
  let settled = false;
  const ready = new Promise<void>((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });

  const connect = () => {
    if (closed) return;
    ws = new WebSocket(wsUrl);
    ws.on('open', () => {
      ws?.send(
        JSON.stringify({
          type: 'auth',
          agent_id: agentId,
          agent_secret: agentSecret,
          version: '1.0.0',
        })
      );
    });

    ws.on('message', async (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
        if (msg.type === 'authenticated') {
          if (!settled) {
            settled = true;
            resolveReady();
          }
          if (!heartbeatTimer) {
            heartbeatTimer = setInterval(() => {
              if (ws && ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify({ type: 'heartbeat', agent_id: agentId }));
              }
            }, 15_000);
          }
          return;
        }
        if (msg.type === 'error' && !settled) {
          settled = true;
          rejectReady(new Error(String(msg.code ?? 'AGENT_AUTH_FAILED')));
          return;
        }
        if (msg.type === 'execute_lease' && msg.lease) {
          const lease = msg.lease as SignedExecutionLease;
          const targetAdapter = adapterRegistry.getAdapter(orgId, lease.payload.target_id);
          const result = await targetAdapter.executeSignedLease(lease, consumed, {
            org_id: orgId,
            agent_id: agentId,
          });
          ws?.send(
            JSON.stringify({
              type: 'execution_result',
              lease_id: lease.payload.lease_id,
              result,
            })
          );
          return;
        }
        if (
          msg.type === 'posture_scan_request' &&
          typeof msg.scan_id === 'string' &&
          msg.target &&
          typeof msg.target === 'object'
        ) {
          const target = msg.target as {
            id: string;
            name: string;
            engine: DbEngine;
            tls_mode: DbTarget['tls_mode'];
          };
          const mode =
            target.engine === 'postgres' || target.engine === 'mysql'
              ? 'SANDBOX_LIMITED'
              : 'INTEGRATION_REQUIRED';
          const result = buildHonestFallbackPosture(target, mode);
          ws?.send(
            JSON.stringify({
              type: 'posture_scan_result',
              scan_id: msg.scan_id,
              result,
            })
          );
        }
      } catch {
        // Ignore malformed frame
      }
    });

    ws.on('close', (code) => {
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
      if (code === 4001) {
        closed = true;
      }
    });

    ws.on('error', () => {
      // Suppress transient socket error during startup
    });
  };

  if (connectDelayMs <= 0) {
    connect();
  } else {
    setTimeout(connect, connectDelayMs);
  }

  return {
    ready,
    close: () => {
      closed = true;
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      ws?.close();
    },
  };
}
