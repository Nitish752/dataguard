import crypto from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
import {
  getActiveLeaseKeyId,
  hashPassword,
  sha256Hex,
  signExecutionLease,
  verifyExecutionLease,
  verifyPassword,
  verifySecretHash,
} from '../security.ts';
import { DEFAULT_PROD_POLICY } from '../sqlPolicyEngine.ts';
import {
  ConflictError,
  ForbiddenError,
  GoneError,
  PLAN_LIMITS,
  TenantIsolationError,
} from '../store.ts';
import type {
  Agent,
  ApprovalRecord,
  AuditEvent,
  DbEngine,
  DbTarget,
  EnvironmentType,
  ExecutionLeasePayload,
  Organization,
  PlanCode,
  Policy,
  PolicyRules,
  PostureFinding,
  QueryExecutionResult,
  QueryRequest,
  RiskCategory,
  RiskLevel,
  Role,
  SignedExecutionLease,
  Subscription,
  User,
  Workspace,
} from '../types.ts';
import {
  AUDIT_GENESIS_HASH,
  canonicalizeAuditMetadata,
  computeCanonicalAuditHash,
  type AuditChainVerification,
  type ControlPlaneRepository,
  type DevPersonaRecord,
  type StorageMode,
  type TeamMemberRecord,
} from './repository.ts';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function toIso(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  return String(val);
}

function toNullableIso(val: unknown): string | null {
  if (val === null || val === undefined) return null;
  return toIso(val);
}

/**
 * Canonical PostgreSQL 16 Control Plane Repository (Phase 2 / T-0201, T-0204, T-0205 / ADR-002).
 *
 * Security Invariants:
 * 1. Connects strictly as non-superuser `dataguard_app` (`NOBYPASSRLS`).
 * 2. Every tenant-scoped operation runs inside `withTenantTransaction(orgId)` which executes
 *    `BEGIN; SELECT set_config('app.current_tenant_id', $1, true); ... COMMIT;`
 *    so connection-pool tenant context is strictly transaction-scoped and NEVER leaks across pooled queries.
 * 3. Pre-auth and edge-agent handshake paths invoke tightly scoped `SECURITY DEFINER` SQL functions.
 * 4. All SQL queries use strictly parameterized `$1..$N` bindings.
 */
export class PostgresControlPlaneStore implements ControlPlaneRepository {
  public readonly storageMode: StorageMode = 'postgres';
  public readonly pool: Pool;

  constructor(connectionString: string, poolOptions?: { max?: number }) {
    this.pool = new Pool({
      connectionString,
      max: poolOptions?.max ?? Number(process.env.PG_POOL_MAX ?? 15),
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
  }

  private assertTenantId(tenantId: string | null | undefined): string | null {
    if (!tenantId || !UUID_REGEX.test(tenantId)) return null;
    return tenantId;
  }

  private requireWriteTenantId(tenantId: string | null | undefined): string {
    const valid = this.assertTenantId(tenantId);
    if (!valid) {
      throw new TenantIsolationError();
    }
    return valid;
  }

  /**
   * Executes a callback inside a PostgreSQL transaction bound strictly to `app.current_tenant_id`
   * via transaction-local `set_config(..., true)` (PG-RLS-05..08).
   */
  public async withTenantTransaction<T>(
    tenantId: string,
    fn: (client: PoolClient) => Promise<T>
  ): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tenantId]);
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  public async ping(): Promise<boolean> {
    const res = await this.pool.query<{ ok: number }>('SELECT 1 AS ok');
    return res.rows[0]?.ok === 1;
  }

  public async close(): Promise<void> {
    await this.pool.end();
  }

  public getSeededAgentCredential(_agentId: string): string | undefined {
    // PostgreSQL runtime uses real paired agents rather than in-memory seeded dev credentials.
    return undefined;
  }

  // --- Pre-Auth & Membership Resolution (via scoped SECURITY DEFINER functions) ---
  public async listDevPersonas(): Promise<DevPersonaRecord[]> {
    const res = await this.pool.query<DevPersonaRecord>('SELECT * FROM dg_auth_list_dev_personas()');
    return res.rows;
  }

  public async getMembershipForUser(
    userId: string,
    orgId: string
  ): Promise<DevPersonaRecord | null> {
    if (!UUID_REGEX.test(userId) || !UUID_REGEX.test(orgId)) return null;
    const res = await this.pool.query<DevPersonaRecord>(
      'SELECT * FROM dg_auth_get_membership($1::uuid, $2::uuid)',
      [userId, orgId]
    );
    return res.rows[0] ?? null;
  }

  public async registerUserAndOrg(params: {
    email: string;
    full_name: string;
    password: string;
    org_name: string;
  }): Promise<{ user: User; org: Organization; workspace: Workspace; role: Role }> {
    const slugBase = params.org_name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');
    const slug = `${slugBase || 'org'}-${crypto.randomBytes(2).toString('hex')}`;

    try {
      const res = await this.pool.query<{
        user_id: string;
        org_id: string;
        workspace_id: string;
        created_at: Date;
      }>(
        `SELECT * FROM dg_auth_register_org_owner($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)`,
        [
          params.email.toLowerCase(),
          params.full_name,
          hashPassword(params.password),
          params.org_name,
          slug,
          JSON.stringify(DEFAULT_PROD_POLICY),
          PLAN_LIMITS.free.maxConnections,
          PLAN_LIMITS.free.maxUsers,
          PLAN_LIMITS.free.retentionDays,
        ]
      );
      const row = res.rows[0];
      const now = toIso(row.created_at);

      await this.appendAuditEvent(row.org_id, {
        actor_id: row.user_id,
        actor_email: params.email.toLowerCase(),
        target_id: null,
        target_name: null,
        event_type: 'ORG_CREATED',
        sql_normalized: null,
        risk_level: null,
        outcome: 'SUCCESS',
        rows_affected: 0,
        metadata: { org_name: params.org_name, plan_tier: 'free' },
      });

      return {
        user: {
          id: row.user_id,
          external_auth_id: null,
          email: params.email.toLowerCase(),
          full_name: params.full_name,
          created_at: now,
        },
        org: {
          id: row.org_id,
          name: params.org_name,
          slug,
          plan_tier: 'free',
          stripe_customer_id: null,
          created_at: now,
        },
        workspace: {
          id: row.workspace_id,
          org_id: row.org_id,
          name: 'production',
          environment_type: 'prod',
          created_at: now,
        },
        role: 'owner',
      };
    } catch (err) {
      if (err instanceof Error && err.message.includes('EMAIL_EXISTS')) {
        throw new ConflictError('EMAIL_EXISTS', 'An account with this email already exists.');
      }
      throw err;
    }
  }

  public async authenticatePasswordUser(
    email: string,
    password: string
  ): Promise<DevPersonaRecord | null> {
    const res = await this.pool.query<DevPersonaRecord & { password_hash: string | null }>(
      'SELECT * FROM dg_auth_lookup_user_by_email($1)',
      [email]
    );
    const row = res.rows[0];
    if (!row || !row.password_hash) return null;
    if (!verifyPassword(password, row.password_hash)) return null;
    return {
      user_id: row.user_id,
      email: row.email,
      full_name: row.full_name,
      org_id: row.org_id,
      org_name: row.org_name,
      role: row.role,
    };
  }

  public async lookupUserByEmailForAudit(email: string): Promise<DevPersonaRecord | null> {
    const res = await this.pool.query<DevPersonaRecord & { password_hash: string | null }>(
      'SELECT * FROM dg_auth_lookup_user_by_email($1)',
      [email]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      user_id: row.user_id,
      email: row.email,
      full_name: row.full_name,
      org_id: row.org_id,
      org_name: row.org_name,
      role: row.role,
    };
  }

  // --- Tenant-Scoped Organization & Workspaces (FORCE RLS) ---
  public async getOrganization(tenantId: string | null | undefined): Promise<Organization | null> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return null;
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query(
        'SELECT id, name, slug, plan_tier, stripe_customer_id, created_at FROM organizations WHERE id = $1',
        [tid]
      );
      const r = res.rows[0];
      if (!r) return null;
      return {
        id: r.id,
        name: r.name,
        slug: r.slug,
        plan_tier: r.plan_tier as PlanCode,
        stripe_customer_id: r.stripe_customer_id,
        created_at: toIso(r.created_at),
      };
    });
  }

  public async listWorkspaces(tenantId: string | null | undefined): Promise<Workspace[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query(
        'SELECT id, org_id, name, environment_type, created_at FROM workspaces ORDER BY created_at ASC'
      );
      return res.rows.map((r) => ({
        id: r.id,
        org_id: r.org_id,
        name: r.name,
        environment_type: r.environment_type as EnvironmentType,
        created_at: toIso(r.created_at),
      }));
    });
  }

  public async createWorkspace(
    tenantId: string | null | undefined,
    name: string,
    environment_type: EnvironmentType
  ): Promise<Workspace> {
    const tid = this.requireWriteTenantId(tenantId);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    return this.withTenantTransaction(tid, async (client) => {
      await client.query(
        'INSERT INTO workspaces (id, org_id, name, environment_type, created_at) VALUES ($1, $2, $3, $4, $5)',
        [id, tid, name, environment_type, now]
      );
      await client.query(
        'INSERT INTO policies (id, org_id, workspace_id, name, rules_jsonb, is_active, created_at) VALUES ($1, $2, $3, $4, $5::jsonb, TRUE, $6)',
        [crypto.randomUUID(), tid, id, `${name} Default Policy`, JSON.stringify(DEFAULT_PROD_POLICY), now]
      );
      return { id, org_id: tid, name, environment_type, created_at: now };
    });
  }

  public async listTeamMembers(tenantId: string | null | undefined): Promise<TeamMemberRecord[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query(
        `
        SELECT m.id AS membership_id, u.id AS user_id, u.email, u.full_name, m.role, m.created_at
        FROM memberships m
        JOIN users u ON u.id = m.user_id
        ORDER BY m.created_at ASC
        `
      );
      return res.rows.map((r) => ({
        membership_id: r.membership_id,
        user_id: r.user_id,
        email: r.email,
        full_name: r.full_name,
        role: r.role as Role,
        created_at: toIso(r.created_at),
      }));
    });
  }

  // --- Agents & Pairing Tokens ---
  public async listAgents(
    tenantId: string | null | undefined,
    workspaceId?: string
  ): Promise<Agent[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const res = workspaceId
        ? await client.query(
            'SELECT id, org_id, workspace_id, name, status, last_heartbeat_at, version, created_at FROM agents WHERE workspace_id = $1 ORDER BY created_at DESC',
            [workspaceId]
          )
        : await client.query(
            'SELECT id, org_id, workspace_id, name, status, last_heartbeat_at, version, created_at FROM agents ORDER BY created_at DESC'
          );
      return res.rows.map((r) => ({
        id: r.id,
        org_id: r.org_id,
        workspace_id: r.workspace_id,
        name: r.name,
        status: r.status as Agent['status'],
        last_heartbeat_at: toNullableIso(r.last_heartbeat_at),
        version: r.version,
        created_at: toIso(r.created_at),
      }));
    });
  }

  public async createPairingToken(
    tenantId: string | null | undefined,
    workspaceId: string,
    agentName: string,
    createdBy: string,
    ttlMinutes = 15
  ): Promise<{ token: string; token_id: string; expires_at: string; agent_name: string }> {
    const tid = this.requireWriteTenantId(tenantId);
    return this.withTenantTransaction(tid, async (client) => {
      const ws = await client.query('SELECT id FROM workspaces WHERE id = $1', [workspaceId]);
      if (ws.rows.length === 0) {
        throw new ForbiddenError('WORKSPACE_NOT_FOUND', 'Workspace does not belong to active tenant.');
      }

      const rawToken = `dg_pair_${crypto.randomBytes(24).toString('hex')}`;
      const tokenHash = sha256Hex(rawToken);
      const id = crypto.randomUUID();
      const now = new Date();
      const expiresAt = new Date(now.getTime() + ttlMinutes * 60_000).toISOString();

      await client.query(
        `INSERT INTO pairing_tokens (id, org_id, workspace_id, agent_name, token_hash, expires_at, consumed_at, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8)`,
        [id, tid, workspaceId, agentName, tokenHash, expiresAt, createdBy, now.toISOString()]
      );

      return { token: rawToken, token_id: id, expires_at: expiresAt, agent_name: agentName };
    });
  }

  public async consumePairingTokenAndPairAgent(
    rawToken: string,
    version = '1.0.0'
  ): Promise<{ agent: Agent; agent_credential: string } | null> {
    const tokenHash = sha256Hex(rawToken);
    const agentCredential = `dg_agent_${crypto.randomBytes(24).toString('hex')}`;
    const agentId = crypto.randomUUID();
    const res = await this.pool.query(
      'SELECT * FROM dg_agent_consume_pairing_token($1, $2::uuid, $3, $4)',
      [tokenHash, agentId, sha256Hex(agentCredential), version]
    );
    const r = res.rows[0];
    if (!r) return null;
    return {
      agent: {
        id: r.id,
        org_id: r.org_id,
        workspace_id: r.workspace_id,
        name: r.name,
        status: r.status as Agent['status'],
        last_heartbeat_at: toNullableIso(r.last_heartbeat_at),
        version: r.version,
        created_at: toIso(r.created_at),
      },
      agent_credential: agentCredential,
    };
  }

  public async authenticateAgentCredential(
    agentId: string,
    agentSecret: string
  ): Promise<Agent | null> {
    if (!agentId || !agentSecret || !UUID_REGEX.test(agentId)) return null;
    const res = await this.pool.query('SELECT * FROM dg_agent_lookup_for_auth($1::uuid)', [
      agentId,
    ]);
    const r = res.rows[0];
    if (!r) return null;
    if (r.status === 'REVOKED') return null;
    if (!verifySecretHash(agentSecret, String(r.token_hash))) return null;
    return {
      id: r.id,
      org_id: r.org_id,
      workspace_id: r.workspace_id,
      name: r.name,
      status: r.status as Agent['status'],
      last_heartbeat_at: toNullableIso(r.last_heartbeat_at),
      version: r.version,
      created_at: toIso(r.created_at),
    };
  }

  public async recordAgentHeartbeat(
    agentId: string,
    status: Agent['status'] = 'HEALTHY'
  ): Promise<void> {
    if (!UUID_REGEX.test(agentId)) return;
    await this.pool.query('SELECT dg_agent_record_heartbeat($1::uuid, $2)', [agentId, status]);
  }

  public async revokeAgent(tenantId: string | null | undefined, agentId: string): Promise<Agent> {
    const tid = this.requireWriteTenantId(tenantId);
    if (!UUID_REGEX.test(agentId)) {
      throw new ForbiddenError('AGENT_NOT_FOUND', 'Edge agent not found in active tenant.');
    }
    return this.withTenantTransaction(tid, async (client) => {
      const invalidatedHash = sha256Hex(`REVOKED_${crypto.randomBytes(24).toString('hex')}`);
      const res = await client.query(
        `UPDATE agents
         SET status = 'REVOKED', token_hash = $1
         WHERE id = $2
         RETURNING id, org_id, workspace_id, name, status, last_heartbeat_at, version, created_at`,
        [invalidatedHash, agentId]
      );
      const r = res.rows[0];
      if (!r) {
        throw new ForbiddenError('AGENT_NOT_FOUND', 'Edge agent not found in active tenant.');
      }
      return {
        id: r.id,
        org_id: r.org_id,
        workspace_id: r.workspace_id,
        name: r.name,
        status: r.status as Agent['status'],
        last_heartbeat_at: toNullableIso(r.last_heartbeat_at),
        version: r.version,
        created_at: toIso(r.created_at),
      };
    });
  }

  // --- Database Targets ---
  public async listTargets(
    tenantId: string | null | undefined,
    workspaceId?: string
  ): Promise<DbTarget[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const res = workspaceId
        ? await client.query(
            'SELECT * FROM db_targets WHERE workspace_id = $1 ORDER BY created_at DESC',
            [workspaceId]
          )
        : await client.query('SELECT * FROM db_targets ORDER BY created_at DESC');
      return res.rows.map((r) => ({
        id: r.id,
        org_id: r.org_id,
        workspace_id: r.workspace_id,
        agent_id: r.agent_id,
        name: r.name,
        engine: r.engine as DbEngine,
        host_label: r.host_label,
        read_role_ref: r.read_role_ref,
        write_role_ref: r.write_role_ref,
        tls_mode: r.tls_mode as DbTarget['tls_mode'],
        created_at: toIso(r.created_at),
      }));
    });
  }

  public async getTarget(
    tenantId: string | null | undefined,
    targetId: string
  ): Promise<DbTarget | null> {
    const tid = this.assertTenantId(tenantId);
    if (!tid || !UUID_REGEX.test(targetId)) return null;
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query('SELECT * FROM db_targets WHERE id = $1', [targetId]);
      const r = res.rows[0];
      if (!r) return null;
      return {
        id: r.id,
        org_id: r.org_id,
        workspace_id: r.workspace_id,
        agent_id: r.agent_id,
        name: r.name,
        engine: r.engine as DbEngine,
        host_label: r.host_label,
        read_role_ref: r.read_role_ref,
        write_role_ref: r.write_role_ref,
        tls_mode: r.tls_mode as DbTarget['tls_mode'],
        created_at: toIso(r.created_at),
      };
    });
  }

  public async createTarget(
    tenantId: string | null | undefined,
    params: {
      workspace_id: string;
      agent_id: string;
      name: string;
      engine: DbEngine;
      host_label: string;
      read_role_ref: string;
      write_role_ref: string;
      tls_mode: DbTarget['tls_mode'];
    }
  ): Promise<DbTarget> {
    const tid = this.requireWriteTenantId(tenantId);
    return this.withTenantTransaction(tid, async (client) => {
      const subRes = await client.query('SELECT plan_code, max_connections FROM subscriptions WHERE org_id = $1', [tid]);
      const cntRes = await client.query<{ cnt: string }>('SELECT COUNT(*)::text AS cnt FROM db_targets');
      const sub = subRes.rows[0];
      if (sub && Number(cntRes.rows[0]?.cnt ?? 0) >= Number(sub.max_connections)) {
        throw new ForbiddenError(
          'PLAN_CONNECTION_LIMIT_REACHED',
          `Plan '${sub.plan_code}' allows at most ${sub.max_connections} database targets. Upgrade subscription to add more targets.`
        );
      }

      const agentRes = await client.query('SELECT id FROM agents WHERE id = $1', [params.agent_id]);
      if (agentRes.rows.length === 0) {
        throw new ForbiddenError('AGENT_NOT_FOUND', 'Selected agent does not belong to active tenant.');
      }

      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      await client.query(
        `INSERT INTO db_targets (id, org_id, workspace_id, agent_id, name, engine, host_label, read_role_ref, write_role_ref, tls_mode, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [
          id,
          tid,
          params.workspace_id,
          params.agent_id,
          params.name,
          params.engine,
          params.host_label,
          params.read_role_ref,
          params.write_role_ref,
          params.tls_mode,
          now,
        ]
      );
      return { id, org_id: tid, ...params, created_at: now };
    });
  }

  // --- Policies ---
  public async listPolicies(
    tenantId: string | null | undefined,
    workspaceId?: string
  ): Promise<Policy[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const res = workspaceId
        ? await client.query(
            'SELECT * FROM policies WHERE workspace_id = $1 ORDER BY created_at DESC',
            [workspaceId]
          )
        : await client.query('SELECT * FROM policies ORDER BY created_at DESC');
      return res.rows.map((r) => ({
        id: r.id,
        org_id: r.org_id,
        workspace_id: r.workspace_id,
        name: r.name,
        rules: (typeof r.rules_jsonb === 'string' ? JSON.parse(r.rules_jsonb) : r.rules_jsonb) as PolicyRules,
        is_active: Boolean(r.is_active),
        created_at: toIso(r.created_at),
      }));
    });
  }

  public async getActivePolicyForWorkspace(
    tenantId: string | null | undefined,
    workspaceId: string
  ): Promise<PolicyRules> {
    const policies = await this.listPolicies(tenantId, workspaceId);
    const active = policies.find((p) => p.is_active);
    return active ? active.rules : DEFAULT_PROD_POLICY;
  }

  public async updatePolicyRules(
    tenantId: string | null | undefined,
    policyId: string,
    rules: PolicyRules
  ): Promise<Policy | null> {
    const tid = this.requireWriteTenantId(tenantId);
    if (!UUID_REGEX.test(policyId)) return null;
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query(
        'UPDATE policies SET rules_jsonb = $1::jsonb WHERE id = $2 RETURNING *',
        [JSON.stringify(rules), policyId]
      );
      const r = res.rows[0];
      if (!r) return null;
      return {
        id: r.id,
        org_id: r.org_id,
        workspace_id: r.workspace_id,
        name: r.name,
        rules: (typeof r.rules_jsonb === 'string' ? JSON.parse(r.rules_jsonb) : r.rules_jsonb) as PolicyRules,
        is_active: Boolean(r.is_active),
        created_at: toIso(r.created_at),
      };
    });
  }

  // --- Query Requests, Approvals & Execution Leases ---
  private mapQueryRequestRow(r: Record<string, unknown>): QueryRequest {
    const summaryRaw = r.execution_summary_jsonb;
    const summary =
      summaryRaw === null || summaryRaw === undefined
        ? null
        : typeof summaryRaw === 'string'
        ? (JSON.parse(summaryRaw) as QueryExecutionResult)
        : (summaryRaw as QueryExecutionResult);
    return {
      id: String(r.id),
      org_id: String(r.org_id),
      workspace_id: String(r.workspace_id),
      target_id: String(r.target_id),
      target_name: r.target_name ? String(r.target_name) : undefined,
      requester_id: String(r.requester_id),
      requester_email: r.requester_email ? String(r.requester_email) : undefined,
      requester_name: r.requester_name ? String(r.requester_name) : undefined,
      sql_text: String(r.sql_text),
      sql_normalized: String(r.sql_normalized),
      ast_hash: String(r.ast_hash),
      risk_level: r.risk_level as RiskLevel,
      risk_category: r.risk_category as RiskCategory,
      policy_decision: r.policy_decision as 'ALLOW' | 'REQUIRE_APPROVAL' | 'BLOCK',
      required_approvals: Number(r.required_approvals ?? 0),
      approval_count: Number(r.approval_count ?? 0),
      status: r.status as QueryRequest['status'],
      justification: String(r.justification ?? ''),
      ticket_ref: r.ticket_ref ? String(r.ticket_ref) : null,
      expires_at: toIso(r.expires_at),
      created_at: toIso(r.created_at),
      executed_at: toNullableIso(r.executed_at),
      execution_summary: summary,
      lease_id: r.lease_id ? String(r.lease_id) : null,
    };
  }

  private async fetchQueryRequestInTx(
    client: PoolClient,
    requestId: string
  ): Promise<QueryRequest | null> {
    const res = await client.query(
      `
      SELECT qr.*, t.name AS target_name, u.email AS requester_email, u.full_name AS requester_name,
        (SELECT COUNT(*) FROM approvals a WHERE a.request_id = qr.id AND a.decision = 'approved') AS approval_count
      FROM query_requests qr
      JOIN db_targets t ON t.id = qr.target_id
      JOIN users u ON u.id = qr.requester_id
      WHERE qr.id = $1
      `,
      [requestId]
    );
    return res.rows[0] ? this.mapQueryRequestRow(res.rows[0]) : null;
  }

  public async createQueryRequest(
    tenantId: string | null | undefined,
    params: {
      workspace_id: string;
      target_id: string;
      requester_id: string;
      sql_text: string;
      sql_normalized: string;
      ast_hash: string;
      risk_level: RiskLevel;
      risk_category: RiskCategory;
      policy_decision: 'ALLOW' | 'REQUIRE_APPROVAL' | 'BLOCK';
      required_approvals: number;
      status: QueryRequest['status'];
      justification: string;
      ticket_ref: string | null;
      ttl_minutes: number;
    }
  ): Promise<QueryRequest> {
    const tid = this.requireWriteTenantId(tenantId);
    const id = crypto.randomUUID();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + params.ttl_minutes * 60_000).toISOString();

    return this.withTenantTransaction(tid, async (client) => {
      await client.query(
        `
        INSERT INTO query_requests (
          id, org_id, workspace_id, target_id, requester_id, sql_text, sql_normalized,
          ast_hash, risk_level, risk_category, policy_decision, required_approvals,
          status, justification, ticket_ref, expires_at, created_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
        `,
        [
          id,
          tid,
          params.workspace_id,
          params.target_id,
          params.requester_id,
          params.sql_text,
          params.sql_normalized,
          params.ast_hash,
          params.risk_level,
          params.risk_category,
          params.policy_decision,
          params.required_approvals,
          params.status,
          params.justification,
          params.ticket_ref,
          expiresAt,
          now.toISOString(),
        ]
      );
      return (await this.fetchQueryRequestInTx(client, id))!;
    });
  }

  public async getQueryRequest(
    tenantId: string | null | undefined,
    requestId: string
  ): Promise<QueryRequest | null> {
    const tid = this.assertTenantId(tenantId);
    if (!tid || !UUID_REGEX.test(requestId)) return null;
    return this.withTenantTransaction(tid, (client) => this.fetchQueryRequestInTx(client, requestId));
  }

  public async listQueryRequests(
    tenantId: string | null | undefined,
    statusFilter?: string
  ): Promise<QueryRequest[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const base = `
        SELECT qr.*, t.name AS target_name, u.email AS requester_email, u.full_name AS requester_name,
          (SELECT COUNT(*) FROM approvals a WHERE a.request_id = qr.id AND a.decision = 'approved') AS approval_count
        FROM query_requests qr
        JOIN db_targets t ON t.id = qr.target_id
        JOIN users u ON u.id = qr.requester_id
      `;
      const res =
        statusFilter && statusFilter !== 'all'
          ? await client.query(`${base} WHERE qr.status = $1 ORDER BY qr.created_at DESC`, [
              statusFilter,
            ])
          : await client.query(`${base} ORDER BY qr.created_at DESC`);
      return res.rows.map((r) => this.mapQueryRequestRow(r));
    });
  }

  public async listApprovalsForRequest(
    tenantId: string | null | undefined,
    requestId: string
  ): Promise<ApprovalRecord[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid || !UUID_REGEX.test(requestId)) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query(
        `
        SELECT a.*, u.full_name AS approver_name, u.email AS approver_email
        FROM approvals a
        JOIN users u ON u.id = a.approver_id
        WHERE a.request_id = $1
        ORDER BY a.decided_at ASC
        `,
        [requestId]
      );
      return res.rows.map((r) => ({
        id: r.id,
        org_id: r.org_id,
        request_id: r.request_id,
        approver_id: r.approver_id,
        approver_name: r.approver_name,
        approver_email: r.approver_email,
        decision: r.decision as 'approved' | 'rejected',
        comment: r.comment,
        decided_at: toIso(r.decided_at),
      }));
    });
  }

  public async decideQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    approverId: string,
    decision: 'approved' | 'rejected',
    comment: string
  ): Promise<{ request: QueryRequest; approval: ApprovalRecord; lease?: SignedExecutionLease }> {
    const tid = this.requireWriteTenantId(tenantId);
    return this.withTenantTransaction(tid, async (client) => {
      const req = await this.fetchQueryRequestInTx(client, requestId);
      if (!req) {
        throw new ForbiddenError('REQUEST_NOT_FOUND', 'Query request not found in active tenant.');
      }
      if (req.requester_id === approverId) {
        throw new ForbiddenError(
          'SELF_APPROVAL_FORBIDDEN',
          'Separation of duties violation: requester cannot approve or reject their own query request.'
        );
      }
      if (req.status !== 'pending') {
        throw new ConflictError(
          'REQUEST_NOT_PENDING',
          `Query request is already in '${req.status}' state.`
        );
      }
      if (new Date(req.expires_at).getTime() <= Date.now()) {
        await client.query("UPDATE query_requests SET status = 'expired' WHERE id = $1", [
          requestId,
        ]);
        throw new ConflictError('REQUEST_EXPIRED', 'Query request has expired.');
      }

      const approvalId = crypto.randomUUID();
      const now = new Date().toISOString();

      await client.query(
        'INSERT INTO approvals (id, org_id, request_id, approver_id, decision, comment, decided_at) VALUES ($1, $2, $3, $4, $5, $6, $7)',
        [approvalId, tid, requestId, approverId, decision, comment, now]
      );

      let lease: SignedExecutionLease | undefined;

      if (decision === 'rejected') {
        await client.query("UPDATE query_requests SET status = 'rejected' WHERE id = $1", [
          requestId,
        ]);
      } else {
        const cntRes = await client.query<{ cnt: string }>(
          "SELECT COUNT(*)::text AS cnt FROM approvals WHERE request_id = $1 AND decision = 'approved'",
          [requestId]
        );
        if (Number(cntRes.rows[0]?.cnt ?? 0) >= Math.max(1, req.required_approvals)) {
          const policyRes = await client.query(
            'SELECT rules_jsonb FROM policies WHERE workspace_id = $1 AND is_active = TRUE ORDER BY created_at DESC LIMIT 1',
            [req.workspace_id]
          );
          const policy: PolicyRules = policyRes.rows[0]
            ? ((typeof policyRes.rows[0].rules_jsonb === 'string'
                ? JSON.parse(policyRes.rows[0].rules_jsonb)
                : policyRes.rows[0].rules_jsonb) as PolicyRules)
            : DEFAULT_PROD_POLICY;

          const targetRes = await client.query('SELECT * FROM db_targets WHERE id = $1', [
            req.target_id,
          ]);
          const target = targetRes.rows[0];
          const approversRes = await client.query<{ approver_id: string }>(
            "SELECT DISTINCT approver_id FROM approvals WHERE request_id = $1 AND decision = 'approved' ORDER BY approver_id ASC",
            [requestId]
          );

          const leaseId = crypto.randomUUID();
          const leaseExpires = new Date(
            Date.now() + policy.lease_ttl_minutes * 60_000
          ).toISOString();
          const payload: ExecutionLeasePayload = {
            schema_version: '2',
            key_id: getActiveLeaseKeyId(),
            lease_id: leaseId,
            nonce: crypto.randomBytes(16).toString('hex'),
            org_id: tid,
            agent_id: target.agent_id,
            request_id: req.id,
            target_id: req.target_id,
            target_name: target.name,
            requester_id: req.requester_id,
            approver_ids: approversRes.rows.map((a) => a.approver_id),
            dialect: target.engine === 'mysql' ? 'mysql' : 'postgres',
            role_type: req.risk_category === 'READ' ? 'read' : 'write',
            sql: req.sql_text,
            sql_sha256: sha256Hex(req.sql_text),
            ast_hash: req.ast_hash,
            timeout_ms: policy.statement_timeout_ms,
            max_rows: policy.max_rows,
            issued_at: now,
            expires_at: leaseExpires,
          };
          const signature = signExecutionLease(payload);
          lease = { payload, signature };

          await client.query(
            `INSERT INTO execution_leases (lease_id, org_id, request_id, target_id, role_type, payload_jsonb, signature, issued_at, expires_at, consumed_at)
             VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, NULL)`,
            [
              leaseId,
              tid,
              req.id,
              req.target_id,
              payload.role_type,
              JSON.stringify(payload),
              signature,
              now,
              leaseExpires,
            ]
          );
          await client.query(
            "UPDATE query_requests SET status = 'approved', lease_id = $1 WHERE id = $2",
            [leaseId, requestId]
          );
        }
      }

      const updatedReq = (await this.fetchQueryRequestInTx(client, requestId))!;
      return {
        request: updatedReq,
        approval: {
          id: approvalId,
          org_id: tid,
          request_id: requestId,
          approver_id: approverId,
          decision,
          comment,
          decided_at: now,
        },
        lease,
      };
    });
  }

  public async revokeQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    _revokerId: string,
    _reason: string
  ): Promise<{ request: QueryRequest; lease_revoked: boolean }> {
    const tid = this.requireWriteTenantId(tenantId);
    if (!UUID_REGEX.test(requestId)) {
      throw new ForbiddenError('REQUEST_NOT_FOUND', 'Query request not found in active tenant.');
    }
    return this.withTenantTransaction(tid, async (client) => {
      const req = await this.fetchQueryRequestInTx(client, requestId);
      if (!req) {
        throw new ForbiddenError('REQUEST_NOT_FOUND', 'Query request not found in active tenant.');
      }
      if (req.status !== 'pending' && req.status !== 'approved') {
        throw new ConflictError(
          'REQUEST_NOT_REVOCABLE',
          `Query request in '${req.status}' state cannot be revoked.`
        );
      }
      const reqRes = await client.query(
        "UPDATE query_requests SET status = 'revoked' WHERE id = $1 AND status IN ('pending', 'approved')",
        [requestId]
      );
      if ((reqRes.rowCount ?? 0) !== 1) {
        throw new ConflictError(
          'REQUEST_NOT_REVOCABLE',
          'Query request state changed concurrently and cannot be revoked.'
        );
      }
      const leaseRes = await client.query(
        'UPDATE execution_leases SET revoked_at = now() WHERE request_id = $1 AND consumed_at IS NULL AND revoked_at IS NULL',
        [requestId]
      );
      const updatedReq = (await this.fetchQueryRequestInTx(client, requestId))!;
      return {
        request: updatedReq,
        lease_revoked: (leaseRes.rowCount ?? 0) > 0,
      };
    });
  }

  public async issueReadLease(
    tenantId: string | null | undefined,
    requestId: string,
    requesterId: string,
    target: DbTarget,
    sql: string,
    astHash: string,
    policy: PolicyRules
  ): Promise<SignedExecutionLease> {
    const tid = this.requireWriteTenantId(tenantId);
    const leaseId = crypto.randomUUID();
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    const payload: ExecutionLeasePayload = {
      schema_version: '2',
      key_id: getActiveLeaseKeyId(),
      lease_id: leaseId,
      nonce: crypto.randomBytes(16).toString('hex'),
      org_id: tid,
      agent_id: target.agent_id,
      request_id: requestId,
      target_id: target.id,
      target_name: target.name,
      requester_id: requesterId,
      approver_ids: [],
      dialect: target.engine === 'mysql' ? 'mysql' : 'postgres',
      role_type: 'read',
      sql,
      sql_sha256: sha256Hex(sql),
      ast_hash: astHash,
      timeout_ms: policy.statement_timeout_ms,
      max_rows: policy.max_rows,
      issued_at: now,
      expires_at: expiresAt,
    };
    const signature = signExecutionLease(payload);

    await this.withTenantTransaction(tid, async (client) => {
      await client.query(
        `INSERT INTO execution_leases (lease_id, org_id, request_id, target_id, role_type, payload_jsonb, signature, issued_at, expires_at, consumed_at)
         VALUES ($1, $2, $3, $4, 'read', $5::jsonb, $6, $7, $8, NULL)`,
        [leaseId, tid, requestId, target.id, JSON.stringify(payload), signature, now, expiresAt]
      );
      await client.query('UPDATE query_requests SET lease_id = $1 WHERE id = $2', [
        leaseId,
        requestId,
      ]);
    });

    return { payload, signature };
  }

  public async getSignedLease(
    tenantId: string | null | undefined,
    leaseId: string
  ): Promise<{ lease: SignedExecutionLease; consumed_at: string | null; revoked_at: string | null } | null> {
    const tid = this.assertTenantId(tenantId);
    if (!tid || !UUID_REGEX.test(leaseId)) return null;
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query(
        'SELECT payload_jsonb, signature, consumed_at, revoked_at FROM execution_leases WHERE lease_id = $1',
        [leaseId]
      );
      const r = res.rows[0];
      if (!r) return null;
      return {
        lease: {
          payload: (typeof r.payload_jsonb === 'string'
            ? JSON.parse(r.payload_jsonb)
            : r.payload_jsonb) as ExecutionLeasePayload,
          signature: r.signature,
        },
        consumed_at: toNullableIso(r.consumed_at),
        revoked_at: toNullableIso(r.revoked_at),
      };
    });
  }

  public async consumeExecutionLease(
    tenantId: string | null | undefined,
    leaseId: string
  ): Promise<SignedExecutionLease> {
    const tid = this.requireWriteTenantId(tenantId);
    if (!UUID_REGEX.test(leaseId)) {
      throw new ConflictError('LEASE_INVALID', 'Invalid execution lease identifier.');
    }
    return this.withTenantTransaction(tid, async (client) => {
      const lockRes = await client.query(
        'SELECT payload_jsonb, signature, consumed_at, revoked_at FROM execution_leases WHERE lease_id = $1 FOR UPDATE',
        [leaseId]
      );
      const existing = lockRes.rows[0];
      if (!existing) {
        throw new ConflictError('LEASE_INVALID', 'Execution lease does not exist for active tenant.');
      }
      if (existing.revoked_at) {
        throw new ConflictError('APPROVAL_REVOKED', 'Execution lease was revoked before execution.');
      }
      if (existing.consumed_at) {
        throw new ConflictError(
          'LEASE_INVALID',
          'Execution lease has already been consumed (replay blocked).'
        );
      }
      const payload = (typeof existing.payload_jsonb === 'string'
        ? JSON.parse(existing.payload_jsonb)
        : existing.payload_jsonb) as ExecutionLeasePayload;
      const expiresMs = new Date(payload.expires_at).getTime();
      if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
        throw new GoneError('LEASE_EXPIRED', 'Execution lease TTL has expired.');
      }
      if (!verifyExecutionLease(payload, existing.signature)) {
        throw new ConflictError(
          'LEASE_INVALID',
          'Execution lease signature or SQL integrity verification failed.'
        );
      }

      const updRes = await client.query(
        `UPDATE execution_leases
         SET consumed_at = now()
         WHERE lease_id = $1 AND consumed_at IS NULL AND revoked_at IS NULL
         RETURNING lease_id`,
        [leaseId]
      );
      if (updRes.rows.length !== 1) {
        throw new ConflictError('LEASE_INVALID', 'Execution lease was concurrently consumed or revoked.');
      }
      return { payload, signature: existing.signature };
    });
  }

  public async markRequestExecuted(
    tenantId: string | null | undefined,
    requestId: string,
    summary: QueryExecutionResult
  ): Promise<QueryRequest> {
    const tid = this.requireWriteTenantId(tenantId);
    return this.withTenantTransaction(tid, async (client) => {
      await client.query(
        "UPDATE query_requests SET status = 'executed', executed_at = now(), execution_summary_jsonb = $1::jsonb WHERE id = $2",
        [JSON.stringify(summary), requestId]
      );
      return (await this.fetchQueryRequestInTx(client, requestId))!;
    });
  }

  // --- Append-Only Hash-Chained Audit Ledger ---
  public async appendAuditEvent(
    tenantId: string | null | undefined,
    params: {
      actor_id: string;
      actor_email: string;
      target_id: string | null;
      target_name: string | null;
      event_type: string;
      sql_normalized: string | null;
      risk_level: RiskLevel | null;
      outcome: string;
      rows_affected: number;
      metadata?: Record<string, unknown>;
    }
  ): Promise<AuditEvent> {
    const tid = this.requireWriteTenantId(tenantId);
    return this.withTenantTransaction(tid, async (client) => {
      // Per-tenant transaction advisory lock guarantees gap-free sequential seq_num under concurrency
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [tid]);

      const lastRes = await client.query<{ seq_num: string; event_hash: string }>(
        'SELECT seq_num::text, event_hash FROM audit_events ORDER BY seq_num DESC LIMIT 1'
      );
      const last = lastRes.rows[0];
      const seqNum = last ? Number(last.seq_num) + 1 : 1;
      const prevHash = last ? last.event_hash : AUDIT_GENESIS_HASH;
      const createdAt = new Date().toISOString();
      const id = crypto.randomUUID();
      const metadataJson = canonicalizeAuditMetadata(params.metadata ?? {});
      const eventHash = computeCanonicalAuditHash({
        prev_hash: prevHash,
        org_id: tid,
        seq_num: seqNum,
        actor_id: params.actor_id,
        target_id: params.target_id,
        event_type: params.event_type,
        sql_normalized: params.sql_normalized,
        risk_level: params.risk_level,
        outcome: params.outcome,
        rows_affected: params.rows_affected,
        metadata_json: metadataJson,
        created_at: createdAt,
      });

      await client.query(
        `
        INSERT INTO audit_events (
          id, org_id, seq_num, actor_id, actor_email, target_id, target_name,
          event_type, sql_normalized, risk_level, outcome, rows_affected,
          metadata_jsonb, prev_hash, event_hash, created_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16)
        `,
        [
          id,
          tid,
          seqNum,
          params.actor_id,
          params.actor_email,
          params.target_id,
          params.target_name,
          params.event_type,
          params.sql_normalized,
          params.risk_level,
          params.outcome,
          params.rows_affected,
          metadataJson,
          prevHash,
          eventHash,
          createdAt,
        ]
      );

      return {
        id,
        org_id: tid,
        seq_num: seqNum,
        actor_id: params.actor_id,
        actor_email: params.actor_email,
        target_id: params.target_id,
        target_name: params.target_name,
        event_type: params.event_type,
        sql_normalized: params.sql_normalized,
        risk_level: params.risk_level,
        outcome: params.outcome,
        rows_affected: params.rows_affected,
        metadata_json: metadataJson,
        prev_hash: prevHash,
        event_hash: eventHash,
        created_at: createdAt,
      };
    });
  }

  public async listAuditEvents(
    tenantId: string | null | undefined,
    opts?: { actorIdOnly?: string; eventType?: string; limit?: number }
  ): Promise<AuditEvent[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const conditions: string[] = [];
      const args: unknown[] = [];
      if (opts?.actorIdOnly) {
        args.push(opts.actorIdOnly);
        conditions.push(`actor_id = $${args.length}`);
      }
      if (opts?.eventType && opts.eventType !== 'all') {
        args.push(opts.eventType);
        conditions.push(`event_type = $${args.length}`);
      }
      const limit = Math.min(500, Math.max(1, opts?.limit ?? 100));
      args.push(limit);
      const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
      const res = await client.query(
        `SELECT * FROM audit_events ${whereClause} ORDER BY seq_num DESC LIMIT $${args.length}`,
        args
      );
      return res.rows.map((r) => ({
        id: r.id,
        org_id: r.org_id,
        seq_num: Number(r.seq_num),
        actor_id: r.actor_id,
        actor_email: r.actor_email,
        target_id: r.target_id,
        target_name: r.target_name,
        event_type: r.event_type,
        sql_normalized: r.sql_normalized,
        risk_level: r.risk_level as RiskLevel | null,
        outcome: r.outcome,
        rows_affected: Number(r.rows_affected ?? 0),
        metadata_json:
          typeof r.metadata_jsonb === 'string'
            ? r.metadata_jsonb
            : JSON.stringify(r.metadata_jsonb ?? {}),
        prev_hash: r.prev_hash,
        event_hash: r.event_hash,
        created_at: toIso(r.created_at),
      }));
    });
  }

  public async verifyAuditChain(
    tenantId: string | null | undefined
  ): Promise<AuditChainVerification> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) {
      return {
        valid: false,
        checked_count: 0,
        broken_at_seq: null,
        reason: 'Missing tenant context.',
        head_hash: null,
      };
    }
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query('SELECT * FROM audit_events ORDER BY seq_num ASC');
      const rows = res.rows;
      let expectedPrev = AUDIT_GENESIS_HASH;
      for (const r of rows) {
        const seqNum = Number(r.seq_num);
        const createdAt = toIso(r.created_at);
        if (r.prev_hash !== expectedPrev) {
          return {
            valid: false,
            checked_count: rows.length,
            broken_at_seq: seqNum,
            reason: `Chain link mismatch at seq_num=${seqNum}: prev_hash does not match prior event_hash.`,
            head_hash: rows[rows.length - 1]?.event_hash ?? null,
          };
        }
        const recomputed = computeCanonicalAuditHash({
          prev_hash: r.prev_hash,
          org_id: r.org_id,
          seq_num: seqNum,
          actor_id: r.actor_id,
          target_id: r.target_id,
          event_type: r.event_type,
          sql_normalized: r.sql_normalized,
          risk_level: r.risk_level,
          outcome: r.outcome,
          rows_affected: Number(r.rows_affected ?? 0),
          metadata_json: r.metadata_jsonb,
          created_at: createdAt,
        });
        if (recomputed !== r.event_hash) {
          return {
            valid: false,
            checked_count: rows.length,
            broken_at_seq: seqNum,
            reason: `Hash tamper detected at seq_num=${seqNum}: stored event_hash differs from SHA-256 preimage.`,
            head_hash: rows[rows.length - 1]?.event_hash ?? null,
          };
        }
        expectedPrev = r.event_hash;
      }

      return {
        valid: true,
        checked_count: rows.length,
        broken_at_seq: null,
        head_hash: rows[rows.length - 1]?.event_hash ?? null,
      };
    });
  }

  // --- Posture Findings ---
  public async listPostureFindings(
    tenantId: string | null | undefined,
    targetId?: string
  ): Promise<PostureFinding[]> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.withTenantTransaction(tid, async (client) => {
      const base = `
        SELECT pf.*, t.name AS target_name, t.engine AS engine
        FROM posture_findings pf
        JOIN db_targets t ON t.id = pf.target_id
      `;
      const res = targetId
        ? await client.query(`${base} WHERE pf.target_id = $1 ORDER BY pf.detected_at DESC`, [
            targetId,
          ])
        : await client.query(`${base} ORDER BY pf.detected_at DESC`);
      return res.rows.map((r) => ({
        id: r.id,
        org_id: r.org_id,
        target_id: r.target_id,
        target_name: r.target_name,
        engine: r.engine as DbEngine,
        check_code: r.check_code,
        title: r.title,
        severity: r.severity as PostureFinding['severity'],
        status: r.status as PostureFinding['status'],
        remediation: r.remediation,
        evidence: (typeof r.evidence_jsonb === 'string'
          ? JSON.parse(r.evidence_jsonb)
          : r.evidence_jsonb) as Record<string, unknown>,
        detected_at: toIso(r.detected_at),
        resolved_at: toNullableIso(r.resolved_at),
      }));
    });
  }

  public async upsertPostureFindings(
    tenantId: string | null | undefined,
    targetId: string,
    findings: Array<
      Omit<PostureFinding, 'id' | 'org_id' | 'target_id' | 'detected_at' | 'resolved_at'>
    >
  ): Promise<PostureFinding[]> {
    const tid = this.requireWriteTenantId(tenantId);
    const now = new Date().toISOString();
    await this.withTenantTransaction(tid, async (client) => {
      await client.query('DELETE FROM posture_findings WHERE target_id = $1', [targetId]);
      for (const f of findings) {
        await client.query(
          `INSERT INTO posture_findings (id, org_id, target_id, check_code, title, severity, status, remediation, evidence_jsonb, detected_at, resolved_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11)`,
          [
            crypto.randomUUID(),
            tid,
            targetId,
            f.check_code,
            f.title,
            f.severity,
            f.status,
            f.remediation,
            JSON.stringify(f.evidence),
            now,
            f.status === 'RESOLVED' ? now : null,
          ]
        );
      }
    });
    return this.listPostureFindings(tid, targetId);
  }

  // --- Persistent JWT Revocation (T-0701) ---
  public async revokeToken(
    tenantId: string | null | undefined,
    jti: string,
    userId: string,
    expiresAt: string
  ): Promise<void> {
    const tid = this.requireWriteTenantId(tenantId);
    await this.withTenantTransaction(tid, async (client) => {
      await client.query(
        `INSERT INTO revoked_tokens (jti, org_id, user_id, revoked_at, expires_at)
         VALUES ($1, $2, $3, now(), $4)
         ON CONFLICT (jti) DO NOTHING`,
        [jti, tid, userId, expiresAt]
      );
    });
  }

  public async isTokenRevoked(
    tenantId: string | null | undefined,
    jti: string
  ): Promise<boolean> {
    const tid = this.assertTenantId(tenantId);
    if (!tid || !jti) return false;
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(jti)) {
      return false;
    }
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query(
        'SELECT jti FROM revoked_tokens WHERE org_id = $1 AND jti = $2',
        [tid, jti]
      );
      return res.rows.length > 0;
    });
  }

  // --- Billing & Subscriptions ---
  public async getSubscription(tenantId: string | null | undefined): Promise<Subscription | null> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return null;
    return this.withTenantTransaction(tid, async (client) => {
      const res = await client.query('SELECT * FROM subscriptions WHERE org_id = $1', [tid]);
      const r = res.rows[0];
      if (!r) return null;
      return {
        id: r.id,
        org_id: r.org_id,
        stripe_subscription_id: r.stripe_subscription_id,
        plan_code: r.plan_code as PlanCode,
        status: r.status as Subscription['status'],
        max_connections: Number(r.max_connections),
        max_users: Number(r.max_users),
        retention_days: Number(r.retention_days),
        current_period_end: toIso(r.current_period_end),
      };
    });
  }

  public async processStripeWebhookIdempotently(params: {
    stripe_event_id: string;
    org_id: string;
    event_type: string;
    plan_code: PlanCode;
    stripe_subscription_id?: string;
    status?: Subscription['status'];
  }): Promise<{ duplicate: boolean; subscription: Subscription | null }> {
    const tid = this.requireWriteTenantId(params.org_id);
    const limits = PLAN_LIMITS[params.plan_code];
    const periodEnd = new Date(Date.now() + 30 * 86_400_000).toISOString();

    const duplicate = await this.withTenantTransaction(tid, async (client) => {
      const inserted = await client.query(
        `INSERT INTO stripe_webhook_events (stripe_event_id, org_id, event_type, processed_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (stripe_event_id) DO NOTHING
         RETURNING stripe_event_id`,
        [params.stripe_event_id, tid, params.event_type]
      );
      if (inserted.rows.length === 0) {
        return true;
      }

      await client.query('UPDATE organizations SET plan_tier = $1 WHERE id = $2', [
        params.plan_code,
        tid,
      ]);
      await client.query(
        `UPDATE subscriptions
         SET plan_code = $1,
             status = $2,
             stripe_subscription_id = COALESCE($3, stripe_subscription_id),
             max_connections = $4,
             max_users = $5,
             retention_days = $6,
             current_period_end = $7
         WHERE org_id = $8`,
        [
          params.plan_code,
          params.status ?? 'active',
          params.stripe_subscription_id ?? null,
          limits.maxConnections,
          limits.maxUsers,
          limits.retentionDays,
          periodEnd,
          tid,
        ]
      );
      return false;
    });

    return { duplicate, subscription: await this.getSubscription(tid) };
  }
}
