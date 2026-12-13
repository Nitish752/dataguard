import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import {
  AUDIT_GENESIS_HASH,
  canonicalizeAuditMetadata,
  computeCanonicalAuditHash,
  getActiveLeaseKeyId,
  hashPassword,
  sha256Hex,
  signExecutionLease,
  verifyExecutionLease,
  verifyPassword,
  verifySecretHash,
} from './security.ts';
import { DEFAULT_PROD_POLICY } from './sqlPolicyEngine.ts';
import type {
  Agent,
  ApprovalRecord,
  AuditEvent,
  DbEngine,
  DbTarget,
  EnvironmentType,
  ExecutionLeasePayload,
  Membership,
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
} from './types.ts';

export class TenantIsolationError extends Error {
  public readonly code = 'RLS_TENANT_CONTEXT_REQUIRED';
  constructor(message = 'Fail-closed RLS violation: valid app.current_tenant_id context required.') {
    super(message);
    this.name = 'TenantIsolationError';
  }
}

export class ConflictError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = 'ConflictError';
  }
}

export class ForbiddenError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = 'ForbiddenError';
  }
}

export class GoneError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = 'GoneError';
  }
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const PLAN_LIMITS: Record<
  PlanCode,
  { label: string; priceMonthly: number; maxConnections: number; maxUsers: number; retentionDays: number }
> = {
  free: { label: 'Free Sandbox', priceMonthly: 0, maxConnections: 2, maxUsers: 5, retentionDays: 7 },
  starter: { label: 'Starter', priceMonthly: 99, maxConnections: 10, maxUsers: 15, retentionDays: 30 },
  business: { label: 'Business', priceMonthly: 299, maxConnections: 35, maxUsers: 50, retentionDays: 90 },
  enterprise: { label: 'Enterprise', priceMonthly: 999, maxConnections: 200, maxUsers: 500, retentionDays: 365 },
};

// Deterministic UUIDs for seeded multi-tenant datasets (Org A & Org B)
export const SEED_IDS = {
  ORG_ACME: '11111111-1111-4111-8111-111111111111',
  ORG_MERIDIAN: '22222222-2222-4222-8222-222222222222',
  WS_ACME_PROD: '11111111-aaaa-4111-8111-111111111101',
  WS_ACME_STAGING: '11111111-aaaa-4111-8111-111111111102',
  WS_MERIDIAN_PROD: '22222222-bbbb-4222-8222-222222222201',
  USER_OWNER: 'aaaa0001-1111-4111-8111-000000000001',
  USER_ADMIN: 'aaaa0002-1111-4111-8111-000000000002',
  USER_APPROVER: 'aaaa0003-1111-4111-8111-000000000003',
  USER_OPERATOR: 'aaaa0004-1111-4111-8111-000000000004',
  USER_AUDITOR: 'aaaa0005-1111-4111-8111-000000000005',
  USER_MERIDIAN_OWNER: 'bbbb0001-2222-4222-8222-000000000001',
  AGENT_ACME_PROD: '33333333-1111-4111-8111-333333333301',
  AGENT_ACME_STAGING: '33333333-1111-4111-8111-333333333302',
  AGENT_MERIDIAN_PROD: '33333333-2222-4222-8222-333333333303',
  TARGET_ACME_PG_PROD: '44444444-1111-4111-8111-444444444401',
  TARGET_ACME_MYSQL_PROD: '44444444-1111-4111-8111-444444444402',
  TARGET_ACME_PG_STAGING: '44444444-1111-4111-8111-444444444403',
  TARGET_ACME_REDIS: '44444444-1111-4111-8111-444444444404',
  TARGET_ACME_MONGO: '44444444-1111-4111-8111-444444444405',
  TARGET_MERIDIAN_PG: '44444444-2222-4222-8222-444444444406',
};

export class DataGuardStore {
  public readonly db: DatabaseSync;
  private readonly seededAgentCredentials = new Map<string, string>();

  constructor(filename = ':memory:') {
    this.db = new DatabaseSync(filename);
    this.initSchema();
    this.seedInitialData();
  }

  public getSeededAgentCredential(agentId: string): string | undefined {
    return this.seededAgentCredentials.get(agentId);
  }

  private assertTenantId(tenantId: string | null | undefined): string | null {
    if (!tenantId || !UUID_REGEX.test(tenantId)) {
      return null;
    }
    return tenantId;
  }

  private requireWriteTenantId(tenantId: string | null | undefined): string {
    const valid = this.assertTenantId(tenantId);
    if (!valid) {
      throw new TenantIsolationError();
    }
    return valid;
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS organizations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        slug TEXT NOT NULL UNIQUE,
        plan_tier TEXT NOT NULL DEFAULT 'starter',
        stripe_customer_id TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS workspaces (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        name TEXT NOT NULL,
        environment_type TEXT NOT NULL CHECK (environment_type IN ('prod', 'staging', 'dev')),
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        external_auth_id TEXT,
        email TEXT NOT NULL UNIQUE,
        full_name TEXT NOT NULL,
        password_hash TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS memberships (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        user_id TEXT NOT NULL REFERENCES users(id),
        role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'approver', 'operator', 'auditor')),
        created_at TEXT NOT NULL,
        UNIQUE(org_id, user_id)
      );

      CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        workspace_id TEXT NOT NULL REFERENCES workspaces(id),
        name TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('PENDING', 'HEALTHY', 'DEGRADED', 'OFFLINE', 'REVOKED')),
        last_heartbeat_at TEXT,
        version TEXT NOT NULL DEFAULT '1.0.0',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS pairing_tokens (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        workspace_id TEXT NOT NULL REFERENCES workspaces(id),
        agent_name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS db_targets (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        workspace_id TEXT NOT NULL REFERENCES workspaces(id),
        agent_id TEXT NOT NULL REFERENCES agents(id),
        name TEXT NOT NULL,
        engine TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mssql', 'mongodb', 'redis')),
        host_label TEXT NOT NULL,
        read_role_ref TEXT NOT NULL,
        write_role_ref TEXT NOT NULL,
        tls_mode TEXT NOT NULL CHECK (tls_mode IN ('verify-full', 'verify-ca', 'require', 'disable')),
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS policies (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        workspace_id TEXT NOT NULL REFERENCES workspaces(id),
        name TEXT NOT NULL,
        rules_json TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS query_requests (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        workspace_id TEXT NOT NULL REFERENCES workspaces(id),
        target_id TEXT NOT NULL REFERENCES db_targets(id),
        requester_id TEXT NOT NULL REFERENCES users(id),
        sql_text TEXT NOT NULL,
        sql_normalized TEXT NOT NULL,
        ast_hash TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        risk_category TEXT NOT NULL,
        policy_decision TEXT NOT NULL,
        required_approvals INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'expired', 'blocked', 'revoked')),
        justification TEXT NOT NULL DEFAULT '',
        ticket_ref TEXT,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        executed_at TEXT,
        execution_summary_json TEXT,
        lease_id TEXT
      );

      CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        request_id TEXT NOT NULL REFERENCES query_requests(id),
        approver_id TEXT NOT NULL REFERENCES users(id),
        decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
        comment TEXT NOT NULL DEFAULT '',
        decided_at TEXT NOT NULL,
        UNIQUE(request_id, approver_id)
      );

      -- DB-layer Separation of Duties enforcement (SEC-005, TEST-014)
      CREATE TRIGGER IF NOT EXISTS trg_approvals_no_self_approve
      BEFORE INSERT ON approvals
      WHEN EXISTS (
        SELECT 1 FROM query_requests qr
        WHERE qr.id = NEW.request_id AND qr.requester_id = NEW.approver_id
      )
      BEGIN
        SELECT RAISE(ABORT, 'SELF_APPROVAL_FORBIDDEN');
      END;

      CREATE TABLE IF NOT EXISTS execution_leases (
        lease_id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        request_id TEXT NOT NULL REFERENCES query_requests(id),
        target_id TEXT NOT NULL REFERENCES db_targets(id),
        role_type TEXT NOT NULL CHECK (role_type IN ('read', 'write')),
        payload_json TEXT NOT NULL,
        signature TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        seq_num INTEGER NOT NULL,
        actor_id TEXT NOT NULL,
        actor_email TEXT NOT NULL,
        target_id TEXT,
        target_name TEXT,
        event_type TEXT NOT NULL,
        sql_normalized TEXT,
        risk_level TEXT,
        outcome TEXT NOT NULL,
        rows_affected INTEGER NOT NULL DEFAULT 0,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(org_id, seq_num)
      );

      -- DB-layer Append-Only enforcement for audit_events (REQ-007, SEC-007, TEST-017)
      CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
      BEFORE UPDATE ON audit_events
      BEGIN
        SELECT RAISE(ABORT, 'AUDIT_EVENTS_APPEND_ONLY_NO_UPDATE');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
      BEFORE DELETE ON audit_events
      BEGIN
        SELECT RAISE(ABORT, 'AUDIT_EVENTS_APPEND_ONLY_NO_DELETE');
      END;

      CREATE TABLE IF NOT EXISTS posture_findings (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        target_id TEXT NOT NULL REFERENCES db_targets(id),
        check_code TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
        status TEXT NOT NULL CHECK (status IN ('OPEN', 'RESOLVED')),
        remediation TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        resolved_at TEXT
      );

      CREATE TABLE IF NOT EXISTS subscriptions (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL UNIQUE REFERENCES organizations(id),
        stripe_subscription_id TEXT,
        plan_code TEXT NOT NULL CHECK (plan_code IN ('free', 'starter', 'business', 'enterprise')),
        status TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled')),
        max_connections INTEGER NOT NULL,
        max_users INTEGER NOT NULL,
        retention_days INTEGER NOT NULL,
        current_period_end TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS stripe_webhook_events (
        stripe_event_id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        processed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS revoked_tokens (
        jti TEXT PRIMARY KEY,
        org_id TEXT NOT NULL REFERENCES organizations(id),
        user_id TEXT NOT NULL REFERENCES users(id),
        revoked_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_revoked_tokens_org_exp ON revoked_tokens(org_id, expires_at);
    `);
  }

  private seedInitialData(): void {
    const now = new Date();
    const ts = (minutesAgo: number) =>
      new Date(now.getTime() - minutesAgo * 60_000).toISOString();

    // Organizations (Org A: Acme FinTech, Org B: Meridian Health)
    this.db
      .prepare(
        `INSERT INTO organizations (id, name, slug, plan_tier, stripe_customer_id, created_at) VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(SEED_IDS.ORG_ACME, 'Acme FinTech', 'acme-fintech', 'business', 'cus_sandbox_acme', ts(4200));

    this.db
      .prepare(
        `INSERT INTO organizations (id, name, slug, plan_tier, stripe_customer_id, created_at) VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(SEED_IDS.ORG_MERIDIAN, 'Meridian Health', 'meridian-health', 'starter', 'cus_sandbox_meridian', ts(3600));

    // Subscriptions
    const periodEnd = new Date(now.getTime() + 28 * 86_400_000).toISOString();
    this.db
      .prepare(
        `INSERT INTO subscriptions (id, org_id, stripe_subscription_id, plan_code, status, max_connections, max_users, retention_days, current_period_end) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        crypto.randomUUID(),
        SEED_IDS.ORG_ACME,
        'sub_sandbox_acme_business',
        'business',
        'active',
        PLAN_LIMITS.business.maxConnections,
        PLAN_LIMITS.business.maxUsers,
        PLAN_LIMITS.business.retentionDays,
        periodEnd
      );
    this.db
      .prepare(
        `INSERT INTO subscriptions (id, org_id, stripe_subscription_id, plan_code, status, max_connections, max_users, retention_days, current_period_end) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        crypto.randomUUID(),
        SEED_IDS.ORG_MERIDIAN,
        'sub_sandbox_meridian_starter',
        'starter',
        'active',
        PLAN_LIMITS.starter.maxConnections,
        PLAN_LIMITS.starter.maxUsers,
        PLAN_LIMITS.starter.retentionDays,
        periodEnd
      );

    // Workspaces
    const insertWs = this.db.prepare(
      `INSERT INTO workspaces (id, org_id, name, environment_type, created_at) VALUES (?, ?, ?, ?, ?)`
    );
    insertWs.run(SEED_IDS.WS_ACME_PROD, SEED_IDS.ORG_ACME, 'prod-core', 'prod', ts(4100));
    insertWs.run(SEED_IDS.WS_ACME_STAGING, SEED_IDS.ORG_ACME, 'staging-ledger', 'staging', ts(4050));
    insertWs.run(SEED_IDS.WS_MERIDIAN_PROD, SEED_IDS.ORG_MERIDIAN, 'prod-ehr', 'prod', ts(3500));

    // Users (no hardcoded credentials; dev personas use ENV=dev test-JWT mode per PHASE-001)
    const insertUser = this.db.prepare(
      `INSERT INTO users (id, external_auth_id, email, full_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)`
    );
    insertUser.run(SEED_IDS.USER_OWNER, 'dev_owner', 'maya.chen@acmefintech.io', 'Maya Chen', null, ts(4100));
    insertUser.run(SEED_IDS.USER_ADMIN, 'dev_admin', 'liam.patel@acmefintech.io', 'Liam Patel', null, ts(4090));
    insertUser.run(SEED_IDS.USER_APPROVER, 'dev_approver', 'elena.rossi@acmefintech.io', 'Elena Rossi', null, ts(4080));
    insertUser.run(SEED_IDS.USER_OPERATOR, 'dev_operator', 'marcus.vance@acmefintech.io', 'Marcus Vance', null, ts(4070));
    insertUser.run(SEED_IDS.USER_AUDITOR, 'dev_auditor', 'priya.nair@acmefintech.io', 'Priya Nair', null, ts(4060));
    insertUser.run(SEED_IDS.USER_MERIDIAN_OWNER, 'dev_meridian', 'david.kim@meridianhealth.org', 'David Kim', null, ts(3500));

    // Memberships
    const insertMember = this.db.prepare(
      `INSERT INTO memberships (id, org_id, user_id, role, created_at) VALUES (?, ?, ?, ?, ?)`
    );
    insertMember.run(crypto.randomUUID(), SEED_IDS.ORG_ACME, SEED_IDS.USER_OWNER, 'owner', ts(4100));
    insertMember.run(crypto.randomUUID(), SEED_IDS.ORG_ACME, SEED_IDS.USER_ADMIN, 'admin', ts(4090));
    insertMember.run(crypto.randomUUID(), SEED_IDS.ORG_ACME, SEED_IDS.USER_APPROVER, 'approver', ts(4080));
    insertMember.run(crypto.randomUUID(), SEED_IDS.ORG_ACME, SEED_IDS.USER_OPERATOR, 'operator', ts(4070));
    insertMember.run(crypto.randomUUID(), SEED_IDS.ORG_ACME, SEED_IDS.USER_AUDITOR, 'auditor', ts(4060));
    insertMember.run(crypto.randomUUID(), SEED_IDS.ORG_MERIDIAN, SEED_IDS.USER_MERIDIAN_OWNER, 'owner', ts(3500));

    // Agents
    const insertAgent = this.db.prepare(
      `INSERT INTO agents (id, org_id, workspace_id, name, token_hash, status, last_heartbeat_at, version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const acmeProdSecret = `dg_agent_${crypto.randomBytes(24).toString('hex')}`;
    const acmeStgSecret = `dg_agent_${crypto.randomBytes(24).toString('hex')}`;
    const meridianProdSecret = `dg_agent_${crypto.randomBytes(24).toString('hex')}`;
    this.seededAgentCredentials.set(SEED_IDS.AGENT_ACME_PROD, acmeProdSecret);
    this.seededAgentCredentials.set(SEED_IDS.AGENT_ACME_STAGING, acmeStgSecret);
    this.seededAgentCredentials.set(SEED_IDS.AGENT_MERIDIAN_PROD, meridianProdSecret);

    insertAgent.run(
      SEED_IDS.AGENT_ACME_PROD,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      'edge-us-east-prod-01',
      sha256Hex(acmeProdSecret),
      'HEALTHY',
      ts(0),
      '1.0.0',
      ts(3000)
    );
    insertAgent.run(
      SEED_IDS.AGENT_ACME_STAGING,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_STAGING,
      'edge-us-east-stg-01',
      sha256Hex(acmeStgSecret),
      'HEALTHY',
      ts(1),
      '1.0.0',
      ts(2900)
    );
    insertAgent.run(
      SEED_IDS.AGENT_MERIDIAN_PROD,
      SEED_IDS.ORG_MERIDIAN,
      SEED_IDS.WS_MERIDIAN_PROD,
      'edge-hipaa-prod-01',
      sha256Hex(meridianProdSecret),
      'HEALTHY',
      ts(0),
      '1.0.0',
      ts(2800)
    );

    // Targets
    const insertTarget = this.db.prepare(
      `INSERT INTO db_targets (id, org_id, workspace_id, agent_id, name, engine, host_label, read_role_ref, write_role_ref, tls_mode, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    insertTarget.run(
      SEED_IDS.TARGET_ACME_PG_PROD,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      SEED_IDS.AGENT_ACME_PROD,
      'pg-prod-payments',
      'postgres',
      'prod-payments-primary.vpc.label',
      'DG_TARGET_PG_PROD_PAYMENTS_READ_DSN',
      'DG_TARGET_PG_PROD_PAYMENTS_WRITE_DSN',
      'verify-full',
      ts(2900)
    );
    insertTarget.run(
      SEED_IDS.TARGET_ACME_MYSQL_PROD,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      SEED_IDS.AGENT_ACME_PROD,
      'mysql-billing-replica',
      'mysql',
      'billing-replica-02.vpc.label',
      'DG_TARGET_MYSQL_BILLING_READ_DSN',
      'DG_TARGET_MYSQL_BILLING_WRITE_DSN',
      'require',
      ts(2850)
    );
    insertTarget.run(
      SEED_IDS.TARGET_ACME_PG_STAGING,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_STAGING,
      SEED_IDS.AGENT_ACME_STAGING,
      'pg-staging-ledger',
      'postgres',
      'staging-ledger-01.vpc.label',
      'DG_TARGET_PG_STAGING_READ_DSN',
      'DG_TARGET_PG_STAGING_WRITE_DSN',
      'verify-ca',
      ts(2800)
    );
    insertTarget.run(
      SEED_IDS.TARGET_ACME_REDIS,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      SEED_IDS.AGENT_ACME_PROD,
      'redis-session-store',
      'redis',
      'redis-sessions-01.vpc.label',
      'DG_TARGET_REDIS_READ_DSN',
      'DG_TARGET_REDIS_WRITE_DSN',
      'require',
      ts(2700)
    );
    insertTarget.run(
      SEED_IDS.TARGET_ACME_MONGO,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      SEED_IDS.AGENT_ACME_PROD,
      'mongo-kyc-documents',
      'mongodb',
      'mongo-kyc-cluster.vpc.label',
      'DG_TARGET_MONGO_READ_DSN',
      'DG_TARGET_MONGO_WRITE_DSN',
      'verify-full',
      ts(2600)
    );
    insertTarget.run(
      SEED_IDS.TARGET_MERIDIAN_PG,
      SEED_IDS.ORG_MERIDIAN,
      SEED_IDS.WS_MERIDIAN_PROD,
      SEED_IDS.AGENT_MERIDIAN_PROD,
      'pg-ehr-records',
      'postgres',
      'ehr-records-primary.hipaa.label',
      'DG_TARGET_EHR_READ_DSN',
      'DG_TARGET_EHR_WRITE_DSN',
      'verify-full',
      ts(2500)
    );

    // Policies
    const insertPolicy = this.db.prepare(
      `INSERT INTO policies (id, org_id, workspace_id, name, rules_json, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    insertPolicy.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      'Production Strict Governance',
      JSON.stringify(DEFAULT_PROD_POLICY),
      1,
      ts(2900)
    );
    insertPolicy.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_STAGING,
      'Staging Controlled Writes',
      JSON.stringify({
        ...DEFAULT_PROD_POLICY,
        allow_destructive_two_person_override: true,
        max_rows: 1000,
        statement_timeout_ms: 10000,
      } satisfies PolicyRules),
      1,
      ts(2850)
    );
    insertPolicy.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_MERIDIAN,
      SEED_IDS.WS_MERIDIAN_PROD,
      'HIPAA Zero-Trust Production Policy',
      JSON.stringify({
        ...DEFAULT_PROD_POLICY,
        max_rows: 200,
        statement_timeout_ms: 3000,
      } satisfies PolicyRules),
      1,
      ts(2500)
    );

    // Seed Pending Query Requests in Acme FinTech so Approver Inbox is immediately actionable
    const pendingReq1Id = crypto.randomUUID();
    const pendingReq2Id = crypto.randomUUID();
    const insertReq = this.db.prepare(`
      INSERT INTO query_requests (
        id, org_id, workspace_id, target_id, requester_id, sql_text, sql_normalized,
        ast_hash, risk_level, risk_category, policy_decision, required_approvals,
        status, justification, ticket_ref, expires_at, created_at, executed_at, execution_summary_json, lease_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    insertReq.run(
      pendingReq1Id,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      SEED_IDS.TARGET_ACME_PG_PROD,
      SEED_IDS.USER_OPERATOR,
      "UPDATE invoices SET status = 'settled' WHERE id = 1002",
      'UPDATE invoices SET status = $1 WHERE id = $2',
      sha256Hex('postgres:UPDATE invoices SET status = $1 WHERE id = $2'),
      'MEDIUM',
      'BOUNDED_WRITE',
      'REQUIRE_APPROVAL',
      1,
      'pending',
      'Reconcile wire transfer confirmed by Stripe settlement batch #8841.',
      'FIN-4821',
      new Date(now.getTime() + 45 * 60_000).toISOString(),
      ts(14),
      null,
      null,
      null
    );

    insertReq.run(
      pendingReq2Id,
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      SEED_IDS.TARGET_ACME_PG_PROD,
      SEED_IDS.USER_OPERATOR,
      'CREATE INDEX idx_payments_created_at ON payments (created_at)',
      'CREATE INDEX idx_payments_created_at ON payments (created_at)',
      sha256Hex('postgres:CREATE INDEX idx_payments_created_at ON payments (created_at)'),
      'HIGH',
      'DDL_PRIVILEGE',
      'REQUIRE_APPROVAL',
      1,
      'pending',
      'Add index to eliminate sequential scans on daily reconciliation export.',
      'SRE-1904',
      new Date(now.getTime() + 55 * 60_000).toISOString(),
      ts(6),
      null,
      null,
      null
    );

    // Seed Meridian Health isolated request (MUST NEVER appear in Acme FinTech!)
    insertReq.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_MERIDIAN,
      SEED_IDS.WS_MERIDIAN_PROD,
      SEED_IDS.TARGET_MERIDIAN_PG,
      SEED_IDS.USER_MERIDIAN_OWNER,
      "UPDATE patient_consents SET verified = 1 WHERE patient_id = 'PT-9901'",
      'UPDATE patient_consents SET verified = $1 WHERE patient_id = $2',
      sha256Hex('postgres:UPDATE patient_consents SET verified = $1 WHERE patient_id = $2'),
      'MEDIUM',
      'BOUNDED_WRITE',
      'REQUIRE_APPROVAL',
      1,
      'pending',
      'HIPAA consent flag verification for Meridian Health.',
      'EHR-771',
      new Date(now.getTime() + 60 * 60_000).toISOString(),
      ts(12),
      null,
      null,
      null
    );

    // Seed Sandbox Posture Findings (explicitly labeled SANDBOX_LIMITED / INTEGRATION_REQUIRED; never pretend to be live DB catalog)
    const insertFinding = this.db.prepare(`
      INSERT INTO posture_findings (id, org_id, target_id, check_code, title, severity, status, remediation, evidence_json, detected_at, resolved_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insertFinding.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_ACME,
      SEED_IDS.TARGET_ACME_PG_PROD,
      'PG_TLS_CONFIG_VERIFIED',
      'PostgreSQL target configured with TLS verify-full (sandbox metadata check)',
      'LOW',
      'RESOLVED',
      'Attach a live PostgreSQL DSN via standalone dataguard-agent to inspect pg_settings and pg_roles directly.',
      JSON.stringify({
        scan_mode: 'SANDBOX_LIMITED',
        tls_mode: 'verify-full',
        note: 'Sandbox target has no live PostgreSQL catalog connection; only target configuration metadata was inspected.',
      }),
      ts(90),
      ts(90)
    );
    insertFinding.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_ACME,
      SEED_IDS.TARGET_ACME_MYSQL_PROD,
      'MYSQL_TLS_VERIFY_FULL',
      'MySQL replica TLS mode set to REQUIRE instead of VERIFY_FULL',
      'MEDIUM',
      'OPEN',
      'Configure CA certificate bundle on edge-us-east-prod-01 and upgrade tls_mode to verify-full.',
      JSON.stringify({
        scan_mode: 'SANDBOX_LIMITED',
        current_tls_mode: 'require',
        recommended: 'verify-full',
        note: 'Evaluated from registered target configuration metadata; live MySQL catalog inspection requires standalone agent DSN.',
      }),
      ts(85),
      null
    );
    insertFinding.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_ACME,
      SEED_IDS.TARGET_ACME_REDIS,
      'REDIS_CATALOG_INTEGRATION_REQUIRED',
      'Live Redis posture inspection not yet implemented (INTEGRATION_REQUIRED)',
      'LOW',
      'OPEN',
      'Real catalog posture scanning currently supports PostgreSQL and MySQL over standalone dataguard-agent. Verify Redis ACLs manually until the Redis posture adapter is added.',
      JSON.stringify({
        scan_mode: 'INTEGRATION_REQUIRED',
        engine: 'redis',
        tls_mode: 'verify-ca',
        supported_live_engines: ['postgres', 'mysql'],
      }),
      ts(45),
      null
    );
    insertFinding.run(
      crypto.randomUUID(),
      SEED_IDS.ORG_MERIDIAN,
      SEED_IDS.TARGET_MERIDIAN_PG,
      'PG_AUDIT_EXTENSION',
      'pgAudit DDL logging verified active',
      'LOW',
      'RESOLVED',
      'Compliant with HIPAA operational audit control.',
      JSON.stringify({ pgaudit_log: 'ddl,role' }),
      ts(200),
      ts(180)
    );

    // Seed Immutable Hash-Chained Audit Events for both tenants independently
    this.appendAuditEvent(SEED_IDS.ORG_ACME, {
      actor_id: SEED_IDS.USER_OWNER,
      actor_email: 'maya.chen@acmefintech.io',
      target_id: null,
      target_name: null,
      event_type: 'AGENT_PAIRED',
      sql_normalized: null,
      risk_level: null,
      outcome: 'SUCCESS',
      rows_affected: 0,
      metadata: { agent_name: 'edge-us-east-prod-01', transport: 'WSS/TLS1.3' },
    });
    this.appendAuditEvent(SEED_IDS.ORG_ACME, {
      actor_id: SEED_IDS.USER_OPERATOR,
      actor_email: 'marcus.vance@acmefintech.io',
      target_id: SEED_IDS.TARGET_ACME_PG_PROD,
      target_name: 'pg-prod-payments',
      event_type: 'QUERY_EXECUTED',
      sql_normalized: 'SELECT id, customer_name, amount_cents, status FROM invoices WHERE status = $1 LIMIT $2',
      risk_level: 'LOW',
      outcome: 'ALLOW_EXECUTED',
      rows_affected: 4,
      metadata: { role_used: 'dg_read', duration_ms: 18 },
    });
    this.appendAuditEvent(SEED_IDS.ORG_ACME, {
      actor_id: SEED_IDS.USER_OPERATOR,
      actor_email: 'marcus.vance@acmefintech.io',
      target_id: SEED_IDS.TARGET_ACME_PG_PROD,
      target_name: 'pg-prod-payments',
      event_type: 'POLICY_BLOCKED',
      sql_normalized: 'DELETE FROM payments',
      risk_level: 'CRITICAL',
      outcome: 'BLOCKED_UNBOUNDED_DELETE',
      rows_affected: 0,
      metadata: { reason: 'DELETE without WHERE clause blocked deterministically' },
    });
    this.appendAuditEvent(SEED_IDS.ORG_ACME, {
      actor_id: SEED_IDS.USER_OPERATOR,
      actor_email: 'marcus.vance@acmefintech.io',
      target_id: SEED_IDS.TARGET_ACME_PG_PROD,
      target_name: 'pg-prod-payments',
      event_type: 'APPROVAL_REQUESTED',
      sql_normalized: 'UPDATE invoices SET status = $1 WHERE id = $2',
      risk_level: 'MEDIUM',
      outcome: 'PENDING_APPROVAL',
      rows_affected: 0,
      metadata: { request_id: pendingReq1Id, ticket_ref: 'FIN-4821' },
    });

    // Separate independent hash chain for Org B (Meridian Health)
    this.appendAuditEvent(SEED_IDS.ORG_MERIDIAN, {
      actor_id: SEED_IDS.USER_MERIDIAN_OWNER,
      actor_email: 'david.kim@meridianhealth.org',
      target_id: SEED_IDS.TARGET_MERIDIAN_PG,
      target_name: 'pg-ehr-records',
      event_type: 'AGENT_PAIRED',
      sql_normalized: null,
      risk_level: null,
      outcome: 'SUCCESS',
      rows_affected: 0,
      metadata: { agent_name: 'edge-hipaa-prod-01', isolated_tenant: true },
    });
  }

  // --- Auth & Organization Queries ---
  public listDevPersonas(): Array<{
    user_id: string;
    email: string;
    full_name: string;
    org_id: string;
    org_name: string;
    role: Role;
  }> {
    return this.db
      .prepare(
        `
        SELECT u.id as user_id, u.email, u.full_name, m.org_id, o.name as org_name, m.role
        FROM memberships m
        JOIN users u ON u.id = m.user_id
        JOIN organizations o ON o.id = m.org_id
        ORDER BY o.name ASC,
          CASE m.role
            WHEN 'owner' THEN 1
            WHEN 'admin' THEN 2
            WHEN 'approver' THEN 3
            WHEN 'operator' THEN 4
            WHEN 'auditor' THEN 5
          END ASC
        `
      )
      .all() as Array<{
      user_id: string;
      email: string;
      full_name: string;
      org_id: string;
      org_name: string;
      role: Role;
    }>;
  }

  public getMembershipForUser(userId: string, orgId: string): {
    user_id: string;
    email: string;
    full_name: string;
    org_id: string;
    org_name: string;
    role: Role;
  } | null {
    const row = this.db
      .prepare(
        `
        SELECT u.id as user_id, u.email, u.full_name, m.org_id, o.name as org_name, m.role
        FROM memberships m
        JOIN users u ON u.id = m.user_id
        JOIN organizations o ON o.id = m.org_id
        WHERE m.user_id = ? AND m.org_id = ?
        `
      )
      .get(userId, orgId) as
      | {
          user_id: string;
          email: string;
          full_name: string;
          org_id: string;
          org_name: string;
          role: Role;
        }
      | undefined;
    return row ?? null;
  }

  public registerUserAndOrg(params: {
    email: string;
    full_name: string;
    password: string;
    org_name: string;
  }): { user: User; org: Organization; workspace: Workspace; role: Role } {
    const existing = this.db
      .prepare(`SELECT id FROM users WHERE LOWER(email) = LOWER(?)`)
      .get(params.email);
    if (existing) {
      throw new ConflictError('EMAIL_EXISTS', 'An account with this email already exists.');
    }

    const now = new Date().toISOString();
    const userId = crypto.randomUUID();
    const orgId = crypto.randomUUID();
    const wsId = crypto.randomUUID();
    const slugBase = params.org_name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');
    const slug = `${slugBase || 'org'}-${crypto.randomBytes(2).toString('hex')}`;

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(
          `INSERT INTO organizations (id, name, slug, plan_tier, stripe_customer_id, created_at) VALUES (?, ?, ?, 'free', NULL, ?)`
        )
        .run(orgId, params.org_name, slug, now);

      this.db
        .prepare(
          `INSERT INTO subscriptions (id, org_id, stripe_subscription_id, plan_code, status, max_connections, max_users, retention_days, current_period_end) VALUES (?, ?, NULL, 'free', 'active', ?, ?, ?, ?)`
        )
        .run(
          crypto.randomUUID(),
          orgId,
          PLAN_LIMITS.free.maxConnections,
          PLAN_LIMITS.free.maxUsers,
          PLAN_LIMITS.free.retentionDays,
          new Date(Date.now() + 30 * 86_400_000).toISOString()
        );

      this.db
        .prepare(
          `INSERT INTO workspaces (id, org_id, name, environment_type, created_at) VALUES (?, ?, 'production', 'prod', ?)`
        )
        .run(wsId, orgId, now);

      this.db
        .prepare(
          `INSERT INTO policies (id, org_id, workspace_id, name, rules_json, is_active, created_at) VALUES (?, ?, ?, 'Default Production Policy', ?, 1, ?)`
        )
        .run(crypto.randomUUID(), orgId, wsId, JSON.stringify(DEFAULT_PROD_POLICY), now);

      this.db
        .prepare(
          `INSERT INTO users (id, external_auth_id, email, full_name, password_hash, created_at) VALUES (?, NULL, ?, ?, ?, ?)`
        )
        .run(userId, params.email.toLowerCase(), params.full_name, hashPassword(params.password), now);

      this.db
        .prepare(
          `INSERT INTO memberships (id, org_id, user_id, role, created_at) VALUES (?, ?, ?, 'owner', ?)`
        )
        .run(crypto.randomUUID(), orgId, userId, now);

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    this.appendAuditEvent(orgId, {
      actor_id: userId,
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
        id: userId,
        external_auth_id: null,
        email: params.email.toLowerCase(),
        full_name: params.full_name,
        created_at: now,
      },
      org: {
        id: orgId,
        name: params.org_name,
        slug,
        plan_tier: 'free',
        stripe_customer_id: null,
        created_at: now,
      },
      workspace: {
        id: wsId,
        org_id: orgId,
        name: 'production',
        environment_type: 'prod',
        created_at: now,
      },
      role: 'owner',
    };
  }

  public authenticatePasswordUser(email: string, password: string): {
    user_id: string;
    email: string;
    full_name: string;
    org_id: string;
    org_name: string;
    role: Role;
  } | null {
    const row = this.db
      .prepare(
        `
        SELECT u.id as user_id, u.email, u.full_name, u.password_hash, m.org_id, o.name as org_name, m.role
        FROM users u
        JOIN memberships m ON m.user_id = u.id
        JOIN organizations o ON o.id = m.org_id
        WHERE LOWER(u.email) = LOWER(?)
        LIMIT 1
        `
      )
      .get(email) as
      | {
          user_id: string;
          email: string;
          full_name: string;
          password_hash: string | null;
          org_id: string;
          org_name: string;
          role: Role;
        }
      | undefined;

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

  public lookupUserByEmailForAudit(email: string): {
    user_id: string;
    email: string;
    full_name: string;
    org_id: string;
    org_name: string;
    role: Role;
  } | null {
    const row = this.db
      .prepare(
        `
        SELECT u.id as user_id, u.email, u.full_name, m.org_id, o.name as org_name, m.role
        FROM users u
        JOIN memberships m ON m.user_id = u.id
        JOIN organizations o ON o.id = m.org_id
        WHERE LOWER(u.email) = LOWER(?)
        LIMIT 1
        `
      )
      .get(email) as
      | {
          user_id: string;
          email: string;
          full_name: string;
          org_id: string;
          org_name: string;
          role: Role;
        }
      | undefined;
    return row ?? null;
  }

  // --- Tenant-Isolated Fail-Closed Queries (REQ-001, SEC-001, TEST-002, TEST-003) ---
  public getOrganization(tenantId: string | null | undefined): Organization | null {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return null;
    const row = this.db.prepare(`SELECT * FROM organizations WHERE id = ?`).get(tid) as
      | Organization
      | undefined;
    return row ?? null;
  }

  public listWorkspaces(tenantId: string | null | undefined): Workspace[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return []; // Fail-closed: 0 rows when tenant context missing
    return this.db
      .prepare(`SELECT * FROM workspaces WHERE org_id = ? ORDER BY created_at ASC`)
      .all(tid) as unknown as Workspace[];
  }

  public createWorkspace(
    tenantId: string | null | undefined,
    name: string,
    environment_type: EnvironmentType
  ): Workspace {
    const tid = this.requireWriteTenantId(tenantId);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO workspaces (id, org_id, name, environment_type, created_at) VALUES (?, ?, ?, ?, ?)`
      )
      .run(id, tid, name, environment_type, now);
    this.db
      .prepare(
        `INSERT INTO policies (id, org_id, workspace_id, name, rules_json, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)`
      )
      .run(crypto.randomUUID(), tid, id, `${name} Default Policy`, JSON.stringify(DEFAULT_PROD_POLICY), now);
    return { id, org_id: tid, name, environment_type, created_at: now };
  }

  public listTeamMembers(tenantId: string | null | undefined): Array<{
    membership_id: string;
    user_id: string;
    email: string;
    full_name: string;
    role: Role;
    created_at: string;
  }> {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.db
      .prepare(
        `
        SELECT m.id as membership_id, u.id as user_id, u.email, u.full_name, m.role, m.created_at
        FROM memberships m
        JOIN users u ON u.id = m.user_id
        WHERE m.org_id = ?
        ORDER BY m.created_at ASC
        `
      )
      .all(tid) as Array<{
      membership_id: string;
      user_id: string;
      email: string;
      full_name: string;
      role: Role;
      created_at: string;
    }>;
  }

  // --- Agents & Pairing Tokens (REQ-003, SEC-004, TEST-006, TEST-007) ---
  public listAgents(tenantId: string | null | undefined, workspaceId?: string): Agent[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    if (workspaceId) {
      return this.db
        .prepare(
          `SELECT id, org_id, workspace_id, name, status, last_heartbeat_at, version, created_at FROM agents WHERE org_id = ? AND workspace_id = ? ORDER BY created_at DESC`
        )
        .all(tid, workspaceId) as unknown as Agent[];
    }
    return this.db
      .prepare(
        `SELECT id, org_id, workspace_id, name, status, last_heartbeat_at, version, created_at FROM agents WHERE org_id = ? ORDER BY created_at DESC`
      )
      .all(tid) as unknown as Agent[];
  }

  public createPairingToken(
    tenantId: string | null | undefined,
    workspaceId: string,
    agentName: string,
    createdBy: string,
    ttlMinutes = 15
  ): { token: string; token_id: string; expires_at: string; agent_name: string } {
    const tid = this.requireWriteTenantId(tenantId);
    const ws = this.db
      .prepare(`SELECT id FROM workspaces WHERE id = ? AND org_id = ?`)
      .get(workspaceId, tid);
    if (!ws) throw new ForbiddenError('WORKSPACE_NOT_FOUND', 'Workspace does not belong to active tenant.');

    const rawToken = `dg_pair_${crypto.randomBytes(24).toString('hex')}`;
    const tokenHash = sha256Hex(rawToken);
    const id = crypto.randomUUID();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlMinutes * 60_000).toISOString();

    this.db
      .prepare(
        `INSERT INTO pairing_tokens (id, org_id, workspace_id, agent_name, token_hash, expires_at, consumed_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)`
      )
      .run(id, tid, workspaceId, agentName, tokenHash, expiresAt, createdBy, now.toISOString());

    return { token: rawToken, token_id: id, expires_at: expiresAt, agent_name: agentName };
  }

  public consumePairingTokenAndPairAgent(
    rawToken: string,
    version = '1.0.0'
  ): { agent: Agent; agent_credential: string } | null {
    const tokenHash = sha256Hex(rawToken);
    const row = this.db
      .prepare(`SELECT * FROM pairing_tokens WHERE token_hash = ?`)
      .get(tokenHash) as
      | {
          id: string;
          org_id: string;
          workspace_id: string;
          agent_name: string;
          expires_at: string;
          consumed_at: string | null;
        }
      | undefined;

    if (!row) return null;
    if (row.consumed_at) return null; // Single-use token already consumed (TEST-006)
    if (new Date(row.expires_at).getTime() <= Date.now()) return null; // Expired (TEST-006)

    const now = new Date().toISOString();
    const agentCredential = `dg_agent_${crypto.randomBytes(24).toString('hex')}`;
    const agentId = crypto.randomUUID();

    this.db.exec('BEGIN');
    try {
      const updated = this.db
        .prepare(`UPDATE pairing_tokens SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`)
        .run(now, row.id);
      if (updated.changes !== 1) {
        this.db.exec('ROLLBACK');
        return null;
      }
      this.db
        .prepare(
          `INSERT INTO agents (id, org_id, workspace_id, name, token_hash, status, last_heartbeat_at, version, created_at) VALUES (?, ?, ?, ?, ?, 'HEALTHY', ?, ?, ?)`
        )
        .run(agentId, row.org_id, row.workspace_id, row.agent_name, sha256Hex(agentCredential), now, version, now);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return {
      agent: {
        id: agentId,
        org_id: row.org_id,
        workspace_id: row.workspace_id,
        name: row.agent_name,
        status: 'HEALTHY',
        last_heartbeat_at: now,
        version,
        created_at: now,
      },
      agent_credential: agentCredential,
    };
  }

  public authenticateAgentCredential(agentId: string, agentSecret: string): Agent | null {
    if (!agentId || !agentSecret || !UUID_REGEX.test(agentId)) return null;
    const row = this.db
      .prepare(
        `SELECT id, org_id, workspace_id, name, token_hash, status, last_heartbeat_at, version, created_at FROM agents WHERE id = ?`
      )
      .get(agentId) as (Agent & { token_hash: string }) | undefined;
    if (!row) return null;
    if (row.status === 'REVOKED') return null;
    if (!verifySecretHash(agentSecret, row.token_hash)) return null;
    return {
      id: row.id,
      org_id: row.org_id,
      workspace_id: row.workspace_id,
      name: row.name,
      status: row.status,
      last_heartbeat_at: row.last_heartbeat_at,
      version: row.version,
      created_at: row.created_at,
    };
  }

  public recordAgentHeartbeat(agentId: string, status: Agent['status'] = 'HEALTHY'): void {
    const now = new Date().toISOString();
    this.db
      .prepare(`UPDATE agents SET status = ?, last_heartbeat_at = ? WHERE id = ? AND status != 'REVOKED'`)
      .run(status, now, agentId);
  }

  public revokeAgent(tenantId: string | null | undefined, agentId: string): Agent {
    const tid = this.requireWriteTenantId(tenantId);
    const existing = this.db
      .prepare(
        `SELECT id, org_id, workspace_id, name, status, last_heartbeat_at, version, created_at FROM agents WHERE id = ? AND org_id = ?`
      )
      .get(agentId, tid) as Agent | undefined;
    if (!existing) {
      throw new ForbiddenError('AGENT_NOT_FOUND', 'Edge agent not found in active tenant.');
    }
    const invalidatedHash = sha256Hex(`REVOKED_${crypto.randomBytes(24).toString('hex')}`);
    this.db
      .prepare(`UPDATE agents SET status = 'REVOKED', token_hash = ? WHERE id = ? AND org_id = ?`)
      .run(invalidatedHash, agentId, tid);
    return { ...existing, status: 'REVOKED' };
  }

  // --- Targets & Plan Connection Entitlements (REQ-004, REQ-010, TEST-022) ---
  public listTargets(tenantId: string | null | undefined, workspaceId?: string): DbTarget[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    if (workspaceId) {
      return this.db
        .prepare(`SELECT * FROM db_targets WHERE org_id = ? AND workspace_id = ? ORDER BY created_at DESC`)
        .all(tid, workspaceId) as unknown as DbTarget[];
    }
    return this.db
      .prepare(`SELECT * FROM db_targets WHERE org_id = ? ORDER BY created_at DESC`)
      .all(tid) as unknown as DbTarget[];
  }

  public getTarget(tenantId: string | null | undefined, targetId: string): DbTarget | null {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return null;
    const row = this.db
      .prepare(`SELECT * FROM db_targets WHERE id = ? AND org_id = ?`)
      .get(targetId, tid) as unknown as DbTarget | undefined;
    return row ?? null;
  }

  public createTarget(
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
  ): DbTarget {
    const tid = this.requireWriteTenantId(tenantId);

    // Enforce plan connection entitlement (REQ-010, TEST-022)
    const sub = this.getSubscription(tid);
    const currentCountRow = this.db
      .prepare(`SELECT COUNT(*) as cnt FROM db_targets WHERE org_id = ?`)
      .get(tid) as { cnt: number };
    if (sub && currentCountRow.cnt >= sub.max_connections) {
      throw new ForbiddenError(
        'PLAN_CONNECTION_LIMIT_REACHED',
        `Plan '${sub.plan_code}' allows at most ${sub.max_connections} database targets. Upgrade subscription to add more targets.`
      );
    }

    const agent = this.db
      .prepare(`SELECT id FROM agents WHERE id = ? AND org_id = ?`)
      .get(params.agent_id, tid);
    if (!agent) {
      throw new ForbiddenError('AGENT_NOT_FOUND', 'Selected agent does not belong to active tenant.');
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO db_targets (id, org_id, workspace_id, agent_id, name, engine, host_label, read_role_ref, write_role_ref, tls_mode, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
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
        now
      );

    return { id, org_id: tid, ...params, created_at: now };
  }

  // --- Policies ---
  public listPolicies(tenantId: string | null | undefined, workspaceId?: string): Policy[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    const rows = (
      workspaceId
        ? this.db
            .prepare(`SELECT * FROM policies WHERE org_id = ? AND workspace_id = ? ORDER BY created_at DESC`)
            .all(tid, workspaceId)
        : this.db.prepare(`SELECT * FROM policies WHERE org_id = ? ORDER BY created_at DESC`).all(tid)
    ) as Array<{
      id: string;
      org_id: string;
      workspace_id: string;
      name: string;
      rules_json: string;
      is_active: number;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      org_id: r.org_id,
      workspace_id: r.workspace_id,
      name: r.name,
      rules: JSON.parse(r.rules_json) as PolicyRules,
      is_active: r.is_active === 1,
      created_at: r.created_at,
    }));
  }

  public getActivePolicyForWorkspace(
    tenantId: string | null | undefined,
    workspaceId: string
  ): PolicyRules {
    const policies = this.listPolicies(tenantId, workspaceId);
    const active = policies.find((p) => p.is_active);
    return active ? active.rules : DEFAULT_PROD_POLICY;
  }

  public updatePolicyRules(
    tenantId: string | null | undefined,
    policyId: string,
    rules: PolicyRules
  ): Policy | null {
    const tid = this.requireWriteTenantId(tenantId);
    const res = this.db
      .prepare(`UPDATE policies SET rules_json = ? WHERE id = ? AND org_id = ?`)
      .run(JSON.stringify(rules), policyId, tid);
    if (res.changes === 0) return null;
    const row = this.db
      .prepare(`SELECT * FROM policies WHERE id = ? AND org_id = ?`)
      .get(policyId, tid) as {
      id: string;
      org_id: string;
      workspace_id: string;
      name: string;
      rules_json: string;
      is_active: number;
      created_at: string;
    };
    return {
      id: row.id,
      org_id: row.org_id,
      workspace_id: row.workspace_id,
      name: row.name,
      rules: JSON.parse(row.rules_json) as PolicyRules,
      is_active: row.is_active === 1,
      created_at: row.created_at,
    };
  }

  // --- Query Requests, Approvals & Execution Leases (REQ-006, SEC-005, SEC-006, TEST-013..015) ---
  public createQueryRequest(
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
  ): QueryRequest {
    const tid = this.requireWriteTenantId(tenantId);
    const id = crypto.randomUUID();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + params.ttl_minutes * 60_000).toISOString();

    this.db
      .prepare(
        `
        INSERT INTO query_requests (
          id, org_id, workspace_id, target_id, requester_id, sql_text, sql_normalized,
          ast_hash, risk_level, risk_category, policy_decision, required_approvals,
          status, justification, ticket_ref, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `
      )
      .run(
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
        now.toISOString()
      );

    return this.getQueryRequest(tid, id)!;
  }

  public getQueryRequest(tenantId: string | null | undefined, requestId: string): QueryRequest | null {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return null;
    const row = this.db
      .prepare(
        `
        SELECT qr.*, t.name as target_name, u.email as requester_email, u.full_name as requester_name,
          (SELECT COUNT(*) FROM approvals a WHERE a.request_id = qr.id AND a.decision = 'approved') as approval_count
        FROM query_requests qr
        JOIN db_targets t ON t.id = qr.target_id
        JOIN users u ON u.id = qr.requester_id
        WHERE qr.id = ? AND qr.org_id = ?
        `
      )
      .get(requestId, tid) as Record<string, unknown> | undefined;
    if (!row) return null;
    return this.mapQueryRequest(row);
  }

  public listQueryRequests(
    tenantId: string | null | undefined,
    statusFilter?: string
  ): QueryRequest[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    const base = `
      SELECT qr.*, t.name as target_name, u.email as requester_email, u.full_name as requester_name,
        (SELECT COUNT(*) FROM approvals a WHERE a.request_id = qr.id AND a.decision = 'approved') as approval_count
      FROM query_requests qr
      JOIN db_targets t ON t.id = qr.target_id
      JOIN users u ON u.id = qr.requester_id
      WHERE qr.org_id = ?
    `;
    const rows = (
      statusFilter && statusFilter !== 'all'
        ? this.db.prepare(`${base} AND qr.status = ? ORDER BY qr.created_at DESC`).all(tid, statusFilter)
        : this.db.prepare(`${base} ORDER BY qr.created_at DESC`).all(tid)
    ) as Record<string, unknown>[];

    return rows.map((r) => this.mapQueryRequest(r));
  }

  private mapQueryRequest(row: Record<string, unknown>): QueryRequest {
    return {
      id: String(row.id),
      org_id: String(row.org_id),
      workspace_id: String(row.workspace_id),
      target_id: String(row.target_id),
      target_name: row.target_name ? String(row.target_name) : undefined,
      requester_id: String(row.requester_id),
      requester_email: row.requester_email ? String(row.requester_email) : undefined,
      requester_name: row.requester_name ? String(row.requester_name) : undefined,
      sql_text: String(row.sql_text),
      sql_normalized: String(row.sql_normalized),
      ast_hash: String(row.ast_hash),
      risk_level: row.risk_level as RiskLevel,
      risk_category: row.risk_category as RiskCategory,
      policy_decision: row.policy_decision as 'ALLOW' | 'REQUIRE_APPROVAL' | 'BLOCK',
      required_approvals: Number(row.required_approvals ?? 0),
      approval_count: Number(row.approval_count ?? 0),
      status: row.status as QueryRequest['status'],
      justification: String(row.justification ?? ''),
      ticket_ref: row.ticket_ref ? String(row.ticket_ref) : null,
      expires_at: String(row.expires_at),
      created_at: String(row.created_at),
      executed_at: row.executed_at ? String(row.executed_at) : null,
      execution_summary: row.execution_summary_json
        ? (JSON.parse(String(row.execution_summary_json)) as QueryExecutionResult)
        : null,
      lease_id: row.lease_id ? String(row.lease_id) : null,
    };
  }

  public listApprovalsForRequest(
    tenantId: string | null | undefined,
    requestId: string
  ): ApprovalRecord[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    return this.db
      .prepare(
        `
        SELECT a.*, u.full_name as approver_name, u.email as approver_email
        FROM approvals a
        JOIN users u ON u.id = a.approver_id
        WHERE a.org_id = ? AND a.request_id = ?
        ORDER BY a.decided_at ASC
        `
      )
      .all(tid, requestId) as unknown as ApprovalRecord[];
  }

  public decideQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    approverId: string,
    decision: 'approved' | 'rejected',
    comment: string
  ): { request: QueryRequest; approval: ApprovalRecord; lease?: SignedExecutionLease } {
    const tid = this.requireWriteTenantId(tenantId);
    const req = this.getQueryRequest(tid, requestId);
    if (!req) {
      throw new ForbiddenError('REQUEST_NOT_FOUND', 'Query request not found in active tenant.');
    }
    // API-layer Separation of Duties check (SEC-005, TEST-014) — also enforced by DB trigger!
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
      this.db
        .prepare(`UPDATE query_requests SET status = 'expired' WHERE id = ? AND org_id = ?`)
        .run(requestId, tid);
      throw new ConflictError('REQUEST_EXPIRED', 'Query request has expired.');
    }

    const approvalId = crypto.randomUUID();
    const now = new Date().toISOString();

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(
          `INSERT INTO approvals (id, org_id, request_id, approver_id, decision, comment, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(approvalId, tid, requestId, approverId, decision, comment, now);

      let lease: SignedExecutionLease | undefined;

      if (decision === 'rejected') {
        this.db
          .prepare(`UPDATE query_requests SET status = 'rejected' WHERE id = ? AND org_id = ?`)
          .run(requestId, tid);
      } else {
        const countRow = this.db
          .prepare(
            `SELECT COUNT(*) as cnt FROM approvals WHERE request_id = ? AND decision = 'approved'`
          )
          .get(requestId) as { cnt: number };

        if (countRow.cnt >= Math.max(1, req.required_approvals)) {
          const policy = this.getActivePolicyForWorkspace(tid, req.workspace_id);
          const target = this.getTarget(tid, req.target_id)!;
          const approverRows = this.db
            .prepare(
              `SELECT DISTINCT approver_id FROM approvals WHERE request_id = ? AND decision = 'approved' ORDER BY approver_id ASC`
            )
            .all(requestId) as Array<{ approver_id: string }>;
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
            approver_ids: approverRows.map((r) => r.approver_id),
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

          this.db
            .prepare(
              `INSERT INTO execution_leases (lease_id, org_id, request_id, target_id, role_type, payload_json, signature, issued_at, expires_at, consumed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
            )
            .run(
              leaseId,
              tid,
              req.id,
              req.target_id,
              payload.role_type,
              JSON.stringify(payload),
              signature,
              now,
              leaseExpires
            );

          this.db
            .prepare(
              `UPDATE query_requests SET status = 'approved', lease_id = ? WHERE id = ? AND org_id = ?`
            )
            .run(leaseId, requestId, tid);
        }
      }

      this.db.exec('COMMIT');

      return {
        request: this.getQueryRequest(tid, requestId)!,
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
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  public revokeQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    _revokerId: string,
    _reason: string
  ): { request: QueryRequest; lease_revoked: boolean } {
    const tid = this.requireWriteTenantId(tenantId);
    const req = this.getQueryRequest(tid, requestId);
    if (!req) {
      throw new ForbiddenError('REQUEST_NOT_FOUND', 'Query request not found in active tenant.');
    }
    if (req.status !== 'pending' && req.status !== 'approved') {
      throw new ConflictError(
        'REQUEST_NOT_REVOCABLE',
        `Query request in '${req.status}' state cannot be revoked.`
      );
    }

    const now = new Date().toISOString();
    this.db.exec('BEGIN');
    try {
      const reqRes = this.db
        .prepare(
          `UPDATE query_requests SET status = 'revoked' WHERE id = ? AND org_id = ? AND status IN ('pending', 'approved')`
        )
        .run(requestId, tid);
      if (reqRes.changes !== 1) {
        this.db.exec('ROLLBACK');
        throw new ConflictError(
          'REQUEST_NOT_REVOCABLE',
          'Query request state changed concurrently and cannot be revoked.'
        );
      }
      const leaseRes = this.db
        .prepare(
          `UPDATE execution_leases SET revoked_at = ? WHERE request_id = ? AND org_id = ? AND consumed_at IS NULL AND revoked_at IS NULL`
        )
        .run(now, requestId, tid);
      this.db.exec('COMMIT');
      return {
        request: this.getQueryRequest(tid, requestId)!,
        lease_revoked: Number(leaseRes.changes ?? 0) > 0,
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Already rolled back
      }
      throw err;
    }
  }

  public issueReadLease(
    tenantId: string | null | undefined,
    requestId: string,
    requesterId: string,
    target: DbTarget,
    sql: string,
    astHash: string,
    policy: PolicyRules
  ): SignedExecutionLease {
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

    this.db
      .prepare(
        `INSERT INTO execution_leases (lease_id, org_id, request_id, target_id, role_type, payload_json, signature, issued_at, expires_at, consumed_at) VALUES (?, ?, ?, ?, 'read', ?, ?, ?, ?, NULL)`
      )
      .run(leaseId, tid, requestId, target.id, JSON.stringify(payload), signature, now, expiresAt);

    this.db
      .prepare(`UPDATE query_requests SET lease_id = ? WHERE id = ? AND org_id = ?`)
      .run(leaseId, requestId, tid);

    return { payload, signature };
  }

  public getSignedLease(
    tenantId: string | null | undefined,
    leaseId: string
  ): { lease: SignedExecutionLease; consumed_at: string | null; revoked_at: string | null } | null {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return null;
    const row = this.db
      .prepare(`SELECT * FROM execution_leases WHERE lease_id = ? AND org_id = ?`)
      .get(leaseId, tid) as
      | { payload_json: string; signature: string; consumed_at: string | null; revoked_at: string | null }
      | undefined;
    if (!row) return null;
    return {
      lease: {
        payload: JSON.parse(row.payload_json) as ExecutionLeasePayload,
        signature: row.signature,
      },
      consumed_at: row.consumed_at,
      revoked_at: row.revoked_at ?? null,
    };
  }

  /**
   * Atomically consumes a signed single-use execution lease (SEC-006, TEST-015, T-0502).
   * - Revoked lease -> 409 APPROVAL_REVOKED
   * - Already consumed / concurrent replay -> 409 LEASE_INVALID
   * - Expired TTL -> 410 LEASE_EXPIRED
   * - Invalid HMAC / SQL hash -> 409 LEASE_INVALID
   */
  public consumeExecutionLease(
    tenantId: string | null | undefined,
    leaseId: string
  ): SignedExecutionLease {
    const tid = this.requireWriteTenantId(tenantId);
    const found = this.getSignedLease(tid, leaseId);
    if (!found) {
      throw new ConflictError('LEASE_INVALID', 'Execution lease does not exist for active tenant.');
    }
    if (found.revoked_at) {
      throw new ConflictError(
        'APPROVAL_REVOKED',
        'Execution lease was revoked before execution.'
      );
    }
    if (found.consumed_at) {
      throw new ConflictError(
        'LEASE_INVALID',
        'Execution lease has already been consumed (replay blocked).'
      );
    }
    const expiresMs = new Date(found.lease.payload.expires_at).getTime();
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
      throw new GoneError('LEASE_EXPIRED', 'Execution lease TTL has expired.');
    }
    if (!verifyExecutionLease(found.lease.payload, found.lease.signature)) {
      throw new ConflictError(
        'LEASE_INVALID',
        'Execution lease signature or SQL integrity verification failed.'
      );
    }

    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE execution_leases SET consumed_at = ? WHERE lease_id = ? AND org_id = ? AND consumed_at IS NULL AND revoked_at IS NULL`
      )
      .run(now, leaseId, tid);
    if (res.changes !== 1) {
      const latest = this.getSignedLease(tid, leaseId);
      if (latest?.revoked_at) {
        throw new ConflictError('APPROVAL_REVOKED', 'Execution lease was concurrently revoked.');
      }
      throw new ConflictError('LEASE_INVALID', 'Execution lease was concurrently consumed.');
    }
    return found.lease;
  }

  public markRequestExecuted(
    tenantId: string | null | undefined,
    requestId: string,
    summary: QueryExecutionResult
  ): QueryRequest {
    const tid = this.requireWriteTenantId(tenantId);
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE query_requests SET status = 'executed', executed_at = ?, execution_summary_json = ? WHERE id = ? AND org_id = ?`
      )
      .run(now, JSON.stringify(summary), requestId, tid);
    return this.getQueryRequest(tid, requestId)!;
  }

  // --- Immutable Hash-Chained Audit Ledger (REQ-007, SEC-007, TEST-016, TEST-017, T-0503) ---
  public appendAuditEvent(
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
  ): AuditEvent {
    const tid = this.requireWriteTenantId(tenantId);
    const last = this.db
      .prepare(
        `SELECT seq_num, event_hash FROM audit_events WHERE org_id = ? ORDER BY seq_num DESC LIMIT 1`
      )
      .get(tid) as { seq_num: number; event_hash: string } | undefined;

    const seqNum = last ? last.seq_num + 1 : 1;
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

    this.db
      .prepare(
        `
        INSERT INTO audit_events (
          id, org_id, seq_num, actor_id, actor_email, target_id, target_name,
          event_type, sql_normalized, risk_level, outcome, rows_affected,
          metadata_json, prev_hash, event_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `
      )
      .run(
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
        createdAt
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
  }

  public listAuditEvents(
    tenantId: string | null | undefined,
    opts?: { actorIdOnly?: string; eventType?: string; limit?: number }
  ): AuditEvent[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    const conditions: string[] = ['org_id = ?'];
    const args: (string | number)[] = [tid];
    if (opts?.actorIdOnly) {
      conditions.push('actor_id = ?');
      args.push(opts.actorIdOnly);
    }
    if (opts?.eventType && opts.eventType !== 'all') {
      conditions.push('event_type = ?');
      args.push(opts.eventType);
    }
    const limit = Math.min(500, Math.max(1, opts?.limit ?? 100));
    args.push(limit);

    return this.db
      .prepare(
        `SELECT * FROM audit_events WHERE ${conditions.join(' AND ')} ORDER BY seq_num DESC LIMIT ?`
      )
      .all(...args) as unknown as AuditEvent[];
  }

  public verifyAuditChain(tenantId: string | null | undefined): {
    valid: boolean;
    checked_count: number;
    broken_at_seq: number | null;
    reason?: string;
    head_hash: string | null;
  } {
    const tid = this.assertTenantId(tenantId);
    if (!tid) {
      return { valid: false, checked_count: 0, broken_at_seq: null, reason: 'Missing tenant context.', head_hash: null };
    }
    const rows = this.db
      .prepare(`SELECT * FROM audit_events WHERE org_id = ? ORDER BY seq_num ASC`)
      .all(tid) as unknown as AuditEvent[];

    let expectedPrev = AUDIT_GENESIS_HASH;
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          checked_count: rows.length,
          broken_at_seq: row.seq_num,
          reason: `Chain link mismatch at seq_num=${row.seq_num}: prev_hash does not match prior event_hash.`,
          head_hash: rows[rows.length - 1]?.event_hash ?? null,
        };
      }
      const recomputed = computeCanonicalAuditHash({
        prev_hash: row.prev_hash,
        org_id: row.org_id,
        seq_num: row.seq_num,
        actor_id: row.actor_id,
        target_id: row.target_id,
        event_type: row.event_type,
        sql_normalized: row.sql_normalized,
        risk_level: row.risk_level,
        outcome: row.outcome,
        rows_affected: Number(row.rows_affected ?? 0),
        metadata_json: row.metadata_json,
        created_at: row.created_at,
      });
      if (recomputed !== row.event_hash) {
        return {
          valid: false,
          checked_count: rows.length,
          broken_at_seq: row.seq_num,
          reason: `Hash tamper detected at seq_num=${row.seq_num}: stored event_hash differs from SHA-256 preimage.`,
          head_hash: rows[rows.length - 1]?.event_hash ?? null,
        };
      }
      expectedPrev = row.event_hash;
    }

    return {
      valid: true,
      checked_count: rows.length,
      broken_at_seq: null,
      head_hash: rows[rows.length - 1]?.event_hash ?? null,
    };
  }

  // --- Posture Findings (REQ-011, TEST-021) ---
  public listPostureFindings(
    tenantId: string | null | undefined,
    targetId?: string
  ): PostureFinding[] {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return [];
    const base = `
      SELECT pf.*, t.name as target_name, t.engine as engine
      FROM posture_findings pf
      JOIN db_targets t ON t.id = pf.target_id
      WHERE pf.org_id = ?
    `;
    const rows = (
      targetId
        ? this.db.prepare(`${base} AND pf.target_id = ? ORDER BY pf.detected_at DESC`).all(tid, targetId)
        : this.db.prepare(`${base} ORDER BY pf.detected_at DESC`).all(tid)
    ) as Record<string, unknown>[];

    return rows.map((r) => ({
      id: String(r.id),
      org_id: String(r.org_id),
      target_id: String(r.target_id),
      target_name: String(r.target_name),
      engine: r.engine as DbEngine,
      check_code: String(r.check_code),
      title: String(r.title),
      severity: r.severity as PostureFinding['severity'],
      status: r.status as PostureFinding['status'],
      remediation: String(r.remediation),
      evidence: JSON.parse(String(r.evidence_json)) as Record<string, unknown>,
      detected_at: String(r.detected_at),
      resolved_at: r.resolved_at ? String(r.resolved_at) : null,
    }));
  }

  public upsertPostureFindings(
    tenantId: string | null | undefined,
    targetId: string,
    findings: Array<Omit<PostureFinding, 'id' | 'org_id' | 'target_id' | 'detected_at' | 'resolved_at'>>
  ): PostureFinding[] {
    const tid = this.requireWriteTenantId(tenantId);
    const now = new Date().toISOString();
    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(`DELETE FROM posture_findings WHERE org_id = ? AND target_id = ?`)
        .run(tid, targetId);
      const stmt = this.db.prepare(`
        INSERT INTO posture_findings (id, org_id, target_id, check_code, title, severity, status, remediation, evidence_json, detected_at, resolved_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const f of findings) {
        stmt.run(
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
          f.status === 'RESOLVED' ? now : null
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.listPostureFindings(tid, targetId);
  }

  // --- Persistent JWT Revocation (T-0701) ---
  public revokeToken(
    tenantId: string | null | undefined,
    jti: string,
    userId: string,
    expiresAt: string
  ): void {
    const tid = this.requireWriteTenantId(tenantId);
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT OR IGNORE INTO revoked_tokens (jti, org_id, user_id, revoked_at, expires_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(jti, tid, userId, now, expiresAt);
  }

  public isTokenRevoked(tenantId: string | null | undefined, jti: string): boolean {
    const tid = this.assertTenantId(tenantId);
    if (!tid || !jti) return false;
    const row = this.db
      .prepare(`SELECT jti FROM revoked_tokens WHERE org_id = ? AND jti = ?`)
      .get(tid, jti);
    return Boolean(row);
  }

  // --- Billing, Subscriptions & Idempotent Stripe Webhooks (REQ-010, TEST-022) ---
  public getSubscription(tenantId: string | null | undefined): Subscription | null {
    const tid = this.assertTenantId(tenantId);
    if (!tid) return null;
    const row = this.db
      .prepare(`SELECT * FROM subscriptions WHERE org_id = ?`)
      .get(tid) as unknown as Subscription | undefined;
    return row ?? null;
  }

  public processStripeWebhookIdempotently(params: {
    stripe_event_id: string;
    org_id: string;
    event_type: string;
    plan_code: PlanCode;
    stripe_subscription_id?: string;
    status?: Subscription['status'];
  }): { duplicate: boolean; subscription: Subscription | null } {
    const tid = this.requireWriteTenantId(params.org_id);
    const existing = this.db
      .prepare(`SELECT stripe_event_id FROM stripe_webhook_events WHERE stripe_event_id = ?`)
      .get(params.stripe_event_id);
    if (existing) {
      return { duplicate: true, subscription: this.getSubscription(tid) };
    }

    const limits = PLAN_LIMITS[params.plan_code];
    const now = new Date().toISOString();
    const periodEnd = new Date(Date.now() + 30 * 86_400_000).toISOString();

    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(
          `INSERT INTO stripe_webhook_events (stripe_event_id, org_id, event_type, processed_at) VALUES (?, ?, ?, ?)`
        )
        .run(params.stripe_event_id, tid, params.event_type, now);

      this.db
        .prepare(
          `UPDATE organizations SET plan_tier = ? WHERE id = ?`
        )
        .run(params.plan_code, tid);

      this.db
        .prepare(
          `
          UPDATE subscriptions
          SET plan_code = ?, status = ?, stripe_subscription_id = COALESCE(?, stripe_subscription_id),
              max_connections = ?, max_users = ?, retention_days = ?, current_period_end = ?
          WHERE org_id = ?
          `
        )
        .run(
          params.plan_code,
          params.status ?? 'active',
          params.stripe_subscription_id ?? null,
          limits.maxConnections,
          limits.maxUsers,
          limits.retentionDays,
          periodEnd,
          tid
        );

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return { duplicate: false, subscription: this.getSubscription(tid) };
  }
}
