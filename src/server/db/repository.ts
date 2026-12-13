import {
  AUDIT_GENESIS_HASH,
  canonicalizeAuditMetadata,
  computeCanonicalAuditHash,
} from '../security.ts';
import { DataGuardStore } from '../store.ts';
import type {
  Agent,
  ApprovalRecord,
  AuditEvent,
  DbEngine,
  DbTarget,
  EnvironmentType,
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

export type StorageMode = 'postgres' | 'sqlite_sandbox';

export class StorageConfigurationError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
    this.name = 'StorageConfigurationError';
  }
}

export interface DevPersonaRecord {
  user_id: string;
  email: string;
  full_name: string;
  org_id: string;
  org_name: string;
  role: Role;
}

export interface TeamMemberRecord {
  membership_id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: Role;
  created_at: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checked_count: number;
  broken_at_seq: number | null;
  reason?: string;
  head_hash: string | null;
}

export { AUDIT_GENESIS_HASH, canonicalizeAuditMetadata, computeCanonicalAuditHash };

/**
 * Storage-agnostic async Control Plane Repository (Phase 2 / T-0201 / ADR-002).
 * Implemented by both PostgresControlPlaneStore (canonical production)
 * and SqliteControlPlaneRepository (explicit sandbox/unit-test adapter).
 */
export interface ControlPlaneRepository {
  readonly storageMode: StorageMode;

  ping(): Promise<boolean>;
  close(): Promise<void>;
  getSeededAgentCredential(agentId: string): string | undefined;

  // Pre-auth & membership resolution
  listDevPersonas(): Promise<DevPersonaRecord[]>;
  getMembershipForUser(userId: string, orgId: string): Promise<DevPersonaRecord | null>;
  registerUserAndOrg(params: {
    email: string;
    full_name: string;
    password: string;
    org_name: string;
  }): Promise<{ user: User; org: Organization; workspace: Workspace; role: Role }>;
  authenticatePasswordUser(email: string, password: string): Promise<DevPersonaRecord | null>;
  lookupUserByEmailForAudit(email: string): Promise<DevPersonaRecord | null>;
  revokeToken(
    tenantId: string | null | undefined,
    jti: string,
    userId: string,
    expiresAt: string
  ): Promise<void>;
  isTokenRevoked(tenantId: string | null | undefined, jti: string): Promise<boolean>;

  // Tenant-scoped organization & workspace management
  getOrganization(tenantId: string | null | undefined): Promise<Organization | null>;
  listWorkspaces(tenantId: string | null | undefined): Promise<Workspace[]>;
  createWorkspace(
    tenantId: string | null | undefined,
    name: string,
    environment_type: EnvironmentType
  ): Promise<Workspace>;
  listTeamMembers(tenantId: string | null | undefined): Promise<TeamMemberRecord[]>;

  // Agents & pairing
  listAgents(tenantId: string | null | undefined, workspaceId?: string): Promise<Agent[]>;
  createPairingToken(
    tenantId: string | null | undefined,
    workspaceId: string,
    agentName: string,
    createdBy: string,
    ttlMinutes?: number
  ): Promise<{ token: string; token_id: string; expires_at: string; agent_name: string }>;
  consumePairingTokenAndPairAgent(
    rawToken: string,
    version?: string
  ): Promise<{ agent: Agent; agent_credential: string } | null>;
  authenticateAgentCredential(agentId: string, agentSecret: string): Promise<Agent | null>;
  recordAgentHeartbeat(agentId: string, status?: Agent['status']): Promise<void>;
  revokeAgent(tenantId: string | null | undefined, agentId: string): Promise<Agent>;

  // Database targets
  listTargets(tenantId: string | null | undefined, workspaceId?: string): Promise<DbTarget[]>;
  getTarget(tenantId: string | null | undefined, targetId: string): Promise<DbTarget | null>;
  createTarget(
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
  ): Promise<DbTarget>;

  // Policies
  listPolicies(tenantId: string | null | undefined, workspaceId?: string): Promise<Policy[]>;
  getActivePolicyForWorkspace(
    tenantId: string | null | undefined,
    workspaceId: string
  ): Promise<PolicyRules>;
  updatePolicyRules(
    tenantId: string | null | undefined,
    policyId: string,
    rules: PolicyRules
  ): Promise<Policy | null>;

  // Query requests, approvals & execution leases
  createQueryRequest(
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
  ): Promise<QueryRequest>;
  getQueryRequest(
    tenantId: string | null | undefined,
    requestId: string
  ): Promise<QueryRequest | null>;
  listQueryRequests(
    tenantId: string | null | undefined,
    statusFilter?: string
  ): Promise<QueryRequest[]>;
  listApprovalsForRequest(
    tenantId: string | null | undefined,
    requestId: string
  ): Promise<ApprovalRecord[]>;
  decideQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    approverId: string,
    decision: 'approved' | 'rejected',
    comment: string
  ): Promise<{ request: QueryRequest; approval: ApprovalRecord; lease?: SignedExecutionLease }>;
  revokeQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    revokerId: string,
    reason: string
  ): Promise<{ request: QueryRequest; lease_revoked: boolean }>;
  issueReadLease(
    tenantId: string | null | undefined,
    requestId: string,
    requesterId: string,
    target: DbTarget,
    sql: string,
    astHash: string,
    policy: PolicyRules
  ): Promise<SignedExecutionLease>;
  getSignedLease(
    tenantId: string | null | undefined,
    leaseId: string
  ): Promise<{ lease: SignedExecutionLease; consumed_at: string | null; revoked_at: string | null } | null>;
  consumeExecutionLease(
    tenantId: string | null | undefined,
    leaseId: string
  ): Promise<SignedExecutionLease>;
  markRequestExecuted(
    tenantId: string | null | undefined,
    requestId: string,
    summary: QueryExecutionResult
  ): Promise<QueryRequest>;

  // Append-only hash-chained audit ledger
  appendAuditEvent(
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
  ): Promise<AuditEvent>;
  listAuditEvents(
    tenantId: string | null | undefined,
    opts?: { actorIdOnly?: string; eventType?: string; limit?: number }
  ): Promise<AuditEvent[]>;
  verifyAuditChain(tenantId: string | null | undefined): Promise<AuditChainVerification>;

  // Security posture findings
  listPostureFindings(
    tenantId: string | null | undefined,
    targetId?: string
  ): Promise<PostureFinding[]>;
  upsertPostureFindings(
    tenantId: string | null | undefined,
    targetId: string,
    findings: Array<
      Omit<PostureFinding, 'id' | 'org_id' | 'target_id' | 'detected_at' | 'resolved_at'>
    >
  ): Promise<PostureFinding[]>;

  // Billing & subscriptions
  getSubscription(tenantId: string | null | undefined): Promise<Subscription | null>;
  processStripeWebhookIdempotently(params: {
    stripe_event_id: string;
    org_id: string;
    event_type: string;
    plan_code: PlanCode;
    stripe_subscription_id?: string;
    status?: Subscription['status'];
  }): Promise<{ duplicate: boolean; subscription: Subscription | null }>;
}

/**
 * Explicit Sandbox SQLite Adapter implementing ControlPlaneRepository.
 * Strictly gated behind ALLOW_SANDBOX_SQLITE=true or unit test mode (ADR-002).
 */
export class SqliteControlPlaneRepository implements ControlPlaneRepository {
  public readonly storageMode: StorageMode = 'sqlite_sandbox';
  public readonly sqliteStore: DataGuardStore;

  constructor(filename = ':memory:') {
    this.sqliteStore = new DataGuardStore(filename);
  }

  public async ping(): Promise<boolean> {
    const row = this.sqliteStore.db.prepare('SELECT 1 as ok').get() as { ok: number } | undefined;
    return row?.ok === 1;
  }

  public async close(): Promise<void> {
    this.sqliteStore.db.close();
  }

  public getSeededAgentCredential(agentId: string): string | undefined {
    return this.sqliteStore.getSeededAgentCredential(agentId);
  }

  public async listDevPersonas(): Promise<DevPersonaRecord[]> {
    return this.sqliteStore.listDevPersonas();
  }

  public async getMembershipForUser(
    userId: string,
    orgId: string
  ): Promise<DevPersonaRecord | null> {
    return this.sqliteStore.getMembershipForUser(userId, orgId);
  }

  public async registerUserAndOrg(params: {
    email: string;
    full_name: string;
    password: string;
    org_name: string;
  }) {
    return this.sqliteStore.registerUserAndOrg(params);
  }

  public async authenticatePasswordUser(
    email: string,
    password: string
  ): Promise<DevPersonaRecord | null> {
    return this.sqliteStore.authenticatePasswordUser(email, password);
  }

  public async lookupUserByEmailForAudit(email: string): Promise<DevPersonaRecord | null> {
    return this.sqliteStore.lookupUserByEmailForAudit(email);
  }

  public async revokeToken(
    tenantId: string | null | undefined,
    jti: string,
    userId: string,
    expiresAt: string
  ): Promise<void> {
    this.sqliteStore.revokeToken(tenantId, jti, userId, expiresAt);
  }

  public async isTokenRevoked(
    tenantId: string | null | undefined,
    jti: string
  ): Promise<boolean> {
    return this.sqliteStore.isTokenRevoked(tenantId, jti);
  }

  public async getOrganization(tenantId: string | null | undefined): Promise<Organization | null> {
    return this.sqliteStore.getOrganization(tenantId);
  }

  public async listWorkspaces(tenantId: string | null | undefined): Promise<Workspace[]> {
    return this.sqliteStore.listWorkspaces(tenantId);
  }

  public async createWorkspace(
    tenantId: string | null | undefined,
    name: string,
    environment_type: EnvironmentType
  ): Promise<Workspace> {
    return this.sqliteStore.createWorkspace(tenantId, name, environment_type);
  }

  public async listTeamMembers(tenantId: string | null | undefined): Promise<TeamMemberRecord[]> {
    return this.sqliteStore.listTeamMembers(tenantId);
  }

  public async listAgents(
    tenantId: string | null | undefined,
    workspaceId?: string
  ): Promise<Agent[]> {
    return this.sqliteStore.listAgents(tenantId, workspaceId);
  }

  public async createPairingToken(
    tenantId: string | null | undefined,
    workspaceId: string,
    agentName: string,
    createdBy: string,
    ttlMinutes = 15
  ) {
    return this.sqliteStore.createPairingToken(
      tenantId,
      workspaceId,
      agentName,
      createdBy,
      ttlMinutes
    );
  }

  public async consumePairingTokenAndPairAgent(rawToken: string, version = '1.0.0') {
    return this.sqliteStore.consumePairingTokenAndPairAgent(rawToken, version);
  }

  public async authenticateAgentCredential(
    agentId: string,
    agentSecret: string
  ): Promise<Agent | null> {
    return this.sqliteStore.authenticateAgentCredential(agentId, agentSecret);
  }

  public async recordAgentHeartbeat(
    agentId: string,
    status: Agent['status'] = 'HEALTHY'
  ): Promise<void> {
    this.sqliteStore.recordAgentHeartbeat(agentId, status);
  }

  public async revokeAgent(tenantId: string | null | undefined, agentId: string): Promise<Agent> {
    return this.sqliteStore.revokeAgent(tenantId, agentId);
  }

  public async listTargets(
    tenantId: string | null | undefined,
    workspaceId?: string
  ): Promise<DbTarget[]> {
    return this.sqliteStore.listTargets(tenantId, workspaceId);
  }

  public async getTarget(
    tenantId: string | null | undefined,
    targetId: string
  ): Promise<DbTarget | null> {
    return this.sqliteStore.getTarget(tenantId, targetId);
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
    return this.sqliteStore.createTarget(tenantId, params);
  }

  public async listPolicies(
    tenantId: string | null | undefined,
    workspaceId?: string
  ): Promise<Policy[]> {
    return this.sqliteStore.listPolicies(tenantId, workspaceId);
  }

  public async getActivePolicyForWorkspace(
    tenantId: string | null | undefined,
    workspaceId: string
  ): Promise<PolicyRules> {
    return this.sqliteStore.getActivePolicyForWorkspace(tenantId, workspaceId);
  }

  public async updatePolicyRules(
    tenantId: string | null | undefined,
    policyId: string,
    rules: PolicyRules
  ): Promise<Policy | null> {
    return this.sqliteStore.updatePolicyRules(tenantId, policyId, rules);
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
    return this.sqliteStore.createQueryRequest(tenantId, params);
  }

  public async getQueryRequest(
    tenantId: string | null | undefined,
    requestId: string
  ): Promise<QueryRequest | null> {
    return this.sqliteStore.getQueryRequest(tenantId, requestId);
  }

  public async listQueryRequests(
    tenantId: string | null | undefined,
    statusFilter?: string
  ): Promise<QueryRequest[]> {
    return this.sqliteStore.listQueryRequests(tenantId, statusFilter);
  }

  public async listApprovalsForRequest(
    tenantId: string | null | undefined,
    requestId: string
  ): Promise<ApprovalRecord[]> {
    return this.sqliteStore.listApprovalsForRequest(tenantId, requestId);
  }

  public async decideQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    approverId: string,
    decision: 'approved' | 'rejected',
    comment: string
  ) {
    return this.sqliteStore.decideQueryRequest(tenantId, requestId, approverId, decision, comment);
  }

  public async revokeQueryRequest(
    tenantId: string | null | undefined,
    requestId: string,
    revokerId: string,
    reason: string
  ) {
    return this.sqliteStore.revokeQueryRequest(tenantId, requestId, revokerId, reason);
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
    return this.sqliteStore.issueReadLease(
      tenantId,
      requestId,
      requesterId,
      target,
      sql,
      astHash,
      policy
    );
  }

  public async getSignedLease(tenantId: string | null | undefined, leaseId: string) {
    return this.sqliteStore.getSignedLease(tenantId, leaseId);
  }

  public async consumeExecutionLease(
    tenantId: string | null | undefined,
    leaseId: string
  ): Promise<SignedExecutionLease> {
    return this.sqliteStore.consumeExecutionLease(tenantId, leaseId);
  }

  public async markRequestExecuted(
    tenantId: string | null | undefined,
    requestId: string,
    summary: QueryExecutionResult
  ): Promise<QueryRequest> {
    return this.sqliteStore.markRequestExecuted(tenantId, requestId, summary);
  }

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
    return this.sqliteStore.appendAuditEvent(tenantId, params);
  }

  public async listAuditEvents(
    tenantId: string | null | undefined,
    opts?: { actorIdOnly?: string; eventType?: string; limit?: number }
  ): Promise<AuditEvent[]> {
    return this.sqliteStore.listAuditEvents(tenantId, opts);
  }

  public async verifyAuditChain(
    tenantId: string | null | undefined
  ): Promise<AuditChainVerification> {
    return this.sqliteStore.verifyAuditChain(tenantId);
  }

  public async listPostureFindings(
    tenantId: string | null | undefined,
    targetId?: string
  ): Promise<PostureFinding[]> {
    return this.sqliteStore.listPostureFindings(tenantId, targetId);
  }

  public async upsertPostureFindings(
    tenantId: string | null | undefined,
    targetId: string,
    findings: Array<
      Omit<PostureFinding, 'id' | 'org_id' | 'target_id' | 'detected_at' | 'resolved_at'>
    >
  ): Promise<PostureFinding[]> {
    return this.sqliteStore.upsertPostureFindings(tenantId, targetId, findings);
  }

  public async getSubscription(tenantId: string | null | undefined): Promise<Subscription | null> {
    return this.sqliteStore.getSubscription(tenantId);
  }

  public async processStripeWebhookIdempotently(params: {
    stripe_event_id: string;
    org_id: string;
    event_type: string;
    plan_code: PlanCode;
    stripe_subscription_id?: string;
    status?: Subscription['status'];
  }) {
    return this.sqliteStore.processStripeWebhookIdempotently(params);
  }
}
