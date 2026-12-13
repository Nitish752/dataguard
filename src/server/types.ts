export type Role = 'owner' | 'admin' | 'approver' | 'operator' | 'auditor';

export type EnvironmentType = 'prod' | 'staging' | 'dev';

export type DbEngine = 'postgres' | 'mysql' | 'mssql' | 'mongodb' | 'redis';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNPARSEABLE';

export type RiskCategory =
  | 'READ'
  | 'BOUNDED_WRITE'
  | 'DDL_PRIVILEGE'
  | 'DESTRUCTIVE'
  | 'UNPARSEABLE';

export type PolicyDecision = 'ALLOW' | 'REQUIRE_APPROVAL' | 'BLOCK';

export type QueryRequestStatus =
  | 'pending'
  | 'approved'
  | 'rejected'
  | 'executed'
  | 'expired'
  | 'blocked'
  | 'revoked';

export type PlanCode = 'free' | 'starter' | 'business' | 'enterprise';

export interface Organization {
  id: string;
  name: string;
  slug: string;
  plan_tier: PlanCode;
  stripe_customer_id: string | null;
  created_at: string;
}

export interface Workspace {
  id: string;
  org_id: string;
  name: string;
  environment_type: EnvironmentType;
  created_at: string;
}

export interface User {
  id: string;
  external_auth_id: string | null;
  email: string;
  full_name: string;
  created_at: string;
}

export interface Membership {
  id: string;
  org_id: string;
  user_id: string;
  role: Role;
  created_at: string;
}

export interface Agent {
  id: string;
  org_id: string;
  workspace_id: string;
  name: string;
  status: 'PENDING' | 'HEALTHY' | 'DEGRADED' | 'OFFLINE' | 'REVOKED';
  last_heartbeat_at: string | null;
  version: string;
  created_at: string;
}

export interface DbTarget {
  id: string;
  org_id: string;
  workspace_id: string;
  agent_id: string;
  name: string;
  engine: DbEngine;
  host_label: string;
  read_role_ref: string;
  write_role_ref: string;
  tls_mode: 'verify-full' | 'verify-ca' | 'require' | 'disable';
  created_at: string;
}

export interface PolicyRules {
  allow_read: boolean;
  require_approval_bounded_write: boolean;
  require_approval_ddl_privilege: boolean;
  block_destructive: boolean;
  allow_destructive_two_person_override: boolean;
  max_rows: number;
  statement_timeout_ms: number;
  lock_timeout_ms: number;
  lease_ttl_minutes: number;
}

export interface Policy {
  id: string;
  org_id: string;
  workspace_id: string;
  name: string;
  rules: PolicyRules;
  is_active: boolean;
  created_at: string;
}

export interface SqlEvaluationResult {
  dialect: 'postgres' | 'mysql';
  risk_level: RiskLevel;
  risk_category: RiskCategory;
  decision: PolicyDecision;
  required_approvals: number;
  ast_hash: string;
  sql_normalized: string;
  statement_count: number;
  statement_types: string[];
  tables: string[];
  reasons: string[];
  role_type: 'read' | 'write';
  max_rows: number;
  statement_timeout_ms: number;
}

export interface QueryRequest {
  id: string;
  org_id: string;
  workspace_id: string;
  target_id: string;
  target_name?: string;
  requester_id: string;
  requester_email?: string;
  requester_name?: string;
  sql_text: string;
  sql_normalized: string;
  ast_hash: string;
  risk_level: RiskLevel;
  risk_category: RiskCategory;
  policy_decision: PolicyDecision;
  required_approvals: number;
  approval_count?: number;
  status: QueryRequestStatus;
  justification: string;
  ticket_ref: string | null;
  expires_at: string;
  created_at: string;
  executed_at: string | null;
  execution_summary: QueryExecutionResult | null;
  lease_id?: string | null;
}

export interface ApprovalRecord {
  id: string;
  org_id: string;
  request_id: string;
  approver_id: string;
  approver_name?: string;
  approver_email?: string;
  decision: 'approved' | 'rejected';
  comment: string;
  decided_at: string;
}

export interface ExecutionLeasePayload {
  schema_version: '2';
  key_id: string;
  lease_id: string;
  nonce: string;
  org_id: string;
  agent_id: string;
  request_id: string;
  target_id: string;
  target_name: string;
  requester_id: string;
  approver_ids: string[];
  dialect: 'postgres' | 'mysql';
  role_type: 'read' | 'write';
  sql: string;
  sql_sha256: string;
  ast_hash: string;
  timeout_ms: number;
  max_rows: number;
  issued_at: string;
  expires_at: string;
}

export interface SignedExecutionLease {
  payload: ExecutionLeasePayload;
  signature: string;
}

export interface QueryExecutionResult {
  ok: boolean;
  role_used: 'dg_read' | 'dg_write';
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  rows_affected: number;
  truncated: boolean;
  duration_ms: number;
  execution_mode?: 'DEMO_SANDBOX' | 'LIVE_ADAPTER';
  error?: string;
  error_code?: string;
}

export interface AuditEvent {
  id: string;
  org_id: string;
  seq_num: number;
  actor_id: string;
  actor_email: string;
  target_id: string | null;
  target_name: string | null;
  event_type: string;
  sql_normalized: string | null;
  risk_level: RiskLevel | null;
  outcome: string;
  rows_affected: number;
  metadata_json: string;
  prev_hash: string;
  event_hash: string;
  created_at: string;
}

export type PostureScanMode = 'LIVE_CATALOG' | 'SANDBOX_LIMITED' | 'INTEGRATION_REQUIRED';

export interface PostureScanFindingInput {
  check_code: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'OPEN' | 'RESOLVED';
  remediation: string;
  evidence: Record<string, unknown>;
}

export interface PostureScanReport {
  scan_mode: PostureScanMode;
  engine: DbEngine;
  note: string;
  findings: PostureScanFindingInput[];
}

export interface PostureFinding {
  id: string;
  org_id: string;
  target_id: string;
  target_name?: string;
  engine?: DbEngine;
  check_code: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'OPEN' | 'RESOLVED';
  remediation: string;
  evidence: Record<string, unknown>;
  detected_at: string;
  resolved_at: string | null;
}

export interface Subscription {
  id: string;
  org_id: string;
  stripe_subscription_id: string | null;
  plan_code: PlanCode;
  status: 'active' | 'trialing' | 'past_due' | 'canceled';
  max_connections: number;
  max_users: number;
  retention_days: number;
  current_period_end: string;
}

export interface AuthSession {
  user_id: string;
  email: string;
  full_name: string;
  org_id: string;
  org_name: string;
  role: Role;
  jti?: string;
  iat?: number;
  iss?: string;
  aud?: string;
  exp: number;
}
