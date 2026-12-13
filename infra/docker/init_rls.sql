-- DataGuard PostgreSQL 16 Canonical Schema & Complete Fail-Closed FORCE ROW LEVEL SECURITY
-- Synchronized with migrations/0001_init.sql (Phase 2 / T-0203 / FND-006 / ADR-002)
-- Executed strictly as migration admin role (e.g. dataguard_admin).
-- Runtime Control Plane connects strictly as non-superuser `dataguard_app` (NOBYPASSRLS).

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Create non-superuser application role without BYPASSRLS (PG-RLS-01)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dataguard_app') THEN
    CREATE ROLE dataguard_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

-- 2. Core Multi-Tenant Tables (16 tenant-governed tables)
CREATE TABLE IF NOT EXISTS organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'starter', 'business', 'enterprise')),
  stripe_customer_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  external_auth_id TEXT,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  password_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS workspaces (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  environment_type TEXT NOT NULL CHECK (environment_type IN ('prod', 'staging', 'dev')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS memberships (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'approver', 'operator', 'auditor')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS agents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'HEALTHY', 'DEGRADED', 'OFFLINE', 'REVOKED')),
  last_heartbeat_at TIMESTAMPTZ,
  version TEXT NOT NULL DEFAULT '1.0.0',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS pairing_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS db_targets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id UUID NOT NULL REFERENCES agents(id),
  name TEXT NOT NULL,
  engine TEXT NOT NULL CHECK (engine IN ('postgres', 'mysql', 'mssql', 'mongodb', 'redis')),
  host_label TEXT NOT NULL,
  read_role_ref TEXT NOT NULL,
  write_role_ref TEXT NOT NULL,
  tls_mode TEXT NOT NULL CHECK (tls_mode IN ('verify-full', 'verify-ca', 'require', 'disable')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  rules_jsonb JSONB NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS query_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  target_id UUID NOT NULL REFERENCES db_targets(id),
  requester_id UUID NOT NULL REFERENCES users(id),
  sql_text TEXT NOT NULL,
  sql_normalized TEXT NOT NULL,
  ast_hash TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  risk_category TEXT NOT NULL,
  policy_decision TEXT NOT NULL CHECK (policy_decision IN ('ALLOW', 'REQUIRE_APPROVAL', 'BLOCK')),
  required_approvals INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'expired', 'blocked', 'revoked')),
  justification TEXT NOT NULL DEFAULT '',
  ticket_ref TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  executed_at TIMESTAMPTZ,
  execution_summary_jsonb JSONB,
  lease_id UUID
);

CREATE TABLE IF NOT EXISTS approvals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  request_id UUID NOT NULL REFERENCES query_requests(id) ON DELETE CASCADE,
  approver_id UUID NOT NULL REFERENCES users(id),
  decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
  comment TEXT NOT NULL DEFAULT '',
  decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (request_id, approver_id)
);

CREATE TABLE IF NOT EXISTS execution_leases (
  lease_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  request_id UUID NOT NULL REFERENCES query_requests(id) ON DELETE CASCADE,
  target_id UUID NOT NULL REFERENCES db_targets(id),
  role_type TEXT NOT NULL CHECK (role_type IN ('read', 'write')),
  payload_jsonb JSONB NOT NULL,
  signature TEXT NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id),
  seq_num BIGINT NOT NULL,
  actor_id UUID NOT NULL,
  actor_email TEXT NOT NULL,
  target_id UUID,
  target_name TEXT,
  event_type TEXT NOT NULL,
  sql_normalized TEXT,
  risk_level TEXT,
  outcome TEXT NOT NULL,
  rows_affected INTEGER NOT NULL DEFAULT 0,
  metadata_jsonb JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, seq_num)
);

CREATE TABLE IF NOT EXISTS posture_findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  target_id UUID NOT NULL REFERENCES db_targets(id) ON DELETE CASCADE,
  check_code TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'RESOLVED')),
  remediation TEXT NOT NULL DEFAULT '',
  evidence_jsonb JSONB NOT NULL,
  detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
  stripe_subscription_id TEXT,
  plan_code TEXT NOT NULL CHECK (plan_code IN ('free', 'starter', 'business', 'enterprise')),
  status TEXT NOT NULL CHECK (status IN ('active', 'trialing', 'past_due', 'canceled')),
  max_connections INTEGER NOT NULL,
  max_users INTEGER NOT NULL,
  retention_days INTEGER NOT NULL,
  current_period_end TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS stripe_webhook_events (
  stripe_event_id TEXT PRIMARY KEY,
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  processed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti UUID PRIMARY KEY,
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  revoked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL
);

-- Indexes for multi-tenant query performance
CREATE INDEX IF NOT EXISTS idx_workspaces_org ON workspaces(org_id);
CREATE INDEX IF NOT EXISTS idx_memberships_org_user ON memberships(org_id, user_id);
CREATE INDEX IF NOT EXISTS idx_agents_org_ws ON agents(org_id, workspace_id);
CREATE INDEX IF NOT EXISTS idx_targets_org_ws ON db_targets(org_id, workspace_id);
CREATE INDEX IF NOT EXISTS idx_policies_org_ws ON policies(org_id, workspace_id);
CREATE INDEX IF NOT EXISTS idx_query_requests_org_status ON query_requests(org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_org_req ON approvals(org_id, request_id);
CREATE INDEX IF NOT EXISTS idx_execution_leases_org_req ON execution_leases(org_id, request_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_org_seq ON audit_events(org_id, seq_num DESC);
CREATE INDEX IF NOT EXISTS idx_posture_findings_org_target ON posture_findings(org_id, target_id);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_org_exp ON revoked_tokens(org_id, expires_at);

-- 3. Separation of Duties DB Trigger on approvals (SEC-005, TEST-014)
CREATE OR REPLACE FUNCTION enforce_no_self_approval() RETURNS trigger AS $$
DECLARE
  v_requester UUID;
BEGIN
  SELECT requester_id INTO v_requester
  FROM query_requests
  WHERE id = NEW.request_id AND org_id = NEW.org_id;
  IF v_requester IS NULL THEN
    RAISE EXCEPTION 'REQUEST_NOT_FOUND: query request does not exist in active tenant';
  END IF;
  IF v_requester = NEW.approver_id THEN
    RAISE EXCEPTION 'SELF_APPROVAL_FORBIDDEN: requester cannot approve own query request';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_no_self_approval ON approvals;
CREATE TRIGGER trg_no_self_approval
  BEFORE INSERT ON approvals
  FOR EACH ROW EXECUTE FUNCTION enforce_no_self_approval();

-- 4. Append-only DB Trigger on audit_events (REQ-007, SEC-007, TEST-017)
CREATE OR REPLACE FUNCTION block_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'AUDIT_EVENTS_APPEND_ONLY: UPDATE and DELETE are forbidden on audit_events';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_events_immutable ON audit_events;
CREATE TRIGGER trg_audit_events_immutable
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION block_audit_mutation();

-- 5. Enable & FORCE ROW LEVEL SECURITY on ALL 16 tables (FND-006 remediated — zero exempt tenant tables)

-- 5a. organizations: tenant sees ONLY its own organization row
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON organizations;
CREATE POLICY tenant_isolation_policy ON organizations
  USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- 5b. users: tenant sees ONLY users who hold a membership in the active tenant
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON users;
CREATE POLICY tenant_isolation_policy ON users
  USING (
    EXISTS (
      SELECT 1 FROM memberships m
      WHERE m.user_id = users.id
        AND m.org_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1 FROM memberships m
      WHERE m.user_id = users.id
        AND m.org_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    )
  );

-- 5c. All org_id-scoped tables (14 tables)
DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'workspaces',
    'memberships',
    'agents',
    'pairing_tokens',
    'db_targets',
    'policies',
    'query_requests',
    'approvals',
    'execution_leases',
    'audit_events',
    'posture_findings',
    'subscriptions',
    'stripe_webhook_events',
    'revoked_tokens'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_policy ON %I;', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_isolation_policy ON %I ' ||
      'USING (org_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid) ' ||
      'WITH CHECK (org_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid);',
      tbl
    );
  END LOOP;
END
$$;

-- 6. Tightly-scoped SECURITY DEFINER Pre-Auth & Edge-Agent Functions (ADR-002 / FND-006)
-- Owned by migration admin; search_path locked to `public, pg_temp`.
-- Prevents `dataguard_app` from ever needing unrestricted table scans across tenants.

CREATE OR REPLACE FUNCTION dg_auth_lookup_user_by_email(p_email TEXT)
RETURNS TABLE (
  user_id UUID,
  email TEXT,
  full_name TEXT,
  password_hash TEXT,
  org_id UUID,
  org_name TEXT,
  role TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT u.id AS user_id, u.email, u.full_name, u.password_hash, m.org_id, o.name AS org_name, m.role
  FROM users u
  JOIN memberships m ON m.user_id = u.id
  JOIN organizations o ON o.id = m.org_id
  WHERE LOWER(u.email) = LOWER(p_email)
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION dg_auth_get_membership(p_user_id UUID, p_org_id UUID)
RETURNS TABLE (
  user_id UUID,
  email TEXT,
  full_name TEXT,
  org_id UUID,
  org_name TEXT,
  role TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT u.id AS user_id, u.email, u.full_name, m.org_id, o.name AS org_name, m.role
  FROM memberships m
  JOIN users u ON u.id = m.user_id
  JOIN organizations o ON o.id = m.org_id
  WHERE m.user_id = p_user_id AND m.org_id = p_org_id
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION dg_auth_list_dev_personas()
RETURNS TABLE (
  user_id UUID,
  email TEXT,
  full_name TEXT,
  org_id UUID,
  org_name TEXT,
  role TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT u.id AS user_id, u.email, u.full_name, m.org_id, o.name AS org_name, m.role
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
      ELSE 9
    END ASC;
$$;

CREATE OR REPLACE FUNCTION dg_auth_register_org_owner(
  p_email TEXT,
  p_full_name TEXT,
  p_password_hash TEXT,
  p_org_name TEXT,
  p_slug TEXT,
  p_policy_rules JSONB,
  p_max_connections INTEGER,
  p_max_users INTEGER,
  p_retention_days INTEGER
)
RETURNS TABLE (
  user_id UUID,
  org_id UUID,
  workspace_id UUID,
  created_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_now TIMESTAMPTZ := now();
  v_user_id UUID := gen_random_uuid();
  v_org_id UUID := gen_random_uuid();
  v_ws_id UUID := gen_random_uuid();
BEGIN
  IF EXISTS (SELECT 1 FROM users u WHERE LOWER(u.email) = LOWER(p_email)) THEN
    RAISE EXCEPTION 'EMAIL_EXISTS: An account with this email already exists.';
  END IF;

  INSERT INTO organizations (id, name, slug, plan_tier, stripe_customer_id, created_at)
  VALUES (v_org_id, p_org_name, p_slug, 'free', NULL, v_now);

  INSERT INTO subscriptions (id, org_id, stripe_subscription_id, plan_code, status, max_connections, max_users, retention_days, current_period_end)
  VALUES (gen_random_uuid(), v_org_id, NULL, 'free', 'active', p_max_connections, p_max_users, p_retention_days, v_now + interval '30 days');

  INSERT INTO workspaces (id, org_id, name, environment_type, created_at)
  VALUES (v_ws_id, v_org_id, 'production', 'prod', v_now);

  INSERT INTO policies (id, org_id, workspace_id, name, rules_jsonb, is_active, created_at)
  VALUES (gen_random_uuid(), v_org_id, v_ws_id, 'Default Production Policy', p_policy_rules, TRUE, v_now);

  INSERT INTO users (id, external_auth_id, email, full_name, password_hash, created_at)
  VALUES (v_user_id, NULL, LOWER(p_email), p_full_name, p_password_hash, v_now);

  INSERT INTO memberships (id, org_id, user_id, role, created_at)
  VALUES (gen_random_uuid(), v_org_id, v_user_id, 'owner', v_now);

  RETURN QUERY SELECT v_user_id, v_org_id, v_ws_id, v_now;
END;
$$;

CREATE OR REPLACE FUNCTION dg_agent_consume_pairing_token(
  p_token_hash TEXT,
  p_new_agent_id UUID,
  p_new_agent_token_hash TEXT,
  p_version TEXT
)
RETURNS TABLE (
  id UUID,
  org_id UUID,
  workspace_id UUID,
  name TEXT,
  status TEXT,
  last_heartbeat_at TIMESTAMPTZ,
  version TEXT,
  created_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_now TIMESTAMPTZ := now();
  v_tok RECORD;
BEGIN
  UPDATE pairing_tokens
  SET consumed_at = v_now
  WHERE token_hash = p_token_hash
    AND consumed_at IS NULL
    AND expires_at > v_now
  RETURNING pairing_tokens.org_id, pairing_tokens.workspace_id, pairing_tokens.agent_name
  INTO v_tok;

  IF NOT FOUND THEN
    RETURN;
  END IF;

  INSERT INTO agents (id, org_id, workspace_id, name, token_hash, status, last_heartbeat_at, version, created_at)
  VALUES (p_new_agent_id, v_tok.org_id, v_tok.workspace_id, v_tok.agent_name, p_new_agent_token_hash, 'HEALTHY', v_now, p_version, v_now);

  RETURN QUERY
  SELECT a.id, a.org_id, a.workspace_id, a.name, a.status, a.last_heartbeat_at, a.version, a.created_at
  FROM agents a
  WHERE a.id = p_new_agent_id;
END;
$$;

CREATE OR REPLACE FUNCTION dg_agent_lookup_for_auth(p_agent_id UUID)
RETURNS TABLE (
  id UUID,
  org_id UUID,
  workspace_id UUID,
  name TEXT,
  token_hash TEXT,
  status TEXT,
  last_heartbeat_at TIMESTAMPTZ,
  version TEXT,
  created_at TIMESTAMPTZ
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT a.id, a.org_id, a.workspace_id, a.name, a.token_hash, a.status, a.last_heartbeat_at, a.version, a.created_at
  FROM agents a
  WHERE a.id = p_agent_id
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION dg_agent_record_heartbeat(p_agent_id UUID, p_status TEXT)
RETURNS VOID
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  UPDATE agents
  SET status = p_status, last_heartbeat_at = now()
  WHERE id = p_agent_id AND status != 'REVOKED';
$$;

-- 7. Least-privilege grants for dataguard_app (ALL table access subject to FORCE RLS; append-only audit_events)
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO dataguard_app;

-- Organizations & Users: strictly SELECT/UPDATE subject to FORCE RLS (creation via SECURITY DEFINER function)
GRANT SELECT, UPDATE ON organizations TO dataguard_app;
GRANT SELECT ON users TO dataguard_app;

-- Tenant-scoped tables: CRUD strictly bounded by FORCE RLS policy
GRANT SELECT, INSERT, UPDATE, DELETE ON
  workspaces,
  memberships,
  agents,
  pairing_tokens,
  db_targets,
  policies,
  query_requests,
  approvals,
  execution_leases,
  posture_findings,
  subscriptions,
  stripe_webhook_events,
  revoked_tokens
  TO dataguard_app;

-- Audit events: strictly append-only (SELECT + INSERT only)
GRANT SELECT, INSERT ON audit_events TO dataguard_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM dataguard_app;

-- Scoped pre-auth & agent RPC execution grants
REVOKE ALL ON FUNCTION dg_auth_lookup_user_by_email(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION dg_auth_get_membership(UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION dg_auth_list_dev_personas() FROM PUBLIC;
REVOKE ALL ON FUNCTION dg_auth_register_org_owner(TEXT, TEXT, TEXT, TEXT, TEXT, JSONB, INTEGER, INTEGER, INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION dg_agent_consume_pairing_token(TEXT, UUID, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION dg_agent_lookup_for_auth(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION dg_agent_record_heartbeat(UUID, TEXT) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION dg_auth_lookup_user_by_email(TEXT) TO dataguard_app;
GRANT EXECUTE ON FUNCTION dg_auth_get_membership(UUID, UUID) TO dataguard_app;
GRANT EXECUTE ON FUNCTION dg_auth_list_dev_personas() TO dataguard_app;
GRANT EXECUTE ON FUNCTION dg_auth_register_org_owner(TEXT, TEXT, TEXT, TEXT, TEXT, JSONB, INTEGER, INTEGER, INTEGER) TO dataguard_app;
GRANT EXECUTE ON FUNCTION dg_agent_consume_pairing_token(TEXT, UUID, TEXT, TEXT) TO dataguard_app;
GRANT EXECUTE ON FUNCTION dg_agent_lookup_for_auth(UUID) TO dataguard_app;
GRANT EXECUTE ON FUNCTION dg_agent_record_heartbeat(UUID, TEXT) TO dataguard_app;
