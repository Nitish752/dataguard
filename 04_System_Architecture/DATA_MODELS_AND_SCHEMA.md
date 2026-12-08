# Control-Plane Data Models & PostgreSQL Schema

**Document ID:** ARC-003

## 1. Core Tables (All Tenant-Scoped Tables Enforce `FORCE ROW LEVEL SECURITY`)
- `organizations (id UUID PK, name, slug, plan_tier, stripe_customer_id, created_at)`
- `workspaces (id UUID PK, org_id UUID FK, name, environment_type [prod|staging|dev], created_at)`
- `users (id UUID PK, external_auth_id, email, full_name, created_at)`
- `memberships (id UUID PK, org_id UUID FK, user_id UUID FK, role [owner|admin|approver|operator|auditor], created_at)`
- `agents (id UUID PK, org_id UUID FK, workspace_id UUID FK, name, token_hash, status, last_heartbeat_at, version)`
- `db_targets (id UUID PK, org_id UUID FK, workspace_id UUID FK, agent_id UUID FK, name, engine [postgres|mysql|mssql|mongodb|redis], host_label, read_role_ref, write_role_ref, tls_mode)`
- `policies (id UUID PK, org_id UUID FK, workspace_id UUID FK, name, rules_jsonb, is_active)`
- `query_requests (id UUID PK, org_id UUID FK, workspace_id UUID FK, target_id UUID FK, requester_id UUID FK, sql_text, ast_hash, risk_level, policy_decision, status [pending|approved|rejected|executed|expired|blocked], justification, expires_at)`
- `approvals (id UUID PK, org_id UUID FK, request_id UUID FK, approver_id UUID FK, decision [approved|rejected], comment, decided_at)`
- `audit_events (id UUID PK, org_id UUID FK, seq_num BIGINT, actor_id, target_id, event_type, sql_normalized, risk_level, outcome, rows_affected, prev_hash TEXT, event_hash TEXT, created_at)` — **APPEND-ONLY** (trigger/grant blocks `UPDATE` and `DELETE`).
- `posture_findings (id UUID PK, org_id UUID FK, target_id UUID FK, check_code, severity, status, evidence_jsonb, detected_at, resolved_at)`
- `subscriptions (id UUID PK, org_id UUID FK, stripe_subscription_id, plan_code, status, max_connections, max_users, retention_days, current_period_end)`
