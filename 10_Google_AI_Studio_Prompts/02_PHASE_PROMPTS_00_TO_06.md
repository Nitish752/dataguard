# Phase Implementation Prompts: PHASE-000 to PHASE-006 (Core MVP)

## PHASE-000 — Repository Foundation & Dev Env
Use `01_REPO_INIT_AND_INSPECTION_PROMPTS.md` (MS-001, TASK-001..003, TEST-001, TEST-023).

## PHASE-001 — SaaS Foundation, Identity & Tenant Isolation
```text
IDs: PHASE-001, MS-002, EPIC-002, TASK-004, TASK-005, TASK-006 | REQs: REQ-001, REQ-002 | SECs: SEC-001, SEC-002 | ACs: AC-001..004 | TESTs: TEST-002..005
PREREQUISITES: PHASE-000 PASS.
REFERENCE DOCS: `04_System_Architecture/DATA_MODELS_AND_SCHEMA.md`, `04_System_Architecture/TENANT_ISOLATION_DESIGN.md`, `04_System_Architecture/AUTH_AND_RBAC.md`.
SCOPE:
1. Create Alembic migrations for `organizations`, `workspaces`, `users`, `memberships`.
2. Create non-superuser DB role `dataguard_app` (NOBYPASSRLS) and enable `FORCE ROW LEVEL SECURITY` with `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid` on all tenant tables.
3. Implement FastAPI JWT/OIDC auth middleware (with local dev test-JWT mode gated by `ENV=dev`) and 5-role RBAC dependency (`owner`, `admin`, `approver`, `operator`, `auditor`).
4. Implement `/api/v1/orgs` and `/api/v1/workspaces` endpoints.
5. Write `TEST-002`, `TEST-003` (cross-tenant RLS isolation), `TEST-004` (`rolbypassrls=false`), and `TEST-005` (full RBAC matrix).
RESTRICTIONS: Never use superuser role in app connection string. Never skip RLS on any tenant table.
EVIDENCE: Full `pytest tests/security/test_rls_isolation.py tests/api/test_rbac.py` output.
```

## PHASE-002 — Core Database Domain & Adapters
```text
IDs: PHASE-002, MS-003, EPIC-003, TASK-007, TASK-008 | REQs: REQ-004, REQ-008 | SECs: SEC-008, SEC-009 | ACs: AC-008, AC-009 | TESTs: TEST-008..010
PREREQUISITES: PHASE-001 PASS.
REFERENCE DOCS: `05_Database_Integrations/DATABASE_COMPATIBILITY_MATRIX.md`, `05_Database_Integrations/DATABASE_ADAPTER_ARCHITECTURE.md`.
SCOPE:
1. Add `db_targets` table with `FORCE RLS` and `/api/v1/targets` CRUD.
2. Implement `DatabaseAdapter` ABC and concrete `PostgresAdapter` (`psycopg3` async) and `MySQLAdapter` (`aiomysql`).
3. Enforce read/write role separation (`read` uses `READ ONLY` tx / `dg_read`; `write` uses `dg_write`) and mandatory `statement_timeout`, `lock_timeout`, and `max_rows` caps.
4. Write `TEST-008`, `TEST-009`, `TEST-010` (`pg_sleep` timeout test) against Docker Postgres & MySQL service containers.
EVIDENCE: `pytest tests/adapters/` passing output showing timeout termination <= 1500ms.
```

## PHASE-003 — Outbound Edge Agent & Secrets
```text
IDs: PHASE-003, MS-004, EPIC-003, TASK-009, TASK-010 | REQs: REQ-003 | SECs: SEC-004, SEC-011 | ACs: AC-005..007 | TESTs: TEST-006, TEST-007
PREREQUISITES: PHASE-002 PASS.
REFERENCE DOCS: `05_Database_Integrations/CONNECTION_AND_AGENT_SPEC.md`, `07_Security_Privacy/CREDENTIAL_AND_ENCRYPTION_SPEC.md`.
SCOPE:
1. Add `agents` table (`FORCE RLS`) and `POST /api/v1/agents/pairing-tokens` (15-min single-use, stored SHA-256 hashed).
2. Implement `WSS /api/v1/agent/ws` gateway in FastAPI with heartbeat tracking and signed execution lease dispatch.
3. Build `apps/agent` (`dataguard-agent`) Docker container: connects outbound via WSS, resolves target DSNs strictly from local env/Vault, executes via `DatabaseAdapter`.
4. Write `TEST-006` (token expiry/reuse) and `TEST-007` (agent pairing & heartbeat).
RESTRICTIONS: Control plane must NEVER store raw target DB passwords or initiate outbound TCP to target DB hosts (`SEC-011`).
EVIDENCE: Docker agent pairing + query dispatch integration test output.
```

## PHASE-004 — Activity Monitoring & Audit Engine
```text
IDs: PHASE-004, MS-005, EPIC-004, TASK-011, TASK-012 | REQs: REQ-007 | SECs: SEC-007 | ACs: AC-010, AC-011, AC-018 | TESTs: TEST-016, TEST-017
PREREQUISITES: PHASE-003 PASS.
REFERENCE DOCS: `05_Database_Integrations/MONITORING_AND_AUDIT_SPEC.md`.
SCOPE:
1. Create `audit_events` table (`FORCE RLS`) + PostgreSQL rule/trigger/grant blocking `UPDATE` and `DELETE` for `dataguard_app`.
2. Implement SHA-256 hash chaining (`prev_hash -> event_hash`) and literal normalization (`$1`, `$2`).
3. Implement `GET /api/v1/audit/events`, `GET /api/v1/audit/verify`, and `POST /api/v1/audit/export` (JSON/CSV).
4. Write `TEST-016` and `TEST-017` (verify DB rejects `UPDATE`/`DELETE` and `/audit/verify` catches tampering).
```

## PHASE-005 — SQL Risk Detection & Policy Engine
```text
IDs: PHASE-005, MS-006, EPIC-005, TASK-013, TASK-014 | REQs: REQ-005 | SECs: SEC-003 | ACs: AC-012..014 | TESTs: TEST-011, TEST-012
PREREQUISITES: PHASE-001 PASS.
REFERENCE DOCS: `05_Database_Integrations/QUERY_RISK_AND_POLICY_ENGINE.md`.
SCOPE:
1. Implement deterministic `sqlglot` AST classifier classifying `READ`, `BOUNDED_WRITE`, `DDL_PRIVILEGE`, `DESTRUCTIVE`, and `UNPARSEABLE` (fail-closed!).
2. Implement `policies` table (`FORCE RLS`) and `POST /api/v1/queries/evaluate`.
3. Write `TEST-011` (200-query golden SQL corpus) and `TEST-012` (multi-statement smuggling & syntax errors fail closed).
RESTRICTIONS: Zero LLM calls in policy/risk engine.
```

## PHASE-006 — Controlled Ops & Approval Workflows
```text
IDs: PHASE-006, MS-007, EPIC-005, TASK-015, TASK-016 | REQs: REQ-006 | SECs: SEC-005, SEC-006 | ACs: AC-015..017 | TESTs: TEST-013..015
PREREQUISITES: PHASE-004 PASS AND PHASE-005 PASS.
REFERENCE DOCS: `05_Database_Integrations/APPROVAL_WORKFLOWS_AND_CHANGE_TRACKING.md`.
SCOPE:
1. Implement `query_requests` and `approvals` tables (`FORCE RLS`), enforcing `requester_id != approver_id` (`SEC-005`).
2. Issue signed, single-use, TTL-bounded execution leases (`SEC-006`) dispatched to `dataguard-agent` only after approval.
3. Add Slack interactive webhook notifications via ARQ worker.
4. Write `TEST-013`, `TEST-014` (self-approval 403), and `TEST-015` (replay/expired lease 409).
```
