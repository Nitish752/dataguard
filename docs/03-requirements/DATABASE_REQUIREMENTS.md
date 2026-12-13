# DataGuard — Database Requirements

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Database Security Engineer
- **Last Verified:** 2026-12-12
- **Related Documents:** [ADR-002](../02-architecture/ADR/ADR-002-POSTGRESQL-PERSISTENCE-AND-FORCE-RLS.md) · [DATABASE_MIGRATIONS.md](../07-operations/DATABASE_MIGRATIONS.md)

## 1. Control Plane Database (PostgreSQL 16)
| Req ID | Requirement | Verification | Target Phase |
|---|---|---|---|
| `DB-REQ-001` | Control Plane connects to PostgreSQL 16 via pooled `pg` client with configurable `DATABASE_URL`, graceful pool shutdown, and versioned SQL migrations tracked in `schema_migrations`. | Integration & restart persistence tests | Phase 2 |
| `DB-REQ-002` | Runtime DB user `dataguard_app` MUST have `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`. Migration DDL runs under a separate privileged `dataguard_migrator` role. | `PG-RLS-01` (`pg_roles` check) | Phase 2 |
| `DB-REQ-003` | Every tenant-scoped table (`organizations`, `workspaces`, `memberships`, `agents`, `pairing_tokens`, `db_targets`, `policies`, `query_requests`, `approvals`, `execution_leases`, `audit_events`, `posture_findings`, `subscriptions`, `stripe_webhook_events`, `revoked_tokens`) MUST enable `FORCE ROW LEVEL SECURITY` with fail-closed `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid`. `users` table access MUST be scoped via RLS + narrow `SECURITY DEFINER` login resolver. | `PG-RLS-02`..`PG-RLS-08` | Phase 2 |
| `DB-REQ-004` | Database triggers MUST enforce: (a) `trg_no_self_approval` rejecting `approvals` where `approver_id = query_requests.requester_id`; (b) `trg_audit_events_immutable` rejecting `UPDATE`/`DELETE` on `audit_events` plus `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM dataguard_app`. | Live PG trigger tests | Phase 2 / Phase 5 |
| `DB-REQ-005` | Audit sequence allocation (`seq_num`) per `org_id` MUST be concurrency-safe using per-tenant advisory lock (`pg_advisory_xact_lock`) or row-level tenant counter lock inside the insert transaction so concurrent writers never collide on `UNIQUE (org_id, seq_num)` or fork the hash chain. | Concurrent audit stress test (`AUDIT-05`) | Phase 2 / Phase 5 |

## 2. Customer Execution Databases (PostgreSQL & MySQL via Edge Agent)
| Req ID | Requirement | Verification | Target Phase |
|---|---|---|---|
| `DB-REQ-006` | Target connections are strictly isolated per `(org_id, target_id)` and resolved locally inside `dataguard-agent` from customer-side env/Vault secrets (`DG_TARGET_<SLUG>_READ_DSN`, `DG_TARGET_<SLUG>_WRITE_DSN`). | Phase 1 sandbox isolation test + Phase 4 real DB test | Phase 1 / Phase 4 |
| `DB-REQ-007` | `dg_read` role MUST be used for all `read` leases (with `READ ONLY` transaction mode); `dg_write` role MUST be used ONLY for human-approved `write` leases. | Real PG/MySQL read-only rejection test (`AGENT-EXEC-02`) | Phase 4 |
| `DB-REQ-008` | Real PostgreSQL adapter MUST enforce `SET LOCAL statement_timeout`, `SET LOCAL lock_timeout`, and cursor/bounded `max_rows` streaming. Real MySQL adapter MUST enforce `max_execution_time`, `innodb_lock_wait_timeout`, and bounded row streaming. | Real PG `pg_sleep` / recursive CTE timeout test + MySQL `SLEEP()` test | Phase 4 |
| `DB-REQ-009` | Posture scanner executes real, read-only catalog queries (`pg_settings`, `pg_roles`, `information_schema` on PG; `SHOW VARIABLES`, `mysql.user` / `performance_schema` on MySQL) using `dg_read`. Missing permissions return explicit `UNAVAILABLE` with reason. | Live PG/MySQL posture integration tests | Phase 7 |
