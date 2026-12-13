# Changelog

## [1.0.0-rc.1] - 2026-12-08
- **PHASE-000 (Foundation & DevOps):** Initialized full-stack project, `.env.example`, WSL2 8GB-compliant `docker-compose.yml` (1.92 GB sum), Dockerfiles (`infra/docker/`), and `.github/workflows/ci.yml`.
- **PHASE-001 (Identity, RBAC & Tenant Isolation):** Implemented fail-closed multi-tenant isolation, PostgreSQL 16 `FORCE ROW LEVEL SECURITY` + `dataguard_app` (`NOBYPASSRLS`) SQL migration (`infra/docker/init_rls.sql`), `scrypt` password auth + `ENV=dev` persona JWT mode, and deterministic 5-role RBAC matrix (`owner`, `admin`, `approver`, `operator`, `auditor`).
- **PHASE-002 & PHASE-003 (Adapters & Outbound Edge Agent):** Built `CustomerTargetAdapter` enforcing `dg_read` (`READ ONLY`) vs `dg_write` transactional separation, `statement_timeout` (`pg_sleep` guard <= 1500ms), `max_rows` caps, SSRF/raw-DSN target validation (`SEC-011`), single-use SHA-256 hashed pairing tokens, real WebSocket `/api/v1/agent/ws` gateway, and Python `apps/agent/agent.py`.
- **PHASE-004 (Immutable Audit Ledger):** Implemented DB-trigger-enforced append-only `audit_events` (`UPDATE`/`DELETE` blocked), per-tenant SHA-256 hash chaining (`prev_hash -> event_hash`), literal PII normalization (`$1`, `$2`), `/api/v1/audit/verify`, and JSON/CSV export.
- **PHASE-005 & PHASE-006 (SQL Risk Engine & Approvals):** Built deterministic AST SQL Policy Engine (`src/server/sqlPolicyEngine.ts` + `apps/api/app/sql_policy.py`), verified against a 200-query golden corpus plus multi-statement smuggling/syntax-error fail-closed tests; enforced API + DB Separation of Duties (`requester_id != approver_id`) and HMAC-SHA256 single-use TTL execution leases (`409 LEASE_INVALID` on replay).
- **PHASE-007 & PHASE-008 (Posture & AI Safety):** Implemented multi-engine posture scanner (PostgreSQL, MySQL, SQL Server, MongoDB, Redis) and read-only prompt-injection-isolated AI Query Explainer (`tools_bound: []`, `tool_invocations: 0`).
- **PHASE-009, PHASE-010 & PHASE-012 (SaaS Console, Billing & Hardening):** Built complete 7-view enterprise React + TypeScript + Tailwind SaaS Console, idempotent Stripe webhook & plan connection quota enforcement, structured log secret scrubbing (`SEC-010`), and sliding-window rate limiting (`429`).

## [1.0.0-docs] - 2026-12-08
- Initial complete DataGuard Commercial SaaS Development Package (Batches 01–08, Registers, Prompts, Audit).
