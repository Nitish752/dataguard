# ADR-002: PostgreSQL 16 Canonical Persistence and FORCE ROW LEVEL SECURITY

- **Status:** PROPOSED (Requires Owner Approval for Phase 2)
- **Date:** 2026-12-12
- **Deciders:** Project Owner, Principal Software Architect, Database Security Engineer
- **Linked Findings:** `FND-006`, `FND-013`

## Context
Currently `src/server/app.ts:44` instantiates `new DataGuardStore(':memory:')` using experimental `node:sqlite`. All tenants, approvals, leases, and audit logs disappear on restart, and `infra/docker/init_rls.sql` has never been executed against PostgreSQL 16 — plus it grants `dataguard_app` unrestricted CRUD on `organizations` and `users` and omits `pairing_tokens`, `execution_leases`, and `stripe_webhook_events`.

Meanwhile, the user's development workflow uses **free local PostgreSQL 16 via WSL2 / Docker** (explicitly declining paid/hosted Cloud SQL). Inside the Google AI Studio sandbox, PostgreSQL is unavailable.

## Decision
1. Define a clean `ControlPlaneRepository` interface in `src/server/db/` with two explicit implementations:
   - **`PostgresControlPlaneStore` (Canonical Production & Integration Store):** Uses `pg` (`Pool`) connecting as non-superuser `dataguard_app` (`NOBYPASSRLS`) with versioned SQL migrations (`migrations/0001_init.sql`, etc.). Every tenant-scoped operation wraps queries in a transaction executing `SELECT set_config('app.current_tenant_id', $1, true)` (`SET LOCAL`) so connection-pool reuse can never leak tenant context.
   - **`SqliteSandboxStore` (Explicit Test/Demo Fallback Only):** Retained strictly for unit tests and AI Studio preview when `DATABASE_URL` is absent and `ALLOW_SANDBOX_SQLITE=true` is explicitly enabled; **never** silently used in `NODE_ENV=production` (fail fast at boot if `DATABASE_URL` is missing).
2. Fix `FORCE ROW LEVEL SECURITY` coverage in versioned PostgreSQL migrations to cover **every** tenant-scoped table: `organizations` (scoped to `id = current_tenant_id`), `users` (scoped via membership/auth lookup role separation), `workspaces`, `memberships`, `agents`, `pairing_tokens`, `db_targets`, `policies`, `query_requests`, `approvals`, `execution_leases`, `audit_events`, `posture_findings`, `subscriptions`, and `stripe_webhook_events`.
3. Separate bootstrap/auth lookup (resolving login email → `(user_id, org_id)` before tenant context exists) via narrow `SECURITY DEFINER` PostgreSQL functions owned by migration admin, preventing `dataguard_app` from scanning `users` or `organizations` across tenants.

## Consequences
- **Positive:** Real persistent state across restarts; genuine PostgreSQL 16 `FORCE RLS` verified via live connection-pool tests on WSL2/CI; zero paid cloud spend.
- **Negative / Limitation:** Live PostgreSQL tests (`PG-RLS-*`) require WSL2 Docker or GitHub Actions CI and will be transparently reported as `NOT EXECUTED` whenever run inside the AI Studio sandbox without a Postgres daemon.
