# PHASE 2 — IMPLEMENTATION SPECIFICATION (PostgreSQL & Multi-Tenant Control Plane)

- **Document Status:** READY FOR OWNER APPROVAL
- **Target Phase:** Phase 2 — PostgreSQL & Multi-Tenant Control Plane
- **Date:** 2026-12-12
- **Authorization Required:** `APPROVE PHASE 2`

## 1. Phase Objective
Replace the volatile `:memory:` SQLite Control Plane (`FND-013`) with real **PostgreSQL 16** persistence backed by a clean `ControlPlaneRepository` abstraction, versioned SQL migrations, complete **`FORCE ROW LEVEL SECURITY`** across every tenant table (`FND-006`) using `dataguard_app` (`NOBYPASSRLS`) and per-transaction `SET LOCAL app.current_tenant_id`, and consolidate the Control Plane runtime (`FND-012`) while preserving explicit `ALLOW_SANDBOX_SQLITE=true` strictly for unit tests and AI Studio sandbox preview.

## 2. Included Epics
- **`EPIC-201`:** Control Plane Persistence Migration (`FND-013`, `FND-012`)
- **`EPIC-202`:** Complete PostgreSQL `FORCE RLS` Enforcement (`FND-006`)
- **`EPIC-203`:** Durability & Restart Survival (`FND-013`)

## 3. Included Stories
- `STORY-201`: Define async `ControlPlaneRepository` interface, add `pg` client pool + versioned migration runner (`migrations/`), and enforce fail-fast startup when `DATABASE_URL` is missing in production (`ALLOW_SANDBOX_SQLITE` must be explicit for dev/test).
- `STORY-202`: Consolidate canonical backend runtime per `ADR-001` (retire/archive unused Python Control Plane stubs `apps/api/` and `apps/worker/` and unify `docker-compose.yml` on the TypeScript Control Plane).
- `STORY-203`: Complete PostgreSQL 16 `FORCE RLS` schema (`migrations/0001_init.sql` & `infra/docker/init_rls.sql`) covering all tenant tables including `organizations`, `users` (via restricted `SECURITY DEFINER` pre-auth email lookup function), `pairing_tokens`, `execution_leases`, `stripe_webhook_events`, and `revoked_tokens`.
- `STORY-204`: Wrap all tenant DB queries in `withTenantTransaction(orgId)` (`SELECT set_config('app.current_tenant_id', $1, true)`) and build concurrent connection-pool RLS isolation tests (`tests/pg.rls.test.ts`).
- `STORY-205`: Implement full `PostgresControlPlaneStore` across all Control Plane routes and verify entities + audit chains survive process restart.

## 4. Task List
| Task ID | Epic | Title | Priority | Dependencies |
|---|---|---|---|---|
| `T-0201` | `EPIC-201` | Implement `ControlPlaneRepository` & `pg` pool + migration runner | P0 | Phase 1 approved, `ADR-001`, `ADR-002`, `APPROVE PHASE 2` |
| `T-0202` | `EPIC-201` | Consolidate canonical backend runtime & `docker-compose.yml` | P1 | `T-0201`, `ADR-001` |
| `T-0203` | `EPIC-202` | Complete PostgreSQL `FORCE RLS` schema (`migrations/0001_init.sql`) | P0 | `T-0201`, `ADR-002` |
| `T-0204` | `EPIC-202` | Transaction `SET LOCAL` & concurrent pool RLS isolation test suite | P0 | `T-0203` |
| `T-0205` | `EPIC-203` | Full `PostgresControlPlaneStore` & restart durability test | P0 | `T-0204` |

## 5. Dependencies
- Phase 1 approved (`GATE-P1`).
- **Owner Confirmation Required on ADRs:**
  - **`ADR-001`:** Confirm retiring Python Control Plane/Worker stubs (`apps/api/`, `apps/worker/`) and unifying on TypeScript/Express Control Plane (Recommended).
  - **`ADR-002`:** Confirm PostgreSQL 16 `FORCE RLS` + `SECURITY DEFINER` login resolver + explicit `ALLOW_SANDBOX_SQLITE=true` boundary for sandbox/unit tests (Recommended).
- **New npm dependencies (free/open-source, local):** `pg` and `@types/pg` (installed via single `install_applet_package` call). Zero paid cloud services; Cloud SQL remains disabled.

## 6. Files Expected to Change
- `package.json` — add `pg` and `@types/pg`, plus `db:migrate` script.
- `migrations/0001_init.sql` (NEW) — full PostgreSQL 16 schema with `dataguard_app` (`NOBYPASSRLS`), `FORCE RLS` on every table, `SECURITY DEFINER` pre-auth lookup function, immutability triggers on `audit_events`, SoD trigger on `approvals`.
- `infra/docker/init_rls.sql` — synchronized with `migrations/0001_init.sql` so fresh Docker PostgreSQL 16 boot initializes cleanly.
- `src/server/db/repository.ts` (NEW) — async `ControlPlaneRepository` interface shared by `PostgresControlPlaneStore` and `ControlPlaneStore` (SQLite sandbox adapter).
- `src/server/db/migrate.ts` (NEW) — idempotent checksum-tracked migration runner (`schema_migrations` table).
- `src/server/db/postgresStore.ts` (NEW) — full `pg.Pool` implementation using `withTenantTransaction(orgId)` + `set_config('app.current_tenant_id', $1, true)`.
- `src/server/store.ts` — wrap/conform `ControlPlaneStore` to async `ControlPlaneRepository` interface (kept strictly behind `ALLOW_SANDBOX_SQLITE=true` or test mode).
- `src/server/app.ts` & `server.ts` — await async `ControlPlaneRepository` calls; auto-select `PostgresControlPlaneStore` when `DATABASE_URL` is configured, fail fast in production if `DATABASE_URL` is absent.
- `docker-compose.yml` & `.env.example` — unify Control Plane service on TypeScript/Node 22 + PostgreSQL 16; add `ALLOW_SANDBOX_SQLITE` and `DATABASE_ADMIN_URL` / `DATABASE_URL` documentation.
- `apps/api/`, `apps/worker/` — archive/remove unused Python Control Plane stubs per `ADR-001` (preserving or relocating any useful RLS test SQL reference).
- `tests/pg.rls.test.ts` (NEW) — live PostgreSQL 16 RLS, concurrent pool isolation (`50` alternating Org A / Org B queries), zero-context deny, and restart durability suite (cleanly skipped with explicit `NOT EXECUTED — DATABASE_URL not set` diagnostic when run in environments without PostgreSQL 16).

## 7. Technical Approach
1. **Async Repository Boundary (`T-0201`):** Define `ControlPlaneRepository` covering all org, workspace, user, agent, target, policy, query request, approval, execution lease, audit event, posture finding, and billing operations as `Promise`-returning methods so Express routes are completely storage-agnostic.
2. **Complete `FORCE RLS` (`T-0203`):** Every tenant-scoped table (`organizations`, `workspaces`, `users`, `agents`, `pairing_tokens`, `db_targets`, `policies`, `query_requests`, `approvals`, `execution_leases`, `audit_events`, `posture_findings`, `subscriptions`, `stripe_webhook_events`, `revoked_tokens`) gets `ENABLE ROW LEVEL SECURITY` AND `FORCE ROW LEVEL SECURITY` bound to `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid`. Pre-auth login/registration resolves only minimal auth metadata through a tightly scoped `SECURITY DEFINER` function (`auth_lookup_user_by_email` / `auth_register_org_owner`) owned by the migration role so `dataguard_app` never needs unrestricted SELECT on `users` or `organizations`.
3. **Transaction-Scoped Pool Isolation (`T-0204`):** Never set session-level GUCs on pooled connections. Every query executes inside `BEGIN; SELECT set_config('app.current_tenant_id', $1, true); ... COMMIT;` so pooled connections reset tenant context automatically even on error/rollback.
4. **Honest Sandbox Boundary:** Because AI Studio does not run a PostgreSQL daemon, `server.ts` will fail fast when `NODE_ENV=production` without `DATABASE_URL`, while allowing local sandbox preview only when `ALLOW_SANDBOX_SQLITE=true` is explicitly set (or in Vitest unit tests). Live PG 16 RLS tests (`PG-RLS-01`..`08`, `PG-PERSIST-01`..`02`) will be fully implemented and ready to run in WSL2 Docker / GitHub Actions CI, and honestly reported as `NOT EXECUTED` inside AI Studio if no PG instance is reachable.

## 8. Security Risks During Implementation
- **Connection Pool Tenant Leakage:** Mitigated by forbidding session-level `SET` and using strictly `set_config(..., true)` inside explicit transactions, verified by 50-way concurrent Org A / Org B pool tests.
- **Over-broad `SECURITY DEFINER` Auth Functions:** Mitigated by setting explicit `SET search_path = public, pg_temp`, granting `EXECUTE` only to `dataguard_app`, and restricting functions to exact login/registration/webhook-idempotency lookups.
- **Breaking Existing 27 Vitest Tests During Async Refactor:** Mitigated by keeping the SQLite `ControlPlaneStore` conforming to the exact `ControlPlaneRepository` interface and updating all `app.ts` call sites with full TypeScript strict type-checking.

## 9. Acceptance Criteria
1. All routes in `src/server/app.ts` operate through async `ControlPlaneRepository`; `tsc --noEmit`, `vite build`, and all `27+` sandbox Vitest tests pass with 0 regressions.
2. Startup without `DATABASE_URL` fails fast when `NODE_ENV=production` and `ALLOW_SANDBOX_SQLITE !== 'true'`.
3. `migrations/0001_init.sql` enables `FORCE RLS` on 100% of tenant tables with zero unrestricted CRUD grants to `dataguard_app` on `organizations` or `users`.
4. `PostgresControlPlaneStore` implements 100% of `ControlPlaneRepository` using transaction-scoped `set_config('app.current_tenant_id', $1, true)`.
5. `tests/pg.rls.test.ts` implements `PG-RLS-01`..`08` and `PG-PERSIST-01`..`02` (executed against live PG 16 on WSL2/CI; explicitly reported `NOT EXECUTED` if PG daemon unavailable in AI Studio).
6. Unused Python Control Plane stubs consolidated per `ADR-001` and `docker-compose.yml` aligned on TypeScript Control Plane + PostgreSQL 16.

## 10. Test Strategy
- Run `tsc --noEmit`, `vite build`, and `vitest run` on all existing `27` unit/security tests + new repository contract/fail-fast startup tests (`tests/phase2.repository.test.ts`).
- Author full live PostgreSQL 16 integration suite (`tests/pg.rls.test.ts`) + exact WSL2 Docker command script so you can execute and verify `PG-RLS-01`..`08` & `PG-PERSIST-01`..`02` against a real PG 16 container in 1 command.

## 11. Known Environment Limitations
- **AI Studio Sandbox has NO PostgreSQL 16 or Docker daemon.** Therefore, inside AI Studio we will implement, type-check, build, and verify the complete PostgreSQL migration SQL, `PostgresControlPlaneStore`, fail-fast startup guard, and full `tests/pg.rls.test.ts` suite, while honestly reporting live PG 16 execution as `NOT EXECUTED (Awaiting WSL2/CI PG 16 run)` until run on your WSL2 Ubuntu Docker host or CI.

## 12. Estimated Complexity
**High** (5 P0/P1 tasks: full sync-to-async repository refactor across 1,050-line `app.ts` and 2,100-line `store.ts`, complete PostgreSQL 16 `FORCE RLS` schema + `SECURITY DEFINER` auth functions, full `pg.Pool` store implementation, runtime consolidation, and live PG RLS integration test suite).
