# DataGuard — Phase 2 Persistence & FORCE RLS Verification Evidence (`EV-P2-01`)

- **Evidence ID:** `EV-P2-01`
- **Phase:** Phase 2 — PostgreSQL & Multi-Tenant Control Plane (`EPIC-201`–`EPIC-203`, `T-0201`–`T-0205`)
- **Execution Date:** 2026-12-12 (UTC `2026-12-13T05:05Z`)
- **Environment:** Linux sandbox (`Node v22.23.5`, `npm 10.9.9`, `Vitest 3.2.7`, `Vite 6.4.1`, `TypeScript 5.8.2`, `pg`, `@types/pg`)
- **Overall Result:** **PASS (All Sandbox, Contract, Static RLS & Regression Checks Green — 33/33 Executed Tests Passed; Live PostgreSQL 16 Suite `7` Tests Honestly Reported `NOT EXECUTED` / Skipped in AI Studio Sandbox Pending WSL2/CI PG 16 Run)**

---

## 1. TypeScript Static Type Check (`npm run lint`)
- **Command:** `tsc --noEmit`
- **Exit Code:** `0`
- **Result:** **PASS** (`0` errors across async `ControlPlaneRepository`, `PostgresControlPlaneStore`, migration runner, refactored `app.ts`, `agentEngine.ts`, `server.ts`, and all 4 test files)

## 2. Production Frontend Bundle Build (`npm run build`)
- **Command:** `vite build`
- **Exit Code:** `0`
- **Result:** **PASS** — applet compiled cleanly (`dist/` generated)

## 3. Dependency Security Audit (`bun audit`)
- **Added Packages:** `pg` + `@types/pg`
- **New Vulnerabilities Introduced:** **0**
- **Baseline Remaining:** Exact same 6 pre-existing CVEs (`tinypool@1.1.1`, `zod@3.25.76`, `vitest@3.2.7`, `@vitest/mocker@3.2.7`) tracked in `FND-009` / Phase 8 `T-0801`.

## 4. Automated Test Suite (`npx vitest run --reporter=verbose`)
- **Exit Code:** `0`
- **Summary:** **3 test files passed · 1 test file skipped (`tests/pg.rls.test.ts` — no PG daemon in sandbox) · 33 tests passed · 7 live PG 16 tests skipped (`NOT EXECUTED`) · 0 failed**
- **Total Duration:** `3.54s` (transform `758ms`, collect `4.26s`, tests `2.64s`)

### 4.1 Phase 2 Repository, Fail-Fast Startup, Static RLS & Consolidation Suite (`tests/phase2.repository.test.ts` — 6 Tests)
| Test ID | Verification Target | Finding / Task | Result |
|---|---|---|---|
| `P2-TEST-01` | Production startup (`NODE_ENV=production`) without `DATABASE_URL` fails fast with `StorageConfigurationError('DATABASE_URL_REQUIRED')` unless `ALLOW_SANDBOX_SQLITE=true` is explicitly set | `FND-013` / `T-0201` | **PASS** |
| `P2-TEST-02` | `createControlPlaneRepository()` resolves `PostgresControlPlaneStore` (`storageMode: 'postgres'`) when `DATABASE_URL` is configured, and `SqliteControlPlaneRepository` (`storageMode: 'sqlite_sandbox'`) when explicitly in sandbox mode | `FND-013` / `T-0201`, `T-0205` | **PASS** |
| `P2-TEST-03` | Migration loader (`loadMigrations()`) discovers `0001_init.sql` with valid SHA-256 checksum, enforces path confinement on `migrations/`, and confirms exact byte-for-byte parity with `infra/docker/init_rls.sql` | `FND-006`, `FND-013` / `T-0201`, `T-0203` | **PASS** |
| `P2-TEST-04` | Static schema & privilege audit of `migrations/0001_init.sql`: verifies `dataguard_app` (`NOBYPASSRLS`, `NOSUPERUSER`), `ENABLE` + `FORCE ROW LEVEL SECURITY` on all **16/16** tables, zero unrestricted `INSERT`/`DELETE` on `organizations`/`users`, `audit_events` append-only (`REVOKE UPDATE, DELETE, TRUNCATE`), triggers (`trg_no_self_approval`, `trg_audit_events_immutable`), and all **7** `SECURITY DEFINER` functions with locked `SET search_path = public, pg_temp` | `FND-006` / `T-0203` | **PASS** |
| `P2-TEST-05` | Async `ControlPlaneRepository` end-to-end contract across org registration, login, target registration, SQL evaluation, approval SoD, execution, audit chain verification, and `/health` reporting `storage: "sqlite_sandbox"` | `FND-013` / `T-0201`, `T-0205` | **PASS** |
| `P2-TEST-06` | `ADR-001` consolidation verification: confirms obsolete Python Control Plane/Worker stubs (`apps/api`, `apps/worker`, `Dockerfile.api`, `Dockerfile.worker`) removed, `docker-compose.yml` unified on TypeScript `control-plane` + PostgreSQL 16 with `ALLOW_SANDBOX_SQLITE: "false"`, and `apps/agent/` preserved for Phase 4 | `FND-012` / `T-0202` | **PASS** |

### 4.2 Phase 1 Critical Security Suite (`tests/phase1.critical-security.test.ts` — 11 Test Blocks, 15 Assertions)
- **Result:** **PASS (`11/11`, 0 regressions after full async `ControlPlaneRepository` refactor)**

### 4.3 Baseline Security & Regression Suite (`tests/dataguard.security.test.ts` — 16 Tests)
- **Result:** **PASS (`16/16`, 0 regressions after full async `ControlPlaneRepository` refactor)**

### 4.4 Live PostgreSQL 16 FORCE RLS & Persistence Suite (`tests/pg.rls.test.ts` — 7 Test Blocks)
- **Result in AI Studio Sandbox:** **`NOT EXECUTED` (7 skipped cleanly via `describe.skipIf(!HAS_LIVE_PG)`)**
- **Reason:** AI Studio sandbox provides no running PostgreSQL 16 or Docker daemon.
- **Implemented Coverage Ready for WSL2 Docker / CI Execution:**
  - `PG-RLS-01`: Verify `dataguard_app` is non-superuser with `rolbypassrls = false`.
  - `PG-RLS-02`: Verify all 16 `public` tables have `relrowsecurity = true` AND `relforcerowsecurity = true`.
  - `PG-RLS-03`: Verify queries as `dataguard_app` without `app.current_tenant_id` fail closed to `0` rows.
  - `PG-RLS-04`: Verify Tenant A reads strictly Tenant A rows and `0` Tenant B rows across `organizations`, `users`, `workspaces`, and `audit_events`.
  - `PG-RLS-05` & `PG-RLS-06`: Verify 50 concurrent alternating Org A / Org B pooled queries leak `0` rows (`set_config(..., true)` transaction scoping).
  - `PG-RLS-07` & `PG-RLS-08`: Verify PostgreSQL triggers block `UPDATE`/`DELETE` on `audit_events` and block requester self-approval in `approvals`.
  - `PG-PERSIST-01` & `PG-PERSIST-02`: Verify migrations apply cleanly and orgs, targets, policies, approvals, execution leases, and SHA-256 audit chains persist across full pool/store restart.

---

## 5. Live Dev Server Runtime Verification (Port 3000)
After restarting the dev server (`server.ts`) with Phase 2 async repository code active:
1. **`GET http://127.0.0.1:3000/health`** → HTTP `200`, `storage: "sqlite_sandbox"`, `live_agents: 3`
2. **`GET http://127.0.0.1:3000/api/v1/auth/dev-personas`** → HTTP `403` (`DEV_MODE_DISABLED`)
3. **`GET http://127.0.0.1:3000/`** → HTTP `200` (React/Vite operational console served cleanly)

---

## 6. Reproducible WSL2 Docker Command for Live PostgreSQL 16 Verification
Run this single sequence in your WSL2 Ubuntu clone (with Docker running) to execute all 7 skipped live PostgreSQL 16 tests against real `postgres:16-alpine`:

```bash
docker run -d --name dg-pg16-test --rm \
  -e POSTGRES_USER=dataguard_admin \
  -e POSTGRES_PASSWORD=local_admin_pw \
  -e POSTGRES_DB=dataguard \
  -p 5433:5432 postgres:16-alpine

sleep 3

DATABASE_ADMIN_URL="postgresql://dataguard_admin:local_admin_pw@127.0.0.1:5433/dataguard" \
DATABASE_URL="postgresql://dataguard_app:local_app_pw@127.0.0.1:5433/dataguard" \
POSTGRES_APP_PASSWORD="local_app_pw" \
npx vitest run tests/pg.rls.test.ts --reporter=verbose

docker stop dg-pg16-test
```
