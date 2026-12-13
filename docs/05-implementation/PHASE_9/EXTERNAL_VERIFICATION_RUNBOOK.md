# DataGuard — Phase 9 External Verification Runbook (`WSL2 Ubuntu`)

- **Document Status:** ACTIVE — Pre-Phase 10 External Gate Execution Guide
- **Release Candidate:** `v1.0.0-rc.1+p9` (**CONDITIONAL GO** — Phase 10 on **EXPLICIT HOLD**)
- **Owner:** QA, Database Security & DevOps Engineering
- **Last Verified:** 2026-12-12
- **Scope:** Reproducible external-host verification procedures for the three gates that could not execute inside the AI Studio sandbox:
  1. **Gate 1 (`DEF-006`):** Live PostgreSQL 16 `FORCE RLS`, pool isolation, triggers, and restart durability (`tests/pg.rls.test.ts` — `7` tests).
  2. **Gate 2 (`DEF-008`):** Live PostgreSQL 16 (`3` tests) and MySQL 8 (`2` tests) real database execution adapter verification (`tests/agent.adapters.test.ts` — `5` tests).
  3. **Gate 3 (`PERF-02` + PG `PERF-01`):** 30-minute Docker container RSS & memory stability benchmark (`docker-compose.yml` + target databases + `scripts/benchmark.mjs`).
- **Companion Results Ledger:** [`EXTERNAL_VERIFICATION_RESULTS.md`](./EXTERNAL_VERIFICATION_RESULTS.md)
- **Related Specifications:** [`PHASE_09/PHASE_COMPLETION_REPORT.md`](../PHASE_09/PHASE_COMPLETION_REPORT.md) · [`RELEASE_CANDIDATE_REPORT.md`](../../08-evidence/RELEASE_REPORTS/RELEASE_CANDIDATE_REPORT.md) · [`PERFORMANCE_TEST_PLAN.md`](../../06-testing/PERFORMANCE_TEST_PLAN.md) · [`PHASE_10_IMPLEMENTATION_SPEC.md`](../PHASE_10/PHASE_10_IMPLEMENTATION_SPEC.md)

> **CI WORKFLOW RECONCILIATION STATUS (RESOLVED — VERIFIED BY `QA-CI-01`):**
> `.github/workflows/ci.yml` (`postgres-rls-and-adapters` job) has been reconciled to provision least-privilege `dg_read` / `dg_write` roles on PostgreSQL 16 and MySQL 8.4 and pass all 6 exact variables consumed by `tests/pg.rls.test.ts` and `tests/agent.adapters.test.ts` (`DATABASE_ADMIN_URL`, `DATABASE_URL`, `DG_TEST_PG_READ_DSN`, `DG_TEST_PG_WRITE_DSN`, `DG_TEST_MYSQL_READ_DSN`, `DG_TEST_MYSQL_WRITE_DSN`). Regression test `QA-CI-01` (`tests/phase9.security-regression.test.ts`) verifies this mapping automatically on every `npm test` run. Both GitHub Actions CI (after manual sync) and the WSL2 Ubuntu commands below will execute all `12` live database tests (`0` skipped).

---

## 1. Prerequisites & WSL2 Ubuntu Host Requirements

### 1.1 Hardware & WSL2 Configuration (from `docs/07-operations/LOCAL_DEVELOPMENT.md` & `NFR-003`)
- **Reference Host Profile:** Windows 10/11 + WSL2 Ubuntu (`22.04 LTS` or `24.04 LTS`), `Intel Core i3-1125G4` (or equivalent x86_64/arm64 CPU), **`8 GB` host RAM**, Docker Engine / Docker Desktop with WSL2 backend, no GPU required.
- **Recommended `%UserProfile%\.wslconfig`** (prevents Windows host starvation while allowing `<= 2.5 GB` Docker stack + Node.js runner):
  ```ini
  [wsl2]
  memory=4GB
  swap=2GB
  processors=4
  ```
- **Free Disk Space:** At least `5 GB` free in WSL2 for Docker base images (`postgres:16-alpine`, `mysql:8.4`, `redis:7-alpine`, `node:22-alpine`) and `node_modules`.
- **Required Local TCP Ports (Loopback `127.0.0.1` Only):**
  - `3000`: DataGuard Control Plane (`PERF-02` only)
  - `5432`: Control Plane PostgreSQL 16 (`DEF-006` and `PERF-02`)
  - `5433`: Isolated Customer Target PostgreSQL 16 (`DEF-008` and `PERF-02`)
  - `3306`: Isolated Customer Target MySQL 8.4 (`DEF-008` and `PERF-02`)
  - `6379`: Redis 7 (`PERF-02` only)

### 1.2 Software Prerequisites Verification (Run in WSL2 Ubuntu)
```bash
# Verify OS, kernel, memory, CPU, Docker, and Node.js 22
uname -a
free -h
nproc
docker --version
docker compose version
node -v        # Required: v22.x (matches package.json & Dockerfile node:22-alpine)
npm -v

# Check required loopback ports are free
ss -ltn '( sport = :3000 or sport = :5432 or sport = :5433 or sport = :3306 or sport = :6379 )'

# From repository root, install exact locked dependencies and prepare evidence output dir
npm ci
mkdir -p docs/08-evidence/TEST_REPORTS docs/08-evidence/PERFORMANCE_REPORTS
```

---

## 2. Gate 1 — Live PostgreSQL 16 `FORCE RLS` & Persistence (`DEF-006`)

### 2.1 Exact 7 Tests Covered (`tests/pg.rls.test.ts`)
`tests/pg.rls.test.ts` is gated by `describe.skipIf(!HAS_LIVE_PG)` where `HAS_LIVE_PG = Boolean(process.env.DATABASE_ADMIN_URL && process.env.DATABASE_URL)`.

Before running the 7 `it(...)` cases, `beforeAll` executes **`PG-PERSIST-01`** (runs `runMigrations(ADMIN_URL)` twice to verify idempotency and checksum integrity) and registers two live tenants (`Tenant A` and `Tenant B`) through `PostgresControlPlaneStore(APP_URL)`.

| # | Test ID | Exact Test Name in `tests/pg.rls.test.ts` | Assertion Verified Against Live PG 16 |
|---|---|---|---|
| 1 | `PG-RLS-01` | `PG-RLS-01: Runtime role dataguard_app is non-superuser and has NOBYPASSRLS` | Queries `pg_roles` for `dataguard_app`; asserts `rolsuper === false` and `rolbypassrls === false`. |
| 2 | `PG-RLS-02` | `PG-RLS-02: ALL 16 public tables have relrowsecurity=true AND relforcerowsecurity=true` | Queries `pg_class` + `pg_namespace` for all 16 tenant tables (`organizations`, `users`, `workspaces`, `memberships`, `agents`, `pairing_tokens`, `db_targets`, `policies`, `query_requests`, `approvals`, `execution_leases`, `audit_events`, `posture_findings`, `subscriptions`, `stripe_webhook_events`, `revoked_tokens`). |
| 3 | `PG-RLS-03` | `PG-RLS-03: Queries as dataguard_app WITHOUT app.current_tenant_id fail closed to 0 rows` | Executes `SELECT COUNT(*)` as `dataguard_app` without setting `app.current_tenant_id` on `organizations`, `users`, `workspaces`, `memberships`, and `audit_events`; asserts strictly `0` rows. |
| 4 | `PG-RLS-04` | `PG-RLS-04: Tenant A sees strictly Tenant A rows and 0 Tenant B rows across organizations, users, workspaces, and audit_events` | Verifies store reads and direct `SELECT` inside Tenant A's `withTenantTransaction` return `0` Tenant B rows. |
| 5 | `PG-RLS-05` & `PG-RLS-06` | `PG-RLS-05 & PG-RLS-06: 50 concurrent alternating Org A / Org B pooled queries leak 0 rows` | Runs 50 concurrent alternating tenant transactions over a `max: 4` `pg.Pool`; asserts zero cross-tenant leakage. |
| 6 | `PG-RLS-07` & `PG-RLS-08` | `PG-RLS-07 & PG-RLS-08: DB triggers enforce append-only audit_events and block self-approval in approvals` | Asserts `UPDATE`/`DELETE` on `audit_events` reject and self-`INSERT` into `approvals` rejects with `/SELF_APPROVAL_FORBIDDEN/`. |
| 7 | `PG-PERSIST-02` | `PG-PERSIST-02: Entities and SHA-256 audit hash chain persist across full pool/store restart` | Creates a workspace + audit event, opens a fresh `PostgresControlPlaneStore`, and verifies persisted workspace and `verifyAuditChain(orgAId).valid === true`. |

### 2.2 Required Environment Variables (Placeholders Only)
Replace `<REPLACE_WITH_...>` values in your shell session only (never commit real secrets):

| Variable | Purpose | Required Format / Placeholder |
|---|---|---|
| `POSTGRES_USER` | PG 16 migration/admin user | `dataguard_admin` |
| `POSTGRES_PASSWORD` | PG 16 admin password (min 12 chars) | `<REPLACE_WITH_PG_ADMIN_PASSWORD>` |
| `POSTGRES_DB` | Control Plane database name | `dataguard` |
| `POSTGRES_APP_PASSWORD` | Runtime `dataguard_app` password (**must be >= 8 chars** for `migrate.ts` to run `ALTER ROLE`) | `<REPLACE_WITH_PG_APP_PASSWORD_MIN_8_CHARS>` |
| `DATABASE_ADMIN_URL` | Admin DSN consumed by `npm run db:migrate` and `tests/pg.rls.test.ts` | `postgresql://dataguard_admin:<REPLACE_WITH_PG_ADMIN_PASSWORD>@127.0.0.1:5432/dataguard` |
| `DATABASE_URL` | Least-privilege `dataguard_app` DSN consumed by `tests/pg.rls.test.ts` | `postgresql://dataguard_app:<REPLACE_WITH_PG_APP_PASSWORD_MIN_8_CHARS>@127.0.0.1:5432/dataguard` |

### 2.3 Exact WSL2 Ubuntu Execution Commands
```bash
# 1. Export ephemeral test credentials (use strong random values; avoid URL-unsafe chars like @:/?# or percent-encode them)
export POSTGRES_USER="dataguard_admin"
export POSTGRES_PASSWORD="<REPLACE_WITH_PG_ADMIN_PASSWORD>"
export POSTGRES_DB="dataguard"
export POSTGRES_APP_PASSWORD="<REPLACE_WITH_PG_APP_PASSWORD_MIN_8_CHARS>"
export DATABASE_ADMIN_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"
export DATABASE_URL="postgresql://dataguard_app:${POSTGRES_APP_PASSWORD}@127.0.0.1:5432/${POSTGRES_DB}"

# 2. Boot a clean PostgreSQL 16 container bound strictly to loopback 127.0.0.1:5432
docker run -d \
  --name dg-ext-pg16 \
  --memory=512m \
  -e POSTGRES_USER="${POSTGRES_USER}" \
  -e POSTGRES_PASSWORD="${POSTGRES_PASSWORD}" \
  -e POSTGRES_DB="${POSTGRES_DB}" \
  -p 127.0.0.1:5432:5432 \
  postgres:16-alpine

# 3. Wait until PostgreSQL 16 accepts connections
until docker exec dg-ext-pg16 pg_isready -U "${POSTGRES_USER}" -d "${POSTGRES_DB}"; do
  sleep 1
done

# 4. Apply canonical migrations/0001_init.sql and set dataguard_app password safely via migrate.ts
npm run db:migrate

# 5. Execute the 7 live PostgreSQL 16 FORCE RLS & persistence tests and archive raw output
npx vitest run tests/pg.rls.test.ts --reporter=verbose \
  2>&1 | tee docs/08-evidence/TEST_REPORTS/PHASE_09_PG16_RLS_VERIFICATION.log
```

### 2.4 Expected Successful Output
- `npm run db:migrate` prints JSON log containing `"event":"pg_migrations_completed","applied":1,"skipped":0,"total":1`.
- `npx vitest run tests/pg.rls.test.ts --reporter=verbose` exits with code `0` and displays:
  - All 7 test cases (`PG-RLS-01`, `PG-RLS-02`, `PG-RLS-03`, `PG-RLS-04`, `PG-RLS-05 & PG-RLS-06`, `PG-RLS-07 & PG-RLS-08`, `PG-PERSIST-02`) marked with `✓`.
  - Summary line: `Test Files  1 passed (1)` and `Tests  7 passed (7)` with **`0 skipped`** and **`0 failed`**.

### 2.5 Evidence Files & Locations
- Raw Vitest log: `docs/08-evidence/TEST_REPORTS/PHASE_09_PG16_RLS_VERIFICATION.log`
- Recorded verdict & metadata: [`docs/05-implementation/PHASE_9/EXTERNAL_VERIFICATION_RESULTS.md`](./EXTERNAL_VERIFICATION_RESULTS.md)
- Register update (after execution passes): `docs/08-evidence/EVIDENCE_REGISTER.md` (add `EV-P9-EXT-01`).

### 2.6 Cleanup Commands (Gate 1)
```bash
docker rm -f dg-ext-pg16
unset POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB POSTGRES_APP_PASSWORD DATABASE_ADMIN_URL DATABASE_URL
```

---

## 3. Gate 2 — Live PostgreSQL 16 & MySQL 8 Agent Adapter Verification (`DEF-008`)

### 3.1 Real Connection & Zero-Mock Audit Proof
Direct static verification of the test and adapter implementations confirms that `tests/agent.adapters.test.ts` exercises **real TCP database connections and real adapter execution** — **zero mocks, stubs, or fake pools**:

| File | Verified Evidence of Real Database Execution |
|---|---|
| `tests/agent.adapters.test.ts` (lines 1–129) | Imports `PostgresExecutionAdapter` and `MysqlExecutionAdapter` directly. Contains zero `vi.mock`, `vi.spyOn`, or custom `poolFactory` overrides. Instantiates `new PostgresExecutionAdapter({ readDsn, writeDsn })` (lines 23–26) and `new MysqlExecutionAdapter({ readDsn, writeDsn })` (lines 78–81). Asserts `res.execution_mode === 'LIVE_ADAPTER'` and `res.role_used === 'dg_read'`. |
| `src/agent/adapters/postgresAdapter.ts` (lines 38–45, 155–183) | Uses `defaultPgPoolFactory` (`new pg.Pool({ connectionString, max, idleTimeoutMillis: 30_000, connectionTimeoutMillis: 10_000 })`). On every read lease, opens a live client (`pool.connect()`), sends `BEGIN TRANSACTION READ ONLY`, `SET LOCAL statement_timeout = <ms>`, `SET LOCAL lock_timeout = <ms>`, `DECLARE dg_cur NO SCROLL CURSOR FOR <sql>`, `FETCH <maxRows + 1> FROM dg_cur`, `CLOSE dg_cur`, and `ROLLBACK` in `finally`. |
| `src/agent/adapters/mysqlAdapter.ts` (lines 43–53, 204–269) | Uses `defaultMysqlPoolFactory` (`mysql.createPool({ uri, connectionLimit, waitForConnections: true, connectTimeout: 10_000, multipleStatements: false })`). On every read lease, obtains a real connection, sends `SET SESSION TRANSACTION READ ONLY`, `SET SESSION max_execution_time = <ms>`, `SET SESSION innodb_lock_wait_timeout = <sec>`, `START TRANSACTION READ ONLY`, streams rows via `conn.query(cleanSql).stream({ highWaterMark: 16 })`, and pauses/destroys stream + connection on truncation at `maxRows`. |

### 3.2 Exact 5 Tests Covered (`tests/agent.adapters.test.ts`)

| # | Engine | Test ID | Exact Test Name in `tests/agent.adapters.test.ts` | Trigger Env Var |
|---|---|---|---|---|
| 1 | PostgreSQL 16 | `AGENT-EXEC-02` | `AGENT-EXEC-02: executes SELECT via dg_read cursor and truncates strictly at max_rows` | `DG_TEST_PG_READ_DSN` |
| 2 | PostgreSQL 16 | `AGENT-EXEC-03` | `AGENT-EXEC-03: blocks DDL/DML writes inside dg_read READ ONLY transaction (25006 / 42501)` | `DG_TEST_PG_READ_DSN` |
| 3 | PostgreSQL 16 | `AGENT-EXEC-04` | `AGENT-EXEC-04: cancels long-running pg_sleep query via SET LOCAL statement_timeout (57014)` | `DG_TEST_PG_READ_DSN` |
| 4 | MySQL 8 | `AGENT-EXEC-05` | `AGENT-EXEC-05: streams SELECT rows via dg_read and stops cleanly at max_rows` | `DG_TEST_MYSQL_READ_DSN` |
| 5 | MySQL 8 | `AGENT-EXEC-06` | `AGENT-EXEC-06: blocks writes inside dg_read READ ONLY transaction and enforces max_execution_time` | `DG_TEST_MYSQL_READ_DSN` |

> **Note on `DG_TEST_PG_WRITE_DSN` and `DG_TEST_MYSQL_WRITE_DSN`:** `tests/agent.adapters.test.ts` reads both optional write DSNs when initializing the adapters; provisioning dedicated least-privilege `dg_read` and `dg_write` roles on both engines ensures authentic role separation matching production (`DB-REQ-007`).

### 3.3 Part A — Reproducible PostgreSQL 16 Target Adapter Verification (`AGENT-EXEC-02`..`04`)

#### Required Environment Variables (Placeholders)
- `TARGET_PG_ADMIN_PASSWORD="<REPLACE_WITH_TARGET_PG_ADMIN_PASSWORD>"`
- `TARGET_PG_READ_PASSWORD="<REPLACE_WITH_TARGET_PG_READ_PASSWORD>"`
- `TARGET_PG_WRITE_PASSWORD="<REPLACE_WITH_TARGET_PG_WRITE_PASSWORD>"`
- `DG_TEST_PG_READ_DSN="postgresql://dg_read:<REPLACE_WITH_TARGET_PG_READ_PASSWORD>@127.0.0.1:5433/dataguard_target"`
- `DG_TEST_PG_WRITE_DSN="postgresql://dg_write:<REPLACE_WITH_TARGET_PG_WRITE_PASSWORD>@127.0.0.1:5433/dataguard_target"`

#### Exact WSL2 Ubuntu Commands (PostgreSQL 16 Only)
```bash
# 1. Set ephemeral target PG 16 credentials
export TARGET_PG_ADMIN_PASSWORD="<REPLACE_WITH_TARGET_PG_ADMIN_PASSWORD>"
export TARGET_PG_READ_PASSWORD="<REPLACE_WITH_TARGET_PG_READ_PASSWORD>"
export TARGET_PG_WRITE_PASSWORD="<REPLACE_WITH_TARGET_PG_WRITE_PASSWORD>"

# 2. Boot isolated customer target PostgreSQL 16 on 127.0.0.1:5433
docker run -d \
  --name dg-target-pg \
  --memory=384m \
  -e POSTGRES_USER="target_admin" \
  -e POSTGRES_PASSWORD="${TARGET_PG_ADMIN_PASSWORD}" \
  -e POSTGRES_DB="dataguard_target" \
  -p 127.0.0.1:5433:5432 \
  postgres:16-alpine

until docker exec dg-target-pg pg_isready -U target_admin -d dataguard_target; do
  sleep 1
done

# 3. Provision least-privilege dg_read (SELECT-only) and dg_write roles (zero superuser)
docker exec -i dg-target-pg psql -U target_admin -d dataguard_target \
  -v read_pw="${TARGET_PG_READ_PASSWORD}" \
  -v write_pw="${TARGET_PG_WRITE_PASSWORD}" <<'SQL'
CREATE ROLE dg_read LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'read_pw';
CREATE ROLE dg_write LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'write_pw';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO dg_read, dg_write;
CREATE TABLE IF NOT EXISTS sample_invoices (id SERIAL PRIMARY KEY, amount_cents INT NOT NULL);
INSERT INTO sample_invoices (amount_cents) VALUES (1000), (2500);
GRANT SELECT ON ALL TABLES IN SCHEMA public TO dg_read;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO dg_write;
SQL

# 4. Run ONLY the 3 PostgreSQL 16 live adapter tests
export DG_TEST_PG_READ_DSN="postgresql://dg_read:${TARGET_PG_READ_PASSWORD}@127.0.0.1:5433/dataguard_target"
export DG_TEST_PG_WRITE_DSN="postgresql://dg_write:${TARGET_PG_WRITE_PASSWORD}@127.0.0.1:5433/dataguard_target"

npx vitest run tests/agent.adapters.test.ts -t "PostgreSQL 16" --reporter=verbose \
  2>&1 | tee docs/08-evidence/TEST_REPORTS/PHASE_09_ADAPTER_PG16_VERIFICATION.log
```

#### Expected Output (PostgreSQL 16)
- Exit code `0`, `3 passed`, `0 failed` (`AGENT-EXEC-02`, `AGENT-EXEC-03`, `AGENT-EXEC-04` all `✓`).

#### Cleanup (PostgreSQL 16)
```bash
docker rm -f dg-target-pg
unset TARGET_PG_ADMIN_PASSWORD TARGET_PG_READ_PASSWORD TARGET_PG_WRITE_PASSWORD DG_TEST_PG_READ_DSN DG_TEST_PG_WRITE_DSN
```

---

### 3.4 Part B — Reproducible MySQL 8 Target Adapter Verification (`AGENT-EXEC-05`..`06`)

#### Required Environment Variables (Placeholders)
- `TARGET_MYSQL_ROOT_PASSWORD="<REPLACE_WITH_TARGET_MYSQL_ROOT_PASSWORD>"`
- `TARGET_MYSQL_READ_PASSWORD="<REPLACE_WITH_TARGET_MYSQL_READ_PASSWORD>"`
- `TARGET_MYSQL_WRITE_PASSWORD="<REPLACE_WITH_TARGET_MYSQL_WRITE_PASSWORD>"`
- `DG_TEST_MYSQL_READ_DSN="mysql://dg_read:<REPLACE_WITH_TARGET_MYSQL_READ_PASSWORD>@127.0.0.1:3306/dataguard_target"`
- `DG_TEST_MYSQL_WRITE_DSN="mysql://dg_write:<REPLACE_WITH_TARGET_MYSQL_WRITE_PASSWORD>@127.0.0.1:3306/dataguard_target"`

#### Exact WSL2 Ubuntu Commands (MySQL 8.4 Only)
```bash
# 1. Set ephemeral target MySQL 8.4 credentials
export TARGET_MYSQL_ROOT_PASSWORD="<REPLACE_WITH_TARGET_MYSQL_ROOT_PASSWORD>"
export TARGET_MYSQL_READ_PASSWORD="<REPLACE_WITH_TARGET_MYSQL_READ_PASSWORD>"
export TARGET_MYSQL_WRITE_PASSWORD="<REPLACE_WITH_TARGET_MYSQL_WRITE_PASSWORD>"

# 2. Boot isolated customer target MySQL 8.4 on 127.0.0.1:3306
docker run -d \
  --name dg-target-mysql \
  --memory=512m \
  -e MYSQL_ROOT_PASSWORD="${TARGET_MYSQL_ROOT_PASSWORD}" \
  -e MYSQL_DATABASE="dataguard_target" \
  -p 127.0.0.1:3306:3306 \
  mysql:8.4

# Wait for MySQL 8.4 initialization (typically 15-35s on first boot)
until docker exec dg-target-mysql mysqladmin ping -h 127.0.0.1 -uroot -p"${TARGET_MYSQL_ROOT_PASSWORD}" --silent; do
  sleep 2
done

# 3. Provision least-privilege dg_read (SELECT-only) and dg_write users
docker exec -i dg-target-mysql mysql -h 127.0.0.1 -uroot -p"${TARGET_MYSQL_ROOT_PASSWORD}" dataguard_target <<SQL
CREATE TABLE IF NOT EXISTS sample_payments (id INT AUTO_INCREMENT PRIMARY KEY, amount_cents INT NOT NULL);
INSERT INTO sample_payments (amount_cents) VALUES (1500), (4200);
CREATE USER IF NOT EXISTS 'dg_read'@'%' IDENTIFIED BY '${TARGET_MYSQL_READ_PASSWORD}';
CREATE USER IF NOT EXISTS 'dg_write'@'%' IDENTIFIED BY '${TARGET_MYSQL_WRITE_PASSWORD}';
GRANT SELECT ON dataguard_target.* TO 'dg_read'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON dataguard_target.* TO 'dg_write'@'%';
FLUSH PRIVILEGES;
SQL

# 4. Run ONLY the 2 MySQL 8 live adapter tests
export DG_TEST_MYSQL_READ_DSN="mysql://dg_read:${TARGET_MYSQL_READ_PASSWORD}@127.0.0.1:3306/dataguard_target"
export DG_TEST_MYSQL_WRITE_DSN="mysql://dg_write:${TARGET_MYSQL_WRITE_PASSWORD}@127.0.0.1:3306/dataguard_target"

npx vitest run tests/agent.adapters.test.ts -t "MySQL 8" --reporter=verbose \
  2>&1 | tee docs/08-evidence/TEST_REPORTS/PHASE_09_ADAPTER_MYSQL8_VERIFICATION.log
```

#### Expected Output (MySQL 8)
- Exit code `0`, `2 passed`, `0 failed` (`AGENT-EXEC-05`, `AGENT-EXEC-06` both `✓`).

### 3.5 Combined 5-Test Adapter Verification Run (When Both Target Containers Are Running)
```bash
npx vitest run tests/agent.adapters.test.ts --reporter=verbose \
  2>&1 | tee docs/08-evidence/TEST_REPORTS/PHASE_09_ADAPTERS_ALL_VERIFICATION.log
```
- **Expected Combined Output:** `Test Files  1 passed (1)` and `Tests  5 passed (5)` (`0 skipped`, `0 failed`).

#### Cleanup (MySQL 8)
```bash
docker rm -f dg-target-mysql
unset TARGET_MYSQL_ROOT_PASSWORD TARGET_MYSQL_READ_PASSWORD TARGET_MYSQL_WRITE_PASSWORD DG_TEST_MYSQL_READ_DSN DG_TEST_MYSQL_WRITE_DSN
```

---

## 4. Gate 3 — 30-Minute Container Memory & RSS Benchmark (`PERF-02` + PG `PERF-01`)

### 4.1 Acceptance Criteria (Sourced Strictly From Existing Project Documentation)
No new thresholds are invented. All pass/fail criteria are taken verbatim from `docs/06-testing/PERFORMANCE_TEST_PLAN.md`, `docs/03-requirements/NON_FUNCTIONAL_REQUIREMENTS.md`, and `docker-compose.yml`:

| Criterion | Exact Threshold | Authoritative Source |
|---|---|---|
| Total Docker Compose Stack RSS (`PERF-02`) | **`<= 2.5 GB` (`<= 2560 MiB`)** sum of RSS across `postgres`, `control-plane`, `agent`, `target-pg`, `target-mysql` (plus `redis` included in `docker-compose.yml`) before, during, and `60s` after load | `docs/06-testing/PERFORMANCE_TEST_PLAN.md` (`PERF-02`), `docs/03-requirements/NON_FUNCTIONAL_REQUIREMENTS.md` (`NFR-003`) |
| Container Memory Limits & OOM Integrity | Zero OOM kills (`OOMKilled: false`) and zero unexpected restarts (`RestartCount: 0`) under existing `docker-compose.yml` ceilings (`postgres: 512m`, `redis: 128m`, `control-plane: 512m`, `agent: 256m`) | `docker-compose.yml` (lines 5, 24, 41, 67) |
| Long-Run Memory Stability (30+ min) | No monotonic RSS/V8 heap growth across repeated load bursts; heap/RSS stabilizes after GC and post-load `60s` cooldown | `docs/06-testing/PERFORMANCE_TEST_PLAN.md` (`PERF-03`), `NFR-003` |
| Control Plane API p95 Against Live PG 16 (`PERF-01`) | **`<= 150 ms`** overall p95 latency across `500` concurrent requests (`concurrency=10`) with **`0` errors** | `docs/06-testing/PERFORMANCE_TEST_PLAN.md` (`PERF-01`), `NFR-002`, `scripts/benchmark.mjs` |

### 4.2 Exact Step-by-Step WSL2 Ubuntu Procedure

#### Step 1: Prepare Local `.env` for Docker Compose (Placeholders — Never Commit `.env`)
```bash
# Generate strong ephemeral secrets locally (replace placeholders or use openssl rand -hex 32)
cat > .env <<'ENV'
NODE_ENV=production
ENV=production
ENABLE_DEV_PERSONAS=false
ALLOW_SANDBOX_SQLITE=false
PORT=3000

JWT_SECRET=<REPLACE_WITH_64_HEX_CHAR_JWT_SECRET>
LEASE_SIGNING_SECRET=<REPLACE_WITH_64_HEX_CHAR_LEASE_SECRET>
DG_LEASE_SIGNING_SECRET=<REPLACE_WITH_SAME_64_HEX_CHAR_LEASE_SECRET>
LEASE_KEY_ID=k1

POSTGRES_USER=dataguard_admin
POSTGRES_PASSWORD=<REPLACE_WITH_PG_ADMIN_PASSWORD>
POSTGRES_DB=dataguard
POSTGRES_APP_PASSWORD=<REPLACE_WITH_PG_APP_PASSWORD_MIN_8_CHARS>
DATABASE_ADMIN_URL=postgresql://dataguard_admin:<REPLACE_WITH_PG_ADMIN_PASSWORD>@127.0.0.1:5432/dataguard
DATABASE_URL=postgresql://dataguard_app:<REPLACE_WITH_PG_APP_PASSWORD_MIN_8_CHARS>@postgres:5432/dataguard

REDIS_URL=redis://redis:6379/0
DG_AGENT_CONTROL_PLANE_WS=ws://control-plane:3000/api/v1/agent/ws
ALLOW_INSECURE_WS_LOCAL=true
ENV
```

#### Step 2: Build Images, Start Core Stack, Run Migrations, and Pair the Live `agent` Container
Because `src/agent/config.ts` fails closed without `DG_AGENT_PAIRING_TOKEN` (or `DG_AGENT_ID` + `DG_AGENT_SECRET`), start `postgres`, `redis`, and `control-plane` first, mint a real one-time pairing token, then start `agent` (plus `dg-target-pg` and `dg-target-mysql` if measuring all 6 containers together):

```bash
# 1. Build actual application images from Dockerfile.web and Dockerfile.agent
docker compose build

# 2. Start postgres & redis first and wait for healthy status
docker compose up -d postgres redis
until docker compose exec postgres pg_isready -U dataguard_admin -d dataguard; do
  sleep 1
done

# 3. Run canonical migrations & set dataguard_app password using host-side DATABASE_ADMIN_URL
set -a && source .env && set +a
npm run db:migrate

# 4. Boot the actual Control Plane container and verify /health reports storage="postgres"
docker compose up -d control-plane
until curl -sf http://127.0.0.1:3000/health; do
  sleep 2
done
echo ""

# 5. Register an operator/owner org and mint a one-time pairing token for the standalone agent container
REG_JSON=$(curl -sf -X POST http://127.0.0.1:3000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"perf02-owner@dataguard.local","full_name":"PERF02 Owner","org_name":"PERF02 Org","password":"Perf02StrongPassword!9"}')

TOKEN=$(node -e "const d = JSON.parse(process.argv[1]); console.log(d.token);" "$REG_JSON")
WS_ID=$(node -e "const d = JSON.parse(process.argv[1]); console.log(d.workspace.id);" "$REG_JSON")

PAIR_JSON=$(curl -sf -X POST http://127.0.0.1:3000/api/v1/agents/pairing-tokens \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"workspace_id\":\"${WS_ID}\",\"agent_name\":\"perf02-edge-agent\"}")

PAIR_TOKEN=$(node -e "const d = JSON.parse(process.argv[1]); console.log(d.pairing_token);" "$PAIR_JSON")

# Append pairing token to local .env and boot the standalone Edge Agent container
printf '\nDG_AGENT_PAIRING_TOKEN=%s\n' "${PAIR_TOKEN}" >> .env
docker compose up -d agent

# Optional: Also run isolated target-pg and target-mysql containers so all 6 stack containers are measured simultaneously
# (Skip if already running from Section 3)
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

# Verify live_agents >= 1 and storage === "postgres"
sleep 5
curl -sf http://127.0.0.1:3000/health && echo ""
```

#### Step 3: Execute 30-Minute Container Memory Observation Loop (`16` Intervals + `60s` Cooldown)
This script records:
- Host specs (`uname -a`, `free -h`, `docker version`, `node -v`)
- Baseline (`T+0m`) container RSS before load
- `16` regular readings spaced `120s` apart (`T+0m` through `T+30m`, total `30` minutes elapsed)
- `4` live `npm run benchmark` traffic bursts (`500` concurrent requests each at `T+2m`, `T+10m`, `T+20m`, `T+28m`)
- Post-load `60s` cooldown reading (`T+31m`)
- Per-container `RestartCount`, `OOMKilled`, `Status`, and Control Plane Prometheus `dataguard_process_heap_used_bytes`

```bash
OUT_DIR="docs/08-evidence/PERFORMANCE_REPORTS"
RSS_LOG="${OUT_DIR}/PHASE_09_PERF02_RSS_30MIN.log"
BENCH_LOG="${OUT_DIR}/PHASE_09_PERF01_PG16_BENCHMARKS.jsonl"
rm -f "${RSS_LOG}" "${BENCH_LOG}"

{
  echo "=== DataGuard PERF-02 30-Minute Container Memory Observation ==="
  echo "Start UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Kernel: $(uname -a)"
  echo "CPU Cores: $(nproc)"
  echo "Memory: $(free -m | awk '/Mem:/ {print $2" MB total, "$7" MB available"}')"
  echo "Docker: $(docker --version)"
  echo "Node: $(node -v)"
  echo "==============================================================="
} | tee -a "${RSS_LOG}"

CONTAINERS=$(docker compose ps -q | xargs -r docker inspect --format '{{.Name}}' | sed 's#^/##')
# Include target-pg / target-mysql if running alongside compose
for extra in dg-target-pg dg-target-mysql; do
  if docker ps --format '{{.Names}}' | grep -qx "${extra}"; then
    CONTAINERS="${CONTAINERS} ${extra}"
  fi
done
echo "Tracked Containers: ${CONTAINERS}" | tee -a "${RSS_LOG}"

sample_stack() {
  local label="$1"
  echo "--- SAMPLE ${label} | $(date -u +%Y-%m-%dT%H:%M:%SZ) ---" | tee -a "${RSS_LOG}"
  docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.PIDs}}" ${CONTAINERS} | tee -a "${RSS_LOG}"
  docker inspect --format 'STATE {{.Name}} status={{.State.Status}} restarts={{.RestartCount}} oom_killed={{.State.OOMKilled}}' ${CONTAINERS} | tee -a "${RSS_LOG}"
  HEAP=$(curl -sf http://127.0.0.1:3000/metrics | grep -E '^dataguard_process_heap_used_bytes ' || echo "unavailable")
  echo "PROMETHEUS_HEAP ${HEAP}" | tee -a "${RSS_LOG}"
}

# T+0m Baseline (before any benchmark load)
sample_stack "T+00m_BASELINE"

# 15 intervals x 120s = 30 minutes elapsed (T+02m through T+30m)
for i in $(seq 1 15); do
  sleep 120
  MINS=$((i * 2))
  LABEL=$(printf "T+%02dm" "${MINS}")
  # Run live 500-request PG 16 benchmark bursts at T+02m, T+10m, T+20m, T+28m
  if [ "${MINS}" -eq 2 ] || [ "${MINS}" -eq 10 ] || [ "${MINS}" -eq 20 ] || [ "${MINS}" -eq 28 ]; then
    echo ">>> Running PERF-01 workload burst at ${LABEL}" | tee -a "${RSS_LOG}"
    node scripts/benchmark.mjs --url http://127.0.0.1:3000 --concurrency 10 --total 500 --json >> "${BENCH_LOG}"
  fi
  sample_stack "${LABEL}"
done

# Post-load 60s cooldown sample (T+31m)
sleep 60
sample_stack "T+31m_POST_COOLDOWN"

# Check Docker/kernel for any OOM kill events during the run
echo "=== OOM & RESTART SUMMARY ===" | tee -a "${RSS_LOG}"
docker inspect --format '{{.Name}}: Status={{.State.Status}} RestartCount={{.RestartCount}} OOMKilled={{.State.OOMKilled}}' ${CONTAINERS} | tee -a "${RSS_LOG}"
echo "End UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "${RSS_LOG}"
```

### 4.3 Expected Evidence & How to Evaluate Results
1. **Sum Container RSS at `T+00m`, Peak Interval, `T+30m`, and `T+31m`:** Add the used memory column (`MemUsage` before `/`) across all tracked containers and verify the total is strictly **`<= 2.5 GB` (`<= 2560 MiB`)**.
2. **Check Leak / Growth Profile:** Confirm `control-plane` and `agent` RSS and `dataguard_process_heap_used_bytes` plateau after warm-up rather than climbing linearly across `T+10m -> T+20m -> T+30m -> T+31m`.
3. **Check Restarts & OOM:** Confirm every container reports `RestartCount=0` and `OOMKilled=false`.
4. **Check Live PG 16 API Latency (`PERF-01`):** Inspect `docs/08-evidence/PERFORMANCE_REPORTS/PHASE_09_PERF01_PG16_BENCHMARKS.jsonl` and confirm every burst reports `"server_storage_mode": "postgres"`, `"error_count": 0`, and `"perf_01_observed_p95_ms" <= 150`.

### 4.4 Cleanup Commands (Gate 3)
```bash
docker compose down -v
docker rm -f dg-target-pg dg-target-mysql 2>/dev/null || true
rm -f .env
```

---

## 5. Troubleshooting Guide

| Symptom / Failure Mode | Root Cause | Exact Resolution |
|---|---|---|
| `tests/pg.rls.test.ts` reports `7 skipped` | `DATABASE_ADMIN_URL` or `DATABASE_URL` not exported in the current shell | Export **exact** variable names `DATABASE_ADMIN_URL` and `DATABASE_URL` and re-run `npx vitest run tests/pg.rls.test.ts --reporter=verbose`. |
| `tests/agent.adapters.test.ts` reports `5 skipped` | `DG_TEST_PG_READ_DSN` and/or `DG_TEST_MYSQL_READ_DSN` not exported | Export exact variables `DG_TEST_PG_READ_DSN` (and `DG_TEST_MYSQL_READ_DSN`) before invoking Vitest. |
| `password authentication failed for user "dataguard_app"` (`28P01`) | `migrations/0001_init.sql` creates role `dataguard_app` with no hardcoded password; `POSTGRES_APP_PASSWORD` was unset or `< 8` chars during `npm run db:migrate` | Export `POSTGRES_APP_PASSWORD` (`>= 8` chars) and re-run `npm run db:migrate` (safe and idempotent). |
| `agent` container stuck in restart loop during `PERF-02` | Missing `DG_AGENT_PAIRING_TOKEN` (or `DG_AGENT_ID`+`DG_AGENT_SECRET`) or `DG_LEASE_SIGNING_SECRET` `< 16` chars, or `ALLOW_INSECURE_WS_LOCAL` not set to `true` for local `ws://` | Mint a fresh 15-minute pairing token from `POST /api/v1/agents/pairing-tokens`, ensure `DG_LEASE_SIGNING_SECRET` matches `LEASE_SIGNING_SECRET` (`>= 16` chars), and set `ALLOW_INSECURE_WS_LOCAL=true` in local `.env`. |
| `control-plane` exits immediately with `PRODUCTION_DATABASE_REQUIRED` | `DATABASE_URL` missing or pointing to `127.0.0.1` instead of Docker service hostname `postgres` inside container | In `.env` for Docker Compose, set `DATABASE_URL=postgresql://dataguard_app:<pw>@postgres:5432/dataguard` (container-to-container network), while using `127.0.0.1:5432` for host-side `npm run db:migrate`. |
| `Bind for 127.0.0.1:5432 failed: port is already allocated` | Local Windows or WSL2 PostgreSQL/MySQL service is bound to `5432` or `3306` | Stop conflicting local DB service (`sudo service postgresql stop`) or remap host port and update the matching DSN port. |
| MySQL 8 `ECONNREFUSED` right after `docker run` | `mysql:8.4` initializes data directory and restarts internally once before accepting TCP connections | Wait until `mysqladmin ping` succeeds cleanly for two consecutive checks (`sleep 3`) before running `GRANT` statements or Vitest. |
| `WSL2` memory climbs toward 8 GB host limit | Multiple unused containers/volumes or unbounded `.wslconfig` memory | Apply `%UserProfile%\.wslconfig` (`memory=4GB`, `swap=2GB`), run `wsl --shutdown` in PowerShell, and run Gates 1–2 sequentially before Gate 3. |
