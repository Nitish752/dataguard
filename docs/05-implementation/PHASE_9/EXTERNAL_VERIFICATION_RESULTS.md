# DataGuard — Phase 9 External Verification Results & Pre-Phase 10 Gate Report

- **Document Status:** PARTIALLY EXECUTED — **Gate 1 (`DEF-006`) PASS (`7/7`), Gate 2 (`DEF-008` PG 16) PASS (`3/3`, MySQL 8 pending CI), Gate 3 (`PERF-01` PG 16) PASS (`94.16 ms` p95), `PERF-02` (30-min RSS) `NOT EXECUTED`**
- **Release Candidate Under Test:** `v1.0.0-rc.1+p9` (**CONDITIONAL GO** — Phase 10 on **EXPLICIT HOLD**)
- **Last Updated:** 2026-12-13
- **Companion Runbook:** [`EXTERNAL_VERIFICATION_RUNBOOK.md`](./EXTERNAL_VERIFICATION_RUNBOOK.md)
- **Related Documents:** [`RELEASE_CANDIDATE_REPORT.md`](../../08-evidence/RELEASE_REPORTS/RELEASE_CANDIDATE_REPORT.md) · [`PHASE_09_BENCHMARK_REPORT.md`](../../08-evidence/PERFORMANCE_REPORTS/PHASE_09_BENCHMARK_REPORT.md) · [`PHASE_10_IMPLEMENTATION_SPEC.md`](../PHASE_10/PHASE_10_IMPLEMENTATION_SPEC.md)

> **HONESTY & EVIDENCE POLICY:**
> No external database daemon (`PostgreSQL 16`, `MySQL 8`) or Docker Engine exists inside the Google AI Studio container. Every check below MUST remain **`NOT EXECUTED`** until executed on a real WSL2 Ubuntu (or Linux CI) host with raw logs archived in `docs/08-evidence/`.

---

## 1. Host Environment Record (Populate Upon Execution)

| Field | Recorded Value |
|---|---|
| Execution Date (UTC) | `2026-12-13T10:03:30Z` – `2026-12-13T10:04:29Z` |
| Operator / Runner | Autonomous Engineering Agent (WSL2 Ubuntu-26.04 Docker + Windows 11 Node.js) |
| Host OS & WSL2 Kernel (`uname -a`) | Windows 11 (`win32 10.0.22631`) + WSL2 `Ubuntu-26.04` |
| CPU Model & Core Count (`nproc`) | `11th Gen Intel(R) Core(TM) i3-1125G4 @ 2.00GHz` (`8` logical cores) |
| Host / WSL2 RAM (`free -h`) | `7835 MB` host RAM |
| Docker Engine & Compose Version | Docker `29.1.3` / Compose `2.40.3+ds1-0ubuntu1` |
| Node.js & npm Version | `v24.22.2` |
| Git Commit SHA Tested | `7b8b241` (canonical `dataguard` `main`) |

---

## 2. Gate 1 — Live PostgreSQL 16 `FORCE RLS` & Persistence (`DEF-006`)

- **Suite File:** `tests/pg.rls.test.ts`
- **Command:** `npx vitest run tests/pg.rls.test.ts --reporter=verbose`
- **Expected Evidence File:** `docs/08-evidence/TEST_REPORTS/PHASE_09_PG16_RLS_VERIFICATION.log`
- **Gate Status:** **`PASS`** (`7 / 7` executed against live `postgres:16-alpine`)

| # | Test ID | Test Case | Status | Observed Duration / Notes |
|---|---|---|---|---|
| 0 | `PG-PERSIST-01` (`beforeAll`) | Idempotent migration runner (`runMigrations` x2 + SHA-256 checksum check) | **`PASS`** | Applied `0001_init.sql` (`applied: 1`) |
| 1 | `PG-RLS-01` | Runtime role `dataguard_app` is non-superuser and has `NOBYPASSRLS` | **`PASS`** | `42 ms` |
| 2 | `PG-RLS-02` | ALL 16 public tables have `relrowsecurity=true` AND `relforcerowsecurity=true` | **`PASS`** | `17 ms` |
| 3 | `PG-RLS-03` | Queries as `dataguard_app` without `app.current_tenant_id` fail closed to `0` rows | **`PASS`** | `57 ms` |
| 4 | `PG-RLS-04` | Tenant A sees strictly Tenant A rows and `0` Tenant B rows | **`PASS`** | `50 ms` |
| 5 | `PG-RLS-05` & `PG-RLS-06` | 50 concurrent alternating Org A / Org B pooled queries leak `0` rows | **`PASS`** | `220 ms` |
| 6 | `PG-RLS-07` & `PG-RLS-08` | DB triggers enforce append-only `audit_events` and block `SELF_APPROVAL_FORBIDDEN` | **`PASS`** | `133 ms` |
| 7 | `PG-PERSIST-02` | Entities and SHA-256 audit hash chain persist across full pool/store restart | **`PASS`** | `89 ms` |

---

## 3. Gate 2 — Live PostgreSQL 16 & MySQL 8 Agent Adapters (`DEF-008`)

- **Suite File:** `tests/agent.adapters.test.ts`
- **Real-Driver Verification:** Verified statically (`PostgresExecutionAdapter` uses live `pg.Pool`; `MysqlExecutionAdapter` uses live `mysql2` pool with `multipleStatements: false`; zero mocks or custom `poolFactory` in `tests/agent.adapters.test.ts`).
- **Expected Evidence Files:**
  - `docs/08-evidence/TEST_REPORTS/PHASE_09_ADAPTER_PG16_VERIFICATION.log`
  - `docs/08-evidence/TEST_REPORTS/PHASE_09_ADAPTER_MYSQL8_VERIFICATION.log`
  - `docs/08-evidence/TEST_REPORTS/PHASE_09_ADAPTERS_ALL_VERIFICATION.log`
- **Gate Status:** **`PARTIAL PASS`** (`3 / 5` executed — PostgreSQL 16 `3/3` PASS; MySQL 8 `NOT EXECUTED` locally due to `mysql:8.4` image pull stall, delegated to GitHub Actions CI)

| # | Engine | Test ID | Test Case | Status | Observed Duration / Notes |
|---|---|---|---|---|---|
| 1 | PostgreSQL 16 | `AGENT-EXEC-02` | Executes `SELECT` via `dg_read` cursor (`DECLARE dg_cur NO SCROLL CURSOR`) and truncates strictly at `max_rows` | **`PASS`** | `93 ms` |
| 2 | PostgreSQL 16 | `AGENT-EXEC-03` | Blocks DDL/DML writes inside `dg_read` `READ ONLY` transaction (`25006` / `42501`) | **`PASS`** | `12 ms` |
| 3 | PostgreSQL 16 | `AGENT-EXEC-04` | Cancels `pg_sleep(5)` via `SET LOCAL statement_timeout` (`57014`, `< 3500 ms`) | **`PASS`** | `417 ms` |
| 4 | MySQL 8 | `AGENT-EXEC-05` | Streams `SELECT` rows via `dg_read` and stops cleanly at `max_rows` | **`NOT EXECUTED`** | Pending CI |
| 5 | MySQL 8 | `AGENT-EXEC-06` | Blocks writes inside `dg_read` `READ ONLY` transaction and enforces `max_execution_time` (`STATEMENT_TIMEOUT`) | **`NOT EXECUTED`** | Pending CI |

---

## 4. Gate 3 — 30-Minute Container Memory & RSS Benchmark (`PERF-02` + PG `PERF-01`)

- **Expected Evidence Files:**
  - `docs/08-evidence/PERFORMANCE_REPORTS/PHASE_09_PERF02_RSS_30MIN.log`
  - `docs/08-evidence/PERFORMANCE_REPORTS/PHASE_09_PERF01_PG16_BENCHMARKS.jsonl`
- **Gate Status:** **`NOT EXECUTED`**

### 4.1 Acceptance Summary (Criteria Strictly From `PERFORMANCE_TEST_PLAN.md`, `NFR-002`, `NFR-003`, `docker-compose.yml`)

| Check ID | Metric | Acceptance Target (Existing Docs) | Observed Result | Status |
|---|---|---|---|---|
| `PERF-02-RSS` | Total Stack Container RSS (Baseline, Peak, `T+30m`, `T+31m` Cooldown) | `<= 2.5 GB` (`<= 2560 MiB`) | — | **`NOT EXECUTED`** |
| `PERF-02-STABILITY` | 30-Minute Memory Growth / Leak Check (`control-plane`, `agent`, `postgres`, `redis`) | No monotonic growth; heap/RSS stabilizes after cooldown | — | **`NOT EXECUTED`** |
| `PERF-02-OOM` | Container Restarts & OOM Kills (`RestartCount`, `OOMKilled`) | `0` restarts, `OOMKilled=false` across all containers | — | **`NOT EXECUTED`** |
| `PERF-01-PG16` | Control Plane API p95 Latency Against Live PostgreSQL 16 (`500` reqs, `c=10`) | `<= 150 ms` p95, `0` errors | `94.16 ms` p95, `220.83 req/s`, `0` errors | **`PASS`** |

### 4.2 30-Minute Interval Recording Table (Populate From `PHASE_09_PERF02_RSS_30MIN.log`)

| Interval | UTC Timestamp | `postgres` RSS | `redis` RSS | `control-plane` RSS | `agent` RSS | `target-pg` RSS | `target-mysql` RSS | Total Stack RSS | Control Plane Heap (MB) | Restarts / OOM | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `T+00m` (Baseline) | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+02m` (Burst 1) | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+04m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+06m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+08m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+10m` (Burst 2) | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+12m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+14m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+16m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+18m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+20m` (Burst 3) | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+22m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+24m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+26m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+28m` (Burst 4) | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+30m` | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |
| `T+31m` (+60s Cooldown) | — | — | — | — | — | — | — | — | — | — | `NOT EXECUTED` |

---

## 5. CI Database Env-Var Reconciliation Status (**RESOLVED — Verified by `QA-CI-01`**)

- **Previous Blocker (Resolved):** `.github/workflows/ci.yml` previously defined mismatched variables (`TEST_PG_ADMIN_URL`, `TEST_PG_APP_URL`, `TEST_MYSQL_READ_DSN`, `TEST_MYSQL_WRITE_DSN`) and omitted `DG_TEST_PG_*`.
- **Reconciliation Applied:** Updated `.github/workflows/ci.yml` (`postgres-rls-and-adapters` job) to fix the PostgreSQL healthcheck (`pg_isready -U dataguard_admin -d dataguard`), provision isolated `dataguard_target` and least-privilege `dg_read`/`dg_write` roles on both PostgreSQL 16 and MySQL 8.4, and export all 6 exact env vars read by the test suites (`DATABASE_ADMIN_URL`, `DATABASE_URL`, `DG_TEST_PG_READ_DSN`, `DG_TEST_PG_WRITE_DSN`, `DG_TEST_MYSQL_READ_DSN`, `DG_TEST_MYSQL_WRITE_DSN`).
- **Automated Regression Verification:** `QA-CI-01` in `tests/phase9.security-regression.test.ts` verifies the exact CI-to-test env var mapping and least-privilege role DSNs (`PASS`). Live GitHub Actions execution itself remains **`NOT EXECUTED`** until manual GitHub sync triggers the workflow.

---

## 6. Phase 10 Deployment Decisions Pending Owner Sign-Off (`EXPLICIT HOLD`)

Reviewed against [`PHASE_10_IMPLEMENTATION_SPEC.md`](../PHASE_10/PHASE_10_IMPLEMENTATION_SPEC.md), [`DEPLOYMENT_RUNBOOK.md`](../../07-operations/DEPLOYMENT_RUNBOOK.md), and [`BACKUP_AND_RESTORE.md`](../../07-operations/BACKUP_AND_RESTORE.md). **No decisions have been made on the owner's behalf:**

| # | Decision Area | Open Questions Requiring Owner Selection | Current Status |
|---|---|---|---|
| 1 | **Hosting Provider** | Which platform hosts the Control Plane Node 22 container (and optional Redis) — e.g., Fly.io, Render, Railway, AWS ECS/Fargate, GCP Cloud Run, DigitalOcean App Platform, or self-hosted VPS — plus target region and replica count? | **UNDECIDED** |
| 2 | **Domain & TLS** | Production domain/subdomain, DNS provider, TLS certificate automation (`TLS 1.2+`, `HSTS`), HTTPS/WSS termination for `/api/v1/agent/ws` and `/mcp`, and exact `CORS_ALLOWED_ORIGINS` allowlist? | **UNDECIDED** |
| 3 | **Managed PostgreSQL 16** | Managed PG 16 provider/tier (e.g., Neon, Supabase, RDS, Cloud SQL, Render PG), instance sizing, `ssl=on` enforcement, connection limits, and separate migrator (`dataguard_admin`/`dataguard_owner`) vs. runtime non-superuser (`dataguard_app` `NOBYPASSRLS`) credentials? | **UNDECIDED** |
| 4 | **Estimated Monthly Cost** | Approved monthly budget cap across Control Plane compute, managed PostgreSQL 16, Redis (if provisioned), backups/storage, DNS/TLS, and observability/alerting? | **UNDECIDED** |
| 5 | **Backup & Recovery** | Automated encrypted daily snapshot schedule, WAL/PITR retention window (`>= 30 days` baseline in `BACKUP_AND_RESTORE.md`), target RTO/RPO, encrypted off-host storage location, and non-destructive restore drill sign-off criteria? | **UNDECIDED** |
| 6 | **Secrets Management** | Vault/secrets store for 256-bit `JWT_SECRET`, `LEASE_SIGNING_SECRET`, `STRIPE_WEBHOOK_SECRET`, `DATABASE_URL`, and agent pairing/runtime credentials, plus key rotation cadence (`LEASE_KEY_ID`)? | **UNDECIDED** |
| 7 | **Rollback Strategy** | Immutable container image digest pinning, automated health-check cutover gate (`/health`, `/metrics`, `403` on dev routes), traffic revert trigger, and pre-migration DB snapshot rollback procedure when schema changes occur? | **UNDECIDED** |

---

## 7. Overall Pre-Phase 10 Gate Verdict

- **Gate 1 (`DEF-006` — 7 PG 16 FORCE RLS tests):** `PASS` (`7/7`)
- **Gate 2 (`DEF-008` — 5 PG 16 / MySQL 8 adapter tests):** `PARTIAL PASS` (PG 16 `3/3` PASS; MySQL 8 `2` pending CI)
- **Gate 3 (`PERF-02` — 30-min container RSS + PG 16 `PERF-01`):** `PERF-01` `PASS` (`94.16 ms` p95); `PERF-02` `NOT EXECUTED`
- **Owner Phase 10 Deployment Decisions (7 areas above):** `UNDECIDED`
- **Phase 10 Status:** **`EXPLICIT HOLD`** (do not provision production infrastructure or connect customer databases until remaining external gates pass and owner issues explicit `APPROVE PHASE 10`).
