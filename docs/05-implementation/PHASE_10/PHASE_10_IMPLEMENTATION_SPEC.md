# Phase 10 Implementation Specification — Production Deployment (EXPLICIT HOLD)

- **Phase:** Phase 10 — Production Deployment
- **Epics:** `EPIC-1001` (Production Infrastructure Provisioning), `EPIC-1002` (Production Release, Agent Pairing & Smoke Verification)
- **Tasks:** `T-1001`, `T-1002`
- **Status:** **EXPLICIT HOLD — REQUIRES LIVE PG 16 / MYSQL 8 CI SIGN-OFF & OWNER AUTHORIZATION (`APPROVE PHASE 10`)**
- **Reference Runbook:** [`docs/07-operations/DEPLOYMENT_RUNBOOK.md`](../../07-operations/DEPLOYMENT_RUNBOOK.md)

---

## 1. Mandatory Pre-Phase 10 Entry Gates (Must Pass Before Provisioning)
1. **Live PostgreSQL 16 `FORCE RLS` & Persistence Gate (`DEF-006`):** Execute `npm run db:migrate` and `npx vitest run tests/pg.rls.test.ts` (`7/7` PASS) on WSL2 or GitHub Actions CI.
2. **Live PostgreSQL 16 & MySQL 8 Execution Adapter Gate (`DEF-008`):** Execute `npx vitest run tests/agent.adapters.test.ts` (`5/5` PASS) against live target engines.
3. **WSL2 Docker Build & Stack RSS Gate (`PERF-02`):** Build `Dockerfile.web` & `Dockerfile.agent`, verify `docker stats --no-stream` total stack RSS `<= 2.5 GB`, and run `npm run benchmark` against PostgreSQL 16 (`p95 <= 150 ms`).
4. **Owner Hosting, Secrets & Cost Sign-Off:** Explicitly approve target cloud/hosting provider, managed PostgreSQL 16 tier, domain/TLS certificates, secrets manager, and monthly budget.

---

## 2. Planned Tasks (Blocked Until `APPROVE PHASE 10`)

### `T-1001` (`EPIC-1001`) — Provision Approved Production Infrastructure
- Provision owner-approved hosting runtime (Node 22 container), managed PostgreSQL 16 database (`dataguard_owner` for migrations, non-superuser `dataguard_app` `NOBYPASSRLS` for app traffic), managed secrets (`JWT_SECRET`, `LEASE_SIGNING_SECRET`, `STRIPE_WEBHOOK_SECRET`, `DATABASE_URL`), HTTPS/WSS TLS termination, automated encrypted daily backups with point-in-time recovery, and Prometheus/alerting scrape configuration.
- Confirm `NODE_ENV=production`, `ENABLE_DEV_PERSONAS=false`, `ALLOW_SANDBOX_SQLITE=false`, and explicit `CORS_ALLOWED_ORIGINS`.

### `T-1002` (`EPIC-1002`) — Production Release, Edge Agent Pairing & Smoke Verification
- Run `npm run db:migrate`, deploy the Control Plane release candidate (`v1.0.0-rc.1+p9`), issue a one-time 15-minute pairing token to pair the production `dataguard-agent` over `wss://`, execute read-only + approval-gated write smoke checks, verify `/health` (`storage: "postgres"`), `/metrics`, audit hash-chain integrity, and execute a non-destructive backup/restore drill.
- Publish `docs/08-evidence/RELEASE_REPORTS/PRODUCTION_RELEASE_REPORT.md` for final owner go-live sign-off.
