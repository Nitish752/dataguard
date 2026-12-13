# DataGuard — Production Deployment Runbook (Phase 10 Hold)

- **Document Status:** DRAFT BASELINE — **DEPLOYMENT PROHIBITED UNTIL PHASE 10 APPROVAL**
- **Owner:** DevOps & Security Engineering Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [RELEASE_GATES.md](../04-roadmap/RELEASE_GATES.md) · [BACKUP_AND_RESTORE.md](./BACKUP_AND_RESTORE.md) · [INCIDENT_RESPONSE.md](./INCIDENT_RESPONSE.md)

## 1. Hard Pre-Deployment Gate
Deployment is strictly forbidden during Phases 0–9. Production deployment may proceed **only** after:
1. Phases 1–9 are completed, verified, and approved.
2. `GATE-P9` Release Candidate Report confirms 0 open Critical/High security findings, >= 100 passing security tests, green Playwright E2E, and verified live PG 16 `FORCE RLS` + real agent execution.
3. Owner approves hosting budget/architecture and issues explicit `APPROVE PHASE 10`.

## 2. Target Production Checklist (Executed in Phase 10)
1. **Secrets Provisioning:** Generate unique 256-bit `JWT_SECRET`, `LEASE_SIGNING_SECRET`, `STRIPE_WEBHOOK_SECRET`, and DB passwords in approved secrets manager. Verify `NODE_ENV=production` and `ENABLE_DEV_PERSONAS` unset.
2. **PostgreSQL 16 Hardening:** Provision encrypted PG 16 instance, verify `ssl=on`, run versioned migrations under migrator role, confirm `dataguard_app` lacks `SUPERUSER`/`BYPASSRLS`, run live `PG-RLS-01`..`08` verification.
3. **TLS & WSS Termination:** Configure HTTPS (`TLS 1.2+`, `HSTS`) and `WSS` termination for `/api/v1/agent/ws` and `/mcp`.
4. **Control Plane Release:** Deploy immutable container image built from frozen lockfile; verify `/health`, `/ready`, `/metrics`, and `403 DEV_MODE_DISABLED` on `/api/v1/auth/dev-personas`.
5. **Edge Agent Pairing:** Issue single-use pairing token via Admin UI/API; start standalone `dataguard-agent` inside customer perimeter with local `dg_read`/`dg_write` DSNs; verify authenticated WSS heartbeat and safe read smoke query.
6. **Rollback Trigger:** If any smoke check, health probe, or RLS check fails, halt traffic cutover, revert container image to previous digest, and restore pre-migration DB snapshot if schema changed.
