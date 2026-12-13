# DataGuard — Backup and Restore Runbook

- **Document Status:** ACTIVE (Phase 0 Baseline; Drill Executed in Phase 10)
- **Owner:** Database Security & Operations Lead
- **Last Verified:** 2026-12-12

## 1. Backup Scope (Control Plane PostgreSQL 16)
- **Critical Data:** `organizations`, `users`, `memberships`, `workspaces`, `agents`, `db_targets`, `policies`, `query_requests`, `approvals`, `execution_leases`, `audit_events` (hash-chained ledger), `posture_findings`, `subscriptions`, `stripe_webhook_events`, `schema_migrations`.
- **Excluded (Never Backed Up in Control Plane):** Customer target database credentials (stored exclusively inside customer perimeter).

## 2. Backup Procedures
```bash
# Logical custom-format encrypted-at-rest snapshot (run under backup/migrator role)
pg_dump --format=custom --no-owner --file="dataguard_$(date -u +%Y%m%dT%H%M%SZ).dump" "$MIGRATION_DATABASE_URL"
sha256sum dataguard_*.dump > dataguard_backup.sha256
```
- **Target Schedule (Phase 10 Production):** Daily automated encrypted snapshots + WAL archiving / Point-in-Time Recovery (PITR) with `>= 30-day` retention.

## 3. Restore & Integrity Verification Drill (Mandatory Before Phase 10 Sign-Off)
1. Provision a clean temporary PostgreSQL 16 database.
2. Verify backup file SHA-256 checksum.
3. Restore via `pg_restore --clean --if-exists --no-owner --dbname="$RESTORE_DATABASE_URL" <dump_file>`.
4. Re-verify `dataguard_app` role (`rolsuper = false`, `rolbypassrls = false`) and `FORCE ROW LEVEL SECURITY` policies across all tables.
5. Run `GET /api/v1/audit/verify` for every tenant to confirm unbroken SHA-256 audit chains after restore.
6. Archive restore drill duration (RTO) and verification output in `docs/08-evidence/RELEASE_REPORTS/`.
