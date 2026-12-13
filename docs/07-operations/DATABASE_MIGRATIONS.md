# DataGuard — Database Migrations Strategy

- **Document Status:** ACTIVE (Phase 0 Baseline; Executed in Phase 2)
- **Owner:** Database Security Engineer
- **Last Verified:** 2026-12-12
- **Related Documents:** [ADR-002](../02-architecture/ADR/ADR-002-POSTGRESQL-PERSISTENCE-AND-FORCE-RLS.md) · [DATABASE_REQUIREMENTS.md](../03-requirements/DATABASE_REQUIREMENTS.md)

## 1. Migration Governance Rules
1. **Role Separation:** All DDL migrations run under a dedicated migration role (`dataguard_migrator` / `POSTGRES_USER`). Runtime application traffic connects strictly as `dataguard_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
2. **Versioned, Idempotent, Forward-Only SQL Files:** Stored in `/migrations/` (`0001_init_core_schema.sql`, `0002_force_rls_and_triggers.sql`, `0003_auth_revocation_and_mcp.sql`) and recorded in `schema_migrations (version TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL)`.
3. **Mandatory RLS Check on Every New Table:** Any migration adding a tenant-scoped table MUST in the same transaction:
   - Include `org_id UUID NOT NULL REFERENCES organizations(id)`.
   - Enable `ALTER TABLE <tbl> ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
   - Attach the fail-closed `tenant_isolation_policy`.
   - Grant minimum required privileges to `dataguard_app`.
4. **No Destructive Schema Changes Without Approval:** Dropping columns/tables or altering `audit_events` structure requires an explicit ADR and owner sign-off.

## 2. Planned Phase 2 Migration Gaps to Close (`FND-006`)
Baseline `infra/docker/init_rls.sql` currently omits:
- `FORCE ROW LEVEL SECURITY` on `organizations` and `users` (currently granted full CRUD to `dataguard_app` without RLS).
- Tables `pairing_tokens`, `execution_leases`, `stripe_webhook_events`, and `revoked_tokens`.
- `SECURITY DEFINER` pre-auth lookup function for email login without exposing cross-tenant `users` scans.

## 3. Rollback Procedure
- Before applying migrations in staging/production, take a logical `pg_dump --format=custom` snapshot (see [BACKUP_AND_RESTORE.md](./BACKUP_AND_RESTORE.md)).
- Every migration includes a tested down-script or point-in-time recovery fallback documented in the Phase 2 & Phase 10 release notes.
