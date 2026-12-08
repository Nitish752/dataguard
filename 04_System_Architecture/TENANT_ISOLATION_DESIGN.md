# Tenant Isolation Design (PostgreSQL `FORCE RLS`)

**Document ID:** ARC-005

## 1. Fail-Closed Enforcement Pattern
Every tenant-scoped table includes `org_id UUID NOT NULL` and enables:
```sql
ALTER TABLE <table_name> ENABLE ROW LEVEL SECURITY;
ALTER TABLE <table_name> FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_policy ON <table_name>
  USING (org_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
```
- The application DB user (`dataguard_app`) is **NOT** a PostgreSQL `SUPERUSER` and does **NOT** have `BYPASSRLS`.
- FastAPI request middleware extracts `org_id` from verified JWT/membership, opens a DB transaction, and executes `SELECT set_config('app.current_tenant_id', :org_id, true);` (transaction-local!).
- If `app.current_tenant_id` is unset or empty, `NULLIF(..., '')::uuid` evaluates to `NULL`, so `org_id = NULL` is `UNKNOWN` (falsy) — **0 rows returned, writes rejected**.
