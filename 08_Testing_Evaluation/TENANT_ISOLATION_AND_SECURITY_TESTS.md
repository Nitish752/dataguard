# Tenant Isolation & Security Test Specification

**Document ID:** QA-003

Every PR touching `apps/api/src/modules/*` or `alembic/versions/*` must pass `pytest tests/security/test_rls_isolation.py` which spins up two tenants (`org_a`, `org_b`), seeds records in every tenant-scoped table, and asserts:
1. Unset `app.current_tenant_id` -> 0 rows returned, `INSERT` fails.
2. `org_a` context -> 0 `org_b` rows visible, `UPDATE`/`DELETE` on `org_b` UUIDs affects 0 rows.
3. Application DB role has `rolbypassrls = false`.
