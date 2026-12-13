# MVP Definition & Exclusions

**Document ID:** PRD-004

## MVP Acceptance Gate
DataGuard MVP is complete only when:
1. Two isolated tenants can onboard, pair `dataguard-agent` to PostgreSQL/MySQL, and never see each other's data (verified by automated RLS cross-tenant tests).
2. Deterministic SQL Risk Engine blocks `DROP`/`TRUNCATE`/unbounded `DELETE` and routes bounded `WRITE`/`DDL` to human approval.
3. Every executed query writes a hash-chained `audit_events` record.
4. Stripe test-mode billing enforces plan connection/seat limits.
