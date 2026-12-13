# Core Use Cases — DataGuard

**Document ID:** PRD-003

- **UC-001**: Block unreviewed `DROP TABLE`, `TRUNCATE`, or `DELETE/UPDATE` without `WHERE` clause before reaching database.
- **UC-002**: Execute approved, time-bounded `WRITE` or `DDL` operation with full before/after audit metadata.
- **UC-003**: Run read-only diagnostic queries with automatic row-cap (e.g., max 500 rows) and PII column masking rules.
- **UC-004**: Continuous security posture scan detecting unencrypted connections, public schema grants, or missing audit extensions.
- **UC-005**: Export 90-day tamper-evident audit bundle (CSV/JSON + hash verification proof) for SOC 2 / ISO 27001 auditors.
