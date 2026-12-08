# Monitoring & Immutable Audit Specification

**Document ID:** INT-004

- **Selective Operational Auditing**: Captures 100% of human/operational queries, approvals, rejections, policy blocks, and agent pairings without imposing `pgaudit.log=ALL` overhead on high-volume application traffic.
- **Hash Chaining**: Each `audit_events` row computes `event_hash = SHA256(prev_hash || org_id || seq_num || actor_id || event_type || sql_normalized || outcome || created_at)`.
- **PII Redaction**: Literal values in `sql_normalized` are parameterized (`$1`, `$2`) before persistent storage unless explicitly configured for forensic mode.
