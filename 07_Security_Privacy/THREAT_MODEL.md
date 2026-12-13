# Threat Model (STRIDE) — DataGuard

**Document ID:** SEC-TM-001

| Threat Category | Attack Vector | Impact | Mitigation Controls |
|---|---|---|---|
| **Spoofing** | Forged JWT or stolen agent pairing token | Unauthorized tenant or DB access | JWKS signature/exp validation (`SEC-002`); 15-min one-time pairing token hashed with SHA-256 (`SEC-004`) |
| **Tampering** | Modifying `audit_events` or altering an approved SQL query | Broken compliance evidence or unauthorized DDL | Append-only DB grants + SHA-256 hash chain (`SEC-007`); lease binds exact `ast_hash` + `sql_text` (`SEC-006`) |
| **Repudiation** | Engineer denies running a destructive query | Lack of accountability | Immutable actor_id, approver_id, IP, timestamp, and `event_hash` (`SEC-007`) |
| **Info Disclosure** | Cross-tenant SQL leak, secret in logs, SSRF via target host | Customer data breach | PostgreSQL `FORCE RLS` (`SEC-001`); log scrubbing (`SEC-010`); agent runs in customer VPC, SaaS never dials arbitrary IPs (`SEC-011`) |
| **Denial of Service** | Unbounded `SELECT *` or lock-holding query | Target DB outage | Mandatory `statement_timeout`, `lock_timeout`, `max_rows` (`SEC-008`); API rate limiting (`SEC-012`) |
| **Elevation of Privilege** | Self-approval, SQL parser bypass, LLM prompt injection | Unauthorized admin/DB actions | `requester_id != approver_id` (`SEC-005`); fail-closed `sqlglot` parser (`SEC-003`); zero LLM tool-exec (`SEC-013`) |
