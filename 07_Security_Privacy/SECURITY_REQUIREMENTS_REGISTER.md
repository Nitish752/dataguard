# Security Requirements Register

**Document ID:** SEC-REG-001

| ID | Control | Mandatory Rule | Verification Test |
|---|---|---|---|
| SEC-001 | Tenant Isolation | `FORCE ROW LEVEL SECURITY` on all tenant tables; fail closed on missing `app.current_tenant_id` | TEST-003, TEST-004 |
| SEC-002 | Deterministic AuthZ | RBAC enforced in FastAPI dependencies; zero LLM involvement | TEST-005 |
| SEC-003 | Fail-Closed SQL Parser | Unparseable or multi-statement ambiguous SQL defaults to `BLOCK` / `REQUIRE_APPROVAL` | TEST-011, TEST-012 |
| SEC-004 | Agent Pairing Security | Pairing tokens single-use, 15-min TTL, stored hashed | TEST-007 |
| SEC-005 | Separation of Duties | `requester_id != approver_id` enforced in DB & API | TEST-014 |
| SEC-006 | Lease Integrity & Anti-Replay | Execution lease binds `request_id`, `ast_hash`, `expires_at`, single-use `consumed_at` | TEST-015 |
| SEC-007 | Immutable Audit Chain | `audit_events` denies `UPDATE`/`DELETE`; SHA-256 chain verified | TEST-017 |
| SEC-008 | Resource & Timeout Caps | `statement_timeout`, `lock_timeout`, and `max_rows` enforced on every query | TEST-010 |
| SEC-009 | Least-Privilege DB Roles | Read queries use `dg_read`; approved writes use `dg_write` | TEST-009 |
| SEC-010 | Secret Scrubbing in Logs | Structured logger redacts DSNs, JWTs, API keys, and query literals | TEST-018 |
| SEC-011 | SSRF Prevention | SaaS Control Plane never initiates outbound connections to user-supplied DB hosts | TEST-019 |
| SEC-012 | API Rate Limiting | Redis sliding-window rate limiter on auth, query eval, and agent endpoints | TEST-020 |
| SEC-013 | AI Prompt Injection Defense | Phase 08 AI explainer treats DB metadata/errors as untrusted text; zero DB execution tools | TEST-024 |
