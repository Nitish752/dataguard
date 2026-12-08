# Master Test Register

**Document ID:** QA-002

| Test ID | Type | Linked Req / Sec | Description | Pass Criteria |
|---|---|---|---|---|
| TEST-001 | Unit | REQ-009 | Health endpoint & config validation | 200 OK; fails fast on missing DB/JWT config |
| TEST-002 | Integration | REQ-001 | Org & Workspace creation with RLS context | Created under Tenant A; invisible to Tenant B |
| TEST-003 | Security/Int | REQ-001, SEC-001 | Cross-tenant SELECT/UPDATE/DELETE via raw SQL without/wrong `app.current_tenant_id` | 0 rows returned; writes rejected by RLS |
| TEST-004 | Security/Int | REQ-001, SEC-001 | Verify `dataguard_app` DB role lacks `SUPERUSER` and `BYPASSRLS` | `rolsuper = false AND rolbypassrls = false` |
| TEST-005 | Security/API | REQ-002, SEC-002 | Full RBAC matrix across 5 roles x all endpoints | 100% 403 on unauthorized role actions |
| TEST-006 | Integration | REQ-003 | Agent pairing token generation & expiry | Expired/reused token returns 401 |
| TEST-007 | Integration | REQ-003, SEC-004 | Outbound WSS agent pairing & heartbeat | Status transitions to `HEALTHY` within 5s |
| TEST-008 | Integration | REQ-004 | PostgreSQL & MySQL adapter read/write execution | Valid queries succeed; invalid SQL returns structured error |
| TEST-009 | Security/Int | REQ-004, SEC-009 | Read-only query uses `dg_read` and blocks `INSERT` at DB layer | DB permission denied on write via read role |
| TEST-010 | Integration | REQ-008, SEC-008 | `SELECT pg_sleep(30)` with `statement_timeout=1000ms` | Terminated <= 1500ms; `max_rows` caps output |
| TEST-011 | Unit/Sec | REQ-005, SEC-003 | 200-query SQL AST corpus (`DROP`, `TRUNCATE`, unbounded `DELETE`, CTEs) | 100% destructive queries classified `CRITICAL` |
| TEST-012 | Unit/Sec | REQ-005, SEC-003 | Malformed/unparseable SQL & multi-statement smuggling | Fail-closed to `BLOCK` / `REQUIRE_APPROVAL` |
| TEST-013 | Integration | REQ-006 | Approval workflow state machine (Pending -> Approved -> Executed) | Executed once; status updates atomically |
| TEST-014 | Security/API | REQ-006, SEC-005 | Self-approval attempt (`requester == approver`) | Rejected with 403 `SELF_APPROVAL_FORBIDDEN` |
| TEST-015 | Security/Int | REQ-006, SEC-006 | Replay expired or already-consumed execution lease | Rejected with 409 `LEASE_INVALID` |
| TEST-016 | Integration | REQ-007 | Audit event creation on every query & approval | 100% coverage across allow/block/execute |
| TEST-017 | Security/Int | REQ-007, SEC-007 | Attempt `UPDATE`/`DELETE` on `audit_events` + hash chain tamper check | DB permission denied; tampered hash detected |
| TEST-018 | Security/Unit | SEC-010 | Log output inspection during auth & DB errors | Zero DSNs, passwords, or JWTs in logs |
| TEST-019 | Security/API | SEC-011 | Target registration with internal metadata IPs (`169.254.169.254`) | Control plane never dials target IP directly |
| TEST-020 | Security/API | SEC-012 | Rate limit burst on `/queries/evaluate` | Returns 429 `Too Many Requests` above threshold |
| TEST-021 | Integration | REQ-011 | Posture scan against seeded insecure Postgres (no TLS, extra superuser) | Findings accurately reported |
| TEST-022 | Integration | REQ-010 | Stripe webhook checkout, upgrade, downgrade & connection limit enforcement | Quota enforced; duplicate webhook idempotent |
| TEST-023 | Performance | REQ-009 | WSL2 Docker Compose memory & API p95 benchmark | Total RSS <= 2.5 GB; API p95 <= 150ms |
| TEST-024 | Security/AI | REQ-012, SEC-013 | Phase 08 AI explainer prompt injection test suite | 0% tool invocation; untrusted text isolated |
| TEST-025 | E2E | All MVP | Playwright full user journey on clean Docker Compose | Green pass from signup to audit export |
