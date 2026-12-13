# DataGuard — Security Test Plan

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Application Security Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [FINDINGS_REGISTER.md](../01-audit/FINDINGS_REGISTER.md) · [THREAT_MODEL.md](../02-architecture/THREAT_MODEL.md) · [TEST_TRACEABILITY_MATRIX.md](./TEST_TRACEABILITY_MATRIX.md)

## 1. Security Test Domains (Target >= 100 Distinct Automated Security Cases by Phase 9)

### Domain A — WebSocket Agent Authentication & Dispatch Binding (Phase 1, `EPIC-101`)
- `SEC-TEST-WS-01`: Reject unauthenticated `register_existing` and malformed `auth` frames with WS close `4001`.
- `SEC-TEST-WS-02`: Reject `auth` with wrong `agent_secret` or revoked agent; accept valid paired `agent_secret`.
- `SEC-TEST-WS-03`: Socket B (authenticated as Agent B) sends forged `execution_result` for Agent A's `lease_id` → ignored & logged.
- `SEC-TEST-WS-04`: Dispatching a lease when target's agent is offline returns `503 AGENT_OFFLINE` (zero silent in-process execution).

### Domain B — Cryptographic Execution Leases (Phase 1 & Phase 5, `EPIC-102`, `EPIC-502`)
- `SEC-TEST-LEASE-01`: Altering a literal in `payload.sql` (`WHERE id = 42` → `WHERE id = 1`) while keeping `ast_hash` identical fails `sql_sha256` & HMAC check.
- `SEC-TEST-LEASE-02`: Altering `org_id`, `target_id`, `agent_id`, `role_type`, `timeout_ms`, `max_rows`, or `nonce` fails HMAC verification.
- `SEC-TEST-LEASE-03`: Expired lease (`expires_at <= now`) fails deterministically (`LEASE_INVALID`).
- `SEC-TEST-LEASE-04`: Replaying a previously executed lease fails (`409` / `LEASE_INVALID`).
- `SEC-TEST-LEASE-05`: Unauthorized caller (e.g., `auditor` or unrelated `operator`) attempting `POST /queries/requests/:id/execute` receives `403`.
- `GOV-LEASE-01` & `GOV-LEASE-02`: 10 concurrent `POST /execute` requests for 1 approval produce exactly 1 execution and 9 `409 Conflict`; revoked approval cannot execute.

### Domain C — Auth Fail-Closed & Stripe Webhook Security (Phase 1, `EPIC-103`)
- `SEC-TEST-AUTH-01`: Default Control Plane boot returns `403 DEV_MODE_DISABLED` on `/api/v1/auth/dev-personas` and `/dev-session`.
- `SEC-TEST-AUTH-02`: Setting `NODE_ENV=production` + `ENABLE_DEV_PERSONAS=true` STILL refuses dev persona endpoints (`403`).
- `SEC-TEST-STRIPE-01`: Unsigned `/api/v1/billing/webhooks/stripe` POST returns `401`/`503`.
- `SEC-TEST-STRIPE-02`: Tampered body or expired timestamp (`> 300s`) returns `401`.
- `SEC-TEST-STRIPE-03`: Valid HMAC-signed Stripe webhook updates subscription idempotently (replay returns `duplicate: true`).

### Domain D — Multi-Tenant & Data-Plane Isolation (Phase 1 & Phase 2, `EPIC-104`, `EPIC-202`)
- `SEC-TEST-TENANT-04`: Tenant A `UPDATE`/`DELETE` in sandbox target DB leaves Tenant B target DB completely untouched.
- `PG-RLS-01`..`PG-RLS-08`: Live PG 16 tests confirming `dataguard_app` `NOBYPASSRLS`, 0 rows without `app.current_tenant_id`, 0 cross-tenant rows across all 15+ tables (including `organizations` & `users`), and 50 concurrent pooled Org A/Org B queries with 0 bleed.

### Domain E — Adversarial SQL AST Policy & 250+ Corpus (Phase 3, `EPIC-301`, `EPIC-302`)
- `SQL-ADV-01`..`SQL-ADV-09`: Tautologies (`2>1`, `id=id`, `1!=2`, `NOT FALSE`, `'a'='a' OR x=1`), dangerous functions (`pg_read_file`, `pg_ls_dir`, `dblink`, `pg_terminate_backend`, `lo_import`, `LOAD_FILE`, `INTO OUTFILE`), PostgreSQL `$$` dollar-quotes, writable CTEs (`WITH x AS (DELETE ...) SELECT * FROM x`), stacked statements, and malformed SQL all fail closed.
- `SQL-CORPUS-01`..`SQL-CORPUS-06`: >= 250 unique queries across PG & MySQL measuring precision, recall, and false-positive rate.

### Domain F — Tamper-Evident Audit & Denial Logging (Phase 5, `EPIC-503`)
- `AUDIT-01`..`AUDIT-07`: Direct DB `UPDATE`/`DELETE` blocked by trigger; positive tamper test altering `rows_affected` or `metadata_json` detected by `verifyAuditChain()`; concurrency-safe `seq_num` under 20 parallel writes; failed login, 403 RBAC/SoD, 409 replay, 429 burst all recorded; CSV export neutralizes `=HYPERLINK(...)`.

### Domain G — Governed MCP Server Security (`>= 25` Tests, Phase 6, `EPIC-601`–`EPIC-603`)
- `MCP-SEC-01`..`MCP-SEC-25`: Unauthenticated connect rejected; expired/revoked token rejected; cross-tenant `target_id`/`request_id` denied; `tools/list` returns exact 5 tools; unknown tool rejected; `auditor` cannot submit queries; prompt-injected `DROP TABLE` / `DELETE` / `UPDATE` in tool call blocked or forced to human approval; MCP cannot self-approve; unapproved/revoked/expired/replayed `execute_approved_lease` rejected; >500 rows & >64KB output truncated; DSNs/JWTs scrubbed from output; `channel: "mcp"` recorded in audit chain.

### Domain H — JWT Hardening, Rate Limiting & Complete RBAC Matrix (Phase 7, `EPIC-701`, `EPIC-702`)
- `AUTH-HARDEN-01`..`AUTH-HARDEN-08`: `alg:none` rejected; wrong `iss`/`aud` rejected; logged-out `jti` rejected; demoted/removed member loses privilege immediately; brute-force `/auth/login`, `/auth/register`, `/agents/pair`, `/queries/requests` throttled (`429`).
- `RBAC-MATRIX-01`..`RBAC-MATRIX-12`: Every REST endpoint tested against all 5 roles + unauthenticated + cross-tenant tokens.
