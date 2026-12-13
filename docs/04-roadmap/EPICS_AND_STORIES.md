# DataGuard — Epics and User Stories (Phases 0–10)

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Technical Project Manager / Principal Architect
- **Last Verified:** 2026-12-12
- **Related Documents:** [MASTER_ROADMAP.md](./MASTER_ROADMAP.md) · [TASK_TRACKER.md](./TASK_TRACKER.md)

## PHASE 0 — Engineering Foundation
- **`EPIC-000`: Repository Baseline and Architecture Freeze**
  - `STORY-001`: Current repository revalidation (git/env check, live test & dependency audit, mapping all 15 findings to exact lines).
  - `STORY-002`: Canonical architecture decision (control/execution plane boundaries, `ADR-001`–`ADR-006`, protocol contracts).
  - `STORY-003`: Engineering documentation and delivery system (`docs/` hierarchy, Phase 0–10 task tracker, traceability matrix, Phase 0 report, Phase 1 spec).

## PHASE 1 — Critical Security Remediation
- **`EPIC-101`: WebSocket Agent Authentication (`FND-001`)**
  - `STORY-101`: Replace unauthenticated `register_existing` with `agent_secret` (`token_hash` + `timingSafeEqual`) authentication and remove silent in-process offline fallback (`503 AGENT_OFFLINE`).
  - `STORY-102`: Bind `pendingDispatches` to `(lease_id, agent_id, org_id)` so sockets cannot forge another agent's `execution_result`, and add WS hijacking regression tests.
- **`EPIC-102`: Execution Lease Cryptographic Integrity (`FND-002`)**
  - `STORY-103`: Upgrade `ExecutionLeasePayload` (`v2`) and `signExecutionLease()` to sign `sql_sha256`, `dialect`, `agent_id`, `requester_id`, `approver_ids`, `nonce`, and `key_id`.
  - `STORY-104`: Enforce `sha256(payload.sql) === payload.sql_sha256` and `org_id`/`agent_id`/TTL/nonce checks in `executeSignedLease()` and executor authorization on `/execute`; add tamper, expiry, and replay tests.
- **`EPIC-103`: Development Authentication and Stripe Webhook Security (`FND-003`, `FND-005`)**
  - `STORY-105`: Enforce fail-closed production auth mode (`ENABLE_DEV_PERSONAS=true` + `NODE_ENV !== 'production'`), fix `docker-compose.yml` env vars, and add automatic Login/Register screen fallback in `src/App.tsx`.
  - `STORY-106`: Enforce raw-body `Stripe-Signature` HMAC-SHA256 verification and replay window on `/api/v1/billing/webhooks/stripe` with fail-closed behavior and negative tests.
- **`EPIC-104`: Data-Plane Tenant Isolation (`FND-004`)**
  - `STORY-107`: Isolate sandbox `CustomerTargetAdapter` per `(org_id, target_id)` in `server.ts` and `agentEngine.ts`, label sandbox mode honestly, and verify cross-tenant write non-interference.

## PHASE 2 — PostgreSQL and Multi-Tenant Control Plane
- **`EPIC-201`: Canonical Persistence Layer (`FND-012`, `FND-013`)**
  - `STORY-201`: Introduce `ControlPlaneRepository` abstraction, PostgreSQL 16 `pg` connection pool, and versioned SQL migration runner (`migrations/`).
  - `STORY-202`: Consolidate Control Plane runtime per `ADR-001` and fail fast on missing `DATABASE_URL` in production.
- **`EPIC-202`: PostgreSQL FORCE RLS (`FND-006`)**
  - `STORY-203`: Author complete `FORCE ROW LEVEL SECURITY` DDL covering all 15+ tables (including `organizations`, `users` scoped lookup, `pairing_tokens`, `execution_leases`, `stripe_webhook_events`) under `dataguard_app` (`NOBYPASSRLS`).
  - `STORY-204`: Enforce transaction-scoped `SET LOCAL app.current_tenant_id` in repository helper and verify via live PostgreSQL connection-pool isolation tests.
- **`EPIC-203`: Persistent Application State (`FND-013`)**
  - `STORY-205`: Persist all domain entities (orgs, users, workspaces, agents, targets, policies, requests, approvals, leases, audit events, posture findings, subscriptions) in PostgreSQL and verify restart durability.

## PHASE 3 — SQL Policy and Risk Engine
- **`EPIC-301`: AST Security Hardening (`FND-007`)**
  - `STORY-301`: Harden tautology detection (`2>1`, `id=id`, `1!=2`, `NOT FALSE`, nested boolean expressions) and add dangerous database function denylist (`pg_read_file`, `dblink`, `pg_terminate_backend`, `lo_import`, `LOAD_FILE`, `INTO OUTFILE`).
  - `STORY-302`: Support PostgreSQL `$$` dollar-quoted strings, strengthen CTE/DDL/dialect AST inspection (removing permissive regex pre-passes), and enforce fail-closed behavior on unknown/ambiguous SQL.
- **`EPIC-302`: SQL Golden Evaluation Corpus (`FND-007`)**
  - `STORY-303`: Build `tests/fixtures/sql_golden_corpus.json` with >= 250 diverse benign & adversarial queries across PostgreSQL and MySQL and run automated precision/recall/false-positive evaluation.

## PHASE 4 — Secure Edge Agent and Real Database Execution
- **`EPIC-401`: Standalone Edge Agent (`FND-012`)**
  - `STORY-401`: Package standalone `dataguard-agent` CLI/container (`src/agent/`) with local env-only credential resolver (`DG_TARGET_*_READ_DSN` / `WRITE_DSN`) and local lease signature/hash/nonce verification.
- **`EPIC-402`: Real Database Adapters (`FND-008`)**
  - `STORY-402`: Implement real PostgreSQL execution adapter (`pg`) with `dg_read`/`dg_write` separation, `SET LOCAL statement_timeout`, `SET LOCAL lock_timeout`, and cursor/bounded `max_rows` streaming.
  - `STORY-403`: Implement real MySQL execution adapter (`mysql2`) with `dg_read`/`dg_write` separation, `max_execution_time`, `innodb_lock_wait_timeout`, and bounded row streaming.
- **`EPIC-403`: Secure Agent Transport (`FND-001`, `FND-015`)**
  - `STORY-404`: Enforce `wss://` in production, exponential reconnect backoff with jitter, and heartbeat timeout detection, verified end-to-end against real PG/MySQL containers.

## PHASE 5 — Approval and Execution Governance
- **`EPIC-501`: Approval Lifecycle (`FND-015`)**
  - `STORY-501`: Add `POST /api/v1/approvals/:request_id/revoke` and `POST /api/v1/agents/:id/revoke` endpoints + UI controls; verify SoD (`requester_id != approver_id`) across API and DB trigger.
- **`EPIC-502`: Execution Lease Lifecycle (`FND-002`)**
  - `STORY-502`: Enforce atomic DB-level single-use lease allocation/consumption preventing concurrent double execution, plus expiry and revocation rejection (`409`/`410`).
- **`EPIC-503`: Tamper-Evident Audit Ledger (`FND-010`)**
  - `STORY-503`: Expand `computeAuditHash()` preimage to include `target_id`, `risk_level`, `rows_affected`, and `metadata_json`; enforce concurrency-safe `seq_num` assignment and positive tamper-detection tests.
  - `STORY-504`: Emit audit events for security denials (failed login, 403 RBAC/SoD, 409 replay, 429 bursts, bad WS/webhook auth) and sanitize CSV export formulas.

## PHASE 6 — Governed MCP Server
- **`EPIC-601`: MCP Server Foundation (`FND-011`)**
  - `STORY-601`: Install `@modelcontextprotocol/sdk` and implement Streamable HTTP (`/mcp`) and `stdio` (`src/mcp/stdio.ts`) transports with mandatory token authentication and tenant binding.
- **`EPIC-602`: Governed MCP Tools (`FND-011`)**
  - `STORY-602`: Implement exact 5 tools (`list_targets`, `evaluate_sql`, `submit_query_request`, `get_request_status`, `execute_approved_lease`) wired strictly to shared Control Plane domain services + MCP settings UI panel.
- **`EPIC-603`: MCP Security Boundary (`FND-011`)**
  - `STORY-603`: Enforce row/byte output caps, secret scrubbing, untrusted-data framing, and write >= 25 automated MCP security and prompt-injection tests.

## PHASE 7 — Identity, API and Posture Security
- **`EPIC-701`: JWT and Authentication Hardening (`FND-009`)**
  - `STORY-701`: Enforce strict JWT `alg === 'HS256'`, `iss`, `aud`, `jti` revocation (`/auth/logout`), live DB membership/role recheck, and rate limits on `/auth/*`, `/agents/pair`, `/queries/requests`.
- **`EPIC-702`: Complete API Authorization (`FND-009`)**
  - `STORY-702`: Formalize and test complete endpoint-to-role authorization matrix across all 5 roles (`owner`, `admin`, `approver`, `operator`, `auditor`) and cross-tenant IDs.
- **`EPIC-703`: Real Database Posture Scanner (`FND-014`)**
  - `STORY-703`: Replace hardcoded simulated posture findings with real read-only PostgreSQL and MySQL catalog checks dispatched over the authenticated edge agent, labeling unavailable/unsupported engines honestly in API & UI.

## PHASE 8 — Reliability and Observability
- **`EPIC-801`: Dependency and Build Reliability (`FND-009`, `FND-010`)**
  - `STORY-801`: Patch all vulnerable dependencies (`zod`, `vitest`/`tinypool`), standardize lockfile (`ADR-006`), fix `Dockerfile.web`, `docker-compose.yml`, and `.github/workflows/ci.yml`, and add `CSP`/`HSTS` security headers.
- **`EPIC-802`: Reliability and Memory Bounds (`FND-010`, `FND-015`)**
  - `STORY-802`: Enforce bounded LRU/TTL eviction on replay caches, rate limiters, and pending dispatches; implement graceful `SIGTERM`/`SIGINT` shutdown draining HTTP/WS/PG pools.
- **`EPIC-803`: Observability (`FND-015`)**
  - `STORY-803`: Implement Prometheus `/metrics`, OpenTelemetry tracing, `X-Request-Id` correlation across HTTP/MCP/Agent/Audit, and rich `/health` & `/ready` endpoints.

## PHASE 9 — Comprehensive QA and Evidence Generation
- **`EPIC-901`: Security Test Expansion**
  - `STORY-901`: Expand automated security test suites to >= 100 distinct passing test cases covering RLS, RBAC, leases, WS, MCP, audit tampering, SQL corpus, and Stripe webhooks.
- **`EPIC-902`: End-to-End Testing**
  - `STORY-902`: Build Playwright E2E test suite verifying real browser user journeys across Auth, SQL Workbench, Approvals, Agents/Targets, Audit Ledger, MCP config, and Posture views.
- **`EPIC-903`: Performance Benchmarks**
  - `STORY-903`: Execute documented API p95 (`<= 150 ms` target) and WSL2/Docker RSS (`<= 2.5 GB` target) benchmarks and archive raw methodology & results.
- **`EPIC-904`: Final Engineering Review**
  - `STORY-904`: Conduct independent security audit review, verify release gates, and publish Release Candidate Report.

## PHASE 10 — Production Deployment
- **`EPIC-1001`: Deployment Infrastructure**
  - `STORY-1001`: Provision owner-approved hosting, production PostgreSQL 16, secrets manager, TLS/WSS certificates, persistent backups, and monitoring.
- **`EPIC-1002`: Production Release**
  - `STORY-1002`: Execute database migrations, deploy production Control Plane & Edge Agent, verify backup/restore drill and production smoke tests, and obtain owner release sign-off.
