# PHASE 1 — IMPLEMENTATION SPECIFICATION (Critical Security Remediation)

- **Document Status:** READY FOR OWNER APPROVAL
- **Target Phase:** Phase 1 — Critical Security Remediation
- **Date:** 2026-12-12
- **Authorization Required:** `APPROVE PHASE 1`

## 1. Phase Objective
Remediate all **five CRITICAL security vulnerabilities** (`FND-001`–`FND-005` / `DEF-001`–`DEF-005`) identified in the baseline audit — securing WebSocket agent authentication and result binding, execution lease cryptographic SQL integrity, fail-closed production authentication + Login UI fallback, raw-body Stripe webhook signature verification, and per-tenant data-plane isolation — backed by automated negative security regression tests for every fix.

## 2. Included Epics
- **`EPIC-101`:** WebSocket Agent Authentication (`FND-001`)
- **`EPIC-102`:** Execution Lease Cryptographic Integrity (`FND-002`)
- **`EPIC-103`:** Development Authentication and Stripe Webhook Security (`FND-003`, `FND-005`)
- **`EPIC-104`:** Data-Plane Tenant Isolation (`FND-004`)

## 3. Included Stories
- `STORY-101`: Authenticated WS `auth` handshake via persistent `agent_secret` (`token_hash` + `timingSafeEqual`) and removal of unauthenticated `register_existing`.
- `STORY-102`: Strict `(lease_id, agent_id, org_id)` dispatch/result binding and fail-closed `503 AGENT_OFFLINE` (zero silent local fallback).
- `STORY-103`: Lease `v2` canonical HMAC signing covering `sql_sha256` (exact SQL bytes), `dialect`, `agent_id`, `requester_id`, `approver_ids`, `nonce`, and `key_id`.
- `STORY-104`: Edge agent `sha256(payload.sql)` + `org_id`/`agent_id`/TTL/nonce verification and executor authorization check on `/queries/requests/:id/execute`.
- `STORY-105`: Fail-closed default production auth mode (`ENABLE_DEV_PERSONAS=true` + `NODE_ENV !== 'production'`), `docker-compose.yml` alignment, and automatic Login/Register UI fallback.
- `STORY-106`: Raw-body `Stripe-Signature` HMAC-SHA256 verification with `<= 300s` replay tolerance on `/api/v1/billing/webhooks/stripe`.
- `STORY-107`: Strict per-`(org_id, target_id)` isolated `CustomerTargetAdapter` registry in `server.ts` and `agentEngine.ts`.

## 4. Task List
| Task ID | Epic | Title | Priority | Dependencies |
|---|---|---|---|---|
| `T-0101` | `EPIC-101` | Authenticate WS agent reconnect (`auth`) | P0 | `APPROVE PHASE 1`, `ADR-004` |
| `T-0102` | `EPIC-101` | Bind dispatch results & fail-closed offline (`503`) | P0 | `T-0101` |
| `T-0103` | `EPIC-102` | Upgrade execution lease HMAC (`v2` + `sql_sha256`) | P0 | `APPROVE PHASE 1`, `ADR-003` |
| `T-0104` | `EPIC-102` | Agent SQL hash check & executor auth | P0 | `T-0103` |
| `T-0105` | `EPIC-103` | Fail-closed prod auth & Login UI fallback | P0 | `APPROVE PHASE 1` |
| `T-0106` | `EPIC-103` | Enforce Stripe webhook HMAC verification | P0 | `APPROVE PHASE 1` |
| `T-0107` | `EPIC-104` | Isolate sandbox data-plane adapters per tenant | P0 | `T-0101` |

## 5. Dependencies
- Phase 0 baseline approved (`GATE-P0`).
- Owner decision confirmation on `ADR-003` (confirm HMAC-SHA256 `v2` for Phase 1) and `ADR-004` (two-stage WS `pair` + `auth` and fail-closed offline behavior).
- No new npm packages or external services required in Phase 1 (uses Node 22 built-in `node:crypto`).

## 6. Files Expected to Change
- `src/server/types.ts` (upgrade `ExecutionLeasePayload` to `v2`)
- `src/server/security.ts` (upgrade `signExecutionLease`/`verifyExecutionLease`, add `verifyStripeWebhookSignature`, `verifyAgentSecret`)
- `src/server/store.ts` (persist hashed `agent_secret` on pair & seeded dev agents, lookup agent credential hash + org_id)
- `src/server/agentEngine.ts` (replace `register_existing` with authenticated `auth`, bind `pendingDispatches` to `(agent_id, org_id)`, remove silent offline fallback, verify `sql_sha256`/`org_id`/`agent_id`/`nonce`, add per-`(org_id, target_id)` adapter pool)
- `src/server/app.ts` (fail-closed `envMode`, raw-body Stripe signature check, executor authorization check on `/execute`, return `503 AGENT_OFFLINE` on disconnected agent)
- `server.ts` (pass authenticated dev agent credentials + per-tenant isolated adapters)
- `src/App.tsx` (automatic Login/Register view fallback when `/api/v1/auth/dev-personas` returns `403`, keeping Bearer JWT strictly in memory)
- `docker-compose.yml` and `.env.example` (explicit `ENV=production`, `ENABLE_DEV_PERSONAS=false`, `STRIPE_WEBHOOK_SECRET`, `LEASE_KEY_ID`)
- `tests/dataguard.security.test.ts` and new `tests/phase1.critical-security.test.ts` (negative security regression suite)

## 7. Technical Approach
1. **WS Agent Auth (`T-0101`, `T-0102`):** On `pair`, generate 32-byte `dg_agent_<hex>` secret, store `sha256Hex(secret)` in `agents.token_hash`, return secret once in `paired` frame. On reconnect, require `{ type: 'auth', agent_id, agent_secret }`, verify `timingSafeEqual(sha256Hex(agent_secret), agent.token_hash)` and `status !== 'REVOKED'`, and store `{ ws, agentId, orgId }` in `connectedAgents`. In `pendingDispatches`, verify `pending.agentId === boundAgentId` before resolving `execution_result`. In `dispatchLease()`, return structured `AGENT_OFFLINE` error (mapped to HTTP `503`) unless an authenticated socket is open (no silent in-process fallback).
2. **Lease `v2` (`T-0103`, `T-0104`):** Compute `sql_sha256 = sha256Hex(sql)` at lease issuance; sign deterministic canonical JSON containing `schema_version`, `key_id`, `lease_id`, `nonce`, `org_id`, `target_id`, `agent_id`, `request_id`, `requester_id`, `approver_ids`, `dialect`, `role_type`, `sql_sha256`, `ast_hash`, `timeout_ms`, `max_rows`, `issued_at`, `expires_at`. On the agent, assert `timingSafeEqual(sha256Hex(payload.sql), payload.sql_sha256)`, `payload.org_id === boundOrgId`, `payload.agent_id === boundAgentId`, HMAC signature, TTL, and unused `(lease_id, nonce)`.
3. **Fail-Closed Auth & Stripe (`T-0105`, `T-0106`):** Set `devPersonasEnabled = process.env.NODE_ENV !== 'production' && (options?.enableDevPersonas ?? process.env.ENABLE_DEV_PERSONAS === 'true')`. Capture `req.rawBody` via Express `json({ verify })` callback and verify Stripe `t=<ts>,v1=<hex>` signature using `crypto.createHmac('sha256', secret)` on `${t}.${rawBody}` with `<= 300s` timestamp tolerance. Update `src/App.tsx` to cleanly show Login/Register screen on `403 DEV_MODE_DISABLED`.
4. **Per-Tenant Data-Plane Isolation (`T-0107`):** Replace single `CustomerTargetAdapter` with `TenantAdapterRegistry` keyed by `${org_id}:${target_id}` so Acme and Meridian never share mutable SQLite state.

## 8. Security Risks During Implementation
- Breaking existing 16 Vitest tests if unit tests assume silent offline dispatch or implicit dev mode: mitigate by explicitly connecting an authenticated test WS agent (or explicit test transport injection) and passing explicit `enableDevPersonas: true` only in dev-persona tests.
- Leaving `apps/agent/agent.py` out of sync with lease `v2`: document Python stub deprecation under `ADR-001` (or align `verify_lease_signature` signature note).
- Inadvertently breaking AI Studio preview UX when `ENABLE_DEV_PERSONAS` is unset: ensure Login/Register works seamlessly AND document `ENABLE_DEV_PERSONAS=true` for local demo mode.

## 9. Acceptance Criteria
1. Unauthenticated `register_existing`, wrong `agent_secret`, and cross-agent forged `execution_result` are all rejected (`4001` / dropped).
2. Disconnected agent execution returns HTTP `503 AGENT_OFFLINE` (never executes silently in Control Plane).
3. Changing a single character or literal in `payload.sql` after lease signing fails verification (`LEASE_INVALID`).
4. Unauthorized callers attempting `POST /api/v1/queries/requests/:id/execute` receive `403`.
5. Default boot without `ENABLE_DEV_PERSONAS=true` returns `403 DEV_MODE_DISABLED` on `/dev-personas` and `/dev-session`; `src/App.tsx` renders working Login/Register screen.
6. Unsigned, tampered, or stale (`>300s`) Stripe webhooks return `401`/`503`; valid signed webhooks succeed idempotently.
7. Tenant A writes in sandbox target DB have zero effect on Tenant B target DB rows.
8. `npm run lint`, `npm test` (existing 16 + all new Phase 1 security tests), and `npm run build` all pass with 0 errors.

## 10. Test Strategy
- Author `tests/phase1.critical-security.test.ts` covering `SEC-TEST-WS-01`..`04`, `SEC-TEST-LEASE-01`..`05`, `SEC-TEST-AUTH-01`..`02`, `SEC-TEST-STRIPE-01`..`03`, and `SEC-TEST-TENANT-04`.
- Re-run all 16 existing tests in `tests/dataguard.security.test.ts` to guarantee zero regressions.
- Verify live server boot on port 3000 (`/health` + authenticated dev agents + Login/Register fallback).

## 11. Known Environment Limitations
- Phase 1 executes entirely in Node 22 / TypeScript inside AI Studio and WSL2 without requiring Docker or PostgreSQL 16 (PostgreSQL persistence & live RLS begin in Phase 2).
- `CustomerTargetAdapter` remains an isolated in-memory SQLite sandbox (`DEMO_SANDBOX`) until real PostgreSQL/MySQL adapters are introduced in Phase 4.

## 12. Estimated Complexity
**Medium-High** (7 P0 tasks touching core auth, crypto, WebSocket gateway, Express routes, and React login flow; zero new dependencies; ~15–20 new negative security tests).
