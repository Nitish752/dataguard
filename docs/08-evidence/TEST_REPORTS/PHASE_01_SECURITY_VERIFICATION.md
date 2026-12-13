# DataGuard — Phase 1 Security Verification Evidence (`EV-P1-01`)

- **Evidence ID:** `EV-P1-01`
- **Phase:** Phase 1 — Critical Security Remediation (`EPIC-101`–`EPIC-104`, `T-0101`–`T-0107`)
- **Execution Date:** 2026-12-12 (UTC `2026-12-13T04:51Z–04:52Z`)
- **Environment:** Linux sandbox (`Node v22.23.5`, `npm 10.9.9`, `Vitest 3.2.7`, `Vite 6.4.1`, `TypeScript 5.8.2`)
- **Overall Result:** **PASS (All Sandbox & Phase 1 Security Checks Green; PG 16 / Docker / Playwright NOT EXECUTED per Phase Scope & Sandbox Limits)**

---

## 1. TypeScript Static Type Check (`npm run lint`)
- **Command:** `tsc --noEmit`
- **Exit Code:** `0`
- **Result:** **PASS** (`0` errors, `0` warnings)

## 2. Production Frontend Bundle Build (`npm run build`)
- **Command:** `vite build`
- **Exit Code:** `0`
- **Result:** **PASS** — applet compiled cleanly (`dist/` generated)

## 3. Automated Security & Regression Test Suite (`npx vitest run --reporter=verbose`)
- **Exit Code:** `0`
- **Summary:** **2 test files passed (`2/2`) · 27 tests passed (`27/27`) · 0 failed · 0 skipped**
- **Total Duration:** `4.34s` (transform `677ms`, collect `2.91s`, tests `2.76s`)

### 3.1 Phase 1 Critical Security Regression Suite (`tests/phase1.critical-security.test.ts` — 11 Test Blocks, 15 Security Assertions)
| Test ID(s) | Verification Target | Finding / Task | Result | Duration |
|---|---|---|---|---|
| `SEC-TEST-WS-01` | Rejects unauthenticated `register_existing` & unauthenticated `heartbeat` with WS `4001` | `FND-001` / `T-0101` | **PASS** | — |
| `SEC-TEST-WS-02` | Rejects invalid `agent_secret` (`4001`); valid `pair` mints persistent `agent_secret` for authenticated `auth` reconnect | `FND-001` / `T-0101` | **PASS** | — |
| `SEC-TEST-WS-03` | Cross-agent forged `execution_result` from Socket B rejected (`403 FORGED_EXECUTION_RESULT`) and cannot hijack pending lease dispatch | `FND-001` / `T-0102` | **PASS** | — |
| `SEC-TEST-WS-04` | Disconnected target agent fails closed with HTTP `503 AGENT_OFFLINE` (zero silent local fallback) and preserves approved lease until agent reconnects | `FND-001` / `T-0102` | **PASS** | — |
| `SEC-TEST-LEASE-01` | Literal substitution in `payload.sql` with identical `ast_hash` fails verification (`SQL_HASH_MISMATCH` / `LEASE_INVALID`) and edge agent refuses execution | `FND-002` / `T-0103`, `T-0104` | **PASS** | `2ms` |
| `SEC-TEST-LEASE-02`, `SEC-TEST-LEASE-03` | Field tampering (`max_rows`, `org_id`), wrong `agent_id` binding, and expired `expires_at` TTL are rejected | `FND-002` / `T-0103`, `T-0104` | **PASS** | `8ms` |
| `SEC-TEST-LEASE-04` | Replay by duplicate `lease_id` OR reused `nonce` is blocked by edge agent | `FND-002` / `T-0104` | **PASS** | `3ms` |
| `SEC-TEST-LEASE-05` | Unauthorized executor (non-requester approver or auditor) receives HTTP `403 EXECUTOR_FORBIDDEN` when attempting to execute another user's approved lease | `FND-002` / `T-0104` | **PASS** | `78ms` |
| `SEC-TEST-AUTH-01`, `SEC-TEST-AUTH-02` | Dev personas disabled by default (`403 DEV_MODE_DISABLED`) and ALWAYS disabled when `NODE_ENV=production` even if `ENABLE_DEV_PERSONAS=true` | `FND-005` / `T-0105` | **PASS** | `234ms` |
| `SEC-TEST-STRIPE-01`, `SEC-TEST-STRIPE-02`, `SEC-TEST-STRIPE-03` | Unconfigured webhook secret fails closed (`503 WEBHOOK_SECRET_NOT_CONFIGURED`); missing/tampered/stale (`>300s`) signatures rejected (`401 INVALID_STRIPE_SIGNATURE`); valid HMAC-SHA256 updates plan idempotently | `FND-003` / `T-0106` | **PASS** | `45ms` |
| `SEC-TEST-TENANT-04` | Tenant A (Acme) `UPDATE` write mutation has zero effect on Tenant B (Meridian) target DB rows (`TenantAdapterRegistry` isolation + `DEMO_SANDBOX` tag) | `FND-004` / `T-0107` | **PASS** | `52ms` |

### 3.2 Baseline Regression Suite (`tests/dataguard.security.test.ts` — 16 Tests, 0 Regressions)
All 16 pre-existing tests passed (`TEST-001` through `TEST-024`, updated to authenticate local outbound agents over WebSocket `auth` and sign Stripe webhook payloads in `TEST-022`):
- Tenant isolation, RBAC & cross-tenant access denials (`TEST-001`–`TEST-005`) — **PASS** (`152ms`)
- Single-use agent pairing & replay rejection (`TEST-006`, `TEST-007`) — **PASS** (`25ms`)
- `dg_read` read-only enforcement & timeout/row-cap guard (`TEST-008`–`TEST-010`) — **PASS** (`2ms`, `1003ms`)
- 200-query golden SQL AST corpus & multi-statement fail-closed (`TEST-011`, `TEST-012`) — **PASS** (`187ms`, `13ms`)
- Approval SoD, single-use execution lease replay `409`, immutable audit hash chain & PII redaction (`TEST-013`–`TEST-017`) — **PASS** (`53ms`, `7ms`)
- Log scrubber, SSRF blocking, posture scan, signed Stripe webhook idempotency & quota enforcement, AI prompt-injection isolation, sliding-window rate limiter (`TEST-018`–`TEST-024`) — **PASS** (`1ms`–`106ms`)

---

## 4. Live Dev Server Runtime Verification (Port 3000)
After restarting the dev server (`server.ts`) with Phase 1 code active, live HTTP probes were executed via `curl`:

1. **`GET http://127.0.0.1:3000/health`**
   - **HTTP Status:** `200`
   - **Body:** `{"status":"ok","service":"dataguard-control-plane","db":"connected","live_agents":3,"timestamp":"2026-12-13T04:52:15.351Z"}`
   - **Verification:** Confirms all 3 seeded local outbound agents authenticated via per-process CSPRNG secrets using the new WS `auth` frame (zero unauthenticated `register_existing`).
2. **`GET http://127.0.0.1:3000/api/v1/auth/dev-personas`**
   - **HTTP Status:** `403`
   - **Body:** `{"error":"Dev persona mode is disabled. Authenticate with /api/v1/auth/login or /api/v1/auth/register.","code":"DEV_MODE_DISABLED"}`
   - **Verification:** Confirms fail-closed production authentication default (`T-0105`).
3. **`POST http://127.0.0.1:3000/api/v1/billing/webhooks/stripe`** (unsigned probe, no `STRIPE_WEBHOOK_SECRET` configured)
   - **HTTP Status:** `503`
   - **Body:** `{"error":"Stripe webhook signing secret is not configured (fail closed).","code":"WEBHOOK_SECRET_NOT_CONFIGURED"}`
   - **Verification:** Confirms fail-closed Stripe webhook verification (`T-0106`).
4. **`GET http://127.0.0.1:3000/`**
   - **HTTP Status:** `200`
   - **Verification:** React/Vite operational console served cleanly (renders Login / Register screen automatically on `403 DEV_MODE_DISABLED`).

---

## 5. Tests Explicitly NOT EXECUTED in Phase 1
- **Live PostgreSQL 16 `FORCE RLS` & Persistence Tests:** `NOT EXECUTED` (Scheduled for Phase 2; PostgreSQL 16 unavailable in AI Studio sandbox — requires WSL2/Docker or CI).
- **Real PostgreSQL / MySQL Edge Agent Execution Tests:** `NOT EXECUTED` (Scheduled for Phase 4; `CustomerTargetAdapter` remains explicitly labeled `DEMO_SANDBOX`).
- **Playwright Browser E2E Suite & Load/RSS Benchmarks:** `NOT EXECUTED` (Scheduled for Phase 9; Chromium/Docker unavailable in AI Studio sandbox).
- **Dependency CVE Remediation (`bun audit` — 6 CVEs):** `NOT EXECUTED` in Phase 1 (Scheduled for Phase 8 `T-0801`; zero package dependencies changed in Phase 1).
