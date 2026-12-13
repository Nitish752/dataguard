# Phase 7 Verification Report — Identity, API & Posture Security (`EV-P7-01`)

- **Evidence ID:** `EV-P7-01`
- **Phase:** Phase 7 — Identity, API & Posture Security (`EPIC-701`, `EPIC-702`, `EPIC-703`; `T-0701`–`T-0703`)
- **Execution Date:** 2026-12-12
- **Environment:** AI Studio Build Sandbox (Node `v22.23.5`, Vitest `v3.2.7`, in-memory SQLite sandbox + live-mode adapter stubs; no Docker/PostgreSQL 16/MySQL 8 daemons installed in sandbox)
- **Overall Result:** **PASS (All Sandbox/Unit/RBAC/WS/Protocol Checks PASS — `103 passed | 12 skipped (115)`)**

---

## 1. Executed Command Results

### 1.1 TypeScript Static Check (`npx tsc --noEmit`)
- **Exit Code:** `0` (`0` errors)

### 1.2 Full Automated Vitest Suite (`npx vitest run`)
- **Exit Code:** `0`
- **Summary:** **`103 passed | 12 skipped (115)`** across `11` test files (`9 passed | 2 skipped`, `10.12s`)

| Test File | Executed | Skipped | Status | Coverage Scope |
|---|---:|---:|---|---|
| `tests/dataguard.security.test.ts` | 16 | 0 | **PASS** | Baseline Control Plane, SoD, SSRF, Stripe, Posture TLS |
| `tests/phase1.critical-security.test.ts` | 11 | 0 | **PASS** | WS auth, Lease `v2` SQL hash, fail-closed auth, Stripe HMAC, tenant isolation |
| `tests/phase2.repository.test.ts` | 6 | 0 | **PASS** | Async repository, fail-fast prod storage, 16-table `FORCE RLS` static audit |
| `tests/sql.corpus.test.ts` | 6 | 0 | **PASS** | `265`-query unique SQL golden corpus (`100%` accuracy, `100%` CRITICAL recall, `0%` READ FPR) |
| `tests/agent.standalone.test.ts` | 6 | 0 | **PASS** | Standalone OS process agent (`0` ports, `0` DSN leaks), WSS prod guard, reconnect |
| `tests/phase5.governance.test.ts` | 7 | 0 | **PASS** | Approval/agent revocation, 10-way concurrent lease race, 12-field audit tamper, safe CSV |
| `tests/mcp.security.test.ts` | 27 | 0 | **PASS** | Governed MCP Streamable HTTP + `stdio`, 5 tools, prompt-injection defense, caps |
| `tests/phase7.identity-posture.test.ts` | 12 | 0 | **PASS** | `AUTH-HARDEN-01..08` + `POSTURE-01..05` (JWT `alg`/`iss`/`aud`/`jti`, `/auth/logout` REST+MCP revocation, live membership/role refresh, brute-force `429` rate limits, PG/MySQL catalog evaluators, live WS posture dispatch, honest `SANDBOX_LIMITED`/`INTEGRATION_REQUIRED`, forged WS posture result rejection) |
| `tests/rbac.matrix.test.ts` | 12 | 0 | **PASS** | `RBAC-MATRIX-01..12` across all 28 protected REST endpoints × all 5 roles (`owner`, `admin`, `approver`, `operator`, `auditor`) + unauth + revoked + cross-tenant isolation |
| `tests/pg.rls.test.ts` | 0 | 7 | **NOT EXECUTED** | Live PostgreSQL 16 `FORCE RLS` & durability (requires live PG 16 in WSL2/CI) |
| `tests/agent.adapters.test.ts` | 0 | 5 | **NOT EXECUTED** | Live PostgreSQL 16 & MySQL 8 query/timeout/cursor adapter tests (requires live DBs in WSL2/CI) |

### 1.3 Live Port 3000 Server Probes (Post-Restart)
Executed against the live Express Control Plane + Vite server on `http://127.0.0.1:3000`:
- `GET /health` -> `200 OK` (`{"status":"ok","service":"dataguard-control-plane","db":"connected","storage":"sqlite_sandbox","live_agents":3}`)
- `POST /api/v1/auth/register` -> `201 Created` (JWT minted with `jti`, `iat`, `iss`, `aud`, `exp`)
- `GET /api/v1/auth/me` (before logout) -> `200 OK`
- `POST /api/v1/auth/logout` -> `200 OK` (`{"revoked":true,"jti":"d57b0336-8864-474e-ade7-dfd501514403"}`)
- `GET /api/v1/auth/me` (after logout with same JWT) -> `401 Unauthorized` (`code: "TOKEN_REVOKED"`)
- `POST /mcp` (after logout with same JWT) -> `401 Unauthorized` (`code: "TOKEN_REVOKED"`)
- `POST /api/v1/posture/scan/<pg_target>` (offline/sandbox PG target with `tls_mode: "disable"`) -> `200 OK` (`scan_mode: "SANDBOX_LIMITED"`, `findings: ["POSTGRES_TLS_DISABLED", "POSTGRES_LIVE_CATALOG_UNAVAILABLE"]`)
- `POST /api/v1/posture/scan/<redis_target>` -> `200 OK` (`scan_mode: "INTEGRATION_REQUIRED"`, `findings: ["REDIS_TLS_ENFORCED", "REDIS_CATALOG_INTEGRATION_REQUIRED"]`)

### 1.4 Dependency & Cost Verification
- **New npm packages added in Phase 7:** `0` (`$0.00` cost; `0` new advisories introduced).
- **Schema parity (`migrations/0001_init.sql` vs `infra/docker/init_rls.sql`):** Byte-for-byte identical (existing RLS-protected `revoked_tokens` table leveraged cleanly).

---

## 2. Explicit Scope Limitations / Not Executed in Sandbox
- Live PostgreSQL 16 catalog posture execution (`pg_settings`, `pg_roles`, `has_schema_privilege`) and live MySQL 8 catalog posture execution (`SHOW VARIABLES`, `mysql.user`) were verified via deterministic `LIVE_ADAPTER` contract stubs and end-to-end WebSocket `AgentTransportClient` dispatch, NOT against live running PostgreSQL 16 / MySQL 8 server daemons (no DB daemons exist in this sandbox).
- The `12` live PG 16 / MySQL 8 tests (`tests/pg.rls.test.ts` + `tests/agent.adapters.test.ts`) remain honestly skipped (`NOT EXECUTED`) until executed in WSL2/Docker CI.
