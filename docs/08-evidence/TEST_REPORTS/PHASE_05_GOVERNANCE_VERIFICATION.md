# DataGuard — Phase 5 Verification Report (`EV-P5-01`)

- **Evidence ID:** `EV-P5-01`
- **Phase:** Phase 5 — Approval & Execution Governance (`EPIC-501`, `EPIC-502`, `EPIC-503`)
- **Tasks Covered:** `T-0501`, `T-0502`, `T-0503`, `T-0504`
- **Execution Date:** 2026-12-12
- **Environment:** AI Studio Build Container (Node.js v22, TypeScript, Vitest `3.2.7`, Vite `6.2.0`, SQLite sandbox Control Plane + live WebSocket Edge Agent on port 3000)
- **Overall Verdict:** **PASS (`52 / 52` Executed Tests PASS; `12` Live PG 16 / MySQL 8 Tests Cleanly Skipped `NOT EXECUTED` in AI Studio Sandbox)**

---

## 1. Automated Test Execution Summary

### 1.1 Dedicated Phase 5 Governance Suite (`npx vitest run tests/phase5.governance.test.ts --reporter=verbose`)
**Result:** `7 / 7 PASS` (`0` failed, `0` skipped, duration `2.18s`).

| Test ID | Assertion Scope | Status | Duration |
|---|---|---|---|
| `GOV-REV-01` | Approve query -> unauthorized operator revoke (`403`) -> cross-tenant Meridian revoke (`404`) -> approver revoke (`200`, `status: 'revoked'`, `lease_revoked: true`) -> execute blocked (`409 APPROVAL_REVOKED`) -> double revoke (`409 REQUEST_NOT_REVOCABLE`) -> 0 rows mutated | **PASS** | `68 ms` |
| `GOV-REV-02` | Pair live outbound agent over WS -> unauthorized operator revoke (`403`) -> cross-tenant Meridian revoke (`404`) -> owner revoke (`200`, `status: 'REVOKED'`, `ws_disconnected: true`) -> live WS closed with code `4001` -> reconnect with old secret rejected (`AGENT_AUTH_FAILED` / `4001`) | **PASS** | `35 ms` |
| `GOV-LEASE-01` | 10-way concurrent `Promise.all` calls to `POST /api/v1/queries/requests/:id/execute` for 1 approved write -> strictly `1` HTTP `200` execution and `9` HTTP `409 LEASE_INVALID` conflicts; row mutated strictly once (`+100`) | **PASS** | `46 ms` |
| `GOV-LEASE-02` | Validly signed lease with expired `expires_at` rejected with HTTP `410 LEASE_EXPIRED` + `LEASE_EXECUTION_DENIED` audit entry | **PASS** | `14 ms` |
| `AUDIT-01..05` | Canonical metadata key ordering determinism; independent DB tamper of `target_id`, `risk_level`, `rows_affected`, and `metadata_json` each caught by `verifyAuditChain()` with exact `broken_at_seq`; 20 concurrent audit appends produce gap-free valid chain | **PASS** | `26 ms` |
| `AUDIT-06` | Security denial audit logging verified for `AUTH_LOGIN_FAILED`, `RBAC_DENIED`, `SOD_VIOLATION_BLOCKED`, `EXECUTOR_DENIED`, `LEASE_EXECUTION_DENIED`, `RATE_LIMIT_DENIED`, `WEBHOOK_SIGNATURE_REJECTED`, `APPROVAL_REVOKED`, and `AGENT_REVOKED`; chain remains `valid: true` | **PASS** | `196 ms` |
| `AUDIT-07` | `escapeCsvCell()` unit tests (`=`, `+`, `-`, `@`, `\t`, `\r`, RFC-4180 quotes/commas) + live `POST /api/v1/audit/export` (`format: 'csv'`) neutralizes `=cmd\|' /C calc'!A0`, `+SUM(1,2)`, `-2+3`, `@SUM(A1:A2)` with leading `'` | **PASS** | `7 ms` |

### 1.2 Full Regression Suite (`npx vitest run --reporter=verbose`)
**Result:** **`52 passed | 12 skipped (64)`** across 8 test files (`0` failures, duration `5.96s`).

| Test File | Executed | Skipped | Status |
|---|---|---|---|
| `tests/dataguard.security.test.ts` (Baseline) | `16` | `0` | **PASS** |
| `tests/phase1.critical-security.test.ts` (Phase 1) | `11` | `0` | **PASS** |
| `tests/phase2.repository.test.ts` (Phase 2 — incl. `P2-TEST-03` migration parity & `P2-TEST-04` 16-table `FORCE RLS`) | `6` | `0` | **PASS** |
| `tests/sql.corpus.test.ts` (Phase 3 — `265/265` golden SQL corpus) | `6` | `0` | **PASS** |
| `tests/agent.standalone.test.ts` (Phase 4 — standalone process + transport) | `6` | `0` | **PASS** |
| `tests/phase5.governance.test.ts` (Phase 5 — governance, leases, audit, CSV) | `7` | `0` | **PASS** |
| `tests/pg.rls.test.ts` (Live PG 16 RLS / durability) | `0` | `7` | **NOT EXECUTED** (no PG daemon in sandbox) |
| `tests/agent.adapters.test.ts` (Live PG 16 / MySQL 8 adapters) | `0` | `5` | **NOT EXECUTED** (no PG/MySQL daemons in sandbox) |

---

## 2. Live Runtime & Build Verification (Port 3000)

| Check | Endpoint / Command | Result |
|---|---|---|
| Health Check | `GET http://127.0.0.1:3000/health` | `200 OK` (`db: "connected"`, `storage: "sqlite_sandbox"`, `live_agents: 3`) |
| Registration + Audit Verify | `POST /api/v1/auth/register` -> `GET /api/v1/audit/verify` | `201` -> `200 OK` (`valid: true`, `checked_count: 1`, `broken_at_seq: null`) |
| Safe CSV Export | `POST /api/v1/audit/export` (`{"format":"csv"}`) | `200 OK` (`text/csv; charset=utf-8`, 2 lines) |
| Approval Revocation Route | `POST /api/v1/approvals/:unknown_id/revoke` | `404 NOT_FOUND` (authenticated tenant-scoped lookup) |
| Agent Revocation Route | `POST /api/v1/agents/:unknown_id/revoke` | `404 NOT_FOUND` (authenticated tenant-scoped lookup) |
| TypeScript & Vite Build | `compile_applet` + `lint_applet` (`tsc --noEmit` + `vite build`) | **PASS** (`0` TS/lint errors, production bundle compiled cleanly) |
| Dependency Changes | `package.json` | **`0` new packages added** (no new CVEs introduced) |
| Schema Parity | `migrations/0001_init.sql` vs `infra/docker/init_rls.sql` | **PASS** (byte-for-byte identical; `'revoked'` status + `execution_leases.revoked_at` applied to both) |

---

## 3. Environment Limitations (Explicitly Reported)
- Live PostgreSQL 16 (`tests/pg.rls.test.ts`) and live PostgreSQL 16 / MySQL 8 adapter tests (`tests/agent.adapters.test.ts`) remain **NOT EXECUTED** inside the AI Studio container because no PostgreSQL or MySQL daemons are running locally. Both `PostgresControlPlaneStore` (`FOR UPDATE` lease lock + `pg_advisory_xact_lock` audit sequencing + expanded canonical preimage) and `migrations/0001_init.sql` are updated with full parity and ready for execution on WSL2/CI.
