# Phase 4 — Edge Agent, Real DB Adapters & Transport Verification Report (`EV-P4-01`)

- **Evidence ID:** `EV-P4-01`
- **Phase:** Phase 4 — Secure Edge Agent & Real DB Execution (`EPIC-401`, `EPIC-402`, `EPIC-403`)
- **Execution Date:** 2026-12-12
- **Environment:** AI Studio Node.js 22 Linux Sandbox (no live PostgreSQL 16 or MySQL 8 daemons installed locally)
- **Overall Verdict:** **PASS (Standalone Agent, Transport, Separate-Process Isolation & Adapter Guardrail Contracts) / LIVE PG 16 & MYSQL 8 TARGET EXECUTION NOT EXECUTED (Pending WSL2/CI)**

## 1. Automated Test Execution Summary

Command executed:
```bash
npx vitest run tests/agent.standalone.test.ts --reporter=verbose && npx vitest run
```

| Test Suite | Executed | Passed | Skipped | Failed | Notes |
|---|---:|---:|---:|---:|---|
| `tests/agent.standalone.test.ts` (Phase 4 NEW) | 6 | 6 | 0 | 0 | Separate-process spawn, zero listening ports (`/proc`), zero DSN leak, WSS prod guard, forced-drop reconnect, Lease `v2` & bounded replay cache, PG/MySQL adapter guardrail contracts |
| `tests/agent.adapters.test.ts` (Phase 4 NEW) | 0 | 0 | 5 | 0 | **NOT EXECUTED** in AI Studio sandbox (requires live `DG_TEST_PG_*` / `DG_TEST_MYSQL_*` DSNs) |
| `tests/sql.corpus.test.ts` (Phase 3) | 6 | 6 | 0 | 0 | `265/265` unique SQL corpus (`100%` CRITICAL recall, `0%` READ FPR) |
| `tests/phase2.repository.test.ts` (Phase 2) | 6 | 6 | 0 | 0 | Fail-fast prod guard, PG store factory, 16-table `FORCE RLS` static audit, `ADR-001` |
| `tests/phase1.critical-security.test.ts` (Phase 1) | 11 | 11 | 0 | 0 | All 5 CRITICAL defects remain closed (`0` regressions) |
| `tests/dataguard.security.test.ts` (Baseline) | 16 | 16 | 0 | 0 | All 16 baseline security tests pass (`0` regressions) |
| `tests/pg.rls.test.ts` (Phase 2 Live PG) | 0 | 0 | 7 | 0 | **NOT EXECUTED** in AI Studio sandbox (requires live PostgreSQL 16) |
| **Total** | **45** | **45** | **12** | **0** | **`4.86s` total duration · `0` failures** |

## 2. Phase 4 Detailed Verification Matrix

| Test ID | Target Control | Verification Result | Evidence Summary |
|---|---|---|---|
| `AGENT-TRANS-01` | Production `wss://` transport enforcement | **PASS** | `validateControlPlaneWsUrl()` & `loadAgentConfig()` reject plaintext `ws://` under `NODE_ENV=production` unless `ALLOW_INSECURE_WS_LOCAL=true`; allow `wss://`; reject non-WS schemes (`https://`). |
| `AGENT-TRANS-02` | Jittered exponential backoff & live forced-disconnect auto-reconnect | **PASS** | `computeReconnectDelayMs()` scales exponentially (`500 -> 1000 -> 2000 -> cap 30000ms`) with bounded jitter; real `AgentTransportClient` auto-reconnected (`connectCount: 1 -> 2`) after server-side `ws.terminate()`, restored `HEALTHY`, and executed a signed Lease `v2` immediately after reconnect. |
| `AGENT-EXEC-01` | Separate-process standalone agent: `0` listening ports & `0` DSN leakage | **PASS** | Spawned `tsx src/agent/index.ts` as an independent OS child process, paired via one-time pairing token over live WS, inspected `/proc/<pid>/fd` + `/proc/<pid>/net/tcp{,6}` confirming **0 TCP `LISTEN` (`0A`) sockets**, verified **0 DSNs/passwords/tokens** in captured WS frames or stdout/stderr, and confirmed clean `SIGTERM` exit code `0`. |
| Lease `v2` & Replay | Standalone HMAC + `sql_sha256` + binding + TTL + bounded replay cache | **PASS** | Rejected replayed `lease_id`/`nonce` (`LEASE_REPLAYED`), tampered SQL literal (`SHA-256` mismatch), forged HMAC, expired TTL, and cross-tenant `org_id` mismatch; `BoundedReplayCache` strictly stayed `<= maxEntries`. |
| PG Adapter Contracts | `PostgresExecutionAdapter` read-only tx, timeouts, bounded cursor, secret scrubbing | **PASS** | Verified exact sequence `BEGIN TRANSACTION READ ONLY` -> `SET LOCAL statement_timeout` -> `SET LOCAL lock_timeout` -> `DECLARE dg_cur NO SCROLL CURSOR FOR ...` -> `FETCH (maxRows + 1)` -> `CLOSE dg_cur` -> `ROLLBACK`, `truncated: true`, separate `writeDsn` pool `BEGIN ... COMMIT`, PG error code mapping (`57014`/`25006`), and DSN scrubbing. |
| MySQL Adapter Contracts | `MysqlExecutionAdapter` read-only tx, timeouts, streaming abort, secret scrubbing | **PASS** | Verified `SET SESSION TRANSACTION READ ONLY`, `max_execution_time`, `innodb_lock_wait_timeout`, `START TRANSACTION READ ONLY`, early stream abort at `maxRows + 1` with `conn.destroy()` to protect wire framing, separate `writeDsn` pool, `multipleStatements: false`, MySQL error mapping (`3024`/`1792`), and DSN scrubbing. |
| `AGENT-EXEC-02`..`04` | Live PostgreSQL 16 execution (`dg_read` cursor, write denial `25006`, `pg_sleep` timeout `57014`) | **NOT EXECUTED** | Authored in `tests/agent.adapters.test.ts`; skipped cleanly in AI Studio sandbox (no live PG 16 daemon). |
| `AGENT-EXEC-05`..`06` | Live MySQL 8 execution (`dg_read` streaming, write denial, `SLEEP()` timeout) | **NOT EXECUTED** | Authored in `tests/agent.adapters.test.ts`; skipped cleanly in AI Studio sandbox (no live MySQL 8 daemon). |

## 3. Build, Lint & Supply-Chain Checks
- **TypeScript (`tsc --noEmit`):** PASS (`0` errors)
- **Vite Build (`vite build`):** PASS
- **Dependency Audit (`bun audit`):** `mysql2@3.26.6` introduced **`0` new vulnerabilities** (the 6 reported advisories remain the pre-existing `vitest@3.2.7` / `tinypool@1.1.1` / `zod@3.25.76` items scheduled for Phase 8 `T-0801`).
- **Legacy Python Agent Retirement (`ADR-001`):** `apps/agent/agent.py` removed; `infra/docker/Dockerfile.agent` and `docker-compose.yml` migrated to canonical TypeScript `src/agent/index.ts` (`USER node`, `0` exposed ports).

## 4. WSL2 / Docker Runbook for Live PG 16 & MySQL 8 Verification (`AGENT-EXEC-02`..`06`)
Run on a Docker-enabled WSL2 / CI host:
```bash
docker run -d --name dg-test-pg -e POSTGRES_PASSWORD=pgpass -e POSTGRES_DB=dg_target -p 127.0.0.1:5433:5432 postgres:16-alpine
docker run -d --name dg-test-mysql -e MYSQL_ROOT_PASSWORD=mysqlpass -e MYSQL_DATABASE=dg_target -p 127.0.0.1:3307:3306 mysql:8
DG_TEST_PG_READ_DSN="postgresql://postgres:pgpass@127.0.0.1:5433/dg_target" \
DG_TEST_PG_WRITE_DSN="postgresql://postgres:pgpass@127.0.0.1:5433/dg_target" \
DG_TEST_MYSQL_READ_DSN="mysql://root:mysqlpass@127.0.0.1:3307/dg_target" \
DG_TEST_MYSQL_WRITE_DSN="mysql://root:mysqlpass@127.0.0.1:3307/dg_target" \
npx vitest run tests/agent.adapters.test.ts --reporter=verbose
```
