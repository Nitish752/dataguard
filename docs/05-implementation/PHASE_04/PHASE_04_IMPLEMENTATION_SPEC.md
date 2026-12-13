# PHASE 4 — IMPLEMENTATION SPECIFICATION (Secure Edge Agent & Real DB Execution)

- **Document Status:** READY FOR OWNER APPROVAL
- **Target Phase:** Phase 4 — Secure Edge Agent & Real DB Execution (`EPIC-401`, `EPIC-402`, `EPIC-403`)
- **Date:** 2026-12-12
- **Authorization Required:** `APPROVE PHASE 4`

## 1. Phase Objective
Build the standalone, outbound-only TypeScript **`dataguard-agent`** process (`src/agent/`) with **zero listening network ports** and **zero database credential transmission to the Control Plane**, implement real **PostgreSQL** (`pg`) and **MySQL** (`mysql2`) execution adapters enforcing separate `dg_read` (read-only transaction) vs `dg_write` connections, database-native `statement_timeout` / `lock_timeout` / `max_execution_time`, and streaming/bounded `max_rows` (`FND-008` / `DEF-008`), enforce production `wss://` transport with jittered exponential reconnect backoff and heartbeat liveness (`FND-015`), and retire the legacy `apps/agent/agent.py` stub (`ADR-001`).

## 2. Included Epics
- **`EPIC-401`:** Standalone Outbound Edge Agent Runtime (`FND-001`, `FND-012`)
- **`EPIC-402`:** Real PostgreSQL & MySQL Execution Adapters (`FND-008` / `DEF-008`)
- **`EPIC-403`:** Secure Transport, Reconnect & E2E Execution Verification (`FND-001`, `FND-015`)

## 3. Included Stories
- `STORY-401`: Build standalone `src/agent/` CLI runtime & `infra/docker/Dockerfile.agent` that reads target DSNs exclusively from local environment variables (`DG_TARGET_<ALIAS>_READ_DSN`, `DG_TARGET_<ALIAS>_WRITE_DSN`), authenticates outbound via `pair` or persistent `agent_secret` (`auth` frame), verifies Lease `v2` HMAC-SHA256 + `sql_sha256` + TTL + bounded `(lease_id, nonce)` replay cache locally, and never opens a listening port or transmits DSNs.
- `STORY-402`: Implement `src/agent/adapters/postgresAdapter.ts` using `pg` with separate `dg_read` (`BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout = ...; SET LOCAL lock_timeout = ...`) and `dg_write` pools, cursor/bounded row fetching (`max_rows` enforced without buffering unbounded result sets), and clean `execution_mode: 'LIVE_ADAPTER'` reporting.
- `STORY-403`: Implement `src/agent/adapters/mysqlAdapter.ts` using `mysql2` with separate `dg_read` (`SET SESSION TRANSACTION READ ONLY`) and `dg_write` pools, `max_execution_time` + `innodb_lock_wait_timeout` guardrails, and bounded row streaming (`max_rows`).
- `STORY-404`: Implement `src/agent/transport.ts` enforcing `wss://` in production (`NODE_ENV=production` rejects plaintext `ws://` unless `ALLOW_INSECURE_WS_LOCAL=true`), exponential reconnect backoff with jitter, heartbeat intervals, and an E2E separate-process integration test (`tests/agent.standalone.test.ts`) plus live PG/MySQL target adapter integration suite (`tests/agent.adapters.test.ts`).

## 4. Task List
| Task ID | Epic | Title | Priority | Dependencies |
|---|---|---|---|---|
| `T-0401` | `EPIC-401` | Build standalone `dataguard-agent` CLI, config loader & container (`src/agent/**`, `Dockerfile.agent`) | P1 | Phase 1–3 approved, `ADR-001`, `ADR-004`, `APPROVE PHASE 4` |
| `T-0402` | `EPIC-402` | Implement real PostgreSQL execution adapter (`dg_read`/`dg_write`, timeouts, bounded cursor) | P1 | `T-0401` |
| `T-0403` | `EPIC-402` | Implement real MySQL execution adapter (`mysql2`, `dg_read`/`dg_write`, timeouts, bounded streaming) | P1 | `T-0401` |
| `T-0404` | `EPIC-403` | Secure WSS transport enforcement, jittered reconnect backoff, retire `apps/agent/`, and E2E/adapter tests | P1 | `T-0402`, `T-0403` |

## 5. Dependencies
- Phase 3 completion approved (`APPROVE PHASE 4`).
- **New npm dependencies (free/open-source, local):** `mysql2` (installed via `install_applet_package`; `pg` and `ws` are already installed). Zero paid cloud services.

## 6. Files Expected to Change
- `package.json` — Add `mysql2` and `"agent:start": "tsx src/agent/index.ts"` script.
- `src/agent/config.ts` (NEW) — Strictly validated env config (`DG_AGENT_CONTROL_PLANE_WS`, `DG_AGENT_ID`, `DG_AGENT_ORG_ID`, `DG_AGENT_SECRET`, `DG_AGENT_PAIRING_TOKEN`, `DG_LEASE_HMAC_SECRET`, `DG_TARGET_*_READ_DSN`, `DG_TARGET_*_WRITE_DSN`) with zero credential logging and `wss://` production enforcement.
- `src/agent/adapters/types.ts` (NEW) — `DatabaseExecutionAdapter` interface shared by live PostgreSQL, live MySQL, and explicit sandbox SQLite adapters.
- `src/agent/adapters/postgresAdapter.ts` (NEW) — Real `pg` adapter (`dg_read` read-only tx vs `dg_write`, `SET LOCAL statement_timeout`, `SET LOCAL lock_timeout`, bounded `FETCH` cursor / row cap).
- `src/agent/adapters/mysqlAdapter.ts` (NEW) — Real `mysql2` adapter (`dg_read` read-only tx vs `dg_write`, `max_execution_time`, `innodb_lock_wait_timeout`, streaming row cap).
- `src/agent/leaseExecutor.ts` (NEW) — Standalone Lease `v2` verifier (HMAC + `sql_sha256` + `org_id`/`agent_id` + TTL + bounded LRU/TTL replay cache) dispatching strictly to the mapped `DatabaseExecutionAdapter`.
- `src/agent/transport.ts` (NEW) — Outbound WebSocket client with `wss://` prod guard, `pair`/`auth` handshake, heartbeat timer, jittered exponential reconnect backoff, and graceful `SIGTERM` drain.
- `src/agent/index.ts` (NEW) — Standalone `dataguard-agent` CLI entrypoint (zero HTTP/TCP listening ports).
- `infra/docker/Dockerfile.agent` & `docker-compose.yml` — Update agent container build to canonical TypeScript `src/agent/index.ts` and retire `apps/agent/agent.py` per `ADR-001`.
- `tests/agent.standalone.test.ts` (NEW) — Live separate-process / local-WS integration tests verifying zero listening ports, zero DSN transmission, WSS prod enforcement, reconnect after disconnect, Lease `v2` verification & replay defense, and adapter timeout/read-only/row-cap guardrails.
- `tests/agent.adapters.test.ts` (NEW) — Live PostgreSQL & MySQL target execution tests (`AGENT-EXEC-02`..`06`, cleanly skipped when `DG_TEST_PG_READ_DSN` / `DG_TEST_MYSQL_READ_DSN` are absent in AI Studio sandbox, with 1-command WSL2 Docker runbook).

## 7. Technical Approach
1. **Strict Credential Isolation (`T-0401`):** Target DSNs exist ONLY inside the agent's local process env (`DG_TARGET_<TARGET_ID_OR_ALIAS>_READ_DSN` / `_WRITE_DSN`). The agent resolves `lease.target_id` locally and scrubs all error messages with `scrubSecrets()` before returning `execution_result` over WebSocket.
2. **Real PostgreSQL Execution (`T-0402`):** Use `pg.Pool` per `(target, role_type)`. On `read`, execute `BEGIN TRANSACTION READ ONLY`, `SET LOCAL statement_timeout = <ms>`, `SET LOCAL lock_timeout = <ms>`, and declare a server-side cursor (`DECLARE dg_cur NO SCROLL CURSOR FOR <sql>; FETCH <max_rows + 1> FROM dg_cur`) for `SELECT`/`WITH` statements (falling back cleanly to bounded `query()` for `EXPLAIN`/`SHOW`), closing the cursor and rolling back cleanly so no unbounded result set ever enters Node heap.
3. **Real MySQL Execution (`T-0403`):** Use `mysql2` connection pools per `(target, role_type)`. On `read`, execute `SET SESSION TRANSACTION READ ONLY`, `START TRANSACTION READ ONLY`, `SET SESSION max_execution_time = <ms>`, `SET SESSION innodb_lock_wait_timeout = <sec>`, and consume rows via event-driven streaming (`conn.connection.query(sql).stream()`) stopping immediately at `max_rows + 1` rows and destroying the stream cleanly.
4. **Transport Hardening (`T-0404`):** Reject non-`wss://` Control Plane URLs when `NODE_ENV === 'production'` unless `ALLOW_INSECURE_WS_LOCAL === 'true'`; use bounded jittered exponential backoff (`min(30_000, 500 * 2^attempt) + jitter`) on unexpected close; verify live reconnection automatically restores agent `HEALTHY` status and processes subsequent signed leases.

## 8. Security Risks During Implementation
- **DSN Leakage in Error Messages or Logs:** Mitigated by passing every adapter error through `scrubSecrets()` before logging or returning `execution_result` over WebSocket.
- **SQL Injection in Timeout/Cursor Statements:** Mitigated by strictly validating `statement_timeout_ms`, `lock_timeout_ms`, and `max_rows` as bounded positive integers (`Math.max(100, Math.min(60000, Math.trunc(n)))`) and never interpolating untrusted strings into session setup statements.
- **Unbounded Memory from Large Queries:** Mitigated by server-side `FETCH <max_rows + 1>` cursors in PostgreSQL and early-stop row streaming in MySQL.

## 9. Acceptance Criteria
1. Standalone `src/agent/index.ts` boots cleanly as a separate process, authenticates outbound to the Control Plane over WS `auth`/`pair`, opens **0 listening ports**, and transmits **0 DSN strings** (`AGENT-EXEC-01`).
2. `postgresAdapter.ts` enforces `dg_read` read-only transactions, `statement_timeout`/`lock_timeout`, and bounded `max_rows` cursor fetching (`AGENT-EXEC-02`..`04`).
3. `mysqlAdapter.ts` enforces `dg_read` read-only transactions, `max_execution_time`/`innodb_lock_wait_timeout`, and bounded `max_rows` streaming (`AGENT-EXEC-05`..`06`).
4. `transport.ts` rejects insecure `ws://` in production and automatically reconnects after forced WS drop (`AGENT-TRANS-01`, `AGENT-TRANS-02`).
5. Legacy `apps/agent/agent.py` retired cleanly per `ADR-001` and `infra/docker/Dockerfile.agent` updated to TypeScript `src/agent/index.ts`.
6. `tsc --noEmit`, `vite build`, `bun audit` (0 new CVEs), and all sandbox/standalone Vitest tests pass (`0` regressions), with live PG/MySQL adapter tests cleanly skipped and documented for 1-command WSL2 Docker execution.

## 10. Test Strategy
- Run `tests/agent.standalone.test.ts` natively in AI Studio (tests real outbound WS agent lifecycle, WSS production guard, forced disconnect/reconnect backoff, Lease `v2` verification & replay cache, DSN non-leakage, and mock-transport/adapter contract checks).
- Author `tests/agent.adapters.test.ts` targeting live `postgres:16-alpine` and `mysql:8` containers with exact 1-command WSL2 Docker execution instructions (reported honestly as `NOT EXECUTED` inside AI Studio where no PG/MySQL daemons run).

## 11. Known Environment Limitations
- **AI Studio Sandbox has NO live PostgreSQL 16 or MySQL 8 daemon.** Standalone agent process, outbound WS transport, WSS enforcement, reconnect backoff, Lease `v2` verification, adapter SQL/parameter guardrails, and all Control Plane regression tests will execute live in AI Studio; live PG 16 / MySQL 8 adapter execution tests (`AGENT-EXEC-02`..`06`) will be implemented, type-checked, and reported honestly as `NOT EXECUTED` pending WSL2 Docker / CI execution.

## 12. Estimated Complexity
**High** (4 P1 tasks: standalone TypeScript edge agent CLI & Docker image, real `pg` cursor/timeout adapter, real `mysql2` streaming/timeout adapter, WSS + jittered reconnect transport, legacy Python agent retirement, and standalone + live-DB test suites).
