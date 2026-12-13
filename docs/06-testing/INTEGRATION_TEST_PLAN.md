# DataGuard — Integration Test Plan

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Database & Backend Engineering Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [TEST_STRATEGY.md](./TEST_STRATEGY.md) · [LOCAL_DEVELOPMENT.md](../07-operations/LOCAL_DEVELOPMENT.md)

## 1. Integration Test Suites (Executed in WSL2 Docker / GitHub Actions CI)

| Suite | Environment Prerequisites | Scope & Assertions | Target Phase |
|---|---|---|---|
| **PG 16 Persistence & RLS Suite** (`tests/pg.rls.test.ts`) | Docker `postgres:16-alpine` with migrations applied, `DATABASE_URL` connecting as `dataguard_app` | Verify `rolsuper=false`, `rolbypassrls=false`; verify `FORCE RLS` enabled on all tenant tables; verify 0 rows with unset `app.current_tenant_id`; run 50 concurrent alternating Org A / Org B pooled transactions; restart store and verify persistence | Phase 2 |
| **Standalone Agent + PostgreSQL Target Suite** (`tests/agent.postgres.test.ts`) | Separate `dataguard-agent` child process + Docker `postgres:16-alpine` target with `dg_read` & `dg_write` users | Pair via one-time token; reconnect via `agent_secret`; run safe `SELECT` (`dg_read`); verify write via `dg_read` rejected by PG; approve & execute bounded `UPDATE` (`dg_write`); run `SELECT pg_sleep(10)` & recursive CTE with `statement_timeout=1000ms` and verify termination `<= 1500ms`; verify `max_rows` streaming truncation | Phase 4 |
| **Standalone Agent + MySQL Target Suite** (`tests/agent.mysql.test.ts`) | Separate `dataguard-agent` child process + Docker `mysql:8` target with `dg_read` & `dg_write` users | Run safe `SELECT`, reject write on `dg_read`, execute approved `UPDATE` on `dg_write`, verify `SLEEP(10)` terminated by `max_execution_time`, verify `max_rows` cap | Phase 4 |
| **Agent Reconnect & Failure Suite** (`tests/agent.resilience.test.ts`) | Control Plane + spawned edge agent | Drop WS connection mid-session; verify agent reconnects with backoff; kill agent and verify Control Plane marks agent `OFFLINE` after heartbeat timeout and returns `503 AGENT_OFFLINE` | Phase 4 / Phase 8 |
| **Live Posture Scanner Suite** (`tests/posture.integration.test.ts`) | Standalone agent + real PG 16 & MySQL 8 targets | Execute real read-only catalog checks (`pg_settings`, `pg_roles`, `SHOW VARIABLES`); verify real findings match live DB config and unsupported engine targets return `INTEGRATION_REQUIRED` | Phase 7 |
| **MCP Client SDK Integration Suite** (`tests/mcp.security.test.ts`) | Control Plane + official `@modelcontextprotocol/sdk` Client over Streamable HTTP & `stdio` | Full tool lifecycle (`list_targets` → `evaluate_sql` → `submit_query_request` → REST human approval → `get_request_status` → `execute_approved_lease`) + >= 25 security assertions | Phase 6 |
| **Observability Integration Suite** (`tests/observability.test.ts`) | Control Plane + PG 16 | Scrape `/metrics` for Prometheus format; assert `X-Request-Id` propagates across HTTP response, WS frame, and `audit_events.metadata_json` | Phase 8 |

## 2. Sandbox Execution Disclosure
Inside Google AI Studio, suites requiring Docker/PostgreSQL/MySQL cannot execute directly. For every such suite, Phase completion reports MUST mark them `NOT EXECUTED (Requires WSL2 Docker / CI)` and provide exact copy-paste WSL2 commands to run and archive evidence.
