# DataGuard — Scope and Non-Goals

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Principal Software Architect
- **Last Verified:** 2026-12-12
- **Related Documents:** [PROJECT_OVERVIEW.md](./PROJECT_OVERVIEW.md) · [MASTER_ROADMAP.md](../04-roadmap/MASTER_ROADMAP.md) · [RELEASE_GATES.md](../04-roadmap/RELEASE_GATES.md)

## 1. In-Scope Capabilities (Phases 0–10)
- Canonical TypeScript/Express Control Plane (`src/server/`) unifying REST API, WebSocket Agent Gateway, and Governed MCP Server (`src/mcp/`).
- Persistent PostgreSQL 16 Control Plane database with versioned migrations, `FORCE ROW LEVEL SECURITY`, and non-superuser `dataguard_app` (`NOBYPASSRLS`) role.
- Hardened deterministic SQL AST policy engine with 250+ golden adversarial test cases.
- Standalone authenticated outbound-only edge agent with real PostgreSQL and MySQL adapters, `dg_read`/`dg_write` role separation, and native `statement_timeout`/`lock_timeout` enforcement.
- Cryptographically bound single-use execution leases covering exact raw SQL (`sql_sha256`), dialect, actor/approver bindings, nonce, and TTL.
- Governed MCP server (`@modelcontextprotocol/sdk`) exposing exactly 5 controlled tools (`list_targets`, `evaluate_sql`, `submit_query_request`, `get_request_status`, `execute_approved_lease`).
- Real read-only PostgreSQL and MySQL security posture checks (with explicit labeling where checks require unavailable privileges or engines).
- Tamper-evident hash-chained audit ledger covering full event preimages and security denial events.
- Operational readiness: patched dependencies, unified lockfile/CI, Prometheus metrics, OpenTelemetry tracing, 100+ automated security tests, Playwright E2E, and WSL2/Docker resource benchmarks.
- Production deployment runbook and deployment execution **only after explicit Phase 10 authorization**.

## 2. Explicit Non-Goals
1. **No LLM Security Authority:** LLMs are never used to decide allow/block/approval outcomes, RBAC permissions, or tenant boundaries.
2. **No Control-Plane Direct TCP Connections to Customer Databases:** The Control Plane never accepts raw customer DB credentials or initiates outbound TCP connections to user-supplied IPs/hostnames (SSRF prevention).
3. **No Paid Cloud Services or Unauthorized Spending During Development (Phases 0–9):** Do not enable Cloud SQL, Firebase, managed Redis, paid Stripe accounts, or paid LLM APIs without explicit owner approval.
4. **No Full Database Migration / Schema Diff Engine or BI Dashboarding:** DataGuard governs operational SQL execution; it is not an ORM migration tool (like Flyway/Liquibase) or an analytics BI suite.
5. **No MongoDB / MSSQL / Redis Live Execution Drivers in Core Release:** `db_targets.engine` metadata retains compatibility enums, while real execution adapters and posture checks in Phases 4 & 7 specifically target **PostgreSQL** and **MySQL**; other engines must return explicit `INTEGRATION_REQUIRED` / `UNSUPPORTED_ENGINE` responses rather than simulated success.
6. **No Parallel Python Control Plane:** Once ADR-001 is approved, `apps/api/` and `apps/worker/` stubs are deprecated/archived rather than maintaining duplicate SQL policy engines and REST backends in two languages.
