# Open-Source & Technical Ecosystem Analysis

**Document ID:** MKT-005

| Project / Library | Category | License | Relevance to DataGuard | Constraints / Risks |
|---|---|---|---|---|
| **`sqlglot`** | Python SQL Parser & Transpiler | MIT | **Core Dependency** for deterministic SQL AST parsing, table/column extraction, and risk classification across Postgres, MySQL, T-SQL. | Must maintain strict parser fallback: unparseable SQL defaults to `HIGH_RISK / BLOCK_OR_APPROVAL` (fail-closed). |
| **`pgAudit`** | Postgres Audit Extension | PostgreSQL License | Complementary posture check: DataGuard verifies if `pgAudit` is configured sensibly (`write, ddl, role` vs `ALL`). | Not available on all managed DBs without parameter group changes. |
| **`ProxySQL` / `PgBouncer`** | Connection Pooling / Proxy | GPLv2 / ISC | Reference patterns for wire-protocol handling; DataGuard's Phase 02–06 agent uses native drivers (`psycopg3`, `aiomysql`) rather than full wire-proxy to avoid protocol fragility. | Wire-level proxies add latency and TLS termination complexity. |
| **`Hoop.dev` / `Teleport`** | Access Proxies | MIT (core) / Apache 2.0 (Enterprise gated) | Competitive benchmark for command-level governance vs. session-based access. | Validates market shift toward per-statement controls and HITL approvals. |
| **`OpenTelemetry`** | Observability Standard | Apache 2.0 | Standard for exporting DataGuard agent/API traces and structured audit events. | Low risk; industry standard. |
