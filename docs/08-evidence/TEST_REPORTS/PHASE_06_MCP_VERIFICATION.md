# DataGuard — Phase 6 Verification Report: Governed MCP Server (`EV-P6-01`)

- **Evidence ID:** `EV-P6-01`
- **Phase:** Phase 6 — Governed Model Context Protocol (MCP) Server (`T-0601`–`T-0603`)
- **Execution Date:** 2026-12-12
- **Result:** **PASS** (`79 / 79` executed Vitest tests PASS, including `27 / 27` MCP security & protocol tests; `12` live PG 16 / MySQL 8 tests cleanly skipped `NOT EXECUTED`; live port 3000 Streamable HTTP MCP client probe PASS; `0` new dependency advisories)

---

## 1. Automated Verification Commands & Exact Outputs

### 1.1 Full Regression + Phase 6 MCP Security Suite (`npx vitest run`)
- **Result:** `Test Files 7 passed | 2 skipped (9)` · **`Tests 79 passed | 12 skipped (91)`** (`8.43s`)
- **Phase 6 Suite (`tests/mcp.security.test.ts`):** **`27 / 27` PASS** (`6.625s`)
  - `MCP-SEC-01`–`MCP-SEC-03`: Fail-closed `401` on unauthenticated, forged, and expired Bearer tokens on `/mcp`; `405 Method Not Allowed` on `GET`/`DELETE /mcp` (stateless per-request mode).
  - `MCP-SEC-04`–`MCP-SEC-06`: Real `@modelcontextprotocol/sdk` `Client` `tools/list` returns strictly the 5 governed tools (`list_targets`, `evaluate_sql`, `submit_query_request`, `get_request_status`, `execute_approved_lease`); unknown tools rejected; `/api/v1/mcp/config` requires auth and leaks zero tokens.
  - `MCP-SEC-07`–`MCP-SEC-09`: `list_targets` enforces strict tenant isolation with zero DSN leakage; `evaluate_sql` classifies LOW/MEDIUM/HIGH/CRITICAL deterministically and rejects cross-tenant `target_id` (`TARGET_NOT_FOUND`).
  - `MCP-SEC-10`–`MCP-SEC-16`: `submit_query_request` executes `LOW` read under `dg_read` with `untrusted_data_envelope`; queues `MEDIUM` write and `HIGH` DDL as `pending` (`execution_result` absent); hard-blocks `CRITICAL` (`DROP`, tautology `2>1`, `pg_read_file`); resists prompt-injected SQL override comments; denies `auditor` (`RBAC_FORBIDDEN`); rejects oversized inputs (`max_rows > 500`, `sql > 25 KB`).
  - `MCP-SEC-17`–`MCP-SEC-22`: `get_request_status` hides cross-tenant IDs (`NOT_FOUND`); `execute_approved_lease` rejects unapproved (`LEASE_INVALID`), executes once after independent human approval via REST (`dg_write`), blocks replay (`LEASE_INVALID`), blocks revoked (`APPROVAL_REVOKED`), blocks unauthorized executor (`EXECUTOR_FORBIDDEN`), and blocks expired leases (`LEASE_EXPIRED`).
  - `MCP-SEC-23`–`MCP-SEC-25`: Verified `500`-row hard cap, `64 KB` (`65,536` bytes) JSON payload ceiling, secret scrubbing (`[REDACTED_DSN]`, `[REDACTED_SECRET]`), live `max_rows=1` tightening, `channel: "mcp"` audit tagging across all event types, and valid SHA-256 audit hash chain (`valid: true`, `broken_at_seq: null`).
  - `MCP-SEC-26`–`MCP-SEC-27`: Spawned standalone `src/mcp/stdio.ts` child process verified fail-closed exit `1` on missing/invalid `DATAGUARD_MCP_TOKEN` (`0` bytes on `stdout`), and real `StdioClientTransport` handshake + `tools/list` + `list_targets` PASS with valid token.
- **Skipped (`NOT EXECUTED`):** `7` live PostgreSQL 16 RLS tests (`tests/pg.rls.test.ts`) + `5` live PG 16 / MySQL 8 adapter tests (`tests/agent.adapters.test.ts`) — no local PG/MySQL server available in sandbox.

### 1.2 Live Port 3000 Streamable HTTP MCP Client Probe
Executed real `@modelcontextprotocol/sdk` `Client` + `StreamableHTTPClientTransport` against live `http://127.0.0.1:3000/mcp`:
- `GET /health` -> `200` (`storage: "sqlite_sandbox"`, `live_agents: 3`)
- `POST /mcp` (unauthenticated) -> `401`
- `POST /api/v1/auth/register` -> `201`
- `GET /api/v1/mcp/config` (authenticated) -> `200` (`tools: 5`)
- `StreamableHTTPClientTransport` `tools/list` -> `["list_targets","evaluate_sql","submit_query_request","get_request_status","execute_approved_lease"]`
- `StreamableHTTPClientTransport` `list_targets` -> `isError: false`

### 1.3 TypeScript, Production Build & Dependency Audit
- `tsc --noEmit`: **PASS** (`0` errors)
- `vite build`: **PASS**
- `bun audit` after installing `@modelcontextprotocol/sdk@1.32.2`: **0 new vulnerabilities introduced** (exact same 6 pre-existing advisories tracked in `T-0801`).
