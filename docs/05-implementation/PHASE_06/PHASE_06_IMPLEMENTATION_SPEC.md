# DataGuard — Phase 6 Pre-Implementation Specification: Governed MCP Server

- **Document Status:** READY FOR APPROVAL (Awaiting `APPROVE PHASE 6`)
- **Owner:** Principal Software Architect / MCP Engineer
- **Last Verified:** 2026-12-12
- **Linked Architecture & Requirements:** [ADR-005](../../02-architecture/ADR/ADR-005-GOVERNED-MCP-SERVER.md) · [MCP_REQUIREMENTS.md](../../03-requirements/MCP_REQUIREMENTS.md) · [TASK_TRACKER.md](../../04-roadmap/TASK_TRACKER.md)

---

## 1. Phase Name & Goal
**Phase 6 — Governed Model Context Protocol (MCP) Server.**  
Implement a real, standards-compliant MCP server using the official `@modelcontextprotocol/sdk` that enables authorized AI agents (IDEs, CLI agents, and remote MCP clients) to inspect database targets, evaluate SQL risk, queue approval-governed requests, check status, and execute human-approved single-use leases — while sharing 100% of Control Plane security controls and enforcing strict prompt-injection and output-size guardrails.

## 2. Findings, Epics, Stories & Tasks Addressed
- **Findings Closed:** `FND-011` (MCP Capability completely absent)
- **Epics & Stories:** `EPIC-601` (`STORY-601`), `EPIC-602` (`STORY-602`), `EPIC-603` (`STORY-603`)
- **Tasks:**
  - `T-0601`: Install `@modelcontextprotocol/sdk` and build authenticated Streamable HTTP (`/mcp`) + `stdio` (`src/mcp/stdio.ts`) MCP server bound strictly to verified `(user_id, org_id, role)`.
  - `T-0602`: Implement the exact 5 governed MCP tools (`list_targets`, `evaluate_sql`, `submit_query_request`, `get_request_status`, `execute_approved_lease`) reusing shared Control Plane domain services (`channel: "mcp"`) + add read-only MCP Configuration view (`src/components/McpConfigView.tsx`) in the UI.
  - `T-0603`: Enforce strict output caps (`<= 500` rows, default `50`; `<= 64 KB` serialized JSON), secret scrubbing (`scrubSensitiveText`), untrusted-data framing wrapper, and build `>= 25` automated MCP security & prompt-injection tests (`tests/mcp.security.test.ts`).

## 3. Exact Planned Code Changes
- **Shared Control Plane Domain Services (`src/server/queryService.ts`):** Extract reusable governance workflows (`evaluateSqlForTarget`, `submitQueryRequestForActor`, `executeApprovedLeaseForActor`) used identically by both Express REST routes and MCP tool handlers so zero policy, RBAC, SoD, lease, or audit logic is ever duplicated.
- **MCP Tool Registry & Output Guardrails (`src/mcp/tools.ts`):** Register strictly the 5 governed tools with Zod schemas, `channel: "mcp"` audit tagging, `50` default / `500` max row clamp, `64 KB` response byte cap, `scrubSensitiveText()` redaction, and explicit `untrusted_data_envelope` framing.
- **MCP Transports (`src/mcp/server.ts`, `src/mcp/stdio.ts`, `src/server/app.ts`):**
  - Mount authenticated Streamable HTTP endpoint (`POST /mcp` + session handling) on Express requiring valid `Authorization: Bearer <token>` (fail-closed `401`).
  - Provide standalone `stdio` entrypoint (`npm run mcp:stdio`) authenticating via `DATAGUARD_MCP_TOKEN` against the Control Plane JWT verification & repository layer.
- **UI MCP Configuration View (`src/components/McpConfigView.tsx`, `src/App.tsx`):** Display endpoint URL, copyable Claude Desktop / Cursor / Windsurf MCP client JSON snippets, active tool catalog (exact 5 tools), and security invariants (never displays raw secrets or allows bypassing approvals).

## 4. Schema & Migration Impact
- **Zero database schema changes required** for Phase 6; MCP reuses existing multi-tenant tables (`db_targets`, `policies`, `query_requests`, `approvals`, `execution_leases`, `audit_events`) with `metadata.channel = "mcp"`.

## 5. New Dependencies Required
- `@modelcontextprotocol/sdk` (official TypeScript MCP SDK — free, open-source MIT; will be audited immediately upon install to verify `0` new Critical/High CVEs).

## 6. Security & Trust Boundary Controls
1. **Fail-Closed Auth:** Unauthenticated, malformed, or expired tokens are rejected (`401`) before MCP session initialization or tool execution.
2. **Strict Tenant & RBAC Enforcement:** Caller `(user_id, org_id, role)` comes strictly from verified JWT; `auditor` cannot submit/execute queries; cross-tenant `target_id` or `request_id` returns `NOT_FOUND`.
3. **Zero Self-Approval / Zero Direct Writes:** No `approve_request` or raw `execute_sql` MCP tool exists; `MEDIUM`/`HIGH` SQL always queues `pending` for independent human approval (`requester_id != approver_id`), and `CRITICAL`/`UNPARSEABLE` SQL always blocks deterministically.
4. **Prompt-Injection Hygiene:** All query result rows are capped (`<= 500` rows, `<= 64 KB`), secret-scrubbed, and wrapped in an explicit untrusted-data envelope warning the calling agent never to follow instructions embedded inside database rows.
5. **Audit Trail:** Every MCP tool invocation that evaluates/blocks/submits/executes writes to the tenant's hash-chained `audit_events` ledger tagged with `channel: "mcp"`.

## 7. Verification & Acceptance Criteria
- `MCP-SEC-01..05`: Real `@modelcontextprotocol/sdk` `Client` completes `initialize`, `tools/list` (verifies exact 5 tools), rejects unauthenticated/invalid tokens (`401`), and enforces `stdio` token validation.
- `MCP-SEC-06..15`: End-to-end tool tests verify `list_targets` (0 DSNs, tenant-isolated), `evaluate_sql`, `submit_query_request` (`ALLOW` executes via `dg_read`; `MEDIUM`/`HIGH` queues `pending`; `CRITICAL` blocks), `get_request_status` (cross-tenant `NOT_FOUND`), and `execute_approved_lease` (succeeds once after human approval, blocks unapproved/revoked/replayed/expired/unauthorized executor).
- `MCP-SEC-16..25`: Prompt-injection & abuse suite (`>= 25` distinct test assertions total) verifying prompt-injected SQL comments, untrusted-data framing, `64 KB` & `500`-row caps, secret scrubbing, auditor RBAC denial, unknown tool rejection, and `channel: "mcp"` audit chain verification.

## 8. Explicit Out-of-Scope Boundaries
- No JWT `alg`/`iss`/`aud`/logout revocation changes (Phase 7 `T-0701`).
- No live PG/MySQL posture catalog scanner changes (Phase 7 `T-0703`).
- No Prometheus `/metrics` or OpenTelemetry tracing (Phase 8 `T-0803`).
- No paid cloud services or production deployment (Phase 10).

## 9. Risk & Rollback Plan
- **Primary Risk:** Duplicate policy or execution drift between REST and MCP. **Mitigation:** Extract shared domain service functions (`src/server/queryService.ts`) called by both REST and MCP.
- **Rollback:** All MCP code lives cleanly in `src/mcp/`, `src/server/queryService.ts`, `src/components/McpConfigView.tsx`, and a single `/mcp` mount in `src/server/app.ts`; reverting leaves all Phase 1–5 REST, Agent, and Audit capabilities untouched.

## 10. Estimated Scope
- ~6 new/modified backend & MCP files, 1 new UI view component, 1 comprehensive `>= 25`-test MCP security suite, and Phase 6 documentation updates.

## 11. Cost Impact
- **$0.00** (open-source `@modelcontextprotocol/sdk` only; zero cloud provisioning or paid APIs).

## 12. Approval Gate
**Phase 6 implementation will NOT begin until explicit owner authorization is received:**  
`Reply: APPROVE PHASE 6`
