# ADR-005: Governed Model Context Protocol (MCP) Server Architecture

- **Status:** PROPOSED (Required for Phase 6)
- **Date:** 2026-12-12
- **Deciders:** Project Owner, Principal Software Architect
- **Linked Findings:** `FND-011`

## Context
DataGuard currently has **zero** MCP implementation (`package.json` lacks `@modelcontextprotocol/sdk`). AI agents need a standards-compliant MCP interface to discover authorized targets, evaluate SQL risk, request human approvals, check approval status, and execute human-approved leases — without any ability to bypass RBAC, tenant isolation, AST blocking, or Separation of Duties.

## Decision
1. Implement `src/mcp/server.ts` using the official TypeScript `@modelcontextprotocol/sdk`.
2. Expose **exactly 5 governed MCP tools** (no raw `run_sql` or arbitrary write tool):
   - `list_targets`: Returns logical targets within the authenticated caller's `org_id` (zero DSNs/credentials).
   - `evaluate_sql`: Runs `evaluateSqlDeterministically()` against the target's dialect and workspace policy; returns risk level, decision, rules triggered, and normalized SQL.
   - `submit_query_request`: Creates a governed `query_requests` record with mandatory `justification`; executes immediately **only** if policy decision is `ALLOW` (`LOW` read) and role permits `submit_query`; otherwise returns `PENDING_APPROVAL` or `BLOCKED`.
   - `get_request_status`: Returns status (`pending`, `approved`, `rejected`, `revoked`, `executed`, `expired`, `blocked`) strictly within caller's `org_id`.
   - `execute_approved_lease`: Executes an already human-approved request (`requester_id != approver_id`) via a single-use signed lease dispatched to the authenticated edge agent; rejects unapproved, expired, revoked, or already-executed requests.
3. **Zero Duplicate Security Logic:** Every MCP tool calls the exact same Control Plane domain services (`auth`, `rbac`, `sqlPolicyEngine`, `approvalService`, `leaseService`, `agentGateway`, `auditService`) as the REST API, tagging audit metadata with `channel: "mcp"`.
4. **Supported Transports:**
   - **Streamable HTTP (`/mcp`)** mounted on the Express Control Plane with mandatory `Authorization: Bearer <token>` authentication (for remote/web/IDE clients).
   - **Stdio (`src/mcp/stdio.ts`)** authenticating via `DATAGUARD_MCP_TOKEN` env var (for local Claude Desktop / Cursor / CLI agents).
5. **Prompt-Injection Defenses:** Enforce strict `max_rows` (default `50`, hard cap `500`), max byte size per MCP response (`64 KB`), untrusted-data framing wrapper around returned rows, and zero auto-approval capability inside MCP.

## Consequences
- **Positive:** Real, testable MCP integration sharing 100% of Control Plane security enforcement; completely immune to prompt-injected writes because MCP cannot approve its own requests or bypass AST checks.
- **Approval Required:** Confirm whether both Streamable HTTP (`/mcp`) and `stdio` transports should be built in Phase 6 (Recommended).
