# DataGuard — Governed MCP Server Requirements

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Principal Software Architect / MCP Engineer
- **Last Verified:** 2026-12-12
- **Related Documents:** [ADR-005](../02-architecture/ADR/ADR-005-GOVERNED-MCP-SERVER.md) · [SECURITY_TEST_PLAN.md](../06-testing/SECURITY_TEST_PLAN.md)

## 1. MCP Functional & Security Requirements
| Req ID | Category | Requirement Statement | Acceptance Criterion | Target Phase |
|---|---|---|---|---|
| `MCP-REQ-001` | SDK & Protocol | Implement real MCP server using official `@modelcontextprotocol/sdk` supporting Streamable HTTP (`/mcp`) and `stdio` (`src/mcp/stdio.ts`) transports. | Real MCP client (`@modelcontextprotocol/sdk` Client) completes initialize, `tools/list`, and `tools/call` handshake | Phase 6 |
| `MCP-REQ-002` | Authentication & Tenant Binding | Every MCP connection/request MUST authenticate via verified Bearer JWT or scoped DataGuard MCP API token bound strictly to `(user_id, org_id, role)`; unauthenticated calls fail closed with `401`/MCP auth error. | Unauthenticated, expired, revoked, and cross-tenant MCP calls rejected 100% | Phase 6 |
| `MCP-REQ-003` | Exact 5 Governed Tools | Expose ONLY: `list_targets`, `evaluate_sql`, `submit_query_request`, `get_request_status`, `execute_approved_lease` with strict Zod input schemas. No arbitrary `execute_sql`, `approve_request`, or credential-reading tool may exist. | `tools/list` returns exact 5 tools; unknown tools rejected | Phase 6 |
| `MCP-REQ-004` | Shared Security Authority | All 5 tools invoke the exact same Control Plane domain services as REST (RBAC, AST risk engine, policy limits, SoD approval state, cryptographic lease signing, authenticated agent dispatch, audit ledger with `channel: "mcp"`). | Policy/RBAC/SoD behavior identical between REST and MCP | Phase 6 |
| `MCP-REQ-005` | Write & DDL Governance | `submit_query_request` executes immediately ONLY for `ALLOW` (`LOW` read) queries; all `MEDIUM` (`BOUNDED_WRITE`), `HIGH` (`DDL_PRIVILEGE`), and `CRITICAL` queries NEVER execute directly via MCP — they either block (`CRITICAL`) or enter `pending` awaiting independent human approval via REST/UI (`requester_id != approver_id`). | Prompt-injected write/DDL attempt via MCP cannot execute without human approval | Phase 6 |
| `MCP-REQ-006` | Output Caps & Prompt-Injection Hygiene | Cap MCP query results at `<= 500` rows (default `50`) and `<= 64 KB` serialized JSON, wrap returned row payloads in explicit untrusted-data metadata envelope, scrub secret patterns (`scrubSensitiveText`), and reject invalid/oversized arguments. | Large results truncated cleanly; secrets redacted; >= 25 MCP security tests pass | Phase 6 |

## 2. Tool Input / Output Contracts
1. **`list_targets()`** → `{ org_id, targets: [{ id, workspace_id, name, engine, host_label, tls_mode, agent_status }] }` (zero DSNs).
2. **`evaluate_sql({ target_id, sql })`** → `{ risk_level, policy_decision, statement_type, rules_triggered, normalized_sql, ast_hash, explanation }`.
3. **`submit_query_request({ target_id, sql, justification })`** → `{ request_id, status, risk_level, policy_decision, execution_result? }` (`execution_result` present ONLY if `policy_decision === 'ALLOW'`).
4. **`get_request_status({ request_id })`** → `{ request_id, target_id, status, risk_level, approvals_count, expires_at, created_at }` (404/NOT_FOUND for cross-tenant IDs).
5. **`execute_approved_lease({ request_id })`** → `{ request_id, lease_id, executed, role_used, columns, rows, row_count, rows_affected, truncated, duration_ms, untrusted_data_warning }` (fails unless status is `approved`, non-revoked, non-expired, and caller is authorized).
