# PHASE 5 — IMPLEMENTATION SPECIFICATION (Approval & Execution Governance)

- **Document Status:** READY FOR OWNER APPROVAL
- **Target Phase:** Phase 5 — Approval & Execution Governance (`EPIC-501`, `EPIC-502`, `EPIC-503`)
- **Date:** 2026-12-12
- **Authorization Required:** `APPROVE PHASE 5`

## 1. Phase Objective
Harden the end-to-end human approval, agent lifecycle, single-use lease execution, and tamper-evident audit logging controls by adding explicit approval revocation (`POST /api/v1/approvals/:request_id/revoke`) and agent revocation (`POST /api/v1/agents/:id/revoke`) endpoints + UI controls (immediately disconnecting revoked agents over WebSocket), proving atomic race-free single-use execution lease consumption under concurrent execution bursts, expanding `computeCanonicalAuditHash()` to cover all security-critical event fields (`target_id`, `risk_level`, `rows_affected`, `metadata_json`) with positive tamper-detection verification, logging all security denials to the audit ledger, and neutralizing spreadsheet formula injection in CSV audit exports (`FND-010`, `FND-015`).

## 2. Included Epics
- **`EPIC-501`:** Approval & Agent Revocation Lifecycle (`FND-015`)
- **`EPIC-502`:** Atomic Execution Lease Consumption & Concurrency Defense (`FND-002`)
- **`EPIC-503`:** Tamper-Evident Audit Ledger Completeness, Denial Logging & Safe CSV Export (`FND-010`)

## 3. Included Stories
- `STORY-501`: Implement `POST /api/v1/approvals/:request_id/revoke` (rejecting subsequent execution with `409 APPROVAL_REVOKED` and invalidating any unconsumed lease) and `POST /api/v1/agents/:id/revoke` (setting agent status `REVOKED`, nulling/revoking credentials, and immediately closing any active WS socket with code `4001`), plus corresponding Revoke actions in `ApprovalsView.tsx` and `TargetsAgentsView.tsx`.
- `STORY-502`: Enforce atomic single-use lease consumption in both SQLite and PostgreSQL repositories so 10 concurrent `POST /api/v1/queries/requests/:id/execute` calls for a single approved request yield strictly `1` execution and `9` `409 Conflict` responses, plus explicit rejection of expired (`410`) or revoked (`409`) leases.
- `STORY-503`: Expand `computeCanonicalAuditHash()` preimage in `src/server/db/repository.ts`, `src/server/store.ts`, and `src/server/db/postgresStore.ts` to include `target_id`, `risk_level`, `rows_affected`, and `metadata_json`; add concurrency-safe `seq_num` verification and positive tamper-detection tests proving that mutating ANY covered field breaks `verifyAuditChain()`.
- `STORY-504`: Emit structured audit events for security denials (failed login, `403` RBAC/SoD, `409` lease replay/revocation, `429` rate limit bursts, invalid WS auth, invalid Stripe webhook signature) and sanitize CSV export cells beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` to prevent spreadsheet formula injection.

## 4. Task List
| Task ID | Epic | Title | Priority | Dependencies |
|---|---|---|---|---|
| `T-0501` | `EPIC-501` | Approval & agent revocation endpoints, immediate WS termination & UI controls | P1 | Phase 2, Phase 4, `APPROVE PHASE 5` |
| `T-0502` | `EPIC-502` | Atomic single-use lease consumption & 10-way concurrency stress test | P1 | `T-0501` |
| `T-0503` | `EPIC-503` | Full audit hash preimage, concurrency-safe sequencing & positive tamper-detection test | P1 | Phase 2 |
| `T-0504` | `EPIC-503` | Security denial audit logging & formula-safe CSV audit export | P1 | `T-0503` |

## 5. Dependencies
- Phase 4 completion approved (`APPROVE PHASE 5`).
- **Zero new npm dependencies** and **zero paid cloud services** required.

## 6. Files Expected to Change
- `src/server/types.ts` — Add `'revoked'` to `QueryRequestStatus` and revocation metadata types.
- `src/server/db/repository.ts` — Expand `computeCanonicalAuditHash()` preimage (`target_id`, `risk_level`, `rows_affected`, `metadata_json`) and add `revokeQueryRequest()` and `revokeAgent()` methods to `ControlPlaneRepository`.
- `src/server/store.ts` & `src/server/db/postgresStore.ts` — Implement `revokeQueryRequest()`, `revokeAgent()`, atomic lease consumption guard (blocking revoked/expired/already-consumed leases), and expanded audit hash verification.
- `migrations/0001_init.sql` & `infra/docker/init_rls.sql` — Allow `'revoked'` status on `query_requests` (`CHECK` constraint) and `revoked_at` column on `execution_leases` (preserving clean schema parity).
- `src/server/agentEngine.ts` — Add `disconnectAgent(agentId, code, reason)` on `AgentGateway` to forcibly terminate active WS sockets upon revocation and log WS auth/forged-result denials.
- `src/server/app.ts` — Add `POST /api/v1/approvals/:request_id/revoke`, `POST /api/v1/agents/:id/revoke`, security-denial audit event hooks, and formula-safe CSV export helper (`escapeCsvCell`).
- `src/lib/api.ts`, `src/components/ApprovalsView.tsx`, `src/components/TargetsAgentsView.tsx` — Wire Revoke buttons for authorized roles (`owner`/`admin`/`approver` for approvals, `owner`/`admin` for agents).
- `tests/phase5.governance.test.ts` (NEW) — Automated tests covering `GOV-REV-01`, `GOV-REV-02`, `GOV-LEASE-01`, `GOV-LEASE-02`, and `AUDIT-01`..`AUDIT-07`.

## 7. Technical Approach
1. **Revocation Enforcement (`T-0501`):** `revokeQueryRequest()` atomically updates `query_requests.status = 'revoked'` (only when `'pending'` or `'approved'`) and marks any associated unconsumed `execution_leases` as revoked (`consumed_at` / `revoked_at` set) inside a single transaction. `revokeAgent()` marks `agents.status = 'REVOKED'` and clears `token_hash`, then calls `gateway.disconnectAgent(agentId, 4001, 'Agent revoked')` so live sockets drop immediately and cannot re-authenticate.
2. **Race-Free Single-Use Leases (`T-0502`):** `consumeExecutionLease()` uses an atomic conditional update (`WHERE id = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now`) checking `changes === 1` (SQLite) / `RETURNING *` (PostgreSQL), plus in-flight per-lease lock in the Control Plane execute route so 10 concurrent requests produce strictly 1 execution and 9 `409 Conflict` rejections.
3. **Full-Field Audit Hash & Tamper Detection (`T-0503`):** `computeCanonicalAuditHash()` hashes `prev_hash|org_id|seq_num|actor_id|target_id|event_type|sql_normalized|risk_level|outcome|rows_affected|metadata_json|created_at`. Positive tamper tests directly mutate `rows_affected`, `risk_level`, `target_id`, and `metadata_json` in the test DB and assert `verifyAuditChain().valid === false` with exact `broken_at_seq`.
4. **Denial Logging & CSV Safety (`T-0504`):** Centralize security-denial audit emission on auth failure, RBAC/SoD `403`, lease replay/revocation `409`, rate-limit `429`, and invalid webhook signatures; sanitize CSV export cells by prefixing leading `=`, `+`, `-`, `@`, `\t`, `\r` characters with a single quote (`'`) before RFC-4180 quoting.

## 8. Security Risks During Implementation
- **TOCTOU Race on Simultaneous Execute + Revoke:** Mitigated by executing status transition and lease consumption inside atomic conditional SQL updates rather than read-then-write checks.
- **Audit Chain Breakage on Existing Seed Data:** Mitigated by keeping `computeCanonicalAuditHash()` shared between `appendAuditEvent()` and `verifyAuditChain()` so seeded and newly appended events use the exact same canonical v2 preimage.
- **Unauthorized Revocation:** Mitigated by enforcing RBAC (`approve_query` / `manage_org_and_policies` for approval revocation; `manage_agents_and_targets` for agent revocation) and strict `org_id` tenant scoping.

## 9. Acceptance Criteria
1. Revoking an approved query returns `200`, prevents subsequent execution with `409 APPROVAL_REVOKED`, and records an audit event (`GOV-REV-01`).
2. Revoking a connected agent immediately disconnects its active WS socket (`4001`), blocks re-authentication (`4001`), and records an audit event (`GOV-REV-02`).
3. 10 concurrent `POST /api/v1/queries/requests/:id/execute` calls for 1 approved request produce strictly `1` execution and `9` `409` conflicts (`GOV-LEASE-01`); expired leases return `410` (`GOV-LEASE-02`).
4. Mutating `target_id`, `risk_level`, `rows_affected`, or `metadata_json` on an audit row causes `verifyAuditChain()` to return `valid: false` with the exact `broken_at_seq` (`AUDIT-01`..`AUDIT-05`).
5. Security denials are recorded in `audit_events` (`AUDIT-06`), and CSV export neutralizes `=cmd|' /C calc'!A0` / `+SUM(...)` / `@SUM(...)` payloads (`AUDIT-07`).
6. `tsc --noEmit`, `vite build`, and all runnable Vitest suites pass with `0` regressions.

## 10. Test Strategy
- Author and execute `tests/phase5.governance.test.ts` live in AI Studio covering `GOV-REV-01..02`, `GOV-LEASE-01..02`, and `AUDIT-01..07` (including live WS revocation disconnect, 10-way concurrent `Promise.all` execute race test, direct SQLite tamper injection test, denial logging checks, and CSV formula injection checks).
- Re-run all Phase 1–4 regression suites and live HTTP server probes on port 3000.

## 11. Known Environment Limitations
- Live PostgreSQL 16 concurrency & `FORCE RLS` execution (`tests/pg.rls.test.ts`) and live PG 16 / MySQL 8 edge adapter tests (`tests/agent.adapters.test.ts`) remain skipped in AI Studio until executed on a Docker-enabled WSL2/CI host; Phase 5 PostgreSQL SQL updates (`postgresStore.ts`, `0001_init.sql`) will be statically verified alongside live SQLite repository & HTTP/WS tests in AI Studio.

## 12. Estimated Complexity
**Medium-High** (4 P1 tasks spanning REST revocation endpoints, live WS disconnect, atomic concurrency defense, expanded audit hash preimage + tamper verification, security denial logging, CSV sanitization, and UI revocation controls).
