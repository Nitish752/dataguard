# DataGuard — Functional Requirements

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Product & Systems Architecture
- **Last Verified:** 2026-12-12
- **Traceability:** Mapped in [TEST_TRACEABILITY_MATRIX.md](../06-testing/TEST_TRACEABILITY_MATRIX.md)

| Req ID | Domain | Requirement Statement | Baseline Status | Target Phase |
|---|---|---|---|---|
| `FUNC-REQ-001` | Multi-Tenancy | Organizations, workspaces (`prod`, `staging`, `dev`), users, and memberships persist across server restarts in PostgreSQL 16. | PARTIAL (volatile `:memory:`) | Phase 2 |
| `FUNC-REQ-002` | Agent Management | Admins can generate single-use, TTL-bounded agent pairing tokens, pair outbound agents over WSS, inspect agent heartbeat health, and revoke compromised agents. | PARTIAL (no auth reconnect, no revoke) | Phase 1, Phase 4, Phase 5 |
| `FUNC-REQ-003` | Target Registration | Admins register logical database targets (`postgres`, `mysql`, plus explicit unsupported labels for others) bound to a workspace and agent without ever supplying raw DSNs or credentials to the Control Plane. | PARTIAL | Phase 1, Phase 4 |
| `FUNC-REQ-004` | SQL Risk Evaluation | Operators/agents can evaluate SQL deterministically before execution, receiving risk tier (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), policy decision (`ALLOW`, `REQUIRE_APPROVAL`, `BLOCK`), triggered rule codes, and normalized SQL. | PARTIAL (`FND-007`) | Phase 3 |
| `FUNC-REQ-005` | Approval Workflow & SoD | Queries requiring approval enter `pending` state with justification; independent approvers (`approver_id != requester_id`) can approve, reject, or revoke approvals prior to execution. | PARTIAL (no revocation) | Phase 5 |
| `FUNC-REQ-006` | Execution Lease Lifecycle | Approved requests execute via a signed, single-use, TTL-bounded execution lease; re-execution, expired leases, or revoked approvals fail deterministically with HTTP `409`/`410`. | BROKEN (`FND-002`) | Phase 1, Phase 5 |
| `FUNC-REQ-007` | Real Database Execution | Standalone `dataguard-agent` executes approved/safe SQL against real PostgreSQL and MySQL instances using separate `dg_read` and `dg_write` roles, enforcing native timeouts and `max_rows`. | MISSING (`FND-008`) | Phase 4 |
| `FUNC-REQ-008` | Governed MCP Interface | Authorized AI clients connect via MCP (`stdio` / Streamable HTTP) and invoke 5 governed tools (`list_targets`, `evaluate_sql`, `submit_query_request`, `get_request_status`, `execute_approved_lease`) without bypassing any policy or approval check. | MISSING (`FND-011`) | Phase 6 |
| `FUNC-REQ-009` | Audit Ledger & Export | Auditors and authorized roles inspect per-tenant hash-chained audit events, verify cryptographic chain integrity, and export CSV (formula-safe) or JSON bundles. | PARTIAL (`FND-010`) | Phase 5 |
| `FUNC-REQ-010` | Security Posture Scanning | Admins run read-only catalog posture scans against PostgreSQL and MySQL targets (e.g., TLS/SSL status, superuser count, public schema grants, password encryption); unavailable or unsupported checks are explicitly labeled `UNAVAILABLE` / `INTEGRATION_REQUIRED`. | SIMULATED (`FND-014`) | Phase 7 |
| `FUNC-REQ-011` | Production Auth UI | Frontend automatically presents a real Login/Register workflow when dev persona mode is disabled (`403 DEV_MODE_DISABLED`), keeping Bearer JWT strictly in memory. | MISSING (`FND-005`) | Phase 1 |
| `FUNC-REQ-012` | Subscription & Billing | Owners manage subscription plans and receive idempotent, cryptographically verified Stripe webhooks enforcing plan connection/user quotas. | BROKEN (`FND-003`) | Phase 1 |
