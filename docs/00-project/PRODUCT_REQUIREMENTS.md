# DataGuard — Product Requirements Summary

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Product & Principal Architecture
- **Last Verified:** 2026-12-12
- **Detailed Specs:** [FUNCTIONAL_REQUIREMENTS.md](../03-requirements/FUNCTIONAL_REQUIREMENTS.md) · [SECURITY_REQUIREMENTS.md](../03-requirements/SECURITY_REQUIREMENTS.md) · [MCP_REQUIREMENTS.md](../03-requirements/MCP_REQUIREMENTS.md)

## 1. Target Personas
| Persona | Role | Primary Workflows |
|---|---|---|
| Organization Owner | `owner` | Tenant setup, billing & subscription plans, member/role governance, full audit visibility |
| Platform / Security Admin | `admin` | Workspace/agent/target onboarding, SQL policy configuration, posture scan execution, agent revocation |
| Change Approver / DBA Lead | `approver` | Reviewing pending write/DDL query requests, enforcing ticket justification, approving/rejecting/revoking |
| Database Operator / Engineer | `operator` | Evaluating SQL risk, executing approved/safe reads, submitting write/DDL requests, viewing own audit trail |
| Compliance Auditor | `auditor` | Read-only verification of tamper-evident audit chains, CSV/JSON audit exports, posture inspection |
| Authorized AI Agent (via MCP) | Scoped to delegating user/service role | Target discovery, deterministic SQL risk evaluation, approval request submission, executing human-approved leases |

## 2. Product Pillars
1. **Zero Raw Credential Custody in Control Plane:** Customer database DSNs, passwords, and TLS client certs stay exclusively inside the customer-hosted edge agent perimeter.
2. **Deterministic Security Authority:** Every SQL allow/require-approval/block decision, RBAC check, tenant boundary, and lease verification runs in deterministic server/agent code — never delegated to an LLM.
3. **Human-in-the-Loop Governance for High-Risk Operations:** All `BOUNDED_WRITE`, `DDL_PRIVILEGE`, and overrideable `CRITICAL` queries require independent human approval (`requester_id != approver_id`) and execute under a single-use, short-TTL, cryptographically signed lease bound to the exact SQL statement.
4. **Unified Control Plane for Humans and AI Agents:** Both the React web console (REST API) and AI coding/ops agents (MCP Server) pass through identical authentication, tenant isolation, RBAC, AST policy, approval, lease, and audit services.
5. **Honest Status Representation:** The UI and APIs explicitly label `IMPLEMENTED`, `SIMULATED`, `INTEGRATION_REQUIRED`, `UNAVAILABLE`, or `FAILED` states and never fabricate live database posture or execution results.

## 3. Existing Frontend Workflows (Preserved & Extended)
The existing React/Vite console (`src/App.tsx`, `src/components/*`) provides 7 operational views:
- `OverviewView`: Tenant summary, active agents, pending approvals, audit integrity badge.
- `SqlWorkbenchView`: Deterministic SQL risk evaluation, request submission, safe query execution, deterministic query explainer.
- `ApprovalsView`: Pending/historical approval queue with SoD enforcement and lease execution.
- `TargetsAgentsView`: Pairing token generation, agent status, SSRF-safe target registration.
- `AuditLedgerView`: Hash-chained audit event explorer, chain verification, CSV/JSON export.
- `PostureView`: Security posture findings (currently `SIMULATED` — to be replaced with real read-only catalog checks in Phase 7).
- `PoliciesBillingView`: Workspace SQL policy controls and sandbox billing/plan limits.

Planned additive UI workflows across Phases 1–8: Production Login/Register fallback screen (Phase 1), Approval/Agent Revocation controls (Phase 5), MCP Configuration & Token Management view (Phase 6), and System Health / Metrics indicators backed by real server state (Phase 8).
