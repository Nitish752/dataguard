# User Journeys — DataGuard

**Document ID:** PRD-002

## Journey 1: Tenant Onboarding & Outbound Agent Pairing (< 10 Minutes)
1. CTO signs up, creates Organization (`Acme Corp`), and selects `Starter` trial.
2. Platform Engineer creates a Workspace (`Production`) and registers a Database Target (`prod-pg-01`, PostgreSQL 16).
3. DataGuard generates a one-time agent pairing token and `docker run` snippet.
4. Engineer runs `dataguard-agent` in their VPC with a least-privilege read role + scoped write role (credentials stay in VPC env/Vault).
5. Agent connects outbound via WSS/HTTPS to DataGuard Control Plane; status turns `HEALTHY`; initial posture scan completes.

## Journey 2: Policy-Gated Production Hotfix (Human-Approved Workflow)
1. Backend Engineer needs to update 12 corrupted rows on `prod-pg-01`: `UPDATE orders SET status = 'refunded' WHERE id IN (...)`.
2. Engineer submits query + justification (`INC-402`) in DataGuard Web UI.
3. Deterministic SQL Risk Engine parses AST: classifies as `WRITE` (bounded `WHERE`, 1 table) -> Policy requires `1 Approver`.
4. Slack notification fires to `#db-approvals`. On-call DBA reviews SQL, risk breakdown, and ticket ID, and clicks **Approve (15-min TTL)**.
5. Agent executes query with `statement_timeout = 10000ms` inside a transaction, logs affected row count (12) and execution hash to immutable `audit_events`, and returns summary.
