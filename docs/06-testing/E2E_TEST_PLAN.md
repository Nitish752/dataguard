# DataGuard — End-to-End (E2E) Test Plan

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** QA & Frontend Engineering Lead
- **Last Verified:** 2026-12-12
- **Target Phase:** Phase 9 (`EPIC-902`)

## 1. Tooling & Execution Environment
- **Framework:** Playwright (`@playwright/test`, Chromium headless) installed in Phase 9.
- **Execution Host:** WSL2 Ubuntu or GitHub Actions CI against running Control Plane + PostgreSQL 16 + standalone Edge Agent (memory-capped sequential workers `--workers=1` to fit 8 GB RAM host).

## 2. Mandatory E2E Scenarios
| Test ID | User Journey | Steps & Verification Assertions |
|---|---|---|
| `E2E-01` | Production Login & Logout | Boot with dev personas disabled; confirm Login screen renders automatically (no broken blank state); sign in as `operator`; verify Bearer JWT is NOT in `localStorage`/`sessionStorage`; log out and confirm protected endpoints return `401`. |
| `E2E-02` | SQL Workbench Evaluation & Safe Read | Navigate to SQL Workbench; evaluate `DELETE FROM payments` → verify `CRITICAL / BLOCK` banner; evaluate `SELECT id, status FROM invoices LIMIT 5` → execute and render real returned rows. |
| `E2E-03` | Human-in-the-Loop Approval & SoD | Submit `UPDATE invoices SET status = 'paid' WHERE id = 1` as `operator`; verify self-approval is blocked; log in as `approver`, approve request, then execute approved lease and verify `rows_affected = 1`. |
| `E2E-04` | Approval & Agent Revocation | Approve a second request, then revoke approval before execution → confirm execution fails with revoked error; revoke an agent as `admin` → confirm status turns `REVOKED` and dispatch fails. |
| `E2E-05` | Audit Ledger Integrity & Safe CSV Export | Log in as `auditor`; inspect recorded execution & denial events; click **Verify Chain** and assert cryptographic verification badge reports `VALID`; download CSV export and confirm formula-prefixed strings are escaped. |
| `E2E-06` | Governed MCP Configuration View | Open MCP Configuration view; verify server endpoint URL, 5 governed tool definitions, and scoped token generation/revocation instructions reflect live backend state. |
| `E2E-07` | Real Database Posture & Honest Status Labels | Run posture scan on PostgreSQL target → confirm real checks display `REAL` provenance; inspect unsupported engine target → confirm explicit `INTEGRATION_REQUIRED` label (zero fake pass badges). |
