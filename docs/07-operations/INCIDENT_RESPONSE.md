# DataGuard — Security Incident Response Runbook

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Application Security & Operations Lead
- **Last Verified:** 2026-12-12

## 1. Incident Classification & Immediate Containment
| Scenario | Severity | Immediate Containment Actions |
|---|---|---|
| **Compromised Edge Agent Host / Stolen `agent_secret`** | SEV-1 | 1. Invoke `POST /api/v1/agents/:id/revoke` (closes active WSS immediately and blocks reconnect with `4001`). 2. Rotate local `dg_read`/`dg_write` passwords on customer DB. 3. Audit all `audit_events` for that `target_id` / `agent_id`. |
| **Compromised User JWT / MCP Token** | SEV-1 | 1. Revoke token (`POST /api/v1/auth/logout` / admin revocation). 2. Rotate `JWT_SECRET` if signing key exposure is suspected (invalidates all sessions immediately). 3. Inspect `audit_events` for `actor_id` and `channel: "mcp"`. |
| **Suspected `LEASE_SIGNING_SECRET` Exposure** | SEV-1 | 1. Rotate `LEASE_SIGNING_SECRET` and increment `LEASE_KEY_ID` on Control Plane and all edge agents. 2. Revoke all pending/unexecuted approvals (`POST /api/v1/approvals/:id/revoke`). |
| **Suspected Cross-Tenant Exposure / RLS Failure** | SEV-1 | 1. Immediately halt public ingress / place API in maintenance mode. 2. Inspect `pg_roles` (`rolbypassrls`), `pg_class` (`relforcerowsecurity`), and application query logs. 3. Preserve immutable `audit_events` snapshot for forensics. |
| **Audit Chain Verification Failure (`verifyAuditChain` false)** | SEV-1 | 1. Snapshot PostgreSQL database immediately for forensic preservation. 2. Identify first broken `seq_num` per `org_id`. 3. Escalate to security owner and compare against off-host backup snapshots. |

## 2. Post-Incident Requirements
- Record every incident as a defect in `docs/09-project-management/DEFECT_REGISTER.md`.
- Add a permanent automated regression test in `tests/` before closing the incident.
- Update `docs/02-architecture/THREAT_MODEL.md` and `docs/01-audit/SECURITY_RISK_REGISTER.md`.
