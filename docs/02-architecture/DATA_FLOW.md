# DataGuard — End-to-End Data Flows

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Principal Software Architect
- **Last Verified:** 2026-12-12
- **Related Documents:** [SYSTEM_ARCHITECTURE.md](./SYSTEM_ARCHITECTURE.md) · [TRUST_BOUNDARIES.md](./TRUST_BOUNDARIES.md) · [ADR-003](./ADR/ADR-003-EXECUTION-LEASE-CRYPTOGRAPHY.md)

## 1. Agent Pairing & Authenticated Reconnection Flow (Target Phase 1 / Phase 4)
```text
Admin (REST)                Control Plane                     dataguard-agent (Customer Perimeter)
  |                               |                                            |
  |--POST /agents/pair-token----->|                                            |
  |<-{ pairing_token (1-use) }----|                                            |
  |                               |                                            |
  | (Out-of-band env var)         |<---WSS /api/v1/agent/ws--------------------|
  |                               |<---{ type:"pair", pairing_token }----------|
  |                               |--verify token_hash, mint agent_secret----->|
  |                               |--store sha256(agent_secret) in agents----->|
  |                               |---{ type:"paired", agent_id, agent_secret }|
  |                               |                                            |
  | [On Reconnect]                |<---WSS /api/v1/agent/ws--------------------|
  |                               |<---{ type:"auth", agent_id, agent_secret }-|
  |                               |--timingSafeEqual(sha256(secret), db_hash)->|
  |                               |--reject 4001 on mismatch / revoked-------->|
  |                               |---{ type:"authenticated", agent_id }------>|
```

## 2. Governed Write / DDL Execution Flow (REST or MCP)
```text
Operator or MCP Client      Control Plane                      Approver (Human)          dataguard-agent        Customer DB
  |                               |                                   |                         |                    |
  |--submit_query_request-------->|                                   |                         |                    |
  |                               |--1. Auth + RBAC + Rate Limit      |                         |                    |
  |                               |--2. AST Policy Classify (MEDIUM+) |                         |                    |
  |                               |--3. Persist request (PENDING)     |                         |                    |
  |                               |--4. Append Audit (REQ_CREATED)    |                         |                    |
  |<-{ request_id, PENDING }------|                                   |                         |                    |
  |                               |                                   |                         |                    |
  |                               |<--POST /approvals/:id/decide------|                         |                    |
  |                               |--5. Check RBAC + SoD (DB trigger) |                         |                    |
  |                               |--6. Mark APPROVED + Audit         |                         |                    |
  |                               |---{ status: APPROVED }----------->|                         |                    |
  |                               |                                   |                         |                    |
  |--execute_approved_lease------>|                                   |                         |                    |
  |                               |--7. Verify request APPROVED,      |                         |                    |
  |                               |     not revoked/expired, caller   |                         |                    |
  |                               |     authorized                    |                         |                    |
  |                               |--8. Atomically consume lease slot |                         |                    |
  |                               |--9. Sign HMAC lease (sql_sha256)  |                         |                    |
  |                               |---WSS { execute_lease, lease }----------------------------->|                    |
  |                               |                                   |                         |--10. Verify HMAC,  |
  |                               |                                   |                         |  sql_sha256, TTL,  |
  |                               |                                   |                         |  nonce, org/agent  |
  |                               |                                   |                         |--11. Execute via-->|
  |                               |                                   |                         |  dg_write+timeout  |
  |                               |                                   |                         |<--rows/affected----|
  |                               |<--WSS { execution_result, lease_id, boundAgentId }----------|                    |
  |                               |--12. Append Audit (EXECUTED)      |                         |                    |
  |<-{ rows, rows_affected }------|                                   |                         |                    |
```

## 3. Security Denial Audit Flow (Phase 5)
Any failed login, invalid JWT, 403 RBAC denial, 403 SoD self-approval attempt, 409 lease replay, invalid Stripe signature, or 429 rate-limit burst appends a structured denial event (when tenant context is known, into per-tenant `audit_events`; when unauthenticated/pre-tenant, into structured scrubbed security logs + security telemetry counters).
