# DataGuard — Execution Plane Architecture

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Database Security Engineer
- **Last Verified:** 2026-12-12
- **Related Documents:** [SYSTEM_ARCHITECTURE.md](./SYSTEM_ARCHITECTURE.md) · [CONTROL_PLANE.md](./CONTROL_PLANE.md) · [ADR-004](./ADR/ADR-004-AGENT-AUTH-AND-TRANSPORT.md)

## 1. Execution Plane Purpose
The Execution Plane runs **inside the customer's network perimeter** (developer WSL2/Docker, VPC private subnet, or Kubernetes cluster). It consists of the standalone `dataguard-agent` process and local database adapters connecting to customer PostgreSQL and MySQL instances.

## 2. Security Principles
1. **Outbound-Only Network Connectivity:** `dataguard-agent` opens zero listening TCP ports. It initiates an outbound TLS WebSocket (`WSS`) connection to the Control Plane (`/api/v1/agent/ws`).
2. **Zero Credential Exfiltration:** Database DSNs live strictly in local environment variables or secret mounts (`DG_TARGET_<SLUG>_READ_DSN`, `DG_TARGET_<SLUG>_WRITE_DSN`). Credentials are never transmitted in WebSocket frames, error strings, or logs.
3. **Independent Lease Verification at the Edge:** Even if a compromised Control Plane transport or middlebox alters a message, `dataguard-agent` independently verifies:
   - HMAC-SHA256 signature (`timingSafeEqual`) over the canonical lease payload.
   - `sha256(payload.sql) === payload.sql_sha256` (exact SQL integrity).
   - `payload.org_id === agent.org_id` and `payload.agent_id === agent.id`.
   - `Date.now() < Date.parse(payload.expires_at)` (TTL enforcement).
   - `lease_id` and `nonce` not present in bounded single-use replay cache.
4. **Read/Write Role Separation (`dg_read` vs `dg_write`):**
   - `role_type === 'read'` connects exclusively using the target's `READ_DSN` (`dg_read` DB user with `SELECT`-only grants + `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY` on PG / read-only transaction on MySQL).
   - `role_type === 'write'` connects using `WRITE_DSN` (`dg_write` DB user) ONLY when accompanied by a valid approved execution lease.
5. **Native Database Guardrails:**
   - **PostgreSQL:** `SET LOCAL statement_timeout = '<timeout_ms>ms'`, `SET LOCAL lock_timeout = '<lock_timeout_ms>ms'`, cursor/row streaming capped at `max_rows` (never loading unbounded result sets into RAM).
   - **MySQL:** `SET SESSION max_execution_time = <timeout_ms>`, `SET SESSION innodb_lock_wait_timeout = <sec>`, streaming row fetch capped at `max_rows`.

## 3. Target Standalone Agent Architecture (Phase 4)
Per `ADR-001` and `ADR-004`, the standalone edge agent will be implemented as a lightweight TypeScript/Node package (`packages/agent/` or `src/agent/cli.ts`, runnable via `node` or Alpine container `<= 128 MB RSS`) sharing exact lease-verification types/schemas with the Control Plane, replacing both the unauthenticated in-process helper (`src/server/agentEngine.ts:552–607`) and the 63-line Python skeleton (`apps/agent/agent.py`).

## 4. Phase 1 Interim Sandbox Isolation (Before Phase 4)
Before real PostgreSQL/MySQL adapters are introduced in Phase 4, Phase 1 (`EPIC-104`) eliminates cross-tenant data leakage (`FND-004`) by instantiating strictly separate `CustomerTargetAdapter` instances keyed by `${org_id}:${target_id}` so mutations in Tenant A can never affect Tenant B, while clearly labeling sandbox SQLite execution as `DEMO_SANDBOX` rather than live PostgreSQL/MySQL.
