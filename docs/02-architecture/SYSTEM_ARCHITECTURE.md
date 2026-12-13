# DataGuard — System Architecture

- **Document Status:** PROPOSED BASELINE (Pending ADR-001..006 Approval)
- **Owner:** Principal Software Architect
- **Last Verified:** 2026-12-12
- **Related Documents:** [CONTROL_PLANE.md](./CONTROL_PLANE.md) · [EXECUTION_PLANE.md](./EXECUTION_PLANE.md) · [DATA_FLOW.md](./DATA_FLOW.md) · [TRUST_BOUNDARIES.md](./TRUST_BOUNDARIES.md) · [THREAT_MODEL.md](./THREAT_MODEL.md) · [ADR-001](./ADR/ADR-001-CANONICAL-BACKEND-RUNTIME.md)

## 1. High-Level Target Architecture

```text
+---------------------------+        +-----------------------------------+
|   React / Vite Console    |        |   AI Agent / MCP Client (IDE/CLI) |
|   (Browser, Memory JWT)   |        |   (stdio or Streamable HTTP MCP)  |
+-------------+-------------+        +-----------------+-----------------+
              | HTTPS REST (Bearer JWT)                | Auth Token + Tenant Context
              v                                        v
+------------------------------------------------------------------------+
|                TypeScript / Express Control Plane (Node 22)            |
|  +-----------------------+          +-------------------------------+  |
|  |   REST API Adapter    |          |     Governed MCP Server       |  |
|  |   (/api/v1/*)         |          |     (@modelcontextprotocol)   |  |
|  +-----------+-----------+          +---------------+---------------+  |
|              |                                      |                  |
|              +------------------+-------------------+                  |
|                                 v                                      |
|  +------------------------------------------------------------------+  |
|  |           Shared Authoritative Security & Domain Services        |  |
|  |  * Auth & JWT Verifier (alg/iss/aud, revocation, DB recheck)     |  |
|  |  * 5-Role Deterministic RBAC Enforcer                            |  |
|  |  * Hardened SQL AST Risk & Policy Engine                         |  |
|  |  * Approval & Separation-of-Duties (SoD) Service                 |  |
|  |  * Cryptographic Execution Lease Service (HMAC-SHA256 / sql_hash)|  |
|  |  * Tamper-Evident Hash-Chained Audit Ledger Service              |  |
|  +--------------+-------------------------------+-------------------+  |
|                 |                               |                      |
|                 v                               v                      |
|  +-----------------------------+  +---------------------------------+  |
|  | Persistence Repository      |  | Outbound-Only WS Agent Gateway  |  |
|  | (PG 16 Pool + SET LOCAL RLS)|  | (/api/v1/agent/ws, Token Auth)  |  |
|  +--------------+--------------+  +----------------+----------------+  |
+-----------------|----------------------------------|-------------------+
                  | TLS (dataguard_app / NOBYPASSRLS)| WSS (Outbound-only from Agent)
                  v                                  ^
+----------------------------------+   +-------------|-------------------+
|  PostgreSQL 16 Control Plane DB  |   |  Customer Network / Edge Host   |
|  * FORCE ROW LEVEL SECURITY      |   |  +---------------------------+  |
|  * Append-only audit_events trig |   |  | Standalone dataguard-agent|  |
|  * No self-approval trigger      |   |  | * Verifies lease HMAC +   |  |
|  * Versioned SQL migrations      |   |  |   sha256(sql) + TTL/nonce |  |
+----------------------------------+   |  | * Local env/Vault DSNs    |  |
                                       |  | * dg_read / dg_write split|  |
                                       |  +-----+---------------+-----+  |
                                       |        |               |        |
                                       |        v               v        |
                                       |  +-----------+   +-----------+  |
                                       |  |PostgreSQL |   |   MySQL   |  |
                                       |  |  Target   |   |  Target   |  |
                                       |  +-----------+   +-----------+  |
                                       +---------------------------------+
```

## 2. Architectural Invariants
1. **Single Authoritative Control Plane (`ADR-001`):** TypeScript/Express (`src/server/`) is the sole canonical Control Plane runtime. Both REST and MCP adapters call the exact same domain/security services (`auth`, `rbac`, `sqlPolicyEngine`, `approvalService`, `leaseService`, `auditService`). Duplicate Python policy engines (`apps/api/app/sql_policy.py`) are retired rather than maintained in parallel.
2. **Defense-in-Depth Multi-Tenancy (`ADR-002`):** Every request binds `org_id` from a verified server-side session and executes inside a PostgreSQL transaction using `SET LOCAL app.current_tenant_id = $1` over the non-superuser `dataguard_app` (`NOBYPASSRLS`) role. All tenant-scoped tables enforce `FORCE ROW LEVEL SECURITY` failing closed to 0 rows when context is missing.
3. **Zero Raw Credential Custody in Control Plane:** Customer DB credentials exist solely in the customer edge agent's local environment (`DG_TARGET_<NAME>_READ_DSN`, `DG_TARGET_<NAME>_WRITE_DSN`). The Control Plane stores only logical target labels validated against SSRF and raw DSN patterns.
4. **End-to-End Cryptographic Execution Authorization (`ADR-003`):** Every executed query travels inside a signed, single-use, short-TTL execution lease covering `sql_sha256` (exact SQL bytes), `dialect`, `org_id`, `target_id`, `role_type`, `requester_id`, `approver_ids`, `nonce`, `timeout_ms`, `max_rows`, and `expires_at`.
5. **Strict Control-Plane vs. Execution-Plane Separation:** The Control Plane never opens direct TCP connections to customer databases. All queries and posture checks dispatch over authenticated outbound WebSocket tunnels initiated by `dataguard-agent`.

## 3. Baseline vs. Target Delta Summary
| Architectural Layer | Phase 0 Baseline | Target Architecture | Transition Phase |
|---|---|---|---|
| Control Plane API | `src/server/app.ts` + unused `apps/api/app/main.py` | Unified `src/server/` (REST + MCP + WS Gateway) | Phase 0 (`ADR-001`), Phase 6 |
| Persistence | `:memory:` `node:sqlite` (`src/server/store.ts`) | PostgreSQL 16 (`pg` pool + versioned migrations + `FORCE RLS`), with optional explicit `SANDBOX_SQLITE` mode for unit tests | Phase 2 |
| Edge Agent | In-process TS loop sharing 1 SQLite DB + Python 63L skeleton | Standalone Node/TS `dataguard-agent` CLI/container with real PG/MySQL drivers | Phase 1 (isolation), Phase 4 (standalone + real drivers) |
| AI Interface | None (only deterministic query explainer) | Governed MCP server (`@modelcontextprotocol/sdk`) with 5 controlled tools | Phase 6 |
| Observability | `safeLog` JSON stdout | Prometheus `/metrics` + OpenTelemetry traces + correlation IDs | Phase 8 |
