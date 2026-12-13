# DataGuard — Control Plane Architecture

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Principal Software Architect
- **Last Verified:** 2026-12-12
- **Related Documents:** [SYSTEM_ARCHITECTURE.md](./SYSTEM_ARCHITECTURE.md) · [EXECUTION_PLANE.md](./EXECUTION_PLANE.md) · [API_REQUIREMENTS.md](../03-requirements/API_REQUIREMENTS.md) · [MCP_REQUIREMENTS.md](../03-requirements/MCP_REQUIREMENTS.md)

## 1. Control Plane Responsibilities
The Control Plane (`src/server/` + `src/mcp/`) is the **sole trusted authority** for authentication, multi-tenant authorization, SQL risk classification, human approval state transitions, lease signing, agent authentication, and tamper-evident audit logging.

## 2. Internal Service Decomposition
To prevent business/security logic duplication between REST (`src/server/app.ts`) and MCP (`src/mcp/server.ts`), services are organized into explicit internal modules:

| Module | Current File(s) | Target Responsibility |
|---|---|---|
| Identity & Crypto | `src/server/security.ts` | `scrypt` password verification, hardened JWT (`alg`/`iss`/`aud`/revocation), HMAC-SHA256 lease signing (`sql_sha256` + `nonce` + `key_id`), Stripe webhook HMAC verification, SSRF/DSN validator, log scrubber, bounded rate limiter |
| SQL Policy Engine | `src/server/sqlPolicyEngine.ts` | Deterministic AST parser, tautology & dangerous-function detector, PostgreSQL `$$` dollar-quote handler, SQL literal normalizer, fail-closed multi-statement/error classification, deterministic query explainer |
| Persistence Repository | `src/server/store.ts` → `src/server/repositories/` (Phase 2) | Dual interface (`ControlPlaneStore`) backed by PostgreSQL 16 (`pg` pool + `SET LOCAL app.current_tenant_id`) in production/integration, and isolated in-memory store strictly for fast unit tests |
| Agent Gateway | `src/server/agentEngine.ts` → `src/server/gateway/` (Phase 4) | Authenticated WSS endpoint (`/api/v1/agent/ws`), one-time pairing token exchange, persistent agent credential `token_hash` verification, `(agent_id, org_id)` dispatch correlation, heartbeat timeout tracking |
| REST API Adapter | `src/server/app.ts` | Express HTTP routes, Zod validation, security headers (`CSP`, `HSTS`, `nosniff`), role middleware, error envelope normalization |
| Governed MCP Adapter | `src/mcp/server.ts` (Phase 6) | `@modelcontextprotocol/sdk` server exposing 5 governed tools calling the exact same domain services as REST |
| Observability Layer | `src/server/telemetry.ts` (Phase 8) | Request/trace correlation IDs, Prometheus `/metrics` registry, OpenTelemetry span instrumentation |

## 3. Shared Security Enforcement Invariants
Every REST route and MCP tool invocation MUST traverse this ordered pipeline before touching tenant data or dispatching work:
1. **Rate Limit Check** (per IP / per actor / per tenant).
2. **Authentication** (verified Bearer JWT or scoped MCP API token; fail-closed on missing/invalid/expired/revoked credentials).
3. **Live Membership & Role Resolution** (verify user membership in `org_id` is still active and current role authorizes the requested action; Phase 7).
4. **Tenant Context Binding** (all DB operations execute inside a transaction with `SET LOCAL app.current_tenant_id = $org_id`).
5. **Deterministic Policy & SoD Validation** (AST risk classification; `requester_id != approver_id`; active policy & subscription limits).
6. **Audit Emission** (record both successful actions and security denials into the per-tenant hash-chained `audit_events` ledger).
