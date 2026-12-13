# DataGuard — Trust Boundaries

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Application Security Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [SYSTEM_ARCHITECTURE.md](./SYSTEM_ARCHITECTURE.md) · [THREAT_MODEL.md](./THREAT_MODEL.md) · [SECURITY_REQUIREMENTS.md](../03-requirements/SECURITY_REQUIREMENTS.md)

## 1. Defined Trust Boundaries

| Boundary ID | Crossing | Untrusted Side | Trusted Side | Mandatory Controls |
|---|---|---|---|---|
| `TB-01` | Browser / REST Client → Control Plane | React SPA, curl, third-party HTTP clients | Express Control Plane | HTTPS/TLS, Bearer JWT (`alg`/`iss`/`aud`/expiry/revocation), Zod schema validation, rate limiting, CSRF-free header auth (no cookies), `CSP`/`HSTS`/`nosniff` |
| `TB-02` | AI Agent / LLM → MCP Server | LLM prompt outputs, tool arguments, indirect prompt injection from DB rows | Governed MCP Server (`src/mcp/`) | Scoped Bearer/API auth bound to `(user_id, org_id, role)`, exact same RBAC/AST/approval/lease services as REST, strict row/byte output caps, read-only default, zero direct unapproved writes |
| `TB-03` | Webhook Sender → Billing Endpoint | Public Internet POSTs to `/api/v1/billing/webhooks/stripe` | Control Plane Billing Handler | Raw-body `Stripe-Signature` HMAC-SHA256 verification, replay timestamp window (`<= 300s`), idempotent `stripe_webhook_events` table, fail-closed when secret unset |
| `TB-04` | Edge Agent ↔ Control Plane WebSocket | Internet/VPC WSS connections to `/api/v1/agent/ws` | Agent Gateway & Standalone Agent | Mutual cryptographic trust: Control Plane verifies one-time pairing token or persistent `agent_secret` (`sha256` + `timingSafeEqual`) and binds `pendingDispatches` to `(agent_id, org_id)`; Agent independently verifies HMAC lease signature, `sql_sha256`, TTL, and nonce |
| `TB-05` | Control Plane → PostgreSQL 16 DB | Application queries on shared multi-tenant DB | PostgreSQL 16 Engine | Non-superuser `dataguard_app` (`NOBYPASSRLS`), `FORCE ROW LEVEL SECURITY` on all tenant tables, `SET LOCAL app.current_tenant_id` inside transactions, DB triggers (`trg_no_self_approval`, `trg_audit_events_immutable`), parameterized queries only |
| `TB-06` | Edge Agent → Customer Database | Lease SQL payload | Customer PostgreSQL / MySQL | Separate `dg_read` (read-only) and `dg_write` DB roles, native `statement_timeout` & `lock_timeout`, streaming `max_rows` cap, TLS (`verify-full`/`verify-ca`/`require`), zero DSN leakage back to Control Plane |
| `TB-07` | Tenant A ↔ Tenant B | Any user, agent, or MCP client in Org A | Data, agents, targets, and leases of Org B | PostgreSQL `FORCE RLS`, per-tenant `agent_id`/`target_id` ownership checks, isolated data-plane adapters/connections, independent per-tenant audit hash chains |

## 2. Explicit Untrusted Inputs
The following inputs are **always treated as untrusted**:
- User-supplied or LLM-generated SQL strings (even after evaluation; re-verified via `sql_sha256`).
- Target `host_label`, webhook payloads, HTTP headers, WebSocket frames, and `execution_result` messages.
- Database query result rows returned to MCP clients (potential indirect prompt injection vector).
- Frontend-supplied `org_id`, `role`, or `approver_id` fields (must always be derived from verified server session, never trusted from request body).
