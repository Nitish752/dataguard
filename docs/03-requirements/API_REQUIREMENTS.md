# DataGuard — API & WebSocket Contract Requirements

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Full-Stack & Security Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [CONTROL_PLANE.md](../02-architecture/CONTROL_PLANE.md) · [ADR-004](../02-architecture/ADR/ADR-004-AGENT-AUTH-AND-TRANSPORT.md)

## 1. REST API Requirements (`/api/v1/*`)
| Req ID | Endpoint Group | Contract & Security Requirement | Target Phase |
|---|---|---|---|
| `API-REQ-001` | `GET /health`, `GET /metrics`, `/api/v1/auth/*` | `/health` reports real DB connectivity & live authenticated agent count; `/api/v1/auth/register` & `/login` enforce strict Zod validation + rate limiting; `/api/v1/auth/logout` revokes JWT `jti`; `/dev-personas` & `/dev-session` return `403` by default unless explicit non-prod opt-in (`ENABLE_DEV_PERSONAS=true`). | Phases 1, 7, 8 |
| `API-REQ-002` | `/api/v1/orgs/*`, `/api/v1/workspaces` | All responses strictly scoped to authenticated `session.org_id`; `admin`/`owner` required for mutations; live membership role rechecked on every request. | Phases 2, 7 |
| `API-REQ-003` | `/api/v1/agents/*`, `/api/v1/targets` | `POST /agents/pair-token` (`owner`/`admin`) returns single-use token; `POST /agents/:id/revoke` (`owner`/`admin`) revokes agent credential and closes active WS immediately; `POST /targets` enforces SSRF/DSN label validation and plan quota. | Phases 1, 5, 7 |
| `API-REQ-004` | `/api/v1/queries/*` | `POST /queries/evaluate` returns deterministic AST classification; `POST /queries/requests` creates request & executes only if `ALLOW`; `POST /queries/requests/:id/execute` requires authorized executor (requester or `admin`/`owner`), verifies `approved` non-revoked non-expired status, atomically allocates single-use lease, and dispatches over authenticated WS. | Phases 1, 3, 5 |
| `API-REQ-005` | `/api/v1/approvals/*` | `POST /approvals/:request_id/decide` enforces `approver`/`admin`/`owner` RBAC + `approver_id != requester_id`; `POST /approvals/:request_id/revoke` allows approver/admin/owner to revoke an unexecuted approval. | Phase 5 |
| `API-REQ-006` | `/api/v1/audit/*` | `GET /audit/events` enforces role visibility (`operator` sees own events; `auditor`/`approver`/`admin`/`owner` see tenant events); `GET /audit/verify` verifies full-field hash chain; `GET /audit/export` escapes CSV formula injection. | Phase 5, Phase 7 |
| `API-REQ-007` | `/api/v1/posture/*` | `POST /posture/scan` dispatches real read-only posture scan via edge agent for PG/MySQL and returns explicit status (`REAL`, `UNAVAILABLE`, `INTEGRATION_REQUIRED`) per check. | Phase 7 |
| `API-REQ-008` | `/api/v1/billing/*` | `POST /billing/checkout` restricted to `owner` (explicitly marked sandbox when Stripe keys absent); `POST /billing/webhooks/stripe` verifies raw-body `Stripe-Signature` HMAC-SHA256 before parsing/applying idempotent event. | Phase 1 |
| `API-REQ-009` | Error Envelope & Correlation | Every error response returns `{ error: string, code: string, request_id: string }` with zero stack traces, zero SQL credentials, and `X-Request-Id` header echoed. | Phase 8 |

## 2. Outbound WebSocket Agent Protocol (`/api/v1/agent/ws`)
| Frame Direction | `type` | Required Fields | Security Validation |
|---|---|---|---|
| Agent → CP | `pair` | `pairing_token`, `version` | Verify `sha256(pairing_token)` unused & unexpired; mint `agent_secret`, persist `sha256(agent_secret)` in `agents.token_hash` |
| CP → Agent | `paired` | `agent_id`, `org_id`, `agent_secret`, `status` | Sent once over TLS/WSS |
| Agent → CP | `auth` | `agent_id`, `agent_secret`, `version` | Verify `timingSafeEqual(sha256(agent_secret), agents.token_hash)` & `status !== 'REVOKED'`; close `4001` on failure |
| Agent → CP | `heartbeat` | `agent_id`, `ts` | Requires authenticated `boundAgentId === agent_id`; updates `last_heartbeat_at` |
| CP → Agent | `execute_lease` | `lease: { payload, signature }` | Dispatched only to authenticated socket matching target's `agent_id` & `org_id` |
| Agent → CP | `execution_result` | `lease_id`, `result` | Accepted ONLY if `pendingDispatches.get(lease_id)?.agent_id === boundAgentId` |
| CP → Agent | `posture_scan` | `scan_id`, `target_id`, `engine` | Read-only catalog scan dispatched to authenticated agent (Phase 7) |
