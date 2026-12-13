# ADR-004: Outbound Edge Agent Authentication, Binding & Transport Contract

- **Status:** PROPOSED (Required for Phase 1 & Phase 4)
- **Date:** 2026-12-12
- **Deciders:** Project Owner, Application Security Lead
- **Linked Findings:** `FND-001`, `FND-004`, `FND-015`

## Context
`AgentGateway` (`src/server/agentEngine.ts:472–493`) accepts `{ type: "register_existing", agent_id }` with **zero authentication**, overwrites `connectedAgents.set(agent_id, ws)`, accepts `execution_result` for any `lease_id` from any socket regardless of `boundAgentId`, and silently falls back to executing leases in-process (`:539–540`) when an agent is disconnected.

## Decision
1. **Two-Stage Cryptographic Agent Authentication:**
   - **Initial Pairing (`type: "pair"`):** Agent submits single-use, short-TTL `pairing_token` (`dg_pair_*`). Control Plane verifies `sha256(pairing_token)` against `pairing_tokens`, atomically marks token used, mints a 256-bit persistent `agent_secret` (`dg_agent_*`), stores `sha256(agent_secret)` in `agents.token_hash`, and returns `{ type: "paired", agent_id, org_id, agent_secret }` once over TLS/WSS.
   - **Authenticated Reconnect (`type: "auth"` — replaces unauthenticated `register_existing`):** Agent presents `{ agent_id, agent_secret, version }`. Control Plane fetches `agents` row, rejects if `status === 'REVOKED'` or if `timingSafeEqual(sha256(agent_secret), token_hash)` fails, closing socket immediately with WS code `4001`.
2. **Strict Dispatch & Result Binding:**
   - `pendingDispatches` stores `{ lease_id, agent_id, org_id, resolve, timer }`.
   - On `execution_result`, Gateway requires `boundAgentId !== null && pending.agent_id === boundAgentId` and ignores/logs any forged frame from another socket.
3. **Fail-Closed Offline Handling:**
   - Remove the silent in-process fallback from production dispatch (`dispatchLease()`). If the target's agent is disconnected or revoked, return HTTP `503` (`AGENT_OFFLINE` / `AGENT_REVOKED`) and log an audit failure event. Unit tests that do not spin up a WebSocket must explicitly inject a test transport mock rather than relying on a hidden production fallback.
4. **Resilience (Phase 4 & Phase 8):**
   - Agent implements exponential backoff with jitter (`1s → 30s`) on disconnect; Gateway marks agents `OFFLINE` if no heartbeat arrives within `45s` (`3 × 15s` interval) and enforces TLS (`wss://`) in production (`NODE_ENV=production`).

## Consequences
- **Positive:** Eliminates agent hijacking, result spoofing, and silent Control-Plane execution bypass (`FND-001`).
- **Breaking Change (Internal):** `startLocalOutboundAgent` in `server.ts` will authenticate with seeded dev-only agent credentials (bound to `agents.token_hash`) rather than unauthenticated `register_existing`.
