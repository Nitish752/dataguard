# Phase 8 Implementation Specification — Reliability & Observability

- **Phase:** Phase 8 — Reliability & Observability
- **Epics:** `EPIC-801` (Supply Chain, Build & Security Headers), `EPIC-802` (Memory Bounds, Liveness & Graceful Shutdown), `EPIC-803` (Prometheus Metrics, OpenTelemetry & Request Correlation)
- **Tasks:** `T-0801`, `T-0802`, `T-0803`
- **Status:** **READY FOR OWNER APPROVAL (`APPROVE PHASE 8`)**
- **Addresses Findings:** `FND-009` (remaining CVE upgrades), `FND-010` (remaining lockfile/CI/cache hygiene), `FND-015` (remaining observability), `DEF-009`, `DEF-010`, `DEF-012`

---

## 1. Scope & Task Breakdown

### `T-0801` (`EPIC-801`) — Patch CVEs, Unify Lockfile/CI & Add Security Headers
- Upgrade vulnerable dependencies (`zod`, `vitest`, `@vitest/mocker`, `tinypool`) and re-run `npm audit` / `bun audit` verifying **0 Critical and 0 High** runtime advisories.
- Align lockfile & Docker/CI build commands (`package-lock.json` or `bun.lock` per `ADR-006`) across `infra/docker/Dockerfile.web`, `infra/docker/Dockerfile.agent`, and `.github/workflows/ci.yml`.
- Add strict HTTP security headers middleware (`Content-Security-Policy`, `Strict-Transport-Security` when HTTPS/prod, `X-Frame-Options: DENY`, `Permissions-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`).
- Optimize Vite chunk splitting (`vite.config.ts`) to eliminate the `>500 kB` bundle warning (`DEF-012`).

### `T-0802` (`EPIC-802`) — Bounded Caches, Heartbeat Timeout & Graceful Shutdown
- Bound `SlidingWindowRateLimiter` key maps with automatic expired-window pruning + hard `maxKeys` cap so brute-force random-key floods cannot grow heap memory unboundedly.
- Bound `AgentGateway` `pendingDispatches` / `pendingPostureScans` and `startLocalOutboundAgent` consumed-lease cache via `BoundedReplayCache`.
- Add periodic agent liveness sweep marking connected or silent agents `OFFLINE` if no heartbeat is received within `45s` (`AGENT_HEARTBEAT_TIMEOUT_MS`), closing stale WebSockets cleanly.
- Verify graceful `SIGTERM` / `SIGINT` drain in `server.ts` closing HTTP server, WebSocket gateway, local agents, and repository DB pool cleanly.

### `T-0803` (`EPIC-803`) — Prometheus `/metrics`, OpenTelemetry Spans & Correlation IDs
- Add `src/server/telemetry.ts`:
  - `X-Request-Id` middleware (accepts sanitized inbound UUID/alphanumeric correlation ID or generates `crypto.randomUUID()`, attaches to response header, structured `safeLog`, WS `execute_lease` frames, and audit metadata).
  - Lightweight dependency-free (or minimal `prom-client`) Prometheus text exposition endpoint at `GET /metrics` exposing HTTP request latency histograms/counts, SQL policy decisions by `risk_level`/`decision`, execution lease successes/failures, active WebSocket edge agents, and rate-limit denials.
  - Structured OpenTelemetry-compatible trace/span propagation (`traceparent` / span attributes) across REST -> Policy Engine -> WS Agent Dispatch -> Audit Ledger (with optional OTLP export configured strictly via env var `OTEL_EXPORTER_OTLP_ENDPOINT`, disabled by default so zero external network calls occur).

---

## 2. Acceptance Criteria & Verification Tests
- `OPS-BUILD-01`: `0` Critical/High runtime CVEs verified via audit CLI; `vite build` produces zero `>500 kB` chunk warnings.
- `OPS-BUILD-02`: Security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` in prod) verified on HTTP responses.
- `OPS-REL-01`: Stress loop (`10,000+` unique keys) proves `SlidingWindowRateLimiter` map size stays strictly bounded below configured ceiling.
- `OPS-REL-02`: Silent agent heartbeat sweep evicts/marks stale agent `OFFLINE` after configurable timeout.
- `OPS-REL-03`: Graceful shutdown closes HTTP/WS/repository cleanly with zero leaked timers.
- `OPS-OBS-01..03`: `GET /metrics` returns valid Prometheus exposition text format (`text/plain; version=0.0.4`); `X-Request-Id` correlates across HTTP response header, WS frame, and audit event metadata; telemetry spans record key operation durations without leaking secrets.

---

## 3. Out-of-Scope Boundaries
- No Playwright E2E tests or WSL2 load benchmarks (Phase 9).
- No production deployment or paid cloud services (Phase 10; cost remains `$0.00`).
