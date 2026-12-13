# DataGuard — Non-Functional Requirements

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Reliability & DevOps Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [PERFORMANCE_TEST_PLAN.md](../06-testing/PERFORMANCE_TEST_PLAN.md) · [LOCAL_DEVELOPMENT.md](../07-operations/LOCAL_DEVELOPMENT.md)

| Req ID | Category | Requirement Statement | Measurement / Verification | Target Phase |
|---|---|---|---|---|
| `NFR-001` | Maintainability | Single canonical Control Plane runtime (`TypeScript / Express`) with zero duplicated SQL policy or lease verification logic across languages (`ADR-001`). | Codebase review & CI verification | Phase 0 / Phase 2 / Phase 4 |
| `NFR-002` | Performance | Control Plane API p95 latency <= `150 ms` under baseline concurrent load (excluding external customer DB execution time). | Phase 9 automated load benchmark on documented hardware | Phase 9 |
| `NFR-003` | Resource Bounds | Full local Docker Compose stack runs within `<= 2.5 GB` total RSS on an 8 GB RAM WSL2 Ubuntu laptop (Intel Core i3-1125G4). All in-memory caches (replay cache, rate limiter, pending dispatches) enforce bounded size + TTL eviction. | `docker stats` measurement + memory-bound unit tests | Phase 8 / Phase 9 |
| `NFR-004` | Reliability & Recovery | Edge agent reconnects automatically with exponential backoff + jitter after network drops; Control Plane marks silent agents `OFFLINE` after heartbeat timeout (`45s`) and shuts down gracefully on `SIGTERM`/`SIGINT`. | Fault-injection reconnect & shutdown tests | Phase 4 / Phase 8 |
| `NFR-005` | Supply Chain & Build Reproducibility | Single consistent package manager & lockfile (`ADR-006`); reproducible Docker and CI builds; zero Critical or High runtime vulnerabilities in dependency audit. | `npm ci` / `bun audit` / CI green build | Phase 8 |
| `NFR-006` | Observability | Expose Prometheus `/metrics` (HTTP latency, policy decisions, lease failures, active agents, audit appends), OpenTelemetry trace spans, and `X-Request-Id` correlation linking HTTP/MCP → Agent WS → Audit Event. | Metrics scrape test + trace correlation test | Phase 8 |
| `NFR-007` | UI Honesty & Accessibility | Frontend displays real backend state, clear loading/error/empty states, explicit badges distinguishing `IMPLEMENTED` / `SIMULATED` / `INTEGRATION_REQUIRED` / `UNAVAILABLE`, and responsive layout without fake success toasts. | Playwright E2E + UI review | Phases 1, 6, 7, 9 |
| `NFR-008` | Test Coverage | >= `100` distinct automated security test cases, >= `250` diverse SQL golden corpus queries, >= `25` MCP security tests, live PostgreSQL RLS integration tests, and Playwright E2E suite. | Archived test runner reports in `docs/08-evidence/` | Phases 1–9 |
