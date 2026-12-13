# DataGuard — Performance & Resource Benchmark Plan

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Reliability & Performance Engineer
- **Last Verified:** 2026-12-12
- **Target Phase:** Phase 9 (`EPIC-903`)

## 1. Benchmark Targets (To Be Measured, Never Assumed)
| Test ID | Metric | Proposed Target | Measurement Method |
|---|---|---|---|
| `PERF-01` | Control Plane API p95 latency (excluding external customer DB execution time) | `<= 150 ms` | Run `scripts/benchmark.mjs` sending 500 authenticated requests (concurrency 10) across `GET /health`, `POST /api/v1/queries/evaluate`, `GET /api/v1/targets`, and `GET /api/v1/audit/events` against local Docker PG 16 + Control Plane; compute p50/p95/p99 and error rate. |
| `PERF-02` | Total Local Docker Compose Stack RSS | `<= 2.5 GB` | Boot full `docker compose up -d` stack (`postgres`, `control-plane`, `agent`, `target-pg`, `target-mysql`) on 8 GB RAM WSL2 Ubuntu (Intel Core i3-1125G4); run workload; capture `docker stats --no-stream` RSS sum before, during, and 60s after load. |
| `PERF-03` | Bounded In-Memory Cache Stability | Flat memory after 10,000 lease/rate-limit cycles | Execute stress loop exercising `SlidingWindowRateLimiter` and agent replay cache beyond TTL; verify map size stays below configured cap and heap RSS does not grow monotonically. |

## 2. Required Reporting Methodology
Every Phase 9 benchmark report archived in `docs/08-evidence/PERFORMANCE_REPORTS/` MUST disclose:
1. Exact host CPU, RAM, OS/WSL2 kernel, Docker version, and Node version.
2. Exact command invoked, request rate, concurrency, payload sizes, and warm-up period.
3. Raw observed p50, p95, p99, error count, per-container RSS, and total RSS.
4. Explicit `PASS` or `FAIL` verdict against each target — with remediation tasks logged if any target is exceeded.
