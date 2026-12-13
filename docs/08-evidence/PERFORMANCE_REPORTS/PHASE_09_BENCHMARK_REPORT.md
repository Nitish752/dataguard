# Phase 9 Performance & Memory Benchmark Report (`EV-P9-02`)

- **Evidence ID:** `EV-P9-02`
- **Phase:** Phase 9 (`EPIC-903`; Task `T-0903`)
- **Execution Date:** 2026-12-12 (`2026-12-13T06:36:37.956Z`)
- **Script:** `scripts/benchmark.mjs` (`npm run benchmark`)
- **Verdict Summary:**
  - `PERF-01` (Control Plane API p95 Latency `<= 150 ms`): **PASS** (`32.58 ms` observed overall p95, `0` errors across `500` requests)
  - `PERF-03` (Bounded Cache Stability over 10,000+ Cycles): **PASS** (`SlidingWindowRateLimiter` & `BoundedReplayCache` capped `<= 250` across `12,000` cycles, pruning to `0` after TTL)
  - `PERF-02` (Full Docker Compose Stack RSS `<= 2.5 GB` on 8 GB WSL2 Host): **`NOT EXECUTED`** (Docker daemon unavailable in container; exact WSL2 host command documented below)

---

## 1. Host & Runtime Environment Disclosure
- **Target URL:** `http://127.0.0.1:3000` (live DataGuard Control Plane)
- **Storage Mode:** `sqlite_sandbox` (`3` live authenticated outbound WebSocket agents)
- **OS / Kernel:** `linux 4.19.0-gvisor` (`x64`)
- **CPU / RAM:** `4` vCPU cores, `4096 MB` total container RAM
- **Node.js Runtime:** `v22.23.5`
- **Docker Version:** Not installed / unavailable inside container

---

## 2. Benchmark Methodology (`PERF-01`)
- **Command Invoked:** `node scripts/benchmark.mjs --json`
- **Authentication:** Registered an isolated ephemeral benchmark organization via `POST /api/v1/auth/register` (proving fail-closed auth compatibility), ran benchmark with `Authorization: Bearer <jwt>`, and revoked the session via `POST /api/v1/auth/logout` upon completion.
- **Warm-up:** `20` sequential authenticated requests to `GET /api/v1/targets` (excluded from latency statistics).
- **Measured Workload:** `500` interleaved HTTP requests at concurrency `10`:
  - `50` × `POST /api/v1/queries/evaluate` (mixed `LOW` SELECT, `MEDIUM` UPDATE, `CRITICAL` DELETE; kept below the `60 req/min` per-user evaluate rate limit)
  - `125` × `GET /api/v1/targets`
  - `125` × `GET /api/v1/audit/events`
  - `100` × `GET /health`
  - `100` × `GET /metrics`

---

## 3. Raw Observed Measurements (`PERF-01`)

- **Total Wall Duration:** `615.79 ms`
- **Measured Throughput:** `811.97 req/s`
- **HTTP Status Breakdown:** `500` × `200 OK` (`0` errors, `0.00%` error rate)

### Overall & Per-Endpoint Latency Percentiles
| Endpoint | Requests (`n`) | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Mean (ms) | Target p95 | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Overall Mixed Workload** | **500** | **1.69** | **8.99** | **32.58** | **57.13** | **69.55** | **12.21** | **`<= 150 ms`** | **PASS** |
| `POST /api/v1/queries/evaluate` | 50 | 20.37 | 32.58 | 63.98 | 69.55 | 69.55 | 37.76 | `<= 150 ms` | **PASS** |
| `GET /api/v1/targets` | 125 | 1.69 | 8.21 | 16.42 | 21.08 | 21.38 | 9.28 | `<= 150 ms` | **PASS** |
| `GET /api/v1/audit/events` | 125 | 4.52 | 8.56 | 17.88 | 19.02 | 19.17 | 10.29 | `<= 150 ms` | **PASS** |
| `GET /health` | 100 | 3.79 | 9.27 | 14.40 | 20.65 | 24.19 | 9.64 | `<= 150 ms` | **PASS** |
| `GET /metrics` | 100 | 2.07 | 6.03 | 20.32 | 23.25 | 24.26 | 8.08 | `<= 150 ms` | **PASS** |

### Process Memory Readings
| Metric | Before Load | After 500 Requests | Delta | Observation |
|---|---:|---:|---:|---|
| Control Plane V8 Heap (`dataguard_process_heap_used_bytes`) | `213.14 MB` | `96.26 MB` | `-116.88 MB` | Major GC reclaimed pre-load Vite/server heap cleanly; zero monotonic growth |
| Benchmark Runner RSS | `141.80 MB` | `155.16 MB` | `+13.36 MB` | Expected HTTP client buffer allocation |

---

## 4. Bounded Cache Stability (`PERF-03`)
Executed via `tests/phase9.security-regression.test.ts` (`QA-SEC-05`):
- **Workload:** `12,000` sequential unique-key cycles across `SlidingWindowRateLimiter(5, 1000, 250)` and `BoundedReplayCache(250)`.
- **Observed Result:** Both structures stayed strictly `<= 250` keys throughout the loop and pruned cleanly to `0` entries once simulated time passed TTL (**PASS**).

---

## 5. WSL2 Docker Compose Stack RSS (`PERF-02` — `NOT EXECUTED` in Container)
Docker daemon is unavailable inside this sandbox container. Execute on your 8 GB RAM WSL2 Ubuntu host before Phase 10 production go-live:
```bash
docker compose up -d
docker stats --no-stream --format "table {{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}"
npm run benchmark -- --url http://127.0.0.1:3000 --concurrency 10 --total 500
sleep 60
docker stats --no-stream --format "table {{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}"
```
**Acceptance Target:** Sum of container RSS across `postgres`, `control-plane`, `agent`, `target-pg`, and `target-mysql` `<= 2.5 GB`, and Control Plane p95 against PostgreSQL 16 `<= 150 ms`.
