# Phase 0 — Baseline Verification & Command Execution Report (`EV-P0-01`)

- **Execution Date:** 2026-12-12 (UTC `2026-12-13T04:25:25Z`)
- **Workspace:** `/app/applet` (Google AI Studio Linux gVisor Sandbox)
- **Runtimes Verified:** `Node v22.23.5`, `npm 10.9.9`, `bun 1.4.5`, `Python 3.11.2`
- **Unavailable in Sandbox:** `.git` repository metadata, `docker`, `psql`, `mysql`, `pytest`, `ruff`, Chromium/Playwright

## 1. Executed Commands & Observed Outcomes
| Test ID | Command | Exit Code | Verdict | Observed Output |
|---|---|---|---|---|
| `BASE-01` | `git status -sb` | 128 | **NOT APPLICABLE (No `.git`)** | `fatal: not a git repository (or any of the parent directories): .git` |
| `BASE-02` | `npm run lint` (`tsc --noEmit`) | 0 | **PASS** | `0` TypeScript errors |
| `BASE-03` | `npm test` (`vitest run`) | 0 | **PASS** | `1` test file passed, **`16/16` tests passed** in `2.70s` (`TEST-010` `pg_sleep(30)` with `statement_timeout=1000ms` completed in `1002ms`) |
| `BASE-04` | `npm run build` (`vite build`) | 0 | **PASS** | `1598` modules transformed in `3.97s`; `dist/assets/index-zOVSNBP1.js` `569.99 kB` (`gzip: 151.68 kB`) — chunk-size warning noted |
| `BASE-05` | `python3 -m py_compile apps/api/app/main.py apps/api/app/sql_policy.py apps/api/tests/security/test_rls_isolation.py apps/agent/agent.py apps/worker/worker.py` | 0 | **PASS (Syntax Only)** | `PY_COMPILE_OK` |
| `BASE-06` | `curl -sS -w "\nHTTP:%{http_code}\n" http://127.0.0.1:3000/health` | 0 | **PASS** | HTTP `200`: `{"status":"ok","service":"dataguard-control-plane","db":"connected","live_agents":3,"timestamp":"2026-12-13T04:25:25.476Z"}` |

## 2. Checks Explicitly NOT EXECUTED in Phase 0
| Check | Reason NOT EXECUTED | Planned Execution Phase & Host |
|---|---|---|
| `pytest apps/api/tests/security/test_rls_isolation.py` | `pytest`, `psycopg`, and PostgreSQL 16 unavailable in sandbox; both tests have `skipif` | Replaced by TypeScript `tests/pg.rls.test.ts` in Phase 2 on WSL2 Docker / CI |
| `docker compose up` & `Dockerfile.web` build | Docker daemon unavailable in sandbox (and `Dockerfile.web` calls `npm ci` without `package-lock.json`, tracked as `FND-010`) | Phase 2 / Phase 8 on WSL2 Docker / CI |
| Playwright E2E Suite | Not yet implemented; browsers unavailable in sandbox | Phase 9 on WSL2 / CI |
| API p95 & Container RSS Benchmarks | Not yet implemented; Docker unavailable in sandbox | Phase 9 on WSL2 8 GB host |
