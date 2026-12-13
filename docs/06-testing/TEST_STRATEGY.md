# DataGuard — Test Strategy

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** QA & Security Engineering Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [SECURITY_TEST_PLAN.md](./SECURITY_TEST_PLAN.md) · [INTEGRATION_TEST_PLAN.md](./INTEGRATION_TEST_PLAN.md) · [E2E_TEST_PLAN.md](./E2E_TEST_PLAN.md) · [PERFORMANCE_TEST_PLAN.md](./PERFORMANCE_TEST_PLAN.md) · [TEST_TRACEABILITY_MATRIX.md](./TEST_TRACEABILITY_MATRIX.md)

## 1. Core Testing Principles
1. **Evidence Over Claims:** Every test execution is reported as `PASS`, `FAIL`, or `NOT EXECUTED` (with exact reason). Never extrapolate sandbox unit tests as proof of PostgreSQL RLS or MySQL execution.
2. **Negative Security Testing First:** Every security finding (`FND-001`–`FND-015`) requires an automated exploit/regression test proving the vulnerability fails closed.
3. **Incremental Memory-Safe Execution (8 GB WSL2 Host):** Partition Vitest suites into fast unit/security suites (`npm test`), PostgreSQL integration suites (`npm run test:pg`), MySQL/Agent suites (`npm run test:agent`), MCP suites (`npm run test:mcp`), and Playwright E2E (`npm run test:e2e`) so developers can run targeted suites without exhausting 8 GB RAM.

## 2. Test Pyramid & Environment Matrix
| Layer | Framework | Runs in AI Studio Sandbox? | Runs in WSL2 Ubuntu / CI? | Target Test Volume |
|---|---|---|---|---|
| Static Typecheck & Lint | `tsc --noEmit` | YES | YES | 0 errors |
| Dependency Security Audit | `bun audit` / `npm audit` | YES | YES | 0 Critical/High runtime CVEs |
| Unit & Control-Plane Security Tests (WS, Leases, Stripe, AST, RBAC, Audit, MCP) | Vitest (`tests/*.test.ts`) | YES | YES | >= 100 distinct security assertions + >= 250 SQL golden queries |
| PostgreSQL 16 `FORCE RLS` & Persistence Tests | Vitest + `pg` (`tests/pg.rls.test.ts`) | NO (no PG daemon) | YES (Docker PG 16) | >= 12 live DB tests |
| Standalone Edge Agent + Real PG/MySQL Tests | Vitest + real `pg` / `mysql2` | NO (no PG/MySQL) | YES (Docker targets) | >= 10 live execution & posture tests |
| Browser End-to-End Tests | Playwright (`e2e/*.spec.ts`) | NO (no browser binaries) | YES | >= 7 core user journey specs |
| Performance & Container RSS Benchmarks | Node load script + `docker stats` | NO (no Docker) | YES (WSL2 8 GB host) | p95 `<= 150ms` & RSS `<= 2.5GB` targets |

## 3. Baseline Test Inventory (Verified 2026-12-12)
- `tests/dataguard.security.test.ts`: **16 passing** tests (`2.70s`).
- `apps/api/tests/security/test_rls_isolation.py`: **2 skipped / NOT EXECUTED** tests (requires live PG + `pytest`).
- Missing suites to be built across Phases 1–9: WS Auth, Lease `v2` Tamper/Concurrency, Stripe HMAC, PG `FORCE RLS`, 250+ SQL Golden Corpus, Standalone Agent PG/MySQL, MCP Security (`>=25`), Full 5-Role RBAC Matrix, Real Posture, Playwright E2E, and Performance Benchmarks.
