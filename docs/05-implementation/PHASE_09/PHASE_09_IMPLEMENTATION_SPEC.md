# Phase 9 Implementation Specification — Comprehensive QA & Evidence Generation

- **Phase:** Phase 9 — Comprehensive QA & Evidence Generation
- **Epics:** `EPIC-901` (Security Test Consolidation >=100 Assertions), `EPIC-902` (Playwright E2E Suite), `EPIC-903` (Performance & Memory Benchmarks), `EPIC-904` (Independent Security Audit & RC Report)
- **Tasks:** `T-0901`, `T-0902`, `T-0903`, `T-0904`
- **Status:** **READY FOR OWNER APPROVAL (`APPROVE PHASE 9`)**
- **Addresses Findings:** `FND-015` (E2E & benchmark evidence), `DEF-006` / `DEF-008` (WSL2/CI live DB verification runbook & harness)

---

## 1. Scope & Task Breakdown

### `T-0901` (`EPIC-901`) — Verify & Consolidate >=100 Automated Security Assertions
- Audit and map all automated security tests across `tests/*.test.ts` (currently `110` executed Vitest tests + `12` live PG/MySQL tests + `265`-query SQL golden corpus) into a complete traceability audit table (`TEST_TRACEABILITY_MATRIX.md` -> exact test IDs & live execution results).
- Add any missing negative security regression cases (e.g., cross-surface CSRF/CORS rejection, malformed JSON/oversized payload bounds, and live `/metrics` secret non-leakage under error paths) and generate a consolidated automated security QA summary artifact (`EV-P9-01`).

### `T-0902` (`EPIC-902`) — Author Playwright E2E Test Suite (`e2e/`)
- Add `playwright.config.ts`, `npm run test:e2e`, and deterministic end-to-end browser specs under `e2e/` covering:
  1. `E2E-01`: Login & registration flow + Sign Out token revocation
  2. `E2E-02`: SQL Workbench evaluation & read query execution
  3. `E2E-03`: Write query submission -> independent approver SoD decision -> single-use execution
  4. `E2E-04`: Pre-execution approval & agent revocation UI flows
  5. `E2E-05`: Tamper-evident Audit Ledger view & chain verification
  6. `E2E-06`: Governed MCP Server configuration view
  7. `E2E-07`: Security Posture Scanner view & honest `SANDBOX_LIMITED` / `INTEGRATION_REQUIRED` badges
- Execute Playwright E2E in headless Chromium if available in the container; if browser binaries or system libs are blocked by container constraints, document exact `NOT EXECUTED` status with one-command WSL2/CI reproduction instructions (never fabricate pass results).

### `T-0903` (`EPIC-903`) — API Latency (`p50`/`p95`/`p99`) & Memory Benchmark Harness
- Create `scripts/benchmark.mjs` (`npm run benchmark`) measuring real Control Plane throughput, latency percentiles (`p50`, `p95`, `p99`) across `/health`, `/api/v1/queries/evaluate`, `/api/v1/queries/requests`, and `/metrics`, plus Node.js RSS & V8 heap growth before/after load.
- Execute the live local Control Plane benchmark against port 3000 (or an isolated ephemeral server) and archive exact raw measurements in `docs/08-evidence/PERFORMANCE_REPORTS/PHASE_09_BENCHMARK_REPORT.md` (`EV-P9-02`).
- Document WSL2 Docker stack RSS (`docker stats`) benchmark commands honestly as `NOT EXECUTED` in container (ready for WSL2 host run).

### `T-0904` (`EPIC-904`) — Independent Full-Codebase Security Review & Release Candidate Report
- Perform a full security review against every finding (`FND-001`–`FND-015`), OWASP API Security Top 10, tenant isolation, lease cryptography, MCP prompt-injection guardrails, audit integrity, and supply-chain CVEs.
- Publish `docs/08-evidence/RELEASE_REPORTS/RELEASE_CANDIDATE_REPORT.md` (`EV-P9-03`) with an honest Go/No-Go readiness matrix clearly distinguishing sandbox-verified controls from live PostgreSQL 16 / MySQL 8 / WSL2 / CI gates required before Phase 10 production deployment.

---

## 2. Out-of-Scope Boundaries
- No production deployment, hosting provisioning, or paid cloud spend (Phase 10 remains on **EXPLICIT HOLD**; cost `$0.00`).
- No unsupported claims of live PG 16 / MySQL 8 execution if database daemons are unavailable in this container.
