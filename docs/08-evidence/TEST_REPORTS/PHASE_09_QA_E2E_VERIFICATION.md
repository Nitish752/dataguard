# Phase 9 Verification Evidence — Consolidated Security QA (>=100 Assertions) & Playwright E2E Suite (`EV-P9-01`)

- **Evidence ID:** `EV-P9-01`
- **Phase:** Phase 9 (`EPIC-901`, `EPIC-902`; Tasks `T-0901`, `T-0902`)
- **Execution Date:** 2026-12-12
- **Environment:** Linux `4.19.0-gvisor` (`x64`), `4` cores, `4096 MB` RAM, Node `v22.23.5`, Vitest `5.1.2`, Playwright (`@playwright/test`) headless Chromium (`chrome-headless-shell`)
- **Overall Verdict:** **PASS (`116` Vitest + `7` Live Chromium Playwright E2E = `123` Executed Automated Tests Passing; `0` Failures; `0` Dependency CVEs; `12` Live PG 16 / MySQL 8 Tests Cleanly Skipped Pending WSL2/CI)**

---

## 1. Consolidated Automated Security & Governance Suite (`T-0901`)

Command executed: `npx vitest run` (`13` test files, `11.74s`)

| # | Test File | Scope & Security Controls Verified | Executed | Skipped | Status |
|---|---|---|---|---|---|
| 1 | `tests/dataguard.security.test.ts` | Baseline multi-tenant isolation, SQL policy engine, SoD, audit hash chain, SSRF host guard, secret scrubbing, rate limiting | `16` | `0` | **PASS** |
| 2 | `tests/phase1.critical-security.test.ts` | Authenticated WS `auth`/`pair` (`4001`), dispatch binding, `503 AGENT_OFFLINE`, Lease `v2` (`sql_sha256`/nonce), fail-closed prod auth, Stripe HMAC, per-tenant sandbox isolation | `11` | `0` | **PASS** |
| 3 | `tests/phase2.repository.test.ts` | Fail-fast prod storage guard, `ControlPlaneRepository` factory, migration checksum parity, 16-table `FORCE RLS` static audit, `ADR-001` runtime consolidation | `6` | `0` | **PASS** |
| 4 | `tests/sql.corpus.test.ts` | `265` strictly unique PG/MySQL golden corpus queries (`100%` accuracy, `80/80` `100%` CRITICAL recall, `0/60` `0%` benign READ FPR), recursive tautologies, dangerous functions, PG `$$` quoting | `6` | `0` | **PASS** |
| 5 | `tests/agent.standalone.test.ts` | Separate-process standalone agent (`0` listening ports, `0` DSN leakage), local Lease `v2` + bounded replay cache, WSS prod guard, jittered reconnect backoff | `6` | `0` | **PASS** |
| 6 | `tests/phase5.governance.test.ts` | Pre-execution approval revocation (`409`), live agent revocation (`WS 4001`), 10-way concurrent lease race (`1x 200`, `9x 409`), `410 LEASE_EXPIRED`, 12-field audit tamper detection, security denial logging, formula-safe CSV | `7` | `0` | **PASS** |
| 7 | `tests/mcp.security.test.ts` | `@modelcontextprotocol/sdk` Streamable HTTP `/mcp` + `stdio` child process, exact 5 governed tools, RBAC/tenant isolation, write/DDL approval gating, prompt-injection defense, `500`-row / `64 KB` caps, untrusted-data envelope, secret scrubbing, `channel: "mcp"` audit trail | `27` | `0` | **PASS** |
| 8 | `tests/phase7.identity-posture.test.ts` | Strict `HS256`/`iss`/`aud`/`jti` JWT validation, cross-surface `/auth/logout` revocation (REST + MCP), live DB membership/role refresh, brute-force `429` limits, real read-only PG/MySQL posture catalog evaluators & forged WS result rejection | `12` | `0` | **PASS** |
| 9 | `tests/rbac.matrix.test.ts` | Exhaustive endpoint-to-role RBAC authorization matrix across all 28 protected REST routes × 5 roles + unauthenticated, revoked, and cross-tenant checks | `12` | `0` | **PASS** |
| 10 | `tests/phase8.reliability-observability.test.ts` | Security headers (`CSP`, `X-Frame-Options`, `Permissions-Policy`, `HSTS`), bounded `SlidingWindowRateLimiter` (12k keys), heartbeat timeout sweep (`4008`/`OFFLINE`), graceful shutdown, Prometheus `/metrics`, `X-Request-Id`/`traceparent` correlation, bounded spans | `7` | `0` | **PASS** |
| 11 | `tests/phase9.security-regression.test.ts` | Malformed JSON `400 INVALID_JSON`, oversized payload `413 PAYLOAD_TOO_LARGE`, fail-closed cross-origin `403 CORS_ORIGIN_FORBIDDEN`, Prometheus route-label secret non-reflection (`/__unmatched__`), `PERF-03` 12k-cycle bounded cache stability, metadata zero-secret-leakage | `6` | `0` | **PASS** |
| 12 | `tests/pg.rls.test.ts` | Live PostgreSQL 16 `FORCE RLS`, `NOBYPASSRLS`, 50-way concurrent tenant pool isolation, restart durability (`DATABASE_URL` required) | `0` | `7` | **SKIPPED (`NOT EXECUTED` in container)** |
| 13 | `tests/agent.adapters.test.ts` | Live PostgreSQL 16 (`pg`) cursor/timeout/read-only & MySQL 8 (`mysql2`) streaming/timeout/read-only execution (`LIVE_PG_READ_DSN`/`LIVE_MYSQL_READ_DSN` required) | `0` | `5` | **SKIPPED (`NOT EXECUTED` in container)** |
| **Total** | **13 Vitest Suites** | **116 Executed Automated Vitest Tests (+ 265 Unique SQL Corpus Queries)** | **`116`** | **`12`** | **PASS (`0` Failures)** |

---

## 2. Live Headless Chromium Playwright E2E Suite (`T-0902`)

Command executed: `npm run test:e2e` (`playwright.config.ts` spawning isolated Control Plane on port `3105`, sequential `--workers=1`, headless Chromium)

| Test ID | Journey Verified in Live Chromium Browser | Duration | Result |
|---|---|---|---|
| `E2E-01` | Authentication, zero tokens in `localStorage`/`sessionStorage`, Sign Out revocation, Register New Org, and Password Login | `1.7s` | **PASS** |
| `E2E-02` | SQL Workbench deterministic `CRITICAL / BLOCK` (`SQL Smuggling`) and safe `SELECT` execution via `dg_read` rendering returned rows | `1.2s` | **PASS** |
| `E2E-03` | Human-in-the-loop write submission (`operator`), SoD self-approval block, independent approval (`approver`), and single-use lease execution (`operator`) | `2.0s` | **PASS** |
| `E2E-04` | Pre-execution lease revocation (`Revoke Lease`) and live edge agent pairing + revocation (`REVOKED` cell status) | `2.3s` | **PASS** |
| `E2E-05` | Immutable Audit Ledger SHA-256 hash-chain verification (`Hash Chain Intact`) as `auditor` | `1.1s` | **PASS** |
| `E2E-06` | Governed MCP Server view showing exact 5 tools, Streamable HTTP + `stdio` templates with `${DATAGUARD_MCP_TOKEN}` placeholder and zero live tokens | `861ms` | **PASS** |
| `E2E-07` | Security Posture Scanner on-demand scan + explicit honest provenance labels (`SANDBOX_LIMITED` / `INTEGRATION_REQUIRED` / `REAL`) | `890ms` | **PASS** |
| **Total** | **7 / 7 Playwright E2E Journeys** | **`15.2s`** | **7 PASSED (`0` Failures)** |

Additionally verified live on default port `3000` (fail-closed mode with `ENABLE_DEV_PERSONAS` unset): opening `/` automatically renders the `Sign In to Control Plane` screen without blank states or dev-persona leakage.

---

## 3. Supply-Chain Audit & Build Verification
- `npm audit`: **`found 0 vulnerabilities`** (277 packages, synced `package-lock.json` including `@playwright/test`).
- `bun audit`: **`No vulnerabilities found (checked 312 packages)`**.
- `tsc --noEmit` (`npm run lint`): **PASS (`0` errors, including `e2e/` and `playwright.config.ts`)**.
- `vite build` (`npm run build`): **PASS (`0` `>500 kB` chunk warnings)**.

---

## 4. WSL2 / CI Reproduction Commands for Skipped Live Database Tests (`12` Tests)
Because PostgreSQL 16 and MySQL 8 daemons are not available inside this container, run the following on your WSL2 Ubuntu host or GitHub Actions CI (`ci.yml` job `postgres-rls-and-adapters`):
```bash
docker compose up -d postgres target-pg target-mysql
npm run db:migrate
DATABASE_URL="postgres://dataguard_app:<pass>@127.0.0.1:5432/dataguard" \
DATABASE_ADMIN_URL="postgres://dataguard_owner:<pass>@127.0.0.1:5432/dataguard" \
npx vitest run tests/pg.rls.test.ts tests/agent.adapters.test.ts
E2E_BASE_URL="http://127.0.0.1:3000" npm run test:e2e
```
