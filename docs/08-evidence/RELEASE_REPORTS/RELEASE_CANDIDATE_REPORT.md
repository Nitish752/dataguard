# DataGuard — Release Candidate Security Review & Readiness Report (`EV-P9-03`)

- **Evidence ID:** `EV-P9-03`
- **Release Candidate Version:** `v1.0.0-rc.1+p9`
- **Review Date:** 2026-12-12
- **Phase / Task:** Phase 9 (`EPIC-904`; Task `T-0904`)
- **Overall Release Candidate Verdict:** **CONDITIONAL GO (Sandbox RC Verified — Live PostgreSQL 16 / MySQL 8 & WSL2 Docker CI Gates Required Before Phase 10 Production Deployment)**

---

## 1. Executive Summary
An independent full-codebase security review was conducted across the DataGuard Control Plane (`src/server/**`, `server.ts`), Standalone Outbound Edge Agent (`src/agent/**`), Governed MCP Server (`src/mcp/**`), React Operational Console (`src/App.tsx`, `src/components/**`, `src/lib/api.ts`), PostgreSQL 16 `FORCE RLS` schema (`migrations/0001_init.sql`, `infra/docker/init_rls.sql`), Dockerfiles, and CI workflows.

### Key Metrics Verified
- **Automated Tests Passing:** **`123` executed automated tests (`116` Vitest + `7` Live Chromium Playwright E2E)** with **`0` failures** (`EV-P9-01`), plus **`265 / 265` unique SQL golden corpus queries** (`100%` accuracy, `100%` CRITICAL recall, `0%` benign read false positives; `EV-P3-02`).
- **Dependency Vulnerabilities:** **`0` CVEs** across `bun audit` (`312` packages) and `npm audit` (`277` packages, synced `package-lock.json`).
- **Control Plane Latency & Memory:** `32.58 ms` overall p95 across `500` concurrent requests (`0` errors, `811.97 req/s`; `EV-P9-02`), well under the `150 ms` target.
- **Open Defects:** **`0` CRITICAL**, **`0` MEDIUM**, **`0` LOW**, and **`2` HIGH live-DB verification gates (`DEF-006`, `DEF-008`)** whose implementations are complete and statically/contract-verified, awaiting execution against real PostgreSQL 16 and MySQL 8 daemons on WSL2/GitHub Actions CI.

---

## 2. Additional Hardening Applied During Phase 9 Review
Three defense-in-depth findings identified during the Phase 9 audit were remediated and covered by regression tests (`tests/phase9.security-regression.test.ts`) in the same turn:

1. **Malformed & Oversized JSON Body Handling (`src/server/app.ts`):** Mapped `express.json()` parse errors (`entity.parse.failed`) and size-limit breaches (`entity.too.large` > `512 KB`) to clean `400 INVALID_JSON` and `413 PAYLOAD_TOO_LARGE` responses instead of falling through to `500 INTERNAL_ERROR` (`QA-SEC-01`, `QA-SEC-02`).
2. **Fail-Closed Cross-Origin API/MCP Protection (`src/server/app.ts`):** Enforced explicit `Origin` validation on `/api/*` and `/mcp`, rejecting untrusted cross-origin requests and preflights with `403 CORS_ORIGIN_FORBIDDEN`, setting `Vary: Origin`, and never emitting wildcard `Access-Control-Allow-Origin: *` (`QA-SEC-03`).
3. **Bounded Prometheus Route Label Allowlist (`src/server/telemetry.ts`):** Hardened `normalizeRouteLabel()` onto a strict allowlist of known static/dynamic routes (collapsing all unmatched paths to `/__unmatched__`), preventing both secret/DSN reflection in `/metrics` and high-cardinality label exhaustion (`QA-SEC-04`).

---

## 3. Audit Findings Closure Matrix (`FND-001`–`FND-015`)
| Finding | Risk Area | Severity | Current Status | Evidence |
|---|---|---|---|---|
| `FND-001` | WS Agent Auth, Dispatch Binding & Fail-Closed Offline | CRITICAL | **CLOSED** | `EV-P1-01`, `EV-P4-01` |
| `FND-002` | Execution Lease `v2` (`sql_sha256`, nonce, executor auth, atomic single-use) | CRITICAL | **CLOSED** | `EV-P1-01`, `EV-P5-01` |
| `FND-003` | Stripe Webhook HMAC-SHA256 & Replay Window | CRITICAL | **CLOSED** | `EV-P1-01` |
| `FND-004` | Per-Tenant Data-Plane Isolation | CRITICAL | **CLOSED** | `EV-P1-01` |
| `FND-005` | Fail-Closed Production Auth & Login UI Fallback | CRITICAL | **CLOSED** | `EV-P1-01`, `EV-P9-01` |
| `FND-006` | 16-Table PostgreSQL 16 `FORCE RLS` & Pool Isolation | HIGH | **IMPLEMENTED — LIVE PG 16 GATE PENDING** | `EV-P2-01` (`DEF-006`) |
| `FND-007` | SQL AST Bypass Hardening & 265-Query Golden Corpus | HIGH | **CLOSED** | `EV-P3-01`, `EV-P3-02` |
| `FND-008` | Standalone Edge Agent & Real PG/MySQL Adapters | HIGH | **IMPLEMENTED — LIVE PG/MYSQL GATE PENDING** | `EV-P4-01` (`DEF-008`) |
| `FND-009` | JWT Hardening, Persistent Revocation, Rate Limits, RBAC Matrix, 0 CVEs | HIGH | **CLOSED** | `EV-P7-01`, `EV-P8-01` |
| `FND-010` | 12-Field Audit Preimage, Denial Logging, Safe CSV, Lockfile/CI, Bounded Caches | MEDIUM | **CLOSED** | `EV-P5-01`, `EV-P8-01` |
| `FND-011` | Real Governed MCP Server (Streamable HTTP + `stdio`, 5 tools, 27 tests) | HIGH | **CLOSED** | `EV-P6-01`, `EV-P9-01` |
| `FND-012` | Canonical TypeScript Runtime Consolidation (`ADR-001`) | HIGH | **CLOSED** | `EV-P2-01`, `EV-P4-01` |
| `FND-013` | Async PostgreSQL Persistence & Fail-Fast Production Guard | HIGH | **IMPLEMENTED — LIVE PG 16 GATE PENDING** | `EV-P2-01` |
| `FND-014` | Read-Only PG/MySQL Catalog Posture Scanner & Honest Provenance | HIGH | **CLOSED (Live DB Daemon Queries Pending)** | `EV-P7-01`, `EV-P9-01` |
| `FND-015` | Revocation, Heartbeat Eviction, Prometheus/OTel, Playwright E2E & p95 Benchmarks | MEDIUM | **CLOSED (WSL2 `docker stats` RSS Pending)** | `EV-P5-01`, `EV-P8-01`, `EV-P9-01`, `EV-P9-02` |

---

## 4. OWASP API Security Top 10 Verification Checklist
| Control | Verification Result | Primary Code Reference |
|---|---|---|
| Broken Object Level Authorization (BOLA) | **VERIFIED** — All queries tenant-scoped by verified JWT `org_id` + PostgreSQL `FORCE RLS` | `src/server/db/postgresStore.ts`, `migrations/0001_init.sql` |
| Broken Authentication | **VERIFIED** — Strict `HS256`/`iss`/`aud`/`jti`, `scrypt` passwords, persistent revocation on logout, fail-closed prod mode, in-memory browser token | `src/server/security.ts`, `src/server/queryService.ts`, `src/lib/api.ts` |
| Broken Object Property / Mass Assignment | **VERIFIED** — Strict `zod` schemas on every REST route and MCP tool input; zero credential/hash exposure in API responses | `src/server/app.ts`, `src/mcp/tools.ts`, `QA-SEC-06` |
| Unrestricted Resource Consumption | **VERIFIED** — `512 KB` JSON limit (`413`), sliding-window `429` rate limiters with `10,000`-key cap, bounded replay/dispatch queues, MCP `500`-row/`64 KB` ceiling | `src/server/app.ts`, `src/server/security.ts`, `src/mcp/tools.ts` |
| Broken Function Level Authorization (BFLA) | **VERIFIED** — Exhaustive 28-route × 5-role RBAC matrix (`12/12` tests) + live DB membership recheck + SoD triggers | `tests/rbac.matrix.test.ts`, `src/server/security.ts` |
| Server-Side Request Forgery (SSRF) | **VERIFIED** — Control Plane never dials customer DBs directly; host labels block private/loopback/metadata IPs & raw DSNs | `src/server/security.ts` (`validateTargetHostLabel`) |
| Security Misconfiguration | **VERIFIED** — Strict HTTP headers (`CSP`, `X-Frame-Options`, `Permissions-Policy`, `HSTS`), fail-closed CORS (`403`), non-root Dockerfiles, `0` CVEs | `src/server/app.ts`, `infra/docker/Dockerfile.{web,agent}` |
| Unsafe Consumption of APIs / AI Prompt Injection | **VERIFIED** — MCP results scrubbed, bounded, and wrapped in `UNTRUSTED_EXTERNAL_DATA` envelope; zero raw SQL or self-approval tools exposed | `src/mcp/tools.ts`, `tests/mcp.security.test.ts` |

---

## 5. Mandatory Pre-Production Gates (Required Before Phase 10 Go-Live)
The codebase is **NOT** approved for unreviewed production deployment until the following external host/CI gates are executed and archived:
1. **GitHub Actions CI / WSL2 Live PostgreSQL 16 & MySQL 8 Gate (`DEF-006`, `DEF-008`):** Run `npm run db:migrate` and `npx vitest run tests/pg.rls.test.ts tests/agent.adapters.test.ts` against real PostgreSQL 16 and MySQL 8.4 containers (`12/12` must PASS).
2. **WSL2 Docker Stack Build & RSS Gate (`PERF-02`):** Run `docker compose build && docker compose up -d`, verify `docker stats --no-stream` total RSS `<= 2.5 GB`, and re-run `npm run benchmark -- --url http://127.0.0.1:3000` against PostgreSQL 16.
3. **Owner Production Hosting & Cost Approval (`APPROVE PHASE 10`):** Select hosting provider, managed PostgreSQL 16, secrets manager, TLS/WSS certificates, backup/restore policy, and explicitly authorize Phase 10.
