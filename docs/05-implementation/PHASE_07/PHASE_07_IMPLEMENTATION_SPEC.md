# DataGuard — Phase 7 Pre-Implementation Specification: Identity, API & Posture Security

- **Document Status:** READY FOR APPROVAL (Awaiting `APPROVE PHASE 7`)
- **Owner:** Staff Security Engineer / Database Security Architect
- **Last Verified:** 2026-12-12
- **Linked Architecture & Requirements:** [SECURITY_REQUIREMENTS.md](../../03-requirements/SECURITY_REQUIREMENTS.md) · [API_REQUIREMENTS.md](../../03-requirements/API_REQUIREMENTS.md) · [TASK_TRACKER.md](../../04-roadmap/TASK_TRACKER.md)

---

## 1. Phase Name & Goal
**Phase 7 — Identity, API & Database Posture Security.**  
Eliminate remaining HIGH authentication, authorization, and posture-accuracy gaps (`FND-009` auth/rate-limit portion and `FND-014`) by hardening JWT validation with strict algorithm/issuer/audience checks, token revocation (`/api/v1/auth/logout`), and live membership verification; enforcing brute-force rate limits on auth and pairing endpoints; proving complete endpoint-to-role RBAC coverage; and replacing simulated posture scanning with real read-only PostgreSQL/MySQL catalog checks dispatched over authenticated edge agents (with explicit `INTEGRATION_REQUIRED` labeling when live adapters or unsupported engines are unavailable).

## 2. Findings, Epics, Stories & Tasks Addressed
- **Findings Addressed:** `FND-009` (JWT hardening, revocation, live membership recheck, auth/pairing rate limits — CVE upgrades remain in Phase 8 `T-0801`), `FND-014` (Simulated posture scanner)
- **Epics & Stories:** `EPIC-701` (`STORY-701`), `EPIC-702` (`STORY-702`), `EPIC-703` (`STORY-703`)
- **Tasks:**
  - `T-0701`: Harden JWT (`alg === 'HS256'`, `iss`, `aud`, `jti` revocation via `revoked_tokens`, `/api/v1/auth/logout`, live DB membership/role recheck) and add strict sliding-window rate limits on `/api/v1/auth/login`, `/api/v1/auth/register`, `/api/v1/agents/pair`, and `/api/v1/queries/requests`.
  - `T-0702`: Build comprehensive endpoint-to-role RBAC authorization matrix test suite (`tests/rbac.matrix.test.ts`) verifying allow/deny behavior across all 5 roles (`owner`, `admin`, `approver`, `operator`, `auditor`), unauthenticated callers, and cross-tenant tokens on every protected REST endpoint.
  - `T-0703`: Replace hardcoded synthetic posture findings with real read-only PostgreSQL & MySQL catalog inspection (`src/agent/posture/`) dispatched over authenticated edge agents, plus explicit `INTEGRATION_REQUIRED` / `DEMO_SANDBOX` honesty badges in API responses and `PostureView.tsx` (zero fake security findings).

## 3. Exact Planned Code Changes
- **JWT Hardening & Revocation (`src/server/security.ts`, `src/server/store.ts`, `src/server/db/repository.ts`, `src/server/db/postgresStore.ts`, `src/server/app.ts`, `src/mcp/server.ts`):**
  - Embed `jti`, `iat`, `iss: 'dataguard-control-plane'`, `aud: 'dataguard-api'` in `signJwt()`; strictly enforce `header.alg === 'HS256'`, `header.typ === 'JWT'`, `iss`, `aud`, `exp`, and `jti` presence in `verifyJwt()`.
  - Implement `revokeToken(orgId, jti, expiresAt)` and `isTokenRevoked(jti)` backed by the existing `revoked_tokens` table (already provisioned in `migrations/0001_init.sql` with `FORCE RLS`) plus `POST /api/v1/auth/logout`.
  - Verify live tenant membership & current role on every authenticated REST and MCP request (`getMembershipForUser`), rejecting removed users or stale roles immediately.
  - Apply dedicated sliding-window rate limiters to `/api/v1/auth/login`, `/api/v1/auth/register`, `/api/v1/agents/pair`, and `/api/v1/queries/requests` with `RATE_LIMIT_DENIED` audit logging.
- **RBAC Matrix Verification (`tests/rbac.matrix.test.ts`):**
  - Systematically test every protected REST endpoint against all 5 roles, unauthenticated callers, revoked tokens, and cross-tenant tokens (`RBAC-MATRIX-01`..`12`).
- **Real Read-Only Posture Scanner (`src/agent/posture/scanner.ts`, `src/agent/transport.ts`, `src/server/agentEngine.ts`, `src/server/app.ts`, `src/components/PostureView.tsx`):**
  - Add WebSocket `posture_scan_request` / `posture_scan_result` frames so the Control Plane dispatches read-only catalog checks (`pg_roles` superusers, `ssl` status, `pg_namespace` public `CREATE`, `password_encryption`, `log_statement` for PostgreSQL; `require_secure_transport`, anonymous/wildcard users, `SUPER` grants, `validate_password` for MySQL) to the live edge agent.
  - When a target uses an unsupported engine (`mssql`/`mongodb`/`redis`) or runs in sandbox mode without a live database adapter, return explicit `scan_mode: 'INTEGRATION_REQUIRED' | 'SANDBOX_LIMITED'` metadata instead of pretending findings came from a real database.

## 4. Schema & Migration Impact
- **Zero breaking schema migrations required:** `revoked_tokens` already exists in `migrations/0001_init.sql` and `infra/docker/init_rls.sql` (created in Phase 2); we will ensure SQLite sandbox has the identical `revoked_tokens` table and add a locked `SECURITY DEFINER` lookup helper in PG if needed for pre-context `jti` verification.

## 5. New Dependencies Required
- **None (`0` new npm packages, `$0.00` cost).**

## 6. Security & Trust Boundary Controls
1. Rejects `alg: "none"`, mismatched `alg`, wrong `iss`/`aud`, expired, or logged-out (`jti` revoked) tokens across both REST and MCP (`/mcp`).
2. Prevents privilege retention after role downgrade or membership removal via live DB membership verification.
3. Throttles credential stuffing, org-creation spam, and pairing-token brute forcing with `429` + `Retry-After` + audit logs.
4. Eliminates misleading hardcoded security findings so operators always know whether posture checks ran against a real database catalog or require a live adapter.

## 7. Verification & Acceptance Criteria
- `AUTH-HARDEN-01..08`: Vitest tests prove `alg: none` rejection, wrong `iss`/`aud` rejection, `/auth/logout` immediate revocation on REST & MCP, live role/membership enforcement, and `429` rate limits on login/register/pair/requests.
- `RBAC-MATRIX-01..12`: Full endpoint-by-role authorization matrix passes across all 5 roles + unauthenticated + cross-tenant tokens.
- `POSTURE-01..04`: Real PostgreSQL/MySQL catalog query builders & parser tests pass; unsupported/sandbox targets return honest `INTEGRATION_REQUIRED` status (live PG/MySQL posture execution ready for WSL2/CI).

## 8. Explicit Out-of-Scope Boundaries
- No dependency upgrades (`zod`/`vitest`/`tinypool`) or Docker/CI lockfile alignment (Phase 8 `T-0801`).
- No Prometheus `/metrics` or OpenTelemetry tracing (Phase 8 `T-0803`).
- No Playwright E2E or benchmarks (Phase 9) and no deployment (Phase 10).

## 9. Risk & Rollback Plan
- **Primary Risk:** Tightening `verifyJwt()` (`iss`/`aud`/`jti`) could affect existing tests that forge minimal JWTs. **Mitigation:** Keep `signJwt()` emitting compliant claims automatically so all existing tests using `signJwt()` pass seamlessly while explicitly testing invalid claims.
- **Rollback:** Isolated to `src/server/security.ts`, auth middleware, rate limiters, and `src/agent/posture/`; reverting restores Phase 6 cleanly.

## 10. Estimated Scope
- ~6 modified backend/agent/UI files, 1 new posture scanner module, 2 new test files (`tests/phase7.identity-posture.test.ts`, `tests/rbac.matrix.test.ts`), and Phase 7 documentation updates.

## 11. Cost Impact
- **$0.00** (zero new dependencies or cloud services).

## 12. Approval Gate
**Phase 7 implementation will NOT begin until explicit owner authorization is received:**  
`Reply: APPROVE PHASE 7`
