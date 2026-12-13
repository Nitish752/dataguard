# DataGuard — Success Criteria

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Principal Software Architect / QA Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [RELEASE_GATES.md](../04-roadmap/RELEASE_GATES.md) · [TEST_STRATEGY.md](../06-testing/TEST_STRATEGY.md) · [PERFORMANCE_TEST_PLAN.md](../06-testing/PERFORMANCE_TEST_PLAN.md)

## 1. Security Success Criteria (Release Blockers)
| ID | Criterion | Verification Method | Target Threshold |
|---|---|---|---|
| SC-SEC-01 | Zero open Critical or High security vulnerabilities from baseline audit (`FND-001`–`FND-010`) | Automated negative security tests + independent Phase 9 review | 0 open Critical/High |
| SC-SEC-02 | Authenticated outbound WebSocket agent protocol prevents hijacking & forged results | Automated WS spoofing/hijacking test suite | 100% rejected (`401`/`4001`) |
| SC-SEC-03 | Execution leases cryptographically bind exact raw SQL (`sql_sha256`), tenant, target, role, nonce, TTL | Automated lease tampering, expiry, replay & concurrency tests | 100% tamper/replay rejected |
| SC-SEC-04 | PostgreSQL `FORCE ROW LEVEL SECURITY` enforced on all tenant-scoped tables under `dataguard_app` (`NOBYPASSRLS`) | Live PostgreSQL 16 integration & connection-pool tests (WSL2/CI) | 0 cross-tenant rows leaked; 0 rows without tenant context |
| SC-SEC-05 | SQL AST engine evaluated on >= 250 diverse golden queries (tautologies, dangerous functions, dollar quotes, CTEs, multi-statement, valid queries) | Golden corpus evaluation runner | 0 missed critical bypasses; precision/recall documented |
| SC-SEC-06 | Governed MCP server shares exact backend auth/RBAC/policy/lease/audit boundary | >= 25 automated MCP security & prompt-injection tests | 100% pass; 0 policy bypasses |
| SC-SEC-07 | Tamper-evident audit ledger detects single-field modification & logs security denials | Positive & negative chain verification tests + DB immutability tests | 100% tamper detected |
| SC-SEC-08 | Dependency security audit clean for runtime & test packages | `bun audit` / lockfile vulnerability scan | 0 Critical/High runtime advisories |

## 2. Functional & Architecture Success Criteria
| ID | Criterion | Verification Method | Target Threshold |
|---|---|---|---|
| SC-FUN-01 | Single canonical TypeScript/Express control plane (no duplicate security logic) | Architecture review + ADR-001 compliance check | 1 authoritative runtime |
| SC-FUN-02 | Standalone edge agent executes real queries against live PostgreSQL and MySQL test instances | End-to-end agent + DB integration tests (WSL2/Docker) | Reads (`dg_read`), approved writes (`dg_write`), timeouts, row caps verified |
| SC-FUN-03 | Real read-only posture checks run against PostgreSQL and MySQL; unavailable checks explicitly labeled | Integration tests + UI state inspection | Zero simulated findings labeled as real |
| SC-FUN-04 | Full user workflows pass in real browser | Playwright E2E suite (login, eval, request, approve, execute, audit verify) | 100% E2E scenarios green |

## 3. Reliability & Performance Targets (Measured, Not Assumed)
| ID | Metric | Target | Notes |
|---|---|---|---|
| SC-PERF-01 | Control Plane API p95 latency (excluding target DB query time) | <= 150 ms | Measured under documented benchmark methodology in Phase 9 |
| SC-PERF-02 | Total local Docker stack RSS (WSL2 8 GB host) | <= 2.5 GB | Measured via `docker stats` across full compose stack |
| SC-REL-01 | Automated security test suite coverage | >= 100 distinct automated security test cases | All executed with archived test reports |
| SC-REL-02 | Agent reconnection & bounded memory | Reconnects after disconnect; replay/rate maps bounded with TTL eviction | Verified via fault-injection & stress tests |

> **Honesty Rule:** Every criterion above starts at `NOT VERIFIED` until actual test execution produces archived evidence in `docs/08-evidence/`.
