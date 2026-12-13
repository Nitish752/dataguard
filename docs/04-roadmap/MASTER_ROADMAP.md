# DataGuard — Master Implementation Roadmap (Phases 0–10)

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Technical Project Manager / Principal Architect
- **Last Verified:** 2026-12-12
- **Related Documents:** [EPICS_AND_STORIES.md](./EPICS_AND_STORIES.md) · [TASK_TRACKER.md](./TASK_TRACKER.md) · [DEPENDENCY_GRAPH.md](./DEPENDENCY_GRAPH.md) · [RELEASE_GATES.md](./RELEASE_GATES.md)

## 1. Approval-Gated Execution Model
Every phase below requires **explicit owner authorization** (`APPROVE PHASE N`) before implementation begins. Completing one phase NEVER authorizes starting the next phase.

## 2. Phase Overview (Phase 0 through Phase 10)
| Phase | Name | Epics | Primary Deliverable | Entry Dependency | Gate Status |
|---|---|---|---|---|---|
| **Phase 0** | Engineering Foundation | `EPIC-000` | Verified repo baseline, audit revalidation, ADRs, full `docs/` system, Phase 0–10 backlog, Phase 1 spec | Initial repository & audit baseline | **COMPLETE (Awaiting Owner Approval)** |
| **Phase 1** | Critical Security Remediation | `EPIC-101`–`EPIC-104` | Fix all 5 CRITICAL audit vulnerabilities (`FND-001`–`FND-005`) + negative security regression tests | Owner `APPROVE PHASE 1` | **READY FOR APPROVAL** |
| **Phase 2** | PostgreSQL & Multi-Tenant Control Plane | `EPIC-201`–`EPIC-203` | Canonical PostgreSQL 16 `pg` pool, versioned migrations, complete `FORCE RLS` (`NOBYPASSRLS`), pool & restart persistence tests | Phase 1 approved + `ADR-001`/`ADR-002` + `APPROVE PHASE 2` | BACKLOG |
| **Phase 3** | SQL Policy & Risk Engine | `EPIC-301`–`EPIC-302` | AST tautology/function/dollar-quote hardening + >= 250 diverse golden SQL evaluation corpus & precision/recall report | Phase 1 approved + `APPROVE PHASE 3` | BACKLOG |
| **Phase 4** | Secure Edge Agent & Real DB Execution | `EPIC-401`–`EPIC-403` | Standalone authenticated edge agent, WSS transport, real PostgreSQL & MySQL adapters (`dg_read`/`dg_write`, native timeouts, row streaming) | Phase 1 + Phase 2 + `ADR-001`/`ADR-004` + `APPROVE PHASE 4` | BACKLOG |
| **Phase 5** | Approval & Execution Governance | `EPIC-501`–`EPIC-503` | Approval/agent revocation, atomic single-use lease consumption, complete audit hash preimage, denial logging, positive tamper test, concurrency-safe `seq_num` | Phase 2 + Phase 4 + `APPROVE PHASE 5` | BACKLOG |
| **Phase 6** | Governed MCP Server | `EPIC-601`–`EPIC-603` | Real `@modelcontextprotocol/sdk` server (Streamable HTTP + `stdio`), 5 governed tools sharing Control Plane security services, >= 25 MCP security tests | Phase 3 + Phase 5 + `ADR-005` + `APPROVE PHASE 6` | BACKLOG |
| **Phase 7** | Identity, API & Posture Security | `EPIC-701`–`EPIC-703` | Hardened JWT (`alg`/`iss`/`aud`/revocation/live DB recheck), complete endpoint RBAC & rate limits, real read-only PG & MySQL posture scanner | Phase 2 + Phase 4 + `APPROVE PHASE 7` | BACKLOG |
| **Phase 8** | Reliability & Observability | `EPIC-801`–`EPIC-803` | Patch 6 CVEs, single lockfile/CI (`ADR-006`), agent reconnect backoff & heartbeat timeout, bounded caches, graceful shutdown, Prometheus `/metrics` & OpenTelemetry | Phase 4 + Phase 6 + Phase 7 + `ADR-006` + `APPROVE PHASE 8` | BACKLOG |
| **Phase 9** | Comprehensive QA & Evidence Generation | `EPIC-901`–`EPIC-904` | >= 100 automated security tests, live PG RLS suite, Playwright E2E, p95 (`<=150ms`) & Docker RSS (`<=2.5GB`) benchmarks, independent security review, RC report | Phase 8 approved + `APPROVE PHASE 9` | BACKLOG |
| **Phase 10** | Production Deployment | `EPIC-1001`–`EPIC-1002` | Approved hosting infra, production PG/TLS/WSS/secrets, backup/restore drill, live deployment, smoke tests, owner release sign-off | Phase 9 RC approved + explicit `APPROVE PHASE 10` | BACKLOG (Explicit Hold) |
