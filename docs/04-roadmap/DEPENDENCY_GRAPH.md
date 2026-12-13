# DataGuard — Dependency Graph

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Technical Project Manager / Principal Architect
- **Last Verified:** 2026-12-12
- **Related Documents:** [MASTER_ROADMAP.md](./MASTER_ROADMAP.md) · [TASK_TRACKER.md](./TASK_TRACKER.md)

## 1. Phase-Level Critical Path
```text
[Phase 0: Baseline, ADRs & Backlog]
                |
        (APPROVE PHASE 1)
                v
[Phase 1: Critical Security Remediation (FND-001..005)]
        |                               |
  (APPROVE PHASE 2)              (APPROVE PHASE 3)
        v                               v
[Phase 2: PG 16 & FORCE RLS]    [Phase 3: Hardened SQL AST & 250+ Corpus]
        |                               |
  (APPROVE PHASE 4)                     |
        v                               |
[Phase 4: Standalone Agent + PG/MySQL]  |
        |               |               |
  (APPROVE PHASE 5)  (APPROVE PHASE 7)  |
        v               v               |
[Phase 5: Approvals,  [Phase 7: JWT,    |
 Leases & Audit]       RBAC & Real      |
        |              Posture]         |
        +---------------+---------------+
                        |
                 (APPROVE PHASE 6)
                        v
        [Phase 6: Governed MCP Server]
                        |
                 (APPROVE PHASE 8)
                        v
        [Phase 8: Reliability, CVEs & Observability]
                        |
                 (APPROVE PHASE 9)
                        v
        [Phase 9: 100+ Security Tests, E2E & Benchmarks]
                        |
                 (APPROVE PHASE 10)
                        v
        [Phase 10: Production Deployment]
```

> **Sequential Rule:** Even where Phase 3 has no code dependency on Phase 2, strict one-phase-at-a-time approval discipline applies (`Phase 1 → Phase 2 → Phase 3 → Phase 4 → Phase 5 → Phase 6 → Phase 7 → Phase 8 → Phase 9 → Phase 10`).

## 2. Key Architectural Decision Gates
| ADR | Must Be Approved Before | Blocks Tasks |
|---|---|---|
| `ADR-001` (Canonical TS Control Plane & Standalone TS Edge Agent) | Phase 2 / Phase 4 | `T-0202`, `T-0401` |
| `ADR-002` (PG 16 Persistence + `FORCE RLS` + Explicit Sandbox Fallback) | Phase 2 | `T-0201`, `T-0203`, `T-0204`, `T-0205` |
| `ADR-003` (Lease `v2` HMAC + `sql_sha256` vs Ed25519) | Phase 1 | `T-0103`, `T-0104` |
| `ADR-004` (Two-stage Agent WS Auth & Fail-Closed Offline) | Phase 1 | `T-0101`, `T-0102`, `T-0404` |
| `ADR-005` (Governed MCP Server Transports & 5 Tools) | Phase 6 | `T-0601`, `T-0602`, `T-0603` |
| `ADR-006` (Unified Package Manager / Lockfile Strategy) | Phase 8 | `T-0801` |
