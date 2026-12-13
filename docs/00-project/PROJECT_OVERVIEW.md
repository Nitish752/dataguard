# DataGuard — Project Overview

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Principal Software Architect / Engineering Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [PRODUCT_REQUIREMENTS.md](./PRODUCT_REQUIREMENTS.md) · [SCOPE_AND_NON_GOALS.md](./SCOPE_AND_NON_GOALS.md) · [SYSTEM_ARCHITECTURE.md](../02-architecture/SYSTEM_ARCHITECTURE.md) · [MASTER_ROADMAP.md](../04-roadmap/MASTER_ROADMAP.md) · [PROJECT_STATUS.md](../09-project-management/PROJECT_STATUS.md)

## 1. Purpose
**DataGuard** is a commercial, multi-tenant B2B SaaS platform for **Secure Database Operations**. It enables engineering teams, database operators, security auditors, and authorized AI agents (via Model Context Protocol) to inspect, evaluate, request, approve, and execute database operations through deterministic, policy-enforced, cryptographically leased, and tamper-evidently audited boundaries.

## 2. Problem Statement
Organizations increasingly allow both human operators and autonomous AI agents to interact with production and staging databases. Existing workflows suffer from four structural failures:
1. **Unrestricted Credential Exposure:** Direct database credentials are copied onto developer laptops, CI runners, or LLM tool hosts.
2. **Non-Deterministic Guardrails:** Relying on prompts or LLM judgment to block destructive SQL (`DELETE` without `WHERE`, `DROP TABLE`, privilege escalation, tautology bypasses) fails under prompt injection or subtle syntax variants.
3. **Lack of Separation of Duties (SoD):** The same user or agent requesting a write or schema change can execute it without independent human approval or replay-resistant execution authorization.
4. **Weak Auditability & Multi-Tenant Risk:** Shared control planes without PostgreSQL `FORCE ROW LEVEL SECURITY` and hash-chained append-only audit trails cannot prove cross-tenant isolation or post-incident integrity.

## 3. Core Capabilities (Target State Across Phases 0–10)
| # | Capability | Baseline Status (Phase 0) | Target Completion Phase |
|---|---|---|---|
| 1 | Multi-tenant organization & workspace management | PARTIAL (in-memory SQLite) | Phase 2 |
| 2 | Database target registration & SSRF-safe host labeling | PARTIAL (label validation live; adapters sandboxed) | Phase 1 / Phase 4 |
| 3 | 5-role RBAC (`owner`, `admin`, `approver`, `operator`, `auditor`) | PARTIAL (missing live membership recheck & full endpoint coverage) | Phase 7 |
| 4 | Deterministic SQL AST risk analysis & policy engine | PARTIAL (tautology/function bypasses open) | Phase 3 |
| 5 | Human approval workflows & Separation of Duties | PARTIAL (no revocation endpoint; DB trigger only in SQLite/untested PG) | Phase 5 |
| 6 | Cryptographically protected single-use execution leases | FAIL (raw SQL omitted from HMAC preimage) | Phase 1 / Phase 5 |
| 7 | Secure outbound-only edge agent (`WSS`) | FAIL (unauthenticated `register_existing`, no standalone runtime) | Phase 1 / Phase 4 |
| 8 | Real database execution (PostgreSQL & MySQL adapters) | FAIL (sandboxed SQLite only) | Phase 4 |
| 9 | PostgreSQL 16 persistence & `FORCE ROW LEVEL SECURITY` | FAIL (DDL scaffold only; never executed against PG) | Phase 2 |
| 10 | Governed Model Context Protocol (MCP) server | FAIL (0% implemented) | Phase 6 |
| 11 | Tamper-evident hash-chained audit ledger | PARTIAL (incomplete preimage; security denials unlogged) | Phase 5 |
| 12 | Database security posture scanning | FAIL (hardcoded simulated findings) | Phase 7 |
| 13 | Security test suite (100+ tests), E2E & observability | PARTIAL (16 Vitest tests; no E2E/Prometheus/OTel) | Phase 8 / Phase 9 |

## 4. Relationship to Historical Specification Package
This repository originally contained an 18-directory design package (`00_Governance/` through `17_Final_Audit/`). Those directories are preserved intact as the historical product/governance baseline. The `/docs/` directory is the **active, code-synchronized, approval-gated engineering and implementation system** governing Phases 0 through 10.
