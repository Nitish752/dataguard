# Decision Log — DataGuard

**Document ID:** GOV-006
**Version:** 1.0.0

### DEC-001: Primary Connectivity Model (Outbound-Only Edge Agent vs. Direct SaaS Connection)
- **Problem:** How should DataGuard SaaS connect to customer databases in private VPCs/on-prem without creating unacceptable security exposure?
- **Options:** (A) Direct inbound IP-allowlisted connection from SaaS; (B) Outbound-only lightweight Edge Agent (`dataguard-agent`) over mTLS/WSS; (C) Customer-hosted full control plane.
- **Evaluation Criteria:** Security posture, firewall friction, credential custody, multi-tenant blast radius, onboarding time.
- **Evidence:** Cloud security benchmarks show 27% of businesses experienced public cloud security incidents in 2024 (Fortune Business Insights, 2026); Teleport/Hoop.dev architecture patterns rely on outbound/sidecar agents.
- **Selected Option:** **Option B — Outbound-Only Edge Agent (`dataguard-agent`)** for execution + optional direct TLS read-only for sandboxed cloud DBs.
- **Reason:** Eliminates inbound firewall holes and keeps raw DB credentials inside customer perimeter.
- **Trade-offs:** Customers must run a lightweight Docker container/binary (<80 MB RAM).
- **Risks:** Agent version fragmentation; mitigated via signed auto-check and version compatibility matrix.
- **Reversal Conditions:** If >70% of ICP interviewees refuse container deployment for staging/non-prod, offer a managed VPC-peered/PrivateLink relay tier.

### DEC-002: Initial MVP Database Engine Scope
- **Problem:** Which database engines should be supported in MVP (PHASE-002 to PHASE-006)?
- **Options:** (A) PostgreSQL only; (B) PostgreSQL + MySQL; (C) All 5 engines (Postgres, MySQL, SQL Server, MongoDB, Redis) at once.
- **Selected Option:** **Option B — PostgreSQL (primary) + MySQL (secondary)** in MVP; SQL Server, MongoDB, and Redis in Phase 07/Post-MVP adapter waves.
- **Reason:** Covers the majority of SaaS/startup stacks while keeping SQL AST parsing (`sqlglot`) unified and testable within 8 GB RAM local dev.
- **Trade-offs:** Delays MongoDB/Redis non-SQL policy engine until adapter v2.
- **Reversal Conditions:** If early enterprise design partners require SQL Server on Day 1, prioritize `pyodbc`/TDS adapter in PHASE-007.

### DEC-003: Deterministic SQL Policy Engine vs. LLM-First Classification
- **Problem:** How should DataGuard classify risky SQL statements and enforce approvals?
- **Selected Option:** **100% Deterministic AST Parsing (`sqlglot`) + Rule Engine** for all allow/warn/approve/block decisions; optional LLM (Phase 08) strictly for read-only human explanations.
- **Reason:** Mandatory safety requirement: never delegate security decisions to an LLM; deterministic rules provide 0ms-jitter, reproducible, auditable enforcement.

### DEC-004: Tech Stack Selection (FastAPI + PostgreSQL 16 + Next.js 15 + Redis/ARQ)
- **Problem:** Select a commercial-grade stack that also runs smoothly on Windows 11 + WSL2 Ubuntu (8 GB RAM, no GPU).
- **Selected Option:** Python 3.12 / FastAPI backend, PostgreSQL 16 (with `FORCE RLS`), Redis + ARQ lightweight worker, Next.js 15 (TypeScript) frontend.
- **Reason:** Low memory footprint (~1.2–1.8 GB total stack in Docker Compose), strong async I/O, mature `sqlglot`/`psycopg`/`asyncpg` ecosystem, and fast developer iteration.

### DEC-005: Commercial Pricing Model Hypothesis
- **Problem:** Select initial SaaS pricing structure.
- **Selected Option:** Tiered Base Subscription + Connection/Seat Allowances (Free Sandbox \$0, Starter \$99/mo, Business \$299/mo, Enterprise Custom).
- **Reason:** Anchored below pganalyze (\$149/1 server) and StrongDM (\$50/user/mo with 20-user minimum = \$1,000/mo) to capture startups and mid-market teams. Marked as **PROPOSED HYPOTHESIS** until validated in customer interviews.

### DEC-006: Sandbox Runtime Execution vs. WSL2 Docker / PostgreSQL 16 Deployment Artifacts
- **Problem:** The AI Studio Build sandbox provides Node.js 22 (`node:sqlite`) and Python 3.11 without a Docker daemon, local PostgreSQL server, or external SaaS credentials (Clerk/Stripe/Slack), while DataGuard requires both an immediately runnable Port 3000 full-stack application and WSL2 Docker/FastAPI/PostgreSQL `FORCE RLS` deployment deliverables.
- **Selected Option:** Implement the complete end-to-end DataGuard Control Plane, Outbound WSS Edge Agent, Deterministic SQL AST Policy Engine (`node-sql-parser`), Fail-Closed Tenant Isolation, DB-triggered Append-Only Hash-Chained Audit Ledger, Separation-of-Duties Approvals, Single-Use Signed Leases, Multi-Engine Posture Scanner, Read-Only AI Explainer, Sandbox Billing Webhooks, and Enterprise SaaS Console as a live runnable TypeScript full-stack platform (`server.ts` + `src/`), alongside complete WSL2-budgeted (`<= 2.5 GB`) Docker Compose (`docker-compose.yml`), PostgreSQL 16 `FORCE ROW LEVEL SECURITY` schema (`infra/docker/init_rls.sql`), FastAPI + `sqlglot` (`apps/api/`), Outbound Agent (`apps/agent/`), ARQ Worker (`apps/worker/`), and GitHub Actions CI (`.github/workflows/ci.yml`).
- **Status:** Accepted for `PHASE-000`–`PHASE-012` (`PASS WITH APPROVED LIMITATIONS` for live Docker/PostgreSQL daemon verification `TEST-004`/`TEST-023`/`TEST-025`, which execute automatically in CI/WSL2 Docker hosts).

