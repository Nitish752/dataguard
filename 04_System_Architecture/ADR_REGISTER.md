# Architecture Decision Records (ADR Register)

**Document ID:** ARC-008

| ADR ID | Title | Status | Summary & Rationale |
|---|---|---|---|
| ADR-001 | Modular Monolith (FastAPI + Next.js + ARQ) | Accepted | Minimizes operational & RAM overhead (<2.5 GB in WSL2) while preserving clean module boundaries. |
| ADR-002 | PostgreSQL `FORCE RLS` for Tenant Isolation | Accepted | Database-enforced fail-closed multi-tenancy prevents ORM filter-omission bugs from leaking tenant data. |
| ADR-003 | Outbound-Only Edge Agent (`dataguard-agent`) | Accepted | Eliminates inbound VPC firewall rules and keeps raw DB credentials inside customer perimeter. |
| ADR-004 | Deterministic `sqlglot` AST Policy Engine | Accepted | Zero LLM involvement in security/blocking decisions; deterministic, auditable, sub-5ms evaluation. |
| ADR-005 | Hash-Chained Append-Only `audit_events` | Accepted | Provides cryptographic tamper-evidence for SOC 2 / ISO 27001 audit exports without blockchain bloat. |
| ADR-006 | Native Async DB Drivers over Wire-Protocol Proxy | Accepted | `psycopg3` / `aiomysql` in agent avoid fragile wire-protocol parsing for MVP operational governance. |
| ADR-007 | Stripe Billing + Webhook Entitlement Sync | Accepted | Industry-standard SaaS subscription lifecycle with local PostgreSQL entitlement cache. |
| ADR-008 | Read-Only AI Explainer Isolation (Phase 08) | Accepted | Optional LLM module receives only sanitized schemas/normalized SQL; zero tool-calling rights. |
