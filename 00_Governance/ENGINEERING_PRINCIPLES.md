# Engineering Principles — DataGuard

**Document ID:** GOV-003
**Version:** 1.0.0

## 1. Core Principle: No Unmeasured Expectations. No Unsupported Guarantees.
Every requirement (`REQ-xxx`) and security control (`SEC-xxx`) must define its formula, measurement source, baseline, target, failure threshold, and verification evidence.

## 2. Mandatory Safety & Multi-Tenancy Rules
1. **Deterministic Authorization**: Enforce RBAC and SQL policy checks in deterministic Python/SQL code. Never delegate security decisions to an LLM.
2. **Fail-Closed Tenant Isolation**: Every tenant-scoped table in PostgreSQL must enforce `FORCE ROW LEVEL SECURITY` using `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid`. Missing tenant context returns zero rows and raises an error on write.
3. **Zero Raw Superuser Credentials in SaaS**: Customer database credentials stay in customer infrastructure (via `dataguard-agent` + customer KMS/Vault/env) or per-tenant envelope-encrypted secrets with least-privilege roles.
4. **Read/Write Separation**: Read-only posture checks use dedicated read-only DB roles; approved write/DDL operations execute through scoped, time-bounded execution contexts.
5. **Immutable Audit Trail**: `audit_events` table is append-only (no `UPDATE`/`DELETE` grants for application role) with SHA-256 hash chaining per tenant.
6. **Prompt Injection Defense**: Database content (table names, row values, error messages) passed to any optional AI explanation module (Phase 08) must be treated as untrusted data, stripped of control instructions, and never allowed to trigger tool calls or SQL execution directly.
7. **Resource & Timeout Controls**: Every query executed via DataGuard enforces `statement_timeout`, `lock_timeout`, and row-count caps.
8. **CPU-Friendly Local Development**: Full stack (FastAPI + PostgreSQL + Redis + Next.js + 1 test agent) must run smoothly on Windows 11 + WSL2 Ubuntu with 8 GB RAM and no GPU.
