# Product Requirements Document (PRD) — DataGuard

**Document ID:** PRD-001
**Version:** 1.0.0
**Status:** Approved for Phase 00–06 Implementation

## 1. Product Scope (MVP vs. Post-MVP)
### MVP Scope (Phases 00–06, 09–10)
- Multi-tenant SaaS organizations, workspaces, RBAC (`Owner`, `Admin`, `Approver`, `Operator`, `Auditor`), and PostgreSQL `FORCE RLS` isolation.
- Outbound-only `dataguard-agent` (Docker) with mTLS/token registration and heartbeat.
- **PostgreSQL** and **MySQL** adapters with read/write credential separation.
- Deterministic SQL AST Risk Engine (`sqlglot`) classifying `READ`, `WRITE`, `DDL`, `PRIVILEGE`, `BULK_EXPORT`, `DESTRUCTIVE` + policy rules (`ALLOW`, `WARN`, `REQUIRE_APPROVAL`, `BLOCK`).
- Human-approved operational workflow (Web UI + Slack webhook/interactive approval) with `statement_timeout`, row limits, and single-execution leases.
- Tamper-evident, hash-chained `audit_events` log with JSON/CSV export.
- Basic Security Posture & Health checks (TLS status, superuser role count, `pgAudit`/logging status, active blocking locks).
- Stripe subscription billing, plan entitlements, and connection/user metering.

### Post-MVP Scope (Phases 07–08+)
- **SQL Server**, **MongoDB**, and **Redis** adapters (Phase 07).
- Backup & recovery metadata visibility (`msdb.dbo.backupset`, RDS snapshots, `pg_stat_archiver`).
- AI-assisted read-only query/incident explanation with prompt-injection sandboxing (Phase 08, conditional on safety verification).
- SCIM, SAML SSO, BYOK KMS envelope encryption (Enterprise tier).

## 2. Explicit Exclusions (What DataGuard Will NOT Build in MVP)
- Full SQL IDE / BI charting tool (use DataGrip/Metabase).
- Full database wire-protocol proxy for high-throughput application traffic (DataGuard governs *human & operational* access, not 50k TPS app pools).
- Automated schema migration CI/CD replacement for Flyway/Liquibase (DataGuard integrates/governs ad-hoc & operational changes).
