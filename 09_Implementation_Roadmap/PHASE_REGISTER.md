# Phase Register (PHASE-000 to PHASE-013)

**Document ID:** RDM-002

| Phase ID | Title | Epic | Prerequisites | Key Deliverables & Exit Gate |
|---|---|---|---|---|
| PHASE-000 | Repository Foundation & Dev Env | EPIC-001 | None | Monorepo, Docker Compose (<2.5GB RAM), FastAPI/Next.js health, GitHub Actions CI |
| PHASE-001 | SaaS Foundation, Identity & RLS | EPIC-002 | PHASE-000 | Orgs, Workspaces, OIDC/JWT, RBAC, PostgreSQL `FORCE RLS` + TEST-003/004/005 |
| PHASE-002 | Core DB Domain & Adapters | EPIC-003 | PHASE-001 | `db_targets`, Postgres & MySQL adapters, read/write role split, timeouts (TEST-008..010) |
| PHASE-003 | Outbound Edge Agent & Secrets | EPIC-003 | PHASE-002 | `dataguard-agent` Docker, WSS gateway, 15-min pairing tokens, local DSN resolution (TEST-006..007) |
| PHASE-004 | Activity Monitoring & Audit Engine | EPIC-004 | PHASE-003 | Append-only `audit_events`, SHA-256 hash chain, `/audit/verify`, JSON/CSV export (TEST-016..017) |
| PHASE-005 | SQL Risk Detection & Policy Engine | EPIC-005 | PHASE-002 | `sqlglot` AST classifier, fail-closed parser, workspace policy rules (TEST-011..012) |
| PHASE-006 | Controlled Ops & Approval Workflows | EPIC-005 | PHASE-004, PHASE-005 | Approval state machine, Web/Slack hooks, single-use leases, anti-self-approval (TEST-013..015) |
| PHASE-007 | DB Health, Posture & Extended Adapters | EPIC-006 | PHASE-003 | Posture scanner (TLS, superusers, `pgAudit`, locks, backups) + SQL Server/Mongo/Redis adapters |
| PHASE-008 | AI-Assisted Investigation (Optional) | EPIC-006 | PHASE-006 | Read-only query/incident explainer with prompt-injection defense (TEST-024) |
| PHASE-009 | SaaS Dashboard & Customer UX | EPIC-007 | PHASE-006, PHASE-007 | Next.js 15 Console (Targets, Query Runner, Approvals, Audit, Posture) |
| PHASE-010 | Billing, Subscriptions & Entitlements | EPIC-007 | PHASE-001, PHASE-009 | Stripe Checkout/Portal, idempotent webhooks, plan quota enforcement (TEST-022) |
| PHASE-011 | E2E Integration & Perf Testing | EPIC-008 | PHASE-010 | Playwright E2E, WSL2 RAM & API p95 benchmarks (TEST-023, TEST-025) |
| PHASE-012 | Security Hardening & Release Candidate | EPIC-008 | PHASE-011 | Log scrubbing, SSRF, rate limiting, full security audit & RC tag (TEST-018..020) |
| PHASE-013 | Production Deployment & Commercial Launch | EPIC-008 | PHASE-012 + Owner Approval + Customer Validation | Cloud deploy, monitoring/DR verified, Stripe live mode, public launch |
