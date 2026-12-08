# Task Register

**Document ID:** RDM-004

| Task ID | Phase | Milestone | Objective | Linked Story | Linked Tests |
|---|---|---|---|---|---|
| TASK-001 | PHASE-000 | MS-001 | Initialize monorepo (`apps/api`, `apps/web`, `apps/agent`, `apps/worker`) | — | TEST-001 |
| TASK-002 | PHASE-000 | MS-001 | Configure WSL2-friendly `docker-compose.yml` (Postgres 16, Redis 7) | — | TEST-023 |
| TASK-003 | PHASE-000 | MS-001 | Setup FastAPI skeleton, Pydantic settings, `/health`, GitHub Actions CI | — | TEST-001 |
| TASK-004 | PHASE-001 | MS-002 | Implement Alembic migrations for `organizations`, `workspaces`, `users`, `memberships` | STORY-001, STORY-003 | TEST-002 |
| TASK-005 | PHASE-001 | MS-002 | Create non-superuser `dataguard_app` role & `FORCE ROW LEVEL SECURITY` policies | STORY-001 | TEST-003, TEST-004 |
| TASK-006 | PHASE-001 | MS-002 | Implement OIDC/JWT middleware & deterministic 5-role RBAC dependencies | STORY-002 | TEST-005 |
| TASK-007 | PHASE-002 | MS-003 | Build `DatabaseAdapter` ABC + PostgreSQL (`psycopg3`) & MySQL (`aiomysql`) adapters | STORY-006 | TEST-008 |
| TASK-008 | PHASE-002 | MS-003 | Implement read/write role separation & `statement_timeout`/`max_rows` caps | STORY-006, STORY-007 | TEST-009, TEST-010 |
| TASK-009 | PHASE-003 | MS-004 | Implement pairing token API & WSS Agent Gateway in FastAPI | STORY-004 | TEST-006 |
| TASK-010 | PHASE-003 | MS-004 | Build `dataguard-agent` Docker container with local env/Vault DSN resolution | STORY-004, STORY-005 | TEST-007 |
| TASK-011 | PHASE-004 | MS-005 | Create append-only `audit_events` table + SHA-256 hash chaining service | STORY-008 | TEST-016, TEST-017 |
| TASK-012 | PHASE-004 | MS-005 | Implement `/audit/verify` & filtered JSON/CSV export endpoint | STORY-013 | TEST-017 |
| TASK-013 | PHASE-005 | MS-006 | Build `sqlglot` AST risk classifier (fail-closed) + 200-query test corpus | STORY-009 | TEST-011, TEST-012 |
| TASK-014 | PHASE-005 | MS-006 | Implement workspace-level policy rules CRUD & dry-run `/queries/evaluate` | STORY-010 | TEST-011 |
| TASK-015 | PHASE-006 | MS-007 | Implement `query_requests`, `approvals`, anti-self-approval & single-use TTL leases | STORY-011, STORY-012 | TEST-013, TEST-014, TEST-015 |
| TASK-016 | PHASE-006 | MS-007 | Add Slack interactive webhook notifications for pending approvals | STORY-011 | TEST-013 |
| TASK-017 | PHASE-007 | MS-008 | Implement ARQ posture scanner (TLS, superusers, `pgAudit`, locks, WAL/binlog) | STORY-014, STORY-015 | TEST-021 |
| TASK-018 | PHASE-007 | MS-008 | Add SQL Server, MongoDB & Redis read/posture adapters | STORY-014 | TEST-008 |
| TASK-019 | PHASE-008 | MS-009 | Implement isolated AI read-only query/incident explainer | STORY-016 | TEST-024 |
| TASK-020 | PHASE-009 | MS-010 | Build Next.js 15 App Router console (Targets, Query Runner, Approvals, Audit, Posture) | STORY-017 | TEST-025 |
| TASK-021 | PHASE-010 | MS-011 | Integrate Stripe Checkout, Customer Portal, idempotent webhooks & quota checks | STORY-018 | TEST-022 |
| TASK-022 | PHASE-011 | MS-012 | Execute Playwright E2E suite & WSL2 8GB RAM / API p95 benchmarks | All | TEST-023, TEST-025 |
| TASK-023 | PHASE-012 | MS-013 | Verify log scrubbing, SSRF protection, Redis rate limiting & tag RC | All | TEST-018, TEST-019, TEST-020 |
| TASK-024 | PHASE-013 | MS-014 | Provision cloud infra, backup/DR drill, live Stripe & launch checklist | All | Launch Gate |
