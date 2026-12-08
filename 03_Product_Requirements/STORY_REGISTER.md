# User Story Register — DataGuard

**Document ID:** PRD-006

| Story ID | Persona | User Story | Priority | Linked Req | Acceptance Criteria |
|---|---|---|---|---|---|
| STORY-001 | Platform Admin | As a Platform Admin, I want my organization's data strictly isolated by PostgreSQL RLS, so that no other tenant can ever view or modify our records. | P0 | REQ-001 | AC-001, AC-002 |
| STORY-002 | Org Owner | As an Org Owner, I want to assign RBAC roles (`Owner`, `Admin`, `Approver`, `Operator`, `Auditor`), so that only authorized engineers can approve or run sensitive queries. | P0 | REQ-002 | AC-003 |
| STORY-003 | Org Owner | As an Org Owner, I want to create isolated Workspaces (e.g., `Staging`, `Production`), so that stricter policies apply to production databases. | P0 | REQ-001, REQ-002 | AC-004 |
| STORY-004 | Platform Engineer | As a Platform Engineer, I want to pair `dataguard-agent` via an outbound-only Docker command, so that I never open inbound firewall ports to our VPC. | P0 | REQ-003 | AC-005, AC-006 |
| STORY-005 | Security Lead | As a Security Lead, I want DB credentials kept in our local VPC environment/Vault, so that DataGuard SaaS never stores our raw production passwords. | P0 | REQ-003 | AC-007 |
| STORY-006 | DBA | As a DBA, I want separate read-only and scoped-write DB accounts configured per target, so that diagnostic queries never run with write privileges. | P0 | REQ-004 | AC-008 |
| STORY-007 | DBA | As a DBA, I want every query capped by `statement_timeout` and row limits, so that an accidental `SELECT *` cannot crash production. | P0 | REQ-008 | AC-009 |
| STORY-008 | Security Auditor | As a Security Auditor, I want an immutable, hash-chained log of every query and approval, so that I can verify no audit records were tampered with. | P0 | REQ-007 | AC-010, AC-011 |
| STORY-009 | Security Lead | As a Security Lead, I want destructive SQL (`DROP`, `TRUNCATE`, unbounded `DELETE`) automatically detected and blocked/gated, so that accidents are prevented before execution. | P0 | REQ-005 | AC-012, AC-013 |
| STORY-010 | Platform Engineer | As a Platform Engineer, I want customizable per-workspace policy rules, so that Staging allows `DDL` with warning while Production requires 2 approvals. | P0 | REQ-005 | AC-014 |
| STORY-011 | Backend Engineer | As a Backend Engineer, I want to request approval for a bounded production hotfix and get notified in Slack, so that I can resolve incidents safely without sharing passwords. | P0 | REQ-006 | AC-015, AC-016 |
| STORY-012 | Approver / DBA | As an Approver, I want to see the exact SQL, risk classification, target DB, and ticket justification before approving, so that I can make an informed decision. | P0 | REQ-006 | AC-017 |
| STORY-013 | Security Auditor | As a Security Auditor, I want to export filtered audit logs as JSON/CSV with verification hashes, so that I can attach evidence to SOC 2 audits. | P1 | REQ-007 | AC-018 |
| STORY-014 | SRE / DBA | As an SRE, I want automated security posture checks (TLS, superusers, `pgAudit`, locks), so that misconfigurations are caught continuously. | P1 | REQ-011 | AC-019 |
| STORY-015 | DBA | As a DBA, I want visibility into backup recency metadata and slow/blocking queries, so that I can verify recoverability and operational health. | P1 | REQ-011 | AC-020 |
| STORY-016 | Backend Engineer | As a Backend Engineer, I want optional AI-assisted explanation of slow queries or risk warnings, so that I understand *why* a query was flagged without bypassing security. | P2 | REQ-012 | AC-021 |
| STORY-017 | Org Owner | As an Org Owner, I want a clean SaaS dashboard showing connected DBs, pending approvals, and posture score, so that I have instant operational visibility. | P0 | REQ-001..011 | AC-022 |
| STORY-018 | Org Owner | As an Org Owner, I want self-serve Stripe subscription upgrades/downgrades and usage meters, so that our plan scales cleanly with our database count. | P0 | REQ-010 | AC-023, AC-024 |
