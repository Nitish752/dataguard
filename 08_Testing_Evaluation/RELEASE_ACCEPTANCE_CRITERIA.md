# Release Acceptance Criteria (AC-001 to AC-024)

**Document ID:** QA-006

| AC ID | Story | Acceptance Criterion |
|---|---|---|
| AC-001 | STORY-001 | All tenant tables enforce `FORCE RLS` verified by TEST-003 |
| AC-002 | STORY-001 | App DB role verified non-superuser / non-bypassrls (TEST-004) |
| AC-003 | STORY-002 | 5 RBAC roles enforced across all API routes (TEST-005) |
| AC-004 | STORY-003 | Workspaces isolate policies between Staging and Production |
| AC-005 | STORY-004 | Agent pairs via outbound WSS using 15-min single-use token (TEST-006, TEST-007) |
| AC-006 | STORY-004 | Zero inbound ports required on customer VPC |
| AC-007 | STORY-005 | Raw DB passwords never transmitted to or stored in SaaS DB |
| AC-008 | STORY-006 | Read queries execute via `dg_read`; writes via `dg_write` (TEST-009) |
| AC-009 | STORY-007 | `statement_timeout` & `max_rows` terminate runaway queries (TEST-010) |
| AC-010 | STORY-008 | `audit_events` rejects `UPDATE`/`DELETE` (TEST-017) |
| AC-011 | STORY-008 | `/audit/verify` detects any manual row tampering |
| AC-012 | STORY-009 | `DROP`, `TRUNCATE`, unbounded `DELETE/UPDATE` blocked by default (TEST-011) |
| AC-013 | STORY-009 | Unparseable SQL fails closed (TEST-012) |
| AC-014 | STORY-010 | Per-workspace policy JSON overrides default risk actions |
| AC-015 | STORY-011 | Query requiring approval creates `PENDING` request & notifies Slack |
| AC-016 | STORY-011 | Approved single-use lease expires after TTL and cannot replay (TEST-015) |
| AC-017 | STORY-012 | Approver UI shows SQL, risk level, target, and ticket ID; blocks self-approval (TEST-014) |
| AC-018 | STORY-013 | Audit export produces valid JSON/CSV with verification hashes |
| AC-019 | STORY-014 | Posture scan detects missing TLS, extra superusers, missing `pgAudit` (TEST-021) |
| AC-020 | STORY-015 | Health panel displays WAL/binlog backup metadata and blocking locks |
| AC-021 | STORY-016 | Phase 08 AI explainer passes prompt-injection suite with 0 tool calls (TEST-024) |
| AC-022 | STORY-017 | Next.js dashboard displays targets, approvals, posture score, and audit log |
| AC-023 | STORY-018 | Stripe checkout & webhooks update org entitlements idempotently (TEST-022) |
| AC-024 | STORY-018 | Exceeding plan connection limit blocks new target creation cleanly |
