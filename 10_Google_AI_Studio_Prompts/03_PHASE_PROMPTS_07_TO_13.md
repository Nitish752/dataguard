# Phase Implementation Prompts: PHASE-007 to PHASE-013

## PHASE-007 — DB Health, Posture & Extended Adapters
```text
IDs: PHASE-007, MS-008, EPIC-006, TASK-017, TASK-018 | REQs: REQ-011 | ACs: AC-019, AC-020 | TESTs: TEST-021
PREREQUISITES: PHASE-003 PASS.
SCOPE:
1. Implement ARQ scheduled posture scanner (`posture_findings` table) checking TLS, superuser counts, `pgAudit`/logging, blocking locks, and WAL/binlog backup recency.
2. Add read/posture adapters for SQL Server, MongoDB, and Redis (`05_Database_Integrations/DATABASE_COMPATIBILITY_MATRIX.md`).
3. Write `TEST-021` against seeded insecure DB configurations.
```

## PHASE-008 — AI-Assisted Investigation (Optional)
```text
IDs: PHASE-008, MS-009, EPIC-006, TASK-019 | REQs: REQ-012 | SECs: SEC-013 | ACs: AC-021 | TESTs: TEST-024
PREREQUISITES: PHASE-006 PASS.
REFERENCE DOCS: `07_Security_Privacy/ABUSE_CASES_AND_AI_SAFETY.md`.
SCOPE:
1. Implement configurable read-only AI explainer endpoint (`POST /api/v1/ai/explain-query`) summarizing normalized SQL and posture findings.
2. Treat all DB metadata/errors as untrusted text; bind zero DB/policy execution tools to the LLM.
3. Write `TEST-024` adversarial prompt-injection test suite (0% tool execution).
```

## PHASE-009 — SaaS Dashboard & Customer Experience
```text
IDs: PHASE-009, MS-010, EPIC-007, TASK-020 | ACs: AC-022
PREREQUISITES: PHASE-006 PASS AND PHASE-007 PASS.
SCOPE:
1. Build Next.js 15 App Router UI: Org/Workspace Switcher, Targets & Agent Pairing Wizard, SQL Query Runner with live Risk Badge, Approval Inbox, Immutable Audit Viewer + Export, and Posture Scorecards.
2. Verify TypeScript strict check (`tsc --noEmit`) and responsive layout.
```

## PHASE-010 — Billing, Subscriptions & Entitlements
```text
IDs: PHASE-010, MS-011, EPIC-007, TASK-021 | REQs: REQ-010 | ACs: AC-023, AC-024 | TESTs: TEST-022
PREREQUISITES: PHASE-001 PASS AND PHASE-009 PASS.
REFERENCE DOCS: `06_SaaS_Commercial_Architecture/SUBSCRIPTION_AND_BILLING_ARCHITECTURE.md`, `USAGE_METERING_AND_ENTITLEMENTS.md`.
SCOPE:
1. Implement `subscriptions` table (`FORCE RLS`), Stripe Checkout & Customer Portal endpoints, and idempotent webhook handler (`stripe_event_id` dedup).
2. Enforce hard connection/user entitlements on resource creation.
3. Write `TEST-022` using mocked/Stripe-CLI webhook payloads.
```

## PHASE-011 — End-to-End Integration & Performance Testing
```text
IDs: PHASE-011, MS-012, EPIC-008, TASK-022 | REQs: REQ-009 | TESTs: TEST-023, TEST-025
PREREQUISITES: PHASE-010 PASS.
SCOPE:
1. Run Playwright E2E suite (`TEST-025`) from signup -> agent pairing -> risky query -> approval -> audit chain verify.
2. Run WSL2 memory & API p95 benchmark (`TEST-023`): assert total RSS <= 2.5 GB and API p95 <= 150ms.
```

## PHASE-012 — Security Hardening & Release Candidate
```text
IDs: PHASE-012, MS-013, EPIC-008, TASK-023 | SECs: SEC-010, SEC-011, SEC-012 | TESTs: TEST-018..020
PREREQUISITES: PHASE-011 PASS.
SCOPE:
1. Verify structured log secret scrubbing (`TEST-018`), SSRF prevention (`TEST-019`), and Redis sliding-window rate limiting (`TEST-020`).
2. Run full regression suite, dependency vulnerability scan (`pip-audit`, `npm audit`), and tag Release Candidate `v1.0.0-rc.1`.
```

## PHASE-013 — Production Deployment & Commercial Launch
```text
IDs: PHASE-013, MS-014, EPIC-008, TASK-024
PREREQUISITES: PHASE-012 PASS + Customer Validation (`>=8/15` interviews) + Project Owner Gate Approval.
REFERENCE DOCS: `12_Deployment_And_Operations/DEPLOYMENT_ARCHITECTURE.md`, `13_Commercial_Launch/COMMERCIAL_LAUNCH_CHECKLIST.md`.
SCOPE: Provision production cloud infra, verify automated backups & DR restore drill, activate Stripe live mode, publish legal/privacy docs, and execute commercial launch checklist.
```
