# Google AI Studio Implementation Prompt Index

**Document ID:** PRM-000
**Purpose:** Self-contained prompt execution system for Google AI Studio + Antigravity/local WSL2.

## Prompt Inventory
1. `00_MASTER_AND_CONTEXT_PROMPTS.md` — Master Implementation Prompt & Engineering Principles Context Prompt.
2. `01_REPO_INIT_AND_INSPECTION_PROMPTS.md` — Repository Initialization Prompt & Pre-Implementation Inspection Prompt.
3. `02_PHASE_PROMPTS_00_TO_06.md` — Self-contained Phase Prompts for `PHASE-000` through `PHASE-006` (Core MVP).
4. `03_PHASE_PROMPTS_07_TO_13.md` — Self-contained Phase Prompts for `PHASE-007` through `PHASE-013` (Extended + Launch).
5. `04_MILESTONE_AND_TASK_PROMPTS.md` — Milestone (`MS-001..014`) & Critical Task Prompts (`TASK-005`, `TASK-010`, `TASK-013`, `TASK-015`).
6. `05_REVIEW_SECURITY_AND_TEST_PROMPTS.md` — Code Review, Architecture Review, Defect Investigation, Security Hardening, Regression & Acceptance Test Prompts.
7. `06_RELEASE_HANDOFF_AND_ROLLBACK_PROMPTS.md` — Release Prep, Clean-Env Verification, Handoff Report, and Rollback/Recovery Prompts.

## Tool Limitations & Human Actions Required
Google AI Studio cannot directly access your local WSL2 shell, Docker daemon, GitHub account, or Stripe Dashboard without an orchestration tool (e.g., Antigravity) or manual terminal execution. Human owner action is required for: (1) Stripe live keys, (2) Cloud credentials, (3) Customer interviews, and (4) Release gate approvals.
