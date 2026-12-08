# Project Governance & Release Cycle

**Document ID:** GOV-002
**Version:** 1.0.0

## 1. Mandatory 16-Step Milestone & Phase Release Cycle
Every milestone (`MS-xxx`) and phase (`PHASE-xxx`) must execute and record all 16 steps before advancing:
1. Pre-implementation repository and documentation inspection.
2. Scope and dependency verification against `09_Implementation_Roadmap/DEPENDENCY_REGISTER.md`.
3. Approved implementation on a feature branch.
4. Unit and integration testing (automated via Pytest / Vitest).
5. Independent technical review (code + architecture review prompt).
6. Defect identification and triage logged in `14_Templates_Registers/DEFECT_REGISTER.md`.
7. Required defect correction (all P0/P1 defects resolved).
8. Security hardening verification against `07_Security_Privacy/SECURITY_REQUIREMENTS_REGISTER.md`.
9. Regression testing across all prior phases.
10. Acceptance testing against `AC-xxx` criteria.
11. Documentation updates (`DECISION_LOG.md`, `CHANGELOG.md`, `PROJECT_STATUS.md`).
12. Release preparation (tag, migration check, rollback script).
13. Clean-environment release verification (fresh Docker Compose / CI build).
14. Evidence collection logged in `14_Templates_Registers/EVIDENCE_REGISTER.md`.
15. Final handoff report using `14_Templates_Registers/HANDOFF_TEMPLATE.md`.
16. Project-owner approval at the release gate.

## 2. Allowed Gate Statuses
- **PASS**: All acceptance criteria, tests, security checks, and evidence items verified.
- **PASS WITH APPROVED LIMITATIONS**: Core criteria met; non-blocking limitations explicitly documented and approved by Project Owner (e.g., pending live customer interviews before public launch).
- **BLOCKED**: External dependency, missing credential, or prerequisite gate unresolved. **Stop work on dependent tasks.**
- **FAIL**: Acceptance criteria, tenant isolation, or security tests failed. **Must remediate before proceeding.**

## 3. Truthfulness & Anti-Fabrication Policy
- Never label a documentation checkpoint as implemented software.
- Never label passing unit tests as production readiness.
- Never claim SOC 2, ISO 27001, HIPAA, or GDPR certification without independent third-party audit evidence.
- Distinguish clearly between: **Verified Fact** (tool/test output), **Proposed Target** (metric goal), **Assumption** (explicitly logged), and **Measured Result** (benchmark output).
