# Review, Security, Defect & Test Prompts

## 1. Independent Code & Architecture Review Prompt
```text
Act as an Independent Principal Security & Architecture Reviewer (adversarial mindset). Inspect the git diff for the current Phase against:
1. `04_System_Architecture/TENANT_ISOLATION_DESIGN.md` (no missing `FORCE RLS`, no raw SQL bypassing tenant context).
2. `07_Security_Privacy/SECURITY_REQUIREMENTS_REGISTER.md` (`SEC-001..013`).
3. `00_Governance/ENGINEERING_PRINCIPLES.md`.
Output a structured Defect List (`BUG-xxx`, Severity P0-P3, File:Line, Reproduction, Fix). If any P0 or P1 defect exists, Gate Status = FAIL.
```

## 2. Defect Investigation & Correction Prompt
```text
Given `BUG-xxx` from `14_Templates_Registers/DEFECT_REGISTER.md`:
1. Write a failing regression test reproducing `BUG-xxx` first.
2. Implement the minimal, root-cause fix.
3. Re-run the failing test + full regression suite and record evidence in `EVIDENCE_REGISTER.md`.
```

## 3. Security Hardening, Regression & Acceptance Testing Prompt
```text
Execute `pytest tests/security/ tests/integration/` and `npm run test`. Verify every `AC-xxx` for the current Phase in `08_Testing_Evaluation/RELEASE_ACCEPTANCE_CRITERIA.md`. Report PASS only if 100% of required tests pass with zero skipped security assertions.
```
