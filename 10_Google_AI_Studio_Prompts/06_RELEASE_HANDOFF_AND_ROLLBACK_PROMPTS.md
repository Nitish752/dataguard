# Release, Handoff & Rollback Prompts

## 1. Release Preparation & Clean-Environment Verification Prompt
```text
1. Update `11_Repository_And_DevOps/CHANGELOG.md` and `00_Governance/PROJECT_STATUS.md`.
2. Spin up a clean environment (`docker compose down -v && docker compose up -d --build`), run Alembic migrations from scratch, and execute the full test suite.
3. Record clean-env test output and container RAM usage in `14_Templates_Registers/EVIDENCE_REGISTER.md`.
```

## 2. Handoff Report Prompt
```text
Generate a completed Handoff Report using `14_Templates_Registers/HANDOFF_TEMPLATE.md` for `<PHASE-XXX>`. Include exact test counts, evidence links, open limitations, and explicit Gate Status (`PASS | PASS WITH APPROVED LIMITATIONS | BLOCKED | FAIL`).
```

## 3. Rollback & Recovery Prompt
```text
If `<PHASE-XXX>` fails clean-env verification or causes regression:
1. Revert the phase merge commit or run `alembic downgrade <prev_rev>`.
2. Re-run the previous phase's regression suite to confirm green baseline.
3. Log the incident in `DEFECT_REGISTER.md` and set Phase Gate Status = FAIL.
```
