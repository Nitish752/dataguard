# Milestone & Critical Task Prompts

## Generic Milestone Execution Template (`MS-001`..`MS-014`)
```text
MILESTONE: <MS-XXX> (Linked Phase: <PHASE-XXX>)
1. Run Repository Inspection Prompt (`01_REPO_INIT_AND_INSPECTION_PROMPTS.md`).
2. Implement all `TASK-xxx` items mapped to `<MS-XXX>` in `09_Implementation_Roadmap/TASK_REGISTER.md`.
3. Execute all linked `TEST-xxx` cases in `08_Testing_Evaluation/TEST_REGISTER.md`.
4. Run Code Review & Security Hardening Prompts (`05_REVIEW_SECURITY_AND_TEST_PROMPTS.md`).
5. Produce Handoff Report (`14_Templates_Registers/HANDOFF_TEMPLATE.md`) with Gate Status.
```

## Critical Task Prompt: `TASK-005` (Fail-Closed `FORCE RLS`)
```text
TASK-005 (REQ-001, SEC-001): Write Alembic migration creating `dataguard_app` (NOSUPERUSER, NOBYPASSRLS) and applying `ENABLE` + `FORCE ROW LEVEL SECURITY` to every tenant table using `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid`. Verify with `TEST-003` and `TEST-004`.
```

## Critical Task Prompt: `TASK-013` (Fail-Closed `sqlglot` AST Classifier)
```text
TASK-013 (REQ-005, SEC-003): Implement `classify_sql(sql: str, dialect: str) -> RiskAssessment` using `sqlglot.parse()`. Any syntax error, empty/unparseable AST, or multi-statement containing a write/DDL/drop node MUST fail closed (`CRITICAL` / `BLOCK`). Test against 200+ golden queries (`TEST-011`, `TEST-012`).
```
