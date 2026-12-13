# DataGuard — Definition of Done (DoD)

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Technical Project Manager / Principal Architect
- **Last Verified:** 2026-12-12

## 1. Task-Level Definition of Done
A task in `TASK_TRACKER.md` may transition to **`VERIFIED`** ONLY when ALL of the following hold:
1. Implementation strictly respects approved phase scope and ADRs without altering unrelated working functionality.
2. Static checks pass (`npm run lint` / `tsc --noEmit` with 0 errors; `npm run build` succeeds when frontend/TS touched).
3. All required positive AND negative security tests for the task are implemented and executed, with actual output archived in `docs/08-evidence/`.
4. Any test that cannot run in the current sandbox (e.g., live PostgreSQL/MySQL/Playwright) is explicitly marked `NOT EXECUTED` (never `PASS`), with exact WSL2/CI verification commands provided — and the task remains `IN_REVIEW` or `BLOCKED` (never `VERIFIED`) until live execution evidence exists.
5. Documentation (`TASK_TRACKER.md`, `DEFECT_REGISTER.md`, `EVIDENCE_REGISTER.md`, `CHANGELOG.md`) is updated to match actual code.

## 2. Phase-Level Definition of Done
A phase is complete ONLY when:
1. All in-phase epics, stories, and mandatory tasks meet the Task DoD.
2. `docs/05-implementation/PHASE_XX/PHASE_COMPLETION_REPORT.md` is authored with honest counts of executed, passed, failed, and not-executed tests, remaining defects, limitations, and evidence links.
3. The Phase Exit Gate in `RELEASE_GATES.md` is reviewed and **explicitly approved by the Project Owner** (`APPROVE PHASE N+1`).
