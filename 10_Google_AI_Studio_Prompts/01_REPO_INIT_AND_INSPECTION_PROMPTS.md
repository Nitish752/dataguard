# Repository Initialization & Inspection Prompts

## 1. Repository Initialization Prompt (`PHASE-000` / `TASK-001`)
```text
IDs: PHASE-000, MS-001, TASK-001, TASK-002, TASK-003
PREREQUISITES: Empty workspace or fresh git repo `dataguard/`.
REFERENCE DOCS: `11_Repository_And_DevOps/REPOSITORY_STRUCTURE.md`, `11_Repository_And_DevOps/DEV_ENVIRONMENT_WSL_8GB.md`.
SCOPE:
1. Create monorepo layout: `apps/api`, `apps/web`, `apps/agent`, `apps/worker`, `infra/docker`, `docs/` (copy/link package).
2. Create `docker-compose.yml` with `postgres:16-alpine` (mem_limit 512m), `redis:7-alpine` (mem_limit 128m), `api`, `worker`, `web` with total RAM <= 2.5 GB.
3. Initialize FastAPI in `apps/api` with `GET /health` checking Postgres & Redis connectivity, plus `pytest` harness (`TEST-001`).
4. Initialize Next.js 15 + TypeScript + Tailwind in `apps/web` with `/health` check page.
5. Add `.github/workflows/ci.yml` running `ruff`, `pytest`, and `tsc --noEmit`.
RESTRICTIONS: Do not hardcode secrets; provide `.env.example`. Do not add Elasticsearch/Kafka/heavy observability containers.
ACCEPTANCE & EVIDENCE: Run `docker compose up -d --build`, `curl -f http://localhost:8000/health`, `pytest`, and `docker stats --no-stream`. Paste exact outputs in `EVIDENCE_REGISTER.md`.
```

## 2. Repository Inspection Prompt (Pre-Implementation Step 1)
```text
IDs: ALL PHASES (Step 1 of 16-Step Release Cycle)
SCOPE: Before writing any code for the target Phase:
1. Inspect `git status`, `git log -n 5`, `00_Governance/PROJECT_STATUS.md`, and `14_Templates_Registers/DEFECT_REGISTER.md`.
2. Verify all prerequisite Phases in `09_Implementation_Roadmap/DEPENDENCY_REGISTER.md` have Gate Status = PASS or PASS WITH APPROVED LIMITATIONS.
3. Confirm no open P0/P1 defects exist in `DEFECT_REGISTER.md`.
OUTPUT: A concise Pre-Implementation Readiness Check (GO / BLOCKED) listing verified prerequisites. If any prerequisite is incomplete, output BLOCKED and stop.
```
