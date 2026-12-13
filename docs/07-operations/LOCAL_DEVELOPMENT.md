# DataGuard — Local Development Guide (WSL2 Ubuntu / 8 GB RAM)

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** DevOps & Reliability Lead
- **Last Verified:** 2026-12-12
- **Related Documents:** [ENVIRONMENT_CONFIGURATION.md](./ENVIRONMENT_CONFIGURATION.md) · [DATABASE_MIGRATIONS.md](./DATABASE_MIGRATIONS.md)

## 1. Target Developer Hardware Profile
- **Machine:** Windows + WSL2 Ubuntu, Intel Core i3-1125G4, **8 GB RAM**, Docker Engine via WSL2, no GPU.
- **Memory Discipline:** Configure `%UserProfile%\.wslconfig` (`memory=4GB`, `swap=2GB`) and run incremental test suites rather than booting all optional services simultaneously.

## 2. Running in Sandbox Mode (Works in Both AI Studio & Local WSL2)
```bash
# Install dependencies (see ADR-006 for lockfile unification in Phase 8)
npm install

# Type-check, run baseline security suite, and build frontend
npm run lint
npm test
npm run build

# Start Control Plane + Vite UI on http://127.0.0.1:3000
ENABLE_DEV_PERSONAS=true npm run dev
```

## 3. Running Local PostgreSQL 16 & Integration Tests (WSL2 Ubuntu Only)
> **Note:** Google AI Studio does not provide Docker or PostgreSQL daemons. Run the commands below on your WSL2 Ubuntu machine once Phase 2 migrations are implemented:

```bash
# 1. Start PostgreSQL 16 only (lightweight ~120 MB RSS)
export POSTGRES_PASSWORD="local_dev_only_change_me"
docker compose up -d postgres

# 2. Verify Postgres health
docker compose exec postgres pg_isready -U dataguard_admin -d dataguard

# 3. Run Phase 2 live PostgreSQL FORCE RLS integration suite (available after Phase 2)
# DATABASE_URL="postgresql://dataguard_app:<app_pw>@127.0.0.1:5432/dataguard" npm run test:pg

# 4. Inspect container RSS to verify <= 2.5 GB budget
docker stats --no-stream
```

## 4. Initializing Git & Syncing to GitHub (WSL2 Local Workflow)
The Google AI Studio workspace currently does **not** contain a `.git` repository (`git status` returned `fatal: not a git repository`). When exporting or syncing to your local GitHub repo:
```bash
git status -sb
git checkout -b phase-0-docs-baseline
git add docs/
git commit -m "docs(phase-0): establish engineering documentation, audit revalidation, ADRs, and Phase 0-10 backlog"
git push -u origin phase-0-docs-baseline
```
