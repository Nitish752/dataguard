# DataGuard `apps/` Consolidation Note (`ADR-001` / Phases 2 & 4)

Per **ADR-001** (`docs/02-architecture/ADR/ADR-001-CANONICAL-BACKEND-RUNTIME.md`):
- The canonical **Control Plane** is the TypeScript/Express server in `src/server/` + `server.ts`, backed by PostgreSQL 16 (`src/server/db/postgresStore.ts` + `migrations/0001_init.sql`).
- The legacy Python FastAPI (`apps/api/`) and ARQ worker (`apps/worker/`) prototype stubs were retired in **Phase 2 (`T-0202`)** to eliminate duplicate SQL policy engines and conflicting runtime contracts (`FND-012`).
- PostgreSQL 16 `FORCE RLS` integration tests live in `tests/pg.rls.test.ts` (Vitest + `pg`).
- The legacy Python agent stub (`apps/agent/agent.py`) was retired in **Phase 4 (`T-0404`)** and replaced by the canonical standalone TypeScript outbound-only Edge Agent in `src/agent/` (`npm run agent:start`, `infra/docker/Dockerfile.agent`) with real PostgreSQL (`pg`) and MySQL (`mysql2`) execution adapters.
