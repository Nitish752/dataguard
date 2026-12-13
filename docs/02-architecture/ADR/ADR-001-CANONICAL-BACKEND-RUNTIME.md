# ADR-001: Canonical Control Plane and Edge Agent Runtime Consolidation

- **Status:** PROPOSED (Requires Owner Approval before Phase 2/4 cleanup)
- **Date:** 2026-12-12
- **Deciders:** Project Owner, Principal Software Architect
- **Linked Findings:** `FND-012`

## Context
The repository currently contains two parallel backend tracks:
1. **Active TypeScript/Node 22 Stack (`server.ts`, `src/server/*`, `src/*`):** ~5,050 lines of running Control Plane REST API, SQL AST policy engine, WebSocket Agent Gateway, store, and 16 passing Vitest tests, serving the React/Vite UI on port 3000.
2. **Unexecuted Python Stubs (`apps/api/app/main.py` 50L, `apps/api/app/sql_policy.py` 211L, `apps/agent/agent.py` 63L, `apps/worker/worker.py` 23L):** Syntax-checked only; never executed against PostgreSQL/Redis; duplicates SQL classification rules in `sqlglot` vs `node-sql-parser` and causes `docker-compose.yml` port/service mismatches (`web` on 3000 vs `api` on 8000).

Maintaining two parallel backends duplicates security rules (SQL policy engine, lease HMAC verification, RBAC, audit hashing) and creates drift risk.

## Decision
1. Adopt **TypeScript / Node.js 22 / Express** (`src/server/`) as the **single canonical Control Plane runtime** hosting REST (`/api/v1/*`), the WebSocket Agent Gateway (`/api/v1/agent/ws`), and the Governed MCP Server (`src/mcp/`).
2. Build the **standalone Edge Agent** (`Phase 4`) in **TypeScript / Node.js 22** (`src/agent/` or `packages/agent/`) so Control Plane and Edge Agent share exact lease schema, canonical HMAC verification, and protocol types with zero serialization drift, while running in an independent process/container (`<= 128 MB RSS`) with real `pg` and `mysql2` drivers.
3. **Retire/Archive `apps/api/`, `apps/worker/`, and `apps/agent/` Python stubs** once PostgreSQL persistence (Phase 2) and the standalone TypeScript edge agent (Phase 4) are implemented — keeping `docker-compose.yml` focused on `postgres`, `control-plane`, `agent`, and optional test target DBs (`target-pg`, `target-mysql`) to stay well under the 2.5 GB WSL2 8 GB RAM budget.

## Consequences
- **Positive:** Single authoritative security engine; zero cross-language lease/SQL drift; native `@modelcontextprotocol/sdk` TypeScript support; smaller Docker memory footprint on 8 GB RAM WSL2 laptop.
- **Negative / Trade-offs:** `node-sql-parser` has narrower PostgreSQL dialect edge coverage than `sqlglot`, requiring Phase 3 AST hardening (dollar-quoting, tautology expansion, dangerous-function denylist, strict fail-closed handling) and a 250+ golden evaluation corpus to prove accuracy.
- **Approval Required:** Confirm whether to proceed with unified TypeScript for both Control Plane and standalone Edge Agent (Recommended), or keep the standalone Edge Agent in Python while unifying only the Control Plane in TypeScript.
