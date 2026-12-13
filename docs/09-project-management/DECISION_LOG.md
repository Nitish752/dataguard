# DataGuard — Engineering Decision Log

- **Document Status:** ACTIVE (Phase 2 Complete / Sandbox Verified)
- **Owner:** Principal Software Architect
- **Last Verified:** 2026-12-12
- **Note:** Complements historical `00_Governance/DECISION_LOG.md` (`DEC-001`–`DEC-006`) for the active Phase 0–10 engineering roadmap.

| Decision ID | Date | ADR Reference | Summary | Status | Owner Action Needed |
|---|---|---|---|---|---|
| `EDEC-001` | 2026-12-12 | [ADR-001](../02-architecture/ADR/ADR-001-CANONICAL-BACKEND-RUNTIME.md) | Consolidate on TypeScript/Express Control Plane & standalone TypeScript Edge Agent; retired Python Control Plane/Worker stubs (`apps/api/`, `apps/worker/`); `apps/agent/` retained until Phase 4 | **ACCEPTED (Phase 2)** | Implemented for Control Plane (`EV-P2-01`) |
| `EDEC-002` | 2026-12-12 | [ADR-002](../02-architecture/ADR/ADR-002-POSTGRESQL-PERSISTENCE-AND-FORCE-RLS.md) | Canonical PostgreSQL 16 persistence (`pg` pool + versioned migrations + 16-table `FORCE RLS` + 7 locked `SECURITY DEFINER` pre-auth/agent functions); retain SQLite strictly behind explicit `ALLOW_SANDBOX_SQLITE=true` for unit tests / AI Studio preview | **ACCEPTED (Phase 2)** | Implemented & sandbox-verified (`EV-P2-01`; live PG 16 run pending WSL2/CI) |
| `EDEC-003` | 2026-12-12 | [ADR-003](../02-architecture/ADR/ADR-003-EXECUTION-LEASE-CRYPTOGRAPHY.md) | Execution lease `v2` cryptographic signing covering `sql_sha256` (exact SQL bytes), `dialect`, `agent_id`, `requester_id`, `approver_ids`, `nonce`, `key_id` using HMAC-SHA256 | **ACCEPTED (Phase 1)** | Implemented & verified (`EV-P1-01`) |
| `EDEC-004` | 2026-12-12 | [ADR-004](../02-architecture/ADR/ADR-004-AGENT-AUTH-AND-TRANSPORT.md) | Remove unauthenticated `register_existing`; enforce persistent `agent_secret` (`token_hash` + `timingSafeEqual`) on WS `auth`, bind `pendingDispatches` to `(agent_id, org_id)`, remove silent offline fallback (`503 AGENT_OFFLINE`) | **ACCEPTED (Phase 1)** | Implemented & verified (`EV-P1-01`) |
| `EDEC-005` | 2026-12-12 | [ADR-005](../02-architecture/ADR/ADR-005-GOVERNED-MCP-SERVER.md) | Build Governed MCP server (`@modelcontextprotocol/sdk`) exposing exact 5 tools over both Streamable HTTP (`/mcp`) and `stdio` sharing Control Plane auth/RBAC/policy/lease/audit | **PROPOSED** | Confirm dual transport (HTTP + `stdio`, Recommended) before Phase 6 |
| `EDEC-006` | 2026-12-12 | [ADR-006](../02-architecture/ADR/ADR-006-PACKAGE-MANAGER-AND-CI-STRATEGY.md) | Standardize package manager & lockfile across repo, Docker, and CI (`npm` + `package-lock.json` recommended vs `bun` + `bun.lock`) and patch 6 baseline CVEs | **PROPOSED** | Confirm Option A (`npm`) vs Option B (`bun`) before Phase 8 |
| `EDEC-007` | 2026-12-12 | Policy | Preserve historical `00_Governance/`–`17_Final_Audit/` directories intact as baseline archive; maintain active Phase 0–10 specs, trackers, and evidence under `/docs/` | **ACTIVE** | Informational |
