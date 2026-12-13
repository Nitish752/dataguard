# DataGuard — Program & Delivery Risk Register

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Technical Project Manager
- **Last Verified:** 2026-12-12
- **Security Risks:** See [SECURITY_RISK_REGISTER.md](../01-audit/SECURITY_RISK_REGISTER.md)

| Risk ID | Category | Risk Description | Likelihood | Impact | Mitigation / Contingency |
|---|---|---|---|---|---|
| `PR-001` | Environment | Google AI Studio sandbox lacks Docker, PostgreSQL 16, MySQL 8, Playwright browsers, and `.git` metadata — preventing live DB/E2E test execution directly inside AI Studio. | CERTAIN | HIGH | Implement real PG/MySQL/Playwright suites + exact WSL2 Docker & GitHub Actions CI runbooks; always label unexecuted tests `NOT EXECUTED` until executed on WSL2/CI and evidence archived. |
| `PR-002` | Resource Budget | Windows/WSL2 host has 8 GB RAM (i3-1125G4); running Postgres + MySQL + Control Plane + Agent + Playwright simultaneously may cause OOM/swap thrashing. | HIGH | MEDIUM | Consolidate on single TS runtime (`ADR-001`, eliminating Python/Redis overhead where unneeded), enforce Docker `mem_limit`, run partitioned test scripts incrementally, and measure RSS (`PERF-02`). |
| `PR-003` | Parser Coverage | `node-sql-parser` may fail on exotic PostgreSQL syntax (e.g., `$$` dollar-quoting, `DO` blocks, window/CTE edge cases). | MEDIUM | HIGH | Build pre-parser dollar-quote tokenizer + AST hardening + strict fail-closed fallback (`BLOCK` / `REQUIRE_APPROVAL`) + 250+ golden corpus evaluation in Phase 3. |
| `PR-004` | Dependency Breaking Changes | Upgrading `zod` (`3.25.x` → `4.x`) and `vitest` (`3.2.x` → `4.x`) to clear 6 CVEs (`EV-P0-02`) may interact with `@modelcontextprotocol/sdk` peer dependencies. | MEDIUM | MEDIUM | Verify `@modelcontextprotocol/sdk` Zod peer version compatibility before Phase 6/8 upgrades; test cleanly and archive audit evidence. |
| `PR-005` | Git Source of Truth | `.git` is absent inside the AI Studio container; manual export/sync is required to push commits to GitHub. | CERTAIN | LOW | Keep all edits cleanly organized under versioned directories and provide explicit git branch/commit commands in every Phase Completion Report. |
