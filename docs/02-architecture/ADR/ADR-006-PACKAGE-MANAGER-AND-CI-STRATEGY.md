# ADR-006: Package Manager, Lockfile, and Reproducible CI Strategy

- **Status:** **ACCEPTED & IMPLEMENTED (Phase 8 — `EV-P8-01`)**
- **Date:** 2026-12-12
- **Deciders:** Project Owner, DevOps Lead
- **Linked Findings:** `FND-009`, `FND-010`

## Context
At Phase 0, the repository contained `bun.lock` and no `package-lock.json`, while `infra/docker/Dockerfile.web` and `.github/workflows/ci.yml` executed `npm ci`. In addition, `bun audit` flagged 6 baseline CVEs (`zod@3.25.76` HIGH, `tinypool@1.1.1` 2 CRITICAL via `vitest@3.2.7`, `vitest`/`@vitest/mocker` 3 MODERATE).

## Decision (Implemented in Phase 8)
1. Adopted **Option A (`npm` + `package-lock.json`)** for Docker (`node:22-alpine` non-root) and GitHub Actions CI (`actions/setup-node@v4` with `npm ci` + `npm audit --audit-level=high`), while keeping `bun.lock` synchronized for local Bun tooling.
2. Upgraded `zod` (`>=4.6.6`) and `vitest` (`>=4.1.12`, pulling patched `tinypool` and `@vitest/mocker`), achieving **0 vulnerabilities** in both `bun audit` (`309` packages) and `npm audit` (`EV-P8-01`).
3. Modernized `.github/workflows/ci.yml` to drop retired Python stubs (`ADR-001`) and execute TypeScript lint, `npm audit`, full Vitest security/unit/MCP suites, Vite build, and live PostgreSQL 16 `FORCE RLS` + MySQL 8 adapter suites.

## Consequences
- **Positive:** Eliminates broken `npm ci` Docker/CI builds and clears all 6 baseline dependency CVEs (`DEF-009` closed).
