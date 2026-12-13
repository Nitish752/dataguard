# Phase 0 — Dependency Security Audit Report (`EV-P0-02`)

- **Execution Date:** 2026-12-12
- **Command Executed:** `bun audit` (`bun audit v1.4.5`)
- **Overall Result:** **FAIL — 6 Vulnerabilities Identified (2 CRITICAL, 1 HIGH, 3 MODERATE)**
- **Remediation Tracking:** `FND-009` / `T-0801` (Phase 8 `EPIC-801`; may be pulled forward if owner authorizes earlier dependency upgrade)

## Exact Advisories Reported
| Package | Dependency Type | Severity | Advisory ID | Summary |
|---|---|---|---|---|
| `zod@3.25.76` | **Direct runtime dependency** | **HIGH** | `GHSA-mrhx-c7xc-m3w5` | Memory exhaustion while validating oversized constrained collections (`<4.6.6`) |
| `tinypool@1.1.1` | Transitive (`vitest > tinypool`) | **CRITICAL** | `GHSA-5gmw-xhrv-c9v3` | Prototype pollution gadget in worker options leading to RCE (`<=2.1.0`) |
| `tinypool@1.1.1` | Transitive (`vitest > tinypool`) | **CRITICAL** | `GHSA-85c8-ppgw-ccpr` | Prototype pollution gadget to RCE in `run()` options (`<2.1.2`) |
| `vitest@3.2.7` | Direct devDependency | **MODERATE** | `GHSA-82fw-gwwq-j7x9` | Path traversal / arbitrary file read via `@vitest/mocker` redirect mock (`>=2.1.0 <4.1.11`) |
| `@vitest/mocker@3.2.7` | Transitive (`vitest > @vitest/mocker`) | **MODERATE** | `GHSA-82fw-gwwq-j7x9` | Path traversal / arbitrary file read via redirect mock (`>=2.1.0 <4.1.11`) |
| `@vitest/mocker@3.2.7` | Transitive (`vitest > @vitest/mocker`) | **MODERATE** | `GHSA-qxg6-89mg-rqv8` | Code injection via unauthenticated manual mock registration (`>=2.1.0-beta.7 <4.1.12`) |

## Lockfile / Build Hygiene Observation (`FND-010`)
- Repository contains `bun.lock` only (no `package-lock.json`).
- `infra/docker/Dockerfile.web:4` and `.github/workflows/ci.yml:16` both invoke `npm ci`, which requires `package-lock.json` and will fail immediately in Docker or GitHub Actions until unified under `ADR-006` (`T-0801`).
