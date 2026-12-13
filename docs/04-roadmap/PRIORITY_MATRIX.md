# DataGuard — Priority Matrix

- **Document Status:** ACTIVE (Phase 0 Baseline)
- **Owner:** Technical Project Manager / Application Security Lead
- **Last Verified:** 2026-12-12

## 1. Priority Classification Rules
- **P0 (Critical / Immediate Blocker):** Exploitable security flaws (`FND-001`–`FND-005`), tenant data isolation (`FND-006`, `FND-013`), and release/production gates. Must be resolved before exposing the platform or building higher-level integrations (like MCP).
- **P1 (High / Core Product & Security):** SQL AST hardening (`FND-007`), real PG/MySQL edge execution (`FND-008`), approval/audit governance (`FND-010`), governed MCP server (`FND-011`), identity/RBAC/posture (`FND-009`, `FND-014`), dependency CVE remediation, and automated QA (`>=100` security tests, E2E).
- **P2 (Medium / Operational Hardening):** Memory-bound caches, graceful shutdown, Prometheus `/metrics`, OpenTelemetry tracing, and performance benchmarks (`FND-015`).

## 2. Priority Distribution Across Phases
| Priority | Count of Tasks | Included Task IDs |
|---|---|---|
| **P0** | 17 | `T-0001`–`T-0003`, `T-0101`–`T-0107`, `T-0201`, `T-0203`–`T-0205`, `T-0904`, `T-1001`, `T-1002` |
| **P1** | 21 | `T-0202`, `T-0301`–`T-0303`, `T-0401`–`T-0404`, `T-0501`–`T-0504`, `T-0601`–`T-0603`, `T-0701`–`T-0703`, `T-0801`, `T-0901`, `T-0902` |
| **P2** | 3 | `T-0802`, `T-0803`, `T-0903` |
| **Total** | **41** | Full Phase 0–10 implementation backlog |
