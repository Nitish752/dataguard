# Test Strategy — DataGuard

**Document ID:** QA-001

- **Unit Tests (`pytest`, `vitest`)**: SQL AST risk classifier (200+ query corpus), RBAC matrix, hash-chain math, Stripe webhook idempotency.
- **Integration Tests (`pytest` + Docker Postgres/MySQL)**: `FORCE RLS` cross-tenant isolation, `dataguard-agent` WSS pairing & query timeout enforcement, approval lease anti-replay.
- **Security & Abuse Tests**: SQL smuggling, self-approval, SSRF, log secret redaction, prompt injection (Phase 08).
- **Performance Tests**: Local WSL2 8 GB RAM footprint (`docker stats`), API p95 latency <= 150ms.
- **E2E Tests (`Playwright`)**: Signup -> Org -> Pair Agent -> Submit Query -> Approve -> Verify Audit Hash Chain.
