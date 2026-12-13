# Project Risk Register

| Risk ID | Description | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| RISK-001 | Customer validation interviews fail to confirm $99–$299/mo WTP | Medium | High | Run 15 interviews during Phase 00–02 before locking Phase 10 billing |
| RISK-002 | SQL parser (`sqlglot`) edge case allows dialect-specific bypass | Low | Critical | Fail closed on parse errors; add 200+ dialect tests & read/write DB role split |
| RISK-003 | Local WSL2 8 GB RAM exhaustion during dev | Medium | Medium | Strict Docker Compose `mem_limit` (<2.5 GB total) |
