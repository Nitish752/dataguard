# Security Architecture

**Document ID:** SEC-ARCH-001

1. **Zero-Trust Boundary**: Control Plane never holds customer DB passwords; Edge Agent holds no cross-tenant state.
2. **Deterministic Policy Enforcement**: All RBAC and SQL risk rules run in pure Python (`sqlglot`) before any execution lease is issued.
3. **Defense-in-Depth Multi-Tenancy**: JWT `org_id` -> FastAPI dependency -> PostgreSQL `SET LOCAL app.current_tenant_id` -> `FORCE ROW LEVEL SECURITY`.
4. **Transport & Storage Encryption**: TLS 1.3 in transit (WSS/HTTPS + DB `sslmode=require`); AES-256-GCM at rest for any stored tokens/Slack webhooks.
