# Incident Response & Security Policy

**Document ID:** SEC-IR-001

- **Severity Tiers**: SEV-1 (Cross-tenant exposure, credential compromise — <15 min response), SEV-2 (Auth/policy bypass — <1 hr), SEV-3 (Service degradation — <4 hr).
- **Emergency Kill Switch**: Org Admins or Platform Ops can revoke any `agent_id` immediately via `POST /api/v1/agents/{id}/revoke`, terminating its WSS session and invalidating all pending execution leases.
