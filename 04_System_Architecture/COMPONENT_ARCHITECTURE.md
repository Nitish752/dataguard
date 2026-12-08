# Component Architecture

**Document ID:** ARC-002

| Component | Package / Path | Responsibility | External Dependencies |
|---|---|---|---|
| `iam` | `apps/api/src/modules/iam` | JWT/OIDC verification, RBAC guardrails, API key hashing | Clerk / OIDC JWKS |
| `tenants` | `apps/api/src/modules/tenants` | Org, Workspace, Membership, RLS session context setter | PostgreSQL 16 |
| `agents` | `apps/api/src/modules/agents` | Pairing tokens, WSS gateway, heartbeats, command dispatch | Redis Pub/Sub |
| `policy` | `apps/api/src/modules/policy` | `sqlglot` AST parser, risk classifier, deterministic rule evaluator | `sqlglot` (MIT) |
| `approvals` | `apps/api/src/modules/approvals` | Query request lifecycle, TTL leases, Slack/Web approval hooks | Slack Webhook API |
| `audit` | `apps/api/src/modules/audit` | Append-only hash-chained `audit_events`, verification & export | PostgreSQL 16 |
| `posture` | `apps/api/src/modules/posture` | Scheduled posture checks, health metrics, findings | ARQ Worker |
| `billing` | `apps/api/src/modules/billing` | Stripe Checkout/Portal, webhook processor, entitlement enforcement | Stripe API |
| `dataguard-agent` | `apps/agent` | Outbound WSS client, local Vault/env secret reader, DB adapters | `psycopg`, `aiomysql` |
