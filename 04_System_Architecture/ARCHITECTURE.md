# System Architecture — DataGuard

**Document ID:** ARC-001
**Version:** 1.0.0

## 1. High-Level Architecture
DataGuard uses a **Modular Monolith Control Plane + Lightweight Outbound Edge Agent** architecture:
- **Frontend (`apps/web`)**: Next.js 15 (App Router, TypeScript, Tailwind CSS) serving the SaaS Console, Policy Builder, Approval Inbox, Posture Dashboard, and Billing Portal.
- **Control Plane API (`apps/api`)**: Python 3.12 + FastAPI (async) handling Auth/RBAC, Tenant Context, SQL Risk & Policy Engine (`sqlglot`), Approval State Machine, Audit Ingestion, Stripe Webhooks, and Agent WebSocket Gateway.
- **Background Worker (`apps/worker`)**: Redis + ARQ lightweight worker for scheduled posture scans, Slack notifications, audit export generation, and usage metering aggregation.
- **Control-Plane Database**: PostgreSQL 16 with `FORCE ROW LEVEL SECURITY` on all tenant-scoped tables and append-only hash-chained `audit_events`.
- **Edge Agent (`apps/agent`)**: Lightweight Python asyncio Docker container (`dataguard-agent`) deployed in customer VPCs. Connects **outbound-only** via WSS/TLS to Control Plane; executes approved/read-only queries locally against target DBs using customer-held credentials.

## 2. Why Modular Monolith (Not Microservices)
- Fits comfortably in **< 2.5 GB RAM** on Windows 11 + WSL2 Ubuntu (8 GB RAM).
- Zero distributed transaction overhead for approval-to-audit atomicity.
- Clean internal module boundaries (`tenants`, `iam`, `agents`, `policy`, `approvals`, `audit`, `posture`, `billing`) allow future extraction if needed.
