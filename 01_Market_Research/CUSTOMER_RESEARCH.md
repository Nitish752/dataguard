# Customer Segment & Problem Research

**Document ID:** MKT-002
**Status:** Desk Research Complete; Primary Interviews PENDING (`VALIDATION_REGISTER.md`)

## 1. Target Customer Segments Evaluated
| Segment | Primary Database Pain Points | Existing Workarounds | Purchasing Authority |
|---|---|---|---|
| **SaaS Startups (15–100 eng)** | Shared prod credentials, ad-hoc `psql` hotfixes causing outages, SOC 2 audit scramble | Bastion hosts, shared read/write roles, Slack "can someone run this SQL?" | CTO / VP Engineering |
| **Growth Tech & Mid-Market (100–500 eng)** | Multi-engine sprawl (Postgres + MySQL + Redis), no central approval trail for schema/data fixes | Teleport/StrongDM for tunnels + Liquibase/Flyway for migrations + manual Jira tickets | Head of Platform / CISO / VP Eng |
| **MSPs & DB Consultants** | Managing client DBs safely without holding permanent client passwords; proving actions to clients | VPNs + password managers + manual screen recordings | Practice Lead / Managing Partner |
| **Regulated Enterprises (BFSI, Health)** | Strict least-privilege, PII masking, immutable audit evidence (HIPAA, PCI-DSS, SOC 2) | Imperva, DataSunrise, CyberArk (high cost, complex deployment) | CISO / Enterprise Architect |

## 2. Willingness to Pay Signals (Benchmarked)
- Teams already pay **$149–$399+/mo** for single-engine Postgres tuning (pganalyze), **$50/user/mo** (min 20 users = $1,000/mo) for PAM tunnels (StrongDM), and **$20/user/mo** for schema workflow governance (Bytebase Pro).
- **Hypothesis to Validate**: Mid-market SaaS teams (20–150 employees) will pay **$99–$299/mo** for a unified platform that replaces ad-hoc bastion `psql` hotfixes with policy-gated approvals, credential-less agent connectivity, and audit-ready logs.
