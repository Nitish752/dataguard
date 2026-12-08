# Product Vision — DataGuard

**Document ID:** STR-001

## Vision Statement
Make every production database operation **least-privilege, policy-checked, human-approved when risky, and cryptographically auditable**—accessible to agile SaaS teams in 10 minutes without enterprise DAM complexity or $1,000/month minimums.

## Strategic Pillars
1. **Zero-Inbound-Port Security**: Outbound-only edge agent (`dataguard-agent`) keeps customer credentials inside their perimeter.
2. **Deterministic Governance**: AST-based SQL risk scoring (`sqlglot`) enforces guardrails before a single byte hits the database.
3. **Human-in-the-Loop Safety**: High-risk `WRITE`, `DDL`, `PRIVILEGE`, and `BULK_EXPORT` actions pause for peer/DBA approval in Web or Slack.
4. **Unified Operational Posture**: Continuous visibility into encryption, over-privileged roles, audit settings, backup recency, and blocking queries across PostgreSQL and MySQL (expanding to SQL Server, MongoDB, Redis).
