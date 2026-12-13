# Ideal Customer Profile (ICP) & Personas

**Document ID:** STR-003

## 1. Ideal Customer Profile (ICP)
- **Company Size**: 20–300 employees (5–60 engineers).
- **Tech Stack**: Cloud-managed or self-hosted PostgreSQL and/or MySQL (AWS RDS/Aurora, GCP Cloud SQL, Azure, Neon, Supabase) + Slack + GitHub.
- **Trigger Events**: Preparing for SOC 2 / ISO 27001 / HIPAA audit; a recent production incident from an unreviewed `UPDATE`/`DELETE` or `ALTER TABLE`; onboarding external contractors or MSPs.
- **Anti-ICP**: Solo hobbyists; ultra-large enterprises already locked into Imperva/CyberArk with dedicated 10-person DB security teams.

## 2. Buyer & User Personas
| Persona | Role | Primary Goal | Key Fear |
|---|---|---|---|
| **Buyer: VP Engineering / CTO** | Economic Buyer | Pass SOC 2, prevent production outages, keep devs fast | Production data breach or accidental `DROP`/mass `DELETE` |
| **Champion: Platform Engineer / SRE / DBA** | Technical Champion & Approver | Eliminate shared `.env`/bastion passwords, standardize approvals | Alert fatigue, agent maintenance burden, latency |
| **End User: Backend / Full-Stack Engineer** | Requester | Run safe read-only diagnostics or approved hotfixes quickly | Blocked for days waiting on a DBA ticket |
| **Auditor / Security Lead** | Reviewer | Export tamper-evident proof of who ran what, when, and who approved it | Missing logs or unverified self-attestations |
