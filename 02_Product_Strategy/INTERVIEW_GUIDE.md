# Customer Discovery Interview Guide

**Document ID:** STR-006

## Rules for the Interviewer
- Ask about **past behavior** ("Tell me about the last time..."), never hypothetical future behavior ("Would you use...").
- Do not pitch DataGuard during the first 20 minutes.

## Core Questions (30 Minutes)
1. **Context (3 min)**: What database engines and hosting (RDS, Cloud SQL, self-hosted) do you run, and how many people touch staging/prod?
2. **Access & Credentials (7 min)**: Walk me through how an engineer runs an ad-hoc query or data fix in production today. Where do those credentials live?
3. **Incidents & Risk (7 min)**: Tell me about the last time a manual query, migration, or permission change caused an outage or scare. How was it caught?
4. **Auditing & Compliance (5 min)**: If an auditor asked tomorrow for every write/DDL run on prod in the last 90 days and who approved it, how long would it take to produce?
5. **Existing Tools & Spend (5 min)**: What tools do you use today (Teleport, StrongDM, pganalyze, Datadog, Bytebase)? What do you dislike about them?
6. **Concept & Pricing Check (3 min)**: Show DataGuard workflow (outbound agent + SQL risk policy + Slack/Web approval + audit log). Would you test this in staging? What budget tier (\$99 vs \$299/mo) fits your team?
