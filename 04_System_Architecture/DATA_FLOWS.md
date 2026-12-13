# Core Data Flows

**Document ID:** ARC-007

1. **Query Submission & Approval Flow**:
   `User -> FastAPI -> RBAC Check -> sqlglot Risk Engine -> [If ALLOW & READ: dispatch to Agent via WSS] | [If REQUIRE_APPROVAL: persist PENDING -> notify Slack/Web -> Approver decides -> single-use lease -> dispatch to Agent] -> Agent executes on Target DB (with timeout + row cap) -> Agent returns metadata/rows -> FastAPI writes hash-chained audit_event -> User`.
2. **Posture Scan Flow**:
   `ARQ Cron -> Enqueue scan job -> FastAPI dispatches READ-ONLY metadata check to Agent -> Agent queries pg_settings/pg_roles/information_schema -> Returns findings -> FastAPI updates posture_findings`.
