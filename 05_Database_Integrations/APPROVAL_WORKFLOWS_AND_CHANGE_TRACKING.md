# Approval Workflows & Change Tracking

**Document ID:** INT-006

- **Separation of Duties**: `requester_id != approver_id` is enforced at both API and DB constraint/service layers.
- **Time-Bounded Leases**: Approved requests receive a single-use execution lease valid for 15 minutes (configurable 5–60 min). Once executed or expired, the lease cannot be replayed.
- **Change Tracking**: Every `DDL` or `WRITE` execution records `ast_hash`, target DB, affected row count, execution duration, and linked ticket/justification ID.
