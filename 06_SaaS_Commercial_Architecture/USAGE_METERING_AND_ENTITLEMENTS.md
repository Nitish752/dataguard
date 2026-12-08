# Usage Metering & Entitlements

**Document ID:** COM-004

- **Hard Entitlements** (enforced deterministically on create): `max_connections`, `max_users`, `audit_retention_days`, `sso_enabled`.
- **Graceful Downgrade**: If an org exceeds connection limits after a downgrade, existing connections enter `READ_ONLY_FROZEN` state until trimmed—never silently deleting audit history.
