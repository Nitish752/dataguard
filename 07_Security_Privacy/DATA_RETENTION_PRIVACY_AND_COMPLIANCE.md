# Data Retention, Privacy & Compliance Readiness

**Document ID:** SEC-PRIV-001
**Compliance Note:** DataGuard does **NOT** claim SOC 2, ISO 27001, HIPAA, or GDPR certification at this stage. External independent audits are required prior to any compliance attestation.

- **Retention by Plan**: Sandbox 7d, Starter 30d, Business 90d, Enterprise 365d+.
- **PII Minimization**: Query literals normalized (`$1`, `$2`) before storage; query result rows are streamed to the requester UI and **not** persisted in SaaS storage (only row count & metadata are logged).
- **Right to Erasure / Offboarding**: Org deletion purges workspace/target configs and schedules cryptographic key/data purge within 30 days.
