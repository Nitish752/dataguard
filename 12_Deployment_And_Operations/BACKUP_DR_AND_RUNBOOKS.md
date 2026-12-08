# Backup, Disaster Recovery & Runbooks

- **RPO**: <= 5 minutes (WAL archiving / PITR).
- **RTO**: <= 60 minutes.
- **Runbooks**: (1) Revoke compromised agent token; (2) Restore RDS PITR snapshot; (3) Rotate `MASTER_ENCRYPTION_KEY`.
