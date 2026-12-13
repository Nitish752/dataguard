# Backup Visibility & Operational Recovery

**Document ID:** INT-007

- **PostgreSQL**: Queries `pg_stat_archiver` (last archived WAL timestamp, failure count) and optional cloud provider metadata (RDS snapshot age via read-only IAM integration in Phase 07).
- **MySQL**: Checks binary log status (`SHOW BINARY LOGS`) and replication lag (`SHOW REPLICA STATUS`).
- **Pre-Change Safety**: Policy engine can require a confirmed recent snapshot/backup (<24h) before approving `HIGH` or `CRITICAL` DDL operations.
