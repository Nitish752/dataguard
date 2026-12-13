# Database Ecosystem Technical Research

**Document ID:** MKT-004

## 1. Engine-by-Engine Technical Evaluation
| Engine | Auth & RBAC Model | Native Audit Capabilities & Limitations | Query / Resource Controls | Backup & Health Interfaces |
|---|---|---|---|---|
| **PostgreSQL (14–18)** | Role-based (`CREATE ROLE`, `pg_hba.conf`, SCRAM-SHA-256, mTLS, IAM auth on RDS/Cloud SQL) | `log_statement`, `pgAudit` (session/object-level). **Limitation:** `pgaudit.log=ALL` degrades high-concurrency TPS by ~3x (AWS benchmark). | `statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`, `pg_terminate_backend()` | `pg_stat_activity`, `pg_stat_statements`, `pg_stat_archiver`, `pg_basebackup` / WAL metadata |
| **MySQL (8.0 / 8.4)** | User@Host grants, roles, `caching_sha2_password`, TLS | General log (high overhead); MySQL Enterprise Audit (paid); Percona Audit Log Plugin (OSS) | `MAX_EXECUTION_TIME`, `max_user_connections`, `KILL QUERY` | `performance_schema`, `information_schema`, `SHOW MASTER/BINARY LOG STATUS` |
| **Microsoft SQL Server (2019–2022)** | Windows/Entra ID & SQL Auth, Server/DB Roles | SQL Server Audit (Extended Events-backed, granular) | Resource Governor, `LOCK_TIMEOUT`, `KILL` | `sys.dm_exec_requests`, `msdb.dbo.backupset` (direct backup history!) |
| **MongoDB (6.0–8.0)** | SCRAM, X.509, Role-Based Access Control | Auditing available in MongoDB Enterprise Advanced only (not Community) | `maxTimeMS()`, `killOp()` | `db.serverStatus()`, `db.currentOp()`, Ops/Cloud Manager APIs |
| **Redis / Valkey (7.x+)** | Redis ACL (`ACL SETUSER` command/key patterns), TLS | `MONITOR` (severe perf impact), Slowlog (`SLOWLOG GET`), no native compliance audit log | `timeout`, `CLIENT KILL`, `ACL` command blocking | `INFO`, `LASTSAVE`, `BGSAVE` status |

## 2. Architectural Implications for DataGuard
- Because **MySQL Community**, **MongoDB Community**, and **Redis** lack free native enterprise-grade audit logs—and **PostgreSQL `pgAudit`** can hurt throughput when set to `ALL`—DataGuard's **agent-mediated execution & audit layer** provides immediate, uniform, low-overhead audit trails for all human/operational queries without requiring `log_statement=all` on high-volume app traffic.
