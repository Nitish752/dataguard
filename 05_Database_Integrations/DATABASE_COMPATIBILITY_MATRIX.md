# Database Compatibility Matrix

**Document ID:** INT-001

| Engine | Versions | Phase | Driver | Read/Write Role Split | Timeout Mechanism | Posture Checks |
|---|---|---|---|---|---|---|
| **PostgreSQL** | 14, 15, 16, 17, 18 | MVP (PHASE-002) | `psycopg` (v3 async) | Yes (`dg_read`, `dg_write`) | `SET LOCAL statement_timeout`, `lock_timeout` | TLS, superusers, `pgAudit`, `pg_stat_activity` locks, `pg_stat_archiver` |
| **MySQL** | 8.0, 8.4 | MVP (PHASE-002) | `aiomysql` / `mysql-connector` | Yes (`dg_read`, `dg_write`) | `SET SESSION MAX_EXECUTION_TIME` | TLS (`require_secure_transport`), super/root grants, binary log status |
| **SQL Server** | 2019, 2022 | Phase 07 | `aioodbc` / `pyodbc` | Yes | `LOCK_TIMEOUT`, query timeout | TLS encryption, `sysadmin` members, `msdb.dbo.backupset` |
| **MongoDB** | 6.0, 7.0, 8.0 | Phase 07 | `motor` | Yes (built-in roles) | `maxTimeMS` | TLS mode, auth enabled, `root` role count |
| **Redis / Valkey** | 7.x+ | Phase 07 | `redis-py` (async) | Yes (Redis ACLs) | `CLIENT KILL` / command ACLs | TLS, `requirepass`/ACL default user status, `LASTSAVE` |
