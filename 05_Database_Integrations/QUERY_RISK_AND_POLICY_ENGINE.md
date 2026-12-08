# Deterministic SQL Risk & Policy Engine

**Document ID:** INT-005

## 1. Classification Levels (`sqlglot` AST)
| Risk Level | Trigger Patterns | Default Prod Policy |
|---|---|---|
| `CRITICAL / DESTRUCTIVE` | `DROP DATABASE/TABLE/SCHEMA`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`, `GRANT SUPERUSER` | `BLOCK` (or `2-Approver` if explicitly overridden) |
| `HIGH / DDL_PRIVILEGE` | `ALTER TABLE`, `CREATE/DROP INDEX`, `CREATE/ALTER ROLE`, `REVOKE`, `COPY TO/FROM` | `REQUIRE_APPROVAL` (1 Approver) |
| `MEDIUM / BOUNDED_WRITE` | `INSERT`, `UPDATE ... WHERE`, `DELETE ... WHERE` | `REQUIRE_APPROVAL` (1 Approver) |
| `LOW / READ` | `SELECT` (no `INTO`/file write), `EXPLAIN`, `SHOW` | `ALLOW` (with `statement_timeout` & `max_rows=500`) |
| `UNPARSEABLE` | Syntax error or unsupported statement | **FAIL-CLOSED -> `BLOCK` / `REQUIRE_APPROVAL`** |
