# Database Adapter Architecture

**Document ID:** INT-003

Every engine implements a strict Python `DatabaseAdapter` abstract base class:
- `test_connection(role_type) -> HealthResult`
- `execute_read(sql, timeout_ms, max_rows) -> QueryResult` (wraps in `READ ONLY` transaction where supported)
- `execute_write(sql, timeout_ms) -> ExecResult` (executes inside explicit transaction with rollback on error)
- `collect_posture() -> list[PostureFinding]`
- `collect_health_metrics() -> HealthMetrics`
