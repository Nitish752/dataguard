import { describe, it, expect, afterAll } from 'vitest';
import { PostgresExecutionAdapter } from '../src/agent/adapters/postgresAdapter.ts';
import { MysqlExecutionAdapter } from '../src/agent/adapters/mysqlAdapter.ts';

/**
 * Live Database Execution Adapter Integration Suite (Phase 4 — AGENT-EXEC-02..06).
 *
 * Requires live PostgreSQL 16 and/or MySQL 8 instances (not available inside the AI Studio sandbox).
 * To run locally on WSL2 / Docker / CI:
 *   DG_TEST_PG_READ_DSN="postgresql://dg_read:...@127.0.0.1:5432/dataguard_target" \
 *   DG_TEST_PG_WRITE_DSN="postgresql://dg_write:...@127.0.0.1:5432/dataguard_target" \
 *   DG_TEST_MYSQL_READ_DSN="mysql://dg_read:...@127.0.0.1:3306/dataguard_target" \
 *   DG_TEST_MYSQL_WRITE_DSN="mysql://dg_write:...@127.0.0.1:3306/dataguard_target" \
 *   npx vitest run tests/agent.adapters.test.ts --reporter=verbose
 */

const pgReadDsn = process.env.DG_TEST_PG_READ_DSN?.trim() || '';
const pgWriteDsn = process.env.DG_TEST_PG_WRITE_DSN?.trim() || '';
const mysqlReadDsn = process.env.DG_TEST_MYSQL_READ_DSN?.trim() || '';
const mysqlWriteDsn = process.env.DG_TEST_MYSQL_WRITE_DSN?.trim() || '';

describe.skipIf(!pgReadDsn)('Phase 4 Live PostgreSQL 16 Execution Adapter (AGENT-EXEC-02..04)', () => {
  const adapter = new PostgresExecutionAdapter({
    readDsn: pgReadDsn,
    writeDsn: pgWriteDsn || undefined,
  });

  afterAll(async () => {
    await adapter.close();
  });

  it('AGENT-EXEC-02: executes SELECT via dg_read cursor and truncates strictly at max_rows', async () => {
    const res = await adapter.execute({
      sql: 'SELECT generate_series(1, 25) AS n',
      dialect: 'postgres',
      roleType: 'read',
      timeoutMs: 5000,
      lockTimeoutMs: 2000,
      maxRows: 10,
    });
    expect(res.ok).toBe(true);
    expect(res.role_used).toBe('dg_read');
    expect(res.execution_mode).toBe('LIVE_ADAPTER');
    expect(res.truncated).toBe(true);
    expect(res.row_count).toBe(10);
    expect(res.columns).toEqual(['n']);
  });

  it('AGENT-EXEC-03: blocks DDL/DML writes inside dg_read READ ONLY transaction (25006 / 42501)', async () => {
    const res = await adapter.execute({
      sql: 'CREATE TABLE should_fail_in_read_only (id INT)',
      dialect: 'postgres',
      roleType: 'read',
      timeoutMs: 5000,
      lockTimeoutMs: 2000,
      maxRows: 10,
    });
    expect(res.ok).toBe(false);
    expect(res.error_code).toBe('READ_ROLE_WRITE_DENIED');
  });

  it('AGENT-EXEC-04: cancels long-running pg_sleep query via SET LOCAL statement_timeout (57014)', async () => {
    const res = await adapter.execute({
      sql: 'SELECT pg_sleep(5)',
      dialect: 'postgres',
      roleType: 'read',
      timeoutMs: 400,
      lockTimeoutMs: 2000,
      maxRows: 10,
    });
    expect(res.ok).toBe(false);
    expect(res.error_code).toBe('STATEMENT_TIMEOUT');
    expect(res.duration_ms).toBeLessThan(3500);
  });
});

describe.skipIf(!mysqlReadDsn)('Phase 4 Live MySQL 8 Execution Adapter (AGENT-EXEC-05..06)', () => {
  const adapter = new MysqlExecutionAdapter({
    readDsn: mysqlReadDsn,
    writeDsn: mysqlWriteDsn || undefined,
  });

  afterAll(async () => {
    await adapter.close();
  });

  it('AGENT-EXEC-05: streams SELECT rows via dg_read and stops cleanly at max_rows', async () => {
    const res = await adapter.execute({
      sql: `WITH RECURSIVE seq(n) AS (
        SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 25
      ) SELECT n FROM seq`,
      dialect: 'mysql',
      roleType: 'read',
      timeoutMs: 5000,
      lockTimeoutMs: 2000,
      maxRows: 10,
    });
    expect(res.ok).toBe(true);
    expect(res.role_used).toBe('dg_read');
    expect(res.execution_mode).toBe('LIVE_ADAPTER');
    expect(res.truncated).toBe(true);
    expect(res.row_count).toBe(10);
  });

  it('AGENT-EXEC-06: blocks writes inside dg_read READ ONLY transaction and enforces max_execution_time', async () => {
    const roRes = await adapter.execute({
      sql: 'CREATE TEMPORARY TABLE should_fail_ro (id INT)',
      dialect: 'mysql',
      roleType: 'read',
      timeoutMs: 5000,
      lockTimeoutMs: 2000,
      maxRows: 10,
    });
    expect(roRes.ok).toBe(false);
    expect(['READ_ROLE_WRITE_DENIED', 'SQL_EXECUTION_ERROR']).toContain(roRes.error_code);

    const timeoutRes = await adapter.execute({
      sql: 'SELECT SLEEP(5)',
      dialect: 'mysql',
      roleType: 'read',
      timeoutMs: 400,
      lockTimeoutMs: 2000,
      maxRows: 10,
    });
    expect(timeoutRes.ok).toBe(false);
    expect(timeoutRes.error_code).toBe('STATEMENT_TIMEOUT');
  });
});
