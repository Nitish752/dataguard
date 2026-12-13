import pg from 'pg';
import type { QueryExecutionResult } from '../../server/types.ts';
import { scrubAgentSecrets } from '../config.ts';
import {
  clampLockTimeoutMs,
  clampMaxRows,
  clampStatementTimeoutMs,
  isPostgresCursorEligible,
  stripTrailingSemicolons,
  type DatabaseExecutionAdapter,
  type ExecutionRequest,
} from './types.ts';

export interface PgQueryResultLike {
  rows: Record<string, unknown>[];
  rowCount?: number | null;
  fields?: Array<{ name: string }>;
}

export interface PgClientLike {
  query(sql: string): Promise<PgQueryResultLike>;
  release(err?: Error | boolean): void;
}

export interface PgPoolLike {
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
}

export interface PostgresAdapterOptions {
  readDsn?: string;
  writeDsn?: string;
  maxConnections?: number;
  secretValues?: string[];
  poolFactory?: (connectionString: string, maxConnections: number) => PgPoolLike;
}

function defaultPgPoolFactory(connectionString: string, maxConnections: number): PgPoolLike {
  return new pg.Pool({
    connectionString,
    max: maxConnections,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
  });
}

function mapPostgresErrorCode(err: unknown): string {
  const pgCode =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code?: unknown }).code ?? '')
      : '';
  const msg = err instanceof Error ? err.message : String(err);

  if (pgCode === '57014' || /statement timeout|canceling statement due to statement timeout/i.test(msg)) {
    return 'STATEMENT_TIMEOUT';
  }
  if (pgCode === '55P03' || /lock timeout|canceling statement due to lock timeout/i.test(msg)) {
    return 'LOCK_TIMEOUT';
  }
  if (
    pgCode === '25006' ||
    pgCode === '42501' ||
    /read-only transaction|permission denied/i.test(msg)
  ) {
    return 'READ_ROLE_WRITE_DENIED';
  }
  return 'SQL_EXECUTION_ERROR';
}

/**
 * Real PostgreSQL execution adapter (`pg` Pool) enforcing:
 * - Strict separation between dg_read (`readDsn`) and dg_write (`writeDsn`) pools
 * - Database-native `BEGIN TRANSACTION READ ONLY` for read leases
 * - `SET LOCAL statement_timeout` and `SET LOCAL lock_timeout`
 * - Server-side `DECLARE dg_cur NO SCROLL CURSOR` + `FETCH (max_rows + 1)` so unbounded
 *   result sets are never materialized into Node.js heap
 */
export class PostgresExecutionAdapter implements DatabaseExecutionAdapter {
  public readonly engine = 'postgres' as const;
  public readonly executionMode = 'LIVE_ADAPTER' as const;

  private readonly readDsn?: string;
  private readonly writeDsn?: string;
  private readonly maxConnections: number;
  private readonly secretValues: string[];
  private readonly poolFactory: (connectionString: string, maxConnections: number) => PgPoolLike;

  private readPool: PgPoolLike | null = null;
  private writePool: PgPoolLike | null = null;

  constructor(options: PostgresAdapterOptions) {
    this.readDsn = options.readDsn;
    this.writeDsn = options.writeDsn;
    this.maxConnections = Math.max(1, Math.min(20, options.maxConnections ?? 5));
    this.secretValues = [...(options.secretValues ?? [])];
    if (this.readDsn && !this.secretValues.includes(this.readDsn)) {
      this.secretValues.push(this.readDsn);
    }
    if (this.writeDsn && !this.secretValues.includes(this.writeDsn)) {
      this.secretValues.push(this.writeDsn);
    }
    this.poolFactory = options.poolFactory ?? defaultPgPoolFactory;
  }

  private getReadPool(): PgPoolLike | null {
    if (!this.readDsn) return null;
    if (!this.readPool) {
      this.readPool = this.poolFactory(this.readDsn, this.maxConnections);
    }
    return this.readPool;
  }

  private getWritePool(): PgPoolLike | null {
    if (!this.writeDsn) return null;
    if (!this.writePool) {
      this.writePool = this.poolFactory(this.writeDsn, this.maxConnections);
    }
    return this.writePool;
  }

  public async execute(req: ExecutionRequest): Promise<QueryExecutionResult> {
    if (req.roleType === 'read') {
      return this.executeRead(req);
    }
    return this.executeWrite(req);
  }

  private async executeRead(req: ExecutionRequest): Promise<QueryExecutionResult> {
    const start = performance.now();
    const pool = this.getReadPool();
    if (!pool) {
      return {
        ok: false,
        role_used: 'dg_read',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
        error: 'Read-only PostgreSQL DSN (DG_TARGET_*_READ_DSN) is not configured for this target.',
        error_code: 'READ_DSN_NOT_CONFIGURED',
      };
    }

    const safeTimeoutMs = clampStatementTimeoutMs(req.timeoutMs);
    const safeLockTimeoutMs = clampLockTimeoutMs(req.lockTimeoutMs);
    const safeMaxRows = clampMaxRows(req.maxRows);
    const cleanSql = stripTrailingSemicolons(req.sql);

    let client: PgClientLike | null = null;
    let releaseWithError: Error | undefined;
    try {
      client = await pool.connect();
      await client.query('BEGIN TRANSACTION READ ONLY');
      await client.query(`SET LOCAL statement_timeout = ${safeTimeoutMs}`);
      await client.query(`SET LOCAL lock_timeout = ${safeLockTimeoutMs}`);

      let rawRows: Record<string, unknown>[];
      let columns: string[];

      if (isPostgresCursorEligible(cleanSql)) {
        await client.query(`DECLARE dg_cur NO SCROLL CURSOR FOR ${cleanSql}`);
        const fetched = await client.query(`FETCH ${safeMaxRows + 1} FROM dg_cur`);
        rawRows = (fetched.rows ?? []) as Record<string, unknown>[];
        columns =
          fetched.fields && fetched.fields.length > 0
            ? fetched.fields.map((f) => f.name)
            : rawRows.length > 0
              ? Object.keys(rawRows[0])
              : [];
        await client.query('CLOSE dg_cur');
      } else {
        const res = await client.query(cleanSql);
        rawRows = (res.rows ?? []) as Record<string, unknown>[];
        columns =
          res.fields && res.fields.length > 0
            ? res.fields.map((f) => f.name)
            : rawRows.length > 0
              ? Object.keys(rawRows[0])
              : [];
      }

      const truncated = rawRows.length > safeMaxRows;
      const rows = truncated ? rawRows.slice(0, safeMaxRows) : rawRows;

      return {
        ok: true,
        role_used: 'dg_read',
        columns,
        rows,
        row_count: rows.length,
        rows_affected: 0,
        truncated,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
      };
    } catch (err) {
      const errorCode = mapPostgresErrorCode(err);
      const rawMessage = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        role_used: 'dg_read',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
        error: scrubAgentSecrets(rawMessage, this.secretValues),
        error_code: errorCode,
      };
    } finally {
      if (client) {
        try {
          await client.query('ROLLBACK');
        } catch (rbErr) {
          releaseWithError = rbErr instanceof Error ? rbErr : new Error(String(rbErr));
        }
        client.release(releaseWithError);
      }
    }
  }

  private async executeWrite(req: ExecutionRequest): Promise<QueryExecutionResult> {
    const start = performance.now();
    const pool = this.getWritePool();
    if (!pool) {
      return {
        ok: false,
        role_used: 'dg_write',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
        error: 'Write PostgreSQL DSN (DG_TARGET_*_WRITE_DSN) is not configured for this target.',
        error_code: 'WRITE_DSN_NOT_CONFIGURED',
      };
    }

    const safeTimeoutMs = clampStatementTimeoutMs(req.timeoutMs);
    const safeLockTimeoutMs = clampLockTimeoutMs(req.lockTimeoutMs);
    const safeMaxRows = clampMaxRows(req.maxRows);
    const cleanSql = stripTrailingSemicolons(req.sql);

    let client: PgClientLike | null = null;
    let releaseWithError: Error | undefined;
    try {
      client = await pool.connect();
      await client.query('BEGIN');
      await client.query(`SET LOCAL statement_timeout = ${safeTimeoutMs}`);
      await client.query(`SET LOCAL lock_timeout = ${safeLockTimeoutMs}`);

      const res = await client.query(cleanSql);
      await client.query('COMMIT');

      const rawRows = (res.rows ?? []) as Record<string, unknown>[];
      const rowsAffected = Number(res.rowCount ?? 0);
      if (rawRows.length > 0) {
        const truncated = rawRows.length > safeMaxRows;
        const rows = truncated ? rawRows.slice(0, safeMaxRows) : rawRows;
        const columns =
          res.fields && res.fields.length > 0
            ? res.fields.map((f) => f.name)
            : Object.keys(rows[0]);
        return {
          ok: true,
          role_used: 'dg_write',
          columns,
          rows,
          row_count: rows.length,
          rows_affected: rowsAffected,
          truncated,
          duration_ms: Math.round(performance.now() - start),
          execution_mode: 'LIVE_ADAPTER',
        };
      }

      return {
        ok: true,
        role_used: 'dg_write',
        columns: ['rows_affected'],
        rows: [{ rows_affected: rowsAffected }],
        row_count: 1,
        rows_affected: rowsAffected,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
      };
    } catch (err) {
      if (client) {
        try {
          await client.query('ROLLBACK');
        } catch (rbErr) {
          releaseWithError = rbErr instanceof Error ? rbErr : new Error(String(rbErr));
        }
      }
      const errorCode = mapPostgresErrorCode(err);
      const rawMessage = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        role_used: 'dg_write',
        columns: [],
        rows: [],
        row_count: 0,
        rows_affected: 0,
        truncated: false,
        duration_ms: Math.round(performance.now() - start),
        execution_mode: 'LIVE_ADAPTER',
        error: scrubAgentSecrets(rawMessage, this.secretValues),
        error_code: errorCode,
      };
    } finally {
      if (client) {
        client.release(releaseWithError);
      }
    }
  }

  public async close(): Promise<void> {
    const tasks: Promise<void>[] = [];
    if (this.readPool) {
      tasks.push(this.readPool.end());
      this.readPool = null;
    }
    if (this.writePool) {
      tasks.push(this.writePool.end());
      this.writePool = null;
    }
    await Promise.allSettled(tasks);
  }
}
