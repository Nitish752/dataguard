import mysql from 'mysql2';
import type { Readable } from 'node:stream';
import type { QueryExecutionResult } from '../../server/types.ts';
import { scrubAgentSecrets } from '../config.ts';
import {
  clampLockTimeoutMs,
  clampMaxRows,
  clampStatementTimeoutMs,
  stripTrailingSemicolons,
  type DatabaseExecutionAdapter,
  type ExecutionRequest,
} from './types.ts';

export interface MysqlFieldLike {
  name: string;
}

export interface MysqlStreamQueryLike {
  on(event: 'fields', listener: (fields: MysqlFieldLike[]) => void): this;
  stream(options?: { highWaterMark?: number }): Readable;
}

export interface MysqlConnectionLike {
  query(sql: string, cb: (err: Error | null, results?: unknown, fields?: MysqlFieldLike[]) => void): void;
  query(sql: string): MysqlStreamQueryLike;
  release(): void;
  destroy(): void;
}

export interface MysqlPoolLike {
  getConnection(cb: (err: Error | null, conn: MysqlConnectionLike) => void): void;
  end(cb: (err?: Error | null) => void): void;
}

export interface MysqlAdapterOptions {
  readDsn?: string;
  writeDsn?: string;
  maxConnections?: number;
  secretValues?: string[];
  poolFactory?: (connectionUri: string, maxConnections: number) => MysqlPoolLike;
}

function defaultMysqlPoolFactory(connectionUri: string, maxConnections: number): MysqlPoolLike {
  // Explicitly force multipleStatements: false as defense-in-depth against stacked SQL
  const pool = mysql.createPool({
    uri: connectionUri,
    connectionLimit: maxConnections,
    waitForConnections: true,
    connectTimeout: 10_000,
    multipleStatements: false,
  });
  return pool as unknown as MysqlPoolLike;
}

function getConnectionAsync(pool: MysqlPoolLike): Promise<MysqlConnectionLike> {
  return new Promise((resolve, reject) => {
    pool.getConnection((err, conn) => {
      if (err) reject(err);
      else resolve(conn);
    });
  });
}

function queryAsync(
  conn: MysqlConnectionLike,
  sql: string
): Promise<{ results: unknown; fields: MysqlFieldLike[] }> {
  return new Promise((resolve, reject) => {
    conn.query(sql, (err, results, fields) => {
      if (err) reject(err);
      else resolve({ results, fields: fields ?? [] });
    });
  });
}

function endPoolAsync(pool: MysqlPoolLike): Promise<void> {
  return new Promise((resolve) => {
    pool.end(() => resolve());
  });
}

function mapMysqlErrorCode(err: unknown): string {
  const errObj = typeof err === 'object' && err !== null ? (err as Record<string, unknown>) : {};
  const code = String(errObj.code ?? '');
  const errno = Number(errObj.errno ?? 0);
  const msg = err instanceof Error ? err.message : String(err);

  if (
    code === 'ER_QUERY_TIMEOUT' ||
    code === 'ER_QUERY_INTERRUPTED' ||
    errno === 3024 ||
    errno === 1317 ||
    /maximum statement execution time exceeded|query execution was interrupted/i.test(msg)
  ) {
    return 'STATEMENT_TIMEOUT';
  }
  if (
    code === 'ER_LOCK_WAIT_TIMEOUT' ||
    errno === 1205 ||
    /lock wait timeout exceeded/i.test(msg)
  ) {
    return 'LOCK_TIMEOUT';
  }
  if (
    code === 'ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION' ||
    code === 'ER_TABLEACCESS_DENIED_ERROR' ||
    code === 'ER_DBACCESS_DENIED_ERROR' ||
    errno === 1792 ||
    errno === 1142 ||
    errno === 1044 ||
    /read-only transaction|command denied to user/i.test(msg)
  ) {
    return 'READ_ROLE_WRITE_DENIED';
  }
  return 'SQL_EXECUTION_ERROR';
}

/**
 * Real MySQL execution adapter (`mysql2` Pool) enforcing:
 * - Strict separation between dg_read (`readDsn`) and dg_write (`writeDsn`) pools
 * - `multipleStatements: false` on every pool
 * - `SET SESSION TRANSACTION READ ONLY` + `START TRANSACTION READ ONLY` for read leases
 * - `SET SESSION max_execution_time` + `SET SESSION innodb_lock_wait_timeout`
 * - Event-driven bounded row streaming stopping immediately at `max_rows + 1`
 */
export class MysqlExecutionAdapter implements DatabaseExecutionAdapter {
  public readonly engine = 'mysql' as const;
  public readonly executionMode = 'LIVE_ADAPTER' as const;

  private readonly readDsn?: string;
  private readonly writeDsn?: string;
  private readonly maxConnections: number;
  private readonly secretValues: string[];
  private readonly poolFactory: (connectionUri: string, maxConnections: number) => MysqlPoolLike;

  private readPool: MysqlPoolLike | null = null;
  private writePool: MysqlPoolLike | null = null;

  constructor(options: MysqlAdapterOptions) {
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
    this.poolFactory = options.poolFactory ?? defaultMysqlPoolFactory;
  }

  private getReadPool(): MysqlPoolLike | null {
    if (!this.readDsn) return null;
    if (!this.readPool) {
      this.readPool = this.poolFactory(this.readDsn, this.maxConnections);
    }
    return this.readPool;
  }

  private getWritePool(): MysqlPoolLike | null {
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
        error: 'Read-only MySQL DSN (DG_TARGET_*_READ_DSN) is not configured for this target.',
        error_code: 'READ_DSN_NOT_CONFIGURED',
      };
    }

    const safeTimeoutMs = clampStatementTimeoutMs(req.timeoutMs);
    const safeLockTimeoutSec = Math.max(1, Math.ceil(clampLockTimeoutMs(req.lockTimeoutMs) / 1000));
    const safeMaxRows = clampMaxRows(req.maxRows);
    const cleanSql = stripTrailingSemicolons(req.sql);

    let conn: MysqlConnectionLike | null = null;
    let shouldDestroyConn = false;

    try {
      conn = await getConnectionAsync(pool);
      await queryAsync(conn, 'SET SESSION TRANSACTION READ ONLY');
      await queryAsync(conn, `SET SESSION max_execution_time = ${safeTimeoutMs}`);
      await queryAsync(conn, `SET SESSION innodb_lock_wait_timeout = ${safeLockTimeoutSec}`);
      await queryAsync(conn, 'START TRANSACTION READ ONLY');

      const { rows, columns, truncated } = await new Promise<{
        rows: Record<string, unknown>[];
        columns: string[];
        truncated: boolean;
      }>((resolve, reject) => {
        const collected: Record<string, unknown>[] = [];
        let fieldNames: string[] = [];
        let isTruncated = false;
        let settled = false;

        const finish = (err?: Error) => {
          if (settled) return;
          settled = true;
          if (err) {
            reject(err);
          } else {
            const finalColumns =
              fieldNames.length > 0
                ? fieldNames
                : collected.length > 0
                  ? Object.keys(collected[0])
                  : [];
            resolve({ rows: collected, columns: finalColumns, truncated: isTruncated });
          }
        };

        const queryObj = conn!.query(cleanSql);
        queryObj.on('fields', (fields) => {
          if (Array.isArray(fields)) {
            fieldNames = fields.map((f) => f.name);
          }
        });

        const stream = queryObj.stream({ highWaterMark: 16 });
        stream.on('data', (row: Record<string, unknown>) => {
          if (settled) return;
          if (collected.length < safeMaxRows) {
            collected.push(row);
          } else {
            isTruncated = true;
            shouldDestroyConn = true;
            stream.pause();
            stream.destroy();
            finish();
          }
        });

        stream.on('error', (streamErr: Error) => {
          if (isTruncated) {
            finish();
            return;
          }
          finish(streamErr);
        });

        stream.on('end', () => finish());
        stream.on('close', () => {
          if (isTruncated) finish();
        });
      });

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
      const errorCode = mapMysqlErrorCode(err);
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
      if (conn) {
        if (shouldDestroyConn) {
          // Mid-stream early stop leaves unread MySQL packets on the wire; destroy cleanly so pool opens a fresh socket
          conn.destroy();
        } else {
          try {
            await queryAsync(conn, 'ROLLBACK');
            conn.release();
          } catch {
            conn.destroy();
          }
        }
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
        error: 'Write MySQL DSN (DG_TARGET_*_WRITE_DSN) is not configured for this target.',
        error_code: 'WRITE_DSN_NOT_CONFIGURED',
      };
    }

    const safeTimeoutMs = clampStatementTimeoutMs(req.timeoutMs);
    const safeLockTimeoutSec = Math.max(1, Math.ceil(clampLockTimeoutMs(req.lockTimeoutMs) / 1000));
    const safeMaxRows = clampMaxRows(req.maxRows);
    const cleanSql = stripTrailingSemicolons(req.sql);

    let conn: MysqlConnectionLike | null = null;
    let destroyed = false;
    try {
      conn = await getConnectionAsync(pool);
      await queryAsync(conn, 'SET SESSION TRANSACTION READ WRITE');
      await queryAsync(conn, `SET SESSION max_execution_time = ${safeTimeoutMs}`);
      await queryAsync(conn, `SET SESSION innodb_lock_wait_timeout = ${safeLockTimeoutSec}`);
      await queryAsync(conn, 'START TRANSACTION');

      const { results, fields } = await queryAsync(conn, cleanSql);
      await queryAsync(conn, 'COMMIT');

      if (Array.isArray(results)) {
        const rawRows = results as Record<string, unknown>[];
        const truncated = rawRows.length > safeMaxRows;
        const rows = truncated ? rawRows.slice(0, safeMaxRows) : rawRows;
        const columns =
          fields.length > 0 ? fields.map((f) => f.name) : rows.length > 0 ? Object.keys(rows[0]) : [];
        return {
          ok: true,
          role_used: 'dg_write',
          columns,
          rows,
          row_count: rows.length,
          rows_affected: rows.length,
          truncated,
          duration_ms: Math.round(performance.now() - start),
          execution_mode: 'LIVE_ADAPTER',
        };
      }

      const header = (results ?? {}) as { affectedRows?: number };
      const rowsAffected = Number(header.affectedRows ?? 0);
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
      if (conn) {
        try {
          await queryAsync(conn, 'ROLLBACK');
        } catch {
          conn.destroy();
          destroyed = true;
        }
      }
      const errorCode = mapMysqlErrorCode(err);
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
      if (conn && !destroyed) {
        conn.release();
      }
    }
  }

  public async close(): Promise<void> {
    const tasks: Promise<void>[] = [];
    if (this.readPool) {
      tasks.push(endPoolAsync(this.readPool));
      this.readPool = null;
    }
    if (this.writePool) {
      tasks.push(endPoolAsync(this.writePool));
      this.writePool = null;
    }
    await Promise.allSettled(tasks);
  }
}
