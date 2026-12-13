import type { QueryExecutionResult } from '../../server/types.ts';

export interface ExecutionRequest {
  sql: string;
  dialect: 'postgres' | 'mysql';
  roleType: 'read' | 'write';
  timeoutMs: number;
  lockTimeoutMs: number;
  maxRows: number;
}

export interface DatabaseExecutionAdapter {
  readonly engine: 'postgres' | 'mysql' | 'sqlite_sandbox';
  readonly executionMode: 'LIVE_ADAPTER' | 'DEMO_SANDBOX';
  execute(req: ExecutionRequest): Promise<QueryExecutionResult>;
  close(): Promise<void>;
}

/**
 * Strictly clamps statement timeout to a bounded positive integer [100ms, 60000ms].
 * Prevents malformed input or SQL interpolation hazards in SET LOCAL / SET SESSION statements.
 */
export function clampStatementTimeoutMs(timeoutMs: number): number {
  if (!Number.isFinite(timeoutMs)) return 10_000;
  return Math.max(100, Math.min(60_000, Math.trunc(timeoutMs)));
}

/**
 * Strictly clamps lock timeout to a bounded positive integer [100ms, 30000ms].
 */
export function clampLockTimeoutMs(lockTimeoutMs: number): number {
  if (!Number.isFinite(lockTimeoutMs)) return 5_000;
  return Math.max(100, Math.min(30_000, Math.trunc(lockTimeoutMs)));
}

/**
 * Strictly clamps max_rows to a bounded positive integer [1, 10000].
 */
export function clampMaxRows(maxRows: number): number {
  if (!Number.isFinite(maxRows)) return 500;
  return Math.max(1, Math.min(10_000, Math.trunc(maxRows)));
}

/**
 * Strips leading/trailing whitespace and any trailing semicolons cleanly so SQL
 * can be safely wrapped inside PostgreSQL DECLARE CURSOR statements.
 */
export function stripTrailingSemicolons(sql: string): string {
  return sql.trim().replace(/;+\s*$/, '').trim();
}

/**
 * Determines whether a read query can be wrapped in a PostgreSQL server-side cursor
 * (`DECLARE dg_cur NO SCROLL CURSOR FOR <sql>`).
 * Cursors support SELECT, WITH ... SELECT, VALUES, and TABLE statements,
 * whereas SHOW and EXPLAIN execute directly inside the READ ONLY transaction.
 */
export function isPostgresCursorEligible(sql: string): boolean {
  const cleaned = stripTrailingSemicolons(sql);
  // Strip leading comments when inspecting leading keyword
  const withoutLeadingComments = cleaned
    .replace(/^(?:\s*(?:--[^\n]*\n|\/\*[\s\S]*?\*\/))+/, '')
    .trim();
  return /^(?:SELECT|WITH|VALUES|TABLE)\b/i.test(withoutLeadingComments);
}
