import { safeLog } from '../security.ts';
import { PostgresControlPlaneStore } from './postgresStore.ts';
import {
  SqliteControlPlaneRepository,
  StorageConfigurationError,
  type ControlPlaneRepository,
} from './repository.ts';

export {
  AUDIT_GENESIS_HASH,
  computeCanonicalAuditHash,
  SqliteControlPlaneRepository,
  StorageConfigurationError,
  type AuditChainVerification,
  type ControlPlaneRepository,
  type DevPersonaRecord,
  type StorageMode,
  type TeamMemberRecord,
} from './repository.ts';
export { PostgresControlPlaneStore } from './postgresStore.ts';
export { loadMigrationsFromDisk, runMigrations } from './migrate.ts';

export interface CreateRepositoryOptions {
  databaseUrl?: string;
  nodeEnv?: string;
  allowSandboxSqlite?: boolean;
  sqliteFilename?: string;
}

/**
 * Resolves the canonical Control Plane repository per ADR-002 (T-0201):
 * 1. If `DATABASE_URL` is configured -> uses `PostgresControlPlaneStore` (PostgreSQL 16 + FORCE RLS).
 * 2. If `DATABASE_URL` is absent -> fails fast (`StorageConfigurationError`) in production unless
 *    `ALLOW_SANDBOX_SQLITE=true` (or explicit `allowSandboxSqlite: true`) is provided.
 */
export function createControlPlaneRepository(
  options?: CreateRepositoryOptions
): ControlPlaneRepository {
  const databaseUrl = options?.databaseUrl ?? process.env.DATABASE_URL;
  const nodeEnv = options?.nodeEnv ?? process.env.NODE_ENV ?? 'production';
  const explicitAllowSqlite =
    options?.allowSandboxSqlite !== undefined
      ? options.allowSandboxSqlite
      : process.env.ALLOW_SANDBOX_SQLITE === 'true';

  if (databaseUrl && databaseUrl.trim().length > 0) {
    safeLog('info', 'control_plane_storage_initialized', {
      storage_mode: 'postgres',
      node_env: nodeEnv,
    });
    return new PostgresControlPlaneStore(databaseUrl.trim());
  }

  // Fail fast in production whenever DATABASE_URL is absent and sandbox SQLite is not explicitly opted into
  if (nodeEnv === 'production' && !explicitAllowSqlite) {
    throw new StorageConfigurationError(
      'DATABASE_URL_REQUIRED',
      'PostgreSQL DATABASE_URL is required when NODE_ENV=production. Set DATABASE_URL to your PostgreSQL 16 dataguard_app connection string, or explicitly set ALLOW_SANDBOX_SQLITE=true for local sandbox testing.'
    );
  }

  // In non-production environments (dev/test), require either explicit opt-in or default dev/test sandbox unless disabled
  if (process.env.ALLOW_SANDBOX_SQLITE === 'false' && options?.allowSandboxSqlite !== true) {
    throw new StorageConfigurationError(
      'DATABASE_URL_REQUIRED',
      'DATABASE_URL is not configured and ALLOW_SANDBOX_SQLITE=false.'
    );
  }

  safeLog('warn', 'control_plane_storage_sandbox_sqlite', {
    storage_mode: 'sqlite_sandbox',
    node_env: nodeEnv,
    note: 'Volatile in-memory SQLite sandbox active (not persistent across restarts). Set DATABASE_URL for PostgreSQL 16.',
  });
  return new SqliteControlPlaneRepository(options?.sqliteFilename ?? ':memory:');
}
