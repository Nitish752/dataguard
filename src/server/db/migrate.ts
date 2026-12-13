import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Pool } from 'pg';
import { safeLog, sha256Hex } from '../security.ts';

export interface MigrationRecord {
  filename: string;
  sha256: string;
  sql: string;
}

export interface MigrationRunResult {
  applied: string[];
  skipped: string[];
  total: number;
}

/**
 * Loads ordered SQL migration files from `migrations/` with strict directory confinement.
 */
export function loadMigrationsFromDisk(migrationsDir?: string): MigrationRecord[] {
  const baseDir = path.resolve(migrationsDir ?? path.join(process.cwd(), 'migrations'));
  if (!fs.existsSync(baseDir)) {
    throw new Error(`Migrations directory does not exist: ${baseDir}`);
  }

  const entries = fs
    .readdirSync(baseDir)
    .filter((f) => /^\d{4}_[a-z0-9_]+\.sql$/i.test(f))
    .sort((a, b) => a.localeCompare(b));

  return entries.map((filename) => {
    const resolved = path.resolve(baseDir, filename);
    if (!resolved.startsWith(baseDir + path.sep)) {
      throw new Error(`Migration path traversal blocked: ${filename}`);
    }
    const sql = fs.readFileSync(resolved, 'utf8');
    return {
      filename,
      sha256: sha256Hex(sql),
      sql,
    };
  });
}

/**
 * Executes versioned SQL migrations idempotently as the migration admin role (`DATABASE_ADMIN_URL`).
 * Verifies SHA-256 checksums of already-applied migrations to detect drift/tampering.
 */
export async function runMigrations(
  adminConnectionString: string,
  migrationsDir?: string
): Promise<MigrationRunResult> {
  if (!adminConnectionString) {
    throw new Error('DATABASE_ADMIN_URL (or DATABASE_URL with admin privileges) is required to run migrations.');
  }

  const migrations = loadMigrationsFromDisk(migrationsDir);
  const pool = new Pool({ connectionString: adminConnectionString, max: 2 });
  const applied: string[] = [];
  const skipped: string[] = [];

  try {
    const client = await pool.connect();
    try {
      await client.query(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          filename TEXT PRIMARY KEY,
          sha256 TEXT NOT NULL,
          applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
      `);

      for (const m of migrations) {
        const existing = await client.query<{ filename: string; sha256: string }>(
          'SELECT filename, sha256 FROM schema_migrations WHERE filename = $1',
          [m.filename]
        );
        if (existing.rows.length > 0) {
          if (existing.rows[0].sha256 !== m.sha256) {
            throw new Error(
              `Migration checksum mismatch for ${m.filename}: expected ${existing.rows[0].sha256}, found ${m.sha256}.`
            );
          }
          skipped.push(m.filename);
          continue;
        }

        await client.query('BEGIN');
        try {
          await client.query(m.sql);
          await client.query(
            'INSERT INTO schema_migrations (filename, sha256) VALUES ($1, $2)',
            [m.filename, m.sha256]
          );
          await client.query('COMMIT');
          applied.push(m.filename);
        } catch (err) {
          await client.query('ROLLBACK');
          throw err;
        }
      }

      // Optionally set dataguard_app password safely via transaction-local GUC + format(%L) (zero SQL interpolation)
      const appPassword = process.env.POSTGRES_APP_PASSWORD;
      if (appPassword && appPassword.length >= 8) {
        await client.query('BEGIN');
        try {
          await client.query("SELECT set_config('dg.tmp_app_pw', $1, true)", [appPassword]);
          await client.query(
            "DO $$ BEGIN EXECUTE format('ALTER ROLE dataguard_app WITH PASSWORD %L', current_setting('dg.tmp_app_pw')); END $$;"
          );
          await client.query('COMMIT');
        } catch (err) {
          await client.query('ROLLBACK');
          throw err;
        }
      }
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }

  return { applied, skipped, total: migrations.length };
}

// CLI entry point: `npm run db:migrate`
const isDirectExecution =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  const adminUrl = process.env.DATABASE_ADMIN_URL ?? process.env.DATABASE_URL ?? '';
  runMigrations(adminUrl)
    .then((result) => {
      safeLog('info', 'pg_migrations_completed', {
        applied: result.applied.length,
        skipped: result.skipped.length,
        total: result.total,
      });
    })
    .catch((err) => {
      safeLog('error', 'pg_migrations_failed', {
        error: err instanceof Error ? err.message : String(err),
      });
      process.exit(1);
    });
}
