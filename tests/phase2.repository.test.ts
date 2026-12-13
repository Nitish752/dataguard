import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createDataGuardApp } from '../src/server/app.ts';
import {
  createControlPlaneRepository,
  loadMigrationsFromDisk,
  PostgresControlPlaneStore,
  SqliteControlPlaneRepository,
  StorageConfigurationError,
} from '../src/server/db/index.ts';

const REQUIRED_FORCE_RLS_TABLES = [
  'organizations',
  'users',
  'workspaces',
  'memberships',
  'agents',
  'pairing_tokens',
  'db_targets',
  'policies',
  'query_requests',
  'approvals',
  'execution_leases',
  'audit_events',
  'posture_findings',
  'subscriptions',
  'stripe_webhook_events',
  'revoked_tokens',
];

describe('Phase 2 (T-0201..T-0205): ControlPlaneRepository, Fail-Fast Prod Storage & PG 16 FORCE RLS Schema', () => {
  it('P2-TEST-01: Fails fast with StorageConfigurationError when NODE_ENV=production and DATABASE_URL is missing', () => {
    expect(() =>
      createControlPlaneRepository({
        nodeEnv: 'production',
        databaseUrl: '',
        allowSandboxSqlite: false,
      })
    ).toThrow(StorageConfigurationError);

    expect(() =>
      createDataGuardApp({
        nodeEnv: 'production',
        databaseUrl: '',
        allowSandboxSqlite: false,
      })
    ).toThrow(/DATABASE_URL/i);
  });

  it('P2-TEST-02: Resolves PostgresControlPlaneStore when DATABASE_URL is set and SqliteControlPlaneRepository when explicitly opted in', async () => {
    const pgRepo = createControlPlaneRepository({
      nodeEnv: 'production',
      databaseUrl: 'postgresql://dataguard_app:test@127.0.0.1:5432/dataguard',
      allowSandboxSqlite: false,
    });
    expect(pgRepo).toBeInstanceOf(PostgresControlPlaneStore);
    expect(pgRepo.storageMode).toBe('postgres');
    await pgRepo.close();

    const sqliteRepo = createControlPlaneRepository({
      nodeEnv: 'production',
      databaseUrl: '',
      allowSandboxSqlite: true,
    });
    expect(sqliteRepo).toBeInstanceOf(SqliteControlPlaneRepository);
    expect(sqliteRepo.storageMode).toBe('sqlite_sandbox');
    expect(await sqliteRepo.ping()).toBe(true);
    await sqliteRepo.close();
  });

  it('P2-TEST-03: Migration loader reads deterministic checksums and keeps migrations/0001_init.sql identical to infra/docker/init_rls.sql', () => {
    const migrations = loadMigrationsFromDisk();
    expect(migrations.length).toBeGreaterThanOrEqual(1);
    expect(migrations[0].filename).toBe('0001_init.sql');
    expect(migrations[0].sha256).toMatch(/^[0-9a-f]{64}$/);

    const dockerInitPath = path.resolve(process.cwd(), 'infra/docker/init_rls.sql');
    const dockerSql = fs.readFileSync(dockerInitPath, 'utf8');
    // Normalize the single header comment line difference so body parity is guaranteed
    const normalize = (s: string) =>
      s
        .split('\n')
        .filter((l) => !l.startsWith('--'))
        .join('\n')
        .trim();
    expect(normalize(dockerSql)).toBe(normalize(migrations[0].sql));
  });

  it('P2-TEST-04: Canonical PostgreSQL 16 schema enforces FORCE RLS on ALL 16 tables, NOBYPASSRLS, locked SECURITY DEFINER search_path, and zero unrestricted users/orgs grants', () => {
    const [initMigration] = loadMigrationsFromDisk();
    const sql = initMigration.sql;

    // 1. Verify non-superuser NOBYPASSRLS role
    expect(sql).toMatch(/CREATE ROLE dataguard_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS/);

    // 2. Extract all CREATE TABLE declarations and assert exact match with our 16 governed tables
    const createdTables = Array.from(
      sql.matchAll(/CREATE TABLE IF NOT EXISTS\s+([a-z_]+)\s*\(/gi),
      (m) => m[1]
    );
    expect(new Set(createdTables)).toEqual(new Set(REQUIRED_FORCE_RLS_TABLES));

    // 3. Verify every single table has ENABLE + FORCE ROW LEVEL SECURITY
    expect(sql).toMatch(/ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;/);
    expect(sql).toMatch(/ALTER TABLE organizations FORCE ROW LEVEL SECURITY;/);
    expect(sql).toMatch(/ALTER TABLE users ENABLE ROW LEVEL SECURITY;/);
    expect(sql).toMatch(/ALTER TABLE users FORCE ROW LEVEL SECURITY;/);

    const loopMatch = sql.match(/FOREACH tbl IN ARRAY ARRAY\[([\s\S]*?)\]\s*LOOP/);
    expect(loopMatch).not.toBeNull();
    const loopTables = Array.from(loopMatch![1].matchAll(/'([a-z_]+)'/g), (m) => m[1]);
    expect(new Set([...loopTables, 'organizations', 'users'])).toEqual(
      new Set(REQUIRED_FORCE_RLS_TABLES)
    );

    // 4. Verify zero unrestricted INSERT/DELETE grant on organizations or users to dataguard_app
    expect(sql).not.toMatch(/GRANT SELECT, INSERT, UPDATE, DELETE ON[\s\S]*organizations/i);
    expect(sql).not.toMatch(/GRANT SELECT, INSERT, UPDATE, DELETE ON[\s\S]*users/i);
    expect(sql).toMatch(/REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM dataguard_app;/);

    // 5. Verify EVERY SECURITY DEFINER function locks search_path = public, pg_temp
    const sqlNoComments = sql
      .split('\n')
      .filter((line) => !line.trimStart().startsWith('--'))
      .join('\n');
    const definerBlocks = sqlNoComments.split(/SECURITY DEFINER/g).slice(1);
    expect(definerBlocks.length).toBe(7);
    for (const block of definerBlocks) {
      expect(block.slice(0, 120)).toMatch(/SET search_path = public, pg_temp/);
    }

    // 6. Verify DB triggers for immutability & separation of duties
    expect(sql).toMatch(/CREATE TRIGGER trg_no_self_approval/);
    expect(sql).toMatch(/CREATE TRIGGER trg_audit_events_immutable/);
  });

  it('P2-TEST-05: Async ControlPlaneRepository contract & /health storage reporting work end-to-end', async () => {
    const ctx = createDataGuardApp({
      nodeEnv: 'development',
      allowSandboxSqlite: true,
      enableDevPersonas: false,
    });
    const server = http.createServer(ctx.app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;

    try {
      const healthRes = await fetch(`${baseUrl}/health`);
      const health = (await healthRes.json()) as {
        status: string;
        db: string;
        storage: string;
      };
      expect(healthRes.status).toBe(200);
      expect(health.status).toBe('ok');
      expect(health.db).toBe('connected');
      expect(health.storage).toBe('sqlite_sandbox');

      // Async repository operations: fail-closed empty tenant, registration, login, audit chain
      expect(await ctx.repository.listWorkspaces(null)).toEqual([]);
      expect(await ctx.repository.listTargets('invalid-uuid')).toEqual([]);

      const reg = await ctx.repository.registerUserAndOrg({
        email: 'phase2.owner@example.io',
        full_name: 'Phase Two Owner',
        password: 'StrongPassword#2026',
        org_name: 'Phase Two Corp',
      });
      expect(reg.role).toBe('owner');

      const login = await ctx.repository.authenticatePasswordUser(
        'phase2.owner@example.io',
        'StrongPassword#2026'
      );
      expect(login?.org_id).toBe(reg.org.id);

      const ws = await ctx.repository.createWorkspace(reg.org.id, 'analytics', 'staging');
      expect(ws.org_id).toBe(reg.org.id);

      const chain = await ctx.repository.verifyAuditChain(reg.org.id);
      expect(chain.valid).toBe(true);
      expect(chain.checked_count).toBeGreaterThanOrEqual(1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await ctx.repository.close();
    }
  });

  it('P2-TEST-06: ADR-001 runtime consolidation removes duplicate Python Control Plane stubs and aligns docker-compose.yml', () => {
    const compose = fs.readFileSync(path.resolve(process.cwd(), 'docker-compose.yml'), 'utf8');
    expect(compose).toMatch(/control-plane:/);
    expect(compose).toMatch(/ALLOW_SANDBOX_SQLITE:\s*"false"/);
    expect(compose).toMatch(/ENABLE_DEV_PERSONAS:\s*"false"/);
    expect(compose).toMatch(/DATABASE_URL:/);
    expect(compose).not.toMatch(/Dockerfile\.api/);
    expect(compose).not.toMatch(/Dockerfile\.worker/);
    expect(fs.existsSync(path.resolve(process.cwd(), 'apps/api'))).toBe(false);
    expect(fs.existsSync(path.resolve(process.cwd(), 'apps/worker'))).toBe(false);
  });
});
