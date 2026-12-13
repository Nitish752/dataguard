import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  PostgresControlPlaneStore,
  runMigrations,
} from '../src/server/db/index.ts';

/**
 * Live PostgreSQL 16 FORCE RLS, Concurrent Pool Isolation & Restart Durability Suite
 * Covers: PG-PERSIST-01, PG-PERSIST-02, PG-RLS-01..PG-RLS-08 (T-0203, T-0204, T-0205)
 *
 * Execution Requirements (WSL2 Docker / GitHub Actions CI):
 *   DATABASE_ADMIN_URL=postgresql://dataguard_admin:<pass>@127.0.0.1:5432/dataguard
 *   DATABASE_URL=postgresql://dataguard_app:<pass>@127.0.0.1:5432/dataguard
 *   npx vitest run tests/pg.rls.test.ts
 *
 * When executed in an environment without PostgreSQL 16 (such as the AI Studio sandbox),
 * this suite skips cleanly rather than fabricating synthetic PASS results.
 */

const ADMIN_URL = process.env.DATABASE_ADMIN_URL ?? '';
const APP_URL = process.env.DATABASE_URL ?? '';
const HAS_LIVE_PG = Boolean(ADMIN_URL && APP_URL);

const EXPECTED_RLS_TABLES = [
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

describe.skipIf(!HAS_LIVE_PG)(
  'Live PostgreSQL 16 FORCE RLS, Pool Isolation & Persistence (PG-RLS-01..08, PG-PERSIST-01..02)',
  () => {
    let adminPool: Pool;
    let appPool: Pool;
    let store: PostgresControlPlaneStore;

    let orgAId = '';
    let userAId = '';
    let wsAId = '';
    let orgBId = '';
    let userBId = '';
    let wsBId = '';

    beforeAll(async () => {
      // PG-PERSIST-01: Idempotent migrations
      const firstRun = await runMigrations(ADMIN_URL);
      expect(firstRun.total).toBeGreaterThanOrEqual(1);
      const secondRun = await runMigrations(ADMIN_URL);
      expect(secondRun.applied.length).toBe(0);
      expect(secondRun.skipped.length).toBe(firstRun.total);

      adminPool = new Pool({ connectionString: ADMIN_URL, max: 2 });
      appPool = new Pool({ connectionString: APP_URL, max: 4 });
      store = new PostgresControlPlaneStore(APP_URL, { max: 4 });

      const suffix = Date.now().toString(36);
      const regA = await store.registerUserAndOrg({
        email: `rls.a.${suffix}@acme.test`,
        full_name: 'Tenant A Owner',
        password: 'StrongPassword#A1',
        org_name: `Tenant A ${suffix}`,
      });
      orgAId = regA.org.id;
      userAId = regA.user.id;
      wsAId = regA.workspace.id;

      const regB = await store.registerUserAndOrg({
        email: `rls.b.${suffix}@meridian.test`,
        full_name: 'Tenant B Owner',
        password: 'StrongPassword#B1',
        org_name: `Tenant B ${suffix}`,
      });
      orgBId = regB.org.id;
      userBId = regB.user.id;
      wsBId = regB.workspace.id;
    });

    afterAll(async () => {
      if (store) await store.close();
      if (appPool) await appPool.end();
      if (adminPool) await adminPool.end();
    });

    it('PG-RLS-01: Runtime role dataguard_app is non-superuser and has NOBYPASSRLS', async () => {
      const res = await adminPool.query<{ rolsuper: boolean; rolbypassrls: boolean }>(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'dataguard_app'"
      );
      expect(res.rows.length).toBe(1);
      expect(res.rows[0].rolsuper).toBe(false);
      expect(res.rows[0].rolbypassrls).toBe(false);
    });

    it('PG-RLS-02: ALL 16 public tables have relrowsecurity=true AND relforcerowsecurity=true', async () => {
      const res = await adminPool.query<{
        relname: string;
        relrowsecurity: boolean;
        relforcerowsecurity: boolean;
      }>(
        `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname != 'schema_migrations'`
      );
      const map = new Map(res.rows.map((r) => [r.relname, r]));
      for (const tbl of EXPECTED_RLS_TABLES) {
        const meta = map.get(tbl);
        expect(meta, `Table ${tbl} must exist`).toBeDefined();
        expect(meta!.relrowsecurity, `Table ${tbl} must have ENABLE RLS`).toBe(true);
        expect(meta!.relforcerowsecurity, `Table ${tbl} must have FORCE RLS`).toBe(true);
      }
    });

    it('PG-RLS-03: Queries as dataguard_app WITHOUT app.current_tenant_id fail closed to 0 rows', async () => {
      for (const tbl of ['organizations', 'users', 'workspaces', 'memberships', 'audit_events']) {
        const res = await appPool.query(`SELECT COUNT(*)::int AS cnt FROM ${tbl}`);
        expect(res.rows[0].cnt, `${tbl} must return 0 rows without tenant context`).toBe(0);
      }
    });

    it('PG-RLS-04: Tenant A sees strictly Tenant A rows and 0 Tenant B rows across organizations, users, workspaces, and audit_events', async () => {
      const orgA = await store.getOrganization(orgAId);
      expect(orgA?.id).toBe(orgAId);

      const wsA = await store.listWorkspaces(orgAId);
      expect(wsA.every((w) => w.org_id === orgAId)).toBe(true);

      const membersA = await store.listTeamMembers(orgAId);
      expect(membersA.some((m) => m.user_id === userAId)).toBe(true);
      expect(membersA.some((m) => m.user_id === userBId)).toBe(false);

      // Direct attempt inside Tenant A transaction to read Tenant B organization/workspaces returns 0 rows
      const leaked = await store.withTenantTransaction(orgAId, async (client) => {
        const r1 = await client.query('SELECT id FROM organizations WHERE id = $1', [orgBId]);
        const r2 = await client.query('SELECT id FROM workspaces WHERE id = $1', [wsBId]);
        const r3 = await client.query('SELECT id FROM users WHERE id = $1', [userBId]);
        return r1.rows.length + r2.rows.length + r3.rows.length;
      });
      expect(leaked).toBe(0);
    });

    it('PG-RLS-05 & PG-RLS-06: 50 concurrent alternating Org A / Org B pooled queries leak 0 rows', async () => {
      const tasks = Array.from({ length: 50 }, (_, idx) => {
        const isA = idx % 2 === 0;
        const targetOrg = isA ? orgAId : orgBId;
        const forbiddenOrg = isA ? orgBId : orgAId;
        return store.withTenantTransaction(targetOrg, async (client) => {
          const wsRows = await client.query<{ org_id: string }>('SELECT org_id FROM workspaces');
          const orgRows = await client.query<{ id: string }>('SELECT id FROM organizations');
          return {
            targetOrg,
            forbiddenOrg,
            wsOrgIds: wsRows.rows.map((r) => r.org_id),
            orgIds: orgRows.rows.map((r) => r.id),
          };
        });
      });

      const results = await Promise.all(tasks);
      for (const r of results) {
        expect(r.orgIds).toEqual([r.targetOrg]);
        expect(r.wsOrgIds.every((id) => id === r.targetOrg)).toBe(true);
        expect(r.wsOrgIds).not.toContain(r.forbiddenOrg);
      }
    });

    it('PG-RLS-07 & PG-RLS-08: DB triggers enforce append-only audit_events and block self-approval in approvals', async () => {
      // Append-only trigger / privilege check on audit_events
      await expect(
        store.withTenantTransaction(orgAId, (client) =>
          client.query("UPDATE audit_events SET outcome = 'TAMPERED'")
        )
      ).rejects.toThrow();

      await expect(
        store.withTenantTransaction(orgAId, (client) => client.query('DELETE FROM audit_events'))
      ).rejects.toThrow();

      // Pair agent & register target under Org A to test SoD trigger
      const pairTok = await store.createPairingToken(orgAId, wsAId, 'pg-sod-agent', userAId);
      const paired = await store.consumePairingTokenAndPairAgent(pairTok.token, '2.0.0');
      expect(paired).not.toBeNull();
      const target = await store.createTarget(orgAId, {
        workspace_id: wsAId,
        agent_id: paired!.agent.id,
        name: 'pg-sod-target',
        engine: 'postgres',
        host_label: 'pg-sod.internal',
        read_role_ref: 'dg_read',
        write_role_ref: 'dg_write',
        tls_mode: 'verify-full',
      });
      const qr = await store.createQueryRequest(orgAId, {
        workspace_id: wsAId,
        target_id: target.id,
        requester_id: userAId,
        sql_text: "UPDATE orders SET status = 'ok' WHERE id = 1",
        sql_normalized: "UPDATE orders SET status = '?' WHERE id = ?",
        ast_hash: 'a'.repeat(64),
        risk_level: 'MEDIUM',
        risk_category: 'BOUNDED_WRITE',
        policy_decision: 'REQUIRE_APPROVAL',
        required_approvals: 1,
        status: 'pending',
        justification: 'SoD trigger test',
        ticket_ref: 'TICKET-PG-1',
        ttl_minutes: 30,
      });

      // Direct DB INSERT into approvals by requester MUST raise SELF_APPROVAL_FORBIDDEN
      await expect(
        store.withTenantTransaction(orgAId, (client) =>
          client.query(
            "INSERT INTO approvals (org_id, request_id, approver_id, decision, comment) VALUES ($1, $2, $3, 'approved', 'self')",
            [orgAId, qr.id, userAId]
          )
        )
      ).rejects.toThrow(/SELF_APPROVAL_FORBIDDEN/);
    });

    it('PG-PERSIST-02: Entities and SHA-256 audit hash chain persist across full pool/store restart', async () => {
      const ws = await store.createWorkspace(orgAId, `restart-check-${Date.now()}`, 'staging');
      await store.appendAuditEvent(orgAId, {
        actor_id: userAId,
        actor_email: 'restart-test@acme.test',
        target_id: null,
        target_name: null,
        event_type: 'RESTART_DURABILITY_CHECK',
        sql_normalized: null,
        risk_level: null,
        outcome: 'SUCCESS',
        rows_affected: 0,
        metadata: { workspace_id: ws.id },
      });

      // Open an independent fresh PostgresControlPlaneStore (simulating server process restart)
      const freshStore = new PostgresControlPlaneStore(APP_URL, { max: 2 });
      try {
        const workspaces = await freshStore.listWorkspaces(orgAId);
        expect(workspaces.some((w) => w.id === ws.id)).toBe(true);

        const verification = await freshStore.verifyAuditChain(orgAId);
        expect(verification.valid).toBe(true);
        expect(verification.checked_count).toBeGreaterThanOrEqual(2);
      } finally {
        await freshStore.close();
      }
    });
  }
);
