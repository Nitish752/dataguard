import { describe, it, expect, afterEach } from 'vitest';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { spawn, type ChildProcess } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { createDataGuardApp } from '../src/server/app.ts';
import { SEED_IDS } from '../src/server/store.ts';
import { sha256Hex } from '../src/server/security.ts';
import type { ExecutionLeasePayload, SignedExecutionLease } from '../src/server/types.ts';
import {
  loadAgentConfig,
  normalizeTargetAlias,
  scrubAgentSecrets,
  validateControlPlaneWsUrl,
} from '../src/agent/config.ts';
import {
  BoundedReplayCache,
  StandaloneLeaseExecutor,
  computeLeaseV2Signature,
} from '../src/agent/leaseExecutor.ts';
import {
  AgentTransportClient,
  computeReconnectDelayMs,
} from '../src/agent/transport.ts';
import {
  PostgresExecutionAdapter,
  type PgClientLike,
  type PgPoolLike,
} from '../src/agent/adapters/postgresAdapter.ts';
import {
  MysqlExecutionAdapter,
  type MysqlConnectionLike,
  type MysqlFieldLike,
  type MysqlPoolLike,
} from '../src/agent/adapters/mysqlAdapter.ts';
import type { DatabaseExecutionAdapter } from '../src/agent/adapters/types.ts';

const TEST_LEASE_SECRET = 'dg_test_lease_signing_secret_phase4_32bytes';

function makeSignedLease(
  overrides: Partial<ExecutionLeasePayload> = {},
  secret = TEST_LEASE_SECRET
): SignedExecutionLease {
  const sql = overrides.sql ?? 'SELECT id, amount_cents FROM invoices LIMIT 10';
  const now = Date.now();
  const payload: ExecutionLeasePayload = {
    schema_version: '2',
    key_id: 'k1',
    lease_id: `lease_${Math.random().toString(36).slice(2, 10)}`,
    nonce: `nonce_${Math.random().toString(36).slice(2, 10)}`,
    org_id: SEED_IDS.ORG_ACME,
    agent_id: SEED_IDS.AGENT_ACME_PROD,
    request_id: 'req_phase4_test',
    target_id: 'tgt_acme_prod_pg',
    target_name: 'prod-core',
    requester_id: SEED_IDS.USER_OWNER,
    approver_ids: [SEED_IDS.USER_APPROVER],
    dialect: 'postgres',
    role_type: 'read',
    sql,
    sql_sha256: sha256Hex(sql),
    ast_hash: sha256Hex('SELECT_AST'),
    timeout_ms: 5000,
    max_rows: 100,
    issued_at: new Date(now - 1000).toISOString(),
    expires_at: new Date(now + 120_000).toISOString(),
    ...overrides,
  };
  return {
    payload,
    signature: computeLeaseV2Signature(payload, secret),
  };
}

/**
 * Inspects Linux /proc/<pid>/fd and /proc/<pid>/net/tcp{,6} to count listening TCP sockets (state 0A)
 * owned strictly by the given child process PID.
 */
function countProcessListeningTcpSockets(pid: number): number {
  const fdDir = `/proc/${pid}/fd`;
  if (!fs.existsSync(fdDir)) return 0;

  const socketInodes = new Set<string>();
  for (const fd of fs.readdirSync(fdDir)) {
    try {
      const target = fs.readlinkSync(path.join(fdDir, fd));
      const match = /^socket:\[(\d+)\]$/.exec(target);
      if (match) socketInodes.add(match[1]);
    } catch {
      // FD closed concurrently
    }
  }

  let listenCount = 0;
  for (const procNetFile of [`/proc/${pid}/net/tcp`, `/proc/${pid}/net/tcp6`]) {
    if (!fs.existsSync(procNetFile)) continue;
    const lines = fs.readFileSync(procNetFile, 'utf8').trim().split('\n').slice(1);
    for (const line of lines) {
      const cols = line.trim().split(/\s+/);
      // col[3] is socket state ('0A' === TCP_LISTEN), col[9] is inode
      if (cols.length >= 10 && cols[3] === '0A' && socketInodes.has(cols[9])) {
        listenCount += 1;
      }
    }
  }
  return listenCount;
}

describe('Phase 4: Standalone Outbound Edge Agent, Transport & Adapter Guardrails', () => {
  const cleanupTasks: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanupTasks.length > 0) {
      const fn = cleanupTasks.pop();
      if (fn) await fn();
    }
  });

  it('AGENT-TRANS-01: enforces wss:// in production unless ALLOW_INSECURE_WS_LOCAL=true', () => {
    const prodWsBlocked = validateControlPlaneWsUrl(
      'ws://api.dataguard.example/api/v1/agent/ws',
      'production',
      false
    );
    expect(prodWsBlocked.ok).toBe(false);
    expect(prodWsBlocked.reason).toMatch(/wss:\/\//i);

    const prodWssAllowed = validateControlPlaneWsUrl(
      'wss://api.dataguard.example/api/v1/agent/ws',
      'production',
      false
    );
    expect(prodWssAllowed.ok).toBe(true);

    const prodLocalOverride = validateControlPlaneWsUrl(
      'ws://control-plane:3000/api/v1/agent/ws',
      'production',
      true
    );
    expect(prodLocalOverride.ok).toBe(true);

    const devWsAllowed = validateControlPlaneWsUrl(
      'ws://127.0.0.1:3000/api/v1/agent/ws',
      'development',
      false
    );
    expect(devWsAllowed.ok).toBe(true);

    const badScheme = validateControlPlaneWsUrl(
      'https://api.dataguard.example/api/v1/agent/ws',
      'development',
      false
    );
    expect(badScheme.ok).toBe(false);

    // loadAgentConfig must also fail fast on plaintext ws:// in production
    expect(() =>
      loadAgentConfig({
        NODE_ENV: 'production',
        DG_AGENT_CONTROL_PLANE_WS: 'ws://control-plane:3000/api/v1/agent/ws',
        DG_AGENT_PAIRING_TOKEN: 'dg_pair_test_token_123456',
        DG_LEASE_SIGNING_SECRET: TEST_LEASE_SECRET,
      })
    ).toThrow(/wss:\/\//i);
  });

  it('AGENT-TRANS-02: computes bounded jittered exponential backoff and auto-reconnects after forced disconnect', async () => {
    // 1. Verify backoff curve determinism + cap
    expect(computeReconnectDelayMs(0, 500, 30_000, () => 0)).toBe(500);
    expect(computeReconnectDelayMs(1, 500, 30_000, () => 0)).toBe(1000);
    expect(computeReconnectDelayMs(2, 500, 30_000, () => 0)).toBe(2000);
    expect(computeReconnectDelayMs(10, 500, 30_000, () => 0.99)).toBe(30_000);
    const withJitter = computeReconnectDelayMs(2, 500, 30_000, () => 0.5);
    expect(withJitter).toBeGreaterThanOrEqual(2000);
    expect(withJitter).toBeLessThanOrEqual(2500);

    // 2. Spin up real Control Plane HTTP + AgentGateway WS server
    const { app, repository, gateway } = createDataGuardApp({
      nodeEnv: 'test',
      allowSandboxSqlite: true,
    });
    const server = http.createServer(app);
    gateway.attach(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const wsUrl = `ws://127.0.0.1:${port}/api/v1/agent/ws`;

    const agentSecret = repository.getSeededAgentCredential(SEED_IDS.AGENT_ACME_PROD)!;
    expect(agentSecret).toBeTruthy();

    const stubAdapter: DatabaseExecutionAdapter = {
      engine: 'postgres',
      executionMode: 'LIVE_ADAPTER',
      execute: async () => ({
        ok: true,
        role_used: 'dg_read',
        columns: ['ok'],
        rows: [{ ok: 1 }],
        row_count: 1,
        rows_affected: 0,
        truncated: false,
        duration_ms: 2,
        execution_mode: 'LIVE_ADAPTER',
      }),
      close: async () => {},
    };

    const executor = new StandaloneLeaseExecutor({
      leaseSigningSecret: TEST_LEASE_SECRET,
      adapters: new Map([['prod-core', stubAdapter]]),
    });

    const statuses: string[] = [];
    const client = new AgentTransportClient({
      controlPlaneWsUrl: wsUrl,
      nodeEnv: 'development',
      agentId: SEED_IDS.AGENT_ACME_PROD,
      orgId: SEED_IDS.ORG_ACME,
      agentSecret,
      heartbeatIntervalMs: 60_000,
      reconnectBaseMs: 80,
      reconnectMaxMs: 300,
      executor,
      onStatusChange: (s) => statuses.push(s),
    });

    cleanupTasks.push(async () => {
      await client.stop();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await repository.close();
    });

    client.start();
    await client.waitForAuthenticated(5_000);
    expect(client.getState().connectCount).toBe(1);
    expect(gateway.isAgentConnected(SEED_IDS.AGENT_ACME_PROD, SEED_IDS.ORG_ACME)).toBe(true);

    // Force-drop the server-side WebSocket connection to simulate network partition
    const liveSockets = (gateway as unknown as { connectedAgents: Map<string, { ws: { terminate: () => void } }> }).connectedAgents;
    liveSockets.get(SEED_IDS.AGENT_ACME_PROD)?.ws.terminate();

    // Wait for automatic reconnect (connectCount >= 2)
    await new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + 5_000;
      const poll = setInterval(() => {
        if (client.getState().connectCount >= 2 && client.getState().status === 'AUTHENTICATED') {
          clearInterval(poll);
          resolve();
        } else if (Date.now() > deadline) {
          clearInterval(poll);
          reject(new Error(`Agent did not reconnect in time. Statuses: ${statuses.join(',')}`));
        }
      }, 30);
    });

    expect(statuses).toContain('RECONNECTING');
    expect(gateway.isAgentConnected(SEED_IDS.AGENT_ACME_PROD, SEED_IDS.ORG_ACME)).toBe(true);

    // Dispatch a signed Lease v2 over the reconnected socket and verify live execution
    const lease = makeSignedLease({ target_id: 'tgt_acme_prod_pg', target_name: 'prod-core' });
    const execResult = await gateway.dispatchLease(SEED_IDS.AGENT_ACME_PROD, lease);
    expect(execResult.ok).toBe(true);
    expect(execResult.execution_mode).toBe('LIVE_ADAPTER');
    expect(execResult.rows).toEqual([{ ok: 1 }]);
  });

  it('AGENT-EXEC-01: spawns standalone dataguard-agent as a separate process with 0 listening ports and 0 DSN leakage', async () => {
    const { app, repository, gateway } = createDataGuardApp({
      nodeEnv: 'test',
      allowSandboxSqlite: true,
    });
    const server = http.createServer(app);
    gateway.attach(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const wsUrl = `ws://127.0.0.1:${port}/api/v1/agent/ws`;

    // Issue a real one-time pairing token in Control Plane
    const pairing = await repository.createPairingToken(
      SEED_IDS.ORG_ACME,
      SEED_IDS.WS_ACME_PROD,
      'phase4-standalone-proc-agent',
      SEED_IDS.USER_OWNER,
      15
    );
    const pairingToken = pairing.token;

    const secretReadDsn = 'postgresql://dg_read:SuperSecretReadPass99@10.99.0.10:5432/prod_ledger';
    const secretWriteDsn = 'postgresql://dg_write:SuperSecretWritePass88@10.99.0.10:5432/prod_ledger';

    // Capture every raw WS message received by the server
    const capturedWsFrames: string[] = [];
    const wss = (gateway as unknown as { wss: { on: (ev: string, cb: (ws: { on: (e: string, fn: (raw: Buffer) => void) => void }) => void) => void } }).wss;
    wss.on('connection', (sock) => {
      sock.on('message', (raw) => capturedWsFrames.push(raw.toString('utf8')));
    });

    let childOutput = '';
    const agentEntry = path.resolve(process.cwd(), 'src/agent/index.ts');

    const child: ChildProcess = spawn(process.execPath, ['--import', 'tsx', agentEntry], {
      env: {
        ...process.env,
        NODE_ENV: 'development',
        DG_AGENT_CONTROL_PLANE_WS: wsUrl,
        DG_AGENT_PAIRING_TOKEN: pairingToken,
        DG_LEASE_SIGNING_SECRET: TEST_LEASE_SECRET,
        DG_TARGET_PROD_CORE_READ_DSN: secretReadDsn,
        DG_TARGET_PROD_CORE_WRITE_DSN: secretWriteDsn,
        DG_AGENT_HEARTBEAT_MS: '1000',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    child.stdout?.on('data', (chunk) => {
      childOutput += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk) => {
      childOutput += chunk.toString('utf8');
    });

    cleanupTasks.push(async () => {
      if (child.exitCode === null && !child.killed) {
        child.kill('SIGTERM');
        await new Promise<void>((resolve) => child.once('exit', () => resolve()));
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await repository.close();
    });

    // Wait for separate process to pair and connect outbound to Control Plane
    await new Promise<void>((resolve, reject) => {
      const deadline = Date.now() + 8_000;
      const poll = setInterval(() => {
        const liveIds = gateway.getLiveAgentIds();
        if (liveIds.length > 0 && gateway.isAgentConnected(liveIds[0], SEED_IDS.ORG_ACME)) {
          clearInterval(poll);
          resolve();
        } else if (child.exitCode !== null) {
          clearInterval(poll);
          reject(new Error(`Agent process exited early (${child.exitCode}): ${childOutput}`));
        } else if (Date.now() > deadline) {
          clearInterval(poll);
          reject(new Error(`Timed out waiting for standalone agent pairing. Output: ${childOutput}`));
        }
      }, 50);
    });

    // Verify 0 listening TCP sockets owned by the standalone agent PID
    expect(child.pid).toBeDefined();
    expect(countProcessListeningTcpSockets(child.pid!)).toBe(0);

    // Verify zero DSNs or passwords leaked over WebSocket frames or stdout/stderr
    const combinedWs = capturedWsFrames.join('\n');
    expect(combinedWs).not.toContain('SuperSecretReadPass99');
    expect(combinedWs).not.toContain('SuperSecretWritePass88');
    expect(combinedWs).not.toContain('postgresql://');
    expect(childOutput).not.toContain('SuperSecretReadPass99');
    expect(childOutput).not.toContain('SuperSecretWritePass88');
    expect(childOutput).not.toContain('postgresql://');
    expect(childOutput).not.toContain(pairingToken);

    // Verify clean SIGTERM shutdown
    const exitCodePromise = new Promise<number | null>((resolve) => {
      child.once('exit', (code) => resolve(code));
    });
    child.kill('SIGTERM');
    const exitCode = await exitCodePromise;
    if (process.platform === 'win32') {
      expect(exitCode === 0 || exitCode === null).toBe(true);
    } else {
      expect(exitCode).toBe(0);
    }
  });

  it('enforces Execution Lease v2 signature, sql_sha256, binding, TTL, and memory-bounded replay defense', async () => {
    let adapterCalls = 0;
    const stubAdapter: DatabaseExecutionAdapter = {
      engine: 'postgres',
      executionMode: 'LIVE_ADAPTER',
      execute: async () => {
        adapterCalls += 1;
        return {
          ok: true,
          role_used: 'dg_read',
          columns: ['v'],
          rows: [{ v: 42 }],
          row_count: 1,
          rows_affected: 0,
          truncated: false,
          duration_ms: 1,
          execution_mode: 'LIVE_ADAPTER',
        };
      },
      close: async () => {},
    };

    const replayCache = new BoundedReplayCache(100);
    const executor = new StandaloneLeaseExecutor({
      leaseSigningSecret: TEST_LEASE_SECRET,
      adapters: new Map([[normalizeTargetAlias('prod-core'), stubAdapter]]),
      replayCache,
    });

    // 1. Valid lease executes once
    const validLease = makeSignedLease();
    const res1 = await executor.executeLease(validLease, {
      org_id: SEED_IDS.ORG_ACME,
      agent_id: SEED_IDS.AGENT_ACME_PROD,
    });
    expect(res1.ok).toBe(true);
    expect(adapterCalls).toBe(1);

    // 2. Exact replay rejected
    const replayRes = await executor.executeLease(validLease, {
      org_id: SEED_IDS.ORG_ACME,
      agent_id: SEED_IDS.AGENT_ACME_PROD,
    });
    expect(replayRes.ok).toBe(false);
    expect(replayRes.error_code).toBe('LEASE_REPLAYED');
    expect(adapterCalls).toBe(1);

    // 3. Tampered SQL literal substitution rejected (FND-002 / ADR-003)
    const tamperedSql = makeSignedLease();
    tamperedSql.payload.sql = 'SELECT id, amount_cents FROM invoices LIMIT 9999';
    const tamperedRes = await executor.executeLease(tamperedSql);
    expect(tamperedRes.ok).toBe(false);
    expect(tamperedRes.error_code).toBe('LEASE_INVALID');
    expect(tamperedRes.error).toMatch(/SHA-256/i);

    // 4. Wrong HMAC secret rejected
    const badHmac = makeSignedLease({}, 'wrong_signing_secret_minimum_16_chars');
    const badHmacRes = await executor.executeLease(badHmac);
    expect(badHmacRes.ok).toBe(false);
    expect(badHmacRes.error_code).toBe('LEASE_INVALID');

    // 5. Expired lease rejected
    const expired = makeSignedLease({
      issued_at: new Date(Date.now() - 120_000).toISOString(),
      expires_at: new Date(Date.now() - 1_000).toISOString(),
    });
    const expiredRes = await executor.executeLease(expired);
    expect(expiredRes.ok).toBe(false);
    expect(expiredRes.error_code).toBe('LEASE_INVALID');

    // 6. Cross-tenant / wrong agent binding rejected
    const crossTenant = makeSignedLease();
    const bindingRes = await executor.executeLease(crossTenant, {
      org_id: SEED_IDS.ORG_MERIDIAN,
      agent_id: SEED_IDS.AGENT_ACME_PROD,
    });
    expect(bindingRes.ok).toBe(false);
    expect(bindingRes.error_code).toBe('LEASE_INVALID');
    expect(adapterCalls).toBe(1);

    // 7. BoundedReplayCache enforces capacity cap
    for (let i = 0; i < 150; i += 1) {
      replayCache.add(`k:${i}`, Date.now() + 60_000);
    }
    expect(replayCache.size()).toBeLessThanOrEqual(100);
  });

  it('PostgresExecutionAdapter enforces READ ONLY tx, timeouts, bounded cursor FETCH, separate write pool, and secret scrubbing', async () => {
    const readSqlLog: string[] = [];
    const writeSqlLog: string[] = [];
    const createdPools: string[] = [];

    const readDsn = 'postgresql://dg_read:PgReadSecret42@db.internal:5432/app';
    const writeDsn = 'postgresql://dg_write:PgWriteSecret99@db.internal:5432/app';

    const adapter = new PostgresExecutionAdapter({
      readDsn,
      writeDsn,
      poolFactory: (dsn): PgPoolLike => {
        createdPools.push(dsn);
        const isRead = dsn === readDsn;
        return {
          connect: async (): Promise<PgClientLike> => ({
            query: async (sql: string) => {
              if (isRead) readSqlLog.push(sql);
              else writeSqlLog.push(sql);

              if (sql.startsWith('FETCH 3 FROM dg_cur')) {
                return {
                  rows: [{ id: 1 }, { id: 2 }, { id: 3 }],
                  fields: [{ name: 'id' }],
                };
              }
              if (sql.includes('TRIGGER_TIMEOUT')) {
                const err = Object.assign(
                  new Error(`canceling statement due to statement timeout on ${readDsn}`),
                  { code: '57014' }
                );
                throw err;
              }
              if (sql.includes('TRIGGER_READONLY')) {
                const err = Object.assign(
                  new Error('cannot execute UPDATE in a read-only transaction'),
                  { code: '25006' }
                );
                throw err;
              }
              if (!isRead && sql.startsWith('UPDATE invoices')) {
                return { rows: [], rowCount: 2 };
              }
              return { rows: [], rowCount: 0 };
            },
            release: () => {},
          }),
          end: async () => {},
        };
      },
    });

    // 1. Bounded cursor SELECT (maxRows=2 -> FETCH 3 -> truncated=true, 2 rows returned)
    const readRes = await adapter.execute({
      sql: 'SELECT id FROM invoices;',
      dialect: 'postgres',
      roleType: 'read',
      timeoutMs: 2500,
      lockTimeoutMs: 1200,
      maxRows: 2,
    });
    expect(readRes.ok).toBe(true);
    expect(readRes.role_used).toBe('dg_read');
    expect(readRes.execution_mode).toBe('LIVE_ADAPTER');
    expect(readRes.truncated).toBe(true);
    expect(readRes.row_count).toBe(2);
    expect(readRes.rows).toEqual([{ id: 1 }, { id: 2 }]);
    expect(readSqlLog).toEqual([
      'BEGIN TRANSACTION READ ONLY',
      'SET LOCAL statement_timeout = 2500',
      'SET LOCAL lock_timeout = 1200',
      'DECLARE dg_cur NO SCROLL CURSOR FOR SELECT id FROM invoices',
      'FETCH 3 FROM dg_cur',
      'CLOSE dg_cur',
      'ROLLBACK',
    ]);

    // 2. Timeout error mapped to STATEMENT_TIMEOUT and DSN scrubbed
    const timeoutRes = await adapter.execute({
      sql: 'SELECT TRIGGER_TIMEOUT()',
      dialect: 'postgres',
      roleType: 'read',
      timeoutMs: 500,
      lockTimeoutMs: 500,
      maxRows: 10,
    });
    expect(timeoutRes.ok).toBe(false);
    expect(timeoutRes.error_code).toBe('STATEMENT_TIMEOUT');
    expect(timeoutRes.error).not.toContain('PgReadSecret42');
    expect(timeoutRes.error).not.toContain('postgresql://');

    // 3. Read-only violation mapped to READ_ROLE_WRITE_DENIED
    const roRes = await adapter.execute({
      sql: 'SHOW TRIGGER_READONLY',
      dialect: 'postgres',
      roleType: 'read',
      timeoutMs: 1000,
      lockTimeoutMs: 1000,
      maxRows: 10,
    });
    expect(roRes.ok).toBe(false);
    expect(roRes.error_code).toBe('READ_ROLE_WRITE_DENIED');

    // 4. Write query uses separate writeDsn pool inside BEGIN ... COMMIT
    const writeRes = await adapter.execute({
      sql: "UPDATE invoices SET status = 'settled' WHERE id = 1001",
      dialect: 'postgres',
      roleType: 'write',
      timeoutMs: 4000,
      lockTimeoutMs: 1500,
      maxRows: 100,
    });
    expect(writeRes.ok).toBe(true);
    expect(writeRes.role_used).toBe('dg_write');
    expect(writeRes.rows_affected).toBe(2);
    expect(writeSqlLog).toEqual([
      'BEGIN',
      'SET LOCAL statement_timeout = 4000',
      'SET LOCAL lock_timeout = 1500',
      "UPDATE invoices SET status = 'settled' WHERE id = 1001",
      'COMMIT',
    ]);
    expect(createdPools).toEqual([readDsn, writeDsn]);
    await adapter.close();
  });

  it('MysqlExecutionAdapter enforces READ ONLY tx, timeouts, early-stop row streaming, separate write pool, and secret scrubbing', async () => {
    const readSqlLog: string[] = [];
    const writeSqlLog: string[] = [];
    let readConnDestroyed = false;

    const readDsn = 'mysql://dg_read:MyReadSecret77@mysql.internal:3306/billing';
    const writeDsn = 'mysql://dg_write:MyWriteSecret88@mysql.internal:3306/billing';

    const adapter = new MysqlExecutionAdapter({
      readDsn,
      writeDsn,
      poolFactory: (uri): MysqlPoolLike => {
        const isRead = uri === readDsn;
        return {
          getConnection: (cb) => {
            const conn: MysqlConnectionLike = {
              query: ((
                sql: string,
                qcb?: (err: Error | null, results?: unknown, fields?: MysqlFieldLike[]) => void
              ) => {
                if (isRead) readSqlLog.push(sql);
                else writeSqlLog.push(sql);

                if (qcb) {
                  if (!isRead && sql.startsWith('UPDATE payments')) {
                    qcb(null, { affectedRows: 3 }, []);
                    return;
                  }
                  qcb(null, [], []);
                  return;
                }

                // Streaming mode for read queries
                let fieldsListener: ((fields: MysqlFieldLike[]) => void) | null = null;
                return {
                  on: (ev, listener) => {
                    if (ev === 'fields') fieldsListener = listener;
                    return {
                      on: () => ({}) as never,
                      stream: () => new Readable({ objectMode: true, read() {} }),
                    };
                  },
                  stream: () => {
                    if (sql.includes('TRIGGER_MYSQL_TIMEOUT')) {
                      const s = new Readable({
                        objectMode: true,
                        read() {
                          const err = Object.assign(
                            new Error(`Query execution was interrupted, maximum statement execution time exceeded (${readDsn})`),
                            { code: 'ER_QUERY_TIMEOUT', errno: 3024 }
                          );
                          this.destroy(err);
                        },
                      });
                      return s;
                    }
                    let idx = 0;
                    const rows = [{ id: 10 }, { id: 11 }, { id: 12 }, { id: 13 }];
                    return new Readable({
                      objectMode: true,
                      read() {
                        if (idx === 0 && fieldsListener) {
                          fieldsListener([{ name: 'id' }]);
                        }
                        if (idx < rows.length) {
                          this.push(rows[idx++]);
                        } else {
                          this.push(null);
                        }
                      },
                    });
                  },
                };
              }) as MysqlConnectionLike['query'],
              release: () => {},
              destroy: () => {
                if (isRead) readConnDestroyed = true;
              },
            };
            cb(null, conn);
          },
          end: (cb) => cb(null),
        };
      },
    });

    // 1. Streaming read stops early at maxRows=2 and destroys unread socket cleanly
    const readRes = await adapter.execute({
      sql: 'SELECT id FROM payments',
      dialect: 'mysql',
      roleType: 'read',
      timeoutMs: 3000,
      lockTimeoutMs: 2500,
      maxRows: 2,
    });
    expect(readRes.ok).toBe(true);
    expect(readRes.role_used).toBe('dg_read');
    expect(readRes.execution_mode).toBe('LIVE_ADAPTER');
    expect(readRes.truncated).toBe(true);
    expect(readRes.row_count).toBe(2);
    expect(readRes.rows).toEqual([{ id: 10 }, { id: 11 }]);
    expect(readConnDestroyed).toBe(true);
    expect(readSqlLog).toEqual([
      'SET SESSION TRANSACTION READ ONLY',
      'SET SESSION max_execution_time = 3000',
      'SET SESSION innodb_lock_wait_timeout = 3',
      'START TRANSACTION READ ONLY',
      'SELECT id FROM payments',
    ]);

    // 2. Timeout mapped to STATEMENT_TIMEOUT and DSN scrubbed
    const timeoutRes = await adapter.execute({
      sql: 'SELECT TRIGGER_MYSQL_TIMEOUT()',
      dialect: 'mysql',
      roleType: 'read',
      timeoutMs: 1000,
      lockTimeoutMs: 1000,
      maxRows: 10,
    });
    expect(timeoutRes.ok).toBe(false);
    expect(timeoutRes.error_code).toBe('STATEMENT_TIMEOUT');
    expect(timeoutRes.error).not.toContain('MyReadSecret77');
    expect(timeoutRes.error).not.toContain('mysql://');

    // 3. Write execution uses separate write pool
    const writeRes = await adapter.execute({
      sql: "UPDATE payments SET settlement_batch = 'BATCH-99' WHERE id = 5001",
      dialect: 'mysql',
      roleType: 'write',
      timeoutMs: 4000,
      lockTimeoutMs: 2000,
      maxRows: 50,
    });
    expect(writeRes.ok).toBe(true);
    expect(writeRes.role_used).toBe('dg_write');
    expect(writeRes.rows_affected).toBe(3);
    expect(writeSqlLog).toEqual([
      'SET SESSION TRANSACTION READ WRITE',
      'SET SESSION max_execution_time = 4000',
      'SET SESSION innodb_lock_wait_timeout = 2',
      'START TRANSACTION',
      "UPDATE payments SET settlement_batch = 'BATCH-99' WHERE id = 5001",
      'COMMIT',
    ]);

    // 4. Secret scrubber strips URL-encoded passwords as well
    const encodedDsn = 'postgresql://user:p%40ssWord123@db.local:5432/prod';
    const scrubbed = scrubAgentSecrets(`Failed connecting with p@ssWord123 and ${encodedDsn}`, [encodedDsn]);
    expect(scrubbed).not.toContain('p@ssWord123');
    expect(scrubbed).not.toContain('postgresql://');

    await adapter.close();
  });
});
