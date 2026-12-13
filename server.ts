import http from 'node:http';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { createDataGuardApp } from './src/server/app.ts';
import { startLocalOutboundAgent } from './src/server/agentEngine.ts';
import { SEED_IDS } from './src/server/store.ts';
import { safeLog } from './src/server/security.ts';

async function startServer() {
  const port = Number(process.env.PORT ?? 3000);
  const nodeEnv = process.env.NODE_ENV ?? 'development';
  const isProd = nodeEnv === 'production';

  // Fail fast in production if DATABASE_URL is absent unless ALLOW_SANDBOX_SQLITE=true is explicitly set (ADR-002 / T-0201)
  const allowSandboxSqlite = isProd
    ? process.env.ALLOW_SANDBOX_SQLITE === 'true'
    : process.env.ALLOW_SANDBOX_SQLITE !== 'false';

  const { app, repository, storageMode, adapterRegistry, gateway } = createDataGuardApp({
    nodeEnv,
    allowSandboxSqlite,
  });
  const httpServer = http.createServer(app);

  // Attach real WSS/WS Outbound Agent Gateway (/api/v1/agent/ws)
  gateway.attach(httpServer);

  if (isProd) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const localAgents: Array<{ close: () => void }> = [];

  httpServer.listen(port, '0.0.0.0', () => {
    safeLog('info', 'dataguard_control_plane_listening', {
      port,
      mode: isProd ? 'production' : 'development',
      storage: storageMode,
    });

    // Only spawn in-process seeded local outbound agents when running in explicit SQLite sandbox mode
    if (storageMode === 'sqlite_sandbox') {
      const wsUrl = `ws://127.0.0.1:${port}/api/v1/agent/ws`;
      const seededAgents: Array<{ agentId: string; orgId: string }> = [
        { agentId: SEED_IDS.AGENT_ACME_PROD, orgId: SEED_IDS.ORG_ACME },
        { agentId: SEED_IDS.AGENT_ACME_STAGING, orgId: SEED_IDS.ORG_ACME },
        { agentId: SEED_IDS.AGENT_MERIDIAN_PROD, orgId: SEED_IDS.ORG_MERIDIAN },
      ];
      for (const { agentId, orgId } of seededAgents) {
        const secret = repository.getSeededAgentCredential(agentId);
        if (secret) {
          localAgents.push(startLocalOutboundAgent(wsUrl, agentId, secret, orgId, adapterRegistry));
        }
      }
    }
  });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    safeLog('info', 'dataguard_shutting_down', { signal });
    for (const a of localAgents) a.close();
    await gateway.close();
    await new Promise<void>((resolve) => {
      httpServer.close(() => resolve());
    });
    await repository.close();
    process.exit(0);
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

startServer().catch((err) => {
  safeLog('error', 'server_boot_failed', {
    error: err instanceof Error ? err.message : String(err),
  });
  process.exit(1);
});
