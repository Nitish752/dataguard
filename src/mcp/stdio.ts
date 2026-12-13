import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createControlPlaneRepository } from '../server/db/index.ts';
import { AgentGateway, TenantAdapterRegistry } from '../server/agentEngine.ts';
import {
  scrubSensitiveText,
  SlidingWindowRateLimiter,
  verifyJwt,
} from '../server/security.ts';
import {
  authenticateBearerSession,
  type ControlPlaneServices,
} from '../server/queryService.ts';
import { createGovernedMcpServer } from './server.ts';

/**
 * Standalone DataGuard Governed MCP Server (`stdio` transport) — T-0601 / T-0701.
 *
 * Security invariants:
 * - Authenticates strictly via `DATAGUARD_MCP_TOKEN` environment variable (fail-closed exit 1).
 * - Checks hardened JWT claims, persistent `revoked_tokens`, and active DB membership.
 * - Never writes diagnostic logs to `stdout` (reserved exclusively for MCP JSON-RPC frames);
 *   all diagnostics are scrubbed and written to `stderr`.
 */
async function main(): Promise<void> {
  // Reserve stdout strictly for MCP JSON-RPC protocol frames
  console.log = (...args: unknown[]) => {
    process.stderr.write(scrubSensitiveText(args.map(String).join(' ')) + '\n');
  };

  const rawToken = process.env.DATAGUARD_MCP_TOKEN?.trim();
  if (!rawToken) {
    process.stderr.write(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        event: 'mcp_stdio_auth_missing',
        message: 'DATAGUARD_MCP_TOKEN environment variable is required (fail closed).',
      }) + '\n'
    );
    process.exit(1);
  }

  // Fast fail-closed JWT signature & claims check before initializing storage
  if (!verifyJwt(rawToken)) {
    process.stderr.write(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        event: 'mcp_stdio_auth_invalid',
        message: 'DATAGUARD_MCP_TOKEN is invalid or expired (fail closed).',
      }) + '\n'
    );
    process.exit(1);
  }

  const nodeEnv = process.env.NODE_ENV ?? 'production';
  const allowSandboxSqlite = process.env.ALLOW_SANDBOX_SQLITE === 'true';
  const repository = createControlPlaneRepository({
    databaseUrl: process.env.DATABASE_URL,
    nodeEnv,
    allowSandboxSqlite,
  });

  const auth = await authenticateBearerSession(repository, `Bearer ${rawToken}`);
  if (!auth.ok) {
    process.stderr.write(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        event: 'mcp_stdio_auth_rejected',
        code: auth.code,
        message: auth.error,
      }) + '\n'
    );
    await repository.close();
    process.exit(1);
  }
  const session = auth.session;

  const adapterRegistry = new TenantAdapterRegistry();
  const gateway = new AgentGateway(repository, adapterRegistry);
  const evaluateRateLimiter = new SlidingWindowRateLimiter(60, 60_000);
  const services: ControlPlaneServices = {
    repository,
    gateway,
    evaluateRateLimiter,
  };

  const server = createGovernedMcpServer(services, session);
  const transport = new StdioServerTransport();

  const shutdown = async () => {
    try {
      await server.close();
      await repository.close();
    } catch {
      // ignore teardown errors
    }
    process.exit(0);
  };

  process.on('SIGTERM', () => void shutdown());
  process.on('SIGINT', () => void shutdown());

  await server.connect(transport);
  process.stderr.write(
    scrubSensitiveText(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'info',
        event: 'mcp_stdio_started',
        org_id: session.org_id,
        role: session.role,
        storage: repository.storageMode,
      })
    ) + '\n'
  );
}

main().catch((err) => {
  process.stderr.write(
    scrubSensitiveText(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        event: 'mcp_stdio_fatal',
        reason: err instanceof Error ? err.message : String(err),
      })
    ) + '\n'
  );
  process.exit(1);
});
