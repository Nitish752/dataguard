import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { safeLog } from '../server/security.ts';
import { loadAgentConfig, scrubAgentSecrets, type AgentConfig } from './config.ts';
import type { DatabaseExecutionAdapter } from './adapters/types.ts';
import { PostgresExecutionAdapter } from './adapters/postgresAdapter.ts';
import { MysqlExecutionAdapter } from './adapters/mysqlAdapter.ts';
import { StandaloneLeaseExecutor } from './leaseExecutor.ts';
import { AgentTransportClient } from './transport.ts';

/**
 * Instantiates isolated per-target real database execution adapters strictly from local env DSNs.
 */
export function buildTargetAdapters(config: AgentConfig): Map<string, DatabaseExecutionAdapter> {
  const adapters = new Map<string, DatabaseExecutionAdapter>();
  for (const [alias, targetCfg] of config.targets.entries()) {
    if (targetCfg.engine === 'mysql') {
      adapters.set(
        alias,
        new MysqlExecutionAdapter({
          readDsn: targetCfg.readDsn,
          writeDsn: targetCfg.writeDsn,
          secretValues: config.secretValues,
        })
      );
    } else {
      adapters.set(
        alias,
        new PostgresExecutionAdapter({
          readDsn: targetCfg.readDsn,
          writeDsn: targetCfg.writeDsn,
          secretValues: config.secretValues,
        })
      );
    }
  }
  return adapters;
}

export interface RunningStandaloneAgent {
  config: AgentConfig;
  executor: StandaloneLeaseExecutor;
  transport: AgentTransportClient;
  stop: () => Promise<void>;
}

/**
 * Boots the standalone outbound-only dataguard-agent runtime.
 * Opens ZERO listening network ports and never transmits database credentials upstream.
 */
export function startStandaloneAgent(
  env: NodeJS.ProcessEnv = process.env,
  extraAdapters?: Map<string, DatabaseExecutionAdapter>
): RunningStandaloneAgent {
  const config = loadAgentConfig(env);
  const adapters = buildTargetAdapters(config);
  if (extraAdapters) {
    for (const [alias, adapter] of extraAdapters.entries()) {
      adapters.set(alias, adapter);
    }
  }

  const executor = new StandaloneLeaseExecutor({
    leaseSigningSecret: config.leaseSigningSecret,
    adapters,
    defaultLockTimeoutMs: config.defaultLockTimeoutMs,
    secretValues: config.secretValues,
  });

  const transport = new AgentTransportClient({
    controlPlaneWsUrl: config.controlPlaneWsUrl,
    nodeEnv: config.nodeEnv,
    allowInsecureWsLocal: config.allowInsecureWsLocal,
    agentId: config.agentId,
    orgId: config.orgId,
    agentSecret: config.agentSecret,
    pairingToken: config.pairingToken,
    version: config.version,
    heartbeatIntervalMs: config.heartbeatIntervalMs,
    reconnectBaseMs: config.reconnectBaseMs,
    reconnectMaxMs: config.reconnectMaxMs,
    executor,
    secretValues: config.secretValues,
  });

  safeLog('info', 'dataguard_standalone_agent_starting', {
    control_plane_ws: config.controlPlaneWsUrl,
    auth_mode: config.agentId && config.agentSecret ? 'agent_secret' : 'pairing_token',
    configured_targets: Array.from(adapters.keys()),
    listening_ports: 0,
    version: config.version,
  });

  transport.start();

  return {
    config,
    executor,
    transport,
    stop: () => transport.stop(),
  };
}

function isExecutedDirectly(): boolean {
  if (!process.argv[1]) return false;
  const currentFile = path.resolve(fileURLToPath(import.meta.url));
  const entryFile = path.resolve(process.argv[1]);
  return currentFile === entryFile;
}

if (isExecutedDirectly()) {
  try {
    const running = startStandaloneAgent(process.env);
    let shuttingDown = false;
    const shutdown = async (signal: string) => {
      if (shuttingDown) return;
      shuttingDown = true;
      safeLog('info', 'dataguard_standalone_agent_shutting_down', { signal });
      await running.stop();
      process.exit(0);
    };

    process.on('SIGTERM', () => void shutdown('SIGTERM'));
    process.on('SIGINT', () => void shutdown('SIGINT'));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    safeLog('error', 'dataguard_standalone_agent_boot_failed', {
      error: scrubAgentSecrets(msg),
    });
    process.exit(1);
  }
}
