import { WebSocket } from 'ws';
import { safeLog } from '../server/security.ts';
import type { DbEngine, DbTarget, SignedExecutionLease } from '../server/types.ts';
import { scrubAgentSecrets, validateControlPlaneWsUrl } from './config.ts';
import type { StandaloneLeaseExecutor } from './leaseExecutor.ts';

export type AgentTransportStatus =
  | 'IDLE'
  | 'CONNECTING'
  | 'AUTHENTICATED'
  | 'RECONNECTING'
  | 'STOPPED'
  | 'AUTH_REJECTED';

export interface AgentTransportOptions {
  controlPlaneWsUrl: string;
  nodeEnv?: string;
  allowInsecureWsLocal?: boolean;
  agentId?: string;
  orgId?: string;
  agentSecret?: string;
  pairingToken?: string;
  version?: string;
  heartbeatIntervalMs?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  executor: StandaloneLeaseExecutor;
  secretValues?: string[];
  onStatusChange?: (status: AgentTransportStatus) => void;
  onOutboundFrame?: (frame: Record<string, unknown>) => void;
}

/**
 * Computes bounded exponential reconnect delay with random jitter (FND-015 / AGENT-TRANS-02).
 */
export function computeReconnectDelayMs(
  attempt: number,
  baseMs = 500,
  maxMs = 30_000,
  randomFn: () => number = Math.random
): number {
  const safeAttempt = Math.max(0, Math.min(12, Math.trunc(attempt)));
  const exp = Math.min(maxMs, baseMs * 2 ** safeAttempt);
  const jitterCap = Math.min(Math.floor(exp * 0.25), 1_000);
  const jitter = Math.floor(Math.max(0, Math.min(1, randomFn())) * jitterCap);
  return Math.min(maxMs, exp + jitter);
}

/**
 * Outbound-only WebSocket transport client for standalone dataguard-agent.
 * - Opens ZERO listening TCP/HTTP ports
 * - Enforces wss:// in production unless ALLOW_INSECURE_WS_LOCAL=true
 * - Supports one-time pairing (`pair`) transitioning to persistent `auth`
 * - Heartbeat liveness + jittered exponential reconnect backoff
 * - Graceful drain of in-flight execution leases on stop()
 */
export class AgentTransportClient {
  private readonly controlPlaneWsUrl: string;
  private readonly nodeEnv: string;
  private readonly allowInsecureWsLocal: boolean;
  private readonly version: string;
  private readonly heartbeatIntervalMs: number;
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly executor: StandaloneLeaseExecutor;
  private readonly secretValues: string[];
  private readonly onStatusChange?: (status: AgentTransportStatus) => void;
  private readonly onOutboundFrame?: (frame: Record<string, unknown>) => void;

  private agentId?: string;
  private orgId?: string;
  private agentSecret?: string;
  private pairingToken?: string;

  private ws: WebSocket | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private status: AgentTransportStatus = 'IDLE';
  private reconnectAttempt = 0;
  private connectCount = 0;
  private lastHeartbeatAckAt: string | null = null;
  private stopped = false;

  private readonly inFlightExecutions = new Set<Promise<void>>();
  private authWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];

  constructor(options: AgentTransportOptions) {
    this.controlPlaneWsUrl = options.controlPlaneWsUrl;
    this.nodeEnv = options.nodeEnv ?? process.env.NODE_ENV ?? 'development';
    this.allowInsecureWsLocal =
      options.allowInsecureWsLocal ?? process.env.ALLOW_INSECURE_WS_LOCAL === 'true';
    this.agentId = options.agentId;
    this.orgId = options.orgId;
    this.agentSecret = options.agentSecret;
    this.pairingToken = options.pairingToken;
    this.version = options.version ?? '1.0.0';
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? 15_000;
    this.reconnectBaseMs = options.reconnectBaseMs ?? 500;
    this.reconnectMaxMs = options.reconnectMaxMs ?? 30_000;
    this.executor = options.executor;
    this.secretValues = [...(options.secretValues ?? [])];
    this.onStatusChange = options.onStatusChange;
    this.onOutboundFrame = options.onOutboundFrame;

    // Validate transport URL immediately (fail fast on plaintext ws:// in production)
    const wsCheck = validateControlPlaneWsUrl(
      this.controlPlaneWsUrl,
      this.nodeEnv,
      this.allowInsecureWsLocal
    );
    if (!wsCheck.ok) {
      throw new Error(wsCheck.reason ?? 'Invalid Control Plane WebSocket URL');
    }
  }

  public getState(): {
    status: AgentTransportStatus;
    agentId?: string;
    orgId?: string;
    connectCount: number;
    reconnectAttempt: number;
    lastHeartbeatAckAt: string | null;
    inFlightCount: number;
  } {
    return {
      status: this.status,
      agentId: this.agentId,
      orgId: this.orgId,
      connectCount: this.connectCount,
      reconnectAttempt: this.reconnectAttempt,
      lastHeartbeatAckAt: this.lastHeartbeatAckAt,
      inFlightCount: this.inFlightExecutions.size,
    };
  }

  private setStatus(next: AgentTransportStatus): void {
    this.status = next;
    this.onStatusChange?.(next);
  }

  private resolveAuthWaiters(): void {
    const waiters = this.authWaiters;
    this.authWaiters = [];
    for (const w of waiters) w.resolve();
  }

  private rejectAuthWaiters(err: Error): void {
    const waiters = this.authWaiters;
    this.authWaiters = [];
    for (const w of waiters) w.reject(err);
  }

  public waitForAuthenticated(timeoutMs = 10_000): Promise<void> {
    if (this.status === 'AUTHENTICATED') {
      return Promise.resolve();
    }
    if (this.status === 'AUTH_REJECTED') {
      return Promise.reject(new Error('Agent authentication rejected by Control Plane.'));
    }
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.authWaiters = this.authWaiters.filter((w) => w !== entry);
        reject(new Error(`Timed out waiting for agent authentication (${timeoutMs}ms).`));
      }, timeoutMs);

      const entry = {
        resolve: () => {
          clearTimeout(timer);
          resolve();
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      this.authWaiters.push(entry);
    });
  }

  private sendFrame(frame: Record<string, unknown>): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.onOutboundFrame?.(frame);
    this.ws.send(JSON.stringify(frame));
  }

  private clearHeartbeat(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private startHeartbeat(): void {
    this.clearHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN && this.agentId) {
        this.sendFrame({ type: 'heartbeat', agent_id: this.agentId });
      }
    }, this.heartbeatIntervalMs);
  }

  public start(): void {
    if (this.stopped) return;
    this.connect();
  }

  private connect(): void {
    if (this.stopped) return;
    this.clearHeartbeat();
    this.setStatus(this.connectCount === 0 ? 'CONNECTING' : 'RECONNECTING');

    const socket = new WebSocket(this.controlPlaneWsUrl);
    this.ws = socket;

    socket.on('open', () => {
      if (this.stopped || this.ws !== socket) {
        socket.close();
        return;
      }

      if (this.agentId && this.agentSecret) {
        this.sendFrame({
          type: 'auth',
          agent_id: this.agentId,
          agent_secret: this.agentSecret,
          version: this.version,
        });
      } else if (this.pairingToken) {
        this.sendFrame({
          type: 'pair',
          pairing_token: this.pairingToken,
          version: this.version,
        });
      } else {
        safeLog('error', 'agent_missing_credentials_on_open');
        socket.close(4001, 'Missing credentials');
      }
    });

    socket.on('message', (raw) => {
      void this.handleMessage(raw.toString('utf8'));
    });

    socket.on('close', (code, reasonBuf) => {
      if (this.ws === socket) {
        this.ws = null;
      }
      this.clearHeartbeat();

      if (this.stopped) {
        this.setStatus('STOPPED');
        return;
      }

      const reason = scrubAgentSecrets(reasonBuf.toString('utf8'), this.secretValues);
      if (code === 4001) {
        // Explicit authentication rejection or revoked agent — fail closed, do not spin
        this.setStatus('AUTH_REJECTED');
        safeLog('error', 'agent_auth_rejected_by_control_plane', { code, reason });
        this.rejectAuthWaiters(new Error(`Agent authentication rejected (code ${code}): ${reason}`));
        return;
      }

      const delayMs = computeReconnectDelayMs(
        this.reconnectAttempt,
        this.reconnectBaseMs,
        this.reconnectMaxMs
      );
      this.reconnectAttempt += 1;
      this.setStatus('RECONNECTING');
      safeLog('warn', 'agent_ws_disconnected_scheduling_reconnect', {
        code,
        reason,
        attempt: this.reconnectAttempt,
        delay_ms: delayMs,
      });

      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        this.connect();
      }, delayMs);
    });

    socket.on('error', (err) => {
      safeLog('warn', 'agent_ws_socket_error', {
        error: scrubAgentSecrets(err.message, this.secretValues),
      });
    });
  }

  private async handleMessage(rawText: string): Promise<void> {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(rawText) as Record<string, unknown>;
    } catch {
      return;
    }

    if (msg.type === 'paired') {
      if (
        typeof msg.agent_id === 'string' &&
        typeof msg.org_id === 'string' &&
        typeof msg.agent_secret === 'string'
      ) {
        this.agentId = msg.agent_id;
        this.orgId = msg.org_id;
        this.agentSecret = msg.agent_secret;
        // One-time pairing token consumed; clear it and protect issued agent_secret
        this.pairingToken = undefined;
        this.secretValues.push(msg.agent_secret);
        this.executor.addSecretToScrubber(msg.agent_secret);

        this.connectCount += 1;
        this.reconnectAttempt = 0;
        this.setStatus('AUTHENTICATED');
        this.startHeartbeat();
        safeLog('info', 'agent_paired_and_online', {
          agent_id: this.agentId,
          org_id: this.orgId,
        });
        this.resolveAuthWaiters();
      }
      return;
    }

    if (msg.type === 'authenticated') {
      if (typeof msg.agent_id === 'string') this.agentId = msg.agent_id;
      if (typeof msg.org_id === 'string') this.orgId = msg.org_id;
      this.connectCount += 1;
      this.reconnectAttempt = 0;
      this.setStatus('AUTHENTICATED');
      this.startHeartbeat();
      safeLog('info', 'agent_authenticated_and_online', {
        agent_id: this.agentId,
        org_id: this.orgId,
        connect_count: this.connectCount,
      });
      this.resolveAuthWaiters();
      return;
    }

    if (msg.type === 'heartbeat_ack') {
      this.lastHeartbeatAckAt =
        typeof msg.ts === 'string' ? msg.ts : new Date().toISOString();
      return;
    }

    if (msg.type === 'error') {
      safeLog('warn', 'agent_control_plane_error_frame', {
        code: typeof msg.code === 'string' ? msg.code : 'UNKNOWN',
        status: typeof msg.status === 'number' ? msg.status : undefined,
      });
      return;
    }

    if (msg.type === 'execute_lease' && msg.lease && typeof msg.lease === 'object') {
      const signedLease = msg.lease as SignedExecutionLease;
      const leaseId = signedLease.payload?.lease_id;
      if (!leaseId) return;

      const task = (async () => {
        const result = await this.executor.executeLease(signedLease, {
          org_id: this.orgId,
          agent_id: this.agentId,
        });
        this.sendFrame({
          type: 'execution_result',
          lease_id: leaseId,
          result,
        });
      })();

      this.inFlightExecutions.add(task);
      task.finally(() => {
        this.inFlightExecutions.delete(task);
      });
      return;
    }

    if (
      msg.type === 'posture_scan_request' &&
      typeof msg.scan_id === 'string' &&
      msg.target &&
      typeof msg.target === 'object'
    ) {
      const scanId = msg.scan_id;
      const target = msg.target as {
        id: string;
        name: string;
        engine: DbEngine;
        tls_mode: DbTarget['tls_mode'];
      };

      const task = (async () => {
        const result = await this.executor.runPostureScan(target);
        this.sendFrame({
          type: 'posture_scan_result',
          scan_id: scanId,
          result,
        });
      })();

      this.inFlightExecutions.add(task);
      task.finally(() => {
        this.inFlightExecutions.delete(task);
      });
    }
  }

  public async stop(drainTimeoutMs = 5_000): Promise<void> {
    this.stopped = true;
    this.clearHeartbeat();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }

    // Drain active execution leases cleanly before tearing down socket & DB pools
    if (this.inFlightExecutions.size > 0) {
      await Promise.race([
        Promise.allSettled(Array.from(this.inFlightExecutions)),
        new Promise((resolve) => setTimeout(resolve, drainTimeoutMs)),
      ]);
    }

    if (this.ws) {
      const socket = this.ws;
      this.ws = null;
      if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
        socket.close(1000, 'Graceful shutdown');
      }
    }

    await this.executor.closeAllAdapters();
    this.setStatus('STOPPED');
    this.rejectAuthWaiters(new Error('Agent stopped before authentication completed.'));
  }
}
