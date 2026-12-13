import express, { type NextFunction, type Request, type Response } from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { safeLog } from '../server/security.ts';
import {
  authenticateBearerSession,
  type ControlPlaneServices,
} from '../server/queryService.ts';
import type { AuthSession } from '../server/types.ts';
import { registerGovernedMcpTools } from './tools.ts';

interface McpAuthedRequest extends Request {
  mcpSession?: AuthSession;
}

/**
 * Creates a governed MCP server instance bound strictly to a verified tenant AuthSession.
 * Enforces maxToolInputElements to protect against oversized JSON payload exhaustion.
 */
export function createGovernedMcpServer(
  services: ControlPlaneServices,
  session: AuthSession
): McpServer {
  const server = new McpServer(
    {
      name: 'dataguard-mcp',
      version: '1.0.0',
    },
    {
      capabilities: {
        tools: {},
      },
      maxToolInputElements: 100,
    }
  );

  registerGovernedMcpTools(server, services, session);
  return server;
}

/**
 * Authenticated Streamable HTTP Express router mounted at `/mcp` (ADR-005 / T-0601 / T-0701).
 * Uses stateless per-request transport bound strictly to the verified Bearer JWT + live membership
 * + persistent revocation check so cross-user hijacking and stale-token reuse are structurally eliminated.
 */
export function createMcpHttpRouter(services: ControlPlaneServices): express.Router {
  const router = express.Router();

  // Fail-closed Bearer token authentication on every HTTP method hitting /mcp
  const requireMcpAuth = (req: McpAuthedRequest, res: Response, next: NextFunction) => {
    void authenticateBearerSession(services.repository, req.headers.authorization)
      .then((auth) => {
        if (!auth.ok) {
          res.status(auth.status).json({
            jsonrpc: '2.0',
            error: {
              code: -32001,
              message: auth.error,
            },
            code: auth.code,
            id: null,
          });
          return;
        }
        req.mcpSession = auth.session;
        next();
      })
      .catch(() => {
        res.status(500).json({
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: 'Authentication verification failed.',
          },
          code: 'AUTH_CHECK_ERROR',
          id: null,
        });
      });
  };

  router.use(requireMcpAuth);

  router.post('/', async (req: McpAuthedRequest, res: Response) => {
    const session = req.mcpSession!;
    const mcpServer = createGovernedMcpServer(services, session);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });

    res.on('close', () => {
      void transport.close().catch(() => {});
      void mcpServer.close().catch(() => {});
    });

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      safeLog('error', 'mcp_http_request_error', {
        org_id: session.org_id,
        reason: err instanceof Error ? err.message : 'unknown',
      });
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: '2.0',
          error: {
            code: -32603,
            message: 'Internal MCP server error.',
          },
          id: null,
        });
      }
    }
  });

  // Stateless Streamable HTTP does not keep long-lived GET SSE streams or mutable sessions
  router.get('/', (_req: McpAuthedRequest, res: Response) => {
    res.status(405).set('Allow', 'POST').json({
      jsonrpc: '2.0',
      error: {
        code: -32000,
        message: 'Method not allowed. Use POST /mcp with Streamable HTTP JSON-RPC.',
      },
      id: null,
    });
  });

  router.delete('/', (_req: McpAuthedRequest, res: Response) => {
    res.status(405).set('Allow', 'POST').json({
      jsonrpc: '2.0',
      error: {
        code: -32000,
        message: 'Method not allowed. DataGuard /mcp operates in stateless per-request mode.',
      },
      id: null,
    });
  });

  return router;
}
